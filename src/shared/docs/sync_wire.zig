//! `/iroh-sync/1` postcard wire + 4-byte BE length prefix (S4).
//!
//! Matches `iroh-docs/src/net/codec.rs` `SyncCodec` @ 091e8cac:
//!   - ALPN `b"/iroh-sync/1"`
//!   - body = postcard of `Message::{Init,Sync,Abort}`
//!   - frame = BE u32 length + body
//!   - inclusive max: `frame_len <= 1024*1024*1024` (NOT gossip's exclusive write)
//!
//! Inner `ProtocolMessage` is ranger `Message<SignedEntry>` postcard, which is
//! NOT the canonical Entry signing encoding (S1). Ranger split/fingerprint
//! stay in `ranger.zig`; this file only serializes those messages.

const std = @import("std");
const hash_mod = @import("../hash.zig");
const key = @import("../key.zig");
const pc = @import("../gossip/postcard.zig");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const ranger = @import("ranger.zig");

pub const Hash = hash_mod.Hash;
pub const Signature = key.Signature;
pub const NamespaceId = docs_keys.NamespaceId;
pub const SignedEntry = rec.SignedEntry;
pub const MemoryStore = ranger.MemoryStore;

/// iroh-docs `net::ALPN` (sentinel-terminated for `createForProduct`).
pub const ALPN: [:0]const u8 = "/iroh-sync/1";

/// `SyncCodec::MAX_MESSAGE_SIZE` — inclusive (encode and decode use `<=`).
pub const max_message_size: usize = 1024 * 1024 * 1024;

pub const AbortReason = enum(u32) {
    not_found = 0,
    already_syncing = 1,
    internal_server_error = 2,
};

pub const Error = pc.Error || ranger.Error || error{
    Incomplete,
    MessageTooLarge,
    InvalidTag,
    InvalidRecordId,
    InvalidStatus,
    InvalidCount,
    TrailingBytes,
    UnexpectedAbort,
    UnexpectedInit,
};

pub const Decoded = union(enum) {
    init: struct { namespace: NamespaceId, message: ranger.Message },
    sync: ranger.Message,
    abort: AbortReason,

    pub fn deinit(self: *Decoded) void {
        switch (self.*) {
            .init => |*i| i.message.deinit(),
            .sync => |*m| m.deinit(),
            .abort => {},
        }
        self.* = undefined;
    }

    pub fn protocol(self: *Decoded) Error!*ranger.Message {
        return switch (self.*) {
            .init => |*i| &i.message,
            .sync => |*m| m,
            .abort => error.UnexpectedAbort,
        };
    }
};

pub const EncodeView = union(enum) {
    init: struct { namespace: NamespaceId, message: *const ranger.Message },
    sync: *const ranger.Message,
    abort: AbortReason,
};

pub fn exceedsMax(len: usize, max: usize) bool {
    // Inclusive: `len == max` is accepted (codec.rs `frame_len <= MAX`).
    return len > max or len > std.math.maxInt(u32);
}

pub fn encodePostcard(allocator: std.mem.Allocator, view: EncodeView) Error![]u8 {
    var w = pc.Writer.init();
    defer w.deinit(allocator);
    try writeWire(&w, allocator, view);
    return try allocator.dupe(u8, w.written());
}

pub fn encodeFrameMax(allocator: std.mem.Allocator, view: EncodeView, max: usize) Error![]u8 {
    const body = try encodePostcard(allocator, view);
    defer allocator.free(body);
    if (exceedsMax(body.len, max)) return error.MessageTooLarge;
    const out = try allocator.alloc(u8, 4 + body.len);
    std.mem.writeInt(u32, out[0..4], @intCast(body.len), .big);
    @memcpy(out[4..], body);
    return out;
}

pub fn encodeFrame(allocator: std.mem.Allocator, view: EncodeView) Error![]u8 {
    return encodeFrameMax(allocator, view, max_message_size);
}

pub fn decodePostcard(allocator: std.mem.Allocator, body: []const u8) Error!Decoded {
    var r = pc.Reader.init(body);
    const decoded = try readWire(&r, allocator);
    if (r.pos != r.data.len) {
        var tmp = decoded;
        tmp.deinit();
        return error.TrailingBytes;
    }
    return decoded;
}

pub fn decodeFrameMax(allocator: std.mem.Allocator, bytes: []const u8, max: usize) Error!Decoded {
    if (bytes.len < 4) return error.Incomplete;
    const len: usize = std.mem.readInt(u32, bytes[0..4], .big);
    if (exceedsMax(len, max)) return error.MessageTooLarge;
    if (bytes.len < 4 + len) return error.Incomplete;
    if (bytes.len != 4 + len) {
        // Frames in tests are exact; extra trailing is not consumed here.
        // Decode only the claimed body; callers that have a stream of frames
        // use decodeFrameStream.
    }
    return decodePostcard(allocator, bytes[4 .. 4 + len]);
}

pub fn decodeFrame(allocator: std.mem.Allocator, bytes: []const u8) Error!Decoded {
    return decodeFrameMax(allocator, bytes, max_message_size);
}

/// Decode one frame from a buffer that may contain more frames after it.
pub fn decodeFrameStream(allocator: std.mem.Allocator, bytes: []const u8) Error!struct { msg: Decoded, rest: []const u8 } {
    if (bytes.len < 4) return error.Incomplete;
    const len: usize = std.mem.readInt(u32, bytes[0..4], .big);
    if (exceedsMax(len, max_message_size)) return error.MessageTooLarge;
    if (bytes.len < 4 + len) return error.Incomplete;
    return .{
        .msg = try decodePostcard(allocator, bytes[4 .. 4 + len]),
        .rest = bytes[4 + len ..],
    };
}

fn writeWire(w: *pc.Writer, allocator: std.mem.Allocator, view: EncodeView) Error!void {
    switch (view) {
        .init => |i| {
            try w.writeEnumDiscriminant(allocator, 0);
            try w.writeFixed(allocator, &i.namespace.bytes);
            try writeProtocol(w, allocator, i.message);
        },
        .sync => |m| {
            try w.writeEnumDiscriminant(allocator, 1);
            try writeProtocol(w, allocator, m);
        },
        .abort => |reason| {
            try w.writeEnumDiscriminant(allocator, 2);
            try w.writeEnumDiscriminant(allocator, @intFromEnum(reason));
        },
    }
}

fn readWire(r: *pc.Reader, allocator: std.mem.Allocator) Error!Decoded {
    const tag = try r.readEnumDiscriminant();
    return switch (tag) {
        0 => .{
            .init = .{
                .namespace = .fromBytes(try r.readFixed32()),
                .message = try readProtocol(r, allocator),
            },
        },
        1 => .{ .sync = try readProtocol(r, allocator) },
        2 => .{ .abort = try readAbort(r) },
        else => error.InvalidTag,
    };
}

fn readAbort(r: *pc.Reader) Error!AbortReason {
    const tag = try r.readEnumDiscriminant();
    return switch (tag) {
        0 => .not_found,
        1 => .already_syncing,
        2 => .internal_server_error,
        else => error.InvalidTag,
    };
}

fn writeProtocol(w: *pc.Writer, allocator: std.mem.Allocator, msg: *const ranger.Message) Error!void {
    try w.writeVarintUsize(allocator, msg.parts.len);
    for (msg.parts) |part| {
        try writePart(w, allocator, part);
    }
}

/// Minimum encoded size of one `MessagePart`: discriminant varint (1) +
/// Range (two RecordIds, each a varint length >= 1 plus >= 64 bytes = 65) +
/// values-count varint (1) + have_local bool (1) = 133 bytes (the
/// `range_item` variant; `range_fingerprint` is larger). F10/B12: declared
/// counts are bounded by `remaining / min encoded element size`, so a
/// 64 MiB frame cannot force multi-GiB allocation attempts.
const min_message_part_encoded_len: usize = 1 + 2 * (1 + 64) + 1 + 1;
/// Minimum encoded size of one `ItemValue`: author sig (64) + namespace sig
/// (64) + RecordId (varint len >= 1 + >= 64 bytes = 65) + content_len varint
/// (1) + content_hash (32) + timestamp varint (1) + status discriminant (1) =
/// 228 bytes.
const min_item_value_encoded_len: usize = 64 + 64 + (1 + 64) + 1 + 32 + 1 + 1;

fn readProtocol(r: *pc.Reader, allocator: std.mem.Allocator) Error!ranger.Message {
    // Declared part count is bounded by remaining bytes / minimum encoded
    // MessagePart size BEFORE any allocation (no arena is created for a
    // rejected count).
    const n = try r.readVarintUsize();
    if (n > r.remaining().len / min_message_part_encoded_len) return error.InvalidCount;
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    errdefer {
        arena.deinit();
        allocator.destroy(arena);
    }
    const aa = arena.allocator();
    const parts = try aa.alloc(ranger.MessagePart, n);
    for (parts) |*p| p.* = try readPart(r, aa);
    return .{ .arena = arena, .parts = parts };
}

fn writePart(w: *pc.Writer, allocator: std.mem.Allocator, part: ranger.MessagePart) Error!void {
    switch (part) {
        .range_fingerprint => |fp| {
            try w.writeEnumDiscriminant(allocator, 0);
            try writeRange(w, allocator, fp.range);
            try w.writeFixed(allocator, &fp.fingerprint.bytes);
        },
        .range_item => |it| {
            try w.writeEnumDiscriminant(allocator, 1);
            try writeRange(w, allocator, it.range);
            try w.writeVarintUsize(allocator, it.values.len);
            for (it.values) |v| {
                try writeSigned(w, allocator, v.entry);
                try w.writeEnumDiscriminant(allocator, statusTag(v.status));
            }
            try w.writeBool(allocator, it.have_local);
        },
    }
}

fn readPart(r: *pc.Reader, aa: std.mem.Allocator) Error!ranger.MessagePart {
    const tag = try r.readEnumDiscriminant();
    return switch (tag) {
        0 => .{
            .range_fingerprint = .{
                .range = try readRange(r, aa),
                .fingerprint = .{ .bytes = try r.readFixed32() },
            },
        },
        1 => blk: {
            const range = try readRange(r, aa);
            const n = try r.readVarintUsize();
            // Declared value count bounded by remaining bytes / minimum
            // encoded ItemValue size BEFORE allocation (F10/B12).
            if (n > r.remaining().len / min_item_value_encoded_len) return error.InvalidCount;
            const values = try aa.alloc(ranger.ItemValue, n);
            for (values) |*v| {
                v.entry = try readSigned(r, aa);
                v.status = try readStatus(r);
            }
            const have_local = try r.readBool();
            break :blk .{ .range_item = .{ .range = range, .values = values, .have_local = have_local } };
        },
        else => error.InvalidTag,
    };
}

fn writeRange(w: *pc.Writer, allocator: std.mem.Allocator, range: ranger.Range) Error!void {
    try writeRecordId(w, allocator, range.x);
    try writeRecordId(w, allocator, range.y);
}

fn readRange(r: *pc.Reader, aa: std.mem.Allocator) Error!ranger.Range {
    return .{ .x = try readRecordId(r, aa), .y = try readRecordId(r, aa) };
}

fn writeRecordId(w: *pc.Writer, allocator: std.mem.Allocator, id: ranger.RecordId) Error!void {
    const len = 32 + 32 + id.key.len;
    try w.writeVarintUsize(allocator, len);
    try w.writeFixed(allocator, &id.namespace.bytes);
    try w.writeFixed(allocator, &id.author.bytes);
    try w.writeFixed(allocator, id.key);
}

fn readRecordId(r: *pc.Reader, aa: std.mem.Allocator) Error!ranger.RecordId {
    const bytes = try r.readBytes(aa);
    if (bytes.len < 64) return error.InvalidRecordId;
    return .{
        .namespace = .fromBytes(bytes[0..32].*),
        .author = .fromBytes(bytes[32..64].*),
        .key = bytes[64..],
    };
}

fn writeSigned(w: *pc.Writer, allocator: std.mem.Allocator, s: SignedEntry) Error!void {
    // EntrySignature: author then namespace (postcard field order, not verify order).
    try w.writeFixed(allocator, &s.author_signature.toBytes());
    try w.writeFixed(allocator, &s.namespace_signature.toBytes());
    try writeRecordId(w, allocator, .fromEntry(s.entry));
    try w.writeVarintU64(allocator, s.entry.record.content_len);
    try w.writeFixed(allocator, &s.entry.record.content_hash.bytes);
    try w.writeVarintU64(allocator, s.entry.record.timestamp);
}

fn readSigned(r: *pc.Reader, aa: std.mem.Allocator) Error!SignedEntry {
    const author_signature = Signature.fromBytes(try r.readFixed(64));
    const namespace_signature = Signature.fromBytes(try r.readFixed(64));
    const id = try readRecordId(r, aa);
    const content_len = try r.readVarintU64();
    const hash = Hash.fromBytes(try r.readFixed32());
    const timestamp = try r.readVarintU64();
    return .{
        .entry = .{
            .namespace = id.namespace,
            .author = id.author,
            .key = id.key,
            .record = .{
                .content_len = content_len,
                .content_hash = hash,
                .timestamp = timestamp,
            },
        },
        .author_signature = author_signature,
        .namespace_signature = namespace_signature,
    };
}

fn statusTag(s: ranger.ContentStatus) u32 {
    return switch (s) {
        .complete => 0,
        .incomplete => 1,
        .missing => 2,
    };
}

fn readStatus(r: *pc.Reader) Error!ranger.ContentStatus {
    const tag = try r.readEnumDiscriminant();
    return switch (tag) {
        0 => .complete,
        1 => .incomplete,
        2 => .missing,
        else => error.InvalidStatus,
    };
}

/// Drive S3 ranger over S4 Init/Sync frames (Zig encode → decode → process).
pub fn reconcileFramed(
    allocator: std.mem.Allocator,
    alice: *MemoryStore,
    bob: *MemoryStore,
    namespace: NamespaceId,
    opts: ranger.ProcessOpts,
) Error!ranger.ReconcileStats {
    var stats = ranger.ReconcileStats{};
    var current: ?ranger.Message = try ranger.initialMessage(allocator, alice, namespace);
    var from_alice = true;
    var first = true;
    while (current) |msg_val| {
        var msg = msg_val;
        if (stats.alice_to_bob + stats.bob_to_alice >= 100) {
            msg.deinit();
            return error.TooManyRounds;
        }
        const view: EncodeView = if (first)
            .{ .init = .{ .namespace = namespace, .message = &msg } }
        else
            .{ .sync = &msg };
        first = false;
        const framed = try encodeFrame(allocator, view);
        defer allocator.free(framed);
        msg.deinit();

        var decoded = try decodeFrame(allocator, framed);
        defer decoded.deinit();
        const protocol = try decoded.protocol();
        const reply = if (from_alice) blk: {
            stats.alice_to_bob += 1;
            break :blk try ranger.processMessage(allocator, bob, namespace, protocol, opts);
        } else blk: {
            stats.bob_to_alice += 1;
            break :blk try ranger.processMessage(allocator, alice, namespace, protocol, opts);
        };
        current = reply;
        from_alice = !from_alice;
    }
    return stats;
}

const testing = std.testing;

test "ALPN is /iroh-sync/1 without trailing NUL" {
    try testing.expectEqualSlices(u8, "/iroh-sync/1", ALPN);
    try testing.expectEqual(@as(usize, 12), ALPN.len);
}

test "abort postcard is variant 2 then reason" {
    const alloc = testing.allocator;
    const cases = [_]struct { r: AbortReason, body: []const u8 }{
        .{ .r = .not_found, .body = &[_]u8{ 0x02, 0x00 } },
        .{ .r = .already_syncing, .body = &[_]u8{ 0x02, 0x01 } },
        .{ .r = .internal_server_error, .body = &[_]u8{ 0x02, 0x02 } },
    };
    for (cases) |c| {
        const body = try encodePostcard(alloc, .{ .abort = c.r });
        defer alloc.free(body);
        try testing.expectEqualSlices(u8, c.body, body);

        const framed = try encodeFrame(alloc, .{ .abort = c.r });
        defer alloc.free(framed);
        try testing.expectEqual(@as(usize, 6), framed.len);
        try testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, framed[0..4], .big));
        try testing.expectEqualSlices(u8, c.body, framed[4..]);

        var decoded = try decodeFrame(alloc, framed);
        defer decoded.deinit();
        try testing.expectEqual(c.r, decoded.abort);
    }
}

test "docs length prefix is inclusive-max (gossip write_frame is exclusive)" {
    const alloc = testing.allocator;
    const body = try encodePostcard(alloc, .{ .abort = .not_found });
    defer alloc.free(body);
    try testing.expectEqual(@as(usize, 2), body.len);

    // Inclusive: len == max is accepted.
    try testing.expect(!exceedsMax(2, 2));
    const framed = try encodeFrameMax(alloc, .{ .abort = .not_found }, 2);
    defer alloc.free(framed);
    try testing.expectEqual(@as(usize, 6), framed.len);

    // len == max+1 is rejected.
    try testing.expect(exceedsMax(2, 1));
    try testing.expectError(error.MessageTooLarge, encodeFrameMax(alloc, .{ .abort = .not_found }, 1));

    var decoded = try decodeFrameMax(alloc, framed, 2);
    defer decoded.deinit();
    try testing.expectEqual(AbortReason.not_found, decoded.abort);
    try testing.expectError(error.MessageTooLarge, decodeFrameMax(alloc, framed, 1));
}

test "truncated frame is Incomplete; LE prefix is not the rust frame" {
    const alloc = testing.allocator;
    try testing.expectError(error.Incomplete, decodeFrame(alloc, &[_]u8{ 0, 0, 0 }));
    try testing.expectError(error.Incomplete, decodeFrame(alloc, &[_]u8{ 0, 0, 0, 2, 0x02 }));

    const be = try encodeFrame(alloc, .{ .abort = .not_found });
    defer alloc.free(be);
    var le = try alloc.dupe(u8, be);
    defer alloc.free(le);
    std.mem.writeInt(u32, le[0..4], 2, .little);
    try testing.expect(!std.mem.eql(u8, be, le));
    // Prefix is always read as BE: LE `02 00 00 00` is a 32MiB claim, so this
    // 6-byte buffer is Incomplete. Rust framed_hex is the BE form.
    try testing.expectError(error.Incomplete, decodeFrame(alloc, le));
}

test "wrong abort discriminant does not match rust 0200" {
    const alloc = testing.allocator;
    const body = try encodePostcard(alloc, .{ .abort = .already_syncing });
    defer alloc.free(body);
    try testing.expect(!std.mem.eql(u8, &[_]u8{ 0x02, 0x00 }, body));
}

test "audit: sync_wire declared part/value counts rejected before allocation" {
    const alloc = testing.allocator;

    // (a) Declared part count larger than the remaining frame: rejected with
    // InvalidCount and ZERO allocations (FailingAllocator fail_index=0 would
    // report OutOfMemory if the reader allocated first).
    {
        var w = pc.Writer.init();
        defer w.deinit(alloc);
        try w.writeEnumDiscriminant(alloc, 1); // Message::Sync
        try w.writeVarintUsize(alloc, 1 << 30);
        var fail = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
        try testing.expectError(error.InvalidCount, decodePostcard(fail.allocator(), w.written()));
    }

    // (b) Declared RangeItem values count larger than the remaining frame:
    // rejected with InvalidCount (not an OutOfMemory from a 2^40-element
    // allocation) before the values array is allocated.
    {
        var w = pc.Writer.init();
        defer w.deinit(alloc);
        try w.writeEnumDiscriminant(alloc, 1); // Message::Sync
        try w.writeVarintUsize(alloc, 1); // one part
        try w.writeEnumDiscriminant(alloc, 1); // MessagePart::RangeItem
        const zero = ranger.RecordId.zero();
        try writeRange(&w, alloc, .{ .x = zero, .y = zero });
        try w.writeVarintUsize(alloc, 1 << 30);
        try testing.expectError(error.InvalidCount, decodePostcard(alloc, w.written()));
    }

    // (c) Positive control: a count that fits the remaining bytes still decodes.
    {
        const body = try encodePostcard(alloc, .{ .abort = .not_found });
        defer alloc.free(body);
        var decoded = try decodePostcard(alloc, body);
        defer decoded.deinit();
        try testing.expectEqual(AbortReason.not_found, decoded.abort);
    }
}

test "audit: sync_wire declared counts bounded by minimum element size before allocation" {
    const alloc = testing.allocator;

    // (a) Declared part count <= remaining bytes but far above the minimum
    // encoded MessagePart size: rejected with InvalidCount before the arena /
    // parts allocation (FailingAllocator fail_index=0 would report OutOfMemory
    // if anything were allocated first).
    {
        var w = pc.Writer.init();
        defer w.deinit(alloc);
        try w.writeEnumDiscriminant(alloc, 1); // Message::Sync
        const filler = [_]u8{0x01} ** 64;
        try w.writeVarintUsize(alloc, filler.len);
        try w.writeFixed(alloc, &filler);
        var fail = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
        try testing.expectError(error.InvalidCount, decodePostcard(fail.allocator(), w.written()));
    }

    // (b) Declared RangeItem value count == remaining bytes: each ItemValue
    // encodes to at least 228 bytes, so a claim of 64 values in 64 bytes cannot
    // decode and is rejected before the values array is allocated.
    {
        var w = pc.Writer.init();
        defer w.deinit(alloc);
        try w.writeEnumDiscriminant(alloc, 1); // Message::Sync
        try w.writeVarintUsize(alloc, 1); // one part
        try w.writeEnumDiscriminant(alloc, 1); // MessagePart::RangeItem
        const zero = ranger.RecordId.zero();
        try writeRange(&w, alloc, .{ .x = zero, .y = zero });
        const filler = [_]u8{0x00} ** 64;
        try w.writeVarintUsize(alloc, filler.len);
        try w.writeFixed(alloc, &filler);
        try testing.expectError(error.InvalidCount, decodePostcard(alloc, w.written()));
    }
}
