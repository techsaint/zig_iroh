//! Remote blobs store control plane (RPC over an existing bi-stream transport).
//!
//! Idiomatic Zig request/response protocol so a client can drive Store/Tags
//! (and a partial-BAO op) against a store hosted on another node. This is NOT
//! an irpc port and does NOT touch the blobs DATA wire (Get/Push/Observe
//! framing in `protocol.zig`). Control framing is a free Zig design; outcomes
//! must match the in-process facade for the same inputs.
//!
//! Product boundary: this module imports the shared Endpoint facade
//! (`shared/endpoint.zig`), which reaches the selected engine only through
//! the per-product `transport` door. It must NOT import a concrete engine
//! endpoint (picoquic.h must stay out of noq products).
//!
//! Contract:
//! - one request / one response per bidirectional stream
//! - length-prefixed frames, bounded decode (reject before large alloc)
//! - typed errors for transport / serialization / store failures (never silent)
//! - server is generic over any store that exposes the MemStore/FsStore surface

const std = @import("std");
const Hash = @import("../hash.zig").Hash;
const key = @import("../key.zig");
const addr_mod = @import("../addr.zig");
const endpoint_mod = @import("../endpoint.zig");
const store_mod = @import("store.zig");
const types = @import("types.zig");
const protocol = @import("protocol.zig");
const bao = @import("bao.zig");

pub const BlobStatus = types.BlobStatus;
pub const BlobFormat = types.BlobFormat;
pub const HashAndFormat = types.HashAndFormat;
pub const TagInfo = types.TagInfo;
pub const MemStore = store_mod.MemStore;

/// Cap for a single control-plane frame (header + body). Same budget family
/// as the data-wire MAX_MESSAGE_SIZE — reject oversized before allocating.
pub const MAX_CONTROL_MESSAGE_SIZE: usize = protocol.MAX_MESSAGE_SIZE;

pub const PROTOCOL_VERSION: u8 = 1;

pub const Op = enum(u8) {
    add = 1,
    get = 2,
    list = 3,
    status = 4,
    remove = 5,
    tag_set = 6,
    tag_list = 7,
    tag_delete = 8,
    partial_create = 9,
    partial_export = 10,
    partial_import = 11,
    partial_complete = 12,
    _,
};

pub const StatusCode = enum(u8) {
    ok = 0,
    not_found = 1,
    out_of_memory = 2,
    io = 3,
    closed = 4,
    invalid = 5,
    message_too_large = 6,
    unknown_op = 7,
    protocol = 8,
    hash_mismatch = 9,
    incomplete = 10,
    _,
};

pub const Error = error{
    NotFound,
    OutOfMemory,
    Io,
    Closed,
    InvalidState,
    MessageTooLarge,
    UnknownOp,
    Protocol,
    HashMismatch,
    Incomplete,
    EndOfStream,
    WriteFailed,
    ReadFailed,
    UnexpectedVersion,
    TrailingFrameData,
    RenameMissing,
    BlobTooLarge,
    CorruptStore,
};

/// Client handle: mirrors the in-process facade shapes over a live connection.
/// Partial ops return values (not server-side entry pointers) — the remote
/// store owns the entry.
pub fn RemoteStore(comptime Conn: type) type {
    return struct {
        allocator: std.mem.Allocator,
        conn: Conn,

        const Self = @This();

        pub fn addBytes(self: Self, data: []const u8) Error!Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .add);
            try writeBytes(&req, self.allocator, data);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readHash(&r);
        }

        pub fn getBytes(self: Self, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .get);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readOwnedBytes(&r, allocator);
        }

        pub fn listHashes(self: Self, allocator: std.mem.Allocator) Error![]Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .list);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            const n = try readU32(&r);
            if (n > MAX_CONTROL_MESSAGE_SIZE / 32) return error.MessageTooLarge;
            const out = allocator.alloc(Hash, n) catch return error.OutOfMemory;
            errdefer allocator.free(out);
            var i: usize = 0;
            while (i < n) : (i += 1) out[i] = try readHash(&r);
            if (r.bufferedLen() != 0) return error.TrailingFrameData;
            return out;
        }

        pub fn status(self: Self, hash: Hash) Error!BlobStatus {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .status);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readBlobStatus(&r);
        }

        pub fn remove(self: Self, hash: Hash) Error!bool {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .remove);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            const flag = try r.takeByte();
            return flag != 0;
        }

        pub fn tagSet(self: Self, name: []const u8, value: HashAndFormat) Error!void {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .tag_set);
            try writeBytes(&req, self.allocator, name);
            try writeHash(&req, self.allocator, value.hash);
            try appendByte(&req, self.allocator, formatToByte(value.format));
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
        }

        pub fn tagList(self: Self, allocator: std.mem.Allocator) Error![]TagInfo {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .tag_list);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readTagList(&r, allocator);
        }

        pub fn tagDelete(self: Self, name: []const u8) Error!bool {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .tag_delete);
            try writeBytes(&req, self.allocator, name);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            const flag = try r.takeByte();
            return flag != 0;
        }

        pub fn partialCreate(self: Self, hash: Hash, size: u64, outboard: []const u8) Error!void {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_create);
            try writeHash(&req, self.allocator, hash);
            try writeU64(&req, self.allocator, size);
            try writeBytes(&req, self.allocator, outboard);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
        }

        pub fn partialExport(self: Self, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_export);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readOwnedBytes(&r, allocator);
        }

        pub fn partialImport(self: Self, state: []const u8) Error!Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_import);
            try writeBytes(&req, self.allocator, state);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readHash(&r);
        }

        pub fn partialComplete(self: Self, hash: Hash) Error!Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_complete);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readHash(&r);
        }

        fn roundTrip(self: Self, req_body: []const u8) Error![]u8 {
            const bi = self.conn.openBi() catch return error.Io;
            writeFrame(bi.send.writer(), req_body) catch return error.WriteFailed;
            bi.send.finish() catch return error.WriteFailed;
            return readFrame(self.allocator, bi.recv.reader()) catch |err| switch (err) {
                error.MessageTooLarge => return error.MessageTooLarge,
                error.OutOfMemory => return error.OutOfMemory,
                error.EndOfStream => return error.EndOfStream,
                else => return error.ReadFailed,
            };
        }
    };
}

/// Serve one control request on the next accepted bi-stream.
/// Application-level failures (NotFound, UnknownOp, …) become typed status
/// responses and do NOT fail the serve call — only transport write failures do.
/// `store` is anytype: MemStore and FsStore both satisfy the surface.
pub fn serveOne(allocator: std.mem.Allocator, conn: anytype, store: anytype) Error!void {
    const bi = conn.acceptBi() catch return error.Io;
    const req = readFrame(allocator, bi.recv.reader()) catch |err| {
        const code: StatusCode = switch (err) {
            error.MessageTooLarge => .message_too_large,
            else => .protocol,
        };
        try writeErrorResponse(bi.send.writer(), code);
        bi.send.finish() catch return error.WriteFailed;
        return;
    };
    defer allocator.free(req);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(allocator);
    handleRequest(allocator, store, req, &resp) catch |err| {
        try writeErrorResponse(bi.send.writer(), statusFromError(err));
        bi.send.finish() catch return error.WriteFailed;
        return;
    };
    writeFrame(bi.send.writer(), resp.items) catch return error.WriteFailed;
    bi.send.finish() catch return error.WriteFailed;
}

/// Serve exactly `n` control requests (test/driver helper).
pub fn serveN(allocator: std.mem.Allocator, conn: anytype, store: anytype, n: usize) Error!void {
    var i: usize = 0;
    while (i < n) : (i += 1) {
        try serveOne(allocator, conn, store);
    }
}

fn handleRequest(
    allocator: std.mem.Allocator,
    store: anytype,
    req: []const u8,
    resp: *std.ArrayList(u8),
) Error!void {
    var r: std.Io.Reader = .fixed(req);
    const version = try r.takeByte();
    if (version != PROTOCOL_VERSION) return error.UnexpectedVersion;
    const op_byte = try r.takeByte();
    const op: Op = @enumFromInt(op_byte);

    try appendByte(resp, allocator, PROTOCOL_VERSION);
    try appendByte(resp, allocator, @intFromEnum(StatusCode.ok));

    switch (op) {
        .add => {
            const data = try readBytesRef(&r);
            const hash = store.addBytes(data) catch |err| return mapStoreErr(err);
            try writeHash(resp, allocator, hash);
        },
        .get => {
            const hash = try readHash(&r);
            const data = store.getBytes(allocator, hash) catch |err| return mapStoreErr(err);
            defer allocator.free(data);
            try writeBytes(resp, allocator, data);
        },
        .list => {
            const hashes = store.listHashes(allocator) catch |err| return mapStoreErr(err);
            defer allocator.free(hashes);
            try writeU32(resp, allocator, @intCast(hashes.len));
            for (hashes) |h| try writeHash(resp, allocator, h);
        },
        .status => {
            const hash = try readHash(&r);
            const st = store.status(hash) catch |err| return mapStoreErr(err);
            try writeBlobStatus(resp, allocator, st);
        },
        .remove => {
            const hash = try readHash(&r);
            const removed = store.remove(hash) catch |err| return mapStoreErr(err);
            try appendByte(resp, allocator, if (removed) 1 else 0);
        },
        .tag_set => {
            const name = try readBytesRef(&r);
            const hash = try readHash(&r);
            const format = try readFormat(&r);
            store.tags().set(name, .{ .hash = hash, .format = format }) catch |err| return mapStoreErr(err);
        },
        .tag_list => {
            const tags = store.tags().list(allocator) catch |err| return mapStoreErr(err);
            defer {
                for (tags) |t| t.deinit(allocator);
                allocator.free(tags);
            }
            try writeU32(resp, allocator, @intCast(tags.len));
            for (tags) |t| {
                try writeBytes(resp, allocator, t.name);
                try writeHash(resp, allocator, t.hash);
                try appendByte(resp, allocator, formatToByte(t.format));
            }
        },
        .tag_delete => {
            const name = try readBytesRef(&r);
            const deleted = store.tags().delete(name);
            try appendByte(resp, allocator, if (deleted) 1 else 0);
        },
        .partial_create => {
            const hash = try readHash(&r);
            const size = try readU64(&r);
            const outboard = try readBytesRef(&r);
            _ = store.partialCreate(hash, size, outboard) catch |err| return mapStoreErr(err);
        },
        .partial_export => {
            const hash = try readHash(&r);
            const state = store.partialExport(allocator, hash) catch |err| return mapStoreErr(err);
            defer allocator.free(state);
            try writeBytes(resp, allocator, state);
        },
        .partial_import => {
            const state = try readBytesRef(&r);
            const entry = store.partialImport(state) catch |err| return mapStoreErr(err);
            try writeHash(resp, allocator, entry.hash);
        },
        .partial_complete => {
            const hash = try readHash(&r);
            const complete = store.partialComplete(hash) catch |err| return mapStoreErr(err);
            try writeHash(resp, allocator, complete);
        },
        _ => return error.UnknownOp,
    }
    if (r.bufferedLen() != 0) return error.TrailingFrameData;
}

fn mapStoreErr(err: types.Error) Error {
    return switch (err) {
        error.NotFound => error.NotFound,
        error.OutOfMemory => error.OutOfMemory,
        error.Io => error.Io,
        error.Closed => error.Closed,
        error.HashMismatch => error.HashMismatch,
        error.Incomplete => error.Incomplete,
        error.InvalidState => error.InvalidState,
        error.BlobTooLarge => error.BlobTooLarge,
        error.CorruptStore => error.CorruptStore,
        error.RenameMissing => error.RenameMissing,
    };
}

fn statusFromError(err: Error) StatusCode {
    return switch (err) {
        error.NotFound => .not_found,
        error.OutOfMemory => .out_of_memory,
        error.Io => .io,
        error.Closed => .closed,
        error.InvalidState, error.TrailingFrameData, error.UnexpectedVersion, error.Protocol => .protocol,
        error.MessageTooLarge, error.BlobTooLarge => .message_too_large,
        error.UnknownOp => .unknown_op,
        error.HashMismatch => .hash_mismatch,
        error.Incomplete => .incomplete,
        else => .protocol,
    };
}

fn writeErrorResponse(w: *std.Io.Writer, code: StatusCode) Error!void {
    var body: [2]u8 = .{ PROTOCOL_VERSION, @intFromEnum(code) };
    try writeFrame(w, &body);
}

fn writeHeader(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, op: Op) Error!void {
    try appendByte(buf, allocator, PROTOCOL_VERSION);
    try appendByte(buf, allocator, @intFromEnum(op));
}

fn expectOk(r: *std.Io.Reader) Error!void {
    const version = try r.takeByte();
    if (version != PROTOCOL_VERSION) return error.UnexpectedVersion;
    const code: StatusCode = @enumFromInt(try r.takeByte());
    if (code == .ok) return;
    return switch (code) {
        .not_found => error.NotFound,
        .out_of_memory => error.OutOfMemory,
        .io => error.Io,
        .closed => error.Closed,
        .invalid => error.InvalidState,
        .message_too_large => error.MessageTooLarge,
        .unknown_op => error.UnknownOp,
        .protocol => error.Protocol,
        .hash_mismatch => error.HashMismatch,
        .incomplete => error.Incomplete,
        else => error.Protocol,
    };
}

fn writeFrame(w: *std.Io.Writer, body: []const u8) Error!void {
    if (body.len > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(body.len), .little);
    w.writeAll(&len_buf) catch return error.WriteFailed;
    w.writeAll(body) catch return error.WriteFailed;
    w.flush() catch return error.WriteFailed;
}

fn readFrame(allocator: std.mem.Allocator, r: *std.Io.Reader) Error![]u8 {
    var len_buf: [4]u8 = undefined;
    const n = r.readSliceShort(&len_buf) catch return error.ReadFailed;
    if (n != 4) return error.EndOfStream;
    const len_u32 = std.mem.readInt(u32, &len_buf, .little);
    if (len_u32 > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    const len: usize = @intCast(len_u32);
    const buf = allocator.alloc(u8, len) catch return error.OutOfMemory;
    errdefer allocator.free(buf);
    var filled: usize = 0;
    while (filled < len) {
        const got = r.readSliceShort(buf[filled..]) catch return error.ReadFailed;
        if (got == 0) return error.EndOfStream;
        filled += got;
    }
    return buf;
}

fn appendByte(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, b: u8) Error!void {
    buf.append(allocator, b) catch return error.OutOfMemory;
}

fn writeU32(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, v: u32) Error!void {
    var tmp: [4]u8 = undefined;
    std.mem.writeInt(u32, &tmp, v, .little);
    buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
}

fn readU32(r: *std.Io.Reader) Error!u32 {
    var tmp: [4]u8 = undefined;
    const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
    if (n != 4) return error.EndOfStream;
    return std.mem.readInt(u32, &tmp, .little);
}

fn writeU64(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, v: u64) Error!void {
    var tmp: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp, v, .little);
    buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
}

fn readU64(r: *std.Io.Reader) Error!u64 {
    var tmp: [8]u8 = undefined;
    const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
    if (n != 8) return error.EndOfStream;
    return std.mem.readInt(u64, &tmp, .little);
}

fn writeBytes(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, data: []const u8) Error!void {
    if (data.len > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    try writeU32(buf, allocator, @intCast(data.len));
    buf.appendSlice(allocator, data) catch return error.OutOfMemory;
}

fn readBytesRef(r: *std.Io.Reader) Error![]const u8 {
    const len = try readU32(r);
    if (len > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    const available = r.bufferedLen();
    if (available < len) return error.EndOfStream;
    return r.take(len) catch return error.EndOfStream;
}

fn readOwnedBytes(r: *std.Io.Reader, allocator: std.mem.Allocator) Error![]u8 {
    const ref = try readBytesRef(r);
    return allocator.dupe(u8, ref) catch return error.OutOfMemory;
}

fn writeHash(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, hash: Hash) Error!void {
    buf.appendSlice(allocator, &hash.bytes) catch return error.OutOfMemory;
}

fn readHash(r: *std.Io.Reader) Error!Hash {
    var bytes: [32]u8 = undefined;
    const n = r.readSliceShort(&bytes) catch return error.ReadFailed;
    if (n != 32) return error.EndOfStream;
    return Hash.fromBytes(bytes);
}

fn formatToByte(fmt: BlobFormat) u8 {
    return switch (fmt) {
        .raw => 0,
        .hash_seq => 1,
    };
}

fn readFormat(r: *std.Io.Reader) Error!BlobFormat {
    const b = try r.takeByte();
    return switch (b) {
        0 => .raw,
        1 => .hash_seq,
        else => error.InvalidState,
    };
}

fn writeBlobStatus(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, st: BlobStatus) Error!void {
    switch (st) {
        .not_found => try appendByte(buf, allocator, 0),
        .partial => |maybe| {
            try appendByte(buf, allocator, 1);
            if (maybe) |n| {
                try appendByte(buf, allocator, 1);
                var tmp: [8]u8 = undefined;
                std.mem.writeInt(u64, &tmp, n, .little);
                buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
            } else {
                try appendByte(buf, allocator, 0);
            }
        },
        .complete => |n| {
            try appendByte(buf, allocator, 2);
            var tmp: [8]u8 = undefined;
            std.mem.writeInt(u64, &tmp, n, .little);
            buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
        },
    }
}

fn readBlobStatus(r: *std.Io.Reader) Error!BlobStatus {
    const tag = try r.takeByte();
    return switch (tag) {
        0 => .not_found,
        1 => {
            const has = try r.takeByte();
            if (has == 0) return .{ .partial = null };
            var tmp: [8]u8 = undefined;
            const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
            if (n != 8) return error.EndOfStream;
            return .{ .partial = std.mem.readInt(u64, &tmp, .little) };
        },
        2 => {
            var tmp: [8]u8 = undefined;
            const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
            if (n != 8) return error.EndOfStream;
            return .{ .complete = std.mem.readInt(u64, &tmp, .little) };
        },
        else => error.InvalidState,
    };
}

fn readTagList(r: *std.Io.Reader, allocator: std.mem.Allocator) Error![]TagInfo {
    const n = try readU32(r);
    if (n > MAX_CONTROL_MESSAGE_SIZE / 8) return error.MessageTooLarge;
    var out: std.ArrayList(TagInfo) = .empty;
    errdefer {
        for (out.items) |t| t.deinit(allocator);
        out.deinit(allocator);
    }
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const name_ref = try readBytesRef(r);
        const name = allocator.dupe(u8, name_ref) catch return error.OutOfMemory;
        errdefer allocator.free(name);
        const hash = try readHash(r);
        const format = try readFormat(r);
        out.append(allocator, .{ .name = name, .hash = hash, .format = format }) catch {
            allocator.free(name);
            return error.OutOfMemory;
        };
    }
    if (r.bufferedLen() != 0) return error.TrailingFrameData;
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn expectHashSetsEqual(a: []const Hash, b: []const Hash) !void {
    for (a) |ha| {
        var found = false;
        for (b) |hb| {
            if (ha.eql(hb)) {
                found = true;
                break;
            }
        }
        if (!found) return error.TestUnexpectedResult;
    }
}

fn expectStatusEqual(a: BlobStatus, b: BlobStatus) !void {
    switch (a) {
        .not_found => if (b != .not_found) return error.TestUnexpectedResult,
        .partial => |ap| switch (b) {
            .partial => |bp| try std.testing.expectEqual(ap, bp),
            else => return error.TestUnexpectedResult,
        },
        .complete => |ac| switch (b) {
            .complete => |bc| try std.testing.expectEqual(ac, bc),
            else => return error.TestUnexpectedResult,
        },
    }
}

// ---------------------------------------------------------------------------
// Framing + per-op handleRequest gates (no transport)
// ---------------------------------------------------------------------------

test "remote-store: control frame rejects oversized length before alloc" {
    const alloc = std.testing.allocator;
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @as(u32, @intCast(MAX_CONTROL_MESSAGE_SIZE + 1)), .little);
    var r: std.Io.Reader = .fixed(&len_buf);
    try std.testing.expectError(error.MessageTooLarge, readFrame(alloc, &r));
}

test "remote-store: handleRequest add" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();

    const payload = "remote-add-bytes";
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .add);
    try writeBytes(&req, alloc, payload);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);

    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    const hash = try readHash(&r);
    try std.testing.expect(hash.eql(Hash.of(payload)));
    const got = try store.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(payload, got);
}

test "remote-store: handleRequest get" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const payload = "get-me";
    const hash = try store.addBytes(payload);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .get);
    try writeHash(&req, alloc, hash);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    const got = try readOwnedBytes(&r, alloc);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(payload, got);
}

test "remote-store: handleRequest list" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const ha = try store.addBytes("list-a");
    const hb = try store.addBytes("list-b");

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .list);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    const n = try readU32(&r);
    try std.testing.expectEqual(@as(u32, 2), n);
    var hashes: [2]Hash = undefined;
    hashes[0] = try readHash(&r);
    hashes[1] = try readHash(&r);
    try expectHashSetsEqual(&hashes, &.{ ha, hb });
}

test "remote-store: handleRequest status" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const payload = "status-me";
    const hash = try store.addBytes(payload);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .status);
    try writeHash(&req, alloc, hash);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    try expectStatusEqual(try readBlobStatus(&r), .{ .complete = payload.len });
}

test "remote-store: handleRequest remove" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const hash = try store.addBytes("remove-me");

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .remove);
    try writeHash(&req, alloc, hash);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    try std.testing.expectEqual(@as(u8, 1), try r.takeByte());
    try std.testing.expectError(error.NotFound, store.getBytes(alloc, hash));
}

test "remote-store: handleRequest tag set/list/delete" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const hash = try store.addBytes("tagged");

    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .tag_set);
        try writeBytes(&req, alloc, "alpha");
        try writeHash(&req, alloc, hash);
        try appendByte(&req, alloc, formatToByte(.raw));
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
    }
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .tag_list);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        const tags = try readTagList(&r, alloc);
        defer {
            for (tags) |t| t.deinit(alloc);
            alloc.free(tags);
        }
        try std.testing.expectEqual(@as(usize, 1), tags.len);
        try std.testing.expectEqualStrings("alpha", tags[0].name);
        try std.testing.expect(tags[0].hash.eql(hash));
    }
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .tag_delete);
        try writeBytes(&req, alloc, "alpha");
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        try std.testing.expectEqual(@as(u8, 1), try r.takeByte());
        try std.testing.expect(store.tags().get("alpha") == null);
    }
}

test "remote-store: handleRequest unknown op" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    const req = [_]u8{ PROTOCOL_VERSION, 0xFF };
    try std.testing.expectError(error.UnknownOp, handleRequest(alloc, &store, &req, &resp));
}

test "remote-store: handleRequest truncated request is EndOfStream" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    const req = [_]u8{PROTOCOL_VERSION};
    try std.testing.expectError(error.EndOfStream, handleRequest(alloc, &store, &req, &resp));
}

test "remote-store: handleRequest partial create/export/import + status" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();

    const data = "partial-rpc-bytes";
    const outboarded = try bao.createOutboard(alloc, data);
    defer if (outboarded.outboard.len != 0) alloc.free(outboarded.outboard);

    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .partial_create);
        try writeHash(&req, alloc, outboarded.root);
        try writeU64(&req, alloc, data.len);
        try writeBytes(&req, alloc, outboarded.outboard);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
    }
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .status);
        try writeHash(&req, alloc, outboarded.root);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        const st = try readBlobStatus(&r);
        try expectStatusEqual(st, try store.status(outboarded.root));
        switch (st) {
            .partial => {},
            else => return error.TestUnexpectedResult,
        }
    }

    const exported = blk: {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .partial_export);
        try writeHash(&req, alloc, outboarded.root);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        break :blk try readOwnedBytes(&r, alloc);
    };
    defer alloc.free(exported);

    var other = MemStore.init(alloc);
    defer other.deinit();
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .partial_import);
        try writeBytes(&req, alloc, exported);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &other, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        const imported = try readHash(&r);
        try std.testing.expect(imported.eql(outboarded.root));
    }
    try expectStatusEqual(try other.status(outboarded.root), try store.status(outboarded.root));
}

// ---------------------------------------------------------------------------
// Real local two-endpoint gates (hard floor)
// ---------------------------------------------------------------------------

const rpc_alpn: [:0]const u8 = "iroh-blobs-store-rpc/1";

const Pair = struct {
    client_ep: *endpoint_mod.Endpoint,
    server_ep: *endpoint_mod.Endpoint,
    client_conn: endpoint_mod.Connection,
    server_conn: endpoint_mod.Connection,

    fn close(self: Pair) void {
        self.client_conn.close();
        self.server_conn.close();
        self.client_ep.deinit();
        self.server_ep.deinit();
    }
};

fn acceptConn(ep: *endpoint_mod.Endpoint) !endpoint_mod.Connection {
    return ep.accept();
}

fn serveNMem(allocator: std.mem.Allocator, conn: endpoint_mod.Connection, store: *MemStore, n: usize) Error!void {
    try serveN(allocator, conn, store, n);
}

fn connectLocal(alloc: std.mem.Allocator, client_ep: *endpoint_mod.Endpoint, server_ep: *endpoint_mod.Endpoint) !endpoint_mod.Connection {
    var remote_addr = try addr_mod.EndpointAddr.fromParts(
        alloc,
        server_ep.id(),
        &.{.{ .ip = server_ep.localAddress() }},
    );
    defer remote_addr.deinit(alloc);
    return client_ep.connect(remote_addr, rpc_alpn);
}

fn openPair(alloc: std.mem.Allocator, io: std.Io, client_seed: u8, server_seed: u8) !Pair {
    const client_key = key.SecretKey.fromBytes([_]u8{client_seed} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{server_seed} ** 32);
    const client_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = client_key,
        .alpns = &.{rpc_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    errdefer client_ep.deinit();
    const server_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = server_key,
        .alpns = &.{rpc_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    errdefer server_ep.deinit();

    var accept_future = io.async(acceptConn, .{server_ep});
    errdefer _ = accept_future.cancel(io) catch {};
    const client_conn = try connectLocal(alloc, client_ep, server_ep);
    errdefer client_conn.close();
    const server_conn = try accept_future.await(io);
    return .{
        .client_ep = client_ep,
        .server_ep = server_ep,
        .client_conn = client_conn,
        .server_conn = server_conn,
    };
}

test "remote-store: real endpoints add/get/list/status/remove + tags equal in-process facade" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var local = MemStore.init(alloc);
    defer local.deinit();
    const local_blobs = local.blobs();

    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const pair = try openPair(alloc, io, 0xB1, 0xB2);
    defer pair.close();

    const op_count: usize = 12;
    var serve_future = io.async(serveNMem, .{ alloc, pair.server_conn, &remote_backend, op_count });
    errdefer _ = serve_future.cancel(io) catch {};

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };

    const data_a = "rpc-diff-a";
    const data_b = "rpc-diff-b-longer";

    const local_ha = try local_blobs.addBytes(data_a);
    const remote_ha = try remote.addBytes(data_a);
    try std.testing.expect(local_ha.eql(remote_ha));
    const local_hb = try local_blobs.addBytes(data_b);
    const remote_hb = try remote.addBytes(data_b);
    try std.testing.expect(local_hb.eql(remote_hb));

    const local_ga = try local_blobs.getBytes(alloc, local_ha);
    defer alloc.free(local_ga);
    const remote_ga = try remote.getBytes(alloc, remote_ha);
    defer alloc.free(remote_ga);
    try std.testing.expectEqualStrings(local_ga, remote_ga);

    const local_list = try local_blobs.listHashes(alloc);
    defer alloc.free(local_list);
    const remote_list = try remote.listHashes(alloc);
    defer alloc.free(remote_list);
    try std.testing.expectEqual(local_list.len, remote_list.len);
    try expectHashSetsEqual(local_list, remote_list);

    const local_st = try local_blobs.status(local_ha);
    const remote_st = try remote.status(remote_ha);
    try expectStatusEqual(local_st, remote_st);
    const absent = Hash.of("never-present");
    const local_miss = try local_blobs.status(absent);
    const remote_miss = try remote.status(absent);
    try expectStatusEqual(local_miss, remote_miss);

    try local.tags().set("alpha", HashAndFormat.raw(local_ha));
    try remote.tagSet("alpha", HashAndFormat.raw(remote_ha));
    try local.tags().set("beta", HashAndFormat.raw(local_hb));
    try remote.tagSet("beta", HashAndFormat.raw(remote_hb));

    const local_tags = try local.tags().list(alloc);
    defer {
        for (local_tags) |t| t.deinit(alloc);
        alloc.free(local_tags);
    }
    const remote_tags = try remote.tagList(alloc);
    defer {
        for (remote_tags) |t| t.deinit(alloc);
        alloc.free(remote_tags);
    }
    try std.testing.expectEqual(local_tags.len, remote_tags.len);
    try std.testing.expectEqualStrings(local_tags[0].name, remote_tags[0].name);
    try std.testing.expect(local_tags[0].hash.eql(remote_tags[0].hash));

    const local_del = local.tags().delete("beta");
    const remote_del = try remote.tagDelete("beta");
    try std.testing.expect(local_del);
    try std.testing.expect(remote_del);

    const local_rm = try local_blobs.remove(local_hb);
    const remote_rm = try remote.remove(remote_hb);
    try std.testing.expect(local_rm);
    try std.testing.expect(remote_rm);
    try std.testing.expectError(error.NotFound, local_blobs.getBytes(alloc, local_hb));
    try std.testing.expectError(error.NotFound, remote.getBytes(alloc, remote_hb));

    try serve_future.await(io);
}

test "remote-store: real endpoints get NotFound surfaces typed error" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const pair = try openPair(alloc, io, 0xC1, 0xC2);
    defer pair.close();

    var serve_future = io.async(serveNMem, .{ alloc, pair.server_conn, &remote_backend, 1 });
    errdefer _ = serve_future.cancel(io) catch {};

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    try std.testing.expectError(error.NotFound, remote.getBytes(alloc, Hash.of("missing")));
    try serve_future.await(io);
}

test "remote-store: real endpoints oversized control frame is rejected" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const pair = try openPair(alloc, io, 0xD1, 0xD2);
    defer pair.close();

    var serve_future = io.async(serveNMem, .{ alloc, pair.server_conn, &remote_backend, 1 });
    errdefer _ = serve_future.cancel(io) catch {};

    const bi = pair.client_conn.openBi() catch return error.TestUnexpectedResult;
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @as(u32, @intCast(MAX_CONTROL_MESSAGE_SIZE + 1)), .little);
    bi.send.writer().writeAll(&len_buf) catch return error.TestUnexpectedResult;
    bi.send.writer().flush() catch return error.TestUnexpectedResult;
    bi.send.finish() catch return error.TestUnexpectedResult;

    const resp = try readFrame(alloc, bi.recv.reader());
    defer alloc.free(resp);
    var r: std.Io.Reader = .fixed(resp);
    try std.testing.expectEqual(PROTOCOL_VERSION, try r.takeByte());
    try std.testing.expectEqual(@intFromEnum(StatusCode.message_too_large), try r.takeByte());

    try serve_future.await(io);
}

test "remote-store: real endpoints partial create status equals in-process facade" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var local = MemStore.init(alloc);
    defer local.deinit();
    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const data = "partial-over-rpc";
    const outboarded = try bao.createOutboard(alloc, data);
    defer if (outboarded.outboard.len != 0) alloc.free(outboarded.outboard);

    const pair = try openPair(alloc, io, 0xE1, 0xE2);
    defer pair.close();

    var serve_future = io.async(serveNMem, .{ alloc, pair.server_conn, &remote_backend, 2 });
    errdefer _ = serve_future.cancel(io) catch {};

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    _ = try local.partialCreate(outboarded.root, data.len, outboarded.outboard);
    try remote.partialCreate(outboarded.root, data.len, outboarded.outboard);
    try expectStatusEqual(try local.status(outboarded.root), try remote.status(outboarded.root));

    try serve_future.await(io);
}
