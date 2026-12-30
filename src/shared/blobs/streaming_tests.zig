//! Blobs streaming end-to-end gates (kickoff blobs-streaming-decode-to-sink).
//!
//! Test names are prefixed `blobs-streaming:` so the focused step
//! `zig build test-blobs-streaming` runs exactly this file's gates; the
//! shared-module `test` collection also includes them.

const std = @import("std");
const Hash = @import("../hash.zig").Hash;
const bao = @import("bao.zig");
const fixtures = @import("fixtures.zig");
const get = @import("get.zig");

/// Allocator wrapper tracking live and peak bytes handed out by a child
/// allocator, so bounded-memory claims are measured rather than asserted.
const PeakAllocator = struct {
    child: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,
    total_allocated: usize = 0,

    pub fn init(child: std.mem.Allocator) PeakAllocator {
        return .{ .child = child };
    }

    pub fn allocator(self: *PeakAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = allocFn,
            .resize = resizeFn,
            .remap = remapFn,
            .free = freeFn,
        } };
    }

    fn noteAdd(self: *PeakAllocator, n: usize) void {
        self.live += n;
        self.total_allocated += n;
        if (self.live > self.peak) self.peak = self.live;
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.noteAdd(len);
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) {
            self.noteAdd(new_len - memory.len);
        } else {
            self.live -= memory.len - new_len;
        }
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) {
            self.noteAdd(new_len - memory.len);
        } else {
            self.live -= memory.len - new_len;
        }
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
        self.live -= memory.len;
    }
};

/// Chunk sink that checks every delivered chunk against the deterministic
/// fixture pattern (`byte i == i % 256`) and counts bytes.
const PatternChunkSink = struct {
    expected_len: u64,
    next_offset: u64 = 0,
    chunk_count: u64 = 0,
    first_error: ?anyerror = null,
    strict_chunks: bool = true,

    fn sink(self: *PatternChunkSink) bao.ChunkSink {
        return .{ .ptr = self, .vtable = &.{ .chunk = chunkFn } };
    }

    fn chunkFn(ctx: *anyopaque, index: u64, bytes: []const u8) bao.Error!void {
        const self: *PatternChunkSink = @ptrCast(@alignCast(ctx));
        if (self.strict_chunks) {
            const expected_index = self.next_offset / bao.CHUNK_LEN;
            if (index != expected_index) {
                self.first_error = error.UnexpectedChunkIndex;
                return error.InvalidState;
            }
            const expected_len: usize = @intCast(@min(@as(u64, bao.CHUNK_LEN), self.expected_len - self.next_offset));
            if (bytes.len != expected_len) {
                self.first_error = error.UnexpectedChunkLength;
                return error.InvalidState;
            }
        }
        for (bytes, 0..) |b, i| {
            const offset: u64 = self.next_offset + @as(u64, @intCast(i));
            if (b != @as(u8, @intCast(offset % 256))) {
                self.first_error = error.ContentMismatch;
                return error.HashMismatch;
            }
        }
        self.next_offset += bytes.len;
        self.chunk_count += 1;
    }
};

/// Chunk sink that concatenates delivered chunks (small vectors only).
const CollectChunkSink = struct {
    allocator: std.mem.Allocator,
    bytes: std.ArrayList(u8) = .empty,

    fn sink(self: *CollectChunkSink) bao.ChunkSink {
        return .{ .ptr = self, .vtable = &.{ .chunk = chunkFn } };
    }

    fn chunkFn(ctx: *anyopaque, _: u64, bytes: []const u8) bao.Error!void {
        const self: *CollectChunkSink = @ptrCast(@alignCast(ctx));
        self.bytes.appendSlice(self.allocator, bytes) catch return error.OutOfMemory;
    }

    fn deinit(self: *CollectChunkSink) void {
        self.bytes.deinit(self.allocator);
    }
};

/// Chunk sink counting emissions only.
const CountChunkSink = struct {
    chunks: u64 = 0,
    bytes: u64 = 0,

    fn sink(self: *CountChunkSink) bao.ChunkSink {
        return .{ .ptr = self, .vtable = &.{ .chunk = chunkFn } };
    }

    fn chunkFn(ctx: *anyopaque, _: u64, bytes: []const u8) bao.Error!void {
        const self: *CountChunkSink = @ptrCast(@alignCast(ctx));
        self.chunks += 1;
        self.bytes += bytes.len;
    }
};

fn siblingsForSize(size: u64) []const u64 {
    _ = size;
    return &.{ 0, 1, 65 };
}

test "blobs-streaming: base control collecting decode rejects >64 MiB with BlobTooLarge" {
    const alloc = std.testing.allocator;
    const root = Hash.of("huge-declared-blob");
    var empty_reader: std.Io.Reader = .fixed(&.{});
    try std.testing.expectError(
        error.BlobTooLarge,
        bao.decodeVerifiedRanges(alloc, root, bao.MAX_DECODED_BLOB_BYTES + 1, &empty_reader, bao.ChunkRanges.all()),
    );
}

test "blobs-streaming: sink decode accepts >64 MiB with bounded memory and collecting wrapper stays capped" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 64 * 1024 * 1024 + 12_345; // 64 MiB + 12345 (above the old ceiling)

    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    // Write the BAO wire to a temp file so the test itself holds no whole wire.
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const wire_path = try std.fmt.allocPrint(alloc, "zig-cache/tmp/blobs-streaming-large-{d}.wire", .{nonce});
    defer alloc.free(wire_path);
    defer std.Io.Dir.cwd().deleteFile(io, wire_path) catch {};

    {
        const file = try std.Io.Dir.cwd().createFile(io, wire_path, .{});
        defer file.close(io);
        var writer_buf: [4096]u8 = undefined;
        var file_writer = file.writer(io, &writer_buf);
        try bao.encodeAllToWriter(alloc, &file_writer.interface, data, created.outboard);
        try file_writer.interface.flush();
    }
    // Sink API: bounded memory measured through a peak-counting allocator.
    {
        var peak = PeakAllocator.init(alloc);
        const peak_alloc = peak.allocator();
        const file = try std.Io.Dir.cwd().openFile(io, wire_path, .{});
        defer file.close(io);
        var reader_buf: [64 * 1024]u8 = undefined;
        var file_reader = file.reader(io, &reader_buf);
        var checker: PatternChunkSink = .{ .expected_len = size };
        try bao.decodeVerifiedToChunkSink(
            peak_alloc,
            created.root,
            size,
            &file_reader.interface,
            bao.ChunkRanges.all(),
            checker.sink(),
        );
        try std.testing.expectEqual(@as(u64, size), checker.next_offset);
        try std.testing.expect(checker.first_error == null);
        try std.testing.expect(peak.peak < 64 * 1024);
        try std.testing.expect(peak.live == 0);
    }

    // Writer API: same large blob decoded through the std.Io.Writer sink.
    {
        var peak = PeakAllocator.init(alloc);
        const peak_alloc = peak.allocator();
        const file = try std.Io.Dir.cwd().openFile(io, wire_path, .{});
        defer file.close(io);
        var reader_buf: [64 * 1024]u8 = undefined;
        var file_reader = file.reader(io, &reader_buf);
        var discard_buf: [4096]u8 = undefined;
        var discard: std.Io.Writer.Discarding = .init(&discard_buf);
        try bao.decodeVerifiedToWriter(
            peak_alloc,
            created.root,
            size,
            &file_reader.interface,
            bao.ChunkRanges.all(),
            &discard.writer,
        );
        try std.testing.expectEqual(@as(u64, size), discard.fullCount());
        try std.testing.expect(peak.peak < 64 * 1024);
        try std.testing.expect(peak.live == 0);
    }

    // The collecting compatibility wrapper keeps the explicit 64 MiB policy
    // (before any read or allocation proportional to declared size).
    {
        var empty_reader: std.Io.Reader = .fixed(&.{});
        try std.testing.expectError(
            error.BlobTooLarge,
            bao.decodeVerifiedRanges(alloc, created.root, size, &empty_reader, bao.ChunkRanges.all()),
        );
    }
}

test "blobs-streaming: collecting wrappers and sink produce identical bytes on golden and range vectors" {
    const alloc = std.testing.allocator;
    const sizes = [_]usize{ 0, 1, 1024, 1025, 16384, 16385, 65_537 };
    const range_sets = [_][]const u64{
        &.{0}, // all
        &.{}, // empty
        &.{ 1, 3 },
        &.{ 1, 3, 5, 6 },
        &.{ 0, 1 },
        &.{ 0, 1, 64, 65 },
        &.{std.math.maxInt(u64)}, // verified-size tail sentinel
        &.{ 0, 1, std.math.maxInt(u64) }, // earlier selection + tail sentinel
    };
    for (sizes) |size| {
        const data = if (size == 0) "" else try fixtures.makeTestData(alloc, size);
        defer if (size > 0) alloc.free(data);
        const created = try bao.createOutboard(alloc, data);
        defer if (created.outboard.len > 0) alloc.free(created.outboard);

        for (range_sets) |boundaries| {
            const ranges = bao.ChunkRanges{ .boundaries = boundaries };
            const wire = try bao.encodeRanges(alloc, data, ranges);
            defer alloc.free(wire);

            var r1: std.Io.Reader = .fixed(wire);
            const collected = try bao.decodeVerifiedRanges(alloc, created.root, size, &r1, ranges);
            defer alloc.free(collected);

            var sink_collect: CollectChunkSink = .{ .allocator = alloc };
            defer sink_collect.deinit();
            var r2: std.Io.Reader = .fixed(wire);
            try bao.decodeVerifiedToChunkSink(alloc, created.root, size, &r2, ranges, sink_collect.sink());
            try std.testing.expectEqualSlices(u8, collected, sink_collect.bytes.items);

            var writer_collect: std.Io.Writer.Allocating = .init(alloc);
            defer writer_collect.deinit();
            var r3: std.Io.Reader = .fixed(wire);
            try bao.decodeVerifiedToWriter(alloc, created.root, size, &r3, ranges, &writer_collect.writer);
            try std.testing.expectEqualSlices(u8, collected, writer_collect.written());
        }
    }
}

test "blobs-streaming: truncated and corrupt vectors reject identically in collecting and sink decoders" {
    const alloc = std.testing.allocator;
    const data = try fixtures.makeTestData(alloc, 65_537);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);
    const ranges = bao.ChunkRanges{ .boundaries = &.{ 1, 3, 5, 6 } };
    const wire = try bao.encodeRanges(alloc, data, ranges);
    defer alloc.free(wire);

    const mutation_kinds = [_]enum { parent_byte, leaf_byte, truncate_mid, truncate_short, trailing_extra }{
        .parent_byte,
        .leaf_byte,
        .truncate_mid,
        .truncate_short,
        .trailing_extra,
    };
    for (mutation_kinds) |kind| {
        const mutated = try alloc.dupe(u8, wire);
        defer alloc.free(mutated);
        var used: []const u8 = mutated;
        switch (kind) {
            .parent_byte => mutated[0] ^= 0x5A,
            .leaf_byte => mutated[wire.len - 1] ^= 0x01,
            .truncate_mid => used = mutated[0 .. mutated.len / 2],
            .truncate_short => used = mutated[0..@min(1, mutated.len)],
            // Trailing bytes are not read by the decoder: both must accept
            // the same prefix identically.
            .trailing_extra => {},
        }

        var r1: std.Io.Reader = .fixed(used);
        const collected_res = bao.decodeVerifiedRanges(alloc, created.root, data.len, &r1, ranges);
        var collected_error: ?anyerror = null;
        var collected_bytes: ?[]u8 = null;
        if (collected_res) |bytes| {
            collected_bytes = bytes;
        } else |err| {
            collected_error = err;
        }
        defer if (collected_bytes) |bytes| alloc.free(bytes);

        var sink_collect: CollectChunkSink = .{ .allocator = alloc };
        defer sink_collect.deinit();
        var r2: std.Io.Reader = .fixed(used);
        const sink_res = bao.decodeVerifiedToChunkSink(alloc, created.root, data.len, &r2, ranges, sink_collect.sink());
        var sink_error: ?anyerror = null;
        if (sink_res) |_| {} else |err| {
            sink_error = err;
        }

        try std.testing.expectEqual(collected_error == null, sink_error == null);
        if (collected_error) |expected| {
            try std.testing.expectEqual(expected, sink_error.?);
        } else {
            try std.testing.expectEqualSlices(u8, collected_bytes.?, sink_collect.bytes.items);
        }
    }
}

test "blobs-streaming: sink never emits unverified bytes and verifies the root before any emission" {
    const alloc = std.testing.allocator;
    const size: usize = 16_385;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    const wire = try bao.encodeAll(alloc, data, created.outboard);
    defer alloc.free(wire);

    // Corrupt a byte inside the buffered full block (the 16 KiB left block is
    // below the pair-emitting level and must be authenticated before emit).
    {
        const corrupt = try alloc.dupe(u8, wire);
        defer alloc.free(corrupt);
        corrupt[64 + 5000] ^= 0x01;
        var r: std.Io.Reader = .fixed(corrupt);
        var count: CountChunkSink = .{};
        try std.testing.expectError(
            error.LeafHashMismatch,
            bao.decodeVerifiedToChunkSink(alloc, created.root, size, &r, bao.ChunkRanges.all(), count.sink()),
        );
        try std.testing.expectEqual(@as(u64, 0), count.chunks);
        try std.testing.expectEqual(@as(u64, 0), count.bytes);
    }

    // Corrupt the root pair: ParentHashMismatch before any child is read/emitted.
    {
        const corrupt = try alloc.dupe(u8, wire);
        defer alloc.free(corrupt);
        corrupt[3] ^= 0x80;
        var r: std.Io.Reader = .fixed(corrupt);
        var count: CountChunkSink = .{};
        try std.testing.expectError(
            error.ParentHashMismatch,
            bao.decodeVerifiedToChunkSink(alloc, created.root, size, &r, bao.ChunkRanges.all(), count.sink()),
        );
        try std.testing.expectEqual(@as(u64, 0), count.chunks);
    }

    // A fully consistent wire for different content (attacker blob) must be
    // rejected against the requested root: catches dropped root verification.
    {
        const attacker = try fixtures.makeTestData(alloc, size);
        defer alloc.free(attacker);
        for (attacker) |*b| b.* ^= 0xFF;
        const attacker_out = try bao.createOutboard(alloc, attacker);
        defer alloc.free(attacker_out.outboard);
        const attacker_wire = try bao.encodeAll(alloc, attacker, attacker_out.outboard);
        defer alloc.free(attacker_wire);
        var r: std.Io.Reader = .fixed(attacker_wire);
        var count: CountChunkSink = .{};
        try std.testing.expectError(
            error.ParentHashMismatch,
            bao.decodeVerifiedToChunkSink(alloc, created.root, size, &r, bao.ChunkRanges.all(), count.sink()),
        );
        try std.testing.expectEqual(@as(u64, 0), count.chunks);
    }

    // Small (<=16 KiB, no pair) root: an attacker's self-consistent blob must
    // also be rejected against the requested root with zero emission.
    {
        const small_size: usize = 4096;
        const small = try fixtures.makeTestData(alloc, small_size);
        defer alloc.free(small);
        const small_out = try bao.createOutboard(alloc, small);
        defer if (small_out.outboard.len > 0) alloc.free(small_out.outboard);
        const small_wire = try bao.encodeAll(alloc, small, small_out.outboard);
        defer alloc.free(small_wire);

        const attacker = try fixtures.makeTestData(alloc, small_size);
        defer alloc.free(attacker);
        for (attacker) |*b| b.* ^= 0x55;
        const attacker_out = try bao.createOutboard(alloc, attacker);
        defer if (attacker_out.outboard.len > 0) alloc.free(attacker_out.outboard);
        const attacker_wire = try bao.encodeAll(alloc, attacker, attacker_out.outboard);
        defer alloc.free(attacker_wire);

        var r: std.Io.Reader = .fixed(attacker_wire);
        var count: CountChunkSink = .{};
        try std.testing.expectError(
            error.LeafHashMismatch,
            bao.decodeVerifiedToChunkSink(alloc, small_out.root, small_size, &r, bao.ChunkRanges.all(), count.sink()),
        );
        try std.testing.expectEqual(@as(u64, 0), count.chunks);
    }
}

test "blobs-streaming: encodeAll outboard wire decodes across block counts and non-power tail blocks" {
    const alloc = std.testing.allocator;
    for ([_]usize{ 16385, 32769, 65537, 131073, 1048577, 16777217, 33554433, 3 * 16384 + 12345, 5 * 16384 + 3 * 1024 + 17 }) |size| {
        const data = try fixtures.makeTestData(alloc, size);
        defer alloc.free(data);
        const created = try bao.createOutboard(alloc, data);
        defer alloc.free(created.outboard);
        var out: std.Io.Writer.Allocating = .init(alloc);
        defer out.deinit();
        try bao.encodeAllToWriter(alloc, &out.writer, data, created.outboard);
        var r: std.Io.Reader = .fixed(out.written());
        var count: CountChunkSink = .{};
        try bao.decodeVerifiedToChunkSink(alloc, created.root, size, &r, bao.ChunkRanges.all(), count.sink());
        try std.testing.expectEqual(@as(u64, size), count.bytes);
    }
}

const mock = @import("../transport/mock.zig");
const key = @import("../key.zig");
const range_spec = @import("range_spec.zig");
const protocol = @import("protocol.zig");
const observe_push = @import("observe_push.zig");
const store_mod = @import("store.zig");
const fs_store_mod = @import("fs_store.zig");

fn testNodeId(seed: u8) key.NodeId {
    return key.SecretKey.fromBytes(.{seed} ** 32).public();
}

fn freshTmpPath(alloc: std.mem.Allocator, io: std.Io, prefix: []const u8) ![]u8 {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    return std.fmt.allocPrint(alloc, "zig-cache/tmp/{s}-{d}", .{ prefix, nonce });
}

fn preStageAllRangeResponse(
    alloc: std.mem.Allocator,
    pair: *mock.Pair,
    hash: Hash,
    data: []const u8,
    corrupt_last: bool,
) !void {
    const outboarded = try bao.createOutboard(alloc, data);
    defer if (outboarded.outboard.len > 0) alloc.free(outboarded.outboard);
    if (!outboarded.root.eql(hash)) return error.TestUnexpectedResult;
    const response = try pair.server().openBi();
    var wire: std.Io.Writer.Allocating = .init(alloc);
    defer wire.deinit();
    try bao.encodeAllToWriter(alloc, &wire.writer, data, outboarded.outboard);
    if (corrupt_last and wire.written().len > 0) wire.written()[wire.written().len - 1] ^= 0x01;
    var size_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &size_buf, data.len, .little);
    var wbuf: [4096]u8 = undefined;
    var sw = response.send.writer(wbuf[0..]);
    try sw.writer().writeAll(&size_buf);
    try sw.writer().writeAll(wire.written());
    try response.send.finish(&sw);
}

test "blobs-streaming: network get lands directly into a store without whole-blob allocation" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 2 * 1024 * 1024; // 2 MiB across many blocks
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);

    const root = try freshTmpPath(alloc, io, "blobs-streaming-get-store");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    var peak = PeakAllocator.init(alloc);
    var store = try fs_store_mod.FsStore.open(peak.allocator(), io, root);
    defer store.deinit();
    const baseline_live = peak.live;

    var pair = mock.Pair.init(alloc, io, testNodeId(1), testNodeId(2));
    defer pair.deinit(alloc);
    try preStageAllRangeResponse(alloc, pair, hash, data, false);

    try get.getBlobToStore(alloc, pair.client(), hash, hash, &store, null);
    try std.testing.expect(peak.peak - baseline_live < 64 * 1024);
    try std.testing.expectEqual(@as(usize, 0), peak.live - baseline_live);

    // Stored content is exactly the verified blob.
    const got = try store.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);
}

test "blobs-streaming: network get streams >64 MiB into a store while collecting getBlob stays capped" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 64 * 1024 * 1024 + 12345;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    const root_buf = try freshTmpPath(alloc, io, "blobs-streaming-get-large");
    defer alloc.free(root_buf);
    defer std.Io.Dir.cwd().deleteTree(io, root_buf) catch {};

    // Pre-stage a 64 MiB+ whole-range response in a temp file-backed mock is
    // unnecessary: the mock buffer itself is test-side memory.
    const pair = mock.Pair.init(alloc, io, testNodeId(3), testNodeId(4));
    defer pair.deinit(alloc);
    {
        const response = try pair.server().openBi();
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, data.len, .little);
        var wbuf: [4096]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try sw.writer().writeAll(&size_buf);
        try bao.encodeAllToWriter(alloc, sw.writer(), data, created.outboard);
        try response.send.finish(&sw);
    }

    var peak = PeakAllocator.init(alloc);
    var store = try fs_store_mod.FsStore.open(peak.allocator(), io, root_buf);
    defer store.deinit();
    const baseline_live = peak.live;
    try get.getBlobToStore(alloc, pair.client(), hash, hash, &store, null);
    try std.testing.expect(peak.peak - baseline_live < 256 * 1024);

    const got = try store.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);

    // The explicit collecting wrapper keeps the 64 MiB caller policy.
    const pair2 = mock.Pair.init(alloc, io, testNodeId(37), testNodeId(38));
    defer pair2.deinit(alloc);
    {
        const response = try pair2.server().openBi();
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, data.len, .little);
        var wbuf: [256]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try sw.writer().writeAll(&size_buf);
        try response.send.finish(&sw);
    }
    try std.testing.expectError(error.BlobTooLarge, get.getBlob(alloc, pair2.client(), hash, hash));
}

test "blobs-streaming: corrupt or truncated network get never publishes a complete store entry" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const data = try fixtures.makeTestData(alloc, 32_769);
    defer alloc.free(data);
    const hash = Hash.of(data);

    // Corrupt leaf byte.
    {
        var pair = mock.Pair.init(alloc, io, testNodeId(5), testNodeId(6));
        defer pair.deinit(alloc);
        try preStageAllRangeResponse(alloc, pair, hash, data, true);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try std.testing.expectError(
            error.LeafHashMismatch,
            get.getBlobToStore(alloc, pair.client(), hash, hash, &store, null),
        );
        switch (try store.status(hash)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // Truncated body (declared size present, wire cut short).
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(7), testNodeId(8));
        defer pair.deinit(alloc);
        const response = try pair.server().openBi();
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, data.len, .little);
        var wbuf: [256]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try sw.writer().writeAll(&size_buf);
        try sw.writer().writeAll("short");
        try response.send.finish(&sw);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try std.testing.expectError(
            error.EndOfStream,
            get.getBlobToStore(alloc, pair.client(), hash, hash, &store, null),
        );
        switch (try store.status(hash)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // Declared size above an explicit caller policy is refused before body read.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(9), testNodeId(10));
        defer pair.deinit(alloc);
        const response = try pair.server().openBi();
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, data.len, .little);
        var wbuf: [256]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try sw.writer().writeAll(&size_buf);
        try response.send.finish(&sw);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try std.testing.expectError(
            error.BlobTooLarge,
            get.getBlobToStore(alloc, pair.client(), hash, hash, &store, 1024),
        );
        switch (try store.status(hash)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }
}

test "blobs-streaming: GetMany/GetAll stream one child at a time; empty slots skip and failures do not publish" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    const child0 = try fixtures.makeTestData(alloc, 20_000);
    defer alloc.free(child0);
    const child1 = try fixtures.makeTestData(alloc, 40_000);
    defer alloc.free(child1);
    const h0 = Hash.of(child0);
    const h1 = Hash.of(child1);

    // GetMany: child0 empty slot (no frame), child1 full -> only child1 lands.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(11), testNodeId(12));
        defer pair.deinit(alloc);
        const response = try pair.server().openBi();
        var wbuf: [4096]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try get.writeBlobResponse(alloc, sw.writer(), h1, child1, bao.ChunkRanges.all());
        try response.send.finish(&sw);

        var range_entries = [_]range_spec.ChunkRangesSeq.Entry{
            .{ .offset = 0, .spec = range_spec.RangeSpec.empty },
            .{ .offset = 1, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 2, .spec = range_spec.RangeSpec.empty },
        };
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var sd = get.StoreDest(store_mod.MemStore).init(&store);
        defer sd.deinit();
        try get.getManyToDest(
            alloc,
            pair.client(),
            &.{ h0, h1 },
            .{ .entries = &range_entries },
            sd.dest(),
            null,
        );
        switch (try store.status(h0)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
        const got1 = try store.getBytes(alloc, h1);
        defer alloc.free(got1);
        try std.testing.expectEqualSlices(u8, child1, got1);
    }

    // GetMany: second child corrupt -> first child complete, second absent.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(13), testNodeId(14));
        defer pair.deinit(alloc);
        const response = try pair.server().openBi();
        var wbuf: [4096]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try get.writeBlobResponse(alloc, sw.writer(), h0, child0, bao.ChunkRanges.all());
        const bad = try alloc.dupe(u8, child1);
        defer alloc.free(bad);
        bad[bad.len - 1] ^= 0x02;
        const bad_out = try bao.createOutboard(alloc, bad);
        defer if (bad_out.outboard.len > 0) alloc.free(bad_out.outboard);
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, bad.len, .little);
        try sw.writer().writeAll(&size_buf);
        try bao.encodeAllToWriter(alloc, sw.writer(), bad, bad_out.outboard);
        try response.send.finish(&sw);

        var range_entries = [_]range_spec.ChunkRangesSeq.Entry{
            .{ .offset = 0, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 1, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 2, .spec = range_spec.RangeSpec.empty },
        };
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var sd = get.StoreDest(store_mod.MemStore).init(&store);
        defer sd.deinit();
        try std.testing.expectError(
            error.ParentHashMismatch,
            get.getManyToDest(alloc, pair.client(), &.{ h0, h1 }, .{ .entries = &range_entries }, sd.dest(), null),
        );
        const got0 = try store.getBytes(alloc, h0);
        defer alloc.free(got0);
        try std.testing.expectEqualSlices(u8, child0, got0);
        switch (try store.status(h1)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // GetAll: hashseq root + child0 full + child1 empty slot; root is metadata
    // and child0 lands, empty child1 absent.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(15), testNodeId(16));
        defer pair.deinit(alloc);
        var seq = try @import("hashseq.zig").HashSeq.fromHashes(alloc, &.{ h0, h1 });
        defer seq.deinit(alloc);
        const seq_hash = Hash.of(seq.bytes);

        var range_entries = [_]range_spec.ChunkRangesSeq.Entry{
            .{ .offset = 0, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 1, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 2, .spec = range_spec.RangeSpec.empty },
            .{ .offset = 3, .spec = range_spec.RangeSpec.empty },
        };
        const response = try pair.server().openBi();
        var wbuf: [4096]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try get.writeBlobResponse(alloc, sw.writer(), seq_hash, seq.bytes, bao.ChunkRanges.all());
        try get.writeBlobResponse(alloc, sw.writer(), h0, child0, bao.ChunkRanges.all());
        try response.send.finish(&sw);

        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var sd = get.StoreDest(store_mod.MemStore).init(&store);
        defer sd.deinit();
        try get.getAllToDest(
            alloc,
            pair.client(),
            seq_hash,
            &.{ h0, h1 },
            .{ .entries = &range_entries },
            sd.dest(),
            null,
            64 * 1024,
        );
        const got0 = try store.getBytes(alloc, h0);
        defer alloc.free(got0);
        try std.testing.expectEqualSlices(u8, child0, got0);
        switch (try store.status(h1)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }
}

test "blobs-streaming: push receive streams into a store and reader-based push is byte-identical" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const data = try fixtures.makeTestData(alloc, 65_537);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    // Existing byte push -> streaming store receive.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(17), testNodeId(18));
        defer pair.deinit(alloc);
        try observe_push.pushBlob(alloc, pair.client(), hash, data);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        const pushed_hash = try observe_push.receivePushBlobToStore(
            alloc,
            pair.server(),
            observe_push.Policy.allow_all,
            &store,
            null,
        );
        try std.testing.expect(pushed_hash.eql(hash));
        const got = try store.getBytes(alloc, hash);
        defer alloc.free(got);
        try std.testing.expectEqualSlices(u8, data, got);
    }

    // Reader-based push (reader + canonical outboard) -> sink store receive,
    // wire byte-identical to the byte push.
    {
        const pair_a = mock.Pair.init(alloc, io, testNodeId(19), testNodeId(20));
        defer pair_a.deinit(alloc);
        try observe_push.pushBlob(alloc, pair_a.client(), hash, data);
        const wire_a = pair_a.b2a.sink.written();

        const pair_b = mock.Pair.init(alloc, io, testNodeId(21), testNodeId(22));
        defer pair_b.deinit(alloc);
        var r: std.Io.Reader = .fixed(data);
        try observe_push.pushBlobFromReader(alloc, pair_b.client(), hash, &r, data.len, created.outboard);
        const wire_b = pair_b.b2a.sink.written();
        try std.testing.expectEqualSlices(u8, wire_a, wire_b);

        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        const pushed = try observe_push.receivePushBlobToStore(
            alloc,
            pair_b.server(),
            observe_push.Policy.allow_all,
            &store,
            null,
        );
        try std.testing.expect(pushed.eql(hash));
        const got = try store.getBytes(alloc, hash);
        defer alloc.free(got);
        try std.testing.expectEqualSlices(u8, data, got);
    }

    // Corrupt reader is rejected before finishing the push and never reaches a store.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(23), testNodeId(24));
        defer pair.deinit(alloc);
        const corrupt = try alloc.dupe(u8, data);
        defer alloc.free(corrupt);
        corrupt[100] ^= 0xFF;
        var r: std.Io.Reader = .fixed(corrupt);
        try std.testing.expectError(
            error.HashMismatch,
            observe_push.pushBlobFromReader(alloc, pair.client(), hash, &r, data.len, created.outboard),
        );
    }
}

const partial_mod = @import("partial.zig");

test "blobs-streaming: reader-based encoder is byte-identical to existing all and ranged encoders" {
    const alloc = std.testing.allocator;
    const sizes = [_]usize{ 1, 1024, 1025, 16384, 16385, 32769, 65537, 131073, 3 * 16384 + 12345 };
    const range_sets = [_][]const u64{
        &.{0},
        &.{},
        &.{ 1, 3 },
        &.{ 1, 3, 5, 6 },
        &.{ 0, 1 },
        &.{ 0, 1, 64, 65 },
        &.{std.math.maxInt(u64)},
        &.{ 0, 1, std.math.maxInt(u64) },
    };
    for (sizes) |size| {
        const data = try fixtures.makeTestData(alloc, size);
        defer alloc.free(data);
        const created = try bao.createOutboard(alloc, data);
        defer if (created.outboard.len > 0) alloc.free(created.outboard);

        // Whole-range wire = existing provider all-range encoder.
        var expected_all: std.Io.Writer.Allocating = .init(alloc);
        defer expected_all.deinit();
        try bao.encodeAllToWriter(alloc, &expected_all.writer, data, created.outboard);
        {
            var r: std.Io.Reader = .fixed(data);
            var got: std.Io.Writer.Allocating = .init(alloc);
            defer got.deinit();
            try bao.encodeAllFromReaderToWriter(alloc, &got.writer, created.root, size, &r, created.outboard);
            try std.testing.expectEqualSlices(u8, expected_all.written(), got.written());
        }

        for (range_sets) |boundaries| {
            const ranges = bao.ChunkRanges{ .boundaries = boundaries };
            const expected = try bao.encodeRanges(alloc, data, ranges);
            defer alloc.free(expected);
            var r: std.Io.Reader = .fixed(data);
            var got: std.Io.Writer.Allocating = .init(alloc);
            defer got.deinit();
            try bao.encodeRangesFromReaderToWriter(alloc, &got.writer, created.root, size, &r, created.outboard, ranges);
            try std.testing.expectEqualSlices(u8, expected, got.written());
        }
    }
}

test "blobs-streaming: reader-based encoder rejects corrupt reader or outboard" {
    const alloc = std.testing.allocator;
    const size: usize = 65_537;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    // Corrupt leaf block in the source: verify fails before emitting it.
    {
        const corrupt = try alloc.dupe(u8, data);
        defer alloc.free(corrupt);
        corrupt[200] ^= 0x01;
        var r: std.Io.Reader = .fixed(corrupt);
        var got: std.Io.Writer.Discarding = .init(&[_]u8{});
        var buf: [64]u8 = undefined;
        var disc: std.Io.Writer.Discarding = .init(&buf);
        _ = &got;
        try std.testing.expectError(
            error.LeafHashMismatch,
            bao.encodeAllFromReaderToWriter(alloc, &disc.writer, created.root, size, &r, created.outboard),
        );
    }

    // Corrupt outboard pair: parent node verification fails.
    {
        const bad_out = try alloc.dupe(u8, created.outboard);
        defer alloc.free(bad_out);
        bad_out[0] ^= 0x80;
        var r: std.Io.Reader = .fixed(data);
        var buf: [64]u8 = undefined;
        var disc: std.Io.Writer.Discarding = .init(&buf);
        try std.testing.expectError(
            error.ParentHashMismatch,
            bao.encodeAllFromReaderToWriter(alloc, &disc.writer, created.root, size, &r, bad_out),
        );
    }
}

test "blobs-streaming: provider serves reader+outboard for whole and ranged gets identically" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const data = try fixtures.makeTestData(alloc, 65_537);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    // Whole-range get.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(25), testNodeId(26));
        defer pair.deinit(alloc);
        const bi = try pair.client().openBi();
        var req_buf: [128]u8 = undefined;
        var req_w: std.Io.Writer = .fixed(&req_buf);
        try protocol.GetRequest.blob(hash).encode(&req_w);
        var wbuf: [256]u8 = undefined;
        var sw = bi.send.writer(wbuf[0..]);
        try sw.writer().writeAll(req_buf[0..req_w.end]);
        try bi.send.finish(&sw);

        var reader: std.Io.Reader = .fixed(data);
        try get.serveBlobFromReader(alloc, pair.server(), hash, &reader, data.len, created.outboard);

        var rbuf: [256]u8 = undefined;
        var sr = bi.recv.reader(rbuf[0..]);
        var size_buf: [8]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 8), try sr.reader().readSliceShort(&size_buf));
        const declared = std.mem.readInt(u64, &size_buf, .little);
        try std.testing.expectEqual(@as(u64, data.len), declared);
        const collected = try bao.decodeVerifiedRanges(alloc, hash, declared, sr.reader(), bao.ChunkRanges.all());
        defer alloc.free(collected);
        try std.testing.expectEqualSlices(u8, data, collected);
    }

    // Ranged get {1,3,5,6}.
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(27), testNodeId(28));
        defer pair.deinit(alloc);
        const spec = try range_spec.RangeSpec.fromChunkRanges(alloc, &.{
            .{ .start = 1, .end = 3 },
            .{ .start = 5, .end = 6 },
        });
        defer spec.deinit(alloc);
        const bi = try pair.client().openBi();
        var range_entries = [_]range_spec.ChunkRangesSeq.Entry{
            .{ .offset = 0, .spec = spec },
            .{ .offset = 1, .spec = range_spec.RangeSpec.empty },
        };
        var req_buf: [128]u8 = undefined;
        var req_w: std.Io.Writer = .fixed(&req_buf);
        try (protocol.GetRequest{ .hash = hash, .ranges = .{ .entries = &range_entries } }).encode(&req_w);
        var wbuf: [256]u8 = undefined;
        var sw = bi.send.writer(wbuf[0..]);
        try sw.writer().writeAll(req_buf[0..req_w.end]);
        try bi.send.finish(&sw);

        var reader: std.Io.Reader = .fixed(data);
        try get.serveBlobFromReader(alloc, pair.server(), hash, &reader, data.len, created.outboard);

        var rbuf: [256]u8 = undefined;
        var sr = bi.recv.reader(rbuf[0..]);
        var size_buf: [8]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 8), try sr.reader().readSliceShort(&size_buf));
        const declared = std.mem.readInt(u64, &size_buf, .little);
        const owned_ranges = try spec.toChunkRanges(alloc);
        defer alloc.free(owned_ranges);
        var boundaries: std.ArrayList(u64) = .empty;
        defer boundaries.deinit(alloc);
        for (owned_ranges) |r| {
            try boundaries.append(alloc, r.start);
            if (r.end) |end| try boundaries.append(alloc, end) else break;
        }
        const owned = try boundaries.toOwnedSlice(alloc);
        defer alloc.free(owned);
        const collected = try bao.decodeVerifiedRanges(
            alloc,
            hash,
            declared,
            sr.reader(),
            .{ .boundaries = owned },
        );
        defer alloc.free(collected);
        const first = data[1 * bao.CHUNK_LEN .. 3 * bao.CHUNK_LEN];
        const second = data[5 * bao.CHUNK_LEN .. 6 * bao.CHUNK_LEN];
        try std.testing.expectEqual(first.len + second.len, collected.len);
        try std.testing.expectEqualSlices(u8, first, collected[0..first.len]);
        try std.testing.expectEqualSlices(u8, second, collected[first.len..]);
    }

    // Corrupt source: provider refuses with HashMismatch (no response finished).
    {
        const pair = mock.Pair.init(alloc, io, testNodeId(29), testNodeId(30));
        defer pair.deinit(alloc);
        const corrupt = try alloc.dupe(u8, data);
        defer alloc.free(corrupt);
        corrupt[100] ^= 0x01;
        const bi = try pair.client().openBi();
        var req_buf: [128]u8 = undefined;
        var req_w: std.Io.Writer = .fixed(&req_buf);
        try protocol.GetRequest.blob(hash).encode(&req_w);
        var wbuf: [256]u8 = undefined;
        var sw = bi.send.writer(wbuf[0..]);
        try sw.writer().writeAll(req_buf[0..req_w.end]);
        try bi.send.finish(&sw);
        var reader: std.Io.Reader = .fixed(corrupt);
        try std.testing.expectError(
            error.HashMismatch,
            get.serveBlobFromReader(alloc, pair.server(), hash, &reader, data.len, created.outboard),
        );
    }
}

test "blobs-streaming: partial large entries use chunk-map storage and direct verified placement" {
    const alloc = std.testing.allocator;
    const FailingAllocator = std.testing.FailingAllocator;

    // 8 MiB is above the 1 MiB inline sparse policy but below the old 64 MiB
    // ceiling: base allocates the full 8 MiB sparse buffer and fails the
    // memory bound; the chunk-map entry pays only outboard + bitfield + the
    // chunks actually inserted.
    const size: usize = 8 * 1024 * 1024;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    var peak = PeakAllocator.init(alloc);
    const peak_alloc = peak.allocator();
    var entry = try partial_mod.PartialEntry.create(peak_alloc, created.root, size, created.outboard);
    defer entry.deinit();
    try std.testing.expect(!entry.sparse_inline);
    try std.testing.expect(entry.data.len == 0);

    const wire_range: bao.ChunkRanges = .{ .boundaries = &.{ 0, 2 } };
    const wire = try bao.encodeRanges(alloc, data, wire_range);
    defer alloc.free(wire);
    try entry.insertEncoded(wire, wire_range);
    try std.testing.expectEqual(@as(u64, 2), entry.bitfield.countSet());
    try std.testing.expectEqual(@as(u64, 2 * bao.CHUNK_LEN), entry.presentBytes());
    try std.testing.expect(peak.peak < 128 * 1024);
    try std.testing.expect(peak.live - @as(usize, 0) < 64 * 1024 + 1024);

    // A corrupt range leaves no trace in the chunk map or bitfield.
    {
        const bad_wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 4, 6 } });
        defer alloc.free(bad_wire);
        bad_wire[bad_wire.len - 1] ^= 0xFF;
        try std.testing.expectError(
            error.HashMismatch,
            entry.insertEncoded(bad_wire, .{ .boundaries = &.{ 4, 6 } }),
        );
        try std.testing.expectEqual(@as(u64, 2), entry.bitfield.countSet());
    }

    // Export/import keeps the chunk-map state and resumes to completion.
    const state = try entry.exportState(alloc);
    defer alloc.free(state);
    try std.testing.expectEqualStrings("ZBPS1", state[0..5]);
    var imported = try partial_mod.PartialEntry.importState(alloc, state);
    defer imported.deinit();
    try std.testing.expect(!imported.sparse_inline);
    try std.testing.expectEqual(@as(u64, 2), imported.bitfield.countSet());

    // Insert the rest of the chunks (2..end) and complete; export/import round
    // trip and full verification match the source bytes.
    const rest_range: bao.ChunkRanges = .{ .boundaries = &.{ 2, partial_mod.PartialEntry.chunkCount(size) } };
    const rest_wire = try bao.encodeRanges(alloc, data, rest_range);
    defer alloc.free(rest_wire);
    try imported.insertEncoded(rest_wire, rest_range);
    try std.testing.expect(imported.isComplete());
    const finished = try imported.finish(alloc);
    defer alloc.free(finished);
    try std.testing.expectEqualSlices(u8, data, finished);

    // A declared size past the old 64 MiB ceiling is accepted by create and
    // allocates only metadata (no declared-size buffer).
    {
        var counter = FailingAllocator.init(alloc, .{});
        var big = try partial_mod.PartialEntry.create(
            counter.allocator(),
            Hash.fromBytes([_]u8{0xAB} ** 32),
            bao.MAX_DECODED_BLOB_BYTES + 1,
            &.{},
        );
        defer big.deinit();
        try std.testing.expect(!big.sparse_inline);
        try std.testing.expect(counter.allocated_bytes < 64 * 1024);
    }
}

test "blobs-streaming: FsStore partialComplete streams to disk without a full temporary" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 2 * 1024 * 1024; // above inline policy -> chunk-map
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    const root = try freshTmpPath(alloc, io, "blobs-streaming-partial-fs");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    var peak = PeakAllocator.init(alloc);
    var store = try fs_store_mod.FsStore.open(peak.allocator(), io, root);
    defer store.deinit();
    const entry = try store.partialCreate(created.root, size, created.outboard);

    const all_range: bao.ChunkRanges = .{ .boundaries = &.{0} };
    const wire = try bao.encodeRanges(alloc, data, all_range);
    defer alloc.free(wire);
    try entry.insertEncoded(wire, all_range);
    try std.testing.expect(try entry.isComplete());

    // Reset peak to measure the completion path's own temporary footprint.
    peak.peak = peak.live;
    const baseline = peak.live;
    const complete = try store.partialComplete(hash);
    try std.testing.expect(complete.eql(hash));
    try std.testing.expect(peak.peak - baseline < 64 * 1024);
    try std.testing.expectError(error.NotFound, store.partialHandle(hash));

    const got = try store.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);
}

test "blobs-streaming: FsStore openReader verifies blocks lazily without whole-file read and detects head/tail tamper" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 4 * 1024 * 1024;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);

    const root = try freshTmpPath(alloc, io, "blobs-streaming-fs-lazy-reader");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    // Write a 4 MiB file and import it streaming.
    const src_path = try std.fmt.allocPrint(alloc, "{s}-src", .{root});
    defer alloc.free(src_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = src_path, .data = data });
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");

    var store = try fs_store_mod.FsStore.open(alloc, io, root);
    defer store.deinit();
    const imported = try store.addPath(io, src_path);
    try std.testing.expect(imported.eql(hash));

    const hex = hash.toHex();
    const blob_path = try std.fmt.allocPrint(alloc, "{s}/blobs/{s}", .{ root, &hex });
    defer alloc.free(blob_path);
    const out_path = try std.fmt.allocPrint(alloc, "{s}/outboards/{s}", .{ root, &hex });
    defer alloc.free(out_path);

    // Corrupt an unread tail block (same file size).
    const corrupt = try alloc.dupe(u8, data);
    defer alloc.free(corrupt);
    corrupt[size - 10] ^= 0x01;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = blob_path, .data = corrupt });

    // Open performs metadata work only (bounded allocation, no content hash):
    // a tail-corrupt blob still opens.
    {
        var peak = PeakAllocator.init(alloc);
        var reader = try store.openReader(peak.allocator(), hash);
        defer reader.close();
        try std.testing.expect(peak.peak < 64 * 1024);
        // Head block is intact: a small head read succeeds.
        var head: [128]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 128), try reader.read(&head));
        try std.testing.expectEqualSlices(u8, data[0..128], &head);
        // Tail block read touches the corrupt block -> fails closed.
        try reader.seekTo(size - 100);
        var tail: [100]u8 = undefined;
        try std.testing.expectError(error.HashMismatch, reader.read(&tail));
        try std.testing.expectEqual(@as(u64, 1), store.metrics().integrity_errors);
        // A full-range read also detects it.
        try reader.seekTo(0);
        try std.testing.expectError(error.HashMismatch, reader.readToEnd(alloc));
        try std.testing.expectEqual(@as(u64, 2), store.metrics().integrity_errors);
    }

    // Restore the blob, then tamper the head block: open still succeeds, the
    // head read fails, but an untouched tail block still verifies and reads.
    const corrupt_head = try alloc.dupe(u8, data);
    defer alloc.free(corrupt_head);
    corrupt_head[5] ^= 0x02;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = blob_path, .data = corrupt_head });
    {
        var reader = try store.openReader(alloc, hash);
        defer reader.close();
        var head: [64]u8 = undefined;
        try std.testing.expectError(error.HashMismatch, reader.read(&head));
        try reader.seekTo(size - 64);
        var tail: [64]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 64), try reader.read(&tail));
        try std.testing.expectEqualSlices(u8, data[size - 64 ..], &tail);
    }

    // Restore content. Missing outboard: regenerate-and-verify fallback persists
    // a sidecar; corrupt content with missing sidecar is never served.
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = blob_path, .data = data });
    try std.Io.Dir.cwd().deleteFile(io, out_path);
    {
        var reader = try store.openReader(alloc, hash);
        defer reader.close();
        var head: [32]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 32), try reader.read(&head));
        try std.testing.expectEqualSlices(u8, data[0..32], &head);
        // Regenerated outboard exists again.
        _ = try std.Io.Dir.cwd().statFile(io, out_path, .{});
    }
    try std.Io.Dir.cwd().deleteFile(io, out_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = blob_path, .data = corrupt_head });
    try std.testing.expectError(error.HashMismatch, store.openReader(alloc, hash));
}

test "blobs-streaming: MemStore openReader borrows without copying and survives remove/deinit" {
    const alloc = std.testing.allocator;
    var peak = PeakAllocator.init(alloc);
    var store = store_mod.MemStore.init(peak.allocator());
    const data = try fixtures.makeTestData(alloc, 2 * 1024 * 1024);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const stored = try store.addBytes(data);
    try std.testing.expect(stored.eql(hash));
    const after_add_live = peak.live;

    // Opening a reader performs no content copy/allocation.
    var reader = try store.openReader(peak.allocator(), hash);
    try std.testing.expectEqual(after_add_live, peak.live);
    try std.testing.expectEqual(@as(usize, 0), peak.peak - after_add_live);

    // Removing the store entry while a reader is open does not free the
    // borrowed bytes (refcount keeps them alive).
    try std.testing.expect(try store.remove(hash));
    switch (try store.status(hash)) {
        .not_found => {},
        else => return error.TestUnexpectedResult,
    }
    var head: [64]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 64), try reader.read(&head));
    try std.testing.expectEqualSlices(u8, data[0..64], &head);
    try reader.seekTo(1024 * 1024);
    var mid: [4096]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 4096), try reader.read(&mid));
    try std.testing.expectEqualSlices(u8, data[1024 * 1024 ..][0..4096], &mid);
    reader.close();
    try std.testing.expect(peak.live < after_add_live);
    store.deinit();
    try std.testing.expectEqual(@as(usize, 0), peak.live);
}

const ProgressRecorder = struct {
    const Event = @import("types.zig").ImportProgress;
    allocator: std.mem.Allocator,
    events: std.ArrayList(Event) = .empty,

    fn cb(ctx: *@This(), event: Event) void {
        ctx.events.append(ctx.allocator, event) catch unreachable;
    }

    fn deinit(self: *ProgressRecorder) void {
        self.events.deinit(self.allocator);
    }
};

test "blobs-streaming: addPath streams hash/bytes with chunked progress and bounded temporary on both stores" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 2 * 1024 * 1024;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const root = try freshTmpPath(alloc, io, "blobs-streaming-import");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const src_path = try std.fmt.allocPrint(alloc, "{s}-src", .{root});
    defer alloc.free(src_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = src_path, .data = data });

    // MemStore: final owned content is allowed, but the import must not
    // allocate a separate full temporary (base: import buffer + dupe).
    {
        var peak = PeakAllocator.init(alloc);
        var store = store_mod.MemStore.init(peak.allocator());
        defer store.deinit();
        var log: ProgressRecorder = .{ .allocator = alloc };
        defer log.deinit();
        const imported = try store.addPathWithProgress(io, src_path, &log, ProgressRecorder.cb);
        try std.testing.expect(imported.eql(hash));
        try std.testing.expect(peak.peak - @as(usize, 0) <= size + 16 * 1024);

        try std.testing.expect(log.events.items.len > 3);
        switch (log.events.items[0]) {
            .found => |f| try std.testing.expectEqual(@as(u64, size), f.size),
            else => return error.TestUnexpectedResult,
        }
        var progress_count: usize = 0;
        var last_done: u64 = 0;
        for (log.events.items[1 .. log.events.items.len - 1]) |ev| {
            switch (ev) {
                .progress => |p| {
                    try std.testing.expect(p.bytes_done > last_done);
                    try std.testing.expect(p.bytes_done <= size);
                    last_done = p.bytes_done;
                    progress_count += 1;
                },
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expect(progress_count > 1);
        try std.testing.expectEqual(@as(u64, size), last_done);
        switch (log.events.items[log.events.items.len - 1]) {
            .done => |d| try std.testing.expect(d.hash.eql(hash)),
            else => return error.TestUnexpectedResult,
        }
        const got = try store.getBytes(alloc, imported);
        defer alloc.free(got);
        try std.testing.expectEqualSlices(u8, data, got);

        // Failure cleanup: missing path imports nothing and leaks no temp.
        var log2: ProgressRecorder = .{ .allocator = alloc };
        defer log2.deinit();
        const missing = try std.fmt.allocPrint(alloc, "{s}-missing", .{root});
        defer alloc.free(missing);
        try std.testing.expectError(error.Io, store.addPath(io, missing));
        const hashes = try store.listHashes(alloc);
        defer alloc.free(hashes);
        try std.testing.expectEqual(@as(usize, 1), hashes.len);
    }

    // FsStore: streaming temp files + fixed buffers; temporary heap stays small.
    {
        const root_fs = try std.fmt.allocPrint(alloc, "{s}-fs", .{root});
        defer alloc.free(root_fs);
        defer std.Io.Dir.cwd().deleteTree(io, root_fs) catch {};
        var peak = PeakAllocator.init(alloc);
        var store = try fs_store_mod.FsStore.open(peak.allocator(), io, root_fs);
        defer store.deinit();
        const baseline = peak.live;
        var log: ProgressRecorder = .{ .allocator = alloc };
        defer log.deinit();
        const imported = try store.addPathWithProgress(io, src_path, &log, ProgressRecorder.cb);
        try std.testing.expect(imported.eql(hash));
        try std.testing.expect(peak.peak - baseline < 64 * 1024);
        try std.testing.expect(log.events.items.len > 3);
        var progress_count: usize = 0;
        var last_done: u64 = 0;
        for (log.events.items[1 .. log.events.items.len - 1]) |ev| {
            switch (ev) {
                .progress => |p| {
                    try std.testing.expect(p.bytes_done > last_done);
                    last_done = p.bytes_done;
                    progress_count += 1;
                },
                else => return error.TestUnexpectedResult,
            }
        }
        try std.testing.expect(progress_count > 1);
        try std.testing.expectEqual(@as(u64, size), last_done);
        const got = try store.getBytes(alloc, imported);
        defer alloc.free(got);
        try std.testing.expectEqualSlices(u8, data, got);

        // Failed import leaves no temp files or entries.
        const missing = try std.fmt.allocPrint(alloc, "{s}-missing", .{root});
        defer alloc.free(missing);
        try std.testing.expectError(error.Io, store.addPath(io, missing));
        const hashes = try store.listHashes(alloc);
        defer alloc.free(hashes);
        try std.testing.expectEqual(@as(usize, 1), hashes.len);
    }
}

test "blobs-streaming: FsStore exportPath streams verified content and refuses corrupt source atomically" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const root = try freshTmpPath(alloc, io, "blobs-streaming-export");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    var store = try fs_store_mod.FsStore.open(alloc, io, root);
    defer store.deinit();

    const data = try fixtures.makeTestData(alloc, 2 * 1024 * 1024);
    defer alloc.free(data);
    const hash = try store.addBytes(data);
    const dest = try std.fmt.allocPrint(alloc, "{s}-export", .{root});
    defer alloc.free(dest);
    try store.exportPath(io, hash, dest);
    {
        const exported = try std.Io.Dir.cwd().readFileAlloc(io, dest, alloc, .limited(4 * 1024 * 1024));
        defer alloc.free(exported);
        try std.testing.expectEqualSlices(u8, data, exported);
    }
    // Export streams verified 16 KiB blocks: no whole-blob temporary is
    // materialized (peak delta stays far below the 2 MiB blob).
    {
        var peak = PeakAllocator.init(alloc);
        var peak_store = try fs_store_mod.FsStore.open(peak.allocator(), io, root);
        defer peak_store.deinit();
        const dest_peak = try std.fmt.allocPrint(alloc, "{s}-export-peak", .{root});
        defer alloc.free(dest_peak);
        const baseline = peak.live;
        peak.peak = baseline;
        try peak_store.exportPath(io, hash, dest_peak);
        try std.testing.expect(peak.peak - baseline < 64 * 1024);
    }

    // Corrupt source: export fails atomically, leaving an existing destination
    // untouched.
    const small = try fixtures.makeTestData(alloc, 32_768);
    defer alloc.free(small);
    const small_hash = try store.addBytes(small);
    const hex = small_hash.toHex();
    const blob_path = try std.fmt.allocPrint(alloc, "{s}/blobs/{s}", .{ root, &hex });
    defer alloc.free(blob_path);
    const corrupt = try alloc.dupe(u8, small);
    defer alloc.free(corrupt);
    corrupt[corrupt.len - 7] ^= 0x04;
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = blob_path, .data = corrupt });
    const dest2 = try std.fmt.allocPrint(alloc, "{s}-export2", .{root});
    defer alloc.free(dest2);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = dest2, .data = "keep-me" });
    try std.testing.expectError(error.HashMismatch, store.exportPath(io, small_hash, dest2));
    const held = try std.Io.Dir.cwd().readFileAlloc(io, dest2, alloc, .limited(1024));
    defer alloc.free(held);
    try std.testing.expectEqualStrings("keep-me", held);
}


const downloader_mod = @import("downloader.zig");

fn partialHandleContract(store: anytype, alloc: std.mem.Allocator) !void {
    const data = try fixtures.makeTestData(alloc, 65_537);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);
    const n = data.len;
    const part_ranges: bao.ChunkRanges = .{ .boundaries = &.{ 1, 3 } };
    const part_wire = try bao.encodeRanges(alloc, data, part_ranges);
    defer alloc.free(part_wire);

    const handle = try store.partialCreate(created.root, n, created.outboard);
    try std.testing.expectEqual(@as(u64, 0), try handle.bytes());
    try std.testing.expectEqual(@as(u64, 0), try handle.presentChunks());
    try handle.insertEncoded(part_wire, part_ranges);
    try std.testing.expectEqual(@as(u64, 2), try handle.presentChunks());
    try std.testing.expectEqual(@as(u64, 2 * bao.CHUNK_LEN), try handle.bytes());

    const state = try handle.@"export"(alloc);
    defer alloc.free(state);
    const imported = try store.partialImport(state);
    try std.testing.expect(imported.generation > handle.generation);
    // Replaced slot: the old handle revalidates to Stale, never a UAF.
    try std.testing.expectError(error.Stale, handle.bytes());
    try std.testing.expectError(error.Stale, handle.insertEncoded(part_wire, part_ranges));
    try std.testing.expectError(error.Stale, handle.finish(alloc));
    try std.testing.expectError(error.Stale, handle.@"export"(alloc));

    const rest_ranges: bao.ChunkRanges = .{ .boundaries = &.{ 0, 1, 3, 65 } };
    const rest_wire = try bao.encodeRanges(alloc, data, rest_ranges);
    defer alloc.free(rest_wire);
    try imported.insertEncoded(rest_wire, rest_ranges);
    try std.testing.expect(try imported.isComplete());
    const finished = try imported.finish(alloc);
    defer alloc.free(finished);
    try std.testing.expectEqualSlices(u8, data, finished);

    const complete = try store.partialComplete(created.root);
    try std.testing.expect(complete.eql(created.root));
    // Completed slot removed: every old handle reports NotFound.
    try std.testing.expectError(error.NotFound, imported.bytes());
    try std.testing.expectError(error.NotFound, handle.bytes());

    // GC/removal removes the slot -> NotFound; shutdown bumps generation ->
    // Stale. Both paths are lock-guarded and pointer-free.
    const h2 = try store.partialCreate(created.root, n, created.outboard);
    _ = try store.remove(created.root);
    var protect: @import("gc.zig").ProtectSet = .empty;
    defer protect.deinit(alloc);
    _ = try store.sweepUnprotectedPartials(&protect);
    try std.testing.expectError(error.NotFound, h2.bytes());

    const h3 = try store.partialCreate(created.root, n, created.outboard);
    // ABA: a handle retained from a removed generation must not revive against
    // a same-hash recreation; the new partial is untouched by the old handle.
    try std.testing.expectError(error.Stale, h2.bytes());
    try std.testing.expectError(error.Stale, h2.insertEncoded(part_wire, part_ranges));
    try std.testing.expectEqual(@as(u64, 0), try h3.bytes());
    try store.shutdown();
    try std.testing.expectError(error.Stale, h3.bytes());
    h3.release();
    h3.deinit();
}

test "blobs-streaming: frozen PartialHandle generation contract on MemStore and FsStore" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    {
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try partialHandleContract(&store, alloc);
    }
    {
        const root = try freshTmpPath(alloc, io, "blobs-streaming-handle-fs");
        defer alloc.free(root);
        defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
        var store = try fs_store_mod.FsStore.open(alloc, io, root);
        defer store.deinit();
        try partialHandleContract(&store, alloc);
    }
}

const FaultyStreamSource = struct {
    const Self = @This();
    mode: enum { oom, closed },
    fetch_to_count: usize = 0,

    fn source(self: *Self) downloader_mod.Source {
        return .{ .ptr = self, .vtable = &.{
            .name = nameImpl,
            .has = hasImpl,
            .fetch = fetchImpl,
            .fetchTo = fetchToImpl,
        } };
    }

    fn nameImpl(_: *anyopaque) []const u8 {
        return "faulty-stream";
    }

    fn hasImpl(_: *anyopaque, _: Hash) bool {
        return true;
    }

    fn fetchImpl(_: *anyopaque, _: std.mem.Allocator, _: Hash) downloader_mod.SourceError![]u8 {
        return error.FetchFailed;
    }

    fn fetchToImpl(ptr: *anyopaque, _: std.mem.Allocator, _: Hash, _: get.BlobDest) downloader_mod.SourceError!void {
        const self: *Self = @ptrCast(@alignCast(ptr));
        self.fetch_to_count += 1;
        return switch (self.mode) {
            .oom => error.OutOfMemory,
            .closed => error.Closed,
        };
    }
};

test "blobs-streaming: downloader streams GetConnSource directly into a store and propagates source errors" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 2 * 1024 * 1024;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);

    // Streaming GetConnSource over a mock provider into FsStore: content exact,
    // no whole-blob temporary, stats/failover preserved.
    {
        const root = try freshTmpPath(alloc, io, "blobs-streaming-dl-fs");
        defer alloc.free(root);
        defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
        var peak = PeakAllocator.init(alloc);
        var store = try fs_store_mod.FsStore.open(peak.allocator(), io, root);
        defer store.deinit();
        const baseline = peak.live;

        var pair = mock.Pair.init(alloc, io, testNodeId(31), testNodeId(32));
        defer pair.deinit(alloc);
        try preStageAllRangeResponse(alloc, pair, hash, data, false);
        var net = downloader_mod.GetConnSource(mock.Connection){
            .conn = pair.client(),
            .label = "mock-provider",
            .advertised = hash,
        };
        const sources = [_]downloader_mod.Source{net.source()};
        var dl = store.blobs().downloader(alloc, &sources);
        defer dl.deinit();
        try dl.queueRequest(hash);
        try dl.run();
        try std.testing.expectEqual(@as(u64, 1), dl.stats.fetched);
        try std.testing.expectEqual(@as(u64, 0), dl.stats.failed);
        try std.testing.expectEqual(@as(u64, 1), net.fetch_count);
        try std.testing.expect(peak.peak - baseline < 64 * 1024);

        const got = try store.getBytes(alloc, hash);
        defer alloc.free(got);
        try std.testing.expectEqualSlices(u8, data, got);
    }

    // Corrupt provider wire: streaming route fails over/never publishes.
    {
        var pair = mock.Pair.init(alloc, io, testNodeId(33), testNodeId(34));
        defer pair.deinit(alloc);
        const small = try fixtures.makeTestData(alloc, 32_769);
        defer alloc.free(small);
        const small_hash = Hash.of(small);
        try preStageAllRangeResponse(alloc, pair, small_hash, small, true);
        var net = downloader_mod.GetConnSource(mock.Connection){
            .conn = pair.client(),
            .advertised = small_hash,
        };
        const sources = [_]downloader_mod.Source{net.source()};
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var dl = store.blobs().downloader(alloc, &sources);
        defer dl.deinit();
        try dl.queueRequest(small_hash);
        try dl.run();
        try std.testing.expectEqual(@as(u64, 0), dl.stats.fetched);
        try std.testing.expectEqual(@as(u64, 1), dl.stats.failed);
        switch (try store.status(small_hash)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // OutOfMemory and Closed from a streaming source propagate distinctly
    // (never collapsed into FetchFailed).
    {
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var oom_source: FaultyStreamSource = .{ .mode = .oom };
        const sources_oom = [_]downloader_mod.Source{oom_source.source()};
        var dl_oom = store.blobs().downloader(alloc, &sources_oom);
        defer dl_oom.deinit();
        try dl_oom.queueRequest(Hash.of("propagate-oom"));
        try std.testing.expectError(error.OutOfMemory, dl_oom.run());
        try std.testing.expectEqual(@as(usize, 1), oom_source.fetch_to_count);
        try std.testing.expectEqual(@as(u64, 1), dl_oom.stats.failed);

        var closed_store = store_mod.MemStore.init(alloc);
        defer closed_store.deinit();
        var closed_source: FaultyStreamSource = .{ .mode = .closed };
        const sources_closed = [_]downloader_mod.Source{closed_source.source()};
        var dl_closed = closed_store.blobs().downloader(alloc, &sources_closed);
        defer dl_closed.deinit();
        try dl_closed.queueRequest(Hash.of("propagate-closed"));
        try std.testing.expectError(error.Closed, dl_closed.run());
        try std.testing.expectEqual(@as(usize, 1), closed_source.fetch_to_count);
    }
}

// ---------------------------------------------------------------------------
// FR1: MemStore entry lifetime, partialComplete OOM ownership, partial-handle
// ABA and the frozen public handle contract.
// ---------------------------------------------------------------------------

/// Allocation tracker that keeps freed memory deferred until `drain`, so a
/// use-after-free interleaving (the pre-fix race) is observable as a recorded
/// event rather than undefined behavior. Also records double frees.
const TrackAllocator = struct {
    child: std.mem.Allocator,
    live: [512]LiveEntry = undefined,
    live_count: usize = 0,
    deferred: [512]LiveEntry = undefined,
    deferred_count: usize = 0,
    freed_lens: [512]usize = undefined,
    freed_count: usize = 0,
    double_frees: usize = 0,

    const LiveEntry = struct { ptr: usize, len: usize, alignment: std.mem.Alignment };

    fn init(child: std.mem.Allocator) TrackAllocator {
        return .{ .child = child };
    }

    fn allocator(self: *TrackAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = allocFn,
            .resize = resizeFn,
            .remap = remapFn,
            .free = freeFn,
        } };
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *TrackAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        if (self.live_count < self.live.len) {
            self.live[self.live_count] = .{ .ptr = @intFromPtr(ptr), .len = len, .alignment = alignment };
            self.live_count += 1;
        }
        return ptr;
    }

    fn findLive(self: *TrackAllocator, ptr: usize) ?usize {
        var i: usize = 0;
        while (i < self.live_count) : (i += 1) {
            if (self.live[i].ptr == ptr) return i;
        }
        return null;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        _ = alignment;
        _ = ret_addr;
        const self: *TrackAllocator = @ptrCast(@alignCast(ctx));
        const ptr = @intFromPtr(memory.ptr);
        if (self.findLive(ptr)) |idx| {
            const entry = self.live[idx];
            self.live[idx] = self.live[self.live_count - 1];
            self.live_count -= 1;
            if (self.deferred_count < self.deferred.len) {
                self.deferred[self.deferred_count] = entry;
                self.deferred_count += 1;
            }
            if (self.freed_count < self.freed_lens.len) {
                self.freed_lens[self.freed_count] = entry.len;
                self.freed_count += 1;
            }
            return; // deferred: reclaimed by drain()
        }
        self.double_frees += 1;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *TrackAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (self.findLive(@intFromPtr(memory.ptr))) |idx| self.live[idx].len = new_len;
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *TrackAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (self.findLive(@intFromPtr(memory.ptr))) |idx| {
            self.live[idx].ptr = @intFromPtr(ptr);
            self.live[idx].len = new_len;
        }
        return ptr;
    }

    fn freeCountLen(self: *const TrackAllocator, len: usize) usize {
        var count: usize = 0;
        var i: usize = 0;
        while (i < self.freed_count) : (i += 1) {
            if (self.freed_lens[i] == len) count += 1;
        }
        return count;
    }

    fn drain(self: *TrackAllocator) void {
        var i: usize = 0;
        while (i < self.live_count) : (i += 1) {
            const entry = self.live[i];
            const bytes: []u8 = @as([*]u8, @ptrFromInt(entry.ptr))[0..entry.len];
            self.child.rawFree(bytes, entry.alignment, @returnAddress());
        }
        self.live_count = 0;
        i = 0;
        while (i < self.deferred_count) : (i += 1) {
            const entry = self.deferred[i];
            const bytes: []u8 = @as([*]u8, @ptrFromInt(entry.ptr))[0..entry.len];
            self.child.rawFree(bytes, entry.alignment, @returnAddress());
        }
        self.deferred_count = 0;
    }
};

const Fs1ReaderTask = struct {
    store: *store_mod.MemStore,
    alloc: std.mem.Allocator,
    hash: Hash,
    reader: ?store_mod.MemStore.Reader = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *Fs1ReaderTask) void {
        self.reader = self.store.openReader(self.alloc, self.hash) catch |err| blk: {
            self.err = err;
            break :blk null;
        };
        self.done.store(true, .release);
    }
};

const Fs1ReclaimTask = struct {
    store: *store_mod.MemStore,
    hash: Hash,
    use_gc: bool,
    reclaimed: u64 = 0,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *Fs1ReclaimTask) void {
        if (self.use_gc) {
            const outcome = self.store.gc() catch |err| {
                self.err = err;
                self.done.store(true, .release);
                return;
            };
            self.reclaimed = outcome.reclaimed;
        } else {
            const removed = self.store.remove(self.hash) catch |err| {
                self.err = err;
                self.done.store(true, .release);
                return;
            };
            self.reclaimed = if (removed) 1 else 0;
        }
        self.done.store(true, .release);
    }
};

const Fs1PublishTask = struct {
    store: *store_mod.MemStore,
    data: []const u8,
    hash: ?Hash = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *Fs1PublishTask) void {
        self.hash = self.store.addBytes(self.data) catch |err| blk: {
            self.err = err;
            break :blk null;
        };
        self.done.store(true, .release);
    }
};

const Fs1GetBytesTask = struct {
    store: *store_mod.MemStore,
    alloc: std.mem.Allocator,
    hash: Hash,
    out: ?[]u8 = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *Fs1GetBytesTask) void {
        self.out = self.store.getBytes(self.alloc, self.hash) catch |err| blk: {
            self.err = err;
            break :blk null;
        };
        self.done.store(true, .release);
    }
};

fn fs1WaitBarrier(io: std.Io, barrier: *store_mod.EntryBarrier) !void {
    var waited: usize = 0;
    while (!barrier.reached.load(.acquire) and waited < 400) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(barrier.reached.load(.acquire));
}

fn fs1WaitDone(io: std.Io, done: *std.atomic.Value(bool), rounds: usize) bool {
    var waited: usize = 0;
    while (!done.load(.acquire) and waited < rounds) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    return done.load(.acquire);
}

test "blobs-streaming: MemStore entry lookup+retain is synchronized with remove, GC and publication" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const data = try fixtures.makeTestData(alloc, 4096);
    defer alloc.free(data);
    const hash = Hash.of(data);

    // openReader versus remove (use_gc=false) and GC (use_gc=true): while the
    // reader is between entry lookup and retain, a concurrent reclamation must
    // not destroy the entry.
    for ([_]bool{ false, true }) |use_gc| {
        var tracked = TrackAllocator.init(alloc);
        defer tracked.drain();
        var store = store_mod.MemStore.init(tracked.allocator());
        defer store.deinit();
        const stored = try store.addBytes(data);
        try std.testing.expect(stored.eql(hash));
        var barrier: store_mod.EntryBarrier = .{};
        store.test_entry_barrier = &barrier;

        var reader_task = Fs1ReaderTask{ .store = &store, .alloc = alloc, .hash = hash };
        var reader_fut = try io.concurrent(Fs1ReaderTask.run, .{&reader_task});
        // A barrier timeout or a failed second launch must release the
        // parked reader before its stack and allocator go out of scope.
        errdefer if (!barrier.release.load(.acquire)) {
            barrier.release.store(true, .release);
            reader_fut.await(io);
            if (reader_task.reader) |*reader| reader.close();
        };
        try fs1WaitBarrier(io, &barrier);

        var reclaim_task = Fs1ReclaimTask{ .store = &store, .hash = hash, .use_gc = use_gc };
        var reclaim_fut = try io.concurrent(Fs1ReclaimTask.run, .{&reclaim_task});
        const reclaimed_while_paused = fs1WaitDone(io, &reclaim_task.done, 30);
        const freed_while_paused = tracked.freeCountLen(data.len) > 0;

        barrier.release.store(true, .release);
        reader_fut.await(io);
        reclaim_fut.await(io);

        try std.testing.expect(!reclaimed_while_paused);
        try std.testing.expect(!freed_while_paused);
        try std.testing.expect(reclaim_task.err == null);
        try std.testing.expectEqual(@as(u64, 1), reclaim_task.reclaimed);
        try std.testing.expect(reader_task.err == null);
        if (reader_task.reader) |*reader| {
            var head: [64]u8 = undefined;
            try std.testing.expectEqual(@as(usize, 64), try reader.read(&head));
            try std.testing.expectEqualSlices(u8, data[0..64], &head);
            reader.close();
        } else {
            return error.TestUnexpectedResult;
        }
        try std.testing.expectEqual(@as(usize, 1), tracked.freeCountLen(data.len));
        try std.testing.expectEqual(@as(usize, 0), tracked.double_frees);
    }

    // Publication versus reader acquisition: a concurrent addBytes must not
    // publish/return while the reader holds the entry acquisition section.
    {
        var tracked = TrackAllocator.init(alloc);
        defer tracked.drain();
        var store = store_mod.MemStore.init(tracked.allocator());
        defer store.deinit();
        _ = try store.addBytes(data);
        var barrier: store_mod.EntryBarrier = .{};
        store.test_entry_barrier = &barrier;

        var reader_task = Fs1ReaderTask{ .store = &store, .alloc = alloc, .hash = hash };
        var reader_fut = try io.concurrent(Fs1ReaderTask.run, .{&reader_task});
        // A barrier timeout or a failed second launch must release the
        // parked reader before its stack and allocator go out of scope.
        errdefer if (!barrier.release.load(.acquire)) {
            barrier.release.store(true, .release);
            reader_fut.await(io);
            if (reader_task.reader) |*reader| reader.close();
        };
        try fs1WaitBarrier(io, &barrier);

        const publication = "published-while-reader-paused";
        var pub_task = Fs1PublishTask{ .store = &store, .data = publication };
        var pub_fut = try io.concurrent(Fs1PublishTask.run, .{&pub_task});
        const published_while_paused = fs1WaitDone(io, &pub_task.done, 30);

        barrier.release.store(true, .release);
        reader_fut.await(io);
        pub_fut.await(io);

        try std.testing.expect(!published_while_paused);
        try std.testing.expect(pub_task.err == null);
        try std.testing.expect(pub_task.hash.?.eql(Hash.of(publication)));
        if (reader_task.reader) |*reader| reader.close();
        const got = try store.getBytes(alloc, pub_task.hash.?);
        defer alloc.free(got);
        try std.testing.expectEqualStrings(publication, got);
    }
}

test "blobs-streaming: MemStore getBytes copies through a retained reference outside the lock" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const data = try fixtures.makeTestData(alloc, 4096);
    defer alloc.free(data);
    const hash = Hash.of(data);

    var tracked = TrackAllocator.init(alloc);
    defer tracked.drain();
    var store = store_mod.MemStore.init(tracked.allocator());
    defer store.deinit();
    _ = try store.addBytes(data);
    var barrier: store_mod.EntryBarrier = .{};
    store.test_copy_barrier = &barrier;

    var task = Fs1GetBytesTask{ .store = &store, .alloc = alloc, .hash = hash };
    var fut = try io.concurrent(Fs1GetBytesTask.run, .{&task});
    try fs1WaitBarrier(io, &barrier);

    // Removal completes while the copy is paused; the retained reference must
    // keep the stored bytes alive until getBytes releases it.
    try std.testing.expect(try store.remove(hash));
    const freed_during_copy = tracked.freeCountLen(data.len);

    barrier.release.store(true, .release);
    fut.await(io);

    try std.testing.expect(task.err == null);
    try std.testing.expectEqualSlices(u8, data, task.out.?);
    alloc.free(task.out.?);
    try std.testing.expectEqual(@as(usize, 0), freed_during_copy);
    try std.testing.expectEqual(@as(usize, 1), tracked.freeCountLen(data.len));
    try std.testing.expectEqual(@as(usize, 0), tracked.double_frees);
}

test "blobs-streaming: MemStore partialComplete OOM consumes its buffer without a double free" {
    const alloc = std.testing.allocator;
    const FailingAllocator = std.testing.FailingAllocator;
    const data = try fixtures.makeTestData(alloc, 4096);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer if (created.outboard.len > 0) alloc.free(created.outboard);
    const wire = try bao.encodeRanges(alloc, data, bao.ChunkRanges.all());
    defer alloc.free(wire);

    // Allocation 0 of partialComplete is the finish output; 1 is BlobRef.create;
    // 2 is the entries map insert.
    for ([_]usize{ 1, 2 }) |offset| {
        var tracked = TrackAllocator.init(alloc);
        defer tracked.drain();
        var fail_state = FailingAllocator.init(tracked.allocator(), .{});
        var store = store_mod.MemStore.init(fail_state.allocator());
        defer store.deinit();
        const handle = try store.partialCreate(created.root, data.len, created.outboard);
        try handle.insertEncoded(wire, bao.ChunkRanges.all());
        try std.testing.expect(try handle.isComplete());

        fail_state.fail_index = fail_state.alloc_index + offset;
        try std.testing.expectError(error.OutOfMemory, store.partialComplete(created.root));
        try std.testing.expect(fail_state.has_induced_failure);

        // The partial survives; no completed entry exists; the buffer was
        // consumed exactly once (no allocator double-free event).
        try std.testing.expectError(error.NotFound, store.getBytes(alloc, created.root));
        const still = try store.partialHandle(created.root);
        try std.testing.expectEqual(handle.generation, still.generation);
        switch (try store.status(created.root)) {
            .partial => {},
            else => return error.TestUnexpectedResult,
        }
        try std.testing.expectEqual(@as(usize, 0), tracked.double_frees);
    }
}

test "blobs-streaming: frozen partial handle exposes no public partial-entry pointer; lifecycle no-ops are safe" {
    // Contract amendment (FR1): release/deinit on ownership-free handles stay
    // void no-ops; no public API returns a replaceable *PartialEntry.
    try std.testing.expect(!@hasDecl(store_mod.MemStore, "lookupPartialLocked"));
    try std.testing.expect(!@hasDecl(fs_store_mod.FsStore, "lookupPartialLocked"));

    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const data = try fixtures.makeTestData(alloc, 4096);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer if (created.outboard.len > 0) alloc.free(created.outboard);
    {
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        const stale = try store.partialCreate(created.root, data.len, created.outboard);
        const state = try stale.@"export"(alloc);
        defer alloc.free(state);
        _ = try store.partialImport(state);
        const still = try store.partialHandle(created.root);
        // Ownership-free lifecycle operations are defined no-ops.
        stale.release();
        stale.deinit();
        still.release();
        still.deinit();
    }
    {
        const root = try freshTmpPath(alloc, io, "blobs-streaming-handle-noop-fs");
        defer alloc.free(root);
        defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
        var store = try fs_store_mod.FsStore.open(alloc, io, root);
        defer store.deinit();
        const handle = try store.partialCreate(created.root, data.len, created.outboard);
        handle.release();
        handle.deinit();
    }
}

// ---------------------------------------------------------------------------
// FR1 cycle B: streaming Get response-end checks, BlobDest error contract,
// downloader destination error propagation.
// ---------------------------------------------------------------------------

const Fr1Frame = struct { hash: Hash, data: []const u8 };

fn fr1StageFrames(alloc: std.mem.Allocator, pair: *mock.Pair, frames: []const Fr1Frame, extra: ?u8) !void {
    const response = try pair.server().openBi();
    var wbuf: [4096]u8 = undefined;
    var sw = response.send.writer(wbuf[0..]);
    for (frames) |f| {
        const created = try bao.createOutboard(alloc, f.data);
        defer if (created.outboard.len > 0) alloc.free(created.outboard);
        if (!created.root.eql(f.hash)) return error.TestUnexpectedResult;
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, f.data.len, .little);
        try sw.writer().writeAll(&size_buf);
        try bao.encodeAllToWriter(alloc, sw.writer(), f.data, created.outboard);
    }
    if (extra) |b| try sw.writer().writeByte(b);
    try response.send.finish(&sw);
}

const Fr1RecordDest = struct {
    begins: usize = 0,
    chunks: usize = 0,
    ends: usize = 0,
    aborts: usize = 0,

    fn dest(self: *Fr1RecordDest) get.BlobDest {
        return .{ .ptr = self, .vtable = &.{
            .begin = beginFn,
            .chunk = chunkFn,
            .end = endFn,
            .abort = abortFn,
        } };
    }

    fn beginFn(ptr: *anyopaque, _: usize, _: Hash, _: u64, _: bao.ChunkRanges) get.Error!void {
        const self: *Fr1RecordDest = @ptrCast(@alignCast(ptr));
        self.begins += 1;
    }

    fn chunkFn(ptr: *anyopaque, _: usize, _: u64, _: []const u8) get.Error!void {
        const self: *Fr1RecordDest = @ptrCast(@alignCast(ptr));
        self.chunks += 1;
    }

    fn endFn(ptr: *anyopaque, _: usize) get.Error!void {
        const self: *Fr1RecordDest = @ptrCast(@alignCast(ptr));
        self.ends += 1;
    }

    fn abortFn(ptr: *anyopaque, _: usize) void {
        const self: *Fr1RecordDest = @ptrCast(@alignCast(ptr));
        self.aborts += 1;
    }
};

test "blobs-streaming: streaming Get checks response end before the last frame commits (trailing byte; Many/All; trailing empty slots)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const data = try fixtures.makeTestData(alloc, 33_000);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const data2 = try fixtures.makeTestData(alloc, 20_000);
    defer alloc.free(data2);
    const hash2 = Hash.of(data2);

    // Single Get into a store: one trailing byte after a valid response.
    {
        var pair = mock.Pair.init(alloc, io, testNodeId(41), testNodeId(42));
        defer pair.deinit(alloc);
        try fr1StageFrames(alloc, pair, &.{.{ .hash = hash, .data = data }}, 0x00);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try std.testing.expectError(error.UnexpectedData, get.getBlobToStore(alloc, pair.client(), hash, hash, &store, null));
        switch (try store.status(hash)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // Single Get into a sink: the exact error, one abort, zero ends.
    {
        var pair = mock.Pair.init(alloc, io, testNodeId(43), testNodeId(44));
        defer pair.deinit(alloc);
        try fr1StageFrames(alloc, pair, &.{.{ .hash = hash, .data = data }}, 0x7f);
        var sink = Fr1RecordDest{};
        try std.testing.expectError(error.UnexpectedData, get.getBlobToDest(alloc, pair.client(), hash, hash, sink.dest(), null));
        try std.testing.expectEqual(@as(usize, 0), sink.ends);
        try std.testing.expectEqual(@as(usize, 1), sink.aborts);
    }

    // GetMany into a store: trailing byte after the last child keeps the
    // earlier verified child committed and drops the last one.
    {
        var pair = mock.Pair.init(alloc, io, testNodeId(45), testNodeId(46));
        defer pair.deinit(alloc);
        try fr1StageFrames(alloc, pair, &.{
            .{ .hash = hash, .data = data },
            .{ .hash = hash2, .data = data2 },
        }, 0x00);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try std.testing.expectError(error.UnexpectedData, get.getManyToStore(alloc, pair.client(), &.{ hash, hash2 }, &store, null));
        switch (try store.status(hash)) {
            .complete => {},
            else => return error.TestUnexpectedResult,
        }
        switch (try store.status(hash2)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // GetMany with a trailing empty slot still checks response end.
    {
        var pair = mock.Pair.init(alloc, io, testNodeId(47), testNodeId(48));
        defer pair.deinit(alloc);
        try fr1StageFrames(alloc, pair, &.{.{ .hash = hash, .data = data }}, 0x01);
        var range_entries = [_]range_spec.ChunkRangesSeq.Entry{
            .{ .offset = 0, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 1, .spec = range_spec.RangeSpec.empty },
        };
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var sd = get.StoreDest(store_mod.MemStore).init(&store);
        defer sd.deinit();
        try std.testing.expectError(
            error.UnexpectedData,
            get.getManyToDest(alloc, pair.client(), &.{ hash, hash2 }, .{ .entries = &range_entries }, sd.dest(), null),
        );
        switch (try store.status(hash)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // GetAll into a store: trailing byte after the last child keeps the
    // earlier child committed and drops the last one.
    {
        var seq = try @import("hashseq.zig").HashSeq.fromHashes(alloc, &.{ hash, hash2 });
        defer seq.deinit(alloc);
        const seq_hash = Hash.of(seq.bytes);
        var pair = mock.Pair.init(alloc, io, testNodeId(49), testNodeId(50));
        defer pair.deinit(alloc);
        try fr1StageFrames(alloc, pair, &.{
            .{ .hash = seq_hash, .data = seq.bytes },
            .{ .hash = hash, .data = data },
            .{ .hash = hash2, .data = data2 },
        }, 0x00);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try std.testing.expectError(
            error.UnexpectedData,
            get.getAllToStore(alloc, pair.client(), seq_hash, &.{ hash, hash2 }, &store, null),
        );
        switch (try store.status(hash)) {
            .complete => {},
            else => return error.TestUnexpectedResult,
        }
        switch (try store.status(hash2)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // GetAll with a trailing empty child slot still checks response end.
    {
        var seq = try @import("hashseq.zig").HashSeq.fromHashes(alloc, &.{ hash, hash2 });
        defer seq.deinit(alloc);
        const seq_hash = Hash.of(seq.bytes);
        var pair = mock.Pair.init(alloc, io, testNodeId(51), testNodeId(52));
        defer pair.deinit(alloc);
        try fr1StageFrames(alloc, pair, &.{
            .{ .hash = seq_hash, .data = seq.bytes },
            .{ .hash = hash, .data = data },
        }, 0x02);
        var range_entries = [_]range_spec.ChunkRangesSeq.Entry{
            .{ .offset = 0, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 1, .spec = range_spec.RangeSpec.all() },
            .{ .offset = 2, .spec = range_spec.RangeSpec.empty },
        };
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var sd = get.StoreDest(store_mod.MemStore).init(&store);
        defer sd.deinit();
        try std.testing.expectError(
            error.UnexpectedData,
            get.getAllToDest(alloc, pair.client(), seq_hash, &.{ hash, hash2 }, .{ .entries = &range_entries }, sd.dest(), null, 64 * 1024),
        );
        switch (try store.status(hash)) {
            .not_found => {},
            else => return error.TestUnexpectedResult,
        }
    }

    // Positive control: a clean EOF still publishes the last child.
    {
        var pair = mock.Pair.init(alloc, io, testNodeId(53), testNodeId(54));
        defer pair.deinit(alloc);
        try fr1StageFrames(alloc, pair, &.{
            .{ .hash = hash, .data = data },
            .{ .hash = hash2, .data = data2 },
        }, null);
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        try get.getManyToStore(alloc, pair.client(), &.{ hash, hash2 }, &store, null);
        const got = try store.getBytes(alloc, hash2);
        defer alloc.free(got);
        try std.testing.expectEqualSlices(u8, data2, got);
    }
}

const Fr1DelayedFinWorker = struct {
    store: *store_mod.MemStore,
    conn: mock.Connection,
    alloc: std.mem.Allocator,
    hash: Hash,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *Fr1DelayedFinWorker) void {
        get.getBlobToStore(self.alloc, self.conn, self.hash, self.hash, self.store, null) catch |err| {
            self.err = err;
        };
        self.done.store(true, .release);
    }
};

test "blobs-streaming: streaming Get stays pending until the response FIN arrives" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const data = try fixtures.makeTestData(alloc, 9000);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const created = try bao.createOutboard(alloc, data);
    defer if (created.outboard.len > 0) alloc.free(created.outboard);

    const pair = mock.Pair.init(alloc, io, testNodeId(55), testNodeId(56));
    defer pair.deinit(alloc);
    pair.holdSendFin(false);
    {
        const response = try pair.server().openBi();
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, data.len, .little);
        var wbuf: [4096]u8 = undefined;
        var sw = response.send.writer(wbuf[0..]);
        try sw.writer().writeAll(&size_buf);
        try bao.encodeAllToWriter(alloc, sw.writer(), data, created.outboard);
        try response.send.finish(&sw);
    }
    var store = store_mod.MemStore.init(alloc);
    defer store.deinit();
    var worker = Fr1DelayedFinWorker{ .store = &store, .conn = pair.client(), .alloc = alloc, .hash = hash };
    var fut = try io.concurrent(Fr1DelayedFinWorker.run, .{&worker});

    var waited: usize = 0;
    while (waited < 100 and !pair.sendFinWaitStarted(false) and !worker.done.load(.acquire)) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    const pending_before_fin = !worker.done.load(.acquire) and pair.sendFinWaitStarted(false);

    pair.releaseSendFin(false);
    fut.await(io);

    try std.testing.expect(pending_before_fin);
    try std.testing.expect(worker.err == null);
    const got = try store.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);
}

const Fr1LegacyCollectSource = struct {
    data: []const u8,

    fn source(self: *Fr1LegacyCollectSource) downloader_mod.Source {
        return .{ .ptr = self, .vtable = &.{
            .name = nameImpl,
            .has = hasImpl,
            .fetch = fetchImpl,
        } };
    }

    fn nameImpl(_: *anyopaque) []const u8 {
        return "legacy-collecting";
    }

    fn hasImpl(_: *anyopaque, _: Hash) bool {
        return true;
    }

    fn fetchImpl(ptr: *anyopaque, allocator: std.mem.Allocator, _: Hash) downloader_mod.SourceError![]u8 {
        const self: *Fr1LegacyCollectSource = @ptrCast(@alignCast(ptr));
        return allocator.dupe(u8, self.data) catch return error.OutOfMemory;
    }
};

test "blobs-streaming: downloader legacy collecting source propagates destination Closed and OutOfMemory" {
    const alloc = std.testing.allocator;
    const data = "legacy-collecting-destination";
    const hash = Hash.of(data);

    // Closed destination: the store shuts down before run().
    {
        var store = store_mod.MemStore.init(alloc);
        defer store.deinit();
        var src = Fr1LegacyCollectSource{ .data = data };
        const sources = [_]downloader_mod.Source{src.source()};
        var dl = store.blobs().downloader(alloc, &sources);
        defer dl.deinit();
        try dl.queueRequest(hash);
        try store.shutdown();
        try std.testing.expectError(error.Closed, dl.run());
        try std.testing.expectEqual(@as(u64, 1), dl.stats.failed);
        try std.testing.expectEqual(@as(u64, 0), dl.stats.fetched);
    }

    // OutOfMemory destination: the store allocator fails on the landing copy.
    {
        const FailingAllocator = std.testing.FailingAllocator;
        var fail_state = FailingAllocator.init(alloc, .{ .fail_index = 0 });
        var store = store_mod.MemStore.init(fail_state.allocator());
        defer store.deinit();
        var src = Fr1LegacyCollectSource{ .data = data };
        const sources = [_]downloader_mod.Source{src.source()};
        var dl = store.blobs().downloader(alloc, &sources);
        defer dl.deinit();
        try dl.queueRequest(hash);
        try std.testing.expectError(error.OutOfMemory, dl.run());
        try std.testing.expectEqual(@as(u64, 1), dl.stats.failed);
        try std.testing.expectEqual(@as(u64, 0), dl.stats.fetched);
    }
}

const Fr1FailingChunkDest = struct {
    fail_with: get.Error = error.UnexpectedData,
    begins: usize = 0,
    chunks: usize = 0,
    ends: usize = 0,
    aborts: usize = 0,

    fn dest(self: *Fr1FailingChunkDest) get.BlobDest {
        return .{ .ptr = self, .vtable = &.{
            .begin = beginFn,
            .chunk = chunkFn,
            .end = endFn,
            .abort = abortFn,
        } };
    }

    fn beginFn(ptr: *anyopaque, _: usize, _: Hash, _: u64, _: bao.ChunkRanges) get.Error!void {
        const self: *Fr1FailingChunkDest = @ptrCast(@alignCast(ptr));
        self.begins += 1;
    }

    fn chunkFn(ptr: *anyopaque, _: usize, _: u64, _: []const u8) get.Error!void {
        const self: *Fr1FailingChunkDest = @ptrCast(@alignCast(ptr));
        self.chunks += 1;
        return self.fail_with;
    }

    fn endFn(ptr: *anyopaque, _: usize) get.Error!void {
        const self: *Fr1FailingChunkDest = @ptrCast(@alignCast(ptr));
        self.ends += 1;
    }

    fn abortFn(ptr: *anyopaque, _: usize) void {
        const self: *Fr1FailingChunkDest = @ptrCast(@alignCast(ptr));
        self.aborts += 1;
    }
};

test "blobs-streaming: BlobDest callback errors propagate verbatim with one abort and zero ends" {
    const alloc = std.testing.allocator;
    const data = try fixtures.makeTestData(alloc, 40_000);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const created = try bao.createOutboard(alloc, data);
    defer if (created.outboard.len > 0) alloc.free(created.outboard);
    var wire: std.Io.Writer.Allocating = .init(alloc);
    defer wire.deinit();
    var size_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &size_buf, data.len, .little);
    try wire.writer.writeAll(&size_buf);
    try bao.encodeAllToWriter(alloc, &wire.writer, data, created.outboard);

    inline for ([_]get.Error{ error.UnexpectedData, error.LengthMismatch }) |expected| {
        var r: std.Io.Reader = .fixed(wire.written());
        var sink = Fr1FailingChunkDest{ .fail_with = expected };
        try std.testing.expectError(
            expected,
            get.readVerifiedBlobFrameToDest(alloc, &r, hash, bao.ChunkRanges.all(), sink.dest(), 0, null),
        );
        try std.testing.expectEqual(@as(usize, 1), sink.begins);
        try std.testing.expectEqual(@as(usize, 1), sink.chunks);
        try std.testing.expectEqual(@as(usize, 0), sink.ends);
        try std.testing.expectEqual(@as(usize, 1), sink.aborts);
    }
}

// ---------------------------------------------------------------------------
// FR1 cycle D: zero-length bypass (FsStore), bounded missing-sidecar open,
// selectedByteLength interval arithmetic, and FsStore.addBytes publication
// order.
// ---------------------------------------------------------------------------

test "blobs-streaming: FsStore rejects a content file truncated to zero for a nonempty hash and keeps the genuine empty hash" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const root = try freshTmpPath(alloc, io, "blobs-streaming-fs-zero");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    var store = try fs_store_mod.FsStore.open(alloc, io, root);
    defer store.deinit();

    const data = try fixtures.makeTestData(alloc, 1024);
    defer alloc.free(data);
    const hash = try store.addBytes(data);
    try std.testing.expect(hash.eql(Hash.of(data)));

    // Truncate the content file to zero while keeping the (empty) sidecar.
    const hex = hash.toHex();
    const blob_path = try std.fmt.allocPrint(alloc, "{s}/blobs/{s}", .{ root, &hex });
    defer alloc.free(blob_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = blob_path, .data = "" });

    try std.testing.expectError(error.HashMismatch, store.openReader(alloc, hash));
    try std.testing.expectError(error.HashMismatch, store.getBytes(alloc, hash));

    // Positive control: a genuine empty hash is still accepted.
    const empty_hash = try store.addBytes("");
    try std.testing.expect(empty_hash.eql(Hash.of("")));
    {
        var reader = try store.openReader(alloc, empty_hash);
        defer reader.close();
        try std.testing.expectEqual(@as(u64, 0), reader.size());
        var buf: [8]u8 = undefined;
        try std.testing.expectEqual(@as(usize, 0), try reader.read(&buf));
    }
    const empty = try store.getBytes(alloc, empty_hash);
    defer alloc.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
}

test "blobs-streaming: FsStore missing-sidecar open regenerates incrementally with bounded memory" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const size: usize = 64 * 1024 * 1024 + 12_345;
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const root = try freshTmpPath(alloc, io, "blobs-streaming-fs-regen");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};
    const src_path = try std.fmt.allocPrint(alloc, "{s}-src", .{root});
    defer alloc.free(src_path);

    var hasher = std.crypto.hash.Blake3.init(.{});
    {
        const file = try std.Io.Dir.cwd().createFile(io, src_path, .{});
        defer file.close(io);
        var wbuf: [64 * 1024]u8 = undefined;
        var fw = file.writer(io, &wbuf);
        var off: usize = 0;
        var chunk: [64 * 1024]u8 = undefined;
        while (off < size) {
            const n = @min(chunk.len, size - off);
            for (chunk[0..n], 0..) |*b, i| b.* = @intCast((off + i) % 256);
            hasher.update(chunk[0..n]);
            try fw.interface.writeAll(chunk[0..n]);
            off += n;
        }
        try fw.interface.flush();
    }
    var digest: [32]u8 = undefined;
    hasher.final(&digest);
    const hash = Hash.fromBytes(digest);

    var peak = PeakAllocator.init(alloc);
    var store = try fs_store_mod.FsStore.open(peak.allocator(), io, root);
    defer store.deinit();
    const imported = try store.addPath(io, src_path);
    try std.testing.expect(imported.eql(hash));

    const hex = hash.toHex();
    const out_path = try std.fmt.allocPrint(alloc, "{s}/outboards/{s}", .{ root, &hex });
    defer alloc.free(out_path);
    try std.Io.Dir.cwd().deleteFile(io, out_path);

    const baseline = peak.live;
    peak.peak = baseline;
    var reader = try store.openReader(peak.allocator(), hash);
    defer reader.close();
    const open_delta = peak.peak - baseline;
    // Bounded open: the whole 256 KiB outboard is never collected in memory
    // (the leaf-hash metadata alone is ~131 KiB).
    try std.testing.expect(open_delta < 256 * 1024);
    _ = try std.Io.Dir.cwd().statFile(io, out_path, .{});

    var head: [128]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 128), try reader.read(&head));
    for (head, 0..) |b, i| try std.testing.expectEqual(@as(u8, @intCast(i % 256)), b);
    const tail_off = size - 128;
    try reader.seekTo(tail_off);
    var tail: [128]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 128), try reader.read(&tail));
    for (tail, 0..) |b, i| try std.testing.expectEqual(@as(u8, @intCast((tail_off + i) % 256)), b);
}

test "blobs-streaming: selectedByteLength uses bounded interval arithmetic for a huge declared size" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const huge: u64 = 1 << 40;

    const t0 = std.Io.Clock.Timestamp.now(io, .awake);
    const len = try bao.selectedByteLength(alloc, huge, bao.ChunkRanges.all());
    const elapsed_ns = t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
    try std.testing.expectEqual(huge, len);
    try std.testing.expect(elapsed_ns < @as(i96, 100 * std.time.ns_per_ms));

    const first = bao.ChunkRanges{ .boundaries = &.{ 0, 1 } };
    try std.testing.expectEqual(@as(u64, bao.CHUNK_LEN), try bao.selectedByteLength(alloc, huge, first));

    const size: u64 = 3 * 16384 + 12_345;
    const last_chunk = (size + bao.CHUNK_LEN - 1) / bao.CHUNK_LEN - 1;
    const tail = bao.ChunkRanges{ .boundaries = &.{ last_chunk, last_chunk + 1 } };
    try std.testing.expectEqual(size - last_chunk * bao.CHUNK_LEN, try bao.selectedByteLength(alloc, size, tail));
}

test "blobs-streaming: FsStore addBytes publishes content only after the sidecar (failed publication leaves no new hash)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const root = try freshTmpPath(alloc, io, "blobs-streaming-fs-publish");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    var store = try fs_store_mod.FsStore.open(alloc, io, root);
    defer store.deinit();

    const data = "sidecar-fail-publish";
    const hash = Hash.of(data);
    const hex = hash.toHex();
    // Occupy the sidecar destination with a directory so the sidecar rename
    // fails.
    const out_path = try std.fmt.allocPrint(alloc, "{s}/outboards/{s}", .{ root, &hex });
    defer alloc.free(out_path);
    try std.Io.Dir.cwd().createDirPath(io, out_path);

    try std.testing.expectError(error.Io, store.addBytes(data));
    const hashes = try store.listHashes(alloc);
    defer alloc.free(hashes);
    try std.testing.expectEqual(@as(usize, 0), hashes.len);
    switch (try store.status(hash)) {
        .not_found => {},
        else => return error.TestUnexpectedResult,
    }
}

// ---------------------------------------------------------------------------
// FR1 cycle E: large-transfer control assertions (item 12) and the
// independent BLAKE3/BAO non-power tail vector (item 13).
// ---------------------------------------------------------------------------

const wire_controls = @import("wire_controls.zig");
const hazmat = @import("blake3_hazmat.zig");

fn fr1WriteWireFile(alloc: std.mem.Allocator, io: std.Io, path: []const u8, data: []const u8) !void {
    const created = try bao.createOutboard(alloc, data);
    defer if (created.outboard.len > 0) alloc.free(created.outboard);
    const file = try std.Io.Dir.cwd().createFile(io, path, .{});
    defer file.close(io);
    var wbuf: [4096]u8 = undefined;
    var fw = file.writer(io, &wbuf);
    var size_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &size_buf, data.len, .little);
    try fw.interface.writeAll(&size_buf);
    try bao.encodeAllToWriter(alloc, &fw.interface, data, created.outboard);
    try fw.interface.flush();
}

test "blobs-streaming: large wire-file controls require the exact decode error and enforce the peak ceiling" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const root = try freshTmpPath(alloc, io, "blobs-streaming-wire-controls");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    const size: usize = 3 * 16384 + 12_345;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);

    const wire_path = try std.fmt.allocPrint(alloc, "{s}-wire.bin", .{root});
    defer alloc.free(wire_path);
    try fr1WriteWireFile(alloc, io, wire_path, data);
    const wire = try std.Io.Dir.cwd().readFileAlloc(io, wire_path, alloc, .limited(1024 * 1024));
    defer alloc.free(wire);

    // Corrupt: flip the final byte (inside the non-power tail leaf).
    const corrupt_path = try std.fmt.allocPrint(alloc, "{s}-corrupt.bin", .{root});
    defer alloc.free(corrupt_path);
    {
        const corrupt = try alloc.dupe(u8, wire);
        defer alloc.free(corrupt);
        corrupt[corrupt.len - 1] ^= 0x01;
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = corrupt_path, .data = corrupt });
    }
    // Truncated: drop the last 5000 bytes of the tail leaf.
    const trunc_path = try std.fmt.allocPrint(alloc, "{s}-trunc.bin", .{root});
    defer alloc.free(trunc_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = trunc_path, .data = wire[0 .. wire.len - 5000] });

    // Exact expected errors pass and return a bounded peak.
    {
        const store_root = try std.fmt.allocPrint(alloc, "{s}-store-corrupt", .{root});
        defer alloc.free(store_root);
        const peak = try wire_controls.runWireControl(alloc, io, store_root, corrupt_path, hash, error.LeafHashMismatch, 1024 * 1024);
        try std.testing.expect(peak <= 1024 * 1024);
    }
    {
        const store_root = try std.fmt.allocPrint(alloc, "{s}-store-trunc", .{root});
        defer alloc.free(store_root);
        const peak = try wire_controls.runWireControl(alloc, io, store_root, trunc_path, hash, error.EndOfStream, 1024 * 1024);
        try std.testing.expect(peak <= 1024 * 1024);
    }
    // An unrelated error (e.g. OutOfMemory substituted for the decoder error)
    // must NOT be accepted as verification evidence.
    {
        const store_root = try std.fmt.allocPrint(alloc, "{s}-store-wrong", .{root});
        defer alloc.free(store_root);
        try std.testing.expectError(
            error.ControlWrongError,
            wire_controls.runWireControl(alloc, io, store_root, corrupt_path, hash, error.OutOfMemory, 1024 * 1024),
        );
    }
    // The control peak ceiling is enforced.
    {
        const store_root = try std.fmt.allocPrint(alloc, "{s}-store-peak", .{root});
        defer alloc.free(store_root);
        try std.testing.expectError(
            error.ControlMemoryExceeded,
            wire_controls.runWireControl(alloc, io, store_root, corrupt_path, hash, error.LeafHashMismatch, 0),
        );
    }
}

// FR3 item 2: the large interop gate's corrupt/truncated controls are produced
// by `wire_controls.copyWire`. This local test encodes a >64 KiB blob with the
// Zig encoder, writes the wire file, produces both controls through the same
// `copyWire` helper the gate uses, and runs them through the production
// Frame->StoreDest(FsStore) path — peer-independent, so it runs in a local
// step instead of only on the CI host.
test "blobs-streaming: wire_controls.copyWire corrupt and truncated large-blob controls fail closed" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    const root = try freshTmpPath(alloc, io, "blobs-streaming-copywire-controls");
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    // Larger than one copy buffer (>64 KiB) and a non-power tail.
    const size: usize = 128 * 1024 + 12_345;
    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);

    const wire_path = try std.fmt.allocPrint(alloc, "{s}-wire.bin", .{root});
    defer alloc.free(wire_path);
    try fr1WriteWireFile(alloc, io, wire_path, data);
    const wire_len = (try std.Io.Dir.cwd().statFile(io, wire_path, .{})).size;

    const corrupt_path = try std.fmt.allocPrint(alloc, "{s}-corrupt.bin", .{root});
    defer alloc.free(corrupt_path);
    const trunc_path = try std.fmt.allocPrint(alloc, "{s}-trunc.bin", .{root});
    defer alloc.free(trunc_path);
    try wire_controls.copyWire(io, wire_path, corrupt_path, null, 8 + (wire_len - 8) / 2);
    try wire_controls.copyWire(io, wire_path, trunc_path, 8 + (wire_len - 8) / 2, null);

    {
        const store_root = try std.fmt.allocPrint(alloc, "{s}-store-corrupt", .{root});
        defer alloc.free(store_root);
        const peak = try wire_controls.runWireControl(
            alloc,
            io,
            store_root,
            corrupt_path,
            hash,
            error.LeafHashMismatch,
            1024 * 1024,
        );
        try std.testing.expect(peak <= 1024 * 1024);
    }
    {
        const store_root = try std.fmt.allocPrint(alloc, "{s}-store-trunc", .{root});
        defer alloc.free(store_root);
        const peak = try wire_controls.runWireControl(
            alloc,
            io,
            store_root,
            trunc_path,
            hash,
            error.EndOfStream,
            1024 * 1024,
        );
        try std.testing.expect(peak <= 1024 * 1024);
    }
}

test "blobs-streaming: independent BLAKE3/BAO non-power tail vector (61497 bytes, non-zero offset)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        io,
        "vectors/blobs-streaming/bao-tail-61497.txt",
        alloc,
        .limited(64 * 1024),
    );
    defer alloc.free(raw);

    var size: usize = 0;
    var root_hex: []const u8 = "";
    var outboard_hex: []const u8 = "";
    var cv_right_hex: []const u8 = "";
    var cv_tail_hex: []const u8 = "";
    var cv_tail_left_hex: []const u8 = "";
    var cv_tail_right_hex: []const u8 = "";
    var lines = std.mem.splitScalar(u8, raw, '\n');
    while (lines.next()) |line_raw| {
        const line = std.mem.trim(u8, line_raw, " \r\t");
        if (line.len == 0 or line[0] == '#') continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse continue;
        const field_name = line[0..eq];
        const value = line[eq + 1 ..];
        if (std.mem.eql(u8, field_name, "size")) {
            size = try std.fmt.parseInt(usize, value, 10);
        } else if (std.mem.eql(u8, field_name, "root")) {
            root_hex = value;
        } else if (std.mem.eql(u8, field_name, "outboard")) {
            outboard_hex = value;
        } else if (std.mem.eql(u8, field_name, "cv_right_32_61")) {
            cv_right_hex = value;
        } else if (std.mem.eql(u8, field_name, "cv_tail_48_61")) {
            cv_tail_hex = value;
        } else if (std.mem.eql(u8, field_name, "cv_tail_left_48_56")) {
            cv_tail_left_hex = value;
        } else if (std.mem.eql(u8, field_name, "cv_tail_right_56_61")) {
            cv_tail_right_hex = value;
        }
    }
    try std.testing.expectEqual(@as(usize, 3 * 16384 + 12_345), size);
    try std.testing.expect(root_hex.len == 64);
    try std.testing.expectEqual(@as(usize, 3 * 64 * 2), outboard_hex.len);

    const expected_root = try fixtures.hexToBytesAlloc(alloc, root_hex);
    defer alloc.free(expected_root);
    const expected_outboard = try fixtures.hexToBytesAlloc(alloc, outboard_hex);
    defer alloc.free(expected_outboard);
    const expected_right = try fixtures.hexToBytesAlloc(alloc, cv_right_hex);
    defer alloc.free(expected_right);
    const expected_tail = try fixtures.hexToBytesAlloc(alloc, cv_tail_hex);
    defer alloc.free(expected_tail);
    const expected_tail_left = try fixtures.hexToBytesAlloc(alloc, cv_tail_left_hex);
    defer alloc.free(expected_tail_left);
    const expected_tail_right = try fixtures.hexToBytesAlloc(alloc, cv_tail_right_hex);
    defer alloc.free(expected_tail_right);

    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);

    // Whole-blob root matches the independently generated value.
    try std.testing.expectEqualSlices(u8, expected_root, &Hash.of(data).bytes);

    // Canonical outboard bytes match the independently generated outboard.
    const created = try bao.createOutboard(alloc, data);
    defer if (created.outboard.len > 0) alloc.free(created.outboard);
    try std.testing.expectEqualSlices(u8, expected_root, &created.root.bytes);
    try std.testing.expectEqualSlices(u8, expected_outboard, created.outboard);

    // Subtree CVs: the non-root non-power tail at non-zero offset (the exact
    // regression the old hashSubtree got wrong).
    const right_cv = hazmat.hashSubtree(32, data[32 * bao.CHUNK_LEN ..], false);
    try std.testing.expectEqualSlices(u8, expected_right, &right_cv);
    const tail_cv = hazmat.hashSubtree(48, data[48 * bao.CHUNK_LEN ..], false);
    try std.testing.expectEqualSlices(u8, expected_tail, &tail_cv);
    const tail_left_cv = hazmat.hashSubtree(48, data[48 * bao.CHUNK_LEN .. 56 * bao.CHUNK_LEN], false);
    try std.testing.expectEqualSlices(u8, expected_tail_left, &tail_left_cv);
    const tail_right_cv = hazmat.hashSubtree(56, data[56 * bao.CHUNK_LEN ..], false);
    try std.testing.expectEqualSlices(u8, expected_tail_right, &tail_right_cv);

    // The wire built from the pinned outboard decodes and re-verifies.
    var wire: std.Io.Writer.Allocating = .init(alloc);
    defer wire.deinit();
    try bao.encodeAllToWriter(alloc, &wire.writer, data, created.outboard);
    var r: std.Io.Reader = .fixed(wire.written());
    var count: CountChunkSink = .{};
    try bao.decodeVerifiedToChunkSink(alloc, created.root, size, &r, bao.ChunkRanges.all(), count.sink());
    try std.testing.expectEqual(@as(u64, size), count.bytes);
}

// ---------------------------------------------------------------------------
// FR2 cycle: real-QUIC loopback >64 MiB streaming get (Zig provider -> Zig
// streaming getter into FsStore over the product's real engine). Reproduces
// the CI `blobs-large-interop` failure that only appears on a real transport
// with a >64 MiB payload.
// ---------------------------------------------------------------------------

const endpoint_mod = @import("../endpoint.zig");
const addr_mod = @import("../addr.zig");
const provider_mod = @import("provider.zig");

const fr2_blobs_alpn: [:0]const u8 = "/iroh-bytes/4";
const fr2_large_size: usize = 64 * 1024 * 1024 + 12_345;

const Fr2LoopbackProvider = struct {
    alloc: std.mem.Allocator,
    io: std.Io,
    ep: *endpoint_mod.Endpoint,
    hash: Hash,
    src_path: []const u8,
    size: u64,
    outboard: []const u8,
    err: ?anyerror = null,

    fn run(self: *Fr2LoopbackProvider) void {
        self.runInner() catch |err| {
            self.err = err;
        };
    }

    fn runInner(self: *Fr2LoopbackProvider) !void {
        const conn = try self.ep.accept();
        const file = try std.Io.Dir.cwd().openFile(self.io, self.src_path, .{});
        defer file.close(self.io);
        var rbuf: [64 * 1024]u8 = undefined;
        var fr = file.reader(self.io, &rbuf);
        const host: provider_mod.Provider = .{};
        try host.serveBlobFromReader(self.alloc, conn, self.hash, &fr.interface, self.size, self.outboard);
        // Provider lifecycle: the sender must NOT send CONNECTION_CLOSE while
        // the receiver may still be draining the response. A sender's
        // CONNECTION_CLOSE can discard data received but not yet delivered to
        // the receiving application (noq `Connection::close` docs). Wait for
        // the receiver to close the connection: the next accept BiStream
        // returns a transport error once the peer closes.
        if (conn.acceptBi()) |_| {} else |_| {}
    }
};

test "blobs-streaming: real QUIC loopback >64 MiB get into FsStore streams with bounded memory" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const size = fr2_large_size;
    try std.Io.Dir.cwd().createDirPath(io, "zig-cache/tmp");
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const base_root = try std.fmt.allocPrint(alloc, "zig-cache/tmp/blobs-streaming-loopback-large-{d}", .{nonce});
    defer alloc.free(base_root);
    defer std.Io.Dir.cwd().deleteTree(io, base_root) catch {};
    try std.Io.Dir.cwd().createDirPath(io, base_root);
    const src_path = try std.fmt.allocPrint(alloc, "{s}/src.bin", .{base_root});
    defer alloc.free(src_path);
    const store_root = try std.fmt.allocPrint(alloc, "{s}/store", .{base_root});
    defer alloc.free(store_root);

    const data = try fixtures.makeTestData(alloc, size);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const created = try bao.createOutboard(alloc, data);
    defer if (created.outboard.len > 0) alloc.free(created.outboard);
    if (!created.root.eql(hash)) return error.TestUnexpectedResult;
    {
        const file = try std.Io.Dir.cwd().createFile(io, src_path, .{});
        defer file.close(io);
        var wbuf: [64 * 1024]u8 = undefined;
        var fw = file.writer(io, &wbuf);
        try fw.interface.writeAll(data);
        try fw.interface.flush();
    }

    const server_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xF1} ** 32),
        .alpns = &.{fr2_blobs_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    defer server_ep.deinit();
    const client_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xF2} ** 32),
        .alpns = &.{fr2_blobs_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    defer client_ep.deinit();

    var provider = Fr2LoopbackProvider{
        .alloc = alloc,
        .io = io,
        .ep = server_ep,
        .hash = hash,
        .src_path = src_path,
        .size = size,
        .outboard = created.outboard,
    };
    var serve_future = try io.concurrent(Fr2LoopbackProvider.run, .{&provider});
    var serve_awaited = false;
    errdefer if (!serve_awaited) {
        serve_future.cancel(io);
    };

    var remote_addr = try addr_mod.EndpointAddr.fromParts(alloc, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
    defer remote_addr.deinit(alloc);
    const client_conn = try client_ep.connect(remote_addr, fr2_blobs_alpn);
    var conn_closed = false;
    defer if (!conn_closed) client_conn.closeDefault();

    var peak = PeakAllocator.init(alloc);
    var store = try fs_store_mod.FsStore.open(peak.allocator(), io, store_root);
    defer store.deinit();
    const baseline = peak.live;

    get.getBlobToStore(peak.allocator(), client_conn, hash, hash, &store, null) catch |err| {
        client_conn.closeDefault();
        conn_closed = true;
        serve_future.await(io);
        serve_awaited = true;
        return err;
    };
    // The receiver has drained the response; close the connection so the
    // provider's wait-for-peer-close accept unblocks (a provider never closes
    // first: its CONNECTION_CLOSE could discard undelivered data).
    client_conn.closeDefault();
    conn_closed = true;
    serve_awaited = true;
    serve_future.await(io);
    if (provider.err) |perr| return perr;
    try std.testing.expect(peak.peak - baseline < 1024 * 1024);

    var store_reader = try store.openReader(alloc, hash);
    defer store_reader.close();
    try std.testing.expectEqual(@as(u64, size), store_reader.size());
    var buf: [64 * 1024]u8 = undefined;
    var off: usize = 0;
    while (off < size) {
        const n = try store_reader.read(&buf);
        if (n == 0) return error.TestUnexpectedResult;
        for (buf[0..n], 0..) |b, i| {
            if (b != @as(u8, @intCast((off + i) % 256))) return error.TestUnexpectedResult;
        }
        off += n;
    }
}
