//! Seekable readers over complete blobs.
//!
//! MemReader borrows the store's immutable ref-counted stored allocation (no
//! duplicate; the blob stays alive across store remove/GC until the reader
//! closes). FsReader streams from the durable content file with positional
//! reads and verifies every 16 KiB block it touches against the persisted
//! canonical outboard bound to the content-addressed hash; open is metadata
//! only (no whole-file read/hash), so corruption is detected on the first read
//! that touches the corrupt block (or a full-range read).

const std = @import("std");
const Hash = @import("../hash.zig").Hash;
const bao = @import("bao.zig");
const hazmat = @import("blake3_hazmat.zig");
const metrics_mod = @import("metrics.zig");
const types = @import("types.zig");

pub const Error = types.Error;

/// Reference-counted immutable blob buffer shared between store entries and
/// borrowed readers. No copy is made; remove/GC drops the store reference while
/// live readers keep the bytes valid until `release`.
pub const BlobRef = struct {
    allocator: std.mem.Allocator,
    refs: std.atomic.Value(u32),
    data: []u8,

    pub fn create(allocator: std.mem.Allocator, owned: []u8) Error!*BlobRef {
        const self = allocator.create(BlobRef) catch return error.OutOfMemory;
        self.* = .{
            .allocator = allocator,
            .refs = std.atomic.Value(u32).init(1),
            .data = owned,
        };
        return self;
    }

    pub fn retain(self: *BlobRef) void {
        _ = self.refs.fetchAdd(1, .monotonic);
    }

    pub fn release(self: *BlobRef) void {
        if (self.refs.fetchSub(1, .acq_rel) == 1) {
            const allocator = self.allocator;
            allocator.free(self.data);
            allocator.destroy(self);
        }
    }
};

pub const MemReader = struct {
    allocator: std.mem.Allocator,
    blob: *BlobRef,
    pos: usize,

    pub fn size(self: *const MemReader) u64 {
        return self.blob.data.len;
    }

    pub fn position(self: *const MemReader) u64 {
        return self.pos;
    }

    /// Read up to `buf.len` bytes from the current position; returns the
    /// number of bytes read (0 at end).
    pub fn read(self: *MemReader, buf: []u8) Error!usize {
        const n = @min(buf.len, self.blob.data.len - self.pos);
        @memcpy(buf[0..n], self.blob.data[self.pos .. self.pos + n]);
        self.pos += n;
        return n;
    }

    pub fn seekTo(self: *MemReader, offset: u64) Error!void {
        if (offset > self.blob.data.len) return error.NotFound;
        self.pos = @intCast(offset);
    }

    /// Read from the current position to the end.
    pub fn readToEnd(self: *MemReader, allocator: std.mem.Allocator) Error![]u8 {
        const out = allocator.dupe(u8, self.blob.data[self.pos..]) catch return error.OutOfMemory;
        self.pos = self.blob.data.len;
        return out;
    }

    pub fn close(self: *MemReader) void {
        self.blob.release();
        self.* = undefined;
    }
};

const BLOCK_BYTES: usize = bao.CHUNK_LEN << bao.IROH_BLOCK_CHUNK_LOG;

pub const FsReader = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    file: std.Io.File,
    blob_size: u64,
    pos: u64,
    /// One verified leaf hash per 16 KiB block (single-block blobs carry the
    /// root hash in entry 0). Metadata only: no content copy.
    leaf_hashes: [][32]u8,
    metrics: *metrics_mod.Metrics,

    pub fn size(self: *const FsReader) u64 {
        return self.blob_size;
    }

    pub fn position(self: *const FsReader) u64 {
        return self.pos;
    }

    fn verifyBlock(self: *FsReader, block_index: usize, bytes: []const u8) Error!void {
        const blocks = self.leaf_hashes.len;
        const start_chunk: u64 = @as(u64, @intCast(block_index)) << @intCast(bao.IROH_BLOCK_CHUNK_LOG);
        const actual = hazmat.hashSubtree(start_chunk, bytes, blocks == 1);
        if (!std.mem.eql(u8, &self.leaf_hashes[block_index], &actual)) {
            _ = self.metrics.integrity_errors.fetchAdd(1, .monotonic);
            return error.HashMismatch;
        }
    }

    /// Read up to `buf.len` bytes from the current position; returns the
    /// number of bytes read (0 at end). Every 16 KiB block touched is verified
    /// against the persisted outboard hash before its bytes are returned.
    pub fn read(self: *FsReader, buf: []u8) Error!usize {
        if (self.pos >= self.blob_size) return 0;
        const want: usize = @intCast(@min(buf.len, self.blob_size - self.pos));
        if (want == 0) return 0;
        var block_buf: [BLOCK_BYTES]u8 = undefined;
        var copied: usize = 0;
        while (copied < want) {
            const cur = self.pos + copied;
            const block_index_u64 = cur / BLOCK_BYTES;
            const block_index: usize = @intCast(block_index_u64);
            if (block_index >= self.leaf_hashes.len) return error.Io;
            const block_off = block_index_u64 * BLOCK_BYTES;
            const block_len: usize = @intCast(@min(@as(u64, BLOCK_BYTES), self.blob_size - block_off));
            const got = self.file.readPositionalAll(self.io, block_buf[0..block_len], block_off) catch return error.Io;
            if (got != block_len) return error.Io;
            try self.verifyBlock(block_index, block_buf[0..block_len]);
            const within: usize = @intCast(cur - block_off);
            const take = @min(want - copied, block_len - within);
            @memcpy(buf[copied..][0..take], block_buf[within..][0..take]);
            copied += take;
        }
        self.pos += copied;
        return copied;
    }

    pub fn seekTo(self: *FsReader, offset: u64) Error!void {
        if (offset > self.blob_size) return error.NotFound;
        self.pos = offset;
    }

    /// Read from the current position to the end.
    pub fn readToEnd(self: *FsReader, allocator: std.mem.Allocator) Error![]u8 {
        const remaining: usize = std.math.cast(usize, self.blob_size - self.pos) orelse return error.OutOfMemory;
        const out = allocator.alloc(u8, remaining) catch return error.OutOfMemory;
        errdefer allocator.free(out);
        var off: usize = 0;
        while (off < remaining) {
            const n = try self.read(out[off..]);
            if (n == 0) return error.Io;
            off += n;
        }
        return out;
    }

    pub fn close(self: *FsReader) void {
        self.file.close(self.io);
        self.allocator.free(self.leaf_hashes);
        self.* = undefined;
    }
};

test "mem reader reads, seeks, and bounds" {
    const alloc = std.testing.allocator;
    const MemStore = @import("store.zig").MemStore;
    var store = MemStore.init(alloc);
    defer store.deinit();

    const hash = try store.addBytes("reader-seek-content");
    var reader = try store.openReader(alloc, hash);
    defer reader.close();

    try std.testing.expectEqual(@as(u64, "reader-seek-content".len), reader.size());
    var buf: [6]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 6), try reader.read(&buf));
    try std.testing.expectEqualStrings("reader", buf[0..6]);

    try reader.seekTo(7);
    try std.testing.expectEqual(@as(u64, 7), reader.position());
    try std.testing.expectEqual(@as(usize, 6), try reader.read(&buf));
    try std.testing.expectEqualStrings("seek-c", buf[0..6]);

    try reader.seekTo(0);
    const all = try reader.readToEnd(alloc);
    defer alloc.free(all);
    try std.testing.expectEqualStrings("reader-seek-content", all);

    try std.testing.expectError(error.NotFound, reader.seekTo(1000));
    try std.testing.expectEqual(error.NotFound, store.openReader(alloc, Hash.of("absent")));
}

test "fs reader streams from disk with seek and lazy block verification" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const path = try std.fmt.allocPrint(allocator, "zig-cache/tmp/blobs-fs-reader-{d}", .{nonce});
    defer allocator.free(path);
    defer std.Io.Dir.cwd().deleteTree(io, path) catch {};

    var store = try @import("fs_store.zig").FsStore.open(allocator, io, path);
    defer store.deinit();

    const content = "durable-reader-bytes";
    const hash = try store.addBytes(content);
    var reader = try store.openReader(allocator, hash);
    try std.testing.expectEqual(@as(u64, content.len), reader.size());

    var buf: [7]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 7), try reader.read(&buf));
    try std.testing.expectEqualStrings("durable", buf[0..7]);
    try reader.seekTo(8);
    const rest = try reader.readToEnd(allocator);
    defer allocator.free(rest);
    try std.testing.expectEqualStrings("reader-bytes", rest);
    try std.testing.expectEqual(@as(usize, 0), try reader.read(&buf));
    reader.close();

    // Tampered content: open is metadata-only (succeeds); the first read that
    // touches the corrupt block fails with HashMismatch and counts integrity.
    const hex = hash.toHex();
    const blob_path = try std.fmt.allocPrint(allocator, "{s}/blobs/{s}", .{ path, &hex });
    defer allocator.free(blob_path);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = blob_path, .data = "tampered-reader!!" });
    var tampered = try store.openReader(allocator, hash);
    defer tampered.close();
    try std.testing.expectError(error.HashMismatch, tampered.read(&buf));
    try std.testing.expectEqual(@as(u64, 1), store.metrics().integrity_errors);
}
