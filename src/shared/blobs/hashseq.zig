//! Concatenated 32-byte hashes (iroh `HashSeq`).

const std = @import("std");
const Hash = @import("../hash.zig").Hash;

pub const Error = error{InvalidHashSeq};

/// A sequence of 32-byte hashes.
///
/// Ownership is explicit: `fromBytes` borrows, `fromHashes` owns. `deinit` frees
/// only the owned backing store. Call `release` to take unique ownership of an
/// owned buffer (deinit becomes a no-op).
pub const HashSeq = struct {
    bytes: []const u8,
    owned_storage: ?[]u8 = null,

    /// Validate borrowed bytes as a sequence of complete 32-byte hashes.
    pub fn fromBytes(bytes: []const u8) Error!HashSeq {
        if (bytes.len % 32 != 0) return error.InvalidHashSeq;
        return .{ .bytes = bytes };
    }

    pub fn fromHashes(allocator: std.mem.Allocator, hashes: []const Hash) !HashSeq {
        const bytes_len = try std.math.mul(usize, hashes.len, 32);
        const bytes = try allocator.alloc(u8, bytes_len);
        for (hashes, 0..) |h, i| @memcpy(bytes[i * 32 ..][0..32], &h.bytes);
        return .{ .bytes = bytes, .owned_storage = bytes };
    }

    pub fn len(self: HashSeq) usize {
        return self.bytes.len / 32;
    }

    pub fn get(self: HashSeq, i: usize) ?Hash {
        if (i >= self.len()) return null;
        var out: [32]u8 = undefined;
        @memcpy(&out, self.bytes[i * 32 ..][0..32]);
        return Hash.fromBytes(out);
    }

    /// Transfer unique ownership of the backing bytes. After this, `deinit` is a
    /// no-op. Borrowed sequences return the original slice unchanged.
    pub fn release(self: *HashSeq) []const u8 {
        const bytes = self.bytes;
        self.owned_storage = null;
        self.bytes = &.{};
        return bytes;
    }

    pub fn deinit(self: *HashSeq, allocator: std.mem.Allocator) void {
        if (self.owned_storage) |owned| allocator.free(owned);
        self.* = undefined;
    }
};

test "HashSeq get slices 32-byte chunks" {
    const alloc = std.testing.allocator;
    const h0 = Hash.of("a");
    const h1 = Hash.of("b");
    var seq = try HashSeq.fromHashes(alloc, &.{ h0, h1 });
    defer seq.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 2), seq.len());
    try std.testing.expect(seq.get(0).?.eql(h0));
    try std.testing.expect(seq.get(1).?.eql(h1));
    try std.testing.expect(seq.get(2) == null);
}

test "HashSeq validates complete hash bytes" {
    inline for ([_]usize{ 0, 32, 64 }) |n| {
        const valid = [_]u8{0} ** n;
        var seq = try HashSeq.fromBytes(&valid);
        try std.testing.expectEqual(n / 32, seq.len());
        seq.deinit(std.testing.allocator);
    }
    inline for ([_]usize{ 1, 31, 33, 63, 65 }) |n| {
        const invalid = [_]u8{0} ** n;
        try std.testing.expectError(error.InvalidHashSeq, HashSeq.fromBytes(&invalid));
    }
}

test "HashSeq fromBytes deinit does not free borrowed storage" {
    const alloc = std.testing.allocator;
    const buf = try alloc.dupe(u8, &([_]u8{0} ** 32));
    defer alloc.free(buf);
    var seq = try HashSeq.fromBytes(buf);
    seq.deinit(alloc);
}

test "HashSeq release transfers unique ownership" {
    const alloc = std.testing.allocator;
    var seq = try HashSeq.fromHashes(alloc, &.{Hash.of("a")});
    const bytes = seq.release();
    defer alloc.free(@constCast(bytes));
    seq.deinit(alloc);
    try std.testing.expectEqual(@as(usize, 32), bytes.len);
}
