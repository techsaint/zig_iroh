//! BE u32 length prefix + postcard body over std.Io.
const std = @import("std");

pub const Error = error{
    EndOfStream,
    MessageTooLarge,
    OutOfMemory,
    ReadFailed,
    WriteFailed,
};

pub fn writeFrame(writer: *std.Io.Writer, body: []const u8) Error!void {
    try writeFrameLimited(writer, body, std.math.maxInt(u32));
}

/// Inclusive-max read bound matching iroh-gossip `read_lp`
/// (`iroh-gossip/src/net/util.rs`: `if size > max_message_size`).
/// `len == max` is ACCEPTED; `len == max+1` is rejected.
/// Do not share this with the write predicate — iroh is deliberately asymmetric.
pub fn exceedsReadMax(len: usize, max_message_size: usize) bool {
    return len > max_message_size;
}

/// Exclusive-max write bound matching iroh-gossip `write_frame`
/// (`iroh-gossip/src/net/util.rs`: `if len >= max_message_size`).
/// `len == max` is REJECTED. The u32-prefix check is write-only (read length is a u32).
pub fn exceedsWriteMax(len: usize, max_message_size: usize) bool {
    return len >= max_message_size or len > std.math.maxInt(u32);
}

pub fn writeFrameLimited(writer: *std.Io.Writer, body: []const u8, max_message_size: usize) Error!void {
    if (exceedsWriteMax(body.len, max_message_size)) return error.MessageTooLarge;
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(body.len), .big);
    try writer.writeAll(&hdr);
    try writer.writeAll(body);
    try writer.flush();
}

fn readExact(reader: *std.Io.Reader, buf: []u8) Error!void {
    var off: usize = 0;
    while (off < buf.len) {
        const n = try reader.readSliceShort(buf[off..]);
        if (n == 0) return error.EndOfStream;
        off += n;
    }
}

pub fn readFrame(
    reader: *std.Io.Reader,
    allocator: std.mem.Allocator,
    max_message_size: usize,
) Error![]u8 {
    var hdr: [4]u8 = undefined;
    try readExact(reader, &hdr);
    const len: usize = @intCast(std.mem.readInt(u32, &hdr, .big));
    if (exceedsReadMax(len, max_message_size)) return error.MessageTooLarge;
    const buf = try allocator.alloc(u8, len);
    errdefer allocator.free(buf);
    try readExact(reader, buf);
    return buf;
}

fn craftFrame(comptime n: usize) [4 + n]u8 {
    var raw: [4 + n]u8 = undefined;
    std.mem.writeInt(u32, raw[0..4], @intCast(n), .big);
    @memset(raw[4..], 1);
    return raw;
}

test "frame round-trip" {
    const alloc = std.testing.allocator;
    var out_buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    try writeFrame(&w, &[_]u8{ 0x01, 0x01 });
    const written = w.buffered();
    try std.testing.expectEqual(@as(usize, 6), written.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 2, 0x01, 0x01 }, written);

    var r: std.Io.Reader = .fixed(written);
    const body = try readFrame(&r, alloc, 4096);
    defer alloc.free(body);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x01 }, body);
}

test "F2: writeFrameLimited rejects oversize bodies before writing" {
    var out_buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);

    try std.testing.expectError(error.MessageTooLarge, writeFrameLimited(&w, &[_]u8{ 1, 2, 3 }, 2));
    try std.testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "writeFrameLimited matches iroh write_frame exclusive-max" {
    var out_buf: [16]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);

    try std.testing.expectError(error.MessageTooLarge, writeFrameLimited(&w, &[_]u8{ 1, 2 }, 2));
    try std.testing.expectEqual(@as(usize, 0), w.buffered().len);
}

test "iroh read_lp is inclusive-max; write_frame is exclusive-max" {
    const alloc = std.testing.allocator;
    const max: usize = 8;
    const under = [_]u8{1} ** 7;
    const exact = [_]u8{1} ** 8;
    const over = craftFrame(9);

    try std.testing.expect(!exceedsReadMax(max - 1, max));
    try std.testing.expect(!exceedsReadMax(max, max));
    try std.testing.expect(exceedsReadMax(max + 1, max));
    try std.testing.expect(!exceedsWriteMax(max - 1, max));
    try std.testing.expect(exceedsWriteMax(max, max));
    try std.testing.expect(exceedsWriteMax(max + 1, max));

    {
        var out_buf: [32]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_buf);
        try writeFrameLimited(&w, &under, max);
        try std.testing.expectEqual(@as(usize, 4 + under.len), w.buffered().len);

        var r: std.Io.Reader = .fixed(w.buffered());
        const body = try readFrame(&r, alloc, max);
        defer alloc.free(body);
        try std.testing.expectEqualSlices(u8, &under, body);
    }
    {
        var out_buf: [32]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out_buf);
        try std.testing.expectError(error.MessageTooLarge, writeFrameLimited(&w, &exact, max));
        try std.testing.expectEqual(@as(usize, 0), w.buffered().len);
    }
    {
        const raw = craftFrame(8);
        var r: std.Io.Reader = .fixed(&raw);
        const body = try readFrame(&r, alloc, max);
        defer alloc.free(body);
        try std.testing.expectEqualSlices(u8, &exact, body);
    }
    {
        var r: std.Io.Reader = .fixed(&over);
        try std.testing.expectError(error.MessageTooLarge, readFrame(&r, alloc, max));
    }
}

test "mixed-max: sender max > receiver max, body == receiver.max is accepted on read" {
    const alloc = std.testing.allocator;
    const sender_max: usize = 8192;
    const receiver_max: usize = 4096;
    const body = [_]u8{0xab} ** 4096;

    var out_buf: [4 + 4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    try writeFrameLimited(&w, &body, sender_max);
    const written = w.buffered();
    try std.testing.expectEqual(@as(usize, 4 + receiver_max), written.len);

    var r: std.Io.Reader = .fixed(written);
    const got = try readFrame(&r, alloc, receiver_max);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, &body, got);

    // Discriminator: a shared exclusive-max (`len >= max`) on read would reject this
    // frame (4096 >= 4096). iroh `read_lp` uses `size > max`, so len == receiver.max
    // must be accepted. A sender with the receiver's max would refuse to emit it.
    try std.testing.expect(exceedsWriteMax(receiver_max, receiver_max));
    try std.testing.expect(!exceedsReadMax(receiver_max, receiver_max));
}
