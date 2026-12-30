//! DocTicket wire (S8).
//!
//! `iroh-docs/src/ticket.rs` @ 091e8cac: postcard
//! `TicketWireFormat::Variant0(DocTicket { capability, nodes })` then
//! `"doc"` + lowercase base32-nopad. Nodes must be non-empty on decode.
//! Multi-node tickets use `decodeEndpointAddrPrefix` (consumed-bytes cursor);
//! the encoder is unchanged.

const std = @import("std");
const addr = @import("../addr.zig");
const key = @import("../key.zig");
const endpoint_ticket = @import("../ticket.zig");
const docs_keys = @import("keys.zig");

pub const NamespaceSecret = docs_keys.NamespaceSecret;
pub const NamespaceId = docs_keys.NamespaceId;
pub const Error = endpoint_ticket.Error || error{ EmptyNodes, UnknownCapability };

pub const CapabilityKind = enum { write, read };

pub const Capability = union(enum) {
    write: NamespaceSecret,
    read: NamespaceId,

    pub fn id(self: Capability) NamespaceId {
        return switch (self) {
            .write => |s| s.id(),
            .read => |nid| nid,
        };
    }

    pub fn kind(self: Capability) CapabilityKind {
        return switch (self) {
            .write => .write,
            .read => .read,
        };
    }
};

pub const DocTicket = struct {
    capability: Capability,
    nodes: []const addr.EndpointAddr,

    pub fn encodeBytes(self: DocTicket, out: []u8) Error![]u8 {
        if (self.nodes.len == 0) return error.EmptyNodes;
        var index: usize = 0;
        try writeU8(out, &index, 0); // Variant0
        switch (self.capability) {
            .write => |s| {
                try writeU8(out, &index, 0);
                try writeBytes(out, &index, &s.toBytes());
            },
            .read => |nid| {
                try writeU8(out, &index, 1);
                try writeBytes(out, &index, &nid.bytes);
            },
        }
        try writeVarint(out, &index, self.nodes.len);
        for (self.nodes) |n| {
            const rest = try endpoint_ticket.encodeEndpointAddr(n, out[index..]);
            index += rest.len;
        }
        return out[0..index];
    }

    pub fn decodeBytes(allocator: std.mem.Allocator, bytes: []const u8) Error!DocTicket {
        if (bytes.len < 2) return error.EndOfStream;
        if (bytes[0] != 0) return error.UnsupportedVariant;
        var index: usize = 1;
        const cap_tag = try readU8(bytes, &index);
        if (index + 32 > bytes.len) return error.EndOfStream;
        var raw: [32]u8 = undefined;
        @memcpy(&raw, bytes[index..][0..32]);
        index += 32;
        const capability: Capability = switch (cap_tag) {
            0 => .{ .write = .fromBytes(raw) },
            1 => .{ .read = .fromBytes(raw) },
            else => return error.UnknownCapability,
        };
        const count = try readVarint(bytes, &index);
        if (count == 0) return error.EmptyNodes;
        var list: std.ArrayList(addr.EndpointAddr) = .empty;
        errdefer {
            for (list.items) |*n| if (n.owned) n.deinit(allocator);
            list.deinit(allocator);
        }
        var i: usize = 0;
        while (i < count) : (i += 1) {
            const decoded = try endpoint_ticket.decodeEndpointAddrPrefix(allocator, bytes[index..]);
            index += decoded.consumed;
            try list.append(allocator, decoded.addr);
        }
        if (index != bytes.len) return error.InvalidEncoding;
        return .{
            .capability = capability,
            .nodes = try list.toOwnedSlice(allocator),
        };
    }

    pub fn deinit(self: *DocTicket, allocator: std.mem.Allocator) void {
        for (self.nodes) |*n| {
            var node = n.*;
            if (node.owned) node.deinit(allocator);
        }
        allocator.free(self.nodes);
        self.* = undefined;
    }

    pub fn encodeString(self: DocTicket, allocator: std.mem.Allocator) Error![]u8 {
        var buf: [512]u8 = undefined;
        const bytes = try self.encodeBytes(&buf);
        const b32_max = (bytes.len * 8 + 4) / 5;
        const b32 = try allocator.alloc(u8, b32_max);
        defer allocator.free(b32);
        const n = try endpoint_ticket.base32NoPadEncode(bytes, b32);
        for (b32[0..n]) |*c| c.* = std.ascii.toLower(c.*);
        return std.fmt.allocPrint(allocator, "doc{s}", .{b32[0..n]}) catch error.OutOfMemory;
    }

    pub fn decodeString(allocator: std.mem.Allocator, s: []const u8) Error!DocTicket {
        if (!std.mem.startsWith(u8, s, "doc")) return error.InvalidEncoding;
        const rest = s[3..];
        const upper = try allocator.alloc(u8, rest.len);
        defer allocator.free(upper);
        for (rest, 0..) |c, i| upper[i] = std.ascii.toUpper(c);
        const raw_max = (rest.len * 5 + 7) / 8;
        const raw = try allocator.alloc(u8, raw_max);
        defer allocator.free(raw);
        const n = try endpoint_ticket.base32NoPadDecode(upper, raw);
        return decodeBytes(allocator, raw[0..n]);
    }
};

fn writeU8(out: []u8, index: *usize, value: u8) Error!void {
    if (index.* >= out.len) return error.BufferTooSmall;
    out[index.*] = value;
    index.* += 1;
}

fn writeBytes(out: []u8, index: *usize, bytes: []const u8) Error!void {
    if (index.* + bytes.len > out.len) return error.BufferTooSmall;
    @memcpy(out[index.*..][0..bytes.len], bytes);
    index.* += bytes.len;
}

fn writeVarint(out: []u8, index: *usize, value: usize) Error!void {
    var v = value;
    while (true) {
        const byte: u8 = @truncate(v & 0x7f);
        v >>= 7;
        if (v == 0) {
            try writeU8(out, index, byte);
            return;
        }
        try writeU8(out, index, byte | 0x80);
    }
}

fn readU8(bytes: []const u8, index: *usize) Error!u8 {
    if (index.* >= bytes.len) return error.EndOfStream;
    const b = bytes[index.*];
    index.* += 1;
    return b;
}

fn readVarint(bytes: []const u8, index: *usize) Error!usize {
    // Accumulate in u64 so `<< shift` is legal on every usize width; a 32-bit
    // target rejects `usize << u6` (shift type is u5). Cast down at the end.
    var result: u64 = 0;
    var shift: u6 = 0;
    while (true) {
        const byte = try readU8(bytes, index);
        result |= @as(u64, byte & 0x7f) << shift;
        if (byte & 0x80 == 0) {
            return std.math.cast(usize, result) orelse return error.VarintOverflow;
        }
        if (shift >= 63) return error.VarintOverflow;
        shift += 7;
    }
}

const testing = std.testing;

test "doc ticket matches rust ticket.rs test_ticket_base32" {
    const hex = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
    var id_bytes: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&id_bytes, hex);
    const node_id = try key.PublicKey.fromBytes(id_bytes);
    const ns = NamespaceId.fromBytes(id_bytes);
    const node = addr.EndpointAddr.new(node_id);
    const ticket = DocTicket{
        .capability = .{ .read = ns },
        .nodes = &.{node},
    };

    var buf: [128]u8 = undefined;
    const encoded = try ticket.encodeBytes(&buf);
    const expected = parseHexdump(
        \\00
        \\01
        \\ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6
        \\01
        \\ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6
        \\00
    );
    try testing.expectEqualSlices(u8, &expected, encoded);

    const s = try ticket.encodeString(testing.allocator);
    defer testing.allocator.free(s);
    try testing.expect(std.mem.startsWith(u8, s, "doc"));
    var decoded = try DocTicket.decodeString(testing.allocator, s);
    defer decoded.deinit(testing.allocator);
    try testing.expect(decoded.capability == .read);
    try testing.expect(decoded.capability.id().eql(ns));
    try testing.expectEqual(@as(usize, 1), decoded.nodes.len);
    try testing.expect(decoded.nodes[0].id.eql(node_id));
}

// rust iroh-docs DocTicket::to_string() of a 2-node Read ticket (no addrs).
// Produced against iroh-docs @ 091e8cac. A wrong alphabet or a
// full-slice node decode (second node → InvalidEncoding) goes RED.
const rust_doc_ticket_2node =
    "docaaa24wh7razsigwifvx7oyiqi3wwpnihfukcywenabr6sqwzu5kqfnqcvzmp7cbteqnmqllp65qrarxnm62qoliufrmi2add5fbntj2vak3abp3j52muinjl3e7hacdsefl746ggda7ckpljtyixosqfhlugme6haa";

test "doc ticket rust 2-node string round-trips" {
    const hex_a = "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6";
    const hex_b = "bf69ee9944352bd93e7008722157fe78c6183e253d699e11774a053ae86613c7";
    var id_a: [32]u8 = undefined;
    var id_b: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&id_a, hex_a);
    _ = try std.fmt.hexToBytes(&id_b, hex_b);
    const node_a = try key.PublicKey.fromBytes(id_a);
    const node_b = try key.PublicKey.fromBytes(id_b);
    const ns = NamespaceId.fromBytes(id_a);

    var decoded = try DocTicket.decodeString(testing.allocator, rust_doc_ticket_2node);
    defer decoded.deinit(testing.allocator);
    try testing.expect(decoded.capability == .read);
    try testing.expect(decoded.capability.id().eql(ns));
    try testing.expectEqual(@as(usize, 2), decoded.nodes.len);
    try testing.expect(decoded.nodes[0].id.eql(node_a));
    try testing.expect(decoded.nodes[1].id.eql(node_b));

    const encoded = try decoded.encodeString(testing.allocator);
    defer testing.allocator.free(encoded);
    try testing.expectEqualStrings(rust_doc_ticket_2node, encoded);
}

test "doc ticket rust string alphabet mutation does not match the pin" {
    const mutated = blk: {
        const copy = try testing.allocator.dupe(u8, rust_doc_ticket_2node);
        copy[3] = if (copy[3] == 'a') 'b' else 'a';
        break :blk copy;
    };
    defer testing.allocator.free(mutated);
    try testing.expect(!std.mem.eql(u8, mutated, rust_doc_ticket_2node));

    if (DocTicket.decodeString(testing.allocator, mutated)) |decoded| {
        var ticket = decoded;
        defer ticket.deinit(testing.allocator);
        const back = try ticket.encodeString(testing.allocator);
        defer testing.allocator.free(back);
        try testing.expect(!std.mem.eql(u8, back, rust_doc_ticket_2node));
    } else |_| {}
}

fn parseHexdump(s: []const u8) [68]u8 {
    var out: [68]u8 = undefined;
    var n: usize = 0;
    var i: usize = 0;
    while (i < s.len) {
        const c = s[i];
        if (std.ascii.isHex(c)) {
            const hi = std.fmt.charToDigit(c, 16) catch unreachable;
            const lo = std.fmt.charToDigit(s[i + 1], 16) catch unreachable;
            out[n] = @intCast((hi << 4) | lo);
            n += 1;
            i += 2;
        } else {
            i += 1;
        }
    }
    std.debug.assert(n == 68);
    return out;
}
