//! Bounded address-text parsing.
//!
//! Zig 0.16's `std.Io.net.Ip6Address.parse` stores `text.len` in a `u8` when
//! it sees a `%` scope separator after a digit (`lib/std/Io/net.zig`,
//! `text_i = @intCast(text.len)`). A text over 255 bytes therefore stops a
//! safety-checked build and is undefined behaviour without checks. Text from
//! outside reaches it through `IpAddress.parse` and `parseLiteral` (LOCATION
//! answers, router answers, URLs, records, configuration, the C interface).
//!
//! Refuse anything longer than 64 bytes before calling std. The longest legal
//! address text with a scope and a port is 63 bytes: a full IPv6 address (39)
//! plus "%" (1) plus a 15-byte interface name (15) plus brackets (2), ":" (1)
//! and a 5-digit port (5) — 39 + 1 + 15 + 2 + 1 + 5 = 63.
//!
//! The refusal uses the same error std returns for malformed address text:
//! `error.ParseFailed` for `parse`, `error.InvalidAddress` for `parseLiteral`.

const std = @import("std");
const net = std.Io.net;

pub const max_text_len: usize = 64;

/// Parse a bare address (`parse`) with a length bound.
pub fn parse(text: []const u8, port: u16) !net.IpAddress {
    if (text.len > max_text_len) return error.ParseFailed;
    return net.IpAddress.parse(text, port);
}

/// Parse an address literal, which may carry a port, with a length bound.
pub fn parseLiteral(text: []const u8) net.IpAddress.ParseLiteralError!net.IpAddress {
    if (text.len > max_text_len) return error.InvalidAddress;
    return net.IpAddress.parseLiteral(text);
}

const testing = std.testing;

test "net-faults: ip text parse refuses 300 bytes past a scope" {
    const text = "::1%" ++ "a" ** 301;
    try testing.expectEqual(@as(usize, 305), text.len);
    try testing.expectError(error.ParseFailed, parse(text, 0));
}

test "net-faults: ip text parseLiteral refuses 300 bytes past a scope" {
    const text = "[::1%" ++ "a" ** 301 ++ "]:1";
    try testing.expectEqual(@as(usize, 309), text.len);
    try testing.expectError(error.InvalidAddress, parseLiteral(text));
}

test "net-faults: ip text 64 bytes reaches std and 65 is refused" {
    // Longest legal unscoped IPv6 text (39) + "%" (1) + a 24-byte scope = 64.
    const at64 = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%" ++ "0123456789abcdef01234567";
    try testing.expectEqual(@as(usize, 64), at64.len);
    // std's pure parser cannot resolve a scope: UnresolvedScope, never the
    // length refusal ParseFailed.
    try testing.expectError(error.UnresolvedScope, parse(at64, 0));
    const at65 = at64 ++ "a";
    try testing.expectEqual(@as(usize, 65), at65.len);
    try testing.expectError(error.ParseFailed, parse(at65, 0));
}

test "net-faults: ip text legal full IPv6 with scope is not refused by length" {
    // Longest legal literal: full IPv6 (39) + "%" (1) + 15-byte interface name
    // (15) + brackets (2) + ":" (1) + 5-digit port (5) = 63 bytes.
    const literal = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%0123456789abcde]:65535";
    try testing.expectEqual(@as(usize, 63), literal.len);
    try testing.expectError(error.InvalidAddress, parseLiteral(literal));
    const bare = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff%0123456789abcde";
    try testing.expectEqual(@as(usize, 55), bare.len);
    try testing.expectError(error.UnresolvedScope, parse(bare, 0));
    const full = try parse("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", 65535);
    const all_ones: [16]u8 = @splat(0xff);
    try testing.expectEqualSlices(u8, &all_ones, &full.ip6.bytes);
    try testing.expectEqual(@as(u16, 65535), full.ip6.port);
}
