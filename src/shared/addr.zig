//! Endpoint addressing — where to reach an iroh endpoint.
//!
//! Mirrors iroh's `EndpointAddr { id, addrs: BTreeSet<TransportAddr> }`
//! shape while using Zig-owned slices instead of a tree container. Builders
//! sort and deduplicate so stored addresses have deterministic BTreeSet-like
//! order. `NodeAddr` remains a temporary alias for callers that have not yet
//! renamed their transport-facing type.

const std = @import("std");
const key = @import("key.zig");
const fixtures = @import("iroh_base_fixtures.zig");
const uts46 = @import("uts46.zig");

const net = std.Io.net;

pub const AddrError = error{
    InvalidRelayUrl,
    InvalidCustomAddr,
    CustomAddrTooShort,
    OutOfMemory,
};

pub const RelayUrl = struct {
    text: []const u8,
    owned: bool = false,

    /// Parse and canonicalize a relay URL, matching iroh's observed
    /// `RelayUrl::from_str` (url crate 2.5.8): scheme is lowercased, host is
    /// emitted in iroh's canonical form (legacy-IPv4 rewrite, IDNA A-label,
    /// IPv6 RFC 5952 compression), the default port is elided, an empty path
    /// becomes "/" on special schemes, `\` is a path separator on special schemes, dot-segments
    /// are resolved (RFC 3986 §5.2.4), and query/fragment/userinfo pass through.
    /// Rejects missing scheme, empty authority, invalid ports, and malformed
    /// hosts a live iroh peer rejects. Whitespace is rejected (Zig-must-reject
    /// vs the url crate's `\t\r\n` strip). Pinned by the `relay_url` fixtures
    /// and the live-crate differential.
    pub fn parse(allocator: std.mem.Allocator, value: []const u8) AddrError!RelayUrl {
        return .{ .text = try canonicalRelayUrl(allocator, value), .owned = true };
    }

    /// Wrap already-canonical (or otherwise trusted) text without copying.
    /// Does not validate: untrusted input must go through `parse` /
    /// `borrowedValid` / `parseDialRelayUrl` so the WHATWG accept/reject set
    /// is enforced before a value is stored or dialed.
    pub fn borrowed(value: []const u8) RelayUrl {
        return .{ .text = value, .owned = false };
    }

    /// Validate `value` with the same accept/reject set as `parse`, then wrap
    /// the original slice without taking ownership. Prefer `parse` when the
    /// stored text should be the canonical form.
    pub fn borrowedValid(allocator: std.mem.Allocator, value: []const u8) AddrError!RelayUrl {
        const canon = try canonicalRelayUrl(allocator, value);
        allocator.free(canon);
        return .{ .text = value, .owned = false };
    }

    pub fn clone(self: RelayUrl, allocator: std.mem.Allocator) AddrError!RelayUrl {
        return .{ .text = try allocator.dupe(u8, self.text), .owned = true };
    }

    /// L6 T2-20: resets the receiver to empty/non-owned so a repeated deinit
    /// is harmless (frees exactly once).
    pub fn deinit(self: *RelayUrl, allocator: std.mem.Allocator) void {
        if (self.owned) allocator.free(self.text);
        self.* = .{ .text = "", .owned = false };
    }

    pub fn eql(self: RelayUrl, other: RelayUrl) bool {
        return std.mem.eql(u8, self.text, other.text);
    }

    pub fn asString(self: RelayUrl) []const u8 {
        return self.text;
    }
};

fn defaultPortForScheme(scheme: []const u8) ?u16 {
    if (std.mem.eql(u8, scheme, "http") or std.mem.eql(u8, scheme, "ws")) return 80;
    if (std.mem.eql(u8, scheme, "https") or std.mem.eql(u8, scheme, "wss")) return 443;
    if (std.mem.eql(u8, scheme, "ftp")) return 21;
    return null;
}

fn isSpecialScheme(scheme: []const u8) bool {
    return std.mem.eql(u8, scheme, "http") or
        std.mem.eql(u8, scheme, "https") or
        std.mem.eql(u8, scheme, "ws") or
        std.mem.eql(u8, scheme, "wss") or
        std.mem.eql(u8, scheme, "ftp") or
        std.mem.eql(u8, scheme, "file");
}

fn isForbiddenHostCodePoint(c: u8) bool {
    return switch (c) {
        // WHATWG forbidden domain code points = glyphless (C0 + space + DEL)
        // plus `%#/:<>?@[\]^|`. `%` is class 2: percent-decoded `%` (`%25`)
        // is rejected by url 2.5.8 / idna AsciiDenyList::URL.
        0x00...0x1F, 0x7F, ' ', '#', '%', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|' => true,
        else => false,
    };
}

fn isOpaqueForbiddenHostChar(c: u8) bool {
    return switch (c) {
        0x00, '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|' => true,
        else => false,
    };
}

/// Canonical host text matching url 2.5.8 `Host::parse` + `Display`:
/// IPv6 RFC 5952 compression, IPv4 dotted-decimal rewrite, IDNA A-label.
fn canonicalizeRelayHost(allocator: std.mem.Allocator, scheme: []const u8, host: []const u8) ![]u8 {
    if (host[0] == '[') {
        if (host.len < 2 or host[host.len - 1] != ']') return error.InvalidRelayUrl;
        const pieces = parseIpv6Addr(host[1 .. host.len - 1]) orelse return error.InvalidRelayUrl;
        return fmtIpv6Host(allocator, pieces);
    }
    if (!isSpecialScheme(scheme)) {
        for (host) |c| {
            if (isOpaqueForbiddenHostChar(c)) return error.InvalidRelayUrl;
        }
        const out = try allocator.alloc(u8, host.len);
        for (host, out) |c, *d| d.* = std.ascii.toLower(c);
        return out;
    }
    const decoded = if (std.mem.indexOfScalar(u8, host, '%') == null)
        host
    else
        try percentDecodeHost(allocator, host);
    defer if (decoded.ptr != host.ptr) allocator.free(decoded);
    const ascii = try domainToAscii(allocator, decoded);
    if (ascii.len == 0) {
        allocator.free(ascii);
        return error.InvalidRelayUrl;
    }
    if (hostEndsInANumber(ascii)) {
        const ip = parseIpv4Addr(ascii) orelse {
            allocator.free(ascii);
            return error.InvalidRelayUrl;
        };
        allocator.free(ascii);
        return fmtIpv4(allocator, ip);
    }
    return ascii;
}

fn percentDecodeHost(allocator: std.mem.Allocator, host: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < host.len) {
        if (host[i] == '%') {
            if (i + 2 >= host.len) return error.InvalidRelayUrl;
            const hi = hexNibble(host[i + 1]) orelse return error.InvalidRelayUrl;
            const lo = hexNibble(host[i + 2]) orelse return error.InvalidRelayUrl;
            try out.append(allocator, (hi << 4) | lo);
            i += 3;
        } else {
            try out.append(allocator, host[i]);
            i += 1;
        }
    }
    return out.toOwnedSlice(allocator);
}

fn hexNibble(c: u8) ?u8 {
    return switch (c) {
        '0'...'9' => c - '0',
        'a'...'f' => c - 'a' + 10,
        'A'...'F' => c - 'A' + 10,
        else => null,
    };
}

/// url 2.5.8 `idna::domain_to_ascii_from_cow(..., AsciiDenyList::URL)`:
/// full UTS46 (Unicode 16.0 map + NFC + validity) matching idna 1.1.0 /
/// idna_adapter 1.2.2 / ICU4X 2.2.0. Mapping runs BEFORE ends-in-a-number.
fn domainToAscii(allocator: std.mem.Allocator, decoded: []const u8) ![]u8 {
    return uts46.domainToAscii(allocator, decoded);
}

/// url 2.5.8 `parse_ipv4number` outcome:
/// `.value` = `Ok(Some(n))`; `.overflow` = `Ok(None)` (valid digits, does not
/// fit u32 — still "a number"); `.invalid` = `Err` (not a number).
const Ipv4Number = union(enum) {
    value: u32,
    overflow,
    invalid,
};

/// WHATWG ends-in-a-number checker (url 2.5.8 `ends_in_a_number`).
/// Overflow of a hex/octal/decimal last label is `.is_ok()` in url 2.5.8
/// (`Ok(None)`), so it COUNTS as ends-in-a-number and IPv4-or-domain fails.
fn hostEndsInANumber(input: []const u8) bool {
    var parts = std.mem.splitBackwardsScalar(u8, input, '.');
    const last_or_empty = parts.next() orelse return false;
    const last = if (last_or_empty.len == 0) (parts.next() orelse return false) else last_or_empty;
    if (last.len > 0) {
        var all_digits = true;
        for (last) |c| {
            if (!std.ascii.isDigit(c)) {
                all_digits = false;
                break;
            }
        }
        if (all_digits) return true;
    }
    return parseIpv4Number(last) != .invalid;
}

fn parseIpv4Number(input: []const u8) Ipv4Number {
    if (input.len == 0) return .invalid;
    var s = input;
    var radix: u8 = 10;
    if (s.len >= 2 and s[0] == '0' and (s[1] == 'x' or s[1] == 'X')) {
        s = s[2..];
        radix = 16;
    } else if (s.len >= 2 and s[0] == '0') {
        s = s[1..];
        radix = 8;
    }
    if (s.len == 0) return .{ .value = 0 };
    const valid = switch (radix) {
        8 => blk: {
            for (s) |c| {
                if (c < '0' or c > '7') break :blk false;
            }
            break :blk true;
        },
        10 => blk: {
            for (s) |c| {
                if (!std.ascii.isDigit(c)) break :blk false;
            }
            break :blk true;
        },
        16 => blk: {
            for (s) |c| {
                if (!std.ascii.isHex(c)) break :blk false;
            }
            break :blk true;
        },
        else => false,
    };
    if (!valid) return .invalid;
    const n = std.fmt.parseUnsigned(u32, s, radix) catch |err| switch (err) {
        error.Overflow => return .overflow,
        error.InvalidCharacter => return .invalid,
    };
    return .{ .value = n };
}

fn parseIpv4Addr(input: []const u8) ?u32 {
    var parts_buf: [8][]const u8 = undefined;
    var n: usize = 0;
    var start: usize = 0;
    for (input, 0..) |c, i| {
        if (c == '.') {
            if (n >= parts_buf.len) return null;
            parts_buf[n] = input[start..i];
            n += 1;
            start = i + 1;
        }
    }
    if (n >= parts_buf.len) return null;
    parts_buf[n] = input[start..];
    n += 1;
    if (n > 0 and parts_buf[n - 1].len == 0) n -= 1;
    if (n == 0 or n > 4) return null;
    var numbers: [4]u32 = undefined;
    for (parts_buf[0..n], 0..) |part, i| {
        numbers[i] = switch (parseIpv4Number(part)) {
            .value => |v| v,
            .overflow, .invalid => return null,
        };
    }
    const last = numbers[n - 1];
    const last_max: u32 = switch (n) {
        1 => std.math.maxInt(u32),
        2 => 0x00FF_FFFF,
        3 => 0x0000_FFFF,
        4 => 0x0000_00FF,
        else => return null,
    };
    if (last > last_max) return null;
    for (numbers[0 .. n - 1]) |x| {
        if (x > 255) return null;
    }
    // url 2.5.8: last number is the low-order bytes; earlier numbers fill
    // octets from the left. `127.1` → 127.0.0.1, `0xffffffff` → 255.255.255.255.
    var ipv4: u32 = last;
    for (numbers[0 .. n - 1], 0..) |part, counter| {
        ipv4 += part << @intCast(8 * (3 - counter));
    }
    return ipv4;
}

fn fmtIpv4(allocator: std.mem.Allocator, addr: u32) ![]u8 {
    return std.fmt.allocPrint(allocator, "{d}.{d}.{d}.{d}", .{
        addr >> 24,
        (addr >> 16) & 0xff,
        (addr >> 8) & 0xff,
        addr & 0xff,
    });
}

/// WHATWG IPv6 parser (url 2.5.8 `parse_ipv6addr`). Zone IDs and IPvFuture fail.
fn parseIpv6Addr(input: []const u8) ?[8]u16 {
    if (input.len < 2) return null;
    var pieces = [_]u16{0} ** 8;
    var piece_pointer: usize = 0;
    var compress_pointer: ?usize = null;
    var i: usize = 0;
    var is_ip_v4 = false;

    if (input[0] == ':') {
        if (input[1] != ':') return null;
        i = 2;
        piece_pointer = 1;
        compress_pointer = 1;
    }

    while (i < input.len) {
        if (piece_pointer == 8) return null;
        if (input[i] == ':') {
            if (compress_pointer != null) return null;
            i += 1;
            piece_pointer += 1;
            compress_pointer = piece_pointer;
            continue;
        }
        const start = i;
        const end = @min(input.len, start + 4);
        var value: u16 = 0;
        while (i < end) {
            const digit = hexNibble(input[i]) orelse break;
            value = value *% 0x10 + digit;
            i += 1;
        }
        if (i < input.len) {
            switch (input[i]) {
                '.' => {
                    if (i == start) return null;
                    i = start;
                    if (piece_pointer > 6) return null;
                    is_ip_v4 = true;
                },
                ':' => {
                    i += 1;
                    if (i == input.len) return null;
                },
                else => return null,
            }
        }
        if (is_ip_v4) break;
        pieces[piece_pointer] = value;
        piece_pointer += 1;
    }

    if (is_ip_v4) {
        if (piece_pointer > 6) return null;
        var numbers_seen: usize = 0;
        while (i < input.len) {
            if (numbers_seen > 0) {
                if (numbers_seen < 4 and i < input.len and input[i] == '.') {
                    i += 1;
                } else return null;
            }
            var ipv4_piece: ?u16 = null;
            while (i < input.len) {
                const c = input[i];
                if (c < '0' or c > '9') break;
                const digit: u16 = c - '0';
                if (ipv4_piece) |cur| {
                    if (cur == 0) return null; // no leading zero
                    const next = cur * 10 + digit;
                    if (next > 255) return null;
                    ipv4_piece = next;
                } else {
                    ipv4_piece = digit;
                }
                i += 1;
            }
            const v = ipv4_piece orelse return null;
            pieces[piece_pointer] = pieces[piece_pointer] *% 0x100 + v;
            numbers_seen += 1;
            if (numbers_seen == 2 or numbers_seen == 4) piece_pointer += 1;
        }
        if (numbers_seen != 4) return null;
    }

    if (i < input.len) return null;

    if (compress_pointer) |cp| {
        var swaps = piece_pointer - cp;
        piece_pointer = 7;
        while (swaps > 0) {
            const tmp = pieces[piece_pointer];
            pieces[piece_pointer] = pieces[cp + swaps - 1];
            pieces[cp + swaps - 1] = tmp;
            swaps -= 1;
            piece_pointer -= 1;
        }
    } else if (piece_pointer != 8) {
        return null;
    }
    return pieces;
}

/// url 2.5.8 `write_ipv6`: lowercase hex, longest zero run compressed (`::`),
/// lone zeroes kept. IPv4-mapped tails are hex (`[::ffff:7f00:1]`).
fn fmtIpv6Host(allocator: std.mem.Allocator, pieces: [8]u16) ![]u8 {
    var compress_start: isize = -1;
    var compress_len: isize = -1;
    var start: isize = -1;
    var i: isize = 0;
    while (i < 8) : (i += 1) {
        if (pieces[@intCast(i)] == 0) {
            if (start < 0) start = i;
        } else {
            if (start >= 0) {
                const length = i - start;
                if (length > compress_len) {
                    compress_start = start;
                    compress_len = length;
                }
            }
            start = -1;
        }
    }
    if (start >= 0) {
        const length = 8 - start;
        if (length > compress_len) {
            compress_start = start;
            compress_len = length;
        }
    }
    if (compress_len < 2) {
        compress_start = -1;
        compress_len = -2;
    }
    const compress_end: isize = if (compress_start >= 0) compress_start + compress_len else -2;

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.append(allocator, '[');
    var idx: isize = 0;
    while (idx < 8) {
        if (idx == compress_start) {
            try out.append(allocator, ':');
            if (idx == 0) try out.append(allocator, ':');
            if (compress_end < 8) {
                idx = compress_end;
            } else {
                break;
            }
        }
        try out.print(allocator, "{x}", .{pieces[@intCast(idx)]});
        if (idx < 7) try out.append(allocator, ':');
        idx += 1;
    }
    try out.append(allocator, ']');
    return out.toOwnedSlice(allocator);
}

fn canonicalRelayUrl(allocator: std.mem.Allocator, value: []const u8) ![]u8 {
    if (value.len == 0) return error.InvalidRelayUrl;
    // The Rust url crate is more lenient here (it strips \t\r\n); iroh relay
    // URLs never carry them, so the port rejects instead of silently rewriting.
    if (std.mem.indexOfAny(u8, value, " \t\r\n") != null) return error.InvalidRelayUrl;

    const scheme_end = std.mem.indexOf(u8, value, "://") orelse return error.InvalidRelayUrl;
    const scheme_raw = value[0..scheme_end];
    if (scheme_raw.len == 0) return error.InvalidRelayUrl;
    if (!std.ascii.isAlphabetic(scheme_raw[0])) return error.InvalidRelayUrl;
    const scheme = try allocator.alloc(u8, scheme_raw.len);
    defer allocator.free(scheme);
    for (scheme_raw, scheme) |c, *d| {
        if (!std.ascii.isAlphanumeric(c) and c != '+' and c != '-' and c != '.')
            return error.InvalidRelayUrl;
        d.* = std.ascii.toLower(c);
    }

    const rest = value[scheme_end + 3 ..];
    // Special schemes treat `\` as a path separator (url 2.5.8 parse_host),
    // so `foo\bar.com` is host=foo path=/bar.com — not a host reject (class 6).
    const special = isSpecialScheme(scheme);
    const authority_len = (if (special)
        std.mem.indexOfAny(u8, rest, "/?#\\")
    else
        std.mem.indexOfAny(u8, rest, "/?#")) orelse rest.len;
    const authority = rest[0..authority_len];
    if (authority.len == 0) return error.InvalidRelayUrl;
    const tail = rest[authority_len..];

    // userinfo: the LAST '@' delimits it (userinfo itself may not hold a raw '@').
    const hostport = if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at|
        authority[at + 1 ..]
    else
        authority;
    const userinfo = if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at|
        authority[0 .. at + 1]
    else
        "";

    var host: []const u8 = undefined;
    var port_text: ?[]const u8 = null;
    if (hostport.len > 0 and hostport[0] == '[') {
        // IP literal: keep the bracketed form (lowercased), optional :port after.
        const close = std.mem.indexOfScalar(u8, hostport, ']') orelse return error.InvalidRelayUrl;
        host = hostport[0 .. close + 1];
        if (close + 1 < hostport.len) {
            if (hostport[close + 1] != ':') return error.InvalidRelayUrl;
            port_text = hostport[close + 2 ..];
        }
    } else {
        const colons = std.mem.count(u8, hostport, ":");
        if (colons > 1) return error.InvalidRelayUrl; // bare IPv6 must be bracketed
        if (std.mem.indexOfScalar(u8, hostport, ':')) |colon| {
            host = hostport[0..colon];
            port_text = hostport[colon + 1 ..];
        } else {
            host = hostport;
        }
    }
    if (host.len == 0) return error.InvalidRelayUrl;
    const canon_host = try canonicalizeRelayHost(allocator, scheme, host);
    defer allocator.free(canon_host);

    var port: ?u16 = null;
    if (port_text) |text| {
        if (text.len > 0) {
            for (text) |c| {
                if (!std.ascii.isDigit(c)) return error.InvalidRelayUrl;
            }
            const parsed = std.fmt.parseUnsigned(u32, text, 10) catch return error.InvalidRelayUrl;
            if (parsed > 65535) return error.InvalidRelayUrl;
            const p: u16 = @intCast(parsed);
            // The url crate elides the scheme's default port.
            if (defaultPortForScheme(scheme)) |def| {
                if (p != def) port = p;
            } else {
                port = p;
            }
        }
    }

    // path / query / fragment split.
    const frag_start = std.mem.indexOfScalar(u8, tail, '#') orelse tail.len;
    const query_start = std.mem.indexOfScalar(u8, tail[0..frag_start], '?') orelse frag_start;
    const path_raw = tail[0..query_start];
    const suffix = tail[query_start..]; // "?query" and/or "#fragment", verbatim

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, scheme);
    try out.appendSlice(allocator, "://");
    // H2: url 2.5.8 percent-encodes `@` inside userinfo (`user:p@ss@host`
    // serializes as `user:p%40ss@host`). The last `@` is the delimiter.
    if (userinfo.len > 0) {
        const body = userinfo[0 .. userinfo.len - 1];
        for (body) |c| {
            if (c == '@') {
                try out.appendSlice(allocator, "%40");
            } else {
                try out.append(allocator, c);
            }
        }
        try out.append(allocator, '@');
    }
    try out.appendSlice(allocator, canon_host);
    if (port) |p| {
        try out.append(allocator, ':');
        try out.print(allocator, "{d}", .{p});
    }
    if (path_raw.len == 0) {
        // Special schemes always have a path of at least "/"; others keep
        // the empty path (url 2.5.8 / WHATWG cannot-be-a-base vs special).
        if (special) try out.append(allocator, '/');
    } else {
        const path_src = if (special and std.mem.indexOfScalar(u8, path_raw, '\\') != null)
            try rewriteSpecialPathSeps(allocator, path_raw)
        else
            path_raw;
        defer if (path_src.ptr != path_raw.ptr) allocator.free(path_src);
        const path = try removeDotSegments(allocator, path_src);
        defer allocator.free(path);
        try out.appendSlice(allocator, path);
    }
    try out.appendSlice(allocator, suffix);
    return out.toOwnedSlice(allocator);
}

/// Dial-path view of a relay URL: host/port/TLS extracted from the same
/// WHATWG accept/reject set as `RelayUrl.parse`. http(s) map to ws(s) the
/// way iroh does at connect time; default ports fill when canonical form
/// elides them. IPv6 host is returned without brackets so `IpAddress.parse`
/// can consume it.
pub const DialRelayTarget = struct {
    host: []u8,
    port: u16,
    tls: bool,

    pub fn deinit(self: DialRelayTarget, allocator: std.mem.Allocator) void {
        allocator.free(self.host);
    }
};

pub fn parseDialRelayUrl(allocator: std.mem.Allocator, value: []const u8) AddrError!DialRelayTarget {
    const canon = try canonicalRelayUrl(allocator, value);
    defer allocator.free(canon);

    const scheme_end = std.mem.indexOf(u8, canon, "://") orelse return error.InvalidRelayUrl;
    const scheme = canon[0..scheme_end];
    const tls = if (std.mem.eql(u8, scheme, "http") or std.mem.eql(u8, scheme, "ws"))
        false
    else if (std.mem.eql(u8, scheme, "https") or std.mem.eql(u8, scheme, "wss"))
        true
    else
        return error.InvalidRelayUrl;

    const rest = canon[scheme_end + 3 ..];
    const authority_len = std.mem.indexOfAny(u8, rest, "/?#") orelse rest.len;
    const authority = rest[0..authority_len];
    if (authority.len == 0) return error.InvalidRelayUrl;
    const hostport = if (std.mem.lastIndexOfScalar(u8, authority, '@')) |at|
        authority[at + 1 ..]
    else
        authority;

    var host_src: []const u8 = undefined;
    var port_text: ?[]const u8 = null;
    if (hostport.len > 0 and hostport[0] == '[') {
        const close = std.mem.indexOfScalar(u8, hostport, ']') orelse return error.InvalidRelayUrl;
        host_src = hostport[1..close];
        if (close + 1 < hostport.len) {
            if (hostport[close + 1] != ':') return error.InvalidRelayUrl;
            port_text = hostport[close + 2 ..];
        }
    } else if (std.mem.indexOfScalar(u8, hostport, ':')) |colon| {
        host_src = hostport[0..colon];
        port_text = hostport[colon + 1 ..];
    } else {
        host_src = hostport;
    }
    if (host_src.len == 0) return error.InvalidRelayUrl;

    const port: u16 = if (port_text) |text| blk: {
        if (text.len == 0) break :blk if (tls) @as(u16, 443) else @as(u16, 80);
        const parsed = std.fmt.parseUnsigned(u32, text, 10) catch return error.InvalidRelayUrl;
        if (parsed > 65535) return error.InvalidRelayUrl;
        break :blk @intCast(parsed);
    } else if (tls) 443 else 80;

    return .{
        .host = try allocator.dupe(u8, host_src),
        .port = port,
        .tls = tls,
    };
}

fn rewriteSpecialPathSeps(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    const out = try allocator.dupe(u8, path);
    for (out) |*c| {
        if (c.* == '\\') c.* = '/';
    }
    return out;
}

/// RFC 3986 §5.2.4 dot-segment removal, as the Rust url crate applies to paths.
fn removeDotSegments(allocator: std.mem.Allocator, path: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var input = path;
    while (input.len > 0) {
        if (std.mem.startsWith(u8, input, "../")) {
            input = input[3..];
        } else if (std.mem.startsWith(u8, input, "./")) {
            input = input[2..];
        } else if (std.mem.startsWith(u8, input, "/./")) {
            input = input[2..]; // replace "/." with "/"
        } else if (std.mem.eql(u8, input, "/.")) {
            input = "/";
        } else if (std.mem.startsWith(u8, input, "/../")) {
            input = input[3..]; // replace "/.." with "/"
            removeLastPathSegment(&out);
        } else if (std.mem.eql(u8, input, "/..")) {
            input = "/";
            removeLastPathSegment(&out);
        } else if (std.mem.eql(u8, input, ".") or std.mem.eql(u8, input, "..")) {
            input = "";
        } else {
            const end = if (input[0] == '/')
                std.mem.indexOfScalarPos(u8, input, 1, '/') orelse input.len
            else
                std.mem.indexOfScalar(u8, input, '/') orelse input.len;
            try out.appendSlice(allocator, input[0..end]);
            input = input[end..];
        }
    }
    return out.toOwnedSlice(allocator);
}

fn removeLastPathSegment(out: *std.ArrayList(u8)) void {
    if (std.mem.lastIndexOfScalar(u8, out.items, '/')) |last| {
        out.shrinkRetainingCapacity(last);
    } else {
        out.shrinkRetainingCapacity(0);
    }
}

pub const CustomAddr = struct {
    id: u64,
    data: []const u8 = &.{},
    owned: bool = false,

    pub fn fromParts(allocator: std.mem.Allocator, id: u64, data: []const u8) AddrError!CustomAddr {
        return .{ .id = id, .data = try allocator.dupe(u8, data), .owned = true };
    }

    pub fn borrowed(id: u64, data: []const u8) CustomAddr {
        return .{ .id = id, .data = data, .owned = false };
    }

    pub fn parse(allocator: std.mem.Allocator, value: []const u8) AddrError!CustomAddr {
        const sep = std.mem.indexOfScalar(u8, value, '_') orelse return error.InvalidCustomAddr;
        const id_text = value[0..sep];
        const data_text = value[sep + 1 ..];
        const id = std.fmt.parseUnsigned(u64, id_text, 16) catch return error.InvalidCustomAddr;
        if (data_text.len % 2 != 0) return error.InvalidCustomAddr;
        for (data_text) |c| {
            if (!((c >= '0' and c <= '9') or (c >= 'a' and c <= 'f'))) return error.InvalidCustomAddr;
        }
        const data = try allocator.alloc(u8, data_text.len / 2);
        errdefer allocator.free(data);
        _ = std.fmt.hexToBytes(data, data_text) catch return error.InvalidCustomAddr;
        return .{ .id = id, .data = data, .owned = true };
    }

    pub fn fromBytes(allocator: std.mem.Allocator, bytes: []const u8) AddrError!CustomAddr {
        if (bytes.len < 8) return error.CustomAddrTooShort;
        const id = std.mem.readInt(u64, bytes[0..8], .little);
        return fromParts(allocator, id, bytes[8..]);
    }

    pub fn toBytes(self: CustomAddr, allocator: std.mem.Allocator) AddrError![]u8 {
        const out = try allocator.alloc(u8, 8 + self.data.len);
        std.mem.writeInt(u64, out[0..8], self.id, .little);
        @memcpy(out[8..], self.data);
        return out;
    }

    pub fn toString(self: CustomAddr, allocator: std.mem.Allocator) AddrError![]u8 {
        return std.fmt.allocPrint(allocator, "{x}_{x}", .{ self.id, self.data });
    }

    pub fn clone(self: CustomAddr, allocator: std.mem.Allocator) AddrError!CustomAddr {
        return fromParts(allocator, self.id, self.data);
    }

    /// L6 T2-20: resets the receiver to empty/non-owned so a repeated deinit
    /// is harmless (frees exactly once).
    pub fn deinit(self: *CustomAddr, allocator: std.mem.Allocator) void {
        if (self.owned) allocator.free(self.data);
        self.* = .{ .id = self.id, .data = &.{}, .owned = false };
    }

    pub fn eql(self: CustomAddr, other: CustomAddr) bool {
        return self.id == other.id and std.mem.eql(u8, self.data, other.data);
    }
};

pub const TransportAddr = union(enum) {
    relay: RelayUrl,
    ip: net.IpAddress,
    custom: CustomAddr,

    pub fn relayUrl(value: RelayUrl) TransportAddr {
        return .{ .relay = value };
    }

    pub fn ipAddr(value: net.IpAddress) TransportAddr {
        return .{ .ip = value };
    }

    pub fn customAddr(value: CustomAddr) TransportAddr {
        return .{ .custom = value };
    }

    pub fn isRelay(self: TransportAddr) bool {
        return switch (self) {
            .relay => true,
            else => false,
        };
    }

    pub fn isIp(self: TransportAddr) bool {
        return switch (self) {
            .ip => true,
            else => false,
        };
    }

    pub fn isCustom(self: TransportAddr) bool {
        return switch (self) {
            .custom => true,
            else => false,
        };
    }

    pub fn clone(self: TransportAddr, allocator: std.mem.Allocator) AddrError!TransportAddr {
        return switch (self) {
            .relay => |relay| .{ .relay = try relay.clone(allocator) },
            .ip => |ip| .{ .ip = ip },
            .custom => |custom| .{ .custom = try custom.clone(allocator) },
        };
    }

    pub fn deinit(self: TransportAddr, allocator: std.mem.Allocator) void {
        switch (self) {
            .relay => |relay| {
                var owned = relay;
                owned.deinit(allocator);
            },
            .ip => {},
            .custom => |custom| {
                var owned = custom;
                owned.deinit(allocator);
            },
        }
    }

    pub fn eql(self: TransportAddr, other: TransportAddr) bool {
        return orderTransportAddr(self, other) == .eq;
    }

    pub fn toString(self: TransportAddr, allocator: std.mem.Allocator) AddrError![]u8 {
        return switch (self) {
            .relay => |relay| std.fmt.allocPrint(allocator, "relay:{s}", .{relay.asString()}),
            .ip => |ip| std.fmt.allocPrint(allocator, "ip:{f}", .{ip}),
            .custom => |custom| blk: {
                const custom_text = try custom.toString(allocator);
                defer allocator.free(custom_text);
                break :blk std.fmt.allocPrint(allocator, "custom:{s}", .{custom_text});
            },
        };
    }
};

pub const EndpointAddr = struct {
    id: key.NodeId,
    addrs: []const TransportAddr = &.{},
    owned: bool = false,

    pub fn new(id: key.NodeId) EndpointAddr {
        return .{ .id = id };
    }

    pub fn init(id: key.NodeId) EndpointAddr {
        return new(id);
    }

    pub fn fromParts(
        allocator: std.mem.Allocator,
        id: key.NodeId,
        addrs: []const TransportAddr,
    ) AddrError!EndpointAddr {
        var list: std.ArrayList(TransportAddr) = .empty;
        errdefer {
            for (list.items) |item| item.deinit(allocator);
            list.deinit(allocator);
        }
        for (addrs) |item| try list.append(allocator, try item.clone(allocator));
        const owned_addrs = try sortedDedupedOwnedSlice(allocator, &list);
        return .{ .id = id, .addrs = owned_addrs, .owned = true };
    }

    /// Consumes `self` and returns a new address set containing `relay_url`.
    pub fn withRelayUrl(
        self: EndpointAddr,
        allocator: std.mem.Allocator,
        relay_url: RelayUrl,
    ) AddrError!EndpointAddr {
        return self.withAddrs(allocator, &.{.{ .relay = relay_url }});
    }

    /// Consumes `self` and returns a new address set containing `addr`.
    pub fn withIpAddr(
        self: EndpointAddr,
        allocator: std.mem.Allocator,
        addr: net.IpAddress,
    ) AddrError!EndpointAddr {
        return self.withAddrs(allocator, &.{.{ .ip = addr }});
    }

    /// Consumes `self` and returns a new address set containing all `addrs`.
    pub fn withAddrs(
        self: EndpointAddr,
        allocator: std.mem.Allocator,
        addrs: []const TransportAddr,
    ) AddrError!EndpointAddr {
        var old = self;
        defer old.deinit(allocator);
        var list: std.ArrayList(TransportAddr) = .empty;
        errdefer {
            for (list.items) |item| item.deinit(allocator);
            list.deinit(allocator);
        }
        for (self.addrs) |item| try list.append(allocator, try item.clone(allocator));
        for (addrs) |item| try list.append(allocator, try item.clone(allocator));
        const owned_addrs = try sortedDedupedOwnedSlice(allocator, &list);
        return .{ .id = self.id, .addrs = owned_addrs, .owned = true };
    }

    pub fn clone(self: EndpointAddr, allocator: std.mem.Allocator) AddrError!EndpointAddr {
        return fromParts(allocator, self.id, self.addrs);
    }

    pub fn deinit(self: *EndpointAddr, allocator: std.mem.Allocator) void {
        if (!self.owned) return;
        for (self.addrs) |item| item.deinit(allocator);
        allocator.free(self.addrs);
        self.* = .{ .id = self.id };
    }

    pub fn isEmpty(self: EndpointAddr) bool {
        return self.addrs.len == 0;
    }

    pub fn firstIpAddr(self: EndpointAddr) ?net.IpAddress {
        var it = self.ipAddrs();
        return it.next();
    }

    pub fn firstRelayUrl(self: EndpointAddr) ?RelayUrl {
        var it = self.relayUrls();
        return it.next();
    }

    pub fn ipAddrs(self: EndpointAddr) IpAddrIterator {
        return .{ .addrs = self.addrs };
    }

    pub fn relayUrls(self: EndpointAddr) RelayUrlIterator {
        return .{ .addrs = self.addrs };
    }
};

pub const NodeAddr = EndpointAddr;

pub const IpAddrIterator = struct {
    addrs: []const TransportAddr,
    index: usize = 0,

    pub fn next(self: *IpAddrIterator) ?net.IpAddress {
        while (self.index < self.addrs.len) {
            const item = self.addrs[self.index];
            self.index += 1;
            switch (item) {
                .ip => |ip| return ip,
                else => {},
            }
        }
        return null;
    }
};

pub const RelayUrlIterator = struct {
    addrs: []const TransportAddr,
    index: usize = 0,

    pub fn next(self: *RelayUrlIterator) ?RelayUrl {
        while (self.index < self.addrs.len) {
            const item = self.addrs[self.index];
            self.index += 1;
            switch (item) {
                .relay => |relay| return relay,
                else => {},
            }
        }
        return null;
    }
};

fn sortedDedupedOwnedSlice(
    allocator: std.mem.Allocator,
    list: *std.ArrayList(TransportAddr),
) AddrError![]TransportAddr {
    std.sort.pdq(TransportAddr, list.items, {}, transportAddrLessThan);
    if (list.items.len == 0) return list.toOwnedSlice(allocator);
    var write: usize = 1;
    var read: usize = 1;
    while (read < list.items.len) : (read += 1) {
        if (list.items[write - 1].eql(list.items[read])) {
            list.items[read].deinit(allocator);
            continue;
        }
        if (write != read) list.items[write] = list.items[read];
        write += 1;
    }
    list.shrinkAndFree(allocator, write);
    return list.toOwnedSlice(allocator);
}

fn transportAddrLessThan(_: void, a: TransportAddr, b: TransportAddr) bool {
    return orderTransportAddr(a, b) == .lt;
}

fn orderTransportAddr(a: TransportAddr, b: TransportAddr) std.math.Order {
    const ar = transportAddrRank(a);
    const br = transportAddrRank(b);
    if (ar != br) return std.math.order(ar, br);
    return switch (a) {
        .relay => |ra| std.mem.order(u8, ra.asString(), b.relay.asString()),
        .ip => |ia| orderIpAddress(ia, b.ip),
        .custom => |ca| orderCustomAddr(ca, b.custom),
    };
}

fn transportAddrRank(addr: TransportAddr) u8 {
    return switch (addr) {
        .relay => 0,
        .ip => 1,
        .custom => 2,
    };
}

fn orderCustomAddr(a: CustomAddr, b: CustomAddr) std.math.Order {
    const id_order = std.math.order(a.id, b.id);
    if (id_order != .eq) return id_order;
    return std.mem.order(u8, a.data, b.data);
}

fn orderIpAddress(a: net.IpAddress, b: net.IpAddress) std.math.Order {
    return switch (a) {
        .ip4 => |a4| switch (b) {
            .ip4 => |b4| orderIp4(a4, b4),
            .ip6 => .lt,
        },
        .ip6 => |a6| switch (b) {
            .ip4 => .gt,
            .ip6 => |b6| orderIp6(a6, b6),
        },
    };
}

fn orderIp4(a: net.Ip4Address, b: net.Ip4Address) std.math.Order {
    const bytes = std.mem.order(u8, &a.bytes, &b.bytes);
    if (bytes != .eq) return bytes;
    return std.math.order(a.port, b.port);
}

fn orderIp6(a: net.Ip6Address, b: net.Ip6Address) std.math.Order {
    const bytes = std.mem.order(u8, &a.bytes, &b.bytes);
    if (bytes != .eq) return bytes;
    const port = std.math.order(a.port, b.port);
    if (port != .eq) return port;
    const flow = std.math.order(a.flow, b.flow);
    if (flow != .eq) return flow;
    return std.math.order(a.interface.index, b.interface.index);
}

test "CustomAddr display parse and little-endian binary encoding" {
    const allocator = std.testing.allocator;
    var bt = try CustomAddr.fromParts(allocator, 1, &.{ 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6 });
    defer bt.deinit(allocator);
    const text = try bt.toString(allocator);
    defer allocator.free(text);
    try std.testing.expectEqualStrings("1_a1b2c3d4e5f6", text);

    var parsed = try CustomAddr.parse(allocator, text);
    defer parsed.deinit(allocator);
    try std.testing.expect(parsed.eql(bt));

    const bytes = try bt.toBytes(allocator);
    defer allocator.free(bytes);
    try std.testing.expectEqualSlices(u8, &.{ 1, 0, 0, 0, 0, 0, 0, 0, 0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6 }, bytes);

    var from_bytes = try CustomAddr.fromBytes(allocator, bytes);
    defer from_bytes.deinit(allocator);
    try std.testing.expect(from_bytes.eql(bt));
    try std.testing.expectError(error.InvalidCustomAddr, CustomAddr.parse(allocator, "1_abc"));
    try std.testing.expectError(error.CustomAddrTooShort, CustomAddr.fromBytes(allocator, bytes[0..7]));
}

test "RelayUrl canonicalizes Rust url display cases" {
    const allocator = std.testing.allocator;
    var plain = try RelayUrl.parse(allocator, "https://example.com");
    defer plain.deinit(allocator);
    try std.testing.expectEqualStrings("https://example.com/", plain.asString());

    var dotted = try RelayUrl.parse(allocator, "https://example.com.");
    defer dotted.deinit(allocator);
    try std.testing.expectEqualStrings("https://example.com./", dotted.asString());

    var with_query = try RelayUrl.parse(allocator, "https://example.com?x=1");
    defer with_query.deinit(allocator);
    try std.testing.expectEqualStrings("https://example.com/?x=1", with_query.asString());
}

test "EndpointAddr builders sort deduplicate and preserve custom addresses" {
    const allocator = std.testing.allocator;
    const id = key.SecretKey.fromBytes(.{0x42} ** 32).public();
    var relay = try RelayUrl.parse(allocator, "https://example.com");
    defer relay.deinit(allocator);
    const custom_data = [_]u8{0xab} ** 32;
    var custom = try CustomAddr.fromParts(allocator, 42, &custom_data);
    defer custom.deinit(allocator);
    const ip = try net.IpAddress.parse("127.0.0.1", 1234);

    var addr = try EndpointAddr.fromParts(allocator, id, &.{
        .{ .custom = custom },
        .{ .ip = ip },
        .{ .relay = relay },
        .{ .ip = ip },
    });
    defer addr.deinit(allocator);
    try std.testing.expect(!addr.isEmpty());
    try std.testing.expectEqual(@as(usize, 3), addr.addrs.len);
    try std.testing.expect(addr.addrs[0].isRelay());
    try std.testing.expect(addr.addrs[1].isIp());
    try std.testing.expect(addr.addrs[2].isCustom());
    try std.testing.expectEqual(ip, addr.firstIpAddr().?);
    try std.testing.expectEqualStrings("https://example.com/", addr.firstRelayUrl().?.asString());
}

test "RelayUrl rejects malformed hosts a live iroh peer rejects" {
    const allocator = std.testing.allocator;
    const rejects = [_][]const u8{
        "https://relay.example.com.0",
        "https://example.com.01",
        "https://256.256.256.256",
        "https://127.0.0.1.1",
        "https://1.2.3.4.5",
        "https://[gggg::1]",
        "https://[v1.x]",
        "https://[]",
        "https://[::ffff:256.256.256.256]",
        "https://xn--",
        "https://xn--zz",
        "https://com.0",
        "https://abc.123",
        "https://[::1%eth0]",
        "https://2001:db8::1",
        // u32-overflow numeric last labels (url 2.5.8 Ok(None) => ends-in-a-number).
        "https://0x100000000",
        "https://0x100000001",
        "https://0xfffffffff",
        "https://0X100000000",
        "https://0x800000000",
        "https://example.com.0x100000000",
        "https://example.com.0xfffffffff",
        "https://foo.0x100000000",
        "https://1.0x100000000",
        "https://example.com.0xffffffff",
        "https://0x0100000000",
        "https://0x00100000000",
        "https://4294967296",
        "https://example.com.4294967296",
    };
    for (rejects) |input| {
        try std.testing.expectError(error.InvalidRelayUrl, RelayUrl.parse(allocator, input));
    }
    const accepts = [_]struct { in: []const u8, can: []const u8 }{
        .{ .in = "https://example.com.", .can = "https://example.com./" },
        .{ .in = "https://192.0.2.1:4443", .can = "https://192.0.2.1:4443/" },
        .{ .in = "https://[2001:db8::1]:4443", .can = "https://[2001:db8::1]:4443/" },
        .{ .in = "https://1.com", .can = "https://1.com/" },
        .{ .in = "https://foo_bar.com", .can = "https://foo_bar.com/" },
        .{ .in = "https://localhost", .can = "https://localhost/" },
        .{ .in = "https://xn--e1afmkfd.com", .can = "https://xn--e1afmkfd.com/" },
        .{ .in = "https://[::1]", .can = "https://[::1]/" },
        .{ .in = "https://127.1", .can = "https://127.0.0.1/" },
        .{ .in = "https://relay.example.com.", .can = "https://relay.example.com./" },
        // Fits u32: IPv4-or-domain succeeds and serializes as dotted decimal.
        .{ .in = "https://0xffffffff", .can = "https://255.255.255.255/" },
        .{ .in = "https://0x80000000", .can = "https://128.0.0.0/" },
        .{ .in = "https://4294967295", .can = "https://255.255.255.255/" },
        .{ .in = "https://0x100000000.com", .can = "https://0x100000000.com/" },
    };
    for (accepts) |case| {
        var url = try RelayUrl.parse(allocator, case.in);
        defer url.deinit(allocator);
        try std.testing.expectEqualStrings(case.can, url.asString());
    }
}

test "RelayUrl matches live url 2.5.8 on the six confirmed residual classes" {
    const allocator = std.testing.allocator;
    const rejects = [_][]const u8{
        // class 1: mapped-dot then ends-in-a-number, not IPv4
        "https://foo\u{3002}1",
        "https://foo\u{ff0e}1",
        "https://foo\u{ff61}1",
        "https://abc\u{3002}123",
        // class 2: percent-decoded `%` is a forbidden domain code point
        "https://%25",
        "https://exa%25mple.com",
        "https://%",
        "https://%2",
    };
    for (rejects) |input| {
        try std.testing.expectError(error.InvalidRelayUrl, RelayUrl.parse(allocator, input));
    }

    // class 3: ACE label decoding to 300 code points (above the old 256 cap).
    const long_ace = "xn--9caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const long_url = "https://" ++ long_ace ++ ".com";
    const long_can = "https://" ++ long_ace ++ ".com/";

    const accepts = [_]struct { in: []const u8, can: []const u8 }{
        // class 1: mapped-dot IPv4 / domain
        .{ .in = "https://127\u{3002}1", .can = "https://127.0.0.1/" },
        .{ .in = "https://foo\u{3002}com", .can = "https://foo.com/" },
        .{ .in = "https://127\u{ff0e}1", .can = "https://127.0.0.1/" },
        .{ .in = "https://127\u{ff61}1", .can = "https://127.0.0.1/" },
        // class 2 adjacent: percent-decode then canonicalize
        .{ .in = "https://%65xample.com", .can = "https://example.com/" },
        .{ .in = "https://127%2e1", .can = "https://127.0.0.1/" },
        .{ .in = "https://%41.com", .can = "https://a.com/" },
        // class 3
        .{ .in = long_url, .can = long_can },
        // class 5: host canonical serialization
        .{ .in = "https://127.1", .can = "https://127.0.0.1/" },
        .{ .in = "https://0xffffffff", .can = "https://255.255.255.255/" },
        .{ .in = "https://0x7f.1", .can = "https://127.0.0.1/" },
        .{ .in = "https://0177.1", .can = "https://127.0.0.1/" },
        .{ .in = "https://[0:0:0:0:0:0:0:1]", .can = "https://[::1]/" },
        .{ .in = "https://[2001:0db8:0000:0000:0000:0000:0000:0001]", .can = "https://[2001:db8::1]/" },
        .{ .in = "https://[::ffff:127.0.0.1]", .can = "https://[::ffff:7f00:1]/" },
        .{ .in = "https://m\u{00fc}nchen.example", .can = "https://xn--mnchen-3ya.example/" },
        .{ .in = "https://M\u{00dc}NCHEN.example", .can = "https://xn--mnchen-3ya.example/" },
        .{ .in = "https://\u{00df}.de", .can = "https://xn--zca.de/" },
        // class 6: backslash is a special-scheme path separator
        .{ .in = "https://foo\\bar.com", .can = "https://foo/bar.com" },
        .{ .in = "https://example.com\\foo", .can = "https://example.com/foo" },
        .{ .in = "https://example.com/foo\\bar", .can = "https://example.com/foo/bar" },
        // accept-controls / no-regression
        .{ .in = "https://1.com", .can = "https://1.com/" },
        .{ .in = "https://foo_bar.com", .can = "https://foo_bar.com/" },
        .{ .in = "https://xn--e1afmkfd.com", .can = "https://xn--e1afmkfd.com/" },
        .{ .in = "https://example.com.", .can = "https://example.com./" },
        .{ .in = "https://[::1]", .can = "https://[::1]/" },
    };
    for (accepts) |case| {
        var url = try RelayUrl.parse(allocator, case.in);
        defer url.deinit(allocator);
        try std.testing.expectEqualStrings(case.can, url.asString());
    }
}

test "RelayUrl full UTS46 hunt cases match live url 2.5.8" {
    const allocator = std.testing.allocator;
    const rejects = [_][]const u8{
        "https://xn--kba",
        "https://xn--a-kva",
        "https://xn--1ug",
        "https://foo\u{200c}bar.com",
        "https://foo\u{200d}bar.com",
        "https://foo\u{2024}com",
        "https://foo\u{fe52}com",
        "https://foo\u{00a0}bar.com",
        "https://foo\u{202f}bar.com",
        // P4: post-map ACE prefix that is not a well-formed ASCII ACE
        "https://xn--a-\u{00c4}.pt",
        "https://xn--a-\u{00e4}.pt",
        "https://XN--A-\u{00c4}.PT",
        "https://xn--a-A\u{0308}.pt",
        "https://xn--0.pt",
    };
    for (rejects) |input| {
        try std.testing.expectError(error.InvalidRelayUrl, RelayUrl.parse(allocator, input));
    }
    const accepts = [_]struct { in: []const u8, can: []const u8 }{
        .{ .in = "https://\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com", .can = "https://example.com/" },
        .{ .in = "https://mu\u{0308}nchen.example", .can = "https://xn--mnchen-3ya.example/" },
        .{ .in = "https://exam\u{00ad}ple.com", .can = "https://example.com/" },
        .{ .in = "https://exam\u{200b}ple.com", .can = "https://example.com/" },
        .{ .in = "https://exam\u{feff}ple.com", .can = "https://example.com/" },
        .{ .in = "https://\u{212a}elvin.com", .can = "https://kelvin.com/" },
        .{ .in = "https://\u{00b5}.com", .can = "https://xn--xxa.com/" },
        .{ .in = "https://\u{1e9e}.com", .can = "https://xn--zca.com/" },
        .{ .in = "https://\u{fb01}.com", .can = "https://fi.com/" },
        .{ .in = "https://\u{ff11}\u{ff12}\u{ff17}.0.0.1", .can = "https://127.0.0.1/" },
        .{ .in = "https://\u{2460}.com", .can = "https://1.com/" },
        // H2: userinfo `@` is percent-encoded in the canonical string
        .{ .in = "https://user:p@ss@example.com", .can = "https://user:p%40ss@example.com/" },
        // H3: schemes longer than 16 chars are accepted (url 2.5.8).
        // Non-special schemes keep an empty path (no forced "/").
        .{ .in = "abcdefghijklmnopq://example.com", .can = "abcdefghijklmnopq://example.com" },
        // Unicode 17 CJK Ext J (live url 2.5.8 / ICU4X 2.2.0)
        .{ .in = "https://\u{323b0}.example", .can = "https://xn--031o.example/" },
        .{ .in = "https://\u{33479}.example", .can = "https://xn--sm5o.example/" },
        .{ .in = "https://\u{32a00}.example", .can = "https://xn--6f3o.example/" },
        .{ .in = "https://\u{323b0}", .can = "https://xn--031o/" },
    };
    for (accepts) |case| {
        var url = try RelayUrl.parse(allocator, case.in);
        defer url.deinit(allocator);
        try std.testing.expectEqualStrings(case.can, url.asString());
    }
}

test "RelayUrl normalization and rejection matrix matches the reference (fixture-driven)" {
    // Every case is pinned by the pinned-Rust probe (tools/iroh_base_probe):
    // scheme/host lowercasing, default-port elision, empty-path -> "/",
    // dot-segment resolution, userinfo/IP-literal passthrough, and rejection
    // of missing scheme/authority and bad ports. Mutation-RED: dropping any
    // of those canonicalization steps flips its cases red.
    const allocator = std.testing.allocator;
    for (fixtures.relay_url) |case| {
        const result = RelayUrl.parse(allocator, case.input);
        if (case.ok) {
            var url = try result;
            defer url.deinit(allocator);
            try std.testing.expectEqualStrings(case.canonical, url.asString());
            // Canonical form is a fixed point (iroh Display == reparse).
            var again = try RelayUrl.parse(allocator, url.asString());
            defer again.deinit(allocator);
            try std.testing.expectEqualStrings(case.canonical, again.asString());
        } else {
            try std.testing.expectError(error.InvalidRelayUrl, result);
        }
    }
}

test "dial parser rejects overflow numeric last labels a live iroh peer rejects" {
    // Mutation-RED: HostName.init (RFC 1123) ACCEPTS these; url 2.5.8 / iroh REJECT.
    // The dial path must share RelayUrl.parse's WHATWG accept/reject set.
    const allocator = std.testing.allocator;
    const rejects = [_][]const u8{
        "wss://example.com.0x100000000:443/relay",
        "wss://example.com.0xfffffffff:443/relay",
        "wss://foo.0x100000000:443/relay",
        "wss://1.0x100000000:443/relay",
        "wss://example.com.4294967296:443/relay",
        "wss://0x100000000:443/relay",
        "wss://example.com.0:443/relay",
        "wss://abc.123:443/relay",
        "https://example.com.0x100000000/relay",
        "https://example.com.0x100000000",
    };
    for (rejects) |input| {
        try std.testing.expectError(error.InvalidRelayUrl, parseDialRelayUrl(allocator, input));
        try std.testing.expectError(error.InvalidRelayUrl, RelayUrl.borrowedValid(allocator, input));
        try std.testing.expectError(error.InvalidRelayUrl, RelayUrl.parse(allocator, input));
    }
}

test "dial parser accepts what iroh accepts including default ports and http(s)" {
    const allocator = std.testing.allocator;
    {
        var d = try parseDialRelayUrl(allocator, "wss://relay.example.com:443/relay");
        defer d.deinit(allocator);
        try std.testing.expectEqualStrings("relay.example.com", d.host);
        try std.testing.expectEqual(@as(u16, 443), d.port);
        try std.testing.expect(d.tls);
    }
    {
        // Canonical form elides default port; dial must still fill 443.
        var d = try parseDialRelayUrl(allocator, "wss://relay.example.com/relay");
        defer d.deinit(allocator);
        try std.testing.expectEqualStrings("relay.example.com", d.host);
        try std.testing.expectEqual(@as(u16, 443), d.port);
        try std.testing.expect(d.tls);
    }
    {
        var d = try parseDialRelayUrl(allocator, "https://relay.example.com/");
        defer d.deinit(allocator);
        try std.testing.expectEqualStrings("relay.example.com", d.host);
        try std.testing.expectEqual(@as(u16, 443), d.port);
        try std.testing.expect(d.tls);
    }
    {
        var d = try parseDialRelayUrl(allocator, "ws://127.0.0.1:8080");
        defer d.deinit(allocator);
        try std.testing.expectEqualStrings("127.0.0.1", d.host);
        try std.testing.expectEqual(@as(u16, 8080), d.port);
        try std.testing.expect(!d.tls);
    }
    {
        // Underscore: RFC 1123 HostName.init rejects; url 2.5.8 / iroh accept.
        var d = try parseDialRelayUrl(allocator, "wss://foo_bar.com:443/relay");
        defer d.deinit(allocator);
        try std.testing.expectEqualStrings("foo_bar.com", d.host);
        try std.testing.expect(d.tls);
    }
    {
        var d = try parseDialRelayUrl(allocator, "wss://[::1]:443/relay");
        defer d.deinit(allocator);
        try std.testing.expectEqualStrings("::1", d.host);
        try std.testing.expectEqual(@as(u16, 443), d.port);
        try std.testing.expect(d.tls);
    }
    {
        const ok = try RelayUrl.borrowedValid(allocator, "https://relay.example.com/");
        try std.testing.expectEqualStrings("https://relay.example.com/", ok.asString());
    }
}

test "CustomAddr display and binary forms match the reference (fixture-driven)" {
    // Display `<id>_<hex>`, binary to_vec (LE u64 ++ data), and parse
    // acceptance are pinned by the probe (covers the Rust unit vectors:
    // 1_a1b2c3d4e5f6, 2a_ab.., 0_, deadbeef_0102, plus 30/31-byte inline/heap
    // boundary and 100-byte data).
    const allocator = std.testing.allocator;
    for (fixtures.custom_addr) |case| {
        var data_buf: [256]u8 = undefined;
        const data = try std.fmt.hexToBytes(&data_buf, case.data_hex);
        var ca = try CustomAddr.fromParts(allocator, case.id, data);
        defer ca.deinit(allocator);

        const text = try ca.toString(allocator);
        defer allocator.free(text);
        try std.testing.expectEqualStrings(case.display, text);

        const bytes = try ca.toBytes(allocator);
        defer allocator.free(bytes);
        var expect_buf: [264]u8 = undefined;
        const expected = try std.fmt.hexToBytes(&expect_buf, case.to_vec_hex);
        try std.testing.expectEqualSlices(u8, expected, bytes);

        var parsed = try CustomAddr.parse(allocator, text);
        defer parsed.deinit(allocator);
        try std.testing.expect(parsed.eql(ca));

        var from_bytes = try CustomAddr.fromBytes(allocator, bytes);
        defer from_bytes.deinit(allocator);
        try std.testing.expect(from_bytes.eql(ca));
    }
}

test "CustomAddr string parse acceptance matches the reference (fixture-driven)" {
    const allocator = std.testing.allocator;
    for (fixtures.custom_addr_parse) |case| {
        const result = CustomAddr.parse(allocator, case.input);
        if (case.ok) {
            var ca = try result;
            defer ca.deinit(allocator);
        } else {
            try std.testing.expectError(error.InvalidCustomAddr, result);
        }
    }
}

test "RelayUrl and CustomAddr deinit are idempotent" {
    // L6 T2-20: deinit takes *self, frees once, and resets to empty/non-owned
    // so a second deinit is harmless (base left `owned` set and double-freed).
    const allocator = std.testing.allocator;

    var relay = try RelayUrl.parse(allocator, "https://example.com/relay");
    try std.testing.expect(relay.owned);
    try std.testing.expect(relay.text.len != 0);
    relay.deinit(allocator);
    try std.testing.expect(!relay.owned);
    try std.testing.expectEqual(@as(usize, 0), relay.text.len);
    relay.deinit(allocator);
    try std.testing.expect(!relay.owned);
    try std.testing.expectEqual(@as(usize, 0), relay.text.len);

    // Borrowed values are harmless and reset to the same empty/non-owned value.
    var borrowed = RelayUrl.borrowed("https://example.com/");
    try std.testing.expect(!borrowed.owned);
    borrowed.deinit(allocator);
    try std.testing.expect(!borrowed.owned);
    try std.testing.expectEqual(@as(usize, 0), borrowed.text.len);
    borrowed.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), borrowed.text.len);

    var custom = try CustomAddr.fromParts(allocator, 42, &.{ 0xab, 0xcd });
    try std.testing.expect(custom.owned);
    try std.testing.expect(custom.data.len != 0);
    custom.deinit(allocator);
    try std.testing.expect(!custom.owned);
    try std.testing.expectEqual(@as(usize, 0), custom.data.len);
    custom.deinit(allocator);
    try std.testing.expect(!custom.owned);
    try std.testing.expectEqual(@as(usize, 0), custom.data.len);

    var parsed = try CustomAddr.parse(allocator, "2a_abcd");
    parsed.deinit(allocator);
    try std.testing.expect(!parsed.owned);
    try std.testing.expectEqual(@as(usize, 0), parsed.data.len);
    parsed.deinit(allocator);

    var borrowed_custom = CustomAddr.borrowed(7, &.{ 1, 2 });
    try std.testing.expect(!borrowed_custom.owned);
    borrowed_custom.deinit(allocator);
    try std.testing.expect(!borrowed_custom.owned);
    try std.testing.expectEqual(@as(usize, 0), borrowed_custom.data.len);
    borrowed_custom.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 0), borrowed_custom.data.len);
}

test "TransportAddr display prefixes" {
    const allocator = std.testing.allocator;
    var relay = try RelayUrl.parse(allocator, "https://example.com");
    defer relay.deinit(allocator);
    var custom = try CustomAddr.fromParts(allocator, 0x2a, &.{ 0xab, 0xcd });
    defer custom.deinit(allocator);
    const ip = try net.IpAddress.parse("127.0.0.1", 1234);

    const relay_text = try (TransportAddr{ .relay = relay }).toString(allocator);
    defer allocator.free(relay_text);
    try std.testing.expectEqualStrings("relay:https://example.com/", relay_text);

    const ip_text = try (TransportAddr{ .ip = ip }).toString(allocator);
    defer allocator.free(ip_text);
    try std.testing.expectEqualStrings("ip:127.0.0.1:1234", ip_text);

    const custom_text = try (TransportAddr{ .custom = custom }).toString(allocator);
    defer allocator.free(custom_text);
    try std.testing.expectEqualStrings("custom:2a_abcd", custom_text);
}
