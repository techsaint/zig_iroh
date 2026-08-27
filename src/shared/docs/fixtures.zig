//! Cross-impl fixtures: Rust iroh-docs `SignedEntry::from_parts` vs Zig sign/verify.
//!
//! Source: `tools/docs_signed_record_fixture_gen generate` against vendored
//! `iroh-docs` @ 091e8cac. Set `DOCS_FIXTURE_OUT` while running tests
//! to emit Zig-signed JSON for `fixture-gen verify` (Rust-verifies-Zig).

const std = @import("std");
const hash_mod = @import("../hash.zig");
const key = @import("../key.zig");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");

const Hash = hash_mod.Hash;
const Author = docs_keys.Author;
const NamespaceSecret = docs_keys.NamespaceSecret;
const Record = rec.Record;
const SignedEntry = rec.SignedEntry;
const Signature = key.Signature;

const rust_json = @embedFile("rust_signed_records.json");

const Fixture = struct {
    id: []const u8,
    namespace_secret_hex: []const u8,
    author_secret_hex: []const u8,
    key_hex: []const u8,
    content_hex: []const u8,
    content_len: u64,
    content_hash_hex: []const u8,
    timestamp: u64,
    canonical_entry_hex: []const u8,
    author_signature_hex: []const u8,
    namespace_signature_hex: []const u8,
};

fn hexDecode(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len == 0) return allocator.alloc(u8, 0);
    if (hex.len % 2 != 0) return error.InvalidHex;
    const out = try allocator.alloc(u8, hex.len / 2);
    _ = std.fmt.hexToBytes(out, hex) catch {
        allocator.free(out);
        return error.InvalidHex;
    };
    return out;
}

fn hex32(hex: []const u8) ![32]u8 {
    if (hex.len != 64) return error.InvalidHex;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidHex;
    return out;
}

fn hex64(hex: []const u8) ![64]u8 {
    if (hex.len != 128) return error.InvalidHex;
    var out: [64]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidHex;
    return out;
}

fn hexEncodeAlloc(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, bytes.len * 2);
    const charset = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = charset[b >> 4];
        out[i * 2 + 1] = charset[b & 0xf];
    }
    return out;
}

fn loadFixtures(allocator: std.mem.Allocator) !std.json.Parsed([]Fixture) {
    return std.json.parseFromSlice([]Fixture, allocator, rust_json, .{});
}

fn signFixture(f: Fixture, allocator: std.mem.Allocator) !struct {
    signed: SignedEntry,
    key_bytes: []u8,
    content: []u8,
    canonical: []u8,
} {
    const ns = NamespaceSecret.fromBytes(try hex32(f.namespace_secret_hex));
    const author = Author.fromBytes(try hex32(f.author_secret_hex));
    const key_bytes = try hexDecode(allocator, f.key_hex);
    errdefer allocator.free(key_bytes);
    const content = try hexDecode(allocator, f.content_hex);
    errdefer allocator.free(content);
    const content_hash = Hash.fromBytes(try hex32(f.content_hash_hex));
    try std.testing.expect(content_hash.eql(Hash.of(content)));
    try std.testing.expectEqual(f.content_len, content.len);

    const record = Record.init(content_hash, f.content_len, f.timestamp);
    const need = 32 + 32 + key_bytes.len + Record.encoded_len;
    const canonical_buf = try allocator.alloc(u8, need);
    errdefer allocator.free(canonical_buf);
    const signed = try SignedEntry.fromParts(ns, author, key_bytes, record, canonical_buf);
    const canonical = try signed.entry.encode(canonical_buf);
    return .{
        .signed = signed,
        .key_bytes = key_bytes,
        .content = content,
        .canonical = canonical,
    };
}

test "zig encodes the same canonical Entry bytes as rust iroh-docs" {
    const allocator = std.testing.allocator;
    const parsed = try loadFixtures(allocator);
    defer parsed.deinit();

    for (parsed.value) |f| {
        const got = try signFixture(f, allocator);
        defer allocator.free(got.key_bytes);
        defer allocator.free(got.content);
        defer allocator.free(got.canonical);
        const want = try hexDecode(allocator, f.canonical_entry_hex);
        defer allocator.free(want);
        try std.testing.expectEqualSlices(u8, want, got.canonical);
    }
}

test "zig signatures match rust iroh-docs (deterministic Ed25519) and verify" {
    const allocator = std.testing.allocator;
    const parsed = try loadFixtures(allocator);
    defer parsed.deinit();

    for (parsed.value) |f| {
        const got = try signFixture(f, allocator);
        defer allocator.free(got.key_bytes);
        defer allocator.free(got.content);
        defer allocator.free(got.canonical);

        try std.testing.expectEqualStrings(f.author_signature_hex, &got.signed.author_signature.toHex());
        try std.testing.expectEqualStrings(f.namespace_signature_hex, &got.signed.namespace_signature.toHex());

        var vbuf: [512]u8 = undefined;
        const vslice = if (got.canonical.len <= vbuf.len) vbuf[0..got.canonical.len] else got.canonical;
        try got.signed.verify(vslice);

        // Zig verifies the rust-provided signature bytes independently of re-sign.
        var rust_signed = got.signed;
        rust_signed.author_signature = .fromBytes(try hex64(f.author_signature_hex));
        rust_signed.namespace_signature = .fromBytes(try hex64(f.namespace_signature_hex));
        try rust_signed.verify(vslice);
    }
}

test "write zig-signed fixtures when DOCS_FIXTURE_OUT is set" {
    const allocator = std.testing.allocator;
    const out_c = std.c.getenv("DOCS_FIXTURE_OUT") orelse return;
    const out_path = std.mem.span(out_c);

    const parsed = try loadFixtures(allocator);
    defer parsed.deinit();

    var list: std.ArrayList(Fixture) = .empty;
    defer {
        for (list.items) |item| {
            allocator.free(item.key_hex);
            allocator.free(item.content_hex);
            allocator.free(item.canonical_entry_hex);
            allocator.free(item.author_signature_hex);
            allocator.free(item.namespace_signature_hex);
        }
        list.deinit(allocator);
    }

    for (parsed.value) |f| {
        const got = try signFixture(f, allocator);
        defer allocator.free(got.key_bytes);
        defer allocator.free(got.content);
        defer allocator.free(got.canonical);
        try list.append(allocator, .{
            .id = f.id,
            .namespace_secret_hex = f.namespace_secret_hex,
            .author_secret_hex = f.author_secret_hex,
            .key_hex = try hexEncodeAlloc(allocator, got.key_bytes),
            .content_hex = try hexEncodeAlloc(allocator, got.content),
            .content_len = f.content_len,
            .content_hash_hex = f.content_hash_hex,
            .timestamp = f.timestamp,
            .canonical_entry_hex = try hexEncodeAlloc(allocator, got.canonical),
            .author_signature_hex = try hexEncodeAlloc(allocator, &got.signed.author_signature.bytes),
            .namespace_signature_hex = try hexEncodeAlloc(allocator, &got.signed.namespace_signature.bytes),
        });
    }

    const json = try std.json.Stringify.valueAlloc(allocator, list.items, .{ .whitespace = .indent_2 });
    defer allocator.free(json);

    const io = std.testing.io;
    const cwd = std.Io.Dir.cwd();
    try cwd.writeFile(io, .{ .sub_path = out_path, .data = json });
}
