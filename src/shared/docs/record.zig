//! iroh-docs Entry / Record / SignedEntry + canonical encode + dual Ed25519.
//!
//! Wire-sacred signing input is `Entry.encode` (`iroh-docs/src/sync.rs`
//! `Entry::to_vec` / `RecordIdentifier::encode` / `Record::encode` at v0.101.0):
//!
//!   namespace[32] || author[32] || key[N] || len_be[8] || hash[32] || timestamp_be[8]
//!
//! No postcard, no gossip `Op::Put` envelope, no length prefix on `key`.
//! Both signatures are independent Ed25519 over those exact bytes.
//! `EntrySignature` field order on the (later) postcard wire is author then
//! namespace — signing order is namespace then author; verification is
//! namespace then author (`EntrySignature::verify`).

const std = @import("std");
const hash_mod = @import("../hash.zig");
const key = @import("../key.zig");
const docs_keys = @import("keys.zig");

pub const Hash = hash_mod.Hash;
pub const Signature = key.Signature;
pub const Author = docs_keys.Author;
pub const AuthorId = docs_keys.AuthorId;
pub const NamespaceSecret = docs_keys.NamespaceSecret;
pub const NamespaceId = docs_keys.NamespaceId;
pub const KeyError = docs_keys.KeyError;

pub const Error = error{
    InvalidEncoding,
    InvalidEmptyEntry,
    BufferTooSmall,
} || KeyError;

/// Value half of an entry (iroh-docs `Record`): content length, BLAKE3 hash,
/// timestamp in microseconds since Unix epoch.
pub const Record = struct {
    content_len: u64,
    content_hash: Hash,
    timestamp: u64,

    pub const encoded_len: usize = 8 + 32 + 8;

    pub fn init(content_hash: Hash, content_len: u64, timestamp: u64) Record {
        return .{
            .content_len = content_len,
            .content_hash = content_hash,
            .timestamp = timestamp,
        };
    }

    pub fn fromContent(content: []const u8, timestamp: u64) Record {
        return .init(Hash.of(content), content.len, timestamp);
    }

    pub fn empty(timestamp: u64) Record {
        return .init(Hash.empty, 0, timestamp);
    }

    pub fn isEmpty(self: Record) bool {
        return self.content_hash.eql(Hash.empty);
    }

    pub fn validateEmpty(self: Record) Error!void {
        const hash_empty = self.content_hash.eql(Hash.empty);
        const len_empty = self.content_len == 0;
        if (hash_empty != len_empty) return error.InvalidEmptyEntry;
    }

    /// Latest-wins order used by the replica store (iroh-docs `Ord for Record`):
    /// timestamp first, then content-hash bytes. Insert requires *strictly greater*.
    pub fn order(self: Record, other: Record) std.math.Order {
        const ts = std.math.order(self.timestamp, other.timestamp);
        if (ts != .eq) return ts;
        return std.mem.order(u8, &self.content_hash.bytes, &other.content_hash.bytes);
    }

    pub fn encode(self: Record, out: []u8) Error![]u8 {
        if (out.len < encoded_len) return error.BufferTooSmall;
        std.mem.writeInt(u64, out[0..8], self.content_len, .big);
        @memcpy(out[8..40], &self.content_hash.bytes);
        std.mem.writeInt(u64, out[40..48], self.timestamp, .big);
        return out[0..encoded_len];
    }
};

/// Unsigned docs entry (iroh-docs `Entry`). `key` is borrowed.
pub const Entry = struct {
    namespace: NamespaceId,
    author: AuthorId,
    key: []const u8,
    record: Record,

    pub fn init(namespace: NamespaceId, author: AuthorId, key_bytes: []const u8, record: Record) Entry {
        return .{
            .namespace = namespace,
            .author = author,
            .key = key_bytes,
            .record = record,
        };
    }

    pub fn encodedLen(self: Entry) usize {
        return 32 + 32 + self.key.len + Record.encoded_len;
    }

    /// Canonical signing bytes. `out` must be at least `encodedLen()` long.
    pub fn encode(self: Entry, out: []u8) Error![]u8 {
        const need = self.encodedLen();
        if (out.len < need) return error.BufferTooSmall;
        @memcpy(out[0..32], &self.namespace.bytes);
        @memcpy(out[32..64], &self.author.bytes);
        @memcpy(out[64..][0..self.key.len], self.key);
        _ = try self.record.encode(out[64 + self.key.len ..][0..Record.encoded_len]);
        return out[0..need];
    }

    /// Parse canonical bytes. `key` borrows from `bytes`.
    pub fn decode(bytes: []const u8) Error!Entry {
        const min = 32 + 32 + Record.encoded_len;
        if (bytes.len < min) return error.InvalidEncoding;
        const rec_off = bytes.len - Record.encoded_len;
        const rec_bytes = bytes[rec_off..];
        return .{
            .namespace = .fromBytes(bytes[0..32].*),
            .author = .fromBytes(bytes[32..64].*),
            .key = bytes[64..rec_off],
            .record = .{
                .content_len = std.mem.readInt(u64, rec_bytes[0..8], .big),
                .content_hash = .fromBytes(rec_bytes[8..40].*),
                .timestamp = std.mem.readInt(u64, rec_bytes[40..48], .big),
            },
        };
    }

    pub fn sign(self: Entry, namespace: NamespaceSecret, author: Author, canonical_buf: []u8) Error!SignedEntry {
        const canonical = try self.encode(canonical_buf);
        return .{
            .entry = self,
            .author_signature = author.sign(canonical),
            .namespace_signature = namespace.sign(canonical),
        };
    }
};

/// Dual-signed entry (iroh-docs `SignedEntry`).
pub const SignedEntry = struct {
    entry: Entry,
    author_signature: Signature,
    namespace_signature: Signature,

    pub fn fromParts(
        namespace: NamespaceSecret,
        author: Author,
        key_bytes: []const u8,
        record: Record,
        canonical_buf: []u8,
    ) Error!SignedEntry {
        const entry = Entry.init(namespace.id(), author.id(), key_bytes, record);
        return entry.sign(namespace, author, canonical_buf);
    }

    pub fn verify(self: SignedEntry, canonical_buf: []u8) Error!void {
        const canonical = try self.entry.encode(canonical_buf);
        const ns_pk = try self.entry.namespace.toPublic();
        const author_pk = try self.entry.author.toPublic();
        // iroh-docs verifies namespace then author.
        try ns_pk.verify(canonical, self.namespace_signature);
        try author_pk.verify(canonical, self.author_signature);
    }
};

const testing = std.testing;

fn hexToArr(comptime n: usize, s: *const [n * 2]u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "canonical encode is namespace||author||key||len_be||hash||timestamp_be" {
    const ns = NamespaceSecret.fromBytes([_]u8{0x11} ** 32);
    const author = Author.fromBytes([_]u8{0x22} ** 32);
    const content = "world";
    const rec = Record.fromContent(content, 1);
    const key_bytes = "hello";
    const entry = Entry.init(ns.id(), author.id(), key_bytes, rec);

    var buf: [256]u8 = undefined;
    const encoded = try entry.encode(&buf);

    try testing.expectEqual(@as(usize, 32 + 32 + 5 + 48), encoded.len);
    try testing.expectEqualSlices(u8, &ns.id().bytes, encoded[0..32]);
    try testing.expectEqualSlices(u8, &author.id().bytes, encoded[32..64]);
    try testing.expectEqualSlices(u8, key_bytes, encoded[64..69]);
    try testing.expectEqual(@as(u64, 5), std.mem.readInt(u64, encoded[69..77], .big));
    try testing.expectEqualSlices(u8, &Hash.of(content).bytes, encoded[77..109]);
    try testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, encoded[109..117], .big));

    const decoded = try Entry.decode(encoded);
    try testing.expect(decoded.namespace.eql(entry.namespace));
    try testing.expect(decoded.author.eql(entry.author));
    try testing.expectEqualSlices(u8, entry.key, decoded.key);
    try testing.expectEqual(entry.record.content_len, decoded.record.content_len);
    try testing.expect(decoded.record.content_hash.eql(entry.record.content_hash));
    try testing.expectEqual(entry.record.timestamp, decoded.record.timestamp);
}

test "dual sign verifies and swapped signatures do not" {
    const ns = NamespaceSecret.fromBytes([_]u8{0x11} ** 32);
    const author = Author.fromBytes([_]u8{0x22} ** 32);
    const rec = Record.fromContent("world", 1_700_000_000_000_000);
    var buf: [256]u8 = undefined;
    const signed = try SignedEntry.fromParts(ns, author, "hello", rec, &buf);
    var vbuf: [256]u8 = undefined;
    try signed.verify(&vbuf);

    var swapped = signed;
    swapped.author_signature = signed.namespace_signature;
    swapped.namespace_signature = signed.author_signature;
    try testing.expectError(error.BadSignature, swapped.verify(&vbuf));
}

test "tampered canonical bytes fail verify" {
    const ns = NamespaceSecret.fromBytes([_]u8{0x11} ** 32);
    const author = Author.fromBytes([_]u8{0x22} ** 32);
    const rec = Record.empty(0);
    var buf: [256]u8 = undefined;
    var signed = try SignedEntry.fromParts(ns, author, "", rec, &buf);
    signed.entry.record.timestamp = 1;
    var vbuf: [256]u8 = undefined;
    try testing.expectError(error.BadSignature, signed.verify(&vbuf));
}

test "empty-hash xor empty-len is InvalidEmptyEntry" {
    try testing.expectError(error.InvalidEmptyEntry, Record.init(Hash.empty, 1, 0).validateEmpty());
    try testing.expectError(error.InvalidEmptyEntry, Record.init(Hash.of("x"), 0, 0).validateEmpty());
    try Record.empty(0).validateEmpty();
    try Record.fromContent("x", 0).validateEmpty();
}

test "record order is timestamp then content-hash bytes" {
    const a = Record.fromContent("a", 1);
    const b = Record.fromContent("b", 1);
    const later = Record.fromContent("a", 2);
    try testing.expectEqual(std.math.Order.lt, a.order(later));
    try testing.expectEqual(std.math.Order.gt, later.order(a));
    try testing.expectEqual(std.math.Order.eq, a.order(a));
    const hash_order = std.mem.order(u8, &a.content_hash.bytes, &b.content_hash.bytes);
    try testing.expectEqual(hash_order, a.order(b));
    try testing.expect(hash_order != .eq);
}

test "key has no length prefix — two keys of different lengths encode distinctly at the key region" {
    const ns = NamespaceSecret.fromBytes([_]u8{0x11} ** 32);
    const author = Author.fromBytes([_]u8{0x22} ** 32);
    const rec = Record.empty(0);
    const a = Entry.init(ns.id(), author.id(), "ab", rec);
    const b = Entry.init(ns.id(), author.id(), "abc", rec);
    var buf_a: [256]u8 = undefined;
    var buf_b: [256]u8 = undefined;
    const ea = try a.encode(&buf_a);
    const eb = try b.encode(&buf_b);
    try testing.expectEqual(@as(usize, 1), eb.len - ea.len);
    try testing.expectEqualSlices(u8, "ab", ea[64..66]);
    try testing.expectEqualSlices(u8, "abc", eb[64..67]);
}
