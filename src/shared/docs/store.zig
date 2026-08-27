//! In-memory replica store for iroh-docs signed entries (S2).
//!
//! This is the store ranger (S3) will sit on — not ranger itself, not `/iroh-sync/1`,
//! not Doc/DocsApi. Persistence (fs/redb) is honestly absent.
//!
//! Insert contract (behavioral match for iroh-docs `ranger::Store::put` + replica
//! validation that the store owns):
//!
//! 1. Reject empty-hash XOR empty-len (`Record.validateEmpty` — S1 left this for
//!    the store; `Record.init` does not enforce it).
//! 2. Verify both Ed25519 signatures (namespace then author) over canonical Entry
//!    bytes. A missed verify must make the gate RED.
//! 3. Latest-wins per `(namespace, author, key)` for **visible** records:
//!    `Record.order` is timestamp then content-hash bytes (`Ord for Record`).
//!    Insert requires *strictly greater*; equal timestamp+hash is `not_inserted`.
//!    Visibility matches rust `prefixes_of` → `parents()`:
//!    `get_exact(..., include_empty=false)` (tombstones are invisible) and
//!    `while !key.is_empty()` (the empty key `""` is never a prefixes_of
//!    subject). Live non-empty-key latest-wins is unchanged.
//! 4. Willow prefix pruning (same author+namespace): a new entry is rejected if
//!    any non-empty key-prefix parent is newer-or-equal; inserting a key removes
//!    descendants whose key starts with it and whose record is older-or-equal.
//!    After that prune, rust `entry_put` **overwrites** the records-table
//!    identity even when the existing row was not extracted — so a newer
//!    tombstone (or an empty-key older live) is replaced, not retained.
//!    Empty-key is not treated as a parent of non-empty keys.
//!
//! Query: filter by namespace (required) + optional author / exact key / key
//! prefix. Default hides tombstones (`include_empty=false`), matching
//! `Store::get_exact`. Results sort by author then key (rust default
//! `SortBy::AuthorKey` ascending).
//!
//! Store internals are free (no postcard of `SignedEntry`). Keys are owned.

const std = @import("std");
const rec = @import("record.zig");
const docs_keys = @import("keys.zig");

pub const Record = rec.Record;
pub const Entry = rec.Entry;
pub const SignedEntry = rec.SignedEntry;
pub const AuthorId = docs_keys.AuthorId;
pub const NamespaceId = docs_keys.NamespaceId;
pub const Error = rec.Error || error{OutOfMemory};

pub const InsertOutcome = union(enum) {
    /// Inserted. `removed` is how many existing entries (exact key + descendants)
    /// were dropped as a consequence.
    inserted: usize,
    /// A same-or-newer record already exists for this identity or a blocking
    /// prefix parent.
    not_inserted,
};

pub const Query = struct {
    namespace: NamespaceId,
    author: ?AuthorId = null,
    key: ?[]const u8 = null,
    prefix: ?[]const u8 = null,
    include_empty: bool = false,
};

const OwnedEntry = struct {
    namespace: NamespaceId,
    author: AuthorId,
    key: []u8,
    record: Record,
    author_signature: rec.Signature,
    namespace_signature: rec.Signature,

    fn asSigned(self: OwnedEntry) SignedEntry {
        return .{
            .entry = .{
                .namespace = self.namespace,
                .author = self.author,
                .key = self.key,
                .record = self.record,
            },
            .author_signature = self.author_signature,
            .namespace_signature = self.namespace_signature,
        };
    }
};

/// In-memory multi-namespace replica store.
pub const MemoryStore = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayList(OwnedEntry),

    pub fn init(allocator: std.mem.Allocator) MemoryStore {
        return .{ .allocator = allocator, .items = .empty };
    }

    pub fn deinit(self: *MemoryStore) void {
        for (self.items.items) |item| self.allocator.free(item.key);
        self.items.deinit(self.allocator);
        self.* = undefined;
    }

    pub fn count(self: *const MemoryStore) usize {
        return self.items.items.len;
    }

    /// Borrowed view. `key` aliases store-owned memory.
    pub fn get(
        self: *const MemoryStore,
        namespace: NamespaceId,
        author: AuthorId,
        key: []const u8,
        include_empty: bool,
    ) ?SignedEntry {
        const idx = self.find(namespace, author, key) orelse return null;
        const signed = self.items.items[idx].asSigned();
        if (!include_empty and signed.entry.record.isEmpty()) return null;
        return signed;
    }

    pub fn insert(self: *MemoryStore, signed: SignedEntry) Error!InsertOutcome {
        try signed.entry.record.validateEmpty();

        var stack: [1024]u8 = undefined;
        const need = signed.entry.encodedLen();
        const buf: []u8 = if (need <= stack.len) stack[0..need] else try self.allocator.alloc(u8, need);
        defer if (need > stack.len) self.allocator.free(buf);
        try signed.verify(buf);

        const ns = signed.entry.namespace;
        const author = signed.entry.author;
        const key = signed.entry.key;
        const new_rec = signed.entry.record;

        // Visible exact-key latest-wins. rust `parents()`:
        //   while !key.is_empty() { get_exact(..., include_empty=false); key.pop(); }
        // Tombstones are invisible; the empty key is never checked. Live
        // non-empty-key latest-wins stays strictly-greater.
        if (key.len != 0) {
            if (self.find(ns, author, key)) |idx| {
                const existing = self.items.items[idx].record;
                if (!existing.isEmpty() and new_rec.order(existing) != .gt)
                    return .not_inserted;
            }
        }

        // Proper non-empty prefixes; skip tombstone parents (rust `parents()` /
        // `get_exact(..., include_empty=false)`). Empty key is not a parent of
        // children (rust `while !key.is_empty()`).
        if (key.len > 1) {
            var plen = key.len - 1;
            while (plen > 0) : (plen -= 1) {
                if (self.find(ns, author, key[0..plen])) |idx| {
                    const existing = self.items.items[idx];
                    if (existing.record.isEmpty()) continue;
                    if (new_rec.order(existing.record) != .gt) return .not_inserted;
                }
            }
        }

        // rust `remove_prefix_filtered`: drop rows whose key starts with `key`
        // and whose record is older-or-equal (`entry.value() >= existing`).
        var removed: usize = 0;
        var i = self.items.items.len;
        while (i > 0) {
            i -= 1;
            const item = self.items.items[i];
            if (!item.namespace.eql(ns) or !item.author.eql(author)) continue;
            if (!std.mem.startsWith(u8, item.key, key)) continue;
            if (new_rec.order(item.record) == .lt) continue;
            self.allocator.free(item.key);
            _ = self.items.swapRemove(i);
            removed += 1;
        }

        // rust `entry_put` overwrites the identity even when the existing row
        // was not extracted (newer tombstone, or empty-key older live).
        if (self.find(ns, author, key)) |idx| {
            self.items.items[idx].record = new_rec;
            self.items.items[idx].author_signature = signed.author_signature;
            self.items.items[idx].namespace_signature = signed.namespace_signature;
            return .{ .inserted = removed };
        }

        const key_owned = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_owned);
        try self.items.append(self.allocator, .{
            .namespace = ns,
            .author = author,
            .key = key_owned,
            .record = new_rec,
            .author_signature = signed.author_signature,
            .namespace_signature = signed.namespace_signature,
        });
        return .{ .inserted = removed };
    }

    pub fn query(self: *const MemoryStore, q: Query, out: *std.ArrayList(SignedEntry)) Error!void {
        const start = out.items.len;
        for (self.items.items) |item| {
            if (!item.namespace.eql(q.namespace)) continue;
            if (q.author) |author| {
                if (!item.author.eql(author)) continue;
            }
            if (q.key) |exact| {
                if (!std.mem.eql(u8, item.key, exact)) continue;
            }
            if (q.prefix) |prefix| {
                if (!std.mem.startsWith(u8, item.key, prefix)) continue;
            }
            if (!q.include_empty and item.record.isEmpty()) continue;
            try out.append(self.allocator, item.asSigned());
        }
        const slice = out.items[start..];
        std.mem.sort(SignedEntry, slice, {}, struct {
            fn lessThan(_: void, a: SignedEntry, b: SignedEntry) bool {
                const oa = std.mem.order(u8, &a.entry.author.bytes, &b.entry.author.bytes);
                if (oa != .eq) return oa == .lt;
                return std.mem.order(u8, a.entry.key, b.entry.key) == .lt;
            }
        }.lessThan);
    }

    /// Every record in `namespace`, including tombstones. Keys borrow store memory.
    /// Ranger uses this — `query` hides empties by default.
    pub fn collectNamespace(
        self: *const MemoryStore,
        namespace: NamespaceId,
        out: *std.ArrayList(SignedEntry),
    ) Error!void {
        for (self.items.items) |item| {
            if (item.namespace.eql(namespace)) try out.append(self.allocator, item.asSigned());
        }
    }

    fn find(self: *const MemoryStore, namespace: NamespaceId, author: AuthorId, key: []const u8) ?usize {
        for (self.items.items, 0..) |item, i| {
            if (item.namespace.eql(namespace) and item.author.eql(author) and std.mem.eql(u8, item.key, key))
                return i;
        }
        return null;
    }
};

const testing = std.testing;
const Author = docs_keys.Author;
const NamespaceSecret = docs_keys.NamespaceSecret;

fn seedAuthor(b: u8) Author {
    return .fromBytes([_]u8{b} ** 32);
}

fn seedNs(b: u8) NamespaceSecret {
    return .fromBytes([_]u8{b} ** 32);
}

fn sign(
    ns: NamespaceSecret,
    author: Author,
    key: []const u8,
    record: Record,
    buf: []u8,
) !SignedEntry {
    return SignedEntry.fromParts(ns, author, key, record, buf);
}

test "insert get roundtrip of a signed entry" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const signed = try sign(ns, author, "hello", .fromContent("world", 7), &buf);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    const outcome = try store.insert(signed);
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, outcome);

    const got = store.get(ns.id(), author.id(), "hello", false).?;
    try testing.expect(got.entry.namespace.eql(ns.id()));
    try testing.expect(got.entry.author.eql(author.id()));
    try testing.expectEqualSlices(u8, "hello", got.entry.key);
    try testing.expectEqual(@as(u64, 7), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("world")));
    try testing.expectEqualSlices(u8, &signed.author_signature.bytes, &got.author_signature.bytes);
    try testing.expectEqualSlices(u8, &signed.namespace_signature.bytes, &got.namespace_signature.bytes);
}

test "insert rejects swapped signatures" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    var signed = try sign(ns, author, "hello", .fromContent("world", 1), &buf);
    const tmp = signed.author_signature;
    signed.author_signature = signed.namespace_signature;
    signed.namespace_signature = tmp;

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectError(error.BadSignature, store.insert(signed));
    try testing.expectEqual(@as(usize, 0), store.count());
}

test "insert rejects empty-hash xor empty-len" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    // Bypass Record.init's lack of enforcement: sign a well-formed record, then
    // tamper length so the store must still reject. Tampering breaks the
    // signature too — so also sign after constructing the invalid record
    // directly (canonical bytes include the bad len; signatures will verify,
    // empty invariant must still RED).
    const bad = rec.Record.init(rec.Hash.empty, 1, 0);
    const signed = try sign(ns, author, "k", bad, &buf);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectError(error.InvalidEmptyEntry, store.insert(signed));
    try testing.expectEqual(@as(usize, 0), store.count());
}

test "older timestamp is not_inserted; get keeps the newer" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const newer = try sign(ns, author, "hello", .fromContent("world", 2), &buf);
    var buf2: [256]u8 = undefined;
    const older = try sign(ns, author, "hello", .fromContent("older", 1), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(newer));
    try testing.expectEqual(InsertOutcome.not_inserted, try store.insert(older));
    const got = store.get(ns.id(), author.id(), "hello", false).?;
    try testing.expectEqual(@as(u64, 2), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("world")));
}

test "newer timestamp replaces" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const older = try sign(ns, author, "hello", .fromContent("world", 1), &buf);
    var buf2: [256]u8 = undefined;
    const newer = try sign(ns, author, "hello", .fromContent("WORLD", 2), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(older));
    try testing.expectEqual(InsertOutcome{ .inserted = 1 }, try store.insert(newer));
    try testing.expectEqual(@as(usize, 1), store.count());
    const got = store.get(ns.id(), author.id(), "hello", false).?;
    try testing.expectEqual(@as(u64, 2), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("WORLD")));
}

test "equal timestamp: greater content-hash wins, lesser is not_inserted" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    const a = rec.Record.fromContent("a", 5);
    const b = rec.Record.fromContent("b", 5);
    try testing.expect(a.order(b) != .eq);

    const lower = if (a.order(b) == .lt) a else b;
    const higher = if (a.order(b) == .gt) a else b;
    const lower_content: []const u8 = if (a.order(b) == .lt) "a" else "b";
    const higher_content: []const u8 = if (a.order(b) == .gt) "a" else "b";
    _ = lower_content;
    _ = higher_content;

    var buf: [256]u8 = undefined;
    const first = try sign(ns, author, "k", lower, &buf);
    var buf2: [256]u8 = undefined;
    const second = try sign(ns, author, "k", higher, &buf2);
    var buf3: [256]u8 = undefined;
    const again_lower = try sign(ns, author, "k", lower, &buf3);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(first));
    try testing.expectEqual(InsertOutcome{ .inserted = 1 }, try store.insert(second));
    try testing.expectEqual(InsertOutcome.not_inserted, try store.insert(again_lower));
    const got = store.get(ns.id(), author.id(), "k", false).?;
    try testing.expect(got.entry.record.content_hash.eql(higher.content_hash));
}

test "equal timestamp and equal hash is not_inserted" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const first = try sign(ns, author, "k", .fromContent("same", 9), &buf);
    var buf2: [256]u8 = undefined;
    const dup = try sign(ns, author, "k", .fromContent("same", 9), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(first));
    try testing.expectEqual(InsertOutcome.not_inserted, try store.insert(dup));
    try testing.expectEqual(@as(usize, 1), store.count());
}

test "different authors and namespaces do not conflict" {
    const ns = seedNs(0x11);
    const ns2 = seedNs(0x33);
    const a1 = seedAuthor(0x22);
    const a2 = seedAuthor(0x77);
    var buf: [256]u8 = undefined;
    const e1 = try sign(ns, a1, "k", .fromContent("one", 1), &buf);
    var buf2: [256]u8 = undefined;
    const e2 = try sign(ns, a2, "k", .fromContent("two", 1), &buf2);
    var buf3: [256]u8 = undefined;
    const e3 = try sign(ns2, a1, "k", .fromContent("three", 1), &buf3);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(e1));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(e2));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(e3));
    try testing.expectEqual(@as(usize, 3), store.count());
}

test "willow: newer parent removes older descendant; older parent does not block newer child" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const child = try sign(ns, author, "ab", .fromContent("child", 1), &buf);
    var buf2: [256]u8 = undefined;
    const parent = try sign(ns, author, "a", .fromContent("parent", 2), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(child));
    try testing.expectEqual(InsertOutcome{ .inserted = 1 }, try store.insert(parent));
    try testing.expectEqual(@as(usize, 1), store.count());
    try testing.expect(store.get(ns.id(), author.id(), "ab", false) == null);
    try testing.expect(store.get(ns.id(), author.id(), "a", false) != null);
}

test "willow: newer parent blocks older child; older parent lets newer child coexist" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const parent_new = try sign(ns, author, "a", .fromContent("P", 5), &buf);
    var buf2: [256]u8 = undefined;
    const child_old = try sign(ns, author, "ab", .fromContent("c", 1), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(parent_new));
    try testing.expectEqual(InsertOutcome.not_inserted, try store.insert(child_old));
    try testing.expectEqual(@as(usize, 1), store.count());

    var buf3: [256]u8 = undefined;
    const parent_old = try sign(ns, author, "x", .fromContent("p", 1), &buf3);
    var buf4: [256]u8 = undefined;
    const child_new = try sign(ns, author, "xy", .fromContent("c", 2), &buf4);
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(parent_old));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(child_new));
    try testing.expectEqual(@as(usize, 3), store.count());
    try testing.expect(store.get(ns.id(), author.id(), "x", false) != null);
    try testing.expect(store.get(ns.id(), author.id(), "xy", false) != null);
}

test "query by author, exact key, and key prefix; tombstones hidden by default" {
    const ns = seedNs(0x11);
    const a1 = seedAuthor(0x22);
    const a2 = seedAuthor(0x77);
    var buf: [256]u8 = undefined;
    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();

    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(try sign(ns, a1, "aa", .fromContent("1", 1), &buf)));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(try sign(ns, a1, "ab", .fromContent("2", 1), &buf)));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(try sign(ns, a1, "ba", .fromContent("3", 1), &buf)));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(try sign(ns, a2, "aa", .fromContent("4", 1), &buf)));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(try sign(ns, a1, "tomb", .empty(1), &buf)));

    var out: std.ArrayList(SignedEntry) = .empty;
    defer out.deinit(testing.allocator);

    try store.query(.{ .namespace = ns.id(), .prefix = "a" }, &out);
    try testing.expectEqual(@as(usize, 3), out.items.len); // a1 aa, a1 ab, a2 aa
    try testing.expectEqualSlices(u8, "aa", out.items[0].entry.key);
    try testing.expect(out.items[0].entry.author.eql(a1.id()));
    try testing.expectEqualSlices(u8, "ab", out.items[1].entry.key);
    try testing.expectEqualSlices(u8, "aa", out.items[2].entry.key);
    try testing.expect(out.items[2].entry.author.eql(a2.id()));

    out.clearRetainingCapacity();
    try store.query(.{ .namespace = ns.id(), .author = a1.id(), .prefix = "a" }, &out);
    try testing.expectEqual(@as(usize, 2), out.items.len);

    out.clearRetainingCapacity();
    try store.query(.{ .namespace = ns.id(), .key = "aa" }, &out);
    try testing.expectEqual(@as(usize, 2), out.items.len);

    try testing.expect(store.get(ns.id(), a1.id(), "tomb", false) == null);
    try testing.expect(store.get(ns.id(), a1.id(), "tomb", true) != null);

    out.clearRetainingCapacity();
    try store.query(.{ .namespace = ns.id(), .key = "tomb" }, &out);
    try testing.expectEqual(@as(usize, 0), out.items.len);
    try store.query(.{ .namespace = ns.id(), .key = "tomb", .include_empty = true }, &out);
    try testing.expectEqual(@as(usize, 1), out.items.len);
}

test "A: tombstone does not block older live at exact key" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const tomb = try sign(ns, author, "k", .empty(5), &buf);
    var buf2: [256]u8 = undefined;
    const older_live = try sign(ns, author, "k", .fromContent("x", 1), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(tomb));
    // rust prefixes_of skips the tomb; entry_put overwrites. removed=0.
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(older_live));
    const got = store.get(ns.id(), author.id(), "k", false).?;
    try testing.expectEqual(@as(u64, 1), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("x")));
    try testing.expectEqual(@as(usize, 1), store.count());
}

test "B: live then tomb then mid live resurrects" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const live1 = try sign(ns, author, "k", .fromContent("a", 1), &buf);
    var buf2: [256]u8 = undefined;
    const tomb = try sign(ns, author, "k", .empty(5), &buf2);
    var buf3: [256]u8 = undefined;
    const live3 = try sign(ns, author, "k", .fromContent("b", 3), &buf3);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(live1));
    try testing.expectEqual(InsertOutcome{ .inserted = 1 }, try store.insert(tomb));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(live3));
    const got = store.get(ns.id(), author.id(), "k", false).?;
    try testing.expectEqual(@as(u64, 3), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("b")));
}

test "I: empty-key latest is overwrite, not timestamp-wins" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const newer = try sign(ns, author, "", .fromContent("five", 5), &buf);
    var buf2: [256]u8 = undefined;
    const older = try sign(ns, author, "", .fromContent("one", 1), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(newer));
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(older));
    const got = store.get(ns.id(), author.id(), "", false).?;
    try testing.expectEqual(@as(u64, 1), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("one")));
}

test "E1: same-timestamp live overwrites tomb even with lesser hash" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const tomb = try sign(ns, author, "k", .empty(5), &buf);
    var buf2: [256]u8 = undefined;
    const live = try sign(ns, author, "k", .fromContent("x", 5), &buf2);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(tomb));
    _ = try store.insert(live);
    const got = store.get(ns.id(), author.id(), "k", true).?;
    try testing.expect(!got.entry.record.isEmpty());
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("x")));
    try testing.expectEqual(@as(u64, 5), got.entry.record.timestamp);
}

test "live non-empty-key latest-wins still strictly-greater" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const live = try sign(ns, author, "k", .fromContent("keep", 5), &buf);
    var buf2: [256]u8 = undefined;
    const older_live = try sign(ns, author, "k", .fromContent("old", 1), &buf2);
    var buf3: [256]u8 = undefined;
    const older_tomb = try sign(ns, author, "k", .empty(1), &buf3);

    var store = MemoryStore.init(testing.allocator);
    defer store.deinit();
    try testing.expectEqual(InsertOutcome{ .inserted = 0 }, try store.insert(live));
    try testing.expectEqual(InsertOutcome.not_inserted, try store.insert(older_live));
    try testing.expectEqual(InsertOutcome.not_inserted, try store.insert(older_tomb));
    const got = store.get(ns.id(), author.id(), "k", false).?;
    try testing.expectEqual(@as(u64, 5), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(rec.Hash.of("keep")));
}
