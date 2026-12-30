//! Query builder over the replica store (S9).
//!
//! Behavioral match for `iroh-docs/src/store.rs` Query / QueryBuilder
//! + `store/util.rs` `LatestPerKeySelector` + `sync.rs` `test_replica_queries`.
//! Tombstones participate in latest-per-key; empty winners are hidden unless
//! `include_empty`. Equal timestamps are first-wins (timestamp only).

const std = @import("std");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const store_mod = @import("store.zig");

pub const AuthorId = docs_keys.AuthorId;
pub const NamespaceId = docs_keys.NamespaceId;
pub const SignedEntry = rec.SignedEntry;
pub const MemoryStore = store_mod.MemoryStore;
pub const Error = store_mod.Error;

pub const SortBy = enum { author_key, key_author };
pub const SortDirection = enum { asc, desc };
pub const Kind = enum { flat, single_latest_per_key };

pub const Query = struct {
    namespace: NamespaceId,
    author: ?AuthorId = null,
    key: ?[]const u8 = null,
    prefix: ?[]const u8 = null,
    include_empty: bool = false,
    limit: ?u64 = null,
    offset: u64 = 0,
    sort_by: SortBy = .author_key,
    sort_direction: SortDirection = .asc,
    kind: Kind = .flat,

    pub fn all(namespace: NamespaceId) Query {
        return .{ .namespace = namespace };
    }

    pub fn singleLatestPerKey(namespace: NamespaceId) Query {
        return .{ .namespace = namespace, .kind = .single_latest_per_key, .sort_by = .key_author };
    }

    pub fn keyExact(self: Query, key: []const u8) Query {
        var q = self;
        q.key = key;
        return q;
    }

    pub fn keyPrefix(self: Query, prefix: []const u8) Query {
        var q = self;
        q.prefix = prefix;
        return q;
    }

    pub fn filterAuthor(self: Query, id: AuthorId) Query {
        var q = self;
        q.author = id;
        return q;
    }

    pub fn includeEmpty(self: Query) Query {
        var q = self;
        q.include_empty = true;
        return q;
    }

    pub fn withLimit(self: Query, n: u64) Query {
        var q = self;
        q.limit = n;
        return q;
    }

    pub fn withOffset(self: Query, n: u64) Query {
        var q = self;
        q.offset = n;
        return q;
    }

    pub fn sortBy(self: Query, by: SortBy, dir: SortDirection) Query {
        var q = self;
        q.sort_by = by;
        q.sort_direction = dir;
        return q;
    }

    pub fn sortDirection(self: Query, dir: SortDirection) Query {
        var q = self;
        q.sort_direction = dir;
        return q;
    }
};

pub fn run(store: *const MemoryStore, q: Query, out: *std.ArrayList(SignedEntry)) Error!void {
    var raw: std.ArrayList(SignedEntry) = .empty;
    defer raw.deinit(store.allocator);
    // Latest-per-key must see tombstones: rust keeps them in LatestPerKeySelector
    // and only hides an empty *winner* when `!include_empty`.
    try store.query(.{
        .namespace = q.namespace,
        .author = q.author,
        .key = q.key,
        .prefix = q.prefix,
        .include_empty = q.include_empty or q.kind == .single_latest_per_key,
    }, &raw);

    if (q.kind == .single_latest_per_key) {
        collapseLatestPerKey(&raw);
        if (!q.include_empty) hideEmptyWinners(&raw);
    }

    std.mem.sort(SignedEntry, raw.items, q, struct {
        fn lessThan(query: Query, a: SignedEntry, b: SignedEntry) bool {
            const ord = switch (query.sort_by) {
                .author_key => blk: {
                    const oa = std.mem.order(u8, &a.entry.author.bytes, &b.entry.author.bytes);
                    if (oa != .eq) break :blk oa;
                    break :blk std.mem.order(u8, a.entry.key, b.entry.key);
                },
                .key_author => blk: {
                    const ok = std.mem.order(u8, a.entry.key, b.entry.key);
                    if (ok != .eq) break :blk ok;
                    break :blk std.mem.order(u8, &a.entry.author.bytes, &b.entry.author.bytes);
                },
            };
            return switch (query.sort_direction) {
                .asc => ord == .lt,
                .desc => ord == .gt,
            };
        }
    }.lessThan);

    const start: usize = @intCast(@min(q.offset, raw.items.len));
    const rest = raw.items[start..];
    const take: usize = if (q.limit) |n| @min(rest.len, @as(usize, @intCast(n))) else rest.len;
    try out.appendSlice(store.allocator, rest[0..take]);
}

/// rust `LatestPerKeySelector`: items in key order; same key keeps the later
/// timestamp; equal timestamp keeps the first. `Record.order` (hash tie-break)
/// is a store-insert rule, not a query rule.
fn collapseLatestPerKey(list: *std.ArrayList(SignedEntry)) void {
    if (list.items.len == 0) return;
    std.mem.sort(SignedEntry, list.items, {}, struct {
        fn lessThan(_: void, a: SignedEntry, b: SignedEntry) bool {
            const ok = std.mem.order(u8, a.entry.key, b.entry.key);
            if (ok != .eq) return ok == .lt;
            return std.mem.order(u8, &a.entry.author.bytes, &b.entry.author.bytes) == .lt;
        }
    }.lessThan);

    var write: usize = 0;
    var i: usize = 0;
    while (i < list.items.len) {
        var best = list.items[i];
        var j = i + 1;
        while (j < list.items.len and std.mem.eql(u8, list.items[j].entry.key, best.entry.key)) {
            if (list.items[j].entry.record.timestamp > best.entry.record.timestamp) {
                best = list.items[j];
            }
            j += 1;
        }
        list.items[write] = best;
        write += 1;
        i = j;
    }
    list.items.len = write;
}

fn hideEmptyWinners(list: *std.ArrayList(SignedEntry)) void {
    var i: usize = 0;
    while (i < list.items.len) {
        if (list.items[i].entry.record.isEmpty()) {
            _ = list.swapRemove(i);
        } else {
            i += 1;
        }
    }
}

const testing = std.testing;
const Author = docs_keys.Author;
const NamespaceSecret = docs_keys.NamespaceSecret;

fn seedAuthor(b: u8) Author {
    return .fromBytes([_]u8{b} ** 32);
}

fn seedNs(b: u8) NamespaceSecret {
    return .fromBytes([_]u8{b} ** 32);
}

fn put(
    store: *MemoryStore,
    ns: NamespaceSecret,
    author: Author,
    key: []const u8,
    value: []const u8,
    ts: u64,
) !void {
    try putRecord(store, ns, author, key, .fromContent(value, ts));
}

fn putRecord(
    store: *MemoryStore,
    ns: NamespaceSecret,
    author: Author,
    key: []const u8,
    record: rec.Record,
) !void {
    var buf: [256]u8 = undefined;
    const signed = try rec.SignedEntry.fromParts(ns, author, key, record, &buf);
    _ = try store.insert(signed);
}

test "query builder matches rust test_replica_queries shapes" {
    const alloc = testing.allocator;
    const ns = seedNs(0x11);
    const a1 = seedAuthor(0x01);
    const a2 = seedAuthor(0x02);
    const a3 = seedAuthor(0x03);
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    try put(&store, ns, a2, "hi/world", "a2", 1);
    try put(&store, ns, a1, "hi/world", "a1", 2);
    try put(&store, ns, a2, "hi/moon", "a1", 3);
    try put(&store, ns, a3, "hi", "a3", 4);

    var out: std.ArrayList(SignedEntry) = .empty;
    defer out.deinit(alloc);

    try run(&store, .all(ns.id()), &out);
    try testing.expectEqual(@as(usize, 4), out.items.len);
    // AuthorId is the public key, not the seed — only require AuthorKey order.
    var i: usize = 0;
    while (i + 1 < out.items.len) : (i += 1) {
        const a = out.items[i];
        const b = out.items[i + 1];
        const oa = std.mem.order(u8, &a.entry.author.bytes, &b.entry.author.bytes);
        if (oa == .eq) {
            try testing.expect(std.mem.order(u8, a.entry.key, b.entry.key) != .gt);
        } else {
            try testing.expect(oa == .lt);
        }
    }

    out.clearRetainingCapacity();
    try run(&store, Query.singleLatestPerKey(ns.id()), &out);
    try testing.expectEqual(@as(usize, 3), out.items.len);
    try testing.expectEqualSlices(u8, "hi", out.items[0].entry.key);
    try testing.expect(out.items[0].entry.author.eql(a3.id()));
    try testing.expectEqualSlices(u8, "hi/moon", out.items[1].entry.key);
    try testing.expectEqualSlices(u8, "hi/world", out.items[2].entry.key);
    try testing.expect(out.items[2].entry.author.eql(a1.id()));

    out.clearRetainingCapacity();
    try run(&store, Query.singleLatestPerKey(ns.id()).sortDirection(.desc), &out);
    try testing.expectEqualSlices(u8, "hi/world", out.items[0].entry.key);
    try testing.expectEqualSlices(u8, "hi/moon", out.items[1].entry.key);
    try testing.expectEqualSlices(u8, "hi", out.items[2].entry.key);

    out.clearRetainingCapacity();
    var pref: std.ArrayList(SignedEntry) = .empty;
    defer pref.deinit(alloc);
    try run(&store, Query.all(ns.id()).keyPrefix("hi/"), &pref);
    try testing.expectEqual(@as(usize, 3), pref.items.len);
    try run(&store, Query.all(ns.id()).keyPrefix("hi/").withOffset(1).withLimit(1), &out);
    try testing.expectEqual(@as(usize, 1), out.items.len);
    try testing.expectEqualSlices(u8, pref.items[1].entry.key, out.items[0].entry.key);
    try testing.expect(pref.items[1].entry.author.eql(out.items[0].entry.author));

    out.clearRetainingCapacity();
    try run(&store, Query.all(ns.id()).sortBy(.key_author, .asc), &out);
    try testing.expectEqualSlices(u8, "hi", out.items[0].entry.key);
    try testing.expectEqualSlices(u8, "hi/moon", out.items[1].entry.key);
    try testing.expectEqualSlices(u8, "hi/world", out.items[2].entry.key);
    try testing.expectEqualSlices(u8, "hi/world", out.items[3].entry.key);
    const world_ord = std.mem.order(u8, &out.items[2].entry.author.bytes, &out.items[3].entry.author.bytes);
    try testing.expect(world_ord == .lt);
}

// rust LatestPerKeySelector + QueryIterator empty-after-select:
// live@10 then tombstone@20 (different authors) → default 0 rows; include_empty
// shows the empty winner. Dropping tombstones before collapse resurrects the live row.
test "single_latest_per_key does not resurrect a tombstoned key" {
    const alloc = testing.allocator;
    const ns = seedNs(0x11);
    const a1 = seedAuthor(0x01);
    const a2 = seedAuthor(0x02);
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    try put(&store, ns, a1, "k", "live", 10);
    try putRecord(&store, ns, a2, "k", .empty(20));

    var out: std.ArrayList(SignedEntry) = .empty;
    defer out.deinit(alloc);
    try run(&store, Query.singleLatestPerKey(ns.id()), &out);
    try testing.expectEqual(@as(usize, 0), out.items.len);

    out.clearRetainingCapacity();
    try run(&store, Query.singleLatestPerKey(ns.id()).includeEmpty(), &out);
    try testing.expectEqual(@as(usize, 1), out.items.len);
    try testing.expect(out.items[0].entry.record.isEmpty());
    try testing.expect(out.items[0].entry.author.eql(a2.id()));
}

// rust first-wins on equal timestamp (author seed 0x02 / content "aaa").
// Record.order hash-tie-breaks to "bbb" (author 0x01) — that path must stay RED.
test "single_latest_per_key equal timestamp is rust first-wins not Record.order" {
    const alloc = testing.allocator;
    const ns = seedNs(0x11);
    const a1 = seedAuthor(0x01);
    const a2 = seedAuthor(0x02);
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    try put(&store, ns, a1, "k", "bbb", 10);
    try put(&store, ns, a2, "k", "aaa", 10);

    const rec_bbb = rec.Record.fromContent("bbb", 10);
    const rec_aaa = rec.Record.fromContent("aaa", 10);
    try testing.expectEqual(std.math.Order.gt, rec_bbb.order(rec_aaa));

    var out: std.ArrayList(SignedEntry) = .empty;
    defer out.deinit(alloc);
    try run(&store, Query.singleLatestPerKey(ns.id()), &out);
    try testing.expectEqual(@as(usize, 1), out.items.len);
    try testing.expect(out.items[0].entry.author.eql(a2.id()));
    try testing.expectEqualSlices(u8, "k", out.items[0].entry.key);
    try testing.expect(out.items[0].entry.record.content_hash.eql(rec.Hash.of("aaa")));
}
