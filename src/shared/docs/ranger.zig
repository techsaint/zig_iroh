//! Range-based set reconciliation (iroh-docs ranger) over `MemoryStore` (S3).
//!
//! Algorithm (Aljoscha Meyer; `iroh-docs/src/ranger.rs` @ 091e8cac):
//! commutative XOR-of-BLAKE3 fingerprints over a key range; on mismatch,
//! recurse-split (`SyncConfig.split_factor`, default 2) until a range is small
//! (`max_set_size`, default 1) or empty, then exchange `RangeItem`s. Incoming
//! items go through `MemoryStore.insert` (signatures + willow latest-wins).
//!
//! Keys are `RecordIdentifier` = namespace||author||key (lexicographic). A
//! ranger session is **per-namespace** (rust `StoreInstance` / `Replica`).
//! Entry fingerprint is blake3(namespace||author||key||timestamp_be||content_hash);
//! empty-set fingerprint is blake3(""). ContentStatus is carried but S3 always
//! sends `.missing` (no blobs fetch). Postcard / `/iroh-sync/1` is S4.
//!
//! `force_fingerprint_match` is a test-only mutation: treating every fingerprint
//! as equal MUST leave divergent stores divergent (the discriminating RED).

const std = @import("std");
const hash_mod = @import("../hash.zig");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const store_mod = @import("store.zig");

const Blake3 = std.crypto.hash.Blake3;
const Hash = hash_mod.Hash;
pub const NamespaceId = docs_keys.NamespaceId;
pub const AuthorId = docs_keys.AuthorId;
pub const SignedEntry = rec.SignedEntry;
pub const Record = rec.Record;
pub const MemoryStore = store_mod.MemoryStore;
pub const Error = store_mod.Error || error{TooManyRounds};

pub const ContentStatus = enum {
    complete,
    incomplete,
    missing,
};

pub const Fingerprint = struct {
    bytes: [32]u8,

    pub fn empty() Fingerprint {
        return .{ .bytes = Hash.empty.bytes };
    }

    pub fn xorIn(self: *Fingerprint, other: Fingerprint) void {
        for (&self.bytes, other.bytes) |*a, b| a.* ^= b;
    }

    pub fn eql(self: Fingerprint, other: Fingerprint) bool {
        return std.mem.eql(u8, &self.bytes, &other.bytes);
    }
};

/// iroh-docs `RecordIdentifier`: namespace[32] || author[32] || key.
pub const RecordId = struct {
    namespace: NamespaceId,
    author: AuthorId,
    key: []const u8,

    pub fn fromEntry(e: rec.Entry) RecordId {
        return .{ .namespace = e.namespace, .author = e.author, .key = e.key };
    }

    pub fn zero() RecordId {
        return .{
            .namespace = .fromBytes([_]u8{0} ** 32),
            .author = .fromBytes([_]u8{0} ** 32),
            .key = &.{},
        };
    }

    pub fn order(self: RecordId, other: RecordId) std.math.Order {
        const ns = std.mem.order(u8, &self.namespace.bytes, &other.namespace.bytes);
        if (ns != .eq) return ns;
        const au = std.mem.order(u8, &self.author.bytes, &other.author.bytes);
        if (au != .eq) return au;
        return std.mem.order(u8, self.key, other.key);
    }

    pub fn eql(self: RecordId, other: RecordId) bool {
        return self.order(other) == .eq;
    }
};

pub const Range = struct {
    x: RecordId,
    y: RecordId,

    pub fn isAll(self: Range) bool {
        return self.x.eql(self.y);
    }

    /// Wrap-around contains: x==y → all; x<y → [x,y); x>y → S\[y,x).
    pub fn contains(self: Range, t: RecordId) bool {
        return switch (self.x.order(self.y)) {
            .eq => true,
            .lt => self.x.order(t) != .gt and t.order(self.y) == .lt,
            .gt => self.x.order(t) != .gt or t.order(self.y) == .lt,
        };
    }
};

pub const ItemValue = struct {
    entry: SignedEntry,
    status: ContentStatus,
};

pub const MessagePart = union(enum) {
    range_fingerprint: struct {
        range: Range,
        fingerprint: Fingerprint,
    },
    range_item: struct {
        range: Range,
        values: []ItemValue,
        have_local: bool,
    },
};

pub const Message = struct {
    arena: *std.heap.ArenaAllocator,
    parts: []MessagePart,

    pub fn deinit(self: *Message) void {
        const child = self.arena.child_allocator;
        self.arena.deinit();
        child.destroy(self.arena);
        self.* = undefined;
    }
};

pub const SyncConfig = struct {
    max_set_size: usize = 1,
    split_factor: usize = 2,
};

pub const ProcessOpts = struct {
    config: SyncConfig = .{},
    /// Test-only: treat every fingerprint as equal (false-match). A correct
    /// ranger must NOT converge under this mutation when the sets differ.
    force_fingerprint_match: bool = false,
};

pub const ReconcileStats = struct {
    alice_to_bob: usize = 0,
    bob_to_alice: usize = 0,
};

pub fn entryFingerprint(e: SignedEntry) Fingerprint {
    var hasher = Blake3.init(.{});
    hasher.update(&e.entry.namespace.bytes);
    hasher.update(&e.entry.author.bytes);
    hasher.update(e.entry.key);
    var ts: [8]u8 = undefined;
    std.mem.writeInt(u64, &ts, e.entry.record.timestamp, .big);
    hasher.update(&ts);
    hasher.update(&e.entry.record.content_hash.bytes);
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return .{ .bytes = out };
}

pub fn fingerprintStore(store: *const MemoryStore, namespace: NamespaceId) Error!Fingerprint {
    var tmp: std.ArrayList(SignedEntry) = .empty;
    defer tmp.deinit(store.allocator);
    try store.collectNamespace(namespace, &tmp);
    var fp = Fingerprint.empty();
    for (tmp.items) |e| fp.xorIn(entryFingerprint(e));
    return fp;
}

fn firstId(store: *const MemoryStore, namespace: NamespaceId) Error!RecordId {
    var tmp: std.ArrayList(SignedEntry) = .empty;
    defer tmp.deinit(store.allocator);
    try store.collectNamespace(namespace, &tmp);
    if (tmp.items.len == 0) return .zero();
    var best = RecordId.fromEntry(tmp.items[0].entry);
    for (tmp.items[1..]) |e| {
        const id = RecordId.fromEntry(e.entry);
        if (id.order(best) == .lt) best = id;
    }
    return best;
}

const Owned = struct {
    namespace: NamespaceId,
    author: AuthorId,
    key: []u8,
    record: Record,
    author_signature: rec.Signature,
    namespace_signature: rec.Signature,

    fn fromSigned(allocator: std.mem.Allocator, s: SignedEntry) Error!Owned {
        return .{
            .namespace = s.entry.namespace,
            .author = s.entry.author,
            .key = try allocator.dupe(u8, s.entry.key),
            .record = s.entry.record,
            .author_signature = s.author_signature,
            .namespace_signature = s.namespace_signature,
        };
    }

    fn deinit(self: *Owned, allocator: std.mem.Allocator) void {
        allocator.free(self.key);
    }

    fn id(self: *const Owned) RecordId {
        return .{ .namespace = self.namespace, .author = self.author, .key = self.key };
    }

    fn asSigned(self: *const Owned) SignedEntry {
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

fn loadRange(
    allocator: std.mem.Allocator,
    store: *const MemoryStore,
    namespace: NamespaceId,
    range: Range,
) Error![]Owned {
    var tmp: std.ArrayList(SignedEntry) = .empty;
    defer tmp.deinit(store.allocator);
    try store.collectNamespace(namespace, &tmp);

    var out: std.ArrayList(Owned) = .empty;
    errdefer {
        for (out.items) |*o| o.deinit(allocator);
        out.deinit(allocator);
    }
    for (tmp.items) |e| {
        if (range.contains(.fromEntry(e.entry))) {
            try out.append(allocator, try .fromSigned(allocator, e));
        }
    }
    std.mem.sort(Owned, out.items, {}, struct {
        fn lessThan(_: void, a: Owned, b: Owned) bool {
            return a.id().order(b.id()) == .lt;
        }
    }.lessThan);
    return out.toOwnedSlice(allocator);
}

fn freeOwned(allocator: std.mem.Allocator, items: []Owned) void {
    for (items) |*o| o.deinit(allocator);
    allocator.free(items);
}

fn fingerprintSlice(items: []const Owned) Fingerprint {
    var fp = Fingerprint.empty();
    for (items) |o| fp.xorIn(entryFingerprint(o.asSigned()));
    return fp;
}

fn newMessage(allocator: std.mem.Allocator) Error!Message {
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    return .{ .arena = arena, .parts = &.{} };
}

fn cloneId(alloc: std.mem.Allocator, id: RecordId) Error!RecordId {
    return .{
        .namespace = id.namespace,
        .author = id.author,
        .key = try alloc.dupe(u8, id.key),
    };
}

fn cloneRange(alloc: std.mem.Allocator, range: Range) Error!Range {
    return .{ .x = try cloneId(alloc, range.x), .y = try cloneId(alloc, range.y) };
}

fn cloneSigned(alloc: std.mem.Allocator, s: SignedEntry) Error!SignedEntry {
    return .{
        .entry = .{
            .namespace = s.entry.namespace,
            .author = s.entry.author,
            .key = try alloc.dupe(u8, s.entry.key),
            .record = s.entry.record,
        },
        .author_signature = s.author_signature,
        .namespace_signature = s.namespace_signature,
    };
}

fn cloneValues(alloc: std.mem.Allocator, items: []const Owned) Error![]ItemValue {
    const out = try alloc.alloc(ItemValue, items.len);
    for (items, out) |o, *dst| {
        dst.* = .{ .entry = try cloneSigned(alloc, o.asSigned()), .status = .missing };
    }
    return out;
}

pub fn initialMessage(
    allocator: std.mem.Allocator,
    store: *const MemoryStore,
    namespace: NamespaceId,
) Error!Message {
    var msg = try newMessage(allocator);
    errdefer msg.deinit();
    const aa = msg.arena.allocator();

    const first = try firstId(store, namespace);
    const range = Range{ .x = try cloneId(aa, first), .y = try cloneId(aa, first) };
    const fp = try fingerprintStore(store, namespace);
    const parts = try aa.alloc(MessagePart, 1);
    parts[0] = .{ .range_fingerprint = .{ .range = range, .fingerprint = fp } };
    msg.parts = parts;
    return msg;
}

pub fn processMessage(
    allocator: std.mem.Allocator,
    store: *MemoryStore,
    namespace: NamespaceId,
    incoming: *const Message,
    opts: ProcessOpts,
) Error!?Message {
    var out_msg = try newMessage(allocator);
    errdefer out_msg.deinit();
    const aa = out_msg.arena.allocator();
    var out_parts: std.ArrayList(MessagePart) = .empty;

    // Pass 1: RangeItem (diff computed BEFORE storing incoming, matching rust).
    for (incoming.parts) |part| {
        const item = switch (part) {
            .range_item => |it| it,
            .range_fingerprint => continue,
        };

        var diff: ?[]Owned = null;
        if (!item.have_local) {
            const ours = try loadRange(allocator, store, namespace, item.range);
            var keep: std.ArrayList(Owned) = .empty;
            errdefer {
                for (keep.items) |*o| o.deinit(allocator);
                keep.deinit(allocator);
            }
            for (ours) |o| {
                var drop_it = false;
                for (item.values) |theirs| {
                    const tid = RecordId.fromEntry(theirs.entry.entry);
                    if (o.id().eql(tid) and theirs.entry.entry.record.order(o.record) != .lt) {
                        drop_it = true;
                        break;
                    }
                }
                if (drop_it) {
                    var tmp = o;
                    tmp.deinit(allocator);
                } else {
                    try keep.append(allocator, o);
                }
            }
            allocator.free(ours);
            diff = try keep.toOwnedSlice(allocator);
        }

        for (item.values) |v| {
            if (!v.entry.entry.namespace.eql(namespace)) continue;
            _ = store.insert(v.entry) catch |err| switch (err) {
                error.BadSignature, error.InvalidEmptyEntry => continue,
                else => return err,
            };
        }

        if (diff) |d| {
            defer freeOwned(allocator, d);
            if (d.len != 0) {
                try out_parts.append(aa, .{
                    .range_item = .{
                        .range = try cloneRange(aa, item.range),
                        .values = try cloneValues(aa, d),
                        .have_local = true,
                    },
                });
            }
        }
    }

    // Pass 2: RangeFingerprint.
    for (incoming.parts) |part| {
        const fp_part = switch (part) {
            .range_fingerprint => |fp| fp,
            .range_item => continue,
        };
        const range = fp_part.range;
        const local = try loadRange(allocator, store, namespace, range);
        defer freeOwned(allocator, local);
        const local_fp = fingerprintSlice(local);

        if (opts.force_fingerprint_match or local_fp.eql(fp_part.fingerprint)) continue;

        if (local.len <= 1 or fp_part.fingerprint.eql(.empty())) {
            try out_parts.append(aa, .{
                .range_item = .{
                    .range = try cloneRange(aa, range),
                    .values = try cloneValues(aa, local),
                    .have_local = false,
                },
            });
            continue;
        }

        const num = local.len;
        const k = opts.config.split_factor;
        var start_index: usize = 0;
        for (local) |el| {
            if (el.id().order(range.x) != .lt) break;
            start_index += 1;
        }

        const Pivot = struct {
            fn key(items: []const Owned, start: usize, n: usize, split: usize, i: usize) RecordId {
                const ii = i % split;
                const offset = (n * (ii + 1)) / split;
                const idx = (start + offset) % n;
                return items[idx].id();
            }
        };

        var ranges: std.ArrayList(Range) = .empty;
        defer ranges.deinit(allocator);

        if (range.isAll()) {
            var i: usize = 0;
            while (i < k) : (i += 1) {
                const x = Pivot.key(local, start_index, num, k, i);
                const y = Pivot.key(local, start_index, num, k, i + 1);
                if (!x.eql(y)) try ranges.append(allocator, .{ .x = x, .y = y });
            }
        } else {
            try ranges.append(allocator, .{
                .x = range.x,
                .y = Pivot.key(local, start_index, num, k, 0),
            });
            if (k >= 2) {
                var i: usize = 0;
                while (i < k - 2) : (i += 1) {
                    const x = Pivot.key(local, start_index, num, k, i);
                    const y = Pivot.key(local, start_index, num, k, i + 1);
                    if (!x.eql(y)) try ranges.append(allocator, .{ .x = x, .y = y });
                }
            }
            try ranges.append(allocator, .{
                .x = Pivot.key(local, start_index, num, k, k - 2),
                .y = range.y,
            });
        }

        for (ranges.items) |sub| {
            const chunk = try loadRange(allocator, store, namespace, sub);
            defer freeOwned(allocator, chunk);
            const sub_fp = fingerprintSlice(chunk);
            if (chunk.len > opts.config.max_set_size) {
                try out_parts.append(aa, .{
                    .range_fingerprint = .{
                        .range = try cloneRange(aa, sub),
                        .fingerprint = sub_fp,
                    },
                });
            } else {
                try out_parts.append(aa, .{
                    .range_item = .{
                        .range = try cloneRange(aa, sub),
                        .values = try cloneValues(aa, chunk),
                        .have_local = false,
                    },
                });
            }
        }
    }

    if (out_parts.items.len == 0) {
        out_msg.deinit();
        return null;
    }
    out_msg.parts = try out_parts.toOwnedSlice(aa);
    return out_msg;
}

pub fn reconcile(
    allocator: std.mem.Allocator,
    alice: *MemoryStore,
    bob: *MemoryStore,
    namespace: NamespaceId,
    opts: ProcessOpts,
) Error!ReconcileStats {
    var stats = ReconcileStats{};
    var current: ?Message = try initialMessage(allocator, alice, namespace);
    var from_alice = true;
    while (current) |msg_val| {
        var msg = msg_val;
        if (stats.alice_to_bob + stats.bob_to_alice >= 100) {
            msg.deinit();
            return error.TooManyRounds;
        }
        const reply = if (from_alice) blk: {
            stats.alice_to_bob += 1;
            break :blk try processMessage(allocator, bob, namespace, &msg, opts);
        } else blk: {
            stats.bob_to_alice += 1;
            break :blk try processMessage(allocator, alice, namespace, &msg, opts);
        };
        msg.deinit();
        current = reply;
        from_alice = !from_alice;
    }
    return stats;
}

fn survivorsEqual(a: *const MemoryStore, b: *const MemoryStore, namespace: NamespaceId) Error!bool {
    var aa: std.ArrayList(SignedEntry) = .empty;
    defer aa.deinit(a.allocator);
    var bb: std.ArrayList(SignedEntry) = .empty;
    defer bb.deinit(b.allocator);
    try a.collectNamespace(namespace, &aa);
    try b.collectNamespace(namespace, &bb);
    if (aa.items.len != bb.items.len) return false;
    std.mem.sort(SignedEntry, aa.items, {}, recIdLess);
    std.mem.sort(SignedEntry, bb.items, {}, recIdLess);
    for (aa.items, bb.items) |l, r| {
        if (!RecordId.fromEntry(l.entry).eql(.fromEntry(r.entry))) return false;
        if (l.entry.record.order(r.entry.record) != .eq) return false;
    }
    return true;
}

fn recIdLess(_: void, a: SignedEntry, b: SignedEntry) bool {
    return RecordId.fromEntry(a.entry).order(.fromEntry(b.entry)) == .lt;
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
    content: []const u8,
    ts: u64,
) !void {
    var buf: [512]u8 = undefined;
    const signed = try SignedEntry.fromParts(ns, author, key, .fromContent(content, ts), &buf);
    _ = try store.insert(signed);
}

test "empty-set fingerprint is blake3 of empty input" {
    try testing.expectEqualSlices(u8, &Hash.empty.bytes, &Fingerprint.empty().bytes);
}

test "entry fingerprint is commutative XOR over a range" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var buf: [256]u8 = undefined;
    const a = try SignedEntry.fromParts(ns, author, "ape", .fromContent("1", 1), &buf);
    var buf2: [256]u8 = undefined;
    const b = try SignedEntry.fromParts(ns, author, "bee", .fromContent("2", 1), &buf2);

    var fp_ab = Fingerprint.empty();
    fp_ab.xorIn(entryFingerprint(a));
    fp_ab.xorIn(entryFingerprint(b));
    var fp_ba = Fingerprint.empty();
    fp_ba.xorIn(entryFingerprint(b));
    fp_ba.xorIn(entryFingerprint(a));
    try testing.expect(fp_ab.eql(fp_ba));
    try testing.expect(!fp_ab.eql(.empty()));
}

test "identical stores: one fingerprint, no items, stay equal" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var alice = MemoryStore.init(testing.allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(testing.allocator);
    defer bob.deinit();
    try put(&alice, ns, author, "ape", "1", 1);
    try put(&alice, ns, author, "bee", "2", 1);
    try put(&bob, ns, author, "ape", "1", 1);
    try put(&bob, ns, author, "bee", "2", 1);

    const stats = try reconcile(testing.allocator, &alice, &bob, ns.id(), .{});
    try testing.expectEqual(@as(usize, 1), stats.alice_to_bob);
    try testing.expectEqual(@as(usize, 0), stats.bob_to_alice);
    try testing.expect(try survivorsEqual(&alice, &bob, ns.id()));
    try testing.expectEqual(@as(usize, 2), alice.count());
}

test "divergent stores converge to the union" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var alice = MemoryStore.init(testing.allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(testing.allocator);
    defer bob.deinit();
    try put(&alice, ns, author, "ape", "1", 1);
    try put(&alice, ns, author, "eel", "1", 1);
    try put(&alice, ns, author, "fox", "1", 1);
    try put(&alice, ns, author, "gnu", "1", 1);
    try put(&bob, ns, author, "bee", "1", 1);
    try put(&bob, ns, author, "cat", "1", 1);
    try put(&bob, ns, author, "doe", "1", 1);
    try put(&bob, ns, author, "eel", "1", 1);
    try put(&bob, ns, author, "fox", "1", 1);
    try put(&bob, ns, author, "hog", "1", 1);

    const stats = try reconcile(testing.allocator, &alice, &bob, ns.id(), .{});
    try testing.expect(stats.alice_to_bob >= 1);
    try testing.expect(try survivorsEqual(&alice, &bob, ns.id()));
    try testing.expectEqual(@as(usize, 8), alice.count());
    try testing.expectEqual(@as(usize, 8), bob.count());
}

test "newer timestamp wins across the wire" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var alice = MemoryStore.init(testing.allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(testing.allocator);
    defer bob.deinit();
    try put(&alice, ns, author, "foo", "new", 2);
    try put(&bob, ns, author, "foo", "old", 1);

    _ = try reconcile(testing.allocator, &alice, &bob, ns.id(), .{});
    try testing.expect(try survivorsEqual(&alice, &bob, ns.id()));
    const got = alice.get(ns.id(), author.id(), "foo", false).?;
    try testing.expectEqual(@as(u64, 2), got.entry.record.timestamp);
    try testing.expect(got.entry.record.content_hash.eql(Hash.of("new")));
}

test "empty alice receives bob's set" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var alice = MemoryStore.init(testing.allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(testing.allocator);
    defer bob.deinit();
    try put(&bob, ns, author, "/foo/bar", "1", 1);
    try put(&bob, ns, author, "/alice/bar", "1", 1);

    _ = try reconcile(testing.allocator, &alice, &bob, ns.id(), .{});
    try testing.expect(try survivorsEqual(&alice, &bob, ns.id()));
    try testing.expectEqual(@as(usize, 2), alice.count());
}

test "willow prefix prune: newer parent deletes older descendant across sync" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var alice = MemoryStore.init(testing.allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(testing.allocator);
    defer bob.deinit();
    try put(&alice, ns, author, "foo", "parent", 2);
    try put(&bob, ns, author, "foobar", "child", 1);

    _ = try reconcile(testing.allocator, &alice, &bob, ns.id(), .{});
    try testing.expect(try survivorsEqual(&alice, &bob, ns.id()));
    try testing.expectEqual(@as(usize, 1), alice.count());
    try testing.expect(alice.get(ns.id(), author.id(), "foo", false) != null);
    try testing.expect(alice.get(ns.id(), author.id(), "foobar", false) == null);
}

test "false-equal fingerprints do not converge (discriminating RED)" {
    const ns = seedNs(0x11);
    const author = seedAuthor(0x22);
    var alice = MemoryStore.init(testing.allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(testing.allocator);
    defer bob.deinit();
    try put(&alice, ns, author, "ape", "1", 1);
    try put(&bob, ns, author, "bee", "1", 1);

    const stats = try reconcile(testing.allocator, &alice, &bob, ns.id(), .{
        .force_fingerprint_match = true,
    });
    try testing.expectEqual(@as(usize, 1), stats.alice_to_bob);
    try testing.expectEqual(@as(usize, 0), stats.bob_to_alice);
    try testing.expect(!(try survivorsEqual(&alice, &bob, ns.id())));
    try testing.expectEqual(@as(usize, 1), alice.count());
    try testing.expectEqual(@as(usize, 1), bob.count());
}

test "wrap-around range contains" {
    const a = RecordId{ .namespace = .fromBytes([_]u8{0} ** 32), .author = .fromBytes([_]u8{1} ** 32), .key = "a" };
    const c = RecordId{ .namespace = .fromBytes([_]u8{0} ** 32), .author = .fromBytes([_]u8{1} ** 32), .key = "c" };
    const b = RecordId{ .namespace = .fromBytes([_]u8{0} ** 32), .author = .fromBytes([_]u8{1} ** 32), .key = "b" };
    const wrap = Range{ .x = c, .y = a };
    try testing.expect(wrap.contains(c));
    try testing.expect(!wrap.contains(a));
    try testing.expect(!wrap.contains(b));
    const fwd = Range{ .x = a, .y = c };
    try testing.expect(fwd.contains(a));
    try testing.expect(fwd.contains(b));
    try testing.expect(!fwd.contains(c));
}
