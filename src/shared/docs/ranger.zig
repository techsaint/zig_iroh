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
const builtin = @import("builtin");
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

/// Deterministic comparison counters for the index/range-diff budget test
/// (T4-9 anti-regression gate). `snapshot_lookups` counts binary-search
/// comparisons in the snapshot range lookups; `diff_comparisons` counts
/// keyed-merge comparisons in the RangeItem diff.
pub const ProcessStats = struct {
    snapshot_lookups: usize = 0,
    diff_comparisons: usize = 0,
    /// Snapshot builds during a `processMessage` call (L8 FR1 F13: one
    /// snapshot per message, updated incrementally as parts insert). Test-only
    /// (builtin.is_test): the rest of `ProcessStats` is the existing opt-in
    /// public diagnostic seam (recorded in FIXROUND-1); the new F13 counter is
    /// gated like the other test counters.
    snapshot_builds: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
};

pub const ProcessOpts = struct {
    config: SyncConfig = .{},
    /// Test-only: treat every fingerprint as equal (false-match). A correct
    /// ranger must NOT converge under this mutation when the sets differ.
    force_fingerprint_match: bool = false,
    /// Optional diagnostic counters (null in production).
    stats: ?*ProcessStats = null,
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
    const snap = try buildSnapshot(store.allocator, store, namespace);
    defer freeOwned(store.allocator, snap);
    return fingerprintSlice(snap);
}

fn firstId(store: *const MemoryStore, namespace: NamespaceId) Error!RecordId {
    const snap = try buildSnapshot(store.allocator, store, namespace);
    defer freeOwned(store.allocator, snap);
    if (snap.len == 0) return .zero();
    // Snapshot is sorted by RecordId: the first entry is the minimum.
    return snap[0].id();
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

/// Immutable, sorted (RecordId ascending), key-OWNED snapshot of one
/// namespace, built once per `processMessage` (rebuilt only after the message
/// itself inserted rows, preserving the live-store semantics of sequential
/// parts). Binary-search range loads and keyed-merge diffs run against it, so
/// no range operation aliases a concurrently pruned store row.
fn buildSnapshot(
    allocator: std.mem.Allocator,
    store: *const MemoryStore,
    namespace: NamespaceId,
) Error![]Owned {
    var list: std.ArrayList(SignedEntry) = .empty;
    defer list.deinit(allocator);
    try store.collectNamespaceOwned(allocator, namespace, &list);
    errdefer for (list.items) |e| allocator.free(e.entry.key);
    const out = try allocator.alloc(Owned, list.items.len);
    var filled: usize = 0;
    errdefer {
        for (out[0..filled]) |*o| o.deinit(allocator);
        allocator.free(out);
    }
    for (list.items) |e| {
        out[filled] = .{
            .namespace = e.entry.namespace,
            .author = e.entry.author,
            .key = @constCast(e.entry.key),
            .record = e.entry.record,
            .author_signature = e.author_signature,
            .namespace_signature = e.namespace_signature,
        };
        filled += 1;
    }
    std.mem.sort(Owned, out, {}, struct {
        fn lessThan(_: void, a: Owned, b: Owned) bool {
            return a.id().order(b.id()) == .lt;
        }
    }.lessThan);
    return out;
}

/// F13/B15: one sorted, key-owned snapshot per `processMessage`, kept across
/// ALL parts and updated INCREMENTALLY as parts insert rows. Rebuilding the
/// whole snapshot per RangeItem part (full key-copy + sort) let one
/// peer-crafted many-part frame force O(parts x store) work; incremental
/// merge keeps sequential-part visibility at zero additional rebuilds.
const OwnedSnapshot = struct {
    items: std.ArrayListUnmanaged(Owned) = .empty,

    fn init(
        allocator: std.mem.Allocator,
        store: *const MemoryStore,
        namespace: NamespaceId,
        stats: ?*ProcessStats,
    ) Error!OwnedSnapshot {
        const snap = try buildSnapshot(allocator, store, namespace);
        if (builtin.is_test) {
            if (stats) |st| st.snapshot_builds += 1;
        }
        return .{ .items = .{ .items = snap, .capacity = snap.len } };
    }

    fn deinit(self: *OwnedSnapshot, allocator: std.mem.Allocator) void {
        for (self.items.items) |*o| o.deinit(allocator);
        self.items.deinit(allocator);
    }

    /// Merge one inserted row into the sorted snapshot, mirroring the store
    /// mutation for an `.inserted` outcome (A1): the new row replaces any row
    /// with the same identity, and descendant rows of the same author whose
    /// key starts with the new key are pruned when the store's prefix-pruning
    /// rule (`remove_prefix_filtered` in `store.zig`) removes them. The
    /// store's exact-key overwrite (newer tombstone / empty-key live) is
    /// mirrored by always replacing an existing exact-key row.
    fn mergeInserted(self: *OwnedSnapshot, allocator: std.mem.Allocator, s: SignedEntry) Error!void {
        const ns = s.entry.namespace;
        const author = s.entry.author;
        const new_key = s.entry.key;
        const new_rec = s.entry.record;
        const bound = RecordId{ .namespace = ns, .author = author, .key = new_key };
        var pos: usize = 0;
        {
            var lo: usize = 0;
            var hi: usize = self.items.items.len;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                if (self.items.items[mid].id().order(bound) == .lt) lo = mid + 1 else hi = mid;
            }
            pos = lo;
        }
        // Descendant scan: same namespace+author, key starts with new_key.
        var i = pos;
        while (i < self.items.items.len) {
            const it = &self.items.items[i];
            if (!it.namespace.eql(ns) or !it.author.eql(author)) break;
            if (!std.mem.startsWith(u8, it.key, new_key)) break;
            const exact = std.mem.eql(u8, it.key, new_key);
            if (exact or new_rec.order(it.record) != .lt) {
                it.deinit(allocator);
                _ = self.items.orderedRemove(i);
                continue;
            }
            i += 1;
        }
        var owned = try Owned.fromSigned(allocator, s);
        errdefer owned.deinit(allocator);
        try self.items.ensureUnusedCapacity(allocator, 1);
        const len = self.items.items.len;
        self.items.items.len = len + 1;
        std.mem.copyBackwards(Owned, self.items.items[pos + 1 .. len + 1], self.items.items[pos..len]);
        self.items.items[pos] = owned;
    }
};

fn snapshotOrBuild(
    allocator: std.mem.Allocator,
    store: *const MemoryStore,
    namespace: NamespaceId,
    slot: *?OwnedSnapshot,
    stats: ?*ProcessStats,
) Error![]Owned {
    if (slot.*) |*snap| return snap.items.items;
    slot.* = try OwnedSnapshot.init(allocator, store, namespace, stats);
    return slot.*.?.items.items;
}

fn dropSnapshot(allocator: std.mem.Allocator, slot: *?OwnedSnapshot) void {
    if (slot.*) |*snap| {
        snap.deinit(allocator);
        slot.* = null;
    }
}

const SnapshotRange = struct {
    /// Slices in ascending RecordId order (wrap-around: ids below y first,
    /// then ids from x up), matching the previous sorted-filter order.
    first: []const Owned,
    second: []const Owned,

    fn totalLen(self: SnapshotRange) usize {
        return self.first.len + self.second.len;
    }
};

fn lowerBoundSnapshot(items: []const Owned, target: RecordId, stats: ?*ProcessStats) usize {
    var lo: usize = 0;
    var hi: usize = items.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (stats) |st| st.snapshot_lookups += 1;
        if (items[mid].id().order(target) == .lt) lo = mid + 1 else hi = mid;
    }
    return lo;
}

fn snapshotRange(snap: []const Owned, range: Range, stats: ?*ProcessStats) SnapshotRange {
    switch (range.x.order(range.y)) {
        .eq => return .{ .first = snap, .second = &.{} },
        .lt => {
            const lo = lowerBoundSnapshot(snap, range.x, stats);
            const hi = lowerBoundSnapshot(snap, range.y, stats);
            return .{ .first = snap[lo..hi], .second = &.{} };
        },
        .gt => {
            // x > y wraps: contained = [x, end) U [start, y); ascending order
            // is [start, y) then [x, end).
            const lo = lowerBoundSnapshot(snap, range.x, stats);
            const hi = lowerBoundSnapshot(snap, range.y, stats);
            return .{ .first = snap[0..hi], .second = snap[lo..] };
        },
    }
}

fn freeOwned(allocator: std.mem.Allocator, items: []Owned) void {
    for (items) |*o| o.deinit(allocator);
    allocator.free(items);
}

fn fingerprintInto(fp: *Fingerprint, items: []const Owned) void {
    for (items) |o| fp.xorIn(entryFingerprint(o.asSigned()));
}

fn fingerprintSlice(items: []const Owned) Fingerprint {
    var fp = Fingerprint.empty();
    fingerprintInto(&fp, items);
    return fp;
}

fn fingerprintRange(view: SnapshotRange) Fingerprint {
    var fp = Fingerprint.empty();
    fingerprintInto(&fp, view.first);
    fingerprintInto(&fp, view.second);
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

/// Clone the snapshot's ascending range view into arena-owned reply values.
fn cloneViewValues(alloc: std.mem.Allocator, view: SnapshotRange) Error![]ItemValue {
    const out = try alloc.alloc(ItemValue, view.totalLen());
    var i: usize = 0;
    for (view.first) |o| {
        out[i] = .{ .entry = try cloneSigned(alloc, o.asSigned()), .status = .missing };
        i += 1;
    }
    for (view.second) |o| {
        out[i] = .{ .entry = try cloneSigned(alloc, o.asSigned()), .status = .missing };
        i += 1;
    }
    return out;
}

fn clonePtrValues(alloc: std.mem.Allocator, items: []const *const Owned) Error![]ItemValue {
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

    // One sorted snapshot serves both the range start and the fingerprint.
    const snap = try buildSnapshot(allocator, store, namespace);
    defer freeOwned(allocator, snap);
    const first: RecordId = if (snap.len == 0) .zero() else snap[0].id();
    const range = Range{ .x = try cloneId(aa, first), .y = try cloneId(aa, first) };
    const fp = fingerprintSlice(snap);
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

    var snapshot: ?OwnedSnapshot = null;
    defer dropSnapshot(allocator, &snapshot);

    // Pass 1: RangeItem (diff computed BEFORE storing incoming, matching rust).
    for (incoming.parts) |part| {
        const item = switch (part) {
            .range_item => |it| it,
            .range_fingerprint => continue,
        };

        var diff_list: std.ArrayList(*const Owned) = .empty;
        defer diff_list.deinit(allocator);
        if (!item.have_local) {
            const snap = try snapshotOrBuild(allocator, store, namespace, &snapshot, opts.stats);
            const view = snapshotRange(snap, item.range, opts.stats);
            // Keyed merge against the incoming values sorted by RecordId
            // (O(ours + theirs), not ours x theirs).
            const theirs = try allocator.dupe(ItemValue, item.values);
            defer allocator.free(theirs);
            std.mem.sort(ItemValue, theirs, {}, struct {
                fn lessThan(_: void, a: ItemValue, b: ItemValue) bool {
                    return RecordId.fromEntry(a.entry.entry).order(.fromEntry(b.entry.entry)) == .lt;
                }
            }.lessThan);

            const segs = [2][]const Owned{ view.first, view.second };
            var seg: usize = 0;
            var oi: usize = 0;
            var ti: usize = 0;
            while (true) {
                while (seg < 2 and oi >= segs[seg].len) : (seg += 1) oi = 0;
                const ours_done = seg >= 2;
                const theirs_done = ti >= theirs.len;
                if (ours_done and theirs_done) break;
                if (ours_done) {
                    ti += 1;
                    continue;
                }
                if (theirs_done) {
                    try diff_list.append(allocator, &segs[seg][oi]);
                    oi += 1;
                    continue;
                }
                const ours = &segs[seg][oi];
                const theirs_id = RecordId.fromEntry(theirs[ti].entry.entry);
                const ord = ours.id().order(theirs_id);
                if (opts.stats) |st| st.diff_comparisons += 1;
                switch (ord) {
                    .lt => {
                        try diff_list.append(allocator, ours);
                        oi += 1;
                    },
                    .gt => ti += 1,
                    .eq => {
                        // Keep ours only when every incoming record for this
                        // identity is strictly older (duplicates grouped).
                        var keep = true;
                        while (ti < theirs.len and RecordId.fromEntry(theirs[ti].entry.entry).eql(ours.id())) : (ti += 1) {
                            if (opts.stats) |st| st.diff_comparisons += 1;
                            if (theirs[ti].entry.entry.record.order(ours.record) != .lt) keep = false;
                        }
                        if (keep) try diff_list.append(allocator, ours);
                        oi += 1;
                    },
                }
            }
        }

        var inserted: std.ArrayListUnmanaged(SignedEntry) = .empty;
        defer inserted.deinit(allocator);
        for (item.values) |v| {
            if (!v.entry.entry.namespace.eql(namespace)) continue;
            const outcome = store.insert(v.entry) catch |err| switch (err) {
                error.BadSignature, error.InvalidEmptyEntry => continue,
                else => return err,
            };
            switch (outcome) {
                .inserted => try inserted.append(allocator, v.entry),
                .not_inserted => {},
            }
        }
        if (diff_list.items.len != 0) {
            try out_parts.append(aa, .{
                .range_item = .{
                    .range = try cloneRange(aa, item.range),
                    .values = try clonePtrValues(aa, diff_list.items),
                    .have_local = true,
                },
            });
        }
        // F13/A1: the next part must see the store's exact post-insert state.
        // Merge the inserted rows into the ONE per-message snapshot (mirroring
        // replacement and prefix pruning) AFTER cloning the diff values that
        // point into it (incremental, no rebuild).
        if (snapshot) |*snap| {
            for (inserted.items) |ins| try snap.mergeInserted(allocator, ins);
        }
    }

    // Pass 2: RangeFingerprint (no inserts happen here: one snapshot serves
    // every fingerprint part and every sub-range load).
    for (incoming.parts) |part| {
        const fp_part = switch (part) {
            .range_fingerprint => |fp| fp,
            .range_item => continue,
        };
        const snap = try snapshotOrBuild(allocator, store, namespace, &snapshot, opts.stats);
        const range = fp_part.range;
        const view = snapshotRange(snap, range, opts.stats);
        const local_len = view.totalLen();
        const local_fp = fingerprintRange(view);

        if (opts.force_fingerprint_match or local_fp.eql(fp_part.fingerprint)) continue;

        if (local_len <= 1 or fp_part.fingerprint.eql(.empty())) {
            try out_parts.append(aa, .{
                .range_item = .{
                    .range = try cloneRange(aa, range),
                    .values = try cloneViewValues(aa, view),
                    .have_local = false,
                },
            });
            continue;
        }

        var local_ptrs: std.ArrayList(*const Owned) = .empty;
        defer local_ptrs.deinit(allocator);
        try local_ptrs.ensureTotalCapacity(allocator, local_len);
        for (view.first) |*o| local_ptrs.appendAssumeCapacity(o);
        for (view.second) |*o| local_ptrs.appendAssumeCapacity(o);

        const num = local_len;
        const k = opts.config.split_factor;
        var start_index: usize = 0;
        for (local_ptrs.items) |el| {
            if (el.id().order(range.x) != .lt) break;
            start_index += 1;
        }

        const Pivot = struct {
            fn key(items: []const *const Owned, start: usize, n: usize, split: usize, i: usize) RecordId {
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
                const x = Pivot.key(local_ptrs.items, start_index, num, k, i);
                const y = Pivot.key(local_ptrs.items, start_index, num, k, i + 1);
                if (!x.eql(y)) try ranges.append(allocator, .{ .x = x, .y = y });
            }
        } else {
            try ranges.append(allocator, .{
                .x = range.x,
                .y = Pivot.key(local_ptrs.items, start_index, num, k, 0),
            });
            if (k >= 2) {
                var i: usize = 0;
                while (i < k - 2) : (i += 1) {
                    const x = Pivot.key(local_ptrs.items, start_index, num, k, i);
                    const y = Pivot.key(local_ptrs.items, start_index, num, k, i + 1);
                    if (!x.eql(y)) try ranges.append(allocator, .{ .x = x, .y = y });
                }
            }
            try ranges.append(allocator, .{
                .x = Pivot.key(local_ptrs.items, start_index, num, k, k - 2),
                .y = range.y,
            });
        }

        for (ranges.items) |sub| {
            const chunk = snapshotRange(snap, sub, opts.stats);
            const sub_fp = fingerprintRange(chunk);
            if (chunk.totalLen() > opts.config.max_set_size) {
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
                        .values = try cloneViewValues(aa, chunk),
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

test "audit: ranger snapshot/diff comparison budgets with exact reconciliation records" {
    const alloc = testing.allocator;
    const ns = seedNs(0x91);
    const author = seedAuthor(0x92);
    const N = 128;

    const Run = struct {
        fn setup(a: *MemoryStore, b: *MemoryStore, nss: NamespaceSecret, auth: Author) !void {
            var kb: [24]u8 = undefined;
            var buf: [1024]u8 = undefined;
            for (0..N) |i| {
                const key = try std.fmt.bufPrint(&kb, "rec-{d:0>4}", .{i});
                const content: []const u8 = if (i % 2 == 0) "a" else "b";
                if (i % 2 == 0) _ = try a.insert(try SignedEntry.fromParts(nss, auth, key, .fromContent(content, 1), &buf));
                _ = try b.insert(try SignedEntry.fromParts(nss, auth, key, .fromContent(content, 1), &buf));
            }
        }
    };

    // (1) Exact reconciliation outcome: converged sets, sorted order, records,
    // fingerprints, and deterministic round counts.
    var rounds_seen: usize = 0;
    for (0..2) |_| {
        var alice = MemoryStore.init(alloc);
        defer alice.deinit();
        var bob = MemoryStore.init(alloc);
        defer bob.deinit();
        try Run.setup(&alice, &bob, ns, author);
        try testing.expect(!(try fingerprintStore(&alice, ns.id())).eql(try fingerprintStore(&bob, ns.id())));
        const rt = try reconcile(alloc, &alice, &bob, ns.id(), .{});
        try testing.expect(try survivorsEqual(&alice, &bob, ns.id()));
        try testing.expectEqual(@as(usize, N), alice.count());
        try testing.expectEqual(@as(usize, N), bob.count());
        try testing.expect((try fingerprintStore(&alice, ns.id())).eql(try fingerprintStore(&bob, ns.id())));
        const total_rounds = rt.alice_to_bob + rt.bob_to_alice;
        try testing.expect(total_rounds >= 2 and total_rounds <= 100);
        if (rounds_seen == 0) {
            rounds_seen = total_rounds;
            var out: std.ArrayList(SignedEntry) = .empty;
            defer out.deinit(alloc);
            try bob.collectNamespace(ns.id(), &out);
            std.mem.sort(SignedEntry, out.items, {}, recIdLess);
            try testing.expectEqual(@as(usize, N), out.items.len);
            var kb: [24]u8 = undefined;
            for (out.items, 0..) |e, i| {
                const want_key = try std.fmt.bufPrint(&kb, "rec-{d:0>4}", .{i});
                try testing.expectEqualStrings(want_key, e.entry.key);
                try testing.expectEqual(@as(u64, 1), e.entry.record.timestamp);
                try testing.expect(e.entry.record.content_hash.eql(Hash.of(if (i % 2 == 0) "a" else "b")));
            }
        } else {
            try testing.expectEqual(rounds_seen, total_rounds);
        }
    }

    // (2) Comparison budgets: one snapshot per processMessage, binary-searched
    // range loads, keyed-merge diff (not ours x theirs = 128*128 = 16384).
    var bob_store = MemoryStore.init(alloc);
    defer bob_store.deinit();
    {
        var kb: [24]u8 = undefined;
        var buf: [1024]u8 = undefined;
        for (0..N) |i| {
            const key = try std.fmt.bufPrint(&kb, "rec-{d:0>4}", .{i});
            _ = try bob_store.insert(try SignedEntry.fromParts(ns, author, key, .fromContent("x", 1), &buf));
        }
    }
    var stats = ProcessStats{};

    // (2a) Full-range identical RangeItem: 128 equal identities merged.
    {
        var msg = try newMessage(alloc);
        defer msg.deinit();
        const aa = msg.arena.allocator();
        var owned: std.ArrayList(SignedEntry) = .empty;
        defer {
            for (owned.items) |e| alloc.free(e.entry.key);
            owned.deinit(alloc);
        }
        try bob_store.collectNamespaceOwned(alloc, ns.id(), &owned);
        const values = try aa.alloc(ItemValue, owned.items.len);
        for (owned.items, values) |e, *dst| {
            var copy = e;
            copy.entry.key = try aa.dupe(u8, e.entry.key);
            dst.* = .{ .entry = copy, .status = .missing };
        }
        const zero = RecordId.zero();
        const parts = try aa.alloc(MessagePart, 1);
        parts[0] = .{ .range_item = .{ .range = .{ .x = zero, .y = zero }, .values = values, .have_local = false } };
        msg.parts = parts;
        var reply = try processMessage(alloc, &bob_store, ns.id(), &msg, .{ .stats = &stats });
        if (reply) |*r| r.deinit();
        try testing.expect(stats.diff_comparisons <= 4 * N + 16);
        try testing.expect(stats.diff_comparisons > 0);
    }

    // (2b) Non-wrap sub-range: binary-searched snapshot loads count lookups.
    {
        const before = stats.snapshot_lookups;
        var msg = try newMessage(alloc);
        defer msg.deinit();
        const aa = msg.arena.allocator();
        const values = try aa.alloc(ItemValue, 0);
        const parts = try aa.alloc(MessagePart, 1);
        parts[0] = .{ .range_item = .{ .range = .{
            .x = .{ .namespace = ns.id(), .author = author.id(), .key = "rec-0040" },
            .y = .{ .namespace = ns.id(), .author = author.id(), .key = "rec-0080" },
        }, .values = values, .have_local = false } };
        msg.parts = parts;
        var reply = try processMessage(alloc, &bob_store, ns.id(), &msg, .{ .stats = &stats });
        defer if (reply) |*r| r.deinit();
        try testing.expect(reply != null);
        try testing.expect(stats.snapshot_lookups > before);
        try testing.expect(stats.snapshot_lookups - before <= 128);
    }
    try testing.expect(stats.diff_comparisons <= 8 * N + 32);
}

test "audit: ranger processMessage builds one snapshot per message and merges inserts incrementally" {
    const alloc = testing.allocator;
    const ns = seedNs(0x35);
    const author = seedAuthor(0x36);
    var store = MemoryStore.init(alloc);
    defer store.deinit();

    // One peer-crafted message with N multi-part RangeItems, each inserting one
    // entry. A per-part snapshot rebuild costs O(parts x store); one snapshot
    // updated incrementally keeps sequential-part visibility at O(store + parts).
    const N = 16;
    var incoming = try newMessage(alloc);
    defer incoming.deinit();
    const aa = incoming.arena.allocator();
    const parts = try aa.alloc(MessagePart, N);
    for (parts, 0..) |*part, i| {
        const key = try std.fmt.allocPrint(aa, "m{d:0>2}", .{i});
        var sbuf: [512]u8 = undefined;
        const signed = try SignedEntry.fromParts(ns, author, key, .fromContent("val", 1), &sbuf);
        const values = try aa.alloc(ItemValue, 1);
        values[0] = .{ .entry = signed, .status = .missing };
        part.* = .{ .range_item = .{
            .range = .{ .x = RecordId.zero(), .y = RecordId.zero() },
            .values = values,
            .have_local = false,
        } };
    }
    incoming.parts = parts;

    var stats = ProcessStats{};
    var reply: ?Message = try processMessage(alloc, &store, ns.id(), &incoming, .{ .stats = &stats });
    defer if (reply) |*r| r.deinit();

    // One snapshot for the whole message.
    try testing.expectEqual(@as(usize, 1), stats.snapshot_builds);
    try testing.expectEqual(@as(usize, N), store.count());

    // Incremental merge keeps sequential-part visibility: part i's diff saw
    // every row inserted by parts 0..i-1. Part 0 has no prior rows to report;
    // part i reports the i survivors A0..A(i-1).
    const out = reply orelse return error.MissingReply;
    try testing.expectEqual(@as(usize, N - 1), out.parts.len);
    for (out.parts, 0..) |out_part, k| {
        const item = switch (out_part) {
            .range_item => |it| it,
            .range_fingerprint => return error.UnexpectedFingerprint,
        };
        try testing.expect(item.have_local);
        try testing.expectEqual(@as(usize, k + 1), item.values.len);
        var kb: [16]u8 = undefined;
        const want = try std.fmt.bufPrint(&kb, "m{d:0>2}", .{k});
        try testing.expectEqualStrings(want, item.values[k].entry.entry.key);
    }
}

// ---------------------------------------------------------------------------
// L8 FR2 item 1: the kept incremental snapshot must equal the live store
// after every part (A1: an insert prunes descendants in the store; the
// snapshot must mirror the pruning rule, not only add the inserted row).
// ---------------------------------------------------------------------------

fn auditRangeEql(a: Range, b: Range) bool {
    return a.x.eql(b.x) and a.y.eql(b.y);
}

fn auditPartEql(pa: MessagePart, pb: MessagePart) bool {
    switch (pa) {
        .range_item => |ia| {
            const ib = switch (pb) {
                .range_item => |it| it,
                else => return false,
            };
            if (!auditRangeEql(ia.range, ib.range) or ia.have_local != ib.have_local) return false;
            if (ia.values.len != ib.values.len) return false;
            for (ia.values, ib.values) |va, vb| {
                if (!RecordId.fromEntry(va.entry.entry).eql(RecordId.fromEntry(vb.entry.entry))) return false;
                if (va.entry.entry.record.order(vb.entry.entry.record) != .eq) return false;
                if (!std.mem.eql(u8, &va.entry.author_signature.bytes, &vb.entry.author_signature.bytes)) return false;
                if (!std.mem.eql(u8, &va.entry.namespace_signature.bytes, &vb.entry.namespace_signature.bytes)) return false;
                if (!std.meta.eql(va.status, vb.status)) return false;
            }
            return true;
        },
        .range_fingerprint => |fa| {
            const fb = switch (pb) {
                .range_fingerprint => |f| f,
                else => return false,
            };
            if (!auditRangeEql(fa.range, fb.range)) return false;
            return std.mem.eql(u8, &fa.fingerprint.bytes, &fb.fingerprint.bytes);
        },
    }
}

fn auditRepliesEqual(reply: ?Message, ref_replies: []const ?Message) bool {
    var total: usize = 0;
    for (ref_replies) |m| {
        if (m) |mv| total += mv.parts.len;
    }
    if (reply == null) return total == 0;
    if (reply.?.parts.len != total) return false;
    var idx: usize = 0;
    for (ref_replies) |m| {
        const mv = m orelse continue;
        for (mv.parts) |p| {
            if (!auditPartEql(reply.?.parts[idx], p)) return false;
            idx += 1;
        }
    }
    return true;
}

fn auditRand(state: *u64) u64 {
    var x = state.*;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state.* = x;
    return x *% 0x2545F4914F6CDD1D;
}

test "audit: ranger snapshot mirrors store pruning after a part inserts a parent" {
    const alloc = testing.allocator;
    const ns = seedNs(0x37);
    const ns_id = ns.id();
    const author = seedAuthor(0x38);
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    try put(&store, ns, author, "a/b", "child", 1);

    var msg = try newMessage(alloc);
    defer msg.deinit();
    const aa = msg.arena.allocator();
    var buf: [512]u8 = undefined;
    const parent = try SignedEntry.fromParts(ns, author, "a", .fromContent("parent", 2), &buf);

    const parts = try aa.alloc(MessagePart, 3);
    {
        // Part 1: diff all rows with the parent as incoming value. This builds
        // the snapshot BEFORE the insert, then inserts the parent, which prunes
        // the existing child "a/b" in the live store.
        const values = try aa.alloc(ItemValue, 1);
        values[0] = .{ .entry = parent, .status = .missing };
        parts[0] = .{ .range_item = .{
            .range = .{ .x = RecordId.zero(), .y = RecordId.zero() },
            .values = values,
            .have_local = false,
        } };
    }
    {
        // Part 2: diff all rows with no incoming values. A kept incremental
        // snapshot must report exactly the parent; a stale snapshot would also
        // report the pruned child.
        const values = try aa.alloc(ItemValue, 0);
        parts[1] = .{ .range_item = .{
            .range = .{ .x = RecordId.zero(), .y = RecordId.zero() },
            .values = values,
            .have_local = false,
        } };
    }
    {
        // Part 3: the fingerprint of the post-prune live store (only the
        // parent). A stale snapshot with the pruned child computes a different
        // fingerprint and so emits a reply for a range that actually matches.
        var fp = Fingerprint.empty();
        fp.xorIn(entryFingerprint(parent));
        parts[2] = .{ .range_fingerprint = .{
            .range = .{ .x = RecordId.zero(), .y = RecordId.zero() },
            .fingerprint = fp,
        } };
    }
    msg.parts = parts;

    var stats = ProcessStats{};
    var reply = try processMessage(alloc, &store, ns_id, &msg, .{ .stats = &stats });
    defer if (reply) |*r| r.deinit();
    try testing.expect(reply != null);
    try testing.expectEqual(@as(usize, 1), stats.snapshot_builds);
    const out = reply.?;

    // Part 1 reports the pre-insert store (the child), part 2 reports the
    // post-prune store (the parent only), part 3 produces no reply.
    try testing.expectEqual(@as(usize, 2), out.parts.len);
    {
        const item0 = switch (out.parts[0]) {
            .range_item => |it| it,
            .range_fingerprint => return error.UnexpectedFingerprint,
        };
        try testing.expect(item0.have_local);
        try testing.expectEqual(@as(usize, 1), item0.values.len);
        try testing.expectEqualStrings("a/b", item0.values[0].entry.entry.key);
    }
    {
        const item1 = switch (out.parts[1]) {
            .range_item => |it| it,
            .range_fingerprint => return error.UnexpectedFingerprint,
        };
        try testing.expect(item1.have_local);
        try testing.expectEqual(@as(usize, 1), item1.values.len);
        try testing.expectEqualStrings("a", item1.values[0].entry.entry.key);
        try testing.expectEqual(@as(u64, 2), item1.values[0].entry.entry.record.timestamp);
    }
    // The live store holds only the parent too.
    try testing.expectEqual(@as(usize, 1), store.count());
}

test "audit: ranger incremental snapshot replies match rebuild-per-part replies over a seeded random run" {
    const alloc = testing.allocator;
    const ns = seedNs(0x39);
    const ns_id = ns.id();
    const authors = [_]Author{ seedAuthor(0x3A), seedAuthor(0x3B) };
    const keys = [_][]const u8{
        "a",   "a/b", "a/b/c", "ab", "a/bc",
        "b",   "b/c", "b/c/d", "bc", "c",
    };
    const K = keys.len * authors.len * 3;
    var pool: [K]SignedEntry = undefined;
    {
        var idx: usize = 0;
        for (keys) |k| {
            for (authors) |a| {
                for (1..4) |ts| {
                    var buf: [512]u8 = undefined;
                    const is_tombstone = (idx % 5) == 4;
                    const ts_u64: u64 = @intCast(ts);
                    const record: Record = if (is_tombstone)
                        Record.empty(ts_u64)
                    else blk: {
                        var cbuf: [32]u8 = undefined;
                        const content = try std.fmt.bufPrint(&cbuf, "c{d}-{d}", .{ idx, ts });
                        break :blk Record.fromContent(content, ts_u64);
                    };
                    pool[idx] = try SignedEntry.fromParts(ns, a, k, record, &buf);
                    idx += 1;
                }
            }
        }
    }

    var rng: u64 = 0x9E3779B97F4A7C15;
    for (0..500) |_| {
        var store_inc = MemoryStore.init(alloc);
        defer store_inc.deinit();
        var store_ref = MemoryStore.init(alloc);
        defer store_ref.deinit();

        const seed_n: usize = @intCast(auditRand(&rng) % 9);
        for (0..seed_n) |_| {
            const e = pool[@intCast(auditRand(&rng) % pool.len)];
            _ = try store_inc.insert(e);
            _ = try store_ref.insert(e);
        }

        var msg = try newMessage(alloc);
        defer msg.deinit();
        const aa = msg.arena.allocator();
        const nparts: usize = 2 + @as(usize, @intCast(auditRand(&rng) % 4));
        const parts = try aa.alloc(MessagePart, nparts);
        for (parts) |*part| {
            var range: Range = .{ .x = RecordId.zero(), .y = RecordId.zero() };
            if ((auditRand(&rng) % 10) >= 3) {
                const ix: usize = @intCast(auditRand(&rng) % pool.len);
                const iy: usize = @intCast(auditRand(&rng) % pool.len);
                const id_x = try cloneId(aa, RecordId.fromEntry(pool[ix].entry));
                const id_y = try cloneId(aa, RecordId.fromEntry(pool[iy].entry));
                range = .{ .x = id_x, .y = id_y };
            }
            if ((auditRand(&rng) % 10) < 6) {
                const nvals: usize = @intCast(auditRand(&rng) % 4);
                const values = try aa.alloc(ItemValue, nvals);
                for (values) |*v| {
                    const iv: usize = @intCast(auditRand(&rng) % pool.len);
                    v.* = .{ .entry = pool[iv], .status = .missing };
                }
                part.* = .{ .range_item = .{
                    .range = range,
                    .values = values,
                    .have_local = (auditRand(&rng) & 1) == 1,
                } };
            } else {
                var fp_bytes: [32]u8 = undefined;
                for (&fp_bytes) |*b| b.* = @truncate(auditRand(&rng));
                part.* = .{ .range_fingerprint = .{
                    .range = range,
                    .fingerprint = .{ .bytes = fp_bytes },
                } };
            }
        }
        msg.parts = parts;

        var reply_inc = try processMessage(alloc, &store_inc, ns_id, &msg, .{});
        defer if (reply_inc) |*r| r.deinit();

        // Reference: rebuild the snapshot before every part. One single-part
        // processMessage per part (the same two-pass order: all RangeItems,
        // then all RangeFingerprints) rebuilds from the live store each time.
        var ref_replies: std.ArrayList(?Message) = .empty;
        defer {
            for (ref_replies.items) |maybe| {
                if (maybe) |mval| {
                    var m = mval;
                    m.deinit();
                }
            }
            ref_replies.deinit(alloc);
        }
        for (0..2) |pass| {
            for (msg.parts) |part| {
                const is_fp = switch (part) {
                    .range_fingerprint => true,
                    .range_item => false,
                };
                if ((pass == 0) == is_fp) continue;
                var one = try newMessage(alloc);
                defer one.deinit();
                const oa = one.arena.allocator();
                const one_parts = try oa.alloc(MessagePart, 1);
                one_parts[0] = part;
                one.parts = one_parts;
                try ref_replies.append(alloc, try processMessage(alloc, &store_ref, ns_id, &one, .{}));
            }
        }

        if (!auditRepliesEqual(reply_inc, ref_replies.items)) return error.RangerIncrementalReplyMismatch;
        if (!(try survivorsEqual(&store_inc, &store_ref, ns_id))) return error.RangerStoreMismatch;
    }
}
