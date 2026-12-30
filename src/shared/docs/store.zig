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
const builtin = @import("builtin");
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

/// Owned public result from `Doc.getExact` / `Doc.getMany` (T2-17): the key
/// bytes are duplicated at the public boundary, so a retained result cannot
/// outlive a pruning insert or a namespace removal. Call `deinit(allocator)`
/// (or `signed.entry.key` ownership via `key_owned`).
pub const OwnedSignedEntry = struct {
    signed: SignedEntry,
    key_owned: []u8,

    pub fn deinit(self: *OwnedSignedEntry, allocator: std.mem.Allocator) void {
        allocator.free(self.key_owned);
        self.key_owned = &.{};
        self.signed.entry.key = &.{};
    }
};

const EntryId = struct {
    namespace: NamespaceId,
    author: AuthorId,
    key: []const u8,
};

const EntryIdContext = struct {
    pub fn hash(_: EntryIdContext, id: EntryId) u64 {
        var h = std.hash.Wyhash.init(0);
        h.update(&id.namespace.bytes);
        h.update(&id.author.bytes);
        h.update(id.key);
        return h.final();
    }
    pub fn eql(_: EntryIdContext, a: EntryId, b: EntryId) bool {
        return a.namespace.eql(b.namespace) and a.author.eql(b.author) and std.mem.eql(u8, a.key, b.key);
    }
};

const NsAuthorKey = struct {
    namespace: NamespaceId,
    author: AuthorId,
};

const NsAuthorContext = struct {
    pub fn hash(_: NsAuthorContext, k: NsAuthorKey) u64 {
        var h = std.hash.Wyhash.init(0);
        h.update(&k.namespace.bytes);
        h.update(&k.author.bytes);
        return h.final();
    }
    pub fn eql(_: NsAuthorContext, a: NsAuthorKey, b: NsAuthorKey) bool {
        return a.namespace.eql(b.namespace) and a.author.eql(b.author);
    }
};

const SortedKey = struct {
    key: []const u8,
    index: usize,
};

/// Test-only deterministic pause gate (compiles out of production builds): a
/// thread holding the store lock publishes `reached` and spins until
/// `release`, proving another caller serializes behind the lock.
pub const PauseGate = struct {
    reached: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    pub fn pause(self: *PauseGate) void {
        self.reached.store(true, .release);
        while (!self.release.load(.acquire)) std.atomic.spinLoopHint();
    }
};

/// In-memory multi-namespace replica store.
///
/// Concurrency (T2-19, shared model with the blobs `MemStore`): every public
/// operation synchronizes internally on a short-critical-section spinlock
/// (`std.atomic.Mutex`, the blobs-store idiom — no Io handle is needed and no
/// network/disk wait happens under the lock). Signature verification and key
/// duplication run OUTSIDE the lock; only index/row mutation holds it.
///
/// Indexing (T4-9): `items` rows are indexed by `(namespace, author, key)` in
/// `index_map` (O(1) identity) and per `(namespace, author)` in `by_author`,
/// whose keys are kept sorted: prefix/descendant/range operations binary-search
/// instead of scanning. Row removal is `swapRemove`, so index entries are
/// repaired on every removal.
pub const MemoryStore = struct {
    allocator: std.mem.Allocator,
    items: std.ArrayList(OwnedEntry),
    index_map: std.HashMapUnmanaged(EntryId, usize, EntryIdContext, 80) = .empty,
    by_author: std.HashMapUnmanaged(NsAuthorKey, std.ArrayListUnmanaged(SortedKey), NsAuthorContext, 80) = .empty,
    lock: std.atomic.Mutex = .unlocked,
    /// Test-only (builtin.is_test): key comparisons in index lookups/prune.
    test_key_comparisons: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    /// Test-only (builtin.is_test): deterministic pause inside the insert
    /// critical section (proves mutual exclusion; see `PauseGate`).
    test_pause_hook: if (builtin.is_test) ?*PauseGate else void = if (builtin.is_test) null else {},
    /// Test-only (builtin.is_test): deterministic gate in `queryOwned` between
    /// the borrowed `query()` result and the key duplication (L8 FR1 F1: the
    /// owned results must duplicate keys while the store lock is held).
    test_query_owned_hook: if (builtin.is_test) ?*PauseGate else void = if (builtin.is_test) null else {},

    pub fn init(allocator: std.mem.Allocator) MemoryStore {
        return .{ .allocator = allocator, .items = .empty };
    }

    pub fn deinit(self: *MemoryStore) void {
        for (self.items.items) |item| self.allocator.free(item.key);
        self.items.deinit(self.allocator);
        self.index_map.deinit(self.allocator);
        var bit = self.by_author.iterator();
        while (bit.next()) |entry| entry.value_ptr.deinit(self.allocator);
        self.by_author.deinit(self.allocator);
        self.* = undefined;
    }

    fn lockState(self: *const MemoryStore) void {
        const m: *MemoryStore = @constCast(self);
        while (!m.lock.tryLock()) std.atomic.spinLoopHint();
    }

    fn unlockState(self: *const MemoryStore) void {
        const m: *MemoryStore = @constCast(self);
        m.lock.unlock();
    }

    fn noteCmp(self: *const MemoryStore, n: usize) void {
        if (builtin.is_test) {
            @constCast(self).test_key_comparisons += n;
        }
    }

    pub fn count(self: *const MemoryStore) usize {
        self.lockState();
        defer self.unlockState();
        return self.items.items.len;
    }

    /// Borrowed view. `key` aliases store-owned memory: the caller must not
    /// outlive a concurrent pruning insert/removal (public `Doc` results go
    /// through `getOwned`; ranger snapshots are owned copies).
    pub fn get(
        self: *const MemoryStore,
        namespace: NamespaceId,
        author: AuthorId,
        key: []const u8,
        include_empty: bool,
    ) ?SignedEntry {
        self.lockState();
        defer self.unlockState();
        const idx = self.findIndexLocked(namespace, author, key) orelse return null;
        const signed = self.items.items[idx].asSigned();
        if (!include_empty and signed.entry.record.isEmpty()) return null;
        return signed;
    }

    /// Owned public view (`Doc.getExact`): the key bytes are duplicated under
    /// the store lock; the result survives pruning inserts and removals.
    pub fn getOwned(
        self: *const MemoryStore,
        allocator: std.mem.Allocator,
        namespace: NamespaceId,
        author: AuthorId,
        key: []const u8,
        include_empty: bool,
    ) Error!?OwnedSignedEntry {
        self.lockState();
        defer self.unlockState();
        const idx = self.findIndexLocked(namespace, author, key) orelse return null;
        const item = self.items.items[idx];
        if (!include_empty and item.record.isEmpty()) return null;
        const key_owned = try allocator.dupe(u8, item.key);
        errdefer allocator.free(key_owned);
        return .{
            .key_owned = key_owned,
            .signed = .{
                .entry = .{
                    .namespace = item.namespace,
                    .author = item.author,
                    .key = key_owned,
                    .record = item.record,
                },
                .author_signature = item.author_signature,
                .namespace_signature = item.namespace_signature,
            },
        };
    }

    pub fn insert(self: *MemoryStore, signed: SignedEntry) Error!InsertOutcome {
        try signed.entry.record.validateEmpty();

        // Signature verification runs OUTSIDE the store lock (expensive, no
        // shared state touched).
        var stack: [1024]u8 = undefined;
        const need = signed.entry.encodedLen();
        const buf: []u8 = if (need <= stack.len) stack[0..need] else try self.allocator.alloc(u8, need);
        defer if (need > stack.len) self.allocator.free(buf);
        try signed.verify(buf);

        const ns = signed.entry.namespace;
        const author = signed.entry.author;
        const key = signed.entry.key;
        const new_rec = signed.entry.record;

        self.lockState();
        defer self.unlockState();

        // Visible exact-key latest-wins. rust `parents()`:
        //   while !key.is_empty() { get_exact(..., include_empty=false); key.pop(); }
        // Tombstones are invisible; the empty key is never checked. Live
        // non-empty-key latest-wins stays strictly-greater.
        if (key.len != 0) {
            if (self.findIndexLocked(ns, author, key)) |idx| {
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
                if (self.findIndexLocked(ns, author, key[0..plen])) |idx| {
                    const existing = self.items.items[idx];
                    if (existing.record.isEmpty()) continue;
                    if (new_rec.order(existing.record) != .gt) return .not_inserted;
                }
            }
        }

        // rust `remove_prefix_filtered`: drop rows whose key starts with `key`
        // and whose record is older-or-equal (`entry.value() >= existing`).
        // The sorted per-author key list makes the descendant set one
        // contiguous binary-searched prefix range (not a full scan).
        var removed: usize = 0;
        if (self.by_author.get(.{ .namespace = ns, .author = author })) |list| {
            var victims: std.ArrayListUnmanaged(usize) = .empty;
            defer victims.deinit(self.allocator);
            const start = self.lowerBoundSorted(list.items, key);
            var j = start;
            while (j < list.items.len) : (j += 1) {
                self.noteCmp(1);
                if (!std.mem.startsWith(u8, list.items[j].key, key)) break;
                const idx = list.items[j].index;
                const item = self.items.items[idx];
                if (new_rec.order(item.record) == .lt) continue;
                try victims.append(self.allocator, idx);
            }
            // Descending order keeps every pending index valid across the
            // swapRemove in removeItemAtLocked.
            std.mem.sort(usize, victims.items, {}, std.sort.desc(usize));
            for (victims.items) |idx| {
                self.removeItemAtLocked(idx);
                removed += 1;
            }
        }

        // rust `entry_put` overwrites the identity even when the existing row
        // was not extracted (newer tombstone, or empty-key older live).
        if (self.findIndexLocked(ns, author, key)) |idx| {
            self.items.items[idx].record = new_rec;
            self.items.items[idx].author_signature = signed.author_signature;
            self.items.items[idx].namespace_signature = signed.namespace_signature;
            return .{ .inserted = removed };
        }

        const key_owned = try self.allocator.dupe(u8, key);
        errdefer self.allocator.free(key_owned);
        const new_index = self.items.items.len;
        try self.items.append(self.allocator, .{
            .namespace = ns,
            .author = author,
            .key = key_owned,
            .record = new_rec,
            .author_signature = signed.author_signature,
            .namespace_signature = signed.namespace_signature,
        });
        errdefer self.items.items.len = new_index;
        const id_gop = try self.index_map.getOrPut(self.allocator, .{ .namespace = ns, .author = author, .key = key_owned });
        id_gop.value_ptr.* = new_index;
        errdefer _ = self.index_map.remove(.{ .namespace = ns, .author = author, .key = key_owned });
        try self.insertSortedKeyLocked(ns, author, key_owned, new_index);
        if (builtin.is_test) {
            if (self.test_pause_hook) |hook| hook.pause();
        }
        return .{ .inserted = removed };
    }

    pub fn query(self: *const MemoryStore, q: Query, out: *std.ArrayList(SignedEntry)) Error!void {
        self.lockState();
        defer self.unlockState();
        try self.queryLocked(q, out);
    }

    /// Query body; caller holds the store lock.
    fn queryLocked(self: *const MemoryStore, q: Query, out: *std.ArrayList(SignedEntry)) Error!void {
        const start = out.items.len;
        errdefer out.items.len = start;
        var it = self.by_author.iterator();
        while (it.next()) |entry| {
            const k = entry.key_ptr.*;
            if (!k.namespace.eql(q.namespace)) continue;
            if (q.author) |author| {
                if (!k.author.eql(author)) continue;
            }
            const list = entry.value_ptr.items;
            if (q.key) |exact| {
                const pos = self.lowerBoundSorted(list, exact);
                if (pos < list.len) {
                    self.noteCmp(1);
                    if (std.mem.eql(u8, list[pos].key, exact)) {
                        // Conjunction of supplied filters: an exact key outside
                        // the supplied prefix is not a match.
                        const prefix_ok = if (q.prefix) |prefix| std.mem.startsWith(u8, exact, prefix) else true;
                        if (prefix_ok) {
                            const item = self.items.items[list[pos].index];
                            if (q.include_empty or !item.record.isEmpty()) try out.append(self.allocator, item.asSigned());
                        }
                    }
                }
                continue;
            }
            if (q.prefix) |prefix| {
                var j = self.lowerBoundSorted(list, prefix);
                while (j < list.len) : (j += 1) {
                    self.noteCmp(1);
                    if (!std.mem.startsWith(u8, list[j].key, prefix)) break;
                    const item = self.items.items[list[j].index];
                    if (q.include_empty or !item.record.isEmpty()) try out.append(self.allocator, item.asSigned());
                }
                continue;
            }
            for (list) |sk| {
                const item = self.items.items[sk.index];
                if (q.include_empty or !item.record.isEmpty()) try out.append(self.allocator, item.asSigned());
            }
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

    /// Owned public query (`Doc.getMany`): duplicates every key under the
    /// store lock. Callers deinit each entry with the allocator they passed.
    pub fn queryOwned(
        self: *const MemoryStore,
        allocator: std.mem.Allocator,
        q: Query,
        out: *std.ArrayList(OwnedSignedEntry),
    ) Error!void {
        // Collect AND duplicate inside ONE locked section: the borrowed
        // `SignedEntry.entry.key` slices alias store-owned rows that a
        // concurrent prune/removeNamespace can free. `queryLocked` cannot
        // re-enter the lock, so the whole collect+dupe stays under it.
        self.lockState();
        defer self.unlockState();
        var borrowed: std.ArrayList(SignedEntry) = .empty;
        defer borrowed.deinit(self.allocator);
        try self.queryLocked(q, &borrowed);
        if (builtin.is_test) {
            if (self.test_query_owned_hook) |hook| hook.pause();
        }
        const start = out.items.len;
        errdefer {
            for (out.items[start..]) |*e| e.deinit(allocator);
            out.items.len = start;
        }
        for (borrowed.items) |se| {
            const key_owned = try allocator.dupe(u8, se.entry.key);
            errdefer allocator.free(key_owned);
            var owned = se;
            owned.entry.key = key_owned;
            try out.append(allocator, .{ .signed = owned, .key_owned = key_owned });
        }
    }

    /// Drop every row in `namespace`. Returns how many were removed.
    pub fn removeNamespace(self: *MemoryStore, namespace: NamespaceId) usize {
        self.lockState();
        defer self.unlockState();
        var removed: usize = 0;
        var i = self.items.items.len;
        while (i > 0) {
            i -= 1;
            if (!self.items.items[i].namespace.eql(namespace)) continue;
            self.removeItemAtLocked(i);
            removed += 1;
        }
        return removed;
    }

    pub fn exportAll(self: *const MemoryStore, out: *std.ArrayList(SignedEntry)) Error!void {
        self.lockState();
        defer self.unlockState();
        const start = out.items.len;
        errdefer out.items.len = start;
        for (self.items.items) |item| try out.append(self.allocator, item.asSigned());
    }

    /// Owned-key copy of every row (all namespaces), for the FsStore snapshot
    /// publisher: the store lock is held only while copying, never while the
    /// file is written.
    pub fn exportAllOwned(
        self: *const MemoryStore,
        allocator: std.mem.Allocator,
        out: *std.ArrayList(SignedEntry),
    ) Error!void {
        self.lockState();
        defer self.unlockState();
        const start = out.items.len;
        errdefer {
            for (out.items[start..]) |e| allocator.free(e.entry.key);
            out.items.len = start;
        }
        for (self.items.items) |item| {
            const key_owned = try allocator.dupe(u8, item.key);
            errdefer allocator.free(key_owned);
            var s = item.asSigned();
            s.entry.key = key_owned;
            try out.append(allocator, s);
        }
    }

    /// Distinct non-empty content hashes. Used by docs GC protect (S5).
    /// Dedup is a hash set (not a nested scan).
    pub fn contentHashes(self: *const MemoryStore, out: *std.ArrayList(rec.Hash)) Error!void {
        self.lockState();
        defer self.unlockState();
        const start = out.items.len;
        errdefer out.items.len = start;
        var seen: std.AutoHashMapUnmanaged(rec.Hash, void) = .empty;
        defer seen.deinit(self.allocator);
        for (out.items) |h| try seen.put(self.allocator, h, {});
        for (self.items.items) |item| {
            if (item.record.isEmpty()) continue;
            const h = item.record.content_hash;
            const gop = try seen.getOrPut(self.allocator, h);
            if (!gop.found_existing) try out.append(self.allocator, h);
        }
    }

    /// Every record in `namespace`, including tombstones. Keys borrow store
    /// memory. Ranger uses this only for borrowed reads inside one locked call;
    /// `processMessage` snapshots use `collectNamespaceOwned`.
    pub fn collectNamespace(
        self: *const MemoryStore,
        namespace: NamespaceId,
        out: *std.ArrayList(SignedEntry),
    ) Error!void {
        self.lockState();
        defer self.unlockState();
        const start = out.items.len;
        errdefer out.items.len = start;
        for (self.items.items) |item| {
            if (item.namespace.eql(namespace)) try out.append(self.allocator, item.asSigned());
        }
    }

    /// Owned-key copy of every record in `namespace` (used for ranger
    /// snapshots so a snapshot never aliases a concurrently pruned row).
    pub fn collectNamespaceOwned(
        self: *const MemoryStore,
        allocator: std.mem.Allocator,
        namespace: NamespaceId,
        out: *std.ArrayList(SignedEntry),
    ) Error!void {
        self.lockState();
        defer self.unlockState();
        const start = out.items.len;
        errdefer {
            for (out.items[start..]) |e| allocator.free(e.entry.key);
            out.items.len = start;
        }
        for (self.items.items) |item| {
            if (!item.namespace.eql(namespace)) continue;
            const key_owned = try allocator.dupe(u8, item.key);
            errdefer allocator.free(key_owned);
            var s = item.asSigned();
            s.entry.key = key_owned;
            try out.append(allocator, s);
        }
    }

    /// Remove the row at `i`, repairing both indexes (`swapRemove` moves the
    /// last row into `i`). Caller holds the store lock.
    fn removeItemAtLocked(self: *MemoryStore, i: usize) void {
        const item = self.items.items[i];
        _ = self.index_map.remove(.{ .namespace = item.namespace, .author = item.author, .key = item.key });
        self.removeSortedKeyLocked(item.namespace, item.author, item.key);
        self.allocator.free(item.key);
        const last = self.items.items.len - 1;
        if (i != last) {
            const moved = self.items.items[last];
            self.items.items[i] = moved;
            if (self.index_map.getPtr(.{ .namespace = moved.namespace, .author = moved.author, .key = moved.key })) |slot| {
                slot.* = i;
            }
            if (self.by_author.getPtr(.{ .namespace = moved.namespace, .author = moved.author })) |list| {
                const pos = self.lowerBoundSorted(list.items, moved.key);
                if (pos < list.items.len and std.mem.eql(u8, list.items[pos].key, moved.key)) {
                    list.items[pos].index = i;
                }
            }
        }
        self.items.items.len = last;
    }

    fn insertSortedKeyLocked(self: *MemoryStore, ns: NamespaceId, author: AuthorId, key: []const u8, index: usize) Error!void {
        const gop = try self.by_author.getOrPut(self.allocator, .{ .namespace = ns, .author = author });
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        const pos = self.lowerBoundSorted(gop.value_ptr.items, key);
        try gop.value_ptr.insert(self.allocator, pos, .{ .key = key, .index = index });
    }

    fn removeSortedKeyLocked(self: *MemoryStore, ns: NamespaceId, author: AuthorId, key: []const u8) void {
        const list = self.by_author.getPtr(.{ .namespace = ns, .author = author }) orelse return;
        const pos = self.lowerBoundSorted(list.items, key);
        if (pos < list.items.len and std.mem.eql(u8, list.items[pos].key, key)) {
            _ = list.orderedRemove(pos);
        }
        if (list.items.len == 0) {
            if (self.by_author.fetchRemove(.{ .namespace = ns, .author = author })) |entry| {
                var empty = entry.value;
                empty.deinit(self.allocator);
            }
        }
    }

    fn lowerBoundSorted(self: *const MemoryStore, list: []const SortedKey, key: []const u8) usize {
        var lo: usize = 0;
        var hi: usize = list.len;
        while (lo < hi) {
            const mid = lo + (hi - lo) / 2;
            self.noteCmp(1);
            if (std.mem.order(u8, list[mid].key, key) == .lt) lo = mid + 1 else hi = mid;
        }
        return lo;
    }

    /// O(log n) identity lookup through the sorted per-author key index.
    fn findIndexLocked(self: *const MemoryStore, namespace: NamespaceId, author: AuthorId, key: []const u8) ?usize {
        const list = self.by_author.get(.{ .namespace = namespace, .author = author }) orelse return null;
        const arr = list.items;
        const pos = self.lowerBoundSorted(arr, key);
        if (pos >= arr.len) return null;
        self.noteCmp(1);
        if (!std.mem.eql(u8, arr[pos].key, key)) return null;
        return arr[pos].index;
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

test "audit: docs store index lookups stay sublinear and lock serializes mutation" {
    const alloc = testing.allocator;
    const ns = seedNs(0x51);
    const author = seedAuthor(0x52);
    var store = MemoryStore.init(alloc);
    defer store.deinit();

    const N = 200;
    var buf: [1024]u8 = undefined;
    for (0..N) |i| {
        var kb: [16]u8 = undefined;
        const key = try std.fmt.bufPrint(&kb, "k{d:0>6}", .{i});
        const signed = try sign(ns, author, key, .fromContent("v", 1), &buf);
        _ = try store.insert(signed);
    }
    try testing.expectEqual(@as(usize, N), store.count());

    // (1) Exact identity lookups: 16 binary-searched lookups. A linear `find`
    // would compare >= 16 * 100 = 1600 keys; the index does <= 16 * (9*2 + 4).
    store.test_key_comparisons = 0;
    for (0..16) |i| {
        var kb: [16]u8 = undefined;
        const key = try std.fmt.bufPrint(&kb, "k{d:0>6}", .{i * 7});
        try testing.expect(store.get(ns.id(), author.id(), key, false) != null);
    }
    try testing.expect(store.test_key_comparisons <= 16 * (9 * 2 + 4));
    const lookup_cmps = store.test_key_comparisons;

    // (2) Insert with 6 prefix parent probes + exact check + descendant prune
    // binary search + sorted insert: still sublinear (budget 160; a linear
    // scan over 200 rows per probe is > 1600).
    store.test_key_comparisons = 0;
    {
        const signed = try sign(ns, author, "k999999", .fromContent("v", 1), &buf);
        _ = try store.insert(signed);
    }
    try testing.expect(store.test_key_comparisons <= 160);
    const insert_cmps = store.test_key_comparisons;
    // Budgets are real counters, not vats: they moved.
    try testing.expect(lookup_cmps > 0);
    try testing.expect(insert_cmps > 0);

    // (3) Mutual exclusion: while thread A holds the store lock (paused inside
    // its insert critical section), thread B's insert must NOT complete.
    {
        var gate: PauseGate = .{};
        store.test_pause_hook = &gate;
        const Worker = struct {
            s: *MemoryStore,
            ns: NamespaceSecret,
            author: Author,
            key: []const u8,
            err: ?anyerror = null,
            done: std.atomic.Value(bool) = .init(false),

            fn run(w: *@This()) void {
                var lbuf: [1024]u8 = undefined;
                const signed = sign(w.ns, w.author, w.key, .fromContent("w", 1), &lbuf) catch |e| {
                    w.err = e;
                    return;
                };
                _ = w.s.insert(signed) catch |e| {
                    w.err = e;
                };
                w.done.store(true, .release);
            }
        };
        var a = Worker{ .s = &store, .ns = ns, .author = author, .key = "pause-a" };
        var b = Worker{ .s = &store, .ns = ns, .author = author, .key = "pause-b" };
        var ta_opt: ?std.Thread = null;
        var tb_opt: ?std.Thread = null;
        defer {
            // Always release + join on every exit path (a failing assertion
            // must never leave the paused worker spinning on a dead frame).
            gate.release.store(true, .release);
            if (tb_opt) |t| t.join();
            if (ta_opt) |t| t.join();
            store.test_pause_hook = null;
        }
        ta_opt = try std.Thread.spawn(.{}, Worker.run, .{&a});
        var waited: usize = 0;
        while (!gate.reached.load(.acquire) and waited < 5_000) : (waited += 1) {
            std.Io.sleep(testing.io, .fromMilliseconds(1), .awake) catch {};
        }
        try testing.expect(gate.reached.load(.acquire));
        // Worker A is paused inside its insert critical section holding the
        // store lock. Disarm the pause hook BEFORE spawning worker B so the
        // hook can no longer be what holds B back: the only thing that can
        // block B now is the store lock itself. (With the hook still armed a
        // lock-free store parks B in `hook.pause()` too, and the assertion
        // below would pass without any lock.)
        store.test_pause_hook = null;
        tb_opt = try std.Thread.spawn(.{}, Worker.run, .{&b});
        // Give an unblocked B ample time to complete its insert. Under the
        // real lock B can never finish while A is paused, so this always runs
        // to its cap; without the lock B completes and clears `blocked`.
        var b_waited: usize = 0;
        while (!b.done.load(.acquire) and b_waited < 2_000) : (b_waited += 1) {
            std.Io.sleep(testing.io, .fromMilliseconds(1), .awake) catch {};
        }
        const blocked_behind_lock = !b.done.load(.acquire);
        gate.release.store(true, .release);
        if (tb_opt) |t| {
            t.join();
            tb_opt = null;
        }
        if (ta_opt) |t| {
            t.join();
            ta_opt = null;
        }
        store.test_pause_hook = null;
        try testing.expect(blocked_behind_lock);
        try testing.expect(a.err == null);
        try testing.expect(b.err == null);
        try testing.expect(b.done.load(.acquire));
        try testing.expectEqual(@as(usize, N + 3), store.count());
    }
}

test "audit: docs MemoryStore parallel insert/get/removeNamespace stays consistent" {
    const alloc = testing.allocator;
    const ns = seedNs(0x61);
    const ns2 = seedNs(0x62);
    const author = seedAuthor(0x63);
    var store = MemoryStore.init(alloc);
    defer store.deinit();

    var buf0: [1024]u8 = undefined;
    for (0..64) |i| {
        var kb: [24]u8 = undefined;
        const key = try std.fmt.bufPrint(&kb, "gone-{d:0>4}", .{i});
        const signed = try sign(ns2, author, key, .fromContent("g", 1), &buf0);
        _ = try store.insert(signed);
    }

    const Inserter = struct {
        s: *MemoryStore,
        ns: NamespaceSecret,
        author: Author,
        base: usize,
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            var kb: [32]u8 = undefined;
            var buf: [1024]u8 = undefined;
            for (0..32) |i| {
                const key = std.fmt.bufPrint(&kb, "w{d}-{d:0>4}", .{ w.base, i }) catch unreachable;
                const signed = sign(w.ns, w.author, key, .fromContent("p", 1), &buf) catch |e| {
                    w.err = e;
                    return;
                };
                _ = w.s.insert(signed) catch |e| {
                    w.err = e;
                    return;
                };
                var got = (w.s.getOwned(w.s.allocator, w.ns.id(), w.author.id(), key, false) catch |e| {
                    w.err = e;
                    return;
                }) orelse {
                    w.err = error.MissingAfterInsert;
                    return;
                };
                got.deinit(w.s.allocator);
            }
        }
    };
    const Remover = struct {
        s: *MemoryStore,
        ns_id: NamespaceId,
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            for (0..16) |_| {
                _ = w.s.removeNamespace(w.ns_id);
                std.Io.sleep(testing.io, .fromMilliseconds(1), .awake) catch {};
            }
        }
    };

    var w0 = Inserter{ .s = &store, .ns = ns, .author = author, .base = 0 };
    var w1 = Inserter{ .s = &store, .ns = ns, .author = author, .base = 1 };
    var w2 = Inserter{ .s = &store, .ns = ns, .author = author, .base = 2 };
    var w3 = Inserter{ .s = &store, .ns = ns, .author = author, .base = 3 };
    var rm = Remover{ .s = &store, .ns_id = ns2.id() };
    const t0 = try std.Thread.spawn(.{}, Inserter.run, .{&w0});
    const t1 = try std.Thread.spawn(.{}, Inserter.run, .{&w1});
    const t2 = try std.Thread.spawn(.{}, Inserter.run, .{&w2});
    const t3 = try std.Thread.spawn(.{}, Inserter.run, .{&w3});
    const tr = try std.Thread.spawn(.{}, Remover.run, .{&rm});
    t0.join();
    t1.join();
    t2.join();
    t3.join();
    tr.join();
    try testing.expect(w0.err == null);
    try testing.expect(w1.err == null);
    try testing.expect(w2.err == null);
    try testing.expect(w3.err == null);
    try testing.expect(rm.err == null);

    var out: std.ArrayList(SignedEntry) = .empty;
    defer out.deinit(alloc);
    try store.query(.{ .namespace = ns.id(), .prefix = "w" }, &out);
    try testing.expectEqual(@as(usize, 128), out.items.len);
    var out2: std.ArrayList(SignedEntry) = .empty;
    defer out2.deinit(alloc);
    try store.collectNamespace(ns2.id(), &out2);
    try testing.expectEqual(@as(usize, 0), out2.items.len);
}

test "audit: docs query exact key with nonmatching prefix returns nothing" {
    const alloc = testing.allocator;
    const ns = seedNs(0x53);
    const author = seedAuthor(0x54);
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    var buf: [256]u8 = undefined;
    const signed = try sign(ns, author, "a/b", .fromContent("v", 1), &buf);
    _ = try store.insert(signed);

    var out: std.ArrayList(SignedEntry) = .empty;
    defer out.deinit(alloc);

    // Positive control: exact key inside the prefix matches.
    try store.query(.{ .namespace = ns.id(), .author = author.id(), .key = "a/b", .prefix = "a/" }, &out);
    try testing.expectEqual(@as(usize, 1), out.items.len);
    try testing.expectEqualStrings("a/b", out.items[0].entry.key);

    // Conjunction of supplied filters: an exact key outside the prefix is not
    // a match (the indexed exact-key lookup must still apply the prefix).
    out.clearRetainingCapacity();
    try store.query(.{ .namespace = ns.id(), .author = author.id(), .key = "a/b", .prefix = "z" }, &out);
    try testing.expectEqual(@as(usize, 0), out.items.len);

    // Exact key without a prefix keeps matching.
    out.clearRetainingCapacity();
    try store.query(.{ .namespace = ns.id(), .author = author.id(), .key = "a/b" }, &out);
    try testing.expectEqual(@as(usize, 1), out.items.len);
}
