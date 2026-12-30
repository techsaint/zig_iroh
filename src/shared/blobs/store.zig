//! In-memory Blob Store — add/get/export/list + embedded Tags.
//!
//! Behaviour contract: iroh-blobs/tests/blobs.rs::blobs_smoke_mem
//! (local MemStore only; no FsStore/RPC in this slice).

const std = @import("std");
const builtin = @import("builtin");
const Hash = @import("../hash.zig").Hash;
const Blake3 = std.crypto.hash.Blake3;
const api = @import("api.zig");
const gc_mod = @import("gc.zig");
const metrics_mod = @import("metrics.zig");
const partial_mod = @import("partial.zig");
const bao_mod = @import("bao.zig");
const reader_mod = @import("reader.zig");
const tags_mod = @import("tags.zig");
const temp_tag = @import("temp_tag.zig");
const types = @import("types.zig");

pub const Tags = tags_mod.Tags;
pub const BlobFormat = types.BlobFormat;
pub const HashAndFormat = types.HashAndFormat;
pub const TagInfo = types.TagInfo;
pub const BlobStatus = types.BlobStatus;
pub const Error = types.Error;
pub const TempTagGuard = temp_tag.TempTagGuard(MemStore);
pub const Batch = temp_tag.Batch(MemStore);
pub const GcOutcome = gc_mod.GcOutcome;

const BlobEntry = struct {
    blob: *reader_mod.BlobRef,
};

/// Test-only deterministic pacing barrier (compiled out of production builds:
/// only referenced by the `builtin.is_test` fields below). A thread that
/// reaches `pause` publishes `reached` and spins until `release` is set.
pub const EntryBarrier = struct {
    reached: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    pub fn pause(self: *EntryBarrier) void {
        self.reached.store(true, .release);
        while (!self.release.load(.acquire)) std.atomic.spinLoopHint();
    }
};

const PartialSlot = struct {
    entry: partial_mod.PartialEntry,
    generation: u64,
};

pub const TempTagEntry = struct {
    count: u64,
    format: BlobFormat,
};

const TempTagMap = std.AutoHashMapUnmanaged([32]u8, TempTagEntry);

pub const MemStore = struct {
    pub const Reader = reader_mod.MemReader;
    pub const PartialEntry = partial_mod.PartialEntry;
    pub const PartialHandle = partial_mod.PartialHandle(@This());

    /// Streaming blob writer: content bytes land directly in the single owned
    /// store allocation (no separate whole-import temporary). The writer is
    /// consumed by `commit` or `abort`; `commit` publishes only when the byte
    /// count and (when supplied) expected hash match.
    pub const StreamWriter = struct {
        store: *MemStore,
        expected_hash: ?Hash,
        declared_size: u64,
        bytes: std.ArrayList(u8) = .empty,
        hasher: Blake3,
        written: u64 = 0,
        done: bool = false,

        pub fn write(self: *StreamWriter, data: []const u8) types.Error!void {
            if (self.done) return error.InvalidState;
            if (data.len > self.declared_size - self.written) return error.InvalidState;
            self.bytes.appendSlice(self.store.allocator, data) catch return error.OutOfMemory;
            self.hasher.update(data);
            self.written += data.len;
        }

        fn releaseTemp(self: *StreamWriter) void {
            self.bytes.deinit(self.store.allocator);
            self.bytes = .empty;
        }

        pub fn abort(self: *StreamWriter) void {
            if (self.done) return;
            self.releaseTemp();
            self.done = true;
        }

        /// Consume the writer. On success the bytes become the store's single
        /// owned copy; on any error nothing is published and the temporary is
        /// released.
        pub fn commit(self: *StreamWriter) types.Error!Hash {
            if (self.done) return error.InvalidState;
            self.done = true;
            defer if (self.bytes.items.len > 0) self.releaseTemp();
            if (self.written != self.declared_size) {
                self.releaseTemp();
                return error.InvalidState;
            }
            self.store.ensureOpen() catch |err| {
                self.releaseTemp();
                return err;
            };
            var digest: [32]u8 = undefined;
            self.hasher.final(&digest);
            const hash = Hash.fromBytes(digest);
            if (self.expected_hash) |expected| {
                if (!expected.eql(hash)) {
                    self.releaseTemp();
                    return error.HashMismatch;
                }
            }
            const owned = self.bytes.toOwnedSlice(self.store.allocator) catch {
                self.releaseTemp();
                return error.OutOfMemory;
            };
            return self.store.addOwnedHash(hash, owned);
        }
    };

    allocator: std.mem.Allocator,
    entries: std.AutoHashMapUnmanaged([32]u8, BlobEntry) = .empty,
    partials: std.AutoHashMapUnmanaged([32]u8, PartialSlot) = .empty,
    lock: std.atomic.Mutex = .unlocked,
    tags_inner: Tags,
    temp_tags: TempTagMap = .empty,
    metrics_inner: metrics_mod.Metrics = .{},
    closed: bool = false,
    /// Store-wide monotonic partial-slot generation (under `lock`): distinct
    /// across removal and same-hash recreation, never reset to 1.
    next_partial_generation: u64 = 0,
    /// Test-only deterministic pacing hooks, compiled out of production builds
    /// (`builtin.is_test`); set only by FR1 lifetime tests.
    test_entry_barrier: if (builtin.is_test) ?*EntryBarrier else void = if (builtin.is_test) null else {},
    test_copy_barrier: if (builtin.is_test) ?*EntryBarrier else void = if (builtin.is_test) null else {},

    inline fn hitEntryBarrier(self: *MemStore) void {
        if (comptime builtin.is_test) {
            if (self.test_entry_barrier) |b| b.pause();
        }
    }

    inline fn hitCopyBarrier(self: *MemStore) void {
        if (comptime builtin.is_test) {
            if (self.test_copy_barrier) |b| b.pause();
        }
    }

    pub fn init(allocator: std.mem.Allocator) MemStore {
        return .{
            .allocator = allocator,
            .tags_inner = Tags.init(allocator),
        };
    }

    pub fn deinit(self: *MemStore) void {
        self.lockPartial();
        var it = self.entries.iterator();
        while (it.next()) |e| e.value_ptr.blob.release();
        self.entries.deinit(self.allocator);
        self.unlockPartial();
        var pit = self.partials.iterator();
        while (pit.next()) |e| e.value_ptr.entry.deinit();
        self.partials.deinit(self.allocator);
        self.temp_tags.deinit(self.allocator);
        self.tags_inner.deinit();
        self.* = undefined;
    }

    pub fn shutdown(self: *MemStore) Error!void {
        self.lockPartial();
        defer self.unlockPartial();
        var it = self.partials.iterator();
        while (it.next()) |e| e.value_ptr.generation +%= 1;
        self.closed = true;
    }

    /// Store lock used by the frozen `PartialHandle` contract.
    pub fn lockPartial(self: *MemStore) void {
        while (!self.lock.tryLock()) std.atomic.spinLoopHint();
    }

    pub fn unlockPartial(self: *MemStore) void {
        self.lock.unlock();
    }

    fn lookupPartialLocked(self: *MemStore, hash: Hash, generation: u64) Error!*PartialEntry {
        const slot = self.partials.getPtr(hash.bytes) orelse return error.NotFound;
        if (slot.generation != generation) return error.Stale;
        return &slot.entry;
    }

    /// Frozen-handle operations: lock, revalidate the generation and run the
    /// partial operation; the replaceable `*PartialEntry` never leaves the
    /// store implementation boundary.
    pub fn partialHandleInsertEncoded(self: *MemStore, hash: Hash, generation: u64, encoded: []const u8, ranges: bao_mod.ChunkRanges) Error!void {
        self.lockPartial();
        defer self.unlockPartial();
        const entry = try self.lookupPartialLocked(hash, generation);
        return entry.insertEncoded(encoded, ranges);
    }

    pub fn partialHandleFinish(self: *MemStore, hash: Hash, generation: u64, allocator: std.mem.Allocator) Error![]u8 {
        self.lockPartial();
        defer self.unlockPartial();
        const entry = try self.lookupPartialLocked(hash, generation);
        return entry.finish(allocator);
    }

    pub fn partialHandleExportState(self: *MemStore, hash: Hash, generation: u64, allocator: std.mem.Allocator) Error![]u8 {
        self.lockPartial();
        defer self.unlockPartial();
        const entry = try self.lookupPartialLocked(hash, generation);
        return entry.exportState(allocator);
    }

    pub fn partialHandleBytes(self: *MemStore, hash: Hash, generation: u64) Error!u64 {
        self.lockPartial();
        defer self.unlockPartial();
        const entry = try self.lookupPartialLocked(hash, generation);
        return entry.presentBytes();
    }

    pub fn partialHandlePresentChunks(self: *MemStore, hash: Hash, generation: u64) Error!u64 {
        self.lockPartial();
        defer self.unlockPartial();
        const entry = try self.lookupPartialLocked(hash, generation);
        return entry.bitfield.countSet();
    }

    pub fn partialHandleIsComplete(self: *MemStore, hash: Hash, generation: u64) Error!bool {
        self.lockPartial();
        defer self.unlockPartial();
        const entry = try self.lookupPartialLocked(hash, generation);
        return entry.isComplete();
    }

    pub fn waitIdle(self: *MemStore) Error!void {
        try self.ensureOpen();
    }

    pub fn blobs(self: *MemStore) api.Blobs(MemStore) {
        return .{ .backend = self };
    }

    pub fn tags(self: *MemStore) *Tags {
        return &self.tags_inner;
    }

    pub fn metrics(self: *const MemStore) metrics_mod.Snapshot {
        return self.metrics_inner.snapshot();
    }

    /// Take a temporary ref-counted protection on `hash`. GC keeps a
    /// temp-tagged hash until the last guard releases it.
    ///
    /// Format is the OR of all live pins: any `.hash_seq` pin promotes the
    /// entry so GC expands children for the whole remaining lifetime (never
    /// silently drop a stronger format — F25).
    pub fn tempTag(self: *MemStore, hash: Hash, format: BlobFormat) Error!TempTagGuard {
        try self.ensureOpen();
        const gop = self.temp_tags.getOrPut(self.allocator, hash.bytes) catch return error.OutOfMemory;
        if (gop.found_existing) {
            gop.value_ptr.count += 1;
            if (format == .hash_seq) gop.value_ptr.format = .hash_seq;
        } else {
            gop.value_ptr.* = .{ .count = 1, .format = format };
        }
        return .{ .store = self, .hash = hash, .alive = true };
    }

    pub fn releaseTempTag(self: *MemStore, hash: Hash) void {
        const entry = self.temp_tags.getPtr(hash.bytes) orelse return;
        entry.count -= 1;
        if (entry.count == 0) _ = self.temp_tags.remove(hash.bytes);
    }

    /// The number of distinct hashes currently temp-tagged (GC introspection).
    pub fn tempTagCount(self: *const MemStore) usize {
        return self.temp_tags.count();
    }

    pub fn tempTagEntries(self: *MemStore) TempTagMap.Iterator {
        return self.temp_tags.iterator();
    }

    /// Start a batch: every blob added through it is temp-tag protected until
    /// the batch commits or is deinitialized.
    pub fn batch(self: *MemStore) Batch {
        return .{ .store = self };
    }

    /// Run one tag-aware GC round: reclaim complete entries not reachable
    /// from a named tag or a live temp tag (hash-seq children included).
    pub fn gc(self: *MemStore) Error!GcOutcome {
        try self.ensureOpen();
        return gc_mod.gcRun(MemStore, self, self.allocator);
    }

    /// GC that also keeps `extra` hashes (docs-referenced content).
    pub fn gcProtecting(self: *MemStore, extra: []const Hash) Error!GcOutcome {
        try self.ensureOpen();
        return gc_mod.gcRunProtecting(MemStore, self, self.allocator, extra);
    }

    /// Open a streaming writer for `declared_size` bytes. `expected_hash`
    /// verifies the content hash before publication (null computes it).
    pub fn beginStream(self: *MemStore, expected_hash: ?Hash, declared_size: u64) Error!StreamWriter {
        try self.ensureOpen();
        const reserve: usize = std.math.cast(usize, declared_size) orelse return error.BlobTooLarge;
        var writer: StreamWriter = .{
            .store = self,
            .expected_hash = expected_hash,
            .declared_size = declared_size,
            .hasher = Blake3.init(.{}),
        };
        writer.bytes.ensureTotalCapacityPrecise(self.allocator, reserve) catch return error.OutOfMemory;
        return writer;
    }

    /// Streaming writer without an upfront declared-size reservation (used by
    /// the remote control plane, where `declared_size` comes from the peer).
    /// Memory grows only with bytes actually received.
    pub fn beginStreamUnreserved(self: *MemStore, expected_hash: ?Hash, declared_size: u64) Error!StreamWriter {
        try self.ensureOpen();
        return .{
            .store = self,
            .expected_hash = expected_hash,
            .declared_size = declared_size,
            .hasher = Blake3.init(.{}),
        };
    }

    /// Publish an already-owned bytes buffer under its content hash without a
    /// second copy (dedup frees the buffer when an identical entry exists).
    /// CONSUMES `owned` on EVERY outcome: on error the buffer has already been
    /// freed by this call, so callers must not free it again. Caller holds the
    /// store lock.
    fn addOwnedHashLocked(self: *MemStore, hash: Hash, owned: []u8) Error!Hash {
        const blob = reader_mod.BlobRef.create(self.allocator, owned) catch {
            self.allocator.free(owned);
            return error.OutOfMemory;
        };
        if (self.entries.get(hash.bytes)) |_| {
            blob.release();
        } else {
            self.entries.put(self.allocator, hash.bytes, .{ .blob = blob }) catch {
                blob.release();
                return error.OutOfMemory;
            };
        }
        self.metrics_inner.recordAdd(owned.len);
        return hash;
    }

    fn addOwnedHash(self: *MemStore, hash: Hash, owned: []u8) Error!Hash {
        self.lockPartial();
        defer self.unlockPartial();
        return self.addOwnedHashLocked(hash, owned);
    }

    pub fn addBytes(self: *MemStore, data: []const u8) Error!Hash {
        try self.ensureOpen();
        const hash = Hash.of(data);
        {
            self.lockPartial();
            defer self.unlockPartial();
            if (self.entries.contains(hash.bytes)) {
                self.metrics_inner.recordAdd(data.len);
                return hash;
            }
        }
        const owned = self.allocator.dupe(u8, data) catch return error.OutOfMemory;
        return self.addOwnedHash(hash, owned);
    }

    pub fn getBytes(self: *MemStore, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
        try self.ensureOpen();
        self.lockPartial();
        const blob = if (self.entries.get(hash.bytes)) |entry| blk: {
            entry.blob.retain();
            break :blk entry.blob;
        } else null;
        self.unlockPartial();
        const held = blob orelse {
            _ = self.metrics_inner.not_found.fetchAdd(1, .monotonic);
            return error.NotFound;
        };
        defer held.release();
        self.hitCopyBarrier();
        const data = allocator.dupe(u8, held.data) catch return error.OutOfMemory;
        self.metrics_inner.recordGet(data.len);
        return data;
    }

    pub fn addPath(self: *MemStore, io: std.Io, path: []const u8) Error!Hash {
        const NoProgress = struct {
            fn cb(_: void, _: types.ImportProgress) void {}
        };
        return self.addPathWithProgress(io, path, {}, NoProgress.cb);
    }

    /// Import a file, streaming bytes into the single owned final allocation
    /// (exactly the stored content, no separate full import temporary) and
    /// emitting monotonic `ImportProgress` events as 16 KiB chunks land.
    pub fn addPathWithProgress(
        self: *MemStore,
        io: std.Io,
        path: []const u8,
        context: anytype,
        on_event: *const fn (@TypeOf(context), types.ImportProgress) void,
    ) Error!Hash {
        try self.ensureOpen();
        const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch return error.Io;
        defer file.close(io);
        const stat = file.stat(io) catch return error.Io;
        const size: u64 = stat.size;
        on_event(context, .{ .found = .{ .size = size } });

        var writer = try self.beginStream(null, size);
        var active = true;
        errdefer if (active) writer.abort();

        var reader_buf: [16 * 1024]u8 = undefined;
        var file_reader = file.reader(io, &reader_buf);
        var remaining = size;
        while (remaining > 0) {
            const want: usize = @intCast(@min(remaining, @as(u64, reader_buf.len)));
            var chunk: [16 * 1024]u8 = undefined;
            file_reader.interface.readSliceAll(chunk[0..want]) catch return error.Io;
            writer.write(chunk[0..want]) catch |err| return err;
            remaining -= want;
            on_event(context, .{ .progress = .{ .bytes_done = size - remaining } });
        }
        const hash = writer.commit() catch |err| {
            active = false;
            return err;
        };
        active = false;
        on_event(context, .{ .done = .{ .hash = hash } });
        return hash;
    }

    /// Open a seekable reader borrowing the immutable ref-counted stored
    /// allocation (zero copy; no whole-blob duplication). The reader keeps the
    /// bytes alive across remove/GC until `close` releases its reference.
    pub fn openReader(self: *MemStore, allocator: std.mem.Allocator, hash: Hash) Error!reader_mod.MemReader {
        try self.ensureOpen();
        self.lockPartial();
        const blob = if (self.entries.get(hash.bytes)) |entry| blk: {
            self.hitEntryBarrier();
            entry.blob.retain();
            break :blk entry.blob;
        } else null;
        self.unlockPartial();
        const held = blob orelse return error.NotFound;
        return .{ .allocator = allocator, .blob = held, .pos = 0 };
    }

    /// Create an empty partial entry for an in-flight download. Returns the
    /// generation-checked `PartialHandle` (no pointer into the map is handed
    /// out); replacing an existing hash bumps the slot generation.
    pub fn partialCreate(self: *MemStore, hash: Hash, size: u64, outboard: []const u8) Error!PartialHandle {
        try self.ensureOpen();
        var created = try PartialEntry.create(self.allocator, hash, size, outboard);
        var transferred = false;
        errdefer if (!transferred) created.deinit();
        self.lockPartial();
        defer self.unlockPartial();
        const gop = self.partials.getOrPut(self.allocator, hash.bytes) catch return error.OutOfMemory;
        self.next_partial_generation +%= 1;
        const generation = self.next_partial_generation;
        if (gop.found_existing) {
            gop.value_ptr.entry.deinit();
            gop.value_ptr.entry = created;
            gop.value_ptr.generation = generation;
        } else {
            gop.value_ptr.* = .{ .entry = created, .generation = generation };
        }
        transferred = true;
        return .{ .store = self, .hash = hash, .generation = generation };
    }

    /// Import serialized partial state (see PartialEntry.exportState) and
    /// register it, replacing any existing entry for the same hash.
    pub fn partialImport(self: *MemStore, state: []const u8) Error!PartialHandle {
        try self.ensureOpen();
        var created = try PartialEntry.importState(self.allocator, state);
        var transferred = false;
        errdefer if (!transferred) created.deinit();
        const hash = created.hash;
        self.lockPartial();
        defer self.unlockPartial();
        const gop = self.partials.getOrPut(self.allocator, hash.bytes) catch return error.OutOfMemory;
        self.next_partial_generation +%= 1;
        const generation = self.next_partial_generation;
        if (gop.found_existing) {
            gop.value_ptr.entry.deinit();
            gop.value_ptr.entry = created;
            gop.value_ptr.generation = generation;
        } else {
            gop.value_ptr.* = .{ .entry = created, .generation = generation };
        }
        transferred = true;
        return .{ .store = self, .hash = hash, .generation = generation };
    }

    /// Current generation-checked handle for a registered partial.
    pub fn partialHandle(self: *MemStore, hash: Hash) Error!PartialHandle {
        try self.ensureOpen();
        self.lockPartial();
        defer self.unlockPartial();
        const slot = self.partials.getPtr(hash.bytes) orelse return error.NotFound;
        return .{ .store = self, .hash = hash, .generation = slot.generation };
    }

    /// Export the partial state for a hash (transfer/resume).
    pub fn partialExport(self: *MemStore, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
        try self.ensureOpen();
        self.lockPartial();
        defer self.unlockPartial();
        const slot = self.partials.getPtr(hash.bytes) orelse return error.NotFound;
        return slot.entry.exportState(allocator);
    }

    /// Partial-to-complete transition: requires the entry to be complete,
    /// re-checks the full content hash, publishes the blob, and drops the
    /// partial entry (removing the slot so old handles report NotFound).
    pub fn partialComplete(self: *MemStore, hash: Hash) Error!Hash {
        try self.ensureOpen();
        self.lockPartial();
        defer self.unlockPartial();
        const slot = self.partials.getPtr(hash.bytes) orelse return error.NotFound;
        const data = try slot.entry.finish(self.allocator);
        // addOwnedHashLocked consumes `data` on every outcome (it frees the
        // buffer itself on error), so there is no caller errdefer free here.
        const complete = try self.addOwnedHashLocked(hash, data);
        self.destroyPartialLocked(hash);
        return complete;
    }

    /// GC hook: reclaim partial entries with no protection.
    pub fn sweepUnprotectedPartials(self: *MemStore, protect: *const gc_mod.ProtectSet) Error!u64 {
        var doomed: std.ArrayList([32]u8) = .empty;
        defer doomed.deinit(self.allocator);
        self.lockPartial();
        defer self.unlockPartial();
        var it = self.partials.iterator();
        while (it.next()) |e| {
            if (!protect.contains(e.key_ptr.*)) {
                doomed.append(self.allocator, e.key_ptr.*) catch return error.OutOfMemory;
            }
        }
        for (doomed.items) |key| self.destroyPartialLocked(Hash.fromBytes(key));
        return @intCast(doomed.items.len);
    }

    fn destroyPartialLocked(self: *MemStore, hash: Hash) void {
        const removed = self.partials.fetchRemove(hash.bytes) orelse return;
        var entry = removed.value.entry;
        entry.deinit();
    }

    pub fn exportPath(self: *MemStore, io: std.Io, hash: Hash, path: []const u8) Error!void {
        try self.ensureOpen();
        self.lockPartial();
        const blob = if (self.entries.get(hash.bytes)) |entry| blk: {
            entry.blob.retain();
            break :blk entry.blob;
        } else null;
        self.unlockPartial();
        const held = blob orelse return error.NotFound;
        defer held.release();
        const file = std.Io.Dir.cwd().createFile(io, path, .{}) catch return error.Io;
        defer file.close(io);
        var writer_buf: [4096]u8 = undefined;
        var file_writer = file.writer(io, &writer_buf);
        const w = &file_writer.interface;
        w.writeAll(held.data) catch return error.Io;
        w.flush() catch return error.Io;
    }

    pub fn listHashes(self: *MemStore, allocator: std.mem.Allocator) Error![]Hash {
        try self.ensureOpen();
        self.lockPartial();
        defer self.unlockPartial();
        var out: std.ArrayList(Hash) = .empty;
        errdefer out.deinit(allocator);
        var it = self.entries.keyIterator();
        while (it.next()) |k| {
            out.append(allocator, Hash.fromBytes(k.*)) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    pub fn status(self: *MemStore, hash: Hash) Error!BlobStatus {
        try self.ensureOpen();
        self.lockPartial();
        defer self.unlockPartial();
        if (self.entries.get(hash.bytes)) |entry| {
            return .{ .complete = entry.blob.data.len };
        }
        if (self.partials.getPtr(hash.bytes)) |slot| {
            return .{ .partial = slot.entry.presentBytes() };
        }
        return .not_found;
    }

    pub fn remove(self: *MemStore, hash: Hash) Error!bool {
        try self.ensureOpen();
        self.lockPartial();
        defer self.unlockPartial();
        const removed = self.entries.fetchRemove(hash.bytes) orelse return false;
        removed.value.blob.release();
        _ = self.metrics_inner.removed.fetchAdd(1, .monotonic);
        return true;
    }

    fn ensureOpen(self: *const MemStore) Error!void {
        if (self.closed) return error.Closed;
    }
};

test "mem store addPathWithProgress emits found/progress/done" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;
    var store = MemStore.init(alloc);
    defer store.deinit();

    const tmp_root = "zig-cache/tmp-blobs-mem-progress";
    try std.Io.Dir.cwd().createDirPath(io, tmp_root);
    defer std.Io.Dir.cwd().deleteTree(io, tmp_root) catch {};
    const import_path = tmp_root ++ "/raw-progress-import";
    const content = "raw-mem-store-progress";
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = import_path, .data = content });

    const ProgressLog = struct {
        const Event = types.ImportProgress;
        allocator: std.mem.Allocator,
        events: std.ArrayList(Event) = .empty,
        fn callback(ctx: *@This(), event: Event) void {
            ctx.events.append(ctx.allocator, event) catch unreachable;
        }
    };
    var log: ProgressLog = .{ .allocator = alloc };
    defer log.events.deinit(alloc);

    const hash = try store.addPathWithProgress(io, import_path, &log, ProgressLog.callback);
    try std.testing.expect(hash.eql(Hash.of(content)));
    if (log.events.items.len < 3) return error.TestUnexpectedResult;
    switch (log.events.items[0]) {
        .found => |f| try std.testing.expectEqual(@as(u64, content.len), f.size),
        else => return error.TestUnexpectedResult,
    }
    var last_done: u64 = 0;
    for (log.events.items[1 .. log.events.items.len - 1]) |event| {
        switch (event) {
            .progress => |p| {
                try std.testing.expect(p.bytes_done > last_done and p.bytes_done <= content.len);
                last_done = p.bytes_done;
            },
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqual(@as(u64, content.len), last_done);
    switch (log.events.items[log.events.items.len - 1]) {
        .done => |d| try std.testing.expect(d.hash.eql(hash)),
        else => return error.TestUnexpectedResult,
    }
}

test "mem store partialExport/partialImport round-trips and resumes" {
    const alloc = std.testing.allocator;
    const bao = @import("bao.zig");
    const fixtures = @import("fixtures.zig");

    const n: usize = 65_537;
    const data = try fixtures.makeTestData(alloc, n);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    var store = MemStore.init(alloc);
    defer store.deinit();
    const entry = try store.partialCreate(created.root, n, created.outboard);
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 1, 3 } });
        defer alloc.free(wire);
        try entry.insertEncoded(wire, .{ .boundaries = &.{ 1, 3 } });
    }
    const state = try store.partialExport(alloc, created.root);
    defer alloc.free(state);

    var store2 = MemStore.init(alloc);
    defer store2.deinit();
    const imported = try store2.partialImport(state);
    try std.testing.expect(imported.hash.eql(created.root));
    try std.testing.expectEqual(@as(u64, 2), try imported.presentChunks());
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 0, 1, 3, 65 } });
        defer alloc.free(wire);
        try imported.insertEncoded(wire, .{ .boundaries = &.{ 0, 1, 3, 65 } });
    }
    const complete = try store2.partialComplete(created.root);
    try std.testing.expect(complete.eql(created.root));
    const got = try store2.getBytes(alloc, created.root);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);
}

test "mem store partial entry lifecycle to complete" {
    const alloc = std.testing.allocator;
    const bao = @import("bao.zig");
    const fixtures = @import("fixtures.zig");

    var store = MemStore.init(alloc);
    defer store.deinit();

    const n: usize = 65_537;
    const data = try fixtures.makeTestData(alloc, n);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    const entry = try store.partialCreate(created.root, n, created.outboard);
    switch (try store.status(created.root)) {
        .partial => |present| try std.testing.expectEqual(@as(u64, 0), present),
        else => return error.TestUnexpectedResult,
    }

    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 0, 32 } });
        defer alloc.free(wire);
        try entry.insertEncoded(wire, .{ .boundaries = &.{ 0, 32 } });
    }
    switch (try store.status(created.root)) {
        .partial => |present| try std.testing.expectEqual(@as(u64, 32 * bao.CHUNK_LEN), present),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectError(error.Incomplete, store.partialComplete(created.root));

    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 32, 65 } });
        defer alloc.free(wire);
        try entry.insertEncoded(wire, .{ .boundaries = &.{ 32, 65 } });
    }
    const complete = try store.partialComplete(created.root);
    try std.testing.expect(complete.eql(created.root));
    try std.testing.expectError(error.NotFound, store.partialHandle(created.root));

    const got = try store.getBytes(alloc, created.root);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);
    switch (try store.status(created.root)) {
        .complete => |size| try std.testing.expectEqual(@as(u64, n), size),
        else => return error.TestUnexpectedResult,
    }
}

test "F02 partialCreate replace bumps generation and staleness-safe old handle" {
    const alloc = std.testing.allocator;
    const bao = @import("bao.zig");
    const fixtures = @import("fixtures.zig");

    var store = MemStore.init(alloc);
    defer store.deinit();

    const n: usize = 2048;
    const data = try fixtures.makeTestData(alloc, n);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    const first = try store.partialCreate(created.root, n, created.outboard);
    const current1 = try store.partialHandle(created.root);
    try std.testing.expectEqual(first.generation, current1.generation);
    const second = try store.partialCreate(created.root, n, created.outboard);
    try std.testing.expect(second.generation > first.generation);
    try std.testing.expectEqual(second.generation, (try store.partialHandle(created.root)).generation);
    // Old handle revalidates under the store lock: no pointer into the map,
    // replacement never dangles it.
    try std.testing.expectError(error.Stale, first.bytes());
    try std.testing.expectError(error.Stale, first.insertEncoded(&.{}, .empty()));
    _ = try second.bytes();
    // testing allocator leak check on defer store.deinit() is the F02 gate.
}

test "F03 partial{Create,Import} OOM at getOrPut frees entry internals" {
    const alloc = std.testing.allocator;
    const bao = @import("bao.zig");
    const fixtures = @import("fixtures.zig");
    const FailingAllocator = std.testing.FailingAllocator;

    const n: usize = 4096;
    const data = try fixtures.makeTestData(alloc, n);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    // The F03 leak window is NOT the first OOM. The first allocation to fail
    // aborts *inside* PartialEntry.create (or the shell create), which unwinds
    // its own allocations cleanly — no leak, so a test that stops at the first
    // OOM proves nothing (it passes on pre-fix code). The real window is the
    // narrow one where BOTH the shell create AND PartialEntry.create fully
    // succeed and only the store-map `getOrPut` registration fails. There the
    // pre-fix errdefer destroy'd the shell but never `deinit`'d the entry, so
    // the just-built internals (outboard dup + sparse data buffer + bitfield
    // words) leaked. The fixed errdefer runs `entry.deinit()` first.
    //
    // To land precisely on that window we let every allocation up to and
    // including PartialEntry.create succeed, then fail the very next one (the
    // getOrPut into the still-empty `partials` map). The exact count of
    // pre-getOrPut allocations is computed by replaying shell +
    // PartialEntry.{create,importState} against a counting allocator, so this
    // stays correct if the internal allocation shape ever changes.

    // --- partialCreate registration window ---
    {
        // Count allocations for PartialEntry.create (map slot is by value).
        var counter = FailingAllocator.init(alloc, .{}); // never fails
        const cnt = counter.allocator();
        var probe = try MemStore.PartialEntry.create(cnt, created.root, n, created.outboard);
        const k = counter.alloc_index;
        probe.deinit();
        try std.testing.expect(k >= 2);

        // Fail exactly the getOrPut allocation (0-based index k): indices
        // 0..k-1 (entry internals) succeed, index k fails.
        var fail_state = FailingAllocator.init(alloc, .{ .fail_index = k });
        var store = MemStore.init(fail_state.allocator());
        defer store.deinit();
        try std.testing.expectError(
            error.OutOfMemory,
            store.partialCreate(created.root, n, created.outboard),
        );
        try std.testing.expect(fail_state.has_induced_failure);
        try std.testing.expectEqual(k, fail_state.alloc_index);
        try std.testing.expectError(error.NotFound, store.partialHandle(created.root));
        // The backing std.testing.allocator's leak detector is the F03 gate.
    }

    // --- partialImport registration window (twin cleanup) ---
    {
        var seed = try MemStore.PartialEntry.create(alloc, created.root, n, created.outboard);
        defer seed.deinit();
        const state = try seed.exportState(alloc);
        defer alloc.free(state);

        var counter = FailingAllocator.init(alloc, .{});
        const cnt = counter.allocator();
        var probe = try MemStore.PartialEntry.importState(cnt, state);
        const k = counter.alloc_index;
        probe.deinit();
        try std.testing.expect(k >= 2);

        var fail_state = FailingAllocator.init(alloc, .{ .fail_index = k });
        var store = MemStore.init(fail_state.allocator());
        defer store.deinit();
        try std.testing.expectError(error.OutOfMemory, store.partialImport(state));
        try std.testing.expect(fail_state.has_induced_failure);
        try std.testing.expectEqual(k, fail_state.alloc_index);
        try std.testing.expectError(error.NotFound, store.partialHandle(created.root));
    }
}

test "blobs smoke mem" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();

    const expected = "hello";
    const hash = try store.addBytes(expected);
    try std.testing.expect(hash.eql(Hash.of(expected)));
    {
        const actual = try store.getBytes(alloc, hash);
        defer alloc.free(actual);
        try std.testing.expectEqualStrings(expected, actual);
    }

    _ = try store.addBytes("somestuffinafile");
    const big = try alloc.alloc(u8, 1024 * 1024);
    defer alloc.free(big);
    @memset(big, 0);
    const big_hash = try store.addBytes(big);
    try std.testing.expect(big_hash.eql(Hash.of(big)));

    const hashes = try store.listHashes(alloc);
    defer alloc.free(hashes);
    try std.testing.expectEqual(@as(usize, 3), hashes.len);
}
