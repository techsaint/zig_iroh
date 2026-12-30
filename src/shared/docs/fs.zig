//! File-backed replica store (S9). Idiomatic dump of MemoryStore — not redb.
//!
//! On-disk format (`entries.bin`): magic `DCFS1\n`, count u32be, then each
//! row: ns[32] author[32] key_len u32be key record[48] author_sig[64]
//! namespace_sig[64]. Load on open.
//!
//! Persistence (T2-18): a flush NEVER truncates or rewrites the live file in
//! place. It writes a complete new generation to a sibling temporary file
//! (`<path>.tmp`), flushes + fsyncs it, closes it, and atomically renames it
//! over `<path>`. A crash at any point leaves the previous complete generation
//! readable at `<path>` and at most an abandoned `<path>.tmp`, which is never
//! read: `open` loads only `<path>` and the next flush truncates and reuses
//! the temp path. The `DCFS1\n` syntax is unchanged (compatibility policy:
//! existing generation files stay readable).
//!
//! Batching: inserts mark the store dirty and are NOT written per insert; a
//! flush happens when `max_dirty_batch` inserts have accumulated, on an
//! explicit `flush()`/`sync()`, or in `deinit()`. Durability contract: an
//! insert is durable in the on-disk file once the flush that covers it
//! returns `Ok` (explicit `flush`/`sync`, batch limit reached inside `insert`,
//! or `deinit`). `insert`'s public `InsertOutcome` is unchanged.
//!
//! Locking contract (T2-19): `inner` (MemoryStore) owns its own short
//! critical-section lock. `FsStore` serializes map and persistence operations
//! with the ordering: `publish_mutex` -> (inner store lock, briefly for the
//! snapshot/counter only). The file write runs while holding `publish_mutex`
//! and NEVER while holding the inner store lock; `insert` never calls
//! `flush` while holding the inner store lock. No other nesting exists.

const std = @import("std");
const builtin = @import("builtin");
const rec = @import("record.zig");
const store_mod = @import("store.zig");
const docs_keys = @import("keys.zig");

pub const MemoryStore = store_mod.MemoryStore;
pub const OwnedSignedEntry = store_mod.OwnedSignedEntry;
pub const SignedEntry = rec.SignedEntry;
pub const Record = rec.Record;
pub const Error = store_mod.Error || error{ InvalidEncoding, Io, EndOfStream, FileNotFound };

const magic = "DCFS1\n";

/// Test-only failure-injection stages for `FsStore.flush`.
pub const FlushFault = enum { write, flush, rename };

pub const FsStore = struct {
    inner: MemoryStore,
    io: std.Io,
    path: []u8,
    /// Sibling temporary path (`<path>.tmp`): the new generation is written,
    /// fsynced and renamed from here.
    temp_path: []u8,
    /// Dirty inserts since the last durable flush (guarded by `state_lock`).
    dirty_count: usize = 0,
    state_lock: std.atomic.Mutex = .unlocked,
    /// Batch size at which `insert` publishes automatically.
    max_dirty_batch: usize = 64,
    /// Serializes flushes (the sequenced publisher). Never taken while the
    /// inner store lock is held.
    publish_mutex: std.Io.Mutex = .init,
    /// Test-only: count of file-generation rewrites (flush attempts that
    /// reached the file-write stage).
    test_flush_writes: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    /// Test-only: injected failure stage for the next flush.
    test_fault: if (builtin.is_test) ?FlushFault else void = if (builtin.is_test) null else {},
    /// Test-only deterministic pause after the flush snapshot (F3 dirty-retire
    /// race probe). `PauseGate` is test-only scaffolding.
    test_flush_hook: if (builtin.is_test) ?*store_mod.PauseGate else void = if (builtin.is_test) null else {},
    /// Test-only: ordered flush-IO instrumentation (F4 parent-dir sync proof).
    test_renames: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    test_dir_syncs: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    test_seq: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    test_rename_tick: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    test_dir_sync_tick: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},

    pub fn open(allocator: std.mem.Allocator, io: std.Io, path: []const u8) Error!FsStore {
        const owned = try allocator.dupe(u8, path);
        errdefer allocator.free(owned);
        const temp_owned = try std.mem.concat(allocator, u8, &.{ path, ".tmp" });
        errdefer allocator.free(temp_owned);
        var store = MemoryStore.init(allocator);
        errdefer store.deinit();
        loadInto(&store, io, path) catch |err| switch (err) {
            error.FileNotFound => {},
            else => |e| return e,
        };
        return .{
            .inner = store,
            .io = io,
            .path = owned,
            .temp_path = temp_owned,
        };
    }

    pub fn deinit(self: *FsStore) void {
        // Shutdown boundary: publish any pending dirty batch best-effort.
        if (self.isDirty()) self.flush() catch {};
        self.inner.allocator.free(self.path);
        self.inner.allocator.free(self.temp_path);
        self.inner.deinit();
        self.* = undefined;
    }

    fn lockState(self: *FsStore) void {
        while (!self.state_lock.tryLock()) std.atomic.spinLoopHint();
    }

    fn unlockState(self: *FsStore) void {
        self.state_lock.unlock();
    }

    fn isDirty(self: *FsStore) bool {
        self.lockState();
        defer self.unlockState();
        return self.dirty_count > 0;
    }

    pub fn insert(self: *FsStore, signed: SignedEntry) Error!store_mod.InsertOutcome {
        const out = try self.inner.insert(signed);
        switch (out) {
            .inserted => {},
            .not_inserted => return out,
        }
        var should_flush = false;
        {
            self.lockState();
            defer self.unlockState();
            self.dirty_count += 1;
            should_flush = self.dirty_count >= self.max_dirty_batch;
        }
        if (should_flush) try self.flush();
        return out;
    }

    pub fn getOwned(
        self: *const FsStore,
        allocator: std.mem.Allocator,
        namespace: docs_keys.NamespaceId,
        author: docs_keys.AuthorId,
        key: []const u8,
        include_empty: bool,
    ) Error!?OwnedSignedEntry {
        return self.inner.getOwned(allocator, namespace, author, key, include_empty);
    }

    /// Explicit durability boundary: write and atomically publish the current
    /// generation. A no-op flush (nothing dirty) is allowed and still writes a
    /// valid generation.
    pub fn sync(self: *FsStore) Error!void {
        return self.flush();
    }

    pub fn flush(self: *FsStore) Error!void {
        self.publish_mutex.lockUncancelable(self.io);
        defer self.publish_mutex.unlock(self.io);
        try self.flushLocked();
    }

    fn flushLocked(self: *FsStore) Error!void {
        const alloc = self.inner.allocator;
        // Snapshot with owned keys under the store lock, then release it: the
        // file write never holds the map lock.
        var rows: std.ArrayList(SignedEntry) = .empty;
        defer {
            for (rows.items) |se| alloc.free(se.entry.key);
            rows.deinit(alloc);
        }
        // F3: retire only what this snapshot publishes. Read the dirty count
        // BEFORE snapshotting rows, so an insert that lands in the gap between
        // the read and the snapshot (or after it) is NOT retired by this
        // flush: the counter may over-count (safe: an extra rewrite later) but
        // never retires a write that is absent from the published generation.
        self.lockState();
        const dirty_snapshot = self.dirty_count;
        self.unlockState();
        try self.inner.exportAllOwned(alloc, &rows);
        if (builtin.is_test) {
            if (self.test_flush_hook) |hook| hook.pause();
        }

        if (builtin.is_test) self.test_flush_writes += 1;

        // New generation in `<path>.tmp`; the live `<path>` is untouched until
        // the rename below.
        const file = std.Io.Dir.cwd().createFile(self.io, self.temp_path, .{ .truncate = true }) catch return error.Io;
        var closed = false;
        errdefer if (!closed) file.close(self.io);
        var buf: [4096]u8 = undefined;
        var fw = file.writer(self.io, &buf);
        const w = &fw.interface;
        w.writeAll(magic) catch return error.Io;
        var count_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &count_buf, @intCast(rows.items.len), .big);
        w.writeAll(&count_buf) catch return error.Io;
        for (rows.items, 0..) |se, i| {
            if (builtin.is_test) {
                if (self.test_fault) |f| {
                    if (f == .write and i == rows.items.len / 2) return error.Io;
                }
            }
            w.writeAll(&se.entry.namespace.bytes) catch return error.Io;
            w.writeAll(&se.entry.author.bytes) catch return error.Io;
            var klen: [4]u8 = undefined;
            std.mem.writeInt(u32, &klen, @intCast(se.entry.key.len), .big);
            w.writeAll(&klen) catch return error.Io;
            w.writeAll(se.entry.key) catch return error.Io;
            var rec_buf: [Record.encoded_len]u8 = undefined;
            _ = se.entry.record.encode(&rec_buf) catch return error.Io;
            w.writeAll(&rec_buf) catch return error.Io;
            w.writeAll(&se.author_signature.bytes) catch return error.Io;
            w.writeAll(&se.namespace_signature.bytes) catch return error.Io;
        }
        w.flush() catch return error.Io;
        if (builtin.is_test) {
            if (self.test_fault) |f| {
                if (f == .flush) return error.Io;
            }
        }
        file.sync(self.io) catch return error.Io;
        file.close(self.io);
        closed = true;
        if (builtin.is_test) {
            if (self.test_fault) |f| {
                if (f == .rename) return error.Io;
            }
        }
        // Atomic publish: replaces the live path with the complete generation.
        std.Io.Dir.cwd().rename(self.temp_path, std.Io.Dir.cwd(), self.path, self.io) catch return error.Io;
        if (builtin.is_test) {
            self.test_seq += 1;
            self.test_renames += 1;
            self.test_rename_tick = self.test_seq;
        }
        // F4: the rename itself must reach stable storage before the flush is
        // acknowledged: fsync the containing directory after the rename.
        try self.syncParentDir();
        if (builtin.is_test) {
            self.test_seq += 1;
            self.test_dir_syncs += 1;
            self.test_dir_sync_tick = self.test_seq;
        }

        self.lockState();
        // Everything snapshotted before the rename is now durable; inserts
        // that arrived meanwhile remain dirty.
        self.dirty_count -|= dirty_snapshot;
        self.unlockState();
    }

    /// Fsync the directory that holds `path` so a completed rename is
    /// crash-durable (a crash right after rename without a directory fsync can
    /// resurrect the old generation or lose the name).
    fn syncParentDir(self: *FsStore) Error!void {
        if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;
        const parent = std.fs.path.dirname(self.path) orelse ".";
        // `.iterate = true` keeps a real O_RDONLY|O_DIRECTORY fd (the default
        // opens O_PATH, which fsync rejects with EBADF).
        const dir = std.Io.Dir.cwd().openDir(self.io, parent, .{ .iterate = true }) catch return error.Io;
        defer dir.close(self.io);
        const rc = std.posix.system.fsync(dir.handle);
        if (std.posix.errno(rc) != .SUCCESS) return error.Io;
    }

    fn loadInto(store: *MemoryStore, io: std.Io, path: []const u8) Error!void {
        const file = std.Io.Dir.cwd().openFile(io, path, .{}) catch return error.FileNotFound;
        defer file.close(io);
        var rbuf: [4096]u8 = undefined;
        var fr = file.reader(io, &rbuf);
        const r = &fr.interface;

        var mag: [magic.len]u8 = undefined;
        r.readSliceAll(&mag) catch return error.EndOfStream;
        if (!std.mem.eql(u8, &mag, magic)) return error.InvalidEncoding;
        var count_buf: [4]u8 = undefined;
        r.readSliceAll(&count_buf) catch return error.EndOfStream;
        const count = std.mem.readInt(u32, &count_buf, .big);
        // N5: sanity-bound every header-declared length against the file size
        // before allocating. A corrupt local file must not force a huge
        // allocation attempt. `pos` tracks bytes consumed from the file.
        const stat = file.stat(io) catch return error.Io;
        const file_size = stat.size;
        var pos: u64 = @as(u64, magic.len) + 4;
        // Per-row fixed tail after the key: record + author sig + namespace sig.
        const row_tail: u64 = Record.encoded_len + 64 + 64;
        if (count > (file_size -| pos) / (32 + 32 + 4 + row_tail)) return error.InvalidEncoding;
        var i: u32 = 0;
        while (i < count) : (i += 1) {
            var ns: [32]u8 = undefined;
            var author: [32]u8 = undefined;
            var klen_buf: [4]u8 = undefined;
            r.readSliceAll(&ns) catch return error.EndOfStream;
            r.readSliceAll(&author) catch return error.EndOfStream;
            r.readSliceAll(&klen_buf) catch return error.EndOfStream;
            pos += 32 + 32 + 4;
            const klen = std.mem.readInt(u32, &klen_buf, .big);
            if (pos > file_size or @as(u64, klen) > file_size - pos) return error.InvalidEncoding;
            if (@as(u64, klen) + row_tail > file_size - pos) return error.InvalidEncoding;
            pos += @as(u64, klen) + row_tail;
            const key = try store.allocator.alloc(u8, klen);
            defer store.allocator.free(key);
            r.readSliceAll(key) catch return error.EndOfStream;
            var rec_buf: [Record.encoded_len]u8 = undefined;
            r.readSliceAll(&rec_buf) catch return error.EndOfStream;
            var asig: [64]u8 = undefined;
            var nsig: [64]u8 = undefined;
            r.readSliceAll(&asig) catch return error.EndOfStream;
            r.readSliceAll(&nsig) catch return error.EndOfStream;
            const record = Record{
                .content_len = std.mem.readInt(u64, rec_buf[0..8], .big),
                .content_hash = .fromBytes(rec_buf[8..40].*),
                .timestamp = std.mem.readInt(u64, rec_buf[40..48], .big),
            };
            const signed = SignedEntry{
                .entry = .{
                    .namespace = .fromBytes(ns),
                    .author = .fromBytes(author),
                    .key = key,
                    .record = record,
                },
                .author_signature = .fromBytes(asig),
                .namespace_signature = .fromBytes(nsig),
            };
            _ = try store.insert(signed);
        }
    }
};

const testing = std.testing;
const Author = docs_keys.Author;
const NamespaceSecret = docs_keys.NamespaceSecret;

test "fs store flush + reopen roundtrip" {
    const alloc = testing.allocator;
    const io = testing.io;
    const path = "docs-s9-entries.bin";
    defer std.Io.Dir.cwd().deleteFile(io, path) catch {};

    const ns = NamespaceSecret.fromBytes([_]u8{0x31} ** 32);
    const author = Author.fromBytes([_]u8{0x32} ** 32);
    var buf: [256]u8 = undefined;
    const signed = try rec.SignedEntry.fromParts(ns, author, "k", .fromContent("v", 7), &buf);

    {
        var fs = try FsStore.open(alloc, io, path);
        defer fs.deinit();
        _ = try fs.insert(signed);
    }
    {
        var fs = try FsStore.open(alloc, io, path);
        defer fs.deinit();
        var got = (try fs.getOwned(alloc, ns.id(), author.id(), "k", false)) orelse return error.Missing;
        defer got.deinit(alloc);
        try testing.expect(got.signed.entry.record.content_hash.eql(rec.Hash.of("v")));
    }
}

test "audit: docs FsStore flush failure keeps previous generation; dirty batch avoids per-insert rewrites" {
    const alloc = testing.allocator;
    const io = testing.io;
    const path = "docs-audit-fs-fault.bin";
    const temp_path = "docs-audit-fs-fault.bin.tmp";
    defer {
        std.Io.Dir.cwd().deleteFile(io, path) catch {};
        std.Io.Dir.cwd().deleteFile(io, temp_path) catch {};
    }
    const ns = NamespaceSecret.fromBytes([_]u8{0x71} ** 32);
    const author = Author.fromBytes([_]u8{0x72} ** 32);
    var buf: [256]u8 = undefined;
    const first = try rec.SignedEntry.fromParts(ns, author, "k1", .fromContent("one", 5), &buf);
    var buf2: [256]u8 = undefined;
    const second = try rec.SignedEntry.fromParts(ns, author, "k2", .fromContent("two", 6), &buf2);
    var buf3: [256]u8 = undefined;
    const third = try rec.SignedEntry.fromParts(ns, author, "k3", .fromContent("three", 7), &buf3);

    var fs = try FsStore.open(alloc, io, path);
    _ = try fs.insert(first);
    try fs.sync(); // generation 1 durable: k1 only
    _ = try fs.insert(second);
    _ = try fs.insert(third);

    // Inject failure at EVERY stage of flush: the live path must remain the
    // last complete generation, and a reopened store reads exactly k1.
    const faults = [_]FlushFault{ .write, .flush, .rename };
    for (faults) |fault| {
        fs.test_fault = fault;
        try testing.expectError(error.Io, fs.flush());
        fs.test_fault = null;

        var reader = try FsStore.open(alloc, io, path);
        defer reader.deinit();
        {
            var k1 = (try reader.getOwned(alloc, ns.id(), author.id(), "k1", false)) orelse return error.MissingK1;
            k1.deinit(alloc);
            var k2 = try reader.getOwned(alloc, ns.id(), author.id(), "k2", false);
            defer if (k2) |*e| e.deinit(alloc);
            try testing.expect(k2 == null);
            var k3 = try reader.getOwned(alloc, ns.id(), author.id(), "k3", false);
            defer if (k3) |*e| e.deinit(alloc);
            try testing.expect(k3 == null);
        }
        try testing.expectEqual(@as(usize, 1), reader.inner.count());
        // The abandoned temp file is present but never read by `open`.
        const tmp = std.Io.Dir.cwd().openFile(io, temp_path, .{}) catch null;
        try testing.expect(tmp != null);
        if (tmp) |t| t.close(io);
    }

    // A later successful flush publishes generation 2 atomically: the temp is
    // consumed by the rename and the reopened store sees exact rows.
    try fs.sync();
    const tmp_after = std.Io.Dir.cwd().openFile(io, temp_path, .{}) catch null;
    try testing.expect(tmp_after == null);
    if (tmp_after) |t| t.close(io);
    fs.deinit();

    var final = try FsStore.open(alloc, io, path);
    defer final.deinit();
    try testing.expectEqual(@as(usize, 3), final.inner.count());
    {
        var got2 = (try final.getOwned(alloc, ns.id(), author.id(), "k2", false)) orelse return error.MissingK2;
        defer got2.deinit(alloc);
        try testing.expectEqual(@as(u64, 6), got2.signed.entry.record.timestamp);
        var got3 = (try final.getOwned(alloc, ns.id(), author.id(), "k3", false)) orelse return error.MissingK3;
        defer got3.deinit(alloc);
        try testing.expectEqual(@as(u64, 7), got3.signed.entry.record.timestamp);
    }

    // Dirty batching: 20 inserts (< max_dirty_batch 64) cause ZERO full-file
    // rewrites; one explicit sync() publishes once; the 64th dirty insert
    // auto-publishes once more.
    const cpath = "docs-audit-fs-count.bin";
    defer {
        std.Io.Dir.cwd().deleteFile(io, cpath) catch {};
        std.Io.Dir.cwd().deleteFile(io, "docs-audit-fs-count.bin.tmp") catch {};
    }
    var fsc = try FsStore.open(alloc, io, cpath);
    defer fsc.deinit();
    fsc.test_flush_writes = 0;
    var cbuf: [1024]u8 = undefined;
    var kb: [16]u8 = undefined;
    for (0..20) |i| {
        const key = try std.fmt.bufPrint(&kb, "c{d:0>4}", .{i});
        const signed = try rec.SignedEntry.fromParts(ns, author, key, .fromContent("x", 1), &cbuf);
        _ = try fsc.insert(signed);
    }
    try testing.expectEqual(@as(usize, 0), fsc.test_flush_writes);
    try fsc.sync();
    try testing.expectEqual(@as(usize, 1), fsc.test_flush_writes);
    for (0..64) |i| {
        const key = try std.fmt.bufPrint(&kb, "b{d:0>4}", .{i});
        const signed = try rec.SignedEntry.fromParts(ns, author, key, .fromContent("y", 1), &cbuf);
        _ = try fsc.insert(signed);
    }
    try testing.expectEqual(@as(usize, 2), fsc.test_flush_writes);
}

test "audit: docs FsStore serializes concurrent inserts and sync publishes all rows" {
    const alloc = testing.allocator;
    const io = testing.io;
    const path = "docs-audit-fs-par.bin";
    defer {
        std.Io.Dir.cwd().deleteFile(io, path) catch {};
        std.Io.Dir.cwd().deleteFile(io, "docs-audit-fs-par.bin.tmp") catch {};
    }
    const ns = NamespaceSecret.fromBytes([_]u8{0x73} ** 32);
    const author = Author.fromBytes([_]u8{0x74} ** 32);
    var fs = try FsStore.open(alloc, io, path);
    fs.max_dirty_batch = 8;

    const Worker = struct {
        fs: *FsStore,
        ns: NamespaceSecret,
        author: Author,
        worker_id: usize,
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            var kb: [24]u8 = undefined;
            var buf: [512]u8 = undefined;
            for (0..12) |i| {
                const key = std.fmt.bufPrint(&kb, "p{d}-{d:0>3}", .{ w.worker_id, i }) catch unreachable;
                const signed = rec.SignedEntry.fromParts(w.ns, w.author, key, .fromContent("z", 1), &buf) catch |e| {
                    w.err = e;
                    return;
                };
                _ = w.fs.insert(signed) catch |e| {
                    w.err = e;
                    return;
                };
            }
        }
    };
    var w0 = Worker{ .fs = &fs, .ns = ns, .author = author, .worker_id = 0 };
    var w1 = Worker{ .fs = &fs, .ns = ns, .author = author, .worker_id = 1 };
    var w2 = Worker{ .fs = &fs, .ns = ns, .author = author, .worker_id = 2 };
    const t0 = try std.Thread.spawn(.{}, Worker.run, .{&w0});
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{&w1});
    const t2 = try std.Thread.spawn(.{}, Worker.run, .{&w2});
    t0.join();
    t1.join();
    t2.join();
    try testing.expect(w0.err == null);
    try testing.expect(w1.err == null);
    try testing.expect(w2.err == null);
    try fs.sync();
    try testing.expectEqual(@as(usize, 36), fs.inner.count());

    var reopened = try FsStore.open(alloc, io, path);
    defer reopened.deinit();
    try testing.expectEqual(@as(usize, 36), reopened.inner.count());
    {
        var got = (try reopened.getOwned(alloc, ns.id(), author.id(), "p2-011", false)) orelse return error.MissingParallelRow;
        defer got.deinit(alloc);
        try testing.expectEqual(@as(u64, 1), got.signed.entry.record.timestamp);
    }
    fs.deinit();
}

test "audit: FsStore exposes no borrowed-key get" {
    // F2: no public FsStore API may return a borrowed key; owned access goes
    // through `getOwned`, which duplicates the key under the store lock.
    if (@hasDecl(FsStore, "get")) return error.TestUnexpectedResult;

    const alloc = testing.allocator;
    const io = testing.io;
    const path = "docs-audit-fs-owned.bin";
    defer std.Io.Dir.cwd().deleteFile(io, path) catch {};
    const ns = NamespaceSecret.fromBytes([_]u8{0x77} ** 32);
    const author = Author.fromBytes([_]u8{0x78} ** 32);
    var buf: [256]u8 = undefined;
    const signed = try rec.SignedEntry.fromParts(ns, author, "owned-key", .fromContent("v", 4), &buf);
    var fs = try FsStore.open(alloc, io, path);
    defer fs.deinit();
    _ = try fs.insert(signed);
    var got = (try fs.getOwned(alloc, ns.id(), author.id(), "owned-key", false)) orelse return error.Missing;
    defer got.deinit(alloc);
    try testing.expectEqualStrings("owned-key", got.signed.entry.key);
}

/// Refuses any single allocation above `max_allowed` (records the largest
/// request), so a corrupt-file size header cannot force a giant allocation.
const AuditAllocCtx = struct {
    backing: std.mem.Allocator,
    max_allowed: usize = 4096,
    max_request: usize = 0,

    fn allocator(self: *AuditAllocCtx) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn note(self: *AuditAllocCtx, len: usize) void {
        if (len > self.max_request) self.max_request = len;
    }

    fn recAlloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *AuditAllocCtx = @ptrCast(@alignCast(ctx));
        self.note(len);
        if (len > self.max_allowed) return null;
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }

    fn recResize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *AuditAllocCtx = @ptrCast(@alignCast(ctx));
        self.note(new_len);
        if (new_len > self.max_allowed) return false;
        return self.backing.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn recRemap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *AuditAllocCtx = @ptrCast(@alignCast(ctx));
        self.note(new_len);
        if (new_len > self.max_allowed) return null;
        return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn recFree(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *AuditAllocCtx = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = recAlloc,
        .resize = recResize,
        .remap = recRemap,
        .free = recFree,
    };
};

test "audit: FsStore loadInto rejects an oversized key length before allocating" {
    // N5: a corrupt local entries.bin with klen=0xFFFFFFFF must be rejected
    // against the file size, never allocated.
    const alloc = testing.allocator;
    const io = testing.io;
    const path = "docs-audit-fs-corrupt-klen.bin";
    defer std.Io.Dir.cwd().deleteFile(io, path) catch {};
    {
        const file = try std.Io.Dir.cwd().createFile(io, path, .{ .truncate = true });
        defer file.close(io);
        var wbuf: [128]u8 = undefined;
        var fw = file.writer(io, &wbuf);
        const w = &fw.interface;
        try w.writeAll(magic);
        var count_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &count_buf, 1, .big);
        try w.writeAll(&count_buf);
        try w.writeAll(&([_]u8{0x11} ** 32));
        try w.writeAll(&([_]u8{0x22} ** 32));
        var klen_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &klen_buf, 0x4000_0000, .big);
        try w.writeAll(&klen_buf);
        try w.flush();
    }
    var alloc_rec = AuditAllocCtx{ .backing = alloc };
    try testing.expectError(error.InvalidEncoding, FsStore.open(alloc_rec.allocator(), io, path));
    try testing.expect(alloc_rec.max_request <= 4096);
}

test "audit: FsStore flush retires only the generation it published" {
    // F3: an insert committed between the flush snapshot and the dirty-count
    // retire must stay dirty and be published by the next flush/shutdown.
    const alloc = testing.allocator;
    const io = testing.io;
    const path = "docs-audit-fs-dirty-race.bin";
    defer {
        std.Io.Dir.cwd().deleteFile(io, path) catch {};
        std.Io.Dir.cwd().deleteFile(io, "docs-audit-fs-dirty-race.bin.tmp") catch {};
    }
    const ns = NamespaceSecret.fromBytes([_]u8{0x75} ** 32);
    const author = Author.fromBytes([_]u8{0x76} ** 32);
    var buf: [256]u8 = undefined;
    const first = try rec.SignedEntry.fromParts(ns, author, "k1", .fromContent("one", 5), &buf);
    var buf2: [256]u8 = undefined;
    const second = try rec.SignedEntry.fromParts(ns, author, "k2", .fromContent("two", 6), &buf2);

    var fs = try FsStore.open(alloc, io, path);
    _ = try fs.insert(first);
    try fs.sync(); // generation 1 durable: k1

    var flusher_err: ?anyerror = null;
    {
        var gate: store_mod.PauseGate = .{};
        fs.test_flush_hook = &gate;
        const Flusher = struct {
            fs: *FsStore,
            err: *?anyerror,
            fn run(f: *@This()) void {
                f.fs.flush() catch |e| {
                    f.err.* = e;
                };
            }
        };
        var flusher = Flusher{ .fs = &fs, .err = &flusher_err };
        const thr = try std.Thread.spawn(.{}, Flusher.run, .{&flusher});
        var joined = false;
        defer {
            gate.release.store(true, .release);
            if (!joined) thr.join();
            fs.test_flush_hook = null;
        }
        var waited: usize = 0;
        while (!gate.reached.load(.acquire) and waited < 5_000) : (waited += 1) {
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        try testing.expect(gate.reached.load(.acquire));
        // Insert X while the flush is paused between its snapshot and dirty
        // bookkeeping.
        _ = try fs.insert(second);
        gate.release.store(true, .release);
        thr.join();
        joined = true;
    }
    try testing.expect(flusher_err == null);

    // X was absent from the published generation: it must remain dirty.
    try testing.expect(fs.isDirty());
    fs.deinit(); // shutdown boundary: best-effort flush of the dirty batch

    var reopened = try FsStore.open(alloc, io, path);
    defer reopened.deinit();
    try testing.expectEqual(@as(usize, 2), reopened.inner.count());
    var got = (try reopened.getOwned(alloc, ns.id(), author.id(), "k2", false)) orelse return error.MissingK2;
    defer got.deinit(alloc);
    try testing.expectEqual(@as(u64, 6), got.signed.entry.record.timestamp);
}

test "audit: FsStore flush syncs the parent directory after rename" {
    // F4: a published generation is crash-durable only once the containing
    // directory's metadata is synced after the rename.
    const alloc = testing.allocator;
    const io = testing.io;
    const path = "docs-audit-fs-dirsync.bin";
    defer {
        std.Io.Dir.cwd().deleteFile(io, path) catch {};
        std.Io.Dir.cwd().deleteFile(io, "docs-audit-fs-dirsync.bin.tmp") catch {};
    }
    const ns = NamespaceSecret.fromBytes([_]u8{0x79} ** 32);
    const author = Author.fromBytes([_]u8{0x7A} ** 32);
    var buf: [256]u8 = undefined;
    const first = try rec.SignedEntry.fromParts(ns, author, "k1", .fromContent("one", 5), &buf);
    var fs = try FsStore.open(alloc, io, path);
    _ = try fs.insert(first);
    try fs.sync();

    try testing.expectEqual(@as(usize, 1), fs.test_renames);
    try testing.expectEqual(@as(usize, 1), fs.test_dir_syncs);
    try testing.expect(fs.test_rename_tick > 0);
    try testing.expect(fs.test_dir_sync_tick > fs.test_rename_tick);
    fs.deinit();
}
