//! DocsApi / Doc — high-level surface over the replica store + live sync (S7).
//!
//! Behavioral match for `iroh-docs/src/api.rs` create/open/set_bytes/
//! get_exact/start_sync/author_* — not an irpc/Engine copy. One DocsApi owns
//! a MemoryStore, author secrets, and namespace capabilities. Doc is a
//! per-handle view; closing one handle does not close another (client.rs
//! `test_doc_close`).

const std = @import("std");
const tr = @import("transport");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const store_mod = @import("store.zig");
const net = @import("net.zig");
const blob_store = @import("../blobs/store.zig");
const ticket_mod = @import("ticket.zig");

pub const Author = docs_keys.Author;
pub const AuthorId = docs_keys.AuthorId;
pub const NamespaceSecret = docs_keys.NamespaceSecret;
pub const NamespaceId = docs_keys.NamespaceId;
pub const Hash = rec.Hash;
pub const SignedEntry = rec.SignedEntry;
pub const Entry = rec.Entry;
pub const Record = rec.Record;
pub const MemoryStore = store_mod.MemoryStore;
pub const OwnedSignedEntry = store_mod.OwnedSignedEntry;
pub const StoreQuery = store_mod.Query;
pub const Handler = net.Handler;
pub const SyncStats = net.SyncStats;
pub const ALPN = net.ALPN;
pub const Capability = ticket_mod.Capability;
pub const CapabilityKind = ticket_mod.CapabilityKind;
pub const DocTicket = ticket_mod.DocTicket;

pub const Error = rec.Error || store_mod.Error || net.Error || error{
    Closed,
    NotFound,
    ReadOnly,
    UnknownAuthor,
    IsDefaultAuthor,
    AlreadyExists,
    BlobStore,
};

const Replica = struct {
    id: NamespaceId,
    secret: ?NamespaceSecret,
};

pub const DocsApi = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    store: MemoryStore,
    authors: std.ArrayList(Author),
    default_author: AuthorId,
    replicas: std.ArrayList(Replica),
    blobs: ?*blob_store.MemStore = null,

    pub fn init(allocator: std.mem.Allocator, io: std.Io) Error!DocsApi {
        var authors: std.ArrayList(Author) = .empty;
        errdefer authors.deinit(allocator);
        const first = Author.generate(io);
        try authors.append(allocator, first);
        return .{
            .allocator = allocator,
            .io = io,
            .store = .init(allocator),
            .authors = authors,
            .default_author = first.id(),
            .replicas = .empty,
        };
    }

    pub fn deinit(self: *DocsApi) void {
        for (self.authors.items) |*a| a.deinit();
        self.authors.deinit(self.allocator);
        self.replicas.deinit(self.allocator);
        self.store.deinit();
        self.* = undefined;
    }

    pub fn handler(self: *DocsApi) Handler {
        return .{ .allocator = self.allocator, .store = &self.store };
    }

    pub fn authorDefault(self: *const DocsApi) AuthorId {
        return self.default_author;
    }

    pub fn authorCreate(self: *DocsApi) Error!AuthorId {
        const a = Author.generate(self.io);
        try self.authors.append(self.allocator, a);
        return a.id();
    }

    pub fn authorSetDefault(self: *DocsApi, id: AuthorId) Error!void {
        if (self.findAuthor(id) == null) return error.UnknownAuthor;
        self.default_author = id;
    }

    pub fn authorList(self: *const DocsApi, out: *std.ArrayList(AuthorId)) Error!void {
        for (self.authors.items) |a| try out.append(self.allocator, a.id());
    }

    pub fn authorExport(self: *const DocsApi, id: AuthorId) ?Author {
        const idx = self.findAuthor(id) orelse return null;
        return self.authors.items[idx];
    }

    pub fn authorImport(self: *DocsApi, author: Author) Error!void {
        if (self.findAuthor(author.id()) != null) return;
        try self.authors.append(self.allocator, author);
    }

    pub fn authorDelete(self: *DocsApi, id: AuthorId) Error!void {
        if (id.eql(self.default_author)) return error.IsDefaultAuthor;
        const idx = self.findAuthor(id) orelse return error.UnknownAuthor;
        var doomed = self.authors.orderedRemove(idx);
        doomed.deinit();
    }

    pub fn create(self: *DocsApi) Error!Doc {
        const secret = NamespaceSecret.generate(self.io);
        try self.replicas.append(self.allocator, .{ .id = secret.id(), .secret = secret });
        return .{ .api = self, .id = secret.id(), .closed = false };
    }

    pub fn open(self: *DocsApi, id: NamespaceId) ?Doc {
        _ = self.findReplica(id) orelse return null;
        return .{ .api = self, .id = id, .closed = false };
    }

    pub fn importTicket(self: *DocsApi, t: DocTicket) Error!Doc {
        if (t.nodes.len == 0) return error.NotFound;
        return self.importNamespace(t.capability);
    }

    pub fn importNamespace(self: *DocsApi, cap: Capability) Error!Doc {
        const nid = cap.id();
        if (self.findReplica(nid)) |idx| {
            if (cap == .write and self.replicas.items[idx].secret == null) {
                self.replicas.items[idx].secret = cap.write;
            }
            return .{ .api = self, .id = nid, .closed = false };
        }
        try self.replicas.append(self.allocator, switch (cap) {
            .write => |s| .{ .id = s.id(), .secret = s },
            .read => |id| .{ .id = id, .secret = null },
        });
        return .{ .api = self, .id = nid, .closed = false };
    }

    pub fn dropDoc(self: *DocsApi, id: NamespaceId) Error!void {
        const idx = self.findReplica(id) orelse return error.NotFound;
        _ = self.replicas.orderedRemove(idx);
        _ = self.store.removeNamespace(id);
    }

    pub fn list(self: *const DocsApi, out: *std.ArrayList(struct { id: NamespaceId, kind: CapabilityKind })) Error!void {
        for (self.replicas.items) |r| {
            try out.append(self.allocator, .{
                .id = r.id,
                .kind = if (r.secret != null) .write else .read,
            });
        }
    }

    pub fn contentHashes(self: *const DocsApi, out: *std.ArrayList(Hash)) Error!void {
        try self.store.contentHashes(out);
    }

    fn findAuthor(self: *const DocsApi, id: AuthorId) ?usize {
        for (self.authors.items, 0..) |a, i| {
            if (a.id().eql(id)) return i;
        }
        return null;
    }

    fn findReplica(self: *const DocsApi, id: NamespaceId) ?usize {
        for (self.replicas.items, 0..) |r, i| {
            if (r.id.eql(id)) return i;
        }
        return null;
    }

    fn replicaSecret(self: *const DocsApi, id: NamespaceId) Error!NamespaceSecret {
        const idx = self.findReplica(id) orelse return error.NotFound;
        return self.replicas.items[idx].secret orelse error.ReadOnly;
    }

    fn authorSecret(self: *const DocsApi, id: AuthorId) Error!Author {
        const idx = self.findAuthor(id) orelse return error.UnknownAuthor;
        return self.authors.items[idx];
    }
};

pub const Doc = struct {
    api: *DocsApi,
    id: NamespaceId,
    closed: bool,

    pub fn namespace(self: Doc) NamespaceId {
        return self.id;
    }

    pub fn close(self: *Doc) void {
        self.closed = true;
    }

    pub fn setBytes(
        self: *Doc,
        author_id: AuthorId,
        key: []const u8,
        value: []const u8,
        timestamp: u64,
    ) Error!Hash {
        try self.ensureOpen();
        const ns = try self.api.replicaSecret(self.id);
        const author = try self.api.authorSecret(author_id);
        const record = Record.fromContent(value, timestamp);
        var buf: [1024]u8 = undefined;
        const need = 32 + 32 + key.len + Record.encoded_len;
        const scratch: []u8 = if (need <= buf.len) buf[0..need] else try self.api.allocator.alloc(u8, need);
        defer if (need > buf.len) self.api.allocator.free(scratch);
        const signed = try SignedEntry.fromParts(ns, author, key, record, scratch);
        // Blob first: never publish a docs hash whose blob store add failed.
        if (self.api.blobs) |blobs| {
            _ = blobs.addBytes(value) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Closed => return error.Closed,
                else => return error.BlobStore,
            };
        }
        _ = try self.api.store.insert(signed);
        return record.content_hash;
    }

    /// Owned result (T2-17): the entry's key bytes are duplicated at this
    /// public boundary under the store lock, so a retained result stays valid
    /// across pruning inserts and namespace removal. The caller releases it
    /// with `got.deinit(self.api.allocator)`.
    pub fn getExact(
        self: *const Doc,
        author_id: AuthorId,
        key: []const u8,
        include_empty: bool,
    ) Error!?OwnedSignedEntry {
        try self.ensureOpen();
        return self.api.store.getOwned(self.api.allocator, self.id, author_id, key, include_empty);
    }

    pub fn del(self: *Doc, author_id: AuthorId, prefix: []const u8, timestamp: u64) Error!usize {
        try self.ensureOpen();
        const ns = try self.api.replicaSecret(self.id);
        const author = try self.api.authorSecret(author_id);
        const record = Record.empty(timestamp);
        var buf: [1024]u8 = undefined;
        const need = 32 + 32 + prefix.len + Record.encoded_len;
        const scratch: []u8 = if (need <= buf.len) buf[0..need] else try self.api.allocator.alloc(u8, need);
        defer if (need > buf.len) self.api.allocator.free(scratch);
        const signed = try SignedEntry.fromParts(ns, author, prefix, record, scratch);
        const before = self.api.store.count();
        _ = try self.api.store.insert(signed);
        return before -| self.api.store.count();
    }

    /// Owned results (T2-17): every returned entry owns its key; release each
    /// with `entry.deinit(self.api.allocator)`.
    pub fn getMany(self: *const Doc, q: StoreQuery, out: *std.ArrayList(OwnedSignedEntry)) Error!void {
        try self.ensureOpen();
        var filtered = q;
        filtered.namespace = self.id;
        try self.api.store.queryOwned(self.api.allocator, filtered, out);
    }

    pub fn capability(self: *const Doc) Error!Capability {
        try self.ensureOpen();
        const idx = self.api.findReplica(self.id) orelse return error.NotFound;
        const r = self.api.replicas.items[idx];
        if (r.secret) |s| return .{ .write = s };
        return .{ .read = r.id };
    }

    pub fn syncOn(self: *Doc, conn: tr.Connection) Error!SyncStats {
        try self.ensureOpen();
        var h = self.api.handler();
        return h.connectAndSync(conn, self.id);
    }

    fn ensureOpen(self: *const Doc) Error!void {
        if (self.closed) return error.Closed;
    }
};

pub fn nowMicros(io: std.Io) u64 {
    const ns = std.Io.Clock.now(.real, io).nanoseconds;
    return @intCast(@divTrunc(ns, 1000));
}

const testing = std.testing;
const factory = tr.factory;
const key_mod = @import("../key.zig");

/// Author create/list/export/import/delete/default — rust client.rs test_authors.
pub fn proveDocsAuthors(allocator: std.mem.Allocator, io: std.Io) !void {
    var api = try DocsApi.init(allocator, io);
    defer api.deinit();

    var listed: std.ArrayList(AuthorId) = .empty;
    defer listed.deinit(allocator);
    try api.authorList(&listed);
    if (listed.items.len != 1) return error.DefaultAuthorMissing;
    if (!listed.items[0].eql(api.authorDefault())) return error.DefaultMismatch;

    const created = try api.authorCreate();
    listed.clearRetainingCapacity();
    try api.authorList(&listed);
    if (listed.items.len != 2) return error.CreateDidNotAdd;

    const exported = api.authorExport(created) orelse return error.MissingExport;
    try api.authorDelete(created);
    listed.clearRetainingCapacity();
    try api.authorList(&listed);
    if (listed.items.len != 1) return error.DeleteDidNotRemove;
    api.authorDelete(api.authorDefault()) catch |err| switch (err) {
        error.IsDefaultAuthor => {},
        else => return err,
    };

    try api.authorImport(exported);
    listed.clearRetainingCapacity();
    try api.authorList(&listed);
    if (listed.items.len != 2) return error.ImportDidNotAdd;
    if (api.authorDefault().eql(created)) return error.DefaultChanged;
    try api.authorSetDefault(created);
    if (!api.authorDefault().eql(created)) return error.SetDefaultFailed;
}

test "authors: default exists, create/export/delete/import/set-default" {
    try proveDocsAuthors(testing.allocator, testing.io);
}

test "closing one Doc handle does not close another" {
    const io = testing.io;
    var api = try DocsApi.init(testing.allocator, io);
    defer api.deinit();
    var doc1 = try api.create();
    var doc2 = api.open(doc1.id) orelse return error.MissingOpen;
    const author = api.authorDefault();
    doc1.close();
    try testing.expectError(error.Closed, doc1.setBytes(author, "foo", "bar", 1));
    const hash = try doc2.setBytes(author, "foo", "bar", 1);
    try testing.expect(hash.eql(Hash.of("bar")));
    var got = (try doc2.getExact(author, "foo", false)) orelse return error.MissingGet;
    defer got.deinit(testing.allocator);
    try testing.expect(got.signed.entry.record.content_hash.eql(hash));
}

test "DocsApi set + live sync + peer getExact" {
    const allocator = testing.allocator;
    const io = testing.io;

    var alice = try DocsApi.init(allocator, io);
    defer alice.deinit();
    var bob = try DocsApi.init(allocator, io);
    defer bob.deinit();

    var alice_doc = try alice.create();
    const cap = try alice_doc.capability();
    var bob_doc = try bob.importNamespace(cap);
    const author = try alice.authorCreate();
    const hash = try alice_doc.setBytes(author, "paper", "hello-docs", 42);

    const server_key = key_mod.SecretKey.fromBytes([_]u8{0xE0} ** 32);
    const client_key = key_mod.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const server_ep = try factory.createForProduct(allocator, io, server_key, ALPN, net.liveOpts(client_key.public()));
    defer server_ep.deinit();
    var bob_handler = bob.handler();
    var bob_waiter: net.SessionWaiter = .{};
    _ = try bob_handler.beginSession(&bob_waiter);
    var stop = std.atomic.Value(bool).init(false);
    var serve: net.ServeOne = .{
        .ep = server_ep,
        .handler = bob_handler.protocolHandler(),
        .io = io,
        .stop = &stop,
        .waiter = &bob_waiter,
    };
    const serve_thread = try std.Thread.spawn(.{}, net.ServeOne.run, .{&serve});
    defer {
        stop.store(true, .release);
        serve_thread.join();
    }

    const client_ep = try factory.createForProduct(allocator, io, client_key, ALPN, net.liveOpts(server_key.public()));
    defer client_ep.deinit();
    const conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer conn.close();
    _ = try alice_doc.syncOn(conn);
    switch (try bob_waiter.wait(io, 15_000)) {
        .completed => {},
        .failed => |err| return err,
    }
    serve.closeHeld();

    var got = (try bob_doc.getExact(author, "paper", false)) orelse return error.PeerMissing;
    defer got.deinit(allocator);
    try testing.expect(got.signed.entry.record.content_hash.eql(hash));
    try testing.expectEqual(@as(u64, 10), got.signed.entry.record.content_len);
}

/// Referenced doc blobs survive GC; unreferenced blobs are reclaimed.
/// Behavioral match for iroh-docs engine protect-callback + blobs GC
/// (`content_hashes` kept). Not a redb import-stress port.
pub fn proveDocsGc(allocator: std.mem.Allocator, io: std.Io) !void {
    var blobs = blob_store.MemStore.init(allocator);
    defer blobs.deinit();
    var api = try DocsApi.init(allocator, io);
    defer api.deinit();
    api.blobs = &blobs;

    var doc = try api.create();
    const author = api.authorDefault();
    const kept = try doc.setBytes(author, "keep", "docs-referenced", 9);
    const trash = try blobs.addBytes("unreferenced-garbage");

    var hashes: std.ArrayList(Hash) = .empty;
    defer hashes.deinit(allocator);
    try api.contentHashes(&hashes);
    const outcome = try blobs.gcProtecting(hashes.items);
    if (outcome.reclaimed < 1) return error.GarbageSurvived;
    switch (try blobs.status(kept)) {
        .complete => {},
        else => return error.ReferencedReclaimed,
    }
    switch (try blobs.status(trash)) {
        .not_found => {},
        else => return error.GarbageSurvived,
    }
}

test "Doc.setBytes propagates blob store failure and never publishes a hash without its blob" {
    const alloc = testing.allocator;
    const io = testing.io;
    var blobs = blob_store.MemStore.init(alloc);
    defer blobs.deinit();
    var api = try DocsApi.init(alloc, io);
    defer api.deinit();
    api.blobs = &blobs;
    var doc = try api.create();
    const author = api.authorDefault();

    // Closed blob store: non-OOM failure is surfaced (not swallowed) and no
    // docs entry is inserted.
    try blobs.shutdown();
    try testing.expectError(error.Closed, doc.setBytes(author, "k-closed", "v", 7));
    try testing.expect((try doc.getExact(author, "k-closed", false)) == null);

    // OOM from the blob store is also propagated without publishing.
    var fail = std.testing.FailingAllocator.init(alloc, .{ .fail_index = 0 });
    var blobs2 = blob_store.MemStore.init(fail.allocator());
    defer blobs2.deinit();
    api.blobs = &blobs2;
    try testing.expectError(error.OutOfMemory, doc.setBytes(author, "k-oom", "v2", 8));
    try testing.expect((try doc.getExact(author, "k-oom", false)) == null);
}

test "docs-referenced blob survives GC; unreferenced is reclaimed" {
    try proveDocsGc(testing.allocator, testing.io);
}

test "audit: docs stalled peer does not block another session or a local Doc operation" {
    const alloc = testing.allocator;
    const m6 = @import("../m6_delayed_fin_support.zig");
    const wire = @import("sync_wire.zig");
    const ranger = @import("ranger.zig");
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var docs = try DocsApi.init(alloc, io);
    defer docs.deinit();
    var doc = try docs.create();
    const author = docs.authorDefault();
    var handler: Handler = .{ .allocator = alloc, .store = &docs.store };
    const ns1 = doc.namespace();
    const ns2 = NamespaceSecret.fromBytes([_]u8{0xA7} ** 32).id();

    const pair1 = try m6.openPairForTest(alloc, io, 0x31, 0x32);
    defer pair1.close();
    const pair2 = try m6.openPairForTest(alloc, io, 0x33, 0x34);
    defer pair2.close();

    // Session 1 (server role on `handler`): peer sends a valid Init and HOLDS
    // its FIN, so the session blocks in drainRecvToEof.
    var waiter1: net.SessionWaiter = .{};
    _ = try handler.beginSession(&waiter1);
    const Stalled = struct {
        handler: *net.Handler,
        waiter: *net.SessionWaiter,
        conn: tr.Connection,
        err: ?anyerror = null,
        fn run(st: *@This()) void {
            st.handler.acceptFor(st.waiter, st.conn) catch |e| {
                st.err = e;
            };
        }
    };
    var stalled = Stalled{ .handler = &handler, .waiter = &waiter1, .conn = pair1.server_conn.inner };
    const t1 = try std.Thread.spawn(.{}, Stalled.run, .{&stalled});

    const bi1 = try pair1.client_conn.inner.openBi();
    defer bi1.recv.stop() catch {};
    var wbuf1: [512]u8 = undefined;
    var sw1 = bi1.send.writer(wbuf1[0..]);
    {
        var init_msg = try ranger.initialMessage(alloc, &docs.store, ns1);
        defer init_msg.deinit();
        const frame = try wire.encodeFrame(alloc, .{ .init = .{ .namespace = ns1, .message = &init_msg } });
        defer alloc.free(frame);
        try sw1.writer().writeAll(frame);
        try sw1.flush();
    }
    // Wait until the handler has read the Init and sent its FIN (it is now
    // blocked inside the session drain waiting for peer1's FIN).
    {
        var rbuf1: [64]u8 = undefined;
        var sr1 = bi1.recv.reader(rbuf1[0..]);
        var dbuf: [64]u8 = undefined;
        const n = try sr1.reader().readSliceShort(&dbuf);
        try testing.expectEqual(@as(usize, 0), n);
    }
    try testing.expect(!waiter1.done.load(.acquire));

    // Session 2 on the SAME Handler: client-role sync over pair2.
    var waiter2: net.SessionWaiter = .{};
    _ = try handler.beginSession(&waiter2);
    const SyncWorker = struct {
        handler: *net.Handler,
        waiter: *net.SessionWaiter,
        conn: tr.Connection,
        ns: NamespaceId,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(st: *@This()) void {
            _ = st.handler.connectAndSyncFor(st.waiter, st.conn, st.ns) catch |e| {
                st.err = e;
            };
            st.done.store(true, .release);
        }
    };
    var sync2 = SyncWorker{ .handler = &handler, .waiter = &waiter2, .conn = pair2.client_conn.inner, .ns = ns2 };
    const t2 = try std.Thread.spawn(.{}, SyncWorker.run, .{&sync2});

    // Peer 2 side: accept the bi stream, read Alice's Init frame, reply with
    // the matching empty-fingerprint message, finish send.
    var local_empty = MemoryStore.init(alloc);
    defer local_empty.deinit();
    {
        const bi2 = try pair2.server_conn.inner.acceptBi();
        defer bi2.recv.stop() catch {};
        var rbuf2: [4096]u8 = undefined;
        var sr2 = bi2.recv.reader(rbuf2[0..]);
        var len_buf: [4]u8 = undefined;
        try sr2.reader().readSliceAll(&len_buf);
        const len: usize = std.mem.readInt(u32, &len_buf, .big);
        const body = try alloc.alloc(u8, len);
        defer alloc.free(body);
        try sr2.reader().readSliceAll(body);
        var decoded = try wire.decodePostcard(alloc, body);
        defer decoded.deinit();
        var reply = try ranger.initialMessage(alloc, &local_empty, ns2);
        defer reply.deinit();
        const out_frame = try wire.encodeFrame(alloc, .{ .sync = &reply });
        defer alloc.free(out_frame);
        var wbuf2: [512]u8 = undefined;
        var sw2 = bi2.send.writer(wbuf2[0..]);
        try sw2.writer().writeAll(out_frame);
        try sw2.flush();
        try bi2.send.finish(&sw2);
    }

    // Local Doc operation on the shared store while session 1 is still open.
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    const hash = try doc.setBytes(author, "local-key", "local-value", 11);
    try testing.expect(hash.eql(Hash.of("local-value")));

    // Bounded wait (<= 2 s) for session 2 BEFORE releasing peer 1's FIN.
    var waited_ms: usize = 0;
    while (!sync2.done.load(.acquire) and waited_ms < 2_000) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    const elapsed_ms: i64 = @intCast(@divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms));
    const second_done = sync2.done.load(.acquire);
    const second_err = sync2.err;

    // Release FIN and join everything before asserting (a mutation that keeps
    // the Handler-wide lock blocks session 2 until this release, then fails
    // the bounded-wait assertions instead of hanging the suite).
    try bi1.send.finish(&sw1);
    t1.join();
    t2.join();
    try testing.expect(elapsed_ms <= 2_000);
    try testing.expect(second_done);
    try testing.expect(second_err == null);
    try testing.expect(stalled.err == null);
    try testing.expect(waiter1.done.load(.acquire));
    switch (waiter1.outcome) {
        .completed => {},
        .failed => |e| return e,
    }
}

test "audit: public Doc entries survive pruning insert and namespace removal" {
    const alloc = testing.allocator;
    const io = testing.io;
    var docs = try DocsApi.init(alloc, io);
    defer docs.deinit();
    var doc = try docs.create();
    const author = docs.authorDefault();
    const h1 = try doc.setBytes(author, "a/b", "first-value", 5);
    try testing.expect(h1.eql(Hash.of("first-value")));

    // Retain owned public results.
    var exact = (try doc.getExact(author, "a/b", false)) orelse return error.MissingExact;
    var many: std.ArrayList(OwnedSignedEntry) = .empty;
    defer {
        for (many.items) |*e| e.deinit(alloc);
        many.deinit(alloc);
    }
    try doc.getMany(.{ .namespace = doc.id, .prefix = "a" }, &many);
    try testing.expect(many.items.len >= 1);

    // A newer parent prunes the descendant row, then the namespace is removed.
    _ = try doc.setBytes(author, "a", "parent-newer", 9);
    try testing.expect((try doc.getExact(author, "a/b", false)) == null);
    try docs.dropDoc(doc.id);

    // Retained results still expose exact key/content bytes after both events.
    defer exact.deinit(alloc);
    try testing.expectEqualStrings("a/b", exact.signed.entry.key);
    try testing.expectEqual(@as(u64, 5), exact.signed.entry.record.timestamp);
    try testing.expect(exact.signed.entry.record.content_hash.eql(Hash.of("first-value")));
    var found = false;
    for (many.items) |e| {
        if (std.mem.eql(u8, e.signed.entry.key, "a/b")) {
            found = true;
            try testing.expect(e.signed.entry.record.content_hash.eql(Hash.of("first-value")));
        }
    }
    try testing.expect(found);
}

test "audit: Doc.getMany owned results survive concurrent prune and namespace removal" {
    const alloc = testing.allocator;
    const io = testing.io;
    var docs = try DocsApi.init(alloc, io);
    defer docs.deinit();
    var doc = try docs.create();
    const author = docs.authorDefault();

    // Seed a prefix family that a newer parent prunes.
    var kb: [24]u8 = undefined;
    var vb: [24]u8 = undefined;
    for (0..8) |i| {
        const key = try std.fmt.bufPrint(&kb, "a/{d:0>3}", .{i});
        const val = try std.fmt.bufPrint(&vb, "value-{d:0>3}", .{i});
        _ = try doc.setBytes(author, key, val, 5);
    }

    // Deterministic gate inside queryOwned's locked collect+dupe section (after
    // the borrowed queryLocked() result, before key duplication). While paused,
    // a prune of the descendants plus namespace drop must NOT complete: the
    // store lock covers the whole query-and-duplicate. Owned results carry the
    // exact key bytes collected under the lock.
    var gate: store_mod.PauseGate = .{};
    docs.store.test_query_owned_hook = &gate;

    const QueryWorker = struct {
        doc: *Doc,
        out: std.ArrayList(OwnedSignedEntry) = .empty,
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            w.doc.getMany(.{ .namespace = w.doc.id, .prefix = "a/" }, &w.out) catch |e| {
                w.err = e;
            };
        }
    };
    var worker = QueryWorker{ .doc = &doc };
    const thr = try std.Thread.spawn(.{}, QueryWorker.run, .{&worker});
    var worker_joined = false;
    defer {
        gate.release.store(true, .release);
        if (!worker_joined) thr.join();
        docs.store.test_query_owned_hook = null;
        for (worker.out.items) |*e| e.deinit(alloc);
        worker.out.deinit(alloc);
    }
    var waited: usize = 0;
    while (!gate.reached.load(.acquire) and waited < 5_000) : (waited += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try testing.expect(gate.reached.load(.acquire));

    // Prune every descendant row (newer parent) and then remove the namespace
    // from a second thread. It needs the store lock the worker holds across
    // collect+dupe, so it cannot finish while the worker is paused.
    const PruneWorker = struct {
        doc: *Doc,
        docs: *DocsApi,
        author: AuthorId,
        done: std.atomic.Value(bool) = .init(false),
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            _ = w.doc.setBytes(w.author, "a", "parent-newer", 9) catch |e| {
                w.err = e;
            };
            w.docs.dropDoc(w.doc.id) catch |e| {
                if (w.err == null) w.err = e;
            };
            w.done.store(true, .release);
        }
    };
    var prune = PruneWorker{ .doc = &doc, .docs = &docs, .author = author };
    const prune_thr = try std.Thread.spawn(.{}, PruneWorker.run, .{&prune});
    var prune_joined = false;
    defer if (!prune_joined) prune_thr.join();
    var prune_wait: usize = 0;
    while (!prune.done.load(.acquire) and prune_wait < 300) : (prune_wait += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try testing.expect(!prune.done.load(.acquire));

    gate.release.store(true, .release);
    thr.join();
    worker_joined = true;
    prune_thr.join();
    prune_joined = true;
    try testing.expect(worker.err == null);
    try testing.expect(prune.err == null);

    // Retained owned results carry the exact keys/content they were collected
    // with, even though the borrowed store rows were freed while paused.
    try testing.expectEqual(@as(usize, 8), worker.out.items.len);
    for (worker.out.items) |e| {
        try testing.expectEqual(@as(usize, 5), e.signed.entry.key.len);
        try testing.expect(std.mem.startsWith(u8, e.signed.entry.key, "a/"));
        var vb2: [24]u8 = undefined;
        const want = try std.fmt.bufPrint(&vb2, "value-{s}", .{e.signed.entry.key[2..]});
        try testing.expect(e.signed.entry.record.content_hash.eql(Hash.of(want)));
        try testing.expectEqual(@as(u64, 5), e.signed.entry.record.timestamp);
    }
}
