//! Observe and Push protocol handlers over the transport seam.

const std = @import("std");
const Hash = @import("../hash.zig").Hash;
const transport = @import("transport");
const bao = @import("bao.zig");
const fixtures = @import("fixtures.zig");
const get = @import("get.zig");
const protocol = @import("protocol.zig");
const provider_policy = @import("provider_policy.zig");
const mock = @import("../transport/mock.zig");

pub const Policy = provider_policy.Policy;

pub const Error = get.Error || provider_policy.PolicyError || error{UnsupportedRanges};

pub fn ObserveStreamT(comptime Recv: type) type {
    const Reader = @typeInfo(@TypeOf(Recv.reader)).@"fn".return_type.?;
    const stream_buffer_len = 4096;
    return struct {
        const Self = @This();
        /// A2 H5 / N6.6: the by-value ObserveStream cannot own a caller-owned
        /// adapter whose `interface.buffer` points into itself (moving the
        /// value would dangle the slice). The adapter + buffer live together in
        /// one heap-allocated state; moving `ObserveStream` moves only the
        /// pointer, so the buffer address never moves.
        const State = struct {
            recv: Recv,
            buffer: [stream_buffer_len]u8 = undefined,
            reader: Reader = undefined,
            allocator: std.mem.Allocator,
        };
        state: *State,

        pub fn init(allocator: std.mem.Allocator, recv: Recv) !Self {
            const state = try allocator.create(State);
            state.* = .{ .recv = recv, .allocator = allocator };
            state.reader = recv.reader(state.buffer[0..]);
            return .{ .state = state };
        }

        pub fn next(self: Self, allocator: std.mem.Allocator) Error!protocol.ObserveItem {
            return protocol.ObserveItem.decodeFrame(allocator, self.state.reader.reader());
        }

        pub fn close(self: *Self) void {
            self.state.recv.stop() catch {};
        }

        pub fn deinit(self: *Self) void {
            self.close();
            const allocator = self.state.allocator;
            allocator.destroy(self.state);
        }
    };
}
pub const ObserveStream = ObserveStreamT(transport.RecvStream);

pub const PushedBlob = struct {
    hash: Hash,
    data: []u8,

    pub fn deinit(self: PushedBlob, allocator: std.mem.Allocator) void {
        allocator.free(self.data);
    }
};

fn RecvStreamOf(comptime Conn: type) type {
    const BiType = @typeInfo(@typeInfo(@TypeOf(Conn.openBi)).@"fn".return_type.?).error_union.payload;
    return @typeInfo(BiType).@"struct".fields[1].type;
}

/// Start observing a blob. The returned stream yields the provider's initial
/// bitfield followed by incremental updates.
pub fn observe(
    allocator: std.mem.Allocator,
    conn: anytype,
    request: protocol.ObserveRequest,
) Error!ObserveStreamT(RecvStreamOf(@TypeOf(conn))) {
    const bi = try conn.openBi();
    get.boundServiceStreams(bi);
    errdefer bi.recv.stop() catch {};
    errdefer bi.send.reset();

    // Keep the encode-then-write path required by the noq adapter, but size it
    // from the actual postcard output instead of imposing an arbitrary 256 B
    // limit. The counting pass enforces the protocol's real 1 MiB bound before
    // allocation, so a caller cannot turn a large range list into unbounded
    // memory growth.
    var count_buffer: [256]u8 = undefined;
    var counter: std.Io.Writer.Discarding = .init(&count_buffer);
    try request.encode(&counter.writer);
    const encoded_len = counter.fullCount();
    if (encoded_len > protocol.MAX_MESSAGE_SIZE) return error.MessageTooLarge;
    var req_w = std.Io.Writer.Allocating.initCapacity(allocator, @intCast(encoded_len)) catch
        return error.WriteFailed;
    defer req_w.deinit();
    try request.encode(&req_w.writer);
    var wbuf: [4096]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try sw.writer().writeAll(req_w.writer.buffered());
    try bi.send.finish(&sw);
    return try ObserveStreamT(RecvStreamOf(@TypeOf(conn))).init(allocator, bi.recv);
}

/// Serve a bounded sequence of Observe updates. Storage-backed providers call
/// this with the initial bitfield and each subsequent diff they receive.
/// Compatibility wrapper (`Policy.allow_all`) — production hosts should use
/// `provider.Provider` (push-deny by default).
pub fn serveObserve(
    allocator: std.mem.Allocator,
    conn: anytype,
    expected_hash: Hash,
    updates: []const protocol.ObserveItem,
) Error!void {
    return serveObserveWithPolicy(allocator, conn, expected_hash, updates, Policy.allow_all);
}

pub fn serveObserveWithPolicy(
    allocator: std.mem.Allocator,
    conn: anytype,
    expected_hash: Hash,
    updates: []const protocol.ObserveItem,
    policy: Policy,
) Error!void {
    get.boundServiceAccept(conn);
    const bi = try conn.acceptBi();
    get.boundServiceStreams(bi);
    errdefer bi.recv.stop() catch {};
    errdefer bi.send.reset();
    try provider_policy.gateBi(policy, .observe, bi);

    var rbuf: [4096]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    const request_reader = sr.reader();
    const request = try protocol.ObserveRequest.decode(allocator, request_reader);
    defer request.deinit(allocator);
    // A2 M6: expectEnd already consumed EOF; no success-path stop.
    try expectEnd(request_reader);
    if (!request.hash.eql(expected_hash)) return error.HashMismatch;

    var wbuf: [4096]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    for (updates) |update| try update.encodeFrame(sw.writer());
    try bi.send.finish(&sw);
}

/// Push a complete raw blob using iroh's tag-8 length-prefixed request framing
/// followed by the same verified Bao stream used by Get responses.
pub fn pushBlob(
    allocator: std.mem.Allocator,
    conn: anytype,
    hash: Hash,
    data: []const u8,
) Error!void {
    if (!Hash.of(data).eql(hash)) return error.HashMismatch;
    const bi = try conn.openBi();
    get.boundServiceStreams(bi);
    errdefer bi.recv.stop() catch {};
    errdefer bi.send.reset();
    // A2 M6 decision (preserved abandonment): a Push has no response body, so
    // the sender abandons the unused receive direction immediately. The
    // receiver tolerates the resulting StreamReset on its (also unused) send
    // half below; asserted by `client_recv_stopped` in the push round-trip test.
    try bi.recv.stop();

    var wbuf: [4096]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try protocol.PushRequest.blob(hash).encode(sw.writer());
    try get.writeBlobResponse(allocator, sw.writer(), hash, data, bao.ChunkRanges.all());
    try bi.send.finish(&sw);
}

/// Stream one complete raw blob Push from a sequential reader + canonical
/// outboard (byte-identical tag-8 framing + BAO wire to `pushBlob`, but no
/// whole-blob materialization). Every emitted byte is verified against `hash`
/// before it is written; a corrupt source returns error.HashMismatch.
pub fn pushBlobFromReader(
    allocator: std.mem.Allocator,
    conn: anytype,
    hash: Hash,
    reader: *std.Io.Reader,
    size: u64,
    outboard: []const u8,
) Error!void {
    const bi = try conn.openBi();
    get.boundServiceStreams(bi);
    errdefer bi.recv.stop() catch {};
    errdefer bi.send.reset();
    try bi.recv.stop();

    var wbuf: [4096]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try protocol.PushRequest.blob(hash).encode(sw.writer());
    var size_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &size_buf, size, .little);
    try sw.writer().writeAll(&size_buf);
    bao.encodeAllFromReaderToWriter(allocator, sw.writer(), hash, size, reader, outboard) catch |err| switch (err) {
        error.ParentHashMismatch, error.LeafHashMismatch => return error.HashMismatch,
        else => return err,
    };
    try bi.send.finish(&sw);
}

/// Accept a Push directly into a caller destination without materializing the
/// whole blob. Content is published by `end` only after decode verification
/// AND the trailing-byte check both pass.
pub fn receivePushBlobToDest(
    allocator: std.mem.Allocator,
    conn: anytype,
    policy: Policy,
    dest: get.BlobDest,
    max_bytes: ?u64,
) Error!Hash {
    get.boundServiceAccept(conn);
    const bi = try conn.acceptBi();
    get.boundServiceStreams(bi);
    errdefer bi.recv.stop() catch {};
    errdefer bi.send.reset();
    try provider_policy.gateBi(policy, .push, bi);
    var rbuf: [4096]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    const request_reader = sr.reader();
    const request = try protocol.PushRequest.decode(allocator, request_reader);
    defer request.deinit(allocator);
    if (!isCompleteRootPush(request)) return error.UnsupportedRanges;

    var size_buf: [8]u8 = undefined;
    const size_len = request_reader.readSliceShort(&size_buf) catch return error.ReadFailed;
    if (size_len != size_buf.len) return error.EndOfStream;
    const size = std.mem.readInt(u64, &size_buf, .little);
    if (max_bytes) |limit| {
        if (size > limit) return error.BlobTooLarge;
    }
    try dest.begin(0, request.hash, size, bao.ChunkRanges.all());
    var active = true;
    errdefer if (active) dest.abort(0);
    try get.decodeBlobChunksToDest(allocator, request_reader, request.hash, size, bao.ChunkRanges.all(), dest, 0);
    try expectEnd(request_reader);
    try dest.end(0);
    active = false;

    var wbuf: [64]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    bi.send.finish(&sw) catch |err| switch (err) {
        // The Push sender stops this unused direction immediately.
        error.StreamReset => {},
        else => |other| return other,
    };
    // A2 M6: expectEnd already consumed EOF; no success-path stop.
    return request.hash;
}

/// Accept a Push directly into a store's streaming writer; publishes only the
/// verified complete blob (never a partial or corrupt entry).
pub fn receivePushBlobToStore(
    allocator: std.mem.Allocator,
    conn: anytype,
    policy: Policy,
    store: anytype,
    max_bytes: ?u64,
) Error!Hash {
    const Dest = get.StoreDest(@TypeOf(store.*));
    var sd = Dest.init(store);
    defer sd.deinit();
    return receivePushBlobToDest(allocator, conn, policy, sd.dest(), max_bytes);
}

/// Accept and verify one complete raw-blob Push. BL3 storage can consume the
/// returned bytes without changing this wire/transport boundary.
/// Uses `Policy.allow_all` so existing interop/tests keep accepting push.
/// Production hosts should use `provider.Provider` (push-deny by default).
pub fn receivePushBlob(allocator: std.mem.Allocator, conn: anytype) Error!PushedBlob {
    return receivePushBlobWithPolicy(allocator, conn, Policy.allow_all);
}

/// Accept a push under an explicit policy. `Policy.default` refuses push.
pub fn receivePushBlobWithPolicy(
    allocator: std.mem.Allocator,
    conn: anytype,
    policy: Policy,
) Error!PushedBlob {
    get.boundServiceAccept(conn);
    const bi = try conn.acceptBi();
    get.boundServiceStreams(bi);
    errdefer bi.recv.stop() catch {};
    errdefer bi.send.reset();
    try provider_policy.gateBi(policy, .push, bi);
    var rbuf: [4096]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    const request_reader = sr.reader();
    const request = try protocol.PushRequest.decode(allocator, request_reader);
    defer request.deinit(allocator);
    if (!isCompleteRootPush(request)) return error.UnsupportedRanges;

    var size_buf: [8]u8 = undefined;
    const size_len = try request_reader.readSliceShort(&size_buf);
    if (size_len != size_buf.len) return error.EndOfStream;
    const size = std.mem.readInt(u64, &size_buf, .little);
    const data = try bao.decodeVerified(allocator, request.hash, size, request_reader);
    errdefer allocator.free(data);
    try expectEnd(request_reader);
    var wbuf: [64]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    bi.send.finish(&sw) catch |err| switch (err) {
        // The Push sender stops this unused direction immediately.
        error.StreamReset => {},
        else => |other| return other,
    };
    // A2 M6: expectEnd already consumed EOF; no success-path stop.
    return .{ .hash = request.hash, .data = data };
}

fn isCompleteRootPush(request: protocol.PushRequest) bool {
    const entries = request.ranges.entries;
    return entries.len == 2 and
        entries[0].offset == 0 and
        std.mem.eql(u64, entries[0].spec.widths, &.{0}) and
        entries[1].offset == 1 and
        entries[1].spec.widths.len == 0;
}

fn expectEnd(reader: *std.Io.Reader) Error!void {
    _ = reader.takeByte() catch |err| switch (err) {
        error.EndOfStream => return,
        else => return err,
    };
    return error.UnexpectedData;
}

fn testId(seed: u8) @import("../key.zig").NodeId {
    return @import("../key.zig").SecretKey.fromBytes(.{seed} ** 32).public();
}

test "Observe request and multiple response items round-trip" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(1),
        testId(2),
    );
    defer pair.deinit(allocator);

    const data = try fixtures.makeTestData(allocator, 65_537);
    defer allocator.free(data);
    const hash = Hash.of(data);
    var stream = try observe(allocator, pair.client(), protocol.ObserveRequest.all(hash));
    defer stream.deinit();

    const updates = [_]protocol.ObserveItem{
        .{ .size = 0, .ranges = bao.ChunkRanges.empty() },
        .{ .size = @intCast(data.len), .ranges = bao.ChunkRanges.all() },
    };
    try serveObserve(allocator, pair.server(), hash, &updates);

    const initial = try stream.next(allocator);
    defer initial.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 0), initial.size);
    try std.testing.expect(initial.ranges.is_empty());

    const complete = try stream.next(allocator);
    defer complete.deinit(allocator);
    try std.testing.expectEqual(@as(u64, data.len), complete.size);
    try std.testing.expect(complete.ranges.is_all());
}

test "Observe streams valid custom ranges larger than the old 256-byte ceiling" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(7),
        testId(8),
    );
    defer pair.deinit(allocator);

    const widths = [_]u64{1} ** 4000;
    const hash = Hash.of("large-observe-range");
    const request: protocol.ObserveRequest = .{ .hash = hash, .ranges = .{ .widths = &widths } };
    var counter_buffer: [32]u8 = undefined;
    var counter: std.Io.Writer.Discarding = .init(&counter_buffer);
    try request.encode(&counter.writer);
    try std.testing.expect(counter.fullCount() > 256);
    try std.testing.expect(counter.fullCount() < protocol.MAX_MESSAGE_SIZE);

    var stream = try observe(allocator, pair.client(), request);
    defer stream.deinit();
    try serveObserve(allocator, pair.server(), hash, &.{});
}

test "Observe close stops only its receive direction" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(9),
        testId(10),
    );
    defer pair.deinit(allocator);

    var stream = try observe(allocator, pair.client(), protocol.ObserveRequest.all(Hash.of("close-observe")));
    defer stream.deinit();
    stream.close();
    stream.close();

    const lifecycle = pair.lifecycle();
    try std.testing.expect(lifecycle.client_send_finished);
    try std.testing.expect(lifecycle.client_recv_stopped);
    try std.testing.expect(pair.client().remoteNodeId().eql(testId(10)));
}

test "Observe preflight failure resets both stream directions" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(11),
        testId(12),
    );
    defer pair.deinit(allocator);

    const widths = try allocator.alloc(u64, protocol.MAX_MESSAGE_SIZE);
    defer allocator.free(widths);
    @memset(widths, 1);
    const request: protocol.ObserveRequest = .{
        .hash = Hash.of("oversized-observe"),
        .ranges = .{ .widths = widths },
    };
    try std.testing.expectError(error.MessageTooLarge, observe(allocator, pair.client(), request));

    const lifecycle = pair.lifecycle();
    try std.testing.expect(lifecycle.client_send_reset);
    try std.testing.expect(lifecycle.client_recv_stopped);
}

test "Push raw blob round-trip verifies Bao and content hash" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(3),
        testId(4),
    );
    defer pair.deinit(allocator);

    const data = try fixtures.makeTestData(allocator, 32_769);
    defer allocator.free(data);
    const hash = Hash.of(data);

    try pushBlob(allocator, pair.client(), hash, data);
    const after_send = pair.lifecycle();
    try std.testing.expect(after_send.client_send_finished);
    try std.testing.expect(after_send.client_recv_stopped);
    try std.testing.expect(!after_send.server_send_finished);

    const pushed = try receivePushBlob(allocator, pair.server());
    defer pushed.deinit(allocator);
    try std.testing.expect(pushed.hash.eql(hash));
    try std.testing.expectEqualSlices(u8, data, pushed.data);
    const after_receive = pair.lifecycle();
    try std.testing.expect(after_receive.server_send_finished);
    // A2 M6: the receiver drains the request to EOF; no success-path stop.
    try std.testing.expect(!after_receive.server_recv_stopped);
}

test "Push rejects partial root ranges and resets the unused response" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(13),
        testId(14),
    );
    defer pair.deinit(allocator);

    const partial_widths = &[_]u64{ 0, 1 };
    const entries = &[_]@import("range_spec.zig").ChunkRangesSeq.Entry{
        .{ .offset = 0, .spec = .{ .widths = partial_widths } },
        .{ .offset = 1, .spec = .empty },
    };
    const request = protocol.PushRequest.new(
        Hash.of("partial-root"),
        .{ .entries = entries },
    );
    const bi = try pair.client().openBi();
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try request.encode(sw.writer());
    try bi.send.finish(&sw);

    try std.testing.expectError(error.UnsupportedRanges, receivePushBlob(allocator, pair.server()));
    const lifecycle = pair.lifecycle();
    try std.testing.expect(lifecycle.server_send_reset);
    try std.testing.expect(lifecycle.server_recv_stopped);
}

test "Push rejects caller bytes that do not match the request hash" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(5),
        testId(6),
    );
    defer pair.deinit(allocator);

    const data = try fixtures.makeTestData(allocator, 1024);
    defer allocator.free(data);
    var wrong_hash_bytes = Hash.of(data).bytes;
    wrong_hash_bytes[0] ^= 1;
    try std.testing.expectError(
        error.HashMismatch,
        pushBlob(allocator, pair.client(), Hash.fromBytes(wrong_hash_bytes), data),
    );
}

test "default policy refuses push (peer-visible permission reset)" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(20),
        testId(21),
    );
    defer pair.deinit(allocator);

    const data = try fixtures.makeTestData(allocator, 2048);
    defer allocator.free(data);
    const hash = Hash.of(data);

    try pushBlob(allocator, pair.client(), hash, data);
    try std.testing.expectError(
        error.PermissionDenied,
        receivePushBlobWithPolicy(allocator, pair.server(), Policy.default),
    );
    const life = pair.lifecycle();
    try std.testing.expect(life.server_send_reset);
    try std.testing.expectEqual(@as(?u64, protocol.ERR_PERMISSION), life.server_send_reset_code);
    try std.testing.expect(life.server_recv_stopped);
}

test "allow_all policy accepts push unchanged" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(22),
        testId(23),
    );
    defer pair.deinit(allocator);

    const data = try fixtures.makeTestData(allocator, 1024);
    defer allocator.free(data);
    const hash = Hash.of(data);

    try pushBlob(allocator, pair.client(), hash, data);
    const pushed = try receivePushBlobWithPolicy(allocator, pair.server(), Policy.allow_all);
    defer pushed.deinit(allocator);
    try std.testing.expect(pushed.hash.eql(hash));
    try std.testing.expectEqualSlices(u8, data, pushed.data);
}

test "policy deny aborts observe without updates" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(24),
        testId(25),
    );
    defer pair.deinit(allocator);

    const hash = Hash.of("observe-deny");
    var stream = try observe(allocator, pair.client(), protocol.ObserveRequest.all(hash));
    defer stream.deinit();

    const deny = Policy{ .observe = .deny };
    try std.testing.expectError(
        error.PermissionDenied,
        serveObserveWithPolicy(allocator, pair.server(), hash, &.{}, deny),
    );
    const life = pair.lifecycle();
    try std.testing.expect(life.server_send_reset);
    try std.testing.expectEqual(@as(?u64, protocol.ERR_PERMISSION), life.server_send_reset_code);
}

// ── stream-r3 S3a: by-value ObserveStream move-and-use (N6.6) ───────────────

fn burnObserveStack(depth: usize) void {
    var clobber: [8192]u8 = undefined;
    @memset(&clobber, 0xA5);
    std.mem.doNotOptimizeAway(&clobber);
    if (depth < 8 and clobber[0] == 0xA5) burnObserveStack(depth + 1);
}

fn moveAndClobberObserve(comptime S: type, value: S) S {
    const moved = value;
    // Overwrite the stack frames that a moved self-referential inline buffer
    // would point into.
    burnObserveStack(0);
    return moved;
}

test "stream-r3: S3a ObserveStream move-and-use keeps reader staging valid" {
    const allocator = std.testing.allocator;
    const pair = @import("../transport/mock.zig").Pair.init(
        allocator,
        std.testing.io,
        testId(40),
        testId(41),
    );
    defer pair.deinit(allocator);

    const data = try fixtures.makeTestData(allocator, 4096);
    defer allocator.free(data);
    const hash = Hash.of(data);
    const stream = try observe(allocator, pair.client(), protocol.ObserveRequest.all(hash));
    const updates = [_]protocol.ObserveItem{
        .{ .size = 0, .ranges = bao.ChunkRanges.empty() },
        .{ .size = @intCast(data.len), .ranges = bao.ChunkRanges.all() },
    };
    try serveObserve(allocator, pair.server(), hash, &updates);

    // Move the by-value consumer after the adapter over its buffer exists; a
    // self-referential buffer slice would now dangle into clobbered stack.
    var moved = moveAndClobberObserve(@TypeOf(stream), stream);
    defer moved.deinit();

    const initial = try moved.next(allocator);
    defer initial.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 0), initial.size);
    const complete = try moved.next(allocator);
    defer complete.deinit(allocator);
    try std.testing.expectEqual(@as(u64, data.len), complete.size);
}

// ── stream-r3 S4 M6 coverage: observe/push consumers on MockTransport with
//    the opt-in FIN hold seam ───────────────────────────────────────────────

const ServeObserveMockCtxForTest = struct {
    alloc: std.mem.Allocator,
    conn: mock.Connection,
    hash: Hash,
    updates: []const protocol.ObserveItem,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *ServeObserveMockCtxForTest) void {
        serveObserveWithPolicy(self.alloc, self.conn, self.hash, self.updates, Policy.allow_all) catch |err| {
            self.err = err;
        };
        self.done.store(true, .release);
    }
};

test "stream-r3: M6 delayed FIN observe server drains request to EOF" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const pair = mock.Pair.init(alloc, io, testId(50), testId(51));
    defer pair.deinit(alloc);
    const data = "delayed-fin-observe-payload";
    const hash = Hash.of(data);
    const updates = [_]protocol.ObserveItem{
        .{ .size = 0, .ranges = bao.ChunkRanges.empty() },
        .{ .size = @intCast(data.len), .ranges = bao.ChunkRanges.all() },
    };

    var req_w_alloc = std.Io.Writer.Allocating.init(alloc);
    defer req_w_alloc.deinit();
    try protocol.ObserveRequest.all(hash).encode(&req_w_alloc.writer);
    pair.holdSendFin(true);
    const cbi = try pair.client().openBi();
    var cwbuf: [256]u8 = undefined;
    var cw = cbi.send.writer(cwbuf[0..]);
    try cw.writer().writeAll(req_w_alloc.written());
    try cbi.send.finish(&cw);

    var ctx = ServeObserveMockCtxForTest{
        .alloc = alloc,
        .conn = pair.server(),
        .hash = hash,
        .updates = &updates,
    };
    var fut = try io.concurrent(ServeObserveMockCtxForTest.run, .{&ctx});
    errdefer _ = fut.cancel(io);

    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        if (pair.sendFinWaitStarted(true) or ctx.done.load(.acquire)) break;
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(!ctx.done.load(.acquire));
    try std.testing.expect(pair.sendFinWaitStarted(true));
    try std.testing.expect(!pair.lifecycle().server_recv_stopped);

    pair.releaseSendFin(true);
    fut.await(io);
    try std.testing.expect(ctx.err == null);
    try std.testing.expect(!pair.lifecycle().server_recv_stopped);

    var rbuf: [256]u8 = undefined;
    var cr = cbi.recv.reader(rbuf[0..]);
    const first = try protocol.ObserveItem.decodeFrame(alloc, cr.reader());
    defer first.deinit(alloc);
    try std.testing.expectEqual(updates[0].size, first.size);
    try std.testing.expectEqualSlices(u64, updates[0].ranges.boundaries, first.ranges.boundaries);
    const second = try protocol.ObserveItem.decodeFrame(alloc, cr.reader());
    defer second.deinit(alloc);
    try std.testing.expectEqual(updates[1].size, second.size);
    try std.testing.expectEqualSlices(u64, updates[1].ranges.boundaries, second.ranges.boundaries);
}

const ReceivePushMockCtxForTest = struct {
    alloc: std.mem.Allocator,
    conn: mock.Connection,
    pushed: ?PushedBlob = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *ReceivePushMockCtxForTest) void {
        self.pushed = receivePushBlobWithPolicy(self.alloc, self.conn, Policy.allow_all) catch |err| blk: {
            self.err = err;
            break :blk null;
        };
        self.done.store(true, .release);
    }
};

test "stream-r3: M6 delayed FIN push receiver drains request to EOF" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const pair = mock.Pair.init(alloc, io, testId(52), testId(53));
    defer pair.deinit(alloc);
    const data = "delayed-fin-push-payload";
    const hash = Hash.of(data);

    pair.holdSendFin(true);
    const cbi = try pair.client().openBi();
    var cwbuf: [512]u8 = undefined;
    var cw = cbi.send.writer(cwbuf[0..]);
    try protocol.PushRequest.blob(hash).encode(cw.writer());
    try get.writeBlobResponse(alloc, cw.writer(), hash, data, bao.ChunkRanges.all());
    try cw.flush();

    var ctx = ReceivePushMockCtxForTest{ .alloc = alloc, .conn = pair.server() };
    defer if (ctx.pushed) |p| p.deinit(alloc);
    var fut = try io.concurrent(ReceivePushMockCtxForTest.run, .{&ctx});
    errdefer _ = fut.cancel(io);

    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        if (pair.sendFinWaitStarted(true) or ctx.done.load(.acquire)) break;
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(!ctx.done.load(.acquire));
    try std.testing.expect(pair.sendFinWaitStarted(true));
    try std.testing.expect(!pair.lifecycle().server_recv_stopped);

    try cbi.send.finish(&cw);
    pair.releaseSendFin(true);
    fut.await(io);
    try std.testing.expect(ctx.err == null);
    try std.testing.expect(ctx.pushed != null);
    try std.testing.expect(!pair.lifecycle().server_recv_stopped);
    try std.testing.expect(ctx.pushed.?.hash.eql(hash));
    try std.testing.expectEqualStrings(data, ctx.pushed.?.data);
}
