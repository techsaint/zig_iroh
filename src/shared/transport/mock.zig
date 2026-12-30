//! In-memory loopback test transport for leaf protocol logic.
//!
//! Scope: a single connected pair sharing one bidirectional stream, modelled as
//! two one-shot directional byte buffers (write fully, then read). That is
//! enough to exercise request/response leaf logic (e.g. the blobs get protocol)
//! against the `transport` contract. It is NOT concurrent and NOT a real
//! transport — that is the connection-core track's job.
//!
//! The types below are concrete, not type-erased: leaves take the connection
//! and stream handles as `anytype`, so the method surface (`openBi`,
//! `acceptBi`, `openUni`, `acceptUni`, `remoteNodeId`, `alpn`, `remoteAddress`,
//! `close`, `io`, plus `writer`/`reader`/`finish`/`reset`/`stop` on streams) is
//! the whole contract they see.
//!
//! N8 LIMITATION: the mock adapters do NOT model staleness. The per-open
//! `token` identity is checked only in `SendStream.finish`; `drain`, `flush`
//! and the reader hook never check it, and a stale mock adapter still writes
//! to / reads from the shared `Channel`. That is acceptable for this
//! single-channel, no-slot-reuse test double (no security surface), but it
//! means the all-products API tests that run on the mock prove API SHAPE, not
//! stale-adapter safety. Stale fail-closed behaviour is covered on the real
//! engines only (`engine-noq` generation checks and `engine-picoquic` token/
//! tombstone checks).
//!
//! S4 M6 seam: an OPT-IN FIN hold gate (`Pair.holdSendFin` /
//! `Pair.releaseSendFin`) with atomically published observation flags
//! (`send_finished`, `recv_stopped`, `fin_wait_started`). Off by default, so
//! normal mock behavior is unchanged; when enabled, the sender's `finish`
//! stays invisible (and the reader withholds EOF) until the test releases the
//! held FIN.

const std = @import("std");
const transport = @import("../transport_contract.zig");
const key = @import("../key.zig");
const AtomicU64 = @import("../atomic_u64.zig").AtomicU64;

/// Upper bound on an unreleased FIN hold (ms). Tests observe a 400 ms hold
/// window; this fires only when an assertion fails before `releaseSendFin`,
/// so the consumer unwinds instead of parking the runner forever on
/// `mockReaderStream`'s gate.
const fin_hold_max_wait_ms: u64 = 5_000;

/// One direction of bytes: an allocating sink plus a lazily-created reader
/// over what was written (one-shot: write completes before reading).
const Channel = struct {
    sink: std.Io.Writer.Allocating,
    reader_storage: std.Io.Reader = undefined,
    reader_ready: bool = false,
    send_finished: std.atomic.Value(bool) = .init(false),
    send_reset: std.atomic.Value(bool) = .init(false),
    send_reset_code: AtomicU64 = .init(0),
    has_send_reset_code: std.atomic.Value(bool) = .init(false),
    recv_stopped: std.atomic.Value(bool) = .init(false),
    /// S4 M6 opt-in FIN hold gate (default off: normal mock semantics unchanged).
    fin_hold_enabled: std.atomic.Value(bool) = .init(false),
    fin_pending: std.atomic.Value(bool) = .init(false),
    fin_released: std.atomic.Value(bool) = .init(false),
    fin_wait_started: std.atomic.Value(bool) = .init(false),
    io_inst: std.Io = undefined,
    /// Per-open handle token: the mock's by-value adapter identity (so a
    /// wrong-stream adapter passed to finish fails closed like the engines).
    next_token: u64 = 1,

    fn init(allocator: std.mem.Allocator, io_inst: std.Io) Channel {
        return .{ .sink = std.Io.Writer.Allocating.init(allocator), .io_inst = io_inst };
    }
    fn takeToken(self: *Channel) u64 {
        const t = self.next_token;
        self.next_token += 1;
        return t;
    }
    fn deinit(self: *Channel) void {
        self.sink.deinit();
    }
    fn reader(self: *Channel) *std.Io.Reader {
        if (!self.reader_ready) {
            self.reader_storage = std.Io.Reader.fixed(self.sink.written());
            self.reader_ready = true;
        }
        return &self.reader_storage;
    }
};

/// Caller-owned send adapter (A2 H5): the caller supplies the buffer; the
/// mock applies the same by-value contract as the real engines (no legacy
/// no-argument getter).
pub const SendWriter = struct {
    interface: std.Io.Writer,
    channel: *Channel,
    token: u64,

    pub fn writer(self: *SendWriter) *std.Io.Writer {
        return &self.interface;
    }
    pub fn flush(self: *SendWriter) transport.Error!void {
        self.interface.flush() catch return error.ConnectionLost;
    }
};

/// Caller-owned receive adapter (A2 H5); keep it and its buffer alive for the
/// whole read sequence.
pub const RecvReader = struct {
    interface: std.Io.Reader,
    channel: *Channel,
    token: u64,

    pub fn reader(self: *RecvReader) *std.Io.Reader {
        return &self.interface;
    }
};

fn mockWriterDrain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
    const adapter: *SendWriter = @alignCast(@fieldParentPtr("interface", w));
    if (w.end > 0) {
        adapter.channel.sink.writer.writeAll(w.buffer[0..w.end]) catch return error.WriteFailed;
        w.end = 0;
    }
    var consumed: usize = 0;
    for (data[0 .. data.len - 1]) |bytes| {
        adapter.channel.sink.writer.writeAll(bytes) catch return error.WriteFailed;
        consumed += bytes.len;
    }
    const pattern = data[data.len - 1];
    var repeat: usize = 0;
    while (repeat < splat) : (repeat += 1) {
        adapter.channel.sink.writer.writeAll(pattern) catch return error.WriteFailed;
        consumed += pattern.len;
    }
    return consumed;
}

fn mockWriterRebase(w: *std.Io.Writer, preserve: usize, minimum_len: usize) std.Io.Writer.Error!void {
    if (minimum_len > w.buffer.len -| preserve) return error.WriteFailed;
    return std.Io.Writer.defaultRebase(w, preserve, minimum_len);
}

fn mockWriterFailDrain(_: *std.Io.Writer, _: []const []const u8, _: usize) std.Io.Writer.Error!usize {
    return error.WriteFailed;
}
fn mockWriterFailRebase(_: *std.Io.Writer, _: usize, _: usize) std.Io.Writer.Error!void {
    return error.WriteFailed;
}
fn mockWriterFailFlush(_: *std.Io.Writer) std.Io.Writer.Error!void {
    return error.WriteFailed;
}
const mock_send_writer_vtable: std.Io.Writer.VTable = .{
    .drain = mockWriterDrain,
    .rebase = mockWriterRebase,
};
const mock_failing_writer_vtable: std.Io.Writer.VTable = .{
    .drain = mockWriterFailDrain,
    .rebase = mockWriterFailRebase,
    .flush = mockWriterFailFlush,
};

fn mockReaderStream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
    const adapter: *RecvReader = @alignCast(@fieldParentPtr("interface", r));
    const data = limit.slice(try w.writableSliceGreedy(1));
    const hold_start_ns = std.Io.Clock.now(.awake, adapter.channel.io_inst).nanoseconds;
    while (true) {
        const src = adapter.channel.reader();
        var bufs: [1][]u8 = .{data};
        const n = src.readVec(&bufs) catch |err| switch (err) {
            error.EndOfStream => {
                // S4 M6 FIN hold gate: with an explicit hold enabled, the peer
                // FIN (and therefore EOF) is invisible until released. The
                // wait is bounded: an unreleased hold (failed test assertion
                // before `releaseSendFin`) releases EOF at the deadline instead
                // of hanging the runner forever.
                if (adapter.channel.fin_hold_enabled.load(.acquire) and
                    !adapter.channel.send_finished.load(.acquire))
                {
                    adapter.channel.fin_wait_started.store(true, .release);
                    if (std.Io.Clock.now(.awake, adapter.channel.io_inst).nanoseconds - hold_start_ns >=
                        @as(i96, @intCast(fin_hold_max_wait_ms)) * std.time.ns_per_ms)
                    {
                        return error.EndOfStream;
                    }
                    std.Io.sleep(adapter.channel.io_inst, .fromMilliseconds(1), .awake) catch {};
                    continue;
                }
                return error.EndOfStream;
            },
            error.ReadFailed => return error.ReadFailed,
        };
        w.advance(n);
        return n;
    }
}

fn mockReaderFailStream(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
    return error.ReadFailed;
}
fn mockReaderFailDiscard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
    return error.ReadFailed;
}
const mock_recv_reader_vtable: std.Io.Reader.VTable = .{
    .stream = mockReaderStream,
};
const mock_failing_reader_vtable: std.Io.Reader.VTable = .{
    .stream = mockReaderFailStream,
    .discard = mockReaderFailDiscard,
};

pub const SendStream = struct {
    channel: *Channel,
    token: u64 = 0,

    pub fn writer(self: SendStream, buffer: []u8) SendWriter {
        if (buffer.len == 0) {
            return .{
                .interface = .{ .vtable = &mock_failing_writer_vtable, .buffer = buffer[0..0], .end = 0 },
                .channel = self.channel,
                .token = self.token,
            };
        }
        return .{
            .interface = .{ .vtable = &mock_send_writer_vtable, .buffer = buffer, .end = 0 },
            .channel = self.channel,
            .token = self.token,
        };
    }
    pub fn pendingFailure(_: SendStream) ?transport.Error {
        return null;
    }
    /// The mock never waits, so a wait limit is a no-op (the shared callers
    /// set `limits.service_stream_wait_ns` on every stream they use).
    pub fn setTimeout(_: SendStream, _: ?i64) void {}
    pub fn resetCode(self: SendStream) ?u64 {
        const ch = self.channel;
        if (!ch.has_send_reset_code.load(.acquire)) return null;
        return ch.send_reset_code.load(.acquire);
    }
    pub fn finish(self: SendStream, out: *SendWriter) transport.Error!void {
        if (out.channel != self.channel or out.token != self.token) return error.NotConnected;
        out.interface.flush() catch return error.ConnectionLost;
        const ch = self.channel;
        // Close the finish/releaseSendFin interleaving: publish pending
        // BEFORE observing released (both .seq_cst), paired with
        // releaseSendFin's released-then-pending store/load. In any total
        // order at least one side observes the other's store, so a held FIN
        // can never be stranded invisible.
        ch.fin_pending.store(true, .seq_cst);
        if (!ch.fin_hold_enabled.load(.acquire) or
            ch.fin_released.load(.seq_cst))
        {
            ch.send_finished.store(true, .release);
        }
    }
    pub fn reset(self: SendStream) void {
        self.channel.send_reset.store(true, .release);
    }
    /// Policy/abort path: RESET with an application error code (peer-visible).
    pub fn resetWithCode(self: SendStream, code: u64) void {
        self.channel.send_reset_code.store(code, .release);
        self.channel.has_send_reset_code.store(true, .release);
        self.channel.send_reset.store(true, .release);
    }
};

pub const RecvStream = struct {
    channel: *Channel,
    token: u64 = 0,

    pub fn reader(self: RecvStream, buffer: []u8) RecvReader {
        if (buffer.len == 0) {
            return .{
                .interface = .{ .vtable = &mock_failing_reader_vtable, .buffer = buffer[0..0], .seek = 0, .end = 0 },
                .channel = self.channel,
                .token = self.token,
            };
        }
        return .{
            .interface = .{ .vtable = &mock_recv_reader_vtable, .buffer = buffer, .seek = 0, .end = 0 },
            .channel = self.channel,
            .token = self.token,
        };
    }
    pub fn stop(self: RecvStream) transport.Error!void {
        self.channel.recv_stopped.store(true, .release);
    }
    pub fn resetCode(_: RecvStream) ?u64 {
        return null;
    }
    /// The mock never waits, so a wait limit is a no-op (the shared callers
    /// set `limits.service_stream_wait_ns` on every stream they use).
    pub fn setTimeout(_: RecvStream, _: ?i64) void {}
    /// No read ever fails in the mock.
    pub fn pendingFailure(_: RecvStream) ?transport.Error {
        return null;
    }
};

pub const BiStream = struct {
    send: SendStream,
    recv: RecvStream,
};

const ConnState = struct {
    send_ch: *Channel,
    recv_ch: *Channel,
    remote: key.NodeId,
    io_inst: std.Io,
};

pub const Connection = struct {
    state: *ConnState,

    pub fn openBi(self: Connection) transport.Error!BiStream {
        return .{
            .send = .{ .channel = self.state.send_ch, .token = self.state.send_ch.takeToken() },
            .recv = .{ .channel = self.state.recv_ch, .token = self.state.recv_ch.takeToken() },
        };
    }
    /// The mock has exactly one bidirectional stream, so accept returns the
    /// same pair of channels open would.
    pub fn acceptBi(self: Connection) transport.Error!BiStream {
        return self.openBi();
    }
    pub fn openUni(self: Connection) transport.Error!SendStream {
        return .{ .channel = self.state.send_ch, .token = self.state.send_ch.takeToken() };
    }
    pub fn acceptUni(self: Connection) transport.Error!RecvStream {
        return .{ .channel = self.state.recv_ch, .token = self.state.recv_ch.takeToken() };
    }
    /// The mock never waits, so a stream-accept wait limit is a no-op (the
    /// shared callers set `limits.service_stream_wait_ns` before accepting).
    pub fn setAcceptTimeout(_: Connection, _: ?i64) void {}
    pub fn remoteNodeId(self: Connection) key.NodeId {
        return self.state.remote;
    }
    pub fn alpn(_: Connection) ?[]const u8 {
        return null;
    }
    pub fn remoteAddress(_: Connection) ?std.Io.net.IpAddress {
        return null; // mock loopback has no socket address
    }
    pub fn close(_: Connection) void {}
    pub fn io(self: Connection) std.Io {
        return self.state.io_inst;
    }
    pub fn stats(_: Connection) transport.ConnectionStats {
        return .{};
    }
};

/// A connected pair of endpoints sharing one bidirectional stream.
/// `client` writes on `a2b` and reads on `b2a`; `server` is mirrored.
pub const Pair = struct {
    a2b: Channel,
    b2a: Channel,
    client_conn: ConnState,
    server_conn: ConnState,
    client_id: key.NodeId,
    server_id: key.NodeId,

    pub const Lifecycle = struct {
        client_send_finished: bool,
        client_send_reset: bool,
        client_send_reset_code: ?u64,
        client_recv_stopped: bool,
        server_send_finished: bool,
        server_send_reset: bool,
        server_send_reset_code: ?u64,
        server_recv_stopped: bool,
    };

    pub fn init(allocator: std.mem.Allocator, io_inst: std.Io, client_id: key.NodeId, server_id: key.NodeId) *Pair {
        const self = allocator.create(Pair) catch @panic("OOM");
        self.* = .{
            .a2b = Channel.init(allocator, io_inst),
            .b2a = Channel.init(allocator, io_inst),
            .client_conn = undefined,
            .server_conn = undefined,
            .client_id = client_id,
            .server_id = server_id,
        };
        self.client_conn = .{ .send_ch = &self.a2b, .recv_ch = &self.b2a, .remote = server_id, .io_inst = io_inst };
        self.server_conn = .{ .send_ch = &self.b2a, .recv_ch = &self.a2b, .remote = client_id, .io_inst = io_inst };
        return self;
    }

    pub fn deinit(self: *Pair, allocator: std.mem.Allocator) void {
        self.a2b.deinit();
        self.b2a.deinit();
        allocator.destroy(self);
    }

    /// S4 M6 opt-in seam: hold the FIN emitted by `from_client`'s send
    /// direction. While held, `finish` is not visible to the peer and the
    /// mock reader withholds EOF; `releaseSendFin` publishes the FIN and EOF.
    pub fn holdSendFin(self: *Pair, from_client: bool) void {
        const ch = if (from_client) &self.a2b else &self.b2a;
        ch.fin_hold_enabled.store(true, .release);
    }

    pub fn releaseSendFin(self: *Pair, from_client: bool) void {
        const ch = if (from_client) &self.a2b else &self.b2a;
        ch.fin_released.store(true, .seq_cst);
        if (ch.fin_pending.load(.seq_cst)) ch.send_finished.store(true, .release);
    }

    /// True once a consumer read pended at the held FIN gate (EOF awaited).
    pub fn sendFinWaitStarted(self: *Pair, from_client: bool) bool {
        const ch = if (from_client) &self.a2b else &self.b2a;
        return ch.fin_wait_started.load(.acquire);
    }

    pub fn client(self: *Pair) Connection {
        return .{ .state = &self.client_conn };
    }
    pub fn server(self: *Pair) Connection {
        return .{ .state = &self.server_conn };
    }

    pub fn lifecycle(self: *const Pair) Lifecycle {
        return .{
            .client_send_finished = self.a2b.send_finished.load(.acquire),
            .client_send_reset = self.a2b.send_reset.load(.acquire),
            .client_send_reset_code = if (self.a2b.has_send_reset_code.load(.acquire))
                self.a2b.send_reset_code.load(.acquire)
            else
                null,
            .client_recv_stopped = self.b2a.recv_stopped.load(.acquire),
            .server_send_finished = self.b2a.send_finished.load(.acquire),
            .server_send_reset = self.b2a.send_reset.load(.acquire),
            .server_send_reset_code = if (self.b2a.has_send_reset_code.load(.acquire))
                self.b2a.send_reset_code.load(.acquire)
            else
                null,
            .server_recv_stopped = self.a2b.recv_stopped.load(.acquire),
        };
    }
};

// --- tests (C-3 invariants) ---

const testing = std.testing;

fn testId(seed_byte: u8) key.NodeId {
    return key.SecretKey.fromBytes(.{seed_byte} ** 32).public();
}

test "C3-i1/i2: bytes written on a SendStream read back on the paired RecvStream" {
    const alloc = testing.allocator;
    const client_id = testId(1);
    const server_id = testId(2);

    const pair = Pair.init(alloc, testing.io, client_id, server_id);
    defer pair.deinit(alloc);

    const client = pair.client();
    const server = pair.server();

    // remote ids are wired correctly (C3-i2: the two endpoints know each other)
    try testing.expect(client.remoteNodeId().eql(server_id));
    try testing.expect(server.remoteNodeId().eql(client_id));

    // client opens a stream and writes a request
    const c = try client.openBi();
    var cwbuf: [64]u8 = undefined;
    var cw = c.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("ping");
    try c.send.finish(&cw);

    // server accepts the stream and reads the request verbatim (C3-i1)
    const s = try server.acceptBi();
    var srbuf: [64]u8 = undefined;
    var sr = s.recv.reader(srbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(&buf);
    try testing.expectEqualStrings("ping", buf[0..n]);

    // server replies; client reads it back
    var swbuf: [64]u8 = undefined;
    var sw = s.send.writer(swbuf[0..]);
    try sw.writer().writeAll("pong");
    try s.send.finish(&sw);
    var crbuf: [64]u8 = undefined;
    var cr = c.recv.reader(crbuf[0..]);
    var buf2: [16]u8 = undefined;
    const m = try cr.reader().readSliceShort(&buf2);
    try testing.expectEqualStrings("pong", buf2[0..m]);
}

fn addOne(x: usize) usize {
    return x + 1;
}

test "Connection.io() exposes a usable std.Io (the tokio-runtime replacement)" {
    const alloc = testing.allocator;
    const pair = Pair.init(alloc, testing.io, testId(1), testId(2));
    defer pair.deinit(alloc);

    // A leaf can reach the runtime and launch concurrency through it.
    const io = pair.client().io();
    var fut = io.async(addOne, .{@as(usize, 41)});
    try testing.expectEqual(@as(usize, 42), fut.await(io));
}

test "unidirectional stream: client openUni -> server acceptUni" {
    const alloc = testing.allocator;
    const pair = Pair.init(alloc, testing.io, testId(3), testId(4));
    defer pair.deinit(alloc);

    const send = try pair.client().openUni();
    var wbuf: [64]u8 = undefined;
    var w = send.writer(wbuf[0..]);
    try w.writer().writeAll("uni!");
    try send.finish(&w);

    const recv = try pair.server().acceptUni();
    var rbuf: [64]u8 = undefined;
    var r = recv.reader(rbuf[0..]);
    var buf: [8]u8 = undefined;
    const n = try r.reader().readSliceShort(&buf);
    try testing.expectEqualStrings("uni!", buf[0..n]);
}

// ── stream-r3 S3a API-detail tests (all three products via mock) ────────────

test "stream-r3: S3a zero-length adapter fail-closed and copy-before-first-use" {
    const alloc = testing.allocator;
    const pair = Pair.init(alloc, testing.io, testId(11), testId(12));
    defer pair.deinit(alloc);

    const c = try pair.client().openBi();
    const s = try pair.server().acceptBi();

    // Zero-length caller buffer installs an explicit failing vtable (std would
    // otherwise treat a zero-length writer buffer as unbuffered).
    var empty: [0]u8 = .{};
    var zw = c.send.writer(empty[0..]);
    try testing.expectError(error.WriteFailed, zw.writer().writeAll("x"));
    try testing.expectError(error.ConnectionLost, zw.flush());
    try testing.expectError(error.ConnectionLost, c.send.finish(&zw));
    var zr = s.recv.reader(empty[0..]);
    var zbuf: [4]u8 = undefined;
    try testing.expectError(error.ReadFailed, zr.reader().readSliceShort(&zbuf));

    // Copying/returning the adapter BEFORE first use is safe: it stores no
    // pointer into itself and the buffer stays alive until finish.
    var wbuf: [64]u8 = undefined;
    const w = c.send.writer(wbuf[0..]);
    var wcopy = w;
    try wcopy.writer().writeAll("copy-safe");
    try c.send.finish(&wcopy);

    var rbuf: [64]u8 = undefined;
    const r = s.recv.reader(rbuf[0..]);
    var rcopy = r;
    var buf: [32]u8 = undefined;
    const n = try rcopy.reader().readSliceShort(&buf);
    try testing.expectEqualStrings("copy-safe", buf[0..n]);
}

test "stream-r3: S3a finish wrong-adapter and finish flushes only passed adapter" {
    const alloc = testing.allocator;
    const pair = Pair.init(alloc, testing.io, testId(13), testId(14));
    defer pair.deinit(alloc);

    // Wrong-adapter: stream A's finish rejects an adapter minted for stream B.
    const a = try pair.client().openBi();
    const b = try pair.client().openBi();
    var abuf: [64]u8 = undefined;
    var a_w = a.send.writer(abuf[0..]);
    var bbuf: [64]u8 = undefined;
    var b_w = b.send.writer(bbuf[0..]);
    try testing.expectError(error.NotConnected, a.send.finish(&b_w));
    try a_w.writer().writeAll("a-ok");
    try a.send.finish(&a_w);
    try b_w.writer().writeAll("b-ok");
    try b.send.finish(&b_w);

    // Flushes only the exact adapter passed to finish: bytes buffered in a
    // different caller-owned adapter of the SAME stream are stranded.
    const pair2 = Pair.init(alloc, testing.io, testId(15), testId(16));
    defer pair2.deinit(alloc);
    const c = try pair2.client().openBi();
    var w1buf: [64]u8 = undefined;
    var w1 = c.send.writer(w1buf[0..]);
    var w2buf: [64]u8 = undefined;
    var w2 = c.send.writer(w2buf[0..]);
    try w1.writer().writeAll("stranded");
    try c.send.finish(&w2);

    const s = try pair2.server().acceptBi();
    var rbuf: [64]u8 = undefined;
    var r = s.recv.reader(rbuf[0..]);
    var buf: [64]u8 = undefined;
    const n = try r.reader().readSliceShort(&buf);
    try testing.expectEqual(@as(usize, 0), n);
}
