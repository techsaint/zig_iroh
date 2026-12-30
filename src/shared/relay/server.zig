//! DERP relay server — accept connections, authenticate, route packets.
//!
//! Reference: `iroh/iroh-relay/src/server/`

const std = @import("std");
const atomic_u64 = @import("../atomic_u64.zig");
const ip_text = @import("x509_validation").ip_text;
const builtin = @import("builtin");
const key = @import("../key.zig");
const proto = @import("proto.zig");
const handshake = @import("handshake.zig");
const access = @import("access.zig");
const ws = @import("ws.zig");
const tls_wrapper = @import("tls_wrapper.zig");
const relay_client = @import("client.zig");
const metrics_mod = @import("metrics.zig");

pub const AccessDecision = access.AccessDecision;
pub const AccessControl = access.AccessControl;
pub const ClientRequest = access.ClientRequest;
pub const ConnKey = access.ConnKey;
pub const TokenAccessControl = access.TokenAccessControl;
pub const Metrics = metrics_mod.Metrics;

/// Global physical-handler invariant. Each accepted stream occupies one
/// handler slot from before the blocking accept until `handleClient` returns,
/// covering: preauth handshakes, authenticated active connections, inactive
/// duplicate connections, and closed-but-not-yet-reaped handlers. Fair
/// admission tickets (`handlerTicketEligible`) cap outstanding slots at this
/// value, and `releaseHandlerSlot` runs only after the handler fully ends, so
/// the number of registered physical `ClientConn`s (active + inactive) can
/// never exceed `MAX_CLIENTS`. `MAX_CLIENTS` therefore also bounds total
/// connections across all endpoint ids without a separate snapshot bound.
pub const MAX_CLIENTS = 1024;
/// Per-endpoint bound on inactive duplicate connections retained in
/// `ClientState.inactive` (older physical connections for the same endpoint,
/// promoted LIFO on active loss). Registering a duplicate beyond this bound
/// evicts the oldest inactive connection first (FIFO), shutting it down under
/// the same retain-then-shutdown discipline as `Clients.disconnect`.
/// Evictions are counted in `Clients.inactiveEvictions()` and exposed as
/// `relayserver_inactive_evicted`.
pub const MAX_INACTIVE_PER_ENDPOINT: usize = 4;
/// Cap tracked destination peers per connection to bound memory growth.
pub const MAX_SENT_TO: usize = 256;
pub const DEFAULT_OUTBOUND_QUEUE_DEPTH: usize = 512;
/// Bound on a bearer token carried by the upgrade request (header line is
/// already capped at 2048 bytes; a longer token is a protocol error).
pub const MAX_AUTH_TOKEN_BYTES: usize = 1024;

/// Test-only gates, counters, and barriers. The whole namespace compiles out
/// of production builds (`builtin.is_test`): production code only calls the
/// `comptime`-skipped checkpoint helpers below, and the `*ForTest` helpers are
/// referenced exclusively from test blocks.
const TestHooks = if (builtin.is_test) struct {
    var fail_next_handler_spawn = std.atomic.Value(bool).init(false);
    /// Gate at the top of `OutboundQueue.enqueueOwned`: parks one forwarding
    /// enqueue so a test can prove the registry lock is not held across
    /// encoding/enqueue.
    var enqueue_gate_armed = std.atomic.Value(bool).init(false);
    var enqueue_gate_reached = std.atomic.Value(bool).init(false);
    var enqueue_gate_release = std.atomic.Value(bool).init(false);
    /// Incremented by the admission wait loop while it polls (never
    /// incremented once admission waits on a Condition). The no-poll test
    /// asserts zero increments over a bounded window, so it only detects a
    /// polling loop that increments THIS counter: a future admission poll
    /// loop must increment it too.
    var admission_poll_count = std.atomic.Value(usize).init(0);
    /// Barrier parked AFTER ACL onConnect (index insert) and BEFORE
    /// `Clients.register`. Forces a revoke into the under-close window
    /// deterministically (no timing races). `ServerConfirmsAuth` is flushed
    /// later — after `Clients.register`, past this barrier — so the client has
    /// received no confirm while parked.
    var mid_handshake_barrier_armed = std.atomic.Value(bool).init(false);
    var mid_handshake_barrier_reached = std.atomic.Value(bool).init(false);
    var mid_handshake_barrier_release = std.atomic.Value(bool).init(false);
    /// Barrier parked AFTER the `ServerConfirmsAuth` flush (which follows
    /// `Clients.register`) and BEFORE the post-register `stillTracked`
    /// re-check. Pins the confirm→re-check window the allocator cycle test can
    /// lose to preemption: a revoke while parked is observed by the re-check,
    /// which tears the connection down fail-closed.
    var post_confirm_barrier_armed = std.atomic.Value(bool).init(false);
    var post_confirm_barrier_reached = std.atomic.Value(bool).init(false);
    var post_confirm_barrier_release = std.atomic.Value(bool).init(false);
} else struct {};

fn failNextHandlerSpawnForTest() void {
    std.debug.assert(builtin.is_test);
    TestHooks.fail_next_handler_spawn.store(true, .release);
}

fn takeFailNextHandlerSpawnForTest() bool {
    if (comptime !builtin.is_test) return false;
    return TestHooks.fail_next_handler_spawn.swap(false, .acq_rel);
}

fn armEnqueueGateForTest() void {
    std.debug.assert(builtin.is_test);
    TestHooks.enqueue_gate_reached.store(false, .release);
    TestHooks.enqueue_gate_release.store(false, .release);
    TestHooks.enqueue_gate_armed.store(true, .release);
}

fn waitEnqueueGateReachedForTest(io: std.Io, timeout_ns: u64) bool {
    std.debug.assert(builtin.is_test);
    const poll_ns: u64 = 2 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (TestHooks.enqueue_gate_reached.load(.acquire)) return true;
        Server.sleepNs(io, poll_ns) catch return false;
        elapsed += poll_ns;
    }
    return TestHooks.enqueue_gate_reached.load(.acquire);
}

fn releaseEnqueueGateForTest() void {
    std.debug.assert(builtin.is_test);
    TestHooks.enqueue_gate_release.store(true, .release);
}

inline fn enqueueGateCheckpoint() void {
    if (comptime builtin.is_test) {
        if (TestHooks.enqueue_gate_armed.swap(false, .acq_rel)) {
            TestHooks.enqueue_gate_reached.store(true, .release);
            while (!TestHooks.enqueue_gate_release.load(.acquire)) {
                std.Thread.yield() catch {};
            }
        }
    }
}

fn armMidHandshakeRevokeBarrierForTest() void {
    std.debug.assert(builtin.is_test);
    TestHooks.mid_handshake_barrier_reached.store(false, .release);
    TestHooks.mid_handshake_barrier_release.store(false, .release);
    TestHooks.mid_handshake_barrier_armed.store(true, .release);
}

fn waitMidHandshakeBarrierReachedForTest(io: std.Io, timeout_ns: u64) bool {
    std.debug.assert(builtin.is_test);
    // Same poll pattern as waitForAtomicBool / waitForConnectionCount.
    const poll_ns: u64 = 5 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (TestHooks.mid_handshake_barrier_reached.load(.acquire)) return true;
        Server.sleepNs(io, poll_ns) catch return false;
        elapsed += poll_ns;
    }
    return TestHooks.mid_handshake_barrier_reached.load(.acquire);
}

fn releaseMidHandshakeBarrierForTest() void {
    std.debug.assert(builtin.is_test);
    TestHooks.mid_handshake_barrier_release.store(true, .release);
}

/// Parks the handler thread when the mid-handshake revoke barrier is armed.
/// One-shot: the arm bit is consumed so only the targeted connection parks.
fn parkMidHandshakeBarrierForTest() void {
    if (comptime !builtin.is_test) return;
    if (!TestHooks.mid_handshake_barrier_armed.swap(false, .acq_rel)) return;
    TestHooks.mid_handshake_barrier_reached.store(true, .release);
    while (!TestHooks.mid_handshake_barrier_release.load(.acquire)) {
        std.Thread.yield() catch {};
    }
}

fn armPostConfirmBarrierForTest() void {
    std.debug.assert(builtin.is_test);
    TestHooks.post_confirm_barrier_reached.store(false, .release);
    TestHooks.post_confirm_barrier_release.store(false, .release);
    TestHooks.post_confirm_barrier_armed.store(true, .release);
}

fn waitPostConfirmBarrierReachedForTest(io: std.Io, timeout_ns: u64) bool {
    std.debug.assert(builtin.is_test);
    // Same poll pattern as waitMidHandshakeBarrierReachedForTest.
    const poll_ns: u64 = 5 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (TestHooks.post_confirm_barrier_reached.load(.acquire)) return true;
        Server.sleepNs(io, poll_ns) catch return false;
        elapsed += poll_ns;
    }
    return TestHooks.post_confirm_barrier_reached.load(.acquire);
}

fn releasePostConfirmBarrierForTest() void {
    std.debug.assert(builtin.is_test);
    TestHooks.post_confirm_barrier_release.store(true, .release);
}

/// Parks the handler thread when the post-confirm barrier is armed (after the
/// `ServerConfirmsAuth` flush, before the post-register re-check). One-shot:
/// the arm bit is consumed so only the targeted connection parks. Compiled out
/// of production builds (`builtin.is_test`).
fn parkPostConfirmBarrierForTest() void {
    if (comptime !builtin.is_test) return;
    if (!TestHooks.post_confirm_barrier_armed.swap(false, .acq_rel)) return;
    TestHooks.post_confirm_barrier_reached.store(true, .release);
    while (!TestHooks.post_confirm_barrier_release.load(.acquire)) {
        std.Thread.yield() catch {};
    }
}

pub const ServerConfig = struct {
    bind_host: []const u8 = "127.0.0.1",
    bind_port: u16 = 8080,
    tls_cert_path: ?[]const u8 = null,
    tls_key_path: ?[]const u8 = null,
    /// SNI/ALPN-driven per-connection certificate selection (ACME mode). When
    /// set, the static PEM pair must be null — the selector decides what each
    /// handshake serves, including the TLS-ALPN-01 challenge certs, and a
    /// connection that negotiates `acme-tls/1` is closed right after the
    /// handshake (never enters the WebSocket/auth path).
    tls_cert_selector: ?tls_wrapper.CertSelector = null,
    preauth_timeout_ns: u64 = 5 * std.time.ns_per_s,
    keepalive_interval_ns: u64 = 15 * std.time.ns_per_s,
    keepalive_jitter_ns: u64 = 5 * std.time.ns_per_s,
    pong_timeout_ns: u64 = 5 * std.time.ns_per_s,
    outbound_queue_depth: usize = DEFAULT_OUTBOUND_QUEUE_DEPTH,
    write_timeout_ns: u64 = 2 * std.time.ns_per_s,
    /// Runtime authorization hook (reference: `RelayConfig::access`, defaulting
    /// to upstream `AllowAll`). Null admits every authenticated client; set it
    /// to enforce admit/deny at handshake + disconnect notification.
    access_control: ?*const AccessControl = null,
    /// Per-connection receive rate limit — a token bucket that THROTTLES reads
    /// (never drops/disconnects; reference: upstream `[limits.client.rx]`,
    /// `server/streams.rs` Bucket). Null = unlimited.
    rx_bytes_per_second: ?u32 = null,
    /// Burst capacity; defaults to rate/10 when unset (upstream default).
    rx_max_burst_bytes: ?u32 = null,
};

const QueueClass = enum {
    packet,
    control,
};

pub const EnqueueResult = enum {
    accepted,
    missing,
    full,
    closed,
    encode_failed,
    tracking_failed,
};

const OutboundFrame = struct {
    op: ws.OpCode,
    payload: []u8,
    close_after: bool = false,
};

const FrameRing = struct {
    items: []OutboundFrame,
    head: usize = 0,
    len: usize = 0,

    fn isFull(self: *const FrameRing) bool {
        return self.len == self.items.len;
    }

    fn push(self: *FrameRing, frame: OutboundFrame) void {
        std.debug.assert(!self.isFull());
        self.items[(self.head + self.len) % self.items.len] = frame;
        self.len += 1;
    }

    fn pop(self: *FrameRing) ?OutboundFrame {
        if (self.len == 0) return null;
        const frame = self.items[self.head];
        self.head = (self.head + 1) % self.items.len;
        self.len -= 1;
        return frame;
    }

    fn clear(self: *FrameRing, allocator: std.mem.Allocator) void {
        while (self.pop()) |frame| allocator.free(frame.payload);
        self.head = 0;
    }
};

const OutboundQueue = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    mu: std.Io.Mutex = .init,
    ready: std.Io.Condition = .init,
    accepting: bool = true,
    aborting: bool = false,
    packets: FrameRing,
    controls: FrameRing,
    accepted: std.atomic.Value(usize) = .init(0),
    sent: std.atomic.Value(usize) = .init(0),
    dropped_full: std.atomic.Value(usize) = .init(0),
    dropped_closed: std.atomic.Value(usize) = .init(0),
    dropped_encode: std.atomic.Value(usize) = .init(0),
    high_water: std.atomic.Value(usize) = .init(0),

    fn init(allocator: std.mem.Allocator, io: std.Io, depth: usize) !OutboundQueue {
        std.debug.assert(depth > 0);
        const packets = try allocator.alloc(OutboundFrame, depth);
        errdefer allocator.free(packets);
        const controls = try allocator.alloc(OutboundFrame, depth);
        return .{
            .allocator = allocator,
            .io = io,
            .packets = .{ .items = packets },
            .controls = .{ .items = controls },
        };
    }

    fn deinit(self: *OutboundQueue) void {
        self.abort();
        self.allocator.free(self.packets.items);
        self.allocator.free(self.controls.items);
        self.packets.items = &.{};
        self.controls.items = &.{};
    }

    fn enqueueOwned(self: *OutboundQueue, class: QueueClass, frame: OutboundFrame) EnqueueResult {
        enqueueGateCheckpoint();
        self.mu.lockUncancelable(self.io);
        if (!self.accepting or self.aborting) {
            self.mu.unlock(self.io);
            self.allocator.free(frame.payload);
            _ = self.dropped_closed.fetchAdd(1, .monotonic);
            return .closed;
        }

        const ring = switch (class) {
            .packet => &self.packets,
            .control => &self.controls,
        };
        if (ring.isFull()) {
            self.mu.unlock(self.io);
            self.allocator.free(frame.payload);
            _ = self.dropped_full.fetchAdd(1, .monotonic);
            return .full;
        }

        ring.push(frame);
        const depth = self.packets.len + self.controls.len;
        const previous_high_water = self.high_water.load(.monotonic);
        if (depth > previous_high_water) self.high_water.store(depth, .monotonic);
        self.mu.unlock(self.io);
        _ = self.accepted.fetchAdd(1, .monotonic);
        self.ready.signal(self.io);
        return .accepted;
    }

    fn enqueueTerminal(self: *OutboundQueue, frame: OutboundFrame) EnqueueResult {
        self.mu.lockUncancelable(self.io);
        if (!self.accepting or self.aborting) {
            self.mu.unlock(self.io);
            self.allocator.free(frame.payload);
            _ = self.dropped_closed.fetchAdd(1, .monotonic);
            return .closed;
        }

        self.accepting = false;
        self.packets.clear(self.allocator);
        self.controls.clear(self.allocator);
        var terminal = frame;
        terminal.close_after = true;
        self.controls.push(terminal);
        self.mu.unlock(self.io);
        _ = self.accepted.fetchAdd(1, .monotonic);
        self.ready.signal(self.io);
        return .accepted;
    }

    fn take(self: *OutboundQueue) ?OutboundFrame {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        while (!self.aborting and self.controls.len == 0 and self.packets.len == 0) {
            if (!self.accepting) return null;
            self.ready.waitUncancelable(self.io, &self.mu);
        }
        if (self.aborting) return null;
        // Rust's biased client actor drains already-accepted packet messages
        // before general control messages. Preserve that cross-queue ordering
        // so EndpointGone/duplicate status cannot overtake packet backlog.
        return self.packets.pop() orelse self.controls.pop();
    }

    fn tryTake(self: *OutboundQueue) ?OutboundFrame {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.aborting) return null;
        return self.packets.pop() orelse self.controls.pop();
    }

    fn abort(self: *OutboundQueue) void {
        self.mu.lockUncancelable(self.io);
        self.accepting = false;
        self.aborting = true;
        self.packets.clear(self.allocator);
        self.controls.clear(self.allocator);
        self.mu.unlock(self.io);
        self.ready.broadcast(self.io);
    }
};

fn encodeRelayFrame(allocator: std.mem.Allocator, msg: proto.RelayToClientMsg) !OutboundFrame {
    // Regression lane-03 H2: encode through a fixed stack buffer (same pattern
    // as relay client send()) and dupe exactly once — the previous
    // `std.Io.Writer.Allocating` + `toOwnedSlice` grew an intermediate heap
    // buffer per outbound frame on the relay hot path. A message that does not
    // fit MAX_FRAME_SIZE could never go on the wire anyway, so NoSpaceLeft is
    // a correct encode error here.
    var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    var frame_writer = std.Io.Writer.fixed(&frame_buf);
    try proto.encodeRelayToClient(msg, &frame_writer);
    return .{ .op = .binary, .payload = try allocator.dupe(u8, frame_writer.buffered()) };
}

fn writeDeadlineExpired(deadline_ns: u64, now_ns: u64) bool {
    return deadline_ns != 0 and now_ns >= deadline_ns;
}

fn handlerTicketEligible(ticket: u64, completed: u64) bool {
    // Wrapping distance keeps the bounded ticket window correct across u64
    // rollover (assuming fewer than 2^63 outstanding reservations).
    return ticket -% completed < @as(u64, MAX_CLIENTS);
}

pub const ClientConn = struct {
    mu: std.Io.Mutex = .init,
    refcount: std.atomic.Value(u32),
    stream: std.Io.net.Stream,
    io: std.Io,
    version: proto.ProtocolVersion,
    /// Process-unique id assigned before the access decision (reference:
    /// upstream `ConnectionId`); lets revocation target one physical
    /// connection among several sharing an endpoint.
    conn_id: u64,
    write_buf: [proto.MAX_FRAME_SIZE + 256]u8,
    writer: std.Io.net.Stream.Writer,
    alive: std.atomic.Value(bool),
    keepalive_ping: ?[8]u8,
    tls_server: ?*tls_wrapper.TlsServer,
    shutdown_started: std.atomic.Value(bool),
    outbound: OutboundQueue,
    write_timeout_ns: u64,
    write_deadline_ns: atomic_u64.AtomicU64,
    write_timeouts: std.atomic.Value(usize),
    /// Server timer used to wake the deadline owner when a write deadline is
    /// armed/disarmed.
    timer: ?*TimerService = null,
    /// Set by `shutdown()`; wakes the handler's post-close wait (no 1 ms poll).
    done_event: std.Io.Event = .unset,
    /// Receive-side token bucket (rate 0 = unlimited). Owned by the
    /// clientLoop thread — the only thread that reads inbound frames.
    rx_rate_bytes: u32,
    rx_burst_bytes: u32,
    rx_tokens: i64,
    rx_last_refill_ns: i64,
    rx_limited_once: bool,

    pub fn create(
        allocator: std.mem.Allocator,
        stream: std.Io.net.Stream,
        io: std.Io,
        version: proto.ProtocolVersion,
        queue_depth: usize,
        write_timeout_ns: u64,
    ) !*ClientConn {
        var outbound = try OutboundQueue.init(allocator, io, queue_depth);
        errdefer outbound.deinit();
        const conn = try allocator.create(ClientConn);
        conn.* = .{
            .refcount = std.atomic.Value(u32).init(1),
            .stream = stream,
            .io = io,
            .version = version,
            .conn_id = 0,
            .write_buf = undefined,
            .writer = stream.writer(io, &[_]u8{}),
            .alive = std.atomic.Value(bool).init(true),
            .keepalive_ping = null,
            .tls_server = null,
            .shutdown_started = .init(false),
            .outbound = outbound,
            .write_timeout_ns = write_timeout_ns,
            .write_deadline_ns = .init(0),
            .write_timeouts = .init(0),
            .timer = null,
            .done_event = .unset,
            .rx_rate_bytes = 0,
            .rx_burst_bytes = 0,
            .rx_tokens = 0,
            .rx_last_refill_ns = 0,
            .rx_limited_once = false,
        };
        return conn;
    }

    pub fn retain(self: *ClientConn) void {
        _ = self.refcount.fetchAdd(1, .acq_rel);
    }

    pub fn release(self: *ClientConn, allocator: std.mem.Allocator) void {
        if (self.refcount.fetchSub(1, .acq_rel) == 1) {
            self.deinit();
            allocator.destroy(self);
        }
    }

    pub fn deinit(self: *ClientConn) void {
        self.shutdown();
        self.outbound.deinit();
        if (self.tls_server) |ts| {
            ts.deinit();
            self.tls_server = null;
        } else {
            self.stream.close(self.io);
        }
    }

    fn isAlive(self: *const ClientConn) bool {
        return self.alive.load(.acquire);
    }

    fn markDead(self: *ClientConn) void {
        self.alive.store(false, .release);
    }

    fn shutdown(self: *ClientConn) void {
        self.markDead();
        if (!self.shutdown_started.swap(true, .acq_rel)) {
            // Raw shutdown is deliberately lock-free: it must wake a writer blocked
            // inside either the raw or TLS-backed stream path.
            self.stream.shutdown(self.io, .both) catch {};
        }
        self.outbound.abort();
        self.done_event.set(self.io);
    }

    fn hasKeepalivePing(self: *ClientConn) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.keepalive_ping != null;
    }

    fn setKeepalivePing(self: *ClientConn, ping: [8]u8) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.keepalive_ping = ping;
    }

    fn clearKeepalivePing(self: *ClientConn, pong: [8]u8) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.keepalive_ping) |kp| {
            if (std.mem.eql(u8, &kp, &pong)) self.keepalive_ping = null;
        }
    }

    fn writeFrame(self: *ClientConn, frame: OutboundFrame) !void {
        if (!self.isAlive()) return error.ClientDisconnected;
        if (self.tls_server) |ts| {
            const tw = ts.writer();
            try ws.writeFrame(self.io, tw, frame.op, frame.payload, false);
            try tw.flush();
        } else {
            try ws.writeFrame(self.io, &self.writer.interface, frame.op, frame.payload, false);
            try self.writer.interface.flush();
        }
    }

    fn enqueueRelay(self: *ClientConn, msg: proto.RelayToClientMsg, class: QueueClass) EnqueueResult {
        const frame = encodeRelayFrame(self.outbound.allocator, msg) catch {
            _ = self.outbound.dropped_encode.fetchAdd(1, .monotonic);
            return .encode_failed;
        };
        return self.outbound.enqueueOwned(class, frame);
    }

    fn enqueueWsPong(self: *ClientConn, payload: []const u8) EnqueueResult {
        const owned = self.outbound.allocator.dupe(u8, payload) catch {
            _ = self.outbound.dropped_encode.fetchAdd(1, .monotonic);
            return .encode_failed;
        };
        return self.outbound.enqueueOwned(.control, .{ .op = .pong, .payload = owned });
    }

    fn enqueueClose(self: *ClientConn, payload: []const u8) EnqueueResult {
        const owned = self.outbound.allocator.dupe(u8, payload) catch {
            _ = self.outbound.dropped_encode.fetchAdd(1, .monotonic);
            return .encode_failed;
        };
        return self.outbound.enqueueTerminal(.{ .op = .close, .payload = owned });
    }

    fn enqueueStatus(self: *ClientConn, status: proto.Status) EnqueueResult {
        var unknown_buf: [64]u8 = undefined;
        const msg: proto.RelayToClientMsg = switch (self.version) {
            .v1 => .{ .health = switch (status) {
                .healthy => "The connection is healthy and has recovered from previous problems",
                .same_endpoint_id_connected => "Another endpoint connected with the same endpoint id. No more messages will be received.",
                .rate_limited => "The relay is rate-limiting this endpoint; outbound relay traffic is being throttled. Send less data over the relay, or, if you operate this relay, raise Limits::client_rx. Read more about rate limiting at https://docs.iroh.computer/relays/rate-limiting",
                _ => std.fmt.bufPrint(
                    &unknown_buf,
                    "Unsupported health message ({d})",
                    .{@intFromEnum(status)},
                ) catch return .encode_failed,
            } },
            .v2 => .{ .status = status },
        };
        return self.enqueueRelay(msg, .control);
    }

    fn startWriter(self: *ClientConn, allocator: std.mem.Allocator) !std.Thread {
        self.retain();
        errdefer self.release(allocator);
        return std.Thread.spawn(.{}, writerThread, .{ self, allocator });
    }

    fn writerThread(self: *ClientConn, allocator: std.mem.Allocator) void {
        defer self.release(allocator);
        while (self.outbound.take()) |frame| {
            defer self.outbound.allocator.free(frame.payload);
            self.armWriteDeadline();
            self.writeFrame(frame) catch {
                self.write_deadline_ns.store(0, .release);
                if (self.timer) |t| t.wake();
                self.shutdown();
                return;
            };
            self.write_deadline_ns.store(0, .release);
            if (self.timer) |t| t.wake();
            _ = self.outbound.sent.fetchAdd(1, .monotonic);
            if (frame.close_after) {
                self.shutdown();
                return;
            }
        }
    }

    /// Arm the blocked-write deadline for the frame the writer is about to
    /// write. Infallible by construction: `std.Io.Clock.now` returns a
    /// timestamp, the addition saturates at `maxInt(u64)` and the timer wake
    /// is a void `Event.set`.
    fn armWriteDeadline(self: *ClientConn) void {
        const timestamp = std.Io.Clock.now(.awake, self.io).nanoseconds;
        const now: u64 = if (timestamp <= 0) 0 else @intCast(timestamp);
        const deadline = std.math.add(u64, now, self.write_timeout_ns) catch std.math.maxInt(u64);
        self.write_deadline_ns.store(deadline, .release);
        if (self.timer) |t| t.wake();
    }

    fn checkWriteTimeout(self: *ClientConn) bool {
        const deadline = self.write_deadline_ns.load(.acquire);
        if (deadline == 0) return self.isAlive();
        const timestamp = std.Io.Clock.now(.awake, self.io).nanoseconds;
        const now: u64 = if (timestamp <= 0) 0 else @intCast(timestamp);
        if (!writeDeadlineExpired(deadline, now)) return self.isAlive();
        if (self.write_deadline_ns.cmpxchgStrong(deadline, 0, .acq_rel, .acquire) == null) {
            _ = self.write_timeouts.fetchAdd(1, .monotonic);
            self.shutdown();
            return false;
        }
        return self.isAlive();
    }
};

const ClientStateRemoval = union(enum) {
    not_found,
    inactive_removed,
    promoted: *ClientConn,
    final,
};

const ReplaceResult = struct {
    /// Previously active connection, now demoted into `inactive`.
    old: *ClientConn,
    /// Oldest inactive connection evicted to respect
    /// `MAX_INACTIVE_PER_ENDPOINT`, or null when the bound was not reached.
    /// Owned by the caller once retained (see `Clients.register`).
    evicted: ?*ClientConn = null,
};

const ClientState = struct {
    active: *ClientConn,
    /// Older physical connections, in activation order. Promotion is LIFO;
    /// the list length is capped at `MAX_INACTIVE_PER_ENDPOINT`.
    inactive: std.ArrayListUnmanaged(*ClientConn) = .empty,
    /// Endpoint-lifetime destinations, retained across active-socket replacement.
    sent_to: std.ArrayListUnmanaged(key.PublicKey) = .empty,
    /// In-flight `sendFromTo` reservations against `sent_to` capacity: the
    /// capacity is reserved under the registry lock before delivery and the
    /// append happens after delivery, so the capacity invariant is
    /// `capacity >= sent_to.len + sent_to_reservations`.
    sent_to_reservations: usize = 0,
    /// Unique generation of this registry entry, assigned from
    /// `Clients.next_state_generation` under `Clients.mu` when the entry is
    /// created. `sendFromTo` carries the generation of the state that made its
    /// `sent_to` reservation so `finishSentTo` can ignore a completion that
    /// outlived its state (the endpoint was removed and re-registered) instead
    /// of applying that reservation to the replacement state.
    generation: u64 = 0,

    fn deinit(self: *ClientState, allocator: std.mem.Allocator) void {
        self.inactive.deinit(allocator);
        self.sent_to.deinit(allocator);
    }

    fn replaceActive(
        self: *ClientState,
        allocator: std.mem.Allocator,
        conn: *ClientConn,
    ) !ReplaceResult {
        var evicted: ?*ClientConn = null;
        if (self.inactive.items.len >= MAX_INACTIVE_PER_ENDPOINT) {
            // Capacity already covers the bound because the list reached it.
            evicted = self.inactive.orderedRemove(0);
        } else {
            try self.inactive.ensureUnusedCapacity(allocator, 1);
        }
        const old = self.active;
        self.inactive.appendAssumeCapacity(old);
        self.active = conn;
        return .{ .old = old, .evicted = evicted };
    }

    fn removeConnection(self: *ClientState, conn: *ClientConn) ClientStateRemoval {
        if (self.active == conn) {
            if (self.inactive.pop()) |promoted| {
                self.active = promoted;
                return .{ .promoted = promoted };
            }
            return .final;
        }
        for (self.inactive.items, 0..) |inactive, i| {
            if (inactive == conn) {
                _ = self.inactive.orderedRemove(i);
                return .inactive_removed;
            }
        }
        return .not_found;
    }
};

const UnregisterAction = union(enum) {
    none,
    inactive_removed,
    promoted,
    /// Owned by the caller, which notifies peers and then deinitializes it.
    final: std.ArrayListUnmanaged(key.PublicKey),
};

pub const Clients = struct {
    mu: std.Io.Mutex = .init,
    io: std.Io,
    map: std.AutoHashMapUnmanaged(key.PublicKey, ClientState),
    allocator: std.mem.Allocator,
    /// Observable count of oldest-inactive evictions (T3-8).
    inactive_evictions: atomic_u64.AtomicU64 = .init(0),
    /// Next `ClientState.generation` handed to a newly created endpoint entry
    /// (mutated only under `mu`).
    next_state_generation: u64 = 1,

    pub fn init(allocator: std.mem.Allocator, io: std.Io) Clients {
        return .{
            .io = io,
            .map = .{},
            .allocator = allocator,
        };
    }

    /// Number of inactive connections evicted because a per-endpoint entry
    /// exceeded `MAX_INACTIVE_PER_ENDPOINT`.
    pub fn inactiveEvictions(self: *const Clients) u64 {
        return self.inactive_evictions.load(.monotonic);
    }

    pub fn deinit(self: *Clients) void {
        var it = self.map.valueIterator();
        while (it.next()) |state| state.deinit(self.allocator);
        self.map.deinit(self.allocator);
    }

    pub fn count(self: *Clients) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.map.count();
    }

    pub fn closeAll(self: *Clients) void {
        // Shut down every registered physical connection while holding the
        // registry lock: the registry owns a raw pointer per connection and
        // the handler's unregister (which can free it) needs this lock, so no
        // retain/snapshot is required. `shutdown` is lock-free with respect to
        // the registry (stream shutdown + outbound queue abort), and no lock
        // is ever acquired in the reverse order, so calling it here cannot
        // deadlock. This removes the old `[MAX_CLIENTS]` snapshot array whose
        // bound was enforced only by a debug assertion.
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        var it = self.map.valueIterator();
        while (it.next()) |state| {
            state.active.shutdown();
            for (state.inactive.items) |conn| conn.shutdown();
        }
    }

    pub fn register(
        self: *Clients,
        pk: key.PublicKey,
        conn: *ClientConn,
        running: *const std.atomic.Value(bool),
    ) !void {
        var evicted: ?*ClientConn = null;
        self.mu.lockUncancelable(self.io);
        // Serialized with closeAll: once shutdown publishes stopped, no client
        // can enter the registry after the shutdown sweep.
        if (!running.load(.acquire)) {
            self.mu.unlock(self.io);
            return error.ServerStopped;
        }
        const gop = self.map.getOrPut(self.allocator, pk) catch |err| {
            self.mu.unlock(self.io);
            return err;
        };
        if (gop.found_existing) {
            const replaced = gop.value_ptr.replaceActive(self.allocator, conn) catch |err| {
                self.mu.unlock(self.io);
                return err;
            };
            // Queue transition status while the endpoint entry is still
            // serialized. Packets accepted before demotion stay ahead of the
            // status; later routing sees only the new active connection.
            _ = replaced.old.enqueueStatus(.same_endpoint_id_connected);
            if (replaced.evicted) |oldest| {
                // Retain under the registry lock so the handler's release
                // cannot destroy it before our post-unlock shutdown.
                oldest.retain();
                evicted = oldest;
                _ = self.inactive_evictions.fetchAdd(1, .monotonic);
            }
        } else {
            gop.value_ptr.* = .{
                .active = conn,
                .generation = self.next_state_generation,
            };
            self.next_state_generation += 1;
        }
        self.mu.unlock(self.io);

        // Same discipline as `disconnect`: shutdown + release happen after
        // the registry lock is released. The evicted handler's eventual
        // unregister finds `.not_found` and sends no EndpointGone.
        if (evicted) |oldest| {
            oldest.shutdown();
            oldest.release(self.allocator);
        }
    }

    fn unregister(self: *Clients, pk: key.PublicKey, conn: *ClientConn) UnregisterAction {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const state = self.map.getPtr(pk) orelse return .none;
        return switch (state.removeConnection(conn)) {
            .not_found => .none,
            .inactive_removed => .inactive_removed,
            .promoted => |promoted| blk: {
                // Queue Healthy under the same endpoint lock that performed
                // promotion. A later duplicate therefore queues Duplicate
                // after Healthy and cannot leave an inactive client stale-healthy.
                _ = promoted.enqueueStatus(.healthy);
                break :blk .promoted;
            },
            .final => blk: {
                var removed = self.map.fetchRemove(pk) orelse unreachable;
                std.debug.assert(removed.value.inactive.items.len == 0);
                removed.value.inactive.deinit(self.allocator);
                const sent_to = removed.value.sent_to;
                removed.value.sent_to = .empty;
                break :blk .{ .final = sent_to };
            },
        };
    }

    pub fn contains(self: *Clients, pk: key.PublicKey) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.map.contains(pk);
    }

    /// Disconnects the one connection registered for `pk` with `conn_id`
    /// (active or an inactive duplicate; connection ids are process-unique, so
    /// at most one matches). Reference: upstream
    /// `Clients::disconnect(endpoint_id, Some(connection_id))`. Returns false
    /// when nothing matched — which does NOT mean the connection is still
    /// connected: it may not be registered yet (the handler's post-register
    /// `stillTracked` re-check then evicts it fail-closed), or it may already
    /// have been unregistered by its own handler (e.g. evicted by that
    /// re-check, peer close, or an earlier disconnect).
    ///
    /// The match is found and `retain()`ed under the lock, `shutdown()` +
    /// `release()` happen after the unlock, and
    /// the map entry is NOT removed here — the connection's handler `defer
    /// clients.unregister(...)` owns removal, promotion, and `EndpointGone`.
    pub fn disconnect(self: *Clients, pk: key.PublicKey, conn_id: u64) bool {
        var target: ?*ClientConn = null;
        self.mu.lockUncancelable(self.io);
        if (self.map.getPtr(pk)) |state| {
            if (state.active.conn_id == conn_id) {
                target = state.active;
            } else {
                for (state.inactive.items) |conn| {
                    if (conn.conn_id == conn_id) {
                        target = conn;
                        break;
                    }
                }
            }
            if (target) |conn| conn.retain();
        }
        self.mu.unlock(self.io);

        const conn = target orelse return false;
        conn.shutdown();
        conn.release(self.allocator);
        return true;
    }

    /// Look up + retain the active destination under the registry lock, then
    /// encode and bounded-try-enqueue AFTER the unlock (T4-7). A demotion or
    /// replacement that lands between lookup and enqueue may send one already
    /// routed frame to the previous connection; the next routing decision
    /// takes the lock again and sees the new active connection. Because the
    /// outbound queue always drains accepted packet frames before control
    /// frames, an accepted packet still precedes Duplicate/Healthy status.
    fn sendTo(self: *Clients, pk: key.PublicKey, msg: proto.RelayToClientMsg, class: QueueClass) EnqueueResult {
        self.mu.lockUncancelable(self.io);
        const conn = (self.map.getPtr(pk) orelse {
            self.mu.unlock(self.io);
            return .missing;
        }).active;
        conn.retain();
        self.mu.unlock(self.io);
        defer conn.release(self.allocator);
        return conn.enqueueRelay(msg, class);
    }

    fn sendFromTo(
        self: *Clients,
        src: key.PublicKey,
        dst: key.PublicKey,
        msg: proto.RelayToClientMsg,
    ) EnqueueResult {
        self.mu.lockUncancelable(self.io);
        const src_state = self.map.getPtr(src) orelse {
            self.mu.unlock(self.io);
            return .missing;
        };
        const src_generation = src_state.generation;
        const dst_state = self.map.getPtr(dst) orelse {
            self.mu.unlock(self.io);
            return .missing;
        };
        var already_recorded = false;
        for (src_state.sent_to.items) |pk| {
            if (pk.eql(dst)) {
                already_recorded = true;
                break;
            }
        }

        const should_record = !already_recorded and src_state.sent_to.items.len < MAX_SENT_TO;
        var reserved = false;
        if (should_record) {
            // Reserve tracking storage before delivery. A packet is therefore
            // never accepted and then followed by an OOM that disconnects the
            // source or silently loses its final EndpointGone obligation.
            // `reservations` accounts for other in-flight forwards on this
            // endpoint so every reserved slot stays available across the
            // unlock below.
            src_state.sent_to.ensureUnusedCapacity(
                self.allocator,
                src_state.sent_to_reservations + 1,
            ) catch {
                self.mu.unlock(self.io);
                return .tracking_failed;
            };
            src_state.sent_to_reservations += 1;
            reserved = true;
        }

        const dst_conn = dst_state.active;
        dst_conn.retain();
        self.mu.unlock(self.io);
        defer dst_conn.release(self.allocator);

        // Encode + bounded try-enqueue outside the registry lock.
        const result = dst_conn.enqueueRelay(msg, .packet);
        if (reserved) self.finishSentTo(src, src_generation, dst, result == .accepted);
        return result;
    }

    /// Complete an in-flight `sendFromTo` reservation after delivery. Takes
    /// the registry lock only for the bookkeeping append. The reservation
    /// belongs to the exact `ClientState` generation that made it: when the
    /// endpoint entry that reserved is gone or was replaced by a new entry,
    /// the completion is ignored and neither the current entry's counter nor
    /// its `sent_to` list is touched.
    fn finishSentTo(
        self: *Clients,
        src: key.PublicKey,
        src_generation: u64,
        dst: key.PublicKey,
        accepted: bool,
    ) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const state = self.map.getPtr(src) orelse return;
        if (state.generation != src_generation) return;
        if (state.sent_to_reservations > 0) state.sent_to_reservations -= 1;
        if (!accepted) return;
        for (state.sent_to.items) |pk| {
            if (pk.eql(dst)) return;
        }
        if (state.sent_to.items.len >= MAX_SENT_TO) return;
        state.sent_to.appendAssumeCapacity(dst);
    }
};

/// Single server-owned timer/watchdog thread. It owns:
///   - preauth deadlines (shutdown a handshake that misses its window),
///   - per-connection keepalive ping/pong schedules (jittered interval, pong
///     timeout), and
///   - blocked-write deadlines armed by writer threads.
/// This replaces one keepalive thread AND one preauth watchdog thread per
/// connection with a single constant thread per server. Waiters sleep on an
/// `std.Io.Event` until the earliest deadline (no 1 ms / 10 ms polling).
const TimerService = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    running: std.atomic.Value(bool) = .init(true),
    mutex: std.Io.Mutex = .init,
    event: std.Io.Event = .unset,
    preauth: std.ArrayListUnmanaged(*PreauthWatch) = .empty,
    keepalive: std.ArrayListUnmanaged(*KeepaliveWatch) = .empty,
    thread: ?std.Thread = null,

    const PreauthWatch = struct {
        stream: std.Io.net.Stream,
        deadline_ns: u64,
        done: std.atomic.Value(bool) = .init(false),
    };

    const KeepaliveWatch = struct {
        conn: *ClientConn,
        deadline_ns: u64,
        phase: enum { waiting_to_ping, waiting_pong } = .waiting_to_ping,
        interval_ns: u64,
        jitter_ns: u64,
        pong_timeout_ns: u64,
        rng: std.Random.DefaultPrng,
        finished: bool = false,
    };

    fn create(allocator: std.mem.Allocator, io: std.Io) !*TimerService {
        const self = try allocator.create(TimerService);
        self.* = .{ .allocator = allocator, .io = io };
        self.thread = std.Thread.spawn(.{}, runTimer, .{self}) catch |err| {
            allocator.destroy(self);
            return err;
        };
        return self;
    }

    fn destroy(self: *TimerService) void {
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.mutex.lockUncancelable(self.io);
        for (self.keepalive.items) |entry| {
            entry.conn.release(self.allocator);
            self.allocator.destroy(entry);
        }
        self.keepalive.deinit(self.allocator);
        self.preauth.deinit(self.allocator);
        self.mutex.unlock(self.io);
        self.allocator.destroy(self);
    }

    fn stop(self: *TimerService) void {
        self.running.store(false, .release);
        self.wake();
    }

    /// Infallible: `std.Io.Event.set` is a void atomic exchange + futex wake.
    fn wake(self: *TimerService) void {
        self.event.set(self.io);
    }

    fn awakeNowNs(io: std.Io) u64 {
        const ts = std.Io.Clock.now(.awake, io).nanoseconds;
        return if (ts <= 0) 0 else @intCast(ts);
    }

    /// Register a preauth deadline. Fails closed: if the watch cannot be
    /// stored, the caller must tear the connection down instead of letting it
    /// enter the blocking TLS/WebSocket handshake without a deadline.
    fn addPreauth(self: *TimerService, watch: *PreauthWatch, timeout_ns: u64) !void {
        self.mutex.lockUncancelable(self.io);
        watch.deadline_ns = awakeNowNs(self.io) +| timeout_ns;
        watch.done.store(false, .release);
        self.preauth.append(self.allocator, watch) catch |err| {
            self.mutex.unlock(self.io);
            return err;
        };
        self.mutex.unlock(self.io);
        self.wake();
    }

    fn removePreauth(self: *TimerService, watch: *PreauthWatch) void {
        watch.done.store(true, .release);
        self.mutex.lockUncancelable(self.io);
        for (self.preauth.items, 0..) |item, i| {
            if (item == watch) {
                _ = self.preauth.swapRemove(i);
                break;
            }
        }
        self.mutex.unlock(self.io);
        self.wake();
    }

    fn startKeepalive(
        self: *TimerService,
        conn: *ClientConn,
        interval_ns: u64,
        jitter_ns: u64,
        pong_timeout_ns: u64,
    ) !*KeepaliveWatch {
        var seed_bytes: [8]u8 = undefined;
        self.io.random(&seed_bytes);
        const seed = std.mem.readInt(u64, &seed_bytes, .little);

        self.mutex.lockUncancelable(self.io);
        self.keepalive.ensureUnusedCapacity(self.allocator, 1) catch |err| {
            self.mutex.unlock(self.io);
            return err;
        };
        const entry = self.allocator.create(KeepaliveWatch) catch |err| {
            self.mutex.unlock(self.io);
            return err;
        };
        entry.* = .{
            .conn = conn,
            .deadline_ns = 0,
            .phase = .waiting_to_ping,
            .interval_ns = interval_ns,
            .jitter_ns = jitter_ns,
            .pong_timeout_ns = pong_timeout_ns,
            .rng = std.Random.DefaultPrng.init(seed),
        };
        const now = awakeNowNs(self.io);
        const half = jitter_ns / 2;
        const jitter = if (half > 0) half + entry.rng.random().intRangeLessThan(u64, 0, half) else 0;
        entry.deadline_ns = now +| interval_ns +| jitter;
        conn.retain();
        self.keepalive.appendAssumeCapacity(entry);
        self.mutex.unlock(self.io);
        self.wake();
        return entry;
    }

    fn stopKeepalive(self: *TimerService, entry: *KeepaliveWatch) void {
        self.mutex.lockUncancelable(self.io);
        var found = false;
        for (self.keepalive.items, 0..) |item, i| {
            if (item == entry) {
                _ = self.keepalive.swapRemove(i);
                found = true;
                break;
            }
        }
        self.mutex.unlock(self.io);
        if (found) {
            entry.conn.release(self.allocator);
            self.allocator.destroy(entry);
        }
        self.wake();
    }

    fn runTimer(self: *TimerService) void {
        while (true) {
            self.event.reset();
            self.mutex.lockUncancelable(self.io);
            const running = self.running.load(.acquire);
            const now = awakeNowNs(self.io);

            // Preauth deadlines (and shutdown sweep).
            var i: usize = 0;
            while (i < self.preauth.items.len) {
                const w = self.preauth.items[i];
                if (w.done.load(.acquire)) {
                    _ = self.preauth.swapRemove(i);
                    continue;
                }
                if (!running or now >= w.deadline_ns) {
                    w.stream.shutdown(self.io, .both) catch {};
                    w.done.store(true, .release);
                    _ = self.preauth.swapRemove(i);
                    continue;
                }
                i += 1;
            }

            // Keepalive ping/pong deadlines + blocked-write deadlines.
            i = 0;
            while (i < self.keepalive.items.len) {
                const k = self.keepalive.items[i];
                if (k.finished or !k.conn.isAlive()) {
                    i += 1; // handler removes the entry
                    continue;
                }
                if (!running) {
                    k.conn.shutdown();
                    k.finished = true;
                    i += 1;
                    continue;
                }
                const wd = k.conn.write_deadline_ns.load(.acquire);
                if (wd != 0 and now >= wd) {
                    _ = k.conn.checkWriteTimeout();
                    if (!k.conn.isAlive()) {
                        k.finished = true;
                        i += 1;
                        continue;
                    }
                }
                if (now >= k.deadline_ns) {
                    switch (k.phase) {
                        .waiting_to_ping => {
                            if (!k.conn.hasKeepalivePing()) {
                                var pd: [8]u8 = undefined;
                                k.rng.random().bytes(&pd);
                                k.conn.setKeepalivePing(pd);
                                switch (k.conn.enqueueRelay(.{ .ping = pd }, .control)) {
                                    .accepted => {},
                                    else => {
                                        k.conn.shutdown();
                                        k.finished = true;
                                    },
                                }
                            }
                            k.phase = .waiting_pong;
                            k.deadline_ns = now +| k.pong_timeout_ns;
                        },
                        .waiting_pong => {
                            if (k.conn.hasKeepalivePing()) {
                                k.conn.shutdown();
                                k.finished = true;
                            } else {
                                k.phase = .waiting_to_ping;
                                const half = k.jitter_ns / 2;
                                const jitter = if (half > 0)
                                    half + k.rng.random().intRangeLessThan(u64, 0, half)
                                else
                                    0;
                                k.deadline_ns = now +| k.interval_ns +| jitter;
                            }
                        },
                    }
                }
                i += 1;
            }

            var next: ?u64 = null;
            if (running) {
                for (self.preauth.items) |w| {
                    if (w.done.load(.acquire)) continue;
                    if (next == null or w.deadline_ns < next.?) next = w.deadline_ns;
                }
                for (self.keepalive.items) |k| {
                    if (k.finished or !k.conn.isAlive()) continue;
                    if (next == null or k.deadline_ns < next.?) next = k.deadline_ns;
                    const wd = k.conn.write_deadline_ns.load(.acquire);
                    if (wd != 0 and (next == null or wd < next.?)) next = wd;
                }
            }
            self.mutex.unlock(self.io);

            if (!running) return;
            if (next) |deadline| {
                if (deadline <= now) continue;
                const duration = std.Io.Duration.fromNanoseconds(@intCast(deadline - now));
                self.event.waitTimeout(self.io, .{
                    .duration = .{ .raw = duration, .clock = .awake },
                }) catch |err| switch (err) {
                    error.Timeout => {},
                    // The timer runs on a plain `std.Thread.spawn` OS thread,
                    // which has no cancelation handle; a canceled wait cannot
                    // occur here (see std.Io.Threaded futexWaitInner).
                    error.Canceled => unreachable,
                };
            } else {
                self.event.waitUncancelable(self.io);
            }
        }
    }
};

pub const Server = struct {
    listener: std.Io.net.Server,
    io: std.Io,
    clients: Clients,
    allocator: std.mem.Allocator,
    running: std.atomic.Value(bool),
    lifecycle_mu: std.Io.Mutex = .init,
    /// Detached accept handlers still in flight; deinit waits until zero.
    active_handlers: atomic_u64.AtomicU64,
    /// Single timer/watchdog owner for preauth, keepalive, and write deadlines.
    timer: *TimerService,
    /// Signaled when completed handler tickets / shutdown allow waiting
    /// admissions to proceed (replaces the 1 ms admission poll).
    admission_cv: std.Io.Condition = .init,
    /// Signaled when the last handler releases its slot (deinit wait).
    handlers_cv: std.Io.Condition = .init,
    /// Fair admission tickets bound accepted/preauth/authenticated physical
    /// handlers without making a full server return/log-spin.
    next_handler_ticket: atomic_u64.AtomicU64,
    completed_handler_tickets: atomic_u64.AtomicU64,
    /// Process-unique connection ids (reference: upstream `ConnectionId::next`),
    /// assigned before the access decision so admit/disconnect indexing and
    /// token revocation can target individual physical connections.
    next_connection_id: atomic_u64.AtomicU64,
    config: ServerConfig,
    /// Operator counters (see metrics.zig; rendered at the `/metrics`
    /// endpoint). Plain atomics — the hot-path cost is one fetchAdd.
    metrics: Metrics,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, config: ServerConfig) !Server {
        if ((config.tls_cert_path == null) != (config.tls_key_path == null)) {
            return error.InvalidTlsConfig;
        }
        if (config.preauth_timeout_ns == 0) return error.InvalidPreauthTimeout;
        if (config.outbound_queue_depth == 0) return error.InvalidOutboundQueueDepth;
        if (config.write_timeout_ns == 0) return error.InvalidWriteTimeout;
        if (config.rx_bytes_per_second == null and config.rx_max_burst_bytes != null)
            return error.InvalidRateLimitConfig;
        if (config.rx_bytes_per_second) |rate| {
            if (rate == 0) return error.InvalidRateLimitConfig;
            if (config.rx_max_burst_bytes) |burst| {
                if (burst == 0) return error.InvalidRateLimitConfig;
            }
        }
        const addr = try ip_text.parse(config.bind_host, config.bind_port);
        var listener = try addr.listen(io, .{
            .reuse_address = true,
            .kernel_backlog = 64,
        });
        errdefer listener.deinit(io);
        const timer = try TimerService.create(allocator, io);
        errdefer timer.destroy();
        return .{
            .listener = listener,
            .io = io,
            .clients = Clients.init(allocator, io),
            .allocator = allocator,
            .running = std.atomic.Value(bool).init(true),
            .active_handlers = atomic_u64.AtomicU64.init(0),
            .timer = timer,
            .next_handler_ticket = .init(0),
            .completed_handler_tickets = .init(0),
            .next_connection_id = .init(1),
            .config = config,
            .metrics = .{},
        };
    }

    /// Stops accepting and disconnects every client, but does NOT release
    /// resources: safe to call from a signal-watcher thread while the accept
    /// loop is still running (idempotent). `deinit` calls this internally;
    /// call it early only to begin draining before the full teardown.
    pub fn initiateShutdown(self: *Server) void {
        self.lifecycle_mu.lockUncancelable(self.io);
        const was_running = self.running.load(.acquire);
        self.running.store(false, .release);
        self.admission_cv.broadcast(self.io);
        self.lifecycle_mu.unlock(self.io);
        self.timer.stop();
        if (!was_running) return;
        // Closing a listening fd from another thread need not wake a blocking
        // accept. The std accept contract explicitly makes shutdown the
        // concurrent cancellation mechanism.
        const listener_stream: std.Io.net.Stream = .{ .socket = self.listener.socket };
        listener_stream.shutdown(self.io, .both) catch {};
        self.clients.closeAll();
    }

    pub fn deinit(self: *Server) void {
        self.initiateShutdown();
        // Join-equivalent: neither the listener nor registry can be destroyed
        // while a reserved acceptor/handler may still dereference this Server.
        // Wait on the handler condition instead of polling.
        self.lifecycle_mu.lockUncancelable(self.io);
        while (self.active_handlers.load(.acquire) > 0) {
            self.handlers_cv.waitUncancelable(self.io, &self.lifecycle_mu);
        }
        self.lifecycle_mu.unlock(self.io);
        self.timer.destroy();
        self.listener.deinit(self.io);
        self.clients.deinit();
    }

    pub fn localAddress(self: *Server) std.Io.net.IpAddress {
        return self.listener.socket.address;
    }

    /// Disconnects the one registered connection with `(endpoint_id, conn_id)`
    /// (reference: upstream `Clients::disconnect(endpoint_id, Some(id))` — the
    /// eviction half of token revocation). Returns false when nothing matched;
    /// teardown and unregistration complete asynchronously in the connection's
    /// own handler.
    ///
    /// `false` does NOT mean the connection is still connected: nothing may
    /// match because the handler has not registered the connection yet (a
    /// revoke in that window is closed fail-closed by the handler's
    /// post-register `stillTracked` re-check), or because the connection was
    /// already evicted and unregistered by the re-check, a peer close, or an
    /// earlier disconnect.
    pub fn disconnectConnection(self: *Server, endpoint_id: key.PublicKey, conn_id: u64) bool {
        return self.clients.disconnect(endpoint_id, conn_id);
    }

    pub fn acceptOne(self: *Server) !void {
        // The reservation covers the blocking accept so deinit cannot return
        // while an acceptor still dereferences this Server.
        try self.reserveHandlerSlot();
        defer self.releaseHandlerSlot();
        const stream = try self.listener.accept(self.io);
        self.handleClient(stream) catch {};
    }

    pub fn acceptAndSpawn(self: *Server) !void {
        // On success the reservation transfers exactly once to the spawned handler.
        try self.reserveHandlerSlot();
        errdefer self.releaseHandlerSlot();
        const stream = try self.listener.accept(self.io);
        errdefer stream.close(self.io);
        if (takeFailNextHandlerSpawnForTest()) return error.TestInjectedSpawnFailure;
        const thread = std.Thread.spawn(.{}, handleClientThread, .{ self, stream }) catch |err| {
            std.debug.print("[server] handler thread spawn failed after accept: {}\n", .{err});
            return err;
        };
        thread.detach();
    }

    fn handleClientThread(self: *Server, stream: std.Io.net.Stream) void {
        defer self.releaseHandlerSlot();
        self.handleClient(stream) catch {};
    }

    fn reserveHandlerSlot(self: *Server) !void {
        // Linearize admission with deinit's stopped publication. Once shutdown
        // owns this mutex, no uncounted acceptor can appear after its wait.
        self.lifecycle_mu.lockUncancelable(self.io);
        if (!self.running.load(.acquire)) {
            self.lifecycle_mu.unlock(self.io);
            return error.ServerStopped;
        }
        _ = self.active_handlers.fetchAdd(1, .acq_rel);
        const ticket = self.next_handler_ticket.fetchAdd(1, .acq_rel);
        var admitted = false;
        defer {
            if (!admitted) {
                _ = self.active_handlers.fetchSub(1, .acq_rel);
                // A failed admission releases a handler slot just like
                // `releaseHandlerSlot`, so it must wake a deinit waiter that
                // may be observing the last holder (A-N1).
                self.handlers_cv.broadcast(self.io);
            }
            self.lifecycle_mu.unlock(self.io);
        }

        while (true) {
            if (!self.running.load(.acquire)) return error.ServerStopped;
            const completed = self.completed_handler_tickets.load(.acquire);
            if (handlerTicketEligible(ticket, completed)) {
                admitted = true;
                return;
            }
            // Fair condition wait: `releaseHandlerSlot` advances the ticket
            // window and broadcasts; shutdown also broadcasts.
            self.admission_cv.waitUncancelable(self.io, &self.lifecycle_mu);
        }
    }

    fn releaseHandlerSlot(self: *Server) void {
        self.lifecycle_mu.lockUncancelable(self.io);
        _ = self.completed_handler_tickets.fetchAdd(1, .acq_rel);
        _ = self.active_handlers.fetchSub(1, .acq_rel);
        self.admission_cv.broadcast(self.io);
        self.handlers_cv.broadcast(self.io);
        self.lifecycle_mu.unlock(self.io);
    }

    fn handleClient(self: *Server, stream: std.Io.net.Stream) !void {
        var mutable_stream = stream;

        var tls_srv: ?*tls_wrapper.TlsServer = null;
        var handler_owns_transport = true;
        defer {
            if (handler_owns_transport) {
                if (tls_srv) |ts| {
                    ts.deinit();
                } else {
                    mutable_stream.close(self.io);
                }
            }
        }

        // TLS owns its buffering. Raw pre-auth only needs enough for the bounded
        // HTTP headers and small challenge/auth frames, not two maximum relay frames.
        var read_buf: ?[]u8 = null;
        defer if (read_buf) |buf| self.allocator.free(buf);
        var write_buf: ?[]u8 = null;
        defer if (write_buf) |buf| self.allocator.free(buf);

        // Single server timer owns the preauth deadline (no per-connection
        // watchdog thread). Registration failure fails closed: `try` unwinds
        // through the transport-owning defer below (the accepted stream is
        // closed) and the handler slot is released by the caller.
        var preauth_watch: TimerService.PreauthWatch = .{
            .stream = mutable_stream,
            .deadline_ns = 0,
        };
        try self.timer.addPreauth(&preauth_watch, self.config.preauth_timeout_ns);
        var preauth_watching = true;
        defer if (preauth_watching) self.timer.removePreauth(&preauth_watch);

        var raw_reader: std.Io.net.Stream.Reader = undefined;
        var raw_writer: std.Io.net.Stream.Writer = undefined;

        var reader: *std.Io.Reader = undefined;
        var writer: *std.Io.Writer = undefined;

        if (self.config.tls_cert_selector) |selector| {
            tls_srv = tls_wrapper.TlsServer.acceptWithSelector(self.allocator, self.io, stream, selector) catch |err| {
                std.debug.print("[server] TLS handshake failed: {}\n", .{err});
                return;
            };
            // An ACME TLS-ALPN-01 validation probe got its challenge cert at
            // the handshake; it is never a relay client (RFC 8737). Close it
            // without entering the WebSocket/auth path.
            if (tls_srv.?.alpnProtocol()) |alpn| {
                if (std.mem.eql(u8, alpn, tls_wrapper.acme_tls_alpn)) return;
            }
            reader = tls_srv.?.reader();
            writer = tls_srv.?.writer();
        } else if (self.config.tls_cert_path != null and self.config.tls_key_path != null) {
            tls_srv = tls_wrapper.TlsServer.accept(self.allocator, self.io, stream, self.config.tls_cert_path.?, self.config.tls_key_path.?) catch |err| {
                std.debug.print("[server] TLS handshake failed: {}\n", .{err});
                return;
            };
            reader = tls_srv.?.reader();
            writer = tls_srv.?.writer();
        } else {
            read_buf = try self.allocator.alloc(u8, 16 * 1024);
            write_buf = try self.allocator.alloc(u8, 4096);
            raw_reader = mutable_stream.reader(self.io, read_buf.?);
            raw_writer = mutable_stream.writer(self.io, write_buf.?);
            reader = &raw_reader.interface;
            writer = &raw_writer.interface;
        }

        const connection_id = self.next_connection_id.fetchAdd(1, .acq_rel);
        var token_buf: [MAX_AUTH_TOKEN_BYTES]u8 = undefined;
        const upgrade = try self.wsServerUpgrade(reader, writer, &token_buf);
        const version = upgrade.version;
        var ws_decoder: ws.Decoder = .{};
        const node_id = try self.challengeHandshake(reader, writer, &ws_decoder, connection_id, upgrade.auth_token, version);
        // Admitted: notify the policy exactly once when this connection ends,
        // on every exit path past this point (reference: upstream
        // `OnDisconnectGuard`). Installed before the register defer below, so
        // it fires AFTER unregister — matching upstream's actor-then-guard drop
        // order.
        var notify_disconnect = self.config.access_control != null;
        defer if (notify_disconnect) {
            notify_disconnect = false;
            self.config.access_control.?.onDisconnect(node_id, connection_id);
        };
        preauth_watching = false;
        self.timer.removePreauth(&preauth_watch);

        if (!self.running.load(.acquire)) return error.ServerStopped;
        const conn = try ClientConn.create(
            self.allocator,
            stream,
            self.io,
            version,
            self.config.outbound_queue_depth,
            self.config.write_timeout_ns,
        );
        conn.conn_id = connection_id;
        conn.timer = self.timer;
        defer conn.release(self.allocator);

        // Receive rate limiter (token bucket, throttle-not-drop; upstream
        // `[limits.client.rx]`). Starts full so a well-behaved client never
        // notices it.
        if (self.config.rx_bytes_per_second) |rate| {
            conn.rx_rate_bytes = rate;
            conn.rx_burst_bytes = self.config.rx_max_burst_bytes orelse @max(rate / 10, 1);
            conn.rx_tokens = conn.rx_burst_bytes;
            const now_ts = std.Io.Clock.now(.awake, self.io).nanoseconds;
            conn.rx_last_refill_ns = if (now_ts <= 0) 0 else @intCast(now_ts);
        }

        if (tls_srv) |ts| {
            conn.tls_server = ts;
            tls_srv = null;
        } else {
            conn.writer = mutable_stream.writer(self.io, &conn.write_buf);
        }
        handler_owns_transport = false;

        // Deterministic test hook: park AFTER ACL admission (onConnect inside
        // challengeHandshake) and BEFORE Clients.register so a revoke can be
        // forced into the under-close window without relying on timing.
        parkMidHandshakeBarrierForTest();

        try self.clients.register(node_id, conn, &self.running);
        _ = self.metrics.accepts.fetchAdd(1, .monotonic);
        var registered = true;
        defer {
            conn.shutdown();
            if (registered) {
                registered = false;
                _ = self.metrics.disconnects.fetchAdd(1, .monotonic);
                switch (self.clients.unregister(node_id, conn)) {
                    .none, .inactive_removed => {},
                    .promoted => {},
                    .final => |owned_sent_to| {
                        var sent_to = owned_sent_to;
                        defer sent_to.deinit(self.allocator);
                        for (sent_to.items) |peer_pk| {
                            _ = self.clients.sendTo(peer_pk, .{ .endpoint_gone = node_id }, .control);
                        }
                    },
                }
            }
        }

        // ServerConfirmsAuth goes out only NOW — AFTER Clients.register, so a
        // client that observes the confirmation is always registered and
        // routable (relay_reverse_interop: a real Rust client sends datagrams
        // immediately after connect()) — and BEFORE the writer thread starts,
        // so this direct write is race-free.
        var confirm_buf: [8]u8 = undefined;
        var confirm_writer = std.Io.Writer.fixed(&confirm_buf);
        try handshake.encodeServerConfirmsAuth(.{}, &confirm_writer);
        try ws.writeFrame(self.io, writer, .binary, confirm_writer.buffered(), false);
        try writer.flush();

        // Deterministic test hook: park AFTER the ServerConfirmsAuth flush
        // (Clients.register already happened) and BEFORE the post-register
        // re-check below.
        parkPostConfirmBarrierForTest();

        // Post-register ACL revalidation (fail-closed). Closes the race where
        // revoke removes the ACL index entry and Clients.disconnect no-ops
        // because the connection was not registered yet — then register would
        // admit a connection under a now-revoked token with no index entry for
        // a later revoke to find.
        //
        // Happens-before under the two locks (ACL.mu + Clients.mu):
        //   handler order:  Clients.register  THEN  stillTracked (ACL)
        //   revoke  order:  ACL-index-remove  THEN  Clients.disconnect
        // For any interleaving either stillTracked sees the entry gone (we
        // tear down here) or register preceded disconnect (disconnect finds
        // the registered conn and shuts it down). No residual window.
        //
        // Ordering note (relay_reverse_interop): the confirmation above means
        // a mid-handshake revoke is observed by the client as
        // confirm-then-teardown, matching upstream's accept-then-insert order.
        if (self.config.access_control) |control| {
            if (!control.stillTracked(node_id, connection_id)) {
                return error.AccessRevokedDuringHandshake;
            }
        }

        const writer_t = try conn.startWriter(self.allocator);
        defer {
            conn.shutdown();
            writer_t.join();
        }

        // Register with the single server timer (no per-connection keepalive
        // thread). The timer retains `conn` until `stopKeepalive`. Registration
        // fails closed: `try` unwinds through the writer-shutdown defer above
        // and the connection-unregister defer below.
        const keepalive_watch = try self.timer.startKeepalive(
            conn,
            self.config.keepalive_interval_ns,
            self.config.keepalive_jitter_ns,
            self.config.pong_timeout_ns,
        );
        defer self.timer.stopKeepalive(keepalive_watch);

        const frame_buf = try self.allocator.alloc(u8, proto.MAX_FRAME_SIZE);
        defer self.allocator.free(frame_buf);

        self.clientLoop(conn, node_id, reader, frame_buf, &ws_decoder) catch {};
    }

    /// Result of the WebSocket upgrade: the negotiated protocol version plus
    /// the bearer token the client presented (reference: upstream
    /// `ClientRequest::auth_token` — first `Authorization: Bearer` header,
    /// else the `token` URL query parameter). `auth_token` slices the
    /// caller-owned `token_buf`; it is null when the client presented none.
    ///
    /// Divergence (documented): the query fallback is compared raw — upstream
    /// percent-decodes query pairs. Percent-encoded query tokens are not used
    /// by the iroh client (it sends the `Authorization` header), so this only
    /// matters for hand-rolled clients with exotic tokens.
    pub const WsUpgrade = struct {
        version: proto.ProtocolVersion,
        auth_token: ?[]const u8,
    };

    pub fn wsServerUpgrade(
        _: *Server,
        reader: *std.Io.Reader,
        writer: *std.Io.Writer,
        token_buf: []u8,
    ) !WsUpgrade {
        var ws_key_buf: [128]u8 = undefined;
        var ws_key_len: ?usize = null;
        var negotiated: ?proto.ProtocolVersion = null;
        var saw_valid_request = false;
        var saw_host = false;
        var saw_upgrade = false;
        var saw_connection_upgrade = false;
        var bearer_token: ?[]const u8 = null;
        var target_buf: [2048]u8 = undefined;
        var target_len: usize = 0;
        var saw_version_header = false;
        var saw_version_13 = false;
        var line_index: usize = 0;
        var total_header_bytes: usize = 0;

        while (true) {
            var hdr_line: [2048]u8 = undefined;
            var hdr_len: usize = 0;
            var terminated = false;
            while (hdr_len < hdr_line.len) {
                const b = reader.takeByte() catch return error.ProtocolError;
                hdr_line[hdr_len] = b;
                hdr_len += 1;
                if (hdr_len >= 2 and hdr_line[hdr_len - 2] == '\r' and hdr_line[hdr_len - 1] == '\n') {
                    terminated = true;
                    break;
                }
            }
            if (!terminated) return error.ProtocolError;
            total_header_bytes += hdr_len;
            if (total_header_bytes > 16 * 1024) return error.ProtocolError;
            if (hdr_len <= 2) break;
            const h = hdr_line[0 .. hdr_len - 2];
            if (line_index == 0) {
                saw_valid_request = validRelayUpgradeRequest(h);
                // Keep the request target: the `token` query parameter is the
                // auth-token fallback when no Bearer header arrives (headers
                // follow the request line, so the decision waits until the end).
                if (requestTarget(h)) |target| {
                    if (target.len > target_buf.len) return error.ProtocolError;
                    @memcpy(target_buf[0..target.len], target);
                    target_len = target.len;
                }
                line_index += 1;
                continue;
            }
            line_index += 1;
            if (httpHeaderValue(h, "host")) |value| {
                if (saw_host or value.len == 0) return error.ProtocolError;
                saw_host = true;
            } else if (httpHeaderValue(h, "upgrade")) |value| {
                saw_upgrade = saw_upgrade or httpValueContainsToken(value, "websocket");
            } else if (httpHeaderValue(h, "connection")) |value| {
                saw_connection_upgrade = saw_connection_upgrade or httpValueContainsToken(value, "upgrade");
            } else if (httpHeaderValue(h, "sec-websocket-version")) |value| {
                if (saw_version_header) return error.ProtocolError;
                saw_version_header = true;
                saw_version_13 = std.mem.eql(u8, value, "13");
            } else if (httpHeaderValue(h, "sec-websocket-key")) |value| {
                if (ws_key_len != null) return error.ProtocolError;
                if (value.len > ws_key_buf.len) return error.ProtocolError;
                @memcpy(ws_key_buf[0..value.len], value);
                ws_key_len = value.len;
            } else if (httpHeaderValue(h, "sec-websocket-protocol")) |value| {
                if (negotiateProtocol(value)) |candidate| {
                    if (negotiated == null or @intFromEnum(candidate) > @intFromEnum(negotiated.?)) {
                        negotiated = candidate;
                    }
                }
            } else if (httpHeaderValue(h, "authorization")) |value| {
                // First Bearer-scheme header wins; other schemes are skipped
                // (upstream `ClientRequest::auth_token`).
                if (bearer_token == null) {
                    if (bearerToken(value)) |token| {
                        if (token.len > token_buf.len) return error.ProtocolError;
                        @memcpy(token_buf[0..token.len], token);
                        bearer_token = token_buf[0..token.len];
                    }
                }
            }
        }

        const key_len = ws_key_len orelse return error.ProtocolError;
        const key_str = ws_key_buf[0..key_len];
        if (!saw_valid_request or !saw_host or !saw_upgrade or !saw_connection_upgrade or !saw_version_13) {
            return error.ProtocolError;
        }
        if (!validWebSocketKey(key_str)) return error.ProtocolError;
        const selected = negotiated orelse return error.ProtocolError;

        var accept_encoded: [28]u8 = undefined;
        const accept_val = ws.computeAccept(key_str, &accept_encoded);

        try writer.writeAll("HTTP/1.1 101 Switching Protocols\r\n");
        try writer.writeAll("Upgrade: websocket\r\n");
        try writer.writeAll("Connection: Upgrade\r\n");
        try writer.print("Sec-WebSocket-Accept: {s}\r\n", .{accept_val});
        try writer.print("Sec-WebSocket-Protocol: {s}\r\n", .{selected.toString()});
        try writer.writeAll("\r\n");
        try writer.flush();

        // No Bearer header: fall back to the `token` URL query parameter.
        if (bearer_token == null) {
            if (queryToken(target_buf[0..target_len])) |token| {
                if (token.len > token_buf.len) return error.ProtocolError;
                @memcpy(token_buf[0..token.len], token);
                bearer_token = token_buf[0..token.len];
            }
        }

        return .{ .version = selected, .auth_token = bearer_token };
    }

    /// Authenticates (challenge/response) and AUTHORIZES the client, but does
    /// NOT send `ServerConfirmsAuth`: the caller confirms only AFTER the
    /// connection is registered in `Clients` (see handleClient), so a client
    /// that observes the confirmation is always routable. A real Rust client
    /// sends datagrams immediately after `connect()` returns; confirming
    /// before registration opens a window where those datagrams hit a not-yet
    /// -registered destination and are silently dropped (caught by the
    /// relay_reverse_interop oracle row).
    pub fn challengeHandshake(
        self: *Server,
        reader: *std.Io.Reader,
        writer: *std.Io.Writer,
        decoder: *ws.Decoder,
        connection_id: u64,
        auth_token: ?[]const u8,
        version: proto.ProtocolVersion,
    ) !key.PublicKey {
        var challenge: [16]u8 = undefined;
        self.io.random(&challenge);

        var sc_buf: [32]u8 = undefined;
        var sc_writer = std.Io.Writer.fixed(&sc_buf);
        try handshake.encodeServerChallenge(.{ .challenge = challenge }, &sc_writer);
        try ws.writeFrame(self.io, writer, .binary, sc_writer.buffered(), false);
        try writer.flush();

        var frame_buf: [256]u8 = undefined;
        var auth_frame: ws.ReadFrameResult = undefined;
        while (true) {
            const candidate = decoder.readFrame(reader, &frame_buf, .server) catch return error.HandshakeFailed;
            switch (candidate.op) {
                .binary => {
                    auth_frame = candidate;
                    break;
                },
                .ping => {
                    ws.writeFrame(self.io, writer, .pong, candidate.payload, false) catch
                        return error.HandshakeFailed;
                    writer.flush() catch return error.HandshakeFailed;
                },
                .pong => {},
                .close => {
                    ws.writeFrame(self.io, writer, .close, candidate.payload, false) catch {};
                    writer.flush() catch {};
                    return error.HandshakeFailed;
                },
                else => return error.HandshakeFailed,
            }
        }

        const frame = handshake.decodeHandshakeFrame(auth_frame.payload) catch return error.HandshakeFailed;
        if (frame != .client_auth) return error.HandshakeFailed;

        handshake.verifyClientAuth(frame.client_auth, challenge) catch {
            var deny_buf: [64]u8 = undefined;
            var deny_writer = std.Io.Writer.fixed(&deny_buf);
            handshake.encodeServerDeniesAuth(.{ .reason = "signature invalid" }, &deny_writer) catch
                return error.HandshakeFailed;
            ws.writeFrame(self.io, writer, .binary, deny_writer.buffered(), false) catch
                return error.HandshakeFailed;
            writer.flush() catch return error.HandshakeFailed;
            return error.HandshakeFailed;
        };

        // Authenticated; now AUTHORIZE (reference: upstream
        // `authorize_with` after `serverside` verification). A denial reuses
        // the EXISTING server_denies_auth frame — "not authorized" by default
        // (bad signatures keep "signature invalid" above); no new frame.
        if (self.config.access_control) |control| {
            const decision = control.onConnect(.{
                .connection_id = connection_id,
                .endpoint_id = frame.client_auth.public_key,
                .version = version,
                .auth_token = auth_token,
            });
            switch (decision) {
                .allow => {},
                .deny => |reason_opt| {
                    const reason = reason_opt orelse "not authorized";
                    var deny_buf: [512]u8 = undefined;
                    var deny_writer = std.Io.Writer.fixed(&deny_buf);
                    handshake.encodeServerDeniesAuth(.{ .reason = reason }, &deny_writer) catch
                        return error.HandshakeFailed;
                    ws.writeFrame(self.io, writer, .binary, deny_writer.buffered(), false) catch
                        return error.HandshakeFailed;
                    writer.flush() catch return error.HandshakeFailed;
                    return error.HandshakeFailed;
                },
            }
        }

        return frame.client_auth.public_key;
    }

    fn sleepNs(io: std.Io, ns: u64) std.Io.Cancelable!void {
        return io.sleep(std.Io.Duration.fromNanoseconds(@intCast(ns)), .awake);
    }

    fn clientLoop(
        self: *Server,
        conn: *ClientConn,
        node_id: key.PublicKey,
        reader: *std.Io.Reader,
        frame_buf: []u8,
        decoder: *ws.Decoder,
    ) !void {
        while (conn.isAlive()) {
            const result = decoder.readFrame(reader, frame_buf, .server) catch {
                conn.shutdown();
                return;
            };

            if (result.op == .close) {
                if (conn.enqueueClose(result.payload) != .accepted) {
                    conn.shutdown();
                    return;
                }
                // Writer (or server shutdown) sets `done_event` after the
                // terminal close frame is sent: no 1 ms polling wait.
                conn.done_event.waitUncancelable(conn.io);
                return;
            }
            if (result.op == .ping) {
                if (conn.enqueueWsPong(result.payload) != .accepted) {
                    conn.shutdown();
                    return;
                }
                continue;
            }
            if (result.op == .pong) continue;
            if (result.op != .binary) continue;

            // Per-connection receive rate limit: throttle (sleep), never drop
            // or disconnect (upstream `server/streams.rs` Bucket semantics).
            self.rxThrottle(conn, result.payload.len);

            const msg = proto.decodeClientToRelay(result.payload, conn.version) catch return;
            switch (msg) {
                .datagram => |d| {
                    _ = self.metrics.send_packets_recv.fetchAdd(1, .monotonic);
                    _ = self.metrics.bytes_recv.fetchAdd(d.datagrams.contents.len, .monotonic);
                    self.forwardDatagram(node_id, d.dst, .{
                        .datagram = .{
                            .src = node_id,
                            .datagrams = d.datagrams,
                        },
                    }, d.datagrams.contents.len);
                },
                .datagram_batch => |d| {
                    _ = self.metrics.send_packets_recv.fetchAdd(1, .monotonic);
                    _ = self.metrics.bytes_recv.fetchAdd(d.datagrams.contents.len, .monotonic);
                    self.forwardDatagram(node_id, d.dst, .{
                        .datagram_batch = .{
                            .src = node_id,
                            .datagrams = d.datagrams,
                        },
                    }, d.datagrams.contents.len);
                },
                .ping => |p| {
                    _ = self.metrics.got_ping.fetchAdd(1, .monotonic);
                    if (conn.enqueueRelay(.{ .pong = p }, .control) != .accepted) {
                        conn.shutdown();
                        return;
                    }
                    _ = self.metrics.sent_pong.fetchAdd(1, .monotonic);
                },
                .pong => |p| {
                    conn.clearKeepalivePing(p);
                },
            }
        }
    }

    /// Token-bucket throttle for the per-connection receive rate limit.
    /// Called only from clientLoop (the bucket's owning thread).
    fn rxThrottle(self: *Server, conn: *ClientConn, cost: u64) void {
        if (conn.rx_rate_bytes == 0) return;
        const now_ts = std.Io.Clock.now(.awake, self.io).nanoseconds;
        const now: i64 = if (now_ts <= 0) 0 else @intCast(now_ts);
        const elapsed: u64 = @intCast(@max(now - conn.rx_last_refill_ns, 0));
        const refill: u64 = @intCast(@divTrunc(@as(u128, elapsed) * conn.rx_rate_bytes, std.time.ns_per_s));
        conn.rx_tokens = @min(conn.rx_tokens + @as(i64, @intCast(refill)), @as(i64, conn.rx_burst_bytes));
        conn.rx_last_refill_ns = now;
        if (conn.rx_tokens >= 0 and @as(u64, @intCast(conn.rx_tokens)) >= cost) {
            conn.rx_tokens -= @intCast(cost);
            return;
        }
        const deficit: u64 = cost - @as(u64, @intCast(@max(conn.rx_tokens, 0)));
        conn.rx_tokens = 0;
        _ = self.metrics.bytes_rx_ratelimited_total.fetchAdd(cost, .monotonic);
        if (!conn.rx_limited_once) {
            conn.rx_limited_once = true;
            _ = self.metrics.conns_rx_ratelimited_total.fetchAdd(1, .monotonic);
            // e68dbda9: emit Status::RateLimited (wire 0d 02) ONCE per
            // connection at the first throttle transition. enqueueStatus is
            // try-send / backpressure-safe and V1-downgrades to Health.
            _ = conn.enqueueStatus(.rate_limited);
        }
        const wait_ns: u64 = @intCast(@divTrunc(@as(u128, deficit) * std.time.ns_per_s, conn.rx_rate_bytes));
        self.io.sleep(std.Io.Duration.fromNanoseconds(wait_ns), .awake) catch {};
        const end_ts = std.Io.Clock.now(.awake, self.io).nanoseconds;
        conn.rx_last_refill_ns = if (end_ts <= 0) 0 else @intCast(end_ts);
    }

    fn forwardDatagram(
        self: *Server,
        src: key.PublicKey,
        dst: key.PublicKey,
        msg: proto.RelayToClientMsg,
        payload_len: usize,
    ) void {
        switch (self.clients.sendFromTo(src, dst, msg)) {
            .accepted => {
                _ = self.metrics.send_packets_sent.fetchAdd(1, .monotonic);
                _ = self.metrics.bytes_sent.fetchAdd(payload_len, .monotonic);
            },
            else => _ = self.metrics.send_packets_dropped.fetchAdd(1, .monotonic),
        }
    }
};

fn validRelayUpgradeRequest(line: []const u8) bool {
    var fields = std.mem.splitScalar(u8, line, ' ');
    const method = fields.next() orelse return false;
    const target = fields.next() orelse return false;
    const version = fields.next() orelse return false;
    if (fields.next() != null) return false;
    const valid_target = std.mem.eql(u8, target, "/relay") or
        std.mem.startsWith(u8, target, "/relay?");
    return std.mem.eql(u8, method, "GET") and valid_target and
        std.mem.eql(u8, version, "HTTP/1.1");
}

/// The request target (second field) of an HTTP request line, or null.
fn requestTarget(line: []const u8) ?[]const u8 {
    var fields = std.mem.splitScalar(u8, line, ' ');
    _ = fields.next() orelse return null;
    return fields.next();
}

/// The token of a `Bearer`-scheme Authorization header value (scheme matched
/// case-insensitively; reference: upstream `ClientRequest::auth_token`).
fn bearerToken(value: []const u8) ?[]const u8 {
    const space = std.mem.indexOfScalar(u8, value, ' ') orelse return null;
    if (!std.ascii.eqlIgnoreCase(value[0..space], "bearer")) return null;
    const token = std.mem.trim(u8, value[space + 1 ..], " \t");
    if (token.len == 0) return null;
    return token;
}

/// The raw value of the `token` query parameter in a request target
/// (`/relay?token=abc&x=y`), or null. Not percent-decoded (see WsUpgrade).
fn queryToken(target: []const u8) ?[]const u8 {
    const query = target[std.mem.indexOfScalar(u8, target, '?') orelse return null ..][1..];
    var pairs = std.mem.splitScalar(u8, query, '&');
    while (pairs.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse continue;
        if (std.mem.eql(u8, pair[0..eq], "token")) {
            const token = pair[eq + 1 ..];
            if (token.len == 0) return null;
            return token;
        }
    }
    return null;
}

fn httpHeaderValue(line: []const u8, name: []const u8) ?[]const u8 {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return null;
    if (!std.ascii.eqlIgnoreCase(line[0..colon], name)) return null;
    return std.mem.trim(u8, line[colon + 1 ..], " \t");
}

fn httpValueContainsToken(value: []const u8, token: []const u8) bool {
    var tokens = std.mem.splitScalar(u8, value, ',');
    while (tokens.next()) |candidate| {
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, candidate, " \t"), token)) return true;
    }
    return false;
}

fn negotiateProtocol(value: []const u8) ?proto.ProtocolVersion {
    var selected: ?proto.ProtocolVersion = null;
    var tokens = std.mem.splitScalar(u8, value, ',');
    while (tokens.next()) |candidate| {
        const token = std.mem.trim(u8, candidate, " \t");
        const version = proto.ProtocolVersion.fromString(token) orelse continue;
        if (selected == null or @intFromEnum(version) > @intFromEnum(selected.?)) {
            selected = version;
        }
    }
    return selected;
}

fn validWebSocketKey(value: []const u8) bool {
    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(value) catch return false;
    if (decoded_len != 16) return false;
    var decoded: [16]u8 = undefined;
    std.base64.standard.Decoder.decode(&decoded, value) catch return false;
    return true;
}

const testing = std.testing;

test "Server struct compiles" {
    _ = Server;
    _ = ServerConfig;
    _ = Clients;
    _ = ClientConn;
    _ = ws;
}

fn readProcessThreadCount(allocator: std.mem.Allocator, io: std.Io) !usize {
    _ = allocator;
    _ = io;
    const fd_raw = std.os.linux.open("/proc/self/status", .{}, 0);
    const fd_signed: isize = @bitCast(fd_raw);
    if (fd_signed < 0) return error.ThreadCountUnavailable;
    const fd: i32 = @intCast(fd_raw);
    defer _ = std.os.linux.close(fd);
    var buf: [2048]u8 = undefined;
    const rc = std.os.linux.read(fd, &buf, buf.len);
    if (std.os.linux.errno(rc) != .SUCCESS) return error.ThreadCountUnavailable;
    const n: usize = @intCast(rc);
    const status = buf[0..n];
    var lines = std.mem.splitScalar(u8, status, '\n');
    while (lines.next()) |line| {
        if (std.mem.startsWith(u8, line, "Threads:")) {
            const value = std.mem.trim(u8, line["Threads:".len..], " \t\r");
            return std.fmt.parseInt(usize, value, 10);
        }
    }
    return error.ThreadCountUnavailable;
}

test "relay steady-state thread count is independent of keepalive/preauth threads" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }
    io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    const baseline = try readProcessThreadCount(testing.allocator, io);

    const n = 16;
    var fds: [n]i32 = undefined;
    var opened: usize = 0;
    defer while (opened > 0) {
        opened -= 1;
        _ = std.os.linux.close(fds[opened]);
    };
    for (0..n) |i| {
        var seed: [32]u8 = .{0xEE} ** 32;
        std.mem.writeInt(u64, seed[0..8], i, .little);
        const sk = key.SecretKey.fromBytes(seed);
        fds[i] = try connectTcp(port);
        opened = i + 1;
        try doWsUpgradeRaw(fds[i]);
        try doClientHandshakeRaw(fds[i], sk);
    }

    const held = try readProcessThreadCount(testing.allocator, io);
    const delta = if (held > baseline) held - baseline else 0;
    // After removing the per-connection keepalive + preauth watchdog threads,
    // steady state holds only the handler + writer threads per connection.
    // (Base adds a keepalive thread too -> ~3N.)
    try testing.expect(delta <= 2 * n);

    // Close everything and let the handlers/writers drain: no thread left behind.
    for (0..n) |i| _ = std.os.linux.close(fds[i]);
    opened = 0;
    var waits: usize = 0;
    while (waits < 500 and (server.clients.count() != 0 or server.active_handlers.load(.acquire) != 0)) : (waits += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    const after = try readProcessThreadCount(testing.allocator, io);
    try testing.expect(after <= baseline);
}

test "relay admission waiting does not poll" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
    });
    defer server.deinit();

    // Make the next reservation ticket ineligible: ticket - completed == MAX_CLIENTS.
    server.next_handler_ticket.store(MAX_CLIENTS, .release);
    const polls_before = TestHooks.admission_poll_count.load(.monotonic);

    const WaitCtx = struct {
        server: *Server,
        done: *std.atomic.Value(bool),
        admitted: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            ctx.server.reserveHandlerSlot() catch {
                ctx.done.store(true, .release);
                return;
            };
            ctx.admitted.store(true, .release);
            ctx.done.store(true, .release);
        }
    };
    const m = 4;
    var done_flags: [m]std.atomic.Value(bool) = undefined;
    var admitted_flags: [m]std.atomic.Value(bool) = undefined;
    var ctxs: [m]WaitCtx = undefined;
    var threads: [m]std.Thread = undefined;
    var spawned: usize = 0;
    var threads_joined = false;
    // Error-path-safe teardown: if a spawn below fails, wake and join the
    // already-spawned admission waiters before `defer server.deinit()`
    // (registered earlier, so it runs later) tears the Server down.
    defer if (!threads_joined) {
        server.initiateShutdown();
        for (threads[0..spawned]) |t| t.join();
    };
    for (0..m) |i| {
        done_flags[i] = .init(false);
        admitted_flags[i] = .init(false);
        ctxs[i] = .{ .server = &server, .done = &done_flags[i], .admitted = &admitted_flags[i] };
        threads[i] = try std.Thread.spawn(.{}, WaitCtx.run, .{&ctxs[i]});
        spawned = i + 1;
    }

    io.sleep(std.Io.Duration.fromMilliseconds(220), .awake) catch {};
    var admitted_early = false;
    for (0..m) |i| {
        if (admitted_flags[i].load(.acquire)) admitted_early = true;
    }

    // Shutdown must wake every waiting admission (condition wait/no busy poll).
    server.initiateShutdown();
    for (0..m) |i| threads[i].join();
    threads_joined = true;
    var all_done = true;
    for (0..m) |i| {
        if (!done_flags[i].load(.acquire)) all_done = false;
    }
    try testing.expect(!admitted_early);
    try testing.expect(all_done);

    const polls = TestHooks.admission_poll_count.load(.monotonic) - polls_before;
    try testing.expectEqual(@as(usize, 0), polls);
}

test "outbound queue is bounded drop-newest FIFO with owned cleanup" {
    var queue = try OutboundQueue.init(testing.allocator, testing.io, 2);
    defer queue.deinit();

    try testing.expectEqual(EnqueueResult.accepted, queue.enqueueOwned(.packet, .{
        .op = .binary,
        .payload = try testing.allocator.dupe(u8, "one"),
    }));
    try testing.expectEqual(EnqueueResult.accepted, queue.enqueueOwned(.packet, .{
        .op = .binary,
        .payload = try testing.allocator.dupe(u8, "two"),
    }));
    try testing.expectEqual(EnqueueResult.full, queue.enqueueOwned(.packet, .{
        .op = .binary,
        .payload = try testing.allocator.dupe(u8, "dropped"),
    }));

    try testing.expectEqual(@as(usize, 2), queue.accepted.load(.monotonic));
    try testing.expectEqual(@as(usize, 1), queue.dropped_full.load(.monotonic));
    try testing.expectEqual(@as(usize, 2), queue.high_water.load(.monotonic));

    const first = queue.tryTake().?;
    defer testing.allocator.free(first.payload);
    const second = queue.tryTake().?;
    defer testing.allocator.free(second.payload);
    try testing.expectEqualStrings("one", first.payload);
    try testing.expectEqualStrings("two", second.payload);
    try testing.expect(queue.tryTake() == null);
}

test "outbound queue preserves packet-before-control actor ordering" {
    var queue = try OutboundQueue.init(testing.allocator, testing.io, 1);
    defer queue.deinit();

    try testing.expectEqual(EnqueueResult.accepted, queue.enqueueOwned(.control, .{
        .op = .binary,
        .payload = try testing.allocator.dupe(u8, "endpoint-gone"),
    }));
    try testing.expectEqual(EnqueueResult.accepted, queue.enqueueOwned(.packet, .{
        .op = .binary,
        .payload = try testing.allocator.dupe(u8, "accepted-packet"),
    }));

    const packet = queue.tryTake().?;
    defer testing.allocator.free(packet.payload);
    const control = queue.tryTake().?;
    defer testing.allocator.free(control.payload);
    try testing.expectEqualStrings("accepted-packet", packet.payload);
    try testing.expectEqualStrings("endpoint-gone", control.payload);
}

test "outbound relay frame owns bytes borrowed from the reader buffer" {
    var queue = try OutboundQueue.init(testing.allocator, testing.io, 1);
    defer queue.deinit();

    const src = key.SecretKey.fromBytes(.{0x61} ** 32).public();
    var borrowed = [_]u8{ 1, 2, 3, 4 };
    const frame = try encodeRelayFrame(testing.allocator, .{ .datagram = .{
        .src = src,
        .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = &borrowed },
    } });
    try testing.expectEqual(EnqueueResult.accepted, queue.enqueueOwned(.packet, frame));
    @memset(&borrowed, 0xff);

    const owned = queue.tryTake().?;
    defer testing.allocator.free(owned.payload);
    const decoded = try proto.decodeRelayToClient(owned.payload, .v2);
    try testing.expect(decoded == .datagram);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4 }, decoded.datagram.datagrams.contents);
}

test "outbound terminal frame drops backlog and closes future enqueue" {
    var queue = try OutboundQueue.init(testing.allocator, testing.io, 2);
    defer queue.deinit();

    try testing.expectEqual(EnqueueResult.accepted, queue.enqueueOwned(.packet, .{
        .op = .binary,
        .payload = try testing.allocator.dupe(u8, "backlog"),
    }));
    try testing.expectEqual(EnqueueResult.accepted, queue.enqueueTerminal(.{
        .op = .close,
        .payload = try testing.allocator.dupe(u8, "terminal"),
    }));

    const terminal = queue.tryTake().?;
    defer testing.allocator.free(terminal.payload);
    try testing.expect(terminal.close_after);
    try testing.expectEqualStrings("terminal", terminal.payload);
    try testing.expect(queue.tryTake() == null);
    try testing.expectEqual(EnqueueResult.closed, queue.enqueueOwned(.packet, .{
        .op = .binary,
        .payload = try testing.allocator.dupe(u8, "late"),
    }));
    try testing.expectEqual(@as(usize, 1), queue.dropped_closed.load(.monotonic));
}

test "write timeout deadline is disabled at zero and expires at its boundary" {
    try testing.expect(!writeDeadlineExpired(0, std.math.maxInt(u64)));
    try testing.expect(!writeDeadlineExpired(101, 100));
    try testing.expect(writeDeadlineExpired(101, 101));
    try testing.expect(writeDeadlineExpired(101, 102));
}

test "handler admission tickets are bounded and released fairly" {
    try testing.expect(handlerTicketEligible(MAX_CLIENTS - 1, 0));
    try testing.expect(!handlerTicketEligible(MAX_CLIENTS, 0));
    try testing.expect(handlerTicketEligible(MAX_CLIENTS, 1));
    try testing.expect(!handlerTicketEligible(MAX_CLIENTS + 1, 1));
    try testing.expect(handlerTicketEligible(std.math.maxInt(u64), std.math.maxInt(u64)));
    try testing.expect(handlerTicketEligible(0, std.math.maxInt(u64)));
    try testing.expect(!handlerTicketEligible(MAX_CLIENTS - 1, std.math.maxInt(u64)));
}

test "server rejects invalid bounded-resource configuration" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    try testing.expectError(error.InvalidTlsConfig, Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "cert.pem",
    }));
    try testing.expectError(error.InvalidTlsConfig, Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_key_path = "key.pem",
    }));
    try testing.expectError(error.InvalidPreauthTimeout, Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .preauth_timeout_ns = 0,
    }));
    try testing.expectError(error.InvalidOutboundQueueDepth, Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .outbound_queue_depth = 0,
    }));
    try testing.expectError(error.InvalidWriteTimeout, Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .write_timeout_ns = 0,
    }));
}

test "websocket server HTTP helpers require exact request, tokens, key, and protocol" {
    try testing.expect(validRelayUpgradeRequest("GET /relay HTTP/1.1"));
    try testing.expect(validRelayUpgradeRequest("GET /relay?token=abc HTTP/1.1"));
    try testing.expect(!validRelayUpgradeRequest("POST /relay HTTP/1.1"));
    try testing.expect(!validRelayUpgradeRequest("GET /other HTTP/1.1"));
    try testing.expect(httpValueContainsToken("keep-alive, Upgrade", "upgrade"));
    try testing.expect(!httpValueContainsToken("not-an-upgrade", "upgrade"));
    try testing.expectEqual(proto.ProtocolVersion.v2, negotiateProtocol("iroh-relay-v1, iroh-relay-v2").?);
    try testing.expect(negotiateProtocol("evil-iroh-relay-v2") == null);
    try testing.expect(validWebSocketKey("dGhlIHNhbXBsZSBub25jZQ=="));
    try testing.expect(!validWebSocketKey("not-base64"));
}

test "websocket upgrade merges list headers and rejects duplicate singletons or missing Host" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
    });
    defer server.deinit();

    const accepted =
        "GET /relay HTTP/1.1\r\n" ++
        "Host: example.test\r\n" ++
        "Upgrade: h2c\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: keep-alive\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Version: 13\r\n" ++
        "Sec-WebSocket-Protocol: iroh-relay-v1\r\n" ++
        "Sec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n";
    var accepted_reader = std.Io.Reader.fixed(accepted);
    var accepted_output: std.Io.Writer.Allocating = .init(testing.allocator);
    defer accepted_output.deinit();
    var accepted_token_buf: [MAX_AUTH_TOKEN_BYTES]u8 = undefined;
    const accepted_upgrade = try server.wsServerUpgrade(&accepted_reader, &accepted_output.writer, &accepted_token_buf);
    try testing.expectEqual(proto.ProtocolVersion.v2, accepted_upgrade.version);
    try testing.expect(accepted_upgrade.auth_token == null);

    const duplicate_key =
        "GET /relay HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n";
    var duplicate_key_reader = std.Io.Reader.fixed(duplicate_key);
    var rejected_output: std.Io.Writer.Allocating = .init(testing.allocator);
    defer rejected_output.deinit();
    var rejected_token_buf: [MAX_AUTH_TOKEN_BYTES]u8 = undefined;
    try testing.expectError(error.ProtocolError, server.wsServerUpgrade(&duplicate_key_reader, &rejected_output.writer, &rejected_token_buf));

    const duplicate_version =
        "GET /relay HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" ++
        "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n";
    var duplicate_version_reader = std.Io.Reader.fixed(duplicate_version);
    try testing.expectError(error.ProtocolError, server.wsServerUpgrade(&duplicate_version_reader, &rejected_output.writer, &rejected_token_buf));

    const missing_host =
        "GET /relay HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n" ++
        "Sec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n";
    var missing_host_reader = std.Io.Reader.fixed(missing_host);
    try testing.expectError(error.ProtocolError, server.wsServerUpgrade(&missing_host_reader, &rejected_output.writer, &rejected_token_buf));
}

test "invalid relay signature receives denial before close" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
    });
    defer server.deinit();
    const port = server.localAddress().getPort();

    const handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});
    defer handler.join();

    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);
    try doWsUpgradeRaw(fd);

    var frame_buf: [256]u8 = undefined;
    const challenge_frame = try readWsFrame(fd, &frame_buf);
    try testing.expectEqual(ws.OpCode.binary, challenge_frame.op);
    const challenge = try handshake.decodeHandshakeFrame(challenge_frame.payload);
    try testing.expect(challenge == .server_challenge);

    const sk = key.SecretKey.fromBytes(.{0x71} ** 32);
    const auth = handshake.clientAuthFor(sk, .{0x99} ** 16);
    var auth_buf: [128]u8 = undefined;
    var auth_writer = std.Io.Writer.fixed(&auth_buf);
    try handshake.encodeClientAuth(auth, &auth_writer);
    try writeWsFrame(fd, auth_writer.buffered(), true);

    const denial_frame = try readWsFrame(fd, &frame_buf);
    const denial = try handshake.decodeHandshakeFrame(denial_frame.payload);
    try testing.expect(denial == .server_denies_auth);
    try testing.expectEqualStrings("signature invalid", denial.server_denies_auth.reason);
}

test "server echoes a valid WebSocket close through the outbound writer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
    });
    defer server.deinit();
    const port = server.localAddress().getPort();

    const handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});
    defer handler.join();

    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);
    try doWsUpgradeRaw(fd);
    try doClientHandshakeRaw(fd, key.SecretKey.fromBytes(.{0x72} ** 32));

    const normal_close = [_]u8{ 0x03, 0xe8 };
    try writeWsFrameOp(fd, .close, &normal_close, true);
    var frame_buf: [16]u8 = undefined;
    const echoed = try readWsFrame(fd, &frame_buf);
    try testing.expectEqual(ws.OpCode.close, echoed.op);
    try testing.expectEqualSlices(u8, &normal_close, echoed.payload);
}

test "server preserves fragmented auth and relay messages across interleaved WebSocket ping" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
    });
    defer server.deinit();
    const port = server.localAddress().getPort();

    const handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});
    defer handler.join();

    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);
    try doWsUpgradeRaw(fd);

    var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    const challenge_frame = try readWsFrame(fd, &frame_buf);
    const challenge = try handshake.decodeHandshakeFrame(challenge_frame.payload);
    try testing.expect(challenge == .server_challenge);

    const sk = key.SecretKey.fromBytes(.{0x73} ** 32);
    const auth = handshake.clientAuthFor(sk, challenge.server_challenge.challenge);
    var auth_buf: [256]u8 = undefined;
    var auth_writer = std.Io.Writer.fixed(&auth_buf);
    try handshake.encodeClientAuth(auth, &auth_writer);
    const encoded_auth = auth_writer.buffered();
    const auth_split = encoded_auth.len / 2;
    try writeWsFragment(fd, false, .binary, encoded_auth[0..auth_split], true);
    try writeWsFrameOp(fd, .ping, "preauth-control", true);
    const preauth_pong = try readWsFrame(fd, &frame_buf);
    try testing.expectEqual(ws.OpCode.pong, preauth_pong.op);
    try testing.expectEqualStrings("preauth-control", preauth_pong.payload);
    try writeWsFragment(fd, true, .continuation, encoded_auth[auth_split..], true);

    const confirm_frame = try readWsFrame(fd, &frame_buf);
    const confirm = try handshake.decodeHandshakeFrame(confirm_frame.payload);
    try testing.expect(confirm == .server_confirms_auth);

    const relay_ping = [_]u8{ 0, 1, 2, 3, 4, 5, 6, 7 };
    var ping_buf: [32]u8 = undefined;
    var ping_writer = std.Io.Writer.fixed(&ping_buf);
    try proto.encodeClientToRelay(.{ .ping = relay_ping }, &ping_writer);
    const encoded_ping = ping_writer.buffered();
    const ping_split = encoded_ping.len / 2;
    try writeWsFragment(fd, false, .binary, encoded_ping[0..ping_split], true);
    try writeWsFrameOp(fd, .ping, "active-control", true);
    const active_pong = try readWsFrame(fd, &frame_buf);
    try testing.expectEqual(ws.OpCode.pong, active_pong.op);
    try testing.expectEqualStrings("active-control", active_pong.payload);
    try writeWsFragment(fd, true, .continuation, encoded_ping[ping_split..], true);

    const relay_pong_frame = try readWsFrame(fd, &frame_buf);
    const relay_pong = try proto.decodeRelayToClient(relay_pong_frame.payload, .v2);
    try testing.expect(relay_pong == .pong);
    try testing.expectEqual(relay_ping, relay_pong.pong);

    const normal_close = [_]u8{ 0x03, 0xe8 };
    try writeWsFrameOp(fd, .close, &normal_close, true);
    const echoed = try readWsFrame(fd, &frame_buf);
    try testing.expectEqual(ws.OpCode.close, echoed.op);
}

test "client state duplicate removal is exact and active promotion is LIFO" {
    var physical: [3]ClientConn = undefined;
    const c1 = &physical[0];
    const c2 = &physical[1];
    const c3 = &physical[2];
    var state: ClientState = .{ .active = c1 };
    defer state.deinit(testing.allocator);

    const destination = key.SecretKey.fromBytes(.{0x74} ** 32).public();
    try state.sent_to.append(testing.allocator, destination);
    try testing.expectEqual(c1, (try state.replaceActive(testing.allocator, c2)).old);
    try testing.expectEqual(c2, (try state.replaceActive(testing.allocator, c3)).old);
    try testing.expectEqualSlices(*ClientConn, &.{ c1, c2 }, state.inactive.items);

    try testing.expect(state.removeConnection(c1) == .inactive_removed);
    try testing.expectEqualSlices(*ClientConn, &.{c2}, state.inactive.items);
    const promoted = state.removeConnection(c3);
    try testing.expect(promoted == .promoted);
    try testing.expectEqual(c2, promoted.promoted);
    try testing.expectEqual(c2, state.active);
    try testing.expectEqualSlices(key.PublicKey, &.{destination}, state.sent_to.items);
    try testing.expect(state.removeConnection(c2) == .final);
}

test "server deinit interrupts and joins long-lived preauth handler" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .preauth_timeout_ns = 60 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();

    const handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});

    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);
    try Server.sleepNs(io, 20 * std.time.ns_per_ms);
    server.deinit();
    handler.join();
    try testing.expect(waitForPeerClose(fd, 1000));
}

/// Test-only allocator wrapper that fails exactly the next raw allocation
/// once armed (one-shot, consumed by the next allocation through it).
const FailNextAlloc = struct {
    parent: std.mem.Allocator,
    fail_next: std.atomic.Value(bool) = .init(false),

    fn allocator(self: *FailNextAlloc) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn arm(self: *FailNextAlloc) void {
        self.fail_next.store(true, .release);
    }

    fn disarm(self: *FailNextAlloc) void {
        self.fail_next.store(false, .release);
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *FailNextAlloc = @ptrCast(@alignCast(ctx));
        if (self.fail_next.swap(false, .acq_rel)) return null;
        return self.parent.rawAlloc(len, alignment, ret_addr);
    }

    fn resize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *FailNextAlloc = @ptrCast(@alignCast(ctx));
        return self.parent.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *FailNextAlloc = @ptrCast(@alignCast(ctx));
        return self.parent.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *FailNextAlloc = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, alignment, ret_addr);
    }
};

test "relay preauth deadline registration failure closes the connection and releases the handler slot" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var fail_next = FailNextAlloc{ .parent = testing.allocator };
    var server = try Server.init(fail_next.allocator(), io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .preauth_timeout_ns = 60 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }
    io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};

    // Fail exactly the next allocation made through the Server allocator. The
    // first such allocation after accept is the timer's `preauth.append` in
    // `addPreauth`; on the reviewed tree that failure is swallowed, so the
    // handler continues into the blocking handshake with no preauth deadline
    // and holds its handler slot until the peer closes.
    fail_next.arm();

    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);

    const closed = waitForPeerClose(fd, 2000);
    var slot_freed = false;
    var waits: usize = 0;
    while (waits < 400) : (waits += 1) {
        // The accept loop holds one reservation while blocked in accept; the
        // preauth handler is the only other slot.
        if (server.active_handlers.load(.acquire) <= 1) {
            slot_freed = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    fail_next.disarm();
    if (!closed) return error.PreauthRegistrationFailureLeftConnectionOpen;
    if (!slot_freed) return error.PreauthRegistrationFailureHeldHandlerSlot;
}

test "server deinit interrupts a blocked accept reservation" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
    });

    const acceptor = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    var joined = false;
    var deinited = false;
    defer {
        if (!deinited) server.deinit();
        if (!joined) acceptor.join();
    }

    for (0..100) |_| {
        if (server.active_handlers.load(.acquire) == 1) break;
        try Server.sleepNs(io, std.time.ns_per_ms);
    }
    try testing.expectEqual(@as(u64, 1), server.active_handlers.load(.acquire));
    server.deinit();
    deinited = true;
    acceptor.join();
    joined = true;
    try testing.expectEqual(@as(u64, 0), server.active_handlers.load(.acquire));
}

test "acceptAndSpawn closes accepted stream when handler thread spawn fails" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
    });
    defer server.deinit();
    const port = server.localAddress().getPort();

    failNextHandlerSpawnForTest();
    var saw_error = std.atomic.Value(bool).init(false);
    const handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server, saw: *std.atomic.Value(bool)) void {
            srv.acceptAndSpawn() catch {
                saw.store(true, .release);
                return;
            };
        }
    }.run, .{ &server, &saw_error });

    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);

    handler.join();
    try testing.expect(saw_error.load(.acquire));
    try testing.expect(waitForPeerClose(fd, 1000));
}

test "idle preauth connection is closed after timeout" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .preauth_timeout_ns = 50 * std.time.ns_per_ms,
    });
    defer server.deinit();
    const port = server.localAddress().getPort();

    const handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});

    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);

    handler.join();
    try testing.expect(waitForPeerClose(fd, 1000));
}

test "keepalive: responding client stays alive, non-responding client is dropped" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    const ka_interval: u64 = 200 * std.time.ns_per_ms;
    const ka_jitter: u64 = 0;
    const ka_pong_timeout: u64 = 100 * std.time.ns_per_ms;

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = ka_interval,
        .keepalive_jitter_ns = ka_jitter,
        .pong_timeout_ns = ka_pong_timeout,
    });

    const port = server.localAddress().getPort();

    var watchdog_done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            var wd_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            for (0..300) |_| {
                wd_io.io().sleep(std.Io.Duration.fromMilliseconds(100), .real) catch {};
                if (done.load(.acquire)) {
                    return;
                }
            }
            std.debug.panic("keepalive test watchdog timeout (30s)", .{});
        }
    }.run, .{&watchdog_done});
    defer {
        watchdog_done.store(true, .release);
        watchdog.join();
    }

    const sk_good = key.SecretKey.fromBytes(.{11} ** 32);
    const pub_good = sk_good.public();
    const sk_bad = key.SecretKey.fromBytes(.{22} ** 32);
    const pub_bad = sk_bad.public();

    const good_handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});

    const fd_good = try connectTcp(port);
    try doWsUpgradeRaw(fd_good);
    try doClientHandshakeRaw(fd_good, sk_good);

    var good_pong_sent = std.atomic.Value(bool).init(false);
    const good_reader = try std.Thread.spawn(.{}, struct {
        fn run(fd: i32, pong_sent: *std.atomic.Value(bool)) void {
            var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
            while (true) {
                const result = readWsFrame(fd, &frame_buf) catch return;
                if (result.op == .close) return;
                if (result.op != .binary) continue;
                const msg = proto.decodeRelayToClient(result.payload, .v2) catch continue;
                if (msg == .ping) {
                    var pong_buf: [16]u8 = undefined;
                    var pw = std.Io.Writer.fixed(&pong_buf);
                    proto.encodeClientToRelay(.{ .pong = msg.ping }, &pw) catch return;
                    writeWsFrame(fd, pw.buffered(), true) catch return;
                    pong_sent.store(true, .release);
                    return;
                }
            }
        }
    }.run, .{ fd_good, &good_pong_sent });

    const bad_handler = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});

    const fd_bad = try connectTcp(port);
    try doWsUpgradeRaw(fd_bad);
    try doClientHandshakeRaw(fd_bad, sk_bad);

    try testing.expect(waitForClientState(io, &server.clients, pub_good, true, 500 * std.time.ns_per_ms));
    try testing.expect(waitForClientState(io, &server.clients, pub_bad, true, 500 * std.time.ns_per_ms));
    try testing.expect(waitForAtomicBool(io, &good_pong_sent, true, 1000 * std.time.ns_per_ms));
    try testing.expect(waitForClientState(io, &server.clients, pub_bad, false, 1000 * std.time.ns_per_ms));
    try testing.expect(server.clients.contains(pub_good));

    _ = std.os.linux.close(fd_good);
    _ = std.os.linux.close(fd_bad);

    good_reader.join();
    good_handler.join();
    bad_handler.join();

    server.deinit();
}

test "F3 duplicate endpoint reconnect preserves new active connection and notifies old connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();

    var watchdog_done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            var wd_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            for (0..150) |_| {
                wd_io.io().sleep(std.Io.Duration.fromMilliseconds(100), .real) catch {};
                if (done.load(.acquire)) return;
            }
            std.debug.panic("duplicate endpoint test watchdog timeout (15s)", .{});
        }
    }.run, .{&watchdog_done});
    defer {
        watchdog_done.store(true, .release);
        watchdog.join();
    }

    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) {
                srv.acceptAndSpawn() catch {};
            }
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }
    io.sleep(std.Io.Duration.fromMilliseconds(50), .real) catch {};

    const sk_a = key.SecretKey.fromBytes(.{33} ** 32);
    const pub_a = sk_a.public();
    const sk_b = key.SecretKey.fromBytes(.{44} ** 32);
    const pub_b = sk_b.public();
    const sk_v1 = key.SecretKey.fromBytes(.{55} ** 32);

    const fd_v1_old = try connectTcp(port);
    defer _ = std.os.linux.close(fd_v1_old);
    try doWsUpgradeRawProtocol(fd_v1_old, "iroh-relay-v1");
    try doClientHandshakeRaw(fd_v1_old, sk_v1);
    const fd_v1_new = try connectTcp(port);
    defer _ = std.os.linux.close(fd_v1_new);
    try doWsUpgradeRawProtocol(fd_v1_new, "iroh-relay-v1");
    try doClientHandshakeRaw(fd_v1_new, sk_v1);
    var v1_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    const v1_frame = try readWsFrame(fd_v1_old, &v1_buf);
    try testing.expectEqual(ws.OpCode.binary, v1_frame.op);
    const v1_msg = try proto.decodeRelayToClient(v1_frame.payload, .v1);
    try testing.expect(v1_msg == .health);
    try testing.expectEqualStrings(
        "Another endpoint connected with the same endpoint id. No more messages will be received.",
        v1_msg.health,
    );
    const normal_close = [_]u8{ 0x03, 0xe8 };
    try writeWsFrameOp(fd_v1_new, .close, &normal_close, true);
    const v1_new_close = try readWsFrame(fd_v1_new, &v1_buf);
    try testing.expectEqual(ws.OpCode.close, v1_new_close.op);
    const v1_healthy_frame = try readWsFrame(fd_v1_old, &v1_buf);
    const v1_healthy = try proto.decodeRelayToClient(v1_healthy_frame.payload, .v1);
    try testing.expect(v1_healthy == .health);
    try testing.expectEqualStrings(
        "The connection is healthy and has recovered from previous problems",
        v1_healthy.health,
    );

    const fd_b = try connectTcp(port);
    defer _ = std.os.linux.close(fd_b);
    try doWsUpgradeRaw(fd_b);
    try doClientHandshakeRaw(fd_b, sk_b);

    var current_a = try connectTcp(port);
    try doWsUpgradeRaw(current_a);
    try doClientHandshakeRaw(current_a, sk_a);
    defer _ = std.os.linux.close(current_a);

    for (0..16) |cycle| {
        const old_a = current_a;
        current_a = try connectTcp(port);
        try doWsUpgradeRaw(current_a);
        try doClientHandshakeRaw(current_a, sk_a);

        var status_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
        const status_frame = try readWsFrame(old_a, &status_buf);
        try testing.expectEqual(ws.OpCode.binary, status_frame.op);
        const status_msg = try proto.decodeRelayToClient(status_frame.payload, .v2);
        try testing.expect(status_msg == .status);
        try testing.expectEqual(proto.Status.same_endpoint_id_connected, status_msg.status);
        _ = std.os.linux.close(old_a);

        var payload_buf: [32]u8 = undefined;
        const payload = try std.fmt.bufPrint(&payload_buf, "dupe-cycle-{d}", .{cycle});
        var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
        var frame_writer = std.Io.Writer.fixed(&frame_buf);
        try proto.encodeClientToRelay(.{ .datagram = .{
            .dst = pub_b,
            .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = payload },
        } }, &frame_writer);
        try writeWsFrame(current_a, frame_writer.buffered(), true);

        var recv_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
        const recv_frame = try readWsFrame(fd_b, &recv_buf);
        try testing.expectEqual(ws.OpCode.binary, recv_frame.op);
        const recv_msg = try proto.decodeRelayToClient(recv_frame.payload, .v2);
        try testing.expect(recv_msg == .datagram);
        try testing.expect(recv_msg.datagram.src.eql(pub_a));
        try testing.expectEqualStrings(payload, recv_msg.datagram.datagrams.contents);
    }
}

test "relay inactive connection set stays bounded under duplicate reconnect churn" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    const sk_a = key.SecretKey.fromBytes(.{0xC1} ** 32);
    const pub_a = sk_a.public();
    const sk_b = key.SecretKey.fromBytes(.{0xC2} ** 32);
    const pub_b = sk_b.public();

    const fd_b = try connectTcp(port);
    defer _ = std.os.linux.close(fd_b);
    try doWsUpgradeRaw(fd_b);
    try doClientHandshakeRaw(fd_b, sk_b);
    try testing.expect(waitForClientState(io, &server.clients, pub_b, true, 2 * std.time.ns_per_s));

    // Proposed per-endpoint inactive bound (mirrors MAX_INACTIVE_PER_ENDPOINT
    // once named). Exceed it while every old socket stays OPEN.
    const bound: usize = 4;
    const total = bound + 4;
    var fds: [total]i32 = undefined;
    var opened: usize = 0;
    var closed_upto: usize = 0;
    defer while (closed_upto < opened) : (closed_upto += 1) {
        if (fds[closed_upto] >= 0) _ = std.os.linux.close(fds[closed_upto]);
    };
    for (0..total) |i| {
        fds[i] = try connectTcp(port);
        opened = i + 1;
        try doWsUpgradeRaw(fds[i]);
        // Reading ServerConfirmsAuth proves this connection is registered.
        try doClientHandshakeRaw(fds[i], sk_a);
    }

    // The registry must retain only the active connection plus at most `bound`
    // inactive ones. On the unbounded base this is `total - 1`.
    const state = server.clients.map.getPtr(pub_a) orelse return error.EndpointNotRegistered;
    try testing.expect(state.inactive.items.len <= bound);

    // Eviction is observable: the named counter exists and counts every
    // oldest-inactive eviction.
    try testing.expect(@hasDecl(Clients, "inactiveEvictions"));
    const evictions: u64 = if (@hasDecl(Clients, "inactiveEvictions"))
        server.clients.inactiveEvictions()
    else
        0;
    try testing.expectEqual(@as(u64, total - 1 - bound), evictions);

    // The evicted (oldest) sockets were shut down by the server even though
    // their client fds stayed open for the whole churn.
    const evicted_count = total - 1 - bound;
    for (0..evicted_count) |i| {
        try testing.expect(waitForEofDraining(fds[i], 2000));
    }

    // The newest active connection stays fully functional.
    try sendClientDatagram(fd_b, pub_a, "to-newest-active");
    var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    var got_active = false;
    while (!got_active) {
        if (!socketReadableWithin(fds[total - 1], 2000)) return error.ActiveDatagramTimeout;
        const frame = try readWsFrame(fds[total - 1], &frame_buf);
        if (frame.op != .binary) continue;
        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
        if (msg == .datagram) {
            try testing.expect(msg.datagram.src.eql(pub_b));
            try testing.expectEqualStrings("to-newest-active", msg.datagram.datagrams.contents);
            got_active = true;
        }
    }

    // Closing the active connection promotes the newest surviving inactive
    // (LIFO) and keeps the endpoint routable.
    writeWsFrameOp(fds[total - 1], .close, &[_]u8{ 0x03, 0xe8 }, true) catch {};
    _ = std.os.linux.close(fds[total - 1]);
    // Avoid double close in the defer above.
    fds[total - 1] = -1;
    // The newest surviving inactive is the second-newest socket opened. Wait
    // for its promotion Healthy status (queued after any earlier demotion
    // status) before routing to the endpoint again.
    const promoted = total - 2;
    var saw_healthy = false;
    while (!saw_healthy) {
        if (!socketReadableWithin(fds[promoted], 3000)) return error.PromotionStatusTimeout;
        const frame = try readWsFrame(fds[promoted], &frame_buf);
        if (frame.op != .binary) continue;
        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
        if (msg == .status and msg.status == .healthy) saw_healthy = true;
    }
    try sendClientDatagram(fd_b, pub_a, "to-promoted-inactive");
    var got_promoted = false;
    while (!got_promoted) {
        if (!socketReadableWithin(fds[promoted], 3000)) return error.PromotedDatagramTimeout;
        const frame = try readWsFrame(fds[promoted], &frame_buf);
        if (frame.op != .binary) continue;
        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
        if (msg == .datagram) {
            try testing.expect(msg.datagram.src.eql(pub_b));
            try testing.expectEqualStrings("to-promoted-inactive", msg.datagram.datagrams.contents);
            got_promoted = true;
        }
    }
}

test "relay forwarding does not hold the registry lock during destination encoding" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    const sk_a = key.SecretKey.fromBytes(.{0xD1} ** 32);
    const sk_b = key.SecretKey.fromBytes(.{0xD2} ** 32);
    const sk_c = key.SecretKey.fromBytes(.{0xD3} ** 32);
    const pub_b = sk_b.public();
    const pub_c = sk_c.public();

    const fd_a = try connectTcp(port);
    defer _ = std.os.linux.close(fd_a);
    try doWsUpgradeRaw(fd_a);
    try doClientHandshakeRaw(fd_a, sk_a);
    const fd_b = try connectTcp(port);
    defer _ = std.os.linux.close(fd_b);
    try doWsUpgradeRaw(fd_b);
    try doClientHandshakeRaw(fd_b, sk_b);
    const fd_c = try connectTcp(port);
    defer _ = std.os.linux.close(fd_c);
    try doWsUpgradeRaw(fd_c);
    try doClientHandshakeRaw(fd_c, sk_c);
    try testing.expect(waitForClientState(io, &server.clients, pub_b, true, 2 * std.time.ns_per_s));
    try testing.expect(waitForClientState(io, &server.clients, pub_c, true, 2 * std.time.ns_per_s));

    // The registry operation targets a THIRD endpoint (C) so it only needs
    // Clients.mu, not the connection being forwarded to.
    const conn_c_id = blk: {
        server.clients.mu.lockUncancelable(io);
        defer server.clients.mu.unlock(io);
        const st = server.clients.map.getPtr(pub_c) orelse return error.EndpointNotRegistered;
        break :blk st.active.conn_id;
    };

    armEnqueueGateForTest();
    defer releaseEnqueueGateForTest();

    // A sends a datagram to B; its handler parks at the enqueue gate.
    try sendClientDatagram(fd_a, pub_b, "gated-forward");
    try testing.expect(waitEnqueueGateReachedForTest(io, 2 * std.time.ns_per_s));

    // While forwarding is parked, a registry operation on a different key
    // must complete (the forwarding path must not hold Clients.mu).
    var registry_done = std.atomic.Value(bool).init(false);
    var registry_merged = std.atomic.Value(bool).init(false);
    const RegCtx = struct {
        server: *Server,
        endpoint: key.PublicKey,
        conn_id: u64,
        done: *std.atomic.Value(bool),
        merged: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            ctx.merged.store(ctx.server.disconnectConnection(ctx.endpoint, ctx.conn_id), .release);
            ctx.done.store(true, .release);
        }
    };
    var reg_ctx: RegCtx = .{ .server = &server, .endpoint = pub_c, .conn_id = conn_c_id, .done = &registry_done, .merged = &registry_merged };
    const reg_thread = try std.Thread.spawn(.{}, RegCtx.run, .{&reg_ctx});
    const registry_completed = waitForAtomicBool(io, &registry_done, true, 2 * std.time.ns_per_s);
    // Release the gate (idempotent) before joining so the forwarding path can
    // finish even when the bounded wait failed on the base tree.
    releaseEnqueueGateForTest();
    reg_thread.join();
    if (!registry_completed) return error.RegistryBlockedDuringForward;
    try testing.expect(registry_merged.load(.acquire));
    try testing.expect(waitForPeerClose(fd_c, 2000));

    var recv_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    var got = false;
    while (!got) {
        if (!socketReadableWithin(fd_b, 2000)) return error.ForwardNotDelivered;
        const frame = try readWsFrame(fd_b, &recv_buf);
        if (frame.op != .binary) continue;
        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
        if (msg == .datagram) {
            try testing.expectEqualStrings("gated-forward", msg.datagram.datagrams.contents);
            got = true;
        }
    }

    // A subsequent forward still routes to B's active connection.
    try sendClientDatagram(fd_a, pub_b, "after-release");
    var got_after = false;
    while (!got_after) {
        if (!socketReadableWithin(fd_b, 2000)) return error.SecondForwardNotDelivered;
        const frame = try readWsFrame(fd_b, &recv_buf);
        if (frame.op != .binary) continue;
        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
        if (msg == .datagram) {
            try testing.expectEqualStrings("after-release", msg.datagram.datagrams.contents);
            got_after = true;
        }
    }
}

test "duplicate endpoint falls back old to new to old and only final removal reports gone" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    const sk_a = key.SecretKey.fromBytes(.{0x75} ** 32);
    const pub_a = sk_a.public();
    const sk_b = key.SecretKey.fromBytes(.{0x76} ** 32);
    const pub_b = sk_b.public();

    const fd_b = try connectTcp(port);
    defer _ = std.os.linux.close(fd_b);
    try doWsUpgradeRaw(fd_b);
    try doClientHandshakeRaw(fd_b, sk_b);

    const fd_a_old = try connectTcp(port);
    defer _ = std.os.linux.close(fd_a_old);
    try doWsUpgradeRaw(fd_a_old);
    try doClientHandshakeRaw(fd_a_old, sk_a);

    try sendClientDatagram(fd_a_old, pub_b, "before-replacement");
    var recv_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    var recv_frame = try readWsFrame(fd_b, &recv_buf);
    var recv_msg = try proto.decodeRelayToClient(recv_frame.payload, .v2);
    try testing.expect(recv_msg == .datagram);
    try testing.expect(recv_msg.datagram.src.eql(pub_a));
    try testing.expectEqualStrings("before-replacement", recv_msg.datagram.datagrams.contents);

    const fd_a_new = try connectTcp(port);
    defer _ = std.os.linux.close(fd_a_new);
    try doWsUpgradeRaw(fd_a_new);
    try doClientHandshakeRaw(fd_a_new, sk_a);

    var status_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    const duplicate_frame = try readWsFrame(fd_a_old, &status_buf);
    const duplicate = try proto.decodeRelayToClient(duplicate_frame.payload, .v2);
    try testing.expect(duplicate == .status);
    try testing.expectEqual(proto.Status.same_endpoint_id_connected, duplicate.status);

    // The inactive physical connection keeps its read loop and may still send.
    try sendClientDatagram(fd_a_old, pub_b, "from-inactive-old");
    recv_frame = try readWsFrame(fd_b, &recv_buf);
    recv_msg = try proto.decodeRelayToClient(recv_frame.payload, .v2);
    try testing.expect(recv_msg == .datagram);
    try testing.expectEqualStrings("from-inactive-old", recv_msg.datagram.datagrams.contents);

    // Incoming routing selects only the newest active connection.
    try sendClientDatagram(fd_b, pub_a, "to-new-active");
    recv_frame = try readWsFrame(fd_a_new, &recv_buf);
    recv_msg = try proto.decodeRelayToClient(recv_frame.payload, .v2);
    try testing.expect(recv_msg == .datagram);
    try testing.expect(recv_msg.datagram.src.eql(pub_b));
    try testing.expectEqualStrings("to-new-active", recv_msg.datagram.datagrams.contents);

    const normal_close = [_]u8{ 0x03, 0xe8 };
    try writeWsFrameOp(fd_a_new, .close, &normal_close, true);
    const new_close = try readWsFrame(fd_a_new, &recv_buf);
    try testing.expectEqual(ws.OpCode.close, new_close.op);

    const healthy_frame = try readWsFrame(fd_a_old, &status_buf);
    const healthy = try proto.decodeRelayToClient(healthy_frame.payload, .v2);
    try testing.expect(healthy == .status);
    try testing.expectEqual(proto.Status.healthy, healthy.status);
    try testing.expect(!socketReadableWithin(fd_b, 50));

    try sendClientDatagram(fd_b, pub_a, "to-promoted-old");
    recv_frame = try readWsFrame(fd_a_old, &recv_buf);
    recv_msg = try proto.decodeRelayToClient(recv_frame.payload, .v2);
    try testing.expect(recv_msg == .datagram);
    try testing.expectEqualStrings("to-promoted-old", recv_msg.datagram.datagrams.contents);

    try writeWsFrameOp(fd_a_old, .close, &normal_close, true);
    const old_close = try readWsFrame(fd_a_old, &recv_buf);
    try testing.expectEqual(ws.OpCode.close, old_close.op);

    const gone_frame = try readWsFrame(fd_b, &recv_buf);
    const gone = try proto.decodeRelayToClient(gone_frame.payload, .v2);
    try testing.expect(gone == .endpoint_gone);
    try testing.expect(gone.endpoint_gone.eql(pub_a));
}

test "websocket upgrade captures bearer token with query fallback" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
    });
    defer server.deinit();

    const base =
        "Host: example.test\r\n" ++
        "Upgrade: websocket\r\n" ++
        "Connection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n" ++
        "Sec-WebSocket-Version: 13\r\n" ++
        "Sec-WebSocket-Protocol: iroh-relay-v2\r\n";
    var token_buf: [MAX_AUTH_TOKEN_BYTES]u8 = undefined;

    // Bearer header is captured (scheme case-insensitive).
    const with_bearer = "GET /relay HTTP/1.1\r\n" ++ base ++ "Authorization: bearer tok-header\r\n\r\n";
    var bearer_reader = std.Io.Reader.fixed(with_bearer);
    var bearer_output: std.Io.Writer.Allocating = .init(testing.allocator);
    defer bearer_output.deinit();
    const bearer_upgrade = try server.wsServerUpgrade(&bearer_reader, &bearer_output.writer, &token_buf);
    try testing.expectEqualStrings("tok-header", bearer_upgrade.auth_token.?);

    // No Authorization header: the token query parameter is the fallback.
    const with_query = "GET /relay?token=tok-query&x=1 HTTP/1.1\r\n" ++ base ++ "\r\n";
    var query_reader = std.Io.Reader.fixed(with_query);
    var query_output: std.Io.Writer.Allocating = .init(testing.allocator);
    defer query_output.deinit();
    const query_upgrade = try server.wsServerUpgrade(&query_reader, &query_output.writer, &token_buf);
    try testing.expectEqualStrings("tok-query", query_upgrade.auth_token.?);

    // A Bearer header beats the query parameter; a non-Bearer scheme does not.
    const bearer_wins = "GET /relay?token=tok-query HTTP/1.1\r\n" ++ base ++ "Authorization: Bearer tok-header\r\n\r\n";
    var wins_reader = std.Io.Reader.fixed(bearer_wins);
    var wins_output: std.Io.Writer.Allocating = .init(testing.allocator);
    defer wins_output.deinit();
    const wins_upgrade = try server.wsServerUpgrade(&wins_reader, &wins_output.writer, &token_buf);
    try testing.expectEqualStrings("tok-header", wins_upgrade.auth_token.?);

    const other_scheme = "GET /relay HTTP/1.1\r\n" ++ base ++ "Authorization: Basic dXNlcg==\r\n\r\n";
    var scheme_reader = std.Io.Reader.fixed(other_scheme);
    var scheme_output: std.Io.Writer.Allocating = .init(testing.allocator);
    defer scheme_output.deinit();
    const scheme_upgrade = try server.wsServerUpgrade(&scheme_reader, &scheme_output.writer, &token_buf);
    try testing.expect(scheme_upgrade.auth_token == null);
}

test "access control denies unknown token and admits allow-listed token at handshake" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var acl = TokenAccessControl.init(testing.allocator, io);
    defer acl.deinit();
    try acl.add("token-a");

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
        .access_control = acl.accessControl(),
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    const sk = key.SecretKey.fromBytes(.{0x81} ** 32);

    // Unknown token and missing token are denied with "not authorized" (the
    // EXISTING deny frame; bad signatures keep "signature invalid").
    try expectAuthDenied(port, sk, "token-b", "not authorized");
    try expectAuthDenied(port, sk, null, "not authorized");

    // Runtime add admits the previously denied token (ping proves the
    // connection is fully registered, not just confirmed).
    try acl.add("token-b");
    const fd = try connectRawWithToken(port, sk, "token-b");
    defer _ = std.os.linux.close(fd);
    try doRelayPingRaw(fd, .{ 1, 2, 3, 4, 5, 6, 7, 8 });
}

test "access revocation is token-scoped across connections sharing an endpoint" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var acl = TokenAccessControl.init(testing.allocator, io);
    defer acl.deinit();
    try acl.add("token-a");
    try acl.add("token-b");

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
        .access_control = acl.accessControl(),
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var watchdog_done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            var wd_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            for (0..150) |_| {
                wd_io.io().sleep(std.Io.Duration.fromMilliseconds(100), .real) catch {};
                if (done.load(.acquire)) return;
            }
            std.debug.panic("revocation test watchdog timeout (15s)", .{});
        }
    }.run, .{&watchdog_done});
    defer {
        watchdog_done.store(true, .release);
        watchdog.join();
    }

    // runtime_auth.rs:226-247 — ONE SecretKey, two token-a connections and one
    // token-b connection. Revoking token-a must evict exactly the first two.
    const shared = key.SecretKey.fromBytes(.{0x82} ** 32);
    const fd1 = try connectRawWithToken(port, shared, "token-a");
    defer _ = std.os.linux.close(fd1);
    const fd2 = try connectRawWithToken(port, shared, "token-a");
    defer _ = std.os.linux.close(fd2);
    // Demotion status frames sit ahead of any pong on the older connections.
    try expectStatusFrame(fd1, .same_endpoint_id_connected);
    const fd3 = try connectRawWithToken(port, shared, "token-b");
    defer _ = std.os.linux.close(fd3);
    try expectStatusFrame(fd2, .same_endpoint_id_connected);

    // All three are live (pings double as a registration barrier).
    try doRelayPingRaw(fd1, .{ 1, 1, 1, 1, 1, 1, 1, 1 });
    try doRelayPingRaw(fd2, .{ 2, 2, 2, 2, 2, 2, 2, 2 });
    try doRelayPingRaw(fd3, .{ 3, 3, 3, 3, 3, 3, 3, 3 });
    try testing.expectEqual(@as(usize, 3), acl.connectionCount());

    // Revoke token-a: only its two connections are evicted.
    var removed: std.ArrayList(ConnKey) = .empty;
    defer removed.deinit(testing.allocator);
    try acl.revoke("token-a", &removed);
    try testing.expectEqual(@as(usize, 2), removed.items.len);
    for (removed.items) |ck| _ = server.disconnectConnection(ck.endpoint_id, ck.connection_id);

    try testing.expect(waitForPeerClose(fd1, 2000));
    try testing.expect(waitForPeerClose(fd2, 2000));

    // The token-b connection on the SAME public key survives and the index
    // settles to it alone.
    try doRelayPingRaw(fd3, .{ 4, 4, 4, 4, 4, 4, 4, 4 });
    try testing.expect(waitForConnectionCount(io, &acl, 1, 5 * std.time.ns_per_s));

    // The revoked token cannot reconnect.
    try expectAuthDenied(port, shared, "token-a", "not authorized");

    // An ordinary disconnect prunes the index back to zero.
    _ = std.os.linux.close(fd3);
    try testing.expect(waitForConnectionCount(io, &acl, 0, 5 * std.time.ns_per_s));
}

test "access revocation disconnects only the revoked token's connection" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var acl = TokenAccessControl.init(testing.allocator, io);
    defer acl.deinit();
    try acl.add("token-a");
    try acl.add("token-b");

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
        .access_control = acl.accessControl(),
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    const fd_revoked = try connectRawWithToken(port, key.SecretKey.fromBytes(.{0x83} ** 32), "token-a");
    defer _ = std.os.linux.close(fd_revoked);
    const fd_kept = try connectRawWithToken(port, key.SecretKey.fromBytes(.{0x84} ** 32), "token-b");
    defer _ = std.os.linux.close(fd_kept);
    try doRelayPingRaw(fd_revoked, .{ 5, 5, 5, 5, 5, 5, 5, 5 });
    try doRelayPingRaw(fd_kept, .{ 6, 6, 6, 6, 6, 6, 6, 6 });

    var removed: std.ArrayList(ConnKey) = .empty;
    defer removed.deinit(testing.allocator);
    try acl.revoke("token-a", &removed);
    try testing.expectEqual(@as(usize, 1), removed.items.len);
    for (removed.items) |ck| _ = server.disconnectConnection(ck.endpoint_id, ck.connection_id);

    // The revoked connection is torn down; the other endpoint keeps working.
    try testing.expect(waitForPeerClose(fd_revoked, 2000));
    try doRelayPingRaw(fd_kept, .{ 7, 7, 7, 7, 7, 7, 7, 7 });
    try testing.expect(waitForConnectionCount(io, &acl, 1, 5 * std.time.ns_per_s));
}

// Revoke forced into the ACL-admission → Clients.register window via a
// deterministic test barrier (not timing). Without the post-register
// stillTracked recheck this connection SURVIVES (the original under-close
// race); with the recheck it is torn down fail-closed.
test "mid-handshake revoke tears down the connection fail-closed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var acl = TokenAccessControl.init(testing.allocator, io);
    defer acl.deinit();
    try acl.add("token-mid");

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
        .access_control = acl.accessControl(),
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var watchdog_done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            var wd_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            for (0..150) |_| {
                wd_io.io().sleep(std.Io.Duration.fromMilliseconds(100), .real) catch {};
                if (done.load(.acquire)) return;
            }
            std.debug.panic("mid-handshake revoke test watchdog timeout (15s)", .{});
        }
    }.run, .{&watchdog_done});
    defer {
        watchdog_done.store(true, .release);
        watchdog.join();
    }

    armMidHandshakeRevokeBarrierForTest();

    const sk = key.SecretKey.fromBytes(.{0x85} ** 32);
    const ConnectResult = struct {
        fd: i32 = -1,
        err: ?anyerror = null,
    };
    var connect_result: ConnectResult = .{};
    const connect_thread = try std.Thread.spawn(.{}, struct {
        fn run(p: u16, secret: key.SecretKey, out: *ConnectResult) void {
            const fd = connectRawWithToken(p, secret, "token-mid") catch |e| {
                out.err = e;
                return;
            };
            out.fd = fd;
        }
    }.run, .{ port, sk, &connect_result });

    // Wait until the handler has admitted via ACL and parked before register.
    try testing.expect(waitMidHandshakeBarrierReachedForTest(io, 5 * std.time.ns_per_s));
    // At the barrier the connection is indexed but NOT yet in Clients — so
    // revoke removes the ACL entry and disconnect no-ops (the under-close
    // window). The post-register stillTracked recheck must catch this.
    try testing.expectEqual(@as(usize, 1), acl.connectionCount());
    var removed: std.ArrayList(ConnKey) = .empty;
    defer removed.deinit(testing.allocator);
    try acl.revoke("token-mid", &removed);
    try testing.expectEqual(@as(usize, 1), removed.items.len);
    for (removed.items) |ck| {
        // Expect false: connection is not registered yet.
        try testing.expect(!server.disconnectConnection(ck.endpoint_id, ck.connection_id));
    }
    try testing.expectEqual(@as(usize, 0), acl.connectionCount());

    releaseMidHandshakeBarrierForTest();
    connect_thread.join();

    // The confirm is flushed AFTER the barrier (after Clients.register), so
    // the client handshake only completes once the barrier is released: the
    // handler then registers, sends ServerConfirmsAuth, and fails the
    // post-register stillTracked re-check, which tears the connection down.
    if (connect_result.err) |e| return e;
    try testing.expect(connect_result.fd >= 0);
    defer _ = std.os.linux.close(connect_result.fd);

    // Fail-closed: the connection must NOT survive as a working relay peer.
    // Peer close is the primary signal; a surviving connection would answer a ping.
    try testing.expect(waitForPeerClose(connect_result.fd, 3000));
    try testing.expect(waitForConnectionCount(io, &acl, 0, 5 * std.time.ns_per_s));
    // Token stays revoked: a fresh connect is denied.
    try expectAuthDenied(port, sk, "token-mid", "not authorized");
}

// Pins the confirm→re-check window (register → ServerConfirmsAuth flush →
// post-register stillTracked) that the allocator cycle test can lose to
// preemption. The handler parks after the confirm flush and before the
// re-check; a revoke while parked is seen by the re-check, which tears the
// connection down fail-closed and unregisters it.
test "post-confirm revoke before recheck evicts the connection fail-closed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var acl = TokenAccessControl.init(testing.allocator, io);
    defer acl.deinit();
    try acl.add("token-window");

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
        .access_control = acl.accessControl(),
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var watchdog_done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            var wd_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            for (0..150) |_| {
                wd_io.io().sleep(std.Io.Duration.fromMilliseconds(100), .real) catch {};
                if (done.load(.acquire)) return;
            }
            std.debug.panic("post-confirm revoke test watchdog timeout (15s)", .{});
        }
    }.run, .{&watchdog_done});
    defer {
        watchdog_done.store(true, .release);
        watchdog.join();
    }

    armPostConfirmBarrierForTest();
    // Never leave the handler parked at the barrier on an error path: this
    // defer runs before the server teardown defer (LIFO).
    defer releasePostConfirmBarrierForTest();

    const sk = key.SecretKey.fromBytes(.{0x86} ** 32);
    const pk = sk.public();
    const ConnectResult = struct {
        fd: i32 = -1,
        err: ?anyerror = null,
    };
    var connect_result: ConnectResult = .{};
    const connect_thread = try std.Thread.spawn(.{}, struct {
        fn run(p: u16, secret: key.SecretKey, out: *ConnectResult) void {
            const fd = connectRawWithToken(p, secret, "token-window") catch |e| {
                out.err = e;
                return;
            };
            out.fd = fd;
        }
    }.run, .{ port, sk, &connect_result });
    var connect_joined = false;
    defer if (!connect_joined) connect_thread.join();

    // Parked AFTER Clients.register + ServerConfirmsAuth flush, BEFORE the
    // post-register re-check. Unlike the mid-handshake barrier test, the
    // connection is already registered here.
    try testing.expect(waitPostConfirmBarrierReachedForTest(io, 5 * std.time.ns_per_s));
    try testing.expect(server.clients.contains(pk));

    var removed: std.ArrayList(ConnKey) = .empty;
    defer removed.deinit(testing.allocator);
    try acl.revoke("token-window", &removed);
    try testing.expectEqual(@as(usize, 1), removed.items.len);
    const revoked_key = removed.items[0];

    releasePostConfirmBarrierForTest();
    connect_thread.join();
    connect_joined = true;

    if (connect_result.err) |e| return e;
    try testing.expect(connect_result.fd >= 0);
    defer _ = std.os.linux.close(connect_result.fd);

    // The released handler runs its post-register re-check, sees the revoke,
    // returns AccessRevokedDuringHandshake, and the handler defer unregisters
    // and shuts the connection down. Wait for the unregistration so a later
    // disconnectConnection probe is deterministic.
    try testing.expect(waitForClientState(io, &server.clients, pk, false, 5 * std.time.ns_per_s));
    try testing.expect(waitForPeerClose(connect_result.fd, 3000));

    // The handler's post-register re-check evicted and unregistered the
    // connection (peer close observed above). A disconnect probe issued now no
    // longer matches, even though Clients.register did happen: false does not
    // mean "still connected" (see Server.disconnectConnection).
    try testing.expect(!server.disconnectConnection(revoked_key.endpoint_id, revoked_key.connection_id));
}

// LIVE done-bar for e68dbda9: a real TCP+WS client drives the production
// `rxThrottle` path (low burst so the first binary frame trips the bucket),
// captures the Status frame off the socket, and asserts (a) EXACTLY ONE
// `0d 02` arrives and (b) the connection SURVIVES further pings. A
// hard-coded encode of `0d 02` that never runs the relay is theater.
test "rx throttle emits Status RateLimited 0d 02 once and the connection survives" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();

    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
        // Burst of 1 so the first ~9-byte ping frame trips immediately.
        // Rate is high so the throttle sleep is milliseconds, not seconds.
        .rx_bytes_per_second = 1024,
        .rx_max_burst_bytes = 1,
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var watchdog_done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            var wd_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            for (0..150) |_| {
                wd_io.io().sleep(std.Io.Duration.fromMilliseconds(100), .real) catch {};
                if (done.load(.acquire)) return;
            }
            std.debug.panic("rate-limited status test watchdog timeout (15s)", .{});
        }
    }.run, .{&watchdog_done});
    defer {
        watchdog_done.store(true, .release);
        watchdog.join();
    }

    const sk_v2 = key.SecretKey.fromBytes(.{0x91} ** 32);
    const fd_v2 = try connectTcp(port);
    defer _ = std.os.linux.close(fd_v2);
    try doWsUpgradeRaw(fd_v2);
    try doClientHandshakeRaw(fd_v2, sk_v2);

    var status_count: usize = 0;
    var saw_rate_limited_wire = false;

    try sendClientPing(fd_v2, .{ 1, 1, 1, 1, 1, 1, 1, 1 });
    try drainUntilPong(fd_v2, .{ 1, 1, 1, 1, 1, 1, 1, 1 }, .v2, &status_count, &saw_rate_limited_wire, null, null);
    try testing.expect(saw_rate_limited_wire);
    try testing.expectEqual(@as(usize, 1), status_count);

    try sendClientPing(fd_v2, .{ 2, 2, 2, 2, 2, 2, 2, 2 });
    try sendClientPing(fd_v2, .{ 3, 3, 3, 3, 3, 3, 3, 3 });
    try drainUntilPong(fd_v2, .{ 2, 2, 2, 2, 2, 2, 2, 2 }, .v2, &status_count, &saw_rate_limited_wire, null, null);
    try drainUntilPong(fd_v2, .{ 3, 3, 3, 3, 3, 3, 3, 3 }, .v2, &status_count, &saw_rate_limited_wire, null, null);
    try testing.expectEqual(@as(usize, 1), status_count);
    try testing.expectEqual(@as(u64, 1), server.metrics.conns_rx_ratelimited_total.load(.monotonic));
    try testing.expect(server.metrics.bytes_rx_ratelimited_total.load(.monotonic) > 0);

    // V1 keeps the Health-string downgrade; connection still survives.
    const sk_v1 = key.SecretKey.fromBytes(.{0x92} ** 32);
    const fd_v1 = try connectTcp(port);
    defer _ = std.os.linux.close(fd_v1);
    try doWsUpgradeRawProtocol(fd_v1, "iroh-relay-v1");
    try doClientHandshakeRaw(fd_v1, sk_v1);
    var v1_health_buf: [256]u8 = undefined;
    var v1_health_len: usize = 0;
    var v1_status_count: usize = 0;
    var v1_saw_wire = false;
    try sendClientPing(fd_v1, .{ 4, 4, 4, 4, 4, 4, 4, 4 });
    try drainUntilPong(fd_v1, .{ 4, 4, 4, 4, 4, 4, 4, 4 }, .v1, &v1_status_count, &v1_saw_wire, &v1_health_buf, &v1_health_len);
    try testing.expectEqual(@as(usize, 0), v1_status_count);
    try testing.expect(!v1_saw_wire);
    try testing.expect(v1_health_len > 0);
    try testing.expectEqualStrings(
        "The relay is rate-limiting this endpoint; outbound relay traffic is being throttled. Send less data over the relay, or, if you operate this relay, raise Limits::client_rx. Read more about rate limiting at https://docs.iroh.computer/relays/rate-limiting",
        v1_health_buf[0..v1_health_len],
    );
}

test "relay runtime allocator is reclaiming; cycles leave zero live server bytes" {
    const runtime = @import("runtime.zig");

    // Synthetic process.Init: only `arena` and `gpa` are read by select().
    // The arena is backed by the counting allocator too, so an arena's
    // no-op free leaves an observable live-byte count behind.
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var counting = runtime.CountingAllocator.init(testing.allocator);
    var init: std.process.Init = undefined;
    init.arena = &arena_state;
    init.gpa = counting.allocator();
    const allocs = runtime.select(&init);

    // (a) The selected runtime allocator reclaims freed memory.
    {
        const probe = try allocs.runtime.alloc(u8, 64);
        try testing.expect(counting.liveBytes() >= 64);
        allocs.runtime.free(probe);
        try testing.expectEqual(@as(isize, 0), counting.liveBytes());
    }

    // Defer-based teardown: every error path unwinds through the same joined
    // teardown as the success path. The nested scopes sequence the
    // post-teardown checks: the server/accept-thread defer runs at the inner
    // scope exit (server closes every connection, accept loop exits, handlers
    // + writers drain), acl.deinit at the middle scope exit, and
    // threaded.deinit after the live-bytes assertion.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    {
        var acl = TokenAccessControl.init(allocs.runtime, io);
        defer acl.deinit();
        try acl.add("tok-cycle");
        {
            var server = try Server.init(allocs.runtime, io, .{
                .bind_host = "127.0.0.1",
                .bind_port = 0,
                .keepalive_interval_ns = 3600 * std.time.ns_per_s,
                .pong_timeout_ns = 3600 * std.time.ns_per_s,
                .access_control = acl.accessControl(),
            });
            const port = server.localAddress().getPort();
            const accept_thread = try std.Thread.spawn(.{}, struct {
                fn run(srv: *Server) void {
                    while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
                }
            }.run, .{&server});
            defer {
                server.deinit();
                accept_thread.join();
            }

            // Receiver stays connected across the churn cycles.
            const sk_recv = key.SecretKey.fromBytes(.{0xE0} ** 32);
            const pk_recv = sk_recv.public();
            const fd_recv = try connectRawWithToken(port, sk_recv, "tok-cycle");
            defer _ = std.os.linux.close(fd_recv);
            try testing.expect(waitForClientState(io, &server.clients, pk_recv, true, 2 * std.time.ns_per_s));

            // (b) 100 connect/handshake/forward/disconnect cycles.
            for (0..100) |cycle| {
                var seed: [32]u8 = .{0xA5} ** 32;
                std.mem.writeInt(u64, seed[0..8], cycle, .little);
                const sk_sender = key.SecretKey.fromBytes(seed);
                const pk_sender = sk_sender.public();
                const fd = try connectRawWithToken(port, sk_sender, "tok-cycle");
                {
                    defer _ = std.os.linux.close(fd);
                    var payload_buf: [32]u8 = undefined;
                    const payload = try std.fmt.bufPrint(&payload_buf, "cycle-{d}", .{cycle});
                    try sendClientDatagram(fd, pk_recv, payload);

                    // The receiver sees the forwarded datagram (any earlier
                    // EndpointGone for the previous sender is skipped).
                    var recv_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
                    var got = false;
                    while (!got) {
                        if (!socketReadableWithin(fd_recv, 5000)) return error.DatagramTimeout;
                        const frame = try readWsFrame(fd_recv, &recv_buf);
                        if (frame.op != .binary) continue;
                        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
                        if (msg == .datagram and msg.datagram.src.eql(pk_sender)) {
                            try testing.expectEqualStrings(payload, msg.datagram.datagrams.contents);
                            got = true;
                        }
                    }

                    const normal_close = [_]u8{ 0x03, 0xe8 };
                    try writeWsFrameOp(fd, .close, &normal_close, true);
                    _ = readWsFrame(fd, &recv_buf) catch {};
                }
                try testing.expect(waitForClientState(io, &server.clients, pk_sender, false, 5 * std.time.ns_per_s));
            }

            // ACL add/revoke cycles through the runtime allocator.
            for (0..8) |r| {
                var tok_buf: [32]u8 = undefined;
                const tok = try std.fmt.bufPrint(&tok_buf, "tok-{d}", .{r});
                try acl.add(tok);
                var seed: [32]u8 = .{0x5A} ** 32;
                std.mem.writeInt(u64, seed[0..8], r, .little);
                const sk_r = key.SecretKey.fromBytes(seed);
                const fd_r = try connectRawWithToken(port, sk_r, tok);
                defer _ = std.os.linux.close(fd_r);
                var removed: std.ArrayList(ConnKey) = .empty;
                defer removed.deinit(allocs.runtime);
                // Ping barrier: the pong is produced by clientLoop, which the
                // handler only enters after its post-register stillTracked
                // re-check passed. Without it a revoke here can race that
                // re-check (the handler self-evicts and unregisters before
                // disconnectConnection), making the assertion below
                // non-deterministic.
                try doRelayPingRaw(fd_r, .{ 0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, @intCast(r) });
                try acl.revoke(tok, &removed);
                try testing.expectEqual(@as(usize, 1), removed.items.len);
                for (removed.items) |ck| {
                    try testing.expect(server.disconnectConnection(ck.endpoint_id, ck.connection_id));
                }
                try testing.expect(waitForPeerClose(fd_r, 2000));
                // The persistent receiver is the only admitted connection left.
                try testing.expect(waitForConnectionCount(io, &acl, 1, 5 * std.time.ns_per_s));
            }
        }
        // The server/accept-thread defer above already ran: no connection is
        // still tracked by the ACL index.
        try testing.expectEqual(@as(usize, 0), acl.connectionCount());
    }
    // acl.deinit() ran on middle-scope exit; the runtime allocator is back to 0.
    try testing.expectEqual(@as(isize, 0), counting.liveBytes());
}

// A `sendFromTo` reservation must be bound to the exact `ClientState` (the
// endpoint registry entry) that made it, not to the endpoint key alone: a
// completion that outlives its state must not decrement or append on a
// replacement state's `sent_to` list. Driven deterministically with the
// existing destination enqueue gate: reserve (main thread parked in
// `sendFromTo`), remove the state, register a new one, complete.
test "relay stale sent_to completion is ignored after its source state is replaced" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try Server.init(testing.allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .keepalive_interval_ns = 3600 * std.time.ns_per_s,
        .pong_timeout_ns = 3600 * std.time.ns_per_s,
    });
    const port = server.localAddress().getPort();
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    const sk_a = key.SecretKey.fromBytes(.{0xE1} ** 32);
    const pub_a = sk_a.public();
    const sk_b = key.SecretKey.fromBytes(.{0xE2} ** 32);
    const pub_b = sk_b.public();

    var fd_a: i32 = try connectTcp(port);
    defer {
        if (fd_a >= 0) _ = std.os.linux.close(fd_a);
    }
    try doWsUpgradeRaw(fd_a);
    try doClientHandshakeRaw(fd_a, sk_a);
    const fd_b = try connectTcp(port);
    defer _ = std.os.linux.close(fd_b);
    try doWsUpgradeRaw(fd_b);
    try doClientHandshakeRaw(fd_b, sk_b);
    try testing.expect(waitForClientState(io, &server.clients, pub_a, true, 2 * std.time.ns_per_s));
    try testing.expect(waitForClientState(io, &server.clients, pub_b, true, 2 * std.time.ns_per_s));

    var new_fd: i32 = -1;
    defer {
        if (new_fd >= 0) _ = std.os.linux.close(new_fd);
    }
    var fresh: ClientStateProbe = .{};
    var state_removed = std.atomic.Value(bool).init(false);

    const ReplCtx = struct {
        server: *Server,
        io: std.Io,
        port: u16,
        src_pk: key.PublicKey,
        sk_src: key.SecretKey,
        old_fd: *i32,
        new_fd: *i32,
        fresh: *ClientStateProbe,
        removed: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            // Always release the parked forward so the test thread can never
            // stay blocked on the gate, even if a step below times out.
            defer releaseEnqueueGateForTest();
            if (!waitEnqueueGateReachedForTest(ctx.io, 3 * std.time.ns_per_s)) return;
            // Drop the sender endpoint's only connection while the forward
            // that reserved on its state is parked: the handler's unregister
            // takes the `.final` path and removes the ClientState entirely.
            if (ctx.old_fd.* >= 0) {
                _ = std.os.linux.close(ctx.old_fd.*);
                ctx.old_fd.* = -1;
            }
            if (!waitForClientStateAbsent(ctx.io, &ctx.server.clients, ctx.src_pk, 3 * std.time.ns_per_s)) return;
            ctx.removed.store(true, .release);
            // A reconnects: a brand-new ClientState whose sent_to list has
            // zero capacity and zero reservations.
            const fd = connectTcp(ctx.port) catch return;
            doWsUpgradeRaw(fd) catch return;
            doClientHandshakeRaw(fd, ctx.sk_src) catch return;
            ctx.new_fd.* = fd;
            ctx.fresh.* = probeClientState(&ctx.server.clients, ctx.src_pk);
        }
    };

    armEnqueueGateForTest();
    defer releaseEnqueueGateForTest();

    var repl_ctx: ReplCtx = .{
        .server = &server,
        .io = io,
        .port = port,
        .src_pk = pub_a,
        .sk_src = sk_a,
        .old_fd = &fd_a,
        .new_fd = &new_fd,
        .fresh = &fresh,
        .removed = &state_removed,
    };
    const repl_thread = try std.Thread.spawn(.{}, ReplCtx.run, .{&repl_ctx});
    var repl_joined = false;
    defer {
        if (!repl_joined) repl_thread.join();
    }

    // Main thread reserves a sent_to slot on A's state, releases Clients.mu,
    // then parks at the destination enqueue gate (destination B's queue).
    const payload = "stale-sent-to-reservation";
    const result = server.clients.sendFromTo(pub_a, pub_b, .{ .datagram = .{
        .src = pub_a,
        .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = payload },
    } });
    repl_thread.join();
    repl_joined = true;

    // On the reviewed tree the completion re-looked-up by endpoint key, found
    // the replacement state (capacity 0) and panicked inside
    // `appendAssumeCapacity` right here. With the reservation bound to its
    // ClientState it is ignored instead.
    try testing.expectEqual(EnqueueResult.accepted, result);
    if (!state_removed.load(.acquire)) {
        // A forwarding path that keeps `Clients.mu` across the parked enqueue
        // (detected by the T4-7 lock-progress test) serializes the registry,
        // so the replacement state could not be created while the forward was
        // in flight. The completion then belongs to the same state it reserved
        // on and must be applied there: one tracked destination and no
        // outstanding reservation. (The reviewed tree's stale-append panic is
        // in the `state_removed` branch below and is unaffected by this one.)
        const original = probeClientState(&server.clients, pub_a);
        if (original.exists) {
            try testing.expectEqual(@as(usize, 1), original.sent_to_len);
            try testing.expect(original.sent_to_capacity >= 1);
            try testing.expectEqual(@as(usize, 0), original.reservations);
        }
        return;
    }
    try testing.expect(fresh.exists);
    try testing.expectEqual(@as(usize, 0), fresh.sent_to_len);
    try testing.expectEqual(@as(usize, 0), fresh.sent_to_capacity);
    try testing.expectEqual(@as(usize, 0), fresh.reservations);

    // The forward itself still reached B.
    var recv_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    var delivered = false;
    while (!delivered) {
        if (!socketReadableWithin(fd_b, 2000)) return error.StaleForwardNotDelivered;
        const frame = try readWsFrame(fd_b, &recv_buf);
        if (frame.op != .binary) continue;
        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
        if (msg == .datagram) {
            try testing.expectEqualStrings(payload, msg.datagram.datagrams.contents);
            delivered = true;
        }
    }
}

const ClientStateProbe = struct {
    exists: bool = false,
    active_conn_id: u64 = 0,
    inactive_len: usize = 0,
    sent_to_len: usize = 0,
    sent_to_capacity: usize = 0,
    reservations: usize = 0,
};

fn probeClientState(clients: *Clients, pk: key.PublicKey) ClientStateProbe {
    clients.mu.lockUncancelable(clients.io);
    defer clients.mu.unlock(clients.io);
    const state = clients.map.getPtr(pk) orelse return .{};
    return .{
        .exists = true,
        .active_conn_id = state.active.conn_id,
        .inactive_len = state.inactive.items.len,
        .sent_to_len = state.sent_to.items.len,
        .sent_to_capacity = state.sent_to.capacity,
        .reservations = state.sent_to_reservations,
    };
}

/// Bounded wait for an endpoint entry to leave the registry. Polls with
/// `tryLock` and never blocks on `Clients.mu`: if the lock is held for the
/// whole window (e.g. a forwarding path that keeps it across the parked
/// enqueue) the wait times out instead of deadlocking the test.
fn waitForClientStateAbsent(io: std.Io, clients: *Clients, pk: key.PublicKey, timeout_ns: u64) bool {
    const poll_ns: u64 = 5 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (clients.mu.tryLock()) {
            const present = clients.map.contains(pk);
            clients.mu.unlock(clients.io);
            if (!present) return true;
        }
        Server.sleepNs(io, poll_ns) catch return false;
        elapsed += poll_ns;
    }
    if (clients.mu.tryLock()) {
        const present = clients.map.contains(pk);
        clients.mu.unlock(clients.io);
        return !present;
    }
    return false;
}

fn waitForConnectionCount(io: std.Io, acl: *TokenAccessControl, want: usize, timeout_ns: u64) bool {
    const poll_ns: u64 = 5 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (acl.connectionCount() == want) return true;
        Server.sleepNs(io, poll_ns) catch return false;
        elapsed += poll_ns;
    }
    return acl.connectionCount() == want;
}

fn doWsUpgradeRawAuth(fd: i32, token: ?[]const u8) !void {
    var key_bytes: [16]u8 = undefined;
    _ = std.os.linux.getrandom(&key_bytes, 16, 0);
    var ws_key_buf: [32]u8 = undefined;
    const ws_key = std.base64.standard.Encoder.encode(&ws_key_buf, &key_bytes);

    var req_buf: [1200]u8 = undefined;
    var req_writer = std.Io.Writer.fixed(&req_buf);
    try req_writer.print("GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {s}\r\nSec-WebSocket-Protocol: iroh-relay-v2\r\nSec-WebSocket-Version: 13\r\n", .{ws_key});
    if (token) |tok| try req_writer.print("Authorization: Bearer {s}\r\n", .{tok});
    try req_writer.writeAll("\r\n");
    linuxWrite(fd, req_writer.buffered());

    var resp_buf: [1024]u8 = undefined;
    var total: usize = 0;
    while (true) {
        if (total >= resp_buf.len) return error.ResponseTooLarge;
        const n = linuxRead(fd, resp_buf[total .. total + 1]) catch return error.ConnectionClosed;
        if (n == 0) return error.ConnectionClosed;
        total += n;
        if (total >= 4 and std.mem.eql(u8, resp_buf[total - 4 .. total], "\r\n\r\n")) break;
    }
}

/// A full raw client connect (upgrade + signed challenge handshake) that
/// presents `token` as its bearer credential.
fn connectRawWithToken(port: u16, sk: key.SecretKey, token: ?[]const u8) !i32 {
    const fd = try connectTcp(port);
    errdefer _ = std.os.linux.close(fd);
    try doWsUpgradeRawAuth(fd, token);
    try doClientHandshakeRaw(fd, sk);
    return fd;
}

/// Connect expecting an authorization denial with `want_reason`.
fn expectAuthDenied(port: u16, sk: key.SecretKey, token: ?[]const u8, want_reason: []const u8) !void {
    const fd = try connectTcp(port);
    defer _ = std.os.linux.close(fd);
    try doWsUpgradeRawAuth(fd, token);

    var frame_buf: [256]u8 = undefined;
    const challenge_frame = try readWsFrame(fd, &frame_buf);
    const challenge = try handshake.decodeHandshakeFrame(challenge_frame.payload);
    try testing.expect(challenge == .server_challenge);

    const auth = handshake.clientAuthFor(sk, challenge.server_challenge.challenge);
    var auth_buf: [128]u8 = undefined;
    var auth_writer = std.Io.Writer.fixed(&auth_buf);
    try handshake.encodeClientAuth(auth, &auth_writer);
    try writeWsFrame(fd, auth_writer.buffered(), true);

    const denial_frame = try readWsFrame(fd, &frame_buf);
    const denial = try handshake.decodeHandshakeFrame(denial_frame.payload);
    try testing.expect(denial == .server_denies_auth);
    try testing.expectEqualStrings(want_reason, denial.server_denies_auth.reason);
}

/// Read the next binary frame and require a specific v2 status.
fn expectStatusFrame(fd: i32, want: proto.Status) !void {
    var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    const frame = try readWsFrame(fd, &frame_buf);
    try testing.expectEqual(ws.OpCode.binary, frame.op);
    const msg = try proto.decodeRelayToClient(frame.payload, .v2);
    try testing.expect(msg == .status);
    try testing.expectEqual(want, msg.status);
}

fn sendClientPing(fd: i32, pd: [8]u8) !void {
    var ping_buf: [32]u8 = undefined;
    var ping_writer = std.Io.Writer.fixed(&ping_buf);
    try proto.encodeClientToRelay(.{ .ping = pd }, &ping_writer);
    try writeWsFrame(fd, ping_writer.buffered(), true);
}

/// Drain inbound frames until `want_pong` arrives. Counts v2 Status frames,
/// records whether the raw `0d 02` bytes were seen, and optionally copies a
/// v1 Health payload into `health_buf`.
fn drainUntilPong(
    fd: i32,
    want_pong: [8]u8,
    version: proto.ProtocolVersion,
    status_count: *usize,
    saw_rate_limited_wire: *bool,
    health_buf: ?[]u8,
    health_len: ?*usize,
) !void {
    var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    while (true) {
        if (!socketReadableWithin(fd, 2000)) return error.PongTimeout;
        const frame = try readWsFrame(fd, &frame_buf);
        if (frame.op != .binary) continue;
        if (frame.payload.len == 2 and frame.payload[0] == 0x0d and frame.payload[1] == 0x02) {
            saw_rate_limited_wire.* = true;
        }
        const msg = try proto.decodeRelayToClient(frame.payload, version);
        switch (msg) {
            .status => |s| {
                try testing.expectEqual(proto.Status.rate_limited, s);
                status_count.* += 1;
            },
            .health => |h| {
                if (health_buf) |buf| {
                    if (h.len > buf.len) return error.HealthTooLong;
                    @memcpy(buf[0..h.len], h);
                    if (health_len) |len| len.* = h.len;
                }
            },
            .pong => |echo| {
                try testing.expectEqual(want_pong, echo);
                return;
            },
            .ping => |p| {
                var pong_buf: [16]u8 = undefined;
                var pong_writer = std.Io.Writer.fixed(&pong_buf);
                try proto.encodeClientToRelay(.{ .pong = p }, &pong_writer);
                try writeWsFrame(fd, pong_writer.buffered(), true);
            },
            else => {},
        }
    }
}

/// Relay-level ping/pong round trip over a raw fd (server keepalive pings are
/// answered; bounded by a readability poll so a dead connection fails instead
/// of hanging the test).
fn doRelayPingRaw(fd: i32, pd: [8]u8) !void {
    var ping_buf: [32]u8 = undefined;
    var ping_writer = std.Io.Writer.fixed(&ping_buf);
    try proto.encodeClientToRelay(.{ .ping = pd }, &ping_writer);
    try writeWsFrame(fd, ping_writer.buffered(), true);

    var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    while (true) {
        if (!socketReadableWithin(fd, 2000)) return error.PongTimeout;
        const frame = try readWsFrame(fd, &frame_buf);
        if (frame.op != .binary) continue;
        const msg = try proto.decodeRelayToClient(frame.payload, .v2);
        switch (msg) {
            .pong => |echo| {
                try testing.expectEqual(pd, echo);
                return;
            },
            .ping => |p| {
                var pong_buf: [16]u8 = undefined;
                var pong_writer = std.Io.Writer.fixed(&pong_buf);
                try proto.encodeClientToRelay(.{ .pong = p }, &pong_writer);
                try writeWsFrame(fd, pong_writer.buffered(), true);
            },
            else => {},
        }
    }
}

fn waitForClientState(io: std.Io, clients: *Clients, pk: key.PublicKey, want_present: bool, timeout_ns: u64) bool {
    const poll_ns: u64 = 5 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (clients.contains(pk) == want_present) return true;
        Server.sleepNs(io, poll_ns) catch return false;
        elapsed += poll_ns;
    }
    return clients.contains(pk) == want_present;
}

fn waitForAtomicBool(io: std.Io, value: *std.atomic.Value(bool), want: bool, timeout_ns: u64) bool {
    const poll_ns: u64 = 5 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (value.load(.acquire) == want) return true;
        Server.sleepNs(io, poll_ns) catch return false;
        elapsed += poll_ns;
    }
    return value.load(.acquire) == want;
}

fn waitForPeerClose(fd: i32, timeout_ms: i32) bool {
    var fds: [1]std.os.linux.pollfd = .{.{
        .fd = fd,
        .events = @intCast(std.os.linux.POLL.IN | std.os.linux.POLL.HUP | std.os.linux.POLL.ERR),
        .revents = 0,
    }};
    const rc = std.os.linux.poll(&fds, fds.len, timeout_ms);
    const poll_err = std.os.linux.errno(rc);
    if (poll_err != .SUCCESS or rc == 0) return false;

    var byte: [1]u8 = undefined;
    const read_rc = std.os.linux.read(fd, &byte, byte.len);
    const read_err = std.os.linux.errno(read_rc);
    if (read_err == .CONNRESET) return true;
    if (read_err != .SUCCESS) return false;
    return read_rc == 0;
}

fn socketReadableWithin(fd: i32, timeout_ms: i32) bool {
    var fds: [1]std.os.linux.pollfd = .{.{
        .fd = fd,
        .events = @intCast(std.os.linux.POLL.IN | std.os.linux.POLL.HUP | std.os.linux.POLL.ERR),
        .revents = 0,
    }};
    const rc = std.os.linux.poll(&fds, fds.len, timeout_ms);
    return std.os.linux.errno(rc) == .SUCCESS and rc > 0;
}

fn connectTcp(port: u16) !i32 {
    const rc = std.os.linux.socket(std.os.linux.AF.INET, std.os.linux.SOCK.STREAM, 0);
    const fd: i32 = @intCast(rc);
    if (fd < 0) return error.SocketFailed;
    errdefer _ = std.os.linux.close(fd);
    var addr: std.os.linux.sockaddr.in = .{
        .family = std.os.linux.AF.INET,
        .port = std.mem.nativeToBig(u16, port),
        .addr = 0x0100007f,
    };
    const connect_rc = std.os.linux.connect(fd, @ptrCast(&addr), @sizeOf(std.os.linux.sockaddr.in));
    if (connect_rc != 0) return error.ConnectFailed;
    return fd;
}

fn doWsUpgradeRaw(fd: i32) !void {
    return doWsUpgradeRawProtocol(fd, "iroh-relay-v2");
}

fn doWsUpgradeRawProtocol(fd: i32, protocol: []const u8) !void {
    var key_bytes: [16]u8 = undefined;
    _ = std.os.linux.getrandom(&key_bytes, 16, 0);
    var ws_key_buf: [32]u8 = undefined;
    const ws_key = std.base64.standard.Encoder.encode(&ws_key_buf, &key_bytes);

    var req_buf: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "GET /relay HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {s}\r\nSec-WebSocket-Protocol: {s}\r\nSec-WebSocket-Version: 13\r\n\r\n", .{ ws_key, protocol });
    _ = linuxWrite(fd, req);

    var resp_buf: [1024]u8 = undefined;
    var total: usize = 0;
    while (true) {
        if (total >= resp_buf.len) return error.ResponseTooLarge;
        const n = linuxRead(fd, resp_buf[total .. total + 1]) catch return error.ConnectionClosed;
        if (n == 0) return error.ConnectionClosed;
        total += n;
        if (total >= 4 and std.mem.eql(u8, resp_buf[total - 4 .. total], "\r\n\r\n")) break;
    }
}

fn linuxRead(fd: i32, buf: []u8) !usize {
    while (true) {
        const rc = std.os.linux.read(fd, buf.ptr, buf.len);
        const err: std.posix.E = std.os.linux.errno(rc);
        if (err != .SUCCESS) {
            if (err == .INTR) continue;
            return error.ReadFailed;
        }
        return rc;
    }
}

fn linuxWrite(fd: i32, buf: []const u8) void {
    var written: usize = 0;
    while (written < buf.len) {
        const rc = std.os.linux.write(fd, buf.ptr + written, buf.len - written);
        const err: std.posix.E = std.os.linux.errno(rc);
        if (err != .SUCCESS) {
            if (err == .INTR) continue;
            return;
        }
        written += rc;
    }
}

fn doClientHandshakeRaw(fd: i32, sk: key.SecretKey) !void {
    var frame_buf: [256]u8 = undefined;
    const challenge_frame = readWsFrame(fd, &frame_buf) catch return error.HandshakeFailed;
    if (challenge_frame.op != .binary) return error.HandshakeFailed;

    const challenge = handshake.decodeHandshakeFrame(challenge_frame.payload) catch return error.HandshakeFailed;
    if (challenge != .server_challenge) return error.HandshakeFailed;

    const auth_msg = handshake.clientAuthFor(sk, challenge.server_challenge.challenge);
    var auth_buf: [256]u8 = undefined;
    var auth_writer = std.Io.Writer.fixed(&auth_buf);
    try handshake.encodeClientAuth(auth_msg, &auth_writer);
    try writeWsFrame(fd, auth_writer.buffered(), true);

    const confirm_frame = readWsFrame(fd, &frame_buf) catch return error.HandshakeFailed;
    if (confirm_frame.op != .binary) return error.HandshakeFailed;
    const confirm = handshake.decodeHandshakeFrame(confirm_frame.payload) catch return error.HandshakeFailed;
    if (confirm != .server_confirms_auth) return error.HandshakeFailed;
}

/// Wait until the peer closes `fd`, draining any frames the server queued
/// before the close (a demotion status arrives before the eviction shutdown).
fn monotonicMs() i64 {
    var ts: std.posix.timespec = undefined;
    const rc = std.posix.system.clock_gettime(std.posix.CLOCK.MONOTONIC, &ts);
    if (std.posix.errno(rc) != .SUCCESS) return 0;
    return @as(i64, @intCast(ts.sec)) * 1000 + @divTrunc(@as(i64, @intCast(ts.nsec)), std.time.ns_per_ms);
}

fn waitForEofDraining(fd: i32, timeout_ms: i32) bool {
    const started = monotonicMs();
    var buf: [4096]u8 = undefined;
    while (monotonicMs() - started < timeout_ms) {
        if (!socketReadableWithin(fd, 20)) continue;
        const rc = std.os.linux.read(fd, &buf, buf.len);
        const err = std.os.linux.errno(rc);
        if (err == .CONNRESET or err == .PIPE) return true;
        if (err != .SUCCESS) return false;
        if (rc == 0) return true;
        // Data (e.g. a queued status frame) drained; keep waiting for EOF.
    }
    return false;
}

fn sendClientDatagram(fd: i32, dst: key.PublicKey, payload: []const u8) !void {
    var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
    var frame_writer = std.Io.Writer.fixed(&frame_buf);
    try proto.encodeClientToRelay(.{ .datagram = .{
        .dst = dst,
        .datagrams = .{
            .ecn = .not_ect,
            .segment_size = null,
            .contents = payload,
        },
    } }, &frame_writer);
    try writeWsFrame(fd, frame_writer.buffered(), true);
}

fn readWsFrame(fd: i32, buf: []u8) !ws.ReadFrameResult {
    var hdr: [2]u8 = undefined;
    try readExact(fd, &hdr);
    const op: ws.OpCode = @enumFromInt(@as(u4, @intCast(hdr[0] & 0x0F)));
    var payload_len: usize = hdr[1] & 0x7F;
    if (payload_len == 126) {
        var len_buf: [2]u8 = undefined;
        try readExact(fd, &len_buf);
        payload_len = std.mem.readInt(u16, &len_buf, .big);
    } else if (payload_len == 127) {
        var len_buf: [8]u8 = undefined;
        try readExact(fd, &len_buf);
        payload_len = @intCast(std.mem.readInt(u64, &len_buf, .big));
    }
    if (payload_len > buf.len) return error.FrameTooLarge;
    if (payload_len > 0) try readExact(fd, buf[0..payload_len]);
    return .{ .op = op, .payload = buf[0..payload_len] };
}

fn writeWsFrame(fd: i32, payload: []const u8, mask: bool) !void {
    return writeWsFrameOp(fd, .binary, payload, mask);
}

fn writeWsFrameOp(fd: i32, op: ws.OpCode, payload: []const u8, mask: bool) !void {
    return writeWsFragment(fd, true, op, payload, mask);
}

fn writeWsFragment(fd: i32, fin: bool, op: ws.OpCode, payload: []const u8, mask: bool) !void {
    var hdr: [14]u8 = undefined;
    var hdr_len: usize = 2;
    hdr[0] = (if (fin) @as(u8, 0x80) else 0) | @as(u8, @intFromEnum(op));
    if (payload.len < 126) {
        hdr[1] = @intCast(payload.len);
    } else if (payload.len < 65536) {
        hdr[1] = 126;
        std.mem.writeInt(u16, hdr[2..4], @intCast(payload.len), .big);
        hdr_len = 4;
    } else {
        hdr[1] = 127;
        std.mem.writeInt(u64, hdr[2..10], payload.len, .big);
        hdr_len = 10;
    }
    if (mask) {
        hdr[1] |= 0x80;
        var mask_key: [4]u8 = undefined;
        _ = std.os.linux.getrandom(&mask_key, 4, 0);
        @memcpy(hdr[hdr_len..][0..4], &mask_key);
        hdr_len += 4;
        linuxWrite(fd, hdr[0..hdr_len]);
        var masked: [1024]u8 = undefined;
        for (payload, 0..) |b, i| {
            masked[i] = b ^ mask_key[i % 4];
        }
        linuxWrite(fd, masked[0..payload.len]);
    } else {
        linuxWrite(fd, hdr[0..hdr_len]);
        linuxWrite(fd, payload);
    }
}

fn readExact(fd: i32, buf: []u8) !void {
    var total: usize = 0;
    while (total < buf.len) {
        const n = linuxRead(fd, buf[total..]) catch return error.ConnectionClosed;
        if (n == 0) return error.ConnectionClosed;
        total += n;
    }
}
