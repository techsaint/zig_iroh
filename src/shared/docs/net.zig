//! Live `/iroh-sync/1` session (S6).
//!
//! Alice dials, opens a QUIC bi-stream, sends Init, then pumps Sync until the
//! ranger reply is empty. Bob accepts, waits for Init, optionally Aborts, then
//! pumps the same processMessage loop. Inserts go through `MemoryStore.insert`
//! (S2). Wire bytes are S4; ranger is S3.
//!
//! Behavioral match for `iroh-docs/src/net.rs` `connect_and_sync` /
//! `handle_connection` + `net/codec.rs` `run_alice` / `BobState::run` — not a
//! Rust-shape copy. Continuous gossip-driven live.rs is NOT this slice.

const std = @import("std");
const AtomicU64 = @import("../atomic_u64.zig").AtomicU64;
const builtin = @import("builtin");
const tr = @import("transport");
const protocol = @import("../protocol.zig");
const product_flags = @import("../product_flags.zig");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const store_mod = @import("store.zig");
const ranger = @import("ranger.zig");
const wire = @import("sync_wire.zig");

const factory = tr.factory;
const m6 = @import("../m6_delayed_fin_support.zig");
const atomic_u64 = @import("../atomic_u64.zig");
const limits = @import("../limits.zig");

pub const NamespaceId = docs_keys.NamespaceId;
pub const NamespaceSecret = docs_keys.NamespaceSecret;
pub const Author = docs_keys.Author;
pub const SignedEntry = rec.SignedEntry;
pub const Record = rec.Record;
pub const MemoryStore = store_mod.MemoryStore;
pub const AbortReason = wire.AbortReason;
pub const ALPN = wire.ALPN;

pub const Error = wire.Error || ranger.Error || tr.Error || error{
    EndOfStream,
    /// A clean stream FIN cut a frame short: inside the 4-byte length header
    /// or inside a declared body. Only an EOF before the first byte of a new
    /// frame is the ordinary end of an exchange.
    TruncatedFrame,
    UnexpectedInit,
    UnexpectedSync,
    DoubleInit,
    RemoteAbort,
    Rejected,
    StreamClosedBeforeInit,
    TooManyRounds,
    WriteFailed,
    ReadFailed,
    /// Rust `read_to_end(0)` rejects any received byte past the expected
    /// frames (`ReadToEndError::TooLong`).
    TrailingFrameData,
    /// The aggregate per-session deadline elapsed.
    SessionDeadline,
    /// Session completion registry / waiter outcomes.
    SessionNotCompleted,
    SessionNotStarted,
    HandlerTimeout,
    HandlerClosed,
    TooManySessions,
    /// A waiter already registered for a live session cannot be reused for a
    /// second concurrent session (completion is matched by token).
    WaiterInUse,
};

pub const AcceptOutcome = union(enum) {
    allow,
    reject: AbortReason,
};

pub const SyncStats = struct {
    namespace: NamespaceId,
    sent: u32 = 0,
    recv: u32 = 0,
};

/// Product-level inbound frame ceiling (bytes), enforceable on the 4-byte
/// length header BEFORE any body allocation. The wire cap stays
/// `wire.max_message_size` (1 GiB, inclusive) for outbound compatibility with
/// rust iroh-docs; inbound, one sync frame carries ranger parts whose values
/// are signed entries (~300 B each), so 64 MiB admits ~200k entries in one
/// frame — far above any legitimate `max_set_size`/split exchange — while
/// bounding a peer that declares a gigabyte frame.
pub const default_max_inbound_frame_bytes: usize = 64 * 1024 * 1024;

/// Per-session limits (product policy). `max_inbound_frame_bytes` caps one
/// declared frame length before body allocation; `session_aggregate_deadline_ms`
/// caps ONE sync session across all frames.
pub const SessionLimits = struct {
    max_inbound_frame_bytes: usize = default_max_inbound_frame_bytes,
    session_aggregate_deadline_ms: u64 = default_session_aggregate_deadline_ms,
};

/// Per-session completion token: monotonically allocated on each session
/// start. Never reused across sessions. Tokens are process-wide unique
/// (L8 FR2 A2): a waiter reused on ANOTHER handler must never match a late
/// finish from its first session, so the allocator is global, not per-handler.
pub const SessionToken = u64;

/// Process-wide monotonic session-token source (see `SessionToken`).
/// `AtomicU64` not a raw 64-bit atomic: Zig rejects 64-bit atomics on 32-bit
/// targets and `check-32bit` compiles this file (x86-linux-musl/riscv32).
var global_session_token = atomic_u64.AtomicU64.init(1);

pub const SessionOutcome = union(enum) {
    completed: SyncStats,
    failed: anyerror,
};

/// Per-session completion waiter. Caller-owned (stack OK); registered with the
/// Handler's bounded live-session registry at session start, published by the
/// session thread on EVERY exit path, removed by the completing/cancelling side.
pub const SessionWaiter = struct {
    token: SessionToken = 0,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    outcome: SessionOutcome = .{ .failed = error.SessionNotCompleted },

    pub fn wait(self: *const SessionWaiter, io: std.Io, timeout_ms: u64) Error!SessionOutcome {
        var waited: u64 = 0;
        while (!self.done.load(.acquire) and waited < timeout_ms) {
            io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
            waited += 10;
        }
        if (!self.done.load(.acquire)) return error.HandlerTimeout;
        return self.outcome;
    }

    fn publish(self: *SessionWaiter, outcome: SessionOutcome) void {
        self.outcome = outcome;
        self.done.store(true, .release);
    }
};

/// Test-only deterministic pause gate (L8 FR2 A2): a session thread pauses
/// between its session body returning and publishing its outcome to the
/// waiter, proving no outcome is published before the session function
/// returns. Gated behind `builtin.is_test` (absent from production builds).
pub const SessionGate = if (builtin.is_test) struct {
    reached: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    pub fn pause(self: *@This()) void {
        self.reached.store(true, .release);
        while (!self.release.load(.acquire)) std.atomic.spinLoopHint();
    }
} else void;

/// Bound on live sessions registered on one Handler (the completion registry is
/// a fixed table: no allocation, bounded by live sessions).
pub const max_live_sessions: usize = 64;

const SessionSlot = struct {
    token: SessionToken = 0,
    waiter: ?*SessionWaiter = null,
    /// Cancellation handle for the session's connection: `shutdown()` closes
    /// it so a session blocked in a stream read exits promptly (F6).
    conn: ?tr.Connection = null,
    /// Set when the session function actually started for this slot (L8 FR2
    /// A2). `shutdown` publishes the terminal outcome itself ONLY for slots
    /// no session ever started for; a started session publishes its own
    /// outcome when its function returns.
    started: bool = false,
};

fn lockAtomic(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) std.atomic.spinLoopHint();
}

pub const Handler = struct {
    allocator: std.mem.Allocator,
    store: *MemoryStore,
    accept: ?*const fn (NamespaceId) AcceptOutcome = null,
    /// Product inbound frame ceiling + aggregate session deadline (see
    /// `SessionLimits`). Configured by the caller before sessions start.
    limits: SessionLimits = .{},
    /// Per-session completion registry (tokens → caller-owned waiters).
    /// Guarded by `sessions_mutex`; critical sections are index scans.
    sessions_mutex: std.atomic.Mutex = .unlocked,
    sessions: [max_live_sessions]SessionSlot = [_]SessionSlot{.{}} ** max_live_sessions,
    closed: bool = false,
    /// Set by `shutdown()`; polled by the session read loops so a published
    /// terminal outcome means the session thread is exiting (F6).
    cancel_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    /// Test-only (builtin.is_test): pause the session thread after its body
    /// exits and before it publishes its outcome (L8 FR2 A2).
    test_session_gate: if (builtin.is_test) ?*SessionGate else void = if (builtin.is_test) null else {},

    pub fn protocolHandler(self: *Handler) protocol.ProtocolHandler {
        return .{
            .context = self,
            .vtable = &vtable,
        };
    }

    fn lockSessions(self: *Handler) void {
        lockAtomic(&self.sessions_mutex);
    }

    fn unlockSessions(self: *Handler) void {
        self.sessions_mutex.unlock();
    }

    /// Register a caller-owned waiter for a new session. Returns the waiter
    /// carrying its monotonic token. Fails when the handler is shutting down or
    /// `max_live_sessions` sessions are already live.
    pub fn beginSession(self: *Handler, waiter: *SessionWaiter) Error!SessionToken {
        self.lockSessions();
        defer self.unlockSessions();
        if (self.closed) return error.HandlerClosed;
        // A waiter already registered for a live session must not be reused:
        // its completion slot is identified by token, and a second registration
        // would corrupt both completions.
        for (&self.sessions) |*slot| {
            if (slot.waiter) |w| {
                if (w == waiter) return error.WaiterInUse;
            }
        }
        for (&self.sessions) |*slot| {
            if (slot.waiter == null) {
                const token = global_session_token.fetchAdd(1, .monotonic);
                // Fresh per-session waiter state: a reused waiter must not
                // return the previous session's stale outcome.
                waiter.done.store(false, .release);
                waiter.outcome = .{ .failed = error.SessionNotCompleted };
                waiter.token = token;
                slot.* = .{ .token = token, .waiter = waiter };
                return token;
            }
        }
        return error.TooManySessions;
    }

    /// Start the run of a registered session (L8 FR2 A2): refuses when the
    /// handler is closing — the waiter is left UNTOUCHED (its registration and
    /// whatever outcome shutdown published stay as they are) — else atomically
    /// marks the slot started and attaches the connection so `shutdown()` can
    /// cancel it. Returns the session's token captured under the registry
    /// lock; every later publish for this session must match that token.
    fn startRun(self: *Handler, waiter: *SessionWaiter, conn: tr.Connection) Error!SessionToken {
        self.lockSessions();
        defer self.unlockSessions();
        if (self.closed) return error.HandlerClosed;
        for (&self.sessions) |*slot| {
            if (slot.waiter) |w| {
                if (w == waiter) {
                    slot.started = true;
                    slot.conn = conn;
                    return slot.token;
                }
            }
        }
        // A waiter that was never registered here (caller bug): the session
        // still runs, keyed by whatever token the waiter currently carries.
        return waiter.token;
    }

    /// Test-only (L8 FR2 A2): hold the session thread at the publish gate.
    fn pauseBeforePublish(self: *Handler) void {
        if (builtin.is_test) {
            if (self.test_session_gate) |gate| gate.pause();
        }
    }

    /// Publish `outcome` to the waiter registered for the session token
    /// captured at `startRun` and remove it from the registry. Publishes only
    /// when the waiter still carries THAT token and is unpublished: a waiter
    /// since reused for a new session (on this or another handler) carries a
    /// new token and is never written by this late finish (L8 FR2 A2).
    fn finishSession(self: *Handler, waiter: *SessionWaiter, token: SessionToken, outcome: SessionOutcome) void {
        self.lockSessions();
        defer self.unlockSessions();
        for (&self.sessions) |*slot| {
            if (slot.waiter) |w| {
                if (slot.token == token and w == waiter) {
                    slot.* = .{};
                    if (waiter.token == token and !waiter.done.load(.acquire)) waiter.publish(outcome);
                    return;
                }
            }
        }
        // Slot already cleared (e.g. by shutdown, which never publishes for a
        // started session): this session's own outcome is still published, but
        // never into a waiter that now carries a new session's token.
        if (waiter.token == token and !waiter.done.load(.acquire)) waiter.publish(outcome);
    }

    /// Remove a waiter with a failure outcome (early failure paths).
    fn cancelSession(self: *Handler, waiter: *SessionWaiter, token: SessionToken, err: anyerror) void {
        self.finishSession(waiter, token, .{ .failed = err });
    }

    /// Refuse new sessions, publish `error.HandlerClosed` for every waiter no
    /// session function ever started for, and cancel the started sessions'
    /// connections so a session blocked in a stream read exits promptly and
    /// publishes its OWN terminal outcome when its function returns (L8 FR2
    /// A2): a published outcome always means the session thread is finished.
    /// `shutdown` itself never waits on session threads; its cost is the
    /// registry scan plus one connection close per live session, and a Router
    /// join is bounded by the session teardown (cancel-flag propagation plus
    /// the aggregate session deadline as the backstop), not extended by it.
    /// Called from the Router's graceful-shutdown hook.
    pub fn shutdown(self: *Handler) void {
        self.cancel_flag.store(true, .release);
        var conns: [max_live_sessions]?tr.Connection = @splat(null);
        var n: usize = 0;
        self.lockSessions();
        self.closed = true;
        for (&self.sessions) |*slot| {
            if (slot.waiter) |w| {
                if (!slot.started) {
                    // No session function ever started for this waiter, so
                    // none ever will (the handler is closed): shutdown itself
                    // publishes the terminal outcome.
                    if (!w.done.load(.acquire)) w.publish(.{ .failed = error.HandlerClosed });
                }
                if (slot.conn) |c| {
                    if (n < conns.len) {
                        conns[n] = c;
                        n += 1;
                    }
                }
                slot.* = .{};
            }
        }
        self.unlockSessions();
        // Close outside the registry lock: closing may take the engine pump
        // lock that a blocked session read holds except while parked.
        for (conns[0..n]) |mc| {
            if (mc) |c| c.close();
        }
    }

    pub fn connectAndSync(self: *Handler, conn: tr.Connection, namespace: NamespaceId) Error!SyncStats {
        var waiter: SessionWaiter = .{};
        _ = try self.beginSession(&waiter);
        return self.connectAndSyncFor(&waiter, conn, namespace);
    }

    /// Client-role sync for a caller-registered session waiter (`beginSession`
    /// first). The session outcome is published ONLY for this session's token,
    /// and only when this function returns — a session refused because the
    /// handler is closing publishes nothing.
    pub fn connectAndSyncFor(self: *Handler, waiter: *SessionWaiter, conn: tr.Connection, namespace: NamespaceId) Error!SyncStats {
        const token = try self.startRun(waiter, conn);
        const stats = self.syncImpl(conn, namespace) catch |err| {
            self.pauseBeforePublish();
            self.cancelSession(waiter, token, err);
            return err;
        };
        self.pauseBeforePublish();
        self.finishSession(waiter, token, .{ .completed = stats });
        return stats;
    }

    fn syncImpl(self: *Handler, conn: tr.Connection, namespace: NamespaceId) Error!SyncStats {
        const stream = try conn.openBi();
        // A service must not be held for ever by a peer that opens a stream
        // and is silent: bound this stream's waits by the service limit.
        stream.send.setTimeout(limits.service_stream_wait_ns);
        stream.recv.setTimeout(limits.service_stream_wait_ns);
        // A2 M6: both sync roles finish send, then drain receive to EOF; stop
        // is error-only.
        errdefer stream.recv.stop() catch {};
        errdefer stream.send.reset();
        const io = conn.io();
        var wbuf: [4096]u8 = undefined;
        var sw = stream.send.writer(wbuf[0..]);
        var rbuf: [4096]u8 = undefined;
        var sr = stream.recv.reader(rbuf[0..]);
        const clock: ReadClock = .{ .wall = io };
        var budget = SessionBudget{
            .clock = clock,
            .start_ns = clock.now(),
            .deadline_ms = self.limits.session_aggregate_deadline_ms,
        };
        const cancel: *const std.atomic.Value(bool) = &self.cancel_flag;
        const stats = try runAliceWith(self.allocator, clock, stream.send, &sw, &sr, self.store, namespace, .{
            .limits = self.limits,
            .budget = &budget,
            .cancel = cancel,
        });
        stream.send.finish(&sw) catch {};
        const remaining = budget.remainingMs() orelse return error.SessionDeadline;
        try drainRecvToEofWithinCancel(clock, sr.reader(), @min(session_read_deadline_ms, remaining), cancel);
        return stats;
    }

    pub fn acceptSession(self: *Handler, conn: tr.Connection) Error!void {
        var waiter: SessionWaiter = .{};
        _ = try self.beginSession(&waiter);
        return self.acceptFor(&waiter, conn);
    }

    /// Server-role accept for the given session waiter (`beginSession` first).
    pub fn acceptFor(self: *Handler, waiter: *SessionWaiter, conn: tr.Connection) Error!void {
        const token = try self.startRun(waiter, conn);
        const stats = self.acceptImplBody(conn) catch |err| {
            self.pauseBeforePublish();
            self.cancelSession(waiter, token, err);
            return err;
        };
        self.pauseBeforePublish();
        self.finishSession(waiter, token, .{ .completed = stats });
    }

    fn acceptImplBody(self: *Handler, conn: tr.Connection) Error!SyncStats {
        // A service must not be held for ever by a peer that is silent: bound
        // the stream accept and the stream's waits by the service limit.
        conn.setAcceptTimeout(limits.service_stream_wait_ns);
        const stream = try conn.acceptBi();
        stream.send.setTimeout(limits.service_stream_wait_ns);
        stream.recv.setTimeout(limits.service_stream_wait_ns);
        // A2 M6: finish send, then drain receive to EOF (Rust handle_connection
        // reads to end after finish); stop is error-only.
        errdefer stream.recv.stop() catch {};
        errdefer stream.send.reset();
        const io = conn.io();
        var wbuf: [4096]u8 = undefined;
        var sw = stream.send.writer(wbuf[0..]);
        var rbuf: [4096]u8 = undefined;
        var sr = stream.recv.reader(rbuf[0..]);
        const accept_cb = self.accept;
        const clock: ReadClock = .{ .wall = io };
        var budget = SessionBudget{
            .clock = clock,
            .start_ns = clock.now(),
            .deadline_ms = self.limits.session_aggregate_deadline_ms,
        };
        var stats: SyncStats = .{ .namespace = .fromBytes([_]u8{0} ** 32) };
        const cancel: *const std.atomic.Value(bool) = &self.cancel_flag;
        if (runBobWith(self.allocator, clock, stream.send, &sw, &sr, self.store, accept_cb, .{
            .limits = self.limits,
            .budget = &budget,
            .cancel = cancel,
        })) |got| {
            stats = got;
        } else |err| switch (err) {
            // An accepted-and-rejected namespace still finishes+drains (old
            // acceptImpl swallowed `error.Rejected` and drained to EOF).
            error.Rejected => stats.recv = 1,
            else => return err,
        }
        stream.send.finish(&sw) catch {};
        const remaining = budget.remainingMs() orelse return error.SessionDeadline;
        try drainRecvToEofWithinCancel(clock, sr.reader(), @min(session_read_deadline_ms, remaining), cancel);
        return stats;
    }

    fn acceptImpl(ctx: *anyopaque, conn: tr.Connection) anyerror!protocol.AcceptDisposition {
        const self: *Handler = @ptrCast(@alignCast(ctx));
        self.acceptSession(conn) catch |err| return err;
        return .closed;
    }

    fn shutdownImpl(ctx: *anyopaque) void {
        const self: *Handler = @ptrCast(@alignCast(ctx));
        self.shutdown();
    }

    const vtable: protocol.ProtocolHandler.VTable = .{
        .accept = acceptImpl,
        .shutdown = shutdownImpl,
    };
};

/// Per-session aggregate budget: ONE wall-clock deadline across every frame of
/// a session (not merely per read). `remainingMs()` returns null once the
/// session is over — a peer that keeps sending valid bytes cannot extend it
/// indefinitely because the budget never grows.
pub const SessionBudget = struct {
    clock: ReadClock,
    start_ns: i96,
    deadline_ms: u64,

    pub fn init(clock: ReadClock, deadline_ms: u64) SessionBudget {
        return .{ .clock = clock, .start_ns = clock.now(), .deadline_ms = deadline_ms };
    }

    pub fn remainingMs(self: *const SessionBudget) ?u64 {
        const elapsed = self.clock.now() - self.start_ns;
        if (elapsed < 0) return self.deadline_ms;
        const elapsed_ms: u64 = @intCast(@divTrunc(elapsed, std.time.ns_per_ms));
        if (elapsed_ms >= self.deadline_ms) return null;
        return self.deadline_ms - elapsed_ms;
    }
};

/// How one session reads frames: product inbound ceiling + optional aggregate
/// session budget.
pub const SessionRead = struct {
    limits: SessionLimits = .{},
    budget: ?*SessionBudget = null,
    /// Optional cancellation flag polled by the bounded read loops (F6: a
    /// docs Handler shutdown makes in-flight session reads exit promptly).
    cancel: ?*const std.atomic.Value(bool) = null,
};

fn readCancelled(cancel: ?*const std.atomic.Value(bool)) bool {
    return if (cancel) |c| c.load(.acquire) else false;
}

pub fn runAlice(
    allocator: std.mem.Allocator,
    io: std.Io,
    send: tr.SendStream,
    send_w: *tr.SendWriter,
    recv: *tr.RecvReader,
    store: *MemoryStore,
    namespace: NamespaceId,
) Error!SyncStats {
    return runAliceWith(allocator, .{ .wall = io }, send, send_w, recv, store, namespace, .{});
}

pub fn runAliceWith(
    allocator: std.mem.Allocator,
    clock: ReadClock,
    send: tr.SendStream,
    send_w: *tr.SendWriter,
    recv: *tr.RecvReader,
    store: *MemoryStore,
    namespace: NamespaceId,
    read: SessionRead,
) Error!SyncStats {
    _ = send;
    var stats = SyncStats{ .namespace = namespace };
    {
        var init_msg = try ranger.initialMessage(allocator, store, namespace);
        defer init_msg.deinit();
        try writeFrame(allocator, send_w, .{
            .init = .{ .namespace = namespace, .message = &init_msg },
        });
    }
    stats.sent += 1;

    var rounds: u32 = 0;
    while (true) {
        if (rounds >= 100) return error.TooManyRounds;
        var decoded = readFrameWith(allocator, clock, recv.reader(), read) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        defer decoded.deinit();
        stats.recv += 1;
        rounds += 1;
        switch (decoded) {
            .init => return error.UnexpectedInit,
            .abort => return error.RemoteAbort,
            .sync => |*msg| {
                var reply = try ranger.processMessage(allocator, store, namespace, msg, .{});
                if (reply) |*out| {
                    defer out.deinit();
                    try writeFrame(allocator, send_w, .{ .sync = out });
                    stats.sent += 1;
                } else break;
            },
        }
    }
    return stats;
}

pub fn runBob(
    allocator: std.mem.Allocator,
    io: std.Io,
    send: tr.SendStream,
    send_w: *tr.SendWriter,
    recv: *tr.RecvReader,
    store: *MemoryStore,
    accept: ?*const fn (NamespaceId) AcceptOutcome,
) Error!SyncStats {
    return runBobWith(allocator, .{ .wall = io }, send, send_w, recv, store, accept, .{});
}

pub fn runBobWith(
    allocator: std.mem.Allocator,
    clock: ReadClock,
    send: tr.SendStream,
    send_w: *tr.SendWriter,
    recv: *tr.RecvReader,
    store: *MemoryStore,
    accept: ?*const fn (NamespaceId) AcceptOutcome,
    read: SessionRead,
) Error!SyncStats {
    var decoded = readFrameWith(allocator, clock, recv.reader(), read) catch |err| switch (err) {
        error.EndOfStream => return error.StreamClosedBeforeInit,
        else => return err,
    };
    defer decoded.deinit();

    const namespace = switch (decoded) {
        .init => |i| i.namespace,
        .sync => return error.UnexpectedSync,
        .abort => return error.UnexpectedAbort,
    };

    if (accept) |cb| {
        switch (cb(namespace)) {
            .allow => {},
            .reject => |reason| {
                try writeFrame(allocator, send_w, .{ .abort = reason });
                send.finish(send_w) catch {};
                return error.Rejected;
            },
        }
    }

    var stats = SyncStats{ .namespace = namespace, .recv = 1 };
    const current = try decoded.protocol();
    var reply = try ranger.processMessage(allocator, store, namespace, current, .{});
    if (reply) |*out| {
        defer out.deinit();
        try writeFrame(allocator, send_w, .{ .sync = out });
        stats.sent += 1;
    } else return stats;

    var rounds: u32 = 0;
    while (true) {
        if (rounds >= 100) return error.TooManyRounds;
        var next = readFrameWith(allocator, clock, recv.reader(), read) catch |err| switch (err) {
            error.EndOfStream => break,
            else => return err,
        };
        defer next.deinit();
        stats.recv += 1;
        rounds += 1;
        switch (next) {
            .init => return error.DoubleInit,
            .abort => return error.UnexpectedAbort,
            .sync => |*msg| {
                var more = try ranger.processMessage(allocator, store, namespace, msg, .{});
                if (more) |*out| {
                    defer out.deinit();
                    try writeFrame(allocator, send_w, .{ .sync = out });
                    stats.sent += 1;
                } else break;
            },
        }
    }
    return stats;
}

fn writeFrame(allocator: std.mem.Allocator, send: *tr.SendWriter, view: wire.EncodeView) Error!void {
    const frame = try wire.encodeFrame(allocator, view);
    defer allocator.free(frame);
    const writer = send.writer();
    try writer.writeAll(frame);
    try writer.flush();
}

/// Base wall-clock budget for ONE live-session drain/read call and for the
/// fixed parts of a frame read (the 4-byte length header, the trailing-byte
/// drain). No longer than either engine's default stream timeout (picoquic
/// `stream_fin_timeout` 30 s, noq `stream_timeout` 60 s): the engine bounds
/// each individual fill, and this outer deadline prevents repeated
/// `ReadFailed` retries from multiplying that bound (a retry-count budget of
/// 15,000 × 60 s could pin a handler for hours).
///
/// Engine-overshoot bound (RULING-2 item 2): the transport read API is not
/// deadline-aware, so one engine fill can block for up to the stream's wait
/// limit after this budget expires. The docs service sets that limit to
/// `limits.service_stream_wait_ns` (60 s, the same on every product) on both
/// streams of a session (`syncImpl` / `acceptImplBody`). The worst-case
/// wall-clock hold of a call is therefore its budget below PLUS at most one
/// service stream wait. A deadline-aware engine read is not in S4.
const session_read_deadline_ms: u64 = 30_000;

/// Product-level aggregate session deadline: ONE session's total wall-clock
/// budget across all frames = the base read budget (30 s) plus the time one
/// maximum-size wire frame (1 GiB) takes at the minimum honest throughput floor
/// (64 KiB/s): 30,000 + ceil(1073741824 * 1000 / 65536) = 16,414,000 ms
/// (~4 h 33 m 34 s). It admits a legitimate maximum-size replica transfer at
/// the slowest supported uplink while bounding a peer that streams valid bytes
/// forever (the budget never grows with received bytes).
pub const default_session_aggregate_deadline_ms: u64 = frameBodyBudgetMs(wire.max_message_size);

/// Minimum throughput an honest peer is assumed to sustain while delivering a
/// docs frame body, used to scale the body read budget with the declared
/// length. 64 KiB/s (512 kbit/s) is the slowest last-mile/uplink class an
/// honest sync peer is assumed to occupy, so a multi-megabyte frame from a
/// slow-but-progressing peer passes instead of failing on a flat 30 s budget.
/// Worst case at `wire.max_message_size` (1 GiB): 30 s + 1 GiB / 64 KiB/s =
/// 16,414 s (~4 h 33 m 34 s) for one body read, plus at most one engine stream
/// timeout of overshoot.
const min_frame_throughput_bytes_per_sec: u64 = 64 * 1024;

/// Frame-body read budget: the base budget plus the time `len` bytes take at
/// the minimum-throughput floor (rounded up to the next millisecond).
fn frameBodyBudgetMs(len: usize) u64 {
    const len_u64: u64 = @intCast(len);
    const scaled_ms = (len_u64 * std.time.ms_per_s + min_frame_throughput_bytes_per_sec - 1) /
        min_frame_throughput_bytes_per_sec;
    return session_read_deadline_ms + scaled_ms;
}

/// FR3 §5.1: first incremental body chunk request (never the declared length).
const initial_frame_body_chunk: usize = 64 * 1024;

/// Earned body budget for a `received`-byte partial body: the injected base
/// plus the time those received bytes take at the minimum-throughput floor
/// (rounded up to the next millisecond). Production base 30,000 ms makes this
/// exactly `frameBodyBudgetMs(received)`. No-progress attempts never increase
/// it.
fn earnedBodyBudgetMs(base_deadline_ms: u64, received: usize) u64 {
    const received_u64: u64 = @intCast(received);
    const scaled_ms = (received_u64 * std.time.ms_per_s + min_frame_throughput_bytes_per_sec - 1) /
        min_frame_throughput_bytes_per_sec;
    return base_deadline_ms + scaled_ms;
}

/// Fake clock state for deterministic tests: namespace in fake nanoseconds
/// plus a test-only sleep counter (proves zero-progress sleeps without
/// advancing real time).
const FakeClock = struct {
    ns: i96 = 0,
    sleeps: usize = 0,
};

/// Clock for one bounded read call. Production passes `.wall`; tests pass
/// `.fake` to advance time deterministically without sleeping.
const ReadClock = union(enum) {
    wall: std.Io,
    fake: *FakeClock,

    fn now(self: ReadClock) i96 {
        return switch (self) {
            .wall => |io| std.Io.Clock.now(.awake, io).nanoseconds,
            .fake => |fc| fc.ns,
        };
    }

    fn sleepOneMs(self: ReadClock) void {
        switch (self) {
            .wall => |io| std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {},
            .fake => |fc| fc.sleeps += 1,
        }
    }
};

fn deadlineExpired(clock: ReadClock, start_ns: i96, deadline_ms: u64) bool {
    const now_ns = clock.now();
    const budget_ns: i96 = @as(i96, @intCast(deadline_ms)) * std.time.ns_per_ms;
    return now_ns - start_ns >= budget_ns;
}

/// Drain the receive half to EOF (Rust `read_to_end(0)` after finish): EOF
/// immediately after the expected frames is success; ANY received byte
/// exceeds the zero-byte limit and fails the exchange with
/// `TrailingFrameData` (reference `ReadToEndError::TooLong`). The call is
/// bounded by one wall-clock deadline, never by a retry count, and the
/// deadline is checked on every attempted read, successful or failed.
fn drainRecvToEof(io: std.Io, reader: *std.Io.Reader) Error!void {
    return drainRecvToEofWithin(io, reader, session_read_deadline_ms);
}

fn drainRecvToEofWithin(io: std.Io, reader: *std.Io.Reader, deadline_ms: u64) Error!void {
    return drainRecvToEofWithinClock(.{ .wall = io }, reader, deadline_ms);
}

fn drainRecvToEofWithinCancel(clock: ReadClock, reader: *std.Io.Reader, deadline_ms: u64, cancel: ?*const std.atomic.Value(bool)) Error!void {
    return drainRecvToEofWithinClockCancel(clock, reader, deadline_ms, cancel);
}

fn drainRecvToEofWithinClock(clock: ReadClock, reader: *std.Io.Reader, deadline_ms: u64) Error!void {
    return drainRecvToEofWithinClockCancel(clock, reader, deadline_ms, null);
}

fn drainRecvToEofWithinClockCancel(clock: ReadClock, reader: *std.Io.Reader, deadline_ms: u64, cancel: ?*const std.atomic.Value(bool)) Error!void {
    const start_ns = clock.now();
    var buf: [1]u8 = undefined;
    while (true) {
        if (readCancelled(cancel)) return error.HandlerClosed;
        if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
        var data = [1][]u8{buf[0..]};
        const n = reader.readVec(&data) catch |err| switch (err) {
            error.EndOfStream => {
                // EOF is a read result like any other: a read that blocked past
                // the budget fails closed instead of succeeding.
                if (readCancelled(cancel)) return error.HandlerClosed;
                if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
                return;
            },
            error.ReadFailed => {
                if (readCancelled(cancel)) return error.HandlerClosed;
                if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
                clock.sleepOneMs();
                continue;
            },
        };
        // Check after every read attempt, successful or failed: a trailing
        // byte that arrives past the budget reports the deadline error.
        if (readCancelled(cancel)) return error.HandlerClosed;
        if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
        if (n == 0) {
            // `readVec` returns 0 when the reader buffered bytes internally or
            // made no progress; loop under the same deadline.
            if (reader.bufferedLen() == 0) clock.sleepOneMs();
            continue;
        }
        return error.TrailingFrameData;
    }
}

fn readExactWithin(io: std.Io, reader: *std.Io.Reader, buf: []u8, deadline_ms: u64) Error!void {
    return readExactWithinClock(.{ .wall = io }, reader, buf, deadline_ms);
}

fn readExactWithinClock(clock: ReadClock, reader: *std.Io.Reader, buf: []u8, deadline_ms: u64) Error!void {
    return readExactWithinClockCancel(clock, reader, buf, deadline_ms, null);
}

fn readExactWithinClockCancel(clock: ReadClock, reader: *std.Io.Reader, buf: []u8, deadline_ms: u64, cancel: ?*const std.atomic.Value(bool)) Error!void {
    var filled: usize = 0;
    const start_ns = clock.now();
    while (filled < buf.len) {
        if (readCancelled(cancel)) return error.HandlerClosed;
        // The deadline binds every iteration: a peer that returns one byte per
        // read attempt cannot keep extending the call.
        if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
        var data = [1][]u8{buf[filled..]};
        // One vtable attempt per iteration (`readVec`, not `readSliceShort`,
        // which loops internally until the whole destination fills and would
        // hide partial successes from the deadline).
        const n = reader.readVec(&data) catch |err| switch (err) {
            error.EndOfStream => {
                if (readCancelled(cancel)) return error.HandlerClosed;
                if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
                // A clean FIN before the first byte of a frame ends the
                // exchange; a FIN after part of the 4-byte length header is a
                // truncated frame.
                return if (filled == 0) error.EndOfStream else error.TruncatedFrame;
            },
            // noq's stream reader blocks until bytes/EOF or its own stream
            // timeout; a ReadFailed is retried only until this call's single
            // wall-clock deadline (never a fixed retry count).
            error.ReadFailed => {
                if (readCancelled(cancel)) return error.HandlerClosed;
                if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
                clock.sleepOneMs();
                continue;
            },
        };
        // Check after EVERY read attempt, successful or failed: a partial
        // success or a blocked read that returned past the budget fails here.
        if (readCancelled(cancel)) return error.HandlerClosed;
        if (deadlineExpired(clock, start_ns, deadline_ms)) return error.ReadFailed;
        if (n == 0) {
            if (reader.bufferedLen() == 0) clock.sleepOneMs();
            continue;
        }
        filled += n;
    }
}

fn readFrame(allocator: std.mem.Allocator, io: std.Io, recv: *tr.RecvReader) Error!wire.Decoded {
    return readFrameWith(allocator, .{ .wall = io }, recv.reader(), .{});
}

/// r3u wire-cap reader (1 GiB inclusive, no aggregate session budget): the
/// pre-Slice-8 behavior pinned by the r3u frame tests.
fn readFrameFromReader(allocator: std.mem.Allocator, clock: ReadClock, reader: *std.Io.Reader) Error!wire.Decoded {
    return readFrameWith(allocator, clock, reader, .{ .limits = .{
        .max_inbound_frame_bytes = wire.max_message_size,
        .session_aggregate_deadline_ms = std.math.maxInt(u64),
    } });
}

/// One frame read under the session's product inbound ceiling and aggregate
/// session budget. The 4-byte length header is checked against
/// `limits.max_inbound_frame_bytes` (= the 1 GiB wire cap AND the product
/// policy) BEFORE any body allocation; the body budget is EARNED from received
/// bytes (FR3 A-1/§5.1), capped by the remaining aggregate session budget.
fn readFrameWith(
    allocator: std.mem.Allocator,
    clock: ReadClock,
    reader: *std.Io.Reader,
    read: SessionRead,
) Error!wire.Decoded {
    var len_buf: [4]u8 = undefined;
    const header_base = frameBaseBudgetMs(read) orelse return error.SessionDeadline;
    try readExactWithinClockCancel(clock, reader, &len_buf, header_base, read.cancel);
    const len: usize = std.mem.readInt(u32, &len_buf, .big);
    if (wire.exceedsMax(len, read.limits.max_inbound_frame_bytes)) return error.MessageTooLarge;
    // F7: the aggregate session budget is a HARD wall inside one frame body:
    // the earned per-frame deadline is capped by what remains of the
    // aggregate budget at body start.
    const aggregate_remaining: ?u64 = if (read.budget) |b| (b.remainingMs() orelse return error.SessionDeadline) else null;
    const body_base = frameBaseBudgetMs(read) orelse return error.SessionDeadline;
    const decoded = readFrameFromReaderWithinCapped(allocator, clock, reader, body_base, len, aggregate_remaining, read.cancel) catch |err| {
        if (err == error.HandlerClosed) return error.HandlerClosed;
        // A body deadline that fires because the AGGREGATE session budget is
        // exhausted is reported as the aggregate deadline.
        if (read.budget) |b| {
            if (b.remainingMs() == null) return error.SessionDeadline;
        }
        return err;
    };
    return decoded;
}

/// Base budget for one read step: the per-read floor capped by what remains of
/// the aggregate session budget (null → session over).
fn frameBaseBudgetMs(read: SessionRead) ?u64 {
    const budget = read.budget orelse return session_read_deadline_ms;
    const remaining = budget.remainingMs() orelse return null;
    return @min(session_read_deadline_ms, remaining);
}

/// FR3 §5.1 body-only reader: `declared_len` is already parsed and size-checked;
/// this function reads only the body incrementally (initial chunk <= 64 KiB,
/// precise capped doubling growth, earned deadline `base_deadline_ms +
/// ceil(received*1000/65536)` checked after every attempt).
fn readFrameFromReaderWithin(
    allocator: std.mem.Allocator,
    clock: ReadClock,
    reader: *std.Io.Reader,
    base_deadline_ms: u64,
    declared_len: usize,
) Error!wire.Decoded {
    return readFrameFromReaderWithinCapped(allocator, clock, reader, base_deadline_ms, declared_len, null, null);
}

fn readFrameFromReaderWithinCapped(
    allocator: std.mem.Allocator,
    clock: ReadClock,
    reader: *std.Io.Reader,
    base_deadline_ms: u64,
    declared_len: usize,
    aggregate_remaining_ms: ?u64,
    cancel: ?*const std.atomic.Value(bool),
) Error!wire.Decoded {
    var body: std.ArrayListUnmanaged(u8) = .empty;
    defer body.deinit(allocator);
    if (declared_len != 0) {
        // Body start time: captured immediately before the first body read,
        // after the header.
        const body_start_ns = clock.now();
        while (body.items.len < declared_len) {
            if (readCancelled(cancel)) return error.HandlerClosed;
            const received = body.items.len;
            const remaining = declared_len - received;
            const chunk = @min(remaining, initial_frame_body_chunk);
            const earned = earnedBodyBudgetMs(base_deadline_ms, received);
            // F7: the aggregate session deadline caps the earned per-frame
            // budget, so a trickled max-size frame stops at the aggregate wall.
            const deadline_ms = if (aggregate_remaining_ms) |cap| @min(earned, cap) else earned;
            if (deadlineExpired(clock, body_start_ns, deadline_ms)) return error.ReadFailed;
            if (body.capacity < received + chunk) {
                const next_cap = @min(declared_len, @max(received + chunk, body.capacity * 2));
                try body.ensureTotalCapacityPrecise(allocator, next_cap);
            }
            const dest = body.unusedCapacitySlice()[0..chunk];
            var data = [1][]u8{dest};
            const n = reader.readVec(&data) catch |err| switch (err) {
                error.EndOfStream => {
                    if (readCancelled(cancel)) return error.HandlerClosed;
                    if (deadlineExpired(clock, body_start_ns, deadline_ms)) return error.ReadFailed;
                    // A clean FIN inside a declared body is a truncated frame,
                    // never the end of an exchange.
                    return error.TruncatedFrame;
                },
                error.ReadFailed => {
                    if (readCancelled(cancel)) return error.HandlerClosed;
                    if (deadlineExpired(clock, body_start_ns, deadline_ms)) return error.ReadFailed;
                    clock.sleepOneMs();
                    continue;
                },
            };
            if (readCancelled(cancel)) return error.HandlerClosed;
            if (deadlineExpired(clock, body_start_ns, deadline_ms)) return error.ReadFailed;
            if (n == 0) {
                if (reader.bufferedLen() == 0) clock.sleepOneMs();
                continue;
            }
            // Only bytes actually returned become logical body; spare capacity
            // is never appended.
            body.items.len += n;
        }
    }
    // A decoder that runs out of bytes inside the frame (a zero-length body,
    // or a body that stops inside a field) is a truncated frame, never the end
    // of the exchange: `EndOfStream` is reserved for the transport read before
    // a new length header.
    return wire.decodePostcard(allocator, body.items) catch |err| switch (err) {
        error.EndOfStream => error.TruncatedFrame,
        else => |e| return e,
    };
}

const RangerSpec = struct {
    author_seed: u8,
    key_hex: []const u8,
    content_hex: []const u8,
    timestamp: u64,
};

const Survivor = struct {
    ns_seed: u8,
    author_seed: u8,
    key_hex: []const u8,
    timestamp: u64,
    content_hash_hex: []const u8,
};

const RangerCase = struct {
    id: []const u8,
    ns_seed: u8,
    alice: []RangerSpec,
    bob: []RangerSpec,
    alice_final: []Survivor,
    bob_final: []Survivor,
    alice_to_bob: usize,
    bob_to_alice: usize,
    alice_fp_hex: []const u8,
    bob_fp_hex: []const u8,
};

const RangerReport = struct {
    cases: []RangerCase,
};

fn hexDecode(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len == 0) return allocator.alloc(u8, 0);
    if (hex.len % 2 != 0) return error.InvalidHex;
    const out = try allocator.alloc(u8, hex.len / 2);
    _ = std.fmt.hexToBytes(out, hex) catch {
        allocator.free(out);
        return error.InvalidHex;
    };
    return out;
}

fn hex32(hex: []const u8) ![32]u8 {
    if (hex.len != 64) return error.InvalidHex;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidHex;
    return out;
}

fn seedInto(store: *MemoryStore, ns: NamespaceSecret, specs: []const RangerSpec) !void {
    var buf: [1024]u8 = undefined;
    for (specs) |spec| {
        const author = Author.fromBytes([_]u8{spec.author_seed} ** 32);
        const key_bytes = try hexDecode(store.allocator, spec.key_hex);
        defer store.allocator.free(key_bytes);
        const content = try hexDecode(store.allocator, spec.content_hex);
        defer store.allocator.free(content);
        const signed = try SignedEntry.fromParts(
            ns,
            author,
            key_bytes,
            Record.fromContent(content, spec.timestamp),
            &buf,
        );
        _ = try store.insert(signed);
    }
}

fn expectSurvivors(store: *const MemoryStore, ns: NamespaceSecret, want: []const Survivor) !void {
    const Hash = @import("../hash.zig").Hash;
    var got: std.ArrayList(SignedEntry) = .empty;
    defer got.deinit(store.allocator);
    try store.collectNamespace(ns.id(), &got);
    if (got.items.len != want.len) return error.LiveSyncSurvivorCount;
    std.mem.sort(SignedEntry, got.items, {}, struct {
        fn lessThan(_: void, a: SignedEntry, b: SignedEntry) bool {
            return ranger.RecordId.fromEntry(a.entry).order(.fromEntry(b.entry)) == .lt;
        }
    }.lessThan);
    for (got.items, want) |e, w| {
        const key_bytes = try hexDecode(store.allocator, w.key_hex);
        defer store.allocator.free(key_bytes);
        const want_hash = Hash.fromBytes(try hex32(w.content_hash_hex));
        const want_author = Author.fromBytes([_]u8{w.author_seed} ** 32).id();
        if (!e.entry.author.eql(want_author) or
            !std.mem.eql(u8, e.entry.key, key_bytes) or
            e.entry.record.timestamp != w.timestamp or
            !e.entry.record.content_hash.eql(want_hash))
        {
            return error.LiveSyncSurvivorMismatch;
        }
    }
}

pub const ServeOne = struct {
    ep: factory.AnyEndpoint,
    handler: protocol.ProtocolHandler,
    io: std.Io,
    stop: *std.atomic.Value(bool),
    held: ?tr.Connection = null,
    /// When set, the accept publishes its per-session outcome to this waiter
    /// (registered with the handler via `beginSession` before the spawn).
    waiter: ?*SessionWaiter = null,

    pub fn run(self: *ServeOne) void {
        var waited_ms: u64 = 0;
        while (!self.stop.load(.acquire) and waited_ms < 20_000) {
            if (self.ep.tryAcceptReady() catch null) |conn| {
                // Close after the client pump finishes — closing here races
                // alice's last read (ReadFailed / leak if we never close).
                self.held = conn;
                if (self.waiter) |w| {
                    const h: *Handler = @ptrCast(@alignCast(self.handler.context));
                    h.acceptFor(w, conn) catch {};
                } else {
                    _ = self.handler.accept(conn) catch {};
                }
                return;
            }
            self.io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
            waited_ms += 1;
        }
    }

    pub fn closeHeld(self: *ServeOne) void {
        if (self.held) |conn| {
            conn.close();
            self.held = null;
        }
    }
};

pub fn liveOpts(peer: @import("../key.zig").NodeId) factory.Options {
    return .{
        .background_pump = true,
        .accept_unknown_peer = true,
        .expected_peer = peer,
    };
}

/// Live Zig↔Zig `/iroh-sync/1` over a real product Endpoint + Router.
/// Seeds rust `paper-overlap` and requires both stores to match the rust
/// converged set. A pump that skips insert or drops frames stays divergent.
pub fn proveLivePaperOverlap(allocator: std.mem.Allocator, io: std.Io) !void {
    const rust_json = @embedFile("rust_ranger_outcomes.json");
    const parsed = try std.json.parseFromSlice(RangerReport, allocator, rust_json, .{});
    defer parsed.deinit();
    const case = for (parsed.value.cases) |c| {
        if (std.mem.eql(u8, c.id, "paper-overlap")) break c;
    } else return error.MissingPaperOverlap;

    const ns = NamespaceSecret.fromBytes([_]u8{case.ns_seed} ** 32);
    var alice_store = MemoryStore.init(allocator);
    defer alice_store.deinit();
    var bob_store = MemoryStore.init(allocator);
    defer bob_store.deinit();
    try seedInto(&alice_store, ns, case.alice);
    try seedInto(&bob_store, ns, case.bob);

    const key = @import("../key.zig");
    const server_key = key.SecretKey.fromBytes([_]u8{0xD0} ** 32);
    const client_key = key.SecretKey.fromBytes([_]u8{0xD1} ** 32);
    const server_ep = try factory.createForProduct(allocator, io, server_key, ALPN, liveOpts(client_key.public()));
    defer server_ep.deinit();
    var bob: Handler = .{ .allocator = allocator, .store = &bob_store };
    var bob_waiter: SessionWaiter = .{};
    _ = try bob.beginSession(&bob_waiter);
    var stop = std.atomic.Value(bool).init(false);
    var serve: ServeOne = .{
        .ep = server_ep,
        .handler = bob.protocolHandler(),
        .io = io,
        .stop = &stop,
        .waiter = &bob_waiter,
    };
    const serve_thread = try std.Thread.spawn(.{}, ServeOne.run, .{&serve});
    defer {
        stop.store(true, .release);
        serve_thread.join();
    }

    const client_ep = try factory.createForProduct(allocator, io, client_key, ALPN, liveOpts(server_key.public()));
    defer client_ep.deinit();
    const conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer conn.close();

    const negotiated = conn.alpn() orelse return error.MissingAlpn;
    if (!std.mem.eql(u8, negotiated.slice(), ALPN)) return error.WrongAlpn;

    const stream = try conn.openBi();
    defer stream.recv.stop() catch {};
    errdefer stream.send.reset();
    var wbuf: [4096]u8 = undefined;
    var sw = stream.send.writer(wbuf[0..]);
    var rbuf: [4096]u8 = undefined;
    var sr = stream.recv.reader(rbuf[0..]);
    _ = try runAlice(allocator, io, stream.send, &sw, &sr, &alice_store, ns.id());
    stream.send.finish(&sw) catch {};

    switch (try bob_waiter.wait(io, 15_000)) {
        .completed => {},
        .failed => |err| return err,
    }
    serve.closeHeld();
    try expectSurvivors(&alice_store, ns, case.alice_final);
    try expectSurvivors(&bob_store, ns, case.bob_final);
    try expectSurvivors(&alice_store, ns, case.bob_final);
}

pub const proveLiveSync = proveLivePaperOverlap;

test "Router registers /iroh-sync/1 ProtocolHandler" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const key = @import("../key.zig");
    var store = MemoryStore.init(allocator);
    defer store.deinit();
    var h: Handler = .{ .allocator = allocator, .store = &store };
    const ep = try factory.createForProduct(
        allocator,
        io,
        key.SecretKey.fromBytes([_]u8{0xD4} ** 32),
        ALPN,
        .{},
    );
    var builder = protocol.Router.builder(ep, allocator);
    defer {
        builder.deinit();
        ep.deinit();
    }
    _ = try builder.accept(ALPN, h.protocolHandler());
    try std.testing.expect(builder.handlers.get(ALPN) != null);
}

test "live /iroh-sync/1 paper-overlap converges to rust set" {
    try proveLivePaperOverlap(std.testing.allocator, std.testing.io);
}

test "reject abort does not insert into bob" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const key = @import("../key.zig");
    const ns = NamespaceSecret.fromBytes([_]u8{0x11} ** 32);
    const author = Author.fromBytes([_]u8{0x22} ** 32);
    var alice_store = MemoryStore.init(allocator);
    defer alice_store.deinit();
    var bob_store = MemoryStore.init(allocator);
    defer bob_store.deinit();
    var buf: [256]u8 = undefined;
    const signed = try SignedEntry.fromParts(ns, author, "k", Record.fromContent("v", 1), &buf);
    _ = try alice_store.insert(signed);

    const rejectFn = struct {
        fn cb(_: NamespaceId) AcceptOutcome {
            return .{ .reject = .not_found };
        }
    }.cb;

    const server_key = key.SecretKey.fromBytes([_]u8{0xD2} ** 32);
    const client_key = key.SecretKey.fromBytes([_]u8{0xD3} ** 32);
    const server_ep = try factory.createForProduct(allocator, io, server_key, ALPN, liveOpts(client_key.public()));
    defer server_ep.deinit();
    var bob: Handler = .{
        .allocator = allocator,
        .store = &bob_store,
        .accept = rejectFn,
    };
    var stop = std.atomic.Value(bool).init(false);
    var serve: ServeOne = .{
        .ep = server_ep,
        .handler = bob.protocolHandler(),
        .io = io,
        .stop = &stop,
    };
    const serve_thread = try std.Thread.spawn(.{}, ServeOne.run, .{&serve});
    defer {
        stop.store(true, .release);
        serve_thread.join();
    }

    const client_ep = try factory.createForProduct(allocator, io, client_key, ALPN, liveOpts(server_key.public()));
    defer client_ep.deinit();
    const conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer conn.close();
    const stream = try conn.openBi();
    var wbuf: [4096]u8 = undefined;
    var sw = stream.send.writer(wbuf[0..]);
    var rbuf: [4096]u8 = undefined;
    var sr = stream.recv.reader(rbuf[0..]);
    try std.testing.expectError(error.RemoteAbort, runAlice(
        allocator,
        io,
        stream.send,
        &sw,
        &sr,
        &alice_store,
        ns.id(),
    ));
    serve.closeHeld();
    try std.testing.expectEqual(@as(usize, 0), bob_store.count());
    try std.testing.expectEqual(@as(usize, 1), alice_store.count());
}

// Silence unused import when tests are compiled out of a product without an engine.
comptime {
    _ = product_flags;
}

// ---------------------------------------------------------------------------
// stream-r3 S0 M6 delayed-FIN consumer test (docs net client, A2 v2.1)
// ---------------------------------------------------------------------------

const DocsSyncWorkerForTest = struct {
    handler: *Handler,
    conn: tr.Connection,
    namespace: NamespaceId,
    stats: ?SyncStats = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *DocsSyncWorkerForTest) void {
        self.stats = self.handler.connectAndSync(self.conn, self.namespace) catch |err| blk: {
            self.err = err;
            break :blk null;
        };
        self.done.store(true, .release);
    }
};

test "stream-r3: M6 delayed FIN consumer docs net drains to EOF" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client_store = MemoryStore.init(alloc);
    defer client_store.deinit();
    var server_store = MemoryStore.init(alloc);
    defer server_store.deinit();
    const namespace = NamespaceSecret.fromBytes([_]u8{0x6D} ** 32).id();

    const pair = try m6.openPairForTest(alloc, io, 0x55, 0x56);
    defer pair.close();

    var handler: Handler = .{ .allocator = alloc, .store = &client_store };
    var worker = DocsSyncWorkerForTest{ .handler = &handler, .conn = pair.client_conn.inner, .namespace = namespace };
    var fut = try io.concurrent(DocsSyncWorkerForTest.run, .{&worker});
    errdefer _ = fut.cancel(io);

    // Server peer: accept the bi stream, read Alice's Init frame, send one
    // matching sync reply frame, and HOLD the FIN.
    const bi = try pair.server_conn.acceptBi();
    var rbuf: [256]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    var decoded = try readFrame(alloc, io, &sr);
    defer decoded.deinit();
    var reply = try ranger.initialMessage(alloc, &server_store, namespace);
    defer reply.deinit();
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try writeFrame(alloc, &sw, .{ .sync = &reply });

    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
        if (bi.send.resetCode() != null and m6.clientObservedPeerResetForTest(pair.client_conn)) break;
    }
    // Client-side observation FIRST: on the pre-fix consumer this helper sees
    // the peer RESET_STREAM independently of the server-side resetCode check
    // (which previously masked it on picoquic).
    try std.testing.expectEqual(false, m6.clientObservedPeerResetForTest(pair.client_conn));
    try std.testing.expectEqual(@as(?u64, null), bi.send.resetCode());
    try std.testing.expectEqual(false, worker.done.load(.acquire));

    try bi.send.finish(&sw);
    fut.await(io);
    try std.testing.expect(worker.err == null);
    const stats = worker.stats orelse return error.TestUnexpectedResult;
    try std.testing.expect(stats.namespace.eql(namespace));
    // Empty stores: one Init sent, one ranger reply received, then EOF.
    try std.testing.expectEqual(@as(u32, 1), stats.sent);
    try std.testing.expectEqual(@as(u32, 1), stats.recv);
}

const DocsAcceptWorkerForTest = struct {
    handler: *Handler,
    waiter: *SessionWaiter,
    conn: tr.Connection,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *DocsAcceptWorkerForTest) void {
        self.handler.acceptFor(self.waiter, self.conn) catch |err| {
            self.err = err;
        };
        self.done.store(true, .release);
    }
};

test "stream-r3: M6 delayed FIN consumer docs net accept role drains to EOF" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client_store = MemoryStore.init(alloc);
    defer client_store.deinit();
    var server_store = MemoryStore.init(alloc);
    defer server_store.deinit();
    const namespace = NamespaceSecret.fromBytes([_]u8{0x6E} ** 32).id();

    const pair = try m6.openPairForTest(alloc, io, 0x59, 0x5A);
    defer pair.close();

    var handler: Handler = .{ .allocator = alloc, .store = &server_store };
    var waiter: SessionWaiter = .{};
    _ = try handler.beginSession(&waiter);
    var worker = DocsAcceptWorkerForTest{ .handler = &handler, .waiter = &waiter, .conn = pair.server_conn.inner };
    var fut = try io.concurrent(DocsAcceptWorkerForTest.run, .{&worker});
    errdefer _ = fut.cancel(io);

    // Peer client: send Alice's Init frame and HOLD the FIN.
    const bi = try pair.client_conn.openBi();
    var init_msg = try ranger.initialMessage(alloc, &client_store, namespace);
    defer init_msg.deinit();
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try writeFrame(alloc, &sw, .{ .init = .{ .namespace = namespace, .message = &init_msg } });
    try sw.flush();

    // Empty stores → Bob has no reply and returns from runBob before EOF; the
    // accept role must still finish send, then drain recv to EOF. While FIN is
    // held no STOP_SENDING/RESET may appear and the handler must stay pending.
    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
        if (bi.send.resetCode() != null and m6.clientObservedPeerResetForTest(pair.server_conn)) break;
    }
    try std.testing.expectEqual(false, m6.clientObservedPeerResetForTest(pair.server_conn));
    try std.testing.expectEqual(@as(?u64, null), bi.send.resetCode());
    try std.testing.expectEqual(false, worker.done.load(.acquire));

    // Release FIN: Bob drains to EOF and the handler completes its own session.
    try bi.send.finish(&sw);
    fut.await(io);
    try std.testing.expect(worker.err == null);
    try std.testing.expect(waiter.done.load(.acquire));
    switch (waiter.outcome) {
        .completed => {},
        .failed => |err| return err,
    }

    var rbuf: [64]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    var drain_buf: [64]u8 = undefined;
    const n = try sr.reader().readSliceShort(&drain_buf);
    try std.testing.expectEqual(@as(usize, 0), n);
}

test "stream-r3: M6 docs drain rejects trailing byte after sync frame (client role)" {
    // Rust `read_to_end(0)` after finish rejects any byte past the expected
    // frames (`ReadToEndError::TooLong`); a trailing byte before FIN must fail
    // the docs exchange, not be silently discarded.
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client_store = MemoryStore.init(alloc);
    defer client_store.deinit();
    var server_store = MemoryStore.init(alloc);
    defer server_store.deinit();
    const namespace = NamespaceSecret.fromBytes([_]u8{0x6F} ** 32).id();

    const pair = try m6.openPairForTest(alloc, io, 0x65, 0x66);
    defer pair.close();

    var handler: Handler = .{ .allocator = alloc, .store = &client_store };
    var worker = DocsSyncWorkerForTest{ .handler = &handler, .conn = pair.client_conn.inner, .namespace = namespace };
    var fut = try io.concurrent(DocsSyncWorkerForTest.run, .{&worker});
    errdefer _ = fut.cancel(io);

    const bi = try pair.server_conn.acceptBi();
    var rbuf: [256]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    var decoded = try readFrame(alloc, io, &sr);
    defer decoded.deinit();
    var reply = try ranger.initialMessage(alloc, &server_store, namespace);
    defer reply.deinit();
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try writeFrame(alloc, &sw, .{ .sync = &reply });
    // One extra byte AFTER the expected sync frame and BEFORE FIN.
    // The consumer may reject the trailing byte and reset its send half
    // before the peer's trailing write/flush/finish complete; the peer
    // teardown race is not the assertion (the docs exchange error is).
    sw.writer().writeAll(&[_]u8{0xAB}) catch {};
    sw.flush() catch {};
    bi.send.finish(&sw) catch {};

    fut.await(io);
    try std.testing.expectEqual(@as(?anyerror, error.TrailingFrameData), worker.err);
    try std.testing.expect(worker.stats == null);
}

test "stream-r3: M6 docs drain rejects trailing byte after init frame (accept role)" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var client_store = MemoryStore.init(alloc);
    defer client_store.deinit();
    var server_store = MemoryStore.init(alloc);
    defer server_store.deinit();
    const namespace = NamespaceSecret.fromBytes([_]u8{0x70} ** 32).id();

    const pair = try m6.openPairForTest(alloc, io, 0x67, 0x68);
    defer pair.close();

    var handler: Handler = .{ .allocator = alloc, .store = &server_store };
    var waiter: SessionWaiter = .{};
    _ = try handler.beginSession(&waiter);
    var worker = DocsAcceptWorkerForTest{ .handler = &handler, .waiter = &waiter, .conn = pair.server_conn.inner };
    var fut = try io.concurrent(DocsAcceptWorkerForTest.run, .{&worker});
    errdefer _ = fut.cancel(io);

    const bi = try pair.client_conn.openBi();
    var init_msg = try ranger.initialMessage(alloc, &client_store, namespace);
    defer init_msg.deinit();
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try writeFrame(alloc, &sw, .{ .init = .{ .namespace = namespace, .message = &init_msg } });
    // One extra byte AFTER the expected init frame and BEFORE FIN.
    // The consumer may reject the trailing byte and reset its send half
    // before the peer's trailing write/flush/finish complete; the peer
    // teardown race is not the assertion (the docs exchange error is).
    sw.writer().writeAll(&[_]u8{0xAB}) catch {};
    sw.flush() catch {};
    bi.send.finish(&sw) catch {};

    fut.await(io);
    try std.testing.expectEqual(@as(?anyerror, error.TrailingFrameData), worker.err);
    // The failing session published ONLY its own waiter (failed outcome); no
    // other waiter exists to observe the shared-flag race.
    try std.testing.expect(waiter.done.load(.acquire));
    switch (waiter.outcome) {
        .failed => |err| try std.testing.expectEqual(@as(anyerror, error.TrailingFrameData), err),
        else => return error.SessionShouldHaveFailed,
    }
}

/// Test double: fails with `ReadFailed` for `fail_remaining` reads, then EOF.
const FailThenEofReaderForTest = struct {
    interface: std.Io.Reader,
    fail_remaining: usize,
    reads: usize = 0,

    fn stream(r: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *FailThenEofReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        self.reads += 1;
        if (self.fail_remaining > 0) {
            self.fail_remaining -= 1;
            return error.ReadFailed;
        }
        return error.EndOfStream;
    }
    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }
    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(storage: *[0]u8, fail_remaining: usize) FailThenEofReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .fail_remaining = fail_remaining,
        };
    }
};

test "stream-r3: M6 docs read deadline bounds ReadFailed retries in wall clock" {
    const io = std.testing.io;
    var empty_buf: [0]u8 = .{};

    // drainRecvToEof: a 25 ms injected deadline returns error.ReadFailed
    // promptly, long before the reader's 200 transient failures end. The old
    // 15,000-retry budget would consume all 200 and then return success.
    var drain_reader = FailThenEofReaderForTest.init(&empty_buf, 200);
    var started = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.ReadFailed, drainRecvToEofWithin(io, &drain_reader.interface, 25));
    var elapsed_ms: i64 = @intCast(@divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started, std.time.ns_per_ms));
    try std.testing.expect(elapsed_ms < 1_000);
    try std.testing.expect(drain_reader.reads < 200);

    // readExact: same single wall-clock deadline (old budget would consume all
    // 200 retries and then return error.EndOfStream).
    var exact_len: [4]u8 = undefined;
    var exact_reader = FailThenEofReaderForTest.init(&empty_buf, 200);
    started = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.ReadFailed, readExactWithin(io, &exact_reader.interface, &exact_len, 25));
    elapsed_ms = @intCast(@divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started, std.time.ns_per_ms));
    try std.testing.expect(elapsed_ms < 1_000);
    try std.testing.expect(exact_reader.reads < 200);
}

/// Test double: returns one byte per read attempt, after waiting until
/// `(reads + 1) * interval_ms` of real time has elapsed since creation
/// (a peer that keeps a read succeeding one byte at a time).
const DelayedByteReaderForTest = struct {
    interface: std.Io.Reader,
    io: std.Io,
    interval_ms: u64,
    start_ns: i96,
    reads: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *DelayedByteReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        const target_ns = self.start_ns +
            @as(i96, @intCast(self.reads + 1)) * @as(i96, @intCast(self.interval_ms)) * std.time.ns_per_ms;
        while (std.Io.Clock.now(.awake, self.io).nanoseconds < target_ns) {
            std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
        }
        const data = limit.slice(try w.writableSliceGreedy(1));
        if (data.len == 0) return 0;
        data[0] = 0xA5;
        w.advance(1);
        self.reads += 1;
        return 1;
    }
    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }
    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(storage: *[0]u8, io: std.Io, interval_ms: u64) DelayedByteReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .io = io,
            .interval_ms = interval_ms,
            .start_ns = std.Io.Clock.now(.awake, io).nanoseconds,
        };
    }
};

test "stream-r3: M6 docs read deadline bounds delayed-success partial reads" {
    const io = std.testing.io;
    var empty_buf: [0]u8 = .{};

    // 60 ms per successful byte, 100 ms injected budget, 2-byte destination:
    // the first byte lands at 60 ms, the second at 120 ms and completes the
    // destination. The FR1 tip checked the deadline only in the ReadFailed
    // branch (and a pre-read-only check never runs again once the buffer is
    // full), so this returned success after ~120 ms. The deadline must bind
    // every read attempt, successful or failed, so the post-read check fails
    // the call instead of letting a trickling peer complete past the budget.
    var delayed = DelayedByteReaderForTest.init(&empty_buf, io, 60);
    var dst: [2]u8 = undefined;
    const started = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.ReadFailed, readExactWithin(io, &delayed.interface, &dst, 100));
    const elapsed_ms: i64 = @intCast(@divTrunc(
        std.Io.Clock.now(.awake, io).nanoseconds - started,
        std.time.ns_per_ms,
    ));
    try std.testing.expect(elapsed_ms >= 100);
    try std.testing.expect(elapsed_ms < 1_000);
    try std.testing.expectEqual(@as(usize, 2), delayed.reads);
}

/// Test double: blocks for `delay_ms` of real time on the first read, then
/// returns `payload` (or EOF when `payload.len == 0`).
const BlockThenReaderForTest = struct {
    interface: std.Io.Reader,
    io: std.Io,
    delay_ms: u64,
    payload: []const u8,
    pos: usize = 0,
    blocked: bool = false,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *BlockThenReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        if (!self.blocked) {
            self.blocked = true;
            const start = std.Io.Clock.now(.awake, self.io).nanoseconds;
            const delay_ns: i96 = @as(i96, @intCast(self.delay_ms)) * std.time.ns_per_ms;
            while (std.Io.Clock.now(.awake, self.io).nanoseconds - start < delay_ns) {
                std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
            }
        }
        if (self.pos >= self.payload.len) return error.EndOfStream;
        const data = limit.slice(try w.writableSliceGreedy(1));
        const n = @min(data.len, self.payload.len - self.pos);
        if (n == 0) return 0;
        @memcpy(data[0..n], self.payload[self.pos .. self.pos + n]);
        self.pos += n;
        w.advance(n);
        return n;
    }
    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }
    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(storage: *[0]u8, io: std.Io, delay_ms: u64, payload: []const u8) BlockThenReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .io = io,
            .delay_ms = delay_ms,
            .payload = payload,
        };
    }
};

test "stream-r3: M6 docs read deadline fails blocked reads returning past the budget" {
    const io = std.testing.io;
    var empty_buf: [0]u8 = .{};
    const body = [_]u8{ 0xA1, 0xA2, 0xA3, 0xA4 };
    const one = [_]u8{0xAB};

    // (a) readExactWithin: the read blocks 45 ms past the 25 ms budget and
    // then returns all 4 bytes; it must fail at the first check after it
    // returns (FR1 returned success because successes were never checked).
    var exact_reader = BlockThenReaderForTest.init(&empty_buf, io, 45, &body);
    var dst: [4]u8 = undefined;
    try std.testing.expectError(error.ReadFailed, readExactWithin(io, &exact_reader.interface, &dst, 25));

    // (b) drainRecvToEofWithin: the read blocks past the budget and then
    // returns EOF; it must fail with the deadline error, not succeed.
    var eof_reader = BlockThenReaderForTest.init(&empty_buf, io, 45, "");
    try std.testing.expectError(error.ReadFailed, drainRecvToEofWithin(io, &eof_reader.interface, 25));

    // (c) drainRecvToEofWithin: the read blocks past the budget and then
    // returns a byte; the deadline error takes precedence over
    // TrailingFrameData (FR1 returned TrailingFrameData here).
    var byte_reader = BlockThenReaderForTest.init(&empty_buf, io, 45, &one);
    try std.testing.expectError(error.ReadFailed, drainRecvToEofWithin(io, &byte_reader.interface, 25));
}

/// Test double: serves an encoded frame in `chunk_size` chunks and advances
/// the fake clock by the delivery time at `rate_bytes_per_sec`. Optionally
/// returns one `ReadFailed` (an engine stream-timeout event) when the frame
/// cursor reaches `fail_at_pos`.
const FrameStreamReaderForTest = struct {
    interface: std.Io.Reader,
    frame: []const u8,
    pos: usize = 0,
    chunk_size: usize = 64 * 1024,
    rate_bytes_per_sec: u64,
    fake_ns: *i96,
    fail_at_pos: ?usize = null,
    fail_emitted: bool = false,
    reads: usize = 0,
    /// FR3 D2 hooks: optional recording allocator + declared body length so the
    /// reader can verify the capacity bound after every read.
    recorder: ?*RecordingAllocator = null,
    declared_len: usize = 0,
    bound_violations: usize = 0,
    requests_snapshot: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *FrameStreamReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        if (self.recorder) |recorder| {
            self.requests_snapshot = recorder.requests;
            const received = if (self.pos > 4) self.pos - 4 else 0;
            if (recorder.max_request > bodyCapacityBound(self.declared_len, received)) self.bound_violations += 1;
        }
        if (self.fail_at_pos) |at| {
            if (!self.fail_emitted and self.pos >= at) {
                self.fail_emitted = true;
                return error.ReadFailed;
            }
        }
        if (self.pos >= self.frame.len) return error.EndOfStream;
        const data = limit.slice(try w.writableSliceGreedy(1));
        const n = @min(data.len, @min(self.chunk_size, self.frame.len - self.pos));
        if (n == 0) return 0;
        @memcpy(data[0..n], self.frame[self.pos .. self.pos + n]);
        self.pos += n;
        self.reads += 1;
        const dt_ns: i96 = @divTrunc(
            @as(i96, @intCast(n)) * std.time.ns_per_s,
            @as(i96, @intCast(self.rate_bytes_per_sec)),
        );
        self.fake_ns.* += dt_ns;
        w.advance(n);
        return n;
    }
    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }
    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(
        storage: *[0]u8,
        frame: []const u8,
        rate_bytes_per_sec: u64,
        fake_ns: *i96,
        fail_at_pos: ?usize,
    ) FrameStreamReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .frame = frame,
            .rate_bytes_per_sec = rate_bytes_per_sec,
            .fake_ns = fake_ns,
            .fail_at_pos = fail_at_pos,
        };
    }
};

/// Encode one valid `/iroh-sync/1` Sync frame whose body is ~2*key_len bytes: a
/// single `range_fingerprint` part whose range endpoints carry the large key.
fn buildLargeSyncFrameForTest(allocator: std.mem.Allocator, key_len: usize) ![]u8 {
    const key = try allocator.alloc(u8, key_len);
    defer allocator.free(key);
    @memset(key, 'k');
    const id = ranger.RecordId{
        .namespace = NamespaceId.fromBytes([_]u8{0x71} ** 32),
        .author = Author.fromBytes([_]u8{0x72} ** 32).id(),
        .key = key,
    };
    const arena = try allocator.create(std.heap.ArenaAllocator);
    arena.* = .init(allocator);
    defer {
        arena.deinit();
        allocator.destroy(arena);
    }
    var parts = [_]ranger.MessagePart{.{ .range_fingerprint = .{
        .range = .{ .x = id, .y = id },
        .fingerprint = ranger.Fingerprint.empty(),
    } }};
    var msg = ranger.Message{ .arena = arena, .parts = &parts };
    return wire.encodeFrame(allocator, .{ .sync = &msg });
}

test "stream-r3: M6 docs frame budget lets a large body just above the floor pass" {
    const alloc = std.testing.allocator;
    const frame = try buildLargeSyncFrameForTest(alloc, 2 * 1024 * 1024);
    defer alloc.free(frame);

    // Deliver at ~1.0625x the floor: the ~4 MiB body takes ~60 s of fake time,
    // past the flat 30 s FR1 budget. A transient engine ReadFailed at 32 s is
    // retried under the size-aware body budget (30 s + ~64 s).
    const rate = 69_632; // 68 KiB/s vs the 64 KiB/s floor
    var fake_clock: FakeClock = .{};
    var storage: [0]u8 = .{};
    var reader = FrameStreamReaderForTest.init(&storage, frame, rate, &fake_clock.ns, 32 * 64 * 1024);
    var decoded = readFrameFromReader(alloc, .{ .fake = &fake_clock }, &reader.interface) catch |err| {
        std.debug.print(
            "large frame at {d} B/s failed with {s} after {d} fake ms ({d} reads)\n",
            .{ rate, @errorName(err), @divTrunc(fake_clock.ns, std.time.ns_per_ms), reader.reads },
        );
        return err;
    };
    defer decoded.deinit();
    switch (decoded) {
        .sync => |*m| try std.testing.expectEqual(@as(usize, 1), m.parts.len),
        else => return error.TestUnexpectedResult,
    }
    // The body took more than the flat 30 s base; only the length-scaled
    // budget lets it pass.
    try std.testing.expect(fake_clock.ns > 30 * std.time.ns_per_s);
    try std.testing.expect(reader.pos == frame.len);
}

test "stream-r3: M6 docs frame budget rejects a large body well below the floor" {
    const alloc = std.testing.allocator;
    const frame = try buildLargeSyncFrameForTest(alloc, 2 * 1024 * 1024);
    defer alloc.free(frame);

    // 16 KiB/s is a quarter of the 64 KiB/s floor: the ~4 MiB body would take
    // ~256 s of fake time against a ~94 s budget. The deadline checked after
    // every successful read fails the call with error.ReadFailed; FR1's
    // success-path-unchecked logic consumed the whole frame and decoded it.
    const rate = 16_384; // floor / 4
    var fake_clock: FakeClock = .{};
    var storage: [0]u8 = .{};
    var reader = FrameStreamReaderForTest.init(&storage, frame, rate, &fake_clock.ns, null);
    var result = readFrameFromReader(alloc, .{ .fake = &fake_clock }, &reader.interface);
    if (result) |*decoded| {
        decoded.deinit();
        std.debug.print(
            "below-floor frame decoded after {d} fake ms ({d} reads)\n",
            .{ @divTrunc(fake_clock.ns, std.time.ns_per_ms), reader.reads },
        );
        return error.TestExpectedError;
    } else |err| {
        if (err != error.ReadFailed) return err;
    }
    try std.testing.expect(fake_clock.ns < 256 * std.time.ns_per_s);
    try std.testing.expect(reader.pos < frame.len);
}

test "stream-r3: M6 docs frame body budget scales with length and is finite" {
    // Base budget for the 4-byte length header and the drain.
    try std.testing.expectEqual(@as(u64, 30_000), session_read_deadline_ms);
    try std.testing.expectEqual(@as(u64, 30_000), frameBodyBudgetMs(0));
    try std.testing.expectEqual(@as(u64, 30_001), frameBodyBudgetMs(1));
    // Stated minimum-throughput floor: 64 KiB/s (512 kbit/s).
    try std.testing.expectEqual(@as(u64, 64 * 1024), min_frame_throughput_bytes_per_sec);
    // A 4 MiB body gets 30 s base + 64 s at the floor = 94 s.
    try std.testing.expectEqual(@as(u64, 94_000), frameBodyBudgetMs(4 * 1024 * 1024));
    // Worst case at max_message_size (1 GiB): 30 s + 1 GiB / 64 KiB/s.
    try std.testing.expectEqual(@as(u64, 16_414_000), frameBodyBudgetMs(wire.max_message_size));
    // Monotonic: a larger declared length never gets a smaller budget.
    try std.testing.expect(frameBodyBudgetMs(wire.max_message_size) >= frameBodyBudgetMs(wire.max_message_size - 1));
}

// =============================================================================
// FR3 §9.2 docs frame-body tests (D1–D8) + test hooks
// =============================================================================

/// FR3 §9.0: recording allocator — records every alloc/remap request, refuses
/// requests above `max_allowed` without touching the backing allocator (so a
/// pre-body eager 1 GiB request is refused rather than allocated).
const RecordingAllocator = struct {
    backing: std.mem.Allocator,
    max_allowed: usize = std.math.maxInt(usize),
    requests: usize = 0,
    refused: usize = 0,
    first_request: ?usize = null,
    max_request: usize = 0,

    fn allocator(self: *RecordingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    fn note(self: *RecordingAllocator, len: usize) void {
        self.requests += 1;
        if (self.first_request == null) self.first_request = len;
        if (len > self.max_request) self.max_request = len;
    }

    fn recAlloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *RecordingAllocator = @ptrCast(@alignCast(ctx));
        self.note(len);
        if (len > self.max_allowed) {
            self.refused += 1;
            return null;
        }
        return self.backing.rawAlloc(len, alignment, ret_addr);
    }

    fn recResize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *RecordingAllocator = @ptrCast(@alignCast(ctx));
        self.note(new_len);
        if (new_len > self.max_allowed) {
            self.refused += 1;
            return false;
        }
        return self.backing.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn recRemap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *RecordingAllocator = @ptrCast(@alignCast(ctx));
        self.note(new_len);
        if (new_len > self.max_allowed) {
            self.refused += 1;
            return null;
        }
        return self.backing.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn recFree(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *RecordingAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ret_addr);
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = recAlloc,
        .resize = recResize,
        .remap = recRemap,
        .free = recFree,
    };
};

/// FR3 §5.1 / I12 corrected capacity bound: after a read that has delivered
/// `received` body bytes, capacity <= min(len, max(65536, 2*(received+65536))).
fn bodyCapacityBound(declared_len: usize, received: usize) usize {
    const doubled = 2 *| (received +| initial_frame_body_chunk);
    return @min(declared_len, @max(initial_frame_body_chunk, doubled));
}

/// D1/D4/D5: delivers `header` bytes (each at its scheduled absolute fake ms)
/// and then answers every body read with a `fail_advance_ms` advance + ReadFailed.
const TrickleHeaderThenFailReaderForTest = struct {
    interface: std.Io.Reader,
    header: []const u8,
    header_due_ms: []const u64,
    fake: *FakeClock,
    fail_advance_ms: u64,
    header_pos: usize = 0,
    body_attempts: usize = 0,
    max_dest: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *TrickleHeaderThenFailReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        const data = limit.slice(try w.writableSliceGreedy(1));
        self.max_dest = @max(self.max_dest, data.len);
        if (self.header_pos < self.header.len) {
            const due_ns: i96 = @as(i96, @intCast(self.header_due_ms[self.header_pos])) * std.time.ns_per_ms;
            if (self.fake.ns < due_ns) self.fake.ns = due_ns;
            if (data.len == 0) return 0;
            data[0] = self.header[self.header_pos];
            w.advance(1);
            self.header_pos += 1;
            return 1;
        }
        self.body_attempts += 1;
        self.fake.ns += @as(i96, @intCast(self.fail_advance_ms)) * std.time.ns_per_ms;
        return error.ReadFailed;
    }

    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }

    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(
        storage: *[0]u8,
        header: []const u8,
        header_due_ms: []const u64,
        fake: *FakeClock,
        fail_advance_ms: u64,
    ) TrickleHeaderThenFailReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .header = header,
            .header_due_ms = header_due_ms,
            .fake = fake,
            .fail_advance_ms = fail_advance_ms,
        };
    }
};

/// D3: delivers `fast_bytes` of `frame` immediately, then answers every body
/// read with a `fail_advance_ms` advance + ReadFailed.
const FastThenFailReaderForTest = struct {
    interface: std.Io.Reader,
    frame: []const u8,
    fake: *FakeClock,
    fast_bytes: usize,
    fail_advance_ms: u64,
    pos: usize = 0,
    fail_attempts: usize = 0,
    max_dest: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *FastThenFailReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        const data = limit.slice(try w.writableSliceGreedy(1));
        self.max_dest = @max(self.max_dest, data.len);
        if (self.pos < self.fast_bytes) {
            if (data.len == 0) return 0;
            const n = @min(data.len, self.fast_bytes - self.pos);
            @memcpy(data[0..n], self.frame[self.pos .. self.pos + n]);
            self.pos += n;
            w.advance(n);
            return n;
        }
        self.fail_attempts += 1;
        self.fake.ns += @as(i96, @intCast(self.fail_advance_ms)) * std.time.ns_per_ms;
        return error.ReadFailed;
    }

    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }

    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(
        storage: *[0]u8,
        frame: []const u8,
        fake: *FakeClock,
        fast_bytes: usize,
        fail_advance_ms: u64,
    ) FastThenFailReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .frame = frame,
            .fake = fake,
            .fast_bytes = fast_bytes,
            .fail_advance_ms = fail_advance_ms,
        };
    }
};

/// D6: scripted awkward-size body deliveries (after a 4-byte header), then
/// advancing ReadFailed. Checks the corrected capacity bound on every read.
const AwkwardBodyThenFailReaderForTest = struct {
    interface: std.Io.Reader,
    header: [4]u8,
    fake: *FakeClock,
    deliveries: []const usize,
    fail_advance_ms: u64,
    header_pos: usize = 0,
    delivery_index: usize = 0,
    delivery_remaining: usize = 0,
    body_delivered: usize = 0,
    fail_attempts: usize = 0,
    max_dest: usize = 0,
    recorder: ?*RecordingAllocator = null,
    declared_len: usize = 0,
    bound_violations: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *AwkwardBodyThenFailReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        if (self.recorder) |recorder| {
            if (recorder.max_request > bodyCapacityBound(self.declared_len, self.body_delivered)) self.bound_violations += 1;
        }
        const data = limit.slice(try w.writableSliceGreedy(1));
        self.max_dest = @max(self.max_dest, data.len);
        if (self.header_pos < self.header.len) {
            if (data.len == 0) return 0;
            data[0] = self.header[self.header_pos];
            w.advance(1);
            self.header_pos += 1;
            return 1;
        }
        if (self.delivery_remaining == 0 and self.delivery_index < self.deliveries.len) {
            self.delivery_remaining = self.deliveries[self.delivery_index];
            self.delivery_index += 1;
        }
        if (self.delivery_remaining > 0) {
            if (data.len == 0) return 0;
            const n = @min(data.len, self.delivery_remaining);
            for (data[0..n]) |*b| b.* = 'D';
            w.advance(n);
            self.delivery_remaining -= n;
            self.body_delivered += n;
            return n;
        }
        self.fail_attempts += 1;
        self.fake.ns += @as(i96, @intCast(self.fail_advance_ms)) * std.time.ns_per_ms;
        return error.ReadFailed;
    }

    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }

    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(
        storage: *[0]u8,
        header: [4]u8,
        fake: *FakeClock,
        deliveries: []const usize,
        fail_advance_ms: u64,
    ) AwkwardBodyThenFailReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .header = header,
            .fake = fake,
            .deliveries = deliveries,
            .fail_advance_ms = fail_advance_ms,
        };
    }
};

/// D7: blocks `delay_ms` of real time on the first attempt, then either
/// returns ReadFailed or the configured complete body.
const BlockOutcomeForTest = union(enum) { read_failed: void, body: []const u8 };

const BlockThenForTest = struct {
    interface: std.Io.Reader,
    io: std.Io,
    delay_ms: u64,
    outcome: BlockOutcomeForTest,
    pos: usize = 0,
    blocked: bool = false,
    attempts: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *BlockThenForTest = @alignCast(@fieldParentPtr("interface", r));
        self.attempts += 1;
        if (!self.blocked) {
            self.blocked = true;
            const start = std.Io.Clock.now(.awake, self.io).nanoseconds;
            const delay_ns: i96 = @as(i96, @intCast(self.delay_ms)) * std.time.ns_per_ms;
            while (std.Io.Clock.now(.awake, self.io).nanoseconds - start < delay_ns) {
                std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
            }
        }
        switch (self.outcome) {
            .read_failed => return error.ReadFailed,
            .body => |bytes| {
                if (self.pos >= bytes.len) return error.EndOfStream;
                const data = limit.slice(try w.writableSliceGreedy(1));
                if (data.len == 0) return 0;
                const n = @min(data.len, bytes.len - self.pos);
                @memcpy(data[0..n], bytes[self.pos .. self.pos + n]);
                self.pos += n;
                w.advance(n);
                return n;
            },
        }
    }

    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }

    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(
        storage: *[0]u8,
        io: std.Io,
        delay_ms: u64,
        outcome: BlockOutcomeForTest,
    ) BlockThenForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .io = io,
            .delay_ms = delay_ms,
            .outcome = outcome,
        };
    }
};

/// D8: scripted zero-progress / failure / EOF actions with an internal reader
/// buffer so a zero read can be buffered (non-empty bufferedLen) or empty.
const ZeroProgressActionForTest = union(enum) {
    zero_empty,
    zero_buffered: u8,
    fail_advance_ms: u64,
    eof,
};

const ZeroProgressReaderForTest = struct {
    interface: std.Io.Reader,
    fake: *FakeClock,
    actions: []const ZeroProgressActionForTest,
    index: usize = 0,
    attempts: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        _ = w;
        _ = limit;
        const self: *ZeroProgressReaderForTest = @alignCast(@fieldParentPtr("interface", r));
        if (self.index >= self.actions.len) return error.EndOfStream;
        const action = self.actions[self.index];
        self.index += 1;
        self.attempts += 1;
        switch (action) {
            .zero_empty => return 0,
            .zero_buffered => |byte| {
                // Put a byte in the reader's internal buffer and report zero
                // progress so `reader.bufferedLen()` is non-empty.
                if (r.end < r.buffer.len) {
                    r.buffer[r.end] = byte;
                    r.end += 1;
                }
                return 0;
            },
            .fail_advance_ms => |ms| {
                self.fake.ns += @as(i96, @intCast(ms)) * std.time.ns_per_ms;
                return error.ReadFailed;
            },
            .eof => return error.EndOfStream,
        }
    }

    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }

    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(buffer: []u8, fake: *FakeClock, actions: []const ZeroProgressActionForTest) ZeroProgressReaderForTest {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = buffer, .seek = 0, .end = 0 },
            .fake = fake,
            .actions = actions,
        };
    }
};

test "stream-r3: FR3 A1 silent 1 GiB header allocates one chunk and expires at base floor" {
    const allocator = std.testing.allocator;
    const header = [_]u8{ 0x40, 0x00, 0x00, 0x00 }; // 1 GiB declared
    const due = [_]u64{ 0, 0, 0, 0 };
    var fake_clock: FakeClock = .{};
    var storage: [0]u8 = .{};
    var reader = TrickleHeaderThenFailReaderForTest.init(&storage, &header, &due, &fake_clock, 60_000);
    var recorder = RecordingAllocator{ .backing = allocator, .max_allowed = 65_536 + 4_096 };

    try std.testing.expectError(
        error.ReadFailed,
        readFrameFromReader(recorder.allocator(), .{ .fake = &fake_clock }, &reader.interface),
    );
    const elapsed_ms = @divTrunc(fake_clock.ns, std.time.ns_per_ms);
    // Expires at the base floor (60 s silent fill), never the declared-length
    // 16,414,000 ms.
    try std.testing.expect(elapsed_ms >= 30_000);
    try std.testing.expect(elapsed_ms <= 90_000);
    try std.testing.expect(reader.header_pos == 4);
    try std.testing.expectEqual(@as(usize, 1), reader.body_attempts); // zero body bytes delivered
    try std.testing.expect(reader.max_dest <= 65_536);
    // First request is exactly the initial chunk; peak request at most one
    // chunk plus 4 KiB fixed overhead (no eager 1 GiB allocation).
    try std.testing.expectEqual(@as(usize, 65_536), recorder.first_request.?);
    try std.testing.expect(recorder.max_request <= 65_536 + 4_096);
    try std.testing.expectEqual(@as(usize, 0), recorder.refused);
}

test "stream-r3: FR3 A1 legitimate large frame completes with incremental growth" {
    const allocator = std.testing.allocator;
    const frame = try buildLargeSyncFrameForTest(allocator, 2 * 1024 * 1024);
    defer allocator.free(frame);
    const body_len = frame.len - 4;

    const rate = 69_632; // 68 KiB/s vs the 64 KiB/s floor
    var fake_clock: FakeClock = .{};
    var recorder = RecordingAllocator{ .backing = allocator, .max_allowed = 64 * 1024 * 1024 };
    var storage: [0]u8 = .{};
    var reader = FrameStreamReaderForTest.init(&storage, frame, rate, &fake_clock.ns, 32 * 64 * 1024);
    reader.recorder = &recorder;
    reader.declared_len = body_len;

    var decoded = try readFrameFromReader(recorder.allocator(), .{ .fake = &fake_clock }, &reader.interface);
    defer decoded.deinit();
    switch (decoded) {
        .sync => |*m| try std.testing.expectEqual(@as(usize, 1), m.parts.len),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(fake_clock.ns > 30 * std.time.ns_per_s);
    try std.testing.expect(reader.pos == frame.len);
    // Allocation shape: initial capacity <= 64 KiB, every read within the
    // corrected bound, and geometrically (not linearly) many growth requests.
    try std.testing.expectEqual(@as(usize, 65_536), recorder.first_request.?);
    try std.testing.expectEqual(@as(usize, 0), reader.bound_violations);
    try std.testing.expectEqual(@as(usize, 0), recorder.refused);
    try std.testing.expect(reader.requests_snapshot >= 3);
    try std.testing.expect(reader.requests_snapshot <= 24);
}

test "stream-r3: FR3 A1 partial body earns only received byte budget" {
    const allocator = std.testing.allocator;
    const frame = try buildLargeSyncFrameForTest(allocator, 2 * 1024 * 1024);
    defer allocator.free(frame);

    const got_bytes = 1024 * 1024; // deliver exactly 1 MiB, then silence
    var fake_clock: FakeClock = .{};
    var storage: [0]u8 = .{};
    var reader = FastThenFailReaderForTest.init(&storage, frame, &fake_clock, 4 + got_bytes, 60_000);
    var recorder = RecordingAllocator{ .backing = allocator, .max_allowed = 16 * 1024 * 1024 };

    try std.testing.expectError(
        error.ReadFailed,
        readFrameFromReader(recorder.allocator(), .{ .fake = &fake_clock }, &reader.interface),
    );
    const elapsed_ms = @divTrunc(fake_clock.ns, std.time.ns_per_ms);
    // Earned budget at 1 MiB = 30,000 + ceil(1MiB*1000/65536) = 46,000 ms,
    // plus at most one 60,000 ms fill.
    try std.testing.expect(elapsed_ms >= 46_000);
    try std.testing.expect(elapsed_ms <= 106_000);
    // One failure attempt proves the deadline terminated the call (a
    // declared-length budget would need a second fill and > 106,000 ms).
    try std.testing.expectEqual(@as(usize, 1), reader.fail_attempts);
    try std.testing.expectEqual(@as(usize, 4 + got_bytes), reader.pos);
}

test "stream-r3: FR3 A1 zero length and inclusive maximum remain exact" {
    const allocator = std.testing.allocator;

    // Zero-length header: no body read/allocation. The decoder runs out of
    // bytes inside the frame, which the frame layer reports as a truncated
    // frame: EndOfStream is only the end before a new length header.
    {
        var reference_recorder = RecordingAllocator{ .backing = allocator };
        var reference_result = wire.decodePostcard(reference_recorder.allocator(), &.{});
        const reference_err: anyerror = if (reference_result) |*d| blk: {
            d.deinit();
            break :blk error.TestUnexpectedEmptyDecode;
        } else |err| err;

        const header0 = [_]u8{ 0, 0, 0, 0 };
        const due0 = [_]u64{ 0, 0, 0, 0 };
        var fake0: FakeClock = .{};
        var storage0: [0]u8 = .{};
        var reader0 = TrickleHeaderThenFailReaderForTest.init(&storage0, &header0, &due0, &fake0, 60_000);
        var recorder0 = RecordingAllocator{ .backing = allocator };
        var result0 = readFrameFromReader(recorder0.allocator(), .{ .fake = &fake0 }, &reader0.interface);
        const actual_err0: anyerror = if (result0) |*d| blk: {
            d.deinit();
            break :blk error.TestUnexpectedEmptyDecode;
        } else |err| err;
        try std.testing.expectEqual(@as(anyerror, error.EndOfStream), reference_err);
        try std.testing.expectEqual(@as(anyerror, error.TruncatedFrame), actual_err0);
        try std.testing.expectEqual(@as(usize, 0), reader0.body_attempts);
        try std.testing.expectEqual(reference_recorder.requests, recorder0.requests);
        try std.testing.expectEqual(reference_recorder.max_request, recorder0.max_request);
    }

    // Max+1 header: MessageTooLarge before any allocation or body read.
    {
        const header_over = [_]u8{ 0x40, 0x00, 0x00, 0x01 }; // 1 GiB + 1
        const due = [_]u64{ 0, 0, 0, 0 };
        var fake: FakeClock = .{};
        var storage: [0]u8 = .{};
        var reader = TrickleHeaderThenFailReaderForTest.init(&storage, &header_over, &due, &fake, 60_000);
        var recorder = RecordingAllocator{ .backing = allocator };
        try std.testing.expectError(
            error.MessageTooLarge,
            readFrameFromReader(recorder.allocator(), .{ .fake = &fake }, &reader.interface),
        );
        try std.testing.expectEqual(@as(usize, 0), reader.body_attempts);
        try std.testing.expectEqual(@as(usize, 0), recorder.requests);
    }

    // Exact-max header (inclusive 1 GiB) passes the size check and fails at
    // the earned base floor under silence.
    {
        const header_max = [_]u8{ 0x40, 0x00, 0x00, 0x00 };
        const due = [_]u64{ 0, 0, 0, 0 };
        var fake: FakeClock = .{};
        var storage: [0]u8 = .{};
        var reader = TrickleHeaderThenFailReaderForTest.init(&storage, &header_max, &due, &fake, 60_000);
        var recorder = RecordingAllocator{ .backing = allocator, .max_allowed = 65_536 + 4_096 };
        try std.testing.expectError(
            error.ReadFailed,
            readFrameFromReader(recorder.allocator(), .{ .fake = &fake }, &reader.interface),
        );
        const elapsed_ms = @divTrunc(fake.ns, std.time.ns_per_ms);
        try std.testing.expect(elapsed_ms >= 30_000);
        try std.testing.expect(elapsed_ms <= 90_000);
        try std.testing.expectEqual(@as(usize, 1), reader.body_attempts);
        try std.testing.expectEqual(@as(usize, 65_536), recorder.first_request.?);
        try std.testing.expectEqual(@as(usize, 0), recorder.refused);
    }
}

test "stream-r3: FR3 A1 header trickle plus body silence respects both base budgets" {
    const allocator = std.testing.allocator;

    // Four header bytes at 0/9/18/27 s, then silent 1 GiB body with 60 s fills.
    {
        const header = [_]u8{ 0x40, 0x00, 0x00, 0x00 };
        const due = [_]u64{ 0, 9_000, 18_000, 27_000 };
        var fake: FakeClock = .{};
        var storage: [0]u8 = .{};
        var reader = TrickleHeaderThenFailReaderForTest.init(&storage, &header, &due, &fake, 60_000);
        var recorder = RecordingAllocator{ .backing = allocator, .max_allowed = 65_536 + 4_096 };

        try std.testing.expectError(
            error.ReadFailed,
            readFrameFromReader(recorder.allocator(), .{ .fake = &fake }, &reader.interface),
        );
        const elapsed_ms = @divTrunc(fake.ns, std.time.ns_per_ms);
        try std.testing.expect(reader.header_pos == 4);
        try std.testing.expectEqual(@as(usize, 1), reader.body_attempts);
        // Header completes (27 s), body fails at body-start + 30 s plus one fill.
        try std.testing.expect(elapsed_ms >= 59_000);
        try std.testing.expect(elapsed_ms <= 150_000);
        // No header-length-driven body allocation: the first body request is
        // the 64 KiB chunk even with a 1 GiB declaration.
        try std.testing.expectEqual(@as(usize, 65_536), recorder.first_request.?);
        try std.testing.expect(reader.max_dest <= 65_536);
    }

    // Exact-boundary variant: the fourth byte lands at exactly 30,000 ms, so
    // the header's own base budget fails the call before any body read.
    {
        const header = [_]u8{ 0x40, 0x00, 0x00, 0x00 };
        const due = [_]u64{ 0, 10_000, 20_000, 30_000 };
        var fake: FakeClock = .{};
        var storage: [0]u8 = .{};
        var reader = TrickleHeaderThenFailReaderForTest.init(&storage, &header, &due, &fake, 60_000);
        var recorder = RecordingAllocator{ .backing = allocator };
        try std.testing.expectError(
            error.ReadFailed,
            readFrameFromReader(recorder.allocator(), .{ .fake = &fake }, &reader.interface),
        );
        try std.testing.expect(reader.header_pos == 4);
        try std.testing.expectEqual(@as(usize, 0), reader.body_attempts);
        try std.testing.expectEqual(@as(u64, 30_000), @divTrunc(fake.ns, std.time.ns_per_ms));
        try std.testing.expectEqual(@as(usize, 0), recorder.requests);
    }
}

test "stream-r3: FR3 A1 allocation never exceeds declared length or corrected bound" {
    const allocator = std.testing.allocator;
    const declared_len: usize = 1024 * 1024 * 1024; // 1 GiB header
    const header = [_]u8{ 0x40, 0x00, 0x00, 0x00 };
    const deliveries = [_]usize{ 1, 63, 65_537, 1_300_000 };
    var fake: FakeClock = .{};
    var storage: [0]u8 = .{};
    var recorder = RecordingAllocator{ .backing = allocator, .max_allowed = 16 * 1024 * 1024 };
    var reader = AwkwardBodyThenFailReaderForTest.init(&storage, header, &fake, &deliveries, 60_000);
    reader.recorder = &recorder;
    reader.declared_len = declared_len;

    try std.testing.expectError(
        error.ReadFailed,
        readFrameFromReader(recorder.allocator(), .{ .fake = &fake }, &reader.interface),
    );
    const total_delivered: usize = 1 + 63 + 65_537 + 1_300_000;
    try std.testing.expectEqual(total_delivered, reader.body_delivered);
    try std.testing.expectEqual(@as(usize, 4), reader.delivery_index);
    try std.testing.expectEqual(@as(usize, 0), reader.bound_violations);
    try std.testing.expectEqual(@as(usize, 0), recorder.refused);
    // First request is exactly the 64 KiB chunk; never the 1.5x superlinear
    // 98,368-byte first allocation, and never the 1 GiB declaration.
    try std.testing.expectEqual(@as(usize, 65_536), recorder.first_request.?);
    try std.testing.expect(recorder.max_request <= declared_len);
    try std.testing.expect(recorder.max_request <= bodyCapacityBound(declared_len, total_delivered));
    // Logical length never includes unread spare capacity: the earned budget
    // at the actually delivered bytes is 50,839 ms, so the first 60,000 ms
    // failure terminates the call.
    try std.testing.expectEqual(@as(usize, 1), reader.fail_attempts);
    try std.testing.expectEqual(@as(u64, 60_000), @divTrunc(fake.ns, std.time.ns_per_ms));
}

test "stream-r3: FR3 A1 injectable base budget bounds a blocked body read" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var storage: [0]u8 = .{};

    // (a) First body read blocks 45 ms then returns ReadFailed: the injected
    // 25 ms base fails it at the first post-attempt check with one attempt.
    {
        var reader = BlockThenForTest.init(&storage, io, 45, .{ .read_failed = {} });
        const started = std.Io.Clock.now(.awake, io).nanoseconds;
        try std.testing.expectError(
            error.ReadFailed,
            readFrameFromReaderWithin(allocator, .{ .wall = io }, &reader.interface, 25, 1024),
        );
        const elapsed_ms: i64 = @intCast(@divTrunc(
            std.Io.Clock.now(.awake, io).nanoseconds - started,
            std.time.ns_per_ms,
        ));
        try std.testing.expect(elapsed_ms >= 25);
        try std.testing.expect(elapsed_ms < 1_000);
        try std.testing.expectEqual(@as(usize, 1), reader.attempts);
    }

    // (b) Late success: the blocked read returns a complete valid body past
    // the 25 ms base; the post-attempt check must still report ReadFailed.
    {
        const frame = try buildLargeSyncFrameForTest(allocator, 16);
        defer allocator.free(frame);
        const body = frame[4..];
        var reader = BlockThenForTest.init(&storage, io, 45, .{ .body = body });
        const started = std.Io.Clock.now(.awake, io).nanoseconds;
        try std.testing.expectError(
            error.ReadFailed,
            readFrameFromReaderWithin(allocator, .{ .wall = io }, &reader.interface, 25, body.len),
        );
        const elapsed_ms: i64 = @intCast(@divTrunc(
            std.Io.Clock.now(.awake, io).nanoseconds - started,
            std.time.ns_per_ms,
        ));
        try std.testing.expect(elapsed_ms >= 25);
        try std.testing.expect(elapsed_ms < 1_000);
        try std.testing.expectEqual(@as(usize, 1), reader.attempts);
    }
}

test "stream-r3: FR3 A1 zero progress and buffered zero reads do not spin" {
    const allocator = std.testing.allocator;

    // (a) Empty-buffer zero read sleeps; buffered zero read adds no sleep;
    // then EOF terminates with finite attempts.
    {
        var fake: FakeClock = .{};
        var buffer: [4096]u8 = undefined;
        const actions = [_]ZeroProgressActionForTest{
            .zero_empty,
            .{ .zero_buffered = 'Z' },
            .eof,
        };
        var reader = ZeroProgressReaderForTest.init(&buffer, &fake, &actions);
        // The reader ends with a clean FIN inside the declared body: a
        // truncated frame, not the end of an exchange.
        try std.testing.expectError(
            error.TruncatedFrame,
            readFrameFromReaderWithin(allocator, .{ .fake = &fake }, &reader.interface, 30_000, 1000),
        );
        try std.testing.expectEqual(@as(usize, 1), fake.sleeps);
        try std.testing.expectEqual(@as(usize, 3), reader.attempts);
    }

    // (b) Deadline terminates a zero-progress stream; the zero read did not
    // grow the logical body (earned budget stays at the received=0 floor).
    {
        var fake: FakeClock = .{};
        var buffer: [0]u8 = .{};
        const actions = [_]ZeroProgressActionForTest{
            .zero_empty,
            .{ .fail_advance_ms = 30_500 },
            .eof,
        };
        var reader = ZeroProgressReaderForTest.init(&buffer, &fake, &actions);
        try std.testing.expectError(
            error.ReadFailed,
            readFrameFromReaderWithin(allocator, .{ .fake = &fake }, &reader.interface, 30_000, 200_000),
        );
        try std.testing.expectEqual(@as(usize, 1), fake.sleeps);
        try std.testing.expectEqual(@as(usize, 2), reader.attempts);
        try std.testing.expectEqual(@as(u64, 30_500), @divTrunc(fake.ns, std.time.ns_per_ms));
    }
}

test "audit: docs product inbound frame ceiling rejects a declared mega frame before body allocation" {
    const allocator = std.testing.allocator;
    // 1 GiB declared header: inside the wire cap, far above the 64 MiB product
    // ceiling. Rejected on the header, before any body read or allocation.
    const header = [_]u8{ 0x40, 0x00, 0x00, 0x00 };
    const due = [_]u64{ 0, 0, 0, 0 };
    var fake_clock: FakeClock = .{};
    var storage: [0]u8 = .{};
    var reader = TrickleHeaderThenFailReaderForTest.init(&storage, &header, &due, &fake_clock, 60_000);
    var recorder = RecordingAllocator{ .backing = allocator };
    try std.testing.expectError(
        error.MessageTooLarge,
        readFrameWith(recorder.allocator(), .{ .fake = &fake_clock }, &reader.interface, .{}),
    );
    try std.testing.expectEqual(@as(usize, 4), reader.header_pos);
    try std.testing.expectEqual(@as(usize, 0), reader.body_attempts);
    try std.testing.expectEqual(@as(usize, 0), recorder.requests);
    // The ceiling is product policy below the outbound/wire 1 GiB cap; the r3u
    // wire-cap reader (`readFrameFromReader`) keeps the 1 GiB wire semantics.
    try std.testing.expect(default_max_inbound_frame_bytes < wire.max_message_size);

    // Positive control: a legitimate frame below the product ceiling completes
    // through the product-limit reader (r3u incremental growth preserved).
    const frame = try buildLargeSyncFrameForTest(allocator, 100_000);
    defer allocator.free(frame);
    var fake2: FakeClock = .{};
    var storage2: [0]u8 = .{};
    var reader2 = FrameStreamReaderForTest.init(&storage2, frame, 100_000_000, &fake2.ns, null);
    var decoded = try readFrameWith(allocator, .{ .fake = &fake2 }, &reader2.interface, .{});
    defer decoded.deinit();
    switch (decoded) {
        .sync => |*m| try std.testing.expectEqual(@as(usize, 1), m.parts.len),
        else => return error.TestUnexpectedResult,
    }
}

/// Test double: a stream of valid pre-encoded frames whose every read advances
/// a fake clock by `step_ms` (a peer that sends valid bytes forever).
const AuditValidFrameReader = struct {
    interface: std.Io.Reader,
    data: []const u8,
    pos: usize = 0,
    fake_ns: *i96,
    step_ms: u64,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *AuditValidFrameReader = @alignCast(@fieldParentPtr("interface", r));
        if (self.pos >= self.data.len) return error.EndOfStream;
        self.fake_ns.* += @as(i96, @intCast(self.step_ms)) * std.time.ns_per_ms;
        const data = limit.slice(try w.writableSliceGreedy(1));
        if (data.len == 0) return 0;
        const n = @min(data.len, self.data.len - self.pos);
        @memcpy(data[0..n], self.data[self.pos .. self.pos + n]);
        w.advance(n);
        self.pos += n;
        return n;
    }
    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }
    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(storage: *[0]u8, data: []const u8, fake_ns: *i96, step_ms: u64) AuditValidFrameReader {
        return .{
            .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 },
            .data = data,
            .fake_ns = fake_ns,
            .step_ms = step_ms,
        };
    }
};

test "audit: docs aggregate session deadline bounds a valid-bytes-forever peer" {
    const allocator = std.testing.allocator;
    const one = try buildLargeSyncFrameForTest(allocator, 8);
    defer allocator.free(one);
    const copies = 24;
    const data = try allocator.alloc(u8, one.len * copies);
    defer allocator.free(data);
    for (0..copies) |i| @memcpy(data[i * one.len ..][0..one.len], one);

    // (a) With the product aggregate session budget (30 s injected): every
    // frame is valid, but the session ends at the aggregate deadline.
    var fake: FakeClock = .{};
    var storage: [0]u8 = .{};
    var reader = AuditValidFrameReader.init(&storage, data, &fake.ns, 1_000);
    var budget = SessionBudget.init(.{ .fake = &fake }, 30_000);
    const read = SessionRead{ .budget = &budget };
    var frames: usize = 0;
    var got_deadline = false;
    while (frames < 64) : (frames += 1) {
        var decoded = readFrameWith(allocator, .{ .fake = &fake }, &reader.interface, read) catch |err| {
            if (err == error.SessionDeadline) got_deadline = true else return err;
            break;
        };
        decoded.deinit();
    }
    try std.testing.expect(got_deadline);
    try std.testing.expect(frames >= 4);
    try std.testing.expect(frames < copies);
    try std.testing.expect(@divTrunc(fake.ns, std.time.ns_per_ms) >= 30_000);
    try std.testing.expect(reader.pos < data.len);

    // (b) Control: without the aggregate budget the same valid stream keeps
    // decoding (termination above is the session deadline, not EOF).
    var fake2: FakeClock = .{};
    var storage2: [0]u8 = .{};
    var reader2 = AuditValidFrameReader.init(&storage2, data, &fake2.ns, 1_000);
    var ok: usize = 0;
    while (ok < copies) : (ok += 1) {
        var d = try readFrameWith(allocator, .{ .fake = &fake2 }, &reader2.interface, .{});
        d.deinit();
    }
    try std.testing.expect(ok > frames);
}

/// Test helper (F5): read one framed Init message from a peer stream.
fn auditReadInitFrame(allocator: std.mem.Allocator, sr: *std.Io.Reader) !void {
    var len_buf: [4]u8 = undefined;
    try sr.readSliceAll(&len_buf);
    const len: usize = std.mem.readInt(u32, &len_buf, .big);
    const body = try allocator.alloc(u8, len);
    defer allocator.free(body);
    try sr.readSliceAll(body);
    var decoded = try wire.decodePostcard(allocator, body);
    defer decoded.deinit();
}

/// Test helper (F5): reply with the peer's empty-fingerprint sync frame and
/// finish the send half.
fn auditReplyEmptySync(
    allocator: std.mem.Allocator,
    send: tr.SendStream,
    local: *MemoryStore,
    ns: NamespaceId,
) !void {
    var reply = try ranger.initialMessage(allocator, local, ns);
    defer reply.deinit();
    const out_frame = try wire.encodeFrame(allocator, .{ .sync = &reply });
    defer allocator.free(out_frame);
    var wbuf: [512]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    try sw.writer().writeAll(out_frame);
    try sw.flush();
    try send.finish(&sw);
}

test "audit: SessionWaiter reuse resets completion and matches by token" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    var local_empty = MemoryStore.init(alloc);
    defer local_empty.deinit();
    var handler: Handler = .{ .allocator = alloc, .store = &store };
    const ns1 = NamespaceSecret.fromBytes([_]u8{0x81} ** 32).id();
    const ns2 = NamespaceSecret.fromBytes([_]u8{0x82} ** 32).id();

    const SyncWorker = struct {
        handler: *Handler,
        waiter: *SessionWaiter,
        conn: tr.Connection,
        ns: NamespaceId,
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            _ = w.handler.connectAndSyncFor(w.waiter, w.conn, w.ns) catch |e| {
                w.err = e;
            };
        }
    };

    // ---- session 1: completes normally with `waiter`.
    var waiter: SessionWaiter = .{};
    const token1 = try handler.beginSession(&waiter);
    try std.testing.expectEqual(token1, waiter.token);
    {
        const pair1 = try m6.openPairForTest(alloc, io, 0x83, 0x84);
        defer pair1.close();
        var w1 = SyncWorker{ .handler = &handler, .waiter = &waiter, .conn = pair1.client_conn.inner, .ns = ns1 };
        const t1 = try std.Thread.spawn(.{}, SyncWorker.run, .{&w1});
        var joined1 = false;
        defer if (!joined1) {
            pair1.close();
            t1.join();
        };
        {
            const bi = try pair1.server_conn.acceptBi();
            defer bi.recv.stop() catch {};
            var rbuf: [4096]u8 = undefined;
            var sr = bi.recv.reader(rbuf[0..]);
            try auditReadInitFrame(alloc, sr.reader());
            try auditReplyEmptySync(alloc, bi.send, &local_empty, ns1);
        }
        t1.join();
        joined1 = true;
        try std.testing.expect(w1.err == null);
        switch (try waiter.wait(io, 1_000)) {
            .completed => |st| try std.testing.expect(st.namespace.eql(ns1)),
            .failed => |e| return e,
        }
    }

    // ---- sequential reuse of the SAME waiter for session 2.
    const token2 = try handler.beginSession(&waiter);
    try std.testing.expect(token2 != token1);
    try std.testing.expectEqual(token2, waiter.token);
    // Session 1's completion must be reset: no stale outcome leaks into the
    // freshly registered session.
    try std.testing.expectError(error.HandlerTimeout, waiter.wait(io, 60));

    {
        const pair2 = try m6.openPairForTest(alloc, io, 0x85, 0x86);
        defer pair2.close();
        var w2 = SyncWorker{ .handler = &handler, .waiter = &waiter, .conn = pair2.client_conn.inner, .ns = ns2 };
        const t2 = try std.Thread.spawn(.{}, SyncWorker.run, .{&w2});
        var joined2 = false;
        defer if (!joined2) {
            pair2.close();
            t2.join();
        };
        {
            const bi2 = try pair2.server_conn.acceptBi();
            defer bi2.recv.stop() catch {};
            var rbuf2: [4096]u8 = undefined;
            var sr2 = bi2.recv.reader(rbuf2[0..]);
            try auditReadInitFrame(alloc, sr2.reader());
            // Repairing a registered waiter for a concurrent session would
            // corrupt both completions (pointer-identified slot).
            try std.testing.expectError(error.WaiterInUse, handler.beginSession(&waiter));
            // The second session is still live and unpublished.
            try std.testing.expectError(error.HandlerTimeout, waiter.wait(io, 60));
            try auditReplyEmptySync(alloc, bi2.send, &local_empty, ns2);
        }
        t2.join();
        joined2 = true;
        try std.testing.expect(w2.err == null);
        switch (try waiter.wait(io, 1_000)) {
            .completed => |st| try std.testing.expect(st.namespace.eql(ns2)),
            .failed => |e| return e,
        }
    }
}

test "audit: docs shutdown cancels an active session so the join is bounded" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const key_mod = @import("../key.zig");
    var store = MemoryStore.init(alloc);
    defer store.deinit();

    const server_key = key_mod.SecretKey.fromBytes([_]u8{0xB7} ** 32);
    const client_key = key_mod.SecretKey.fromBytes([_]u8{0xB8} ** 32);
    var handler: Handler = .{
        .allocator = alloc,
        .store = &store,
        // Short aggregate deadline: a non-cancelling shutdown cannot outlast
        // this test's bounded waits by more than the session budget.
        .limits = .{ .session_aggregate_deadline_ms = 3_000 },
    };
    const server_ep = try factory.createForProduct(alloc, io, server_key, ALPN, liveOpts(client_key.public()));
    const server_addr = server_ep.localAddress();
    var builder = protocol.Router.builder(server_ep, alloc);
    defer builder.deinit();
    _ = try builder.accept(ALPN, handler.protocolHandler());
    const router = try builder.spawn(alloc);

    const client_ep = try factory.createForProduct(alloc, io, client_key, ALPN, liveOpts(server_key.public()));
    defer client_ep.deinit();
    const conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_addr }},
    });
    defer conn.close();
    const stream = try conn.openBi();
    defer stream.recv.stop() catch {};
    var wbuf: [64]u8 = undefined;
    var sw = stream.send.writer(wbuf[0..]);
    // Partial 4-byte length header: the accepted docs session is blocked in
    // the frame header read on a held-open stream.
    try sw.writer().writeAll(&[_]u8{ 0, 0, 0 });
    try sw.flush();
    io.sleep(std.Io.Duration.fromMilliseconds(200), .awake) catch {};

    const ShutdownWorker = struct {
        router: *protocol.Router,
        done: std.atomic.Value(bool) = .init(false),
        fn run(w: *@This()) void {
            w.router.shutdown();
            w.done.store(true, .release);
        }
    };
    var sd = ShutdownWorker{ .router = router };
    const sd_thr = try std.Thread.spawn(.{}, ShutdownWorker.run, .{&sd});
    var waited_ms: usize = 0;
    while (!sd.done.load(.acquire) and waited_ms < 1_500) : (waited_ms += 5) {
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    const bounded = sd.done.load(.acquire);
    if (!bounded) {
        // A shutdown that fails to cancel the session joins for the engine's
        // stream timeout: finish the client send half to let the blocked read
        // return EOF and finish the teardown before reporting the failure.
        stream.send.finish(&sw) catch {};
        var cleanup_ms: usize = 0;
        while (!sd.done.load(.acquire) and cleanup_ms < 8_000) : (cleanup_ms += 10) {
            io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
        }
    }
    sd_thr.join();
    try std.testing.expect(bounded);
}

test "audit: docs earned body budget is capped at the aggregate session deadline" {
    const alloc = std.testing.allocator;
    // ~512 KiB body (a single RangeFingerprint part whose endpoints carry a
    // 256 KiB key). At the 64 KiB/s throughput floor the body finishes in ~8 s
    // of session time: inside the frame's own earned budget (30 s base + 8 s),
    // but far past an aggregate deadline of 4 s.
    const frame = try buildLargeSyncFrameForTest(alloc, 256 * 1024);
    defer alloc.free(frame);

    var fake: FakeClock = .{};
    var storage: [0]u8 = .{};
    var reader = FrameStreamReaderForTest.init(&storage, frame, 64 * 1024, &fake.ns, null);
    var budget = SessionBudget.init(.{ .fake = &fake }, 4_000);
    const read = SessionRead{
        .limits = .{ .session_aggregate_deadline_ms = 4_000 },
        .budget = &budget,
    };
    try std.testing.expectError(error.SessionDeadline, readFrameWith(alloc, .{ .fake = &fake }, &reader.interface, read));
    // The aggregate deadline is a hard wall inside one frame: the read stopped
    // shortly past 4 s of fake time and long before the frame (or its ~38 s
    // earned budget) could complete.
    const fake_ms: u64 = @intCast(@divTrunc(fake.ns, std.time.ns_per_ms));
    try std.testing.expect(fake_ms >= 4_000);
    try std.testing.expect(fake_ms < 8_000);
    try std.testing.expect(reader.pos < frame.len);
}

// ---------------------------------------------------------------------------
// L8 FR2 item 2: a waiter's outcome is published when its session function
// returns (or when no session function ever started for it).
// ---------------------------------------------------------------------------

const DocsSyncWaiterWorkerForTest = struct {
    handler: *Handler,
    waiter: *SessionWaiter,
    conn: tr.Connection,
    namespace: NamespaceId,
    err: ?anyerror = null,

    fn run(self: *@This()) void {
        _ = self.handler.connectAndSyncFor(self.waiter, self.conn, self.namespace) catch |e| {
            self.err = e;
        };
    }
};

test "audit: docs waiter outcome is published only after the session returns" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    var handler: Handler = .{ .allocator = alloc, .store = &store };
    const namespace = NamespaceSecret.fromBytes([_]u8{0x83} ** 32).id();

    const pair = try m6.openPairForTest(alloc, io, 0x71, 0x72);
    var waiter: SessionWaiter = .{};
    _ = try handler.beginSession(&waiter);
    var gate: SessionGate = .{};
    handler.test_session_gate = &gate;

    var worker = DocsSyncWaiterWorkerForTest{
        .handler = &handler,
        .waiter = &waiter,
        .conn = pair.client_conn.inner,
        .namespace = namespace,
    };
    const thr = try std.Thread.spawn(.{}, DocsSyncWaiterWorkerForTest.run, .{&worker});
    var joined = false;
    defer if (!joined) thr.join();
    defer gate.release.store(true, .release);
    defer pair.close();

    // Server side accepts alice's bi stream and reads the Init frame: the
    // session function is running and blocked on its first sync read.
    const bi = try pair.server_conn.acceptBi();
    defer bi.recv.stop() catch {};
    var rbuf: [512]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    var decoded = try readFrame(alloc, io, &sr);
    defer decoded.deinit();

    handler.shutdown();

    var waited_ms: usize = 0;
    while (!gate.reached.load(.acquire) and waited_ms < 2_000) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(gate.reached.load(.acquire));
    // The session thread has not returned yet: nothing is published.
    try std.testing.expect(!waiter.done.load(.acquire));

    gate.release.store(true, .release);
    thr.join();
    joined = true;

    // The session's own return published HandlerClosed.
    try std.testing.expectEqual(@as(?anyerror, error.HandlerClosed), worker.err);
    try std.testing.expect(waiter.done.load(.acquire));
    switch (waiter.outcome) {
        .failed => |e| try std.testing.expectEqual(@as(anyerror, error.HandlerClosed), e),
        .completed => return error.SessionShouldHaveFailed,
    }
}

test "audit: docs shutdown between beginSession and session start publishes HandlerClosed" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var store = MemoryStore.init(alloc);
    defer store.deinit();
    var handler: Handler = .{ .allocator = alloc, .store = &store };
    const namespace = NamespaceSecret.fromBytes([_]u8{0x84} ** 32).id();

    var waiter: SessionWaiter = .{};
    _ = try handler.beginSession(&waiter);
    try std.testing.expect(!waiter.done.load(.acquire));

    handler.shutdown();

    // No session function ever started for this waiter: shutdown publishes.
    try std.testing.expect(waiter.done.load(.acquire));
    switch (waiter.outcome) {
        .failed => |e| try std.testing.expectEqual(@as(anyerror, error.HandlerClosed), e),
        .completed => return error.SessionShouldHaveFailed,
    }

    // A session that starts after shutdown gets HandlerClosed and touches
    // nothing (the waiter outcome is not rewritten).
    const pair = try m6.openPairForTest(alloc, io, 0x73, 0x74);
    defer pair.close();
    try std.testing.expectError(error.HandlerClosed, handler.connectAndSyncFor(&waiter, pair.client_conn.inner, namespace));
    try std.testing.expect(waiter.done.load(.acquire));
    switch (waiter.outcome) {
        .failed => |e| try std.testing.expectEqual(@as(anyerror, error.HandlerClosed), e),
        .completed => return error.SessionShouldHaveFailed,
    }
    // A fresh waiter is not touched by a refused beginSession either.
    var fresh: SessionWaiter = .{};
    try std.testing.expectError(error.HandlerClosed, handler.beginSession(&fresh));
    try std.testing.expect(!fresh.done.load(.acquire));
}

test "audit: docs late session outcome never overwrites a waiter with a new token" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var store1 = MemoryStore.init(alloc);
    defer store1.deinit();
    var store2 = MemoryStore.init(alloc);
    defer store2.deinit();
    var handler1: Handler = .{ .allocator = alloc, .store = &store1 };
    var handler2: Handler = .{ .allocator = alloc, .store = &store2 };
    const namespace = NamespaceSecret.fromBytes([_]u8{0x85} ** 32).id();

    const pair = try m6.openPairForTest(alloc, io, 0x75, 0x76);
    var waiter: SessionWaiter = .{};
    const token1 = try handler1.beginSession(&waiter);
    try std.testing.expectEqual(token1, waiter.token);
    var gate: SessionGate = .{};
    handler1.test_session_gate = &gate;

    var worker = DocsSyncWaiterWorkerForTest{
        .handler = &handler1,
        .waiter = &waiter,
        .conn = pair.client_conn.inner,
        .namespace = namespace,
    };
    const thr = try std.Thread.spawn(.{}, DocsSyncWaiterWorkerForTest.run, .{&worker});
    var joined = false;
    defer if (!joined) thr.join();
    defer gate.release.store(true, .release);
    defer pair.close();

    const bi = try pair.server_conn.acceptBi();
    defer bi.recv.stop() catch {};
    var rbuf: [512]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    var decoded = try readFrame(alloc, io, &sr);
    defer decoded.deinit();

    // Shutdown clears handler1's session registry and closes the connection;
    // the session thread exits its read and pauses before publishing.
    handler1.shutdown();
    var waited_ms: usize = 0;
    while (!gate.reached.load(.acquire) and waited_ms < 2_000) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(gate.reached.load(.acquire));

    // The waiter is reused for a new session on another handler (new token).
    const token2 = try handler2.beginSession(&waiter);
    try std.testing.expectEqual(token2, waiter.token);
    try std.testing.expect(!waiter.done.load(.acquire));

    gate.release.store(true, .release);
    thr.join();
    joined = true;

    // The late session outcome from handler1 must not write into a waiter that
    // now carries handler2's token.
    try std.testing.expectEqual(token2, waiter.token);
    try std.testing.expect(!waiter.done.load(.acquire));
    switch (waiter.outcome) {
        .failed => |e| try std.testing.expectEqual(@as(anyerror, error.SessionNotCompleted), e),
        .completed => return error.SessionShouldHaveFailed,
    }

    // Handler2 can still publish its own outcome for this waiter.
    handler2.shutdown();
    try std.testing.expect(waiter.done.load(.acquire));
    switch (waiter.outcome) {
        .failed => |e| try std.testing.expectEqual(@as(anyerror, error.HandlerClosed), e),
        .completed => return error.SessionShouldHaveFailed,
    }
}

test "picoend A6: docs exchange cut off mid-frame does not return success" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var alice_store = MemoryStore.init(alloc);
    defer alice_store.deinit();
    var bob_store = MemoryStore.init(alloc);
    defer bob_store.deinit();
    const namespace = NamespaceSecret.fromBytes([_]u8{0x7A} ** 32).id();

    const pair = try m6.openPairForTest(alloc, io, 0x71, 0x72);
    defer pair.close();

    const AliceCut = struct {
        conn: tr.Connection,
        alloc: std.mem.Allocator,
        io: std.Io,
        store: *MemoryStore,
        namespace: NamespaceId,
        gate: *std.atomic.Value(bool),
        stream_id: *AtomicU64,
        stats: ?SyncStats = null,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            const stream = self.conn.openBi() catch |e| {
                self.err = e;
                self.done.store(true, .release);
                return;
            };
            if (comptime product_flags.has_noq) self.stream_id.store(stream.send.impl.stream_id, .release);
            var swbuf: [4096]u8 = undefined;
            var sw = stream.send.writer(swbuf[0..]);
            var srbuf: [4096]u8 = undefined;
            var sr = stream.recv.reader(srbuf[0..]);
            // Send the Init frame so the peer can accept the stream, then hold
            // the read until the test has seen the reader's side hold the
            // truncated frame's bytes and FIN.
            {
                var init_msg = ranger.initialMessage(self.alloc, self.store, self.namespace) catch |e| {
                    self.err = e;
                    self.done.store(true, .release);
                    return;
                };
                defer init_msg.deinit();
                writeFrame(self.alloc, &sw, .{ .init = .{ .namespace = self.namespace, .message = &init_msg } }) catch |e| {
                    self.err = e;
                    self.done.store(true, .release);
                    return;
                };
            }
            while (!self.gate.load(.acquire)) std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch |e| {
                self.err = e;
                self.done.store(true, .release);
                return;
            };
            var budget = SessionBudget.init(.{ .wall = self.io }, 5_000);
            self.stats = runAliceWith(self.alloc, .{ .wall = self.io }, stream.send, &sw, &sr, self.store, self.namespace, .{ .budget = &budget }) catch |e| blk: {
                self.err = e;
                break :blk null;
            };
            self.done.store(true, .release);
        }
    };
    var gate = std.atomic.Value(bool).init(false);
    var stream_id = AtomicU64.init(0);
    var alice: AliceCut = .{
        .conn = pair.client_conn.inner,
        .alloc = alloc,
        .io = io,
        .store = &alice_store,
        .namespace = namespace,
        .gate = &gate,
        .stream_id = &stream_id,
    };
    var fut = try io.concurrent(AliceCut.run, .{&alice});
    errdefer _ = fut.cancel(io);

    // Peer: read Alice's Init frame, then write a frame whose 4-byte length is
    // right for its body while the body stops inside a field (the abort tag
    // with no discriminant), and FIN the stream.
    const bi = try pair.server_conn.acceptBi();
    var rbuf: [256]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    var decoded = try readFrame(alloc, io, &sr);
    defer decoded.deinit();
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try sw.writer().writeAll(&[_]u8{ 0, 0, 0, 1, 0x02 });
    try bi.send.finish(&sw);
    // Delivery barrier: wait for what the reader's side (Alice) holds — the
    // bytes and the FIN — not for the sender's bytes in flight; fail when the
    // wait runs out.
    var spins: usize = 0;
    while (spins < 3_000) : (spins += 1) {
        if (comptime product_flags.has_noq) {
            const held = pair.client_ep.inner.inner.finishedRecvBytesForTest(.client, stream_id.load(.acquire));
            if (held != null and held.? >= 5) break;
        } else {
            const snap = pair.client_ep.inner.inner.testSnapshot();
            if (snap.finished_tails >= 1 and snap.buffered_bytes >= 5) break;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(spins < 3_000);
    gate.store(true, .release);

    fut.await(io);
    std.debug.print("PICOEND-A6 docs-truncated err={?s} stats={}\n", .{ if (alice.err) |e| @errorName(e) else null, alice.stats != null });
    // The cut-off exchange must not be reported as a completed exchange: the
    // decoder ran out of bytes inside the frame, so the error is TruncatedFrame
    // and there are no stats.
    try std.testing.expect(alice.stats == null);
    try std.testing.expectEqual(@as(?anyerror, error.TruncatedFrame), alice.err);
}

/// Test double: yields `data` bytes, then a clean stream FIN (EndOfStream).
const SliceThenFinReader = struct {
    interface: std.Io.Reader,
    data: []const u8,
    pos: usize = 0,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *SliceThenFinReader = @alignCast(@fieldParentPtr("interface", r));
        if (self.pos >= self.data.len) return error.EndOfStream;
        const out = limit.slice(try w.writableSliceGreedy(1));
        if (out.len == 0) return 0;
        const n = @min(out.len, self.data.len - self.pos);
        @memcpy(out[0..n], self.data[self.pos .. self.pos + n]);
        w.advance(n);
        self.pos += n;
        return n;
    }
    fn discard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
        return error.ReadFailed;
    }
    const vtable: std.Io.Reader.VTable = .{ .stream = stream, .discard = discard };

    fn init(storage: *[0]u8, data: []const u8) SliceThenFinReader {
        return .{ .interface = .{ .vtable = &vtable, .buffer = storage[0..], .seek = 0, .end = 0 }, .data = data };
    }
};

test "picoend A8: docs frame cut off by a clean FIN inside the length is a truncated frame, not the end of the exchange" {
    const alloc = std.testing.allocator;
    var fake: FakeClock = .{};
    var storage: [0]u8 = .{};
    // Two of the four length-header bytes, then a normal FIN.
    const bytes = [_]u8{ 0, 0 };
    var reader = SliceThenFinReader.init(&storage, &bytes);
    try std.testing.expectError(
        error.TruncatedFrame,
        readFrameWith(alloc, .{ .fake = &fake }, &reader.interface, .{}),
    );
    try std.testing.expectEqual(bytes.len, reader.pos);

    // Control: a clean FIN before the first byte of a frame is the end of the
    // exchange, not an error.
    var empty_storage: [0]u8 = .{};
    var empty = SliceThenFinReader.init(&empty_storage, &.{});
    try std.testing.expectError(
        error.EndOfStream,
        readFrameWith(alloc, .{ .fake = &fake }, &empty.interface, .{}),
    );
}

test "picoend A8: docs frame cut off by a clean FIN inside the body is a truncated frame, not the end of the exchange" {
    const alloc = std.testing.allocator;
    var fake: FakeClock = .{};
    var storage: [0]u8 = .{};
    // Header declares an 8-byte body; three body bytes arrive, then a FIN.
    const bytes = [_]u8{ 0, 0, 0, 8, 0x00, 0x01, 0x02 };
    var reader = SliceThenFinReader.init(&storage, &bytes);
    try std.testing.expectError(
        error.TruncatedFrame,
        readFrameWith(alloc, .{ .fake = &fake }, &reader.interface, .{}),
    );
    try std.testing.expectEqual(bytes.len, reader.pos);
}

test "picoend A8b: docs decoder exhaustion inside a frame is a truncated frame" {
    const alloc = std.testing.allocator;
    var fake: FakeClock = .{};
    // A zero-length frame: the header is complete, the empty body runs the
    // decoder out of bytes (its first tag read is EndOfStream).
    {
        var storage: [0]u8 = .{};
        const bytes = [_]u8{ 0, 0, 0, 0 };
        var reader = SliceThenFinReader.init(&storage, &bytes);
        try std.testing.expectError(
            error.TruncatedFrame,
            readFrameWith(alloc, .{ .fake = &fake }, &reader.interface, .{}),
        );
        try std.testing.expectEqual(bytes.len, reader.pos);
    }
    // A declared length that is right for its body, whose content stops inside
    // a field (the abort tag with no discriminant).
    {
        var storage: [0]u8 = .{};
        const bytes = [_]u8{ 0, 0, 0, 1, 0x02 };
        var reader = SliceThenFinReader.init(&storage, &bytes);
        try std.testing.expectError(
            error.TruncatedFrame,
            readFrameWith(alloc, .{ .fake = &fake }, &reader.interface, .{}),
        );
        try std.testing.expectEqual(bytes.len, reader.pos);
    }
}
