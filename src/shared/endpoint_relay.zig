//! Endpoint-owned home-relay lifecycle.
//!
//! Upstream's `Endpoint::online()` waits until the home relay client is
//! connected. This module owns that client for the public Zig `Endpoint`,
//! applies `ca_tls_config` at connect time (the first real effect of that
//! knob), and exposes relay datagram handles so transports can route
//! magicsock/relay-selected QUIC packets.
//!
//! `RelayMode` covers Disabled / Default / Staging / Custom. Default and
//! Staging resolve home URLs from `defaults.zig` (n0 hostnames).

const std = @import("std");
const builtin = @import("builtin");
const atomic_u64 = @import("atomic_u64.zig");
const addr = @import("addr.zig");
const key = @import("key.zig");
const product_flags = @import("product_flags.zig");
const limits = @import("limits.zig");
const relay_client = @import("root.zig").relay.client;
const relay_mod = @import("root.zig").relay;
// Only `tr.Error` is used — the neutral contract carries it (same declaration
// the legacy `transport.zig` re-exports; type identity preserved).
const tr = @import("transport_contract.zig");
const relay_fallback = @import("transport/relay_fallback.zig");

/// Test-only (builtin.is_test; compiled out of production): process-wide
/// lifetime sentinel for `HomeRelay` instances (L6 T2-8). Both engines hold a
/// raw `relay_fallback.Client` whose `context` is `*HomeRelay`; an endpoint
/// that frees its HomeRelay while engine pumps are still attached turns the
/// next pump relay call into a use-after-free. Every relay-vtable call
/// resolves its context against this registry BEFORE dereferencing it, so a
/// call through a freed pointer is counted (`dead_uses`) and fails closed
/// instead of touching freed memory. `HomeRelay.deinit` also drains in-flight
/// callbacks in test builds so the pre-fix close ordering cannot become UB
/// while the deterministic RED test runs. Test-only scaffolding: it compiles
/// out of production entirely (see RESULT.md disclosure).
pub const TestRelayLifetime = if (builtin.is_test) struct {
    const capacity = 256;
    var spin: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
    var live: [capacity]?*HomeRelay = [_]?*HomeRelay{null} ** capacity;
    pub var dead_uses: atomic_u64.AtomicU64 = atomic_u64.AtomicU64.init(0);

    fn acquireSpin() void {
        while (spin.cmpxchgWeak(0, 1, .acq_rel, .acquire) != null) std.atomic.spinLoopHint();
    }
    fn releaseSpin() void {
        spin.store(0, .release);
    }

    pub fn deadUseCount() u64 {
        return dead_uses.load(.acquire);
    }

    /// Count of `HomeRelay` objects still registered (allocated and not yet
    /// retired by `deinit`). A failed constructor that called `online()` must
    /// release its controller before it returns.
    pub fn liveCount() usize {
        acquireSpin();
        defer releaseSpin();
        var n: usize = 0;
        for (live) |slot| {
            if (slot != null) n += 1;
        }
        return n;
    }

    fn register(ptr: *HomeRelay) void {
        acquireSpin();
        defer releaseSpin();
        for (&live) |*slot| {
            if (slot.* == null) {
                slot.* = ptr;
                return;
            }
        }
        @panic("TestRelayLifetime registry full");
    }

    fn unregister(ptr: *HomeRelay) void {
        acquireSpin();
        for (&live) |*slot| {
            if (slot.* == ptr) {
                slot.* = null;
                break;
            }
        }
        releaseSpin();
    }

    /// Atomically verify `ptr` is live and mark one callback in flight.
    /// Returns false (never dereferencing `ptr`) when it is not registered.
    fn enter(ptr: *HomeRelay) bool {
        acquireSpin();
        var found = false;
        for (live) |slot| {
            if (slot == ptr) {
                found = true;
                break;
            }
        }
        if (found) _ = ptr.test_inflight.fetchAdd(1, .acq_rel);
        releaseSpin();
        return found;
    }

    fn leave(ptr: *HomeRelay) void {
        _ = ptr.test_inflight.fetchSub(1, .acq_rel);
    }

    /// Unregister, then wait (bounded) for callbacks already inside a relay
    /// method to leave before the caller frees the HomeRelay. Test-only
    /// UB-guard for exercising the pre-fix close ordering.
    fn retire(ptr: *HomeRelay) void {
        unregister(ptr);
        var spins: usize = 0;
        while (ptr.test_inflight.load(.acquire) != 0 and spins < 2_000_000) : (spins += 1) {
            if ((spins & 0xfff) == 0) std.Thread.yield() catch {};
            std.atomic.spinLoopHint();
        }
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production): count of live
/// HomeRelay receiver/writer threads. A failed `HomeRelay.connect` must leave
/// none running.
pub const TestRelayThreads = if (builtin.is_test) struct {
    pub var live: atomic_u64.AtomicU64 = atomic_u64.AtomicU64.init(0);

    pub fn count() u64 {
        return live.load(.acquire);
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production): make the next
/// `std.Thread.spawn` in `HomeRelay.connect` fail. There is no existing way
/// to make thread starts fail for this type, so this seam covers the
/// thread-start failure paths of test (e).
pub const TestThreadSpawnFail = if (builtin.is_test) struct {
    var armed: std.atomic.Value(bool) = .init(false);
    var skip: u32 = 0;

    pub fn arm() void {
        skip = 0;
        armed.store(true, .release);
    }
    /// Let the next `skip` spawns succeed, then fail the one after.
    pub fn armAfter(skip_count: u32) void {
        skip = skip_count;
        armed.store(true, .release);
    }
    pub fn disarm() void {
        armed.store(false, .release);
        skip = 0;
    }
    fn take() bool {
        if (!armed.load(.acquire)) return false;
        if (skip > 0) {
            skip -= 1;
            return false;
        }
        armed.store(false, .release);
        return true;
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production): hold the writer
/// thread at the top of its loop (after it wakes, before it takes anything)
/// so a test can fill the send queue deterministically.
pub const SendThreadPause = if (builtin.is_test) struct {
    var armed: std.atomic.Value(bool) = .init(false);
    /// Address of the relay whose writer is to stop.
    var target: std.atomic.Value(usize) = .init(0);
    var entered_flag: std.atomic.Value(bool) = .init(false);
    var released_flag: std.atomic.Value(bool) = .init(false);

    pub fn arm(relay: *const HomeRelay) void {
        target.store(@intFromPtr(relay), .release);
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        armed.store(true, .release);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    pub fn reset() void {
        armed.store(false, .release);
        entered_flag.store(false, .release);
        // Leave `released_flag` true: a writer already inside `waitRelease`
        // must never be left spinning if a test resets after arming.
        released_flag.store(true, .release);
    }
    /// True when the writer was armed: marks it entered and returns true so
    /// the caller can unlock around `waitRelease`.
    fn hit(relay: *const HomeRelay) bool {
        if (target.load(.acquire) != @intFromPtr(relay)) return false;
        if (!armed.swap(false, .acq_rel)) return false;
        entered_flag.store(true, .release);
        return true;
    }
    fn waitRelease() void {
        while (!released_flag.load(.acquire)) std.Thread.yield() catch {};
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production): pause ONE sender
/// between its two admission checks (after the first `admit_gen` load, before
/// the send-queue lock), so a test can replace the session in between and
/// check that the datagram does not enter the next session's queue.
pub const SendAdmitPause = if (builtin.is_test) struct {
    var armed: std.atomic.Value(bool) = .init(false);
    /// Address of the relay whose sender is to stop.
    var target: std.atomic.Value(usize) = .init(0);
    var entered_flag: std.atomic.Value(bool) = .init(false);
    var released_flag: std.atomic.Value(bool) = .init(false);

    pub fn arm(relay: *const HomeRelay) void {
        target.store(@intFromPtr(relay), .release);
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        armed.store(true, .release);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    pub fn reset() void {
        armed.store(false, .release);
        entered_flag.store(false, .release);
        // Leave `released_flag` true so a sender already inside `waitRelease`
        // is never left spinning if a test resets after arming.
        released_flag.store(true, .release);
    }
    /// True when the sender was armed: marks it entered and returns true so
    /// the caller can wait for the release (no lock is held at this point).
    fn hit(relay: *const HomeRelay) bool {
        if (target.load(.acquire) != @intFromPtr(relay)) return false;
        if (!armed.swap(false, .acq_rel)) return false;
        entered_flag.store(true, .release);
        return true;
    }
    fn waitRelease() void {
        while (!released_flag.load(.acquire)) std.Thread.yield() catch {};
    }
} else struct {};

pub const RelayMode = enum {
    /// No home relay; `online()` is a no-op success (direct-only endpoint).
    disabled,
    /// n0 production relay map (`defaults.prod`).
    default,
    /// n0 staging relay map (`defaults.staging`).
    staging,
    /// Connect the URL in `home_relay_url` (Custom map equivalent).
    custom,
};

/// Relay redial timing. The defaults are the policy; tests may shorten them
/// (by option) to observe timeouts and pauses without long waits.
pub const RelayRedialOptions = struct {
    /// One whole dial attempt (name, TCP, proxy, TLS, upgrade, login).
    attempt_timeout_ms: u64 = relay_client.default_attempt_timeout_ms,
    /// Idle ping after this long without a received relay message (the first
    /// ping is requested right after login).
    idle_ping_ms: u64 = 15_000,
    /// Answer limit for the first ping of a session.
    initial_pong_timeout_ms: u64 = 5_000,
    /// Answer limit bounds once a round trip was measured (three times the
    /// last round trip, clamped).
    min_pong_timeout_ms: u64 = 500,
    max_pong_timeout_ms: u64 = 5_000,
    /// Failed-attempt pause: base, doubled per failure up to max, with a
    /// random part in [0, base/2].
    backoff_base_ms: u64 = 10,
    backoff_max_ms: u64 = 16_000,
    /// A session that ends within this long after its first pong counts as a
    /// short session: the retry pause grows again (as after failed attempts)
    /// instead of resetting. A session that lived longer resets it. The first
    /// redial after a loss stays immediate. Default 10 s.
    short_session_ms: u64 = 10_000,
};

/// Validate test-supplied timing overrides once at construction (S6): every
/// millisecond value must convert to nanoseconds without trapping, and the
/// pong and backoff bounds must be ordered (an inverted range would hit
/// `clamp`'s assertion later). The options exist only in test builds.
pub fn validateRelayRedialOptions(o: RelayRedialOptions) error{InvalidRelayRedialTiming}!void {
    const limit_ms: u64 = @intCast(@divTrunc(std.math.maxInt(i64), std.time.ns_per_ms));
    const vals = [_]u64{
        o.attempt_timeout_ms,
        o.idle_ping_ms,
        o.initial_pong_timeout_ms,
        o.min_pong_timeout_ms,
        o.max_pong_timeout_ms,
        o.backoff_base_ms,
        o.backoff_max_ms,
        o.short_session_ms,
    };
    for (vals) |v| {
        if (v > limit_ms) return error.InvalidRelayRedialTiming;
    }
    if (o.min_pong_timeout_ms > o.max_pong_timeout_ms) return error.InvalidRelayRedialTiming;
    if (o.backoff_base_ms > o.backoff_max_ms) return error.InvalidRelayRedialTiming;
}

/// Public home-relay state (endpoint status). `disabled` = relay mode off;
/// `connecting` = an attempt/pass is running; `connected` = a usable current
/// session (it answered a matching ping); `failed` = the last pass failed and
/// the controller waits in backoff (or is parked with no eligible URL);
/// `disconnected` = idle/never online/closed.
pub const HomeRelayState = enum {
    disabled,
    disconnected,
    connecting,
    connected,
    failed,
};

/// Health-check policy: one opaque 8-byte challenge at a time. The answer
/// limit starts when the ping is asked for (never after the flush), is 5 s
/// initially and later three times the last round trip clamped to
/// 500 ms..5 s. Only a matching pong clears the challenge and establishes the
/// session. Ordinary inbound traffic resets the idle-ping schedule but cannot
/// satisfy or postpone an outstanding challenge. Pure: explicit `now_ns`.
pub const PingPolicy = struct {
    idle_interval_ns: i64,
    initial_timeout_ns: i64,
    min_timeout_ns: i64,
    max_timeout_ns: i64,
    last_rtt_ns: ?i64 = null,
    outstanding: bool = false,
    /// True once the writer took the outstanding ping for transmission: the
    /// answer limit and the round trip start at that moment (B5), not when
    /// the ping was requested.
    armed: bool = false,
    challenge: [8]u8 = [_]u8{0} ** 8,
    requested_ns: i64 = 0,
    deadline_ns: i64 = 0,
    next_idle_ping_ns: i64 = 0,
    /// True once this session answered a matching ping (established for retry).
    had_pong: bool = false,

    pub fn init(timing: RelayRedialOptions, now_ns: i64) PingPolicy {
        return .{
            .idle_interval_ns = @intCast(timing.idle_ping_ms * std.time.ns_per_ms),
            .initial_timeout_ns = @intCast(timing.initial_pong_timeout_ms * std.time.ns_per_ms),
            .min_timeout_ns = @intCast(timing.min_pong_timeout_ms * std.time.ns_per_ms),
            .max_timeout_ns = @intCast(timing.max_pong_timeout_ms * std.time.ns_per_ms),
            // The first ping is requested right after login.
            .next_idle_ping_ns = now_ns,
        };
    }

    pub fn timeoutNs(self: *const PingPolicy) i64 {
        if (self.last_rtt_ns) |rtt| {
            const three = 3 *| rtt;
            return std.math.clamp(three, self.min_timeout_ns, self.max_timeout_ns);
        }
        return self.initial_timeout_ns;
    }

    /// Any received relay message resets the idle-ping schedule. It does not
    /// touch an outstanding challenge or its deadline.
    pub fn onInbound(self: *PingPolicy, now_ns: i64) void {
        self.next_idle_ping_ns = now_ns +| self.idle_interval_ns;
    }

    pub fn dueIdlePing(self: *const PingPolicy, now_ns: i64) bool {
        return !self.outstanding and now_ns >= self.next_idle_ping_ns;
    }

    /// Ask for a ping now. `outstanding` blocks a second request, but the
    /// answer deadline is NOT armed here: it starts when the writer takes the
    /// ping for transmission (`armTaken`, B5). While the ping waits behind a
    /// batch, the batch's own write limit holds.
    pub fn requestPing(self: *PingPolicy, challenge: [8]u8) void {
        self.outstanding = true;
        self.armed = false;
        self.challenge = challenge;
        self.requested_ns = 0;
        self.deadline_ns = 0;
    }

    /// The writer took the ping for transmission at `taken_ns`: the answer
    /// limit and the round trip start from this moment (B5). Idempotent.
    pub fn armTaken(self: *PingPolicy, taken_ns: i64) void {
        if (!self.outstanding or self.armed) return;
        self.armed = true;
        self.requested_ns = taken_ns;
        self.deadline_ns = taken_ns +| self.timeoutNs();
    }

    /// Only the matching answer counts. Returns true when it cleared the
    /// outstanding challenge and established the session.
    pub fn onPong(self: *PingPolicy, now_ns: i64, data: [8]u8) bool {
        if (!self.outstanding or !self.armed) return false;
        if (!std.mem.eql(u8, &self.challenge, &data)) return false;
        const rtt = now_ns -| self.requested_ns;
        self.last_rtt_ns = rtt;
        self.outstanding = false;
        self.armed = false;
        self.had_pong = true;
        self.next_idle_ping_ns = now_ns +| self.idle_interval_ns;
        return true;
    }

    pub fn timedOut(self: *const PingPolicy, now_ns: i64) bool {
        return self.outstanding and self.armed and now_ns >= self.deadline_ns;
    }

    /// Absolute time the supervisor must wake at next (null: nothing armed).
    /// A ping still waiting for the writer has no answer deadline yet.
    pub fn nextDeadline(self: *const PingPolicy) ?i64 {
        if (self.outstanding) {
            if (!self.armed) return null;
            return self.deadline_ns;
        }
        return self.next_idle_ping_ns;
    }
};

/// Retry pause policy for a failed attempt. Pause = base + random part in
/// [0, base/2], where base starts at `backoff_base_ms` and doubles on each
/// failure up to `backoff_max_ms`. No retry limit. Pure: caller passes the
/// random word.
pub const BackoffPolicy = struct {
    base_ns: i64,
    max_ns: i64,
    current_ns: i64,

    pub fn init(timing: RelayRedialOptions) BackoffPolicy {
        const base: i64 = @intCast(timing.backoff_base_ms * std.time.ns_per_ms);
        return .{
            .base_ns = base,
            .max_ns = @intCast(timing.backoff_max_ms * std.time.ns_per_ms),
            .current_ns = base,
        };
    }

    pub fn reset(self: *BackoffPolicy) void {
        self.current_ns = self.base_ns;
    }

    pub fn nextDelayNs(self: *BackoffPolicy, rand_u64: u64) i64 {
        const cur = self.current_ns;
        const half: u64 = @intCast(@max(@divTrunc(cur, 2), 1));
        const jitter: i64 = @intCast(rand_u64 % (half + 1));
        const delay = cur +| jitter;
        self.current_ns = @min(cur *| 2, self.max_ns);
        return delay;
    }
};

/// Dial inputs the endpoint supplies to the supervisor (snapshot per pass).
pub const DialConfig = struct {
    secret_key: key.SecretKey,
    ca_tls_config: relay_client.CaTlsConfig,
    proxy_url: ?[]const u8,
    custom_dns_resolver: bool,
};

/// Endpoint-facing hooks. The controller never takes the endpoint's lock
/// itself; every callback takes `state_mu` only for short snapshots/updates.
/// Which of them run with `ctl_mu` held (lock order `ctl_mu -> state_mu`):
/// `snapshot`, `candidates` and `attach` run with `ctl_mu` RELEASED;
/// `isMember` runs both ways (`onRelayRemoved` holds `ctl_mu`, `runPass` does
/// not); `established` and `report` run with `ctl_mu` HELD.
pub const Hooks = struct {
    ctx: *anyopaque,
    snapshot: *const fn (ctx: *anyopaque, out: *DialConfig) anyerror!void,
    candidates: *const fn (ctx: *anyopaque, allocator: std.mem.Allocator, out: *std.ArrayList([]u8)) anyerror!void,
    isMember: *const fn (ctx: *anyopaque, url: []const u8) bool,
    attach: *const fn (ctx: *anyopaque, home: *HomeRelay) anyerror!void,
    /// The endpoint checks membership and, inside its own critical section
    /// after that check, admits `generation` on `home` (B4); on refusal
    /// nothing was admitted.
    established: *const fn (ctx: *anyopaque, url: []const u8, home: *HomeRelay, generation: u64) anyerror!void,
    report: *const fn (ctx: *anyopaque, state: HomeRelayState, err: ?anyerror) void,
};

/// One connected session on the heap: the authenticated client, its two
/// workers, the immutable generation and the URL it dialled. Replaced as a
/// whole; the engine's pointer to the stable `HomeRelay` never changes.
pub const Session = struct {
    home: *HomeRelay,
    client: relay_client.Client,
    generation: u64,
    url: []u8,
    reader_thread: ?std.Thread = null,
    writer_thread: ?std.Thread = null,
    reader_ready: std.atomic.Value(bool) = .init(false),
    writer_ready: std.atomic.Value(bool) = .init(false),
    stopped: std.atomic.Value(bool) = .init(false),
    /// Time of this session's first matching pong (0 until established); a
    /// loss within `short_session_ms` of it counts as a short session.
    established_ns: i64 = 0,
};

/// One `online()` caller waiting for a specific pass id. Stack-allocated by
/// the caller and linked under `ctl_mu`; `finishPass` fills its result and
/// wakes it, so a caller gets the result of the pass it waited for even when
/// the next pass has begun or ended.
const PassWaiter = struct {
    pass_id: u64,
    result: ?anyerror = null,
    done: bool = false,
    next: ?*PassWaiter = null,
};

/// Test-only (builtin.is_test; compiled out of production) pause seam in
/// `runPass`: after the candidate snapshot, after the membership check (before
/// the dial), before the endpoint "established" hook while holding `ctl_mu`,
/// and just after that hook returned (still holding `ctl_mu`).
pub const PassPauseStage = enum { after_snapshot, after_member_check, before_established_hook, after_established_hook };

pub const TestPassPause = if (builtin.is_test) struct {
    var armed_stage: std.atomic.Value(u8) = std.atomic.Value(u8).init(255);
    var entered_flag: std.atomic.Value(bool) = .init(false);
    var released_flag: std.atomic.Value(bool) = .init(true);

    pub fn arm(stage: PassPauseStage) void {
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        armed_stage.store(@intFromEnum(stage), .release);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    pub fn reset() void {
        armed_stage.store(255, .release);
        entered_flag.store(false, .release);
        released_flag.store(true, .release);
    }
    fn hit(stage: PassPauseStage) void {
        if (armed_stage.load(.acquire) != @intFromEnum(stage)) return;
        armed_stage.store(255, .release);
        entered_flag.store(true, .release);
        while (!released_flag.load(.acquire)) std.Thread.yield() catch {};
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production) pause seam in
/// `onlinePass`: after a waiter's pass result is ready, before it returns.
pub const TestWaiterPause = if (builtin.is_test) struct {
    var armed: std.atomic.Value(bool) = .init(false);
    var entered_flag: std.atomic.Value(bool) = .init(false);
    var released_flag: std.atomic.Value(bool) = .init(true);

    pub fn arm() void {
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        armed.store(true, .release);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    pub fn reset() void {
        armed.store(false, .release);
        entered_flag.store(false, .release);
        released_flag.store(true, .release);
    }
    fn hit() void {
        if (!armed.swap(false, .acq_rel)) return;
        entered_flag.store(true, .release);
        while (!released_flag.load(.acquire)) std.Thread.yield() catch {};
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production) pause seam at the
/// entry of `teardownSession`: after the session was taken out of sight under
/// `ctl_mu` and before its socket is shut down or closed. Also a retire-entry
/// barrier: the supervisor has already published the loss to the endpoint.
pub const TestRetirePause = if (builtin.is_test) struct {
    var armed: std.atomic.Value(bool) = .init(false);
    var entered_flag: std.atomic.Value(bool) = .init(false);
    var released_flag: std.atomic.Value(bool) = .init(true);

    pub fn arm() void {
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        armed.store(true, .release);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    pub fn reset() void {
        armed.store(false, .release);
        entered_flag.store(false, .release);
        released_flag.store(true, .release);
    }
    fn hit() void {
        if (!armed.swap(false, .acq_rel)) return;
        entered_flag.store(true, .release);
        while (!released_flag.load(.acquire)) std.Thread.yield() catch {};
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production) pause seam in
/// `Endpoint.removeRelay`: after the URL left the relay set (state_mu
/// released) and before the controller is told (S1).
pub const TestRelayRemovedNotifyPause = if (builtin.is_test) struct {
    var armed: std.atomic.Value(bool) = .init(false);
    var entered_flag: std.atomic.Value(bool) = .init(false);
    var released_flag: std.atomic.Value(bool) = .init(true);

    pub fn arm() void {
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        armed.store(true, .release);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    pub fn reset() void {
        armed.store(false, .release);
        entered_flag.store(false, .release);
        released_flag.store(true, .release);
    }
    pub fn hit() void {
        if (!armed.swap(false, .acq_rel)) return;
        entered_flag.store(true, .release);
        while (!released_flag.load(.acquire)) std.Thread.yield() catch {};
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production) seam for the
/// standalone constructor's late failure: after both workers are started and
/// before the final dial check, the constructor publishes its handle and waits
/// for the test to release it (then fails).
pub const TestConstructorLateFail = if (builtin.is_test) struct {
    var armed: std.atomic.Value(bool) = .init(false);
    var entered_flag: std.atomic.Value(bool) = .init(false);
    var released_flag: std.atomic.Value(bool) = .init(true);
    var home_ptr: std.atomic.Value(usize) = .init(0);

    pub fn arm() void {
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        home_ptr.store(0, .release);
        armed.store(true, .release);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn homePtr() ?*HomeRelay {
        const p = home_ptr.load(.acquire);
        if (p == 0) return null;
        return @ptrFromInt(p);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    pub fn reset() void {
        armed.store(false, .release);
        entered_flag.store(false, .release);
        released_flag.store(true, .release);
        home_ptr.store(0, .release);
    }
    fn hit(home: *HomeRelay) bool {
        if (!armed.swap(false, .acq_rel)) return false;
        home_ptr.store(@intFromPtr(home), .release);
        entered_flag.store(true, .release);
        while (!released_flag.load(.acquire)) std.Thread.yield() catch {};
        return true;
    }
} else struct {};

const SupState = enum { idle, dialing, connected, backoff, stopped };

const PendingClientPing = struct {
    data: [8]u8,
    seq: u64,
};

/// Owned home-relay session: connected DERP client + bounded recv queue.
pub const HomeRelay = struct {
    const max_queue = 128;
    // Cap is NOT a local literal: HomeRelay must track the QUIC engine ceiling
    // (`limits.max_datagram`) so a raised PMTUD budget cannot silently drop
    // on the relay path. Use `limits.max_datagram` at every size site.

    const Queued = struct {
        src: key.NodeId,
        bytes: []u8,
    };

    // Outbound (relay send) queue limits: 512 datagrams and 1 MiB, whichever
    // comes first. A full queue drops the new datagram and counts it, like a
    // UDP socket; QUIC sends again what was lost.
    const max_send_queue = 512;
    const max_send_bytes = 1024 * 1024;
    /// Datagrams written per flush by the writer thread (at most 20; a pending
    /// ping answer is prepended, so one flush carries at most 21 frames).
    const max_frames_per_flush = 20;

    const QueuedSend = struct {
        dst: key.NodeId,
        bytes: []u8,
    };

    const PongKind = enum { ws, derp };

    /// At most one ping answer waits: the newest ping wins.
    const PendingPong = struct {
        kind: PongKind,
        len: u8,
        data: [125]u8,
    };

    /// At most one WebSocket Close answer waits: the writer sends it as its
    /// last frame (S3).
    const PendingClose = struct {
        len: u8,
        data: [125]u8,
    };

    allocator: std.mem.Allocator,
    io: std.Io,
    url_storage: []u8,
    mu: std.Io.Mutex = .init,
    queue: ?[]Queued = null,
    head: usize = 0,
    len: usize = 0,
    /// True for an endpoint-supervised handle (one per relay-enabled
    /// endpoint, stable for its life); false for the one-session standalone
    /// `HomeRelay.connect` contract.
    managed: bool = false,
    /// Current session (authenticated client + reader/writer workers). Under
    /// `ctl_mu` for managed handles.
    session: ?*Session = null,
    generation: u64 = 0,
    /// Standalone receiver bookkeeping kept for the thread-accounting tests.
    thread: ?std.Thread = null,
    receiver_ready: std.atomic.Value(bool) = .init(false),
    stopped: std.atomic.Value(bool) = .init(false),
    /// Observable backpressure signal (regression lane-03 H3): inbound relay
    /// datagrams dropped because the bounded recv ring was full. Before this
    /// counter the full-ring drop was silent and looked like opaque QUIC loss.
    dropped_queue_full: atomic_u64.AtomicU64 = .init(0),
    /// Inbound datagrams dropped because the copy allocation failed.
    dropped_alloc: atomic_u64.AtomicU64 = .init(0),
    /// Outbound (send) queue state. `send_mu` guards the ring, the pending
    /// pong and the counters below; the writer thread never holds it during
    /// client I/O.
    send_mu: std.Io.Mutex = .init,
    send_cond: std.Io.Condition = .init,
    /// Set by `Endpoint.close` before `closeAllConnections`: from then on a
    /// full send queue pushes out the oldest queued datagrams (never the ones
    /// the writer has in flight) so a CONNECTION_CLOSE is not dropped behind a
    /// backlog. Outside of close a full queue stays a lossy link.
    closing: std.atomic.Value(bool) = .init(false),
    send_queue: ?[]QueuedSend = null,
    send_head: usize = 0,
    send_len: usize = 0,
    send_bytes: usize = 0,
    /// Number of entries at `send_head` that the writer thread is writing
    /// right now. `send` never evicts these; the writer clears it when the
    /// batch write returns and only then frees/advances them.
    send_inflight: usize = 0,
    sender_thread: ?std.Thread = null,
    sender_ready: std.atomic.Value(bool) = .init(false),
    send_stopped: std.atomic.Value(bool) = .init(false),
    /// Set once the writer thread hits a write error and ended; `send` then
    /// returns ConnectionLost, as it did after an error before the queue.
    send_failed: std.atomic.Value(bool) = .init(false),
    sender_writing: bool = false,
    /// Absolute time the in-flight batch write must finish by (0 when no write
    /// is in flight). Set by the writer under `send_mu` at the start of the
    /// batch; the supervisor checks it from its capped wait without a signal
    /// per write.
    write_deadline_ns: i64 = 0,
    pending_pong: ?PendingPong = null,
    pong_seq: u64 = 0,
    /// WebSocket Close answer queued by the receiver thread for the writer
    /// (under `send_mu`); sent as the writer's last frame (S3).
    pending_close_reply: ?PendingClose = null,
    /// Set by the writer thread whenever the send queue and pending pong are
    /// empty; `flushSendQueue` waits on it for the bounded endpoint-close drain.
    send_empty: std.Io.Event = .unset,
    /// Outbound datagrams dropped because the send queue was full (count and
    /// byte limits). Visible through `dropCounts`.
    dropped_send_full: atomic_u64.AtomicU64 = .init(0),
    /// Outbound datagrams dropped because the copy allocation failed.
    dropped_send_alloc: atomic_u64.AtomicU64 = .init(0),
    /// Managed mode: datagrams dropped during a relay gap (no usable session).
    /// The send returns success so QUIC retransmits and keeps its own idle
    /// timer; this counter makes the loss visible.
    dropped_send_disconnected: atomic_u64.AtomicU64 = .init(0),
    /// Managed mode: generation of the session that currently admits sends
    /// (0 = none). A datagram admitted on generation G goes only into the
    /// queue while `admit_gen == G` under `send_mu` (cleared at loss/teardown
    /// under `send_mu` before the queue is dropped, set on establishment).
    admit_gen: atomic_u64.AtomicU64 = .init(0),
    /// Managed mode: ping answers (pong frames) are admitted while a current
    /// session exists, independent of datagram establishment.
    admit_control: std.atomic.Value(bool) = .init(false),
    /// ── Supervised controller state (under `ctl_mu`) ──
    hooks: ?Hooks = null,
    timing: RelayRedialOptions = .{},
    ctl_mu: std.Io.Mutex = .init,
    ctl_cond: std.Io.Condition = .init,
    ctl_event: std.Io.Event = .unset,
    sup_state: SupState = .idle,
    stop_requested: bool = false,
    /// Endpoint close: stop retries and health probes, cancel a dial, but keep
    /// a live session's writer until `stop_requested` (deinit) tears it down.
    closing_ctl: bool = false,
    pass_requested: bool = false,
    pass_active: bool = false,
    /// A relay was added since the last pass took its candidate snapshot.
    /// Remembered in every state and consumed when the pass ends, so an add
    /// that lands while a pass over an empty list runs is dialed without
    /// another call (B3).
    relay_added_latch: bool = false,
    pass_issued: u64 = 0,
    pass_completed: u64 = 0,
    pass_result: ?anyerror = null,
    /// Linked list of callers waiting for a specific pass id (under ctl_mu).
    waiters_head: ?*PassWaiter = null,
    /// Short-session streak: 0 after a session that lived longer than
    /// `short_session_ms` (or a fresh start); first short loss dials at once
    /// and sets 1; later short losses grow the pause like failed attempts.
    short_session_losses: u32 = 0,
    last_good_url: ?[]u8 = null,
    backoff_policy: BackoffPolicy = .{ .base_ns = 10 * std.time.ns_per_ms, .max_ns = 16 * std.time.ns_per_s, .current_ns = 10 * std.time.ns_per_ms },
    backoff_deadline_ns: i64 = 0,
    ping_policy: PingPolicy = .{
        .idle_interval_ns = 15 * std.time.ns_per_s,
        .initial_timeout_ns = 5 * std.time.ns_per_s,
        .min_timeout_ns = 500 * std.time.ns_per_ms,
        .max_timeout_ns = 5 * std.time.ns_per_s,
    },
    dial_state: relay_client.Dial = undefined,
    active_dial: ?*relay_client.Dial = null,
    active_dial_url: ?[]const u8 = null,
    loss_reported: bool = false,
    loss_error: ?anyerror = null,
    loss_gen: u64 = 0,
    session_invalidated: bool = false,
    network_wake: bool = false,
    pending_client_ping: ?PendingClientPing = null,
    ping_seq: u64 = 0,
    /// Time (awake ns) the writer took the pending client ping for its batch
    /// and that ping's seq; 0/0 while not taken. Guarded by `send_mu`. The
    /// answer limit and the round trip start from this moment (B5).
    ping_taken_ns: i64 = 0,
    ping_taken_seq: u64 = 0,
    attached: bool = false,
    supervisor_thread: ?std.Thread = null,
    supervisor_started: bool = false,
    /// FR1 R3: intrusive link for endpoint-owned teardown storage (a relay
    /// attached to the engine that lost the online()/close() race). Null in
    /// normal operation; set/cleared under `Endpoint.state_mu`.
    retired_next: ?*HomeRelay = null,
    /// Test-only (builtin.is_test; compiled out of production): relay-vtable
    /// callbacks currently inside `send`/`recv` on this instance. See
    /// `TestRelayLifetime`.
    test_inflight: if (builtin.is_test) std.atomic.Value(u32) else void =
        if (builtin.is_test) std.atomic.Value(u32).init(0) else {},
    /// Test-only (builtin.is_test): supervisor wait wake-up count.
    test_supervisor_wakeups: if (builtin.is_test) atomic_u64.AtomicU64 else void =
        if (builtin.is_test) atomic_u64.AtomicU64.init(0) else {},
    /// Test-only (builtin.is_test): inbound relay messages noted by the reader
    /// (no production counter).
    test_inbound_notes: if (builtin.is_test) atomic_u64.AtomicU64 else void =
        if (builtin.is_test) atomic_u64.AtomicU64.init(0) else {},
    /// Test-only (builtin.is_test): the pause the supervisor computed for each
    /// session loss, in order (0 = immediate redial), under `ctl_mu`. The
    /// policy's own value, not a wall-clock gap that includes the handshake
    /// (S5).
    test_loss_pauses: if (builtin.is_test) [16]i64 else void =
        if (builtin.is_test) [_]i64{0} ** 16 else {},
    test_loss_pause_len: if (builtin.is_test) usize else void =
        if (builtin.is_test) 0 else {},

    /// Snapshot of the drop counters (relayed-datagram backpressure signal).
    pub const DropCounts = struct {
        queue_full: u64,
        alloc: u64,
        send_queue_full: u64,
        send_alloc: u64,
        /// Managed mode: sends dropped during a relay gap (returned success).
        send_disconnected: u64,
    };

    pub fn dropCounts(self: *const HomeRelay) DropCounts {
        return .{
            .queue_full = self.dropped_queue_full.load(.acquire),
            .alloc = self.dropped_alloc.load(.acquire),
            .send_queue_full = self.dropped_send_full.load(.acquire),
            .send_alloc = self.dropped_send_alloc.load(.acquire),
            .send_disconnected = self.dropped_send_disconnected.load(.acquire),
        };
    }

    /// Test-only (builtin.is_test; compiled out of production): socket
    /// operations on the current session, each performed under `ctl_mu` while
    /// the session is published. No handle leaves the lock, and
    /// `teardownSession` unpublishes the session under `ctl_mu` before it
    /// shuts the socket down or closes it, so a test can never reach a
    /// descriptor that is closed and reused (S2).
    pub fn setSessionSndBufForTest(self: *HomeRelay, size: c_int) bool {
        if (comptime builtin.is_test) {
            self.ctl_mu.lockUncancelable(self.io);
            defer self.ctl_mu.unlock(self.io);
            const s = self.session orelse return false;
            var buf: c_int = size;
            std.posix.setsockopt(
                s.client.stream.socket.handle,
                std.posix.SOL.SOCKET,
                std.posix.SO.SNDBUF,
                std.mem.asBytes(&buf),
            ) catch return false;
            return true;
        }
        return false;
    }

    /// Test-only: whether the current session's socket cannot take more
    /// bytes (POLLOUT clear) right now. Null when there is no session.
    pub fn sessionSocketBlockedForTest(self: *HomeRelay) ?bool {
        if (comptime builtin.is_test) {
            self.ctl_mu.lockUncancelable(self.io);
            defer self.ctl_mu.unlock(self.io);
            const s = self.session orelse return null;
            var fds = [_]std.posix.pollfd{.{
                .fd = s.client.stream.socket.handle,
                .events = std.posix.POLL.OUT,
                .revents = 0,
            }};
            const n = std.posix.poll(&fds, 0) catch return false;
            return n == 0 or (fds[0].revents & std.posix.POLL.OUT) == 0;
        }
        return null;
    }

    /// Test-only: shut the current session's socket down (unblocks a write a
    /// stalled relay holds) under `ctl_mu`.
    pub fn shutdownSessionStreamForTest(self: *HomeRelay) void {
        if (comptime builtin.is_test) {
            self.ctl_mu.lockUncancelable(self.io);
            defer self.ctl_mu.unlock(self.io);
            if (self.session) |s| s.client.stream.shutdown(self.io, .both) catch {};
        }
    }

    pub fn url(self: *const HomeRelay) []const u8 {
        return self.url_storage;
    }

    pub fn connect(
        allocator: std.mem.Allocator,
        io: std.Io,
        relay_url: []const u8,
        secret: key.SecretKey,
        /// Explicit TLS trust selection (system roots or caller-supplied
        /// anchor PEM/DER bundle). There is no boolean skip parameter.
        ca_tls_config: relay_client.CaTlsConfig,
        proxy_url: ?[]const u8,
        custom_dns_resolver: bool,
    ) !*HomeRelay {
        var dial = relay_client.Dial.init(io, relay_client.default_attempt_timeout_ms);
        try dial.start();
        defer dial.finish();
        return connectWithDial(
            allocator,
            io,
            relay_url,
            secret,
            ca_tls_config,
            proxy_url,
            custom_dns_resolver,
            &dial,
        );
    }

    /// Standalone one-session constructor (no supervisor, no automatic
    /// retries). The writer-failure contract is unchanged: a write error ends
    /// the writer and `send` returns ConnectionLost from then on.
    pub fn connectWithDial(
        allocator: std.mem.Allocator,
        io: std.Io,
        relay_url: []const u8,
        secret: key.SecretKey,
        ca_tls_config: relay_client.CaTlsConfig,
        proxy_url: ?[]const u8,
        custom_dns_resolver: bool,
        dial: *relay_client.Dial,
    ) !*HomeRelay {
        // Validate + canonicalize at the HomeRelay constructor so a raw caller
        // URL cannot bypass RelayUrl.parse via `borrowed`. Invalid hosts iroh
        // rejects (e.g. overflow numeric last labels) fail here as ProtocolError.
        var parsed = addr.RelayUrl.parse(allocator, relay_url) catch |err| switch (err) {
            error.InvalidRelayUrl => return error.ProtocolError,
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.ProtocolError,
        };
        // parse allocated this buffer; steal it as the owned storage.
        const url_copy: []u8 = @constCast(parsed.text);
        parsed.owned = false;
        errdefer allocator.free(url_copy);

        const self = try allocator.create(HomeRelay);
        errdefer allocator.destroy(self);

        self.* = .{
            .allocator = allocator,
            .io = io,
            .url_storage = url_copy,
            .managed = false,
        };
        const cfg = DialConfig{
            .secret_key = secret,
            .ca_tls_config = ca_tls_config,
            .proxy_url = proxy_url,
            .custom_dns_resolver = custom_dns_resolver,
        };
        // The session (client) is created first; the two queue allocations are
        // last so the existing failing-allocator contract still holds.
        const sess = try self.createSession(url_copy, cfg, dial);
        // ONE clean-up owner on every way out: the workers are stopped and the
        // session torn down BEFORE the queues are freed (a live reader must
        // never enqueue into freed storage), and an allocation failure frees
        // what was allocated.
        errdefer {
            self.teardownSession(sess);
            if (self.send_queue) |q| {
                allocator.free(q);
                self.send_queue = null;
            }
            if (self.queue) |q| {
                allocator.free(q);
                self.queue = null;
            }
        }
        self.queue = try allocator.alloc(Queued, max_queue);
        self.send_queue = try allocator.alloc(QueuedSend, max_send_queue);
        // A dial that succeeds too late is closed, never installed.
        try dial.check();
        try self.startSessionWorkers(sess);
        if (comptime builtin.is_test) {
            if (TestConstructorLateFail.hit(self)) return error.Timeout;
        }
        try dial.check();
        if (comptime builtin.is_test) TestRelayLifetime.register(self);
        return self;
    }

    /// Create the stable supervised handle for one endpoint. The queues are
    /// allocated once and kept for the life of the endpoint.
    pub fn createManaged(
        allocator: std.mem.Allocator,
        io: std.Io,
        hooks: Hooks,
        timing: RelayRedialOptions,
    ) !*HomeRelay {
        const url_copy = try allocator.dupe(u8, "");
        errdefer allocator.free(url_copy);
        const self = try allocator.create(HomeRelay);
        errdefer allocator.destroy(self);
        self.* = .{
            .allocator = allocator,
            .io = io,
            .url_storage = url_copy,
            .managed = true,
            .hooks = hooks,
            .timing = timing,
            .backoff_policy = BackoffPolicy.init(timing),
            .ping_policy = PingPolicy.init(timing, 0),
            .dial_state = relay_client.Dial.init(io, timing.attempt_timeout_ms),
        };
        self.queue = try allocator.alloc(Queued, max_queue);
        errdefer {
            allocator.free(self.queue.?);
            self.queue = null;
        }
        self.send_queue = try allocator.alloc(QueuedSend, max_send_queue);
        errdefer {
            allocator.free(self.send_queue.?);
            self.send_queue = null;
        }
        if (comptime builtin.is_test) TestRelayLifetime.register(self);
        return self;
    }

    pub fn deinit(self: *HomeRelay) void {
        if (self.managed) {
            self.stopAndJoin();
            if (comptime builtin.is_test) TestRelayLifetime.retire(self);
        } else {
            if (comptime builtin.is_test) TestRelayLifetime.retire(self);
            if (self.session) |sess| self.teardownSession(sess);
        }
        if (self.queue) |q| {
            for (0..self.len) |i| {
                const index = (self.head + i) % q.len;
                self.allocator.free(q[index].bytes);
            }
            self.allocator.free(q);
            self.queue = null;
            self.head = 0;
            self.len = 0;
        }
        if (self.send_queue) |q| {
            for (0..self.send_len) |i| {
                const index = (self.send_head + i) % q.len;
                self.allocator.free(q[index].bytes);
            }
            self.allocator.free(q);
            self.send_queue = null;
            self.send_head = 0;
            self.send_len = 0;
            self.send_bytes = 0;
        }
        if (self.last_good_url) |u| self.allocator.free(u);
        self.allocator.free(self.url_storage);
        self.allocator.destroy(self);
    }

    /// The relay-datagram handle both engines take (`relay_fallback.Client`).
    pub fn relayClient(self: *HomeRelay) relay_fallback.Client {
        return .{ .context = self, .vtable = &relay_vtable };
    }

    /// Start the one supervisor thread (idempotent; started lazily by online).
    pub fn startSupervisor(self: *HomeRelay) !void {
        self.ctl_mu.lockUncancelable(self.io);
        if (self.supervisor_started) {
            self.ctl_mu.unlock(self.io);
            return;
        }
        self.supervisor_started = true;
        self.ctl_mu.unlock(self.io);
        self.supervisor_thread = std.Thread.spawn(.{}, supervisorThread, .{self}) catch |err| {
            self.ctl_mu.lockUncancelable(self.io);
            self.supervisor_started = false;
            self.ctl_mu.unlock(self.io);
            return err;
        };
    }

    /// Request one pass and wait for it: joins a running attempt, or requests
    /// one if waiting. Returns nil on a usable session, the last concrete
    /// error of a failed pass, or EndpointClosed. A caller gets the result of
    /// the pass it waited for, also when the next pass has begun or ended.
    pub fn onlinePass(self: *HomeRelay) anyerror!void {
        self.ctl_mu.lockUncancelable(self.io);
        var lock_held = true;
        defer if (lock_held) self.ctl_mu.unlock(self.io);
        if (self.closing_ctl or self.stop_requested) return error.EndpointClosed;
        if (self.usableLocked()) return;
        var target: u64 = undefined;
        if (self.pass_active) {
            target = self.pass_issued;
        } else {
            self.pass_requested = true;
            target = self.pass_completed + 1;
            self.signalLocked();
        }
        var node: PassWaiter = .{ .pass_id = target };
        node.next = self.waiters_head;
        self.waiters_head = &node;
        while (true) {
            if (node.done) {
                if (comptime builtin.is_test) {
                    // Unlink under the lock BEFORE the test pause: a later pass
                    // must not traverse a stack node the waiter is about to
                    // leave. Then pause with ctl_mu released (the supervisor
                    // needs it to start the next pass) (B6).
                    self.unlinkWaiterLocked(&node);
                    self.ctl_mu.unlock(self.io);
                    lock_held = false;
                    TestWaiterPause.hit();
                } else {
                    self.unlinkWaiterLocked(&node);
                }
                if (node.result) |err| return err;
                return;
            }
            if (self.closing_ctl or self.stop_requested) {
                self.unlinkWaiterLocked(&node);
                return error.EndpointClosed;
            }
            self.ctl_cond.waitUncancelable(self.io, &self.ctl_mu);
        }
    }

    /// Remove `node` from the waiter list. Caller holds `ctl_mu`.
    fn unlinkWaiterLocked(self: *HomeRelay, node: *PassWaiter) void {
        var cur: ?*PassWaiter = self.waiters_head;
        var prev: ?*PassWaiter = null;
        while (cur) |w| {
            if (w == node) {
                if (prev) |p| p.next = w.next else self.waiters_head = w.next;
                return;
            }
            prev = w;
            cur = w.next;
        }
    }

    /// Fill the result of every waiter for `pass_id` and mark it done. Caller
    /// holds `ctl_mu`; the caller then broadcasts.
    fn completePassWaitersLocked(self: *HomeRelay, pass_id: u64, result: ?anyerror) void {
        var cur = self.waiters_head;
        while (cur) |w| : (cur = w.next) {
            if (w.pass_id == pass_id and !w.done) {
                w.result = result;
                w.done = true;
            }
        }
    }

    /// Endpoint close: stop retries and health probes, cancel any dial, wake
    /// waiters. A live session's writer stays alive for the engine's close
    /// packets until `stopAndJoin` (deinit) tears it down.
    pub fn beginEndpointClose(self: *HomeRelay) void {
        self.ctl_mu.lockUncancelable(self.io);
        self.closing_ctl = true;
        // Cancel under the lock that protects the attempt (the cancel only
        // takes the dial's own short lock).
        if (self.active_dial) |dial| dial.cancel();
        self.signalLocked();
        self.ctl_mu.unlock(self.io);
    }

    /// Definitive join barrier (deinit): stop the supervisor, cancel any dial,
    /// tear down the current session and join all workers.
    pub fn stopAndJoin(self: *HomeRelay) void {
        self.ctl_mu.lockUncancelable(self.io);
        self.closing_ctl = true;
        self.stop_requested = true;
        if (self.active_dial) |dial| dial.cancel();
        self.signalLocked();
        self.ctl_mu.unlock(self.io);
        if (self.supervisor_thread) |t| {
            t.join();
            self.supervisor_thread = null;
        }
        self.ctl_mu.lockUncancelable(self.io);
        const sess = self.session;
        self.session = null;
        self.sup_state = .stopped;
        self.admit_gen.store(0, .release);
        self.ctl_mu.unlock(self.io);
        if (sess) |s| self.teardownSession(s);
    }

    pub fn onRelayAdded(self: *HomeRelay) void {
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        if (self.stop_requested or self.closing_ctl) return;
        // Remember the add in every state: a pass already running took its
        // candidate snapshot before this call, and without the latch it would
        // park in idle with the added relay never dialed (B3).
        self.relay_added_latch = true;
        if (self.sup_state == .idle or self.sup_state == .backoff) {
            self.pass_requested = true;
            self.signalLocked();
        }
    }

    pub fn onRelayRemoved(self: *HomeRelay, removed_url: []const u8) void {
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        // The note can arrive late, after the same URL was added again: ask
        // the endpoint whether it is still a member (ctl_mu -> state_mu)
        // before cancelling a dial or invalidating a newer session (S1).
        if (self.hooks) |hooks| {
            if (hooks.isMember(hooks.ctx, removed_url)) {
                // The note can arrive late, after the same URL was added again
                // (S1): the removal cleared the pin, so set it again from the
                // live session still connected to this relay. A newer session
                // is left alone.
                if (self.session) |sess| {
                    if (self.sup_state == .connected and !self.session_invalidated and
                        !self.loss_reported and std.mem.eql(u8, sess.url, removed_url))
                    {
                        hooks.established(hooks.ctx, removed_url, self, sess.generation) catch {};
                    }
                }
                return;
            }
        }
        // Cancel while holding the lock that protects the attempt: the
        // attempt's URL/dial are published under this lock and the storage is
        // only reinitialized for the next candidate under this lock, so the
        // cancel can only hit this attempt. `Dial.cancel` waits for nothing
        // but the dial's own short lock.
        if (self.active_dial_url) |u| {
            if (std.mem.eql(u8, u, removed_url)) {
                if (self.active_dial) |d| d.cancel();
            }
        }
        if (self.session) |sess| {
            if (std.mem.eql(u8, sess.url, removed_url)) self.session_invalidated = true;
        }
        if (!self.stop_requested) self.signalLocked();
    }

    pub fn onNetworkChange(self: *HomeRelay) void {
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        if (self.stop_requested or self.closing_ctl) return;
        self.network_wake = true;
        if (self.sup_state == .backoff or self.sup_state == .idle) self.pass_requested = true;
        self.signalLocked();
    }

    /// Admit `generation` for sends (B4). Called by the endpoint's
    /// `established` hook inside its own critical section after the
    /// membership check, with `ctl_mu` held; a refused candidate never
    /// reaches it, so nothing is admitted. `send` rechecks the generation
    /// under `send_mu`.
    pub fn admitGeneration(self: *HomeRelay, generation: u64) void {
        self.admit_gen.store(generation, .release);
    }

    fn usableLocked(self: *const HomeRelay) bool {
        return self.sup_state == .connected and self.session != null and
            !self.loss_reported and !self.session_invalidated and
            !self.closing_ctl and !self.stop_requested;
    }

    /// Controller-side usability (what `Endpoint.online()` asks instead of
    /// trusting the endpoint's cached status).
    pub fn isUsable(self: *HomeRelay) bool {
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        return self.usableLocked();
    }

    /// Current session generation read under its protecting lock.
    pub fn currentGeneration(self: *HomeRelay) u64 {
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        return self.generation;
    }

    pub fn supervisorWakeupsForTest(self: *HomeRelay) u64 {
        if (comptime builtin.is_test) return self.test_supervisor_wakeups.load(.acquire);
        return 0;
    }

    /// Test-only (S5): the pause computed for each session loss, in order
    /// (0 = immediate redial), and how many were recorded.
    pub fn lossPausesForTest(self: *HomeRelay, out: []i64) usize {
        if (comptime builtin.is_test) {
            self.ctl_mu.lockUncancelable(self.io);
            defer self.ctl_mu.unlock(self.io);
            const n = @min(self.test_loss_pause_len, out.len);
            for (0..n) |i| out[i] = self.test_loss_pauses[i];
            return n;
        }
        return 0;
    }

    pub fn resetLossPausesForTest(self: *HomeRelay) void {
        if (comptime builtin.is_test) {
            self.ctl_mu.lockUncancelable(self.io);
            defer self.ctl_mu.unlock(self.io);
            self.test_loss_pause_len = 0;
        }
    }

    /// Test-only (S5): the generation that is both connected and admitted to
    /// send, read in one snapshot under `ctl_mu`; null when there is no such
    /// session. An endpoint status `.connected` from the old session and a
    /// newly installed, not-yet-admitted generation can never be read as one
    /// snapshot through this accessor.
    pub fn admittedGenerationForTest(self: *HomeRelay) ?u64 {
        if (comptime builtin.is_test) {
            self.ctl_mu.lockUncancelable(self.io);
            defer self.ctl_mu.unlock(self.io);
            if (self.sup_state != .connected or self.session == null) return null;
            const gen = self.admit_gen.load(.acquire);
            if (gen == 0) return null;
            const sess = self.session.?;
            if (sess.generation != gen) return null;
            return gen;
        }
        return null;
    }

    pub fn resetSupervisorWakeupsForTest(self: *HomeRelay) void {
        if (comptime builtin.is_test) self.test_supervisor_wakeups.store(0, .release);
    }

    pub fn inboundNotesForTest(self: *HomeRelay) u64 {
        if (comptime builtin.is_test) return self.test_inbound_notes.load(.acquire);
        return 0;
    }

    pub fn resetInboundNotesForTest(self: *HomeRelay) void {
        if (comptime builtin.is_test) self.test_inbound_notes.store(0, .release);
    }

    fn signalLocked(self: *HomeRelay) void {
        self.ctl_cond.broadcast(self.io);
        self.ctl_event.set(self.io);
    }

    fn nowNs(self: *const HomeRelay) i64 {
        return @intCast(std.Io.Clock.now(.awake, self.io).nanoseconds);
    }

    fn nextRandom(self: *const HomeRelay) u64 {
        var buf: [8]u8 = undefined;
        self.io.random(&buf);
        return std.mem.readInt(u64, &buf, .little);
    }

    /// Connect a fresh session (authenticated client, no workers yet) and
    /// install it as the current generation before its workers start so their
    /// loss reports are attributed to this session.
    fn createSession(self: *HomeRelay, session_url: []const u8, cfg: DialConfig, dial: *relay_client.Dial) anyerror!*Session {
        const allocator = self.allocator;
        const url_copy = try allocator.dupe(u8, session_url);
        errdefer allocator.free(url_copy);
        const sess = try allocator.create(Session);
        errdefer allocator.destroy(sess);
        sess.* = .{
            .home = self,
            .client = undefined,
            .generation = 0,
            .url = url_copy,
        };
        try sess.client.connectInPlaceDialed(self.io, .{
            .url = addr.RelayUrl.borrowed(url_copy),
            .secret_key = cfg.secret_key,
            .ca_tls_config = cfg.ca_tls_config,
            .proxy_url = cfg.proxy_url,
            .custom_dns_resolver = cfg.custom_dns_resolver,
        }, dial);
        errdefer sess.client.close();
        try dial.check();
        {
            self.ctl_mu.lockUncancelable(self.io);
            // Re-check cancellation/deadline/closing under the lock that
            // protects the attempt: a removal that cancels between the last
            // check and this installation is seen here and the attempt is
            // never installed.
            if (dial.cancelled.load(.acquire)) {
                self.ctl_mu.unlock(self.io);
                return error.DialCancelled;
            }
            if (dial.timed_out.load(.acquire) or dial.remainingNs() <= 0) {
                self.ctl_mu.unlock(self.io);
                return error.Timeout;
            }
            if (self.stop_requested or self.closing_ctl) {
                self.ctl_mu.unlock(self.io);
                return error.EndpointClosed;
            }
            self.generation += 1;
            sess.generation = self.generation;
            self.session = sess;
            self.loss_reported = false;
            self.loss_error = null;
            self.loss_gen = sess.generation;
            self.session_invalidated = false;
            self.admit_control.store(true, .release);
            self.ctl_mu.unlock(self.io);
        }
        errdefer {
            self.ctl_mu.lockUncancelable(self.io);
            if (self.session == sess) self.session = null;
            self.ctl_mu.unlock(self.io);
        }
        return sess;
    }

    fn startSessionWorkers(self: *HomeRelay, sess: *Session) !void {
        sess.reader_ready.store(false, .release);
        if (comptime builtin.is_test) {
            if (TestThreadSpawnFail.take()) return error.ThreadQuotaExceeded;
        }
        sess.reader_thread = try std.Thread.spawn(.{}, sessionReaderThread, .{sess});
        while (!sess.reader_ready.load(.acquire)) std.Thread.yield() catch {};
        errdefer {
            sess.stopped.store(true, .release);
            sess.client.stream.shutdown(self.io, .both) catch {};
            if (sess.reader_thread) |t| {
                t.join();
                sess.reader_thread = null;
            }
        }
        sess.writer_ready.store(false, .release);
        if (comptime builtin.is_test) {
            if (TestThreadSpawnFail.take()) return error.ThreadQuotaExceeded;
        }
        sess.writer_thread = try std.Thread.spawn(.{}, sessionWriterThread, .{sess});
        while (!sess.writer_ready.load(.acquire)) std.Thread.yield() catch {};
    }

    /// Retire one session: stop admission, wake/shutdown its workers, join
    /// them, close the client, drop its pending batch and queued datagrams and
    /// control frames exactly once, clear received entries, then free it. A
    /// replacement session starts only after this returns.
    fn teardownSession(self: *HomeRelay, sess: *Session) void {
        // Take the session out of sight under `ctl_mu` BEFORE its socket is
        // shut down or closed: nothing can reach the descriptor while it is
        // being closed and could be reused (S2). `usableLocked` also stops
        // reporting the session as usable from here on.
        self.ctl_mu.lockUncancelable(self.io);
        if (self.session == sess) self.session = null;
        self.ctl_mu.unlock(self.io);
        if (comptime builtin.is_test) TestRetirePause.hit();
        sess.stopped.store(true, .release);
        self.send_mu.lockUncancelable(self.io);
        self.send_cond.broadcast(self.io);
        self.send_empty.set(self.io);
        self.send_mu.unlock(self.io);
        // Interrupt a blocked read or write.
        sess.client.stream.shutdown(self.io, .both) catch {};
        if (sess.reader_thread) |t| {
            t.join();
            sess.reader_thread = null;
        }
        if (sess.writer_thread) |t| {
            t.join();
            sess.writer_thread = null;
        }
        sess.client.close();
        // Discard this session's pending batch, unsent datagrams and control
        // frames exactly once, after the old writer has joined.
        self.send_mu.lockUncancelable(self.io);
        // Disable admission for this generation under `send_mu` before the
        // queue is dropped, so a sender admitted on the old generation cannot
        // put its datagram into a cleared/new queue.
        self.admit_gen.store(0, .release);
        self.admit_control.store(false, .release);
        if (self.send_queue) |queue| {
            for (0..self.send_len) |i| {
                const index = (self.send_head + i) % queue.len;
                self.allocator.free(queue[index].bytes);
            }
        }
        self.send_head = 0;
        self.send_len = 0;
        self.send_bytes = 0;
        self.send_inflight = 0;
        self.sender_writing = false;
        self.write_deadline_ns = 0;
        self.pending_pong = null;
        self.pending_close_reply = null;
        self.pending_client_ping = null;
        self.send_empty.set(self.io);
        self.send_mu.unlock(self.io);
        // Clear received entries.
        self.mu.lockUncancelable(self.io);
        if (self.queue) |queue| {
            for (0..self.len) |i| {
                const index = (self.head + i) % queue.len;
                self.allocator.free(queue[index].bytes);
            }
        }
        self.head = 0;
        self.len = 0;
        self.mu.unlock(self.io);
        self.ctl_mu.lockUncancelable(self.io);
        self.admit_gen.store(0, .release);
        self.admit_control.store(false, .release);
        self.ping_policy.outstanding = false;
        self.ctl_mu.unlock(self.io);
        self.allocator.free(sess.url);
        self.allocator.destroy(sess);
    }

    /// Endpoint close: from now on a full send queue pushes out the oldest
    /// queued datagrams (those not in flight) to make room for a new one, so
    /// the CONNECTION_CLOSE the engine emits cannot be dropped behind a
    /// backlog.
    pub fn beginClosing(self: *HomeRelay) void {
        self.closing.store(true, .release);
    }

    /// Endpoint close: wait up to `timeout_ms` for the writer thread to empty
    /// the send queue (so a just-sent CONNECTION_CLOSE can still go out when
    /// the relay reads) before the socket is shut down in deinit. With a
    /// relay that does not read this is all close may wait for. The wait runs
    /// until a deadline: `Event.waitTimeout` returns `Timeout` on any wake-up
    /// that is not the event, so the predicate is rechecked in a loop.
    pub fn flushSendQueue(self: *HomeRelay, timeout_ms: i64) void {
        const deadline = std.Io.Clock.now(.awake, self.io).nanoseconds +
            @as(i96, timeout_ms) * std.time.ns_per_ms;
        while (true) {
            self.send_mu.lockUncancelable(self.io);
            const empty = (self.send_len == 0 and self.pending_pong == null and
                self.pending_client_ping == null and !self.sender_writing) or
                self.send_failed.load(.acquire) or self.send_stopped.load(.acquire);
            if (!empty) self.send_empty.reset();
            self.send_mu.unlock(self.io);
            if (empty) return;
            const remaining = deadline - std.Io.Clock.now(.awake, self.io).nanoseconds;
            if (remaining <= 0) return;
            self.send_empty.waitTimeout(self.io, .{
                .duration = .{ .raw = std.Io.Duration.fromNanoseconds(remaining), .clock = .awake },
            }) catch {};
        }
    }

    /// Report a session's loss (generation-tagged: an old worker's report is
    /// ignored). The supervisor alone decides what to do next.
    fn reportLoss(self: *HomeRelay, sess: *Session, err: anyerror) void {
        if (sess.stopped.load(.acquire)) return;
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        if (self.session != sess) return;
        if (!self.loss_reported) {
            self.loss_reported = true;
            self.loss_error = err;
            self.loss_gen = sess.generation;
        }
        self.signalLocked();
    }

    fn noteInbound(self: *HomeRelay, sess: *Session) void {
        if (comptime builtin.is_test) _ = self.test_inbound_notes.fetchAdd(1, .monotonic);
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        if (self.session != sess) return;
        // Moving the idle-ping deadline LATER needs no supervisor wake-up:
        // the supervisor wakes at the old (earlier) deadline, sees the new
        // one and sleeps again. No signal per datagram.
        self.ping_policy.onInbound(self.nowNs());
    }

    /// Adopt the time the writer took the outstanding ping, if it did: the
    /// answer limit and the round trip start there (B5). Called with
    /// `ctl_mu` held; the writer only records the time (plus one wake-up per
    /// ping), never per write.
    fn syncPingTakenLocked(self: *HomeRelay) void {
        if (!self.ping_policy.outstanding or self.ping_policy.armed) return;
        self.send_mu.lockUncancelable(self.io);
        const taken = self.ping_taken_ns;
        const seq = self.ping_taken_seq;
        self.send_mu.unlock(self.io);
        if (seq == 0 or seq != self.ping_seq) return;
        self.ping_policy.armTaken(taken);
    }

    fn onPong(self: *HomeRelay, sess: *Session, data: [8]u8) void {
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        if (self.session != sess) return;
        self.syncPingTakenLocked();
        const now = self.nowNs();
        if (self.ping_policy.onPong(now, data)) {
            if (sess.established_ns == 0) sess.established_ns = now;
            self.signalLocked();
        } else {
            // A wrong or unexpected pong is ordinary inbound traffic: it may
            // reset the idle-ping schedule, never the outstanding challenge,
            // and needs no wake-up (deadline only moves later).
            self.ping_policy.onInbound(now);
        }
    }

    /// Receiver-thread ping answer: record the newest ping (one answer waits)
    /// and wake the writer thread. Never writes on this thread.
    fn queuePong(self: *HomeRelay, kind: PongKind, data: []const u8) void {
        if (data.len > 125) return;
        self.send_mu.lockUncancelable(self.io);
        defer self.send_mu.unlock(self.io);
        if (self.managed) {
            if (!self.admit_control.load(.acquire)) return;
        } else if (self.send_stopped.load(.acquire) or self.send_failed.load(.acquire)) {
            return;
        }
        var p = PendingPong{
            .kind = kind,
            .len = @intCast(data.len),
            .data = [_]u8{0} ** 125,
        };
        @memcpy(p.data[0..data.len], data);
        self.pending_pong = p;
        self.pong_seq +%= 1;
        self.send_cond.signal(self.io);
    }

    /// Receiver-thread WebSocket Close answer (S3): the writer sends it as
    /// its last frame. Never written on this thread and never waited for; the
    /// reader reports the loss right after so retirement is not delayed.
    fn queueCloseReply(self: *HomeRelay, sess: *Session, payload: []const u8) void {
        _ = sess;
        self.send_mu.lockUncancelable(self.io);
        defer self.send_mu.unlock(self.io);
        if (self.managed) {
            if (!self.admit_control.load(.acquire)) return;
        } else if (self.send_stopped.load(.acquire) or self.send_failed.load(.acquire)) {
            return;
        }
        var p = PendingClose{ .len = @intCast(@min(payload.len, 125)), .data = [_]u8{0} ** 125 };
        @memcpy(p.data[0..p.len], payload[0..p.len]);
        self.pending_close_reply = p;
        self.send_cond.signal(self.io);
    }

    fn sessionReaderThread(sess: *Session) void {
        const home = sess.home;
        if (comptime builtin.is_test) _ = TestRelayThreads.live.fetchAdd(1, .acq_rel);
        defer if (comptime builtin.is_test) {
            _ = TestRelayThreads.live.fetchSub(1, .acq_rel);
        };
        sess.reader_ready.store(true, .release);
        while (!sess.stopped.load(.acquire)) {
            // Pings are deferred to the writer thread: receiving must never
            // wait for the relay's write path either.
            const item = sess.client.recvDeferPong() catch |err| {
                if (!sess.stopped.load(.acquire)) home.reportLoss(sess, err);
                return;
            };
            switch (item) {
                .ws_ping => |payload| {
                    home.queuePong(.ws, payload);
                    home.noteInbound(sess);
                },
                .ws_close => |payload| {
                    // The writer answers the Close as its last frame; the
                    // reader reports the loss at once (S3).
                    home.queueCloseReply(sess, payload);
                    home.reportLoss(sess, error.ConnectionClosed);
                    return;
                },
                .msg => |msg| switch (msg) {
                    .datagram => |d| {
                        home.enqueue(d.src, d.datagrams.contents);
                        home.noteInbound(sess);
                    },
                    .datagram_batch => |d| {
                        const contents = d.datagrams.contents;
                        const seg: usize = if (d.datagrams.segment_size) |s| @as(usize, s) else contents.len;
                        var off: usize = 0;
                        while (off < contents.len) {
                            const take = @min(seg, contents.len - off);
                            home.enqueue(d.src, contents[off..][0..take]);
                            off += take;
                        }
                        home.noteInbound(sess);
                    },
                    // `endpoint_gone` is news about ONE remote peer, not our
                    // relay: the peer's route may be gone, but this connection
                    // and its receive loop go on (Rust actor.rs:689-692).
                    // Server status/restarting/health messages are advisory,
                    // never proof that our transport is dead.
                    .endpoint_gone => home.noteInbound(sess),
                    .ping => |data| {
                        home.queuePong(.derp, &data);
                        home.noteInbound(sess);
                    },
                    .pong => |data| home.onPong(sess, data),
                    .status, .restarting, .health => home.noteInbound(sess),
                },
            }
        }
    }

    /// The one writer thread of a session. It takes what is queued, writes up
    /// to the batch limit in order (pong first, then client ping, then data)
    /// and flushes once; it sleeps on `send_cond` when there is nothing.
    fn sessionWriterThread(sess: *Session) void {
        const home = sess.home;
        if (comptime builtin.is_test) _ = TestRelayThreads.live.fetchAdd(1, .acq_rel);
        defer if (comptime builtin.is_test) {
            _ = TestRelayThreads.live.fetchSub(1, .acq_rel);
        };
        sess.writer_ready.store(true, .release);
        while (true) {
            home.send_mu.lockUncancelable(home.io);
            while (!sess.stopped.load(.acquire) and home.send_len == 0 and
                home.pending_pong == null and home.pending_close_reply == null and
                home.pending_client_ping == null)
            {
                home.send_cond.waitUncancelable(home.io, &home.send_mu);
            }
            if (sess.stopped.load(.acquire)) {
                home.send_mu.unlock(home.io);
                return;
            }
            // Test-only seam: hold the writer at the top of the loop so a
            // test can fill the queue deterministically.
            if (comptime builtin.is_test) {
                if (SendThreadPause.hit(home)) {
                    home.send_mu.unlock(home.io);
                    SendThreadPause.waitRelease();
                    home.send_mu.lockUncancelable(home.io);
                    if (sess.stopped.load(.acquire)) {
                        home.send_mu.unlock(home.io);
                        return;
                    }
                }
            }
            const queue = home.send_queue orelse {
                home.send_mu.unlock(home.io);
                return;
            };
            var pong_copy: ?PendingPong = null;
            var pong_seq: u64 = 0;
            if (home.pending_pong) |p| {
                pong_copy = p;
                pong_seq = home.pong_seq;
            }
            var ping_copy: ?PendingClientPing = null;
            if (home.pending_client_ping) |p| ping_copy = p;
            var close_copy: ?PendingClose = null;
            if (home.pending_close_reply) |p| close_copy = p;
            if (ping_copy) |p| {
                // The writer takes the ping from its place here: the answer
                // limit and the round trip start now, not when it was queued
                // (B5). Record the time for the supervisor (no wake-up per
                // write) and wake it once per ping so it arms its wait in
                // time.
                home.ping_taken_ns = home.nowNs();
                home.ping_taken_seq = p.seq;
                home.ctl_event.set(home.io);
            }
            const control_count: usize = @intFromBool(pong_copy != null) +
                @intFromBool(ping_copy != null) + @intFromBool(close_copy != null);
            // Keep the existing maximum batch (20 data + controls) by reducing
            // the data count when controls are present.
            const data_cap: usize = @min(max_frames_per_flush, max_frames_per_flush + 2 - control_count);
            const count: usize = @min(data_cap, home.send_len);
            var batch: [max_frames_per_flush + 1]QueuedSend = undefined;
            var ci: usize = 0;
            while (ci < count) : (ci += 1) batch[ci] = queue[(home.send_head + ci) % queue.len];
            if (pong_copy == null and ping_copy == null and close_copy == null and count == 0) {
                home.send_mu.unlock(home.io);
                continue;
            }
            home.sender_writing = true;
            home.send_inflight = count;
            // One batch write may take `idle_ping_ms` (15 s default), measured
            // from its start, whatever arrives meanwhile. The supervisor reads
            // this deadline from its capped wait; no signal per write.
            home.write_deadline_ns = home.nowNs() +|
                @as(i64, @intCast(home.timing.idle_ping_ms * std.time.ns_per_ms));
            home.send_mu.unlock(home.io);

            var items: [max_frames_per_flush + 2]relay_client.Client.SendItem = undefined;
            var n: usize = 0;
            if (pong_copy) |*p| {
                // Borrow the pong bytes from the outer `pong_copy` (which
                // lives until the batch write returns), not from a block-local
                // by-value capture.
                items[n] = switch (p.kind) {
                    .ws => .{ .ws_pong = p.data[0..p.len] },
                    .derp => .{ .msg = .{ .pong = p.data[0..8].* } },
                };
                n += 1;
            }
            if (ping_copy) |p| {
                items[n] = .{ .msg = .{ .ping = p.data } };
                n += 1;
            }
            for (batch[0..count]) |item| {
                items[n] = .{ .msg = .{ .datagram = .{
                    .dst = item.dst,
                    .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = item.bytes },
                } } };
                n += 1;
            }
            if (close_copy) |*c| {
                // The Close answer is the writer's last frame (S3).
                items[n] = .{ .ws_close = c.data[0..c.len] };
                n += 1;
            }
            const write_result = sess.client.sendBatch(items[0..n]);
            home.send_mu.lockUncancelable(home.io);
            home.sender_writing = false;
            home.write_deadline_ns = 0;
            home.send_inflight = 0;
            if (write_result) |_| {
                if (pong_copy != null and home.pong_seq == pong_seq) home.pending_pong = null;
                if (close_copy != null) home.pending_close_reply = null;
                if (ping_copy) |pc| {
                    if (home.pending_client_ping) |cur| {
                        if (cur.seq == pc.seq) home.pending_client_ping = null;
                    }
                }
                var freed_bytes: usize = 0;
                for (batch[0..count]) |item| {
                    home.allocator.free(item.bytes);
                    freed_bytes += item.bytes.len;
                }
                home.send_head = (home.send_head + count) % queue.len;
                home.send_len -= count;
                home.send_bytes -= freed_bytes;
                if (home.send_len == 0 and home.pending_pong == null and home.pending_client_ping == null) {
                    home.send_empty.set(home.io);
                }
                home.send_mu.unlock(home.io);
                // The Close answer was the last frame: the writer ends.
                if (close_copy != null) {
                    // No supervisor replaces a standalone writer (S3b): later
                    // sends must report ConnectionLost, not succeed into a
                    // queue nobody drains.
                    if (!home.managed) home.send_failed.store(true, .release);
                    return;
                }
            } else |err| {
                if (!home.managed) {
                    // Standalone contract: a write error ends the writer and
                    // `send` returns ConnectionLost from now on.
                    home.send_failed.store(true, .release);
                    home.send_empty.set(home.io);
                    home.send_cond.broadcast(home.io);
                    home.send_mu.unlock(home.io);
                    return;
                }
                if (close_copy != null) home.pending_close_reply = null;
                home.send_mu.unlock(home.io);
                home.reportLoss(sess, err);
                return;
            }
        }
    }

    fn enqueue(self: *HomeRelay, src: key.NodeId, data: []const u8) void {
        if (data.len == 0 or data.len > limits.max_datagram) return;
        const copy = self.allocator.dupe(u8, data) catch {
            _ = self.dropped_alloc.fetchAdd(1, .acq_rel);
            return;
        };
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const queue = self.queue orelse {
            self.allocator.free(copy);
            return;
        };
        if (self.len >= queue.len) {
            self.allocator.free(copy);
            _ = self.dropped_queue_full.fetchAdd(1, .acq_rel);
            return;
        }
        const index = (self.head + self.len) % queue.len;
        queue[index] = .{ .src = src, .bytes = copy };
        self.len += 1;
    }

    /// Copy the datagram into the bounded send queue and return at once. The
    /// writer thread does the relay I/O, so an engine may call this while it
    /// holds its lock (or on its loop) without ever waiting for the relay.
    /// A full queue drops the new datagram and counts it, returning success
    /// (what a UDP socket does; QUIC sends again). After `beginClosing`
    /// (endpoint close) a full queue instead pushes out the oldest datagrams
    /// that are not in flight, counting each as dropped. A failed copy counts
    /// and returns success too. In standalone mode a write error ends the
    /// writer thread and this returns ConnectionLost, as after an error before
    /// the queue. In managed mode a relay gap (no usable session) drops and
    /// counts the datagram (`send_disconnected`) and returns success, so QUIC
    /// keeps its own idle timer and retransmits. A datagram that cannot be
    /// encoded is refused here (returning ConnectionLost on that call only)
    /// and never reaches the writer.
    /// Largest payload a single relay `datagram` frame can carry: the 64 KiB
    /// packet budget minus the frame tag, the 32-byte dst id and the ECN byte
    /// (`proto.validateDatagrams`). A larger or empty datagram cannot be
    /// encoded and would end the writer thread for good, so `send` refuses it
    /// on that call, as the direct client call did before the queue.
    const max_relay_datagram = relay_mod.proto.MAX_PACKET_SIZE - (1 + 32 + 1);

    fn send(self: *HomeRelay, dst: key.NodeId, data: []const u8) tr.Error!void {
        if (data.len == 0 or data.len > max_relay_datagram) return error.ConnectionLost;
        if (self.managed) {
            // Admission carries the session generation: the datagram goes only
            // into the queue of the session that admitted it (rechecked under
            // `send_mu`, the lock that also guards the queue). No wake-up and
            // no extra lock.
            const gen = self.admit_gen.load(.acquire);
            if (gen == 0) {
                _ = self.dropped_send_disconnected.fetchAdd(1, .acq_rel);
                return;
            }
            // Test-only seam: stop this sender between its two admission
            // checks so a test can replace the session (new generation) in
            // between.
            if (comptime builtin.is_test) {
                if (SendAdmitPause.hit(self)) SendAdmitPause.waitRelease();
            }
            const copy = self.allocator.dupe(u8, data) catch {
                _ = self.dropped_send_alloc.fetchAdd(1, .acq_rel);
                return;
            };
            self.send_mu.lockUncancelable(self.io);
            defer self.send_mu.unlock(self.io);
            if (self.admit_gen.load(.acquire) != gen) {
                self.allocator.free(copy);
                _ = self.dropped_send_disconnected.fetchAdd(1, .acq_rel);
                return;
            }
            if (self.send_queue == null) {
                self.allocator.free(copy);
                _ = self.dropped_send_disconnected.fetchAdd(1, .acq_rel);
                return;
            }
            self.pushSendLocked(dst, copy);
            return;
        }
        if (self.send_failed.load(.acquire) or self.send_stopped.load(.acquire)) return error.ConnectionLost;
        const copy = self.allocator.dupe(u8, data) catch {
            _ = self.dropped_send_alloc.fetchAdd(1, .acq_rel);
            return;
        };
        self.send_mu.lockUncancelable(self.io);
        defer self.send_mu.unlock(self.io);
        if (self.send_failed.load(.acquire) or self.send_stopped.load(.acquire)) {
            self.allocator.free(copy);
            return error.ConnectionLost;
        }
        if (self.send_queue == null) {
            self.allocator.free(copy);
            return error.ConnectionLost;
        }
        self.pushSendLocked(dst, copy);
    }

    /// Caller holds `send_mu` and has checked the queue exists. Enqueues the
    /// copy or applies the full/close-eviction policy.
    fn pushSendLocked(self: *HomeRelay, dst: key.NodeId, copy: []u8) void {
        const queue = self.send_queue.?;
        if (self.send_len >= queue.len or self.send_bytes + copy.len > max_send_bytes) {
            if (!self.closing.load(.acquire)) {
                self.allocator.free(copy);
                _ = self.dropped_send_full.fetchAdd(1, .acq_rel);
                return;
            }
            // Endpoint close: push out the oldest queued datagrams that are
            // not in the writer's in-flight batch until the new one fits.
            // Each pushed-out datagram is counted as dropped.
            while ((self.send_len >= queue.len or self.send_bytes + copy.len > max_send_bytes) and
                self.send_len > self.send_inflight)
            {
                const evict_index = (self.send_head + self.send_inflight) % queue.len;
                const evicted = queue[evict_index];
                var k = self.send_inflight;
                while (k + 1 < self.send_len) : (k += 1) {
                    queue[(self.send_head + k) % queue.len] = queue[(self.send_head + k + 1) % queue.len];
                }
                self.send_len -= 1;
                self.send_bytes -= evicted.bytes.len;
                self.allocator.free(evicted.bytes);
                _ = self.dropped_send_full.fetchAdd(1, .acq_rel);
            }
            if (self.send_len >= queue.len or self.send_bytes + copy.len > max_send_bytes) {
                self.allocator.free(copy);
                _ = self.dropped_send_full.fetchAdd(1, .acq_rel);
                return;
            }
        }
        const index = (self.send_head + self.send_len) % queue.len;
        queue[index] = .{ .dst = dst, .bytes = copy };
        self.send_len += 1;
        self.send_bytes += copy.len;
        self.send_cond.signal(self.io);
    }

    fn recv(self: *HomeRelay, buffer: []u8) tr.Error!?relay_fallback.Datagram {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.len == 0) return null;
        const queue = self.queue orelse return null;
        const item = queue[self.head];
        if (item.bytes.len > buffer.len) return error.ConnectionLost;
        @memcpy(buffer[0..item.bytes.len], item.bytes);
        const out: relay_fallback.Datagram = .{ .src = item.src, .data = buffer[0..item.bytes.len] };
        self.allocator.free(item.bytes);
        self.head = (self.head + 1) % queue.len;
        self.len -= 1;
        return out;
    }

    // ── Supervisor ──────────────────────────────────────────────────────────

    const SupAction = enum { wait, stop, dial_pass, retire_then_pass, retire_then_backoff, send_ping };

    fn idlePingNs(self: *const HomeRelay) i64 {
        return @intCast(self.timing.idle_ping_ms * std.time.ns_per_ms);
    }

    fn shortSessionNs(self: *const HomeRelay) i64 {
        return @intCast(self.timing.short_session_ms * std.time.ns_per_ms);
    }

    fn clearActiveDialLocked(self: *HomeRelay) void {
        self.active_dial = null;
        self.active_dial_url = null;
    }

    /// One supervisor thread per relay-enabled endpoint. It alone decides to
    /// dial: one pass tries the last good URL first (after an established
    /// loss) and the remaining candidates once each; a failed pass schedules a
    /// pause (10 ms, doubled to 16 s, with a random part, no limit). While
    /// connected it owns the ping deadline and idle-ping schedule.
    fn supervisorThread(self: *HomeRelay) void {
        if (comptime builtin.is_test) _ = TestRelayThreads.live.fetchAdd(1, .acq_rel);
        defer if (comptime builtin.is_test) {
            _ = TestRelayThreads.live.fetchSub(1, .acq_rel);
        };
        while (true) {
            var action: SupAction = .wait;
            var wait_ns: i64 = -1;
            var retire_sess: ?*Session = null;

            self.ctl_mu.lockUncancelable(self.io);
            self.ctl_event.reset();
            while (true) {
                if (self.stop_requested) {
                    action = .stop;
                    break;
                }
                if (self.closing_ctl) {
                    if (self.sup_state == .connected and self.session != null) {
                        // Keep the live writer for the engine's close packets
                        // until deinit requests the stop. No pings, no retries.
                        action = .wait;
                        wait_ns = -1;
                        break;
                    }
                    action = .stop;
                    break;
                }
                const now = self.nowNs();
                switch (self.sup_state) {
                    .idle => {
                        if (self.pass_requested) {
                            self.pass_requested = false;
                            self.pass_active = true;
                            self.pass_issued += 1;
                            self.relay_added_latch = false;
                            self.sup_state = .dialing;
                            if (self.hooks) |hooks| hooks.report(hooks.ctx, .connecting, null);
                            action = .dial_pass;
                            break;
                        }
                        action = .wait;
                        wait_ns = -1;
                        break;
                    },
                    .backoff => {
                        if (self.pass_requested) {
                            self.pass_requested = false;
                            self.pass_active = true;
                            self.pass_issued += 1;
                            self.relay_added_latch = false;
                            self.sup_state = .dialing;
                            if (self.hooks) |hooks| hooks.report(hooks.ctx, .connecting, null);
                            action = .dial_pass;
                            break;
                        }
                        if (now >= self.backoff_deadline_ns) {
                            self.pass_active = true;
                            self.pass_issued += 1;
                            self.relay_added_latch = false;
                            self.sup_state = .dialing;
                            if (self.hooks) |hooks| hooks.report(hooks.ctx, .connecting, null);
                            action = .dial_pass;
                            break;
                        }
                        action = .wait;
                        wait_ns = self.backoff_deadline_ns - now;
                        break;
                    },
                    .connected => {
                        self.syncPingTakenLocked();
                        const sess = self.session orelse {
                            self.send_mu.lockUncancelable(self.io);
                            self.admit_gen.store(0, .release);
                            self.admit_control.store(false, .release);
                            self.send_mu.unlock(self.io);
                            self.sup_state = .backoff;
                            self.backoff_deadline_ns = now;
                            continue;
                        };
                        const ping_timed_out = self.ping_policy.timedOut(now);
                        self.send_mu.lockUncancelable(self.io);
                        const write_blocked = self.sender_writing and
                            self.write_deadline_ns != 0 and now >= self.write_deadline_ns;
                        self.send_mu.unlock(self.io);
                        if (self.loss_reported or self.session_invalidated or ping_timed_out or write_blocked) {
                            if ((ping_timed_out or write_blocked) and !self.loss_reported) {
                                self.loss_reported = true;
                                self.loss_error = if (write_blocked and !ping_timed_out) error.WriteFailed else error.Timeout;
                                self.loss_gen = sess.generation;
                            }
                            const loss_err = self.loss_error orelse error.ConnectionClosed;
                            // Disable admission for this generation before the
                            // endpoint is told and before retirement.
                            self.send_mu.lockUncancelable(self.io);
                            self.admit_gen.store(0, .release);
                            self.admit_control.store(false, .release);
                            self.send_mu.unlock(self.io);
                            self.loss_reported = false;
                            self.session_invalidated = false;
                            self.loss_error = null;
                            // Short-session rule: a session that lived longer
                            // than `short_session_ms` resets the pause; the
                            // first redial after a loss stays immediate; later
                            // short-session losses grow the pause like failed
                            // attempts.
                            const short = sess.established_ns != 0 and
                                (now - sess.established_ns) < self.shortSessionNs();
                            var immediate = true;
                            var pause_ns: i64 = 0;
                            if (!short) {
                                self.short_session_losses = 0;
                                self.backoff_policy.reset();
                            } else if (self.short_session_losses == 0) {
                                self.short_session_losses = 1;
                                self.backoff_policy.reset();
                            } else {
                                self.short_session_losses += 1;
                                immediate = false;
                                pause_ns = self.backoff_policy.nextDelayNs(self.nextRandom());
                                self.backoff_deadline_ns = now +| pause_ns;
                                self.sup_state = .backoff;
                            }
                            if (comptime builtin.is_test) {
                                if (self.test_loss_pause_len < self.test_loss_pauses.len) {
                                    self.test_loss_pauses[self.test_loss_pause_len] = pause_ns;
                                    self.test_loss_pause_len += 1;
                                }
                            }
                            if (immediate) {
                                self.pass_requested = false;
                                self.pass_active = true;
                                self.pass_issued += 1;
                                self.sup_state = .dialing;
                                // Loss: tell the endpoint first, then retire.
                                if (self.hooks) |hooks| hooks.report(hooks.ctx, .connecting, null);
                                retire_sess = sess;
                                action = .retire_then_pass;
                            } else {
                                self.pass_active = false;
                                if (self.hooks) |hooks| hooks.report(hooks.ctx, .failed, loss_err);
                                retire_sess = sess;
                                action = .retire_then_backoff;
                            }
                            break;
                        }
                        if (self.ping_policy.dueIdlePing(now) or
                            (self.network_wake and !self.ping_policy.outstanding))
                        {
                            self.network_wake = false;
                            var challenge: [8]u8 = undefined;
                            self.io.random(&challenge);
                            self.ping_policy.requestPing(challenge);
                            self.ping_seq += 1;
                            // The writer thread reads the pending ping under
                            // `send_mu`; publish it under the same lock.
                            self.send_mu.lockUncancelable(self.io);
                            self.pending_client_ping = .{ .data = challenge, .seq = self.ping_seq };
                            self.send_mu.unlock(self.io);
                            action = .send_ping;
                            break;
                        }
                        if (self.network_wake) self.network_wake = false;
                        // The supervisor must notice a blocked write within
                        // `idle_ping_ms` of its start WITHOUT being woken for
                        // every write: cap every connected wait at
                        // `idle_ping_ms` and consult the stored write deadline.
                        const idle_cap = now +| self.idlePingNs();
                        var next = self.ping_policy.nextDeadline() orelse idle_cap;
                        if (next > idle_cap) next = idle_cap;
                        self.send_mu.lockUncancelable(self.io);
                        if (self.sender_writing and self.write_deadline_ns != 0 and
                            self.write_deadline_ns < next)
                        {
                            next = self.write_deadline_ns;
                        }
                        self.send_mu.unlock(self.io);
                        const rem = next - now;
                        action = .wait;
                        wait_ns = if (rem > 0) rem else 1;
                        break;
                    },
                    .dialing, .stopped => {
                        // The supervisor performs a pass inline; if it is
                        // parked here it is exiting or between passes.
                        if (self.sup_state == .stopped) {
                            action = .stop;
                            break;
                        }
                        action = .wait;
                        wait_ns = -1;
                        break;
                    },
                }
            }
            self.ctl_mu.unlock(self.io);

            switch (action) {
                .wait => {
                    if (wait_ns < 0) {
                        self.ctl_event.waitUncancelable(self.io);
                    } else {
                        self.ctl_event.waitTimeout(self.io, .{
                            .duration = .{
                                .raw = std.Io.Duration.fromNanoseconds(@intCast(@max(wait_ns, 1))),
                                .clock = .awake,
                            },
                        }) catch {};
                    }
                    if (comptime builtin.is_test) _ = self.test_supervisor_wakeups.fetchAdd(1, .monotonic);
                },
                .send_ping => {
                    self.send_mu.lockUncancelable(self.io);
                    self.send_cond.signal(self.io);
                    self.send_mu.unlock(self.io);
                },
                .retire_then_pass => {
                    if (retire_sess) |s| self.teardownSession(s);
                    self.ctl_mu.lockUncancelable(self.io);
                    if (self.stop_requested or self.closing_ctl) {
                        const pass_id = self.pass_issued;
                        self.pass_active = false;
                        self.pass_completed = pass_id;
                        self.pass_result = error.EndpointClosed;
                        self.sup_state = .stopped;
                        self.completePassWaitersLocked(pass_id, error.EndpointClosed);
                        self.signalLocked();
                        self.ctl_mu.unlock(self.io);
                        continue;
                    }
                    self.ctl_mu.unlock(self.io);
                    self.runPass();
                },
                .retire_then_backoff => {
                    if (retire_sess) |s| self.teardownSession(s);
                    self.ctl_mu.lockUncancelable(self.io);
                    if (self.stop_requested or self.closing_ctl) {
                        self.sup_state = .stopped;
                        self.signalLocked();
                    }
                    self.ctl_mu.unlock(self.io);
                },
                .dial_pass => self.runPass(),
                .stop => {
                    self.ctl_mu.lockUncancelable(self.io);
                    const sess = self.session;
                    self.session = null;
                    self.sup_state = .stopped;
                    self.admit_gen.store(0, .release);
                    self.admit_control.store(false, .release);
                    self.signalLocked();
                    self.ctl_mu.unlock(self.io);
                    if (sess) |s| self.teardownSession(s);
                    return;
                },
            }
        }
    }

    fn shouldAbortPass(self: *HomeRelay) bool {
        self.ctl_mu.lockUncancelable(self.io);
        defer self.ctl_mu.unlock(self.io);
        return self.stop_requested or self.closing_ctl;
    }

    const EstablishOutcome = enum { established, lost, closed };

    /// Wait inside a pass until the session answers a matching ping
    /// (established), loses its connection or times out, or the endpoint
    /// closes. The ping deadline is armed when the writer takes the ping.
    fn waitForEstablish(self: *HomeRelay, sess: *Session) EstablishOutcome {
        while (true) {
            self.ctl_mu.lockUncancelable(self.io);
            // Reset the wake-up before checking state: the writer sets it
            // (without `ctl_mu`) after recording the ping take (B5).
            self.ctl_event.reset();
            self.syncPingTakenLocked();
            if (self.stop_requested or self.closing_ctl) {
                self.ctl_mu.unlock(self.io);
                return .closed;
            }
            if (self.session != sess) {
                self.ctl_mu.unlock(self.io);
                return .lost;
            }
            if (self.session_invalidated) {
                self.ctl_mu.unlock(self.io);
                return .lost;
            }
            if (self.loss_reported and self.loss_gen == sess.generation) {
                self.ctl_mu.unlock(self.io);
                return .lost;
            }
            const now = self.nowNs();
            const ping_timed_out = self.ping_policy.timedOut(now);
            // The same write limit the connected loop checks (B5): a control
            // write that blocks before the writer takes the first ping must
            // not let `online()` wait for ever.
            self.send_mu.lockUncancelable(self.io);
            const write_blocked = self.sender_writing and
                self.write_deadline_ns != 0 and now >= self.write_deadline_ns;
            self.send_mu.unlock(self.io);
            if (ping_timed_out or write_blocked) {
                self.loss_reported = true;
                self.loss_error = if (write_blocked and !ping_timed_out) error.WriteFailed else error.Timeout;
                self.loss_gen = sess.generation;
                self.ctl_mu.unlock(self.io);
                return .lost;
            }
            if (self.ping_policy.had_pong) {
                self.ctl_mu.unlock(self.io);
                return .established;
            }
            var next = self.ping_policy.nextDeadline() orelse (now + 1000 * std.time.ns_per_ms);
            self.send_mu.lockUncancelable(self.io);
            if (self.sender_writing and self.write_deadline_ns != 0 and
                self.write_deadline_ns < next)
            {
                next = self.write_deadline_ns;
            }
            self.send_mu.unlock(self.io);
            const rem = next - now;
            self.ctl_mu.unlock(self.io);
            if (rem > 0) {
                self.ctl_event.waitTimeout(self.io, .{
                    .duration = .{
                        .raw = std.Io.Duration.fromNanoseconds(@intCast(@max(rem, 1))),
                        .clock = .awake,
                    },
                }) catch {};
            } else {
                self.ctl_event.waitUncancelable(self.io);
            }
        }
    }

    fn attachOnce(self: *HomeRelay) anyerror!void {
        const hooks = self.hooks orelse return;
        self.ctl_mu.lockUncancelable(self.io);
        const already = self.attached;
        self.ctl_mu.unlock(self.io);
        if (already) return;
        try hooks.attach(hooks.ctx, self);
        self.ctl_mu.lockUncancelable(self.io);
        self.attached = true;
        self.ctl_mu.unlock(self.io);
    }

    /// Finish a failed pass: schedule the pause and report it to the endpoint
    /// BEFORE the waiters wake (one ordered transition, one version bump).
    fn finishPass(self: *HomeRelay, err: anyerror) void {
        const rand = self.nextRandom();
        var report_state: ?HomeRelayState = null;
        var report_err: ?anyerror = null;
        self.ctl_mu.lockUncancelable(self.io);
        const pass_id = self.pass_issued;
        self.pass_active = false;
        self.pass_completed = pass_id;
        self.pass_result = err;
        if (err == error.EndpointClosed or self.closing_ctl or self.stop_requested) {
            self.sup_state = .stopped;
        } else if (err == error.HomeRelayUrlRequired) {
            self.sup_state = .idle;
            report_state = .failed;
            report_err = err;
        } else {
            self.sup_state = .backoff;
            const delay = self.backoff_policy.nextDelayNs(rand);
            self.backoff_deadline_ns = self.nowNs() +| delay;
            report_state = .failed;
            report_err = err;
        }
        if (report_state) |st| {
            if (self.hooks) |hooks| hooks.report(hooks.ctx, st, report_err);
        }
        // A relay added while this pass was running was not in its candidate
        // snapshot: request a pass now so it is dialed instead of the
        // controller parking in idle (B3).
        if (self.relay_added_latch) {
            self.relay_added_latch = false;
            if (self.sup_state != .stopped) self.pass_requested = true;
        }
        self.completePassWaitersLocked(pass_id, err);
        self.signalLocked();
        self.ctl_mu.unlock(self.io);
    }

    /// One pass: snapshot config and candidates, try the last good URL first
    /// (if it is still a member) then the others once each, and return as
    /// soon as a session is established (matching pong), attached and
    /// committed. A candidate whose session loses before its pong counts as a
    /// failure of that candidate.
    fn runPass(self: *HomeRelay) void {
        const allocator = self.allocator;
        const hooks = self.hooks orelse return;

        var cfg: DialConfig = undefined;
        hooks.snapshot(hooks.ctx, &cfg) catch |err| {
            self.finishPass(err);
            return;
        };
        var candidates: std.ArrayList([]u8) = .empty;
        defer {
            for (candidates.items) |u| allocator.free(u);
            candidates.deinit(allocator);
        }
        hooks.candidates(hooks.ctx, allocator, &candidates) catch |err| {
            self.finishPass(err);
            return;
        };
        if (comptime builtin.is_test) TestPassPause.hit(.after_snapshot);
        if (candidates.items.len == 0) {
            self.finishPass(error.HomeRelayUrlRequired);
            return;
        }
        // `last_good_url` is owned by the supervisor (only this thread reads
        // and writes it; `deinit` frees it after the supervisor joined), so
        // the copy is made without `ctl_mu` (nit: no allocation under it).
        var last_good: ?[]u8 = null;
        if (self.last_good_url) |u| {
            last_good = allocator.dupe(u8, u) catch {
                self.finishPass(error.OutOfMemory);
                return;
            };
        }
        defer if (last_good) |u| allocator.free(u);
        var ordered: std.ArrayList([]const u8) = .empty;
        defer ordered.deinit(allocator);
        if (last_good) |lg| {
            for (candidates.items) |c| {
                if (std.mem.eql(u8, c, lg)) {
                    ordered.append(allocator, c) catch |err| {
                        self.finishPass(err);
                        return;
                    };
                    break;
                }
            }
        }
        for (candidates.items) |c| {
            if (last_good) |lg| {
                if (std.mem.eql(u8, c, lg)) continue;
            }
            ordered.append(allocator, c) catch |err| {
                self.finishPass(err);
                return;
            };
        }

        var last_err: anyerror = error.ConnectionFailed;
        for (ordered.items) |cand_url| {
            if (self.shouldAbortPass()) {
                last_err = error.EndpointClosed;
                break;
            }
            // Publish the attempt (URL and dial) BEFORE the membership check:
            // a removal either cancels this attempt (under ctl_mu) or the
            // membership check below skips it.
            self.ctl_mu.lockUncancelable(self.io);
            if (self.stop_requested or self.closing_ctl) {
                self.ctl_mu.unlock(self.io);
                last_err = error.EndpointClosed;
                break;
            }
            self.dial_state = relay_client.Dial.init(self.io, self.timing.attempt_timeout_ms);
            self.active_dial = &self.dial_state;
            self.active_dial_url = cand_url;
            self.ctl_mu.unlock(self.io);
            if (!hooks.isMember(hooks.ctx, cand_url)) {
                self.ctl_mu.lockUncancelable(self.io);
                self.clearActiveDialLocked();
                self.ctl_mu.unlock(self.io);
                last_err = error.ConnectionFailed;
                continue;
            }
            if (comptime builtin.is_test) TestPassPause.hit(.after_member_check);
            if (self.dial_state.cancelled.load(.acquire)) {
                self.ctl_mu.lockUncancelable(self.io);
                self.clearActiveDialLocked();
                self.ctl_mu.unlock(self.io);
                last_err = error.DialCancelled;
                continue;
            }
            self.dial_state.start() catch {
                self.ctl_mu.lockUncancelable(self.io);
                self.clearActiveDialLocked();
                self.ctl_mu.unlock(self.io);
                last_err = error.ConnectionFailed;
                continue;
            };
            const sess_result = self.createSession(cand_url, cfg, &self.dial_state);
            const abort_after = self.shouldAbortPass();
            self.ctl_mu.lockUncancelable(self.io);
            self.clearActiveDialLocked();
            self.ctl_mu.unlock(self.io);
            self.dial_state.finish();
            const sess = sess_result catch |err| {
                if (abort_after or err == error.EndpointClosed) {
                    last_err = error.EndpointClosed;
                    break;
                }
                last_err = err;
                continue;
            };
            if (abort_after or self.shouldAbortPass()) {
                self.teardownSession(sess);
                last_err = error.EndpointClosed;
                break;
            }
            self.startSessionWorkers(sess) catch |err| {
                self.teardownSession(sess);
                last_err = err;
                continue;
            };
            // Request the immediate health ping right after login. Its answer
            // deadline starts when the writer takes it for transmission (B5).
            {
                self.ctl_mu.lockUncancelable(self.io);
                const now = self.nowNs();
                self.ping_policy = PingPolicy.init(self.timing, now);
                var challenge: [8]u8 = undefined;
                self.io.random(&challenge);
                self.ping_policy.requestPing(challenge);
                self.ping_seq += 1;
                self.ctl_mu.unlock(self.io);
                // Publish the pending ping under `send_mu` (the writer reads it
                // there) and wake the writer.
                self.send_mu.lockUncancelable(self.io);
                self.pending_client_ping = .{ .data = challenge, .seq = self.ping_seq };
                self.send_cond.signal(self.io);
                self.send_mu.unlock(self.io);
            }

            const outcome = self.waitForEstablish(sess);
            switch (outcome) {
                .established => {
                    const new_last_good = allocator.dupe(u8, cand_url) catch {
                        self.teardownSession(sess);
                        self.finishPass(error.OutOfMemory);
                        return;
                    };
                    var keep_last_good = false;
                    defer if (!keep_last_good) allocator.free(new_last_good);
                    self.attachOnce() catch |err| {
                        self.teardownSession(sess);
                        self.finishPass(err);
                        return;
                    };
                    // Single ordered success transition under `ctl_mu`:
                    // revalidate, admit sends for this generation, tell the
                    // endpoint (membership check + pin in its own critical
                    // section), then wake the waiters.
                    self.ctl_mu.lockUncancelable(self.io);
                    if (self.closing_ctl or self.stop_requested or
                        self.session != sess or self.session_invalidated or self.loss_reported)
                    {
                        const closed_now = self.closing_ctl or self.stop_requested;
                        const loss_e = self.loss_error orelse error.ConnectionClosed;
                        self.ctl_mu.unlock(self.io);
                        self.teardownSession(sess);
                        if (closed_now) {
                            self.finishPass(error.EndpointClosed);
                            return;
                        }
                        last_err = loss_e;
                        continue;
                    }
                    if (comptime builtin.is_test) TestPassPause.hit(.before_established_hook);
                    // The endpoint checks membership and, inside its own
                    // critical section after that check, admits this
                    // generation (B4): on refusal nothing was admitted.
                    if (self.hooks) |h| {
                        h.established(h.ctx, cand_url, self, sess.generation) catch |err| {
                            self.ctl_mu.unlock(self.io);
                            self.teardownSession(sess);
                            if (err == error.RelayRemoved) {
                                last_err = error.ConnectionFailed;
                                continue;
                            }
                            self.finishPass(err);
                            return;
                        };
                    }
                    if (comptime builtin.is_test) TestPassPause.hit(.after_established_hook);
                    self.sup_state = .connected;
                    // Do NOT reset the short-session streak or the pause here:
                    // a short session must keep the pause growing; only a
                    // session that lived longer than `short_session_ms` resets
                    // it (at loss).
                    self.pass_requested = false;
                    // The pass ended connected: a relay added during the pass
                    // is in the endpoint map for the next pass (B3).
                    self.relay_added_latch = false;
                    const pass_id = self.pass_issued;
                    self.pass_active = false;
                    self.pass_completed = pass_id;
                    self.pass_result = null;
                    if (self.last_good_url) |old| allocator.free(old);
                    self.last_good_url = new_last_good;
                    keep_last_good = true;
                    self.completePassWaitersLocked(pass_id, null);
                    self.signalLocked();
                    self.ctl_mu.unlock(self.io);
                    return;
                },
                .lost => {
                    const err = blk: {
                        self.ctl_mu.lockUncancelable(self.io);
                        defer self.ctl_mu.unlock(self.io);
                        break :blk self.loss_error orelse error.ConnectionClosed;
                    };
                    self.teardownSession(sess);
                    last_err = err;
                    if (self.shouldAbortPass()) {
                        last_err = error.EndpointClosed;
                        break;
                    }
                    continue;
                },
                .closed => {
                    self.teardownSession(sess);
                    last_err = error.EndpointClosed;
                    break;
                },
            }
        }
        self.finishPass(last_err);
    }

    const relay_vtable: relay_fallback.Client.VTable = .{
        .send = relaySend,
        .recv = relayRecv,
    };

    fn relaySend(ctx: *anyopaque, dst: key.NodeId, data: []const u8) tr.Error!void {
        const self: *HomeRelay = @ptrCast(@alignCast(ctx));
        if (comptime builtin.is_test) {
            if (!TestRelayLifetime.enter(self)) {
                _ = TestRelayLifetime.dead_uses.fetchAdd(1, .acq_rel);
                return error.ConnectionLost;
            }
            defer TestRelayLifetime.leave(self);
        }
        return self.send(dst, data);
    }

    fn relayRecv(ctx: *anyopaque, buffer: []u8) tr.Error!?relay_fallback.Datagram {
        const self: *HomeRelay = @ptrCast(@alignCast(ctx));
        if (comptime builtin.is_test) {
            if (!TestRelayLifetime.enter(self)) {
                _ = TestRelayLifetime.dead_uses.fetchAdd(1, .acq_rel);
                return error.ConnectionLost;
            }
            defer TestRelayLifetime.leave(self);
        }
        return self.recv(buffer);
    }
};

test "HomeRelay queue-full drops are observable via drop counters" {
    // Regression lane-03 H3: before the counters, a full ring freed the datagram
    // and returned with no signal; persistent drops looked like opaque loss.
    const allocator = std.testing.allocator;
    const self = try allocator.create(HomeRelay);
    defer allocator.destroy(self);
    self.* = .{
        .allocator = allocator,
        .io = std.testing.io,
        .url_storage = try allocator.dupe(u8, "https://relay.invalid"),
    };
    defer allocator.free(self.url_storage);
    self.queue = try allocator.alloc(HomeRelay.Queued, HomeRelay.max_queue);
    defer {
        // Drain any queued bytes, then release the ring itself.
        var buf: [limits.max_datagram]u8 = undefined;
        while ((self.recv(&buf) catch null) != null) {}
        allocator.free(self.queue.?);
    }

    const src = key.SecretKey.fromBytes([_]u8{7} ** 32).public();
    const total = HomeRelay.max_queue + 3;
    var i: usize = 0;
    while (i < total) : (i += 1) self.enqueue(src, "payload");

    // The ring holds exactly max_queue; the remaining three were dropped and
    // each drop is counted.
    try std.testing.expectEqual(@as(usize, HomeRelay.max_queue), self.len);
    const counts = self.dropCounts();
    try std.testing.expectEqual(@as(u64, 3), counts.queue_full);
    try std.testing.expectEqual(@as(u64, 0), counts.alloc);

    // Draining one slot makes room for exactly one more datagram.
    var buf: [limits.max_datagram]u8 = undefined;
    try std.testing.expect((try self.recv(&buf)) != null);
    self.enqueue(src, "payload");
    try std.testing.expectEqual(@as(u64, 3), self.dropCounts().queue_full);
}

test "HomeRelay delivers datagrams above the old 2048 relay cap" {
    // Regression guard for the two-constant drift: engine max_datagram was
    // raised to 8192 while HomeRelay silently dropped anything >2048 on the
    // inbound enqueue→recv path. Sizes must match limits.max_datagram.
    const allocator = std.testing.allocator;
    const self = try allocator.create(HomeRelay);
    defer allocator.destroy(self);
    self.* = .{
        .allocator = allocator,
        .io = std.testing.io,
        .url_storage = try allocator.dupe(u8, "https://relay.invalid"),
    };
    defer allocator.free(self.url_storage);
    self.queue = try allocator.alloc(HomeRelay.Queued, HomeRelay.max_queue);
    defer {
        var drain: [limits.max_datagram]u8 = undefined;
        while ((self.recv(&drain) catch null) != null) {}
        allocator.free(self.queue.?);
    }

    const src = key.SecretKey.fromBytes([_]u8{9} ** 32).public();
    const sizes = [_]usize{ 2049, 4096, limits.max_datagram };
    for (sizes) |n| {
        const payload = try allocator.alloc(u8, n);
        defer allocator.free(payload);
        @memset(payload, @as(u8, @truncate(n)));
        self.enqueue(src, payload);
        try std.testing.expectEqual(@as(usize, 1), self.len);

        var buf: [limits.max_datagram]u8 = undefined;
        const got = (try self.recv(&buf)) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(src, got.src);
        try std.testing.expectEqual(n, got.data.len);
        try std.testing.expectEqualSlices(u8, payload, got.data);
        try std.testing.expectEqual(@as(usize, 0), self.len);
    }

    // Still drop above the single engine ceiling (not a second local literal).
    var oversize: [limits.max_datagram + 1]u8 = undefined;
    @memset(&oversize, 0xab);
    self.enqueue(src, &oversize);
    try std.testing.expectEqual(@as(usize, 0), self.len);
}

test "HomeRelay.connect rejects overflow numeric last-label iroh rejects" {
    // Mutation-RED: wrapping this URL with RelayUrl.borrowed used to reach
    // HostName.init (which accepts it) and attempt a dial iroh would refuse.
    const allocator = std.testing.allocator;
    const sk = key.SecretKey.fromBytes([_]u8{0x11} ** 32);
    try std.testing.expectError(
        error.ProtocolError,
        HomeRelay.connect(
            allocator,
            std.testing.io,
            "wss://example.com.0x100000000:443/relay",
            sk,
            .system_roots,
            null,
            false,
        ),
    );
}

// ── Test relay for the send-queue tests ─────────────────────────────────────

/// Test-only (builtin.is_test): a minimal DERP relay that completes the
/// WebSocket + challenge handshake and then either forwards datagrams between
/// its clients (relay-mode) or stops reading (`stall`), like a relay whose TCP
/// window is closed. Small socket buffers so the client's send path fills
/// quickly.
pub const TestRelay = if (builtin.is_test) struct {
    const capacity = 64;

    pub const Conn = struct {
        relay: *TestRelay,
        stream: std.Io.net.Stream,
        read_buf: [16 * 1024]u8 = undefined,
        write_buf: [16 * 1024]u8 = undefined,
        frame_buf: [16 * 1024]u8 = undefined,
        reader: std.Io.net.Stream.Reader = undefined,
        writer: std.Io.net.Stream.Writer = undefined,
        decoder: relay_mod.ws.Decoder = .{},
        write_mu: std.Io.Mutex = .init,
        node_id: ?key.NodeId = null,
        version: relay_mod.proto.ProtocolVersion = .v2,
        thread: ?std.Thread = null,
    };

    pub const RecordedDatagram = struct {
        dst: key.NodeId,
        len: u16,
        bytes: [64]u8,
    };

    /// How the relay answers a client's DERP ping (health challenge).
    pub const PingMode = enum(u8) { answer, withhold, wrong, manual };

    io: std.Io,
    allocator: std.mem.Allocator,
    listener: std.Io.net.Server,
    accept_thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = .init(false),
    stall: std.atomic.Value(bool) = .init(false),
    mu: std.Io.Mutex = .init,
    conns: [capacity]?*Conn = [_]?*Conn{null} ** capacity,
    ready_count: usize = 0,
    /// Ordered record of client datagrams seen by `forward` (wire order).
    record_on: std.atomic.Value(bool) = .init(false),
    recorded_count: usize = 0,
    recorded: [1024]RecordedDatagram = undefined,
    /// Ping answers received from clients (DERP pong message / WS pong
    /// frame), so a test can check the answer bytes on the wire.
    derp_pong: [8]u8 = undefined,
    derp_pong_count: usize = 0,
    ws_pong_bytes: [125]u8 = undefined,
    ws_pong_len: usize = 0,
    ws_pong_count: usize = 0,
    /// WebSocket Close frames received from clients (S3), so a test can check
    /// the Close answer on the wire.
    ws_close_bytes: [125]u8 = undefined,
    ws_close_len: usize = 0,
    ws_close_count: usize = 0,
    /// How the relay answers a client's DERP ping (health challenge).
    ping_mode: std.atomic.Value(u8) = std.atomic.Value(u8).init(@intFromEnum(PingMode.answer)),
    /// Client DERP pings received (bytes of the last one), so a test can
    /// observe the real challenge and answer it (or not).
    client_ping_count: usize = 0,
    client_ping_data: [8]u8 = [_]u8{0} ** 8,
    /// Time (io awake clock, ns) of each accepted TCP connection, for the
    /// short-session pause test.
    accept_times: [64]i64 = [_]i64{0} ** 64,
    accept_time_count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, stall_initially: bool) !*TestRelay {
        return initOnPort(allocator, io, 0, stall_initially);
    }

    /// Bind an explicit port (0 = ephemeral), with address reuse so a relay
    /// can restart on the exact same port.
    pub fn initOnPort(allocator: std.mem.Allocator, io: std.Io, bind_port: u16, stall_initially: bool) !*TestRelay {
        const self = try allocator.create(TestRelay);
        errdefer allocator.destroy(self);
        const bind_addr = try std.Io.net.IpAddress.parse("127.0.0.1", bind_port);
        var listener = try bind_addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 64 });
        errdefer listener.deinit(io);
        // Small receive buffer on the LISTENING socket (before listen), so
        // accepted sockets inherit it: a stalled relay then backpressures the
        // client after a few KB instead of after the whole first congestion
        // window.
        setSockBuf(listener.socket.handle, std.posix.SO.RCVBUF, 2048);
        self.* = .{
            .io = io,
            .allocator = allocator,
            .listener = listener,
        };
        self.stall.store(stall_initially, .release);
        self.accept_thread = try std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, acceptLoop, .{self});
        return self;
    }

    pub fn setPingMode(self: *TestRelay, mode: PingMode) void {
        self.ping_mode.store(@intFromEnum(mode), .release);
    }

    pub fn clientPingCount(self: *TestRelay) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.client_ping_count;
    }

    pub fn lastClientPing(self: *TestRelay) ?[8]u8 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.client_ping_count == 0) return null;
        return self.client_ping_data;
    }

    /// Send a relay pong with explicit bytes to the client with `nid`.
    pub fn sendPongTo(self: *TestRelay, nid: key.NodeId, data: [8]u8) void {
        self.sendTo(nid, .{ .pong = data });
    }

    /// Cut one client's relay TCP connection (its stream is shut down); other
    /// connections stay up.
    pub fn cutConnFor(self: *TestRelay, nid: key.NodeId) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.conns) |slot| {
            if (slot) |c| {
                if (c.node_id) |id| {
                    if (id.eql(nid)) {
                        c.stream.shutdown(self.io, .both) catch {};
                        return true;
                    }
                }
            }
        }
        return false;
    }

    pub fn enableRecording(self: *TestRelay) void {
        self.record_on.store(true, .release);
    }

    pub fn recordedCount(self: *TestRelay) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.recorded_count;
    }

    pub fn recordedDatagram(self: *TestRelay, i: usize) ?RecordedDatagram {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (i >= self.recorded_count) return null;
        return self.recorded[i];
    }

    pub fn derpPong(self: *TestRelay) ?[8]u8 {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.derp_pong_count == 0) return null;
        return self.derp_pong;
    }

    /// Copy the first WS pong frame payload the relay received; null if none.
    pub fn wsPong(self: *TestRelay, out: *[125]u8) ?usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.ws_pong_count == 0) return null;
        @memcpy(out[0..self.ws_pong_len], self.ws_pong_bytes[0..self.ws_pong_len]);
        return self.ws_pong_len;
    }

    /// Copy the first WS Close frame payload the relay received; null if none.
    pub fn wsClose(self: *TestRelay, out: *[125]u8) ?usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.ws_close_count == 0) return null;
        @memcpy(out[0..self.ws_close_len], self.ws_close_bytes[0..self.ws_close_len]);
        return self.ws_close_len;
    }

    /// Send a WebSocket Close frame to the first connected client.
    pub fn sendWsClose(self: *TestRelay, payload: []const u8) bool {
        const first = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            for (self.conns) |slot| {
                if (slot) |c| {
                    if (c.node_id != null) break :blk c;
                }
            }
            break :blk null;
        } orelse return false;
        first.write_mu.lockUncancelable(self.io);
        defer first.write_mu.unlock(self.io);
        relay_mod.ws.writeFrame(self.io, &first.writer.interface, .close, payload, false) catch return false;
        first.writer.interface.flush() catch return false;
        return true;
    }

    /// Send a WebSocket ping frame to the first connected client.
    pub fn sendWsPing(self: *TestRelay, payload: []const u8) bool {
        const first = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            for (self.conns) |slot| {
                if (slot) |c| {
                    if (c.node_id != null) break :blk c;
                }
            }
            break :blk null;
        } orelse return false;
        first.write_mu.lockUncancelable(self.io);
        defer first.write_mu.unlock(self.io);
        relay_mod.ws.writeFrame(self.io, &first.writer.interface, .ping, payload, false) catch return false;
        first.writer.interface.flush() catch return false;
        return true;
    }

    fn recordDatagram(self: *TestRelay, dst: key.NodeId, contents: []const u8) void {
        if (!self.record_on.load(.acquire)) return;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.recorded_count >= self.recorded.len) return;
        const n = @min(contents.len, self.recorded[0].bytes.len);
        self.recorded[self.recorded_count] = .{ .dst = dst, .len = @intCast(n), .bytes = undefined };
        @memcpy(self.recorded[self.recorded_count].bytes[0..n], contents[0..n]);
        self.recorded_count += 1;
    }

    fn recordDerpPong(self: *TestRelay, data: [8]u8) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.derp_pong = data;
        self.derp_pong_count += 1;
    }

    fn recordWsPong(self: *TestRelay, payload: []const u8) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const n = @min(payload.len, self.ws_pong_bytes.len);
        @memcpy(self.ws_pong_bytes[0..n], payload[0..n]);
        self.ws_pong_len = n;
        self.ws_pong_count += 1;
    }

    fn recordWsClose(self: *TestRelay, payload: []const u8) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const n = @min(payload.len, self.ws_close_bytes.len);
        @memcpy(self.ws_close_bytes[0..n], payload[0..n]);
        self.ws_close_len = n;
        self.ws_close_count += 1;
    }

    pub fn port(self: *const TestRelay) u16 {
        return self.listener.socket.address.getPort();
    }

    pub fn acceptedTimes(self: *TestRelay, out: []i64) usize {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        const n = @min(self.accept_time_count, out.len);
        @memcpy(out[0..n], self.accept_times[0..n]);
        return n;
    }

    pub fn setStall(self: *TestRelay, on: bool) void {
        self.stall.store(on, .release);
    }

    pub fn waitConnCount(self: *TestRelay, n: usize, timeout_ms: u64) bool {
        var waited: u64 = 0;
        while (waited < timeout_ms) : (waited += 1) {
            self.mu.lockUncancelable(self.io);
            const ready = self.ready_count;
            self.mu.unlock(self.io);
            if (ready >= n) return true;
            std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
        }
        return false;
    }

    /// Close every accepted client connection (a write error for the client).
    pub fn closeAllConns(self: *TestRelay) void {
        for (self.conns) |slot| {
            if (slot) |c| c.stream.shutdown(self.io, .both) catch {};
        }
    }

    pub fn deinit(self: *TestRelay) void {
        self.stop.store(true, .release);
        const ls: std.Io.net.Stream = .{ .socket = self.listener.socket };
        ls.shutdown(self.io, .both) catch {};
        if (self.accept_thread) |t| {
            t.join();
            self.accept_thread = null;
        }
        // Shut every conn's socket down first, then join every conn thread,
        // then close/destroy: a conn thread still in `forward` -> `sendTo`
        // reads the other conns' node_id, so none may be freed before all
        // threads have exited.
        for (self.conns) |slot| {
            if (slot) |c| c.stream.shutdown(self.io, .both) catch {};
        }
        for (self.conns) |slot| {
            if (slot) |c| {
                if (c.thread) |t| t.join();
            }
        }
        for (self.conns) |slot| {
            if (slot) |c| {
                c.stream.close(self.io);
                self.allocator.destroy(c);
            }
        }
        self.listener.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn acceptLoop(self: *TestRelay) void {
        while (!self.stop.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch return;
            const accepted_ns: i64 = @intCast(std.Io.Clock.now(.awake, self.io).nanoseconds);
            const c = self.allocator.create(Conn) catch {
                stream.close(self.io);
                return;
            };
            c.* = .{ .relay = self, .stream = stream };
            c.reader = stream.reader(self.io, &c.read_buf);
            c.writer = stream.writer(self.io, &c.write_buf);
            var stored = false;
            self.mu.lockUncancelable(self.io);
            if (self.accept_time_count < self.accept_times.len) {
                self.accept_times[self.accept_time_count] = accepted_ns;
                self.accept_time_count += 1;
            }
            for (&self.conns) |*slot| {
                if (slot.* == null) {
                    slot.* = c;
                    stored = true;
                    break;
                }
            }
            self.mu.unlock(self.io);
            if (!stored) {
                stream.close(self.io);
                self.allocator.destroy(c);
                continue;
            }
            c.thread = std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, connThread, .{c}) catch null;
        }
    }

    fn connThread(c: *Conn) void {
        const relay = c.relay;
        doHandshake(c) catch return;
        defer {
            relay.mu.lockUncancelable(relay.io);
            c.node_id = null;
            relay.mu.unlock(relay.io);
        }
        while (!relay.stop.load(.acquire)) {
            if (relay.stall.load(.acquire)) {
                // "Never reads": park instead of draining the socket, so the
                // client's send buffer fills and its write blocks.
                std.Io.sleep(relay.io, .fromMilliseconds(1), .awake) catch {};
                continue;
            }
            const frame = c.decoder.readFrame(&c.reader.interface, &c.frame_buf, .server) catch return;
            switch (frame.op) {
                .binary => relay.forward(c, frame.payload),
                .pong => relay.recordWsPong(frame.payload),
                .close => {
                    relay.recordWsClose(frame.payload);
                    return;
                },
                else => {},
            }
        }
    }

    fn doHandshake(c: *Conn) !void {
        const relay = c.relay;
        const io = relay.io;
        var key_buf: [128]u8 = undefined;
        var key_len: usize = 0;
        var line_buf: [2048]u8 = undefined;
        while (true) {
            var n: usize = 0;
            while (n < line_buf.len) {
                const b = try c.reader.interface.takeByte();
                line_buf[n] = b;
                n += 1;
                if (n >= 2 and line_buf[n - 2] == '\r' and line_buf[n - 1] == '\n') break;
            }
            if (n <= 2) break;
            const line = line_buf[0 .. n - 2];
            if (line.len >= 18 and std.ascii.eqlIgnoreCase(line[0..18], "sec-websocket-key:")) {
                const v = std.mem.trim(u8, line[18..], " \t");
                if (v.len <= key_buf.len) {
                    @memcpy(key_buf[0..v.len], v);
                    key_len = v.len;
                }
            }
        }
        if (key_len == 0) return error.HandshakeFailed;
        var accept_buf: [28]u8 = undefined;
        const accept = relay_mod.ws.computeAccept(key_buf[0..key_len], &accept_buf);
        const w = &c.writer.interface;
        try w.writeAll("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        try w.print("Sec-WebSocket-Accept: {s}\r\n", .{accept});
        try w.writeAll("Sec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n");
        try w.flush();

        var challenge: [16]u8 = undefined;
        io.random(&challenge);
        var sc_buf: [32]u8 = undefined;
        var sc_writer = std.Io.Writer.fixed(&sc_buf);
        try relay_mod.handshake.encodeServerChallenge(.{ .challenge = challenge }, &sc_writer);
        try relay_mod.ws.writeFrame(io, w, .binary, sc_writer.buffered(), false);
        try w.flush();

        var auth_buf: [256]u8 = undefined;
        var peer_id: key.NodeId = undefined;
        while (true) {
            const frame = try c.decoder.readFrame(&c.reader.interface, &auth_buf, .server);
            if (frame.op == .close) return error.HandshakeFailed;
            if (frame.op != .binary) continue;
            const hs = try relay_mod.handshake.decodeHandshakeFrame(frame.payload);
            if (hs != .client_auth) return error.HandshakeFailed;
            peer_id = hs.client_auth.public_key;
            break;
        }
        var confirm_buf: [8]u8 = undefined;
        var confirm_writer = std.Io.Writer.fixed(&confirm_buf);
        try relay_mod.handshake.encodeServerConfirmsAuth(.{}, &confirm_writer);
        try relay_mod.ws.writeFrame(io, w, .binary, confirm_writer.buffered(), false);
        try w.flush();

        // Publish the target under the mutex only AFTER the confirmation is
        // flushed, so `sendTo` never selects this conn while the handshake
        // still owns its writer.
        relay.mu.lockUncancelable(io);
        c.node_id = peer_id;
        relay.ready_count += 1;
        relay.mu.unlock(io);
    }

    fn forward(self: *TestRelay, from: *Conn, payload: []const u8) void {
        const src = from.node_id orelse return;
        const msg = relay_mod.proto.decodeClientToRelay(payload, from.version) catch return;
        switch (msg) {
            .datagram => |d| {
                self.recordDatagram(d.dst, d.datagrams.contents);
                self.sendTo(d.dst, .{ .datagram = .{ .src = src, .datagrams = d.datagrams } });
            },
            .datagram_batch => |d| {
                self.recordDatagram(d.dst, d.datagrams.contents);
                self.sendTo(d.dst, .{ .datagram_batch = .{ .src = src, .datagrams = d.datagrams } });
            },
            .pong => |data| self.recordDerpPong(data),
            .ping => |data| {
                self.mu.lockUncancelable(self.io);
                self.client_ping_count += 1;
                self.client_ping_data = data;
                self.mu.unlock(self.io);
                const mode: PingMode = @enumFromInt(self.ping_mode.load(.acquire));
                switch (mode) {
                    .answer => self.sendTo(src, .{ .pong = data }),
                    .withhold, .manual => {},
                    .wrong => {
                        var bad = data;
                        bad[0] ^= 0xff;
                        self.sendTo(src, .{ .pong = bad });
                    },
                }
            },
        }
    }

    pub fn sendTo(self: *TestRelay, dst: key.NodeId, msg: relay_mod.proto.RelayToClientMsg) void {
        var target: ?*Conn = null;
        self.mu.lockUncancelable(self.io);
        var idx: usize = self.conns.len;
        while (idx > 0) {
            idx -= 1;
            if (self.conns[idx]) |c| {
                if (c.node_id) |nid| {
                    if (nid.eql(dst)) {
                        target = c;
                        break;
                    }
                }
            }
        }
        self.mu.unlock(self.io);
        const c = target orelse return;
        var buf: [16 * 1024]u8 = undefined;
        var bw = std.Io.Writer.fixed(&buf);
        relay_mod.proto.encodeRelayToClient(msg, &bw) catch return;
        c.write_mu.lockUncancelable(self.io);
        defer c.write_mu.unlock(self.io);
        relay_mod.ws.writeFrame(self.io, &c.writer.interface, .binary, bw.buffered(), false) catch return;
        c.writer.interface.flush() catch {};
    }

    /// Send a DERP ping followed by a datagram to the first connected client.
    pub fn sendPingAndDatagram(self: *TestRelay, src: key.NodeId, payload: []const u8) void {
        const first = blk: {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            for (self.conns) |slot| {
                if (slot) |c| {
                    if (c.node_id != null) break :blk c;
                }
            }
            break :blk null;
        } orelse return;
        const nid = first.node_id.?;
        self.sendTo(nid, .{ .ping = [_]u8{7} ** 8 });
        self.sendTo(nid, .{ .datagram = .{ .src = src, .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = payload } } });
    }
} else struct {};

fn setSockBuf(fd: std.posix.socket_t, opt: u32, val: c_int) void {
    if (builtin.os.tag != .linux) return;
    var v = val;
    std.posix.setsockopt(fd, std.posix.SOL.SOCKET, opt, std.mem.asBytes(&v)) catch {};
}

fn expectNoRelayThreads(io: std.Io) !void {
    var waited: u64 = 0;
    while (waited < 2000) : (waited += 1) {
        if (TestRelayThreads.count() == 0) return;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.TestRelayThreadLeak;
}

/// True once the writer thread is inside a batch write (so the relay holds
/// it and a ping answer has to wait behind that batch).
fn waitSenderWriting(io: std.Io, home: *HomeRelay, timeout_ms: u64) bool {
    var waited: u64 = 0;
    while (waited < timeout_ms) : (waited += 1) {
        home.send_mu.lockUncancelable(home.io);
        const writing = home.sender_writing;
        home.send_mu.unlock(home.io);
        if (writing) return true;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return false;
}

test "relay-send: HomeRelay send queue: 512 and 1 MiB limits, drops counted, order kept" {
    try std.testing.expectEqual(512, HomeRelay.max_send_queue);
    try std.testing.expectEqual(1024 * 1024, HomeRelay.max_send_bytes);
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Byte limit (1 MiB) on a bare queue: no thread, no relay, deterministic.
    {
        const limit = try allocator.create(HomeRelay);
        defer allocator.destroy(limit);
        limit.* = .{
            .allocator = allocator,
            .io = io,
            .url_storage = try allocator.dupe(u8, "https://relay.invalid"),
            };
        defer allocator.free(limit.url_storage);
        limit.send_queue = try allocator.alloc(HomeRelay.QueuedSend, HomeRelay.max_send_queue);
        defer {
            const q = limit.send_queue.?;
            for (0..limit.send_len) |i| allocator.free(q[(limit.send_head + i) % q.len].bytes);
            allocator.free(q);
        }
        const dst = key.SecretKey.fromBytes([_]u8{0xB2} ** 32).public();
        const big = try allocator.alloc(u8, 8192);
        defer allocator.free(big);
        @memset(big, 0x33);
        const byte_fill = HomeRelay.max_send_bytes / 8192;
        var j: usize = 0;
        while (j < byte_fill + 7) : (j += 1) {
            big[0] = @truncate(j);
            big[1] = @truncate(j >> 8);
            big[2] = @truncate(j >> 16);
            big[3] = @truncate(j >> 24);
            try limit.send(dst, big);
        }
        // Bytes full (128 * 8192 = 1 MiB) even though 512 slots exist: the
        // next 7 are dropped and counted; one more small one is dropped too.
        try std.testing.expectEqual(@as(usize, byte_fill), limit.send_len);
        try std.testing.expectEqual(@as(usize, HomeRelay.max_send_bytes), limit.send_bytes);
        try std.testing.expectEqual(@as(u64, 7), limit.dropCounts().send_queue_full);
        try limit.send(dst, "x");
        try std.testing.expectEqual(@as(u64, 8), limit.dropCounts().send_queue_full);
        // What was queued is in order.
        const q = limit.send_queue.?;
        var k: usize = 0;
        while (k < byte_fill) : (k += 1) {
            const b = q[(limit.send_head + k) % q.len].bytes;
            try std.testing.expectEqual(@as(usize, 8192), b.len);
            const idx: u32 = @as(u32, b[0]) | (@as(u32, b[1]) << 8) | (@as(u32, b[2]) << 16) | (@as(u32, b[3]) << 24);
            try std.testing.expectEqual(@as(u32, @intCast(k)), idx);
        }
    }

    // Number limit (512) through the relay, with the writer thread held: the
    // 512 queued datagrams arrive at the relay in order after the hold.
    const relay = try TestRelay.init(allocator, io, false);
    defer relay.deinit();
    relay.enableRecording();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});

    const recv_sk = key.SecretKey.fromBytes([_]u8{0xB1} ** 32);
    const send_sk = key.SecretKey.fromBytes([_]u8{0xB2} ** 32);
    const receiver = try HomeRelay.connect(allocator, io, url, recv_sk, .system_roots, null, false);
    defer receiver.deinit();
    const sender = try HomeRelay.connect(allocator, io, url, send_sk, .system_roots, null, false);
    defer sender.deinit();
    try std.testing.expect(relay.waitConnCount(2, 5000));
    const dst = recv_sk.public();

    SendThreadPause.reset();
    SendThreadPause.arm(sender);
    // Clean-up order: release the parked writer before any teardown, then
    // reset. A failed check while it is parked would otherwise make
    // sender.deinit join a thread that cannot wake.
    defer SendThreadPause.reset();
    defer SendThreadPause.release();

    // The first datagram wakes the writer; wait until it is parked at the top
    // of its loop, then fill the queue behind it.
    const total_count: usize = HomeRelay.max_send_queue + 5;
    var i: usize = 0;
    while (i < total_count) : (i += 1) {
        var payload: [4]u8 = undefined;
        payload[0] = @truncate(i);
        payload[1] = @truncate(i >> 8);
        payload[2] = @truncate(i >> 16);
        payload[3] = @truncate(i >> 24);
        try sender.relayClient().send(dst, &payload);
        if (i == 0) {
            var waited: u64 = 0;
            while (!SendThreadPause.entered() and waited < 3000) : (waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(SendThreadPause.entered());
        }
    }
    const counts = sender.dropCounts();
    try std.testing.expectEqual(@as(u64, 5), counts.send_queue_full);
    try std.testing.expectEqual(@as(u64, 0), counts.send_alloc);
    SendThreadPause.release();

    // Order is checked at the test relay (wire order), not through the
    // receiver's bounded inbound queue, whose drops depend on scheduling.
    const order_start = std.Io.Clock.now(.awake, io).nanoseconds;
    while (relay.recordedCount() < HomeRelay.max_send_queue and
        std.Io.Clock.now(.awake, io).nanoseconds - order_start < 10 * std.time.ns_per_s)
    {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, HomeRelay.max_send_queue), relay.recordedCount());
    var got: usize = 0;
    while (got < HomeRelay.max_send_queue) : (got += 1) {
        const rec = relay.recordedDatagram(got) orelse return error.TestUnexpectedResult;
        try std.testing.expect(rec.dst.eql(dst));
        try std.testing.expectEqual(@as(u16, 4), rec.len);
        const idx: u32 = @as(u32, rec.bytes[0]) | (@as(u32, rec.bytes[1]) << 8) | (@as(u32, rec.bytes[2]) << 16) | (@as(u32, rec.bytes[3]) << 24);
        try std.testing.expectEqual(@as(u32, @intCast(got)), idx);
    }
    SendThreadPause.release();
    SendThreadPause.reset();
}

test "relay-send: HomeRelay receiver delivers datagrams and answers both pings while a stalled relay holds the writer" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const relay = try TestRelay.init(allocator, io, true);
    defer relay.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});

    const sk = key.SecretKey.fromBytes([_]u8{0xC1} ** 32);
    const home = try HomeRelay.connect(allocator, io, url, sk, .system_roots, null, false);
    defer home.deinit();
    try std.testing.expect(relay.waitConnCount(1, 5000));
    std.debug.assert(home.setSessionSndBufForTest(4096));

    const Filler = struct {
        home: *HomeRelay,
        dst: key.NodeId,
        fn run(self: *@This()) void {
            var payload: [8192]u8 = undefined;
            @memset(&payload, 0x7e);
            var n: usize = 0;
            while (n < 64) : (n += 1) {
                self.home.relayClient().send(self.dst, &payload) catch break;
            }
        }
    };
    var filler = Filler{ .home = home, .dst = key.SecretKey.fromBytes([_]u8{0xC2} ** 32).public() };
    const filler_thread = try std.Thread.spawn(.{}, Filler.run, .{&filler});
    defer {
        // Clean-up order: release the stall and shut the client socket first
        // (unblocks a write the stalled relay holds), then join, then the
        // engine-dependent teardown.
        relay.setStall(false);
        home.shutdownSessionStreamForTest();
        filler_thread.join();
    }

    // Wait until the writer is inside a batch write that the stalled relay
    // holds: a ping answer has to wait behind it on the writer thread.
    try std.testing.expect(waitSenderWriting(io, home, 5000));

    // Relay sends a DERP ping (its answer would block the receiving thread on
    // base) then a datagram.
    const src = key.SecretKey.fromBytes([_]u8{0xC3} ** 32).public();
    relay.sendPingAndDatagram(src, "ping-followed-datagram");
    var received = false;
    var waited: u64 = 0;
    while (!received and waited < 3000) : (waited += 1) {
        var buf: [limits.max_datagram]u8 = undefined;
        if (try home.recv(&buf)) |dg| {
            if (std.mem.eql(u8, dg.data, "ping-followed-datagram")) received = true;
        } else {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
    }
    try std.testing.expect(received);

    // Release the backpressure: the deferred DERP pong must reach the relay
    // with the ping's bytes ([7] x 8), not a zeroed payload.
    relay.setStall(false);
    var pong_waited: u64 = 0;
    while (relay.derpPong() == null and pong_waited < 5000) : (pong_waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const expected_derp_pong = [_]u8{7} ** 8;
    const got_derp_pong = relay.derpPong() orelse return error.TestExpectedDerpPong;
    try std.testing.expectEqualSlices(u8, &expected_derp_pong, &got_derp_pong);

    // A WebSocket ping must be answered with the same payload on the wire.
    try std.testing.expect(relay.sendWsPing("ws-ping-answer-bytes"));
    var ws_waited: u64 = 0;
    var ws_buf: [125]u8 = undefined;
    var ws_len: ?usize = null;
    while (ws_len == null and ws_waited < 5000) : (ws_waited += 1) {
        ws_len = relay.wsPong(&ws_buf);
        if (ws_len == null) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const got_len = ws_len orelse return error.TestExpectedWsPong;
    try std.testing.expectEqualStrings("ws-ping-answer-bytes", ws_buf[0..got_len]);
}

test "relay-send: HomeRelay.connect failure after the client is connected leaks nothing and leaves no thread" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const relay = try TestRelay.init(allocator, io, false);
    defer relay.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
    const sk = key.SecretKey.fromBytes([_]u8{0xD1} ** 32);

    // Allocation failures after the client is connected: count a successful
    // connect first; the two queue allocations are its last two allocations.
    var probe_state = std.testing.FailingAllocator.init(allocator, .{});
    const probe = try HomeRelay.connect(probe_state.allocator(), io, url, sk, .system_roots, null, false);
    probe.deinit();
    const total_allocs = probe_state.alloc_index;
    try std.testing.expect(total_allocs >= 2);
    var k: usize = 0;
    while (k < 2) : (k += 1) {
        const fail_index = total_allocs - 2 + k;
        var state = std.testing.FailingAllocator.init(allocator, .{ .fail_index = fail_index });
        try std.testing.expectError(
            error.OutOfMemory,
            HomeRelay.connect(state.allocator(), io, url, sk, .system_roots, null, false),
        );
        try std.testing.expectEqual(state.allocated_bytes, state.freed_bytes);
        try expectNoRelayThreads(io);
    }

    // Thread-start failures: first spawn (receiver) and second spawn (writer).
    TestThreadSpawnFail.arm();
    try std.testing.expectError(error.ThreadQuotaExceeded, HomeRelay.connect(allocator, io, url, sk, .system_roots, null, false));
    try expectNoRelayThreads(io);
    TestThreadSpawnFail.armAfter(1);
    try std.testing.expectError(error.ThreadQuotaExceeded, HomeRelay.connect(allocator, io, url, sk, .system_roots, null, false));
    try expectNoRelayThreads(io);
    TestThreadSpawnFail.disarm();
}

test "relay-send: HomeRelay writer thread ends on write error mid-batch; send returns ConnectionLost; deinit is clean" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A relay that does not read holds the writer inside a batch write, so
    // the break below lands while a batch is in progress.
    const relay = try TestRelay.init(allocator, io, true);
    defer relay.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
    const sk = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const home = try HomeRelay.connect(allocator, io, url, sk, .system_roots, null, false);
    var deinited = false;
    defer if (!deinited) home.deinit();
    try std.testing.expect(relay.waitConnCount(1, 5000));
    std.debug.assert(home.setSessionSndBufForTest(4096));

    const dst = key.SecretKey.fromBytes([_]u8{0xE2} ** 32).public();
    // Fill from a helper thread so a send that blocks on code with the fault
    // cannot hang the test thread: the test thread waits (bounded) for the
    // writer to be inside a batch write.
    const Filler = struct {
        home: *HomeRelay,
        dst: key.NodeId,
        fn run(self: *@This()) void {
            var payload: [8192]u8 = undefined;
            @memset(&payload, 0x55);
            var n: usize = 0;
            while (n < 200) : (n += 1) {
                self.home.relayClient().send(self.dst, &payload) catch break;
            }
        }
    };
    var filler = Filler{ .home = home, .dst = dst };
    var filler_thread: ?std.Thread = try std.Thread.spawn(.{}, Filler.run, .{&filler});
    defer if (!deinited) {
        // Clean-up order: shut the relay's socket first (unblocks a relay
        // write), then join, then the engine-dependent teardown.
        home.shutdownSessionStreamForTest();
        if (filler_thread) |t| t.join();
    };
    try std.testing.expect(waitSenderWriting(io, home, 5000));

    // Break the connection while the batch is in progress.
    relay.closeAllConns();
    var saw_lost = false;
    var waited: u64 = 0;
    while (!saw_lost and waited < 5000) : (waited += 1) {
        home.relayClient().send(dst, "after-close") catch |err| {
            try std.testing.expectEqual(error.ConnectionLost, err);
            saw_lost = true;
            break;
        };
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(saw_lost);
    // Once failed, send keeps returning ConnectionLost.
    try std.testing.expectError(error.ConnectionLost, home.relayClient().send(dst, "x"));
    if (filler_thread) |t| {
        t.join();
        filler_thread = null;
    }
    // Both worker threads have ended before deinit tears the relay down.
    try expectNoRelayThreads(io);
    home.deinit();
    deinited = true;
}

// ── Relay redial fixtures and tests ─────────────────────────────────────────

/// Test-only: a TCP server that accepts and then withholds its answer at one
/// chosen stage of the relay dial (proxy CONNECT, TLS, WebSocket upgrade, or
/// the challenge handshake), holding the socket open so a dial without a
/// deadline would block forever.
pub const SilentStage = enum { silent_proxy, silent_tls, silent_upgrade, silent_challenge };

pub const SilentServer = if (builtin.is_test) struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    listener: std.Io.net.Server,
    accept_thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = .init(false),
    stage: SilentStage,
    accepted: atomic_u64.AtomicU64 = .init(0),
    mu: std.Io.Mutex = .init,
    conns: [16]?std.Io.net.Stream = [_]?std.Io.net.Stream{null} ** 16,
    threads: [16]?std.Thread = [_]?std.Thread{null} ** 16,
    count: usize = 0,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, stage: SilentStage) !*SilentServer {
        const self = try allocator.create(SilentServer);
        errdefer allocator.destroy(self);
        const bind_addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        const listener = try bind_addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 64 });
        self.* = .{
            .io = io,
            .allocator = allocator,
            .listener = listener,
            .stage = stage,
        };
        self.accept_thread = try std.Thread.spawn(.{ .stack_size = 1024 * 1024 }, acceptLoop, .{self});
        return self;
    }

    pub fn port(self: *const SilentServer) u16 {
        return self.listener.socket.address.getPort();
    }

    pub fn acceptedCount(self: *const SilentServer) u64 {
        return self.accepted.load(.acquire);
    }

    pub fn deinit(self: *SilentServer) void {
        self.stop.store(true, .release);
        const ls: std.Io.net.Stream = .{ .socket = self.listener.socket };
        ls.shutdown(self.io, .both) catch {};
        self.mu.lockUncancelable(self.io);
        for (0..self.count) |i| {
            if (self.conns[i]) |s| s.shutdown(self.io, .both) catch {};
        }
        self.mu.unlock(self.io);
        if (self.accept_thread) |t| {
            t.join();
            self.accept_thread = null;
        }
        for (0..self.count) |i| {
            if (self.threads[i]) |t| {
                t.join();
                self.threads[i] = null;
            }
        }
        for (0..self.count) |i| {
            if (self.conns[i]) |s| {
                s.close(self.io);
                self.conns[i] = null;
            }
        }
        self.listener.deinit(self.io);
        self.allocator.destroy(self);
    }

    fn acceptLoop(self: *SilentServer) void {
        while (!self.stop.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch return;
            _ = self.accepted.fetchAdd(1, .acq_rel);
            self.mu.lockUncancelable(self.io);
            const idx = self.count;
            if (idx < self.conns.len) {
                self.conns[idx] = stream;
                self.count += 1;
            }
            self.mu.unlock(self.io);
            if (idx >= self.conns.len) {
                stream.close(self.io);
                continue;
            }
            self.threads[idx] = std.Thread.spawn(.{ .stack_size = 512 * 1024 }, connMain, .{ self, stream }) catch null;
        }
    }

    fn connMain(self: *SilentServer, stream: std.Io.net.Stream) void {
        switch (self.stage) {
            .silent_proxy, .silent_tls => {},
            .silent_upgrade => readHeaderBlock(self.io, stream) catch {},
            .silent_challenge => respondWsUpgrade(self.io, stream) catch {},
        }
        // Hold the connection open and answer nothing until teardown.
        while (!self.stop.load(.acquire)) std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
    }

    fn readHeaderBlock(io: std.Io, stream: std.Io.net.Stream) !void {
        var buf: [4096]u8 = undefined;
        var r = stream.reader(io, &buf);
        var last4: u32 = 0;
        var seen: usize = 0;
        while (seen < 16000) : (seen += 1) {
            const b = try r.interface.takeByte();
            last4 = (last4 << 8) | b;
            if (last4 == 0x0d0a0d0a) return;
        }
    }

    fn respondWsUpgrade(io: std.Io, stream: std.Io.net.Stream) !void {
        var buf: [4096]u8 = undefined;
        var r = stream.reader(io, &buf);
        var key_buf: [128]u8 = undefined;
        var key_len: usize = 0;
        var line_buf: [1024]u8 = undefined;
        while (true) {
            var n: usize = 0;
            while (n < line_buf.len) {
                const b = try r.interface.takeByte();
                line_buf[n] = b;
                n += 1;
                if (n >= 2 and line_buf[n - 2] == '\r' and line_buf[n - 1] == '\n') break;
            }
            if (n <= 2) break;
            const line = line_buf[0 .. n - 2];
            if (line.len >= 18 and std.ascii.eqlIgnoreCase(line[0..18], "sec-websocket-key:")) {
                const v = std.mem.trim(u8, line[18..], " \t");
                if (v.len <= key_buf.len) {
                    @memcpy(key_buf[0..v.len], v);
                    key_len = v.len;
                }
            }
        }
        if (key_len == 0) return error.HandshakeFailed;
        var accept_buf: [28]u8 = undefined;
        const accept = relay_mod.ws.computeAccept(key_buf[0..key_len], &accept_buf);
        var wbuf: [256]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        try w.interface.writeAll("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n");
        try w.interface.print("Sec-WebSocket-Accept: {s}\r\n", .{accept});
        try w.interface.writeAll("Sec-WebSocket-Protocol: iroh-relay-v2\r\n\r\n");
        try w.interface.flush();
    }
} else struct {};

test "relay-redial: peer gone is not relay loss" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const relay = try TestRelay.init(allocator, io, false);
    defer relay.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
    const sk = key.SecretKey.fromBytes([_]u8{0x41} ** 32);
    const home = try HomeRelay.connect(allocator, io, url, sk, .system_roots, null, false);
    defer home.deinit();
    try std.testing.expect(relay.waitConnCount(1, 5000));

    const gone_peer = key.SecretKey.fromBytes([_]u8{0x42} ** 32).public();
    const live_peer = key.SecretKey.fromBytes([_]u8{0x43} ** 32).public();
    const payload = "after-endpoint-gone";
    relay.sendTo(sk.public(), .{ .endpoint_gone = gone_peer });
    relay.sendTo(sk.public(), .{ .datagram = .{
        .src = live_peer,
        .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = payload },
    } });

    // The reader must still deliver the next peer's datagram. On the base the
    // reader broke on endpoint_gone, so nothing is ever delivered. Poll the
    // real receive operation until a bounded deadline (no production counter).
    var buf: [limits.max_datagram]u8 = undefined;
    var got: ?relay_fallback.Datagram = null;
    var waited: u64 = 0;
    while (waited < 3000) : (waited += 1) {
        if (try home.recv(&buf)) |dg| {
            got = dg;
            break;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const dg = got orelse return error.TestExpectedDatagramAfterEndpointGone;
    try std.testing.expect(dg.src.eql(live_peer));
    try std.testing.expectEqualStrings(payload, dg.data);
}

test "relay-redial: pauses and ping limits with a given clock" {
    const ms = std.time.ns_per_ms;
    const s = std.time.ns_per_s;
    const timing = RelayRedialOptions{};
    try std.testing.expectEqual(@as(u64, 10_000), timing.attempt_timeout_ms);

    // Ping policy: the first ping is due right after login; the answer limit
    // starts when the writer takes the ping for transmission (B5).
    var p = PingPolicy.init(timing, 1000 * ms);
    try std.testing.expect(p.dueIdlePing(1000 * ms));
    p.requestPing([_]u8{1} ** 8);
    // Queued but not yet taken: no answer deadline, no timeout.
    try std.testing.expect(!p.dueIdlePing(2000 * ms));
    try std.testing.expectEqual(@as(i64, 0), p.deadline_ns);
    try std.testing.expect(!p.timedOut(1000 * ms + 6000 * ms));
    try std.testing.expect(p.nextDeadline() == null);
    // The writer takes it at 1000 ms: the limit and the round trip start here.
    p.armTaken(1000 * ms);
    try std.testing.expectEqual(@as(i64, 1000 * ms + 5000 * ms), p.deadline_ns);
    try std.testing.expect(!p.timedOut(1000 * ms + 4999 * ms));
    try std.testing.expect(p.timedOut(1000 * ms + 5000 * ms));
    // Traffic and a wrong pong cannot clear or postpone the challenge.
    p.onInbound(2000 * ms);
    try std.testing.expect(!p.onPong(1500 * ms, [_]u8{2} ** 8));
    try std.testing.expect(p.outstanding);
    try std.testing.expectEqual(@as(i64, 1000 * ms + 5000 * ms), p.deadline_ns);
    try std.testing.expect(!p.had_pong);
    // Only the matching answer counts.
    try std.testing.expect(p.onPong(2000 * ms, [_]u8{1} ** 8));
    try std.testing.expect(p.had_pong and !p.outstanding);
    try std.testing.expectEqual(@as(?i64, 1000 * ms), p.last_rtt_ns);
    // Later limit = 3 x last RTT, clamped to 500 ms..5 s.
    try std.testing.expectEqual(@as(i64, 3000 * ms), p.timeoutNs());
    p.last_rtt_ns = 100 * ms;
    try std.testing.expectEqual(@as(i64, 500 * ms), p.timeoutNs());
    p.last_rtt_ns = 10 * s;
    try std.testing.expectEqual(@as(i64, 5000 * ms), p.timeoutNs());
    // Idle ping after 15 s without a message; inbound traffic resets it.
    try std.testing.expect(!p.dueIdlePing(2000 * ms + 14 * s));
    try std.testing.expect(p.dueIdlePing(2000 * ms + 15 * s));
    p.onInbound(5000 * ms);
    try std.testing.expect(!p.dueIdlePing(5000 * ms + 14 * s));
    try std.testing.expect(p.dueIdlePing(5000 * ms + 15 * s));
    // An outstanding challenge is not postponed by traffic.
    p.requestPing([_]u8{9} ** 8);
    p.armTaken(10 * s);
    const armed = p.deadline_ns;
    p.onInbound(11 * s);
    try std.testing.expectEqual(armed, p.deadline_ns);

    // Pauses: 10 ms base doubled up to 16 s, plus a random part in [0, base/2],
    // no limit on the number of attempts.
    var b = BackoffPolicy.init(timing);
    var expected_base: i64 = 10 * ms;
    var i: usize = 0;
    while (i < 40) : (i += 1) {
        const d = b.nextDelayNs(0);
        try std.testing.expectEqual(expected_base, d);
        expected_base = @min(expected_base * 2, 16 * s);
    }
    try std.testing.expectEqual(@as(i64, 16 * s), expected_base);
    var c = BackoffPolicy.init(timing);
    const hi = c.nextDelayNs(0xffff_ffff_ffff_ffff);
    try std.testing.expect(hi >= 10 * ms and hi <= 10 * ms + 5 * ms);
    var c3 = BackoffPolicy.init(timing);
    i = 0;
    while (i < 1000) : (i += 1) {
        const d = c3.nextDelayNs(@intCast(i));
        try std.testing.expect(d >= 10 * ms and d <= 16 * s + 8 * s);
    }
}

test "relay-redial: a control write that blocks before the first ping ends the attempt" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The policy's own write limit (idle_ping_ms) bounds an in-flight batch.
    const timing = RelayRedialOptions{
        .idle_ping_ms = 60,
        .initial_pong_timeout_ms = 5000,
    };
    const home = try allocator.create(HomeRelay);
    defer allocator.destroy(home);
    const home_url = try allocator.dupe(u8, "ws://127.0.0.1:1/relay");
    defer allocator.free(home_url);
    home.* = .{
        .allocator = allocator,
        .io = io,
        .url_storage = home_url,
        .timing = timing,
    };
    const sess = try allocator.create(Session);
    defer allocator.destroy(sess);
    const url = try allocator.dupe(u8, "ws://127.0.0.1:1/relay");
    defer allocator.free(url);
    sess.* = .{
        .home = home,
        .client = undefined,
        .generation = 1,
        .url = url,
    };
    // The session is installed and its first health ping is queued, but the
    // writer is inside a control write and has not taken the ping (B5): no
    // answer limit is armed, so only the policy's write limit can end the
    // attempt.
    home.session = sess;
    home.sup_state = .connected;
    const now = home.nowNs();
    home.ping_policy = PingPolicy.init(timing, now);
    home.ping_policy.requestPing([_]u8{7} ** 8);
    home.sender_writing = true;
    home.write_deadline_ns = now + home.idlePingNs();

    const Run = struct {
        home: *HomeRelay,
        sess: *Session,
        outcome: ?HomeRelay.EstablishOutcome = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.outcome = self.home.waitForEstablish(self.sess);
        }
    };
    var run = Run{ .home = home, .sess = sess };
    const t = try std.Thread.spawn(.{}, Run.run, .{&run});
    var waited: usize = 0;
    while (!run.done.load(.acquire) and waited < 2000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    if (!run.done.load(.acquire)) {
        // Without the check: end the attempt so the test fails cleanly
        // instead of leaving the thread parked for ever.
        home.ctl_mu.lockUncancelable(io);
        home.stop_requested = true;
        home.ctl_mu.unlock(io);
        home.ctl_event.set(io);
        t.join();
        return error.TestAttemptDidNotEndAtTheWriteLimit;
    }
    t.join();
    try std.testing.expectEqual(@as(?HomeRelay.EstablishOutcome, .lost), run.outcome);
    try std.testing.expectEqual(@as(?anyerror, error.WriteFailed), home.loss_error);
    try std.testing.expectEqual(@as(u64, 1), home.loss_gen);
}

// ── Correction-round-1 tests (lane relay-redial) ───────────────────────────

const PassAllocCtx = struct {
    url: []const u8,
    reported_state: ?HomeRelayState = null,
    reported_err: ?anyerror = null,
    /// When set, the candidates hook arms the allocator to fail the NEXT
    /// allocation (the candidate ordering append in `runPass`), whatever the
    /// snapshot's own allocation count is.
    alloc_state: ?*std.testing.FailingAllocator = null,

    fn hooks(self: *PassAllocCtx) Hooks {
        return .{
            .ctx = self,
            .snapshot = snapshot,
            .candidates = candidates,
            .isMember = isMember,
            .attach = attach,
            .established = established,
            .report = report,
        };
    }
    fn snapshot(_: *anyopaque, out: *DialConfig) anyerror!void {
        out.* = .{
            .secret_key = key.SecretKey.fromBytes([_]u8{0x21} ** 32),
            .ca_tls_config = .system_roots,
            .proxy_url = null,
            .custom_dns_resolver = false,
        };
    }
    fn candidates(ctx: *anyopaque, allocator: std.mem.Allocator, out: *std.ArrayList([]u8)) anyerror!void {
        const self: *PassAllocCtx = @ptrCast(@alignCast(ctx));
        const copy = try allocator.dupe(u8, self.url);
        errdefer allocator.free(copy);
        try out.append(allocator, copy);
        if (self.alloc_state) |st| st.fail_index = st.alloc_index;
    }
    fn isMember(_: *anyopaque, _: []const u8) bool {
        return true;
    }
    fn attach(_: *anyopaque, _: *HomeRelay) anyerror!void {}
    fn established(_: *anyopaque, _: []const u8, _: *HomeRelay, _: u64) anyerror!void {}
    fn report(ctx: *anyopaque, state: HomeRelayState, err: ?anyerror) void {
        const self: *PassAllocCtx = @ptrCast(@alignCast(ctx));
        self.reported_state = state;
        self.reported_err = err;
    }
};

test "relay-redial: pass allocation failure is a failed pass with a pause, not no-URL" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var state = std.testing.FailingAllocator.init(allocator, .{});
    var ctx = PassAllocCtx{ .url = "ws://127.0.0.1:1/relay", .alloc_state = &state };
    const home = try HomeRelay.createManaged(state.allocator(), io, ctx.hooks(), .{
        .attempt_timeout_ms = 100,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 100,
        .backoff_base_ms = 50,
        .backoff_max_ms = 200,
    });
    try home.startSupervisor();

    // The candidates hook arms the allocator to fail the NEXT allocation (the
    // candidate-ordering append in `runPass`) after its own snapshot dupe and
    // list allocation have succeeded, so the fail point does not depend on
    // how many allocations the snapshot takes.
    try std.testing.expectError(error.OutOfMemory, home.onlinePass());
    try std.testing.expectEqual(@as(?HomeRelayState, .failed), ctx.reported_state);
    try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), ctx.reported_err);
    try std.testing.expect(home.sup_state == .backoff);
    try std.testing.expect(home.backoff_deadline_ns > 0);
    try std.testing.expect(!home.pass_active);
    home.deinit();
    try std.testing.expectEqual(state.allocated_bytes, state.freed_bytes);
}

test "relay-redial: standalone constructor late failure stops workers before freeing queues" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const relay = try TestRelay.init(allocator, io, false);
    defer relay.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
    const sk = key.SecretKey.fromBytes([_]u8{0x52} ** 32);

    var state = std.testing.FailingAllocator.init(allocator, .{});
    var dial = relay_client.Dial.init(io, 5000);
    try dial.start();
    defer dial.finish();

    const Run = struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        url: []const u8,
        sk: key.SecretKey,
        dial: *relay_client.Dial,
        home: ?*HomeRelay = null,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.home = HomeRelay.connectWithDial(
                self.allocator,
                self.io,
                self.url,
                self.sk,
                .system_roots,
                null,
                false,
                self.dial,
            ) catch |err| blk: {
                self.err = err;
                break :blk null;
            };
        }
    };
    TestConstructorLateFail.reset();
    TestConstructorLateFail.arm();
    defer TestConstructorLateFail.reset();
    var run = Run{ .allocator = state.allocator(), .io = io, .url = url, .sk = sk, .dial = &dial };
    const t = try std.Thread.spawn(.{}, Run.run, .{&run});
    var spins: usize = 0;
    while (!TestConstructorLateFail.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(TestConstructorLateFail.entered());
    const home = TestConstructorLateFail.homePtr() orelse return error.TestExpectedHomePtr;
    // Queue one inbound datagram before the late failure: the clean-up must
    // stop the reader and free the queued bytes before releasing the queues.
    const src = key.SecretKey.fromBytes([_]u8{0x53} ** 32).public();
    relay.sendTo(sk.public(), .{ .datagram = .{
        .src = src,
        .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = "queued-before-late-failure" },
    } });
    var queued_wait: usize = 0;
    while (queued_wait < 3000) : (queued_wait += 1) {
        home.mu.lockUncancelable(home.io);
        const len = home.len;
        home.mu.unlock(home.io);
        if (len > 0) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    home.mu.lockUncancelable(home.io);
    const queued_len = home.len;
    home.mu.unlock(home.io);
    try std.testing.expect(queued_len > 0);
    dial.cancel();
    TestConstructorLateFail.release();
    t.join();
    try std.testing.expect(run.err != null);
    try std.testing.expect(run.home == null);
    try expectNoRelayThreads(io);
    try std.testing.expectEqual(state.allocated_bytes, state.freed_bytes);
}

test "relay-redial: a standalone writer that answered a Close marks sending as failed" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const relay = try TestRelay.init(allocator, io, false);
    defer relay.deinit();
    var url_buf: [64]u8 = undefined;
    const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
    const sk = key.SecretKey.fromBytes([_]u8{0x54} ** 32);
    const home = try HomeRelay.connect(allocator, io, url, sk, .system_roots, null, false);
    defer home.deinit();
    try std.testing.expect(relay.waitConnCount(1, 5000));

    // The relay sends a WebSocket Close; the reader reports the loss and the
    // writer answers it as its last frame, then ends. Standalone has no
    // supervisor to replace it (S3b).
    try std.testing.expect(relay.sendWsClose("\x03\xe8bye"));
    var close_buf: [125]u8 = undefined;
    var waited: usize = 0;
    while (relay.wsClose(&close_buf) == null and waited < 3000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(relay.wsClose(&close_buf) != null);

    const dst = key.SecretKey.fromBytes([_]u8{0x55} ** 32).public();
    var got_lost = false;
    var send_wait: usize = 0;
    while (!got_lost and send_wait < 2000) : (send_wait += 1) {
        home.relayClient().send(dst, "after-close") catch |err| {
            try std.testing.expectEqual(error.ConnectionLost, err);
            got_lost = true;
        };
        if (!got_lost) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(got_lost);
    try std.testing.expect(home.send_failed.load(.acquire));
}

comptime {
    if (!@import("builtin").is_test) {
        // `HomeRelay.connect` takes an explicit trust input, never a boolean
        // skip: param index 4 must be the CaTlsConfig type.
        const params = @typeInfo(@TypeOf(HomeRelay.connect)).@"fn".params;
        if (params.len != 7 or params[4].type != relay_client.CaTlsConfig) {
            @compileError("HomeRelay.connect must take CaTlsConfig trust input in place of the removed bool skip");
        }
    }
}
