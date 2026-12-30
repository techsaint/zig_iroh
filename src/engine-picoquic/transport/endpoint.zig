//! Greenfield single-owner picoquic transport endpoint (actor model).
//!
//! ONE task owns the picoquic context, the UDP socket, and every stream /
//! connection table: the endpoint's event loop (`run`, spawned at init). All
//! vtable operations — connect/accept/open/accept-stream/flush/finish/reset/
//! stop/close — are COMMANDS submitted to the loop's inbox; the caller blocks
//! on a per-call completion (`std.Io.Event`). Only the loop ever calls
//! picoquic or mutates endpoint state, so there is no concurrent access and no
//! hot-path lock: exclusivity is by SCHEDULING, not by caller convention (the
//! G0/G1 `pollOnce`/`driveUntilReady` model this replaces). The picoquic
//! callback fires synchronously inside the loop's `picoquic_incoming_packet`
//! call — the same exclusive owner.
//!
//! The single cross-task structure is the command inbox: an intrusive
//! singly-linked queue (each caller stacks its own node) guarded by one
//! `std.Io.Mutex` — a genuine cross-task hand-off, per the design
//! (design.md §2.2). Submit never allocates and never blocks on capacity, so
//! the loop cannot be deadlocked through the inbox.
//!
//! Requirements and contracts:
//! - The captured `std.Io` must run the spawned loop task CONCURRENTLY with
//!   callers. The loop is spawned via `Io.concurrent` (not `Io.async`): under a
//!   1-CPU affinity pin, `std.Io.Threaded` defaults `async_limit` to
//!   `cpu_count - 1 = 0`, and `async` would INLINE the infinite `run` loop on
//!   the caller (measured 2026-08-09: zero UDP OutDatagrams / hang in
//!   `poll_schedule_timeout` under `taskset -c N`). `concurrent` always
//!   assigns a real worker or fails loud with `ConcurrencyUnavailable`.
//!   `std.testing.io` (Threaded) and product Threaded both support this.
//! - Callers may drive one endpoint from many threads — commands serialize
//!   through the inbox. Individual stream/connection HANDLES are not
//!   thread-safe (one driver per handle), matching the legacy backend.
//! - Command payload slices (e.g. `NodeAddr.addrs`) borrow caller state until
//!   the command's completion fires.
//! - The recv reader is incremental: each fill copies the next chunk of
//!   endpoint-owned stream bytes into the caller's own destination, so reads
//!   never alias loop-owned memory. Data is invalidated only by closing the
//!   owning connection or deinit'ing the endpoint.
//! - Do not call vtable ops after `deinit` starts; JOIN all in-flight handle
//!   users (readers/writers/commands) before deinit — deinit does not wait
//!   for them. Do not block inside the picoquic callback (it runs on the loop).
//!
//! Engine: picoquic for wire behavior (unchanged); this file owns the Zig-side
//! pump, tables, concurrency model, and DERP relay fallback datagram routing.

const std = @import("std");
const builtin = @import("builtin");
const tr = @import("transport");
const key = @import("shared").key;
const c = @import("../connection/c.zig").c;
const context = @import("../connection/context.zig");
const tls_name = @import("shared").tls_name;
const stream_mod = @import("stream.zig");
const pump = @import("pump.zig");
const relay_fallback = @import("shared").transport_relay_fallback;
const uni_poll = @import("shared").transport_contract;
const StoppedInfo = uni_poll.StoppedInfo;
const magicsock = @import("shared").magicsock;
const path_observability = @import("shared").path_observability;
const udp_cmsg = @import("shared").udp_cmsg;
const ffi_close = @import("shared").ffi_close;
const limits = @import("shared").limits;

const net = std.Io.net;
const posix = std.posix;

/// FR3 §9.0: test-only hooks are compiled out of release products.
const test_hooks_enabled = builtin.is_test;
/// L5 T4-2: default connection cap (legacy parity). The cap is now an explicit
/// `Endpoint.Options.max_connections` value that drives the native picoquic
/// cap, the wrapper-slot table length and the accepted-server tracking length.
const default_max_connections: u32 = 128;
/// B6: fixed inline room for death notes that could not be appended (out of
/// memory) before the next `resolveDeadCnxs` sweep.
const max_missed_dead_cnxs = 32;
/// L5 T4-2: wrapper-slot identity is a u16 (`Command.conn_slot_index`), so the
/// configured connection cap is bounded by 65,536 and validated at init.
const max_supported_connections: u32 = @as(u32, std.math.maxInt(u16)) + 1;
/// FR3 §4.2: inline close-reason ceiling (matches the authenticated peer close
/// ceiling `shared.limits.max_datagram`).
const max_close_reason_len: usize = limits.max_datagram;
/// Largest close reason handed to `picoquic_close_ex`. picoquic formats the
/// whole rationale into ONE CONNECTION_CLOSE frame (`strlen`); a longer string
/// makes the frame formatter fail repeatedly (`more_data`) and the close never
/// reaches the peer. Truncated to a value that always fits a
/// PICOQUIC_MAX_PACKET_SIZE (1536) packet (noq truncates to its packet budget
/// the same way).
const max_close_reason_wire_len: usize = 1024;

const handshake_timeout_default_us: u64 = 15 * std.time.us_per_s;
/// Stream-accept wait limit default: 0 = no limit unless the program sets one
/// per connection (`Connection.setAcceptTimeout`).
const stream_open_timeout_us: u64 = 0;
/// Read wait limit default: 0 = no limit unless the program sets one per
/// stream (`RecvStream.setTimeout`). Pre-change value was 30 s.
const stream_fin_timeout_default_us: u64 = 0;
/// Sentinel deadline for a wait with no limit (never reached by
/// `picoquic_current_time`, which is microseconds since epoch).
const no_deadline_us: u64 = std.math.maxInt(u64);

/// Deadline for a wait that may last `timeout_us` from `now_us`. The sum
/// saturates: a limit near `maxInt(u64)` (an endpoint option at its largest
/// value, or `setTimeout(maxInt(i64))` converted to microseconds) stays a
/// far-future deadline instead of wrapping into the past, so the wait does not
/// end at once. A saturated sum is `no_deadline_us`, which `now >= deadline`
/// never reaches.
fn deadlineAfter(now_us: u64, timeout_us: u64) u64 {
    return now_us +| timeout_us;
}
/// Per-stream receive window: the sliding flow-control credit. The initial
/// transport credit is this size (connection/context.zig); the endpoint opens
/// `consumed_total + window` as the reader consumes (backpressure).
/// MAX_STREAM_DATA is monotonic, so the window must be >= the initial credit.
const stream_receive_window: u64 = 16 * 1024 * 1024;
/// Consecutive pump failures before the endpoint is declared broken: the loop
/// stops driving I/O, all waiters fail with ConnectionLost, and future
/// network commands fail fast (instead of a silent busy-spin on a dead socket).
const pump_error_broken_threshold = 100;
/// Bounded receive batches per pumpIncoming call: a sustained datagram inflow
/// must not starve the inbox and the waiter checks — the run loop round-robins.
const max_receive_batches_per_call = 16;

/// L5 test-only loop-side observability snapshot (read through the
/// `.test_hook` command; the command variant and its counters compile out of
/// release products via `test_hooks_enabled`).
pub const TestSnapshot = struct {
    ingress_datagrams: usize = 0,
    ingress_max_len: usize = 0,
    dropped_truncated: u64 = 0,
    dropped_oversize: u64 = 0,
    dropped_rejected: u64 = 0,
    dropped_relay_no_peer: u64 = 0,
    dropped_relay_send_failed: u64 = 0,
    dropped_relay_no_entry: u64 = 0,
    relay_peer_entries: usize = 0,
    capacity_rejects: u64 = 0,
    consecutive_pump_errors: u32 = 0,
    loop_rounds_for_test: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    broken: bool = false,
    close_reason_allocs: usize = 0,
    close_reason_frees: usize = 0,
    waiters_parked: usize = 0,
    finished_tails: usize = 0,
    pending_closed: bool = false,
    closed_backlog: usize = 0,
    buffered_streams: usize = 0,
    buffered_bytes: usize = 0,
};

/// L5 test-only view of a slot's endpoint-owned retained local close reason.
pub const CloseReasonInspection = struct {
    slot_generation_matches: bool = false,
    cnx_present: bool = false,
    retained_len: usize = 0,
    copied: usize = 0,
};

/// pico-relay test-only view of a connection's local connection ID (the
/// DCID a peer addresses its short headers to).
pub const LocalCnxidProbe = struct {
    id_len: u8 = 0,
    id: [20]u8 = [_]u8{0} ** 20,
};

/// L5 test-only command surface: counters, direct lookup probes (to measure
/// the number of entries a cnx-keyed lookup examines), the retained close
/// reason view, and the close-pump failpoint. Present only in test builds.
const TestHookCommand = union(enum) {
    snapshot: *Completion(TestSnapshot),
    reset_counters: *Completion(void),
    probe_complete_connect: struct { slot_index: u16, generation: u64, completion: *Completion(usize) },
    probe_sweep_waiters: struct { slot_index: u16, generation: u64, completion: *Completion(usize) },
    probe_relay_peer_for: struct { slot_index: u16, generation: u64, completion: *Completion(usize) },
    probe_remember_relay_peer: struct { slot_index: u16, generation: u64, peer: key.NodeId, completion: *Completion(usize) },
    probe_forget_relay_peer: struct { slot_index: u16, generation: u64, completion: *Completion(usize) },
    probe_bind_relay_incoming: struct { slot_index: u16, generation: u64, peer: key.NodeId, completion: *Completion(?key.NodeId) },
    /// pico-relay proof observable: the relay peer tied to one connection
    /// (null when the connection has no entry).
    probe_relay_peer_value: struct { slot_index: u16, generation: u64, completion: *Completion(?key.NodeId) },
    /// pico-relay proof observable: the connection's local connection ID.
    probe_local_cnxid: struct { slot_index: u16, generation: u64, completion: *Completion(?LocalCnxidProbe) },
    /// pico-relay proof observable: the stateless reset token registered for
    /// the connection's default path.
    probe_relay_reset_secret: struct { slot_index: u16, generation: u64, completion: *Completion(?[16]u8) },
    inspect_close_reason: struct { slot_index: u16, generation: u64, out: []u8, completion: *Completion(CloseReasonInspection) },
    set_fail_close_pump: struct { fail: bool, completion: *Completion(void) },
    set_fail_recv_stop: struct { fail: bool, completion: *Completion(void) },
    loop_rounds: struct { completion: *Completion(usize) },
    /// Test-only: run the receive stop and the connection close in ONE
    /// command, so the loop drains both before it looks at the waiters (the
    /// close's waiter sweep completes a parked read, not checkWaiter).
    stop_then_close: struct { recv: *RecvImpl, conn_slot_index: u16, conn_generation: u64, completion: *Completion(VoidResult) },
    /// Test-only: give every parked recv_read waiter the same deadline
    /// (`now + delta_us`) so they all run out in one checkWaiters pass.
    set_recv_read_deadline: struct { delta_us: u64, completion: *Completion(usize) },
    /// Test-only: true once picoquic has retired the native stream node
    /// behind `recv` (the StreamState carries `released`).
    stream_released: struct { recv: *RecvImpl, completion: *Completion(bool) },
    /// Test-only: run the receive stop and release the close-pump hold in ONE
    /// command, so the next pump receives the peer's close and resolves it in
    /// the same loop pass (before checkWaiter can look at the stopped slot).
    stop_then_unhold: struct { recv: *RecvImpl, completion: *Completion(VoidResult) },
    /// Test-only: peer-side STOP_SENDING with a chosen application code (the
    /// public `RecvStream.stop()` always sends 0).
    stop_sending_with_code: struct { recv: *RecvImpl, code: u64, completion: *Completion(VoidResult) },
    /// Test-only: peer-side raw STOP_SENDING for an arbitrary stream id and
    /// code, queued on the connection `recv`'s slot belongs to (hostile-peer
    /// cases: a stream long gone, never opened, or repeated stops).
    stop_sending_frame: struct { recv: *RecvImpl, stream_id: u64, code: u64, completion: *Completion(VoidResult) },
    /// Test-only: queue a raw OBSERVED_ADDRESS frame as a misc frame and then
    /// `data` on the send stream in ONE packet (misc frames are formatted
    /// before the stream data), so the acknowledgement walk of that packet
    /// meets the OBSERVED_ADDRESS frame followed by the STREAM frame.
    observed_address_frame: struct { send: *SendImpl, data: []const u8, ftype: u64, sequence: u64, addr: []const u8, port: u16, completion: *Completion(VoidResult) },
    /// Test-only: true once picoquic's sack list covers every queued byte and
    /// the FIN of the stream (a retransmitted FIN was acknowledged).
    send_acked: struct { conn_slot_index: u16, conn_generation: u64, stream_id: u64, completion: *Completion(bool) },
};

/// A one-shot request/response cell: the caller stacks one of these, the loop
/// writes the result and sets the event. `Event.set` is release / `wait` is
/// acquire, so the result is visible after the wait returns.
pub fn Completion(comptime T: type) type {
    return struct {
        event: std.Io.Event = .unset,
        result: T = undefined,

        const Self = @This();

        pub fn complete(self: *Self, io: std.Io, value: T) void {
            self.result = value;
            self.event.set(io);
        }

        pub fn awaitResult(self: *Self, io: std.Io) T {
            self.event.waitUncancelable(io);
            return self.result;
        }
    };
}

const ConnectResult = tr.Error!tr.Connection;
const AcceptResult = tr.Error!tr.Connection;
const OpenBiResult = tr.Error!tr.BiStream;
const AcceptBiResult = tr.Error!tr.BiStream;
const OpenUniResult = tr.Error!tr.SendStream;
const AcceptUniResult = tr.Error!tr.RecvStream;
const PollAcceptResult = tr.Error!?tr.Connection;
const PollInboundUniResult = tr.Error!?uni_poll.InboundUniEvent;
const SelectedPathResult = ?path_observability.SelectedPath;
const RemoteAddressResult = ?net.IpAddress;
const NodeIdResult = tr.NodeId;
const AlpnResult = ?tr.Connection.Alpn;
const StatsResult = tr.ConnectionStats;
const FfiCloseResult = ffi_close.ReadResult;
pub const VoidResult = tr.Error!void;
const SendSomeResult = tr.Error!usize;
const StoppedResult = tr.Error!StoppedInfo;
/// The loop's answer to a recv-read fill: `data` bytes staged into the recv
/// handle's own buffer (already consumed from the stream queue); `data_end`
/// is the final positive fill that drained the queue with the peer's FIN
/// present (the end is settled with those bytes); `eof` is an empty clean FIN
/// end; `timeout` is a wait limit set by `RecvStream.setTimeout` running out
/// (the stream stays usable); `degraded` is every other non-clean end (close,
/// loss, reset).
pub const RecvFill = union(enum) { data: usize, data_end: usize, eof, timeout, degraded };

pub const SetAlpnsError = error{
    InvalidAlpn,
    OutOfMemory,
    EndpointClosed,
};
pub const SetAlpnsResult = SetAlpnsError!void;

pub const IncomingFilterOutcome = enum {
    accept,
    retry,
    reject,
    ignore,
};

pub const IncomingInfo = struct {
    remote: net.IpAddress,
    remote_addr_validated: bool,
    first_datagram: []const u8,
};

pub const IncomingFilter = struct {
    context: *anyopaque,
    callback: *const fn (context: *anyopaque, info: *const IncomingInfo) IncomingFilterOutcome,
};

const IncomingFilterTrampoline = struct {
    filter: IncomingFilter,
    remote: net.IpAddress,
    datagram: []const u8,
};

fn incomingFilterC(ctx: ?*anyopaque, validated: c_int) callconv(.c) c_int {
    const tramp: *IncomingFilterTrampoline = @ptrCast(@alignCast(ctx.?));
    const info = IncomingInfo{
        .remote = tramp.remote,
        .remote_addr_validated = validated != 0,
        .first_datagram = tramp.datagram,
    };
    return switch (tramp.filter.callback(tramp.filter.context, &info)) {
        .accept => 0,
        .retry => 1,
        .reject => 2,
        .ignore => 3,
    };
}

/// FR3 R2: admission answer of a closed endpoint (2 = reject, which the C
/// wrapper answers with CONNECTION_REFUSED). Existing connections skip it.
fn refuseAllIncomingC(_: ?*anyopaque, _: c_int) callconv(.c) c_int {
    return 2;
}

pub const Command = union(enum) {
    /// L6 T2-9: `alpn_offer` is the per-dial ALPN candidate list (empty =
    /// the endpoint's configured ALPN set); copied into a per-cnx owned
    /// `ClientAlpnOffer` inside `doConnect` before the ClientHello is built.
    connect: struct { peer: tr.NodeAddr, alpn_offer: []const []const u8 = &.{}, completion: *Completion(ConnectResult) },
    accept: struct { completion: *Completion(AcceptResult) },
    /// FR3 §4.3: every connection command carries the handle's by-value
    /// `(slot_index, generation)`; the loop resolves the fixed slot table with
    /// it and never reads mutable wrapper state on the caller thread.
    open_bi: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(OpenBiResult) },
    accept_bi: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(AcceptBiResult) },
    open_uni: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(OpenUniResult) },
    accept_uni: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(AcceptUniResult) },
    /// Program-set stream-accept wait limit for this connection (0 = no
    /// limit). Loop-applied so `doParkStreamAccept` reads it without a race.
    set_accept_timeout: struct { conn_slot_index: u16, conn_generation: u64, timeout_ns: ?i64, completion: *Completion(VoidResult) },
    poll_accept: struct { completion: *Completion(PollAcceptResult) },
    poll_inbound_uni: struct { conn_slot_index: u16, conn_generation: u64, buffer: []u8, completion: *Completion(PollInboundUniResult) },
    selected_path: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(SelectedPathResult) },
    connection_closed: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(bool) },
    remote_address: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(RemoteAddressResult) },
    remote_node_id: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(NodeIdResult) },
    alpn: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(AlpnResult) },
    connection_stats: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(StatsResult) },
    recv_reset_observed: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(bool) },
    recv_slot_reclaimed: struct { conn_slot_index: u16, conn_generation: u64, recv: *RecvImpl, completion: *Completion(bool) },
    /// FR3 §4.5: FFI close-record acquire / refresh / reap-unlink commands.
    ffi_acquire_close_read: struct { conn_slot_index: u16, conn_generation: u64, record: *ffi_close.CloseRead, completion: *Completion(ffi_close.AcquireOutcome) },
    ffi_read_close: struct { conn_slot_index: u16, conn_generation: u64, reason_buf: []u8, completion: *Completion(FfiCloseResult) },
    ffi_unlink_close_read: struct { conn_slot_index: u16, conn_generation: u64, record: *ffi_close.CloseRead, completion: *Completion(void) },
    ffi_linked_box_count: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(usize) },
    /// FR3 §9.0 / amendment 4 test observables (loop-only reads).
    fr3_active_count: struct { completion: *Completion(usize) },
    fr3_reason_bytes: struct { completion: *Completion(usize) },
    fr3_native_count: struct { completion: *Completion(usize) },
    fr3_accepted_count: struct { completion: *Completion(usize) },
    fr3_released_check: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(bool) },
    fr3_remove_paths_for_test: struct { conn_slot_index: u16, conn_generation: u64, completion: *Completion(bool) },
    fr3_install_detached_conn_for_test: struct { cnx: *c.picoquic_cnx_t, completion: *Completion(?tr.Connection) },
    fr3_mark_broken: struct { completion: *Completion(void) },
    set_relay: struct { relay: relay_fallback.Client, completion: *Completion(VoidResult) },
    send_bytes: struct { send: *SendImpl, data: []const u8, completion: *Completion(VoidResult) },
    send_some: struct { send: *SendImpl, data: []const u8, max_held: usize, completion: *Completion(SendSomeResult) },
    send_fin: struct { send: *SendImpl, completion: *Completion(VoidResult) },
    send_reset: struct { send: *SendImpl, code: u64, completion: *Completion(void) },
    send_stopped: struct { send: *SendImpl, completion: *Completion(StoppedResult) },
    recv_stop: struct { recv: *RecvImpl, completion: *Completion(VoidResult) },
    recv_read: struct { recv: *RecvImpl, dest: []u8, completion: *Completion(RecvFill) },
    close_conn: struct { conn_slot_index: u16, conn_generation: u64, error_code: u64, reason: []const u8, completion: *Completion(void) },
    close_all_conns: struct { completion: *Completion(void) },
    begin_close: struct { completion: *Completion(void) },
    set_alpns: struct { alpns: []const []const u8, completion: *Completion(SetAlpnsResult) },
    set_incoming_filter: struct { filter: ?IncomingFilter, completion: *Completion(void) },
    shutdown: struct { completion: *Completion(void) },
    /// L5 test-only observation/probe seam (void in release products).
    test_hook: if (test_hooks_enabled) TestHookCommand else void,

    /// Caller-stacked queue node: submission links this node without
    /// allocating, so the inbox is infallible.
    pub const Node = struct {
        command: Command,
        next: ?*Node = null,
    };
};

/// FR3 §4.4: the single endpoint lifecycle state that caller threads may
/// observe. `stopped` is published by the loop after the final batch is
/// processed and before returning; submission-closed is guarded atomically by
/// the inbox mutex, so a submitter can never enqueue behind a joined loop.
const Lifecycle = struct {
    stopped: std.atomic.Value(bool) = .init(false),
};

/// The single cross-task structure in the design. Producers (any caller
/// thread) link their stacked node under the mutex; the loop unlinks the
/// whole list once per iteration.
///
/// On Linux, `wake_fd` is an eventfd written AFTER the mutex-linked enqueue so
/// a blocking `ppoll` in the receive loop cannot lose a command wakeup.
///
/// FR3 §4.4: `submission_closed` is written only by the loop under the same
/// mutex that guards the enqueue check, in one critical section with the final
/// inbox take. A caller therefore either enqueues into the final batch or
/// observes the closed-for-submission state and returns the stopped/neutral
/// result without waiting on a loop that will never process it.
const Inbox = struct {
    mutex: std.Io.Mutex = .init,
    head: ?*Command.Node = null,
    tail: ?*Command.Node = null,
    wake_fd: ?posix.fd_t = null,
    submission_closed: bool = false,

    const SubmitResult = enum { enqueued, closed };

    fn submit(self: *Inbox, io: std.Io, node: *Command.Node) SubmitResult {
        node.next = null;
        self.mutex.lockUncancelable(io);
        if (self.submission_closed) {
            self.mutex.unlock(io);
            return .closed;
        }
        if (self.tail) |tail| {
            tail.next = node;
        } else {
            self.head = node;
        }
        self.tail = node;
        self.mutex.unlock(io);
        // Wake AFTER unlock so the loop never sees an empty inbox on a wake
        // that raced the link (lost-wakeup hazard (ii)).
        if (self.wake_fd) |wfd| pump.signalWake(wfd);
        return .enqueued;
    }

    fn takeAll(self: *Inbox, io: std.Io) ?*Command.Node {
        self.mutex.lockUncancelable(io);
        const head = self.head;
        self.head = null;
        self.tail = null;
        self.mutex.unlock(io);
        return head;
    }

    /// Loop only: close submission and take the final batch in ONE critical
    /// section. Every accepted command is in the returned list; every later
    /// submit gets the stopped/neutral result.
    fn closeAndTakeAll(self: *Inbox, io: std.Io) ?*Command.Node {
        self.mutex.lockUncancelable(io);
        self.submission_closed = true;
        const head = self.head;
        self.head = null;
        self.tail = null;
        self.mutex.unlock(io);
        return head;
    }
};

/// A parked request whose completion depends on future network state.
/// Checked by the loop after every pump round.
///
/// Load-bearing: Waiter variants hold raw `picoquic_cnx_t*` (connect /
/// accept_bi / accept_uni). Those pointers are SAFE only because every
/// retirement path sweeps the cnx's waiters BEFORE the cnx is freed
/// (`closeConnImpl` sweeps at both exits; `noteCnxDead` → `resolveDeadCnxs`
/// sweeps). Streams/sends/recvs are safe via the `used` flags that
/// `reclaimConnection` clears before any engine call. Do not free a cnx
/// while a waiter still holds its pointer.
const Waiter = union(enum) {
    /// cnx_dead: the engine killed the cnx (resolveDeadCnxs deleted it; no
    /// cnx access after). `cnx_dead_silent` records that the native cnx ended
    /// by picoquic's own idle/handshake timer (`PICOQUIC_ERROR_IDLE_TIMEOUT`,
    /// read in `noteCnxDead` while the cnx is still valid): nobody answered,
    /// so the dial stays a pure timer and ends `Timeout` at the deadline. Any
    /// other death (refusal, TLS reject, close) ends `ConnectionLost` at once.
    connect: struct {
        cnx: *c.picoquic_cnx_t,
        deadline_us: u64,
        cnx_dead: bool = false,
        cnx_dead_silent: bool = false,
        /// FR3 P4: a handoff failure observed inside the ready callback cannot
        /// delete the cnx inline (picoquic is still decoding the packet);
        /// checkWaiter cleans up and completes the waiter after the pump.
        pending_error: ?tr.Error = null,
        completion: *Completion(ConnectResult),
    },
    accept: struct { deadline_us: u64, completion: *Completion(AcceptResult) },
    accept_bi: struct { cnx: *c.picoquic_cnx_t, deadline_us: u64, completion: *Completion(AcceptBiResult) },
    accept_uni: struct { cnx: *c.picoquic_cnx_t, deadline_us: u64, completion: *Completion(AcceptUniResult) },
    recv_read: struct { recv: *RecvImpl, dest: []u8, deadline_us: u64, completion: *Completion(RecvFill) },
    /// `SendStream.stopped()` parked until the peer ACKs the FIN, stops the
    /// stream, or the connection ends. `cnx` is the send slot's connection
    /// at park time (null = already gone -> ConnectionLost).
    send_stopped: struct { send: *SendImpl, cnx: ?*c.picoquic_cnx_t, deadline_us: u64, completion: *Completion(StoppedResult) },
};

/// L5 T3-7: parked-waiter node. Waiters live on two intrusive lists at once:
/// the insertion-order all-waiters list (`prev`/`next`, walked by
/// `checkWaiters` for readiness/deadlines) and, when the waiter is bound to a
/// connection, that connection's list (`cnx_prev`/`cnx_next`) so every
/// cnx-keyed lookup (`completeConnectIfWaiting`, `sweepCnxWaiters`,
/// `resolveDeadCnxs`' connect marking) visits only the queried cnx's waiters.
const WaiterNode = struct {
    waiter: Waiter,
    /// Owning connection for cnx-bound waiters (connect / accept_bi /
    /// accept_uni / recv_read); null for the endpoint-level `accept` waiter.
    cnx: ?*c.picoquic_cnx_t = null,
    prev: ?*WaiterNode = null,
    next: ?*WaiterNode = null,
    cnx_prev: ?*WaiterNode = null,
    cnx_next: ?*WaiterNode = null,
};

/// Multi-ALPN ClientHello offer capacity (FR1 R4). One per-cnx owned offer is
/// allocated for each client connection: null-terminated entries that stay
/// alive for the whole cnx lifetime, so the `request_alpn_list` callback can
/// re-append the SAME list on Retry reinitialization
/// (`picoquic_reset_cnx` → `picoquic_initialize_tls_stream`, quicctx.c:4620+
/// → tls_api.c:2674+) and a later dial on the endpoint can never overwrite it.
/// OUTBOUND LIMIT (FR2 N3): this is also the ceiling for an outbound offer,
/// per-dial OR the configured list used as the default offer. `doConnect`
/// rejects an offer longer than this loudly with `error.InvalidAlpn` (never
/// truncates). `replaceServerAlpns`/`setAlpns` deliberately accept more than
/// eight entries for the server-side accept-preference list, so a direct-engine
/// user who configures >8 ALPNs gets fail-loud outbound dials: the outbound
/// limit is 8 entries (the public facade `Options.alpns` is already capped at
/// `shared.endpoint.max_alpns` = 8).
const max_offered_alpns = 8;

/// One connection's complete client ALPN offer. `picoquic_add_proposed_alpn`
/// stores the pointer without copying (tls_api.c:2627-2642), so the bytes are
/// owned here until the cnx is forgotten.
const ClientAlpnOffer = struct {
    count: usize = 0,
    storage: [max_offered_alpns][max_alpn_len + 1]u8 = undefined,
};

const max_alpn_len = 64;

pub const Endpoint = struct {
    allocator: std.mem.Allocator,
    io_inst: std.Io,
    secret: key.SecretKey,
    node_id: key.NodeId,
    /// Client-connect default ALPN (constructor borrow into shared `alpn_storage`).
    /// Every outbound hello (singular or multi-ALPN) is primed from a per-cnx
    /// `ClientAlpnOffer`: `doConnect` copies the offered list into
    /// `offer.storage` and passes `offer.storage[0]` as `cnx->alpn`; the
    /// `request_alpn_list` callback appends `offer.storage[1..count]`.
    alpn: [:0]const u8,
    /// Owned ALPN set (setAlpns / Router.spawn). Server `alpnSelectFn` reads
    /// this in accept-preference order. The server list may hold more than 8
    /// entries, but using it as the default outbound offer rejects >8 entries
    /// loudly (`error.InvalidAlpn`; see `max_offered_alpns`).
    server_alpns: std.ArrayListUnmanaged([:0]u8) = .empty,
    local_address: net.IpAddress,
    quic: *c.picoquic_quic_t,
    socket: net.Socket,
    relay: ?relay_fallback.Client = null,
    /// L6 T1-3 endpoint peer policy (from Options; immutable after init).
    expected_peer: ?key.NodeId = null,
    accept_unknown_peer: bool = true,
    handshake_timeout_us: u64 = handshake_timeout_default_us,
    stream_fin_timeout_us: u64 = stream_fin_timeout_default_us,
    incoming_filter: ?IncomingFilter = null,
    /// Last relay datagram source. Stateless Retry/Busy packets have no cnx, so
    /// `sendRelayPacket` returns them over this peer instead of dropping them.
    last_relay_src: ?key.NodeId = null,

    // --- loop-owned state below (touched only by the event loop task) ---
    inbox: Inbox = .{},
    /// L5 T3-7: parked waiters are intrusive nodes. The all-list (head/tail,
    /// insertion order) is what `checkWaiters` still walks for readiness and
    /// deadlines; `cnx_waiters` indexes the same nodes by owning connection
    /// (cnx -> head of that connection's intrusive list).
    waiters_head: ?*WaiterNode = null,
    waiters_tail: ?*WaiterNode = null,
    cnx_waiters: std.AutoHashMapUnmanaged(*c.picoquic_cnx_t, ?*WaiterNode) = .empty,
    streams: std.ArrayListUnmanaged(*stream_mod.StreamState) = .empty,
    sends: std.ArrayListUnmanaged(*SendImpl) = .empty,
    recvs: std.ArrayListUnmanaged(*RecvImpl) = .empty,
    /// L5 T4-2: the validated connection cap (native picoquic, wrapper slots
    /// and accepted-server tracking all use this one value).
    max_connections: u32 = default_max_connections,
    next_accept_order: u64 = 0,
    /// FR3 §4.1/§4.2: reusable wrapper slots (index = slot_index), owned slice
    /// sized from `max_connections` at init. Filled after `self.* = ...` so
    /// each slot's immutable endpoint back-pointer is the final address.
    conn_slots: []ConnectionImpl = &.{},
    /// L5 T3-7: per-cnx relay-peer index (cnx -> peer NodeId), loop-only.
    /// `rememberRelayPeer`/`forgetRelayPeer`/`relayPeerFor` are O(1) map
    /// operations instead of whole-list scans.
    relay_peers: std.AutoHashMapUnmanaged(*c.picoquic_cnx_t, key.NodeId) = .empty,
    /// FR3 §4.2 / C5: accepted-server tracking set (no allocator OOM branch in
    /// handoff; only the full-table capacity error), owned slice sized from
    /// `max_connections` at init.
    accepted_server_cnxs: []?*c.picoquic_cnx_t = &.{},
    /// FR1 R4: per-cnx owned client ALPN offers (loop-only). The
    /// `request_alpn_list` callback resolves the offer by cnx so concurrent
    /// dials and Retry reinitialization each see their own complete list.
    client_alpn_offers: std.AutoHashMapUnmanaged(*c.picoquic_cnx_t, *ClientAlpnOffer) = .empty,
    dead_cnxs_pending: std.ArrayListUnmanaged(*c.picoquic_cnx_t) = .empty,
    /// B6: deaths whose note could not be appended (out of memory). Fixed
    /// inline storage, so recording one never allocates; the next
    /// `resolveDeadCnxs` sweep processes each like a noted death. When even
    /// this is full, `dead_cnx_note_missed` makes the sweep look at every
    /// StreamState whose connection is gone.
    missed_dead_cnxs: [max_missed_dead_cnxs]?*c.picoquic_cnx_t = [_]?*c.picoquic_cnx_t{null} ** max_missed_dead_cnxs,
    missed_dead_cnx_count: usize = 0,
    dead_cnx_note_missed: bool = false,
    stopping: bool = false,
    /// FR3 R2 (revised): sticky final-close state, set by the
    /// `begin_close` command and NEVER cleared. Distinct from `stopping`
    /// (loop end, touched by `shutdown` only) and from
    /// `close_all_conns` (live-endpoint per-connection close; must not
    /// poison the endpoint or resurrect a stopping loop).
    closing: bool = false,
    broken: bool = false,
    consecutive_pump_errors: u32 = 0,
    loop_rounds_for_test: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    gso_enabled: bool = false,
    /// Linux eventfd: wakes a blocking ppoll when a command is enqueued.
    /// null on non-Linux (portable receive uses receiveManyTimeout).
    wake_fd: ?posix.fd_t = null,
    deleting_cnx: ?*c.picoquic_cnx_t = null,
    pending_close: ?*ConnectionImpl = null,
    loop_future: ?std.Io.Future(void) = null,
    /// FR3 §4.4 lifecycle publication (stopped) observed by caller threads.
    lifecycle: Lifecycle = .{},
    /// FR3 §9.0 test-only hooks (builtin.is_test; elided in release products).
    fr3_force_full_table: if (test_hooks_enabled) bool else void = if (test_hooks_enabled) false else {},
    fr3_native_cnx_creations: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    /// L5 per-datagram outcome accounting (loop-only). Each counts drops of a
    /// single datagram; none of them feeds `consecutive_pump_errors` (that
    /// streak is reserved for socket/relay transport failures).
    dropped_truncated_datagrams: u64 = 0,
    dropped_oversize_datagrams: u64 = 0,
    dropped_rejected_datagrams: u64 = 0,
    /// A relay answer whose connection has no known relay peer (or a
    /// stateless answer with no last relay source): counted per packet,
    /// never a pump failure.
    dropped_relay_no_peer: u64 = 0,
    /// A relay answer the relay refused to take: counted per packet,
    /// never a pump failure (the peer retransmits).
    dropped_relay_send_failed: u64 = 0,
    /// A relay tie that could not be recorded (allocation failed): counted,
    /// never a silent `catch {}` (its answers are dropped as no-peer).
    dropped_relay_no_entry: u64 = 0,
    /// pico-relay: picoquic's live connection list immediately before one
    /// relayed ingest. "This packet created the connection" is decided by
    /// comparing the list before and after (`first_cnx` alone does not say
    /// "new": Version Negotiation, an unknown version and short-header
    /// garbage all name an existing connection). Owned slice sized from
    /// `max_connections` at init; loop-only.
    relay_cnx_before: []*c.picoquic_cnx_t = &.{},
    /// Named capacity-refusal counter (handoff wrapper-slot exhaustion, or a
    /// peer's SERVER_BUSY refusal at its configured connection cap).
    capacity_rejects: u64 = 0,
    /// L5 direct-receive scratch: endpoint-owned batch value + its
    /// `incoming_batch_size * incoming_datagram_size` receive storage (noq
    /// `recv_scratch` pattern). `data` is init-allocated and deinit-freed; the
    /// pump frame holds only the pointer, never the 64 KiB receive geometry.
    incoming_batch: pump.IncomingBatch = undefined,
    /// L5 test-only observability (compiled out of release products).
    test_ingress_datagrams: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    test_ingress_max_len: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    test_visit_count: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    test_close_reason_allocs: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    test_close_reason_frees: if (test_hooks_enabled) usize else void = if (test_hooks_enabled) 0 else {},
    /// L5 T2-27 test-only failpoint: fails the immediate close pump in
    /// `closeConnImpl` AND holds the loop's pumps while armed (see `run`), so a
    /// failed close's closing cnx and its retained reason stay observable.
    test_fail_close_pump: if (test_hooks_enabled) bool else void = if (test_hooks_enabled) false else {},
    /// B5 test-only failpoint: the native STOP_SENDING queue refuses the stop
    /// (as picoquic does when it cannot allocate the misc frame), so the
    /// local-first stop ordering can be proven without an allocator hook.
    test_fail_recv_stop: if (test_hooks_enabled) bool else void = if (test_hooks_enabled) false else {},
    /// Test-only loss injection: drop the next N outgoing datagrams at
    /// `pumpOutgoing` (after picoquic produced them, so loss recovery must
    /// retransmit). Used by the `stopped()` acknowledgement test.
    test_drop_outgoing: if (test_hooks_enabled) std.atomic.Value(u32) else void =
        if (test_hooks_enabled) std.atomic.Value(u32).init(0) else {},
    /// Rule 1 test-only counter: questions to C (`iroh_picoquic_stream_send_acked`)
    /// about a connection the engine no longer holds (freed). A non-zero value
    /// is a use-after-free the test fails by name on, not by luck.
    test_c_questions_after_delete: if (test_hooks_enabled) std.atomic.Value(usize) else void =
        if (test_hooks_enabled) std.atomic.Value(usize).init(0) else {},
    /// B7 test-only: when armed, `reclaimConnection` records a receive slot's
    /// published reason just before it clears `used`, proving the reason is
    /// published before the terminal flag.
    test_probe_reclaim_recv_unuse: if (test_hooks_enabled) std.atomic.Value(bool) else void =
        if (test_hooks_enabled) std.atomic.Value(bool).init(false) else {},
    test_reclaim_recv_kind_before_unuse: if (test_hooks_enabled) std.atomic.Value(u8) else void =
        if (test_hooks_enabled) std.atomic.Value(u8).init(0) else {},

    pub const Options = struct {
        bind_address: net.IpAddress = .{ .ip4 = .loopback(0) },
        public_address: ?net.IpAddress = null,
        handshake_timeout_us: u64 = handshake_timeout_default_us,
        /// Default wait limit for a single read (recv waiter). 0 = no limit
        /// unless the program sets one per stream (`RecvStream.setTimeout`).
        stream_fin_timeout_us: u64 = stream_fin_timeout_default_us,
        /// L5 T4-2: maximum concurrent connections. One validated value sizes
        /// the native picoquic cap (`picoquic_create`), the wrapper-slot table
        /// and accepted-server tracking. 0 or > 65536 is rejected at init.
        max_connections: u32 = default_max_connections,
        /// L6 T1-3 peer policy, threaded from the shared factory.
        /// `expected_peer` pins the peer identity (inbound client key must
        /// match; outbound dials to any other NodeId fail). `accept_unknown_peer`
        /// allows unpinned inbound client keys (TOFU). The engine default keeps
        /// the historical TOFU behaviour for direct engine users; the shared
        /// facade/FFI default is fail-closed and passes the value explicitly.
        expected_peer: ?key.NodeId = null,
        accept_unknown_peer: bool = true,
    };

    pub fn init(allocator: std.mem.Allocator, io: std.Io, secret: key.SecretKey, alpn: [:0]const u8) !*Endpoint {
        return initOptions(allocator, io, secret, alpn, .{});
    }

    pub fn initOptions(allocator: std.mem.Allocator, io: std.Io, secret: key.SecretKey, alpn: [:0]const u8, options: Options) !*Endpoint {
        // L5 T4-2: validate the connection cap before allocating anything.
        // 0 is meaningless; > max_supported_connections cannot address a
        // wrapper slot (u16). Both reject with the named option error.
        const max_connections = options.max_connections;
        if (max_connections == 0 or max_connections > max_supported_connections) {
            return error.InvalidMaxConnections;
        }
        const self = try allocator.create(Endpoint);
        errdefer allocator.destroy(self);

        var reset_seed: [c.PICOQUIC_RESET_SECRET_SIZE]u8 = undefined;
        io.random(&reset_seed);
        // Connection cap (L5 T4-2): the validated option drives the native
        // picoquic cap. Legacy parity default 128: the G0/G1 scaffold's cap of
        // 8 wedged a persistent endpoint after a handful of closing-but-
        // undrained cnxs: rapid connect/close cycles accumulate
        // cnxs in the 3*RTO drain window, and new inbound initials get dropped.
        const quic = c.picoquic_create(
            max_connections,
            null,
            null,
            null,
            alpn.ptr,
            callback,
            self,
            null,
            null,
            &reset_seed,
            c.picoquic_current_time(),
            null,
            null,
            null,
            0,
        ) orelse return error.OutOfMemory;
        errdefer c.picoquic_free(quic);
        std.crypto.secureZero(u8, &reset_seed);

        try context.applyTransportParams(quic, context.default_transport_params);
        c.picoquic_enable_path_callbacks_default(quic, 1);
        var local_seed = secret.toBytes();
        defer std.crypto.secureZero(u8, &local_seed);
        const local_public = secret.public().toBytes();
        if (c.iroh_picoquic_configure_raw_public_key(quic, &local_seed, &local_public, null, 1) != 0) {
            return error.ConnectionLost;
        }
        // L6 T1-3: install the endpoint peer policy on the RPK verifier.
        var expected_peer_bytes: ?[32]u8 = null;
        if (options.expected_peer) |expected| expected_peer_bytes = expected.toBytes();
        if (c.iroh_picoquic_set_server_peer_policy(
            quic,
            if (expected_peer_bytes) |*bytes| bytes else null,
            if (options.accept_unknown_peer) 1 else 0,
        ) != 0) {
            return error.ConnectionLost;
        }

        var bind_addr = options.bind_address;
        const socket = try bind_addr.bind(io, .{ .mode = .dgram, .protocol = .udp });
        // The fd is owned from here; `deinit` closes it on the success path,
        // but an init failure below never reaches `deinit` — close it on unwind.
        errdefer socket.close(io);
        const local_address = normalizePublicAddress(options.public_address orelse socket.address, socket.address.getPort());
        // L5 direct-receive scratch: one init-time allocation of the declared
        // datagram ceiling times the batch width (noq `recv_scratch` pattern).
        const incoming_data = try allocator.alloc(u8, pump.incoming_batch_size * pump.incoming_datagram_size);
        errdefer allocator.free(incoming_data);
        // L5 T4-2: wrapper slots and accepted-server tracking are allocated
        // once with the same validated length as the native cap.
        const conn_slots = try allocator.alloc(ConnectionImpl, max_connections);
        errdefer allocator.free(conn_slots);
        const accepted_server_cnxs = try allocator.alloc(?*c.picoquic_cnx_t, max_connections);
        errdefer allocator.free(accepted_server_cnxs);
        @memset(accepted_server_cnxs, null);
        const relay_cnx_before = try allocator.alloc(*c.picoquic_cnx_t, max_connections);
        errdefer allocator.free(relay_cnx_before);
        self.* = .{
            .allocator = allocator,
            .io_inst = io,
            .secret = secret,
            .node_id = secret.public(),
            .alpn = alpn,
            .local_address = local_address,
            .quic = quic,
            .socket = socket,
            .expected_peer = options.expected_peer,
            .accept_unknown_peer = options.accept_unknown_peer,
            .handshake_timeout_us = options.handshake_timeout_us,
            .stream_fin_timeout_us = options.stream_fin_timeout_us,
            .incoming_batch = .{ .data = incoming_data },
            .max_connections = max_connections,
            .conn_slots = conn_slots,
            .accepted_server_cnxs = accepted_server_cnxs,
            .relay_cnx_before = relay_cnx_before,
        };
        errdefer self.secret.deinit();
        // freeServerAlpns only frees item bytes + clearRetainingCapacity; the
        // list backing store still needs deinit. Both must run on every init
        // failure after self.* is assigned (e.g. ConcurrencyUnavailable from
        // concurrent spawn after ALPN install / dead-cnx pre-reserve).
        errdefer {
            freeServerAlpns(self);
            self.server_alpns.deinit(self.allocator);
        }
        errdefer self.dead_cnxs_pending.deinit(self.allocator);
        errdefer self.cnx_waiters.deinit(self.allocator);
        errdefer self.relay_peers.deinit(self.allocator);
        errdefer {
            var it = self.client_alpn_offers.valueIterator();
            while (it.next()) |offer_ptr| self.allocator.destroy(offer_ptr.*);
            self.client_alpn_offers.deinit(self.allocator);
        }
        // L5 T3-7: pre-reserve the per-cnx waiter and relay-peer indexes so a
        // routine park/remember does not allocate on a hot loop.
        try self.cnx_waiters.ensureTotalCapacity(self.allocator, 16);
        try self.relay_peers.ensureTotalCapacity(self.allocator, 16);
        try self.client_alpn_offers.ensureTotalCapacity(self.allocator, 16);
        // FR3 §4.1: every fixed wrapper slot gets its immutable endpoint
        // back-pointer and stable slot index once, before the loop can see it.
        for (self.conn_slots, 0..) |*slot, i| {
            slot.* = .{ .endpoint = self, .slot_index = @intCast(i) };
        }
        self.gso_enabled = udp_cmsg.gsoSupported(socket.handle);
        // Command wake fd so a blocking receive cannot delay inbox commands.
        if (builtin.os.tag == .linux) {
            self.wake_fd = pump.createWakeFd() catch null;
            self.inbox.wake_fd = self.wake_fd;
        }
        // Same init-failure unwind as the socket above: `deinit` closes this
        // only on the success path. Function scope — an errdefer inside the
        // `if` block would expire with the block.
        errdefer if (self.wake_fd) |wfd| pump.closeWakeFd(wfd);
        try replaceServerAlpns(self, &.{alpn});
        c.picoquic_set_alpn_select_fn_v2(quic, alpnSelectFn);
        // Pre-reserve the deferred dead-cnx list so the callback's append can
        // never fail mid-sweep (a lost deferred delete would zombie a client
        // cnx and stall its waiters to their deadlines).
        try self.dead_cnxs_pending.ensureTotalCapacity(self.allocator, 16);
        // The event loop owns all mutable state from here on; spawn it last so
        // it never observes a partially-initialized endpoint.
        //
        // MUST be concurrent, not async: Threaded's default async_limit is
        // cpu_count-1. On a single-CPU pin that is 0, so async inlines the
        // infinite actor loop on the caller and the endpoint deadlocks before
        // any Initial is sent. concurrent always spawns a real worker (or
        // returns ConcurrencyUnavailable fail-loud instead of hanging).
        self.loop_future = try io.concurrent(run, .{self});
        return self;
    }

    pub fn deinit(self: *Endpoint) void {
        // Stop the loop first: no picoquic/socket/state access may race teardown.
        if (self.loop_future) |*future| {
            var completion: Completion(void) = .{};
            var node: Command.Node = .{ .command = .{ .shutdown = .{ .completion = &completion } } };
            if (self.inbox.submit(self.io_inst, &node) == .enqueued) {
                completion.awaitResult(self.io_inst);
            }
            future.await(self.io_inst);
            self.loop_future = null;
        }
        for (self.streams.items) |stream| {
            stream_mod.reset(stream, self.allocator);
            self.allocator.destroy(stream);
        }
        self.streams.deinit(self.allocator);
        // O2 backstop: any slot still in the live lists is leaked/abandoned
        // (never terminal, or terminal with an op that never completed). Mark
        // it torn down and release it to the global table; stale handles see a
        // tombstone (used=false, endpoint=null) and fail closed.
        for (self.sends.items) |send| stream_mod.abandonSendSlot(self.io_inst, send);
        self.sends.deinit(self.allocator);
        for (self.recvs.items) |recv| stream_mod.abandonRecvSlot(self.io_inst, recv);
        self.recvs.deinit(self.allocator);
        // FR3 §4.1: wrapper slots and inline reasons are endpoint-owned fixed
        // storage; nothing to free per connection. The whole allocation is
        // released by `allocator.destroy(self)` below.
        self.relay_peers.deinit(self.allocator);
        {
            var it = self.client_alpn_offers.valueIterator();
            while (it.next()) |offer_ptr| self.allocator.destroy(offer_ptr.*);
            self.client_alpn_offers.deinit(self.allocator);
        }
        self.cnx_waiters.deinit(self.allocator);
        // L5 T2-27 final engine-death backstop: no retained local close reason
        // may outlive the endpoint (the loop is already joined).
        for (self.conn_slots) |*slot| self.releaseLocalCloseReason(slot);
        self.allocator.free(self.conn_slots);
        self.conn_slots = &.{};
        self.allocator.free(self.accepted_server_cnxs);
        self.accepted_server_cnxs = &.{};
        self.allocator.free(self.relay_cnx_before);
        self.relay_cnx_before = &.{};
        // Any waiter node still parked at teardown (loop is already joined).
        var waiter_node = self.waiters_head;
        while (waiter_node) |node| {
            waiter_node = node.next;
            self.allocator.destroy(node);
        }
        self.waiters_head = null;
        self.waiters_tail = null;
        self.dead_cnxs_pending.deinit(self.allocator);
        self.allocator.free(self.incoming_batch.data);
        self.incoming_batch.data = &.{};
        self.socket.close(self.io_inst);
        if (self.wake_fd) |wfd| {
            pump.closeWakeFd(wfd);
            self.wake_fd = null;
            self.inbox.wake_fd = null;
        }
        c.iroh_picoquic_clear_raw_public_key(self.quic);
        c.picoquic_free(self.quic);
        freeServerAlpns(self);
        self.server_alpns.deinit(self.allocator);
        self.secret.deinit();
        self.allocator.destroy(self);
    }

    pub fn transport(self: *Endpoint) tr.Transport {
        return .{ .impl = self };
    }

    pub fn pubConnect(self: *Endpoint, peer: tr.NodeAddr) tr.Error!tr.Connection {
        var completion: Completion(ConnectResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .connect = .{ .peer = peer, .completion = &completion } }, &node);
        return completion.awaitResult(self.io_inst);
    }

    /// L6 T2-9: per-connection ALPN offer through the public transport seam.
    pub fn pubConnectWithAlpn(self: *Endpoint, peer: tr.NodeAddr, alpn_offer: []const []const u8) tr.Error!tr.Connection {
        var completion: Completion(ConnectResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .connect = .{ .peer = peer, .alpn_offer = alpn_offer, .completion = &completion } }, &node);
        return completion.awaitResult(self.io_inst);
    }
    pub fn pubAccept(self: *Endpoint) tr.Error!tr.Connection {
        var completion: Completion(AcceptResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .accept = .{ .completion = &completion } }, &node);
        return completion.awaitResult(self.io_inst);
    }
    pub fn pubLocalNodeId(self: *Endpoint) tr.NodeId {
        return self.node_id;
    }
    pub fn pubIo(self: *Endpoint) std.Io {
        return self.io_inst;
    }

    pub fn localAddress(self: *Endpoint) net.IpAddress {
        return self.local_address;
    }

    pub fn boundAddress(self: *Endpoint) net.IpAddress {
        return self.socket.address;
    }

    /// Factory cooperative-poll parity (`AnyEndpoint.pollOnce`).
    ///
    /// The greenfield endpoint's spawned actor loop already owns
    /// `pumpOutgoing`/`pumpIncoming`; callers must not drive those pumps.
    /// Protocol tests that loop on `pollOnce` (e.g. blobs-quic-interop after
    /// serve) still need a safe entry that yields the calling task so the
    /// actor can run — this is that yield, not a second pump.
    pub fn pollOnce(self: *Endpoint) tr.Error!void {
        // Brief awake sleep: avoid busy-spinning cooperative wait loops while
        // the actor loop continues pumping on its own task.
        std.Io.sleep(self.io_inst, .fromMilliseconds(1), .awake) catch {};
    }

    // =========================================================================
    // The event loop (the single owner of all mutable state)
    // =========================================================================

    fn run(self: *Endpoint) void {
        while (!self.stopping) {
            if (test_hooks_enabled) self.loop_rounds_for_test += 1;
            self.drainInbox();
            if (self.broken) {
                // Dead transport: keep processing commands (they fail fast or
                // clean up), but do not spin on a dead socket.
                std.Io.sleep(self.io_inst, .fromMilliseconds(10), .awake) catch {};
            } else if (test_hooks_enabled and self.test_fail_close_pump) {
                // L5 T2-27 test-only hold: while the close-pump failpoint is
                // armed, the loop's pumps are held too so a cnx whose immediate
                // close pump failed stays alive (with its retained reason) until
                // the test disarms the flag. Commands still drain above; the
                // pump-failure streak is untouched. Compiled out of release.
                std.Io.sleep(self.io_inst, .fromMilliseconds(1), .awake) catch {};
            } else {
                var failed = false;
                const relayed = self.pumpRelayIncoming() catch blk: {
                    failed = true;
                    break :blk false;
                };
                const sent = self.pumpOutgoing() catch blk: {
                    failed = true;
                    break :blk false;
                };
                _ = self.pumpIncoming(!sent and !relayed) catch blk: {
                    failed = true;
                    break :blk false;
                };
                if (failed) {
                    self.notePumpError();
                } else {
                    self.consecutive_pump_errors = 0;
                }
            }
            self.checkWaiters();
            // O2: reclaim terminal send/recv impls whose in-flight command/
            // completion/waiter count has dropped to zero. Loop-only; runs
            // after commands and waiters so a terminal transition observed in
            // this iteration is retirable now or on the next wake.
            self.sweepReclaimable();
            // FR3 §4.2: deactivate terminal connection records at this safe
            // loop boundary (after checkWaiters cleared pending_close and after
            // sweepReclaimable), never freeing the fixed wrapper slot.
            self.sweepTerminalConnections();
        }
        // FR3 §4.4 final drain: close submission and take the final inbox batch
        // in ONE critical section, then process that batch (no submitter can
        // join it). Any later submit observes closed-for-submission and
        // returns the stopped/neutral result without waiting.
        var node = self.inbox.closeAndTakeAll(self.io_inst);
        while (node) |current| {
            node = current.next;
            self.handleCommand(current.command);
        }
        // anything the drain parked is failed out as well.
        self.failAllWaiters(error.ConnectionLost);
        self.sweepTerminalConnections();
        // Publish stopped only after the final batch is processed and before
        // returning; no wrapper-slot or box-list mutation follows (§4.4).
        self.lifecycle.stopped.store(true, .release);
    }

    /// Pump failure bookkeeping: flips the endpoint broken after a sustained
    /// failure streak, failing all parked waiters instead of spinning silently
    /// on a dead socket.
    fn notePumpError(self: *Endpoint) void {
        self.consecutive_pump_errors += 1;
        if (self.consecutive_pump_errors >= pump_error_broken_threshold) {
            // Release: the router thread reads `broken` without the loop's
            // lock through `transport_contract.AnyEndpoint.isClosedOrClosing`.
            @atomicStore(bool, &self.broken, true, .release);
            self.failAllWaiters(error.ConnectionLost);
        }
    }

    /// FR3 R2: complete only the endpoint-level `.connect`/`.accept` waiters
    /// (cnx-bound waiters are swept per-connection by `closeConnImpl`).
    /// Used by `close_all_conns` so a parked dial/accept ends promptly when
    /// the endpoint closes, without disturbing live connections' waiters.
    fn failEndpointWaiters(self: *Endpoint, err: tr.Error) void {
        var node = self.waiters_head;
        while (node) |current| {
            const next = current.next;
            switch (current.waiter) {
                .connect => |*w| w.completion.complete(self.io_inst, err),
                .accept => |*w| w.completion.complete(self.io_inst, err),
                else => {},
            }
            if (current.waiter == .connect or current.waiter == .accept) {
                self.removeWaiterNode(current);
            }
            node = next;
        }
    }

    /// Complete every parked waiter with a terminal failure (used on shutdown
    /// and when the endpoint goes broken).
    fn failAllWaiters(self: *Endpoint, err: tr.Error) void {
        var node = self.waiters_head;
        while (node) |current| {
            node = current.next;
            switch (current.waiter) {
                .connect => |*w| w.completion.complete(self.io_inst, err),
                .accept => |*w| w.completion.complete(self.io_inst, err),
                .accept_bi => |*w| w.completion.complete(self.io_inst, err),
                .accept_uni => |*w| w.completion.complete(self.io_inst, err),
                .recv_read => |*w| {
                    if (stream_mod.loopRecvSlot(self, w.recv)) |slot| {
                        // B7: the same helper as every other loss path (keeps
                        // a recorded reset and a clean end).
                        noteRecvConnectionLost(slot);
                    }
                    w.completion.complete(self.io_inst, .degraded);
                },
                .send_stopped => |*w| {
                    var answer: ?StoppedResult = null;
                    if (stream_mod.loopSendSlot(self, w.send)) |slot| {
                        self.noteSendConnectionLost(slot);
                        answer = self.sendStoppedAnswer(slot);
                    }
                    w.completion.complete(self.io_inst, answer orelse error.ConnectionLost);
                },
            }
            self.removeWaiterNode(current);
        }
        self.waiters_head = null;
        self.waiters_tail = null;
        self.cnx_waiters.clearRetainingCapacity();
    }

    // ── L5 T3-7 waiter-node ownership (loop-only) ──────────────────────────

    /// Head of the per-cnx waiter list for `cnx` (null when none parked).
    fn cnxWaiterHead(self: *Endpoint, cnx: *c.picoquic_cnx_t) ?*WaiterNode {
        return self.cnx_waiters.get(cnx) orelse null;
    }

    /// Connection that owns a waiter's lookup/death lifetime (null for the
    /// endpoint-level `accept` waiter). Computed from the waiter itself so the
    /// index key and the sweep predicate agree.
    fn waiterOwnerCnx(self: *Endpoint, waiter: *const Waiter) ?*c.picoquic_cnx_t {
        return switch (waiter.*) {
            .connect => |w| w.cnx,
            .accept => null,
            .accept_bi => |w| w.cnx,
            .accept_uni => |w| w.cnx,
            .recv_read => |w| blk: {
                const slot = stream_mod.loopRecvSlot(self, w.recv) orelse break :blk null;
                break :blk slot.cnx;
            },
            .send_stopped => |w| w.cnx,
        };
    }

    /// Park a waiter: link it into the insertion-order all-list (checkWaiters)
    /// and, when it is connection-bound, into that connection's intrusive
    /// list plus the cnx index (so cnx-keyed lookups never scan other
    /// connections' waiters). Fails only on allocation (callers complete the
    /// waiter with error.OutOfMemory).
    fn parkWaiter(self: *Endpoint, waiter: Waiter) error{OutOfMemory}!void {
        const node = try self.allocator.create(WaiterNode);
        errdefer self.allocator.destroy(node);
        var w = waiter;
        const cnx = self.waiterOwnerCnx(&w);
        node.* = .{ .waiter = w, .cnx = cnx };
        if (cnx) |owner| {
            const gop = try self.cnx_waiters.getOrPut(self.allocator, owner);
            if (!gop.found_existing) gop.value_ptr.* = null;
            node.cnx_next = gop.value_ptr.*;
            if (node.cnx_next) |head| head.cnx_prev = node;
            gop.value_ptr.* = node;
        }
        node.prev = self.waiters_tail;
        if (self.waiters_tail) |tail| {
            tail.next = node;
        } else {
            self.waiters_head = node;
        }
        self.waiters_tail = node;
    }

    /// Unlink a waiter node from its connection's index list (and drop the
    /// index entry when the list empties), keeping it on the all-list. Used
    /// when a connect waiter's cnx dies: the waiter stays on the all-list for
    /// `checkWaiter` (Timeout timer for a silent death, ConnectionLost
    /// otherwise) but is no longer addressable by that (now freed) cnx
    /// pointer.
    fn unindexWaiterNode(self: *Endpoint, node: *WaiterNode) void {
        const cnx = node.cnx orelse return;
        if (self.cnx_waiters.getPtr(cnx)) |head_ptr| {
            if (node.cnx_prev) |p| {
                p.cnx_next = node.cnx_next;
            } else if (head_ptr.*) |head| {
                if (head == node) head_ptr.* = node.cnx_next;
            }
            if (node.cnx_next) |n| n.cnx_prev = node.cnx_prev;
            if (head_ptr.* == null) _ = self.cnx_waiters.remove(cnx);
        }
        node.cnx = null;
        node.cnx_prev = null;
        node.cnx_next = null;
    }

    /// Remove a waiter node from both lists, drop its cnx index entry and free
    /// it. The caller has already completed the waiter's completion.
    fn removeWaiterNode(self: *Endpoint, node: *WaiterNode) void {
        self.unindexWaiterNode(node);
        if (node.prev) |p| {
            p.next = node.next;
        } else if (self.waiters_head == node) {
            self.waiters_head = node.next;
        }
        if (node.next) |n| {
            n.prev = node.prev;
        } else if (self.waiters_tail == node) {
            self.waiters_tail = node.prev;
        }
        node.prev = null;
        node.next = null;
        self.allocator.destroy(node);
    }

    /// L5 test-only snapshot: parked waiter nodes on the all-list.
    fn parkedWaiterCount(self: *Endpoint) usize {
        var n: usize = 0;
        var node = self.waiters_head;
        while (node) |current| : (node = current.next) n += 1;
        return n;
    }

    fn drainInbox(self: *Endpoint) void {
        var node = self.inbox.takeAll(self.io_inst);
        while (node) |current| {
            node = current.next;
            self.handleCommand(current.command);
        }
    }

    fn handleCommand(self: *Endpoint, command: Command) void {
        switch (command) {
            .connect => |cmd| self.doConnect(cmd.peer, cmd.alpn_offer, cmd.completion),
            .accept => |cmd| {
                if (self.closing) {
                    cmd.completion.complete(self.io_inst, error.ConnectionLost);
                } else {
                    self.parkWaiter(.{ .accept = .{
                        .deadline_us = deadlineAfter(c.picoquic_current_time(), self.handshake_timeout_us),
                        .completion = cmd.completion,
                    } }) catch cmd.completion.complete(self.io_inst, error.OutOfMemory);
                }
            },
            .open_bi => |cmd| self.doOpenBi(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .accept_bi => |cmd| self.doParkStreamAccept(cmd.conn_slot_index, cmd.conn_generation, false, cmd.completion),
            .open_uni => |cmd| self.doOpenUni(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .accept_uni => |cmd| self.doParkStreamAccept(cmd.conn_slot_index, cmd.conn_generation, true, cmd.completion),
            .set_accept_timeout => |cmd| {
                if (self.liveConnection(cmd.conn_slot_index, cmd.conn_generation)) |conn| {
                    conn.accept_timeout_us = if (cmd.timeout_ns) |t|
                        (if (t <= 0) 0 else @intCast(@divTrunc(@as(u64, @intCast(t)) +| 999, 1000)))
                    else
                        0;
                }
                cmd.completion.complete(self.io_inst, {});
            },
            .poll_accept => |cmd| self.doPollAccept(cmd.completion),
            .poll_inbound_uni => |cmd| self.doPollInboundUni(cmd.conn_slot_index, cmd.conn_generation, cmd.buffer, cmd.completion),
            .selected_path => |cmd| self.doSelectedPath(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .connection_closed => |cmd| self.doConnectionClosed(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .remote_address => |cmd| self.doRemoteAddress(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .remote_node_id => |cmd| self.doRemoteNodeId(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .alpn => |cmd| self.doAlpn(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .connection_stats => |cmd| self.doConnectionStats(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .recv_reset_observed => |cmd| self.doRecvResetObserved(cmd.conn_slot_index, cmd.conn_generation, cmd.completion),
            .recv_slot_reclaimed => |cmd| self.doRecvSlotReclaimed(cmd.conn_slot_index, cmd.conn_generation, cmd.recv, cmd.completion),
            .ffi_acquire_close_read => |cmd| cmd.completion.complete(self.io_inst, self.doFfiAcquireCloseRead(cmd.conn_slot_index, cmd.conn_generation, cmd.record)),
            .ffi_read_close => |cmd| cmd.completion.complete(self.io_inst, self.doFfiReadClose(cmd.conn_slot_index, cmd.conn_generation, cmd.reason_buf)),
            .ffi_unlink_close_read => |cmd| {
                self.doFfiUnlinkCloseRead(cmd.conn_slot_index, cmd.conn_generation, cmd.record);
                cmd.completion.complete(self.io_inst, {});
            },
            .ffi_linked_box_count => |cmd| cmd.completion.complete(self.io_inst, self.doFfiLinkedBoxCount(cmd.conn_slot_index, cmd.conn_generation)),
            .fr3_active_count => |cmd| cmd.completion.complete(self.io_inst, self.activeRecordCountLoop()),
            .fr3_reason_bytes => |cmd| cmd.completion.complete(self.io_inst, self.outstandingReasonBytesLoop()),
            .fr3_native_count => |cmd| cmd.completion.complete(self.io_inst, self.nativeCnxCountLoop()),
            .fr3_accepted_count => |cmd| cmd.completion.complete(self.io_inst, self.acceptedServerCountLoop()),
            .fr3_released_check => |cmd| cmd.completion.complete(self.io_inst, self.releasedCheckLoop(cmd.conn_slot_index, cmd.conn_generation)),
            .fr3_remove_paths_for_test => |cmd| cmd.completion.complete(self.io_inst, self.removePathsLoop(cmd.conn_slot_index, cmd.conn_generation)),
            .fr3_install_detached_conn_for_test => |cmd| {
                if (self.claimConnSlot(cmd.cnx, std.mem.zeroes(key.NodeId))) |slot| {
                    cmd.completion.complete(self.io_inst, tr.Connection.bind(slot));
                } else {
                    cmd.completion.complete(self.io_inst, null);
                }
            },
            .fr3_mark_broken => |cmd| {
                // Release: paired with the router thread's acquire read.
                @atomicStore(bool, &self.broken, true, .release);
                cmd.completion.complete(self.io_inst, {});
            },
            .set_relay => |cmd| {
                if (self.broken) {
                    cmd.completion.complete(self.io_inst, error.ConnectionLost);
                } else {
                    self.relay = cmd.relay;
                    cmd.completion.complete(self.io_inst, {});
                }
            },
            .send_bytes => |cmd| self.doSendBytes(cmd.send, cmd.data, cmd.completion),
            .send_some => |cmd| self.doSendSome(cmd.send, cmd.data, cmd.max_held, cmd.completion),
            .send_fin => |cmd| self.doSendFin(cmd.send, cmd.completion),
            .send_reset => |cmd| {
                self.doSendReset(cmd.send, cmd.code);
                cmd.completion.complete(self.io_inst, {});
            },
            .send_stopped => |cmd| self.doSendStopped(cmd.send, cmd.completion),
            .recv_stop => |cmd| self.doRecvStop(cmd.recv, cmd.completion),
            .recv_read => |cmd| {
                const timeout_us = self.recvReadTimeoutUs(cmd.recv);
                const deadline_us = if (timeout_us == 0) no_deadline_us else deadlineAfter(c.picoquic_current_time(), timeout_us);
                self.parkWaiter(.{ .recv_read = .{
                    .recv = cmd.recv,
                    .dest = cmd.dest,
                    .deadline_us = deadline_us,
                    .completion = cmd.completion,
                } }) catch cmd.completion.complete(self.io_inst, .degraded);
            },
            .close_conn => |cmd| {
                self.doCloseConn(cmd.conn_slot_index, cmd.conn_generation, cmd.error_code, cmd.reason);
                cmd.completion.complete(self.io_inst, {});
            },
            .begin_close => |cmd| {
                // FR3 R2 (revised): sticky final close. Fail parked
                // endpoint-level connect/accept waiters promptly
                // (completion, not a timeout, ends them) and refuse every
                // later connect/accept. `stopping` is untouched: it ends
                // the loop and belongs to `shutdown` only.
                // Release: paired with the router thread's acquire read.
                @atomicStore(bool, &self.closing, true, .release);
                self.failEndpointWaiters(error.ConnectionLost);
                cmd.completion.complete(self.io_inst, {});
            },
            .close_all_conns => |cmd| {
                // FR3 R2 (revised): live-endpoint per-connection close
                // (main behaviour). It must NOT fail endpoint-level
                // waiters or poison the endpoint: parked calls keep
                // waiting for their normal outcome, and new calls work.
                // Final-close ending is `begin_close` above.
                // closeConnImpl is idempotent and never mutates stream/send/recv
                // slots, so a straight pass over the fixed connection table is
                // safe. Never-used slots (generation 0) are skipped.
                for (self.conn_slots) |*slot| {
                    if (slot.generation == 0 or slot.closed) continue;
                    self.closeConnImpl(slot, 0, "");
                }
                cmd.completion.complete(self.io_inst, {});
            },
            .set_alpns => |cmd| {
                if (self.stopping or self.lifecycle.stopped.load(.acquire)) {
                    cmd.completion.complete(self.io_inst, error.EndpointClosed);
                } else {
                    cmd.completion.complete(self.io_inst, replaceServerAlpns(self, cmd.alpns));
                }
            },
            .set_incoming_filter => |cmd| {
                self.incoming_filter = cmd.filter;
                cmd.completion.complete(self.io_inst, {});
            },
            .shutdown => |cmd| {
                self.stopping = true;
                self.failAllWaiters(error.ConnectionLost);
                cmd.completion.complete(self.io_inst, {});
            },
            .test_hook => |cmd| if (test_hooks_enabled) self.handleTestHook(cmd),
        }
    }

    /// L5 test-only: counters, cnx-keyed lookup probes (return the number of
    /// entries the lookup examined), retained close-reason view, failpoint.
    fn handleTestHook(self: *Endpoint, cmd: TestHookCommand) void {
        switch (cmd) {
            .snapshot => |completion| completion.complete(self.io_inst, .{
                .ingress_datagrams = self.test_ingress_datagrams,
                .ingress_max_len = self.test_ingress_max_len,
                .dropped_truncated = self.dropped_truncated_datagrams,
                .dropped_oversize = self.dropped_oversize_datagrams,
                .dropped_rejected = self.dropped_rejected_datagrams,
                .dropped_relay_no_peer = self.dropped_relay_no_peer,
                .dropped_relay_send_failed = self.dropped_relay_send_failed,
                .dropped_relay_no_entry = self.dropped_relay_no_entry,
                .relay_peer_entries = self.relay_peers.count(),
                .capacity_rejects = self.capacity_rejects,
                .consecutive_pump_errors = self.consecutive_pump_errors,
                .broken = self.broken,
                .close_reason_allocs = self.test_close_reason_allocs,
                .close_reason_frees = self.test_close_reason_frees,
                .waiters_parked = self.parkedWaiterCount(),
                .closed_backlog = blk: {
                    var n: usize = 0;
                    for (self.conn_slots) |*conn| {
                        if (conn.pending_accept and conn.remote_closed) n += 1;
                    }
                    break :blk n;
                },
                .buffered_streams = blk: {
                    var n: usize = 0;
                    for (self.streams.items) |stream| {
                        if ((stream.used or stream.tail_owner != null) and stream.recvq.buffered != 0) n += 1;
                    }
                    break :blk n;
                },
                .buffered_bytes = blk: {
                    var n: usize = 0;
                    for (self.streams.items) |stream| {
                        if (stream.used or stream.tail_owner != null) n += stream.recvq.buffered;
                    }
                    break :blk n;
                },
                .pending_closed = blk: {
                    for (self.conn_slots) |*conn| {
                        if (conn.pending_accept and conn.remote_closed) break :blk true;
                    }
                    break :blk false;
                },
                .finished_tails = blk: {
                    var n: usize = 0;
                    for (self.streams.items) |stream| {
                        if (stream.used and stream.fin and stream.recvq.buffered != 0) n += 1;
                    }
                    break :blk n;
                },
            }),
            .reset_counters => |completion| {
                self.test_ingress_datagrams = 0;
                self.test_ingress_max_len = 0;
                self.test_visit_count = 0;
                self.test_close_reason_allocs = 0;
                self.test_close_reason_frees = 0;
                self.dropped_truncated_datagrams = 0;
                self.dropped_oversize_datagrams = 0;
                self.dropped_rejected_datagrams = 0;
                self.dropped_relay_no_peer = 0;
                self.dropped_relay_send_failed = 0;
                self.dropped_relay_no_entry = 0;
                self.capacity_rejects = 0;
                completion.complete(self.io_inst, {});
            },
            .probe_complete_connect => |p| {
                self.test_visit_count = 0;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| self.completeConnectIfWaiting(cnx);
                }
                p.completion.complete(self.io_inst, self.test_visit_count);
            },
            .probe_sweep_waiters => |p| {
                self.test_visit_count = 0;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| self.sweepCnxWaiters(cnx);
                }
                p.completion.complete(self.io_inst, self.test_visit_count);
            },
            .probe_relay_peer_for => |p| {
                self.test_visit_count = 0;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| _ = self.relayPeerFor(cnx);
                }
                p.completion.complete(self.io_inst, self.test_visit_count);
            },
            .probe_remember_relay_peer => |p| {
                self.test_visit_count = 0;
                var oom = false;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| {
                        self.rememberRelayPeer(cnx, p.peer) catch {
                            oom = true;
                        };
                    }
                }
                p.completion.complete(self.io_inst, if (oom) std.math.maxInt(usize) else self.test_visit_count);
            },
            .probe_forget_relay_peer => |p| {
                self.test_visit_count = 0;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| self.forgetRelayPeer(cnx);
                }
                p.completion.complete(self.io_inst, self.test_visit_count);
            },
            .probe_bind_relay_incoming => |p| {
                self.test_visit_count = 0;
                var peer: ?key.NodeId = null;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| {
                        self.bindRelayIncoming(cnx, p.peer, false);
                        peer = self.relayPeerFor(cnx);
                    }
                }
                p.completion.complete(self.io_inst, peer);
            },
            .probe_relay_peer_value => |p| {
                var peer: ?key.NodeId = null;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| peer = self.relayPeerFor(cnx);
                }
                p.completion.complete(self.io_inst, peer);
            },
            .probe_local_cnxid => |p| {
                var result: ?LocalCnxidProbe = null;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| {
                        const cid = c.picoquic_get_local_cnxid(cnx);
                        var out = LocalCnxidProbe{};
                        out.id_len = cid.id_len;
                        if (cid.id_len < out.id.len) @memcpy(out.id[0..cid.id_len], cid.id[0..cid.id_len]);
                        result = out;
                    }
                }
                p.completion.complete(self.io_inst, result);
            },
            .probe_relay_reset_secret => |p| {
                var result: ?[16]u8 = null;
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    if (conn.cnx) |cnx| {
                        var secret: [16]u8 = undefined;
                        if (c.iroh_picoquic_test_cnx_reset_secret(cnx, &secret) == 0) result = secret;
                    }
                }
                p.completion.complete(self.io_inst, result);
            },
            .inspect_close_reason => |p| {
                var result: CloseReasonInspection = .{};
                if (self.slotByIdentity(p.slot_index, p.generation)) |conn| {
                    result.slot_generation_matches = true;
                    if (conn.cnx) |cnx| result.cnx_present = self.cnxPresent(cnx);
                    if (conn.local_close_reason) |retained| {
                        result.retained_len = retained.len;
                        const n = @min(retained.len, p.out.len);
                        if (n != 0) @memcpy(p.out[0..n], retained[0..n]);
                        result.copied = n;
                    }
                }
                p.completion.complete(self.io_inst, result);
            },
            .set_fail_close_pump => |p| {
                self.test_fail_close_pump = p.fail;
                p.completion.complete(self.io_inst, {});
            },
            .set_fail_recv_stop => |p| {
                self.test_fail_recv_stop = p.fail;
                p.completion.complete(self.io_inst, {});
            },
            .loop_rounds => |p| p.completion.complete(self.io_inst, self.loop_rounds_for_test),
            .stop_then_close => |p| {
                var stop_completion: Completion(VoidResult) = .{};
                self.doRecvStop(p.recv, &stop_completion);
                if (stop_completion.result) |_| {
                    self.doCloseConn(p.conn_slot_index, p.conn_generation, 0, "");
                    p.completion.complete(self.io_inst, {});
                } else |err| {
                    p.completion.complete(self.io_inst, err);
                }
            },
            .set_recv_read_deadline => |p| {
                const deadline = deadlineAfter(c.picoquic_current_time(), p.delta_us);
                var n: usize = 0;
                var node = self.waiters_head;
                while (node) |current| : (node = current.next) {
                    switch (current.waiter) {
                        .recv_read => |*w| {
                            w.deadline_us = deadline;
                            n += 1;
                        },
                        else => {},
                    }
                }
                p.completion.complete(self.io_inst, n);
            },
            .stream_released => |p| {
                var released = false;
                if (stream_mod.loopRecvSlot(self, p.recv)) |slot| {
                    if (slot.cnx) |cnx| {
                        for (self.streams.items) |stream| {
                            if (stream.cnx == cnx and stream.id == slot.stream_id and stream.released) {
                                released = true;
                                break;
                            }
                        }
                    }
                }
                p.completion.complete(self.io_inst, released);
            },
            .stop_then_unhold => |p| {
                var stop_completion: Completion(VoidResult) = .{};
                self.doRecvStop(p.recv, &stop_completion);
                self.test_fail_close_pump = false;
                p.completion.complete(self.io_inst, stop_completion.result);
            },
            .stop_sending_with_code => |p| {
                const slot = stream_mod.loopRecvSlot(self, p.recv) orelse {
                    p.completion.complete(self.io_inst, {});
                    return;
                };
                const cnx = slot.cnx orelse {
                    p.completion.complete(self.io_inst, {});
                    return;
                };
                if (!self.broken) {
                    const stop_ret = c.picoquic_stop_sending(cnx, slot.stream_id, p.code);
                    self.reinstallStreamCtx(cnx, slot.stream_id);
                    if (stop_ret == 0) _ = self.pumpOutgoing() catch {};
                }
                p.completion.complete(self.io_inst, {});
            },
            .stop_sending_frame => |p| {
                const slot = stream_mod.loopRecvSlot(self, p.recv) orelse {
                    p.completion.complete(self.io_inst, {});
                    return;
                };
                const cnx = slot.cnx orelse {
                    p.completion.complete(self.io_inst, {});
                    return;
                };
                if (!self.broken) {
                    var frame: [17]u8 = undefined;
                    frame[0] = 0x05; // STOP_SENDING frame type
                    var n: usize = 1;
                    n += encodeTestQuicVarint(frame[n..], p.stream_id);
                    n += encodeTestQuicVarint(frame[n..], p.code);
                    if (c.picoquic_queue_misc_frame(cnx, frame[0..n].ptr, n, 0, c.picoquic_packet_context_application) == 0) {
                        _ = self.pumpOutgoing() catch {};
                    }
                }
                p.completion.complete(self.io_inst, {});
            },
            .observed_address_frame => |p| {
                const slot = stream_mod.loopSendSlot(self, p.send) orelse {
                    p.completion.complete(self.io_inst, error.NotConnected);
                    return;
                };
                const cnx = slot.cnx orelse {
                    p.completion.complete(self.io_inst, error.ConnectionLost);
                    return;
                };
                if (!self.broken) {
                    var frame: [32]u8 = undefined;
                    var n: usize = 0;
                    n += encodeTestQuicVarint(frame[n..], p.ftype);
                    n += encodeTestQuicVarint(frame[n..], p.sequence);
                    @memcpy(frame[n..][0..p.addr.len], p.addr);
                    n += p.addr.len;
                    frame[n] = @intCast(p.port >> 8);
                    frame[n + 1] = @intCast(p.port & 0xff);
                    n += 2;
                    if (c.picoquic_queue_misc_frame(cnx, frame[0..n].ptr, n, 0, c.picoquic_packet_context_application) == 0) {
                        // The stream data follows the misc frame in the same
                        // packet: doSendSome adds it and pumps once.
                        var sent: Completion(SendSomeResult) = .{};
                        self.doSendSome(p.send, p.data, p.data.len, &sent);
                        const took = sent.result catch |err| {
                            p.completion.complete(self.io_inst, err);
                            return;
                        };
                        _ = took;
                        p.completion.complete(self.io_inst, {});
                        return;
                    }
                }
                p.completion.complete(self.io_inst, {});
            },
            .send_acked => |p| {
                var acked = false;
                if (self.slotByIdentity(p.conn_slot_index, p.conn_generation)) |conn| {
                    if (conn.cnx) |cnx| {
                        if (!self.broken) acked = c.iroh_picoquic_stream_send_acked(cnx, p.stream_id) != 0;
                    }
                }
                p.completion.complete(self.io_inst, acked);
            },
        }
    }

    fn checkWaiters(self: *Endpoint) void {
        // Resolve engine deaths first (never from inside an arm).
        self.resolveDeadCnxs();
        const now = c.picoquic_current_time();
        // L5 T3-7: the per-pass readiness/deadline walk still visits every
        // parked waiter (insertion order); only the cnx-keyed lookups below
        // are indexed.
        var node = self.waiters_head;
        while (node) |current| {
            const next = current.next;
            if (self.checkWaiter(&current.waiter, now)) {
                self.removeWaiterNode(current);
            }
            node = next;
        }
        // Arms can trigger more deaths (delete-time callback): resolve again.
        self.resolveDeadCnxs();
        // Deferred connection close requested by a timeout arm (safe here —
        // the waiter iteration is done; closeConnImpl sweeps this cnx's
        // remaining waiters).
        if (self.pending_close) |conn| {
            self.pending_close = null;
            self.closeConnImpl(conn, 0, "");
        }
    }

    /// Complete a client connect waiter the moment picoquic reports ready.
    ///
    /// checkWaiter only observes `state_ready` on a later pump, after
    /// `resolveDeadCnxs`. The alpn-negotiation projection (and iroh's own
    /// `connect_multiple_alpn_negotiated`) accepts then immediately
    /// application-closes; on a 1-CPU pin that close is processed in the same
    /// receive batch as ready, `cnx_dead` is set, and the waiter times out
    /// even though both sides reached ready (measured: ready cb
    /// state=14, then app_close, then `connect-timeout cnx-dead`).
    ///
    /// L5 T3-7: the lookup is the per-cnx index — only this connection's
    /// parked waiters are examined.
    fn completeConnectIfWaiting(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        var node = self.cnxWaiterHead(cnx);
        while (node) |current| {
            const next = current.cnx_next;
            if (test_hooks_enabled) self.test_visit_count += 1;
            switch (current.waiter) {
                .connect => |*w| {
                    if (!w.cnx_dead and w.cnx == cnx and w.pending_error == null) {
                        if (self.handOffConnection(cnx, false, false)) |conn| {
                            w.completion.complete(self.io_inst, conn);
                            self.removeWaiterNode(current);
                            return;
                        } else |err| {
                            // Never delete/clean the cnx inside picoquic's
                            // incoming-packet callback; record the failure and
                            // let checkWaiter finish it after the pump returns.
                            w.pending_error = err;
                            return;
                        }
                    }
                },
                else => {},
            }
            node = next;
        }
    }

    /// Returns true when the waiter completed (and may be dropped).
    fn checkWaiter(self: *Endpoint, waiter: *Waiter, now_us: u64) bool {
        if (self.broken) {
            switch (waiter.*) {
                .connect => |*w| w.completion.complete(self.io_inst, error.ConnectionLost),
                .accept => |*w| w.completion.complete(self.io_inst, error.ConnectionLost),
                .accept_bi => |*w| w.completion.complete(self.io_inst, error.ConnectionLost),
                .accept_uni => |*w| w.completion.complete(self.io_inst, error.ConnectionLost),
                .recv_read => |*w| {
                    if (stream_mod.loopRecvSlot(self, w.recv)) |slot| {
                        noteRecvConnectionLost(slot);
                    }
                    w.completion.complete(self.io_inst, .degraded);
                },
                .send_stopped => |*w| {
                    var answer: ?StoppedResult = null;
                    if (stream_mod.loopSendSlot(self, w.send)) |slot| {
                        self.noteSendConnectionLost(slot);
                        answer = self.sendStoppedAnswer(slot);
                    }
                    w.completion.complete(self.io_inst, answer orelse error.ConnectionLost);
                },
            }
            return true;
        }
        switch (waiter.*) {
            .connect => |*w| {
                if (w.pending_error) |pending_err| {
                    // Handoff failed in the ready callback (P4 full-table path):
                    // clean the cnx here, outside picoquic's packet decode.
                    if (!w.cnx_dead) {
                        self.reclaimConnection(w.cnx);
                        if (self.cnxPresent(w.cnx)) self.guardedDeleteCnx(w.cnx);
                    }
                    w.completion.complete(self.io_inst, pending_err);
                    return true;
                }
                if (!w.cnx_dead) {
                    const st = c.picoquic_get_cnx_state(w.cnx);
                    if (st == c.picoquic_state_ready) {
                        w.completion.complete(self.io_inst, self.handOffConnection(w.cnx, false, true));
                        return true;
                    }
                    if (now_us >= w.deadline_us) {
                        self.reclaimConnection(w.cnx);
                        self.guardedDeleteCnx(w.cnx);
                        w.completion.complete(self.io_inst, error.Timeout);
                        return true;
                    }
                    return false;
                }
                // The cnx died during the handshake. If picoquic's own
                // idle/handshake timer ended it, nobody answered: keep the
                // waiter as a pure timer and report Timeout at the handshake
                // deadline (any handshake time). Otherwise the peer refused
                // it or the connection broke (CONNECTION_CLOSE in an Initial
                // or Handshake packet, a TLS alert included): end the dial at
                // once, as noq does.
                if (w.cnx_dead_silent) {
                    if (now_us >= w.deadline_us) {
                        w.completion.complete(self.io_inst, error.Timeout);
                        return true;
                    }
                    return false;
                }
                w.completion.complete(self.io_inst, error.ConnectionLost);
                return true;
            },
            .accept => |*w| {
                if (self.takePendingAccept()) |conn| {
                    w.completion.complete(self.io_inst, conn);
                    return true;
                }
                if (self.firstReadyServerCnx()) |cnx| {
                    w.completion.complete(self.io_inst, self.handOffConnection(cnx, true, true));
                    return true;
                }
                if (now_us >= w.deadline_us) {
                    w.completion.complete(self.io_inst, error.Timeout);
                    return true;
                }
                return false;
            },
            .accept_bi => |*w| {
                if (self.findStreamHandoff(w.cnx, false)) |handoff| {
                    switch (handoff) {
                        .reset => w.completion.complete(self.io_inst, error.StreamReset),
                        .stream => |stream| w.completion.complete(self.io_inst, self.makeBiStream(w.cnx, stream.id, stream)),
                    }
                    return true;
                }
                if (now_us >= w.deadline_us) {
                    w.completion.complete(self.io_inst, error.Timeout);
                    return true;
                }
                return false;
            },
            .accept_uni => |*w| {
                if (self.findStreamHandoff(w.cnx, true)) |handoff| {
                    switch (handoff) {
                        .reset => w.completion.complete(self.io_inst, error.StreamReset),
                        .stream => |stream| w.completion.complete(self.io_inst, self.makeUniRecv(w.cnx, stream)),
                    }
                    return true;
                }
                if (now_us >= w.deadline_us) {
                    w.completion.complete(self.io_inst, error.Timeout);
                    return true;
                }
                return false;
            },
            .recv_read => |*w| {
                const slot = stream_mod.loopRecvSlot(self, w.recv) orelse {
                    // Stale/reclaimed/reused token under the waiter: ReadFailed.
                    w.completion.complete(self.io_inst, .degraded);
                    return true;
                };
                // A successful local stop() decides the waiting read first
                // (queue, reset and deadline are not looked at): the waiting
                // read gets the same answer the next read gets, EndOfStream.
                // A reset seen BEFORE the stop never sets `stopped` (it
                // terminalized `used`), so it stays a failure, as noq does.
                if (slot.stopped.load(.monotonic)) {
                    w.completion.complete(self.io_inst, .eof);
                    return true;
                }
                if (!slot.used.load(.monotonic)) {
                    // Reclaimed under the reader (connection closed, EOF or
                    // peer reset observed): ReadFailed now, not at deadline.
                    // Record why when the cause is loss: a peer reset already
                    // recorded pending_kind = 1 stays, a clean FIN reads as
                    // eof, and an earlier timeout gives way to the loss.
                    noteRecvConnectionLost(slot);
                    w.completion.complete(self.io_inst, .degraded);
                    return true;
                }
                if (slot.tail) |tail| {
                    if (!tail.reset and tail.recvq.buffered != 0) {
                        const n = tail.recvq.takeInto(self.allocator, w.dest);
                        if (tail.recvq.buffered == 0 and tail.fin and !tail.reset) {
                            // Final bytes drained with FIN present: settle the
                            // end with these bytes before releasing the slot.
                            slot.fin_read.store(true, .release);
                            slot.used.store(false, .release);
                            slot.tail = null;
                            w.completion.complete(self.io_inst, .{ .data_end = n });
                            self.dropTailOwner(tail);
                        } else {
                            w.completion.complete(self.io_inst, .{ .data = n });
                        }
                    } else {
                        // Clean end ONLY when the peer's FIN arrived and the
                        // queue is drained; a reset wins over a FIN.
                        const clean = tail.fin and !tail.reset;
                        if (clean) {
                            slot.fin_read.store(true, .release);
                        } else if (slot.pending_kind.load(.monotonic) == 0) {
                            slot.pending_kind.store(1, .monotonic);
                        }
                        slot.used.store(false, .release);
                        slot.tail = null;
                        w.completion.complete(self.io_inst, if (clean) .eof else .degraded);
                        self.dropTailOwner(tail);
                    }
                    return true;
                }
                const cnx = slot.cnx orelse {
                    slot.pending_kind.store(2, .monotonic);
                    w.completion.complete(self.io_inst, .degraded);
                    return true;
                };
                const stream_id = slot.stream_id;
                if (self.findStream(cnx, stream_id)) |stream| {
                    if (stream.reset) {
                        // B7: reason first, then the terminal flag.
                        slot.pending_kind.store(1, .monotonic);
                        slot.used.store(false, .release);
                        w.completion.complete(self.io_inst, .degraded);
                        return true;
                    }
                    if (stream.recvq.buffered > 0) {
                        // Incremental fill: copy into the caller's destination.
                        const n = stream.recvq.takeInto(self.allocator, w.dest);
                        if (stream.recvq.buffered == 0 and stream.fin and !stream.reset) {
                            // Final bytes drained with FIN present: settle the
                            // end with these bytes before releasing the slot.
                            slot.fin_read.store(true, .release);
                            slot.used.store(false, .release);
                            w.completion.complete(self.io_inst, .{ .data_end = n });
                            return true;
                        }
                        if (stream.recvq.buffered < stream_receive_window / 2 and !stream.fin) {
                            // Slide the flow-control window as the reader
                            // drains: the frame
                            // grants engine_consumed + window — a monotonic
                            // 16 MiB sliding window; the connection MAX_DATA
                            // it also emits stays below the transport-param
                            // credit, so the peer ignores it (monotonic).
                            // Best-effort: a closing/discarded stream rejects
                            // the update and needs no more credit.
                            _ = c.picoquic_open_flow_control(cnx, stream_id, stream_receive_window);
                        }
                        w.completion.complete(self.io_inst, .{ .data = n });
                        return true;
                    }
                    if (stream.fin) {
                        // Clean FIN end observed: mark it before releasing the
                        // recv half so the sweep can reclaim its slot
                        // (tombstone preserved, re-reads stay EndOfStream).
                        slot.fin_read.store(true, .release);
                        slot.used.store(false, .release);
                        w.completion.complete(self.io_inst, .eof);
                        return true;
                    }
                }
                if (now_us >= w.deadline_us) {
                    // The wait limit set by `RecvStream.setTimeout` ran out.
                    // This is NOT a broken stream: the reader gets ReadFailed
                    // (the std.Io.Reader interface can only say that),
                    // `pendingFailure()` reports Timeout, the connection stays
                    // open and the stream stays usable — the next read parks
                    // again and continues where this one stopped.
                    slot.pending_kind.store(3, .monotonic);
                    w.completion.complete(self.io_inst, .timeout);
                    return true;
                }
                return false;
            },
            .send_stopped => |*w| {
                const slot = stream_mod.loopSendSlot(self, w.send) orelse {
                    // Stale/reclaimed/reused token under the waiter.
                    w.completion.complete(self.io_inst, error.NotConnected);
                    return true;
                };
                if (self.sendStoppedAnswer(slot)) |answer| {
                    w.completion.complete(self.io_inst, answer);
                    return true;
                }
                if (now_us >= w.deadline_us) {
                    // The wait limit set by `SendStream.setTimeout` ran out:
                    // the stream stays usable and the call may be repeated.
                    w.completion.complete(self.io_inst, error.Timeout);
                    return true;
                }
                return false;
            },
        }
    }

    // =========================================================================
    // Command bodies (loop-only)
    // =========================================================================

    fn doConnect(self: *Endpoint, peer: tr.NodeAddr, alpn_offer: []const []const u8, completion: *Completion(ConnectResult)) void {
        if (self.closing) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        if (self.broken) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        // L6 T1-3: the endpoint-level expected_peer pin applies to outbound
        // dials (base dropped the option entirely).
        if (self.expected_peer) |expected| {
            if (!expected.eql(peer.id)) {
                completion.complete(self.io_inst, error.ExpectedPeerMismatch);
                return;
            }
        }
        const first_ip = self.firstCompatibleIpAddr(peer);
        const relay_available = self.relay != null and peer.firstRelayUrl() != null;
        const initial_addr = first_ip orelse if (relay_available) magicsock.relayAddress() else {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        const expected_public = peer.id.toBytes();

        var peer_addr = sockaddrFromIp(initial_addr);
        const zero_cid: c.picoquic_connection_id_t = .{ .id = [_]u8{0} ** 20, .id_len = 0 };
        // Keep computing/decoding the synthetic name (rpk pin input) but do
        // not put it on the ClientHello — rustls enable_sni=false.
        const sni = tls_name.serverName(peer.id);
        var sni_z: [tls_name.encoded_name_len + 1]u8 = undefined;
        @memcpy(sni_z[0..tls_name.encoded_name_len], &sni);
        sni_z[tls_name.encoded_name_len] = 0;
        var decoded_pin: [32]u8 = undefined;
        if (c.iroh_decode_iroh_sni(sni_z[0..tls_name.encoded_name_len :0].ptr, &decoded_pin) != 0 or
            !std.mem.eql(u8, &decoded_pin, &expected_public))
        {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        // FR1 R4: offer the COMPLETE ALPN list in the ClientHello for both a
        // per-dial offer and the configured multi-ALPN set.
        //  * Validate loudly: an offer beyond the bounded capacity, or with an
        //    empty/oversize entry, is rejected (`error.InvalidAlpn`) — never
        //    silently truncated or skipped.
        //  * Copy the list into a per-cnx owned offer and register it BEFORE
        //    start_client_cnx. The linked picoquic seeds alpn_vec[0] from
        //    cnx->alpn (the primed primary keeps the proven ClientHello path)
        //    and ALWAYS invokes `request_alpn_list` (in-tree fork delta,
        //    picoquic_initialize_tls_stream), where the callback appends the
        //    remaining entries from this per-cnx offer. Owning the list per cnx
        //    makes Retry reinitialization (picoquic_reset_cnx →
        //    picoquic_initialize_tls_stream) re-append the same list and keeps
        //    concurrent dials from overwriting each other's offer.
        const listed: []const []const u8 = if (alpn_offer.len > 0)
            alpn_offer
        else if (self.server_alpns.items.len > 0)
            self.server_alpns.items
        else
            &.{self.alpn};
        if (listed.len == 0 or listed.len > max_offered_alpns) {
            completion.complete(self.io_inst, error.InvalidAlpn);
            return;
        }
        for (listed) |a| {
            if (a.len == 0 or a.len > max_alpn_len) {
                completion.complete(self.io_inst, error.InvalidAlpn);
                return;
            }
        }
        const offer = self.allocator.create(ClientAlpnOffer) catch {
            completion.complete(self.io_inst, error.OutOfMemory);
            return;
        };
        offer.* = .{};
        for (listed, 0..) |a, i| {
            @memcpy(offer.storage[i][0..a.len], a);
            offer.storage[i][a.len] = 0;
            offer.count += 1;
        }
        const cnx = c.picoquic_create_cnx(self.quic, zero_cid, zero_cid, @ptrCast(&peer_addr), c.picoquic_current_time(), c.PICOQUIC_V1_VERSION, null, @ptrCast(&offer.storage[0]), 1) orelse {
            self.allocator.destroy(offer);
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        };
        // Register before start_client_cnx: the ClientHello is built
        // synchronously inside it through the request_alpn_list callback.
        self.client_alpn_offers.put(self.allocator, cnx, offer) catch {
            self.allocator.destroy(offer);
            self.guardedDeleteCnx(cnx);
            completion.complete(self.io_inst, error.OutOfMemory);
            return;
        };
        // B6: reserve the death-note room now, when this dial's connection is
        // made, so `noteCnxDead` never needs memory for it (a failed append
        // would strand a no-limit waiter on a dead cnx).
        self.reserveDeadCnxNotes() catch {
            self.forgetClientAlpnOffer(cnx);
            self.guardedDeleteCnx(cnx);
            completion.complete(self.io_inst, error.OutOfMemory);
            return;
        };
        if (relay_available) {
            self.rememberRelayPeer(cnx, peer.id) catch {
                self.guardedDeleteCnx(cnx);
                completion.complete(self.io_inst, error.OutOfMemory);
                return;
            };
        }
        if (c.iroh_picoquic_set_cnx_expected_peer(cnx, &expected_public) != 0) {
            self.guardedDeleteCnx(cnx);
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        c.picoquic_enable_path_callbacks(cnx, 1);
        self.enableKeepAlive(cnx);
        if (c.picoquic_start_client_cnx(cnx) != 0) {
            self.guardedDeleteCnx(cnx);
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        self.parkWaiter(.{ .connect = .{
            .cnx = cnx,
            .deadline_us = deadlineAfter(c.picoquic_current_time(), self.handshake_timeout_us),
            .completion = completion,
        } }) catch {
            self.guardedDeleteCnx(cnx);
            completion.complete(self.io_inst, error.OutOfMemory);
        };
    }

    fn doSelectedPath(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(SelectedPathResult)) void {
        if (self.broken) {
            completion.complete(self.io_inst, null);
            return;
        }
        const conn = self.slotByIdentity(slot_index, generation) orelse {
            completion.complete(self.io_inst, null);
            return;
        };
        if (conn.closed) {
            completion.complete(self.io_inst, null);
            return;
        }
        if (conn.remote_closed) {
            // `noteCnxDead` retained the last path while the native cnx was
            // valid. Do not dereference its now-invalid pointer.
            completion.complete(self.io_inst, conn.selected_path);
            return;
        }
        const cnx = conn.cnx orelse {
            completion.complete(self.io_inst, null);
            return;
        };
        // relay_peers is routing metadata: a direct connection can retain a
        // relay fallback. The selected path instead follows picoquic's live
        // default route, which is the route packets currently use.
        const selected = selectedPathFor(cnx);
        conn.selected_path = selected;
        completion.complete(self.io_inst, selected);
    }

    fn doOpenBi(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(OpenBiResult)) void {
        if (self.broken) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        const conn = self.liveConnection(slot_index, generation) orelse {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        const stream_id = self.reserveLocalStreamId(conn, false) orelse {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        };
        completion.complete(self.io_inst, self.makeBiStream(conn.cnx.?, stream_id, null));
    }

    fn doOpenUni(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(OpenUniResult)) void {
        if (self.broken) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        const conn = self.liveConnection(slot_index, generation) orelse {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        const stream_id = self.reserveLocalStreamId(conn, true) orelse {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        };
        const send = self.makeSendImpl(conn.cnx.?, stream_id) orelse {
            completion.complete(self.io_inst, error.OutOfMemory);
            return;
        };
        const stream: tr.SendStream = .bind(send);
        completion.complete(self.io_inst, stream);
    }

    fn doPollAccept(self: *Endpoint, completion: *Completion(PollAcceptResult)) void {
        if (self.closing) {
            completion.complete(self.io_inst, null);
            return;
        }
        if (self.broken) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        if (self.takePendingAccept()) |conn| {
            completion.complete(self.io_inst, @as(?tr.Connection, conn));
            return;
        }
        if (self.firstReadyServerCnx()) |cnx| {
            const conn = self.handOffConnection(cnx, true, true) catch |err| {
                completion.complete(self.io_inst, err);
                return;
            };
            completion.complete(self.io_inst, @as(?tr.Connection, conn));
            return;
        }
        completion.complete(self.io_inst, null);
    }

    fn doConnectionClosed(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(bool)) void {
        if (self.broken) {
            completion.complete(self.io_inst, true);
            return;
        }
        const slot = self.slotByIdentity(slot_index, generation) orelse {
            completion.complete(self.io_inst, true);
            return;
        };
        completion.complete(self.io_inst, slot.closed or slot.remote_closed or !slot.active);
    }

    fn doRemoteAddress(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(RemoteAddressResult)) void {
        if (self.broken) {
            completion.complete(self.io_inst, null);
            return;
        }
        const conn = self.liveConnection(slot_index, generation) orelse {
            completion.complete(self.io_inst, null);
            return;
        };
        const cnx = conn.cnx orelse {
            completion.complete(self.io_inst, null);
            return;
        };
        completion.complete(self.io_inst, currentPeerAddress(cnx));
    }

    fn doRemoteNodeId(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(NodeIdResult)) void {
        if (self.broken) {
            completion.complete(self.io_inst, std.mem.zeroes(NodeIdResult));
            return;
        }
        const slot = self.slotByIdentity(slot_index, generation) orelse {
            completion.complete(self.io_inst, std.mem.zeroes(NodeIdResult));
            return;
        };
        completion.complete(self.io_inst, slot.remote);
    }

    /// FR3c: copy the bounded retained ALPN into a by-value snapshot on the
    /// loop before completing; the caller's result never aliases reusable slot
    /// storage, so a later rebind cannot change bytes already handed out.
    fn doAlpn(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(AlpnResult)) void {
        if (self.broken) {
            completion.complete(self.io_inst, null);
            return;
        }
        const slot = self.slotByIdentity(slot_index, generation) orelse {
            completion.complete(self.io_inst, null);
            return;
        };
        if (slot.alpn_len == 0) {
            completion.complete(self.io_inst, null);
            return;
        }
        completion.complete(self.io_inst, tr.Connection.Alpn.fromSlice(slot.alpn_storage[0..slot.alpn_len]));
    }

    /// L5 T2-26: real loop-owned observations. Every populated field comes
    /// from a public picoquic getter / default-path quality snapshot read on
    /// the actor loop (never a caller-thread C dereference, never a constant).
    /// Stale/closed/broken/stopped handles return the documented neutral `.{}`
    /// without touching picoquic state.
    fn doConnectionStats(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(StatsResult)) void {
        if (self.broken) {
            completion.complete(self.io_inst, .{});
            return;
        }
        const slot = self.slotByIdentity(slot_index, generation) orelse {
            completion.complete(self.io_inst, .{});
            return;
        };
        if (slot.closed or slot.remote_closed) {
            completion.complete(self.io_inst, .{});
            return;
        }
        const cnx = slot.cnx orelse {
            completion.complete(self.io_inst, .{});
            return;
        };
        // The default-path getters dereference path[0]; an absent path is the
        // documented neutral result (never a C dereference).
        if (c.iroh_picoquic_has_default_path(cnx) == 0) {
            completion.complete(self.io_inst, .{});
            return;
        }
        completion.complete(self.io_inst, loopConnectionStats(cnx));
    }

    /// picoquic path-quality snapshot -> contract stats. picoquic reports the
    /// path RTT fields in MICROSECONDS; the contract is nanoseconds, converted
    /// exactly once here (x 1000). Fields the contract carries but public
    /// picoquic has no getter for stay at their documented neutral value:
    ///   path_mtu: null (no public getter)
    ///   congestion_controller: .unknown (no public getter)
    ///   app_limited_acks / abandoned_recv_bytes / pto_events / retransmits /
    ///   cc_limited: 0 (no public getter; picoquic keeps them cnx-internal)
    /// Populated from real counters: smoothed/latest RTT, congestion window,
    /// pacing rate, bytes in flight (bytes_in_transit), spurious congestion
    /// events (spurious_losses), handshake_confirmed (state == ready).
    fn loopConnectionStats(cnx: *c.picoquic_cnx_t) StatsResult {
        var quality: c.picoquic_path_quality_t = std.mem.zeroes(c.picoquic_path_quality_t);
        c.picoquic_get_default_path_quality(cnx, &quality);
        const max_us: u64 = @intCast(@divTrunc(std.math.maxInt(i64), @as(i64, std.time.ns_per_us)));
        const state = c.picoquic_get_cnx_state(cnx);
        return .{
            .smoothed_rtt_ns = @as(i64, @intCast(@min(quality.rtt, max_us))) * std.time.ns_per_us,
            .latest_rtt_ns = @as(i64, @intCast(@min(quality.rtt_sample, max_us))) * std.time.ns_per_us,
            .path_mtu = null,
            .congestion_window = quality.cwin,
            .bytes_in_flight = quality.bytes_in_transit,
            .congestion_controller = .unknown,
            .app_limited_acks = 0,
            .spurious_congestion_events = quality.spurious_losses,
            .abandoned_recv_bytes = 0,
            .pto_events = 0,
            .retransmits = 0,
            .cc_limited = 0,
            .handshake_confirmed = state == c.picoquic_state_ready,
            .pacing_rate = quality.pacing_rate,
        };
    }

    fn doRecvResetObserved(self: *Endpoint, slot_index: u16, generation: u64, completion: *Completion(bool)) void {
        if (self.broken) {
            completion.complete(self.io_inst, false);
            return;
        }
        const slot = self.slotByIdentity(slot_index, generation) orelse {
            completion.complete(self.io_inst, false);
            return;
        };
        completion.complete(self.io_inst, slot.recv_reset_observed);
    }

    fn doRecvSlotReclaimed(self: *Endpoint, slot_index: u16, generation: u64, recv: *RecvImpl, completion: *Completion(bool)) void {
        if (self.broken) {
            completion.complete(self.io_inst, true);
            return;
        }
        if (self.slotByIdentity(slot_index, generation) == null) {
            completion.complete(self.io_inst, true);
            return;
        }
        // Token check only: the recv handle value is never dereferenced.
        completion.complete(self.io_inst, stream_mod.loopRecvSlot(self, recv) == null);
    }

    fn doPollInboundUni(
        self: *Endpoint,
        slot_index: u16,
        generation: u64,
        buffer: []u8,
        completion: *Completion(PollInboundUniResult),
    ) void {
        if (self.broken) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        // FR3 §4.3: validate identity BEFORE the zero-length return. A live
        // zero-length poll remains null; a stale one returns NotConnected.
        const conn = self.slotByIdentity(slot_index, generation) orelse {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        if (conn.remote_closed and !conn.closed and !conn.has_tails and buffer.len != 0) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        if (!conn.active or conn.closed or (conn.cnx == null and !conn.has_tails)) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        if (buffer.len == 0) {
            completion.complete(self.io_inst, null);
            return;
        }
        const streams = self.streams.items;
        if (streams.len == 0) {
            completion.complete(self.io_inst, null);
            return;
        }

        const cnx = conn.cnx;
        for (0..streams.len) |offset| {
            const index = (conn.next_stream_scan + offset) % streams.len;
            const stream = streams[index];
            if (stream.handed_off or stream.id & 0x2 == 0) continue;
            if (cnx) |live| {
                if (!stream.used or stream.cnx != live or !isPeerInitiatedStream(live, stream.id)) continue;
            } else if (stream.tail_owner != conn) continue;

            conn.next_stream_scan = (index + 1) % streams.len;
            if (stream.reset) {
                const stream_id = stream.id;
                self.discardReceiveState(stream);
                completion.complete(self.io_inst, .{ .reset = stream_id });
                return;
            }
            if (stream.recvq.buffered > 0) {
                const stream_id = stream.id;
                const n = stream.recvq.takeSomeInto(self.allocator, buffer);
                if (cnx != null and stream.recvq.buffered < stream_receive_window / 2 and !stream.fin) {
                    _ = c.picoquic_open_flow_control(cnx.?, stream_id, stream_receive_window);
                }
                const fin = stream.fin and stream.recvq.buffered == 0;
                // With no native connection there will be no further data,
                // even if the final buffered chunk was truncated (fin=false).
                if (fin or (conn.remote_closed and stream.recvq.buffered == 0)) self.discardReceiveState(stream);
                completion.complete(self.io_inst, .{ .chunk = .{
                    .stream_id = stream_id,
                    .bytes = buffer[0..n],
                    .fin = fin,
                } });
                return;
            }
            if (stream.fin) {
                const stream_id = stream.id;
                self.discardReceiveState(stream);
                completion.complete(self.io_inst, .{ .chunk = .{
                    .stream_id = stream_id,
                    .bytes = buffer[0..0],
                    .fin = true,
                } });
                return;
            }
        }
        if (conn.remote_closed) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        completion.complete(self.io_inst, null);
    }

    /// A poll finished the receive stream or a detached reader stopped.
    /// Drop any remaining queue backing and mark it `used = false` (so the
    /// handoff/poll/reader scans skip it) while keeping its identity (cnx, id)
    /// so the released `stream_released` / cnx-deletion signal can match it and
    /// the reclaim sweep can destroy it.
    fn discardReceiveState(self: *Endpoint, stream: *stream_mod.StreamState) void {
        stream.recvq.deinit(self.allocator);
        self.dropTailOwner(stream);
        stream.used = false;
    }

    /// Effective read wait limit (microseconds, 0 = no limit) for one recv
    /// handle: its program-set timeout over the endpoint default.
    fn recvReadTimeoutUs(self: *Endpoint, recv: *RecvImpl) u64 {
        const slot = stream_mod.loopRecvSlot(self, recv) orelse return self.stream_fin_timeout_us;
        return stream_mod.effectiveTimeoutUs(slot.timeout_ns.load(.acquire), self.stream_fin_timeout_us);
    }

    /// Effective wait limit (microseconds, 0 = no limit) for one send handle's
    /// `stopped()`: its program-set timeout over the endpoint default.
    fn sendStoppedTimeoutUs(self: *Endpoint, send: *SendImpl) u64 {
        const slot = stream_mod.loopSendSlot(self, send) orelse return self.stream_fin_timeout_us;
        return stream_mod.effectiveTimeoutUs(slot.timeout_ns.load(.acquire), self.stream_fin_timeout_us);
    }

    fn doParkStreamAccept(self: *Endpoint, slot_index: u16, generation: u64, comptime uni: bool, completion: anytype) void {
        if (self.broken) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        const conn = self.liveConnection(slot_index, generation) orelse {
            if (self.slotByIdentity(slot_index, generation)) |terminal| {
                if (terminal.has_tails) {
                    self.acceptTail(terminal, uni, completion);
                    return;
                }
                if (terminal.remote_closed and !terminal.closed) {
                    completion.complete(self.io_inst, error.ConnectionLost);
                    return;
                }
            }
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        const timeout_us = if (conn.accept_timeout_us != 0) conn.accept_timeout_us else stream_open_timeout_us;
        const deadline_us = if (timeout_us == 0) no_deadline_us else deadlineAfter(c.picoquic_current_time(), timeout_us);
        const cnx = conn.cnx.?;
        if (uni) {
            self.parkWaiter(.{ .accept_uni = .{
                .cnx = cnx,
                .deadline_us = deadline_us,
                .completion = completion,
            } }) catch completion.complete(self.io_inst, error.OutOfMemory);
        } else {
            self.parkWaiter(.{ .accept_bi = .{
                .cnx = cnx,
                .deadline_us = deadline_us,
                .completion = completion,
            } }) catch completion.complete(self.io_inst, error.OutOfMemory);
        }
    }

    fn doSendBytes(self: *Endpoint, send: *SendImpl, data: []const u8, completion: *Completion(VoidResult)) void {
        const slot = stream_mod.loopSendSlot(self, send) orelse {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        if (!slot.used.load(.monotonic)) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        if (self.broken) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        const cnx = slot.cnx orelse {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        };
        // The slice is caller-borrowed (the caller is blocked on this
        // command's completion): read it here and nowhere else.
        // Prefer with_ctx so any StreamState already registered keeps its
        // app_stream_ctx (plain add_to_stream erases it — picoquic.h:1551).
        const stream_ctx: ?*anyopaque = if (self.findStream(cnx, slot.stream_id)) |s| s else null;
        if (c.picoquic_add_to_stream_with_ctx(cnx, slot.stream_id, data.ptr, data.len, 0, stream_ctx) != 0) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        slot.handed += @intCast(data.len);
        _ = self.pumpOutgoing() catch {};
        completion.complete(self.io_inst, {});
    }

    /// Non-waiting bounded hand-off (gossip slow-reader): the loop validates
    /// the send slot, reads how much picoquic has sent (`sent_offset`), takes
    /// only the room left below `max_held` waiting bytes, copies that through
    /// picoquic, and answers at once. Never waits for the peer.
    fn doSendSome(self: *Endpoint, send: *SendImpl, data: []const u8, max_held: usize, completion: *Completion(SendSomeResult)) void {
        const slot = stream_mod.loopSendSlot(self, send) orelse {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        if (!slot.used.load(.monotonic)) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        if (self.broken) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        const cnx = slot.cnx orelse {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        };
        switch (slot.pending_kind.load(.acquire)) {
            1 => {
                completion.complete(self.io_inst, error.StreamReset);
                return;
            },
            2 => {
                completion.complete(self.io_inst, error.ConnectionLost);
                return;
            },
            else => {},
        }
        var sent: u64 = 0;
        if (c.iroh_picoquic_stream_send_sent_offset(cnx, slot.stream_id, &sent) == 0) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        const held: u64 = if (slot.handed > sent) slot.handed - sent else 0;
        const limit: u64 = @intCast(max_held);
        if (held >= limit or data.len == 0) {
            completion.complete(self.io_inst, 0);
            return;
        }
        const room: u64 = limit - held;
        const take: usize = @intCast(@min(room, @as(u64, @intCast(data.len))));
        const stream_ctx: ?*anyopaque = if (self.findStream(cnx, slot.stream_id)) |s| s else null;
        if (c.picoquic_add_to_stream_with_ctx(cnx, slot.stream_id, data.ptr, take, 0, stream_ctx) != 0) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        slot.handed += @intCast(take);
        _ = self.pumpOutgoing() catch {};
        completion.complete(self.io_inst, take);
    }

    fn doSendFin(self: *Endpoint, send: *SendImpl, completion: *Completion(VoidResult)) void {
        const slot = stream_mod.loopSendSlot(self, send) orelse {
            // Stale/reused token: fail closed (no-op FIN on a foreign stream).
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        if (!slot.used.load(.monotonic)) {
            // finish on a finished stream is a no-op (legacy parity).
            completion.complete(self.io_inst, {});
            return;
        }
        slot.used.store(false, .release);
        if (self.broken) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        const cnx = slot.cnx orelse {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        };
        const stream_ctx: ?*anyopaque = if (self.findStream(cnx, slot.stream_id)) |s| s else null;
        if (c.picoquic_add_to_stream_with_ctx(cnx, slot.stream_id, "", 0, 1, stream_ctx) != 0) {
            // A failed finish still tombstones the send half (legacy parity):
            // later writes hit the dead writer.
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        // The FIN is queued: keep the slot live until the peer's ACK is
        // observed so `stopped()` can answer (and wake its waiter).
        slot.fin_queued = true;
        _ = self.pumpOutgoing() catch {};
        completion.complete(self.io_inst, {});
    }

    fn doSendReset(self: *Endpoint, send: *SendImpl, code: u64) void {
        const slot = stream_mod.loopSendSlot(self, send) orelse return;
        if (!slot.used.load(.monotonic)) return;
        // Local RESET_STREAM: first-writer-wins onto the public SendStream slots
        // so resetCode()/pendingFailure() stay readable after the tombstone.
        slot.recordReset(code);
        // Our own reset is `stopped()`'s StreamReset; a peer STOP_SENDING that
        // was already on the wire replaces it when it is recorded.
        if (!slot.peer_stopped.load(.monotonic)) {
            slot.recordEnded(stream_mod.SendSlot.ended_self_reset, 0);
        }
        const cnx = slot.cnx orelse return;
        if (self.findStream(cnx, slot.stream_id)) |stream| {
            if (stream.stop_code == null) stream.stop_code = code;
            stream.send_stopped = true;
        }
        // local_stream_error is the application error code on RESET_STREAM.
        // picoquic_reset_stream clears the native stream's app_stream_ctx; restore
        // our StreamState pointer so the node's later retirement still delivers
        // picoquic_callback_stream_released (the S3c release observation).
        const reset_ret = c.picoquic_reset_stream(cnx, slot.stream_id, code);
        self.reinstallStreamCtx(cnx, slot.stream_id);
        if (reset_ret == 0) {
            _ = self.pumpOutgoing() catch {};
        }
        slot.used.store(false, .release);
    }

    /// Record the loss of a connection on one of its send slots WITHOUT hiding
    /// an answer that came first. What came first counts: a peer STOP_SENDING
    /// already recorded, then a FIN acknowledgement picoquic still reports
    /// while its stream exists, and only then the loss.
    /// `iroh_picoquic_stream_send_acked` is valid in every close callback
    /// (`connection_close` / `application_close` / `stateless_reset`, and the
    /// delete-time disconnect): picoquic calls the callback while the cnx and
    /// its stream tree still exist (quicctx.c `picoquic_delete_cnx` calls
    /// `picoquic_connection_disconnect` before `picosplay_empty_tree`), and a
    /// stream deleted earlier was deleted only after its FIN was acknowledged.
    /// The one place that asks C whether this stream's FIN was acknowledged.
    /// Rule 1: C is asked about a stream only while its connection is alive.
    /// Test-only: a question about a connection the engine no longer holds is
    /// a question about freed memory; count it and answer "not acknowledged"
    /// instead of calling into C, so a test fails by name (not by luck).
    fn askSendAcked(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) bool {
        if (comptime test_hooks_enabled) {
            if (!self.cnxPresent(cnx)) {
                _ = self.test_c_questions_after_delete.fetchAdd(1, .monotonic);
                return false;
            }
        }
        return c.iroh_picoquic_stream_send_acked(cnx, stream_id) != 0;
    }

    fn noteSendConnectionLost(self: *Endpoint, slot: *stream_mod.SendSlot) void {
        if (slot.peer_stopped.load(.monotonic)) {
            slot.recordEnded(stream_mod.SendSlot.ended_peer_stopped, slot.peer_stop_code.load(.monotonic));
        } else if (slot.fin_queued) {
            if (slot.cnx) |cnx| {
                if (self.askSendAcked(cnx, slot.stream_id)) {
                    slot.recordEnded(stream_mod.SendSlot.ended_acked, 0);
                } else {
                    slot.recordEnded(stream_mod.SendSlot.ended_connection_lost, 0);
                }
            } else {
                slot.recordEnded(stream_mod.SendSlot.ended_connection_lost, 0);
            }
        } else {
            slot.recordEnded(stream_mod.SendSlot.ended_connection_lost, 0);
        }
        // Rule 1: a connection's send places are settled ONCE, in this one
        // function. The answer is kept (`ended_*`), the FIN question is closed
        // and the native pointer is dropped, so every later reader
        // (`sendStoppedAnswer`, the reclaim sweep, a waiter sweep) reads the
        // kept answer and nobody asks C about a connection that is gone.
        slot.fin_queued = false;
        slot.cnx = null;
    }

    /// Record the loss of a connection on one of its receive slots WITHOUT
    /// hiding a cause that came first: a recorded peer reset (kind 1) stays
    /// the answer, and a clean FIN end (`fin_read`) or a local stop
    /// (`stopped`) reads as EndOfStream. An earlier read timeout (kind 3)
    /// gives way to the loss (kind 2), so a read after the connection is gone
    /// reports the loss, not yesterday's timeout.
    fn noteRecvConnectionLost(slot: *stream_mod.RecvSlot) void {
        if (slot.fin_read.load(.acquire) or slot.stopped.load(.acquire)) return;
        if (slot.pending_kind.load(.monotonic) == 1) return;
        slot.pending_kind.store(2, .monotonic);
    }

    /// The terminal answer `stopped()` already has for this send slot, or
    /// null while it still waits. Loop-only. `iroh_picoquic_stream_send_acked`
    /// checks only this stream's sack list (picoquic gives no send-FIN-ACK
    /// callback), never walking the connection. The kept answer (this
    /// generation's `ended_*`, then a recorded peer stop) is asked first, then
    /// a live FIN acknowledgement, and only then the loss — an acknowledgement
    /// or stop that came before the connection went away is never hidden by
    /// `pending_kind` / `torn_down`.
    fn sendStoppedAnswer(self: *Endpoint, slot: *stream_mod.SendSlot) ?StoppedResult {
        const gen = slot.generation.load(.acquire) & stream_mod.slot_token.gen_mask;
        if (slot.ended_generation.load(.acquire) == gen) {
            switch (slot.ended_kind.load(.acquire)) {
                stream_mod.SendSlot.ended_acked => return .{ .stopped_by_peer = false, .code = 0 },
                stream_mod.SendSlot.ended_peer_stopped => return .{ .stopped_by_peer = true, .code = slot.ended_code.load(.acquire) },
                stream_mod.SendSlot.ended_self_reset => return error.StreamReset,
                stream_mod.SendSlot.ended_connection_lost => return error.ConnectionLost,
                else => {},
            }
        }
        if (slot.peer_stopped.load(.acquire)) {
            return .{ .stopped_by_peer = true, .code = slot.peer_stop_code.load(.acquire) };
        }
        if (slot.fin_queued) {
            const cnx = slot.cnx orelse return error.ConnectionLost;
            if (self.askSendAcked(cnx, slot.stream_id)) {
                slot.recordEnded(stream_mod.SendSlot.ended_acked, 0);
                slot.fin_queued = false;
                return .{ .stopped_by_peer = false, .code = 0 };
            }
        }
        switch (slot.pending_kind.load(.acquire)) {
            1 => return error.StreamReset,
            2 => return error.ConnectionLost,
            else => {},
        }
        if (slot.torn_down.load(.acquire)) return error.ConnectionLost;
        return null;
    }

    /// `SendStream.stopped()` command: answer at once when the stream already
    /// ended (acked / peer stop / reset / connection loss); otherwise park a
    /// waiter that `checkWaiter` completes on the loop pass that observes the
    /// FIN's acknowledgement or a terminal event.
    fn doSendStopped(self: *Endpoint, send: *SendImpl, completion: *Completion(StoppedResult)) void {
        const slot = stream_mod.loopSendSlot(self, send) orelse {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        if (self.sendStoppedAnswer(slot)) |answer| {
            completion.complete(self.io_inst, answer);
            return;
        }
        if (self.broken) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        const timeout_us = self.sendStoppedTimeoutUs(send);
        const deadline_us = if (timeout_us == 0) no_deadline_us else deadlineAfter(c.picoquic_current_time(), timeout_us);
        self.parkWaiter(.{ .send_stopped = .{
            .send = send,
            .cnx = slot.cnx,
            .deadline_us = deadline_us,
            .completion = completion,
        } }) catch completion.complete(self.io_inst, error.OutOfMemory);
    }

    fn doRecvStop(self: *Endpoint, recv: *RecvImpl, completion: *Completion(VoidResult)) void {
        const slot = stream_mod.loopRecvSlot(self, recv) orelse {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        };
        if (!slot.used.load(.monotonic)) {
            completion.complete(self.io_inst, error.NotConnected);
            return;
        }
        if (self.broken) {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        }
        if (slot.tail) |tail| {
            // No native stream survives to receive STOP_SENDING. Discard
            // the queue locally and leave the normal finished tombstone.
            slot.tail = null;
            slot.stopped.store(true, .monotonic);
            slot.used.store(false, .release);
            self.discardReceiveState(tail);
            completion.complete(self.io_inst, {});
            return;
        }
        const cnx = slot.cnx orelse {
            completion.complete(self.io_inst, error.ConnectionLost);
            return;
        };
        // B5: mark the local side first, then ask C. A stop that C refuses
        // (it cannot allocate the STOP_SENDING frame, or any other engine
        // error) still ends the local read: `stopped` is already set, so
        // `checkWaiter` completes the parked read with EndOfStream and a
        // fresh read sees EOF. The local wake never depends on the wire.
        slot.stopped.store(true, .monotonic);
        // picoquic_stop_sending clears the stream's app_stream_ctx; restore our
        // StreamState pointer so the node's later retirement still delivers
        // picoquic_callback_stream_released (the S3c release observation).
        const stop_ret = if (test_hooks_enabled and self.test_fail_recv_stop)
            c.PICOQUIC_ERROR_MEMORY
        else
            c.picoquic_stop_sending(cnx, slot.stream_id, 0);
        self.reinstallStreamCtx(cnx, slot.stream_id);
        if (stop_ret != 0) {
            // picoquic has already let the native stream go (a peer-initiated
            // stream that delivered its data and FIN and retired) while the
            // connection lives and our state still holds the bytes: the same
            // answer as the kept-tail branch — stopped, drop the bytes,
            // success.
            if (stop_ret == c.PICOQUIC_ERROR_INVALID_STREAM_ID and self.cnxPresent(cnx)) {
                if (self.findStream(cnx, slot.stream_id)) |stream| {
                    slot.used.store(false, .release);
                    self.discardReceiveState(stream);
                    completion.complete(self.io_inst, {});
                    return;
                }
            }
            // Any other engine error (including a failed allocation of the
            // STOP_SENDING frame): the local stop stands; the wire stop was
            // not sent, and the parked/fresh local reads still end.
            completion.complete(self.io_inst, {});
            return;
        }
        // Terminal marker for the reclaim sweep (`stopped` or `!used`). `used`
        // stays true so a parked reader keeps its place until it completes (the
        // reclaim precondition is no in-flight reference). The stop decides
        // the answer: `checkWaiter` ends a waiting read with EndOfStream at
        // once, and a fresh reader sees EOF via the stopped fast path.
        _ = self.pumpOutgoing() catch {};
        completion.complete(self.io_inst, {});
    }

    fn doCloseConn(self: *Endpoint, slot_index: u16, generation: u64, error_code: u64, reason: []const u8) void {
        // FR3 §3.4: a stale/zero/poisoned handle never closes a newer occupant.
        const conn = self.slotByIdentity(slot_index, generation) orelse return;
        self.closeConnImpl(conn, error_code, reason);
    }

    /// Local close of a connection. Idempotent (copied handles share the impl).
    ///
    /// Deletion ownership is asymmetric (verified against vendored picoquic
    /// sender.c:3806-3815): when a cnx disconnects, picoquic auto-deletes
    /// SERVER cnxs inside a later prepare pass but keeps CLIENT cnxs for the
    /// application. A remote-closed cnx is therefore left for
    /// `resolveDeadCnxs` — which deletes it only while it is still present AND
    /// disconnected, beating the engine's auto-delete without ever
    /// double-freeing. A live cnx gets the full close + delete here (the
    /// delete-time callback re-enters noteCnxDead, suppressed by
    /// `deleting_cnx`).
    fn closeConnImpl(self: *Endpoint, conn: *ConnectionImpl, error_code: u64, reason: []const u8) void {
        if (conn.closed) return;
        conn.closed = true;
        conn.pending_accept = false;
        if (conn.has_tails) self.releaseTails(conn);
        // FR3 §3.2 / §4.2: local close records code 0/empty, first-writer-wins,
        // and pushes the terminal copy to every linked FFI box in the same
        // loop critical section.
        self.captureLocalTerminal(conn);
        const cnx = conn.cnx orelse return;
        self.reclaimConnection(cnx);
        // Always drop the accept-tracking entry here: the guarded delete
        // suppresses noteCnxDead (which removes it on the engine-death path),
        // and a stale entry makes firstReadyServerCnx skip a later cnx at the
        // recycled address (the N=200 accept-Timeout flake).
        self.removeAcceptedServerCnx(cnx);
        if (conn.remote_closed) {
            // Engine owns the teardown; resolveDeadCnxs deletes it (or
            // picoquic already auto-deleted). Fail its waiters now.
            self.sweepCnxWaiters(cnx);
            conn.cnx = null;
            return;
        }
        // Live cnx: queue CONNECTION_CLOSE (the loop's pumps deliver it), then
        // delete — matching the legacy backend's teardown order. Both engine
        // calls are presence-guarded: for a SERVER cnx the engine's prepare
        // pass can return DISCONNECTED mid-pump and auto-delete the cnx
        // (sender.c:3806-3815) — and any earlier engine-side death likewise
        // frees it before this command lands. The unguarded close/delete were
        // a use-after-free (GPF in picoquic_delete_cnx at the perflog call,
        // observed 2026-08-08 in the G2 receive-stall test; the engine-side
        // delete already ran the close callback → noteCnxDead there).
        if (self.cnxPresent(cnx)) {
            // L5 T2-27: picoquic_close_ex stores `error_reason` in
            // cnx->local_error_reason and reads it whenever it formats (or
            // re-formats) the pending CONNECTION_CLOSE (frames.c:4298,4350),
            // so the C string must outlive close_ex and the pumps until the
            // native cnx is deleted. Truncate to the single-packet wire bound
            // so the close frame can actually be emitted (FR3 §9.3 F1 large-
            // reason peer close), copy into endpoint/slot-owned retained
            // storage, and release it only when the cnx dies (guarded delete /
            // engine death) — exactly once, not with a close-local `defer`.
            const wire_reason = reason[0..@min(reason.len, max_close_reason_wire_len)];
            const retained = self.retainLocalCloseReason(conn, wire_reason);
            const close_status = if (retained) |owned| blk: {
                break :blk c.picoquic_close_ex(cnx, error_code, owned.ptr);
            } else c.picoquic_close(cnx, error_code);
            var close_pumped = false;
            if (close_status == 0) {
                close_pumped = self.pumpCloseOutgoing();
            } else {
                // picoquic did not take the reason pointer (already closing):
                // release the slot record now and delete as before.
                self.releaseLocalCloseReason(conn);
            }
            if (close_status == 0 and !close_pumped) {
                // The immediate pump failed, so C may still retain the reason.
                // Leave the closing cnx (and the retained record) in place:
                // the loop's next pump emits the close, and the drain/engine
                // auto-delete path (noteCnxDead -> resolveDeadCnxs /
                // guardedDeleteCnx) deletes the cnx and releases the record.
                self.sweepCnxWaiters(cnx);
                return;
            }
            if (self.cnxPresent(cnx)) {
                self.guardedDeleteCnx(cnx);
            }
            self.releaseLocalCloseReason(conn);
            self.sweepCnxWaiters(cnx);
            conn.cnx = null;
            return;
        }
        self.sweepCnxWaiters(cnx);
        conn.cnx = null;
    }

    /// L5 T2-27: immediate close pump. Returns true when the pump round
    /// completed; a failed pump leaves the reason alive for a later loop pump.
    /// Test-only failpoint forces the failure deterministically.
    fn pumpCloseOutgoing(self: *Endpoint) bool {
        if (test_hooks_enabled and self.test_fail_close_pump) return false;
        _ = self.pumpOutgoing() catch return false;
        return true;
    }

    /// L5 T2-27: retain the local close reason in endpoint/slot-owned storage
    /// (first-writer-wins). Returns the owned C string to hand to
    /// `picoquic_close_ex`, or null on allocation failure (caller falls back to
    /// `picoquic_close`). Released exactly once by `releaseLocalCloseReason`
    /// when the owning cnx is deleted.
    fn retainLocalCloseReason(self: *Endpoint, conn: *ConnectionImpl, wire_reason: []const u8) ?[:0]u8 {
        if (conn.local_close_reason) |existing| return existing;
        const owned = self.allocator.allocSentinel(u8, wire_reason.len, 0) catch return null;
        @memcpy(owned, wire_reason);
        conn.local_close_reason = owned;
        if (test_hooks_enabled) self.test_close_reason_allocs += 1;
        return owned;
    }

    /// L5 T2-27: release the slot's retained local close reason exactly once
    /// (idempotent: clears the field).
    fn releaseLocalCloseReason(self: *Endpoint, conn: *ConnectionImpl) void {
        if (conn.local_close_reason) |owned| {
            self.allocator.free(owned);
            conn.local_close_reason = null;
            if (test_hooks_enabled) self.test_close_reason_frees += 1;
        }
    }

    /// picoquic_delete_cnx with the delete-time close callback suppressed (the
    /// callback would otherwise re-queue the cnx for deletion). Also forgets
    /// the RPK verifier's per-cnx entry: the suppressed noteCnxDead is the
    /// only other forget site, so without this every guarded delete leaks an
    /// entry keyed on the raw cnx pointer — and a future cnx at the same
    /// recycled address could inherit a stale `expected` key and reject a
    /// legitimate handshake (rpk.c verify_raw_pubkey).
    fn guardedDeleteCnx(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        self.forgetRelayPeer(cnx);
        self.forgetClientAlpnOffer(cnx);
        c.iroh_picoquic_forget_cnx_peer(cnx);
        self.deleting_cnx = cnx;
        c.picoquic_delete_cnx(cnx);
        self.deleting_cnx = null;
        // S3c: picoquic_delete_cnx frees the whole stream tree without emitting
        // picoquic_callback_stream_released (quicctx.c picosplay_empty_tree). No
        // native stream node (nor its app_stream_ctx) survives; mark this cnx's
        // StreamStates released so the sweep can reclaim them.
        self.markCnxStreamsReleased(cnx);
        // L5 T2-27: the native cnx is gone; a wrapper slot still naming it can
        // no longer have its retained local close reason read by C. Release it
        // here (tied to cnx deletion; the noteCnxDead path releases on engine
        // death, and release is idempotent).
        if (self.connectionForCnxPtr(cnx)) |conn| self.releaseLocalCloseReason(conn);
    }

    /// Delete engine-dead cnxs deterministically, at the earliest safe point
    /// after the death callback (never inside it). For each dead cnx: fail its
    /// waiters, then delete ONLY if it is still present AND in disconnected
    /// state — picoquic may have auto-deleted it already (absent), and a
    /// recycled address belongs to a live cnx (not disconnected). This makes
    /// the double-free structurally impossible (the audit's remote-closed
    /// server case) while keeping the dead-cnx linger to ~1 loop iteration.
    fn resolveDeadCnxs(self: *Endpoint) void {
        for (self.dead_cnxs_pending.items) |cnx| self.resolveOneDeadCnx(cnx);
        self.dead_cnxs_pending.clearRetainingCapacity();
        var i: usize = 0;
        while (i < self.missed_dead_cnx_count) : (i += 1) {
            if (self.missed_dead_cnxs[i]) |cnx| self.resolveOneDeadCnx(cnx);
            self.missed_dead_cnxs[i] = null;
        }
        self.missed_dead_cnx_count = 0;
        if (self.dead_cnx_note_missed) {
            self.dead_cnx_note_missed = false;
            self.sweepUnreleasedDeadStreams();
        }
    }

    /// One dead connection: fail its waiters, then delete only if still
    /// present AND disconnected, or mark its StreamStates released when the
    /// engine already let it go.
    fn resolveOneDeadCnx(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        self.sweepCnxWaiters(cnx);
        // A connect waiter whose cnx died (peer closed during the
        // handshake, or the handshake failed) is marked `cnx_dead` and
        // unindexed; `checkWaiter` then completes it `ConnectionLost` at
        // once, or keeps it a timer ending `Timeout` at the deadline when
        // picoquic's own idle timer ended it (`cnx_dead_silent`, recorded
        // in `noteCnxDead`). L5 T3-7: only this cnx's indexed waiters are
        // visited, and
        // a connect waiter is unindexed once its cnx dies so a recycled
        // cnx address cannot address the old waiter.
        var node = self.cnxWaiterHead(cnx);
        while (node) |current| {
            const next = current.cnx_next;
            switch (current.waiter) {
                .connect => |*w| {
                    if (w.cnx == cnx) {
                        w.cnx_dead = true;
                        self.unindexWaiterNode(current);
                    }
                },
                else => {},
            }
            node = next;
        }
        if (self.cnxIsDisconnectedAndPresent(cnx)) {
            self.guardedDeleteCnx(cnx);
        } else if (!self.cnxPresent(cnx)) {
            // S3c: the engine no longer holds this cnx (picoquic auto-deleted
            // a drained server cnx in its prepare pass). Its stream nodes are
            // gone with it; mark the dead StreamStates released. The cnx left
            // picoquic's list without a callback: its relay entry must not
            // survive for a pointer picoquic can reuse.
            self.forgetRelayPeer(cnx);
            self.markCnxStreamsReleased(cnx);
        }
    }

    /// B6 fallback for a death whose note could not be stored even in the
    /// fixed inline list: look at every StreamState. A state whose cnx the
    /// engine no longer holds is released; one whose cnx is still present in
    /// disconnected state is deleted deterministically like a noted death.
    fn sweepUnreleasedDeadStreams(self: *Endpoint) void {
        for (self.streams.items) |stream| {
            if (stream.released) continue;
            const cnx = stream.cnx orelse continue;
            if (!self.cnxPresent(cnx)) {
                self.forgetRelayPeer(cnx);
                stream.released = true;
                stream.used = false;
            } else if (c.picoquic_get_cnx_state(cnx) == c.picoquic_state_disconnected) {
                self.guardedDeleteCnx(cnx);
            }
        }
    }

    fn cnxIsDisconnectedAndPresent(self: *Endpoint, cnx: *c.picoquic_cnx_t) bool {
        var maybe_cnx: ?*c.picoquic_cnx_t = c.picoquic_get_first_cnx(self.quic);
        while (maybe_cnx) |current| : (maybe_cnx = c.picoquic_get_next_cnx(current)) {
            if (current == cnx) {
                return c.picoquic_get_cnx_state(current) == c.picoquic_state_disconnected;
            }
        }
        return false;
    }

    /// Engine-still-holds-this-cnx check. Loop-owned and synchronous, so
    /// nothing creates or frees cnxs between the check and its immediate
    /// caller's engine call — an absent result means the engine already tore
    /// the cnx down (its delete-time callback ran noteCnxDead with
    /// `deleting_cnx` unset).
    fn cnxPresent(self: *Endpoint, cnx: *c.picoquic_cnx_t) bool {
        var maybe_cnx: ?*c.picoquic_cnx_t = c.picoquic_get_first_cnx(self.quic);
        while (maybe_cnx) |current| : (maybe_cnx = c.picoquic_get_next_cnx(current)) {
            if (current == cnx) return true;
        }
        return false;
    }

    /// B6: reserve room in `dead_cnxs_pending` for every connection that can
    /// die before the next `resolveDeadCnxs` sweep. One connection can be
    /// noted twice (an application close, then the disconnected close) and a
    /// server connection that never reached a wrapper slot is noted too; the
    /// native cap (`max_connections`) bounds how many can die in one sweep.
    /// Called when a connection is made, so `noteCnxDead` normally needs no
    /// memory; a failed append still never skips the note (see `noteCnxDead`).
    fn reserveDeadCnxNotes(self: *Endpoint) error{OutOfMemory}!void {
        var live: usize = self.client_alpn_offers.count();
        for (self.conn_slots) |*slot| {
            if (slot.active) live += 1;
        }
        const cap: usize = @intCast(self.max_connections);
        try self.dead_cnxs_pending.ensureTotalCapacity(self.allocator, self.dead_cnxs_pending.items.len + 2 * (live + cap) + 1);
    }

    /// Uniform cleanup when a cnx dies (remote close / application close /
    /// stateless reset, or the synchronous delete-time callback from our own
    /// picoquic_delete_cnx). Idempotent. After this, no Zig state may be used
    /// to touch the cnx again except through resolveDeadCnxs.
    fn noteCnxDead(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        if (self.deleting_cnx == cnx) return; // our own guarded delete
        // Ask picoquic why the connection ended while the cnx is still valid:
        // its own idle/handshake timer records PICOQUIC_ERROR_IDLE_TIMEOUT
        // ("nobody answered"), which a dial reports as Timeout at its own
        // deadline, unlike a refusal or a broken connection.
        const native_idle_timeout = c.picoquic_get_local_error(cnx) == c.PICOQUIC_ERROR_IDLE_TIMEOUT;
        {
            var node = self.cnxWaiterHead(cnx);
            while (node) |current| : (node = current.cnx_next) {
                switch (current.waiter) {
                    .connect => |*w| {
                        if (w.cnx == cnx) w.cnx_dead_silent = native_idle_timeout;
                    },
                    else => {},
                }
            }
        }
        c.iroh_picoquic_forget_cnx_peer(cnx);
        self.forgetRelayPeer(cnx);
        self.forgetClientAlpnOffer(cnx);

        if (self.connectionForCnxPtr(cnx)) |conn| {
            if (!conn.closed) self.detachTails(conn, cnx);
        }
        self.reclaimConnection(cnx);
        self.removeAcceptedServerCnx(cnx);
        for (self.conn_slots) |*conn| {
            const live = conn.cnx orelse continue;
            if (live != cnx) continue;
            // L5 T2-27: the native cnx died (engine auto-delete or disconnect
            // callback): any retained local close reason can no longer be
            // read by C — release it exactly once here (engine-death path).
            self.releaseLocalCloseReason(conn);
            if (conn.closed) {
                // A locally closed slot whose immediate close pump failed left
                // this cnx closing/draining; the engine has now disconnected
                // or auto-deleted it. The slot stays terminal (closed=true).
                conn.cnx = null;
                break;
            }
            // Retain the last route before picoquic deletes this cnx. A
            // caller racing a peer close can still receive the truthful
            // snapshot that was current during its transfer.
            conn.snapshotSelectedPath();
            self.snapshotRemoteClose(conn, cnx);
            // FR3 §4.2/§4.5: terminal capture in the same loop critical
            // section (engine -> box mutex) pushes to every linked box.
            self.capturePeerTerminal(conn);
            conn.remote_closed = true;
            conn.cnx = null;
            break;
        }
        // B6: never skip the death note. A server connection that never got a
        // place in the table (and one already unregistered by an earlier
        // callback for the same cnx) still owns StreamStates that only the
        // sweep can release. The reservation usually has room; if it does not,
        // the fixed inline list takes the note (the sweep handles it like any
        // other), and when that is full too the sweep looks at every stream.
        self.dead_cnxs_pending.append(self.allocator, cnx) catch {
            if (self.missed_dead_cnx_count < self.missed_dead_cnxs.len) {
                self.missed_dead_cnxs[self.missed_dead_cnx_count] = cnx;
                self.missed_dead_cnx_count += 1;
            } else {
                self.dead_cnx_note_missed = true;
            }
        };
    }

    /// Snapshot a peer's application-close payload while the actor still owns
    /// picoquic's connection memory into the fixed inline [8192] bypassing any
    /// allocator (always succeeds, capped at the authenticated ceiling).
    fn snapshotRemoteClose(self: *Endpoint, conn: *ConnectionImpl, cnx: *c.picoquic_cnx_t) void {
        _ = self;
        conn.remote_close_code = c.picoquic_get_application_error(cnx);
        const reason_len = c.iroh_picoquic_remote_error_reason(cnx, null, 0);
        const copy_len = @min(reason_len, max_close_reason_len);
        conn.remote_close_reason_len = copy_len;
        if (copy_len == 0) return;
        _ = c.iroh_picoquic_remote_error_reason(cnx, conn.remote_close_reason[0..].ptr, copy_len);
    }

    /// Fail waiters parked on a dead cnx (fast ConnectionLost instead of a
    /// 15s stall; iroh semantics: connection death fails its streams).
    /// Connect waiters are marked dead by `resolveDeadCnxs` and completed
    /// `ConnectionLost` by `checkWaiter`; endpoint-accept waiters are not
    /// cnx-bound and stay parked.
    fn sweepCnxWaiters(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        // L5 T3-7: per-cnx index — only this connection's parked waiters are
        // visited (never another connection's waiters).
        var node = self.cnxWaiterHead(cnx);
        while (node) |current| {
            const next = current.cnx_next;
            if (test_hooks_enabled) self.test_visit_count += 1;
            const on_cnx = switch (current.waiter) {
                .accept_bi => |*w| w.cnx == cnx,
                .accept_uni => |*w| w.cnx == cnx,
                .recv_read => |*w| blk: {
                    const slot = stream_mod.loopRecvSlot(self, w.recv) orelse break :blk false;
                    break :blk slot.cnx == cnx;
                },
                .send_stopped => |*w| w.cnx == cnx,
                else => false,
            };
            if (!on_cnx) {
                node = next;
                continue;
            }
            switch (current.waiter) {
                .accept_bi => |*w| w.completion.complete(self.io_inst, error.ConnectionLost),
                .accept_uni => |*w| w.completion.complete(self.io_inst, error.ConnectionLost),
                .recv_read => |*w| {
                    if (stream_mod.loopRecvSlot(self, w.recv)) |slot| {
                        noteRecvConnectionLost(slot);
                    }
                    w.completion.complete(self.io_inst, .degraded);
                },
                .send_stopped => |*w| {
                    var answer: ?StoppedResult = null;
                    if (stream_mod.loopSendSlot(self, w.send)) |slot| {
                        // Rule 1: the connection's send places were settled
                        // once in `reclaimConnection` (kept answer, fin_queued
                        // false, cnx null). Read the kept answer; ask C nothing.
                        answer = self.sendStoppedAnswer(slot);
                    }
                    w.completion.complete(self.io_inst, answer orelse error.ConnectionLost);
                },
                else => unreachable,
            }
            self.removeWaiterNode(current);
            node = next;
        }
    }

    // =========================================================================
    // Registry helpers (loop-only)
    // =========================================================================

    /// FR3 §4.3: index the direct fixed slot table with the handle's
    /// `(slot_index, generation)` and validate the stored generation. Returns
    /// the same-generation record (live or retained terminal tombstone) or
    /// null for zero/mismatched/poisoned handles. Never reads wrapper state on
    /// a caller thread; callers are loop command handlers.
    fn slotByIdentity(self: *Endpoint, slot_index: u16, generation: u64) ?*ConnectionImpl {
        if (generation == 0) return null;
        if (slot_index >= self.conn_slots.len) return null;
        const slot = &self.conn_slots[slot_index];
        if (slot.poisoned) return null;
        if (slot.generation != generation) return null;
        return slot;
    }

    fn connectionForCnxPtr(self: *Endpoint, cnx: *c.picoquic_cnx_t) ?*ConnectionImpl {
        for (self.conn_slots) |*conn| {
            if (conn.cnx) |live| {
                if (live == cnx) return conn;
            }
        }
        return null;
    }

    /// FR3 §4.3: live resolution for operations requiring an active occupant.
    fn liveConnection(self: *Endpoint, slot_index: u16, generation: u64) ?*ConnectionImpl {
        const conn = self.slotByIdentity(slot_index, generation) orelse return null;
        if (!conn.active or conn.closed or conn.remote_closed or conn.cnx == null) return null;
        return conn;
    }

    // ── FR3 §4.1/§4.2 fixed wrapper slot lifecycle ─────────────────────────

    /// Prefer a free slot. Only an unaccepted, already native-dead server
    /// can yield under pressure. This runs in the ready callback too: no
    /// native close, delete, or reentrant pumping is permitted here.
    fn availableConnSlot(self: *Endpoint) ?*ConnectionImpl {
        var oldest: ?*ConnectionImpl = null;
        for (self.conn_slots) |*slot| {
            if (slot.poisoned) continue;
            if (slot.generation == std.math.maxInt(u64)) {
                if (!slot.active) slot.poisoned = true;
                continue;
            }
            if (!slot.active) return slot;
            if (!slot.pending_accept or !slot.remote_closed or slot.cnx != null or self.pending_close == slot) continue;
            if (oldest == null or slot.accept_order < oldest.?.accept_order) oldest = slot;
        }
        const victim = oldest orelse return null;
        self.capacity_rejects += 1;
        self.releaseTails(victim);
        victim.pending_accept = false;
        victim.active = false;
        return victim;
    }

    fn claimConnSlot(self: *Endpoint, cnx: *c.picoquic_cnx_t, remote: key.NodeId) ?*ConnectionImpl {
        const slot = self.availableConnSlot() orelse return null;
        std.debug.assert(slot.close_boxes == null);
        std.debug.assert(slot.close_box_count == 0);
        // L5 T2-27: a retained local close reason belongs to the previous
        // occupancy's cnx (already deleted when the slot became free);
        // release defensively (no-op for the normal lifecycle) and reset.
        self.releaseLocalCloseReason(slot);
        const issued: u64 = if (slot.generation == 0) 1 else slot.generation + 1;
        // Reset this occupancy's retained close metadata BEFORE publishing
        // it active (bytes stay undefined; only the length is reset).
        slot.generation = issued;
        slot.poisoned = false;
        slot.cnx = cnx;
        slot.remote = remote;
        slot.alpn_len = 0;
        slot.snapshotAlpn(cnx);
        slot.closed = false;
        slot.remote_closed = false;
        slot.has_tails = false;
        slot.pending_accept = false;
        slot.accept_order = 0;
        slot.accept_timeout_us = 0;
        slot.terminal_captured = false;
        slot.selected_path = null;
        slot.remote_close_code = 0;
        slot.remote_close_reason_len = 0;
        slot.next_stream_scan = 0;
        slot.recv_reset_observed = false;
        slot.close_boxes = null;
        slot.close_box_count = 0;
        slot.active = true;
        return slot;
    }

    /// FR3 §4.2 loop-only sweep: deactivate terminal connection records at a
    /// safe loop boundary. Never frees the wrapper slot; keeps the generation
    /// (and inline reason) for same-generation late reads until rebind.
    fn sweepTerminalConnections(self: *Endpoint) void {
        for (self.conn_slots) |*slot| {
            if (!slot.active) continue;
            if (!(slot.closed or slot.remote_closed)) continue;
            if (slot.cnx != null or slot.has_tails or slot.pending_accept) continue;
            if (self.pending_close) |pending| {
                if (pending == slot) continue;
            }
            slot.active = false;
            if (slot.generation == std.math.maxInt(u64)) slot.poisoned = true;
        }
    }

    fn activeRecordCountLoop(self: *Endpoint) usize {
        var n: usize = 0;
        for (self.conn_slots) |*slot| {
            if (slot.active) n += 1;
        }
        return n;
    }

    fn outstandingReasonBytesLoop(self: *Endpoint) usize {
        var n: usize = 0;
        for (self.conn_slots) |*slot| {
            if (!slot.active) continue;
            n += slot.remote_close_reason_len;
        }
        return n;
    }

    fn nativeCnxCountLoop(self: *Endpoint) usize {
        var n: usize = 0;
        var maybe_cnx: ?*c.picoquic_cnx_t = c.picoquic_get_first_cnx(self.quic);
        while (maybe_cnx) |cnx| : (maybe_cnx = c.picoquic_get_next_cnx(cnx)) n += 1;
        return n;
    }

    fn acceptedServerCountLoop(self: *Endpoint) usize {
        var n: usize = 0;
        for (self.accepted_server_cnxs) |maybe| {
            if (maybe != null) n += 1;
        }
        return n;
    }

    fn releasedCheckLoop(self: *Endpoint, slot_index: u16, generation: u64) bool {
        if (self.broken) return false;
        const slot = self.slotByIdentity(slot_index, generation) orelse return false;
        return !slot.active and (slot.closed or slot.remote_closed) and slot.cnx == null;
    }

    fn removePathsLoop(self: *Endpoint, slot_index: u16, generation: u64) bool {
        if (self.broken) return false;
        const conn = self.liveConnection(slot_index, generation) orelse return false;
        c.iroh_picoquic_test_remove_all_paths(conn.cnx.?);
        return c.iroh_picoquic_has_default_path(conn.cnx.?) == 0;
    }

    // ── FR3 §4.2/§4.5 terminal capture and FFI box intrusive list ──────────

    /// First-writer-wins local terminal capture: code 0 / empty reason.
    fn captureLocalTerminal(self: *Endpoint, conn: *ConnectionImpl) void {
        if (conn.terminal_captured) return;
        conn.terminal_captured = true;
        conn.remote_close_code = 0;
        conn.remote_close_reason_len = 0;
        self.pushCloseToBoxes(conn);
    }

    /// Peer terminal capture (payload already snapshotted by snapshotRemoteClose).
    fn capturePeerTerminal(self: *Endpoint, conn: *ConnectionImpl) void {
        if (conn.terminal_captured) return;
        conn.terminal_captured = true;
        self.pushCloseToBoxes(conn);
    }

    /// Copy the finalized terminal record into every linked box and unlink it
    /// in the same loop critical section (engine -> box mutex).
    fn pushCloseToBoxes(self: *Endpoint, conn: *ConnectionImpl) void {
        var it = conn.close_boxes;
        conn.close_boxes = null;
        conn.close_box_count = 0;
        while (it) |box| {
            const next = box.next;
            box.prev = null;
            box.next = null;
            box.mutex.lockUncancelable(self.io_inst);
            box.closed = true;
            box.code = conn.remote_close_code;
            box.reason_len = conn.remote_close_reason_len;
            if (box.reason_len != 0) @memcpy(box.reason[0..box.reason_len], conn.remote_close_reason[0..box.reason_len]);
            box.linked.store(false, .release);
            box.mutex.unlock(self.io_inst);
            it = next;
        }
    }

    fn unlinkCloseRecord(self: *Endpoint, conn: *ConnectionImpl, record: *ffi_close.CloseRead) void {
        _ = self;
        if (record.prev) |p| {
            p.next = record.next;
            if (record.next) |n| n.prev = p;
        } else if (conn.close_boxes == record) {
            conn.close_boxes = record.next;
            if (record.next) |n| n.prev = null;
        } else {
            return;
        }
        if (conn.close_box_count != 0) conn.close_box_count -= 1;
        record.prev = null;
        record.next = null;
        record.linked.store(false, .release);
    }

    fn doFfiAcquireCloseRead(self: *Endpoint, slot_index: u16, generation: u64, record: *ffi_close.CloseRead) ffi_close.AcquireOutcome {
        if (self.broken) return .stale;
        const conn = self.slotByIdentity(slot_index, generation) orelse return .stale;
        if (!conn.active and !(conn.closed or conn.remote_closed)) return .stale;
        record.io = self.io_inst;
        record.node_id = conn.remote;
        record.alpn_len = conn.alpn_len;
        if (conn.alpn_len != 0) @memcpy(record.alpn_storage[0..conn.alpn_len], conn.alpn_storage[0..conn.alpn_len]);
        record.mutex.lockUncancelable(self.io_inst);
        defer record.mutex.unlock(self.io_inst);
        if (conn.terminal_captured or conn.closed or conn.remote_closed) {
            record.closed = true;
            record.code = if (conn.terminal_captured) conn.remote_close_code else 0;
            record.reason_len = if (conn.terminal_captured) conn.remote_close_reason_len else 0;
            if (record.reason_len != 0) @memcpy(record.reason[0..record.reason_len], conn.remote_close_reason[0..record.reason_len]);
            record.prev = null;
            record.next = null;
            record.linked.store(false, .release);
            return .terminal;
        }
        record.closed = false;
        record.code = 0;
        record.reason_len = 0;
        record.prev = null;
        record.next = conn.close_boxes;
        if (conn.close_boxes) |head| head.prev = record;
        conn.close_boxes = record;
        conn.close_box_count += 1;
        record.linked.store(true, .release);
        return .open;
    }

    fn doFfiReadClose(self: *Endpoint, slot_index: u16, generation: u64, reason_buf: []u8) ffi_close.ReadResult {
        if (self.broken) return .{ .closed = true, .code = 0, .needed = 0, .copied = false };
        const conn = self.slotByIdentity(slot_index, generation) orelse
            return .{ .closed = true, .code = 0, .needed = 0, .copied = false };
        if (conn.terminal_captured or conn.closed or conn.remote_closed) {
            const len = if (conn.terminal_captured) conn.remote_close_reason_len else 0;
            const code = if (conn.terminal_captured) conn.remote_close_code else 0;
            const n = @min(len, reason_buf.len);
            if (n != 0) @memcpy(reason_buf[0..n], conn.remote_close_reason[0..n]);
            return .{ .closed = true, .code = code, .needed = len, .copied = (n == len) };
        }
        return .{ .closed = false, .code = 0, .needed = 0, .copied = false };
    }

    fn doFfiUnlinkCloseRead(self: *Endpoint, slot_index: u16, generation: u64, record: *ffi_close.CloseRead) void {
        if (!record.linked.load(.acquire)) return;
        if (slot_index < self.conn_slots.len) {
            const conn = &self.conn_slots[slot_index];
            if (conn.generation == generation and !conn.poisoned) {
                self.unlinkCloseRecord(conn, record);
                return;
            }
        }
        // Defensive: find the owning slot by list membership.
        for (self.conn_slots) |*conn| {
            var it = conn.close_boxes;
            while (it) |node| : (it = node.next) {
                if (node == record) {
                    self.unlinkCloseRecord(conn, record);
                    return;
                }
            }
        }
        record.linked.store(false, .release);
    }

    fn doFfiLinkedBoxCount(self: *Endpoint, slot_index: u16, generation: u64) usize {
        if (self.broken) return 0;
        const conn = self.slotByIdentity(slot_index, generation) orelse return 0;
        return conn.close_box_count;
    }

    // ── FR3 §4.2 / C5: fixed accepted-server cnx tracking ──────────────────

    fn acceptedServerContains(self: *const Endpoint, cnx: *c.picoquic_cnx_t) bool {
        for (self.accepted_server_cnxs) |maybe| {
            if (maybe) |entry| {
                if (entry == cnx) return true;
            }
        }
        return false;
    }

    fn addAcceptedServerCnx(self: *Endpoint, cnx: *c.picoquic_cnx_t) error{CapacityExhausted}!void {
        for (self.accepted_server_cnxs) |*maybe| {
            if (maybe.* == null) {
                maybe.* = cnx;
                return;
            }
        }
        return error.CapacityExhausted;
    }

    fn removeAcceptedServerCnx(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        for (self.accepted_server_cnxs) |*maybe| {
            if (maybe.*) |entry| {
                if (entry == cnx) {
                    maybe.* = null;
                    return;
                }
            }
        }
    }

    /// Test-only (M6 reclamation evidence) command seam: true once the recv
    /// slot behind `recv` has left the live slot table. Caller threads never
    /// read loop-owned slot state.
    pub fn recvSlotReclaimedForTest(self: *Endpoint, conn_generation: u64, conn_slot_index: u16, recv: *RecvImpl) bool {
        var completion: Completion(bool) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .recv_slot_reclaimed = .{
            .conn_slot_index = conn_slot_index,
            .conn_generation = conn_generation,
            .recv = recv,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.io_inst);
    }

    /// FR3 §9.0 test hook: stop the loop and join it (publication observed),
    /// leaving the endpoint allocation alive so caller threads can exercise the
    /// stopped/neutral §4.4 command results.
    pub fn fr3StopLoopForTest(self: *Endpoint) void {
        var completion: Completion(void) = .{};
        var node: Command.Node = .{ .command = .{ .shutdown = .{ .completion = &completion } } };
        if (self.inbox.submit(self.io_inst, &node) == .enqueued) {
            completion.awaitResult(self.io_inst);
        }
        if (self.loop_future) |*future| {
            future.await(self.io_inst);
            self.loop_future = null;
        }
        std.debug.assert(self.lifecycle.stopped.load(.acquire));
    }

    /// FR3 §9.0 test hook: publish `broken` on the loop for §4.4 neutral reads.
    pub fn fr3MarkBrokenForTest(self: *Endpoint) void {
        var completion: Completion(void) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .fr3_mark_broken = .{ .completion = &completion } }, &node);
        completion.awaitResult(self.io_inst);
    }

    /// FR3 §9.0 P4 observable: live native picoquic cnx count (loop-only).
    pub fn fr3NativeCnxCountForTest(self: *Endpoint) usize {
        var completion: Completion(usize) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .fr3_native_count = .{ .completion = &completion } }, &node);
        return completion.awaitResult(self.io_inst);
    }

    /// FR3 §9.0 P4 observable: accepted-server tracking entries (loop-only).
    pub fn fr3AcceptedServerCountForTest(self: *Endpoint) usize {
        var completion: Completion(usize) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .fr3_accepted_count = .{ .completion = &completion } }, &node);
        return completion.awaitResult(self.io_inst);
    }

    /// FR3 §9.0 P3 conversion seam: remove all native paths on the live cnx on
    /// the loop (the pre-path remoteAddress null case under the command seam).
    pub fn fr3RemovePathsForTest(self: *Endpoint, conn: tr.Connection) bool {
        var completion: Completion(bool) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .fr3_remove_paths_for_test = .{
            .conn_slot_index = conn.slot_index,
            .conn_generation = conn.generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.io_inst);
    }

    /// FR3 §9.0 P3 conversion seam: install a handle-bearing wrapper for a
    /// detached (never-pumped by this endpoint) native cnx, so the public
    /// command surface can be exercised on the pre-path state.
    pub fn fr3InstallDetachedConnForTest(self: *Endpoint, cnx: *c.picoquic_cnx_t) ?tr.Connection {
        var completion: Completion(?tr.Connection) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self, .{ .fr3_install_detached_conn_for_test = .{
            .cnx = cnx,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.io_inst);
    }

    // ── L5 test-only hooks (compiled out of release products) ──────────────

    /// L5 test observable: loop-side counters snapshot.
    pub fn testSnapshot(self: *Endpoint) TestSnapshot {
        if (test_hooks_enabled) {
            var completion: Completion(TestSnapshot) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .snapshot = &completion } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return .{};
    }

    pub fn testResetCounters(self: *Endpoint) void {
        if (test_hooks_enabled) {
            var completion: Completion(void) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .reset_counters = &completion } }, &node);
            completion.awaitResult(self.io_inst);
        }
    }

    /// L5 test observable: number of entries examined by a cnx-keyed
    /// `completeConnectIfWaiting(cnx)` probe.
    pub fn testProbeCompleteConnect(self: *Endpoint, conn: tr.Connection) usize {
        if (test_hooks_enabled) {
            var completion: Completion(usize) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_complete_connect = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return 0;
    }

    /// L5 test observable: number of entries examined by a cnx-keyed
    /// `sweepCnxWaiters(cnx)` probe (completes that cnx's parked waiters).
    pub fn testProbeSweepWaiters(self: *Endpoint, conn: tr.Connection) usize {
        if (test_hooks_enabled) {
            var completion: Completion(usize) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_sweep_waiters = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return 0;
    }

    pub fn testProbeRelayPeerFor(self: *Endpoint, conn: tr.Connection) usize {
        if (test_hooks_enabled) {
            var completion: Completion(usize) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_relay_peer_for = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return 0;
    }

    pub fn testProbeRememberRelayPeer(self: *Endpoint, conn: tr.Connection, peer: key.NodeId) usize {
        if (test_hooks_enabled) {
            var completion: Completion(usize) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_remember_relay_peer = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .peer = peer,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return 0;
    }

    pub fn testProbeForgetRelayPeer(self: *Endpoint, conn: tr.Connection) usize {
        if (test_hooks_enabled) {
            var completion: Completion(usize) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_forget_relay_peer = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return 0;
    }

    /// pico-relay: the probe asks what a non-created (existing) connection
    /// does: it is never tied and never re-labelled; returns the tied peer.
    pub fn testProbeBindRelayIncoming(self: *Endpoint, conn: tr.Connection, peer: key.NodeId) ?key.NodeId {
        if (test_hooks_enabled) {
            var completion: Completion(?key.NodeId) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_bind_relay_incoming = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .peer = peer,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return null;
    }

    /// pico-relay proof observable: the relay peer tied to `conn` (null when
    /// the connection has no relay entry).
    pub fn testProbeRelayPeerValue(self: *Endpoint, conn: tr.Connection) ?key.NodeId {
        if (test_hooks_enabled) {
            var completion: Completion(?key.NodeId) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_relay_peer_value = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return null;
    }

    /// pico-relay proof observable: the connection's local connection ID.
    pub fn testProbeLocalCnxid(self: *Endpoint, conn: tr.Connection) ?LocalCnxidProbe {
        if (test_hooks_enabled) {
            var completion: Completion(?LocalCnxidProbe) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_local_cnxid = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return null;
    }

    /// pico-relay proof observable: the stateless reset token registered for
    /// the connection's default path.
    pub fn testProbeRelayResetSecret(self: *Endpoint, conn: tr.Connection) ?[16]u8 {
        if (test_hooks_enabled) {
            var completion: Completion(?[16]u8) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .probe_relay_reset_secret = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return null;
    }

    pub fn testInspectCloseReason(self: *Endpoint, conn: tr.Connection, out: []u8) CloseReasonInspection {
        if (test_hooks_enabled) {
            var completion: Completion(CloseReasonInspection) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .inspect_close_reason = .{
                .slot_index = conn.slot_index,
                .generation = conn.generation,
                .out = out,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return .{};
    }

    /// Test-only: run `recv_stop` and then the connection close in one loop
    /// command (both drained before the next checkWaiters pass).
    pub fn stopThenCloseForTest(self: *Endpoint, recv: *RecvImpl, conn_generation: u64, conn_slot_index: u16) VoidResult {
        if (comptime test_hooks_enabled) {
            var completion: Completion(VoidResult) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .stop_then_close = .{
                .recv = recv,
                .conn_slot_index = conn_slot_index,
                .conn_generation = conn_generation,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return error.NotConnected;
    }

    /// Test-only: set every parked recv_read waiter to the same deadline
    /// (`now + delta_us`); returns how many waiters were updated.
    pub fn setRecvReadDeadlineForTest(self: *Endpoint, delta_us: u64) usize {
        if (comptime test_hooks_enabled) {
            var completion: Completion(usize) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .set_recv_read_deadline = .{
                .delta_us = delta_us,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return 0;
    }

    /// Test-only: true once picoquic has retired the native stream node
    /// behind `recv` (loop-side StreamState `released`).
    pub fn recvStreamReleasedForTest(self: *Endpoint, recv: *RecvImpl) bool {
        if (comptime test_hooks_enabled) {
            var completion: Completion(bool) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .stream_released = .{
                .recv = recv,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return false;
    }

    /// Test-only: peer-side STOP_SENDING for `recv`'s stream with `code`.
    pub fn testStopSendingWithCode(self: *Endpoint, recv: *RecvImpl, code: u64) VoidResult {
        if (comptime test_hooks_enabled) {
            var completion: Completion(VoidResult) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .stop_sending_with_code = .{
                .recv = recv,
                .code = code,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return {};
    }

    /// Test-only: peer-side raw STOP_SENDING for any stream id with `code` on
    /// the connection `recv`'s slot belongs to.
    pub fn testStopSendingFrame(self: *Endpoint, recv: *RecvImpl, stream_id: u64, code: u64) VoidResult {
        if (comptime test_hooks_enabled) {
            var completion: Completion(VoidResult) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .stop_sending_frame = .{
                .recv = recv,
                .stream_id = stream_id,
                .code = code,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return {};
    }

    /// Test-only: queue a raw OBSERVED_ADDRESS frame and the stream data in
    /// ONE packet (misc frames are formatted before the stream data) on the
    /// connection `send`'s slot belongs to.
    pub fn testObservedAddressFrame(
        self: *Endpoint,
        send: *SendImpl,
        data: []const u8,
        ftype: u64,
        sequence: u64,
        addr: []const u8,
        port: u16,
    ) VoidResult {
        if (comptime test_hooks_enabled) {
            var completion: Completion(VoidResult) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .observed_address_frame = .{
                .send = send,
                .data = data,
                .ftype = ftype,
                .sequence = sequence,
                .addr = addr,
                .port = port,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return {};
    }

    /// Test-only: true once picoquic's sack list covers every queued byte and
    /// the FIN of `stream_id` on `conn` (a retransmitted FIN was acknowledged).
    pub fn streamSendAckedForTest(self: *Endpoint, conn: tr.Connection, stream_id: u64) bool {
        if (comptime test_hooks_enabled) {
            var completion: Completion(bool) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .send_acked = .{
                .conn_slot_index = conn.slot_index,
                .conn_generation = conn.generation,
                .stream_id = stream_id,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return false;
    }

    /// Test-only: run `recv_stop` and release the close-pump hold in one loop
    /// command (the next pump then receives the peer's close in the same pass).
    pub fn stopThenUnholdForTest(self: *Endpoint, recv: *RecvImpl) VoidResult {
        if (comptime test_hooks_enabled) {
            var completion: Completion(VoidResult) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .stop_then_unhold = .{
                .recv = recv,
                .completion = &completion,
            } } }, &node);
            return completion.awaitResult(self.io_inst);
        }
        return error.NotConnected;
    }

    pub fn testSetFailClosePump(self: *Endpoint, fail: bool) void {
        if (test_hooks_enabled) {
            var completion: Completion(void) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .set_fail_close_pump = .{
                .fail = fail,
                .completion = &completion,
            } } }, &node);
            completion.awaitResult(self.io_inst);
        }
    }

    /// Test-only loss injection: drop the next `count` outgoing datagrams.
    pub fn testSetDropOutgoing(self: *Endpoint, count: u32) void {
        if (test_hooks_enabled) self.test_drop_outgoing.store(count, .release);
    }

    /// Test-only: make the native STOP_SENDING queue refuse the stop.
    pub fn testSetFailRecvStop(self: *Endpoint, fail: bool) void {
        if (test_hooks_enabled) {
            var completion: Completion(void) = .{};
            var node: Command.Node = .{ .command = undefined };
            submit(self, .{ .test_hook = .{ .set_fail_recv_stop = .{
                .fail = fail,
                .completion = &completion,
            } } }, &node);
            completion.awaitResult(self.io_inst);
        }
    }

    fn reserveLocalStreamId(self: *Endpoint, conn: *ConnectionImpl, is_unidir: bool) ?u64 {
        _ = self;
        const cnx = conn.cnx orelse return null;
        const stream_id = c.picoquic_get_next_local_stream_id(cnx, if (is_unidir) 1 else 0);
        if (c.picoquic_set_app_stream_ctx(cnx, stream_id, null) != 0) return null;
        return stream_id;
    }

    fn makeSendImpl(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) ?*SendImpl {
        const send = stream_mod.allocSendSlot(self.io_inst, self, cnx, stream_id) orelse return null;
        if (self.findStream(cnx, stream_id)) |stream| {
            if (stream.stop_code) |code| {
                if (stream_mod.loopSendSlot(self, send)) |slot| {
                    slot.recordReset(code);
                    if (stream.peer_stopped) {
                        slot.peer_stop_code.store(code, .monotonic);
                        slot.peer_stopped.store(true, .monotonic);
                        slot.recordEnded(stream_mod.SendSlot.ended_peer_stopped, code);
                    }
                }
            }
        }
        self.sends.append(self.allocator, send) catch {
            stream_mod.releaseSendSlot(self.io_inst, send);
            return null;
        };
        return send;
    }

    fn makeRecvImpl(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) ?*RecvImpl {
        const recv = stream_mod.allocRecvSlot(self.io_inst, self, cnx, stream_id) orelse return null;
        if (self.findStream(cnx, stream_id)) |stream| {
            if (stream.recv_reset_code) |code| {
                if (stream_mod.loopRecvSlot(self, recv)) |slot| slot.recordReset(code);
            }
        }
        self.recvs.append(self.allocator, recv) catch {
            stream_mod.releaseRecvSlot(self.io_inst, recv);
            return null;
        };
        return recv;
    }

    const Handoff = union(enum) {
        reset,
        stream: *stream_mod.StreamState,
    };

    fn makeBiStream(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64, handoff: ?*stream_mod.StreamState) OpenBiResult {
        const send = self.makeSendImpl(cnx, stream_id) orelse return error.OutOfMemory;
        const recv = self.makeRecvImpl(cnx, stream_id) orelse {
            // Roll back the send slot: it was appended to `sends` just above
            // (loop is single-threaded, so it is the last item).
            if (self.sends.items.len > 0 and self.sends.items[self.sends.items.len - 1] == send) {
                _ = self.sends.pop();
            }
            stream_mod.releaseSendSlot(self.io_inst, send);
            return error.OutOfMemory;
        };
        // Only mark handed-off once both handles exist (an OOM mid-handoff
        // must not strand the stream with no live handles).
        if (handoff) |stream| stream.handed_off = true;
        return .{ .send = .bind(send), .recv = .bind(recv) };
    }

    fn makeUniRecv(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream: *stream_mod.StreamState) AcceptUniResult {
        const recv = self.makeRecvImpl(cnx, stream.id) orelse return error.OutOfMemory;
        stream.handed_off = true;
        return .bind(recv);
    }

    fn findStream(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) ?*stream_mod.StreamState {
        for (self.streams.items) |stream| {
            if (stream.used and stream.cnx == cnx and stream.id == stream_id) return stream;
        }
        return null;
    }

    fn noteSendStopped(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64, code: u64) void {
        for (self.sends.items) |send| {
            const slot = stream_mod.loopSendSlot(self, send) orelse continue;
            if (slot.cnx == cnx and slot.stream_id == stream_id) {
                // The peer's STOP_SENDING answer for `stopped()`: its own
                // application code (0 is legal), distinct from our reset.
                slot.peer_stop_code.store(code, .release);
                slot.peer_stopped.store(true, .release);
                slot.recordEnded(stream_mod.SendSlot.ended_peer_stopped, code);
                slot.recordReset(code);
            }
        }
    }

    fn noteRecvReset(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64, code: u64) void {
        // A2 M6 / S4: loop-published per-connection observation latch. Set on
        // every peer RESET_STREAM for this connection and never cleared until
        // connection teardown, so a test thread can observe it without ever
        // iterating the loop-owned recvs/sends lists.
        for (self.conn_slots) |*conn| {
            if (conn.cnx == cnx) {
                conn.recv_reset_observed = true;
                break;
            }
        }
        for (self.recvs.items) |recv| {
            const slot = stream_mod.loopRecvSlot(self, recv) orelse continue;
            if (slot.cnx == cnx and slot.stream_id == stream_id) {
                slot.recordReset(code);
                // Peer RESET_STREAM terminalizes the recv half: reads fail
                // closed (ReadFailed), the cached code stays readable, and the
                // sweep may reclaim the slot.
                slot.used.store(false, .release);
            }
        }
    }

    fn streamFor(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) ?*stream_mod.StreamState {
        if (self.findStream(cnx, stream_id)) |stream| return stream;
        const stream = self.allocator.create(stream_mod.StreamState) catch return null;
        stream.* = .{ .cnx = cnx, .id = stream_id, .used = true };
        self.streams.append(self.allocator, stream) catch {
            self.allocator.destroy(stream);
            return null;
        };
        // Wire picoquic app_stream_ctx so subsequent callbacks skip the O(N)
        // Zig table scan (PC1 residual after S5 relocation). Failure is
        // non-fatal: the linear findStream path remains correct.
        _ = c.picoquic_set_app_stream_ctx(cnx, stream_id, stream);
        return stream;
    }

    fn findStreamHandoff(self: *Endpoint, cnx: *c.picoquic_cnx_t, uni: bool) ?Handoff {
        // Only PEER-initiated streams may be accepted (quinn/iroh accept_bi
        // semantics): a locally-opened bi stream with response data must not
        // be handed to acceptBi as a second handle pair on the same stream.
        const peer_initiated_bit: u64 = if (c.picoquic_is_client(cnx) != 0) 1 else 0;
        for (self.streams.items) |stream| {
            if (!stream.used or stream.cnx != cnx or stream.handed_off) continue;
            if (stream.id & 0x1 != peer_initiated_bit) continue;
            const is_uni = stream.id & 0x2 != 0;
            if (is_uni != uni) continue;
            if (stream.reset) {
                stream.handed_off = true;
                return .reset;
            }
            // Both bi and uni accept hand off on first data or FIN (incremental
            // — the reader starts consuming immediately; the legacy's
            // uni-FIN-gating is dropped, journaled as GOOD drift, required so
            // a >window uni stream can't deadlock the sliding credit).
            if (stream.recvq.buffered == 0 and !stream.fin) continue;
            return .{ .stream = stream };
        }
        return null;
    }

    fn takePendingAccept(self: *Endpoint) ?tr.Connection {
        for (self.conn_slots) |*conn| {
            if (!conn.pending_accept) continue;
            conn.pending_accept = false;
            return tr.Connection.bind(conn);
        }
        return null;
    }

    fn firstReadyServerCnx(self: *Endpoint) ?*c.picoquic_cnx_t {
        var maybe_cnx: ?*c.picoquic_cnx_t = c.picoquic_get_first_cnx(self.quic);
        while (maybe_cnx) |cnx| : (maybe_cnx = c.picoquic_get_next_cnx(cnx)) {
            if (c.picoquic_get_cnx_state(cnx) == c.picoquic_state_ready and
                c.picoquic_is_client(cnx) == 0 and
                !self.acceptedServerContains(cnx))
            {
                return cnx;
            }
        }
        return null;
    }

    fn handOffConnection(self: *Endpoint, cnx: *c.picoquic_cnx_t, server_handoff: bool, allow_cleanup: bool) ConnectResult {
        // FR3 R2 (revised): a dial/accept that becomes ready after final
        // close began is closed, not handed out. `stopping` is touched by
        // `shutdown` only — clearing it here (the R2 first cut) resurrects
        // a loop that `shutdown` in the same round already ended, and
        // `deinit` then waits forever.
        // On any handoff failure the cnx must not leak (client cnx included —
        // picoquic never auto-deletes client cnxs). Declared BEFORE the
        // accepted-set registration so a full accepted set is cleaned up too
        // (FR3c A-N4). When called from picoquic's incoming-packet callback
        // (`allow_cleanup == false`) the caller owns the deferred cleanup
        // instead (deleting inside the callback is a UAF).
        var accepted_registered = false;
        if (self.closing) {
            // Fault b: the closing refusal must still run the errdefer
            // cleanup below (reclaim + guarded delete) when cleanup is
            // allowed; with allow_cleanup == false the caller owns deferred
            // cleanup exactly as for every other handoff failure.
            errdefer if (allow_cleanup) {
                self.reclaimConnection(cnx);
                self.guardedDeleteCnx(cnx);
            };
            return error.ConnectionLost;
        }
        errdefer {
            if (allow_cleanup) {
                if (accepted_registered) self.removeAcceptedServerCnx(cnx);
                self.reclaimConnection(cnx);
                self.guardedDeleteCnx(cnx);
            }
        }
        if (server_handoff) {
            // L5 T4-2: accepted-server tracking is sized from the same
            // validated cap; exhaustion is the named capacity result.
            self.addAcceptedServerCnx(cnx) catch {
                self.capacity_rejects += 1;
                return error.StreamLimit;
            };
            accepted_registered = true;
            // B6: reserve the death-note room now, when this accepted
            // connection is made, so `noteCnxDead` never needs memory for it.
            self.reserveDeadCnxNotes() catch {
                return error.OutOfMemory;
            };
        }

        var remote_bytes: [32]u8 = undefined;
        if (c.iroh_picoquic_last_verified_peer_public_key(cnx, &remote_bytes) != 0) return error.ConnectionLost;
        const remote = key.PublicKey.fromBytes(remote_bytes) catch return error.ConnectionLost;
        // pico-relay rule 2: the peer has proven its key. From the hand-over
        // on the relay entry is the authenticated node ID, whatever stood
        // there before (a direct connection becomes answerable over the relay;
        // a wrong sender tied at creation is corrected from now on).
        self.rememberRelayPeer(cnx, remote) catch {
            self.dropped_relay_no_entry += 1;
        };
        self.enableKeepAlive(cnx);
        // FR3 §9.0 / amendment 4: test-only full-table failpoint at the handoff
        // capacity path after the native cnx exists. The existing errdefer
        // performs the guarded cleanup exactly as a truly full table would.
        if (test_hooks_enabled and self.fr3_force_full_table) {
            self.capacity_rejects += 1;
            return error.StreamLimit;
        }
        // L5 T4-2: wrapper-slot capacity exhaustion is the named capacity
        // result `StreamLimit` (the contract's endpoint-handle-capacity error)
        // and is counted — never a silent drop or a generic OutOfMemory.
        const slot = self.claimConnSlot(cnx, remote) orelse {
            self.capacity_rejects += 1;
            return error.StreamLimit;
        };
        return tr.Connection.bind(slot);
    }

    fn enableKeepAlive(_: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        const interval = context.default_transport_params.keep_alive_interval_us;
        if (interval != 0) c.picoquic_enable_keep_alive(cnx, interval);
    }

    // Detach receive ownership before reclaiming the native connection. The
    // existing queue stays in place without copying or allocating its data.
    // Only the bound wrapper can find it; retired native addresses are never
    // used as keys for delivery, even if picoquic reuses one immediately.
    fn detachTails(self: *Endpoint, conn: *ConnectionImpl, cnx: *c.picoquic_cnx_t) void {
        for (self.streams.items) |stream| {
            if (!stream.used or stream.cnx != cnx) continue;
            if (stream.recvq.buffered == 0 and !stream.fin and !stream.reset) continue;
            var owned = false;
            for (self.recvs.items) |recv| {
                const slot = stream_mod.loopRecvSlot(self, recv) orelse continue;
                if (slot.cnx != cnx or slot.stream_id != stream.id or !slot.used.load(.monotonic) or slot.stopped.load(.monotonic)) continue;
                slot.cnx = null;
                slot.tail = stream;
                owned = true;
                break;
            }
            if (!owned and (stream.handed_off or !isPeerInitiatedStream(cnx, stream.id))) continue;
            stream.tail_owner = conn;
            stream.handed_off = owned;
            conn.has_tails = true;
        }
        // No loss latch is needed: `fin_read` is the marked clean case and
        // defaults false, so every slot reclaimed by this close fails its
        // remaining reads with ReadFailed. A slot that already settled a clean
        // end (empty FIN or the final positive fill) is `used == false` and
        // never reaches this point.
        if (!conn.has_tails) return;
        // An accept already waiting on the dead native pointer must see the
        // same queue as one submitted after the callback.
        var node = self.cnxWaiterHead(cnx);
        while (node) |current| {
            const next = current.cnx_next;
            switch (current.waiter) {
                .accept_uni => |w| self.acceptTail(conn, true, w.completion),
                .accept_bi => |w| self.acceptTail(conn, false, w.completion),
                else => {
                    node = next;
                    continue;
                },
            }
            self.removeWaiterNode(current);
            node = next;
        }
    }

    /// Individual completion (EOF, loss, reset, poll or stop) releases the
    /// wrapper as soon as no other stream still references this occupancy.
    /// The terminal sweep retains the generation and close metadata.
    fn dropTailOwner(self: *Endpoint, stream: *stream_mod.StreamState) void {
        const owner = stream.tail_owner orelse return;
        stream.tail_owner = null;
        for (self.streams.items) |other| {
            if (other.tail_owner == owner) return;
        }
        owner.has_tails = false;
    }

    fn releaseTails(self: *Endpoint, conn: *ConnectionImpl) void {
        for (self.recvs.items) |recv| {
            const slot = stream_mod.loopRecvSlot(self, recv) orelse continue;
            const tail = slot.tail orelse continue;
            if (tail.tail_owner != conn) continue;
            slot.tail = null;
            // B7: reason first, then the terminal flag.
            slot.torn_down.store(true, .monotonic);
            noteRecvConnectionLost(slot);
            slot.used.store(false, .release);
        }
        for (self.streams.items) |stream| {
            if (stream.tail_owner == conn) stream.tail_owner = null;
        }
        conn.has_tails = false;
    }

    fn acceptTail(self: *Endpoint, conn: *ConnectionImpl, comptime uni: bool, completion: anytype) void {
        for (self.streams.items) |stream| {
            if (stream.tail_owner != conn or stream.handed_off or (stream.id & 2 != 0) != uni) continue;
            if (stream.reset) {
                self.dropTailOwner(stream);
                completion.complete(self.io_inst, error.StreamReset);
                return;
            }
            const recv = stream_mod.allocRecvSlot(self.io_inst, self, null, stream.id) orelse {
                completion.complete(self.io_inst, error.OutOfMemory);
                return;
            };
            self.recvs.append(self.allocator, recv) catch {
                stream_mod.releaseRecvSlot(self.io_inst, recv);
                completion.complete(self.io_inst, error.OutOfMemory);
                return;
            };
            const slot = stream_mod.loopRecvSlot(self, recv).?;
            if (uni) {
                slot.tail = stream;
                stream.handed_off = true;
                completion.complete(self.io_inst, tr.RecvStream.bind(recv));
            } else {
                // The receive half is drainable but the send half is already
                // terminal. Publish a tombstoned token, never a native cnx.
                const send = stream_mod.allocSendSlot(self.io_inst, self, null, stream.id) orelse {
                    _ = self.recvs.pop();
                    stream_mod.releaseRecvSlot(self.io_inst, recv);
                    completion.complete(self.io_inst, error.OutOfMemory);
                    return;
                };
                stream_mod.loopSendSlot(self, send).?.used.store(false, .release);
                stream_mod.releaseSendSlot(self.io_inst, send);
                slot.tail = stream;
                stream.handed_off = true;
                completion.complete(self.io_inst, tr.BiStream{ .send = .bind(send), .recv = .bind(recv) });
            }
            return;
        }
        completion.complete(self.io_inst, error.ConnectionLost);
    }

    fn reclaimConnection(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        for (self.streams.items) |stream| {
            // Mark-only here: picoquic's native stream nodes still hold the
            // app_stream_ctx pointer until this cnx is deleted (guardedDeleteCnx
            // or the engine's auto-delete), and the waiters/readers resolve via
            // the tombstoned slots. The cnx deletion marks these states released
            // (`markCnxStreamsReleased`) and the sweep destroys them.
            if (stream.used and stream.cnx == cnx) stream.used = false;
        }
        for (self.sends.items) |send| {
            const slot = stream_mod.loopSendSlot(self, send) orelse continue;
            if (slot.cnx == cnx) {
                // B7: the reason is published before the terminal flag.
                slot.torn_down.store(true, .monotonic);
                // The send-side failure reason for a connection that went
                // away (first writer wins over a reset/peer-stop already
                // recorded).
                if (slot.pending_kind.load(.monotonic) == 0) slot.pending_kind.store(2, .monotonic);
                // A stream that did not end before the connection went away
                // answers `stopped()` with ConnectionLost; acked / peer stop /
                // self reset answers already kept stay, and an acknowledgement
                // picoquic still reports is recorded before the loss (what came
                // first counts). Rule 1: this settles the slot once — kept
                // answer, fin_queued false, cnx null — while the cnx is valid.
                self.noteSendConnectionLost(slot);
                slot.used.store(false, .release);
            }
        }
        for (self.recvs.items) |recv| {
            const slot = stream_mod.loopRecvSlot(self, recv) orelse continue;
            if (slot.cnx == cnx) {
                // B7: publish the reason (torn_down, pending_kind) before the
                // terminal flag `used`, so a reader that sees the unused fast
                // path always sees the loss and never yesterday's timeout.
                slot.torn_down.store(true, .monotonic);
                // The connection went away: a read after this reports the
                // loss, also when an earlier read had timed out; a recorded
                // peer reset stays the answer and a clean FIN stays EOF.
                noteRecvConnectionLost(slot);
                if (test_hooks_enabled and self.test_probe_reclaim_recv_unuse.load(.acquire)) {
                    self.test_reclaim_recv_kind_before_unuse.store(slot.pending_kind.load(.monotonic), .release);
                }
                slot.used.store(false, .release);
            }
        }
    }

    /// O2 reclaim sweep (loop-only). A terminal slot (`used == false`) with no
    /// in-flight command/completion/waiter (`inflight == 0`) is unlinked from
    /// the live list and released to the shared table, keeping its tombstone
    /// and generation for stale handles. A terminal slot with an in-flight op
    /// is marked `reclaim_waiting`; the op's caller wakes the loop when its
    /// count reaches zero.
    fn sweepReclaimable(self: *Endpoint) void {
        var i: usize = 0;
        while (i < self.sends.items.len) {
            const send = self.sends.items[i];
            const slot = stream_mod.loopSendSlot(self, send) orelse {
                _ = self.sends.swapRemove(i);
                continue;
            };
            if (!slot.used.load(.monotonic)) {
                // A finished send keeps its slot live until the peer's ACK is
                // observed (picoquic gives no send-FIN-ACK callback; check
                // this stream's own sack list), so a later `stopped()` answers
                // and its waiter is completed.
                if (slot.fin_queued and
                    !slot.peer_stopped.load(.monotonic) and
                    slot.pending_kind.load(.monotonic) == 0 and
                    !slot.torn_down.load(.monotonic))
                {
                    if (slot.cnx) |cnx| {
                        if (self.askSendAcked(cnx, slot.stream_id)) {
                            slot.recordEnded(stream_mod.SendSlot.ended_acked, 0);
                            slot.fin_queued = false;
                        } else {
                            i += 1;
                            continue;
                        }
                    } else {
                        slot.recordEnded(stream_mod.SendSlot.ended_connection_lost, 0);
                        slot.fin_queued = false;
                    }
                }
                // B1 edge: a caller may pin the slot between the check below
                // and the release's answer lock; the release looks at the pin
                // again and declines. Mark reclaim_waiting first so that
                // caller's finish wakes the loop for the next sweep.
                slot.reclaim_waiting.store(true, .seq_cst);
                if (slot.inflight.load(.seq_cst) == 0) {
                    stream_mod.releaseSendSlot(self.io_inst, send);
                    if (!slot.live) {
                        slot.reclaim_waiting.store(false, .seq_cst);
                        _ = self.sends.swapRemove(i);
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            i += 1;
        }
        i = 0;
        while (i < self.recvs.items.len) {
            const recv = self.recvs.items[i];
            const slot = stream_mod.loopRecvSlot(self, recv) orelse {
                _ = self.recvs.swapRemove(i);
                continue;
            };
            if (slot.stopped.load(.monotonic) or !slot.used.load(.monotonic)) {
                // B1 edge as for sends: mark reclaim_waiting, then let the
                // release recheck the pin under the answer lock.
                slot.reclaim_waiting.store(true, .seq_cst);
                if (slot.inflight.load(.seq_cst) == 0) {
                    stream_mod.releaseRecvSlot(self.io_inst, recv);
                    if (!slot.live) {
                        slot.reclaim_waiting.store(false, .seq_cst);
                        _ = self.recvs.swapRemove(i);
                        continue;
                    }
                }
            }
            i += 1;
        }
        // S3c: reclaim released StreamStates (and their RecvQueue backing) once
        // no logical borrower remains. Runs after the slot sweeps so a stopped
        // terminal recv slot has already left the live list.
        //
        // orderedRemove (not swapRemove): `Endpoint.streams` order IS the
        // `findStreamHandoff`/`doPollInboundUni` selection order (oldest
        // peer-initiated stream first — concurrent uni streams accept in stream_id
        // order; swap-removing an earlier state would hand back a later one).
        i = 0;
        while (i < self.streams.items.len) {
            const stream = self.streams.items[i];
            if (self.streamReclaimable(stream)) {
                _ = self.streams.orderedRemove(i);
                stream_mod.reset(stream, self.allocator);
                self.allocator.destroy(stream);
                continue;
            }
            i += 1;
        }
    }

    /// Lifetime rule (loop-only): a StreamState may be destroyed
    /// only when picoquic has released the native stream (or its native cnx), AND
    /// no borrower remains:
    ///   - `used == false` (connection reclaimed, or poll-consumed) → no scan or
    ///     waiter can reach the state; its queue is unreachable and freed with it;
    ///   - otherwise: no unread queue bytes, no pending accept handoff on a
    ///     peer-initiated stream, no live recv slot (a reader may still need the
    ///     EOF/reset/data evidence from the state), and no live send slot (send
    ///     half not terminal per the S3b tombstone rule).
    ///   NOTE (stopped-but-used recv slots): `hasLiveRecvSlotFor` tests only
    ///   `slot.used`, while `doRecvStop` sets `slot.stopped` without clearing
    ///   `used`. Such a slot is released by the recv-slot sweep at `inflight == 0`
    ///   BEFORE this predicate runs (sweepReclaimable runs the send/recv slot
    ///   sweeps then the streams sweep in the same call), so the guard does not
    ///   hold a stopped slot's state past that ordering; this predicate depends on
    ///   the slot sweep running first.
    fn streamReclaimable(self: *Endpoint, stream: *stream_mod.StreamState) bool {
        if (!stream.released or stream.tail_owner != null) return false;
        if (!stream.used) return true;
        if (stream.recvq.buffered > 0) return false;
        const cnx = stream.cnx orelse return false;
        if (!stream.handed_off and isPeerInitiatedStream(cnx, stream.id) and (stream.fin or stream.reset)) return false;
        if (self.hasLiveSendSlotFor(cnx, stream.id)) return false;
        if (self.hasLiveRecvSlotFor(cnx, stream.id)) return false;
        return true;
    }

    fn isPeerInitiatedStream(cnx: *c.picoquic_cnx_t, stream_id: u64) bool {
        const peer_initiated_bit: u64 = if (c.picoquic_is_client(cnx) != 0) 1 else 0;
        return (stream_id & 0x1) == peer_initiated_bit;
    }

    fn hasLiveSendSlotFor(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) bool {
        for (self.sends.items) |send| {
            const slot = stream_mod.loopSendSlot(self, send) orelse continue;
            if (slot.cnx == cnx and slot.stream_id == stream_id and slot.used.load(.monotonic)) return true;
        }
        return false;
    }

    fn hasLiveRecvSlotFor(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) bool {
        for (self.recvs.items) |recv| {
            const slot = stream_mod.loopRecvSlot(self, recv) orelse continue;
            if (slot.cnx == cnx and slot.stream_id == stream_id and slot.used.load(.monotonic)) return true;
        }
        return false;
    }

    /// S3c loop-only: `picoquic_callback_stream_released` fired for (cnx, stream_id)
    /// (the native stream node is deleted in the same picoquic call). Prefer the
    /// live state for this identity so a stale dead state left over from a recycled
    /// cnx address cannot absorb the mark.
    fn noteStreamReleased(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) void {
        var dead_match: ?*stream_mod.StreamState = null;
        for (self.streams.items) |stream| {
            if (stream.cnx != cnx or stream.id != stream_id) continue;
            if (stream.used) {
                stream.released = true;
                return;
            }
            if (dead_match == null) dead_match = stream;
        }
        if (dead_match) |m| m.released = true;
    }

    /// S3c loop-only: the owning native cnx was deleted. Every native stream node
    /// and its app_stream_ctx were freed with it (no stream_released callback), so
    /// the native side can never deliver these StreamState pointers again.
    fn markCnxStreamsReleased(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        for (self.streams.items) |stream| {
            if (stream.cnx == cnx) {
                stream.released = true;
                stream.used = false;
            }
        }
    }

    /// Restore the StreamState pointer after a picoquic call that clears the
    /// native stream's app_stream_ctx (`picoquic_reset_stream`,
    /// `picoquic_stop_sending`). Without it the node's later retirement would not
    /// emit `picoquic_callback_stream_released` (frames.c checks a non-NULL ctx) and
    /// reset/stop streams would never be observed as released. Sets the ctx only on
    /// an existing node: a deleted id is below next_stream_id, so
    /// picoquic_find_stream_for_writing returns ALREADY_CLOSED instead of creating.
    fn reinstallStreamCtx(self: *Endpoint, cnx: *c.picoquic_cnx_t, stream_id: u64) void {
        const stream = self.findStream(cnx, stream_id) orelse return;
        _ = c.picoquic_set_app_stream_ctx(cnx, stream_id, stream);
    }

    /// Called by a caller thread after its last in-flight op completes on a
    /// slot the loop marked `reclaim_waiting`: wake the loop so it sweeps.
    pub fn signalReclaimWake(self: *Endpoint) void {
        if (self.wake_fd) |wfd| pump.signalWake(wfd);
    }

    // =========================================================================
    // Pump (loop-only; picoquic is driven from here and nowhere else)
    // =========================================================================

    fn pumpOutgoing(self: *Endpoint) tr.Error!bool {
        var sent = false;
        while (true) {
            // `.{}` compiles to a memset of the whole (~12 KiB) batch per
            // iteration; only `count` gates which slots are read (append
            // writes a slot before it can be sliced), so init just that.
            var batch: pump.OutgoingBatch = undefined;
            batch.count = 0;
            while (!batch.isFull()) {
                var send_len: usize = 0;
                var to: c.struct_sockaddr_storage = undefined;
                var from: c.struct_sockaddr_storage = undefined;
                var if_index: c_int = 0;
                var log_cid: c.picoquic_connection_id_t = undefined;
                var last_cnx: ?*c.picoquic_cnx_t = null;
                var packet: [c.PICOQUIC_MAX_PACKET_SIZE]u8 = undefined;
                if (c.picoquic_prepare_next_packet(self.quic, c.picoquic_current_time(), &packet, packet.len, &send_len, &to, &from, &if_index, &log_cid, &last_cnx) != 0) {
                    return error.ConnectionLost;
                }
                if (send_len == 0) break;
                if (test_hooks_enabled) {
                    // Test-only loss injection: consume the datagram without
                    // putting it on the wire (the engine's sent-record stays,
                    // so its PTO retransmits it).
                    var drop = false;
                    while (true) {
                        const cur = self.test_drop_outgoing.load(.acquire);
                        if (cur == 0) break;
                        if (self.test_drop_outgoing.cmpxchgWeak(cur, cur - 1, .acq_rel, .acquire) == null) {
                            drop = true;
                            break;
                        }
                    }
                    if (drop) {
                        sent = true;
                        continue;
                    }
                }
                const dest = ipFromSockaddr(to) catch return error.ConnectionLost;
                if (sameIpAddress(dest, magicsock.relayAddress())) {
                    if (batch.count > 0) {
                        try self.sendUdpBatch(batch.slice());
                        sent = true;
                        batch.count = 0;
                    }
                    self.sendRelayPacket(last_cnx, packet[0..send_len]);
                    sent = true;
                    continue;
                }
                if (!sameAddressFamily(self.socket.address, dest)) {
                    // One invalid peer path must not poison the endpoint pump.
                    if (batch.count == 0) return sent;
                    break;
                }
                batch.append(dest, packet[0..send_len]);
            }
            if (batch.count == 0) return sent;
            try self.sendUdpBatch(batch.slice());
            sent = true;
        }
    }

    fn sendUdpBatch(self: *Endpoint, batch: []net.OutgoingMessage) tr.Error!void {
        if (self.gso_enabled and batch.len > 1) {
            const seg_size = batch[0].data_len;
            const dest = batch[0].address;
            var uniform = true;
            for (batch[1..]) |msg| {
                // UDP_SEGMENT splits ONE datagram sent to ONE destination: every
                // segment of a GSO sendmsg goes to `dest`. A batch that mixes
                // peers (an endpoint that dials while it accepts) must not be
                // coalesced, or one peer's packet is delivered to the other
                // peer — the pico-own-key failure (the key of the accepting
                // peer's handshake checked in the dialled one).
                if (msg.data_len != seg_size or !sameIpAddress(msg.address.*, dest.*)) {
                    uniform = false;
                    break;
                }
            }
            if (uniform and seg_size > 0) {
                var gso_buf: [pump.outgoing_batch_size * c.PICOQUIC_MAX_PACKET_SIZE]u8 = undefined;
                var offset: usize = 0;
                for (batch) |msg| {
                    @memcpy(gso_buf[offset..][0..msg.data_len], msg.data_ptr[0..msg.data_len]);
                    offset += msg.data_len;
                }
                var control_buf: [udp_cmsg.send_control_space]u8 = undefined;
                var enc = udp_cmsg.Encoder.init(&control_buf);
                enc.pushSegmentSize(@intCast(seg_size)) catch {
                    try self.sendBatchDatagrams(batch);
                    return;
                };
                // GSO path must never silently drop a full batch: GsoRejected →
                // disable GSO and deliver per-datagram; Transient is covered by
                // QUIC retransmission; a refused destination stays with that
                // destination (never a pump error). A closed socket is the
                // endpoint's own end and is reported to the pump.
                udp_cmsg.sendDatagram(self.socket.handle, dest, gso_buf[0..offset], enc.finish(), true) catch |err| switch (err) {
                    error.GsoRejected => {
                        self.gso_enabled = false;
                        try self.sendBatchDatagrams(batch);
                    },
                    error.Transient, error.PortZero, error.SendFailed, error.Inval, error.MsgSize => {},
                    error.SocketClosed => return error.ConnectionLost,
                };
                return;
            }
        }
        try self.sendBatchDatagrams(batch);
    }

    /// One datagram at a time through the shared send door: refuses a port-0
    /// destination and sorts the errno itself (never `std`'s send, which
    /// panics on EINVAL in a Debug build; a refused destination is loss that
    /// retransmission covers, never an endpoint pump error). A closed socket
    /// is the endpoint's own end: reported, so the pump goes broken instead
    /// of spinning on a dead descriptor.
    fn sendBatchDatagrams(self: *Endpoint, batch: []net.OutgoingMessage) tr.Error!void {
        for (batch) |msg| {
            udp_cmsg.sendDatagram(self.socket.handle, msg.address, msg.data_ptr[0..msg.data_len], &.{}, false) catch |err| switch (err) {
                error.SocketClosed => return error.ConnectionLost,
                else => {},
            };
        }
    }

    /// pico-relay: one relay answer. An answer whose connection has no
    /// known relay peer (or a stateless answer with no last relay source),
    /// and an answer the relay refuses to take, cost that packet — counted
    /// (`dropped_relay_no_peer` / `dropped_relay_send_failed`) and never a
    /// pump failure: picoquic retransmits, and a stranger must not be able
    /// to break the endpoint by flooding first flights. (No `try` at the
    /// call site; a dead socket stays an error elsewhere.)
    fn sendRelayPacket(self: *Endpoint, cnx: ?*c.picoquic_cnx_t, data: []const u8) void {
        const relay = self.relay orelse {
            self.dropped_relay_no_peer += 1;
            return;
        };
        const peer = if (cnx) |cptr|
            self.relayPeerFor(cptr) orelse {
                self.dropped_relay_no_peer += 1;
                return;
            }
        else
            self.last_relay_src orelse {
                self.dropped_relay_no_peer += 1;
                return;
            };
        relay.send(peer, data) catch {
            self.dropped_relay_send_failed += 1;
        };
    }

    fn pumpRelayIncoming(self: *Endpoint) tr.Error!bool {
        const relay = self.relay orelse return false;
        // L5 T2-6: the relay receive buffer is the declared datagram ceiling
        // (`pump.incoming_datagram_size` = `shared.limits.max_datagram`), not
        // the old 2048 literal. `HomeRelay.enqueue` caps inbound items at the
        // same ceiling, so a legal relay datagram always fits (measured by the
        // comptime assertion below) and is dequeued instead of stalling at
        // the head with `error.ConnectionLost`.
        comptime {
            if (pump.incoming_datagram_size != limits.max_datagram)
                @compileError("L5 drift: relay receive buffer != shared.limits.max_datagram");
            if (pump.incoming_datagram_size < c.PICOQUIC_MAX_PACKET_SIZE)
                @compileError("L5 drift: relay receive buffer smaller than PICOQUIC_MAX_PACKET_SIZE");
        }
        var buffer: [pump.incoming_datagram_size]u8 = undefined;
        var progressed = false;
        while (true) {
            const msg = (try relay.recv(&buffer)) orelse return progressed;
            self.noteIngressForTest(msg.data.len);
            self.last_relay_src = msg.src;
            var from = sockaddrFromIp(magicsock.relayAddress());
            var to = sockaddrFromIp(self.pathLocalAddress(magicsock.relayAddress()));
            // A relayed datagram that fits the declared receive buffer but
            // exceeds the engine wire ceiling is a counted per-datagram drop
            // AFTER dequeue: the item is already off the queue, so it can
            // never poison the head, and it must not feed the endpoint's
            // pump-failure streak. Bind routing state only for datagrams that
            // actually reach the engine wrapper.
            if (msg.data.len > c.PICOQUIC_MAX_PACKET_SIZE) {
                self.dropped_oversize_datagrams += 1;
                progressed = true;
                continue;
            }
            // pico-relay rule 1: only a connection this packet created is
            // tied to the relay sender. Snapshot picoquic's list before the
            // ingest: `first_cnx` alone does not say "new" (a relayed Version
            // Negotiation, unknown-version long header or short-header
            // garbage names an existing connection).
            const before = self.snapshotRelayCnxs();
            const outcome = self.incomingPacket(msg.data, &from, &to, magicsock.relayAddress());
            if (outcome.ret != 0) {
                self.dropped_rejected_datagrams += 1;
                progressed = true;
                continue;
            }
            // Rule 1 only: this packet created the connection. An existing
            // connection is never tied by a packet; rule 2 (hand-over, the
            // proven key) owns it.
            if (outcome.cnx) |cnx| {
                if (self.relayCnxWasCreated(cnx, before)) self.bindRelayIncoming(cnx, msg.src, true);
            }
            _ = try self.pumpOutgoing();
            progressed = true;
        }
    }

    fn pumpIncoming(self: *Endpoint, wait: bool) tr.Error!bool {
        return switch (builtin.os.tag) {
            .linux => self.pumpIncomingLinux(wait),
            else => self.pumpIncomingPortable(wait),
        };
    }

    /// Linux event-driven receive: recvmmsg(DONTWAIT) first; on EAGAIN, one
    /// `ppoll({socket, wake_fd})` only when picoquic has a positive wake delay
    /// and the caller allowed waiting. Never zero-timeout busy-polls.
    ///
    /// L5 T2-6: the batch lives in endpoint-owned scratch (`self.incoming_batch`)
    /// and each datagram is an independent outcome — a truncated/over-capacity
    /// message is counted in `dropped_truncated_datagrams` and the rest of the
    /// batch still reaches `ingestIncomingBatch`. Only a true recvmmsg failure
    /// (or ppoll failure) propagates `error.ConnectionLost`.
    fn pumpIncomingLinux(self: *Endpoint, wait: bool) tr.Error!bool {
        var progressed = false;
        const batch = &self.incoming_batch;
        for (0..max_receive_batches_per_call) |_| {
            batch.init();
            // (a) non-blocking recvmmsg batch
            var outcome = pump.recvmmsgDontWait(self.socket.handle, batch, parseIncomingFrom) catch
                return error.ConnectionLost;
            self.dropped_truncated_datagrams += outcome.dropped_truncated;
            if (outcome.count == 0 and outcome.dropped_truncated == 0) {
                if (progressed or !wait) break;
                // (b) wake_delay ≤ 0 ⇒ return immediately (outgoing/timer work)
                const wake_delay_us = c.picoquic_get_next_wake_delay(
                    self.quic,
                    c.picoquic_current_time(),
                    @intCast(pump.max_wait_ns / std.time.ns_per_us),
                );
                const wait_ns = pump.waitNsFromWakeDelayUs(wake_delay_us) orelse break;
                // (c) ONE blocking ppoll on socket + command wake fd
                const ready = pump.waitSocketOrWake(self.socket.handle, self.wake_fd, wait_ns) catch
                    return error.ConnectionLost;
                if (ready.wake_ready) {
                    if (self.wake_fd) |wfd| pump.drainWake(wfd);
                    // Command pending — exit so run() can drainInbox promptly.
                    break;
                }
                if (!ready.socket_ready) break;
                outcome = pump.recvmmsgDontWait(self.socket.handle, batch, parseIncomingFrom) catch
                    return error.ConnectionLost;
                self.dropped_truncated_datagrams += outcome.dropped_truncated;
                if (outcome.count == 0 and outcome.dropped_truncated == 0) break;
            }
            if (outcome.count > 0) self.ingestIncomingBatch(batch.messages[0..outcome.count]);
            // A batch that only produced counted drops is still progress: keep
            // draining non-blocking instead of falling into the wait path.
            progressed = true;
        }
        return progressed;
    }

    fn pumpIncomingPortable(self: *Endpoint, wait: bool) tr.Error!bool {
        var progressed = false;
        const batch = &self.incoming_batch;
        for (0..max_receive_batches_per_call) |_| {
            batch.init();
            const timeout = if (progressed or !wait) pump.drain_timeout else pump.wait_timeout;
            const maybe_err, const count = self.socket.receiveManyTimeout(
                self.io_inst,
                &batch.messages,
                batch.data,
                .{},
                timeout,
            );
            if (maybe_err) |err| switch (err) {
                error.Timeout => break,
                else => return error.ConnectionLost,
            };
            // Truncated messages carry `flags.trunc`/`flags.ctrunc` on this
            // path; `ingestIncomingBatch` counts and drops them per datagram.
            self.ingestIncomingBatch(batch.messages[0..count]);
            progressed = true;
        }
        return progressed;
    }

    /// Direct-path ingest (L5 T2-6): every datagram is an independent
    /// outcome. A truncated/over-capacity message, a datagram that fits the
    /// declared receive buffer but exceeds `PICOQUIC_MAX_PACKET_SIZE`
    /// (picoquic rejects those with a zero/empty return — packet.c:801-803,
    /// 903-905, 2415-2457 — so the wrapper accounts the drop explicitly), or a
    /// nonzero wrapper return is a counted drop; the remaining datagrams are
    /// still processed and none of them feed `consecutive_pump_errors`.
    fn ingestIncomingBatch(self: *Endpoint, messages: []const net.IncomingMessage) void {
        for (messages) |message| {
            self.noteIngressForTest(message.data.len);
            if (message.flags.trunc or message.flags.ctrunc) {
                self.dropped_truncated_datagrams += 1;
                continue;
            }
            if (message.data.len > c.PICOQUIC_MAX_PACKET_SIZE) {
                self.dropped_oversize_datagrams += 1;
                continue;
            }
            var from = sockaddrFromIp(message.from);
            var to = sockaddrFromIp(self.pathLocalAddress(message.from));
            if (self.incomingPacket(message.data, &from, &to, message.from).ret != 0) {
                self.dropped_rejected_datagrams += 1;
                continue;
            }
        }
    }

    fn parseIncomingFrom(storage: *const c.struct_sockaddr_storage) error{ConnectionLost}!net.IpAddress {
        return ipFromSockaddr(storage.*) catch error.ConnectionLost;
    }

    /// L5 test-only ingress observation (compiled out of release products):
    /// records each datagram that reaches the wrapper ingress and the largest
    /// length seen.
    fn noteIngressForTest(self: *Endpoint, len: usize) void {
        if (test_hooks_enabled) {
            self.test_ingress_datagrams += 1;
            if (len > self.test_ingress_max_len) self.test_ingress_max_len = len;
        }
    }

    fn pathLocalAddress(self: *Endpoint, peer: net.IpAddress) net.IpAddress {
        _ = peer;
        return self.local_address;
    }

    fn firstCompatibleIpAddr(self: *Endpoint, peer: tr.NodeAddr) ?net.IpAddress {
        var it = peer.ipAddrs();
        while (it.next()) |ip| {
            if (sameAddressFamily(self.socket.address, ip)) return ip;
        }
        return null;
    }

    /// L5 T3-7: per-cnx relay-peer index. Insert/update is one O(1) map
    /// operation (no whole-list scan); `test_visit_count` records the one
    /// resolved indexed entry.
    fn rememberRelayPeer(self: *Endpoint, cnx: *c.picoquic_cnx_t, peer: key.NodeId) tr.Error!void {
        const gop = self.relay_peers.getOrPut(self.allocator, cnx) catch return error.OutOfMemory;
        gop.value_ptr.* = peer;
        if (test_hooks_enabled) self.test_visit_count += 1;
    }

    /// L5 T3-7: O(1) removal by cnx key.
    fn forgetRelayPeer(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        if (self.relay_peers.remove(cnx)) {
            if (test_hooks_enabled) self.test_visit_count += 1;
        }
    }

    /// FR1 R4: drop and free the per-cnx client ALPN offer. Tied to cnx
    /// deletion (guardedDeleteCnx / noteCnxDead); a later cnx at the same
    /// recycled address must never inherit the old offer.
    fn forgetClientAlpnOffer(self: *Endpoint, cnx: *c.picoquic_cnx_t) void {
        if (self.client_alpn_offers.fetchRemove(cnx)) |kv| self.allocator.destroy(kv.value);
    }

    fn clientAlpnOfferFor(self: *Endpoint, cnx: *c.picoquic_cnx_t) ?*ClientAlpnOffer {
        return self.client_alpn_offers.get(cnx);
    }

    /// L5 T3-7: O(1) lookup by cnx key (was a whole-list scan).
    fn relayPeerFor(self: *Endpoint, cnx: *c.picoquic_cnx_t) ?key.NodeId {
        if (self.relay_peers.get(cnx)) |peer| {
            if (test_hooks_enabled) self.test_visit_count += 1;
            return peer;
        }
        return null;
    }

    /// pico-relay: record picoquic's live connection list into the endpoint's
    /// `relay_cnx_before` scratch. Returns the count, or null when the list
    /// is at/over the configured cap (then no new server connection can be
    /// created: picoquic answers SERVER_BUSY at `max_connections`).
    fn snapshotRelayCnxs(self: *Endpoint) ?usize {
        var n: usize = 0;
        var maybe_cnx: ?*c.picoquic_cnx_t = c.picoquic_get_first_cnx(self.quic);
        while (maybe_cnx) |cnx| : (maybe_cnx = c.picoquic_get_next_cnx(cnx)) {
            if (n == self.relay_cnx_before.len) return null;
            self.relay_cnx_before[n] = cnx;
            n += 1;
        }
        if (n == self.relay_cnx_before.len) return null;
        return n;
    }

    /// pico-relay rule 1: `cnx` was absent from the pre-ingest list, so this
    /// packet created it.
    fn relayCnxWasCreated(self: *Endpoint, cnx: *c.picoquic_cnx_t, before: ?usize) bool {
        const n = before orelse return false;
        for (self.relay_cnx_before[0..n]) |prev| {
            if (prev == cnx) return false;
        }
        return true;
    }

    /// pico-relay: tie `src` to `cnx`. Only a connection this packet created
    /// (`created`) is tied to the sender named by the relay; an existing
    /// connection is never tied and never re-labelled by a packet (rule 2,
    /// the proven key, sets it at hand-over). Only a server connection is
    /// tied; a missing-entry allocation is counted, never a silent `catch {}`.
    fn bindRelayIncoming(self: *Endpoint, cnx: *c.picoquic_cnx_t, src: key.NodeId, created: bool) void {
        if (!created) return;
        if (c.picoquic_is_client(cnx) != 0) return;
        self.rememberRelayPeer(cnx, src) catch {
            self.dropped_relay_no_entry += 1;
        };
    }

    fn incomingPacket(
        self: *Endpoint,
        bytes: []const u8,
        from: *c.struct_sockaddr_storage,
        to: *c.struct_sockaddr_storage,
        remote: net.IpAddress,
    ) struct { ret: c_int, cnx: ?*c.picoquic_cnx_t } {
        const mut_ptr: [*c]u8 = @constCast(bytes.ptr);
        var first_cnx: ?*c.picoquic_cnx_t = null;
        if (self.closing) {
            return .{ .ret = c.iroh_picoquic_incoming_packet_filtered(
                self.quic,
                mut_ptr,
                bytes.len,
                @ptrCast(from),
                @ptrCast(to),
                0,
                0,
                c.picoquic_current_time(),
                refuseAllIncomingC,
                null,
                &first_cnx,
            ), .cnx = first_cnx };
        }
        if (self.incoming_filter) |filter| {
            var tramp = IncomingFilterTrampoline{
                .filter = filter,
                .remote = remote,
                .datagram = bytes,
            };
            return .{ .ret = c.iroh_picoquic_incoming_packet_filtered(
                self.quic,
                mut_ptr,
                bytes.len,
                @ptrCast(from),
                @ptrCast(to),
                0,
                0,
                c.picoquic_current_time(),
                incomingFilterC,
                &tramp,
                &first_cnx,
            ), .cnx = first_cnx };
        }
        return .{ .ret = c.picoquic_incoming_packet_ex(
            self.quic,
            mut_ptr,
            bytes.len,
            @ptrCast(from),
            @ptrCast(to),
            0,
            0,
            &first_cnx,
            c.picoquic_current_time(),
        ), .cnx = first_cnx };
    }
};

/// FR3 §4.1/§4.2: stable endpoint-owned connection wrapper slot. Never
/// individually allocated/freed during endpoint life; reused by slot with a
/// fresh u64 generation cookie. Every mutable field is loop-owned; caller
/// threads read only the handle's by-value fields plus the immutable
/// `endpoint` pointer.
pub const ConnectionImpl = struct {
    endpoint: *Endpoint,
    slot_index: u16,
    /// Wrapper identity (u64); 0 = never issued. Bumped on every bind,
    /// maxInt poisons the slot, never wraps.
    generation: u64 = 0,
    poisoned: bool = false,
    /// Occupancy visible to commands; terminal records become inactive at a
    /// safe loop boundary (never freeing the slot).
    active: bool = false,
    cnx: ?*c.picoquic_cnx_t = null,
    remote: key.NodeId = std.mem.zeroes(key.NodeId),
    alpn_storage: [64]u8 = undefined,
    alpn_len: usize = 0,
    closed: bool = false,
    remote_closed: bool = false,
    has_tails: bool = false,
    pending_accept: bool = false,
    accept_order: u64 = 0,
    /// Program-set stream-accept wait limit (microseconds, 0 = no limit),
    /// loop-owned via the `set_accept_timeout` command.
    accept_timeout_us: u64 = 0,
    /// Terminal close record has been captured and pushed to linked FFI boxes
    /// (first-writer-wins).
    terminal_captured: bool = false,
    selected_path: ?path_observability.SelectedPath = null,
    remote_close_code: u64 = 0,
    /// FR3 §4.2: bounded inline close reason (authenticated received prefix,
    /// capped at 8192). Never an ArrayList; reset at rebind without memset.
    remote_close_reason: [max_close_reason_len]u8 = undefined,
    remote_close_reason_len: usize = 0,
    next_stream_scan: usize = 0,
    /// Loop-published M6 test observation: true once the peer sent any
    /// RESET_STREAM on this connection (`noteRecvReset`). Read through the
    /// generation-keyed `recv_reset_observed` command.
    recv_reset_observed: bool = false,
    /// FR3 §4.5: intrusive doubly linked list of FFI close-read records owned
    /// by this wrapper slot (loop critical section). Emptied by terminal push;
    /// asserted empty at the next bind. `close_box_count` mirrors the length.
    close_boxes: ?*ffi_close.CloseRead = null,
    close_box_count: usize = 0,
    /// L5 T2-27: endpoint-owned retained local close reason handed to
    /// `picoquic_close_ex`. picoquic stores the pointer in
    /// `cnx->local_error_reason` and reads it whenever it formats the pending
    /// CONNECTION_CLOSE frame, so the bytes must stay alive until the owning
    /// cnx is deleted (`guardedDeleteCnx` / engine death). First-writer-wins;
    /// released exactly once (see `releaseLocalCloseReason`).
    local_close_reason: ?[:0]u8 = null,

    pub const has_conn_identity = true;

    fn snapshotAlpn(self: *ConnectionImpl, cnx: *c.picoquic_cnx_t) void {
        self.alpn_len = 0;
        const negotiated = c.picoquic_tls_get_negotiated_alpn(cnx);
        if (negotiated == null) return;
        const slice = std.mem.span(negotiated);
        if (slice.len == 0 or slice.len > self.alpn_storage.len) return;
        @memcpy(self.alpn_storage[0..slice.len], slice);
        self.alpn_len = slice.len;
    }

    /// Preserve the last live path before teardown makes `cnx` invalid.
    fn snapshotSelectedPath(self: *ConnectionImpl) void {
        const cnx = self.cnx orelse return;
        if (selectedPathFor(cnx)) |selected| self.selected_path = selected;
    }

    // ── Caller-thread surface: handle validation + generation-keyed commands.
    // The caller may read only its by-value generation/slot_index and the
    // immutable endpoint pointer; every mutable slot field is read on the loop.

    pub fn pubOpenBi(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) tr.Error!tr.BiStream {
        var completion: Completion(OpenBiResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .open_bi = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    pub fn pubAcceptBi(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) tr.Error!tr.BiStream {
        var completion: Completion(AcceptBiResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .accept_bi = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    pub fn pubOpenUni(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) tr.Error!tr.SendStream {
        var completion: Completion(OpenUniResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .open_uni = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    pub fn pubAcceptUni(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) tr.Error!tr.RecvStream {
        var completion: Completion(AcceptUniResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .accept_uni = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    /// Program-set stream-accept wait limit for this connection (`null` clears
    /// it, 0 = no limit). Loop-applied via a command so `doParkStreamAccept`
    /// reads it without a race.
    pub fn pubSetAcceptTimeout(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16, timeout_ns: ?i64) void {
        var completion: Completion(VoidResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .set_accept_timeout = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .timeout_ns = timeout_ns,
            .completion = &completion,
        } }, &node);
        // The command has no failure result (a stale/closed connection is a
        // no-op completion with `{}`), so discard any transport error here.
        completion.awaitResult(self.endpoint.io_inst) catch {};
    }
    /// FR3 §3.4: same-generation closed tombstone returns its own retained
    /// NodeId; stale/zero/poisoned returns the neutral all-zero NodeId.
    pub fn pubRemoteNodeId(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) tr.NodeId {
        var completion: Completion(NodeIdResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .remote_node_id = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    /// FR3 §3.4 / FR3c: own retained ALPN/null for a same-generation closed
    /// tombstone; null for stale/zero/poisoned/stopped-loop handles. The loop
    /// copies the bounded ALPN into the by-value result before completing, so
    /// it never aliases reusable slot storage.
    pub fn pubAlpn(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) ?tr.Connection.Alpn {
        var completion: Completion(AlpnResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .alpn = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    /// FR3 §4.4/P3: the peer address is read ONLY on the loop (never a caller
    /// thread picoquic dereference). Stale/closed/broken returns null.
    pub fn pubRemoteAddress(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) ?net.IpAddress {
        var completion: Completion(RemoteAddressResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .remote_address = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    /// Close with the historical default application code and reason.
    pub fn pubClose(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) void {
        self.pubCloseWith(handle_generation, handle_slot_index, 0, "");
    }

    /// Close with the caller's peer-visible QUIC application code and reason.
    /// FR3 §3.4: a second close, or a close on a stale handle, is a no-op.
    pub fn pubCloseWith(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16, error_code: u64, reason: []const u8) void {
        var completion: Completion(void) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .close_conn = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .error_code = error_code,
            .reason = reason,
            .completion = &completion,
        } }, &node);
        completion.awaitResult(self.endpoint.io_inst);
    }
    /// FR3 §3.4: io() reads the immutable endpoint pointer/IO and does not lock
    /// or fail.
    pub fn pubIo(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) std.Io {
        _ = handle_generation;
        _ = handle_slot_index;
        return self.endpoint.io_inst;
    }
    pub fn pubStats(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) tr.ConnectionStats {
        var completion: Completion(StatsResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .connection_stats = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    /// Test-only (M6 delayed-FIN support): loop-published peer RESET_STREAM
    /// observation, read through a generation-keyed command.
    pub fn pubRecvResetObservedForTest(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16) bool {
        var completion: Completion(bool) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .recv_reset_observed = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
    /// Test-only (M6 reclamation evidence): the recv slot behind `recv` has
    /// left the live slot table, read through a generation-keyed command.
    pub fn pubRecvSlotReclaimedForTest(self: *ConnectionImpl, handle_generation: u64, handle_slot_index: u16, recv: *RecvImpl) bool {
        var completion: Completion(bool) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(self.endpoint, .{ .recv_slot_reclaimed = .{
            .conn_slot_index = handle_slot_index,
            .conn_generation = handle_generation,
            .recv = recv,
            .completion = &completion,
        } }, &node);
        return completion.awaitResult(self.endpoint.io_inst);
    }
};

const SendImpl = stream_mod.SendImpl;
const RecvImpl = stream_mod.RecvImpl;

/// Runs on the event loop (synchronous inside picoquic_incoming_packet): the
/// callback mutates loop-owned tables directly and never blocks.
fn callback(cnx: ?*c.picoquic_cnx_t, stream_id: u64, bytes: [*c]u8, length: usize, event: c.picoquic_call_back_event_t, callback_ctx: ?*anyopaque, stream_ctx: ?*anyopaque) callconv(.c) c_int {
    const endpoint: *Endpoint = @ptrCast(@alignCast(callback_ctx.?));
    if (endpoint.stopping) return 0;
    if (event == c.picoquic_callback_request_alpn_list) {
        // FR1 R4: append the per-cnx offer entries beyond the seeded primary.
        // The linked picoquic seeds alpn_vec[0] from cnx->alpn (alpn_count = 1)
        // and then always invokes this callback; doConnect always primes
        // cnx->alpn with offer.storage[0]. The offer is per-cnx, so Retry
        // reinitialization (picoquic_reset_cnx → picoquic_initialize_tls_stream)
        // re-appends the same list and a later dial cannot overwrite it.
        // Never fail this callback — a missing extra must not abort the hello.
        if (bytes != null) {
            if (cnx) |cptr| {
                if (endpoint.clientAlpnOfferFor(cptr)) |offer| {
                    var i: usize = 1;
                    while (i < offer.count) : (i += 1) {
                        _ = c.picoquic_add_proposed_alpn(bytes, @ptrCast(&offer.storage[i]));
                    }
                }
            }
        }
    } else if (event == c.picoquic_callback_stream_data or event == c.picoquic_callback_stream_fin) {
        const stream = streamFromCtx(endpoint, cnx.?, stream_id, stream_ctx) orelse return -1;
        if (length > 0) stream.recvq.append(endpoint.allocator, bytes[0..length]) catch return -1;
        if (event == c.picoquic_callback_stream_fin) stream.fin = true;
    } else if (event == c.picoquic_callback_stream_reset) {
        const stream = streamFromCtx(endpoint, cnx.?, stream_id, stream_ctx) orelse return -1;
        stream.reset = true;
        // Public getter: RESET_STREAM lands in stream->remote_error.
        const code = c.picoquic_get_remote_stream_error(cnx.?, stream_id);
        if (stream.recv_reset_code == null) stream.recv_reset_code = code;
        endpoint.noteRecvReset(cnx.?, stream_id, code);
    } else if (event == c.picoquic_callback_stop_sending) {
        // RFC 9000 S3.5: acknowledge the peer's receive-side abort by
        // resetting our sending half (legacy parity). Carry the peer's
        // STOP_SENDING application error (engine state) onto the public
        // SendStream slots and onto the RESET_STREAM we send back.
        const stream = streamFromCtx(endpoint, cnx.?, stream_id, stream_ctx) orelse return -1;
        const code = c.iroh_picoquic_stream_remote_stop_error(cnx.?, stream_id);
        stream.send_stopped = true;
        stream.peer_stopped = true;
        if (stream.stop_code == null) stream.stop_code = code;
        endpoint.noteSendStopped(cnx.?, stream_id, code);
        const reset_ret = c.picoquic_reset_stream(cnx.?, stream_id, code);
        // picoquic_reset_stream clears the node's app_stream_ctx; restore it so
        // the node's later retirement still delivers stream_released (S3c).
        endpoint.reinstallStreamCtx(cnx.?, stream_id);
        // A stop that arrives after our FIN was sent (before it was
        // acknowledged) is delivered by our picoquic copy; the reset then has
        // no effect (PICOQUIC_ERROR_STREAM_ALREADY_CLOSED): no RESET_STREAM
        // follows, the FIN may still be retransmitted, and `stopped()` reports
        // the peer's code recorded above. That is the wanted outcome, not an
        // error that would kill the connection.
        if (reset_ret != 0 and reset_ret != c.PICOQUIC_ERROR_STREAM_ALREADY_CLOSED) return -1;
    } else if (event == c.picoquic_callback_stream_released) {
        // Picoquic fully retired the stream: drop our app_stream_ctx and mark the
        // matching StreamState released. picoquic deletes the native stream node in
        // the same call right after this callback (frames.c
        // picoquic_delete_stream_if_closed), so no later callback can deliver the
        // pointer. The state itself stays alive until the reclaim sweep proves no
        // logical borrower remains (unread queue, pending handoff, live recv/send
        // slot) — see Endpoint.streamReclaimable.
        if (stream_ctx != null) c.picoquic_unlink_app_stream_ctx(cnx.?, stream_id);
        endpoint.noteStreamReleased(cnx.?, stream_id);
    } else if (event == c.picoquic_callback_ready) {
        // Handoff before a coalesced/immediate peer CLOSE can mark cnx_dead
        // and turn a successful handshake into a 15s connect Timeout.
        if (cnx) |live| {
            if (c.picoquic_is_client(live) != 0) {
                endpoint.completeConnectIfWaiting(live);
            } else if (!endpoint.acceptedServerContains(live)) {
                // Reserve an authenticated server hand-off at ready, while the
                // verifier and native metadata still exist. If capacity is
                // exhausted leave cleanup/error delivery to the accept loop:
                // deleting a native connection inside its callback is unsafe.
                if (endpoint.handOffConnection(live, true, false)) |conn| {
                    endpoint.next_accept_order += 1;
                    conn.impl.accept_order = endpoint.next_accept_order;
                    conn.impl.pending_accept = true;
                } else |_| endpoint.removeAcceptedServerCnx(live);
            }
        }
    } else if (event == c.picoquic_callback_close or
        event == c.picoquic_callback_application_close or
        event == c.picoquic_callback_stateless_reset)
    {
        // The cnx is dying (remote close, or the synchronous delete-time
        // callback from our own picoquic_delete_cnx): sweep all Zig state
        // tied to it. Idempotent. picoquic owns deletion for server cnxs.
        endpoint.noteCnxDead(cnx.?);
    }
    return 0;
}

/// Prefer the O(1) picoquic `app_stream_ctx` when present; fall back to the
/// Zig table (and register ctx for subsequent events) on first sighting.
fn streamFromCtx(
    endpoint: *Endpoint,
    cnx: *c.picoquic_cnx_t,
    stream_id: u64,
    stream_ctx: ?*anyopaque,
) ?*stream_mod.StreamState {
    if (stream_ctx) |ctx| {
        const stream: *stream_mod.StreamState = @ptrCast(@alignCast(ctx));
        // Stale ctx after reclaim (used=false) or after a recycled stream_id:
        // refuse and re-resolve so we never append into a tombstoned slot.
        if (stream.used and stream.cnx == cnx and stream.id == stream_id) return stream;
    }
    return endpoint.streamFor(cnx, stream_id);
}

// =============================================================================
// Vtable adapters — thin command submitters. None of these touch picoquic.
// =============================================================================

/// FR3 §4.4 stopped/neutral result for a command that could not be enqueued
/// because the loop closed submission. Never reads slot state.
fn completeStoppedCommand(io: std.Io, command: Command) void {
    switch (command) {
        .connect => |cmd| cmd.completion.complete(io, error.ConnectionLost),
        .accept => |cmd| cmd.completion.complete(io, error.ConnectionLost),
        .open_bi => |cmd| cmd.completion.complete(io, error.NotConnected),
        .accept_bi => |cmd| cmd.completion.complete(io, error.NotConnected),
        .open_uni => |cmd| cmd.completion.complete(io, error.NotConnected),
        .accept_uni => |cmd| cmd.completion.complete(io, error.NotConnected),
        .set_accept_timeout => |cmd| cmd.completion.complete(io, {}),
        .poll_accept => |cmd| cmd.completion.complete(io, error.ConnectionLost),
        .poll_inbound_uni => |cmd| cmd.completion.complete(io, error.NotConnected),
        .selected_path => |cmd| cmd.completion.complete(io, null),
        .connection_closed => |cmd| cmd.completion.complete(io, true),
        .remote_address => |cmd| cmd.completion.complete(io, null),
        .remote_node_id => |cmd| cmd.completion.complete(io, std.mem.zeroes(NodeIdResult)),
        .alpn => |cmd| cmd.completion.complete(io, null),
        .connection_stats => |cmd| cmd.completion.complete(io, .{}),
        .recv_reset_observed => |cmd| cmd.completion.complete(io, false),
        .recv_slot_reclaimed => |cmd| cmd.completion.complete(io, true),
        .ffi_acquire_close_read => |cmd| cmd.completion.complete(io, .stale),
        .ffi_read_close => |cmd| cmd.completion.complete(io, .{ .closed = true, .code = 0, .needed = 0, .copied = false }),
        .ffi_unlink_close_read => |cmd| cmd.completion.complete(io, {}),
        .ffi_linked_box_count => |cmd| cmd.completion.complete(io, 0),
        .fr3_active_count => |cmd| cmd.completion.complete(io, 0),
        .fr3_reason_bytes => |cmd| cmd.completion.complete(io, 0),
        .fr3_native_count => |cmd| cmd.completion.complete(io, 0),
        .fr3_accepted_count => |cmd| cmd.completion.complete(io, 0),
        .fr3_released_check => |cmd| cmd.completion.complete(io, false),
        .fr3_remove_paths_for_test => |cmd| cmd.completion.complete(io, false),
        .fr3_install_detached_conn_for_test => |cmd| cmd.completion.complete(io, null),
        .fr3_mark_broken => |cmd| cmd.completion.complete(io, {}),
        .set_relay => |cmd| cmd.completion.complete(io, error.ConnectionLost),
        .send_bytes => |cmd| cmd.completion.complete(io, error.NotConnected),
        .send_some => |cmd| cmd.completion.complete(io, error.NotConnected),
        .send_fin => |cmd| cmd.completion.complete(io, error.NotConnected),
        .send_reset => |cmd| cmd.completion.complete(io, {}),
        .send_stopped => |cmd| cmd.completion.complete(io, error.ConnectionLost),
        .recv_stop => |cmd| cmd.completion.complete(io, error.NotConnected),
        .recv_read => |cmd| cmd.completion.complete(io, .degraded),
        .close_conn => |cmd| cmd.completion.complete(io, {}),
        .close_all_conns => |cmd| cmd.completion.complete(io, {}),
        .begin_close => |cmd| cmd.completion.complete(io, {}),
        .set_alpns => |cmd| cmd.completion.complete(io, error.EndpointClosed),
        .set_incoming_filter => |cmd| cmd.completion.complete(io, {}),
        .shutdown => |cmd| cmd.completion.complete(io, {}),
        .test_hook => |cmd| if (test_hooks_enabled) completeStoppedTestHook(io, cmd),
    }
}

fn completeStoppedTestHook(io: std.Io, cmd: TestHookCommand) void {
    switch (cmd) {
        .snapshot => |comp| comp.complete(io, .{}),
        .reset_counters => |comp| comp.complete(io, {}),
        .probe_complete_connect => |comp| comp.completion.complete(io, 0),
        .probe_sweep_waiters => |comp| comp.completion.complete(io, 0),
        .probe_relay_peer_for => |comp| comp.completion.complete(io, 0),
        .probe_remember_relay_peer => |comp| comp.completion.complete(io, 0),
        .probe_forget_relay_peer => |comp| comp.completion.complete(io, 0),
        .probe_bind_relay_incoming => |comp| comp.completion.complete(io, null),
        .probe_relay_peer_value => |comp| comp.completion.complete(io, null),
        .probe_local_cnxid => |comp| comp.completion.complete(io, null),
        .probe_relay_reset_secret => |comp| comp.completion.complete(io, null),
        .inspect_close_reason => |comp| comp.completion.complete(io, .{}),
        .set_fail_close_pump => |comp| comp.completion.complete(io, {}),
        .set_fail_recv_stop => |comp| comp.completion.complete(io, {}),
        .loop_rounds => |comp| comp.completion.complete(io, 0),
        .stop_then_close => |comp| comp.completion.complete(io, error.NotConnected),
        .set_recv_read_deadline => |comp| comp.completion.complete(io, 0),
        .stream_released => |comp| comp.completion.complete(io, false),
        .stop_then_unhold => |comp| comp.completion.complete(io, error.NotConnected),
        .stop_sending_with_code => |comp| comp.completion.complete(io, error.NotConnected),
        .stop_sending_frame => |comp| comp.completion.complete(io, error.NotConnected),
        .observed_address_frame => |comp| comp.completion.complete(io, error.NotConnected),
        .send_acked => |comp| comp.completion.complete(io, false),
    }
}

/// Test-only: QUIC varint encode (RFC 9000 section 16) for the raw
/// STOP_SENDING frame hook.
fn encodeTestQuicVarint(out: []u8, value: u64) usize {
    if (value < 64) {
        out[0] = @intCast(value);
        return 1;
    } else if (value < 16384) {
        std.mem.writeInt(u16, out[0..2], @intCast(value | 0x4000), .big);
        return 2;
    } else if (value < (1 << 30)) {
        std.mem.writeInt(u32, out[0..4], @intCast(value | 0x8000_0000), .big);
        return 4;
    } else {
        std.mem.writeInt(u64, out[0..8], value | 0xC000_0000_0000_0000, .big);
        return 8;
    }
}

pub fn submit(endpoint: *Endpoint, command: Command, node: *Command.Node) void {
    node.command = command;
    if (endpoint.inbox.submit(endpoint.io_inst, node) == .closed) {
        completeStoppedCommand(endpoint.io_inst, command);
    }
}

/// Close every live connection (Endpoint-close composition). Runs inside the
/// loop; the caller blocks until each connection has been through
/// closeConnImpl (CONNECTION_CLOSE queued + flushed) — so on return the
/// peer-observable teardown has already been emitted, matching the per-conn
/// close order. Connection handles stay valid: they read as closed and a
/// later per-conn close is a no-op.
pub fn closeAllConnections(endpoint: *Endpoint) void {
    var completion: Completion(void) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(endpoint, .{ .close_all_conns = .{ .completion = &completion } }, &node);
    completion.awaitResult(endpoint.io_inst);
}

/// FR3 R2 (revised): sticky final-close publication (loop command). Sets
/// `closing` permanently, fails parked endpoint-level connect/accept
/// waiters, and refuses every later connect/accept. Never touches
/// `stopping`. Idempotent; safe after the loop stopped (no-op completion).
pub fn beginClose(endpoint: *Endpoint) void {
    var completion: Completion(void) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(endpoint, .{ .begin_close = .{ .completion = &completion } }, &node);
    completion.awaitResult(endpoint.io_inst);
}

/// Test-only: loop rounds so far (spin check). Compiled out of release
/// products via `test_hooks_enabled` on the counter field; this accessor is
/// only meaningful under `zig test`.
pub fn loopRoundsForTest(endpoint: *Endpoint) usize {
    if (comptime test_hooks_enabled) {
        var completion: Completion(usize) = .{};
        var node: Command.Node = .{ .command = undefined };
        var cmd: TestHookCommand = .{ .loop_rounds = .{ .completion = &completion } };
        _ = &cmd;
        submit(endpoint, .{ .test_hook = cmd }, &node);
        return completion.awaitResult(endpoint.io_inst);
    }
    return 0;
}

fn alpnSelectFn(quic: ?*c.picoquic_quic_t, list: ?[*]c.picoquic_iovec_t, count: usize) callconv(.c) usize {
    if (quic == null or list == null or count == 0) return count;
    const ctx = c.picoquic_get_default_callback_context(quic);
    if (ctx == null) return count;
    const endpoint: *Endpoint = @ptrCast(@alignCast(ctx));
    // Prefer endpoint preference order (server_alpns), matching first client offer that is registered.
    for (endpoint.server_alpns.items) |owned| {
        var i: usize = 0;
        while (i < count) : (i += 1) {
            const offered = list.?[i];
            if (offered.base == null or offered.len == 0) continue;
            const bytes = offered.base[0..offered.len];
            if (std.mem.eql(u8, bytes, owned)) return i;
        }
    }
    return count; // no match → reject (picoquic treats count as "none")
}

fn freeServerAlpns(self: *Endpoint) void {
    for (self.server_alpns.items) |owned| self.allocator.free(owned);
    self.server_alpns.clearRetainingCapacity();
}

fn replaceServerAlpns(self: *Endpoint, alpns: []const []const u8) SetAlpnsError!void {
    // Server ALPN preference list (alpnSelectFn scans it) is not bounded by
    // the client offer capacity: a Router may register many ALPNs. Entry
    // lengths are still validated loudly. Outbound note (FR2 N3): the SAME
    // list is the default outbound offer when no per-dial list is given, and
    // `doConnect` rejects an outbound list of more than `max_offered_alpns`
    // (8) entries with `error.InvalidAlpn` — it is never truncated.
    if (alpns.len == 0) return error.InvalidAlpn;
    for (alpns) |a| {
        if (a.len == 0 or a.len > max_alpn_len) return error.InvalidAlpn;
    }
    var next: std.ArrayListUnmanaged([:0]u8) = .empty;
    errdefer {
        for (next.items) |owned| self.allocator.free(owned);
        next.deinit(self.allocator);
    }
    try next.ensureTotalCapacity(self.allocator, alpns.len);
    for (alpns) |a| {
        // Sentinel is load-bearing: picoquic_add_proposed_alpn stores the pointer
        // and strlen()s it. Coercing dupeZ to []u8 would make DebugAllocator free
        // len instead of len+1 (engine-noq/qad.zig matrixAbs).
        next.appendAssumeCapacity(try self.allocator.dupeZ(u8, a));
    }
    freeServerAlpns(self);
    self.server_alpns.deinit(self.allocator);
    self.server_alpns = next;
}

/// Replace the server-advertised ALPN set (affects NEW inbound handshakes only).
/// FR3 §4.4: the caller-thread stopped check reads the guarded lifecycle
/// publication instead of the joiner-written `loop_future`.
pub fn setAlpns(self: *Endpoint, alpns: []const []const u8) SetAlpnsError!void {
    if (self.lifecycle.stopped.load(.acquire)) return error.EndpointClosed;
    var completion: Completion(SetAlpnsResult) = .{};
    var node: Command.Node = .{ .command = undefined };
    // Copy slice headers onto the stack command; bytes must remain valid until completion.
    submit(self, .{ .set_alpns = .{ .alpns = alpns, .completion = &completion } }, &node);
    return completion.awaitResult(self.io_inst);
}

pub fn setRelay(self: *Endpoint, relay: relay_fallback.Client) tr.Error!void {
    var completion: Completion(VoidResult) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(self, .{ .set_relay = .{ .relay = relay, .completion = &completion } }, &node);
    return completion.awaitResult(self.io_inst);
}

pub fn setIncomingFilter(self: *Endpoint, filter: ?IncomingFilter) void {
    var completion: Completion(void) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(self, .{ .set_incoming_filter = .{ .filter = filter, .completion = &completion } }, &node);
    completion.awaitResult(self.io_inst);
}

/// Non-waiting bounded hand-off on a send stream (gossip slow-reader): takes
/// as many of `bytes` as fit while the engine holds at most `max_held` bytes
/// of this stream that are still waiting; returns how many it took (0 is a
/// normal answer). Same call on both engines.
pub fn sendSome(send: tr.SendStream, bytes: []const u8, max_held: usize) tr.Error!usize {
    return send.impl.pubSendSome(max_held, bytes);
}

pub fn tryAcceptReady(endpoint: *Endpoint) tr.Error!?tr.Connection {
    var completion: Completion(PollAcceptResult) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(endpoint, .{ .poll_accept = .{ .completion = &completion } }, &node);
    return completion.awaitResult(endpoint.io_inst);
}

pub fn connectionIsClosed(conn: tr.Connection) bool {
    const impl: *ConnectionImpl = conn.impl;
    var completion: Completion(bool) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(impl.endpoint, .{ .connection_closed = .{
        .conn_slot_index = conn.slot_index,
        .conn_generation = conn.generation,
        .completion = &completion,
    } }, &node);
    return completion.awaitResult(impl.endpoint.io_inst);
}

pub fn connectionSelectedPath(conn: tr.Connection) ?path_observability.SelectedPath {
    const impl: *ConnectionImpl = conn.impl;
    var completion: Completion(SelectedPathResult) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(impl.endpoint, .{ .selected_path = .{
        .conn_slot_index = conn.slot_index,
        .conn_generation = conn.generation,
        .completion = &completion,
    } }, &node);
    return completion.awaitResult(impl.endpoint.io_inst);
}

pub fn connectionNextInboundUniEvent(conn: tr.Connection, buffer: []u8) tr.Error!?uni_poll.InboundUniEvent {
    const impl: *ConnectionImpl = conn.impl;
    var completion: Completion(PollInboundUniResult) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(impl.endpoint, .{ .poll_inbound_uni = .{
        .conn_slot_index = conn.slot_index,
        .conn_generation = conn.generation,
        .buffer = buffer,
        .completion = &completion,
    } }, &node);
    return completion.awaitResult(impl.endpoint.io_inst);
}

// =============================================================================
// FR3 §4.5 / §9.0 engine hooks (selected-engine seam)
// =============================================================================

/// FR3 §3.6/§4.5: boxing-time FFI close-read registration through the loop
/// command seam. Validates `(slot_index, generation)`; snapshots immutable
/// metadata; either copies the retained terminal record or links the box into
/// the wrapper slot's intrusive list for the terminal push.
pub fn fr3FfiAcquireCloseRead(conn: tr.Connection, record: *ffi_close.CloseRead) ffi_close.AcquireOutcome {
    const impl: *ConnectionImpl = conn.impl;
    var completion: Completion(ffi_close.AcquireOutcome) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(impl.endpoint, .{ .ffi_acquire_close_read = .{
        .conn_slot_index = conn.slot_index,
        .conn_generation = conn.generation,
        .record = record,
        .completion = &completion,
    } }, &node);
    return completion.awaitResult(impl.endpoint.io_inst);
}

/// FR3 §3.6/§4.5: engine-side terminal refresh for a box whose copy is open.
pub fn fr3FfiReadClose(conn: tr.Connection, reason_buf: []u8) ffi_close.ReadResult {
    const impl: *ConnectionImpl = conn.impl;
    var completion: Completion(FfiCloseResult) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(impl.endpoint, .{ .ffi_read_close = .{
        .conn_slot_index = conn.slot_index,
        .conn_generation = conn.generation,
        .reason_buf = reason_buf,
        .completion = &completion,
    } }, &node);
    return completion.awaitResult(impl.endpoint.io_inst);
}

/// FR3 §4.5: reap-time unlink. Through a loop command while the loop runs, or
/// directly after the loop has published stopped (no capture can race it).
pub fn fr3FfiUnlinkCloseRead(conn: tr.Connection, record: *ffi_close.CloseRead) void {
    if (!record.linked.load(.acquire)) return;
    const impl: *ConnectionImpl = conn.impl;
    const endpoint = impl.endpoint;
    if (endpoint.lifecycle.stopped.load(.acquire)) {
        unlinkCloseRecordAfterStop(endpoint, conn, record);
        return;
    }
    var completion: Completion(void) = .{};
    var node: Command.Node = .{ .command = undefined };
    const enqueued = blk: {
        node.command = .{ .ffi_unlink_close_read = .{
            .conn_slot_index = conn.slot_index,
            .conn_generation = conn.generation,
            .record = record,
            .completion = &completion,
        } };
        break :blk endpoint.inbox.submit(endpoint.io_inst, &node);
    };
    if (enqueued == .enqueued) {
        completion.awaitResult(endpoint.io_inst);
        return;
    }
    // Submission closed while the loop finishes its final batch. Wait for the
    // stopped publication (no further slot/box mutation follows), then unlink.
    while (!endpoint.lifecycle.stopped.load(.acquire)) {
        std.Io.sleep(endpoint.io_inst, .fromMilliseconds(1), .awake) catch {};
    }
    unlinkCloseRecordAfterStop(endpoint, conn, record);
}

fn unlinkCloseRecordAfterStop(endpoint: *Endpoint, conn: tr.Connection, record: *ffi_close.CloseRead) void {
    std.debug.assert(endpoint.lifecycle.stopped.load(.acquire));
    if (!record.linked.load(.acquire)) return;
    if (conn.slot_index >= endpoint.conn_slots.len) return;
    const slot = &endpoint.conn_slots[conn.slot_index];
    if (slot.poisoned or slot.generation != conn.generation) return;
    endpoint.unlinkCloseRecord(slot, record);
}

/// FR3 §9.0 / amendment 2: test-only count of boxes still linked to this slot.
pub fn fr3FfiLinkedBoxCount(conn: tr.Connection) usize {
    const impl: *ConnectionImpl = conn.impl;
    var completion: Completion(usize) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(impl.endpoint, .{ .ffi_linked_box_count = .{
        .conn_slot_index = conn.slot_index,
        .conn_generation = conn.generation,
        .completion = &completion,
    } }, &node);
    return completion.awaitResult(impl.endpoint.io_inst);
}

/// FR3 §9.0: identical fixed wrapper slot, different issued wrapper generation.
pub fn fr3ProveSlotReuse(old_conn: tr.Connection, new_conn: tr.Connection) bool {
    return old_conn.impl == new_conn.impl and
        old_conn.slot_index == new_conn.slot_index and
        old_conn.generation != 0 and new_conn.generation != 0 and
        old_conn.generation != new_conn.generation;
}

/// FR3 §9.0: inactive terminal record with no native cnx (released).
pub fn fr3ReleasedWrapper(conn: tr.Connection) bool {
    const impl: *ConnectionImpl = conn.impl;
    var completion: Completion(bool) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(impl.endpoint, .{ .fr3_released_check = .{
        .conn_slot_index = conn.slot_index,
        .conn_generation = conn.generation,
        .completion = &completion,
    } }, &node);
    return completion.awaitResult(impl.endpoint.io_inst);
}

/// FR3 §9.0: active wrapper records currently bound.
pub fn fr3ActiveRecordCount(endpoint: *Endpoint) usize {
    var completion: Completion(usize) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(endpoint, .{ .fr3_active_count = .{ .completion = &completion } }, &node);
    return completion.awaitResult(endpoint.io_inst);
}

/// FR3 §9.0 / amendment 4: outstanding close-reason bytes over active slots.
pub fn fr3OutstandingReasonBytes(endpoint: *Endpoint) usize {
    var completion: Completion(usize) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(endpoint, .{ .fr3_reason_bytes = .{ .completion = &completion } }, &node);
    return completion.awaitResult(endpoint.io_inst);
}

/// FR3 §9.0 / amendment 3: engine-neutral pair pump for FFI tests (pico: the
/// actor loop drives packets; yield briefly so it can run).
pub fn fr3PumpForTest(client: *Endpoint, server: *Endpoint) void {
    _ = server;
    std.Io.sleep(client.io_inst, .fromMilliseconds(1), .awake) catch {};
}

/// Reads picoquic's live default route. This is the route its packet pump
/// currently transmits over, unlike `relay_peers`, which only records that a
/// relay fallback is available for a connection.
fn currentPeerAddress(cnx: *c.picoquic_cnx_t) ?net.IpAddress {
    // picoquic_get_peer_addr() unconditionally dereferences path[0]. The
    // public picoquic per-path getter reports success for a missing path, so
    // use the engine adapter's explicit, null-safe default-path check.
    if (c.iroh_picoquic_has_default_path(cnx) == 0) return null;

    var sa: [*c]c.struct_sockaddr = null;
    c.picoquic_get_peer_addr(cnx, &sa);
    if (sa == null) return null;
    return ipFromSockaddrPtr(sa) catch null;
}

fn selectedPathFor(cnx: *c.picoquic_cnx_t) ?path_observability.SelectedPath {
    const address = currentPeerAddress(cnx) orelse return null;
    if (sameIpAddress(address, magicsock.relayAddress())) {
        return .{ .kind = .relay };
    }
    return .{
        .kind = switch (address) {
            .ip4 => .direct_ipv4,
            .ip6 => .direct_ipv6,
        },
        .address = address,
    };
}

fn sockaddrFromIp(address: net.IpAddress) c.struct_sockaddr_storage {
    var storage = std.mem.zeroes(c.struct_sockaddr_storage);
    switch (address) {
        .ip4 => |ip4| {
            const sin: *c.struct_sockaddr_in = @ptrCast(@alignCast(&storage));
            sin.* = .{
                .sin_family = c.AF_INET,
                .sin_port = std.mem.nativeToBig(u16, ip4.port),
                .sin_addr = .{ .s_addr = std.mem.nativeToBig(u32, std.mem.readInt(u32, &ip4.bytes, .big)) },
                .sin_zero = [_]u8{0} ** 8,
            };
        },
        .ip6 => |ip6| {
            const sin6: *c.struct_sockaddr_in6 = @ptrCast(@alignCast(&storage));
            sin6.* = std.mem.zeroes(c.struct_sockaddr_in6);
            sin6.sin6_family = c.AF_INET6;
            sin6.sin6_port = std.mem.nativeToBig(u16, ip6.port);
            sin6.sin6_flowinfo = ip6.flow;
            @memcpy(@as([*]u8, @ptrCast(&sin6.sin6_addr))[0..16], &ip6.bytes);
            sin6.sin6_scope_id = ip6.interface.index;
        },
    }
    return storage;
}

fn ipFromSockaddr(storage: c.struct_sockaddr_storage) !net.IpAddress {
    const sa: *const c.struct_sockaddr = @ptrCast(@alignCast(&storage));
    return ipFromSockaddrPtr(sa);
}

fn ipFromSockaddrPtr(sa: *const c.struct_sockaddr) !net.IpAddress {
    switch (sa.sa_family) {
        c.AF_INET => {
            const sin: *const c.struct_sockaddr_in = @ptrCast(@alignCast(sa));
            const addr_be = std.mem.bigToNative(u32, sin.sin_addr.s_addr);
            var bytes: [4]u8 = undefined;
            std.mem.writeInt(u32, &bytes, addr_be, .big);
            return .{ .ip4 = .{ .bytes = bytes, .port = std.mem.bigToNative(u16, sin.sin_port) } };
        },
        c.AF_INET6 => {
            const sin6: *const c.struct_sockaddr_in6 = @ptrCast(@alignCast(sa));
            var bytes: [16]u8 = undefined;
            @memcpy(&bytes, @as([*]const u8, @ptrCast(&sin6.sin6_addr))[0..16]);
            return .{ .ip6 = .{
                .bytes = bytes,
                .port = std.mem.bigToNative(u16, sin6.sin6_port),
                .flow = sin6.sin6_flowinfo,
                .interface = .{ .index = sin6.sin6_scope_id },
            } };
        },
        else => return error.AddressFamilyUnsupported,
    }
}

fn normalizePublicAddress(address: net.IpAddress, bound_port: u16) net.IpAddress {
    return switch (address) {
        .ip4 => |ip4| .{ .ip4 = .{
            .bytes = ip4.bytes,
            .port = if (ip4.port == 0) bound_port else ip4.port,
        } },
        .ip6 => |ip6| .{ .ip6 = .{
            .bytes = ip6.bytes,
            .flow = ip6.flow,
            .interface = ip6.interface,
            .port = if (ip6.port == 0) bound_port else ip6.port,
        } },
    };
}

fn sameAddressFamily(a: net.IpAddress, b: net.IpAddress) bool {
    return switch (a) {
        .ip4 => b == .ip4,
        .ip6 => b == .ip6,
    };
}

fn sameIpAddress(a: net.IpAddress, b: net.IpAddress) bool {
    return switch (a) {
        .ip4 => |a4| switch (b) {
            .ip4 => |b4| a4.port == b4.port and std.mem.eql(u8, &a4.bytes, &b4.bytes),
            .ip6 => false,
        },
        .ip6 => |a6| switch (b) {
            .ip4 => false,
            .ip6 => |b6| a6.port == b6.port and
                a6.flow == b6.flow and
                a6.interface.index == b6.interface.index and
                std.mem.eql(u8, &a6.bytes, &b6.bytes),
        },
    };
}

// =============================================================================
// Tests (actor style — no caller-side pumping; the loops drive everything)
// =============================================================================

fn acceptConn(t: tr.Transport) tr.Error!tr.Connection {
    return t.accept();
}

// Regression: a path can disappear before a public connection handle observes
// its remote address. picoquic_get_peer_addr() then dereferences a null path[0],
// so exercise the public vtable after removing the native path.
test "picoquic Connection.remoteAddress returns null without a default path" {
    // FR3 §4.4 conversion: this was a stack `ConnectionImpl` pre-path test that
    // died before any command ran. remoteAddress is now a generation-keyed loop
    // command, so exercise the same absent-path state through a handle-bearing
    // test seam: a detached (never-pumped) native cnx with its paths removed,
    // installed into a real wrapper slot, queried through the public vtable.
    var reset_seed = [_]u8{0} ** c.PICOQUIC_RESET_SECRET_SIZE;
    const quic = c.picoquic_create(
        1,
        null,
        null,
        null,
        "iroh-remote-address-pre-path",
        null,
        null,
        null,
        null,
        &reset_seed,
        c.picoquic_current_time(),
        null,
        null,
        null,
        0,
    ) orelse return error.PicoquicCreateFailed;
    defer c.picoquic_free(quic);

    const zero_cid: c.picoquic_connection_id_t = .{ .id = [_]u8{0} ** 20, .id_len = 0 };
    const cnx = c.picoquic_create_cnx(
        quic,
        zero_cid,
        zero_cid,
        null,
        c.picoquic_current_time(),
        c.PICOQUIC_V1_VERSION,
        null,
        "iroh-remote-address-pre-path",
        1,
    ) orelse return error.PicoquicConnectionCreateFailed;

    // picoquic creation always installs path 0, so a test-only native adapter
    // removes its paths to produce the exact absent-path state.
    c.iroh_picoquic_test_remove_all_paths(cnx);
    try std.testing.expect(c.iroh_picoquic_has_default_path(cnx) == 0);

    const allocator = std.testing.allocator;
    const secret = key.SecretKey.fromBytes([_]u8{0xF1} ** 32);
    const ep = try Endpoint.init(allocator, std.testing.io, secret, "iroh-remote-address-pre-path");
    defer ep.deinit();
    const conn = ep.fr3InstallDetachedConnForTest(cnx) orelse return error.TestExpectedDetachedConnection;
    try std.testing.expect(conn.remoteAddress() == null);
}

test "greenfield endpoint direct QUIC echo stability N=200" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{41} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{42} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-greenfield";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    for (0..200) |i| {
        echoRound(client_ep, server_ep, server_key, i) catch |err| {
            std.debug.print("N=200 iteration {d} failed: {s}\n", .{ i, @errorName(err) });
            return err;
        };
    }
}

test "greenfield endpoint IPv6 loopback direct QUIC echo" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x61} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x62} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-ipv6-loopback";
    const client_ep = Endpoint.initOptions(allocator, std.testing.io, client_key, alpn, .{
        .bind_address = .{ .ip6 = .loopback(0) },
    }) catch |err| switch (err) {
        error.AddressFamilyUnsupported,
        error.AddressUnavailable,
        error.ProtocolUnsupportedBySystem,
        error.ProtocolUnsupportedByAddressFamily,
        => return error.SkipZigTest,
        else => return err,
    };
    defer client_ep.deinit();
    const server_ep = Endpoint.initOptions(allocator, std.testing.io, server_key, alpn, .{
        .bind_address = .{ .ip6 = .loopback(0) },
    }) catch |err| switch (err) {
        error.AddressFamilyUnsupported,
        error.AddressUnavailable,
        error.ProtocolUnsupportedBySystem,
        error.ProtocolUnsupportedByAddressFamily,
        => return error.SkipZigTest,
        else => return err,
    };
    defer server_ep.deinit();

    try std.testing.expect(server_ep.localAddress() == .ip6);
    try echoRound(client_ep, server_ep, server_key, 0);
}

test "accept-side ALPN preference wins over client offer order" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x71} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x72} ** 32);
    const alpn1: [:0]const u8 = "alpn/1";
    const alpn2: [:0]const u8 = "alpn/2";

    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn1);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn2);
    defer server_ep.deinit();

    try setAlpns(client_ep, &.{ alpn1, alpn2 });
    try setAlpns(server_ep, &.{ alpn2, alpn1 });

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    errdefer _ = accept_future.cancel(std.testing.io) catch {};
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();

    try std.testing.expectEqualStrings(alpn2, (client_conn.alpn() orelse return error.TestExpectedAlpn).slice());
    try std.testing.expectEqualStrings(alpn2, (server_conn.alpn() orelse return error.TestExpectedAlpn).slice());
}

test "IPv4 endpoint uses compatible address after IPv6 candidate" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x63} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x64} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-family-select";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    errdefer _ = accept_future.cancel(std.testing.io) catch {};
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{
            .{ .ip = .{ .ip6 = .loopback(server_ep.localAddress().getPort()) } },
            .{ .ip = server_ep.localAddress() },
        },
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();
    try std.testing.expect(client_conn.remoteNodeId().eql(server_key.public()));
}

test "IPv4 endpoint rejects IPv6-only peer without breaking endpoint" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x65} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x66} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-family-reject";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    try std.testing.expectError(error.NotConnected, client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = .{ .ip6 = .loopback(server_ep.localAddress().getPort()) } }},
    }));

    try echoRound(client_ep, server_ep, server_key, 1);
}

fn echoRound(client_ep: *Endpoint, server_ep: *Endpoint, server_key: key.SecretKey, i: usize) !void {
    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    errdefer _ = accept_future.cancel(std.testing.io) catch {};
    const client_conn = client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    }) catch |err| {
        std.debug.print("  stage=connect err={s}\n", .{@errorName(err)});
        return err;
    };
    errdefer client_conn.close();
    const server_conn = accept_future.await(std.testing.io) catch |err| {
        std.debug.print("  stage=accept err={s}\n", .{@errorName(err)});
        return err;
    };
    errdefer server_conn.close();

    try std.testing.expect(client_conn.remoteNodeId().eql(server_key.public()));
    try std.testing.expect(server_conn.remoteNodeId().eql(client_ep.node_id));

    const client_stream = client_conn.openBi() catch |err| {
        std.debug.print("  stage=openBi err={s}\n", .{@errorName(err)});
        return err;
    };
    var cwbuf: [32]u8 = undefined;
    var cw = client_stream.send.writer(cwbuf[0..]);
    var crbuf: [32]u8 = undefined;
    var cr = client_stream.recv.reader(crbuf[0..]);
    var payload: [32]u8 = undefined;
    const text = try std.fmt.bufPrint(&payload, "ping-{d}", .{i});
    try cw.writer().writeAll(text);
    try client_stream.send.finish(&cw);

    const server_stream = server_conn.acceptBi() catch |err| {
        std.debug.print("  stage=acceptBi err={s}\n", .{@errorName(err)});
        return err;
    };
    var swbuf: [32]u8 = undefined;
    var sw = server_stream.send.writer(swbuf[0..]);
    var srbuf: [32]u8 = undefined;
    var sr = server_stream.recv.reader(srbuf[0..]);
    var buf: [32]u8 = undefined;
    const n = try sr.reader().readSliceShort(&buf);
    try std.testing.expectEqualStrings(text, buf[0..n]);

    try sw.writer().writeAll("pong");
    try server_stream.send.finish(&sw);
    var reply: [8]u8 = undefined;
    const m = cr.reader().readSliceShort(&reply) catch |err| {
        std.debug.print("  stage=readReply err={s}\n", .{@errorName(err)});
        return err;
    };
    try std.testing.expectEqualStrings("pong", reply[0..m]);

    // Regression: the public selected-path query must report the active
    // transport route only after a real data exchange. Before the live
    // picoquic default-path snapshot, these calls returned null.
    try expectSelectedDirectPath(client_conn, server_ep.localAddress());
    try expectSelectedDirectPath(server_conn, client_ep.localAddress());

    client_conn.close();
    server_conn.close();
}

fn expectSelectedDirectPath(conn: tr.Connection, expected_address: net.IpAddress) !void {
    const selected = connectionSelectedPath(conn) orelse return error.TestExpectedSelectedPath;
    const selected_address = selected.address orelse return error.TestExpectedSelectedPathAddress;
    const expected_kind: path_observability.PathKind = switch (expected_address) {
        .ip4 => .direct_ipv4,
        .ip6 => .direct_ipv6,
    };
    try std.testing.expectEqual(expected_kind, selected.kind);
    try std.testing.expect(sameIpAddress(selected_address, expected_address));
}

test "picoquic selectedPath reports active direct remote address after a live transfer" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xB1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xB2} ** 32);
    const alpn: [:0]const u8 = "iroh-selected-path-live-transfer";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    try echoRound(client_ep, server_ep, server_key, 0);
}

test "greenfield recvReader survives peer stream reset without process abort" {
    // Fault injection: the peer RESETS after handoff; reader()
    // must fail with ReadFailed (never a clean EndOfStream) and the endpoint
    // must stay up.
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE2} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-recv-reset";

    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();

    // Deliver data WITHOUT FIN so the accept hands off, then RESET.
    const client_stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    client_stream.send.reset();

    // Barrier: the peer reset is observed on the server's receive half.
    var reset_spins: usize = 0;
    while (reset_spins < 500 and server_stream.recv.resetCode() == null) : (reset_spins += 1) {
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_stream.recv.resetCode() != null);

    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    const reader = sr.reader();
    var scratch: [8]u8 = undefined;
    try std.testing.expectError(error.ReadFailed, reader.readSliceShort(&scratch));
    try std.testing.expectError(error.ReadFailed, reader.readSliceShort(&scratch));

    // The endpoint stays up: a fresh stream on the same pair still echoes.
    const second = try client_conn.openBi();
    var swbuf: [16]u8 = undefined;
    var sw = second.send.writer(swbuf[0..]);
    try sw.writer().writeAll("still-up");
    try second.send.finish(&sw);
    const server_second = try server_conn.acceptBi();
    var rbuf2: [16]u8 = undefined;
    var sr2 = server_second.recv.reader(rbuf2[0..]);
    var buf: [16]u8 = undefined;
    const k = try sr2.reader().readSliceShort(&buf);
    try std.testing.expectEqualStrings("still-up", buf[0..k]);
}

// ── picoend: terminal read and dial semantics ────────────────────────────────

/// Local reader thread: records the error kind (or byte count) of one read.
const PicoendReadThread = struct {
    recv: tr.RecvStream,
    err: ?anyerror = null,
    n: usize = 999,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *@This()) void {
        var stage: [8]u8 = undefined;
        var buf: [8]u8 = undefined;
        var r = self.recv.reader(stage[0..]);
        if (r.reader().readSliceShort(&buf)) |n| {
            self.n = n;
        } else |err| {
            self.err = err;
        }
        self.done.store(true, .release);
    }
};

fn picoendWaitDone(done: *const std.atomic.Value(bool), timeout_ms: usize) bool {
    var waited: usize = 0;
    while (!done.load(.acquire) and waited < timeout_ms) : (waited += 1) {
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    return done.load(.acquire);
}

/// Delivery barrier: wait until the receiving side holds the stream bytes and
/// the FIN (the reader's side, not the sender's bytes in flight). Fails the
/// test when the wait runs out.
fn picoendWaitReaderBytesAndFin(ep: *Endpoint, want: usize) !void {
    var spins: usize = 0;
    while (spins < 3_000) : (spins += 1) {
        const snap = ep.testSnapshot();
        if (snap.finished_tails >= 1 and snap.buffered_bytes >= want) return;
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.TestExpectedReaderBytesAndFin;
}

test "picoend A1: read timeout fails the read with ReadFailed, the connection stays, and the next read goes on" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA2} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a1";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .stream_fin_timeout_us = 200 * std.time.us_per_ms,
    });
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("partial");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();

    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..7]);
    try std.testing.expectEqualStrings("partial", buf[0..n]);

    // No FIN: the wait limit (the endpoint default set above) runs out and the
    // read fails with ReadFailed, on a second read as well. A read timeout is
    // NOT a broken stream: the connection stays open and the next read goes
    // on where the last one stopped. (The old behaviour closed the connection
    // here: openBi returned NotConnected and the stream never read again.)
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(buf[0..1]));
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(buf[0..1]));
    const extra = try server_conn.openBi();
    _ = extra;
    try cw.writer().writeAll("more");
    try cw.flush();
    var more: [4]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &more);
    try std.testing.expectEqualStrings("more", &more);
}

test "picoend A2: our own close during a read fails the read with ReadFailed" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA4} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a2";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .stream_fin_timeout_us = 2 * std.time.us_per_s,
    });
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..1]);
    try std.testing.expectEqual(@as(usize, 1), n);

    // Park a read on the server's recv half, then close the connection from
    // the same side while it waits.
    var read: PicoendReadThread = .{ .recv = server_stream.recv };
    const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var joined = false;
    defer if (!joined) {
        // Join on every way out: closing the connection unblocks the parked
        // read, so a failed barrier cannot leave the thread using test-local
        // storage.
        server_conn.close();
        reader_thread.join();
    };
    // Barrier: wait for the loop to report the parked read (not a sleep).
    var armed: usize = 0;
    while (armed < 3_000 and server_ep.testSnapshot().waiters_parked == 0) : (armed += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.testSnapshot().waiters_parked >= 1);
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    server_conn.close();
    const finished = picoendWaitDone(&read.done, 3_000);
    if (finished) {
        reader_thread.join();
        joined = true;
    }
    try std.testing.expect(finished);
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-A2 own-close err={?s} n={d} took_ms={d}\n", .{ if (read.err) |e| @errorName(e) else null, read.n, took_ms });
    try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read.err);
    try std.testing.expect(took_ms < 1_500);
}

test "picoend A3: peer reset fails the read with ReadFailed twice and keeps the reset code" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA6} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a3";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    stream.send.resetWithCode(0x2A);

    // Barrier: the peer reset is observed on the server's receive half.
    var spins: usize = 0;
    while (spins < 500 and server_stream.recv.resetCode() == null) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(?u64, 0x2A), server_stream.recv.resetCode());

    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&buf));
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&buf));
    try std.testing.expectEqual(@as(?u64, 0x2A), server_stream.recv.resetCode());

    // A reset seen before stop(): stop() is a success no-op and the reads
    // stay ReadFailed (noq parity: the reset wins over a later stop).
    try server_stream.recv.stop();
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&buf));
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&buf));
    try std.testing.expectEqual(@as(?u64, 0x2A), server_stream.recv.resetCode());
}

test "picoend A4: peer closes the connection mid-stream and the read fails twice" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA7} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA8} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a4";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("partial");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..7]);
    try std.testing.expectEqualStrings("partial", buf[0..n]);

    client_conn.close();
    try waitConnectionClosedForTest(io, server_conn, 4_000);
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(buf[0..1]));
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(buf[0..1]));
}

test "picoend A5: FIN after data gives the data then EndOfStream twice" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA9} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xAA} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a5";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("hello");
    try stream.send.finish(&cw);
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..5]);
    try std.testing.expectEqualStrings("hello", buf[0..n]);
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
}

test "picoend B3: a dial with no answer still ends with Timeout at the handshake time" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xB3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xB4} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-b3";
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = 300 * std.time.us_per_ms,
    });
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();
    var probe = IncomingFilterProbe{ .outcome = .ignore };
    setIncomingFilter(server_ep, probe.asFilter());
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.Timeout, client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    }));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-B3 no-answer err=Timeout took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 300);
    try std.testing.expect(probe.calls.load(.monotonic) >= 1);
}

// ── picoend fix round 1: settled end, stop, abandonment, native dial limit ──

test "picoend A9a: exact-size read of the last bytes, then our own close, reads as ended twice" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC6} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a9a";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("hello");
    try stream.send.finish(&cw);
    try picoendWaitReaderBytesAndFin(server_ep, 5);
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    // Exactly the five bytes of the stream: the end is settled with them.
    const n = try sr.reader().readSliceShort(buf[0..5]);
    try std.testing.expectEqualStrings("hello", buf[0..n]);
    // Our own close after the final bytes were handed out.
    server_conn.close();
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
}

test "picoend A9b: exact-size read of the last bytes, then the peer's close, reads as ended twice" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC7} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC8} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a9b";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("hello");
    try stream.send.finish(&cw);
    try picoendWaitReaderBytesAndFin(server_ep, 5);
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..5]);
    try std.testing.expectEqualStrings("hello", buf[0..n]);
    // The peer closes the connection after the final bytes were handed out.
    client_conn.close();
    try waitConnectionClosedForTest(io, server_conn, 4_000);
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
}

test "picoend A9c: exact-size read of the last bytes, then the place used by another stream, reads as ended twice" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC9} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xCA} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a9c";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("hello");
    try stream.send.finish(&cw);
    try picoendWaitReaderBytesAndFin(server_ep, 5);
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..5]);
    try std.testing.expectEqualStrings("hello", buf[0..n]);

    // Wait for the terminal slot to be reclaimed (through the loop command:
    // caller threads never read loop-owned slot state), then let a second
    // stream take the same place.
    var spins: usize = 0;
    while (spins < 3_000 and !server_ep.recvSlotReclaimedForTest(server_conn.generation, server_conn.slot_index, server_stream.recv.impl)) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.recvSlotReclaimedForTest(server_conn.generation, server_conn.slot_index, server_stream.recv.impl));
    // The slot table is process-wide: the next stream opened anywhere takes
    // the freed recv index first. The new stream's recv slot therefore IS the
    // first stream's old place, with a bumped generation.
    const stream2 = try client_conn.openBi();
    try std.testing.expectEqual(
        stream_mod.slotIndexForTest(server_stream.recv.impl),
        stream_mod.slotIndexForTest(stream2.recv.impl),
    );
    var cwbuf2: [16]u8 = undefined;
    var cw2 = stream2.send.writer(cwbuf2[0..]);
    try cw2.writer().writeAll("b-ok");
    try cw2.flush();
    const server_stream2 = try server_conn.acceptBi();
    var rbuf2: [16]u8 = undefined;
    var sr2 = server_stream2.recv.reader(rbuf2[0..]);
    var buf2: [16]u8 = undefined;
    const n2 = try sr2.reader().readSliceShort(buf2[0..4]);
    try std.testing.expectEqualStrings("b-ok", buf2[0..n2]);

    // The first reader still reads as ended, twice.
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
}

test "picoend A10: stop() ends a waiting read at once and twice, and another stream still works" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xCB} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xCC} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a10";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..1]);
    try std.testing.expectEqual(@as(usize, 1), n);

    // A read that really waits: parked on the loop (waiters_parked), not a
    // sleep.
    var read: PicoendReadThread = .{ .recv = server_stream.recv };
    const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var joined = false;
    defer if (!joined) {
        server_conn.close();
        reader_thread.join();
    };
    var armed: usize = 0;
    while (armed < 3_000 and server_ep.testSnapshot().waiters_parked == 0) : (armed += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.testSnapshot().waiters_parked >= 1);
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try server_stream.recv.stop();
    const finished = picoendWaitDone(&read.done, 2_000);
    if (finished) {
        reader_thread.join();
        joined = true;
    }
    try std.testing.expect(finished);
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-A10 stop err={?s} n={d} took_ms={d}\n", .{ if (read.err) |e| @errorName(e) else null, read.n, took_ms });
    try std.testing.expect(read.err == null);
    try std.testing.expectEqual(@as(usize, 0), read.n);
    try std.testing.expect(took_ms < 1_000);

    // Twice, through the same handle.
    var rbuf2: [16]u8 = undefined;
    var sr2 = server_stream.recv.reader(rbuf2[0..]);
    var b2: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));
    try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));

    // A second stream on the connection still works.
    const stream2 = try client_conn.openBi();
    var cwbuf2: [16]u8 = undefined;
    var cw2 = stream2.send.writer(cwbuf2[0..]);
    try cw2.writer().writeAll("b-ok");
    try cw2.flush();
    const server_stream2 = try server_conn.acceptBi();
    var rbuf3: [16]u8 = undefined;
    var sr3 = server_stream2.recv.reader(rbuf3[0..]);
    var buf3: [16]u8 = undefined;
    const n3 = try sr3.reader().readSliceShort(buf3[0..4]);
    try std.testing.expectEqualStrings("b-ok", buf3[0..n3]);
}

test "picoend A11: a freed endpoint does not make an unfinished stream look ended" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xCD} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xCE} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a11";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    var server_freed = false;
    defer if (!server_freed) server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..1]);
    try std.testing.expectEqual(@as(usize, 1), n);

    // Abandon the endpoint with the stream unfinished (no stop, no close).
    server_ep.deinit();
    server_freed = true;

    // The old handle fails closed, twice — it never reads as a clean end.
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&buf));
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&buf));
}

test "picoend A12: a silent dial is Timeout even when picoquic's own limit ends it first" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xCF} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD0} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a12";
    // Handshake time (400 ms) longer than picoquic's own pre-ready limit
    // (100 ms, set short on the native context so the test is fast): the
    // native limit ends the cnx first; the dial must still be Timeout at its
    // own handshake time.
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = 400 * std.time.us_per_ms,
    });
    defer client_ep.deinit();
    c.picoquic_set_default_handshake_timeout(client_ep.quic, 100 * std.time.us_per_ms);
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();
    var probe = IncomingFilterProbe{ .outcome = .ignore };
    setIncomingFilter(server_ep, probe.asFilter());
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.Timeout, client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    }));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-A12 native-limit err=Timeout took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 400);
    try std.testing.expect(took_ms < 2_000);
}

test "picoend A13: two reads on two connections timing out in one round leave both connections open" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD4} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a13";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .stream_fin_timeout_us = 300 * std.time.us_per_ms,
    });
    defer server_ep.deinit();

    // Dial and accept one at a time so each server connection is paired with
    // the client connection that dialed it.
    var accept1 = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn1 = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn1.close();
    const server_conn1 = try accept1.await(io);
    var accept2 = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn2 = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn2.close();
    const server_conn2 = try accept2.await(io);

    const stream1 = try client_conn1.openBi();
    var cwbuf1: [8]u8 = undefined;
    var cw1 = stream1.send.writer(cwbuf1[0..]);
    try cw1.writer().writeAll("a");
    try cw1.flush();
    const server_stream1 = try server_conn1.acceptBi();
    var rbuf1: [8]u8 = undefined;
    var sr1 = server_stream1.recv.reader(rbuf1[0..]);
    var buf1: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try sr1.reader().readSliceShort(&buf1));

    const stream2 = try client_conn2.openBi();
    var cwbuf2: [8]u8 = undefined;
    var cw2 = stream2.send.writer(cwbuf2[0..]);
    try cw2.writer().writeAll("b");
    try cw2.flush();
    const server_stream2 = try server_conn2.acceptBi();
    var rbuf2: [8]u8 = undefined;
    var sr2 = server_stream2.recv.reader(rbuf2[0..]);
    var buf2: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try sr2.reader().readSliceShort(&buf2));

    // Park one read on each connection; both deadlines expire in one round.
    var read1: PicoendReadThread = .{ .recv = server_stream1.recv };
    var read2: PicoendReadThread = .{ .recv = server_stream2.recv };
    const t1 = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read1});
    var j1 = false;
    defer if (!j1) {
        server_conn1.close();
        t1.join();
    };
    const t2 = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read2});
    var j2 = false;
    defer if (!j2) {
        server_conn2.close();
        t2.join();
    };
    var armed: usize = 0;
    while (armed < 3_000 and server_ep.testSnapshot().waiters_parked < 2) : (armed += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.testSnapshot().waiters_parked >= 2);
    // Give both waiting reads the same deadline so they run out in one round
    // (both waiters complete in one checkWaiters pass).
    try std.testing.expectEqual(@as(usize, 2), server_ep.setRecvReadDeadlineForTest(50 * std.time.us_per_ms));
    const done1 = picoendWaitDone(&read1.done, 3_000);
    const done2 = picoendWaitDone(&read2.done, 3_000);
    if (done1) {
        t1.join();
        j1 = true;
    }
    if (done2) {
        t2.join();
        j2 = true;
    }
    try std.testing.expect(done1 and done2);
    try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read1.err);
    try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read2.err);
    // Neither timeout is a broken connection: both stay open and usable (the
    // old behaviour closed both connections in the deferred-close round).
    const extra1 = try server_conn1.openBi();
    const extra2 = try server_conn2.openBi();
    _ = extra1;
    _ = extra2;
}

test "picoend A14: stop() and our own close in one loop pass end the waiting read" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE2} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a14";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    var server_closed = false;
    defer if (!server_closed) server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try sr.reader().readSliceShort(buf[0..1]));

    // Park a read on the recv half.
    var read: PicoendReadThread = .{ .recv = server_stream.recv };
    const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var joined = false;
    defer if (!joined) {
        server_conn.close();
        reader_thread.join();
    };
    var armed: usize = 0;
    while (armed < 3_000 and server_ep.testSnapshot().waiters_parked == 0) : (armed += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.testSnapshot().waiters_parked >= 1);

    // stop() and the connection close run in ONE loop command, so the close's
    // waiter sweep completes the parked read before checkWaiter looks at it.
    try server_ep.stopThenCloseForTest(server_stream.recv.impl, server_conn.generation, server_conn.slot_index);
    server_closed = true;
    const finished = picoendWaitDone(&read.done, 2_000);
    if (finished) {
        reader_thread.join();
        joined = true;
    }
    try std.testing.expect(finished);
    std.debug.print("PICOEND-A14 stop+close err={?s} n={d}\n", .{ if (read.err) |e| @errorName(e) else null, read.n });
    try std.testing.expect(read.err == null);
    try std.testing.expectEqual(@as(usize, 0), read.n);

    // The next read is the end too.
    var rbuf2: [16]u8 = undefined;
    var sr2 = server_stream.recv.reader(rbuf2[0..]);
    var b2: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));
    try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));
}

test "picoend A15: stop() and the peer's close end the waiting read as the end" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE4} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a15";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try sr.reader().readSliceShort(buf[0..1]));

    var read: PicoendReadThread = .{ .recv = server_stream.recv };
    const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var joined = false;
    defer if (!joined) {
        server_conn.close();
        reader_thread.join();
    };
    var armed: usize = 0;
    while (armed < 3_000 and server_ep.testSnapshot().waiters_parked == 0) : (armed += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.testSnapshot().waiters_parked >= 1);

    // Hold the loop's pumps so the peer's close cannot be received before the
    // stop; one command then stops the read and releases the hold. The same
    // loop pass pumps the peer's close before checkWaiter looks, if the
    // datagram is there by then; if not, checkWaiter answers. A14 is the
    // certain form of the first case.
    server_ep.testSetFailClosePump(true);
    client_conn.close();
    try server_ep.stopThenUnholdForTest(server_stream.recv.impl);
    const finished = picoendWaitDone(&read.done, 2_000);
    if (finished) {
        reader_thread.join();
        joined = true;
    }
    try std.testing.expect(finished);
    std.debug.print("PICOEND-A15 stop+peerclose err={?s} n={d}\n", .{ if (read.err) |e| @errorName(e) else null, read.n });
    try std.testing.expect(read.err == null);
    try std.testing.expectEqual(@as(usize, 0), read.n);

    var rbuf2: [16]u8 = undefined;
    var sr2 = server_stream.recv.reader(rbuf2[0..]);
    var b2: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));
    try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));
}

test "picoend A16: stop() on a peer-finished stream picoquic already retired drops the tail and ends the read" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE6} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-a16";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // Peer-initiated uni stream: all bytes and FIN arrive, nothing is read.
    const send = try client_conn.openUni();
    var wbuf: [16]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    try sw.writer().writeAll("hello");
    try send.finish(&sw);
    const recv = try server_conn.acceptUni();

    // Make certain (no sleep) that picoquic has let the native stream go.
    var spins: usize = 0;
    while (spins < 3_000 and !server_ep.recvStreamReleasedForTest(recv.impl)) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.recvStreamReleasedForTest(recv.impl));

    // stop() on a stream the peer finished and picoquic already retired:
    // success, the bytes are dropped, the next read is the end.
    try std.testing.expect(server_ep.testSnapshot().buffered_bytes >= 5);
    try recv.stop();
    try std.testing.expectEqual(@as(usize, 0), server_ep.testSnapshot().buffered_bytes);
    var rbuf: [8]u8 = undefined;
    var sr = recv.reader(rbuf[0..]);
    var buf: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(&buf));
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(&buf));

    // Another stream of the connection works.
    const send2 = try client_conn.openUni();
    var wbuf2: [16]u8 = undefined;
    var sw2 = send2.writer(wbuf2[0..]);
    try sw2.writer().writeAll("ok");
    try send2.finish(&sw2);
    const recv2 = try server_conn.acceptUni();
    var rbuf2: [8]u8 = undefined;
    var sr2 = recv2.reader(rbuf2[0..]);
    var buf2: [8]u8 = undefined;
    const n2 = try sr2.reader().readSliceShort(&buf2);
    try std.testing.expectEqualStrings("ok", buf2[0..n2]);
}

test "server close after peer close does not double-free the cnx" {
    // Regression for the picoquic server-auto-delete trap (verified
    // sender.c:3806-3815): a remote-closed SERVER cnx is deleted by picoquic
    // itself; doCloseConn must not close/delete it again. Under the C
    // sanitizer build (test-safe-c) a double-free/UAF aborts; in a plain
    // build the endpoint's continued health is the signal.
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD2} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-peer-close-first";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();

    // Peer (client) closes FIRST.
    client_conn.close();

    // Wait until the server side has observed the death (remote_closed gates
    // new opens), i.e. the close callback + death sweep ran. The peer's
    // CONNECTION_CLOSE is async end-to-end: while the close datagram is still
    // in flight an open may legitimately succeed — the loop drains its inbox
    // commands BEFORE the receive pump in the same iteration, so an openBi
    // command submitted after close() can still be handled ahead of the
    // already-queued close datagram. Poll-with-deadline for NotConnected
    // instead of one-shot-failing a transient open (the 2026-08-08 G2 flake:
    // a one-shot assert racing close observation — same family as the
    // accept-path poll-with-timeout hardening).
    const deadline = c.picoquic_current_time() + 5 * std.time.us_per_s;
    var death_observed = false;
    while (c.picoquic_current_time() < deadline) {
        if (server_conn.openBi()) |_| {
            // Not observed yet; keep polling.
        } else |err| switch (err) {
            error.NotConnected => {
                death_observed = true;
                break;
            },
            else => return err,
        }
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    if (!death_observed) return error.TestExpectedRemoteClosed;

    // The gate is monotonic: once the death is observed, opens STAY denied.
    if (server_conn.openBi()) |_| {
        return error.TestUnexpectedResult;
    } else |err| switch (err) {
        error.NotConnected => {},
        else => return err,
    }

    // Let the auto-delete fire (the loop keeps pumping over the disconnected
    // server cnx), THEN close the server handle: the remote-closed-server
    // path must skip picoquic_close/delete_cnx entirely.
    std.Io.sleep(std.testing.io, .fromMilliseconds(100), .awake) catch {};
    server_conn.close();

    // The engine is still sane: a fresh connection succeeds.
    var accept2 = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client2 = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client2.close();
    const server2 = try accept2.await(std.testing.io);
    defer server2.close();
    try std.testing.expect(server2.remoteNodeId().eql(client_key.public()));
}

test "G2: serial reconnect notifies the live wrapper, not a stale alias" {
    // Mutation-RED for stale-alias notification: a retired client wrapper keeps
    // closed=false (the FFI reap path never submits close_conn) and a dangling
    // cnx pointer; picoquic_create_cnx recycles the address; noteCnxDead's
    // first-match scan then marks the STALE wrapper. The live handle the test
    // polls never flips. Pre-fix this fails/hangs on any round whose cnx reused
    // a prior address (highest under taskset -c 0).
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA2} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-stale-alias";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    const rounds = 8;
    var clients: [rounds]tr.Connection = undefined;
    var n_clients: usize = 0;

    const io = std.testing.io;
    for (0..rounds) |i| {
        // concurrent, not async: under taskset -c 0 Threaded inlines async
        // (async_limit=cpu_count-1=0) and accept would block before connect.
        var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
        errdefer _ = accept_future.cancel(io) catch {};
        const client_conn = try client_ep.transport().connect(.{
            .id = server_key.public(),
            .addrs = &.{.{ .ip = server_ep.localAddress() }},
        });
        const server_conn = try accept_future.await(io);

        var uni_future = try io.concurrent(acceptUni, .{server_conn});
        errdefer _ = uni_future.cancel(io) catch {};
        const send = try client_conn.openUni();
        var wbuf: [32]u8 = undefined;
        var sw = send.writer(wbuf[0..]);
        var payload: [32]u8 = undefined;
        const text = try std.fmt.bufPrint(&payload, "round-{d}", .{i});
        try sw.writer().writeAll(text);
        try send.finish(&sw);
        const recv = try uni_future.await(std.testing.io);
        var rbuf: [32]u8 = undefined;
        var sr = recv.reader(rbuf[0..]);
        var buf: [32]u8 = undefined;
        const n = try sr.reader().readSliceShort(&buf);
        try std.testing.expectEqualStrings(text, buf[0..n]);

        // Server closes with code 9; client does NOT local-close so the wrapper
        // stays closed=false until noteCnxDead sets remote_closed on the LIVE one.
        server_conn.closeWith(9, "projection-round-trip");

        const deadline = c.picoquic_current_time() + 2 * std.time.us_per_s;
        var observed = false;
        while (c.picoquic_current_time() < deadline) {
            if (connectionIsClosed(client_conn)) {
                observed = true;
                break;
            }
            std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
        }
        if (!observed) {
            std.debug.print("stale-alias: round {d} client never observed close\n", .{i});
            return error.TestExpectedClientClosed;
        }

        clients[n_clients] = client_conn;
        n_clients += 1;

        // Quiet window so resolveDeadCnxs can finish (application_close notes
        // death before the cnx is disconnected; delete is a later pump). Without
        // this, serial reconnect allocates a fresh cnx and never aliases.
        std.Io.sleep(io, .fromMilliseconds(500), .awake) catch {};

        for (clients[0..n_clients]) |retired| {
            try std.testing.expect(connectionIsClosed(retired));
            try std.testing.expect(retired.remoteAddress() == null);
        }
    }
}

fn acceptUni(conn: tr.Connection) tr.Error!tr.RecvStream {
    return conn.acceptUni();
}

test "parked acceptBi is failed promptly when the peer closes" {
    // Death-sweep: a waiter parked on a cnx must complete with ConnectionLost
    // when the cnx dies, not stall to the 15s stream-open timeout.
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD4} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-accept-sweep";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();

    const accept_bi = struct {
        fn run(conn: tr.Connection) tr.Error!tr.BiStream {
            return conn.acceptBi();
        }
    };
    var parked = try std.testing.io.concurrent(accept_bi.run, .{server_conn});
    client_conn.close();
    // Either the waiter was parked before the death (ConnectionLost from the
    // death sweep) or the death landed first (NotConnected from the liveness
    // gate) — both prove the waiter was failed promptly, not stalled 15s.
    const result = parked.await(std.testing.io);
    if (result) |_| {
        return error.TestUnexpectedResult;
    } else |err| switch (err) {
        error.ConnectionLost, error.NotConnected => {},
        else => return err,
    }
}

test "writes past the staging water-mark are wire-visible without flush" {
    // Deliberate semantic (journaled GOOD drift, M2 parity review #1): the
    // zero-copy send writer drains its staging buffer into the loop when it
    // fills (16 KiB), so a write larger than the water-mark reaches the peer
    // BEFORE any flush() — the water-mark shape + iroh's
    // send-as-you-go semantics. Legacy buffers until flush()/finish(); the
    // greenfield does not, and `flush()` remains the explicit "submit now" for
    // sub-water-mark writes. This pins the documented behavior so the
    // divergence is a decision, not an accident.
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE6} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-watermark";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    // 32 KiB with NO flush() — spills the caller-owned 16 KiB adapter buffer
    // twice into the loop's send-bytes commands.
    var wbuf: [16 * 1024]u8 = undefined;
    var sw = stream.send.writer(wbuf[0..]);
    var payload: [32 * 1024]u8 = undefined;
    for (&payload, 0..) |*byte, i| byte.* = @truncate(i *% 2654435761 >> 13);
    try sw.writer().writeAll(&payload);

    // The server's acceptBi hands off on the first drained bytes (no flush,
    // no FIN), and the reader yields them.
    const server_stream = try server_conn.acceptBi();
    var rbuf: [1024]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [1024]u8 = undefined;
    const n = try sr.reader().readSliceShort(&buf);
    try std.testing.expect(n > 0);
    try std.testing.expectEqualSlices(u8, payload[0..n], buf[0..n]);
}

test "concurrent callers on one endpoint are serialized by the loop" {
    // Caveat (b) resolved: exclusivity is structural. Many tasks may submit
    // commands to one endpoint concurrently; nothing races (the old model
    // forbade this by caller convention only).
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC2} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-concurrent";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();

    // Two concurrent openBi + echo drivers on ONE connection from two tasks.
    const driver = struct {
        fn run(conn: tr.Connection, peer: tr.Connection, tag: []const u8) !u8 {
            const stream = try conn.openBi();
            var wbuf: [16]u8 = undefined;
            var sw = stream.send.writer(wbuf[0..]);
            try sw.writer().writeAll(tag);
            try stream.send.finish(&sw);
            const other = try peer.acceptBi();
            var rbuf: [16]u8 = undefined;
            var sr = other.recv.reader(rbuf[0..]);
            var buf: [16]u8 = undefined;
            const n = try sr.reader().readSliceShort(&buf);
            try std.testing.expectEqual(@as(usize, 1), n);
            return buf[0];
        }
    };
    var f1 = try std.testing.io.concurrent(driver.run, .{ client_conn, server_conn, "a" });
    errdefer _ = f1.cancel(std.testing.io) catch {};
    var f2 = try std.testing.io.concurrent(driver.run, .{ client_conn, server_conn, "b" });
    const r1 = f1.await(std.testing.io);
    const r2 = f2.await(std.testing.io);
    const received = [_]u8{ try r1, try r2 };
    var count_a: usize = 0;
    var count_b: usize = 0;
    for (received) |tag| switch (tag) {
        'a' => count_a += 1,
        'b' => count_b += 1,
        else => return error.UnexpectedTag,
    };
    try std.testing.expectEqual(@as(usize, 1), count_a);
    try std.testing.expectEqual(@as(usize, 1), count_b);
}

test "G2: receive-stall timeout keeps the reader usable and the connection open (no deferred close)" {
    // The recv_read wait limit fires: the reader fails with ReadFailed (not a
    // clean FIN), but it is NOT a broken stream — the connection stays open,
    // the stream stays usable, and a later read continues where this one
    // stopped. (The old behaviour closed the connection through the deferred
    // pending_close path; that path no longer exists for a read timeout.)
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD6} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-recv-stall";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, std.testing.io, server_key, alpn, .{
        .stream_fin_timeout_us = 200 * std.time.us_per_ms,
    });
    defer server_ep.deinit();

    var accept_future = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(std.testing.io);
    defer server_conn.close();

    // Deliver data WITHOUT FIN, then go silent past the stall deadline.
    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("partial");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();

    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var buf: [16]u8 = undefined;
    const n = try sr.reader().readSliceShort(buf[0..7]);
    try std.testing.expectEqualStrings("partial", buf[0..n]);

    // The stream stalls (no more data, no FIN): the next read hits the wait
    // limit and fails with ReadFailed instead of hanging; a second read does
    // the same and never reports the connection as closed.
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(buf[0..1]));
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(buf[0..1]));

    // The connection stayed open (the old deferred pending_close closed it):
    // a local open still works and the peer's later bytes are read.
    const extra = try server_conn.openBi();
    _ = extra;
    try cw.writer().writeAll("late");
    try cw.flush();
    var late: [4]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &late);
    try std.testing.expectEqualStrings("late", &late);

    // The endpoint stays up: a fresh connection still echoes.
    var accept2 = try std.testing.io.concurrent(acceptConn, .{server_ep.transport()});
    const client2 = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client2.close();
    const server2 = try accept2.await(std.testing.io);
    defer server2.close();
    try std.testing.expect(server2.remoteNodeId().eql(client_key.public()));
}

test "greenfield Endpoint deinit zeroizes stored secret without touching caller copy" {
    const backing = try std.heap.page_allocator.alloc(u8, @sizeOf(Endpoint) + (2 << 20));
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const seed = [_]u8{0x42} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const endpoint = try Endpoint.init(allocator, std.testing.io, caller_secret, "iroh-g0-zeroize-deinit");
    try std.testing.expectEqual(seed, endpoint.secret.toBytes());
    endpoint.deinit();

    try std.testing.expectEqual([_]u8{0} ** 32, endpoint.secret.toBytes());
    try std.testing.expectEqual(seed, caller_secret.toBytes());
}

test "greenfield Endpoint init-failure zeroizes stored secret without touching caller copy" {
    const backing = try std.heap.page_allocator.alloc(u8, @sizeOf(Endpoint) + (2 << 20));
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const seed = [_]u8{0x5a} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const oversized_alpn: [:0]const u8 = "x" ** 65;
    const result = Endpoint.initOptions(allocator, std.testing.io, caller_secret, oversized_alpn, .{});
    try std.testing.expectError(error.InvalidAlpn, result);

    const endpoint: *Endpoint = @ptrCast(@alignCast(backing.ptr));
    try std.testing.expectEqual([_]u8{0} ** 32, endpoint.secret.toBytes());
    try std.testing.expectEqual(seed, caller_secret.toBytes());
}

fn countOpenFds(io: std.Io) !usize {
    var dir = try std.Io.Dir.openDirAbsolute(io, "/proc/self/fd", .{ .iterate = true });
    defer dir.close(io);
    var count: usize = 0;
    var it = dir.iterate();
    while (try it.next(io)) |_| count += 1;
    return count;
}

test "greenfield Endpoint init-failure closes the bound socket and wake fd" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const backing = try std.heap.page_allocator.alloc(u8, @sizeOf(Endpoint) + (2 << 20));
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const fds_before = try countOpenFds(std.testing.io);
    const seed = [_]u8{0x5a} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const oversized_alpn: [:0]const u8 = "x" ** 65;
    // Fails in replaceServerAlpns, after the socket is bound and the wake fd
    // is created: without the init-failure errdefers both fds leak.
    const result = Endpoint.initOptions(allocator, std.testing.io, caller_secret, oversized_alpn, .{});
    try std.testing.expectError(error.InvalidAlpn, result);
    try std.testing.expectEqual(fds_before, try countOpenFds(std.testing.io));
}

// Regression guard for the single-CPU deadlock (2026-08-09):
// `std.Io.Threaded` defaults `async_limit` to `cpu_count - 1`. Under a 1-CPU
// affinity pin that is 0 (`.nothing`), so `io.async(run)` inlines the infinite
// actor loop on the caller and the endpoint never sends an Initial. Spawning
// via `io.concurrent` keeps a real worker even when `async_limit` is empty.
test "G2: actor loop spawns under Threaded async_limit=.nothing (1-CPU pin model)" {
    if (builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{
        .async_limit = .nothing, // models taskset -c N / nproc=1
    });
    defer threaded.deinit();
    const io = threaded.io();

    const client_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE2} ** 32);
    const alpn: [:0]const u8 = "iroh-g2-single-cpu";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    // Wire-observable handshake + echo: proves the actor loops ran concurrently
    // with the caller's connect/accept even though async would have inlined.
    try echoRound(client_ep, server_ep, server_key, 0);
}

test "G2: Endpoint.init fails loud when concurrent workers are unavailable" {
    if (builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded = std.Io.Threaded.init(allocator, .{
        .async_limit = .nothing,
        .concurrent_limit = .nothing,
    });
    defer threaded.deinit();
    const io = threaded.io();

    const secret = key.SecretKey.fromBytes([_]u8{0xE3} ** 32);
    try std.testing.expectError(
        error.ConcurrencyUnavailable,
        Endpoint.init(allocator, io, secret, "iroh-g2-no-workers"),
    );
}

fn acceptBi(conn: tr.Connection) tr.Error!tr.BiStream {
    return conn.acceptBi();
}

// Public-surface pin (kickoff pico-sendstream-reset-surface): picoquic
// SendStream.resetCode()/pendingFailure() must return the engine's live
// stop/reset state — not a stub null — and a real reset/stop must produce a
// peer-visible code without a test-only flag.
test "D19: picoquic stream reset and stop codes surface through public vtables" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC6} ** 32);
    const alpn: [:0]const u8 = "iroh-d19-reset-codes";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    var accept_bi = try io.concurrent(acceptBi, .{server_conn});
    const client_bi = try client_conn.openBi();
    var cwbuf1: [32]u8 = undefined;
    var cw1 = client_bi.send.writer(cwbuf1[0..]);
    try cw1.writer().writeAll("reset-code-probe");
    try cw1.flush();
    const server_bi = try accept_bi.await(io);

    try std.testing.expectEqual(@as(?u64, null), client_bi.send.resetCode());
    try std.testing.expect(client_bi.send.pendingFailure() == null);

    client_bi.send.resetWithCode(123);
    try std.testing.expectEqual(@as(?u64, 123), client_bi.send.resetCode());
    try std.testing.expectEqual(error.StreamReset, client_bi.send.pendingFailure().?);

    var attempt: usize = 0;
    var peer_code: ?u64 = null;
    while (attempt < 400) : (attempt += 1) {
        peer_code = server_bi.recv.resetCode();
        if (peer_code != null) break;
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(?u64, 123), peer_code);

    var accept_bi2 = try io.concurrent(acceptBi, .{server_conn});
    const client_bi2 = try client_conn.openBi();
    var cwbuf2: [32]u8 = undefined;
    var cw2 = client_bi2.send.writer(cwbuf2[0..]);
    try cw2.writer().writeAll("stop-code-probe");
    try cw2.flush();
    const server_bi2 = try accept_bi2.await(io);

    try server_bi2.recv.stop();

    attempt = 0;
    var send_code: ?u64 = null;
    var send_fail: ?tr.Error = null;
    while (attempt < 400) : (attempt += 1) {
        send_code = client_bi2.send.resetCode();
        send_fail = client_bi2.send.pendingFailure();
        if (send_code != null and send_fail != null) break;
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(?u64, 0), send_code);
    try std.testing.expectEqual(error.StreamReset, send_fail.?);
}

const IncomingFilterProbe = struct {
    outcome: IncomingFilterOutcome,
    calls: std.atomic.Value(u32) = .init(0),
    validated_true: std.atomic.Value(u32) = .init(0),
    validated_false: std.atomic.Value(u32) = .init(0),

    fn probeCallback(ctx: *anyopaque, info: *const IncomingInfo) IncomingFilterOutcome {
        const self: *IncomingFilterProbe = @ptrCast(@alignCast(ctx));
        _ = self.calls.fetchAdd(1, .monotonic);
        if (info.remote_addr_validated) {
            _ = self.validated_true.fetchAdd(1, .monotonic);
        } else {
            _ = self.validated_false.fetchAdd(1, .monotonic);
        }
        return self.outcome;
    }

    fn retryUntilValidatedCallback(ctx: *anyopaque, info: *const IncomingInfo) IncomingFilterOutcome {
        const self: *IncomingFilterProbe = @ptrCast(@alignCast(ctx));
        _ = self.calls.fetchAdd(1, .monotonic);
        if (info.remote_addr_validated) {
            _ = self.validated_true.fetchAdd(1, .monotonic);
            return .accept;
        }
        _ = self.validated_false.fetchAdd(1, .monotonic);
        return .retry;
    }

    fn asFilter(self: *IncomingFilterProbe) IncomingFilter {
        return .{ .context = self, .callback = probeCallback };
    }

    fn asRetryUntilValidated(self: *IncomingFilterProbe) IncomingFilter {
        return .{ .context = self, .callback = retryUntilValidatedCallback };
    }
};

test "incoming filter accept still echoes" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xF1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xF2} ** 32);
    const alpn: [:0]const u8 = "iroh-picoquic-filter-accept";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var probe = IncomingFilterProbe{ .outcome = .accept };
    setIncomingFilter(server_ep, probe.asFilter());
    try echoRound(client_ep, server_ep, server_key, 0);
    try std.testing.expect(probe.calls.load(.monotonic) >= 1);
}

test "incoming filter always-retry then validated connects" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xF3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xF4} ** 32);
    const alpn: [:0]const u8 = "iroh-picoquic-filter-retry";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var probe = IncomingFilterProbe{ .outcome = .retry };
    setIncomingFilter(server_ep, probe.asFilter());
    try echoRound(client_ep, server_ep, server_key, 0);
    try std.testing.expect(probe.calls.load(.monotonic) >= 2);
    try std.testing.expect(probe.validated_false.load(.monotonic) >= 1);
    try std.testing.expect(probe.validated_true.load(.monotonic) >= 1);
}

test "incoming filter retry-then-validated observes both flags" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xF5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xF6} ** 32);
    const alpn: [:0]const u8 = "iroh-picoquic-filter-retry-validated";
    const client_ep = try Endpoint.init(allocator, std.testing.io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var probe = IncomingFilterProbe{ .outcome = .retry };
    setIncomingFilter(server_ep, probe.asRetryUntilValidated());
    try echoRound(client_ep, server_ep, server_key, 0);
    try std.testing.expect(probe.validated_false.load(.monotonic) >= 1);
    try std.testing.expect(probe.validated_true.load(.monotonic) >= 1);
}

test "incoming filter reject never establishes" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xF7} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xF8} ** 32);
    const alpn: [:0]const u8 = "iroh-picoquic-filter-reject";
    const client_ep = try Endpoint.initOptions(allocator, std.testing.io, client_key, alpn, .{
        .handshake_timeout_us = 2 * std.time.us_per_s,
    });
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var probe = IncomingFilterProbe{ .outcome = .reject };
    setIncomingFilter(server_ep, probe.asFilter());
    const started_ns = std.Io.Clock.now(.awake, std.testing.io).nanoseconds;
    try std.testing.expectError(error.ConnectionLost, client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    }));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, std.testing.io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-B1 reject err=ConnectionLost took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms < 2_000);
    try std.testing.expect(probe.calls.load(.monotonic) >= 1);
}

test "FR3 R2 a closed endpoint refuses new connections" {
    const allocator = std.testing.allocator;
    const server_key = key.SecretKey.fromBytes([_]u8{0xE8} ** 32);
    const alpn: [:0]const u8 = "iroh-picoquic-closed-refuses";
    const client_ep = try Endpoint.initOptions(allocator, std.testing.io, key.SecretKey.fromBytes([_]u8{0xE7} ** 32), alpn, .{
        .handshake_timeout_us = 2 * std.time.us_per_s,
    });
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();
    // Control: the same pair connects while the server is open.
    try echoRound(client_ep, server_ep, server_key, 0);

    beginClose(server_ep);
    const started_ns = std.Io.Clock.now(.awake, std.testing.io).nanoseconds;
    try std.testing.expectError(error.ConnectionLost, client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    }));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, std.testing.io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-B2 closed-endpoint err=ConnectionLost took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms < 2_000);
}

test "incoming filter ignore never establishes" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xF9} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xFA} ** 32);
    const alpn: [:0]const u8 = "iroh-picoquic-filter-ignore";
    const client_ep = try Endpoint.initOptions(allocator, std.testing.io, client_key, alpn, .{
        .handshake_timeout_us = 2 * std.time.us_per_s,
    });
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, std.testing.io, server_key, alpn);
    defer server_ep.deinit();

    var probe = IncomingFilterProbe{ .outcome = .ignore };
    setIncomingFilter(server_ep, probe.asFilter());
    try std.testing.expectError(error.Timeout, client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    }));
    try std.testing.expect(probe.calls.load(.monotonic) >= 1);
}

// ── stream-r3 S0 H5 RED test (A2 v2.1) ──────────────────────────────────────

fn acceptUniConnForTest(conn: tr.Connection) tr.Error!tr.RecvStream {
    return conn.acceptUni();
}

test "stream-r3: H5 sequential peer-stream churn retains zero issued objects" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xAD} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xAE} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-h5-churn";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // 1,000 sequential peer-initiated uni streams: accept + read each to EOF,
    // plus reset/terminal churn so reclamation is proved for BOTH directions
    // and BOTH endpoints (A2 O2 / S3b).
    var i: usize = 0;
    while (i < 1000) : (i += 1) {
        // Leg 1: openUni + finish + accept + read-to-EOF (send FIN terminal).
        var accept_uni_fut = try io.concurrent(acceptUniConnForTest, .{server_conn});
        const send = try client_conn.openUni();
        var wbuf: [8]u8 = undefined;
        var sw = send.writer(wbuf[0..]);
        try sw.writer().writeAll("c");
        try send.finish(&sw);
        const recv = try accept_uni_fut.await(io);
        var rbuf: [8]u8 = undefined;
        var sr = recv.reader(rbuf[0..]);
        var buf: [8]u8 = undefined;
        const n = try sr.reader().readSliceShort(&buf);
        try std.testing.expectEqual(@as(usize, 1), n);
        // Read through EOF to consume the terminal FIN.
        const eof = try sr.reader().readSliceShort(buf[0..1]);
        try std.testing.expectEqual(@as(usize, 0), eof);

        if (i == 0 or i == 500 or i == 999) {
            std.debug.print("stream-r3 H5 pico phase uni i={d}: server streams={d} client streams={d}\n", .{
                i, server_ep.streams.items.len, client_ep.streams.items.len,
            });
        }

        // Leg 2: reset/terminal churn on a bidi stream. Server stops its recv
        // half (stopped terminal), client resets its send half (code 7,
        // local reset terminal), server resets its send half (code 3), and
        // client's recv half terminalizes on the peer RESET. All four impls
        // (both directions, both endpoints) are reclaimable without a clean
        // EOF on either the peer-reset or the reset side.
        const cbi = try client_conn.openBi();
        var cwb: [8]u8 = undefined;
        var cw = cbi.send.writer(cwb[0..]);
        try cw.writer().writeAll("r");
        try cw.flush();
        const sbi = try server_conn.acceptBi();
        var srb: [8]u8 = undefined;
        var srb_reader = sbi.recv.reader(srb[0..]);
        var rbuf2: [1]u8 = undefined;
        const rn = try srb_reader.reader().readSliceShort(&rbuf2);
        try std.testing.expectEqual(@as(usize, 1), rn);
        try sbi.recv.stop();
        cbi.send.resetWithCode(7);
        // First-writer-wins reset-code cache survives the tombstone reclaim.
        try std.testing.expect(cbi.send.resetCode() != null);
        sbi.send.resetWithCode(3);
        try std.testing.expect(sbi.send.resetCode() != null);
    }

    // The endpoint retains no per-bind issued Send/Recv objects across churn.
    std.debug.print("stream-r3 H5 pico retained: server sends={d} recvs={d} client sends={d} recvs={d}\n", .{
        server_ep.sends.items.len, server_ep.recvs.items.len,
        client_ep.sends.items.len, client_ep.recvs.items.len,
    });
    try std.testing.expect(server_ep.recvs.items.len <= 8);
    try std.testing.expect(server_ep.sends.items.len <= 8);
    try std.testing.expect(client_ep.sends.items.len <= 8);
    try std.testing.expect(client_ep.recvs.items.len <= 8);

    // S3c: StreamState (incl. RecvQueue backing) must also be reclaimed; the list may
    // only hold the tail of recent streams whose peer-visible terminal ACK/release is
    // still in flight at the barrier.
    std.debug.print("stream-r3 H5 pico StreamState retained (pre-settle): server streams={d} client streams={d}\n", .{
        server_ep.streams.items.len, client_ep.streams.items.len,
    });
    const settled_server = waitPicoStreamsBoundedForTest(io, server_ep, 8);
    const settled_client = waitPicoStreamsBoundedForTest(io, client_ep, 8);
    std.debug.print("stream-r3 H5 pico StreamState retained: server streams={d} client streams={d}\n", .{
        settled_server, settled_client,
    });
    try std.testing.expect(settled_server <= 8);
    try std.testing.expect(settled_client <= 8);
}

/// Bounded settle for loop-owned StreamState reclamation: waits up to ~1 s for
/// `Endpoint.streams` to drop at or below `bound`, then returns the final live count.
/// The caller asserts the bound so a stale RED quote names the actual count.
fn waitPicoStreamsBoundedForTest(io: std.Io, ep: *Endpoint, bound: usize) usize {
    var tries: usize = 0;
    while (tries < 1000) : (tries += 1) {
        if (ep.streams.items.len <= bound) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return ep.streams.items.len;
}

// ── stream-r3 S3b O2 tests (picoquic product) ───────────────────────────────

/// Local reader thread: records the byte count OR the error (never turns an
/// error into a zero-byte success).
fn picoRecvReadThread(recv: tr.RecvStream, out: *usize, err_out: *?anyerror, done: *std.atomic.Value(bool)) void {
    var stage: [8]u8 = undefined;
    var buf: [8]u8 = undefined;
    var r = recv.reader(stage[0..]);
    if (r.reader().readSliceShort(&buf)) |n| {
        out.* = n;
    } else |err| {
        err_out.* = err;
    }
    done.store(true, .release);
}

/// Reads at most 2 bytes (a 2-byte destination so readSliceShort returns as soon
/// as the two bytes arrive and does not observe a following FIN in the same call),
/// then reads again through the SAME reader: the reader that took the final
/// bytes must see the end.
fn picoRecvReadTwoBytesThread(recv: tr.RecvStream, out: *usize, eof_out: *usize, err_out: *?anyerror, done: *std.atomic.Value(bool)) void {
    var stage: [8]u8 = undefined;
    var buf: [2]u8 = undefined;
    var r = recv.reader(stage[0..]);
    if (r.reader().readSliceShort(&buf)) |n| {
        out.* = n;
        if (r.reader().readSliceShort(&buf)) |n2| {
            eof_out.* = n2;
        } else |err| {
            err_out.* = err;
        }
    } else |err| {
        err_out.* = err;
    }
    done.store(true, .release);
}

fn listContainsRecvToken(list: []const *RecvImpl, token: *RecvImpl) bool {
    for (list) |t| {
        if (@intFromPtr(t) == @intFromPtr(token)) return true;
    }
    return false;
}

test "stream-r3: S3b pico in-flight command safety — no reclaim while a reader is parked" {
    // A2 O2 / S3b: a terminal impl is reclaimed only after the actor proves
    // no command/completion still references it. A parked recv_read waiter is
    // in flight; stopping the recv half marks the slot terminal, but the sweep
    // must NOT reclaim it until the waiter completes. A new stream opened in
    // the meantime must not alias the in-flight slot, and the parked reader
    // resolves as EOF (never the new stream's bytes).
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xBF} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC0} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3b-inflight";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        // Short stall deadline so the parked reader resolves promptly without
        // a 30 s wait; the connection closes on that timeout at the end of the
        // test, after every assertion below.
        .stream_fin_timeout_us = 400_000,
    });
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // Stream A: client writes "a", server reads "a".
    const cbi = try client_conn.openBi();
    var cwb: [8]u8 = undefined;
    var cw = cbi.send.writer(cwb[0..]);
    try cw.writer().writeAll("a");
    try cw.flush();
    const sbi = try server_conn.acceptBi();
    var srb: [8]u8 = undefined;
    var sr = sbi.recv.reader(srb[0..]);
    var got: [1]u8 = undefined;
    const n0 = try sr.reader().readSliceShort(&got);
    try std.testing.expectEqual(@as(usize, 1), n0);

    // Park an in-flight read on A's recv half (recv_read waiter, inflight=1).
    var read_out: usize = 999;
    var read_err: ?anyerror = null;
    var read_done = std.atomic.Value(bool).init(false);
    const reader_thread = try std.Thread.spawn(.{}, picoRecvReadThread, .{ sbi.recv, &read_out, &read_err, &read_done });
    var joined_reader = false;
    defer if (!joined_reader) reader_thread.join();
    // Wait until the read is actually in flight (inflight>0) before
    // terminalizing the slot: the reclaim precondition is about an in-flight
    // command/completion being present at the moment of the sweep.
    var armed: usize = 0;
    while (armed < 500) : (armed += 1) {
        if (stream_mod.loopRecvSlot(server_ep, sbi.recv.impl)) |slot| {
            if (slot.inflight.load(.seq_cst) > 0) break;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(armed < 500);

    // Mark A's recv half terminal exactly as the loop's stop path does
    // (`stopped = true`), WITHOUT sending STOP_SENDING: a real stop makes the
    // peer echo RESET_STREAM, which would complete the parked reader. This
    // isolates the reclaim precondition — a terminal slot with an in-flight
    // completion — so the sweep runs with `inflight == 1`.
    {
        const slot = stream_mod.loopRecvSlot(server_ep, sbi.recv.impl) orelse
            return error.TestUnexpectedResult;
        // Hold one extra in-flight reference on the terminal slot BEFORE the
        // stopped flag can be seen, so the reclaim sweep can never observe the
        // slot terminal with inflight == 0.
        _ = slot.inflight.fetchAdd(1, .seq_cst);
        slot.stopped.store(true, .monotonic);
    }
    var extra_ref = true;
    defer if (extra_ref) {
        if (stream_mod.loopRecvSlot(server_ep, sbi.recv.impl)) |slot| _ = slot.inflight.fetchSub(1, .seq_cst);
        server_ep.signalReclaimWake();
    };

    // Let the loop run several sweep passes: the reclaim precondition says a
    // terminal slot with an in-flight completion must NOT be reclaimed.
    std.Io.sleep(io, .fromMilliseconds(40), .awake) catch {};
    try std.testing.expect(listContainsRecvToken(server_ep.recvs.items, sbi.recv.impl));
    try std.testing.expect(stream_mod.loopRecvSlot(server_ep, sbi.recv.impl) != null);

    // A new stream on the same connection must not alias the in-flight slot
    // and its payload must not leak to A's parked reader.
    const cb_stream = try client_conn.openBi();
    var bwb: [16]u8 = undefined;
    var bw = cb_stream.send.writer(bwb[0..]);
    try bw.writer().writeAll("b-ok");
    try bw.flush();
    const sb = try server_conn.acceptBi();
    var brb: [16]u8 = undefined;
    var br = sb.recv.reader(brb[0..]);
    var bgot: [4]u8 = undefined;
    const bn = try br.reader().readSliceShort(&bgot);
    try std.testing.expectEqualStrings("b-ok", bgot[0..bn]);
    try std.testing.expect(@intFromPtr(sb.recv.impl) != @intFromPtr(sbi.recv.impl));
    try std.testing.expect(listContainsRecvToken(server_ep.recvs.items, sbi.recv.impl));

    // Release the extra in-flight reference; the parked read resolves as a
    // clean EOF (not B's bytes, not an error): the slot was marked stopped.
    {
        const slot = stream_mod.loopRecvSlot(server_ep, sbi.recv.impl) orelse
            return error.TestUnexpectedResult;
        _ = slot.inflight.fetchSub(1, .seq_cst);
        extra_ref = false;
        server_ep.signalReclaimWake();
    }
    reader_thread.join();
    joined_reader = true;
    try std.testing.expectEqual(@as(?anyerror, null), read_err);
    try std.testing.expectEqual(@as(usize, 0), read_out);

    // Once the in-flight read has completed (inflight==0), the sweep reclaims
    // the terminal slot; stale handle ops keep failing closed from the
    // tombstone (a fresh reader sees EOF).
    var spins: usize = 0;
    while (spins < 200 and stream_mod.loopRecvSlot(server_ep, sbi.recv.impl) != null) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(!listContainsRecvToken(server_ep.recvs.items, sbi.recv.impl));
    try std.testing.expect(stream_mod.loopRecvSlot(server_ep, sbi.recv.impl) == null);
    var again_buf: [8]u8 = undefined;
    var again = sbi.recv.reader(again_buf[0..]);
    try std.testing.expectEqual(@as(usize, 0), try again.reader().readSliceShort(&again_buf));
}

test "stream-r3: S3b pico stale token after slot reuse fails closed (peer/wire outcome)" {
    // A finished stream's slot is reclaimed and rebound by a new stream
    // (generation bumped). The stale A adapters/handle ops must fail closed and
    // NEVER act on B's stream; the peer observes only B's bytes.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC7} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC8} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3b-stale-reuse";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // Stream A: client writes 1 byte, server accepts and reads it; client
    // finishes its send half and stops its recv half (both slots terminal).
    const a = try client_conn.openBi();
    var awbuf: [4]u8 = undefined;
    var aw = a.send.writer(awbuf[0..]);
    var arbuf: [4]u8 = undefined;
    var ar = a.recv.reader(arbuf[0..]);
    try aw.writer().writeAll("a");
    try aw.flush();
    const srv_a = try server_conn.acceptBi();
    var sra_buf: [8]u8 = undefined;
    var sra = srv_a.recv.reader(sra_buf[0..]);
    var one: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try sra.reader().readSliceShort(&one));
    try a.send.finish(&aw);
    try a.recv.stop();
    try std.testing.expectEqual(@as(usize, 0), try sra.reader().readSliceShort(&one));

    // Wait for the reclaim sweep to release A's client-side send+recv slots.
    var spins: usize = 0;
    while (spins < 500) : (spins += 1) {
        const send_gone = stream_mod.loopSendSlot(client_ep, a.send.impl) == null;
        const recv_gone = stream_mod.loopRecvSlot(client_ep, a.recv.impl) == null;
        if (send_gone and recv_gone) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(spins < 500);
    try std.testing.expect(stream_mod.loopSendSlot(client_ep, a.send.impl) == null);
    try std.testing.expect(stream_mod.loopRecvSlot(client_ep, a.recv.impl) == null);

    // Case 1 (deterministic, before any allocation): A's recv slot is the
    // released stopped tombstone, same generation. A fresh reader on the old
    // handle reads the local stop's clean end, twice.
    var stale_rbuf: [1]u8 = undefined;
    {
        var ar_stopped = a.recv.reader(stale_rbuf[0..]);
        try std.testing.expectEqual(@as(usize, 0), try ar_stopped.reader().readSliceShort(&stale_rbuf));
        try std.testing.expectEqual(@as(usize, 0), try ar_stopped.reader().readSliceShort(&stale_rbuf));
    }
    // A stop() on the released tombstone is a success no-op (never a live
    // action on another stream).
    try a.recv.stop();

    // Case 2 (deterministic): the first stream opened after the reclaim takes
    // A's freed send index; open streams until one takes A's freed recv index
    // (the process-wide free list is shared by every endpoint, so a single
    // openBi need not pop A's index). Then the old generation is stale.
    var b: tr.BiStream = try client_conn.openBi();
    try std.testing.expectEqual(
        stream_mod.slotIndexForTest(a.send.impl),
        stream_mod.slotIndexForTest(b.send.impl),
    );
    try std.testing.expect(@intFromPtr(b.send.impl) != @intFromPtr(a.send.impl));
    var b_rebound: tr.BiStream = b;
    var opened: usize = 1;
    while (stream_mod.slotIndexForTest(b_rebound.recv.impl) != stream_mod.slotIndexForTest(a.recv.impl)) : (opened += 1) {
        if (opened >= 64) return error.SlotNotRebound;
        b_rebound = try client_conn.openBi();
    }
    try std.testing.expectEqual(
        stream_mod.slotIndexForTest(a.recv.impl),
        stream_mod.slotIndexForTest(b_rebound.recv.impl),
    );
    try std.testing.expect(@intFromPtr(b_rebound.recv.impl) != @intFromPtr(a.recv.impl));

    // Stale A adapters and handle ops fail closed against the rebound slots.
    var bwb: [16]u8 = undefined;
    var bw = b.send.writer(bwb[0..]);
    try bw.writer().writeAll("b-ok");
    try bw.flush();
    try std.testing.expectError(error.WriteFailed, aw.writer().writeAll("STALE"));
    try std.testing.expectError(error.NotConnected, aw.flush());
    try std.testing.expectError(error.NotConnected, a.send.finish(&aw));
    // A fresh reader on A's handle: the recv slot was rebound with a bumped
    // generation -> ReadFailed, twice (noq stale-copy parity). The old adapter
    // `ar` latched the clean end in case 1 and stays EndOfStream; it never
    // reads B's bytes.
    {
        var ar_rebound = a.recv.reader(stale_rbuf[0..]);
        try std.testing.expectError(error.ReadFailed, ar_rebound.reader().readSliceShort(&stale_rbuf));
        try std.testing.expectError(error.ReadFailed, ar_rebound.reader().readSliceShort(&stale_rbuf));
    }
    // The old adapter `ar` never latched an end (it was not used before the
    // rebound), so it is a plain stale copy and fails closed too.
    try std.testing.expectError(error.ReadFailed, ar.reader().readSliceShort(&stale_rbuf));
    // Stale reset must not reset B and the stale reset-code read is null.
    a.send.resetWithCode(99);
    try std.testing.expectEqual(@as(?u64, null), b.send.resetCode());
    try std.testing.expectEqual(@as(?u64, null), a.send.resetCode());

    try b.send.finish(&bw);
    const srv_b = try server_conn.acceptBi();
    var srb_buf: [16]u8 = undefined;
    var srb = srv_b.recv.reader(srb_buf[0..]);
    var got: [16]u8 = undefined;
    const n = try srb.reader().readSliceShort(&got);
    try std.testing.expectEqualStrings("b-ok", got[0..n]);
}

// ── stream-r3 S3c StreamState reclamation tests (picoquic product) ──────────

test "stream-r3: S3c pico connection-close and reconnect churn reclaims StreamState" {
    // Sequential connection churn over one long-lived endpoint pair: each round
    // leaves a pending inbound handoff (peer uni) and unread/unfinished bidi state
    // when the connection closes. The native cnx deletion destroys every stream node
    // without a stream_released callback; the endpoint must release+reclaim those
    // StreamStates instead of accumulating them across rounds.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x41} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x42} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3c-teardown-churn";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();
    const server_pub = server_key.public();

    const rounds: usize = 24;
    var r: usize = 0;
    while (r < rounds) : (r += 1) {
        const pair = try picoPairForTest(io, client_ep, server_ep, server_pub);

        // Peer-initiated uni stream: data queued, never finished/polled by the server.
        const c_uni = try pair.client.openUni();
        var uwbuf: [8]u8 = undefined;
        var uw = c_uni.writer(uwbuf[0..]);
        try uw.writer().writeAll("u");
        try uw.flush();

        // Bidi stream: server accepts and reads one byte, writes one byte the client
        // never reads; both directions stay open until the connection is closed.
        const c_bi = try pair.client.openBi();
        var bwbuf: [8]u8 = undefined;
        var bw = c_bi.send.writer(bwbuf[0..]);
        try bw.writer().writeAll("b");
        try bw.flush();
        const s_bi = try pair.server.acceptBi();
        var srbuf: [8]u8 = undefined;
        var sr = s_bi.recv.reader(srbuf[0..]);
        var got: [1]u8 = undefined;
        const n = try sr.reader().readSliceShort(&got);
        try std.testing.expectEqual(@as(usize, 1), n);
        try std.testing.expectEqualStrings("b", got[0..n]);
        var swbuf: [8]u8 = undefined;
        var sw = s_bi.send.writer(swbuf[0..]);
        try sw.writer().writeAll("y");
        try sw.flush();

        pair.client.closeWith(0x9300 + r, "s3c-teardown");
        try waitConnectionClosedForTest(io, pair.server, 4000);
        pair.server.close();
        try waitPicoReclaimedForTest(io, client_ep);
        try waitPicoReclaimedForTest(io, server_ep);
        if (r == 0 or r == rounds - 1) {
            std.debug.print("stream-r3 S3c teardown churn r={d}: client streams={d} server streams={d}\n", .{
                r, client_ep.streams.items.len, server_ep.streams.items.len,
            });
        }
        try std.testing.expect(client_ep.streams.items.len <= 8);
        try std.testing.expect(server_ep.streams.items.len <= 8);
    }
    const settled_client = waitPicoStreamsBoundedForTest(io, client_ep, 8);
    const settled_server = waitPicoStreamsBoundedForTest(io, server_ep, 8);
    std.debug.print("stream-r3 S3c teardown churn retained: client streams={d} server streams={d}\n", .{
        settled_client, settled_server,
    });
    try std.testing.expect(settled_client <= 8);
    try std.testing.expect(settled_server <= 8);
}

test "stream-r3: S3c pico pending inbound handoff keeps StreamState until consumed" {
    // A peer-initiated uni stream is released by picoquic as soon as data+FIN are
    // delivered (remote uni closes immediately), but the application has not consumed
    // it yet. The pending handoff borrower must keep the StreamState; the poll API then
    // consumes the bytes+FIN and the released state is reclaimed.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x43} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x44} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3c-pending-handoff";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .stream_fin_timeout_us = 300 * std.time.us_per_ms,
    });
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const send = try client_conn.openUni();
    var wbuf: [16]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    try sw.writer().writeAll("pending");
    try send.finish(&sw);

    var tries: usize = 0;
    while (tries < 200 and server_ep.streams.items.len == 0) : (tries += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("stream-r3 S3c pending handoff retained: server streams={d}\n", .{server_ep.streams.items.len});
    try std.testing.expect(server_ep.streams.items.len >= 1);

    var poll_buf: [16]u8 = undefined;
    var got: [16]u8 = undefined;
    var got_len: usize = 0;
    var done = false;
    var polls: usize = 0;
    while (!done and polls < 200) : (polls += 1) {
        const ev = try connectionNextInboundUniEvent(server_conn, &poll_buf);
        const e = ev orelse return error.TestExpectedInboundUniEvent;
        switch (e) {
            .chunk => |chunk| {
                @memcpy(got[got_len..][0..chunk.bytes.len], chunk.bytes);
                got_len += chunk.bytes.len;
                if (chunk.fin) done = true;
            },
            .reset => return error.TestUnexpectedUniReset,
        }
    }
    try std.testing.expect(done);
    try std.testing.expectEqualStrings("pending", got[0..got_len]);

    const settled = waitPicoStreamsBoundedForTest(io, server_ep, 0);
    std.debug.print("stream-r3 S3c pending handoff after poll: server streams={d}\n", .{settled});
    try std.testing.expectEqual(@as(usize, 0), settled);
}

test "stream-r3: S3c pico unread queued data and unread EOF keep StreamState until observed" {
    // Peer-initiated uni stream: picoquic releases the native stream node as soon as
    // data+FIN are delivered, so the StreamState is `released` while it still holds
    // (a) unread queued bytes and then (b) an unobserved FIN on a live recv handle.
    // Neither may be reclaimed until the receiver observes them; after EOF the state
    // is reclaimed and the connection stays healthy (no stall-to-deadline close).
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x45} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x46} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3c-unread";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .stream_fin_timeout_us = 300 * std.time.us_per_ms,
    });
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const send = try client_conn.openUni();
    var wbuf: [16]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    try sw.writer().writeAll("hello");
    try send.finish(&sw);
    const recv = try server_conn.acceptUni();

    // Unread queued data: the released state must stay while bytes await the reader.
    std.Io.sleep(io, .fromMilliseconds(30), .awake) catch {};
    std.debug.print("stream-r3 S3c unread data retained: server streams={d}\n", .{server_ep.streams.items.len});
    try std.testing.expect(server_ep.streams.items.len >= 1);

    // Read exactly the five queued bytes (a larger buffer would trigger the
    // readSliceShort EOF fill and observe the FIN in the same call).
    var rbuf: [16]u8 = undefined;
    var sr = recv.reader(rbuf[0..]);
    var five: [5]u8 = undefined;
    const n = try sr.reader().readSliceShort(&five);
    try std.testing.expectEqualStrings("hello", five[0..n]);

    // The exact-size final read settled the end with the last bytes (the
    // FIN-bearing final fill releases the recv slot and latches the reader),
    // so the state may already be reclaimed; the explicit EOF read still
    // returns 0 through the latched reader.
    var got: [16]u8 = undefined;
    const eof = try sr.reader().readSliceShort(&got);
    try std.testing.expectEqual(@as(usize, 0), eof);

    const settled = waitPicoStreamsBoundedForTest(io, server_ep, 0);
    std.debug.print("stream-r3 S3c unread observed: server streams={d}\n", .{settled});
    try std.testing.expectEqual(@as(usize, 0), settled);

    // The connection is still healthy (a premature reclaim would have stalled the EOF
    // read to the 300 ms deadline and closed the connection).
    const send2 = try client_conn.openUni();
    var wbuf2: [16]u8 = undefined;
    var sw2 = send2.writer(wbuf2[0..]);
    try sw2.writer().writeAll("ok");
    try send2.finish(&sw2);
    const recv2 = try server_conn.acceptUni();
    var rbuf2: [16]u8 = undefined;
    var sr2 = recv2.reader(rbuf2[0..]);
    var got2: [16]u8 = undefined;
    const n2 = try sr2.reader().readSliceShort(&got2);
    try std.testing.expectEqualStrings("ok", got2[0..n2]);
    const eof2 = try sr2.reader().readSliceShort(&got2);
    try std.testing.expectEqual(@as(usize, 0), eof2);
}

test "stream-r3: S3c pico return-to-close: reset and stop codes survive StreamState reclaim" {
    // A: client resets its send half with code 42; both halves close; the StreamStates
    // are reclaimed while the public tombstones stay readable and stale handles fail
    // closed. B: server stops its recv half; client observes STOP_SENDING; both halves
    // close and reclaim.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x47} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x48} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3c-codes";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .stream_fin_timeout_us = 300 * std.time.us_per_ms,
    });
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // ---- Stream A: local reset code 42 + peer reset-code observation ----
    const a = try client_conn.openBi();
    var awbuf: [1]u8 = undefined;
    var aw = a.send.writer(awbuf[0..]);
    try aw.writer().writeAll("a");
    try aw.flush();
    const sa = try server_conn.acceptBi();
    var srabuf: [8]u8 = undefined;
    var sra = sa.recv.reader(srabuf[0..]);
    var one: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 1), try sra.reader().readSliceShort(&one));

    a.send.resetWithCode(42);
    var spins: usize = 0;
    while (spins < 400) : (spins += 1) {
        if (sa.recv.resetCode()) |code| {
            if (code == 42) break;
        }
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(?u64, 42), sa.recv.resetCode());

    // Close the server's send half and consume the client's EOF so both directions
    // reach picoquic's release condition.
    var swabuf: [8]u8 = undefined;
    var swa = sa.send.writer(swabuf[0..]);
    try sa.send.finish(&swa);
    var arbuf: [8]u8 = undefined;
    var ar = a.recv.reader(arbuf[0..]);
    var tmp: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try ar.reader().readSliceShort(&tmp));

    const settled_client_a = waitPicoStreamsBoundedForTest(io, client_ep, 0);
    const settled_server_a = waitPicoStreamsBoundedForTest(io, server_ep, 0);
    std.debug.print("stream-r3 S3c codes A reclaimed: client streams={d} server streams={d}\n", .{
        settled_client_a, settled_server_a,
    });
    try std.testing.expectEqual(@as(usize, 0), settled_client_a);
    try std.testing.expectEqual(@as(usize, 0), settled_server_a);

    // Public tombstones survive the StreamState reclaim.
    try std.testing.expectEqual(@as(?u64, 42), a.send.resetCode());
    try std.testing.expectEqual(@as(?u64, 42), sa.recv.resetCode());
    // Stale handles fail closed (no live action, no hang).
    try std.testing.expectError(error.WriteFailed, aw.writer().writeAll("xy"));
    try std.testing.expectError(error.NotConnected, aw.flush());
    var stale_buf: [4]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try ar.reader().readSliceShort(&stale_buf));

    // ---- Stream B: peer STOP_SENDING observation, then full close + reclaim ----
    const b = try client_conn.openBi();
    var bwbuf: [8]u8 = undefined;
    var bw = b.send.writer(bwbuf[0..]);
    try bw.writer().writeAll("b");
    try bw.flush();
    const sb = try server_conn.acceptBi();
    var srbuf: [8]u8 = undefined;
    var srb = sb.recv.reader(srbuf[0..]);
    try std.testing.expectEqual(@as(usize, 1), try srb.reader().readSliceShort(&one));

    try sb.recv.stop();
    spins = 0;
    while (spins < 400) : (spins += 1) {
        const stopped = if (b.send.pendingFailure()) |err| err == error.StreamReset else false;
        if (b.send.resetCode() != null and stopped) break;
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(?u64, 0), b.send.resetCode());
    try std.testing.expectEqual(error.StreamReset, b.send.pendingFailure().?);

    // Terminate both send halves and consume the client's EOF so the stream releases.
    b.send.resetWithCode(9);
    var swbbuf: [8]u8 = undefined;
    var swb = sb.send.writer(swbbuf[0..]);
    try sb.send.finish(&swb);
    var brbuf: [8]u8 = undefined;
    var br = b.recv.reader(brbuf[0..]);
    try std.testing.expectEqual(@as(usize, 0), try br.reader().readSliceShort(&tmp));

    const settled_client_b = waitPicoStreamsBoundedForTest(io, client_ep, 0);
    const settled_server_b = waitPicoStreamsBoundedForTest(io, server_ep, 0);
    std.debug.print("stream-r3 S3c codes B reclaimed: client streams={d} server streams={d}\n", .{
        settled_client_b, settled_server_b,
    });
    try std.testing.expectEqual(@as(usize, 0), settled_client_b);
    try std.testing.expectEqual(@as(usize, 0), settled_server_b);
    // STOP_SENDING first-writer code 0 stays readable on the tombstone; the later
    // explicit reset (9) must not overwrite it.
    try std.testing.expectEqual(@as(?u64, 0), b.send.resetCode());
    try std.testing.expectEqual(error.StreamReset, b.send.pendingFailure().?);
}

test "stream-r3: S3c pico parked reader survives StreamState release and reclaim" {
    // A reader thread parks in a read while the stream reaches picoquic's release
    // condition (server send FIN + client data/FIN). The parked read is served with
    // the peer's bytes, then EOF; the released StreamState is reclaimed only after the
    // recv handle observed EOF, and the connection stays healthy.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x49} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x4A} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3c-parked-reader";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .stream_fin_timeout_us = 400 * std.time.us_per_ms,
    });
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const cbi = try client_conn.openBi();
    var cwb: [8]u8 = undefined;
    var cw = cbi.send.writer(cwb[0..]);
    try cw.writer().writeAll("a");
    try cw.flush();
    const sbi = try server_conn.acceptBi();
    var srb: [8]u8 = undefined;
    var sr = sbi.recv.reader(srb[0..]);
    var first: [1]u8 = undefined;
    const n0 = try sr.reader().readSliceShort(&first);
    try std.testing.expectEqual(@as(usize, 1), n0);
    try std.testing.expectEqualStrings("a", first[0..n0]);

    // Server send half terminal; the client consumes its EOF so the bidi node can
    // reach the release condition once the client's FIN arrives.
    var swb: [8]u8 = undefined;
    var sw = sbi.send.writer(swb[0..]);
    try sbi.send.finish(&sw);
    var crb: [8]u8 = undefined;
    var cr = cbi.recv.reader(crb[0..]);
    var got: [8]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try cr.reader().readSliceShort(&got));

    // A kept state is checked where bytes are really left unread: a released
    // peer uni stream nobody has read yet keeps its StreamState.
    const us = try client_conn.openUni();
    var uwbuf: [8]u8 = undefined;
    var uw = us.writer(uwbuf[0..]);
    try uw.writer().writeAll("zz");
    try us.finish(&uw);
    const urecv = try server_conn.acceptUni();
    var kspin: usize = 0;
    while (kspin < 3_000 and server_ep.testSnapshot().finished_tails < 1) : (kspin += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(server_ep.testSnapshot().finished_tails >= 1);
    try std.testing.expect(server_ep.streams.items.len >= 1);
    var urbuf: [8]u8 = undefined;
    var usr = urecv.reader(urbuf[0..]);
    var two: [2]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 2), try usr.reader().readSliceShort(&two));
    try std.testing.expectEqualStrings("zz", two[0..2]);
    var eofb: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try usr.reader().readSliceShort(&eofb));

    // Park a reader thread in flight on the server recv half.
    var read_out: usize = 999;
    var read_eof_out: usize = 999;
    var read_err: ?anyerror = null;
    var read_done = std.atomic.Value(bool).init(false);
    const reader_thread = try std.Thread.spawn(.{}, picoRecvReadTwoBytesThread, .{ sbi.recv, &read_out, &read_eof_out, &read_err, &read_done });
    var joined = false;
    defer if (!joined) reader_thread.join();
    var armed: usize = 0;
    while (armed < 500) : (armed += 1) {
        if (stream_mod.loopRecvSlot(server_ep, sbi.recv.impl)) |slot| {
            if (slot.inflight.load(.seq_cst) > 0) break;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(armed < 500);

    // Client sends the terminal bytes+FIN while the reader is parked.
    try cw.writer().writeAll("bc");
    try cbi.send.finish(&cw);

    reader_thread.join();
    joined = true;
    try std.testing.expect(read_done.load(.acquire));
    try std.testing.expectEqual(@as(?anyerror, null), read_err);
    try std.testing.expectEqual(@as(usize, 2), read_out);
    // The reader that got the last bytes sees the end (its next read is 0).
    try std.testing.expectEqual(@as(usize, 0), read_eof_out);

    // The released StreamState is reclaimed once the end is observed.
    const settled = waitPicoStreamsBoundedForTest(io, server_ep, 0);
    std.debug.print("stream-r3 S3c parked reader reclaimed: server streams={d}\n", .{settled});
    try std.testing.expectEqual(@as(usize, 0), settled);
}

// ── stream-r3 S3a API-detail tests (A2 v2.1 H5 / N6; picoquic product) ──────

test "stream-r3: S3a pico zero-length adapter fail-closed" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA7} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA8} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3a-zerolen";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const bi = try client_conn.openBi();
    var empty: [0]u8 = .{};
    var zw = bi.send.writer(empty[0..]);
    try std.testing.expectError(error.WriteFailed, zw.writer().writeAll("x"));
    try std.testing.expectError(error.ConnectionLost, zw.flush());
    try std.testing.expectError(error.ConnectionLost, bi.send.finish(&zw));

    var zr = bi.recv.reader(empty[0..]);
    var rbuf: [4]u8 = undefined;
    try std.testing.expectError(error.ReadFailed, zr.reader().readSliceShort(&rbuf));
}

test "stream-r3: S3a pico stale copied adapter fails closed (peer/wire outcome)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA9} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xAA} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3a-stale";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const a = try client_conn.openBi();
    var awbuf: [4]u8 = undefined;
    var aw = a.send.writer(awbuf[0..]);
    try aw.writer().writeAll("A");
    try aw.flush();
    const s = try server_conn.acceptBi();
    var srbuf: [16]u8 = undefined;
    var sr = s.recv.reader(srbuf[0..]);
    var buf: [1]u8 = undefined;
    const n = try sr.reader().readSliceShort(&buf);
    try std.testing.expectEqualStrings("A", buf[0..n]);

    // Copy the adapter before finishing the stream; after finish the pico
    // tombstone (used=false) must fail the stale copy closed.
    var stale = aw;
    try a.send.finish(&aw);
    const eof = try sr.reader().readSliceShort(&buf);
    try std.testing.expectEqual(@as(usize, 0), eof);
    // N5: the peer/wire outcome is exactly "A" then EOF (asserted above). The
    // stale-copy teeth are the finished send half rejecting writes and flushes
    // (a further read after EOF would be a vacuous second zero).
    try std.testing.expectError(error.WriteFailed, stale.writer().writeAll("STALE"));
    try std.testing.expectError(error.NotConnected, stale.flush());
}

test "stream-r3: S3a pico finish wrong-adapter and finish flushes only passed adapter" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xAB} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xAC} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3a-finish";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // Wrong-adapter: stream A rejects an adapter minted for stream B.
    const a = try client_conn.openBi();
    const b = try client_conn.openBi();
    var awbuf: [16]u8 = undefined;
    var aw = a.send.writer(awbuf[0..]);
    var bwbuf: [16]u8 = undefined;
    var bw = b.send.writer(bwbuf[0..]);
    try std.testing.expectError(error.NotConnected, a.send.finish(&bw));
    try aw.writer().writeAll("a-ok");
    try a.send.finish(&aw);
    const srv_a = try server_conn.acceptBi();
    var sr_a_buf: [16]u8 = undefined;
    var sr_a = srv_a.recv.reader(sr_a_buf[0..]);
    var got: [16]u8 = undefined;
    const na = try sr_a.reader().readSliceShort(&got);
    try std.testing.expectEqualStrings("a-ok", got[0..na]);

    // finish flushes only the exact adapter passed: bytes buffered in a
    // different adapter of the same stream are stranded.
    const cs = try client_conn.openBi();
    var w1buf: [16]u8 = undefined;
    var w1 = cs.send.writer(w1buf[0..]);
    var w2buf: [16]u8 = undefined;
    var w2 = cs.send.writer(w2buf[0..]);
    try w1.writer().writeAll("stranded");
    try cs.send.finish(&w2);
    // pico's finish tombstones the send impl, so the stray adapter fails closed.
    try std.testing.expectError(error.NotConnected, w1.flush());
    const srv_c = try server_conn.acceptBi();
    var sr_c_buf: [16]u8 = undefined;
    var sr_c = srv_c.recv.reader(sr_c_buf[0..]);
    const nc = try sr_c.reader().readSliceShort(&got);
    try std.testing.expectEqual(@as(usize, 0), nc);
}

test "stream-r3: S3a pico finish with failed exact-adapter flush submits no FIN" {
    // S3a review adjacent note: pico's pubAdapterFinish used to submit FIN even
    // when the exact-adapter flush failed. Aligned with noq (no FIN after a
    // flush error): the send half stays live and the peer sees no FIN until a
    // later successful finish.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xBD} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xBE} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3a-finish-flusherr";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const cp = try client_conn.openBi();
    var wbuf: [16]u8 = undefined;
    var w = cp.send.writer(wbuf[0..]);
    try w.writer().writeAll("x");
    try w.flush();
    const s = try server_conn.acceptBi();
    var srbuf: [16]u8 = undefined;
    var sr = s.recv.reader(srbuf[0..]);
    var got: [1]u8 = undefined;
    const n0 = try sr.reader().readSliceShort(&got);
    try std.testing.expectEqualStrings("x", got[0..n0]);

    // Zero-length adapter: its flush fails closed -> finish returns the flush
    // error and must not queue FIN or tombstone the send half.
    var empty: [0]u8 = .{};
    var zw = cp.send.writer(empty[0..]);
    try std.testing.expectError(error.ConnectionLost, cp.send.finish(&zw));

    // The send half is still live: a normal adapter writes and finishes, and
    // the peer reads "xy" then EOF (not "x"+EOF followed by a rejected write).
    try w.writer().writeAll("y");
    try cp.send.finish(&w);
    const n1 = try sr.reader().readSliceShort(&got);
    try std.testing.expectEqualStrings("y", got[0..n1]);
    const eof = try sr.reader().readSliceShort(&got);
    try std.testing.expectEqual(@as(usize, 0), eof);
}

fn burnPicoObserveStack(depth: usize) void {
    var clobber: [8192]u8 = undefined;
    @memset(&clobber, 0xA5);
    std.mem.doNotOptimizeAway(&clobber);
    if (depth < 8 and clobber[0] == 0xA5) burnPicoObserveStack(depth + 1);
}

fn moveAndClobberPicoObserve(comptime S: type, value: S) S {
    const moved = value;
    burnPicoObserveStack(0);
    return moved;
}

test "stream-r3: S3a pico ObserveStream move-and-use keeps reader staging valid" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xF9} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xFA} ** 32);
    const alpn: [:0]const u8 = "iroh-r3-s3a-observe-move";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const shared = @import("shared");
    const observe_push = shared.blobs.observe_push;
    const proto = shared.blobs.protocol;
    const bao_mod = shared.blobs.bao;
    const Hash = shared.hash.Hash;
    const data = try shared.blobs.fixtures.makeTestData(allocator, 4096);
    defer allocator.free(data);
    const hash = Hash.of(data);
    const stream = try observe_push.observe(allocator, client_conn, proto.ObserveRequest.all(hash));
    const updates = [_]proto.ObserveItem{
        .{ .size = 0, .ranges = bao_mod.ChunkRanges.empty() },
        .{ .size = @intCast(data.len), .ranges = bao_mod.ChunkRanges.all() },
    };
    try observe_push.serveObserve(allocator, server_conn, hash, &updates);
    var moved = moveAndClobberPicoObserve(@TypeOf(stream), stream);
    defer moved.deinit();
    // N6.6: after a by-value copy/move the adapter's buffer must still be the
    // buffer storage owned by the current value's state.
    var moved2 = moved;
    const staged_reader = moved2.state.reader.reader();
    if (staged_reader.buffer.len == 0) moved2 = moved;
    const staged_ptr = @intFromPtr(staged_reader.buffer.ptr);
    const owned_ptr = @intFromPtr(moved2.state.buffer[0..].ptr);
    try std.testing.expectEqual(owned_ptr, staged_ptr);
    const initial = try moved2.next(allocator);
    defer initial.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 0), initial.size);
    const complete = try moved2.next(allocator);
    defer complete.deinit(allocator);
    try std.testing.expectEqual(@as(u64, data.len), complete.size);
}

// =============================================================================
// FR3 §9.4 pico engine tests (P1–P4)
// =============================================================================

fn picoPairForTest(
    io: std.Io,
    client_ep: *Endpoint,
    server_ep: *Endpoint,
    server_pub: key.NodeId,
) !struct { client: tr.Connection, server: tr.Connection } {
    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client = client_ep.transport().connect(.{
        .id = server_pub,
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    }) catch |err| {
        _ = accept_future.cancel(io) catch {};
        return err;
    };
    errdefer client.close();
    const server = try accept_future.await(io);
    return .{ .client = client, .server = server };
}

fn connectToPeerForTest(t: tr.Transport, server_pub: key.NodeId, addr: net.IpAddress) tr.Error!tr.Connection {
    return t.connect(.{ .id = server_pub, .addrs = &.{.{ .ip = addr }} });
}

/// Bounded wait for the peer's close to be observed by this handle. Returns
/// the error when the bound expires (a timeout is never treated as success).
fn waitConnectionClosedForTest(io: std.Io, conn: tr.Connection, max_tries: usize) !void {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        if (connectionIsClosed(conn)) return;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.ConnectionCloseObservedTimeout;
}

/// Bounded wait for the fixed wrapper table and native cnx count to return to
/// baseline. Asserts the condition after the loop (no silent timeout).
fn waitPicoReclaimedForTest(io: std.Io, ep: *Endpoint) !void {
    var tries: usize = 0;
    while (tries < 4000) : (tries += 1) {
        if (fr3ActiveRecordCount(ep) == 0 and ep.fr3NativeCnxCountForTest() == 0) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(ep));
    try std.testing.expectEqual(@as(usize, 0), ep.fr3NativeCnxCountForTest());
}

/// Extract a function body by its signature prefix (source-shape assertions).
fn fr3BodyForTest(src: []const u8, signature: []const u8) ?[]const u8 {
    const start = std.mem.indexOf(u8, src, signature) orelse return null;
    const rest = src[start..];
    const open = std.mem.indexOfScalar(u8, rest, '{') orelse return null;
    var depth: usize = 0;
    var i = open;
    while (i < rest.len) : (i += 1) {
        if (rest[i] == '{') depth += 1;
        if (rest[i] == '}') {
            depth -= 1;
            if (depth == 0) return rest[open .. i + 1];
        }
    }
    return null;
}

test "stream-r3: FR3 B1 pico sequential close churn reclaims wrappers and reasons" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x31} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x32} ** 32);
    const alpn: [:0]const u8 = "iroh-fr3-p1-pico-churn";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();
    const server_pub = server_key.public();
    std.debug.print(
        "FR3 §11 pico sizes: @sizeOf(Endpoint)={d} @sizeOf(ConnectionImpl)={d} @sizeOf(CloseRead)={d}\n",
        .{ @sizeOf(Endpoint), @sizeOf(ConnectionImpl), @sizeOf(ffi_close.CloseRead) },
    );

    try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(client_ep));
    try std.testing.expectEqual(@as(usize, 0), fr3OutstandingReasonBytes(client_ep));
    try std.testing.expectEqual(@as(usize, 0), client_ep.fr3NativeCnxCountForTest());

    var last_slot0_gen: ?u64 = null;
    var saw_reuse = false;
    var i: usize = 0;
    while (i < 256) : (i += 1) {
        const pair = try picoPairForTest(io, client_ep, server_ep, server_pub);
        try std.testing.expectEqual(@as(usize, 1), fr3ActiveRecordCount(client_ep));
        try std.testing.expectEqual(@as(usize, 1), fr3ActiveRecordCount(server_ep));
        try std.testing.expectEqual(@as(u16, 0), pair.client.slot_index);
        try std.testing.expect(pair.client.generation != 0);
        if (last_slot0_gen) |gen| {
            if (gen != pair.client.generation) saw_reuse = true;
        }
        last_slot0_gen = pair.client.generation;

        var reason_buf: [32]u8 = undefined;
        const reason = try std.fmt.bufPrint(&reason_buf, "p1-cycle-reason-{d}", .{i});
        if (i % 2 == 0) {
            // Peer close with a nonempty reason.
            pair.server.closeWith(0x9000 + i, reason);
            try waitConnectionClosedForTest(io, pair.client, 4000);
            try std.testing.expect(connectionIsClosed(pair.client));
            pair.client.close();
        } else {
            // Local close (0/empty recorded); peer observes the close.
            pair.client.closeWith(0x9100 + i, reason);
            try waitConnectionClosedForTest(io, pair.server, 4000);
            try std.testing.expect(connectionIsClosed(pair.server));
            pair.server.close();
        }
        try waitPicoReclaimedForTest(io, client_ep);
        try waitPicoReclaimedForTest(io, server_ep);
    }

    // The fixed [128] table was reused (no per-history growth); slot 0's
    // generation changes across reuse.
    try std.testing.expect(saw_reuse);
    try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(client_ep));
    try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(server_ep));
    try std.testing.expectEqual(@as(usize, 0), fr3OutstandingReasonBytes(client_ep));
    try std.testing.expectEqual(@as(usize, 0), client_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(@as(usize, 0), server_ep.fr3NativeCnxCountForTest());
}

test "stream-r3: FR3 B1 pico stale copy and free functions remain safe after cleanup" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x33} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x34} ** 32);
    const alpn: [:0]const u8 = "iroh-fr3-p2-pico-stale";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();
    const server_pub = server_key.public();
    const zero_node = std.mem.zeroes(tr.NodeId);

    // Same-generation closed copy (before reuse): own retained metadata.
    const pair_a = try picoPairForTest(io, client_ep, server_ep, server_pub);
    const old_conn = pair_a.client;
    const old_gen = old_conn.generation;
    old_conn.close();
    pair_a.server.close();
    try waitPicoReclaimedForTest(io, client_ep);
    try waitPicoReclaimedForTest(io, server_ep);
    try std.testing.expect(connectionIsClosed(old_conn));
    try std.testing.expect(old_conn.remoteNodeId().eql(server_pub));
    try std.testing.expectEqualStrings(alpn, (old_conn.alpn() orelse return error.TestExpectedAlpn).slice());
    try std.testing.expect(old_conn.remoteAddress() == null);
    try std.testing.expect(connectionSelectedPath(old_conn) == null);
    try std.testing.expectError(error.NotConnected, old_conn.openBi());
    try std.testing.expectError(error.NotConnected, old_conn.openUni());
    try std.testing.expectError(error.NotConnected, old_conn.acceptBi());
    try std.testing.expectError(error.NotConnected, old_conn.acceptUni());
    {
        const st = old_conn.stats();
        try std.testing.expect(st.smoothed_rtt_ns == null and st.bytes_in_flight == null and !st.handshake_confirmed);
    }
    try std.testing.expect(old_conn.io().userdata == client_ep.io_inst.userdata);
    try std.testing.expect(old_conn.io().vtable == client_ep.io_inst.vtable);
    {
        var ibuf: [4]u8 = undefined;
        try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(old_conn, &ibuf));
        try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(old_conn, ibuf[0..0]));
    }

    // Establish B in the same fixed slot and prove reuse.
    const pair_b = try picoPairForTest(io, client_ep, server_ep, server_pub);
    const new_conn = pair_b.client;
    try std.testing.expect(fr3ProveSlotReuse(old_conn, new_conn));
    try std.testing.expectEqual(old_conn.slot_index, new_conn.slot_index);
    try std.testing.expect(new_conn.generation != old_gen);
    try std.testing.expect(!connectionIsClosed(new_conn));

    // Every operation on the stale copy follows §3.4 and never touches B.
    try std.testing.expect(connectionIsClosed(old_conn));
    try std.testing.expect(old_conn.remoteNodeId().eql(zero_node));
    try std.testing.expect(old_conn.alpn() == null);
    try std.testing.expect(old_conn.remoteAddress() == null);
    try std.testing.expect(connectionSelectedPath(old_conn) == null);
    try std.testing.expectError(error.NotConnected, old_conn.openBi());
    try std.testing.expectError(error.NotConnected, old_conn.openUni());
    try std.testing.expectError(error.NotConnected, old_conn.acceptBi());
    try std.testing.expectError(error.NotConnected, old_conn.acceptUni());
    {
        const st = old_conn.stats();
        try std.testing.expect(st.smoothed_rtt_ns == null and st.bytes_in_flight == null and !st.handshake_confirmed);
    }
    try std.testing.expect(old_conn.io().userdata == client_ep.io_inst.userdata);
    try std.testing.expect(old_conn.io().vtable == client_ep.io_inst.vtable);
    {
        var ibuf: [4]u8 = undefined;
        try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(old_conn, &ibuf));
        try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(old_conn, ibuf[0..0]));
    }
    // Stale close is a no-op; B untouched and healthy.
    old_conn.close();
    old_conn.closeWith(5, "stale-close");
    try std.testing.expect(!connectionIsClosed(new_conn));
    try std.testing.expect(new_conn.remoteNodeId().eql(server_pub));
    try std.testing.expectEqualStrings(alpn, (new_conn.alpn() orelse return error.TestExpectedAlpn).slice());
    _ = try new_conn.openBi();
    pair_b.server.close();
    try waitConnectionClosedForTest(io, new_conn, 4000);
    new_conn.close();
    try waitPicoReclaimedForTest(io, client_ep);
    try waitPicoReclaimedForTest(io, server_ep);

    // G2 eight-copy scenario preserved under real slot reuse.
    {
        var retained: [8]tr.Connection = undefined;
        var retained_n: usize = 0;
        var r: usize = 0;
        while (r < 8) : (r += 1) {
            const pair = try picoPairForTest(io, client_ep, server_ep, server_pub);
            pair.server.closeWith(9, "g2-eight-copy");
            try waitConnectionClosedForTest(io, pair.client, 4000);
            retained[retained_n] = pair.client;
            retained_n += 1;
            std.Io.sleep(io, .fromMilliseconds(2), .awake) catch {};
        }
        for (retained[0..retained_n]) |retired| {
            try std.testing.expect(connectionIsClosed(retired));
            try std.testing.expect(retired.remoteAddress() == null);
        }
        // Retained copies are stale after slot reuse: neutral metadata.
        try std.testing.expect(retained[0].remoteNodeId().eql(zero_node));
        const pair_last = try picoPairForTest(io, client_ep, server_ep, server_pub);
        try std.testing.expect(!connectionIsClosed(pair_last.client));
        pair_last.client.close();
        pair_last.server.close();
        try waitPicoReclaimedForTest(io, client_ep);
        try waitPicoReclaimedForTest(io, server_ep);
    }

    // Loop-stopped §4.4 contract: every command returns the stopped/neutral
    // result without enqueue-and-wait hangs.
    {
        const stop_client_key = key.SecretKey.fromBytes([_]u8{0x37} ** 32);
        const stop_server_key = key.SecretKey.fromBytes([_]u8{0x38} ** 32);
        const stop_alpn: [:0]const u8 = "iroh-fr3-p2-pico-stopped";
        const stop_client_ep = try Endpoint.init(allocator, io, stop_client_key, stop_alpn);
        defer stop_client_ep.deinit();
        const stop_server_ep = try Endpoint.init(allocator, io, stop_server_key, stop_alpn);
        defer stop_server_ep.deinit();
        const sp = try picoPairForTest(io, stop_client_ep, stop_server_ep, stop_server_key.public());
        const stop_conn = sp.client;

        stop_client_ep.fr3StopLoopForTest();
        try std.testing.expect(connectionIsClosed(stop_conn));
        try std.testing.expect(stop_conn.remoteNodeId().eql(zero_node));
        try std.testing.expect(stop_conn.alpn() == null);
        try std.testing.expect(stop_conn.remoteAddress() == null);
        try std.testing.expect(connectionSelectedPath(stop_conn) == null);
        {
            const st = stop_conn.stats();
            try std.testing.expect(st.smoothed_rtt_ns == null and st.bytes_in_flight == null and !st.handshake_confirmed);
        }
        try std.testing.expectError(error.NotConnected, stop_conn.openBi());
        try std.testing.expectError(error.NotConnected, stop_conn.openUni());
        try std.testing.expectError(error.NotConnected, stop_conn.acceptBi());
        try std.testing.expectError(error.NotConnected, stop_conn.acceptUni());
        {
            var ibuf: [4]u8 = undefined;
            try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(stop_conn, &ibuf));
            try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(stop_conn, ibuf[0..0]));
        }
        stop_conn.close();
        stop_conn.closeWith(3, "stopped-close");
        try std.testing.expect(!stop_conn.impl.pubRecvResetObservedForTest(stop_conn.generation, stop_conn.slot_index));
        try std.testing.expect(stop_conn.io().userdata == stop_client_ep.io_inst.userdata);
        try std.testing.expectError(error.EndpointClosed, setAlpns(stop_client_ep, &.{stop_alpn}));
        try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(stop_client_ep));
        sp.server.close();
    }

    // Broken-loop §4.4 contract: neutral reads, live-connection ops fail fast.
    {
        const broken_client_key = key.SecretKey.fromBytes([_]u8{0x39} ** 32);
        const broken_server_key = key.SecretKey.fromBytes([_]u8{0x3A} ** 32);
        const broken_alpn: [:0]const u8 = "iroh-fr3-p2-pico-broken";
        const broken_client_ep = try Endpoint.init(allocator, io, broken_client_key, broken_alpn);
        defer broken_client_ep.deinit();
        const broken_server_ep = try Endpoint.init(allocator, io, broken_server_key, broken_alpn);
        defer broken_server_ep.deinit();
        const bp = try picoPairForTest(io, broken_client_ep, broken_server_ep, broken_server_key.public());

        broken_client_ep.fr3MarkBrokenForTest();
        try std.testing.expect(connectionIsClosed(bp.client));
        try std.testing.expect(bp.client.remoteNodeId().eql(zero_node));
        try std.testing.expect(bp.client.alpn() == null);
        try std.testing.expect(bp.client.remoteAddress() == null);
        try std.testing.expect(connectionSelectedPath(bp.client) == null);
        {
            const st = bp.client.stats();
            try std.testing.expect(st.smoothed_rtt_ns == null and st.bytes_in_flight == null and !st.handshake_confirmed);
        }
        try std.testing.expectError(error.NotConnected, bp.client.openBi());
        try std.testing.expectError(error.NotConnected, bp.client.openUni());
        try std.testing.expectError(error.NotConnected, bp.client.acceptBi());
        try std.testing.expectError(error.NotConnected, bp.client.acceptUni());
        {
            var ibuf: [4]u8 = undefined;
            try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(bp.client, &ibuf));
            try std.testing.expectError(error.NotConnected, connectionNextInboundUniEvent(bp.client, ibuf[0..0]));
        }
        try std.testing.expect(!bp.client.impl.pubRecvResetObservedForTest(bp.client.generation, bp.client.slot_index));
        bp.client.close();
        bp.server.close();
    }
}

// The held `Connection.alpn()` result must stay owned by the caller/handle:
// after A is closed/reclaimed and B binds the same fixed wrapper slot with a
// different ALPN, the earlier result still reads A's ALPN.
test "stream-r3: FR3c pico ALPN result stays connection A's after slot reclaim and B bind" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x35} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x36} ** 32);
    const server_pub = server_key.public();
    const alpn_a: [:0]const u8 = "iroh-fr3c-alpn-a";
    const alpn_b: [:0]const u8 = "iroh-fr3c-alpn-b";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn_a);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn_a);
    defer server_ep.deinit();
    try setAlpns(server_ep, &.{ alpn_a, alpn_b });

    const pair_a = try picoPairForTest(io, client_ep, server_ep, server_pub);
    const conn_a = pair_a.client;
    const held_a = conn_a.alpn() orelse return error.TestExpectedAlpn;
    try std.testing.expectEqualStrings(alpn_a, held_a.slice());

    // Close and reclaim A so the fixed wrapper slot can be reused; the same
    // client endpoint now offers/negotiates a different ALPN.
    conn_a.close();
    pair_a.server.close();
    try waitPicoReclaimedForTest(io, client_ep);
    try waitPicoReclaimedForTest(io, server_ep);
    try setAlpns(client_ep, &.{alpn_b});

    const pair_b = try picoPairForTest(io, client_ep, server_ep, server_pub);
    const conn_b = pair_b.client;
    defer {
        conn_b.close();
        pair_b.server.close();
    }
    try std.testing.expect(fr3ProveSlotReuse(conn_a, conn_b));
    const b_result = conn_b.alpn() orelse return error.TestExpectedAlpn;
    try std.testing.expectEqualStrings(alpn_b, b_result.slice());

    // The earlier result must still hold A's ALPN — never the new occupant's.
    try std.testing.expectEqualStrings(alpn_a, held_a.slice());
}

test "stream-r3: FR3 B1 pico remote address is read only on the loop" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x3B} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x3C} ** 32);
    const alpn: [:0]const u8 = "iroh-fr3-p3-pico-remote-addr";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();
    const pair = try picoPairForTest(io, client_ep, server_ep, server_key.public());
    const expected = server_ep.localAddress();

    // Live real path: the command returns the actual peer address.
    const live = pair.client.remoteAddress() orelse return error.TestExpectedLiveRemoteAddress;
    try std.testing.expect(sameIpAddress(live, expected));

    // Concurrent polling while the peer closes and the loop deletes the cnx:
    // every result is the real live address or null, never freed memory.
    pair.server.closeWith(7, "p3-close");
    var tries: usize = 0;
    while (tries < 4000) : (tries += 1) {
        if (pair.client.remoteAddress()) |addr| {
            try std.testing.expect(sameIpAddress(addr, expected));
        }
        if (connectionIsClosed(pair.client)) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(connectionIsClosed(pair.client));
    try std.testing.expect(pair.client.remoteAddress() == null);
    // Repeat after close: still null.
    try std.testing.expect(pair.client.remoteAddress() == null);

    // Source-shape: the caller-side read submits a command only; the sole
    // currentPeerAddress call lives in the loop handler.
    const src = @embedFile("endpoint.zig");
    const caller_body = fr3BodyForTest(src, "pub fn pubRemoteAddress(self: *ConnectionImpl") orelse return error.TestExpectedSource;
    try std.testing.expect(std.mem.indexOf(u8, caller_body, "currentPeerAddress") == null);
    try std.testing.expect(std.mem.indexOf(u8, caller_body, ".cnx") == null);
    const loop_body = fr3BodyForTest(src, "fn doRemoteAddress(self: *Endpoint") orelse return error.TestExpectedSource;
    try std.testing.expect(std.mem.indexOf(u8, loop_body, "currentPeerAddress(") != null);
}

test "stream-r3: FR3 B1 pico full-table handoff closes the native cnx" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x3D} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x3E} ** 32);
    const alpn: [:0]const u8 = "iroh-fr3-p4-pico-full-table";
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = 300 * std.time.us_per_ms,
    });
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .handshake_timeout_us = 300 * std.time.us_per_ms,
    });
    defer server_ep.deinit();
    const server_pub = server_key.public();
    const server_addr = server_ep.localAddress();

    // (a) Client-side handoff capacity path after the native cnx exists: the
    // named capacity error (L5 T4-2: StreamLimit), the errdefer closes/
    // reclaims/deletes it and leaves no active record. (The peer side's stale cnx is not inspected
    // here; the second pair isolates the server-handoff assertion.)
    try std.testing.expectEqual(@as(usize, 0), client_ep.fr3NativeCnxCountForTest());
    client_ep.fr3_force_full_table = true;
    try std.testing.expectError(error.StreamLimit, connectToPeerForTest(client_ep.transport(), server_pub, server_addr));
    try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(client_ep));
    try std.testing.expectEqual(@as(usize, 0), client_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(@as(usize, 0), client_ep.fr3AcceptedServerCountForTest());
    client_ep.fr3_force_full_table = false;

    // (b) Server-side handoff capacity path: accepted-server tracking entry
    // removed, native cnx closed/reclaimed/deleted, no active record.
    const client_b_key = key.SecretKey.fromBytes([_]u8{0x3F} ** 32);
    const server_b_key = key.SecretKey.fromBytes([_]u8{0x40} ** 32);
    const client_b_ep = try Endpoint.initOptions(allocator, io, client_b_key, alpn, .{
        .handshake_timeout_us = 300 * std.time.us_per_ms,
    });
    defer client_b_ep.deinit();
    const server_b_ep = try Endpoint.initOptions(allocator, io, server_b_key, alpn, .{
        .handshake_timeout_us = 300 * std.time.us_per_ms,
    });
    defer server_b_ep.deinit();

    server_b_ep.fr3_force_full_table = true;
    var accept_fut = try io.concurrent(acceptConn, .{server_b_ep.transport()});
    var connect_fut = try io.concurrent(connectToPeerForTest, .{
        client_b_ep.transport(),
        server_b_key.public(),
        server_b_ep.localAddress(),
    });
    const accept_res = accept_fut.await(io);
    try std.testing.expectError(error.StreamLimit, accept_res);
    var runaway_conn: ?tr.Connection = null;
    if (connect_fut.await(io)) |runaway| {
        // Keep the connection open across the cleanup assertions so a peer
        // CONNECTION_CLOSE cannot mask a missing handoff cleanup.
        runaway_conn = runaway;
    } else |_| {}
    defer if (runaway_conn) |runaway| runaway.close();

    var tries: usize = 0;
    while (tries < 4000) : (tries += 1) {
        if (fr3ActiveRecordCount(server_b_ep) == 0 and
            server_b_ep.fr3NativeCnxCountForTest() == 0 and
            server_b_ep.fr3AcceptedServerCountForTest() == 0) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(server_b_ep));
    try std.testing.expectEqual(@as(usize, 0), server_b_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(@as(usize, 0), server_b_ep.fr3AcceptedServerCountForTest());
    if (runaway_conn) |runaway| {
        runaway.close();
        runaway_conn = null;
    }
    server_b_ep.fr3_force_full_table = false;

    // Subsequent handoff succeeds after the failed capacity attempt.
    var accept_fut2 = try io.concurrent(acceptConn, .{server_b_ep.transport()});
    const client_ok = try connectToPeerForTest(client_b_ep.transport(), server_b_key.public(), server_b_ep.localAddress());
    const server_ok = try accept_fut2.await(io);
    defer {
        client_ok.close();
        server_ok.close();
    }
    _ = try client_ok.openBi();
}

// =============================================================================
// L5 tests (datagram capacity / per-datagram drops)
// =============================================================================

/// Minimal relay-datagram client for the L5 datagram tests. Its `recv` mirrors
/// `HomeRelay.recv` (`shared/endpoint_relay.zig`): an item larger than the
/// caller's buffer is refused with `ConnectionLost` WITHOUT dequeuing, so the
/// queue head stalls until the engine's buffer is sized for the item.
const TestRelayQueue = struct {
    const Item = struct { src: key.NodeId, bytes: []u8 };

    allocator: std.mem.Allocator,
    io: std.Io,
    /// Test switch: make `send` fail (a relay that does not take the packet).
    /// Atomic: the test thread writes it while the endpoint loop reads it.
    fail_sends: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    mu: std.Io.Mutex = .init,
    inbox: std.ArrayListUnmanaged(Item) = .empty,
    sent: std.ArrayListUnmanaged(Item) = .empty,

    fn deinit(self: *TestRelayQueue) void {
        for (self.inbox.items) |item| self.allocator.free(item.bytes);
        self.inbox.deinit(self.allocator);
        for (self.sent.items) |item| self.allocator.free(item.bytes);
        self.sent.deinit(self.allocator);
        self.inbox = .empty;
        self.sent = .empty;
    }

    fn client(self: *TestRelayQueue) relay_fallback.Client {
        return .{ .context = self, .vtable = &vtable };
    }

    fn pushInbound(self: *TestRelayQueue, src: key.NodeId, data: []const u8) !void {
        const copy = try self.allocator.dupe(u8, data);
        errdefer self.allocator.free(copy);
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        try self.inbox.append(self.allocator, .{ .src = src, .bytes = copy });
    }

    /// Remove and return the oldest sent datagram (caller owns `bytes`).
    fn takeSent(self: *TestRelayQueue) ?Item {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.sent.items.len == 0) return null;
        return self.sent.orderedRemove(0);
    }

    fn inboxContains(self: *TestRelayQueue, bytes: []const u8) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        for (self.inbox.items) |item| {
            if (std.mem.eql(u8, item.bytes, bytes)) return true;
        }
        return false;
    }

    const vtable: relay_fallback.Client.VTable = .{ .send = relaySend, .recv = relayRecv };

    fn relaySend(ctx: *anyopaque, dst: key.NodeId, data: []const u8) tr.Error!void {
        const self: *TestRelayQueue = @ptrCast(@alignCast(ctx));
        if (self.fail_sends.load(.acquire)) return error.ConnectionLost;
        const copy = self.allocator.dupe(u8, data) catch return error.OutOfMemory;
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.sent.append(self.allocator, .{ .src = dst, .bytes = copy }) catch {
            self.allocator.free(copy);
            return error.OutOfMemory;
        };
    }

    fn relayRecv(ctx: *anyopaque, buffer: []u8) tr.Error!?relay_fallback.Datagram {
        const self: *TestRelayQueue = @ptrCast(@alignCast(ctx));
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.inbox.items.len == 0) return null;
        const head = self.inbox.items[0];
        if (head.bytes.len > buffer.len) return error.ConnectionLost;
        @memcpy(buffer[0..head.bytes.len], head.bytes);
        const out: relay_fallback.Datagram = .{ .src = head.src, .data = buffer[0..head.bytes.len] };
        self.allocator.free(head.bytes);
        _ = self.inbox.orderedRemove(0);
        return out;
    }
};

fn relayConnectForTest(ep: *Endpoint, server_pub: key.NodeId, relay_url: tr.RelayUrl) tr.Error!tr.Connection {
    return ep.transport().connect(.{ .id = server_pub, .addrs = &.{.{ .relay = relay_url }} });
}

const RelayCourierCtx = struct {
    io: std.Io,
    client_relay: *TestRelayQueue,
    server_relay: *TestRelayQueue,
    client_pub: key.NodeId,
    server_pub: key.NodeId,
    stop: *std.atomic.Value(bool),
};

fn relayCourierThread(ctx: *RelayCourierCtx) void {
    while (!ctx.stop.load(.acquire)) {
        while (ctx.server_relay.takeSent()) |item| {
            defer ctx.server_relay.allocator.free(item.bytes);
            if (item.src.eql(ctx.client_pub)) {
                ctx.client_relay.pushInbound(ctx.server_pub, item.bytes) catch {};
            }
        }
        while (ctx.client_relay.takeSent()) |item| {
            defer ctx.client_relay.allocator.free(item.bytes);
            if (item.src.eql(ctx.server_pub)) {
                ctx.server_relay.pushInbound(ctx.client_pub, item.bytes) catch {};
            }
        }
        std.Io.sleep(ctx.io, .fromMilliseconds(1), .awake) catch {};
    }
}

/// Open one bi stream, send a short payload and read it back: proves the pair
/// is live end to end (fresh handshake + stream data).
fn expectLivePicoPairForTest(io: std.Io, client_ep: *Endpoint, server_ep: *Endpoint, server_pub: key.NodeId) !void {
    const pair = try picoPairForTest(io, client_ep, server_ep, server_pub);
    defer {
        pair.client.close();
        pair.server.close();
    }
    const bi = try pair.client.openBi();
    var wbuf: [16]u8 = undefined;
    var w = bi.send.writer(wbuf[0..]);
    try w.writer().writeAll("l5-live");
    try bi.send.finish(&w);
    const sbi = try pair.server.acceptBi();
    var rbuf: [16]u8 = undefined;
    var r = sbi.recv.reader(rbuf[0..]);
    var out: [16]u8 = undefined;
    const n = try r.reader().readSliceShort(&out);
    try std.testing.expectEqualStrings("l5-live", out[0..n]);
}

test "direct picoquic receive accepts the declared maximum datagram and survives oversize" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x81} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x83} ** 32);
    const alpn: [:0]const u8 = "iroh-l5-direct-datagram";
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .handshake_timeout_us = 1500 * std.time.us_per_ms,
    });
    defer server_ep.deinit();
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = 1500 * std.time.us_per_ms,
    });
    defer client_ep.deinit();
    server_ep.testResetCounters();

    // Raw UDP sender (not an Endpoint): datagrams of the declared ceiling and
    // one above it, none of them valid QUIC packets.
    var bind_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const sender = try bind_addr.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);
    const dest = server_ep.localAddress();
    var payload: [limits.max_datagram + 1]u8 = undefined;
    @memset(&payload, 0x5A);
    const legal_sizes = [_]usize{ 2049, 4096, limits.max_datagram - 1, limits.max_datagram };
    for (legal_sizes) |n| try sender.send(io, &dest, payload[0..n]);
    // One datagram above the declared receive ceiling: the kernel truncates it
    // (MSG_TRUNC) and the batch layer must count it as a drop.
    try sender.send(io, &dest, payload[0..(limits.max_datagram + 1)]);

    // Wait (bounded) until the receive path has ingested the four legal-size
    // datagrams. On the 2048-buffer base these all fail at recvmmsg (MSG_TRUNC)
    // before ingest, so the counter stays 0.
    var snapshot: TestSnapshot = .{};
    var tries: usize = 0;
    while (tries < 2000) : (tries += 1) {
        snapshot = server_ep.testSnapshot();
        // Wait until the four legal datagrams AND the over-ceiling one have
        // all been accounted (they may arrive in separate receive batches).
        if (snapshot.ingress_datagrams >= legal_sizes.len and
            snapshot.dropped_oversize >= legal_sizes.len and
            snapshot.dropped_truncated >= 1) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, legal_sizes.len), snapshot.ingress_datagrams);
    try std.testing.expectEqual(limits.max_datagram, snapshot.ingress_max_len);
    // 2049..8192 fit the receive buffer but exceed PICOQUIC_MAX_PACKET_SIZE:
    // each is a counted wrapper drop, never socket death.
    try std.testing.expectEqual(@as(u64, legal_sizes.len), snapshot.dropped_oversize);
    try std.testing.expect(snapshot.dropped_truncated >= 1);
    try std.testing.expectEqual(@as(u32, 0), snapshot.consecutive_pump_errors);
    try std.testing.expect(!snapshot.broken);

    // The endpoint stays live for a real exchange.
    try expectLivePicoPairForTest(io, client_ep, server_ep, server_key.public());
}

test "relay picoquic receive drains legal large datagrams without poisoning the queue" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x85} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x86} ** 32);
    const alpn: [:0]const u8 = "iroh-l5-relay-datagram";
    // Relay queues are declared BEFORE the endpoints so their `defer deinit`
    // runs AFTER the endpoints' loops have been stopped and joined.
    var client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = 1200 * std.time.us_per_ms,
    });
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .handshake_timeout_us = 1200 * std.time.us_per_ms,
    });
    defer server_ep.deinit();
    try setRelay(client_ep, client_relay.client());
    try setRelay(server_ep, server_relay.client());

    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");
    const server_pub = server_key.public();
    const client_pub = client_key.public();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    errdefer _ = accept_future.cancel(io) catch {};
    var connect_future = try io.concurrent(relayConnectForTest, .{ client_ep, server_pub, relay_url });
    errdefer _ = connect_future.cancel(io) catch {};

    // Capture the client's first relayed packet (its Initial) and prepend a
    // legal-size-but-non-QUIC datagram to the server's relay queue.
    var initial: ?TestRelayQueue.Item = null;
    var capture_tries: usize = 0;
    while (capture_tries < 2000) : (capture_tries += 1) {
        if (client_relay.takeSent()) |item| {
            initial = item;
            break;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const initial_item = initial orelse return error.TestExpectedRelayedInitial;
    defer allocator.free(initial_item.bytes);
    var junk: [4096]u8 = undefined;
    @memset(&junk, 0xA5);
    try server_relay.pushInbound(client_pub, &junk);
    try server_relay.pushInbound(client_pub, initial_item.bytes);

    // Courier the relay traffic between the two loopback endpoints until the
    // session is torn down.
    var stop = std.atomic.Value(bool).init(false);
    var courier_ctx: RelayCourierCtx = .{
        .io = io,
        .client_relay = &client_relay,
        .server_relay = &server_relay,
        .client_pub = client_pub,
        .server_pub = server_pub,
        .stop = &stop,
    };
    const courier = try std.Thread.spawn(.{}, relayCourierThread, .{&courier_ctx});
    defer {
        stop.store(true, .release);
        courier.join();
    }

    const client_conn = connect_future.await(io) catch |err| {
        std.debug.print("relay L5 handshake failed: {s}\n", .{@errorName(err)});
        return err;
    };
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();
    try std.testing.expect(client_conn.remoteNodeId().eql(server_pub));
    try std.testing.expect(server_conn.remoteNodeId().eql(client_pub));

    // The junk item was consumed (not left at the head) and counted as an
    // oversize drop; the second item (the real Initial) reached the engine.
    const snapshot = server_ep.testSnapshot();
    try std.testing.expect(snapshot.dropped_oversize >= 1);
    try std.testing.expect(snapshot.ingress_datagrams >= 2);
    // The live courier can already have queued another handshake packet.
    // Only the injected datagram must be gone, not all subsequent traffic.
    try std.testing.expect(!server_relay.inboxContains(&junk));
    try std.testing.expectEqual(@as(u32, 0), snapshot.consecutive_pump_errors);
    try std.testing.expect(!snapshot.broken);
}

test "one rejected datagram does not accumulate endpoint-breaking pump failures" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x87} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x88} ** 32);
    const alpn: [:0]const u8 = "iroh-l5-datagram-drops";
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .handshake_timeout_us = 1500 * std.time.us_per_ms,
    });
    defer server_ep.deinit();
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = 1500 * std.time.us_per_ms,
    });
    defer client_ep.deinit();
    server_ep.testResetCounters();

    var bind_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const sender = try bind_addr.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sender.close(io);
    const dest = server_ep.localAddress();
    var payload: [2049]u8 = undefined;
    @memset(&payload, 0x3C);

    // Keep the socket fed with legal-size-but-over-PICOQUIC_MAX_PACKET_SIZE
    // datagrams while the actor loop pumps: >= pump_error_broken_threshold
    // (100) per-datagram drops must not turn into endpoint-breaking pump
    // failures.
    const sends: usize = 3000;
    var i: usize = 0;
    while (i < sends) : (i += 1) {
        sender.send(io, &dest, &payload) catch |err| switch (err) {
            error.SystemResources => continue,
            else => return err,
        };
    }

    var snapshot: TestSnapshot = .{};
    var tries: usize = 0;
    while (tries < 3000) : (tries += 1) {
        snapshot = server_ep.testSnapshot();
        if (snapshot.broken or snapshot.dropped_oversize >= 100) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(!snapshot.broken);
    try std.testing.expect(snapshot.dropped_oversize >= 100);
    // Drop accounting is separate from the socket-level failure streak.
    try std.testing.expectEqual(@as(u32, 0), snapshot.consecutive_pump_errors);
    try std.testing.expectEqual(@as(u64, 0), snapshot.dropped_rejected);

    try expectLivePicoPairForTest(io, client_ep, server_ep, server_key.public());
}

// =============================================================================
// L5 tests (waiter / relay-peer lookup indexes)
// =============================================================================

/// A parked waiter on a dedicated OS thread (not an `Io.concurrent` task: the
/// Threaded test io's `async_limit` is cpu_count-1, so N blocked concurrent
/// tasks would make later `io.async` calls run eagerly on the caller).
const ParkedBiAccept = struct {
    conn: tr.Connection,
    result: tr.Error!tr.BiStream = undefined,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn threadMain(self: *ParkedBiAccept) void {
        self.result = acceptBi(self.conn);
        self.done.store(true, .release);
    }
};

const ParkedConnect = struct {
    ep: *Endpoint,
    peer: key.NodeId,
    addr: net.IpAddress,
    result: tr.Error!tr.Connection = undefined,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn threadMain(self: *ParkedConnect) void {
        self.result = connectToPeerForTest(self.ep.transport(), self.peer, self.addr);
        self.done.store(true, .release);
    }
};

test "waiter and relay-peer lookups visit only the queried cnx" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x91} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x92} ** 32);
    const alpn: [:0]const u8 = "iroh-l5-lookup-visits";
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = 30 * std.time.us_per_s,
    });
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .handshake_timeout_us = 30 * std.time.us_per_s,
    });
    defer server_ep.deinit();
    const server_pub = server_key.public();

    const N = 16;
    var client_conns: [N]tr.Connection = undefined;
    var server_conns: [N]tr.Connection = undefined;
    var accept_ctxs: [N]ParkedBiAccept = undefined;
    var accept_threads: [N]std.Thread = undefined;
    var accept_spawned: usize = 0;
    for (0..N) |i| {
        const pair = picoPairForTest(io, client_ep, server_ep, server_pub) catch |err| {
            std.debug.print("L5 lookup test: pair {d} failed: {s}\n", .{ i, @errorName(err) });
            return err;
        };
        client_conns[i] = pair.client;
        server_conns[i] = pair.server;
        accept_ctxs[i] = .{ .conn = pair.server };
        accept_threads[i] = try std.Thread.spawn(.{}, ParkedBiAccept.threadMain, .{&accept_ctxs[i]});
        accept_spawned += 1;
    }

    // A probe pair with no parked waiter: measures sweepCnxWaiters without
    // completing anyone.
    const probe_pair = try picoPairForTest(io, client_ep, server_ep, server_pub);
    defer {
        probe_pair.client.close();
        probe_pair.server.close();
    }

    // N parked connect waiters on the server endpoint (dialled at a bound but
    // silent blackhole UDP socket), so the ready-path connect table has N live
    // entries while the probes run.
    var bh_bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const blackhole = try bh_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer blackhole.close(io);
    const dead_addr = blackhole.address;
    var connect_ctxs: [N]ParkedConnect = undefined;
    var connect_threads: [N]std.Thread = undefined;
    var connect_spawned: usize = 0;
    for (0..N) |i| {
        const dead_peer = key.SecretKey.fromBytes([_]u8{0x40 + @as(u8, @intCast(i))} ** 32).public();
        connect_ctxs[i] = .{ .ep = server_ep, .peer = dead_peer, .addr = dead_addr };
        connect_threads[i] = try std.Thread.spawn(.{}, ParkedConnect.threadMain, .{&connect_ctxs[i]});
        connect_spawned += 1;
    }

    // Teardown (always, including early assertion failure): break the endpoint
    // so every parked waiter completes, join the waiter threads, close conns.
    var more_client: [4]tr.Connection = undefined;
    var more_server: [4]tr.Connection = undefined;
    var more_ctxs: [4]ParkedBiAccept = undefined;
    var more_threads: [4]std.Thread = undefined;
    var more_spawned: usize = 0;
    defer {
        for (client_conns) |conn| conn.close();
        for (0..more_spawned) |j| more_client[j].close();
        server_ep.fr3MarkBrokenForTest();
        for (0..more_spawned) |j| more_threads[j].join();
        for (0..accept_spawned) |j| accept_threads[j].join();
        for (0..connect_spawned) |j| connect_threads[j].join();
        for (server_conns) |conn| conn.close();
        for (0..more_spawned) |j| more_server[j].close();
    }

    // Wait (bounded) until all N accept_bi and N connect waiters are parked.
    var parked_tries: usize = 0;
    while (parked_tries < 4000) : (parked_tries += 1) {
        if (server_ep.testSnapshot().waiters_parked >= 2 * N) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 2 * N), server_ep.testSnapshot().waiters_parked);

    // Record N relay peers on the N server connections (one distinct peer each).
    var peers: [N]key.NodeId = undefined;
    for (0..N) |i| {
        peers[i] = key.SecretKey.fromBytes([_]u8{0xE0 + @as(u8, @intCast(i))} ** 32).public();
        _ = server_ep.testProbeRememberRelayPeer(server_conns[i], peers[i]);
    }
    // Waiter lookups: must touch only the queried cnx's own waiters (one
    // parked accept_bi waiter), never the 2N parked waiters.
    const complete_visits = server_ep.testProbeCompleteConnect(server_conns[0]);
    try std.testing.expect(complete_visits >= 1);
    try std.testing.expect(complete_visits <= 2);
    const sweep_probe_visits = server_ep.testProbeSweepWaiters(probe_pair.server);
    try std.testing.expect(sweep_probe_visits <= 2);
    // The probe cnx had no waiter: sweeping it completed nothing else.
    try std.testing.expectEqual(@as(usize, 2 * N), server_ep.testSnapshot().waiters_parked);

    // Relay-peer lookups: O(1) per query regardless of N recorded peers
    // (the last-recorded peer is the worst case for a linear scan).
    const peer_for_visits = server_ep.testProbeRelayPeerFor(server_conns[N - 1]);
    try std.testing.expect(peer_for_visits >= 1);
    try std.testing.expect(peer_for_visits <= 1);
    const remember_existing_visits = server_ep.testProbeRememberRelayPeer(server_conns[N - 2], peers[N - 2]);
    try std.testing.expect(remember_existing_visits <= 1);
    const forget_visits = server_ep.testProbeForgetRelayPeer(server_conns[N - 1]);
    try std.testing.expect(forget_visits >= 1);
    try std.testing.expect(forget_visits <= 1);
    const remember_new_visits = server_ep.testProbeRememberRelayPeer(server_conns[N - 1], peers[N - 1]);
    try std.testing.expect(remember_new_visits <= 1);

    // bindRelayIncoming (pico-relay): binds exactly one connection, one
    // indexed lookup, and never re-labels a tied connection.
    const stranger = key.SecretKey.fromBytes([_]u8{0xDD} ** 32).public();
    const bound_peer = server_ep.testProbeBindRelayIncoming(server_conns[0], stranger) orelse return error.TestExpectedBoundPeer;
    try std.testing.expect(bound_peer.eql(peers[0]));

    // Grow the live set: the per-cnx lookup must not scale with it.
    for (0..4) |i| {
        const pair = try picoPairForTest(io, client_ep, server_ep, server_pub);
        more_client[i] = pair.client;
        more_server[i] = pair.server;
        more_ctxs[i] = .{ .conn = pair.server };
        more_threads[i] = try std.Thread.spawn(.{}, ParkedBiAccept.threadMain, .{&more_ctxs[i]});
        more_spawned += 1;
    }
    parked_tries = 0;
    while (parked_tries < 4000) : (parked_tries += 1) {
        if (server_ep.testSnapshot().waiters_parked >= 2 * N + 4) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 2 * N + 4), server_ep.testSnapshot().waiters_parked);
    const complete_visits_after = server_ep.testProbeCompleteConnect(server_conns[0]);
    try std.testing.expectEqual(complete_visits, complete_visits_after);

    // A sweep on a real cnx fails only that cnx's own waiter.
    const sweep_own_visits = server_ep.testProbeSweepWaiters(server_conns[0]);
    try std.testing.expect(sweep_own_visits >= 1);
    try std.testing.expect(sweep_own_visits <= 2);
    var wait_tries: usize = 0;
    while (wait_tries < 4000 and !accept_ctxs[0].done.load(.acquire)) : (wait_tries += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(accept_ctxs[0].done.load(.acquire));
    try std.testing.expectError(error.ConnectionLost, accept_ctxs[0].result);
}

// =============================================================================
// L5 tests (connection cap option)
// =============================================================================

test "configured picoquic connection cap exceeds 128 and reports overflow" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const server_key = key.SecretKey.fromBytes([_]u8{0x95} ** 32);
    const client_key = key.SecretKey.fromBytes([_]u8{0x97} ** 32);
    const alpn: [:0]const u8 = "iroh-l5-cap-over-128";
    const configured_cap: u32 = 130;

    // Option validation (named init error, no cleanup leak). Guarded so the
    // base tree without the option still compiles and fails on the cap assert.
    if (@hasField(Endpoint.Options, "max_connections")) {
        const v_key = key.SecretKey.fromBytes([_]u8{0x99} ** 32);
        try std.testing.expectError(error.InvalidMaxConnections, Endpoint.initOptions(allocator, io, v_key, alpn, .{
            .max_connections = 0,
        }));
        try std.testing.expectError(error.InvalidMaxConnections, Endpoint.initOptions(allocator, io, v_key, alpn, .{
            .max_connections = 65537,
        }));
    }

    var server_opts: Endpoint.Options = .{ .handshake_timeout_us = 1500 * std.time.us_per_ms };
    var client_opts: Endpoint.Options = .{ .handshake_timeout_us = 1500 * std.time.us_per_ms };
    if (@hasField(Endpoint.Options, "max_connections")) {
        server_opts.max_connections = configured_cap;
        client_opts.max_connections = configured_cap;
    }
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, server_opts);
    defer server_ep.deinit();
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, client_opts);
    defer client_ep.deinit();
    const server_pub = server_key.public();

    const cap: usize = configured_cap;
    var client_conns: [cap]tr.Connection = undefined;
    var server_conns: [cap]tr.Connection = undefined;
    var opened: usize = 0;
    defer {
        for (0..opened) |i| {
            client_conns[i].close();
            server_conns[i].close();
        }
    }
    for (0..cap) |i| {
        const pair = picoPairForTest(io, client_ep, server_ep, server_pub) catch |err| {
            std.debug.print("L5 cap test: connection {d} of {d} failed: {s}\n", .{ i + 1, cap, @errorName(err) });
            return err;
        };
        client_conns[i] = pair.client;
        server_conns[i] = pair.server;
        opened = i + 1;
    }

    // Native cap, wrapper slot table and accepted-server tracking agree at the
    // configured cap (> 128).
    try std.testing.expectEqual(cap, server_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(cap, server_ep.fr3AcceptedServerCountForTest());
    try std.testing.expectEqual(cap, fr3ActiveRecordCount(server_ep));
    try std.testing.expectEqual(cap, client_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(cap, fr3ActiveRecordCount(client_ep));
    server_ep.testResetCounters();
    client_ep.testResetCounters();

    // One more dial is refused at the configured native cap: picoquic answers
    // the new Initial with SERVER_BUSY (packet.c:118-120, 2216), which is a
    // CONNECTION_CLOSE in an Initial packet, so the dial ends at once with
    // ConnectionLost (noq parity) and the server keeps exactly its capped
    // native/wrapper/accepted state.
    const overflow = connectToPeerForTest(client_ep.transport(), server_pub, server_ep.localAddress());
    try std.testing.expectError(error.ConnectionLost, overflow);
    try std.testing.expectEqual(cap, server_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(cap, server_ep.fr3AcceptedServerCountForTest());
    try std.testing.expectEqual(cap, fr3ActiveRecordCount(server_ep));

    // Wrapper-table capacity exhaustion (client dials are not capped by
    // picoquic: `picoquic_create_cnx` is uncapped) returns the named capacity
    // result and increments the counter.
    if (@hasField(Endpoint.Options, "max_connections")) {
        const small_server_key = key.SecretKey.fromBytes([_]u8{0x9B} ** 32);
        const small_client_key = key.SecretKey.fromBytes([_]u8{0x9C} ** 32);
        const small_alpn: [:0]const u8 = "iroh-l5-cap-wrapper-full";
        const small_server = try Endpoint.initOptions(allocator, io, small_server_key, small_alpn, .{
            .handshake_timeout_us = 1500 * std.time.us_per_ms,
        });
        defer small_server.deinit();
        const small_client = try Endpoint.initOptions(allocator, io, small_client_key, small_alpn, .{
            .handshake_timeout_us = 1500 * std.time.us_per_ms,
            .max_connections = 2,
        });
        defer small_client.deinit();
        var small_client_conns: [2]tr.Connection = undefined;
        var small_server_conns: [2]tr.Connection = undefined;
        for (0..2) |i| {
            const pair = try picoPairForTest(io, small_client, small_server, small_server_key.public());
            small_client_conns[i] = pair.client;
            small_server_conns[i] = pair.server;
        }
        defer {
            for (small_client_conns) |conn| conn.close();
            for (small_server_conns) |conn| conn.close();
        }
        try std.testing.expectEqual(@as(usize, 2), fr3ActiveRecordCount(small_client));
        small_client.testResetCounters();
        const capped = connectToPeerForTest(small_client.transport(), small_server_key.public(), small_server.localAddress());
        try std.testing.expectError(error.StreamLimit, capped);
        try std.testing.expectEqual(@as(usize, 2), fr3ActiveRecordCount(small_client));
        try std.testing.expect(small_client.testSnapshot().capacity_rejects >= 1);
    }

    // Freeing one connection frees one cap slot again (live-concurrency limit).
    client_conns[cap - 1].close();
    server_conns[cap - 1].close();
    opened = cap - 1;
    var reclaim_tries: usize = 0;
    while (reclaim_tries < 4000) : (reclaim_tries += 1) {
        if (fr3ActiveRecordCount(server_ep) == cap - 1 and
            server_ep.fr3NativeCnxCountForTest() == cap - 1 and
            fr3ActiveRecordCount(client_ep) == cap - 1) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const replacement = try picoPairForTest(io, client_ep, server_ep, server_pub);
    client_conns[cap - 1] = replacement.client;
    server_conns[cap - 1] = replacement.server;
    opened = cap;
    try std.testing.expectEqual(cap, server_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(cap, server_ep.fr3AcceptedServerCountForTest());
    try std.testing.expectEqual(cap, fr3ActiveRecordCount(server_ep));
}

// =============================================================================
// L5 tests (close-reason lifetime, real stats)
// =============================================================================

test "local close reason remains alive until cnx deletion on pump failure" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA6} ** 32);
    const alpn: [:0]const u8 = "iroh-l5-close-reason-retain";
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{});
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{});
    defer server_ep.deinit();
    const pair = try picoPairForTest(io, client_ep, server_ep, server_key.public());
    defer pair.server.close();

    // Ready connection with recent progress.
    const bi = try pair.client.openBi();
    var wbuf: [16]u8 = undefined;
    var w = bi.send.writer(wbuf[0..]);
    try w.writer().writeAll("close-reason");
    try bi.send.finish(&w);
    const sbi = try pair.server.acceptBi();
    var rbuf: [16]u8 = undefined;
    var r = sbi.recv.reader(rbuf[0..]);
    var got: [16]u8 = undefined;
    const n = try r.reader().readSliceShort(&got);
    try std.testing.expectEqualStrings("close-reason", got[0..n]);

    client_ep.testResetCounters();
    client_ep.testSetFailClosePump(true);

    const reason_text = "l5-retained-close-reason";
    pair.client.closeWith(0x42, reason_text);

    // The immediate close pump failed, so the cnx is left closing/draining
    // with the retained reason still owned by the wrapper slot; C reads it
    // whenever it formats/retransmits CONNECTION_CLOSE.
    var out: [64]u8 = undefined;
    const inspect = client_ep.testInspectCloseReason(pair.client, &out);
    try std.testing.expect(inspect.slot_generation_matches);
    try std.testing.expect(inspect.cnx_present);
    try std.testing.expectEqual(reason_text.len, inspect.retained_len);
    try std.testing.expectEqual(reason_text.len, inspect.copied);
    try std.testing.expectEqualStrings(reason_text, out[0..inspect.copied]);
    {
        const snap = client_ep.testSnapshot();
        try std.testing.expectEqual(@as(usize, 1), snap.close_reason_allocs);
        try std.testing.expectEqual(@as(usize, 0), snap.close_reason_frees);
    }
    // Repeated close is idempotent: no second record, no second free.
    pair.client.closeWith(0x43, "second-close-ignored");

    // Disarm the hold: the loop emits the close (the peer observes it), the
    // engine drains/deletes the cnx, and the record is released exactly once,
    // tied to cnx deletion.
    client_ep.testSetFailClosePump(false);
    try waitConnectionClosedForTest(io, pair.server, 4000);
    var tries: usize = 0;
    while (tries < 4000) : (tries += 1) {
        if (client_ep.fr3NativeCnxCountForTest() == 0 and
            fr3ActiveRecordCount(client_ep) == 0 and
            client_ep.testSnapshot().close_reason_frees >= 1) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 0), client_ep.fr3NativeCnxCountForTest());
    try std.testing.expectEqual(@as(usize, 0), fr3ActiveRecordCount(client_ep));
    {
        const snap = client_ep.testSnapshot();
        try std.testing.expectEqual(@as(usize, 1), snap.close_reason_allocs);
        try std.testing.expectEqual(@as(usize, 1), snap.close_reason_frees);
    }
    const after = client_ep.testInspectCloseReason(pair.client, &out);
    try std.testing.expectEqual(@as(usize, 0), after.retained_len);
    try std.testing.expect(!after.cnx_present);
}

test "picoquic stats are real loop-owned observations" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA2} ** 32);
    const alpn: [:0]const u8 = "iroh-l5-stats";
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{});
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{});
    defer server_ep.deinit();
    const pair = try picoPairForTest(io, client_ep, server_ep, server_key.public());
    defer {
        pair.client.close();
        pair.server.close();
    }

    // Establish + tiny exchange so both sides have RTT samples and ACKed bytes.
    const bi = try pair.client.openBi();
    var wbuf: [64]u8 = undefined;
    var w = bi.send.writer(wbuf[0..]);
    try w.writer().writeAll("stats-ping");
    try bi.send.finish(&w);
    const sbi = try pair.server.acceptBi();
    var rbuf: [64]u8 = undefined;
    var r = sbi.recv.reader(rbuf[0..]);
    var got: [64]u8 = undefined;
    const n = try r.reader().readSliceShort(&got);
    try std.testing.expectEqualStrings("stats-ping", got[0..n]);

    // Idle baseline: wait (bounded) until nothing is in flight.
    var st: tr.ConnectionStats = .{};
    var idle_tries: usize = 0;
    while (idle_tries < 4000) : (idle_tries += 1) {
        st = pair.client.stats();
        if (st.bytes_in_flight == null or st.bytes_in_flight.? == 0) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("L5 stats idle: rtt_ns={?} sample_ns={?} cwin={?} pacing={?} inflight={?} spurious={d} confirmed={}\n", .{
        st.smoothed_rtt_ns, st.latest_rtt_ns, st.congestion_window, st.pacing_rate, st.bytes_in_flight, st.spurious_congestion_events, st.handshake_confirmed,
    });
    // Real loop-owned picoquic observations, microseconds converted to ns once.
    try std.testing.expect(st.smoothed_rtt_ns != null);
    try std.testing.expect(st.smoothed_rtt_ns.? > 0);
    try std.testing.expectEqual(@as(i64, 0), @mod(st.smoothed_rtt_ns.?, 1000));
    try std.testing.expect(st.latest_rtt_ns != null);
    try std.testing.expect(st.latest_rtt_ns.? > 0);
    try std.testing.expectEqual(@as(i64, 0), @mod(st.latest_rtt_ns.?, 1000));
    try std.testing.expect(st.congestion_window != null and st.congestion_window.? > 0);
    try std.testing.expect(st.pacing_rate != null and st.pacing_rate.? > 0);
    try std.testing.expectEqual(@as(?u64, 0), st.bytes_in_flight);
    try std.testing.expect(st.handshake_confirmed);
    // Documented neutral fields (no public picoquic getter / not populated).
    try std.testing.expectEqual(@as(?u16, null), st.path_mtu);
    try std.testing.expectEqual(tr.CongestionController.unknown, st.congestion_controller);
    try std.testing.expectEqual(@as(u64, 0), st.app_limited_acks);
    try std.testing.expectEqual(@as(u64, 0), st.abandoned_recv_bytes);
    try std.testing.expectEqual(@as(u64, 0), st.pto_events);
    try std.testing.expectEqual(@as(u64, 0), st.retransmits);
    try std.testing.expectEqual(@as(u64, 0), st.cc_limited);
    const cwin_initial = st.congestion_window.?;

    // Bulk transfer on a fresh bi stream: bytes in flight are observed while
    // data is queued, and the congestion window grows after the bytes are
    // ACKed.
    const total: usize = 256 * 1024;
    const bulk = try pair.client.openBi();
    var w2buf: [16 * 1024]u8 = undefined;
    var w2 = bulk.send.writer(w2buf[0..]);
    var send_buf: [16 * 1024]u8 = undefined;
    @memset(&send_buf, 0x5A);
    var written: usize = 0;
    while (written < total) {
        const chunk = @min(send_buf.len, total - written);
        try w2.writer().writeAll(send_buf[0..chunk]);
        written += chunk;
    }
    try bulk.send.finish(&w2);

    var max_in_flight: u64 = 0;
    var max_cwin: u64 = 0;
    var polls: usize = 0;
    while (polls < 4000) : (polls += 1) {
        const s = pair.client.stats();
        if (s.bytes_in_flight) |bf| {
            if (bf > max_in_flight) max_in_flight = bf;
        }
        if (s.congestion_window) |cw| {
            if (cw > max_cwin) max_cwin = cw;
        }
        if (s.smoothed_rtt_ns == null) break;
        if (max_in_flight > 0 and max_cwin > cwin_initial) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }

    // Drain the server side of the bulk stream.
    const sbulk = try pair.server.acceptBi();
    var r2buf: [16 * 1024]u8 = undefined;
    var r2 = sbulk.recv.reader(r2buf[0..]);
    var received: usize = 0;
    var drain_buf: [16 * 1024]u8 = undefined;
    while (received < total) {
        const m = r2.reader().readSliceShort(drain_buf[0..]) catch break;
        if (m == 0) break;
        received += m;
    }
    try std.testing.expectEqual(total, received);

    // Wait (bounded) for the transfer to settle: in-flight drains back to 0.
    var settled: tr.ConnectionStats = .{};
    var settle_tries: usize = 0;
    while (settle_tries < 4000) : (settle_tries += 1) {
        settled = pair.client.stats();
        if (settled.bytes_in_flight == null or settled.bytes_in_flight.? == 0) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("L5 stats after transfer: rtt_ns={?} sample_ns={?} cwin_initial={d} cwin_max={d} cwin_settled={?} pacing={?} max_in_flight={d} spurious={d}\n", .{
        settled.smoothed_rtt_ns, settled.latest_rtt_ns, cwin_initial, max_cwin, settled.congestion_window, settled.pacing_rate, max_in_flight, settled.spurious_congestion_events,
    });
    try std.testing.expect(max_in_flight > 0);
    // The congestion window grew after ACKed bytes (observed peak while the
    // transfer was active; picoquic may later reset cwin once the path is
    // idle, so the peak — not the post-settle value — is the growth evidence).
    try std.testing.expect(max_cwin > cwin_initial);
    try std.testing.expect(settled.congestion_window != null and settled.congestion_window.? > 0);
    try std.testing.expectEqual(@as(?u64, 0), settled.bytes_in_flight);
    try std.testing.expect(settled.pacing_rate != null and settled.pacing_rate.? > 0);

    // Closed/stale handles return the documented neutral result.
    pair.client.close();
    pair.server.close();
    var tries: usize = 0;
    while (tries < 4000) : (tries += 1) {
        if (connectionIsClosed(pair.client)) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(connectionIsClosed(pair.client));
    const closed_stats = pair.client.stats();
    try std.testing.expectEqual(@as(?i64, null), closed_stats.smoothed_rtt_ns);
    try std.testing.expectEqual(@as(?u64, null), closed_stats.bytes_in_flight);
    try std.testing.expect(!closed_stats.handshake_confirmed);
}

test "close-flight: peer close leaves finished uni and bi readable" {
    const io = std.testing.io;
    const sk = key.SecretKey.fromBytes([_]u8{0x37} ** 32);
    const ck = key.SecretKey.fromBytes([_]u8{0x38} ** 32);
    const server = try Endpoint.init(std.testing.allocator, io, sk, "close-flight");
    defer server.deinit();
    const client = try Endpoint.init(std.testing.allocator, io, ck, "close-flight");
    defer client.deinit();
    var accepting = io.async(acceptConn, .{server.transport()});
    defer _ = accepting.cancel(io) catch {};
    const conn = try client.transport().connect(.{ .id = sk.public(), .addrs = &.{.{ .ip = server.localAddress() }} });
    defer conn.close();
    const peer = try accepting.await(io);
    defer peer.close();
    var datagram: [16]u8 = undefined;
    for ([_]i64{ 0, 2 * std.time.ns_per_s, std.math.maxInt(i64) }) |timeout| {
        try std.testing.expectError(error.DatagramUnsupported, tr.factory.connectionReadDatagram(.{ .inner = client }, conn, &datagram, timeout));
    }
    const uni = try peer.openUni();
    const bi = try peer.openBi();
    var buf: [64]u8 = undefined;
    var u = uni.writer(&buf);
    try u.writer().writeAll("uni-tail");
    try uni.finish(&u);
    var b = bi.send.writer(&buf);
    try b.writer().writeAll("bidi-tail");
    try bi.send.finish(&b);
    // A loop-owned observation is a barrier, not a delay: both FINs must
    // already be buffered when the peer closes. No reader has run yet.
    for (0..4000) |_| {
        if (client.testSnapshot().finished_tails == 2) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    } else return error.MissingTails;
    peer.closeWith(7, "busy");
    try waitConnectionClosedForTest(io, conn, 4000);
    const closed = fr3FfiReadClose(conn, &buf);
    try std.testing.expect(closed.closed and closed.copied);
    try std.testing.expectEqual(7, closed.code);
    try std.testing.expectEqualStrings("busy", buf[0..closed.needed]);
    const incoming = try conn.acceptUni();
    const incoming_bi = try conn.acceptBi();
    for ([_]tr.RecvStream{ incoming, incoming_bi.recv }, [_][]const u8{ "uni-tail", "bidi-tail" }) |stream, expected| {
        var backing: [4]u8 = undefined;
        var r = stream.reader(&backing);
        try r.reader().readSliceAll(buf[0..3]);
        try r.reader().readSliceAll(buf[3..expected.len]);
        try std.testing.expectEqualStrings(expected, buf[0..expected.len]);
        try std.testing.expectEqual(0, try r.reader().readSliceShort(buf[0..1]));
    }
    try expectDrainedTombstone(client, conn);
}

test "close-flight: server accepts after client close and drains both streams" {
    const io = std.testing.io;
    const sk = key.SecretKey.fromBytes([_]u8{0x37} ** 32);
    const ck = key.SecretKey.fromBytes([_]u8{0x38} ** 32);
    const server = try Endpoint.init(std.testing.allocator, io, sk, "close-flight");
    defer server.deinit();
    const client = try Endpoint.init(std.testing.allocator, io, ck, "close-flight");
    defer client.deinit();
    const peer = try client.transport().connect(.{ .id = sk.public(), .addrs = &.{.{ .ip = server.localAddress() }} });
    defer peer.close();
    const uni = try peer.openUni();
    const bi = try peer.openBi();
    var buf: [64]u8 = undefined;
    var u = uni.writer(&buf);
    try u.writer().writeAll("uni-tail");
    try uni.finish(&u);
    var b = bi.send.writer(&buf);
    try b.writer().writeAll("bidi-tail");
    try bi.send.finish(&b);
    // A loop-owned observation is a barrier, not a delay: both FINs must
    // already be buffered when the peer closes. No reader has run yet.
    for (0..4000) |_| {
        if (server.testSnapshot().finished_tails == 2) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    } else return error.MissingTails;
    peer.closeWith(7, "busy");
    for (0..4000) |_| {
        if (server.testSnapshot().pending_closed) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    } else return error.NoPendingClose;
    const conn = try server.transport().accept();
    defer conn.close();
    try std.testing.expect(connectionIsClosed(conn));
    const closed = fr3FfiReadClose(conn, &buf);
    try std.testing.expect(closed.closed and closed.copied);
    try std.testing.expectEqual(7, closed.code);
    try std.testing.expectEqualStrings("busy", buf[0..closed.needed]);
    var chunk: [32]u8 = undefined;
    const event = (try connectionNextInboundUniEvent(conn, &chunk)).?;
    try std.testing.expect(event.chunk.fin);
    try std.testing.expectEqualStrings("uni-tail", event.chunk.bytes);
    const incoming_bi = try conn.acceptBi();
    var backing: [4]u8 = undefined;
    var r = incoming_bi.recv.reader(&backing);
    const n = try r.reader().readSliceShort(&buf);
    try std.testing.expectEqualStrings("bidi-tail", buf[0..n]);
    try std.testing.expectError(error.ConnectionLost, conn.acceptBi());
    try expectDrainedTombstone(server, conn);
    closeAllConnections(server);
}

const CloseFlightHarness = struct {
    pub const full = error.StreamLimit;
    pub const closed = connectionIsClosed;

    pub fn init(seed: u8, cap: u16) !*Endpoint {
        return Endpoint.initOptions(std.testing.allocator, std.testing.io, key.SecretKey.fromBytes([_]u8{seed} ** 32), "close-pressure", .{
            .max_connections = cap,
            .handshake_timeout_us = 3 * std.time.us_per_s,
        });
    }

    pub fn displaced(ep: *Endpoint) u64 {
        return ep.testSnapshot().capacity_rejects;
    }

    pub fn wait(ep: *Endpoint, buffered: usize, pending: usize, open: usize) !void {
        for (0..5000) |_| {
            const snap = ep.testSnapshot();
            if (snap.buffered_streams == buffered and snap.closed_backlog == pending and
                ep.fr3AcceptedServerCountForTest() == open and ep.fr3NativeCnxCountForTest() == open) return;
            try std.testing.io.sleep(.fromMilliseconds(1), .awake);
        }
        return error.CloseBarrierTimeout;
    }
};

test "close-flight: inbound displaces only the oldest closed unaccepted peer" {
    try @import("shared").close_flight_tests.pressure(CloseFlightHarness, .inbound);
}
test "close-flight: dial displaces only the oldest closed unaccepted peer" {
    try @import("shared").close_flight_tests.pressure(CloseFlightHarness, .dial_out);
}
test "close-flight: open pending accepts keep their slots at capacity" {
    try @import("shared").close_flight_tests.pressure(CloseFlightHarness, .open);
}

test "close-flight: partial stream accepted after close reports loss" {
    try @import("shared").close_flight_tests.cutoff(CloseFlightHarness, 0);
}
test "close-flight: partial stream accepted before close drains then reports loss" {
    try @import("shared").close_flight_tests.cutoff(CloseFlightHarness, 3);
}
test "close-flight: partial stream drained before close reports loss" {
    try @import("shared").close_flight_tests.cutoff(CloseFlightHarness, 7);
}
test "close-flight: stopped stream reads as ended after peer close" {
    try @import("shared").close_flight_tests.stopped(CloseFlightHarness);
}
test "close-flight: finished stream rereads as a clean end after peer close" {
    try @import("shared").close_flight_tests.reread_end(CloseFlightHarness);
}

test "close-flight: stop discards a detached receive queue and is idempotent" {
    const server = try CloseFlightHarness.init(0x47, 2);
    defer server.deinit();
    const client = try CloseFlightHarness.init(0x48, 2);
    defer client.deinit();
    const pair = try picoPairForTest(std.testing.io, client, server, server.pubLocalNodeId());
    defer pair.client.close();
    defer pair.server.close();
    const stream = try pair.server.openUni();
    var buf: [32]u8 = undefined;
    var w = stream.writer(&buf);
    try w.writer().writeAll("discard");
    try stream.finish(&w);
    for (0..5000) |_| {
        if (client.testSnapshot().finished_tails == 1) break;
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    } else return error.MissingTail;
    pair.server.closeWith(7, "busy");
    try waitConnectionClosedForTest(std.testing.io, pair.client, 5000);
    const recv = try pair.client.acceptUni();
    try std.testing.expectEqual(1, client.testSnapshot().buffered_streams);
    try recv.stop();
    try recv.stop();
    try std.testing.expectEqual(0, client.testSnapshot().buffered_streams);
    var reader = recv.reader(&buf);
    var out: [1]u8 = undefined;
    try std.testing.expectEqual(0, try reader.reader().readSliceShort(&out));
    try expectDrainedTombstone(client, pair.client);
}

// Before explicit close, the slot must be free but the old generation must
// still read its own peer close until a replacement occupies that slot.
fn expectDrainedTombstone(ep: *Endpoint, conn: tr.Connection) !void {
    for (0..2000) |_| {
        if (fr3ActiveRecordCount(ep) == 0) break;
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    } else return error.DrainedWrapperStillActive;
    var buf: [32]u8 = undefined;
    const terminal = fr3FfiReadClose(conn, &buf);
    try std.testing.expect(terminal.closed and terminal.copied);
    try std.testing.expectEqual(7, terminal.code);
    try std.testing.expectEqualStrings("busy", buf[0..terminal.needed]);
}

// ── quiet streams (part 1): wait limits and no default limit ─────────────────
// The old defaults (30 s read stall, 15 s stream accept) are gone: a wait ends
// on data / stream / end / stop / connection loss / close / endpoint close
// unless the program sets a limit (`RecvStream.setTimeout`,
// `Connection.setAcceptTimeout`). Writes/finish do not wait on picoquic.

const PicoendAcceptRun = struct {
    conn: tr.Connection,
    stream: ?tr.BiStream = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *@This()) void {
        if (self.conn.acceptBi()) |s| {
            self.stream = s;
        } else |err| {
            self.err = err;
        }
        self.done.store(true, .release);
    }
};

fn picoendQuietReadExact(reader: *std.Io.Reader, out: []u8) !void {
    var got: usize = 0;
    while (got < out.len) got += try reader.readSliceShort(out[got..]);
}

fn picoendWaitParked(ep: *Endpoint, want: usize) !void {
    const io = std.testing.io;
    var armed: usize = 0;
    while (armed < 3_000 and ep.testSnapshot().waiters_parked < want) : (armed += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    if (ep.testSnapshot().waiters_parked < want) return error.TestExpectedParkedWaiter;
}

const PicoendQuietStreams = struct {
    client_ep: *Endpoint,
    server_ep: *Endpoint,
    client_conn: tr.Connection,
    server_conn: tr.Connection,
    client_stream: tr.BiStream,
    server_stream: tr.BiStream,
};

/// Connected pair with one bidi stream whose first byte ("x") was read by the
/// server: the waiting-read tests start from a clean, idle stream.
fn picoendQuietStreams(
    allocator: std.mem.Allocator,
    io: std.Io,
    client_seed: u8,
    server_seed: u8,
    alpn: [:0]const u8,
    server_options: Endpoint.Options,
) !PicoendQuietStreams {
    const client_key = key.SecretKey.fromBytes([_]u8{client_seed} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{server_seed} ** 32);
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    errdefer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, server_options);
    errdefer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    errdefer client_conn.close();
    const server_conn = try accept_future.await(io);
    errdefer server_conn.close();

    const client_stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var one: [1]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &one);
    return .{
        .client_ep = client_ep,
        .server_ep = server_ep,
        .client_conn = client_conn,
        .server_conn = server_conn,
        .client_stream = client_stream,
        .server_stream = server_stream,
    };
}

test "picoend Q1: a read that waits past the shortened old limit goes on and reads the later data" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0x77, 0x78, "iroh-picoend-q1", .{
        // Shorten the OLD limit (the pre-change 30 s read default) through the
        // endpoint option so the base would end the wait quickly.
        .stream_fin_timeout_us = 150 * std.time.us_per_ms,
    });
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }

    // The program sets no limit on the read: it waits past the shortened old
    // limit, then reads the data that comes later (a helper thread sends it
    // after 300 ms).
    s.server_stream.recv.setTimeout(null);
    const LateWrite = struct {
        send: tr.SendStream,
        fn run(send: tr.SendStream) void {
            std.Io.sleep(std.testing.io, .fromMilliseconds(300), .awake) catch {};
            var wbuf: [16]u8 = undefined;
            var w = send.writer(wbuf[0..]);
            w.writer().writeAll("late") catch return;
            w.flush() catch return;
        }
    };
    const late_thread = try std.Thread.spawn(.{}, LateWrite.run, .{s.client_stream.send});
    var rbuf: [16]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [4]u8 = undefined;
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try picoendQuietReadExact(sr.reader(), &got);
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    late_thread.join();
    std.debug.print("PICOEND-Q1 read-past-old-limit took_ms={d}\n", .{took_ms});
    try std.testing.expectEqualStrings("late", &got);
    try std.testing.expect(took_ms >= 250);
    try std.testing.expect(took_ms < 2_000);
    try std.testing.expectEqual(@as(?tr.Error, null), s.server_stream.recv.pendingFailure());
}

test "picoend Q2: an accept limit that runs out is Timeout, and an accept with no limit waits past it" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x79} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x7A} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-q2";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // A program-set accept limit that runs out: Timeout, not a broken
    // connection, and nothing is lost.
    server_conn.setAcceptTimeout(150 * std.time.ns_per_ms);
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.Timeout, server_conn.acceptBi());
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    try std.testing.expect(took_ms >= 100);
    try std.testing.expect(took_ms < 1_500);

    // With no limit set, an accept waits past that limit and then delivers the
    // stream opened later.
    server_conn.setAcceptTimeout(null);
    var acc: PicoendAcceptRun = .{ .conn = server_conn };
    const acc_thread = try std.Thread.spawn(.{}, PicoendAcceptRun.run, .{&acc});
    var acc_joined = false;
    defer if (!acc_joined) {
        server_conn.close();
        acc_thread.join();
    };
    std.Io.sleep(io, .fromMilliseconds(300), .awake) catch {};
    try std.testing.expect(!acc.done.load(.acquire));
    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("ok");
    try cw.flush();
    const acc_done = picoendWaitDone(&acc.done, 3_000);
    if (acc_done) {
        acc_thread.join();
        acc_joined = true;
    }
    try std.testing.expect(acc_done);
    try std.testing.expectEqual(@as(?anyerror, null), acc.err);
    const server_stream = acc.stream.?;
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var got: [2]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);
    try std.testing.expectEqualStrings("ok", &got);
}

test "picoend Q3: a read limit that runs out is Timeout, not a broken stream, and the next read goes on" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0x7B, 0x7C, "iroh-picoend-q3", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    var rbuf: [16]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);

    s.server_stream.recv.setTimeout(150 * std.time.ns_per_ms);
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&rbuf));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    try std.testing.expect(took_ms >= 100);
    try std.testing.expect(took_ms < 1_500);
    // The reason is Timeout: not a reset and not a lost connection.
    try std.testing.expectEqual(@as(?tr.Error, error.Timeout), s.server_stream.recv.pendingFailure());

    // Not a broken stream: the connection lives and the next read continues.
    var cwbuf: [16]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("two");
    try cw.flush();
    var got: [3]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);
    try std.testing.expectEqualStrings("two", &got);
    try std.testing.expectEqual(@as(?tr.Error, null), s.server_stream.recv.pendingFailure());

    // A second stream on the connection still works.
    const stream2 = try s.client_conn.openBi();
    var cwbuf2: [16]u8 = undefined;
    var cw2 = stream2.send.writer(cwbuf2[0..]);
    try cw2.writer().writeAll("ok2");
    try cw2.flush();
    const server_stream2 = try s.server_conn.acceptBi();
    var rbuf2: [16]u8 = undefined;
    var sr2 = server_stream2.recv.reader(rbuf2[0..]);
    var got2: [3]u8 = undefined;
    try picoendQuietReadExact(sr2.reader(), &got2);
    try std.testing.expectEqualStrings("ok2", &got2);
}

test "picoend Q4: the peer vanishes without a word and a waiting read and accept end within the idle limit" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0x83} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x84} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-q4";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    var client_freed = false;
    defer {
        if (!client_freed) client_ep.deinit();
        server_ep.deinit();
    }
    // Shorten the negotiated idle limit (30 s by default) on the surviving
    // side: picoquic fires the idle timer after max(idle, 3*RTO) of silence.
    c.picoquic_set_default_idle_timeout(server_ep.quic, 250);

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var one: [1]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &one);

    var read: PicoendReadThread = .{ .recv = server_stream.recv };
    const read_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var read_joined = false;
    defer if (!read_joined) {
        server_conn.close();
        read_thread.join();
    };
    var acc: PicoendAcceptRun = .{ .conn = server_conn };
    const acc_thread = try std.Thread.spawn(.{}, PicoendAcceptRun.run, .{&acc});
    var acc_joined = false;
    defer if (!acc_joined) acc_thread.join();
    try picoendWaitParked(server_ep, 2);

    // The peer vanishes without a word (its loop stops; no CONNECTION_CLOSE is
    // sent).
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    client_ep.deinit();
    client_freed = true;

    const read_done = picoendWaitDone(&read.done, 6_000);
    if (read_done) {
        read_thread.join();
        read_joined = true;
    }
    try std.testing.expect(read_done);
    try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read.err);
    try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), server_stream.recv.pendingFailure());
    const acc_done = picoendWaitDone(&acc.done, 6_000);
    if (acc_done) {
        acc_thread.join();
        acc_joined = true;
    }
    try std.testing.expect(acc_done);
    try std.testing.expect(acc.err != null);
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-Q4 vanish read+accept took_ms={d} read_err={?s} acc_err={?s}\n", .{
        took_ms,
        if (read.err) |e| @errorName(e) else null,
        if (acc.err) |e| @errorName(e) else null,
    });
    try std.testing.expect(took_ms < 4_000);
}

test "picoend Q5: closing the endpoint, losing the connection, and stop() from another thread each end a waiting read at once" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // (a) closing the endpoint
    {
        var s = try picoendQuietStreams(allocator, io, 0x85, 0x86, "iroh-picoend-q5-endpoint", .{});
        defer {
            s.client_conn.close();
            s.server_conn.close();
            s.client_ep.deinit();
            s.server_ep.deinit();
        }
        var read: PicoendReadThread = .{ .recv = s.server_stream.recv };
        const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
        var joined = false;
        defer if (!joined) {
            s.server_conn.close();
            reader_thread.join();
        };
        try picoendWaitParked(s.server_ep, 1);
        beginClose(s.server_ep);
        closeAllConnections(s.server_ep);
        const done = picoendWaitDone(&read.done, 3_000);
        if (done) {
            reader_thread.join();
            joined = true;
        }
        try std.testing.expect(done);
        try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read.err);
        try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), s.server_stream.recv.pendingFailure());
    }

    // (b) losing the connection (our own close)
    {
        var s = try picoendQuietStreams(allocator, io, 0x87, 0x88, "iroh-picoend-q5-conn", .{});
        defer {
            s.client_conn.close();
            s.client_ep.deinit();
            s.server_ep.deinit();
        }
        var read: PicoendReadThread = .{ .recv = s.server_stream.recv };
        const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
        var joined = false;
        defer if (!joined) {
            s.server_conn.close();
            reader_thread.join();
        };
        try picoendWaitParked(s.server_ep, 1);
        s.server_conn.close();
        const done = picoendWaitDone(&read.done, 3_000);
        if (done) {
            reader_thread.join();
            joined = true;
        }
        try std.testing.expect(done);
        try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read.err);
        try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), s.server_stream.recv.pendingFailure());
    }

    // (c) stop() from another thread
    {
        var s = try picoendQuietStreams(allocator, io, 0x89, 0x8A, "iroh-picoend-q5-stop", .{});
        defer {
            s.client_conn.close();
            s.server_conn.close();
            s.client_ep.deinit();
            s.server_ep.deinit();
        }
        var read: PicoendReadThread = .{ .recv = s.server_stream.recv };
        const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
        var joined = false;
        defer if (!joined) {
            s.server_conn.close();
            reader_thread.join();
        };
        try picoendWaitParked(s.server_ep, 1);
        try s.server_stream.recv.stop();
        const done = picoendWaitDone(&read.done, 3_000);
        if (done) {
            reader_thread.join();
            joined = true;
        }
        try std.testing.expect(done);
        // A local stop() is the clean end: no error, no bytes, no reason.
        try std.testing.expectEqual(@as(?anyerror, null), read.err);
        try std.testing.expectEqual(@as(usize, 0), read.n);
        try std.testing.expectEqual(@as(?tr.Error, null), s.server_stream.recv.pendingFailure());
    }
}

const PicoendQuietThreadRead = struct {
    recv: tr.RecvStream,
    buf: [8]u8 = undefined,
    n: usize = 999,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *@This()) void {
        var stage: [8]u8 = undefined;
        var r = self.recv.reader(stage[0..]);
        if (r.reader().readSliceShort(&self.buf)) |n| {
            self.n = n;
        } else |err| {
            self.err = err;
        }
        self.done.store(true, .release);
    }
};

test "picoend Q6: a threaded parked read with no limit wakes on the first bytes; the std reader returns a full buffer only" {
    // The third writer's first Q1 form parked `PicoendReadThread` (an 8-byte
    // `readSliceShort` buffer) with `setTimeout(null)` and then sent 4 bytes;
    // the read did not return and it looked like a lost wake-up. It is not:
    // `std.Io.Reader.readSliceShort` returns less than its buffer length "if
    // and only if the stream reached the end" (std/Io/Reader.zig), so after
    // the 4-byte fill the reader parks again for the remaining 4 bytes. This
    // test proves the waiter IS woken by data and the bytes are taken: the
    // first 4 bytes are consumed and the second 4 complete the read.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0x8B, 0x8C, "iroh-picoend-q6", .{
        .stream_fin_timeout_us = 150 * std.time.us_per_ms,
    });
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }

    s.server_stream.recv.setTimeout(null);
    var read: PicoendQuietThreadRead = .{ .recv = s.server_stream.recv };
    const reader_thread = try std.Thread.spawn(.{}, PicoendQuietThreadRead.run, .{&read});
    var joined = false;
    defer if (!joined) {
        s.server_conn.close();
        reader_thread.join();
    };
    try picoendWaitParked(s.server_ep, 1);
    std.Io.sleep(io, .fromMilliseconds(300), .awake) catch {};
    try std.testing.expect(!read.done.load(.acquire));

    // Four of the eight bytes the reader asked for arrive: the parked waiter
    // is woken and the bytes are consumed; the reader asks for the rest.
    var cwbuf: [16]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("late");
    try cw.flush();
    std.Io.sleep(io, .fromMilliseconds(250), .awake) catch {};
    try std.testing.expect(!read.done.load(.acquire));
    try std.testing.expectEqual(@as(?tr.Error, null), s.server_stream.recv.pendingFailure());
    // Still parked, now for the rest of the buffer.
    try std.testing.expect(s.server_ep.testSnapshot().waiters_parked >= 1);

    // The remaining four bytes arrive: the read returns all eight.
    try cw.writer().writeAll("data");
    try cw.flush();
    const finished = picoendWaitDone(&read.done, 3_000);
    if (finished) {
        reader_thread.join();
        joined = true;
    }
    try std.testing.expect(finished);
    try std.testing.expectEqual(@as(?anyerror, null), read.err);
    try std.testing.expectEqual(@as(usize, 8), read.n);
    try std.testing.expectEqualStrings("latedata", &read.buf);
    try std.testing.expectEqual(@as(?tr.Error, null), s.server_stream.recv.pendingFailure());
}

// pico-key-of-one-handshake-checked-in-another: endpoint X dials Y while Z
// dials X, all in one process, from two threads at the same moment. Every
// round uses fresh endpoints and fresh keys; the roles rotate (X is A, then B,
// then C) so every key plays the dialing-and-accepting endpoint, the dialled
// server and the second dialer. Both ends of every connection must report the
// key of the real other end. A failing round prints the test-only RPK trace
// (thread, endpoint, cnx, client/server, expected pin, key seen,
// addresses/ports, connection IDs) and is never retried away. Both ends are
// read BEFORE either handle is closed (closing the accepted side closes the
// dialled connection too, which would zero a stale handle).
test "pico-own-key: X dials Y while Z dials X, roles rotate, both ends report the real peer" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "iroh-pico-own-key";

    const rounds: usize = blk: {
        if (std.c.getenv("PICO_OWN_KEY_ROUNDS")) |p| {
            break :blk std.fmt.parseInt(usize, std.mem.span(p), 10) catch 500;
        }
        break :blk 500;
    };
    const seed_base: u8 = blk: {
        if (std.c.getenv("PICO_OWN_KEY_SEED")) |p| {
            break :blk std.fmt.parseInt(u8, std.mem.span(p), 10) catch 0;
        }
        break :blk 0;
    };
    const trace_on: bool = blk: {
        if (std.c.getenv("PICO_OWN_KEY_TRACE")) |p| {
            break :blk !std.mem.eql(u8, std.mem.span(p), "0");
        }
        break :blk true;
    };
    if (trace_on) c.iroh_picoquic_set_rpk_trace(1);
    defer if (trace_on) c.iroh_picoquic_set_rpk_trace(0);

    const DialJob = struct {
        ep: *Endpoint,
        addr: tr.NodeAddr,
        target_port: u16,
        label: []const u8,
        trace: bool,
        conn: ?tr.Connection = null,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(job: *@This()) void {
            if (job.trace) std.debug.print("pico-own-key: dial-thread tid={d} {s} local_port={d} target_port={d}\n", .{
                std.Thread.getCurrentId(), job.label, job.ep.localAddress().getPort(), job.target_port,
            });
            job.conn = job.ep.transport().connect(job.addr) catch |e| blk: {
                job.err = e;
                break :blk null;
            };
            job.done.store(true, .release);
        }
    };
    const Expect = struct {
        fn same(seen: key.NodeId, expected: key.NodeId, round: usize, end: []const u8, failures: *usize) void {
            if (seen.eql(expected)) return;
            failures.* += 1;
            const eh = expected.toHex();
            const sh = seen.toHex();
            std.debug.print("pico-own-key: round={d} {s} MISMATCH expected={s} seen={s}\n", .{
                round, end, eh[0..], sh[0..],
            });
        }
    };

    var failures: usize = 0;
    var stuck_rounds: usize = 0;
    var accepted_y: usize = 0;
    var accepted_x: usize = 0;

    for (0..rounds) |round| {
        var sa: [32]u8 = .{0x11} ** 32;
        var sb: [32]u8 = .{0x22} ** 32;
        var sc: [32]u8 = .{0x33} ** 32;
        const round_lo: u8 = @intCast(round & 0xff);
        const round_hi: u8 = @intCast((round >> 8) & 0xff);
        sa[1] = round_lo;
        sa[2] = round_hi;
        sa[3] = seed_base;
        sb[1] = round_lo;
        sb[2] = round_hi;
        sb[3] = seed_base;
        sc[1] = round_lo;
        sc[2] = round_hi;
        sc[3] = seed_base;
        const ka = key.SecretKey.fromBytes(sa);
        const kb = key.SecretKey.fromBytes(sb);
        const kc = key.SecretKey.fromBytes(sc);
        const ep_a = try Endpoint.initOptions(allocator, io, ka, alpn, .{});
        defer ep_a.deinit();
        const ep_b = try Endpoint.initOptions(allocator, io, kb, alpn, .{});
        defer ep_b.deinit();
        const ep_c = try Endpoint.initOptions(allocator, io, kc, alpn, .{});
        defer ep_c.deinit();

        const keys = [3]key.SecretKey{ ka, kb, kc };
        const eps = [3]*Endpoint{ ep_a, ep_b, ep_c };
        const r: usize = round % 3;
        const xi = r;
        const yi = (r + 1) % 3;
        const zi = (r + 2) % 3;
        const kx = keys[xi];
        const ky = keys[yi];
        const kz = keys[zi];
        const ep_x = eps[xi];
        const ep_y = eps[yi];
        const ep_z = eps[zi];
        const x_port = ep_x.localAddress().getPort();
        const y_port = ep_y.localAddress().getPort();
        const z_port = ep_z.localAddress().getPort();
        if (trace_on) {
            const xh = kx.public().fmtShort();
            const yh = ky.public().fmtShort();
            const zh = kz.public().fmtShort();
            std.debug.print("pico-own-key: round={d} seed={d} X={s}@{d} Y={s}@{d} Z={s}@{d}\n", .{
                round, seed_base, xh[0..], x_port, yh[0..], y_port, zh[0..], z_port,
            });
        }

        var job_xy = DialJob{
            .ep = ep_x,
            .addr = .{ .id = ky.public(), .addrs = &.{.{ .ip = ep_y.localAddress() }} },
            .target_port = y_port,
            .label = "X->Y",
            .trace = trace_on,
        };
        var job_zx = DialJob{
            .ep = ep_z,
            .addr = .{ .id = kx.public(), .addrs = &.{.{ .ip = ep_x.localAddress() }} },
            .target_port = x_port,
            .label = "Z->X",
            .trace = trace_on,
        };
        const t_xy = try std.Thread.spawn(.{}, DialJob.run, .{&job_xy});
        var joined_xy = false;
        defer if (!joined_xy) t_xy.join();
        const t_zx = try std.Thread.spawn(.{}, DialJob.run, .{&job_zx});
        var joined_zx = false;
        defer if (!joined_zx) t_zx.join();

        var accepted_from_x: ?tr.Connection = null;
        var accepted_from_z: ?tr.Connection = null;
        const t0 = std.Io.Clock.now(.awake, io).nanoseconds;
        while (!job_xy.done.load(.acquire) or !job_zx.done.load(.acquire)) {
            if (try tryAcceptReady(ep_y)) |conn| {
                if (accepted_from_x == null) {
                    accepted_from_x = conn;
                    accepted_y += 1;
                } else conn.close();
            }
            if (try tryAcceptReady(ep_x)) |conn| {
                if (accepted_from_z == null) {
                    accepted_from_z = conn;
                    accepted_x += 1;
                } else conn.close();
            }
            if (std.Io.Clock.now(.awake, io).nanoseconds - t0 > 25 * std.time.ns_per_s) {
                stuck_rounds += 1;
                std.debug.print("pico-own-key: round={d} STUCK after 25s\n", .{round});
                break;
            }
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        t_xy.join();
        joined_xy = true;
        t_zx.join();
        joined_zx = true;
        if (try tryAcceptReady(ep_y)) |conn| {
            if (accepted_from_x == null) {
                accepted_from_x = conn;
                accepted_y += 1;
            } else conn.close();
        }
        if (try tryAcceptReady(ep_x)) |conn| {
            if (accepted_from_z == null) {
                accepted_from_z = conn;
                accepted_x += 1;
            } else conn.close();
        }

        // Read every end's identity BEFORE closing any of them: closing the
        // accepted side closes the peer's dialled connection too.
        if (accepted_from_x) |conn| {
            Expect.same(conn.remoteNodeId(), kx.public(), round, "Y<-X accepted", &failures);
        }
        if (accepted_from_z) |conn| {
            Expect.same(conn.remoteNodeId(), kz.public(), round, "X<-Z accepted", &failures);
        }
        if (job_xy.err) |e| {
            failures += 1;
            std.debug.print("pico-own-key: round={d} X->Y DIAL FAILED err={s}\n", .{ round, @errorName(e) });
        } else if (job_xy.conn) |conn| {
            Expect.same(conn.remoteNodeId(), ky.public(), round, "X->Y dial", &failures);
        } else {
            failures += 1;
            std.debug.print("pico-own-key: round={d} X->Y dial returned no connection\n", .{round});
        }
        if (job_zx.err) |e| {
            failures += 1;
            std.debug.print("pico-own-key: round={d} Z->X DIAL FAILED err={s}\n", .{ round, @errorName(e) });
        } else if (job_zx.conn) |conn| {
            Expect.same(conn.remoteNodeId(), kx.public(), round, "Z->X dial", &failures);
        } else {
            failures += 1;
            std.debug.print("pico-own-key: round={d} Z->X dial returned no connection\n", .{round});
        }

        if (accepted_from_x) |conn| conn.close();
        if (accepted_from_z) |conn| conn.close();
        if (job_xy.conn) |conn| conn.close();
        if (job_zx.conn) |conn| conn.close();
    }
    std.debug.print("pico-own-key: rounds={d} seed={d} failures={d} stuck_rounds={d} accepted_y={d} accepted_x={d}\n", .{
        rounds, seed_base, failures, stuck_rounds, accepted_y, accepted_x,
    });
    try std.testing.expectEqual(@as(usize, 0), failures);
    try std.testing.expectEqual(@as(usize, 0), stuck_rounds);
}

// pico-key-of-one-handshake-checked-in-another, the minimal correction: a GSO
// send carries every segment to ONE destination. Two equal-size datagrams to
// two different peers in one batch must not be coalesced: without the
// destination check every segment goes to the first peer (the accepting
// endpoint's reply reaches the dialled peer and its key is checked in the
// dial's handshake).
test "pico-own-key: GSO batch keeps each datagram's own destination" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "iroh-pico-own-key-gso";
    const k = key.SecretKey.fromBytes([_]u8{0x51} ** 32);
    const ep = try Endpoint.initOptions(allocator, io, k, alpn, .{});
    defer ep.deinit();
    if (!ep.gso_enabled) return error.SkipZigTest;

    var bind_a: net.IpAddress = .{ .ip4 = .loopback(0) };
    const sock_a = try bind_a.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sock_a.close(io);
    var bind_b: net.IpAddress = .{ .ip4 = .loopback(0) };
    const sock_b = try bind_b.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sock_b.close(io);

    var payload_a: [24]u8 = undefined;
    var payload_b: [24]u8 = undefined;
    @memset(&payload_a, 0xA1);
    @memset(&payload_b, 0xB2);
    var batch: pump.OutgoingBatch = undefined;
    batch.count = 0;
    batch.append(sock_a.address, &payload_a);
    batch.append(sock_b.address, &payload_b);
    try ep.sendUdpBatch(batch.slice());

    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(300), .clock = .awake } };
    var buf_a: [64]u8 = undefined;
    var buf_b: [64]u8 = undefined;
    const msg_a = try sock_a.receiveTimeout(io, &buf_a, timeout);
    try std.testing.expectEqualSlices(u8, &payload_a, msg_a.data);
    const msg_b = try sock_b.receiveTimeout(io, &buf_b, timeout);
    try std.testing.expectEqualSlices(u8, &payload_b, msg_b.data);
}

test "picoend Q7: stopped() returns at once once the peer acknowledged every byte and the end" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0x8D, 0x8E, "iroh-picoend-q7", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    var cwbuf: [16]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("all-acked");
    try s.client_stream.send.finish(&cw);
    var rbuf: [32]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [32]u8 = undefined;
    var n: usize = 0;
    while (true) {
        const chunk = sr.reader().readSliceShort(got[n..]) catch break;
        if (chunk == 0) break;
        n += chunk;
    }
    const info = try s.client_stream.send.stopped();
    try std.testing.expect(!info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info.code);
}


/// `SendStream.stopped()` on a helper thread; records its answer.
const PicoendStoppedRun = struct {
    send: tr.SendStream,
    info: StoppedInfo = undefined,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *@This()) void {
        if (self.send.stopped()) |info| {
            self.info = info;
        } else |err| {
            self.err = err;
        }
        self.done.store(true, .release);
    }
};

test "picoend Q8: stopped() waits for a lost last datagram to be acknowledged again and the peer has every byte before a close at once" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0x97, 0x98, "iroh-picoend-q8", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const payload = "the-last-datagram-must-arrive-again";
    var cwbuf: [64]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll(payload);
    // All outgoing client datagrams are dropped until cleared: the bytes and
    // the FIN are handed to picoquic but never acknowledged.
    s.client_ep.testSetDropOutgoing(1_000_000);
    try s.client_stream.send.finish(&cw);
    s.client_stream.send.setTimeout(150 * std.time.ns_per_ms);
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.Timeout, s.client_stream.send.stopped());
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-Q8 stopped-sent-not-acked took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 100);
    try std.testing.expect(took_ms < 1_500);

    // Loss recovery: sends flow again, the retransmission is acknowledged.
    s.client_ep.testSetDropOutgoing(0);
    s.client_stream.send.setTimeout(null);
    const info = try s.client_stream.send.stopped();
    try std.testing.expect(!info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info.code);

    // Close at once: the peer still has every byte and the end.
    s.client_conn.close();
    var rbuf: [64]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [payload.len]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);
    try std.testing.expectEqualStrings(payload, &got);
    var one: [1]u8 = undefined;
    try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(&one));
}

test "picoend Q9: stopped() reports the peer's stop code for a call that waits and for a later call" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0x99, 0x9A, "iroh-picoend-q9", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }

    // (a) a call that is already waiting when the peer stops the stream
    var cwbuf: [32]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("stop-wait");
    try cw.flush();
    var rbuf: [32]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [9]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);

    var run: PicoendStoppedRun = .{ .send = s.client_stream.send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) stop_thread.join();
    try picoendWaitParked(s.client_ep, 1);
    try s.server_ep.testStopSendingWithCode(s.server_stream.recv.impl, 321);
    const done = picoendWaitDone(&run.done, 3_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 321), run.info.code);

    // (b) a later call, after the stop already happened
    const bi2 = try s.client_conn.openBi();
    var cwbuf2: [32]u8 = undefined;
    var cw2 = bi2.send.writer(cwbuf2[0..]);
    try cw2.writer().writeAll("stop-later");
    try cw2.flush();
    const sbi2 = try s.server_conn.acceptBi();
    var rbuf2: [32]u8 = undefined;
    var sr2 = sbi2.recv.reader(rbuf2[0..]);
    var got2: [10]u8 = undefined;
    try picoendQuietReadExact(sr2.reader(), &got2);
    try s.server_ep.testStopSendingWithCode(sbi2.recv.impl, 777);
    const info2 = try bi2.send.stopped();
    try std.testing.expect(info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 777), info2.code);
}

/// Q10: the engine command behind `SendStream.stopped()`, with a completion
/// owned by the test and a bounded wait. No worker thread is left behind: an
/// engine that never answers the call fails the test by name (the wait
/// returns Timeout), and the endpoint teardown in the test's defer completes
/// or drops a still-parked waiter before this stack completion goes away.
const PicoendBoundedStopped = struct {
    node: Command.Node = .{ .command = undefined },
    completion: Completion(StoppedResult) = .{},

    fn start(self: *@This(), ep: *Endpoint, send: tr.SendStream) void {
        submit(ep, .{ .send_stopped = .{ .send = send.impl, .completion = &self.completion } }, &self.node);
    }

    fn wait(self: *@This(), io: std.Io, limit_ms: usize) error{Timeout}!StoppedResult {
        const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(@intCast(limit_ms)), .clock = .awake } };
        self.completion.event.waitTimeout(io, timeout) catch return error.Timeout;
        return self.completion.result;
    }
};

test "picoend Q10: stopped() ends at once with ConnectionLost when the connection is closed or lost while it waits" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // (a) closed by us
    {
        var s = try picoendQuietStreams(allocator, io, 0x9B, 0x9C, "iroh-picoend-q10-close", .{});
        defer {
            s.client_conn.close();
            s.server_conn.close();
            s.client_ep.deinit();
            s.server_ep.deinit();
        }
        var waiter: PicoendBoundedStopped = .{};
        waiter.start(s.client_ep, s.client_stream.send);
        try picoendWaitParked(s.client_ep, 1);
        const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
        s.client_conn.close();
        const result = waiter.wait(io, 3_000) catch return error.TestStoppedDidNotEndOnClose;
        const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
        std.debug.print("PICOEND-Q10 stopped local-close took_ms={d}\n", .{took_ms});
        try std.testing.expect(took_ms < 1_000);
        try std.testing.expectError(error.ConnectionLost, result);
        try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), s.client_stream.send.pendingFailure());
    }

    // (b) the connection is lost (the peer closes its connection)
    {
        var s = try picoendQuietStreams(allocator, io, 0x9D, 0x9E, "iroh-picoend-q10-lost", .{});
        defer {
            s.client_conn.close();
            s.client_ep.deinit();
            s.server_ep.deinit();
        }
        var waiter: PicoendBoundedStopped = .{};
        waiter.start(s.client_ep, s.client_stream.send);
        try picoendWaitParked(s.client_ep, 1);
        const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
        s.server_conn.close();
        const result = waiter.wait(io, 3_000) catch return error.TestStoppedDidNotEndOnClose;
        const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
        std.debug.print("PICOEND-Q10 stopped peer-close took_ms={d}\n", .{took_ms});
        try std.testing.expect(took_ms < 1_000);
        try std.testing.expectError(error.ConnectionLost, result);
        try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), s.client_stream.send.pendingFailure());
    }
}

test "picoend Q11: stopped() called before finish() waits, and returns when everything is acknowledged" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0x9F, 0xA0, "iroh-picoend-q11", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    var cwbuf: [32]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("before-finish");
    try cw.flush();
    var rbuf: [32]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [13]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);

    var run: PicoendStoppedRun = .{ .send = s.client_stream.send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) stop_thread.join();
    try picoendWaitParked(s.client_ep, 1);
    std.Io.sleep(io, .fromMilliseconds(100), .awake) catch {};
    try std.testing.expect(!run.done.load(.acquire));

    try s.client_stream.send.finish(&cw);
    const done = picoendWaitDone(&run.done, 3_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(!run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), run.info.code);
}

test "picoend Q12: a stopped() wait limit that runs out is Timeout, and the call again returns once acknowledged" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xA1, 0xA2, "iroh-picoend-q12", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    var cwbuf: [32]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("limit-then-ok");
    try cw.flush();
    var rbuf: [32]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [13]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);

    s.client_stream.send.setTimeout(150 * std.time.ns_per_ms);
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectError(error.Timeout, s.client_stream.send.stopped());
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("PICOEND-Q12 stopped-timeout took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 100);
    try std.testing.expect(took_ms < 1_500);

    s.client_stream.send.setTimeout(null);
    var cwbuf2: [16]u8 = undefined;
    var cw2 = s.client_stream.send.writer(cwbuf2[0..]);
    try s.client_stream.send.finish(&cw2);
    const info = try s.client_stream.send.stopped();
    try std.testing.expect(!info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info.code);
}

test "picoend Q13: one thread writes and finishes while another waits in stopped(), and two waiters both get the acknowledgement" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // (a) writer + waiter
    {
        var s = try picoendQuietStreams(allocator, io, 0xA3, 0xA4, "iroh-picoend-q13-writer", .{});
        defer {
            s.client_conn.close();
            s.server_conn.close();
            s.client_ep.deinit();
            s.server_ep.deinit();
        }
        var wait: PicoendStoppedRun = .{ .send = s.client_stream.send };
        const wait_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&wait});
        var wait_joined = false;
        defer if (!wait_joined) wait_thread.join();
        const Writer = struct {
            send: tr.SendStream,
            err: ?anyerror = null,
            fn run(send: tr.SendStream) void {
                var b: [64]u8 = undefined;
                var w = send.writer(b[0..]);
                w.writer().writeAll("writer-and-waiter") catch return;
                send.finish(&w) catch return;
            }
        };
        const fin_thread = try std.Thread.spawn(.{}, Writer.run, .{s.client_stream.send});
        var fin_joined = false;
        defer if (!fin_joined) fin_thread.join();
        fin_thread.join();
        fin_joined = true;
        const done = picoendWaitDone(&wait.done, 3_000);
        if (done) {
            wait_thread.join();
            wait_joined = true;
        }
        try std.testing.expect(done);
        try std.testing.expectEqual(@as(?anyerror, null), wait.err);
        try std.testing.expect(!wait.info.stopped_by_peer);
        try std.testing.expectEqual(@as(u64, 0), wait.info.code);
    }

    // (b) two waiters at the same time
    {
        var s = try picoendQuietStreams(allocator, io, 0xA5, 0xA6, "iroh-picoend-q13-waiters", .{});
        defer {
            s.client_conn.close();
            s.server_conn.close();
            s.client_ep.deinit();
            s.server_ep.deinit();
        }
        var w1: PicoendStoppedRun = .{ .send = s.client_stream.send };
        var w2: PicoendStoppedRun = .{ .send = s.client_stream.send };
        const t1 = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&w1});
        const t2 = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&w2});
        var j1 = false;
        var j2 = false;
        defer if (!j1) t1.join();
        defer if (!j2) t2.join();
        try picoendWaitParked(s.client_ep, 2);
        var cwbuf: [16]u8 = undefined;
        var cw = s.client_stream.send.writer(cwbuf[0..]);
        try s.client_stream.send.finish(&cw);
        const done = picoendWaitDone(&w1.done, 3_000);
        if (done) {
            t1.join();
            j1 = true;
        }
        const done2 = picoendWaitDone(&w2.done, 3_000);
        if (done2) {
            t2.join();
            j2 = true;
        }
        try std.testing.expect(done);
        try std.testing.expect(done2);
        try std.testing.expectEqual(@as(?anyerror, null), w1.err);
        try std.testing.expectEqual(@as(?anyerror, null), w2.err);
        try std.testing.expect(!w1.info.stopped_by_peer);
        try std.testing.expect(!w2.info.stopped_by_peer);
        try std.testing.expectEqual(@as(u64, 0), w1.info.code);
        try std.testing.expectEqual(@as(u64, 0), w2.info.code);
    }
}

test "picoend Q14: a reused send slot gives the old handle the old stream's answer, never the next stream's" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xA7, 0xA8, "iroh-picoend-q14", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    const a_ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(a_send.impl));
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("old-acked");
    try a_send.finish(&cw);
    var rbuf: [32]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [9]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);
    const info_a0 = try a_send.stopped();
    try std.testing.expect(!info_a0.stopped_by_peer);

    // The reclaim sweep releases the acknowledged slot to the free list.
    var spins: usize = 0;
    while (spins < 3_000 and stream_mod.loopSendSlot(s.client_ep, a_send.impl) != null) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(stream_mod.loopSendSlot(s.client_ep, a_send.impl) == null);

    // The next stream takes the same slot (free-list head).
    const bi_b = try s.client_conn.openBi();
    const b_ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(bi_b.send.impl));
    try std.testing.expectEqual(a_ref.index, b_ref.index);
    try std.testing.expect(a_ref.gen != b_ref.gen);

    // B is stopped by the peer with its own code: a different answer.
    var cwbuf_b: [32]u8 = undefined;
    var cwb = bi_b.send.writer(cwbuf_b[0..]);
    try cwb.writer().writeAll("new");
    try cwb.flush();
    const sbi_b = try s.server_conn.acceptBi();
    var rbuf_b: [32]u8 = undefined;
    var srb = sbi_b.recv.reader(rbuf_b[0..]);
    var got_b: [3]u8 = undefined;
    try picoendQuietReadExact(srb.reader(), &got_b);
    try s.server_ep.testStopSendingWithCode(sbi_b.recv.impl, 4242);
    const info_b = try bi_b.send.stopped();
    try std.testing.expect(info_b.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 4242), info_b.code);
    // The old handle gets A's answer (acknowledged), not B's stop code.
    const info_a = try a_send.stopped();
    try std.testing.expect(!info_a.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info_a.code);
}

test "picoend Q15: a send slot whose end is not yet acknowledged is kept live and is not reused" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xA9, 0xAA, "iroh-picoend-q15", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    const a_ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(a_send.impl));
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("old-unacked");
    // All outgoing client datagrams are dropped until cleared: the FIN stays
    // unacknowledged.
    s.client_ep.testSetDropOutgoing(1_000_000);
    try a_send.finish(&cw);
    std.Io.sleep(io, .fromMilliseconds(100), .awake) catch {};

    // The sweep keeps the slot live until the FIN is acknowledged, so a new
    // stream does not take it.
    try std.testing.expect(stream_mod.loopSendSlot(s.client_ep, a_send.impl) != null);
    const bi_b = try s.client_conn.openBi();
    const b_ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(bi_b.send.impl));
    try std.testing.expect(a_ref.index != b_ref.index);

    // The old handle waits for its own acknowledgement once sends flow again.
    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) stop_thread.join();
    std.Io.sleep(io, .fromMilliseconds(100), .awake) catch {};
    try std.testing.expect(!run.done.load(.acquire));
    s.client_ep.testSetDropOutgoing(0);
    const done = picoendWaitDone(&run.done, 4_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(!run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), run.info.code);

    // B's own answer is its own.
    var cwbuf_b: [32]u8 = undefined;
    var cwb = bi_b.send.writer(cwbuf_b[0..]);
    try cwb.writer().writeAll("new");
    try cwb.flush();
    const sbi_b = try s.server_conn.acceptBi();
    var rbuf_b: [32]u8 = undefined;
    var srb = sbi_b.recv.reader(rbuf_b[0..]);
    var got_b: [3]u8 = undefined;
    try picoendQuietReadExact(srb.reader(), &got_b);
    try s.server_ep.testStopSendingWithCode(sbi_b.recv.impl, 555);
    const info_b = try bi_b.send.stopped();
    try std.testing.expect(info_b.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 555), info_b.code);
    const info_a = try a_send.stopped();
    try std.testing.expect(!info_a.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info_a.code);
}

/// Delivery barrier without a FIN: wait until the receiving side holds `want`
/// stream bytes in its queue.
fn picoendWaitReaderBytes(ep: *Endpoint, want: usize) !void {
    var spins: usize = 0;
    while (spins < 3_000) : (spins += 1) {
        if (ep.testSnapshot().buffered_bytes >= want) return;
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.TestExpectedReaderBytes;
}

// ── what came first counts: acknowledgement/stop then close, one batch ──────
// The client's loop pumps are held while the peer sends, so every datagram the
// peer sends stays in the client's socket buffer; the next pumpIncoming reads
// them all in ONE batch (acknowledgement or stop first, then the close). The
// send commands still pump their own outgoing data directly, so the client's
// data and FIN do go out while the hold is on.

test "picoend Q16: acknowledgement then close in one batch is success, for a waiting call, a later one and after reuse" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xB1, 0xB2, "iroh-picoend-q16", .{});
    defer {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    const a_ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(a_send.impl));

    // Hold the client's loop pumps before the client sends anything.
    s.client_ep.testSetFailClosePump(true);
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("ack-then-close");
    try a_send.finish(&cw);

    // Barrier: the peer holds every byte and the FIN (it has queued its ACK).
    try picoendWaitReaderBytesAndFin(s.server_ep, 14);

    // A call that is already waiting when the close arrives.
    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        stop_thread.join();
    };
    try picoendWaitParked(s.client_ep, 1);

    // The peer closes: its ACK and its CONNECTION_CLOSE are both in the
    // client's socket buffer when the hold is released, so one pumpIncoming
    // batch processes the acknowledgement first and the close second.
    s.server_conn.close();
    s.client_ep.testSetFailClosePump(false);

    const done = picoendWaitDone(&run.done, 5_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(!run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), run.info.code);

    // Called twice: the same kept answer after the connection is gone.
    const info2 = try a_send.stopped();
    try std.testing.expect(!info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info2.code);

    // The handle's place is used again: a new stream reuses the slot and the
    // old handle still gets its own answer (never NotConnected / the new one).
    var spins: usize = 0;
    while (spins < 3_000 and stream_mod.loopSendSlot(s.client_ep, a_send.impl) != null) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(stream_mod.loopSendSlot(s.client_ep, a_send.impl) == null);
    var s2 = try picoendQuietStreams(allocator, io, 0xB3, 0xB4, "iroh-picoend-q16-reuse", .{});
    defer {
        s2.client_conn.close();
        s2.server_conn.close();
        s2.client_ep.deinit();
        s2.server_ep.deinit();
    }
    // The send-slot table is process-wide and its free list is LIFO, so the
    // old place can come back on either of the new pair's two streams (the
    // client's openBi or the server's acceptBi), or on a later one: check
    // every place the pair holds.
    var reused = false;
    const pair_sends = [_]tr.SendStream{ s2.client_stream.send, s2.server_stream.send };
    for (pair_sends) |cand| {
        const ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(cand.impl));
        if (ref.index == a_ref.index) {
            try std.testing.expect(ref.gen != a_ref.gen);
            reused = true;
        }
    }
    var opened: usize = 0;
    while (!reused and opened < 64) : (opened += 1) {
        const bi = try s2.client_conn.openBi();
        const ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(bi.send.impl));
        if (ref.index == a_ref.index) {
            try std.testing.expect(ref.gen != a_ref.gen);
            reused = true;
        }
    }
    try std.testing.expect(reused);
    const info3 = try a_send.stopped();
    try std.testing.expect(!info3.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info3.code);
}

test "picoend Q16b: acknowledgement then close in one batch is success for a later call" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xB5, 0xB6, "iroh-picoend-q16b", .{});
    defer {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    s.client_ep.testSetFailClosePump(true);
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("later-ack-close");
    try a_send.finish(&cw);
    try picoendWaitReaderBytesAndFin(s.server_ep, 15);
    s.server_conn.close();
    s.client_ep.testSetFailClosePump(false);
    // Wait until the client has processed the close batch and released the
    // terminal send slot (its answer is kept as a tombstone).
    var spins: usize = 0;
    while (spins < 5_000 and stream_mod.loopSendSlot(s.client_ep, a_send.impl) != null) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(stream_mod.loopSendSlot(s.client_ep, a_send.impl) == null);
    // Called twice, no call was waiting while the batch was processed.
    const info1 = try a_send.stopped();
    try std.testing.expect(!info1.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info1.code);
    const info2 = try a_send.stopped();
    try std.testing.expect(!info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info2.code);
}

test "picoend Q17: stop then close in one batch gives the peer's code, for a waiting call and a later one" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xB7, 0xB8, "iroh-picoend-q17", .{});
    defer {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    s.client_ep.testSetFailClosePump(true);
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("stop-then-close");
    try cw.flush();
    try picoendWaitReaderBytes(s.server_ep, 15);

    // A call that is already waiting when the stop and the close arrive.
    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        stop_thread.join();
    };
    try picoendWaitParked(s.client_ep, 1);

    // Peer sends STOP_SENDING (code 321) and then closes; both datagrams sit
    // in the client's socket buffer until the hold is released (one batch).
    try s.server_ep.testStopSendingWithCode(s.server_stream.recv.impl, 321);
    s.server_conn.close();
    s.client_ep.testSetFailClosePump(false);

    const done = picoendWaitDone(&run.done, 5_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 321), run.info.code);

    // A later call, called twice: the peer's code, never the connection loss.
    const info2 = try a_send.stopped();
    try std.testing.expect(info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 321), info2.code);
    const info3 = try a_send.stopped();
    try std.testing.expect(info3.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 321), info3.code);
}

test "picoend Q17b: stop then close in one batch gives the peer's code for a later call" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xB9, 0xBA, "iroh-picoend-q17b", .{});
    defer {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    s.client_ep.testSetFailClosePump(true);
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("stop-later-close");
    try cw.flush();
    try picoendWaitReaderBytes(s.server_ep, 16);
    try s.server_ep.testStopSendingWithCode(s.server_stream.recv.impl, 777);
    s.server_conn.close();
    s.client_ep.testSetFailClosePump(false);
    var spins: usize = 0;
    while (spins < 5_000 and stream_mod.loopSendSlot(s.client_ep, a_send.impl) != null) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(stream_mod.loopSendSlot(s.client_ep, a_send.impl) == null);
    const info = try a_send.stopped();
    try std.testing.expect(info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 777), info.code);
    const info2 = try a_send.stopped();
    try std.testing.expect(info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 777), info2.code);
}

test "picoend Q18: close with the last byte and the end still unacknowledged is ConnectionLost" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xBB, 0xBC, "iroh-picoend-q18", .{});
    defer {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("abc");
    try cw.flush();
    // The peer acknowledges "abc"; then everything the client sends (the last
    // byte and the FIN) is dropped, so the end is never acknowledged.
    try picoendWaitReaderBytes(s.server_ep, 3);
    s.client_ep.testSetDropOutgoing(1_000_000);
    try cw.writer().writeAll("d");
    try a_send.finish(&cw);
    std.Io.sleep(io, .fromMilliseconds(50), .awake) catch {};

    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) {
        s.client_conn.close();
        stop_thread.join();
    };
    try picoendWaitParked(s.client_ep, 1);
    s.server_conn.close();
    const done = picoendWaitDone(&run.done, 5_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), run.err);
    try std.testing.expectError(error.ConnectionLost, a_send.stopped());
}

test "picoend Q29: a local close with the end unacknowledged and a parked stopped() asks C nothing about the freed connection" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xDD, 0xDE, "iroh-picoend-q29", .{});
    defer {
        s.client_ep.testSetDropOutgoing(0);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("abc");
    try cw.flush();
    try picoendWaitReaderBytes(s.server_ep, 3);
    // The end is never acknowledged: every outgoing datagram is dropped.
    s.client_ep.testSetDropOutgoing(1_000_000);
    try cw.writer().writeAll("d");
    try a_send.finish(&cw);
    std.Io.sleep(io, .fromMilliseconds(50), .awake) catch {};

    var waiter: PicoendBoundedStopped = .{};
    waiter.start(s.client_ep, a_send);
    try picoendWaitParked(s.client_ep, 1);
    // Local close while the FIN is unacknowledged: the native connection is
    // deleted, and the waiter sweep settles the parked stopped() from the
    // answer kept while the connection was alive (rule 1).
    s.client_conn.close();
    const result = waiter.wait(io, 5_000) catch return error.TestStoppedDidNotEndOnClose;
    try std.testing.expectError(error.ConnectionLost, result);
    try std.testing.expectError(error.ConnectionLost, a_send.stopped());
    try std.testing.expectEqual(@as(usize, 0), s.client_ep.test_c_questions_after_delete.load(.monotonic));
}

test "picoend Q30: more server connections than places, each with unread data, closed by the peer: the stream states go back" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE2} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-q30";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{ .max_connections = 2 });
    defer server_ep.deinit();
    const server_pub = server_key.public();

    // Fill the two server places with accepted, peer-closed connections whose
    // unread receive tails still belong to the application.
    var held: [2]struct { client: tr.Connection, server: tr.Connection } = undefined;
    defer for (held) |pair| {
        pair.client.close();
        pair.server.close();
    };
    for (0..2) |i| {
        const pair = try picoPairForTest(io, client_ep, server_ep, server_pub);
        held[i] = .{ .client = pair.client, .server = pair.server };
        const c_bi = try pair.client.openBi();
        var wbuf: [8]u8 = undefined;
        var w = c_bi.send.writer(wbuf[0..]);
        try w.writer().writeAll("a");
        try w.flush();
        _ = try pair.server.acceptBi();
        // The client closes; the server keeps the unread byte in its tail.
        pair.client.close();
        try waitConnectionClosedForTest(io, pair.server, 4000);
    }
    var tries: usize = 0;
    while (tries < 4000) : (tries += 1) {
        if (server_ep.fr3NativeCnxCountForTest() == 0) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const baseline = server_ep.streams.items.len;
    try std.testing.expectEqual(@as(usize, 2), baseline);
    server_ep.testResetCounters();

    // More connections than places: each new handshake reaches ready, the
    // server refuses the handoff (no place in its table), the peer sends data
    // and closes. Its stream states must be released and reclaimed like any
    // other dead connection's.
    var round: usize = 0;
    while (round < 3) : (round += 1) {
        const extra = try connectToPeerForTest(client_ep.transport(), server_pub, server_ep.localAddress());
        defer extra.close();
        const c_bi = try extra.openBi();
        var wbuf: [8]u8 = undefined;
        var w = c_bi.send.writer(wbuf[0..]);
        try w.writer().writeAll("z");
        try w.flush();
        // The unread stream reached the server (a state beyond the baseline).
        var saw = false;
        var spins: usize = 0;
        while (spins < 4000) : (spins += 1) {
            if (server_ep.streams.items.len > baseline) {
                saw = true;
                break;
            }
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(saw);
        extra.close();
        var settle: usize = 0;
        while (settle < 4000) : (settle += 1) {
            if (server_ep.streams.items.len <= baseline) break;
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expectEqual(baseline, server_ep.streams.items.len);
    }
    try std.testing.expect(server_ep.testSnapshot().capacity_rejects >= 1);
}

test "picoend Q31: a stop that C refuses (no STOP_SENDING frame allocated) still ends a parked read" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xE3, 0xE4, "iroh-picoend-q31", .{});
    defer {
        s.server_ep.testSetFailRecvStop(false);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    var read: PicoendReadThread = .{ .recv = s.server_stream.recv };
    const reader_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var joined = false;
    defer if (!joined) {
        s.server_conn.close();
        reader_thread.join();
    };
    try picoendWaitParked(s.server_ep, 1);
    // C cannot allocate the STOP_SENDING frame: the wire stop is refused, but
    // the local side is marked stopped first and the parked read ends.
    s.server_ep.testSetFailRecvStop(true);
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try s.server_stream.recv.stop();
    const done = picoendWaitDone(&read.done, 3_000);
    if (done) {
        reader_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    try std.testing.expect(took_ms < 1_000);
    try std.testing.expectEqual(@as(?anyerror, null), read.err);
    try std.testing.expectEqual(@as(usize, 0), read.n);
}

test "picoend Q32: a close publishes the read's reason before the unused flag" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xE5, 0xE6, "iroh-picoend-q32", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    var rbuf: [16]u8 = undefined;
    var cr = s.client_stream.recv.reader(rbuf[0..]);
    // First read times out: yesterday's reason is Timeout (3).
    s.client_stream.recv.setTimeout(150 * std.time.ns_per_ms);
    try std.testing.expectError(error.ReadFailed, cr.reader().readSliceShort(&rbuf));
    try std.testing.expectEqual(@as(?tr.Error, error.Timeout), s.client_stream.recv.pendingFailure());

    // Arm the probe: at the moment the close clears `used`, the reason must
    // already be the loss (2), never yesterday's timeout.
    s.client_ep.test_probe_reclaim_recv_unuse.store(true, .release);
    s.client_conn.close();
    try std.testing.expectEqual(@as(u8, 2), s.client_ep.test_reclaim_recv_kind_before_unuse.load(.acquire));

    // The next read reports the loss, not yesterday's timeout.
    try std.testing.expectError(error.ReadFailed, cr.reader().readSliceShort(&rbuf));
    try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), s.client_stream.recv.pendingFailure());
}

test "picoend Q33: a caller that pins a terminal send place before its release still gets the kept answer" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xE7, 0xE8, "iroh-picoend-q33", .{});
    defer {
        stream_mod.test_park_release_hook.reset();
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    // Arm the release park: the sweep stops just before the answer lock of
    // the slot's release, after its in-flight check.
    stream_mod.test_park_release_hook.reset();
    stream_mod.test_park_release_hook.enabled.store(true, .release);
    var wbuf: [32]u8 = undefined;
    var w = a_send.writer(wbuf[0..]);
    try w.writer().writeAll("y");
    try w.flush();
    try a_send.finish(&w);
    // Wait for the sweep to park in the release of this slot (its end was
    // acknowledged and no caller is in flight yet).
    var spins: usize = 0;
    while (spins < 3_000 and !stream_mod.test_park_release_hook.parked.load(.acquire)) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(stream_mod.test_park_release_hook.parked.load(.acquire));

    // A caller pins the slot and snapshots it as live in that window, then
    // queues its stopped() command (the loop is parked in the release).
    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var pinned: usize = 0;
    while (pinned < 3_000 and (stream_mod.sendSlotInflightForTest(a_send.impl) orelse 0) == 0) : (pinned += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect((stream_mod.sendSlotInflightForTest(a_send.impl) orelse 0) >= 1);
    std.Io.sleep(io, .fromMilliseconds(50), .awake) catch {};
    stream_mod.test_park_release_hook.release.store(true, .release);

    const done = picoendWaitDone(&run.done, 5_000);
    if (done) stop_thread.join();
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(!run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), run.info.code);
}

test "picoend Q19: a reader parked between its check and its read never sees the next stream's answer" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "iroh-picoend-q19";
    const ep = try Endpoint.init(allocator, io, key.SecretKey.fromBytes([_]u8{0xBD} ** 32), alpn);
    defer ep.deinit();

    // A's send slot: acknowledged, then released and reused by B.
    const a_send = stream_mod.allocSendSlot(io, ep, null, 100) orelse return error.OutOfMemory;
    const a_ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(a_send));
    stream_mod.loopSendSlot(ep, a_send).?.recordEnded(stream_mod.SendSlot.ended_acked, 0);
    stream_mod.releaseSendSlot(io, a_send);
    const b_send = stream_mod.allocSendSlot(io, ep, null, 200) orelse return error.OutOfMemory;
    defer stream_mod.releaseSendSlot(io, b_send);
    const b_ref = stream_mod.slot_token.decodeTokenValue(@intFromPtr(b_send));
    try std.testing.expectEqual(a_ref.index, b_ref.index);
    try std.testing.expect(a_ref.gen != b_ref.gen);
    const b_slot = stream_mod.loopSendSlot(ep, b_send).?;

    // Arm the park hook; a reader of the old handle A matches its kept
    // generation and parks before reading the kind/code, holding the lock.
    stream_mod.test_park_reader_hook.reset();
    stream_mod.test_park_reader_hook.enabled.store(true, .release);
    defer stream_mod.test_park_reader_hook.reset();

    const Reader = struct {
        send: *stream_mod.SendImpl,
        info: ?StoppedInfo = null,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            if (self.send.pubStopped()) |info| {
                self.info = info;
            } else |err| {
                self.err = err;
            }
            self.done.store(true, .release);
        }
    };
    var reader: Reader = .{ .send = a_send };
    const reader_thread = try std.Thread.spawn(.{}, Reader.run, .{&reader});
    var reader_joined = false;
    defer if (!reader_joined) {
        stream_mod.test_park_reader_hook.release.store(true, .release);
        reader_thread.join();
    };
    var spins: usize = 0;
    while (spins < 3_000 and !stream_mod.test_park_reader_hook.parked.load(.acquire)) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(stream_mod.test_park_reader_hook.parked.load(.acquire));

    // Use the slot again while the reader is parked: B records its own answer
    // (a peer stop with code 4242). With the answer lock the writer cannot run
    // until the reader has read A's answer; without it the writer finishes at
    // once and the reader takes B's answer for its own.
    const Writer = struct {
        slot: *stream_mod.SendSlot,
        done: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            self.slot.recordEnded(stream_mod.SendSlot.ended_peer_stopped, 4242);
            self.done.store(true, .release);
        }
    };
    var writer: Writer = .{ .slot = b_slot };
    const writer_thread = try std.Thread.spawn(.{}, Writer.run, .{&writer});
    var writer_joined = false;
    defer if (!writer_joined) writer_thread.join();
    var wait: usize = 0;
    while (wait < 300 and !writer.done.load(.acquire)) : (wait += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const raced = writer.done.load(.acquire);
    stream_mod.test_park_reader_hook.release.store(true, .release);
    reader_thread.join();
    reader_joined = true;
    writer_thread.join();
    writer_joined = true;
    try std.testing.expect(!raced);
    try std.testing.expectEqual(@as(?anyerror, null), reader.err);
    try std.testing.expect(reader.info != null);
    try std.testing.expect(!reader.info.?.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), reader.info.?.code);

    // B's own answer is B's; A's old handle still has A's kept answer.
    const b_info = try b_send.pubStopped();
    try std.testing.expect(b_info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 4242), b_info.code);
    const a_info = try a_send.pubStopped();
    try std.testing.expect(!a_info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), a_info.code);

    // A stale handle's timeout setter never writes the next stream's limit.
    b_slot.timeout_ns.store(stream_mod.timeout_inherit, .release);
    a_send.pubSetTimeout(150 * std.time.ns_per_ms);
    try std.testing.expectEqual(stream_mod.timeout_inherit, b_slot.timeout_ns.load(.acquire));
}

// ── B2: peer stop after our FIN was sent, unacknowledged ────────────────────
// The last flight (a byte and the FIN) is handed to picoquic while every
// outgoing client datagram is dropped: the FIN is sent and never
// acknowledged. A STOP_SENDING that arrives in that state is delivered by our
// picoquic copy; the wrapper records the peer's code, sends no RESET_STREAM
// and the FIN may still be retransmitted. A stop after the FIN was
// acknowledged stays ignored, and a hostile peer's stops for a stream long
// gone or never opened never touch a handle's answer.

/// Wait until the endpoint's loop has completed at least `rounds` more loop
/// rounds (a round drains the inbox and runs the pumps; after a `finish()`
/// returned, one more round has run `pumpOutgoing` over the queued FIN).
fn picoendWaitLoopRounds(ep: *Endpoint, rounds: usize) !void {
    const target = loopRoundsForTest(ep) + rounds;
    var spins: usize = 0;
    while (spins < 3_000) : (spins += 1) {
        if (loopRoundsForTest(ep) >= target) return;
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.TestExpectedLoopRounds;
}

/// Delivery barrier for a peer-sent control frame on the same connection:
/// write one probe byte on the peer's send half and wait until the client
/// holds it. The probe travels after the frame, so the frame was processed
/// when the byte is buffered.
fn picoendPeerProbe(client_ep: *Endpoint, peer_send: tr.SendStream, base: usize) !void {
    var wbuf: [8]u8 = undefined;
    var w = peer_send.writer(wbuf[0..]);
    try w.writer().writeAll("p");
    try w.flush();
    var spins: usize = 0;
    while (spins < 3_000) : (spins += 1) {
        if (client_ep.testSnapshot().buffered_bytes > base) return;
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.TestExpectedProbeByte;
}

/// Wait until picoquic's sack list covers every queued byte and the FIN of
/// `stream_id` on `conn`: the retransmitted last flight was acknowledged. A
/// peer that sent STOP_SENDING suppresses the app's stream-data callback
/// (frames.c picoquic_stream_data_chunk_callback: `!stop_sending_requested`),
/// so the receiver's Zig queue never sees the bytes even though picoquic
/// receives and acknowledges them; the sender's acknowledgement is the
/// observable that the FIN still retransmits.
fn picoendWaitSendAcked(ep: *Endpoint, conn: tr.Connection, stream_id: u64) !void {
    var spins: usize = 0;
    while (spins < 3_000) : (spins += 1) {
        if (ep.streamSendAckedForTest(conn, stream_id)) return;
        std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.TestExpectedSendAcked;
}

/// Client sends "abc" (delivered and buffered by the peer), then the last
/// flight ("d" + FIN) is dropped on the wire: FIN sent, never acknowledged.
fn picoendHoldLastFlight(s: *PicoendQuietStreams, cwbuf: []u8) !void {
    const a_send = s.client_stream.send;
    var cw = a_send.writer(cwbuf);
    try cw.writer().writeAll("abc");
    try cw.flush();
    try picoendWaitReaderBytes(s.server_ep, 3);
    s.client_ep.testSetDropOutgoing(1_000_000);
    try cw.writer().writeAll("d");
    try a_send.finish(&cw);
    try picoendWaitLoopRounds(s.client_ep, 2);
}

test "picoend Q20: peer stop after the FIN was sent but not acknowledged gives code 0 to a waiting and a later stopped()" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xC1, 0xC2, "iroh-picoend-q20", .{});
    defer {
        s.client_ep.testSetDropOutgoing(0);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    var cwbuf: [32]u8 = undefined;
    try picoendHoldLastFlight(&s, cwbuf[0..]);

    // A call already waiting when the peer's STOP_SENDING arrives.
    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) {
        s.client_ep.testSetDropOutgoing(0);
        s.client_conn.close();
        stop_thread.join();
    };
    try picoendWaitParked(s.client_ep, 1);

    try s.server_ep.testStopSendingWithCode(s.server_stream.recv.impl, 0);
    const done = picoendWaitDone(&run.done, 5_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), run.info.code);

    // A later call, twice: the same peer code, never the loss.
    const info2 = try a_send.stopped();
    try std.testing.expect(info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info2.code);
    const info3 = try a_send.stopped();
    try std.testing.expect(info3.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info3.code);

    // No RESET_STREAM follows the stop, and the FIN still retransmits once
    // the loss clears: the retransmitted last flight is acknowledged. The
    // stopped peer does not deliver the bytes to its app (picoquic suppresses
    // the stream-data callback once it sent STOP_SENDING), so the sender's
    // acknowledgement is the observable.
    s.client_ep.testSetDropOutgoing(0);
    try picoendWaitSendAcked(s.client_ep, s.client_conn, 0);
    try std.testing.expect(!s.server_conn.impl.pubRecvResetObservedForTest(s.server_conn.generation, s.server_conn.slot_index));
}

test "picoend Q20b: peer stop after the FIN was sent but not acknowledged gives its non-zero code to a waiting and a later stopped()" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xC9, 0xCA, "iroh-picoend-q20b", .{});
    defer {
        s.client_ep.testSetDropOutgoing(0);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    var cwbuf: [32]u8 = undefined;
    try picoendHoldLastFlight(&s, cwbuf[0..]);

    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) {
        s.client_ep.testSetDropOutgoing(0);
        s.client_conn.close();
        stop_thread.join();
    };
    try picoendWaitParked(s.client_ep, 1);

    try s.server_ep.testStopSendingWithCode(s.server_stream.recv.impl, 42);
    const done = picoendWaitDone(&run.done, 5_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 42), run.info.code);

    const info2 = try a_send.stopped();
    try std.testing.expect(info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 42), info2.code);
    const info3 = try a_send.stopped();
    try std.testing.expect(info3.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 42), info3.code);
}

test "picoend Q21: a peer stop after the FIN was acknowledged stays acknowledged" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xC3, 0xC4, "iroh-picoend-q21", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("done");
    try a_send.finish(&cw);
    try picoendWaitReaderBytesAndFin(s.server_ep, 4);

    // The waiting call answers "acknowledged" once the peer's ACK arrives.
    var run: PicoendStoppedRun = .{ .send = a_send };
    const stop_thread = try std.Thread.spawn(.{}, PicoendStoppedRun.run, .{&run});
    var joined = false;
    defer if (!joined) {
        s.client_conn.close();
        stop_thread.join();
    };
    const done = picoendWaitDone(&run.done, 5_000);
    if (done) {
        stop_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, null), run.err);
    try std.testing.expect(!run.info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), run.info.code);

    // The peer now sends STOP_SENDING for the stream whose FIN it already
    // acknowledged: picoquic ignores it, so the answer stays acknowledged and
    // the handle gains neither a peer stop nor a reset code.
    const base = s.client_ep.testSnapshot().buffered_bytes;
    try s.server_ep.testStopSendingWithCode(s.server_stream.recv.impl, 4242);
    try picoendPeerProbe(s.client_ep, s.server_stream.send, base);
    const info = try a_send.stopped();
    try std.testing.expect(!info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info.code);
    try std.testing.expectEqual(@as(?tr.Error, null), a_send.pendingFailure());
    try std.testing.expectEqual(@as(?u64, null), a_send.resetCode());
    try std.testing.expect(!s.server_conn.impl.pubRecvResetObservedForTest(s.server_conn.generation, s.server_conn.slot_index));
}

test "picoend Q22: a peer stop for a stream long gone leaves the kept answer and the connection alone" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xC5, 0xC6, "iroh-picoend-q22", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    a_send.setTimeout(5 * std.time.ns_per_s);
    s.server_stream.send.setTimeout(5 * std.time.ns_per_s);

    // Complete stream A in both directions: client "done"+FIN, the peer reads
    // it to EOF, peer "bye"+FIN, the client reads it to EOF; both FINs are
    // acknowledged, so both stream nodes are closed and deleted.
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("done");
    try a_send.finish(&cw);
    {
        var rbuf: [16]u8 = undefined;
        var sr = s.server_stream.recv.reader(rbuf[0..]);
        var tmp: [16]u8 = undefined;
        while (true) {
            const n = try sr.reader().readSliceShort(&tmp);
            if (n == 0) break;
        }
    }
    {
        var swbuf: [32]u8 = undefined;
        var sw = s.server_stream.send.writer(swbuf[0..]);
        try sw.writer().writeAll("bye");
        try s.server_stream.send.finish(&sw);
    }
    {
        var crbuf: [16]u8 = undefined;
        var cr = s.client_stream.recv.reader(crbuf[0..]);
        var tmp: [16]u8 = undefined;
        while (true) {
            const n = try cr.reader().readSliceShort(&tmp);
            if (n == 0) break;
        }
    }
    const a_info = try a_send.stopped();
    try std.testing.expect(!a_info.stopped_by_peer);
    const s_info = try s.server_stream.send.stopped();
    try std.testing.expect(!s_info.stopped_by_peer);
    try picoendWaitLoopRounds(s.client_ep, 2);

    // Stream B stays live to carry the hostile frame and the probe. The peer
    // only sees a client-opened stream once it carries data.
    const client_b = try s.client_conn.openBi();
    var bwbuf: [16]u8 = undefined;
    var bw = client_b.send.writer(bwbuf[0..]);
    try bw.writer().writeAll("live");
    try bw.flush();
    const server_b = try s.server_conn.acceptBi();

    const base = s.client_ep.testSnapshot().buffered_bytes;
    try s.server_ep.testStopSendingFrame(server_b.recv.impl, 0, 555);
    try picoendPeerProbe(s.client_ep, server_b.send, base);

    // The stop for the long-gone stream A changed nothing: the kept answer is
    // still "acknowledged", no reset code was recorded, no RESET_STREAM went
    // back, and the connection still carries stream B.
    const later = try a_send.stopped();
    try std.testing.expect(!later.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), later.code);
    // The old slot may already be reused by stream B (then a stale handle
    // reports NotConnected here); either way no failure or reset code was
    // recorded for this handle's generation.
    const later_pf = a_send.pendingFailure();
    try std.testing.expect(later_pf == null or later_pf.? == error.NotConnected);
    try std.testing.expectEqual(@as(?u64, null), a_send.resetCode());
    try std.testing.expect(!s.server_conn.impl.pubRecvResetObservedForTest(s.server_conn.generation, s.server_conn.slot_index));

    var brbuf: [16]u8 = undefined;
    var br = server_b.recv.reader(brbuf[0..]);
    var got: [4]u8 = undefined;
    try picoendQuietReadExact(br.reader(), &got);
    try std.testing.expectEqualStrings("live", &got);
}

test "picoend Q23: a peer stop for a stream we never opened touches no handle; a never-opened client stream only ends the connection" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xC7, 0xC8, "iroh-picoend-q23", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    a_send.setTimeout(5 * std.time.ns_per_s);
    var cwbuf: [32]u8 = undefined;
    var cw = a_send.writer(cwbuf[0..]);
    try cw.writer().writeAll("ok");
    try a_send.finish(&cw);
    try picoendWaitReaderBytesAndFin(s.server_ep, 2);
    const a_info = try a_send.stopped();
    try std.testing.expect(!a_info.stopped_by_peer);

    // Peer-initiated stream 1, opened by the peer but never seen by the
    // client: a raw STOP_SENDING for it finds no send slot on the client.
    const server_c = try s.server_conn.openBi();
    _ = server_c;
    const base = s.client_ep.testSnapshot().buffered_bytes;
    try s.server_ep.testStopSendingFrame(s.server_stream.recv.impl, 1, 777);
    try picoendPeerProbe(s.client_ep, s.server_stream.send, base);

    // A's kept answer is untouched and the connection still carries a new
    // client stream.
    const still = try a_send.stopped();
    try std.testing.expect(!still.stopped_by_peer);
    const still_pf = a_send.pendingFailure();
    try std.testing.expect(still_pf == null or still_pf.? == error.NotConnected);
    try std.testing.expectEqual(@as(?u64, null), a_send.resetCode());

    const client_b = try s.client_conn.openBi();
    var bwbuf: [16]u8 = undefined;
    var bw = client_b.send.writer(bwbuf[0..]);
    try bw.writer().writeAll("hi");
    try bw.flush();
    const server_b = try s.server_conn.acceptBi();
    var brbuf: [16]u8 = undefined;
    var br = server_b.recv.reader(brbuf[0..]);
    var got: [2]u8 = undefined;
    try picoendQuietReadExact(br.reader(), &got);
    try std.testing.expectEqualStrings("hi", &got);

    // A stop for a client-initiated stream id we never opened (stream 8, the
    // next client bidi id after 0 and 4): picoquic itself treats it as a
    // protocol error and ends the connection; the kept answer of A stays the
    // kept answer and the open handle reports the loss, never the peer code.
    try s.server_ep.testStopSendingFrame(server_b.recv.impl, 8, 999);
    client_b.send.setTimeout(5 * std.time.ns_per_s);
    const b_stopped = client_b.send.stopped();
    try std.testing.expectError(error.ConnectionLost, b_stopped);
    const after_loss = try a_send.stopped();
    try std.testing.expect(!after_loss.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), after_loss.code);
}

test "picoend Q24: stops again and again keep the first code and send no RESET_STREAM" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xCB, 0xCC, "iroh-picoend-q24", .{});
    defer {
        s.client_ep.testSetDropOutgoing(0);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const a_send = s.client_stream.send;
    a_send.setTimeout(5 * std.time.ns_per_s);
    var cwbuf: [32]u8 = undefined;
    try picoendHoldLastFlight(&s, cwbuf[0..]);

    // Three raw stops for the same stream with different codes.
    const base = s.client_ep.testSnapshot().buffered_bytes;
    try s.server_ep.testStopSendingFrame(s.server_stream.recv.impl, 0, 111);
    try s.server_ep.testStopSendingFrame(s.server_stream.recv.impl, 0, 222);
    try s.server_ep.testStopSendingFrame(s.server_stream.recv.impl, 0, 333);
    try picoendPeerProbe(s.client_ep, s.server_stream.send, base);
    const info = try a_send.stopped();
    try std.testing.expect(info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 111), info.code);

    // Again after the first was processed: still the first code.
    const base2 = s.client_ep.testSnapshot().buffered_bytes;
    try s.server_ep.testStopSendingFrame(s.server_stream.recv.impl, 0, 444);
    try picoendPeerProbe(s.client_ep, s.server_stream.send, base2);
    const info2 = try a_send.stopped();
    try std.testing.expect(info2.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 111), info2.code);

    // The FIN still retransmits once the loss clears, and no RESET_STREAM
    // followed the stops. The stopped peer's app sees none of it (picoquic
    // suppresses the stream-data callback after STOP_SENDING), so the
    // sender's acknowledgement is the observable.
    s.client_ep.testSetDropOutgoing(0);
    try picoendWaitSendAcked(s.client_ep, s.client_conn, 0);
    try std.testing.expect(!s.server_conn.impl.pubRecvResetObservedForTest(s.server_conn.generation, s.server_conn.slot_index));
}

// ── B7: the read reason after the connection is gone ────────────────────────
// A read that timed out says Timeout while the stream lives; once the
// connection is gone the next read says so (ConnectionLost), never the old
// timeout. A peer reset recorded before the loss stays the answer.

test "picoend Q25: after a read timed out, a connection close makes the next read report the loss" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xCD, 0xCE, "iroh-picoend-q25", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    var rbuf: [16]u8 = undefined;
    var cr = s.client_stream.recv.reader(rbuf[0..]);

    // First read times out; no read is parked when the connection closes.
    s.client_stream.recv.setTimeout(150 * std.time.ns_per_ms);
    try std.testing.expectError(error.ReadFailed, cr.reader().readSliceShort(&rbuf));
    try std.testing.expectEqual(@as(?tr.Error, error.Timeout), s.client_stream.recv.pendingFailure());

    // Close the connection and wait until the close has been processed (the
    // stream's recv slot left the live table).
    s.client_conn.close();
    var spins: usize = 0;
    while (spins < 3_000 and stream_mod.loopRecvSlot(s.client_ep, s.client_stream.recv.impl) != null) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(stream_mod.loopRecvSlot(s.client_ep, s.client_stream.recv.impl) == null);

    // The next read reports the loss, not yesterday's timeout.
    try std.testing.expectError(error.ReadFailed, cr.reader().readSliceShort(&rbuf));
    try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), s.client_stream.recv.pendingFailure());
}

test "picoend Q25b: a peer reset recorded before a close stays the reset for a parked read" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xCF, 0xD0, "iroh-picoend-q25b", .{});
    defer {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const ReadRun = struct {
        recv: tr.RecvStream,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            var buf: [16]u8 = undefined;
            var r = self.recv.reader(buf[0..]);
            if (r.reader().readSliceShort(&buf)) |_| {} else |err| {
                self.err = err;
            }
            self.done.store(true, .release);
        }
    };
    var run: ReadRun = .{ .recv = s.client_stream.recv };
    const read_thread = try std.Thread.spawn(.{}, ReadRun.run, .{&run});
    var joined = false;
    defer if (!joined) {
        s.client_ep.testSetFailClosePump(false);
        s.client_conn.close();
        read_thread.join();
    };
    try picoendWaitParked(s.client_ep, 1);

    // Hold the client's pumps: the peer resets its send half and closes, and
    // both datagrams are processed in ONE batch (reset first, then the close).
    s.client_ep.testSetFailClosePump(true);
    s.server_stream.send.resetWithCode(0x2A);
    s.server_conn.close();
    s.client_ep.testSetFailClosePump(false);
    const done = picoendWaitDone(&run.done, 5_000);
    if (done) {
        read_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), run.err);
    // The reset that came first stays the answer; the close does not hide it.
    try std.testing.expectEqual(@as(?tr.Error, error.StreamReset), s.client_stream.recv.pendingFailure());
    try std.testing.expectEqual(@as(?u64, 0x2A), s.client_stream.recv.resetCode());
}

test "picoend Q26: an accept without a limit ends with ConnectionLost when the connection dies and memory is short" {
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD2} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-q26";
    var server_fa = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    const client_ep = try Endpoint.init(std.testing.allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(server_fa.allocator(), io, server_key, alpn);
    var server_deinited = false;
    defer if (!server_deinited) server_ep.deinit();

    // The real capacity of the death-note list, not a guessed one: the list is
    // pre-reserved for 16 entries, and the allocator's growth rounds that up.
    // Enough connections are made that one note each exceeds both that list
    // and the fixed inline fallback list, so without the reservation at least
    // one death note is dropped and its parked accept never ends.
    const base_capacity = server_ep.dead_cnxs_pending.capacity;
    const n_conns = base_capacity + max_missed_dead_cnxs + 1;
    const clients = try std.testing.allocator.alloc(tr.Connection, n_conns);
    defer std.testing.allocator.free(clients);
    const servers = try std.testing.allocator.alloc(tr.Connection, n_conns);
    defer std.testing.allocator.free(servers);
    var made: usize = 0;
    errdefer for (clients[0..made]) |conn_i| conn_i.close();
    for (0..n_conns) |i| {
        var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
        clients[i] = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
        made = i + 1;
        servers[i] = try accept_future.await(io);
    }
    var closed_clients = false;
    defer {
        if (!closed_clients) {
            for (clients[0..made]) |conn_i| conn_i.close();
        }
    }
    // The reservation made when each connection was made has room for two
    // notes per connection (application close, then disconnected close).
    const reserved_capacity = server_ep.dead_cnxs_pending.capacity;
    std.debug.print("PICOEND-Q26 base_capacity={d} n_conns={d} reserved_capacity={d}\n", .{ base_capacity, n_conns, reserved_capacity });

    // A parked acceptBi with no limit on the first accepted connection.
    var acc: PicoendAcceptRun = .{ .conn = servers[0] };
    const acc_thread = try std.Thread.spawn(.{}, PicoendAcceptRun.run, .{&acc});
    var acc_joined = false;
    defer if (!acc_joined) {
        if (!server_deinited) {
            server_ep.deinit();
            server_deinited = true;
        }
        acc_thread.join();
    };
    try picoendWaitParked(server_ep, 1);

    // Hold the server's pumps so every close lands in one pump batch, and let
    // the server's allocator fail the next allocation AND the next remap (the
    // list growth goes through remap first, then alloc).
    server_ep.testSetFailClosePump(true);
    server_fa.fail_index = server_fa.alloc_index;
    server_fa.resize_fail_index = server_fa.resize_index;
    for (1..n_conns) |i| clients[i].close();
    clients[0].close();
    closed_clients = true;
    // Every close comes from the one client socket, so the server's socket
    // holds them in order; let the client loop send them all before the
    // server pumps its one batch.
    std.Io.sleep(io, .fromMilliseconds(200), .awake) catch {};
    server_ep.testSetFailClosePump(false);

    const done = picoendWaitDone(&acc.done, 5_000);
    const induced_failure = server_fa.has_induced_failure;
    server_fa.fail_index = std.math.maxInt(usize);
    server_fa.resize_fail_index = std.math.maxInt(usize);
    std.debug.print("PICOEND-Q26 induced_failure={}\n", .{induced_failure});
    if (!done) {
        // The accept is still parked: release it for cleanup, then fail below.
        if (!server_deinited) {
            server_ep.deinit();
            server_deinited = true;
        }
        acc_thread.join();
        acc_joined = true;
    } else {
        acc_thread.join();
        acc_joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), acc.err);
    // The reserved room was enough: no allocation was needed for the notes.
    try std.testing.expect(!induced_failure);
}

// ── overflow: deadlines and limit conversions saturate ──────────────────────
// A wait limit at its largest value (u64 max for an endpoint option, i64 max
// for a program-set limit) must stay a far-future deadline: `now + timeout`
// saturates instead of wrapping into the past, so the wait does not end at
// once. Without the saturating add the Debug build panics on the integer
// overflow in the accept/read command.

test "picoend Q27: the largest endpoint wait limits saturate and do not time out at once" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD4} ** 32);
    const alpn: [:0]const u8 = "iroh-picoend-q27";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .handshake_timeout_us = std.math.maxInt(u64),
        .stream_fin_timeout_us = std.math.maxInt(u64),
    });
    defer server_ep.deinit();

    // The accept waiter's deadline is now + handshake_timeout_us.
    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{ .id = server_key.public(), .addrs = &.{.{ .ip = server_ep.localAddress() }} });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    const stream = try client_conn.openBi();
    var cwbuf: [16]u8 = undefined;
    var cw = stream.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cw.flush();
    const server_stream = try server_conn.acceptBi();
    var rbuf: [16]u8 = undefined;
    var sr = server_stream.recv.reader(rbuf[0..]);
    var one: [1]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &one);

    // A read with the endpoint's largest default limit: now +
    // stream_fin_timeout_us saturates to no_deadline, so the read stays parked
    // (it does not wrap into the past and fail at once).
    var read: PicoendReadThread = .{ .recv = server_stream.recv };
    const read_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var joined = false;
    defer if (!joined) {
        client_conn.close();
        read_thread.join();
    };
    try picoendWaitParked(server_ep, 1);
    std.Io.sleep(io, .fromMilliseconds(150), .awake) catch {};
    try std.testing.expect(!read.done.load(.acquire));

    // The connection loss still ends it.
    client_conn.close();
    const done = picoendWaitDone(&read.done, 5_000);
    if (done) {
        read_thread.join();
        joined = true;
    }
    try std.testing.expect(done);
    try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read.err);
    try std.testing.expectEqual(@as(?tr.Error, error.ConnectionLost), server_stream.recv.pendingFailure());
}

test "picoend Q28: the largest program-set wait limits (i64 max) do not overflow" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xD5, 0xD6, "iroh-picoend-q28", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    const max_ns = std.math.maxInt(i64);

    // A read limit of maxInt(i64) nanoseconds: the converted microseconds plus
    // now stay a far-future deadline, so the read waits (no immediate Timeout
    // from a wrapped sum).
    s.server_stream.recv.setTimeout(max_ns);
    var read: PicoendReadThread = .{ .recv = s.server_stream.recv };
    const read_thread = try std.Thread.spawn(.{}, PicoendReadThread.run, .{&read});
    var joined = false;
    defer if (!joined) {
        s.client_conn.close();
        read_thread.join();
    };
    try picoendWaitParked(s.server_ep, 1);
    std.Io.sleep(io, .fromMilliseconds(150), .awake) catch {};
    try std.testing.expect(!read.done.load(.acquire));

    // A stream-accept limit of maxInt(i64) nanoseconds waits too.
    s.server_conn.setAcceptTimeout(max_ns);
    var acc: PicoendAcceptRun = .{ .conn = s.server_conn };
    const acc_thread = try std.Thread.spawn(.{}, PicoendAcceptRun.run, .{&acc});
    var acc_joined = false;
    defer if (!acc_joined) {
        s.client_conn.close();
        acc_thread.join();
    };
    try picoendWaitParked(s.server_ep, 2);
    std.Io.sleep(io, .fromMilliseconds(150), .awake) catch {};
    try std.testing.expect(!acc.done.load(.acquire));

    // A new stream from the client ends the accept; the connection loss ends
    // the read.
    const second = try s.client_conn.openBi();
    var wbuf: [16]u8 = undefined;
    var w = second.send.writer(wbuf[0..]);
    try w.writer().writeAll("y");
    try w.flush();
    const acc_done = picoendWaitDone(&acc.done, 5_000);
    if (acc_done) {
        acc_thread.join();
        acc_joined = true;
    }
    try std.testing.expect(acc_done);
    try std.testing.expectEqual(@as(?anyerror, null), acc.err);
    try std.testing.expect(acc.stream != null);

    s.client_conn.close();
    const read_done = picoendWaitDone(&read.done, 5_000);
    if (read_done) {
        read_thread.join();
        joined = true;
    }
    try std.testing.expect(read_done);
    try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read.err);
}

/// frames.c `picoquic_process_ack_of_observed_address_frame` — declared here
/// because it lives in `picoquic_internal.h`, which the Zig binding does not
/// translate. The acknowledgement walk hands it the start of the frame and
/// the length of the frame-type varint; `path_x` may be NULL (the path is
/// gone when the receipt arrives).
extern fn picoquic_process_ack_of_observed_address_frame(
    path_x: ?*anyopaque,
    bytes: [*]const u8,
    bytes_max: usize,
    ftype: u64,
    l_ftype: usize,
    consumed: *usize,
) callconv(.c) c_int;

test "picoend Q34: the ack of an OBSERVED_ADDRESS frame consumes the whole frame, so the STREAM frame after it is reached" {
    const addr4 = [_]u8{ 127, 0, 0, 1 };
    const addr6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    // Sequence numbers of 1, 2 and 8 bytes (RFC 9000 varint lengths).
    const seqs = [_]u64{ 1, 0x1234, 0x1234_5678_9abc };
    const kinds = [_]struct { ftype: u64, addr: []const u8 }{
        .{ .ftype = 0x9f81a6, .addr = &addr4 }, // OBSERVED_ADDRESS v4
        .{ .ftype = 0x9f81a7, .addr = &addr6 }, // OBSERVED_ADDRESS v6
    };
    for (kinds) |kind| {
        for (seqs) |seq| {
            var frame: [64]u8 = undefined;
            var n: usize = 0;
            n += encodeTestQuicVarint(frame[n..], kind.ftype);
            const l_ftype = n;
            n += encodeTestQuicVarint(frame[n..], seq);
            @memcpy(frame[n..][0..kind.addr.len], kind.addr);
            n += kind.addr.len;
            frame[n] = 0x12;
            frame[n + 1] = 0x34;
            n += 2;
            const frame_len = n;
            // The STREAM frame that follows in the same packet (type 0x0a,
            // stream id 0, length 1, one byte).
            frame[n] = 0x0a;
            frame[n + 1] = 0x00;
            frame[n + 2] = 0x01;
            frame[n + 3] = 0x61;
            n += 4;

            var consumed: usize = 0;
            // A gone path (NULL): the receipt can arrive after the path is gone.
            const ret = picoquic_process_ack_of_observed_address_frame(null, frame[0..n].ptr, n, kind.ftype, l_ftype, &consumed);
            try std.testing.expectEqual(@as(c_int, 0), ret);
            try std.testing.expectEqual(frame_len, consumed);
        }
    }
}

test "picoend Q35: stopped() ends when an OBSERVED_ADDRESS frame and the stream data share one packet" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var s = try picoendQuietStreams(allocator, io, 0xA5, 0xA6, "iroh-picoend-q35", .{});
    defer {
        s.client_conn.close();
        s.server_conn.close();
        s.client_ep.deinit();
        s.server_ep.deinit();
    }
    // One client packet: an OBSERVED_ADDRESS frame, then the stream data.
    try s.client_ep.testObservedAddressFrame(s.client_stream.send.impl, "obs-shared", 0x9f81a6, 1, &[_]u8{ 127, 0, 0, 1 }, 0x1234);
    var cwbuf: [16]u8 = undefined;
    var cw = s.client_stream.send.writer(cwbuf[0..]);
    try s.client_stream.send.finish(&cw);
    // The peer receives every byte and the end.
    var rbuf: [32]u8 = undefined;
    var sr = s.server_stream.recv.reader(rbuf[0..]);
    var got: [10]u8 = undefined;
    try picoendQuietReadExact(sr.reader(), &got);
    try std.testing.expectEqualStrings("obs-shared", &got);
    // stopped() ends: the acknowledgement covers every byte and the end.
    s.client_stream.send.setTimeout(3 * std.time.ns_per_s);
    const info = try s.client_stream.send.stopped();
    try std.testing.expect(!info.stopped_by_peer);
    try std.testing.expectEqual(@as(u64, 0), info.code);
}

/// `picoquic_packet_t` (picoquic_internal.h:329) as the acknowledgement walk
/// reads it. The Zig binding does not translate the internal header, and
/// translate-c demotes a struct with bitfields to opaque, so the test mirrors
/// the frozen C layout here. The C tree is pinned by build.zig; a layout drift
/// makes the walk miss the STREAM frame and the test fails. The 13 one-bit
/// fields pack into 2 bytes (clang places the next byte-aligned field right
/// after the last used bit), so `bytes` starts at 186.
const PicoquicSplayNode = extern struct {
    parent: ?*anyopaque,
    left: ?*anyopaque,
    right: ?*anyopaque,
};

const PicoquicPacket = extern struct {
    packet_next: ?*PicoquicPacket,
    packet_previous: ?*PicoquicPacket,
    send_path: ?*anyopaque,
    queue_data_repeat_node: PicoquicSplayNode,
    sequence_number: u64,
    send_time: u64,
    delivered_prior: u64,
    delivered_time_prior: u64,
    delivered_sent_prior: u64,
    lost_prior: u64,
    inflight_prior: u64,
    data_repeat_frame: usize,
    data_repeat_index: usize,
    data_repeat_priority: u64,
    data_repeat_stream_id: u64,
    data_repeat_stream_offset: u64,
    data_repeat_stream_data_length: usize,
    length: usize,
    checksum_overhead: usize,
    offset: usize,
    ptype: c_int,
    pc: c_int,
    flags: u16,
    bytes: [c.PICOQUIC_MAX_PACKET_SIZE]u8,
};

/// frames.c `picoquic_create_missing_streams` — declared here because it lives
/// in `picoquic_internal.h` (the Q34 pattern). On a server-initiated
/// unidirectional stream (`is_remote = 1`) its send direction is already
/// finished (`fin_sent = 1`), so its sack list is observable through
/// `iroh_picoquic_stream_send_acked`.
extern fn picoquic_create_missing_streams(
    cnx: *c.picoquic_cnx_t,
    stream_id: u64,
    is_remote: c_int,
) callconv(.c) ?*anyopaque;

/// frames.c `picoquic_process_ack_of_frames` — the real acknowledgement walk
/// of a sent packet, declared directly as Q34 declares its helper.
extern fn picoquic_process_ack_of_frames(
    cnx: *c.picoquic_cnx_t,
    p: *anyopaque,
    is_spurious: c_int,
) callconv(.c) void;

test "picoend Q36: the ack walk reaches the STREAM frame after a MAX_PATH_ID, PATHS_BLOCKED or PATH_CID_BLOCKED frame" {
    comptime {
        if (@sizeOf(PicoquicPacket) != 1728) @compileError("picoquic_packet_t layout changed");
        if (@offsetOf(PicoquicPacket, "send_path") != 16) @compileError("picoquic_packet_t layout changed");
        if (@offsetOf(PicoquicPacket, "length") != 152) @compileError("picoquic_packet_t layout changed");
        if (@offsetOf(PicoquicPacket, "offset") != 168) @compileError("picoquic_packet_t layout changed");
        if (@offsetOf(PicoquicPacket, "ptype") != 176) @compileError("picoquic_packet_t layout changed");
        if (@offsetOf(PicoquicPacket, "pc") != 180) @compileError("picoquic_packet_t layout changed");
        if (@offsetOf(PicoquicPacket, "bytes") != 186) @compileError("picoquic_packet_t layout changed");
    }
    var reset_seed = [_]u8{0} ** c.PICOQUIC_RESET_SECRET_SIZE;
    const quic = c.picoquic_create(
        8,
        null,
        null,
        null,
        "iroh-picoend-q36",
        null,
        null,
        null,
        null,
        &reset_seed,
        c.picoquic_current_time(),
        null,
        null,
        null,
        0,
    ) orelse return error.PicoquicCreateFailed;
    defer c.picoquic_free(quic);
    const zero_cid: c.picoquic_connection_id_t = .{ .id = [_]u8{0} ** 20, .id_len = 0 };
    const cnx = c.picoquic_create_cnx(
        quic,
        zero_cid,
        zero_cid,
        null,
        c.picoquic_current_time(),
        c.PICOQUIC_V1_VERSION,
        null,
        "iroh-picoend-q36",
        1,
    ) orelse return error.PicoquicConnectionCreateFailed;

    // Values whose QUIC varints take 1, 2 and 8 bytes (RFC 9000 varint
    // lengths). 0x20 is also a frame type unknown to the walk, so a walk that
    // re-reads the body as a frame type fails there instead of reaching the
    // STREAM frame.
    const values = [_]u64{ 0x20, 0x1234, 0x1234_5678_9abc };
    const kinds = [_]struct { ftype: u64, two_varints: bool }{
        .{ .ftype = 0x3e7a, .two_varints = false }, // MAX_PATH_ID
        .{ .ftype = 0x3e7b, .two_varints = false }, // PATHS_BLOCKED
        .{ .ftype = 0x3e7c, .two_varints = true }, // PATH_CID_BLOCKED
    };
    var case_index: usize = 0;
    for (kinds) |kind| {
        for (values) |value| {
            // A server-initiated unidirectional stream per case: its send
            // direction is already finished (fin_sent = 1), so its sack list
            // is observable through iroh_picoquic_stream_send_acked.
            const stream_id: u64 = 3 + @as(u64, case_index) * 4;
            case_index += 1;
            const created = picoquic_create_missing_streams(cnx, stream_id, 1) orelse return error.StreamCreateFailed;
            _ = created;
            try std.testing.expectEqual(@as(c_int, 0), c.iroh_picoquic_stream_send_acked(cnx, stream_id));

            var frame: [64]u8 = undefined;
            var n: usize = 0;
            n += encodeTestQuicVarint(frame[n..], kind.ftype);
            n += encodeTestQuicVarint(frame[n..], value);
            if (kind.two_varints) n += encodeTestQuicVarint(frame[n..], value);
            // The STREAM frame after it: type 0x0a (STREAM, length present,
            // no offset, no FIN), stream id, length 1, one byte.
            frame[n] = 0x0a;
            n += 1;
            n += encodeTestQuicVarint(frame[n..], stream_id);
            n += encodeTestQuicVarint(frame[n..], 1);
            frame[n] = 0x61;
            n += 1;

            // One sent packet holding the multipath frame and then the STREAM
            // frame (a gone path: send_path is NULL).
            var pkt: PicoquicPacket = std.mem.zeroes(PicoquicPacket);
            pkt.ptype = c.picoquic_packet_1rtt_protected;
            pkt.pc = c.picoquic_packet_context_application;
            pkt.send_path = null;
            pkt.send_time = 0;
            pkt.offset = 0;
            pkt.length = n;
            @memcpy(pkt.bytes[0..n], frame[0..n]);

            // The real acknowledgement walk of the sent packet.
            picoquic_process_ack_of_frames(cnx, @ptrCast(&pkt), 0);

            // The STREAM frame's byte was recorded as received by the peer:
            // the stream's sack list covers it (the check behind `stopped()`).
            try std.testing.expect(c.iroh_picoquic_stream_send_acked(cnx, stream_id) != 0);
        }
    }
}

// picoquic public random generator shared state
// (projection-picoquic-public-random-step-oob): two endpoints in one process
// step the process-global generator from two loop threads. Each public
// operation is one locked step; without the lock the shared index is stepped
// past public_random_seed[15] (the index-16 OOB read at the final store, a
// bounds-check panic in this Debug test build) and the generator hands out
// torn values. The step itself has no guard on purpose: a guard hides a missing
// lock from this test.
test "pico-own-key: public random generator under two threads does not step past its array" {
    const Worker = struct {
        fn run(seed: u64, iterations: usize) void {
            var buf: [512]u8 = undefined;
            for (0..iterations) |i| {
                c.picoquic_public_random_seed_64(seed +% @as(u64, i), 1);
                c.picoquic_public_random(&buf, buf.len);
                _ = c.picoquic_public_random_64();
            }
        }
    };
    const t1 = try std.Thread.spawn(.{}, Worker.run, .{ @as(u64, 0x1234_5678), 100000 });
    const t2 = try std.Thread.spawn(.{}, Worker.run, .{ @as(u64, 0x9abc_def0), 100000 });
    t1.join();
    t2.join();

    // Deterministic reset retained: same seed -> same first word, and the
    // multi-word fill is the same sequence as two single steps.
    c.picoquic_public_random_seed_64(0xfeed_face, 1);
    const a = c.picoquic_public_random_64();
    c.picoquic_public_random_seed_64(0xfeed_face, 1);
    var filled: [16]u8 = undefined;
    c.picoquic_public_random(&filled, filled.len);
    const first = std.mem.readInt(u64, filled[0..8], .little);
    const second = std.mem.readInt(u64, filled[8..16], .little);
    c.picoquic_public_random_seed_64(0xfeed_face, 1);
    const b = c.picoquic_public_random_64();
    const c2 = c.picoquic_public_random_64();
    try std.testing.expectEqual(a, b);
    try std.testing.expectEqual(a, first);
    try std.testing.expectEqual(c2, second);
}

// picoquic locks, FR1 point 1: a context counts as live until the
// provider-backed teardown is done. The verify-certificate disposer runs inside
// picoquic_master_tlscontext_free; a second thread calls picoquic_tls_api_unload
// and picoquic_tls_api_init while it is running (the hook orders the threads;
// no sleep is used as proof). On the old code the count was released before the
// teardown, so unload cleared the provider tables under the disposer and the
// later init was a pthread_once no-op.
test "pico-own-key: a context being freed stays live until its teardown finishes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "iroh-pico-locks-teardown";

    c.picoquic_tls_api_init();

    const Hook = struct {
        var dummy_verify: c.ptls_verify_certificate_t = std.mem.zeroes(c.ptls_verify_certificate_t);
        var in_dispose: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
        var unload_done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
        var check_done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
        var tables_ok: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

        fn dispose(_: [*c]c.ptls_verify_certificate_t) callconv(.c) void {
            in_dispose.store(true, .release);
            var spins: usize = 0;
            while (!unload_done.load(.acquire)) {
                std.atomic.spinLoopHint();
                spins += 1;
                if (spins > 2_000_000_000) break;
            }
            // Checked while the context is still being torn down and before
            // the other thread re-runs init: unload must have been refused.
            tables_ok.store(c.picoquic_get_aes128gcm_sha256_v(0) != null, .release);
            check_done.store(true, .release);
        }
    };

    const CreateJob = struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        k: key.SecretKey,
        alpn: [:0]const u8,
        ep: ?*Endpoint = null,
        err: ?anyerror = null,

        fn run(job: *@This()) void {
            var spins: usize = 0;
            while (!Hook.in_dispose.load(.acquire)) {
                std.atomic.spinLoopHint();
                spins += 1;
                if (spins > 2_000_000_000) break;
            }
            c.picoquic_tls_api_unload();
            Hook.unload_done.store(true, .release);
            var spins2: usize = 0;
            while (!Hook.check_done.load(.acquire)) {
                std.atomic.spinLoopHint();
                spins2 += 1;
                if (spins2 > 2_000_000_000) break;
            }
            c.picoquic_tls_api_init();
            job.ep = Endpoint.initOptions(job.allocator, job.io, job.k, job.alpn, .{}) catch |e| blk: {
                job.err = e;
                break :blk null;
            };
        }
    };

    const FreeJob = struct {
        quic: *c.picoquic_quic_t,
        fn run(job: *@This()) void {
            c.picoquic_free(job.quic);
        }
    };

    var reset_seed = [_]u8{0} ** c.PICOQUIC_RESET_SECRET_SIZE;
    const quic_a = c.picoquic_create(8, null, null, null, alpn.ptr, null, null, null, null, &reset_seed, 0, null, null, null, 0) orelse
        return error.PicoquicCreateFailed;
    c.picoquic_set_verify_certificate_callback(quic_a, &Hook.dummy_verify, Hook.dispose);

    var free_job = FreeJob{ .quic = quic_a };
    const t_free = try std.Thread.spawn(.{}, FreeJob.run, .{&free_job});

    var create_job = CreateJob{
        .allocator = allocator,
        .io = io,
        .k = key.SecretKey.fromBytes([_]u8{0x71} ** 32),
        .alpn = alpn,
    };
    const t_create = try std.Thread.spawn(.{}, CreateJob.run, .{&create_job});
    t_free.join();
    t_create.join();

    defer if (create_job.ep) |ep| ep.deinit();
    try std.testing.expect(Hook.tables_ok.load(.acquire));
    try std.testing.expect(create_job.err == null);
    try std.testing.expect(create_job.ep != null);
}

// picoquic locks, FR1 point 2: picoquic_tls_api_init must run again after
// picoquic_tls_api_reset and after picoquic_tls_api_unload (the old
// pthread_once was used up, so the tables stayed empty after an unload).
test "pico-own-key: providers initialize again after reset and after unload" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "iroh-pico-locks-reinit";

    // create, free, reset, create, handshake works
    {
        const ep = try Endpoint.init(allocator, io, key.SecretKey.fromBytes([_]u8{0x81} ** 32), alpn);
        ep.deinit();
    }
    c.picoquic_tls_api_reset(0);
    c.picoquic_tls_api_init();
    {
        const client_key = key.SecretKey.fromBytes([_]u8{0x82} ** 32);
        const server_key = key.SecretKey.fromBytes([_]u8{0x83} ** 32);
        const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
        defer client_ep.deinit();
        const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
        defer server_ep.deinit();
        const pair = try picoPairForTest(io, client_ep, server_ep, server_key.public());
        pair.client.close();
        pair.server.close();
    }

    // create, free, unload, init, create, handshake works
    {
        const ep = try Endpoint.init(allocator, io, key.SecretKey.fromBytes([_]u8{0x84} ** 32), alpn);
        ep.deinit();
    }
    c.picoquic_tls_api_unload();
    c.picoquic_tls_api_init();
    {
        const client_key = key.SecretKey.fromBytes([_]u8{0x85} ** 32);
        const server_key = key.SecretKey.fromBytes([_]u8{0x86} ** 32);
        const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
        defer client_ep.deinit();
        const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
        defer server_ep.deinit();
        const pair = try picoPairForTest(io, client_ep, server_ep, server_key.public());
        pair.client.close();
        pair.server.close();
    }
}

// picoquic locks, FR1 point 4: picoquic_set_tp_value_by_type used to write
// both picoquic_tp_grease_quic_bit and picoquic_tp_address_discovery into
// max_idle_timeout (quicctx.c). Each option must set its own field and leave
// the idle limit alone.
test "pico-own-key: default transport parameters land in their own fields" {
    var reset_seed = [_]u8{0} ** c.PICOQUIC_RESET_SECRET_SIZE;
    const quic = c.picoquic_create(8, null, null, null, "iroh-pico-locks-tp", null, null, null, null, &reset_seed, 0, null, null, null, 0) orelse
        return error.PicoquicCreateFailed;
    defer c.picoquic_free(quic);

    try std.testing.expectEqual(@as(c_int, 0), c.picoquic_set_default_tp_value(quic, c.picoquic_tp_idle_timeout, 12_345));
    try std.testing.expectEqual(@as(c_int, 0), c.picoquic_set_default_tp_value(quic, c.picoquic_tp_grease_quic_bit, 1));
    {
        const tp = c.picoquic_get_default_tp(quic);
        try std.testing.expectEqual(@as(c_int, 1), tp.*.do_grease_quic_bit);
        try std.testing.expectEqual(@as(u64, 12_345), tp.*.max_idle_timeout);
    }

    try std.testing.expectEqual(@as(c_int, 0), c.picoquic_set_default_tp_value(quic, c.picoquic_tp_address_discovery, 2));
    {
        const tp = c.picoquic_get_default_tp(quic);
        try std.testing.expectEqual(@as(c_int, 2), tp.*.address_discovery_mode);
        try std.testing.expectEqual(@as(u64, 12_345), tp.*.max_idle_timeout);
    }

    try std.testing.expectEqual(@as(c_int, 0), c.picoquic_set_default_tp_value(quic, c.picoquic_tp_grease_quic_bit, 0));
    try std.testing.expectEqual(@as(c_int, 0), c.picoquic_set_default_tp_value(quic, c.picoquic_tp_address_discovery, 0));
    {
        const tp = c.picoquic_get_default_tp(quic);
        try std.testing.expectEqual(@as(c_int, 0), tp.*.do_grease_quic_bit);
        try std.testing.expectEqual(@as(c_int, 0), tp.*.address_discovery_mode);
        try std.testing.expectEqual(@as(u64, 12_345), tp.*.max_idle_timeout);
    }

    try std.testing.expectEqual(@as(c_int, 0), c.picoquic_set_default_tp_value(quic, c.picoquic_tp_idle_timeout, 30_000));
    {
        const tp = c.picoquic_get_default_tp(quic);
        try std.testing.expectEqual(@as(u64, 30_000), tp.*.max_idle_timeout);
        try std.testing.expectEqual(@as(c_int, 0), tp.*.do_grease_quic_bit);
        try std.testing.expectEqual(@as(c_int, 0), tp.*.address_discovery_mode);
    }
}

// Net faults: a dead (broken) picoquic transport is a real endpoint end. The
// router's accept loop ends for it instead of spinning on the
// error.ConnectionLost that `doPollAccept` answers for a broken endpoint.
test "net-faults: a broken picoquic transport ends the router accept loop" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const protocol = @import("shared").protocol;
    const alpn: [:0]const u8 = "net-faults-router-pico";
    const server_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);

    const server_ep = try tr.factory.createForProduct(allocator, io, server_key, alpn, .{ .accept_unknown_peer = true });
    var handler: NetFaultsRouterHandler = .{};
    var b = protocol.Router.builder(server_ep, allocator);
    _ = try b.accept(alpn, handler.handler());
    const router = try b.spawn(allocator);
    defer router.shutdown();

    // A dead transport: picoquic's `broken` state (a dead socket / a
    // persistent pump failure). `doPollAccept` then answers
    // error.ConnectionLost forever.
    router.endpoint.inner.fr3MarkBrokenForTest();

    var waited: usize = 0;
    while (!router.loop_exited.load(.acquire) and waited < 3000) : (waited += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(router.loop_exited.load(.acquire));
    try std.testing.expect(!router.isShutdown());
}

// =============================================================================
// pico-relay proofs: a relayed datagram ties its sender to exactly the
// connection that took the packet — never to a guess.
// =============================================================================

const PicoRelayRig = struct {
    server_ep: *Endpoint,
    server_relay: *TestRelayQueue,
    server_pub: key.NodeId,
};

fn picoRelayRigForTest(
    io: std.Io,
    allocator: std.mem.Allocator,
    server_key: key.SecretKey,
    alpn: [:0]const u8,
    server_relay: *TestRelayQueue,
) !PicoRelayRig {
    return picoRelayRigTimedForTest(io, allocator, server_key, alpn, server_relay, 400 * std.time.us_per_ms);
}

fn picoRelayRigTimedForTest(
    io: std.Io,
    allocator: std.mem.Allocator,
    server_key: key.SecretKey,
    alpn: [:0]const u8,
    server_relay: *TestRelayQueue,
    timeout_us: u64,
) !PicoRelayRig {
    const server_ep = try Endpoint.initOptions(allocator, io, server_key, alpn, .{
        .handshake_timeout_us = timeout_us,
    });
    try setRelay(server_ep, server_relay.client());
    return .{ .server_ep = server_ep, .server_relay = server_relay, .server_pub = server_key.public() };
}

fn picoRelayClientEpForTest(io: std.Io, allocator: std.mem.Allocator, client_key: key.SecretKey, alpn: [:0]const u8, client_relay: *TestRelayQueue) !*Endpoint {
    return picoRelayClientEpTimedForTest(io, allocator, client_key, alpn, client_relay, 400 * std.time.us_per_ms);
}

fn picoRelayClientEpTimedForTest(io: std.Io, allocator: std.mem.Allocator, client_key: key.SecretKey, alpn: [:0]const u8, client_relay: *TestRelayQueue, timeout_us: u64) !*Endpoint {
    const client_ep = try Endpoint.initOptions(allocator, io, client_key, alpn, .{
        .handshake_timeout_us = timeout_us,
    });
    try setRelay(client_ep, client_relay.client());
    return client_ep;
}

/// One bounded ping-pong on `a` -> `b`: `a` opens a bi stream and writes
/// `payload`; `b` accepts, reads it and replies with `reply`; `a` reads the
/// reply. Every wait is limited (10 s): a missing answer is a named test
/// error, not a hang.
fn expectPingPongForTest(a: tr.Connection, b: tr.Connection, payload: []const u8, reply: []const u8) !void {
    const stream = try a.openBi();
    stream.send.setTimeout(10 * std.time.ns_per_s);
    stream.recv.setTimeout(10 * std.time.ns_per_s);
    var wbuf: [32]u8 = undefined;
    var w = stream.send.writer(wbuf[0..]);
    try w.writer().writeAll(payload);
    try stream.send.finish(&w);

    b.setAcceptTimeout(10 * std.time.ns_per_s);
    defer b.setAcceptTimeout(null);
    const peer_stream = b.acceptBi() catch |err| {
        std.debug.print("pico-relay awaitBi accept err={s} want={s}\n", .{ @errorName(err), payload });
        return error.PicoRelayBiAwaitFailed;
    };
    peer_stream.send.setTimeout(10 * std.time.ns_per_s);
    peer_stream.recv.setTimeout(10 * std.time.ns_per_s);
    var rbuf: [32]u8 = undefined;
    var r = peer_stream.recv.reader(rbuf[0..]);
    var out: [32]u8 = undefined;
    const n = r.reader().readSliceShort(&out) catch |err| {
        std.debug.print("pico-relay read err={s} want={s}\n", .{ @errorName(err), payload });
        return error.PicoRelayReadFailed;
    };
    try std.testing.expectEqualStrings(payload, out[0..n]);

    var swbuf: [32]u8 = undefined;
    var sw = peer_stream.send.writer(swbuf[0..]);
    try sw.writer().writeAll(reply);
    try peer_stream.send.finish(&sw);

    var crbuf: [32]u8 = undefined;
    var cr = stream.recv.reader(crbuf[0..]);
    var rout: [32]u8 = undefined;
    const m = cr.reader().readSliceShort(&rout) catch |err| {
        std.debug.print("pico-relay reply err={s} want={s}\n", .{ @errorName(err), reply });
        return error.PicoRelayReadFailed;
    };
    try std.testing.expectEqualStrings(reply, rout[0..m]);
}

/// Two-endpoint destination-routed courier (mirrors `RelayCourierCtx`): a
/// relay delivers a packet only to the node it addresses, rewriting the
/// source to the sender's node ID. Packets addressed to anyone else (a
/// stateless Busy answering a stranger) go nowhere.
const PicoRelayCourierCtx = struct {
    io: std.Io,
    a_relay: *TestRelayQueue,
    a_pub: key.NodeId,
    b_relay: *TestRelayQueue,
    b_pub: key.NodeId,
    stop: *std.atomic.Value(bool),
};

fn picoRelayCourierThread(ctx: *PicoRelayCourierCtx) void {
    while (!ctx.stop.load(.acquire)) {
        while (ctx.b_relay.takeSent()) |item| {
            defer ctx.b_relay.allocator.free(item.bytes);
            if (item.src.eql(ctx.a_pub)) ctx.a_relay.pushInbound(ctx.b_pub, item.bytes) catch {};
        }
        while (ctx.a_relay.takeSent()) |item| {
            defer ctx.a_relay.allocator.free(item.bytes);
            if (item.src.eql(ctx.b_pub)) ctx.b_relay.pushInbound(ctx.a_pub, item.bytes) catch {};
        }
        std.Io.sleep(ctx.io, .fromMilliseconds(1), .awake) catch {};
    }
}

fn captureRelaySentForTest(io: std.Io, relay: *TestRelayQueue, max_tries: usize) ?TestRelayQueue.Item {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        if (relay.takeSent()) |item| return item;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return null;
}

fn waitRelayIngressForTest(io: std.Io, ep: *Endpoint, before: usize, delta: usize) void {
    var tries: usize = 0;
    while (tries < 3000) : (tries += 1) {
        if (ep.testSnapshot().ingress_datagrams >= before + delta) return;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
}

/// One bounded dial-or-accept on its own thread: the test polls `done` for
/// at most 3 s, then closes the endpoints (`beginClose`) so the thread
/// comes back instead of hanging the suite.
const PicoRelayOp = struct {
    result: tr.Error!tr.Connection = undefined,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
};

const PicoRelayConnectOp = struct {
    op: *PicoRelayOp,
    ep: *Endpoint,
    peer: key.NodeId,
    url: tr.RelayUrl,

    fn threadMain(self: *PicoRelayConnectOp) void {
        self.op.result = relayConnectForTest(self.ep, self.peer, self.url);
        self.op.done.store(true, .release);
    }
};

const PicoRelayAcceptOp = struct {
    op: *PicoRelayOp,
    ep: *Endpoint,

    fn threadMain(self: *PicoRelayAcceptOp) void {
        self.op.result = acceptConn(self.ep.transport());
        self.op.done.store(true, .release);
    }
};

fn awaitPicoRelayOp(io: std.Io, op: *PicoRelayOp, eps: []const *Endpoint) tr.Error!tr.Connection {
    var tries: usize = 0;
    while (tries < 3000) : (tries += 1) {
        if (op.done.load(.acquire)) return op.result;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    for (eps) |ep| beginClose(ep);
    std.debug.print("pico-relay: handshake timed out (PicoRelayHandshakeTimeout)\n", .{});
    return error.Timeout;
}

fn relayPairForTest(
    io: std.Io,
    client_ep: *Endpoint,
    rig: PicoRelayRig,
    relay_url: tr.RelayUrl,
) !struct { client: tr.Connection, server: tr.Connection } {
    var accept_op: PicoRelayOp = .{};
    var accept_task: PicoRelayAcceptOp = .{ .op = &accept_op, .ep = rig.server_ep };
    const accept_thread = try std.Thread.spawn(.{}, PicoRelayAcceptOp.threadMain, .{&accept_task});
    errdefer {
        if (!accept_op.done.load(.acquire)) {
            beginClose(rig.server_ep);
        }
        accept_thread.join();
    }
    var connect_op: PicoRelayOp = .{};
    var connect_task: PicoRelayConnectOp = .{ .op = &connect_op, .ep = client_ep, .peer = rig.server_pub, .url = relay_url };
    const connect_thread = try std.Thread.spawn(.{}, PicoRelayConnectOp.threadMain, .{&connect_task});
    errdefer {
        if (!connect_op.done.load(.acquire)) {
            beginClose(client_ep);
            beginClose(rig.server_ep);
        }
        connect_thread.join();
    }
    const eps = [_]*Endpoint{ client_ep, rig.server_ep };
    const client = awaitPicoRelayOp(io, &connect_op, eps[0..]) catch |err| {
        std.debug.print("pico-relay connect detail err={s} accept_done={}\n", .{ @errorName(err), accept_op.done.load(.acquire) });
        std.debug.print("pico-relay connect err={s}\n", .{@errorName(err)});
        return err;
    };
    errdefer client.close();
    const server = awaitPicoRelayOp(io, &accept_op, eps[0..]) catch |err| {
        std.debug.print("pico-relay accept err={s}\n", .{@errorName(err)});
        return err;
    };
    accept_thread.join();
    connect_thread.join();
    return .{ .client = client, .server = server };
}

// ---------------------------------------------------------------------------
// pico-relay proof helpers (FR1)
// ---------------------------------------------------------------------------

fn initialDcidForTest(bytes: []const u8) ?[]const u8 {
    if (bytes.len < 7) return null;
    if (bytes[0] & 0x80 == 0) return null;
    const dlen = bytes[5];
    if (dlen == 0 or dlen > 20 or bytes.len < 6 + dlen) return null;
    return bytes[6 .. 6 + dlen];
}

fn sameInitialDcidForTest(a: []const u8, b: []const u8) bool {
    const da = initialDcidForTest(a) orelse return false;
    const db = initialDcidForTest(b) orelse return false;
    return da.len == db.len and std.mem.eql(u8, da, db);
}

fn waitRelayIngressTriesForTest(io: std.Io, ep: *Endpoint, before: usize, delta: usize, max_tries: usize) void {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        if (ep.testSnapshot().ingress_datagrams >= before + delta) return;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
}

fn waitNativeCnxCountForTest(io: std.Io, ep: *Endpoint, target: usize, max_tries: usize) void {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        if (ep.fr3NativeCnxCountForTest() == target) return;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
}

fn writeRelayLongHeaderPacketForTest(
    buf: []u8,
    flags: u8,
    version: u32,
    dcid: LocalCnxidProbe,
    scid: [8]u8,
    fill: u8,
    total: usize,
) []const u8 {
    var i: usize = 0;
    buf[i] = flags;
    i += 1;
    std.mem.writeInt(u32, buf[i..][0..4], version, .big);
    i += 4;
    buf[i] = dcid.id_len;
    i += 1;
    @memcpy(buf[i..][0..dcid.id_len], dcid.id[0..dcid.id_len]);
    i += dcid.id_len;
    buf[i] = 8;
    i += 1;
    @memcpy(buf[i..][0..8], &scid);
    i += 8;
    @memset(buf[i..total], fill);
    return buf[0..total];
}

fn writeRelayShortGarbageForTest(buf: []u8, dcid: LocalCnxidProbe, fill: u8) []const u8 {
    var i: usize = 0;
    buf[i] = 0x40;
    i += 1;
    @memcpy(buf[i..][0..dcid.id_len], dcid.id[0..dcid.id_len]);
    i += dcid.id_len;
    @memset(buf[i..], fill);
    return buf;
}

fn writeRelayStatelessResetForTest(buf: []u8, secret: [16]u8) []const u8 {
    @memset(buf, 0x11);
    buf[0] = 0x40;
    @memcpy(buf[buf.len - 16 ..][0..16], &secret);
    return buf;
}

fn waitRelaySentToForTest(io: std.Io, relay: *TestRelayQueue, dst: key.NodeId, max_tries: usize) ?TestRelayQueue.Item {
    var tries: usize = 0;
    while (tries < max_tries) : (tries += 1) {
        while (relay.takeSent()) |item| {
            if (item.src.eql(dst)) return item;
            relay.allocator.free(item.bytes);
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return null;
}

/// Test UDP proxy for the direct-connection-goes-over-the-relay proof: in
/// direct mode it relays client <-> server UDP one packet at a time; in relay
/// mode every client packet is handed to the fake relay as the client node.
const PicoRelayProxyCtx = struct {
    io: std.Io,
    sock: *net.Socket,
    server_addr: net.IpAddress,
    client_addr: ?net.IpAddress = null,
    relay_mode: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    server_relay: *TestRelayQueue,
    client_pub: key.NodeId,
    stop: *std.atomic.Value(bool),
};

fn picoRelayProxyThread(ctx: *PicoRelayProxyCtx) void {
    var buffer: [2048]u8 = undefined;
    while (!ctx.stop.load(.acquire)) {
        const msg = ctx.sock.receiveTimeout(ctx.io, &buffer, .{ .duration = .{
            .raw = .fromMilliseconds(1),
            .clock = .awake,
        } }) catch |err| switch (err) {
            error.Timeout => continue,
            else => return,
        };
        if (sameIpAddress(msg.from, ctx.server_addr)) {
            if (ctx.client_addr) |client| {
                ctx.sock.send(ctx.io, &client, msg.data) catch {};
            }
        } else {
            ctx.client_addr = msg.from;
            if (ctx.relay_mode.load(.acquire)) {
                ctx.server_relay.pushInbound(ctx.client_pub, msg.data) catch {};
            } else {
                ctx.sock.send(ctx.io, &ctx.server_addr, msg.data) catch {};
            }
        }
    }
}

/// One fresh relay dial's first flight, captured from its relay queue. The
/// temporary endpoint and queue are torn down; the caller owns the bytes.
fn captureFreshRelayInitialForTest(
    io: std.Io,
    allocator: std.mem.Allocator,
    node_key: key.SecretKey,
    server_pub: key.NodeId,
    alpn: [:0]const u8,
) ![]u8 {
    var relay_q: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer relay_q.deinit();
    const ep = try picoRelayClientEpTimedForTest(io, allocator, node_key, alpn, &relay_q, 2 * std.time.us_per_s);
    defer ep.deinit();
    var op: PicoRelayOp = .{};
    var task: PicoRelayConnectOp = .{ .op = &op, .ep = ep, .peer = server_pub, .url = tr.RelayUrl.borrowed("https://relay.invalid/") };
    const thread = try std.Thread.spawn(.{}, PicoRelayConnectOp.threadMain, .{&task});
    var joined = false;
    defer if (!joined) {
        if (!op.done.load(.acquire)) beginClose(ep);
        thread.join();
    };
    const item = captureRelaySentForTest(io, &relay_q, 2000) orelse return error.TestExpectedRelayedInitial;
    beginClose(ep);
    thread.join();
    joined = true;
    return item.bytes;
}

test "pico-relay: two connections from one node over the relay both carry data" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC2} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-two-conns";
    var client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const client_ep = try picoRelayClientEpForTest(io, allocator, client_key, alpn, &client_relay);
    defer client_ep.deinit();
    const rig = try picoRelayRigForTest(io, allocator, server_key, alpn, &server_relay);
    defer rig.server_ep.deinit();

    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");
    var stop = std.atomic.Value(bool).init(false);
    var ctx: PicoRelayCourierCtx = .{ .io = io, .a_relay = &client_relay, .a_pub = client_key.public(), .b_relay = &server_relay, .b_pub = server_key.public(), .stop = &stop };
    const courier = try std.Thread.spawn(.{}, picoRelayCourierThread, .{&ctx});
    defer {
        stop.store(true, .release);
        courier.join();
    }

    const first = try relayPairForTest(io, client_ep, rig, relay_url);
    defer first.client.close();
    defer first.server.close();
    try expectPingPongForTest(first.client, first.server, "first-c2s", "first-s2c");

    const second = try relayPairForTest(io, client_ep, rig, relay_url);
    defer second.client.close();
    defer second.server.close();
    try expectPingPongForTest(second.client, second.server, "second-c2s", "second-s2c");

    const first_peer = rig.server_ep.testProbeRelayPeerValue(first.server) orelse return error.TestExpectedBoundPeer;
    try std.testing.expect(first_peer.eql(client_key.public()));
    const second_peer = rig.server_ep.testProbeRelayPeerValue(second.server) orelse return error.TestExpectedBoundPeer;
    try std.testing.expect(second_peer.eql(client_key.public()));
}

test "pico-relay: relayed version negotiation, unknown version and short-header garbage change no entry" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const direct_key = key.SecretKey.fromBytes([_]u8{0xD1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD2} ** 32);
    const stranger_key = key.SecretKey.fromBytes([_]u8{0xD3} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-existing-cnx";
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const direct_ep = try Endpoint.init(allocator, io, direct_key, alpn);
    defer direct_ep.deinit();
    const rig = try picoRelayRigTimedForTest(io, allocator, server_key, alpn, &server_relay, 2 * std.time.us_per_s);
    defer rig.server_ep.deinit();

    const direct = try picoPairForTest(io, direct_ep, rig.server_ep, rig.server_pub);
    defer direct.client.close();
    defer direct.server.close();
    const direct_peer_before = rig.server_ep.testProbeRelayPeerValue(direct.server) orelse return error.TestExpectedDirectRelayPeer;
    try std.testing.expect(direct_peer_before.eql(direct_key.public()));
    const entries_before = rig.server_ep.testSnapshot().relay_peer_entries;
    try std.testing.expectEqual(@as(usize, 1), entries_before);
    const native_before = rig.server_ep.fr3NativeCnxCountForTest();

    const local = rig.server_ep.testProbeLocalCnxid(direct.server) orelse return error.TestExpectedLocalCnxid;
    try std.testing.expect(local.id_len == 8);

    const stranger = stranger_key.public();
    const scid = [_]u8{0x5A} ** 8;
    var vn_buf: [100]u8 = undefined;
    const vn = writeRelayLongHeaderPacketForTest(&vn_buf, 0xC0, 0, local, scid, 0, vn_buf.len);
    var unknown_buf: [100]u8 = undefined;
    const unknown = writeRelayLongHeaderPacketForTest(&unknown_buf, 0xC0, 0x0A0A0A0A, local, scid, 0, unknown_buf.len);
    var short_buf: [64]u8 = undefined;
    const short_garbage = writeRelayShortGarbageForTest(&short_buf, local, 0xA5);

    const packets = [_][]const u8{ vn, unknown, short_garbage };
    for (packets, 0..) |pkt, i| {
        const before = rig.server_ep.testSnapshot().ingress_datagrams;
        try server_relay.pushInbound(stranger, pkt);
        waitRelayIngressForTest(io, rig.server_ep, before, 1);
        const snap = rig.server_ep.testSnapshot();
        const peer_now = rig.server_ep.testProbeRelayPeerValue(direct.server);
        const peer_ok = if (peer_now) |p| p.eql(direct_key.public()) else false;
        std.debug.print(
            "pico-relay existing-cnx case {d}: entries={d} peer_ok={} native={d} dropped_rejected={d}\n",
            .{ i, snap.relay_peer_entries, peer_ok, rig.server_ep.fr3NativeCnxCountForTest(), snap.dropped_rejected },
        );
        try std.testing.expectEqual(entries_before, snap.relay_peer_entries);
        const peer_after = peer_now orelse return error.TestExpectedDirectRelayPeer;
        try std.testing.expect(peer_after.eql(direct_key.public()));
        try std.testing.expectEqual(native_before, rig.server_ep.fr3NativeCnxCountForTest());
    }
}

test "pico-relay: a relayed stateless reset leaves no entry" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD4} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD5} ** 32);
    const new_client_key = key.SecretKey.fromBytes([_]u8{0xD6} ** 32);
    const stranger_key = key.SecretKey.fromBytes([_]u8{0xD7} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-reset";
    var client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const client_ep = try picoRelayClientEpTimedForTest(io, allocator, client_key, alpn, &client_relay, 2 * std.time.us_per_s);
    defer client_ep.deinit();
    const rig = try picoRelayRigTimedForTest(io, allocator, server_key, alpn, &server_relay, 2 * std.time.us_per_s);
    defer rig.server_ep.deinit();
    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");

    var stop_old = std.atomic.Value(bool).init(false);
    var old_ctx: PicoRelayCourierCtx = .{ .io = io, .a_relay = &client_relay, .a_pub = client_key.public(), .b_relay = &server_relay, .b_pub = server_key.public(), .stop = &stop_old };
    const old_courier = try std.Thread.spawn(.{}, picoRelayCourierThread, .{&old_ctx});
    var old_joined = false;
    defer if (!old_joined) {
        stop_old.store(true, .release);
        old_courier.join();
    };

    const first = try relayPairForTest(io, client_ep, rig, relay_url);
    defer first.client.close();
    defer first.server.close();
    try expectPingPongForTest(first.client, first.server, "before-reset", "pong-reset");

    const secret = rig.server_ep.testProbeRelayResetSecret(first.server) orelse return error.TestExpectedResetSecret;
    const entries_before = rig.server_ep.testSnapshot().relay_peer_entries;
    try std.testing.expectEqual(@as(usize, 1), entries_before);

    var reset_buf: [64]u8 = undefined;
    const reset = writeRelayStatelessResetForTest(&reset_buf, secret);
    const ingress_before = rig.server_ep.testSnapshot().ingress_datagrams;
    try server_relay.pushInbound(stranger_key.public(), reset);
    waitRelayIngressForTest(io, rig.server_ep, ingress_before, 1);
    waitNativeCnxCountForTest(io, rig.server_ep, 0, 4000);
    const snap_after = rig.server_ep.testSnapshot();
    std.debug.print(
        "pico-relay stateless reset: entries_before={d} entries_after={d} native={d} dropped_no_entry={d}\n",
        .{ entries_before, snap_after.relay_peer_entries, rig.server_ep.fr3NativeCnxCountForTest(), snap_after.dropped_relay_no_entry },
    );
    try std.testing.expectEqual(@as(usize, 0), snap_after.relay_peer_entries);
    try std.testing.expectEqual(@as(u64, 0), snap_after.dropped_relay_no_entry);
    try std.testing.expect(!snap_after.broken);

    stop_old.store(true, .release);
    old_courier.join();
    old_joined = true;

    // A new connection from a different node is served and is not answered to
    // the sender of the reset.
    var new_client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer new_client_relay.deinit();
    const new_client_ep = try picoRelayClientEpTimedForTest(io, allocator, new_client_key, alpn, &new_client_relay, 2 * std.time.us_per_s);
    defer new_client_ep.deinit();
    var stop_new = std.atomic.Value(bool).init(false);
    var new_ctx: PicoRelayCourierCtx = .{ .io = io, .a_relay = &new_client_relay, .a_pub = new_client_key.public(), .b_relay = &server_relay, .b_pub = server_key.public(), .stop = &stop_new };
    const new_courier = try std.Thread.spawn(.{}, picoRelayCourierThread, .{&new_ctx});
    defer {
        stop_new.store(true, .release);
        new_courier.join();
    }
    const second = try relayPairForTest(io, new_client_ep, rig, relay_url);
    defer second.client.close();
    defer second.server.close();
    try expectPingPongForTest(second.client, second.server, "after-reset", "pong-after-reset");
    const second_peer = rig.server_ep.testProbeRelayPeerValue(second.server) orelse return error.TestExpectedBoundPeer;
    try std.testing.expect(second_peer.eql(new_client_key.public()));
    try std.testing.expectEqual(@as(usize, 1), rig.server_ep.testSnapshot().relay_peer_entries);
}

test "pico-relay: a direct connection goes on over the relay and is answered there" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xD8} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xD9} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-direct-then-relay";
    var client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const client_ep = try picoRelayClientEpTimedForTest(io, allocator, client_key, alpn, &client_relay, 2 * std.time.us_per_s);
    defer client_ep.deinit();
    const rig = try picoRelayRigTimedForTest(io, allocator, server_key, alpn, &server_relay, 2 * std.time.us_per_s);
    defer rig.server_ep.deinit();

    var proxy_bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    var proxy_sock = try proxy_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer proxy_sock.close(io);
    const proxy_addr = proxy_sock.address;
    var proxy_stop = std.atomic.Value(bool).init(false);
    var proxy_ctx: PicoRelayProxyCtx = .{
        .io = io,
        .sock = &proxy_sock,
        .server_addr = rig.server_ep.boundAddress(),
        .server_relay = &server_relay,
        .client_pub = client_key.public(),
        .stop = &proxy_stop,
    };
    const proxy_thread = try std.Thread.spawn(.{}, picoRelayProxyThread, .{&proxy_ctx});
    defer {
        proxy_stop.store(true, .release);
        proxy_thread.join();
    }

    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");
    var accept_op: PicoRelayOp = .{};
    var accept_task: PicoRelayAcceptOp = .{ .op = &accept_op, .ep = rig.server_ep };
    const accept_thread = try std.Thread.spawn(.{}, PicoRelayAcceptOp.threadMain, .{&accept_task});
    var accept_joined = false;
    defer if (!accept_joined) {
        if (!accept_op.done.load(.acquire)) beginClose(rig.server_ep);
        accept_thread.join();
    };
    const direct_client = client_ep.transport().connect(.{
        .id = rig.server_pub,
        .addrs = &.{ .{ .ip = proxy_addr }, .{ .relay = relay_url } },
    }) catch |err| {
        std.debug.print("pico-relay direct-over-relay: direct connect err={s}\n", .{@errorName(err)});
        return err;
    };
    defer direct_client.close();
    const eps = [_]*Endpoint{ client_ep, rig.server_ep };
    const direct_server = try awaitPicoRelayOp(io, &accept_op, eps[0..]);
    defer direct_server.close();
    accept_thread.join();
    accept_joined = true;

    const server_peer = rig.server_ep.testProbeRelayPeerValue(direct_server) orelse return error.TestExpectedDirectRelayPeer;
    try std.testing.expect(server_peer.eql(client_key.public()));
    try expectPingPongForTest(direct_client, direct_server, "direct-before", "pong-direct");

    // The direct path dies: the proxy hands the client's packets to the relay
    // as the client node. The existing connection is answered over the relay
    // to the authenticated peer from the hand-over.
    proxy_ctx.relay_mode.store(true, .release);
    {
        const stream = try direct_client.openBi();
        stream.send.setTimeout(10 * std.time.ns_per_s);
        var wbuf: [64]u8 = undefined;
        var w = stream.send.writer(wbuf[0..]);
        try w.writer().writeAll("goes-on-over-relay");
        try stream.send.finish(&w);
    }
    direct_server.setAcceptTimeout(10 * std.time.ns_per_s);
    defer direct_server.setAcceptTimeout(null);
    const peer_stream = direct_server.acceptBi() catch |err| {
        std.debug.print("pico-relay direct-over-relay accept err={s}\n", .{@errorName(err)});
        return error.PicoRelayBiAwaitFailed;
    };
    peer_stream.recv.setTimeout(10 * std.time.ns_per_s);
    var rbuf: [64]u8 = undefined;
    var r = peer_stream.recv.reader(rbuf[0..]);
    var out: [64]u8 = undefined;
    const n = r.reader().readSliceShort(&out) catch |err| {
        std.debug.print("pico-relay direct-over-relay read err={s}\n", .{@errorName(err)});
        return error.PicoRelayReadFailed;
    };
    try std.testing.expectEqualStrings("goes-on-over-relay", out[0..n]);

    const answered = waitRelaySentToForTest(io, &server_relay, client_key.public(), 2000) orelse {
        std.debug.print(
            "pico-relay direct-over-relay: no relay answer; entries={d} no_peer={d}\n",
            .{ rig.server_ep.testSnapshot().relay_peer_entries, rig.server_ep.testSnapshot().dropped_relay_no_peer },
        );
        return error.TestExpectedRelayAnswer;
    };
    defer allocator.free(answered.bytes);
    std.debug.print("pico-relay direct-over-relay: relay answer bytes={d} to authenticated peer\n", .{answered.bytes.len});
}

test "pico-relay: many first flights from one node do not break the endpoint" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xDA} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xDB} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-flood";
    var client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const flight_ep = try picoRelayClientEpTimedForTest(io, allocator, client_key, alpn, &client_relay, 2 * std.time.us_per_s);
    defer flight_ep.deinit();
    const rig = try picoRelayRigTimedForTest(io, allocator, server_key, alpn, &server_relay, 2 * std.time.us_per_s);
    defer rig.server_ep.deinit();
    rig.server_ep.testResetCounters();
    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");

    const flight_count: usize = 150;
    const flights = try allocator.alloc([]u8, flight_count);
    var filled: usize = 0;
    for (flights) |*slot| slot.* = &.{};
    defer {
        for (flights[0..filled]) |bytes| allocator.free(bytes);
        allocator.free(flights);
    }

    var ops: [flight_count]PicoRelayOp = undefined;
    var tasks: [flight_count]PicoRelayConnectOp = undefined;
    var threads: [flight_count]std.Thread = undefined;
    var spawned: usize = 0;
    defer if (spawned != 0) {
        beginClose(flight_ep);
        for (threads[0..spawned]) |t| t.join();
    };
    for (0..flight_count) |i| {
        ops[i] = .{};
        tasks[i] = .{ .op = &ops[i], .ep = flight_ep, .peer = rig.server_pub, .url = relay_url };
        threads[i] = try std.Thread.spawn(.{}, PicoRelayConnectOp.threadMain, .{&tasks[i]});
        spawned += 1;
    }
    var capture_tries: usize = 0;
    var duplicates: usize = 0;
    while (filled < flight_count and capture_tries < 10000) : (capture_tries += 1) {
        if (client_relay.takeSent()) |item| {
            var unique = initialDcidForTest(item.bytes) != null;
            if (unique) {
                for (flights[0..filled]) |prev| {
                    if (sameInitialDcidForTest(prev, item.bytes)) {
                        unique = false;
                        break;
                    }
                }
            }
            if (!unique) {
                duplicates += 1;
                allocator.free(item.bytes);
                continue;
            }
            flights[filled] = item.bytes;
            filled += 1;
            continue;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("pico-relay flood: captured={d} duplicates={d}\n", .{ filled, duplicates });
    if (filled != flight_count) return error.TestExpectedFloodFlights;
    beginClose(flight_ep);
    for (threads[0..spawned]) |t| t.join();
    spawned = 0;

    const before = rig.server_ep.testSnapshot().ingress_datagrams;
    for (flights[0..filled]) |bytes| try server_relay.pushInbound(client_key.public(), bytes);
    waitRelayIngressTriesForTest(io, rig.server_ep, before, flight_count, 10000);
    const flooded = rig.server_ep.testSnapshot();
    std.debug.print(
        "pico-relay flood: ingress={d} broken={} consecutive_pump_errors={d} dropped_rejected={d} entries={d}\n",
        .{ flooded.ingress_datagrams, flooded.broken, flooded.consecutive_pump_errors, flooded.dropped_rejected, flooded.relay_peer_entries },
    );
    try std.testing.expect(!flooded.broken);
    try std.testing.expectEqual(@as(u32, 0), flooded.consecutive_pump_errors);

    {
        const direct_key = key.SecretKey.fromBytes([_]u8{0xDC} ** 32);
        const direct_ep = try Endpoint.initOptions(allocator, io, direct_key, alpn, .{
            .handshake_timeout_us = 2 * std.time.us_per_s,
        });
        defer direct_ep.deinit();
        var accept_op: PicoRelayOp = .{};
        var accept_task: PicoRelayAcceptOp = .{ .op = &accept_op, .ep = rig.server_ep };
        const accept_thread = try std.Thread.spawn(.{}, PicoRelayAcceptOp.threadMain, .{&accept_task});
        defer {
            if (!accept_op.done.load(.acquire)) beginClose(rig.server_ep);
            accept_thread.join();
        }
        const direct_client = connectToPeerForTest(direct_ep.transport(), rig.server_pub, rig.server_ep.localAddress()) catch |err| {
            std.debug.print("pico-relay flood: direct newcomer connect err={s}\n", .{@errorName(err)});
            return err;
        };
        defer direct_client.close();
        const eps = [_]*Endpoint{ direct_ep, rig.server_ep };
        const direct_server = try awaitPicoRelayOp(io, &accept_op, eps[0..]);
        defer direct_server.close();
        try expectPingPongForTest(direct_client, direct_server, "after-flood-direct", "pong-direct");
        accept_thread.join();
    }

    {
        const new_client_key = key.SecretKey.fromBytes([_]u8{0xDD} ** 32);
        var new_client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
        defer new_client_relay.deinit();
        const new_client_ep = try picoRelayClientEpTimedForTest(io, allocator, new_client_key, alpn, &new_client_relay, 2 * std.time.us_per_s);
        defer new_client_ep.deinit();
        var stop = std.atomic.Value(bool).init(false);
        var ctx: PicoRelayCourierCtx = .{
            .io = io,
            .a_relay = &new_client_relay,
            .a_pub = new_client_key.public(),
            .b_relay = &server_relay,
            .b_pub = server_key.public(),
            .stop = &stop,
        };
        const courier = try std.Thread.spawn(.{}, picoRelayCourierThread, .{&ctx});
        defer {
            stop.store(true, .release);
            courier.join();
        }
        const pair = try relayPairForTest(io, new_client_ep, rig, relay_url);
        defer pair.client.close();
        defer pair.server.close();
        try expectPingPongForTest(pair.client, pair.server, "after-flood-relayed", "pong-flood");
    }
}

test "pico-relay: an answer that the relay refuses costs the packet, not the round" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC9} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xCA} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-send-fail";
    var client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const client_ep = try picoRelayClientEpForTest(io, allocator, client_key, alpn, &client_relay);
    defer client_ep.deinit();
    const rig = try picoRelayRigForTest(io, allocator, server_key, alpn, &server_relay);
    defer rig.server_ep.deinit();
    rig.server_ep.testResetCounters();

    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");
    var stop = std.atomic.Value(bool).init(false);
    var ctx: PicoRelayCourierCtx = .{ .io = io, .a_relay = &client_relay, .a_pub = client_key.public(), .b_relay = &server_relay, .b_pub = server_key.public(), .stop = &stop };
    const courier = try std.Thread.spawn(.{}, picoRelayCourierThread, .{&ctx});
    defer {
        stop.store(true, .release);
        courier.join();
    }

    const pair = try relayPairForTest(io, client_ep, rig, relay_url);
    defer pair.client.close();
    defer pair.server.close();
    try expectPingPongForTest(pair.client, pair.server, "before-outage", "pong-outage");

    // The relay stops accepting packets: each answer is counted and lost;
    // the round keeps succeeding, so the endpoint is never broken.
    server_relay.fail_sends.store(true, .release);
    {
        const stream = try pair.server.openBi();
        stream.send.setTimeout(10 * std.time.ns_per_s);
        var wbuf: [32]u8 = undefined;
        var w = stream.send.writer(wbuf[0..]);
        try w.writer().writeAll("during-outage");
        try stream.send.finish(&w);
    }
    var tries: usize = 0;
    while (tries < 2000) : (tries += 1) {
        if (rig.server_ep.testSnapshot().dropped_relay_send_failed >= 1) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const snap = rig.server_ep.testSnapshot();
    std.debug.print("pico-relay relay-refusal: dropped_send_failed={d} consecutive_errors={d}\n", .{ snap.dropped_relay_send_failed, snap.consecutive_pump_errors });
    try std.testing.expect(snap.dropped_relay_send_failed >= 1);
    try std.testing.expectEqual(@as(u32, 0), snap.consecutive_pump_errors);
    try std.testing.expect(!snap.broken);
}

test "pico-relay: an answer with no relay peer costs the packet, not the round" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xCB} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xCC} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-no-peer";
    var client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const client_ep = try picoRelayClientEpForTest(io, allocator, client_key, alpn, &client_relay);
    defer client_ep.deinit();
    const rig = try picoRelayRigForTest(io, allocator, server_key, alpn, &server_relay);
    defer rig.server_ep.deinit();
    rig.server_ep.testResetCounters();

    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");
    var stop = std.atomic.Value(bool).init(false);
    var ctx: PicoRelayCourierCtx = .{ .io = io, .a_relay = &client_relay, .a_pub = client_key.public(), .b_relay = &server_relay, .b_pub = server_key.public(), .stop = &stop };
    const courier = try std.Thread.spawn(.{}, picoRelayCourierThread, .{&ctx});
    defer {
        stop.store(true, .release);
        courier.join();
    }

    const pair = try relayPairForTest(io, client_ep, rig, relay_url);
    defer pair.client.close();
    defer pair.server.close();
    try expectPingPongForTest(pair.client, pair.server, "before-unbind", "pong-unbind");

    // The connection's relay entry is dropped (test hook): the next answer
    // has no known relay peer and is counted, never a pump failure. An
    // existing connection is not tied anew by later packets from the peer.
    _ = rig.server_ep.testProbeForgetRelayPeer(pair.server);
    try std.testing.expect(rig.server_ep.testProbeRelayPeerValue(pair.server) == null);
    {
        const stream = try pair.server.openBi();
        stream.send.setTimeout(10 * std.time.ns_per_s);
        var wbuf: [32]u8 = undefined;
        var w = stream.send.writer(wbuf[0..]);
        try w.writer().writeAll("after-unbind");
        try stream.send.finish(&w);
    }
    var tries: usize = 0;
    while (tries < 2000) : (tries += 1) {
        if (rig.server_ep.testSnapshot().dropped_relay_no_peer >= 1) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const snap = rig.server_ep.testSnapshot();
    std.debug.print("pico-relay no-peer: dropped_no_peer={d} entries={d} consecutive_errors={d}\n", .{ snap.dropped_relay_no_peer, snap.relay_peer_entries, snap.consecutive_pump_errors });
    try std.testing.expect(snap.dropped_relay_no_peer >= 1);
    try std.testing.expectEqual(@as(usize, 0), snap.relay_peer_entries);
    try std.testing.expect(rig.server_ep.testProbeRelayPeerValue(pair.server) == null);
    try std.testing.expectEqual(@as(u32, 0), snap.consecutive_pump_errors);
    try std.testing.expect(!snap.broken);
}

test "pico-relay: the filter's four doors and the closing endpoint" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const direct_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE2} ** 32);
    const relay_key = key.SecretKey.fromBytes([_]u8{0xE3} ** 32);
    const stranger_key = key.SecretKey.fromBytes([_]u8{0xE4} ** 32);
    const alpn: [:0]const u8 = "iroh-pico-relay-filter-doors";
    var relay_client_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer relay_client_relay.deinit();
    var server_relay: TestRelayQueue = .{ .allocator = allocator, .io = io };
    defer server_relay.deinit();
    const direct_ep = try Endpoint.init(allocator, io, direct_key, alpn);
    defer direct_ep.deinit();
    const rig = try picoRelayRigTimedForTest(io, allocator, server_key, alpn, &server_relay, 2 * std.time.us_per_s);
    defer rig.server_ep.deinit();
    const relay_client_ep = try picoRelayClientEpTimedForTest(io, allocator, relay_key, alpn, &relay_client_relay, 10 * std.time.us_per_s);
    defer relay_client_ep.deinit();
    const relay_url = tr.RelayUrl.borrowed("https://relay.invalid/");

    const direct = try picoPairForTest(io, direct_ep, rig.server_ep, rig.server_pub);
    defer direct.client.close();
    defer direct.server.close();
    const direct_peer_before = rig.server_ep.testProbeRelayPeerValue(direct.server) orelse return error.TestExpectedDirectRelayPeer;
    try std.testing.expect(direct_peer_before.eql(direct_key.public()));
    const entries_before = rig.server_ep.testSnapshot().relay_peer_entries;
    try std.testing.expectEqual(@as(usize, 1), entries_before);
    const native_before = rig.server_ep.fr3NativeCnxCountForTest();

    var accept_op: PicoRelayOp = .{};
    var accept_task: PicoRelayAcceptOp = .{ .op = &accept_op, .ep = rig.server_ep };
    const accept_thread = try std.Thread.spawn(.{}, PicoRelayAcceptOp.threadMain, .{&accept_task});
    var accept_joined = false;
    defer if (!accept_joined) {
        if (!accept_op.done.load(.acquire)) beginClose(rig.server_ep);
        accept_thread.join();
    };

    var connect_op: PicoRelayOp = .{};
    var connect_task: PicoRelayConnectOp = .{ .op = &connect_op, .ep = relay_client_ep, .peer = rig.server_pub, .url = relay_url };
    const connect_thread = try std.Thread.spawn(.{}, PicoRelayConnectOp.threadMain, .{&connect_task});
    var connect_joined = false;
    defer if (!connect_joined) {
        if (!connect_op.done.load(.acquire)) beginClose(relay_client_ep);
        connect_thread.join();
    };
    const initial_item = captureRelaySentForTest(io, &relay_client_relay, 2000) orelse return error.TestExpectedRelayedInitial;
    defer allocator.free(initial_item.bytes);

    var probe = IncomingFilterProbe{ .outcome = .retry };
    const doors = [_]IncomingFilterOutcome{ .retry, .reject, .ignore };
    for (doors) |outcome| {
        probe.outcome = outcome;
        setIncomingFilter(rig.server_ep, probe.asFilter());
        const before = rig.server_ep.testSnapshot().ingress_datagrams;
        try server_relay.pushInbound(stranger_key.public(), initial_item.bytes);
        waitRelayIngressForTest(io, rig.server_ep, before, 1);
        const snap = rig.server_ep.testSnapshot();
        const peer_now = rig.server_ep.testProbeRelayPeerValue(direct.server);
        const peer_ok = if (peer_now) |p| p.eql(direct_key.public()) else false;
        std.debug.print(
            "pico-relay filter door {s}: entries={d} peer_ok={} native={d} filter_calls={d}\n",
            .{ @tagName(outcome), snap.relay_peer_entries, peer_ok, rig.server_ep.fr3NativeCnxCountForTest(), probe.calls.load(.monotonic) },
        );
        try std.testing.expectEqual(entries_before, snap.relay_peer_entries);
        const peer_after = peer_now orelse return error.TestExpectedDirectRelayPeer;
        try std.testing.expect(peer_after.eql(direct_key.public()));
        try std.testing.expectEqual(native_before, rig.server_ep.fr3NativeCnxCountForTest());
    }

    // Accept: the real Initial creates the connection and ties it to its
    // sender through the filtered door.
    probe.outcome = .accept;
    setIncomingFilter(rig.server_ep, probe.asFilter());
    var stop = std.atomic.Value(bool).init(false);
    var courier_ctx: PicoRelayCourierCtx = .{
        .io = io,
        .a_relay = &relay_client_relay,
        .a_pub = relay_key.public(),
        .b_relay = &server_relay,
        .b_pub = rig.server_pub,
        .stop = &stop,
    };
    const courier = try std.Thread.spawn(.{}, picoRelayCourierThread, .{&courier_ctx});
    defer {
        stop.store(true, .release);
        courier.join();
    }
    const accept_ingress = rig.server_ep.testSnapshot().ingress_datagrams;
    try server_relay.pushInbound(relay_key.public(), initial_item.bytes);
    waitRelayIngressForTest(io, rig.server_ep, accept_ingress, 1);
    const eps = [_]*Endpoint{ relay_client_ep, rig.server_ep };
    const client_conn = try awaitPicoRelayOp(io, &connect_op, eps[0..]);
    defer client_conn.close();
    const server_conn = try awaitPicoRelayOp(io, &accept_op, eps[0..]);
    defer server_conn.close();
    connect_thread.join();
    connect_joined = true;
    accept_thread.join();
    accept_joined = true;
    const conn_peer = rig.server_ep.testProbeRelayPeerValue(server_conn) orelse return error.TestExpectedBoundPeer;
    try std.testing.expect(conn_peer.eql(relay_key.public()));
    const direct_peer_after = rig.server_ep.testProbeRelayPeerValue(direct.server) orelse return error.TestExpectedDirectRelayPeer;
    try std.testing.expect(direct_peer_after.eql(direct_key.public()));
    const entries_after = rig.server_ep.testSnapshot().relay_peer_entries;
    std.debug.print("pico-relay filter accept: entries={d} peer={} filter_calls={d}\n", .{ entries_after, conn_peer.eql(relay_key.public()), probe.calls.load(.monotonic) });
    try std.testing.expectEqual(entries_before + 1, entries_after);

    // Closing endpoint: the refuse-all door creates nothing and changes no entry.
    const closing_key = key.SecretKey.fromBytes([_]u8{0xE5} ** 32);
    var closing_initial: []u8 = undefined;
    {
        var closing_relay_q: TestRelayQueue = .{ .allocator = allocator, .io = io };
        defer closing_relay_q.deinit();
        const closing_ep = try picoRelayClientEpTimedForTest(io, allocator, closing_key, alpn, &closing_relay_q, 2 * std.time.us_per_s);
        defer closing_ep.deinit();
        var cop: PicoRelayOp = .{};
        var ctask: PicoRelayConnectOp = .{ .op = &cop, .ep = closing_ep, .peer = rig.server_pub, .url = relay_url };
        const cthread = try std.Thread.spawn(.{}, PicoRelayConnectOp.threadMain, .{&ctask});
        var cjoined = false;
        defer if (!cjoined) {
            if (!cop.done.load(.acquire)) beginClose(closing_ep);
            cthread.join();
        };
        const citem = captureRelaySentForTest(io, &closing_relay_q, 2000) orelse return error.TestExpectedRelayedInitial;
        closing_initial = citem.bytes;
        beginClose(closing_ep);
        cthread.join();
        cjoined = true;
    }
    defer allocator.free(closing_initial);

    setIncomingFilter(rig.server_ep, null);
    beginClose(rig.server_ep);
    const closing_before = rig.server_ep.testSnapshot();
    const closing_ingress = closing_before.ingress_datagrams;
    try server_relay.pushInbound(stranger_key.public(), closing_initial);
    waitRelayIngressForTest(io, rig.server_ep, closing_ingress, 1);
    const closing_after = rig.server_ep.testSnapshot();
    const peer_closing = rig.server_ep.testProbeRelayPeerValue(direct.server);
    const peer_closing_ok = if (peer_closing) |p| p.eql(direct_key.public()) else false;
    std.debug.print(
        "pico-relay closing endpoint: entries_before={d} entries_after={d} peer_ok={} native={d}\n",
        .{ closing_before.relay_peer_entries, closing_after.relay_peer_entries, peer_closing_ok, rig.server_ep.fr3NativeCnxCountForTest() },
    );
    try std.testing.expectEqual(closing_before.relay_peer_entries, closing_after.relay_peer_entries);
    try std.testing.expectEqual(native_before + 1, rig.server_ep.fr3NativeCnxCountForTest());
    const peer_closing_after = peer_closing orelse return error.TestExpectedDirectRelayPeer;
    try std.testing.expect(peer_closing_after.eql(direct_key.public()));
}

const NetFaultsRouterHandler = struct {
    fn handler(self: *NetFaultsRouterHandler) @import("shared").protocol.ProtocolHandler {
        return .{ .context = self, .vtable = &vtable };
    }
    const vtable: @import("shared").protocol.ProtocolHandler.VTable = .{ .accept = acceptImpl };
    fn acceptImpl(_: *anyopaque, conn: tr.Connection) anyerror!@import("shared").protocol.AcceptDisposition {
        conn.close();
        return .closed;
    }
};
