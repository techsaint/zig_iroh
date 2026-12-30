//! Multipath path model (S1): path identity, status, generations, fixed caps,
//! and pure transitions. Additive only — no connection-core call sites exist
//! yet (S2-S4 land them after the stream-credit round).
//!
//! Wire/behavior contract is pinned noq on the shared wire:
//! - `PathId` is a `u32`; its wire form is a QUIC varint and a varint above
//!   `u32::MAX` is a decode error (noq `connection/paths.rs:28-48`).
//! - Eight concurrent path slots; IDs increase monotonically and are never
//!   recycled (DESIGN.md §2.7). `local_max_path_id` starts at the shipped
//!   `initial_max_path_id` (7) when advertised and bumps by one when a
//!   received PATH_ABANDON starts a path draining (noq
//!   `connection/mod.rs:5335-5348`, `:2831-2840`).
//! - PATH_ABANDON drains for 3·PTO; the last-path grace is also 3·PTO using a
//!   fresh `initial_rtt` (noq `connection/mod.rs:621-668`, `:949-953`).
//! - n0 NAT probe retries are at most NINE sends per candidate per round,
//!   including a candidate admitted mid-round at `Active(9)` (noq
//!   `n0_nat_traversal.rs:19-32`, `:514-530`, `:567-574`; design confirm
//!   review finding N1).

const std = @import("std");
const varint = @import("varint.zig");
const path_cid = @import("path_cid.zig");

// ── Fixed caps and shared constants ─────────────────────────────────────────

/// Concurrent path slots (iroh defaults to eight paths; DESIGN §1.2, §2.7).
pub const max_concurrent_paths: usize = 8;
/// Shipped `initial_max_path_id` value when multipath is advertised (the TP
/// id is 0x3e; DESIGN §3.1). S1 does not emit it.
pub const default_initial_max_path_id: u32 = 7;
/// iroh default remote NAT address cap (DESIGN §1.2, §3.1).
pub const max_nat_addresses: u8 = 32;
/// Per-path CID capacities (noq `CidQueue::LEN` is 5).
pub const max_local_cid_slots: usize = path_cid.max_local_cid_slots;
pub const max_remote_cid_slots: usize = path_cid.max_remote_cid_slots;
/// Outstanding on-path PATH_CHALLENGE slots per generation (fixed table).
pub const max_path_challenges: usize = 8;
/// Abandoned-path drain period and last-path grace, in PTOs.
pub const drain_pto_multiple: u8 = 3;
pub const last_path_grace_pto_multiple: u8 = 3;
/// noq transport error codes (transport_error.rs:164, :161).
pub const path_unstable_or_poor_error_code: u64 = 0x3e76;
pub const no_viable_path_error_code: u64 = 0x10;
/// Path MTU defaults shared with the engine.
pub const min_mtu: u16 = 1200;
pub const mtu_minimum_change: u16 = 20;
pub const mtu_black_hole_threshold: u8 = 3;
pub const initial_congestion_window: u64 = 10 * @as(u64, min_mtu);
pub const initial_rtt_default_ns: i64 = 333_000_000;
/// noq `MAX_NAT_PROBE_ATTEMPTS` (n0_nat_traversal.rs:19-32).
pub const nat_max_probe_attempts: u8 = 9;
pub const nat_retry_base_divisor: u8 = 10;
pub const nat_retry_max_backoff_exponent: u8 = 8;
pub const nat_retry_max_interval_ns: i64 = 2_000_000_000;

// ── PathId ──────────────────────────────────────────────────────────────────

/// Multipath path identifier: a `u32` carried as a QUIC varint.
pub const PathId = struct {
    value: u32 = 0,

    pub const zero: PathId = .{ .value = 0 };
    pub const max: PathId = .{ .value = std.math.maxInt(u32) };

    pub fn init(value: u32) PathId {
        return .{ .value = value };
    }

    /// Reject a decoded varint above `u32::MAX`. noq `PathId::decode` uses
    /// `u32::try_from(v)` and maps overflow to a decode failure — never a
    /// truncation (connection/paths.rs:36-42).
    pub fn fromVarint(raw: u64) !PathId {
        const value = std.math.cast(u32, raw) orelse return error.PathIdOverflow;
        return .{ .value = value };
    }

    /// Decode one varint PathId at `index`, advancing it on success.
    pub fn decode(bytes: []const u8, index: *usize) !PathId {
        const raw = try varint.decodeConsume(bytes, index);
        return fromVarint(raw);
    }

    pub fn encode(self: PathId, out: []u8) !usize {
        return varint.encode(@as(u64, self.value), out);
    }

    pub fn encodeAppend(self: PathId, out: []u8, index: *usize) !void {
        try varint.encodeAppend(@as(u64, self.value), out, index);
    }

    /// Wire size of the encoded varint (`VarInt::size`).
    pub fn size(self: PathId) usize {
        return varint.size(@as(u64, self.value)) catch unreachable;
    }

    /// Next ID, saturating at `u32::MAX` (noq `PathId::saturating_add(1)`).
    pub fn next(self: PathId) PathId {
        return .{ .value = self.value +| 1 };
    }

    pub fn saturatingAdd(self: PathId, rhs: PathId) PathId {
        return .{ .value = self.value +| rhs.value };
    }

    pub fn saturatingSub(self: PathId, rhs: PathId) PathId {
        return .{ .value = self.value -| rhs.value };
    }
};

// ── Path status and lifecycle ───────────────────────────────────────────────

/// QUIC multipath path status (noq `PathStatus`; default Available).
pub const PathStatus = enum {
    available,
    backup,
};

/// Path lifecycle within the fixed slot table.
pub const PathOpenStatus = enum {
    /// Allocated, not yet established/validated.
    opening,
    /// Validated and established.
    open,
    /// Abandoned; draining until 3·PTO elapses.
    abandoned,
    /// Drain elapsed; volatile state may be discarded.
    drained,
};

/// Why a path was abandoned (noq `PathAbandonReason`).
pub const PathAbandonReason = enum {
    application_closed,
    validation_failed,
    timed_out,
    unusable_after_network_change,
    remote_abandoned,
};

/// PATH_ABANDON error code for a local reason. Application closes carry the
/// caller's code; timeout/unstable/network-change carry
/// `PATH_UNSTABLE_OR_POOR` (0x3e76); a remote abandon preserves the peer's
/// code on its event (DESIGN §2.7).
pub fn abandonErrorCode(reason: PathAbandonReason, supplied_code: u64) u64 {
    return switch (reason) {
        .application_closed => supplied_code,
        .validation_failed, .timed_out, .unusable_after_network_change => path_unstable_or_poor_error_code,
        .remote_abandoned => supplied_code,
    };
}

// ── Network path and RTT ────────────────────────────────────────────────────

pub const Ip = union(enum) {
    v4: [4]u8,
    v6: [16]u8,
};

pub const IpPort = struct {
    ip: Ip,
    port: u16,
};

/// The local/remote addressing of one path generation.
pub const FourTuple = struct {
    local: IpPort,
    remote: IpPort,
};

pub const timer_granularity_ns: i64 = 1_000_000;

/// RTT estimator carried by a path generation (RFC 9002 §5.3, same update as
/// the engine's `loss.RttEstimator`; kept independent so `path.zig` stays
/// import-cycle-free).
pub const RttState = struct {
    initial_ns: i64,
    latest_ns: i64,
    smoothed_ns: ?i64 = null,
    variance_ns: i64,
    min_ns: i64,

    pub fn init(initial_rtt_ns: i64) RttState {
        return .{
            .initial_ns = initial_rtt_ns,
            .latest_ns = initial_rtt_ns,
            .variance_ns = @divTrunc(initial_rtt_ns, 2),
            .min_ns = initial_rtt_ns,
        };
    }

    pub fn get(self: RttState) i64 {
        return self.smoothed_ns orelse self.latest_ns;
    }

    pub fn update(self: *RttState, ack_delay_ns: i64, rtt_ns: i64) void {
        self.latest_ns = rtt_ns;
        self.min_ns = @min(self.min_ns, self.latest_ns);
        if (self.smoothed_ns) |smoothed| {
            const adjusted = if (self.min_ns +| ack_delay_ns <= self.latest_ns)
                self.latest_ns - ack_delay_ns
            else
                self.latest_ns;
            const var_sample = if (smoothed > adjusted) smoothed - adjusted else adjusted - smoothed;
            self.variance_ns = @divTrunc((3 *| self.variance_ns) +| var_sample, 4);
            self.smoothed_ns = @divTrunc((7 *| smoothed) +| adjusted, 8);
        } else {
            self.smoothed_ns = self.latest_ns;
            self.variance_ns = @divTrunc(self.latest_ns, 2);
            self.min_ns = self.latest_ns;
        }
    }

    /// RFC 9002 §6.2.1 base term plus the peer's max_ack_delay.
    pub fn ptoBaseNs(self: RttState, max_ack_delay_ns: i64) i64 {
        return self.get() +| @max(4 *| self.variance_ns, timer_granularity_ns) +| @max(max_ack_delay_ns, 0);
    }
};

// ── Challenge state ─────────────────────────────────────────────────────────

pub const ChallengeSlot = struct {
    token: [8]u8 = .{0} ** 8,
    sent_at_ns: i64 = 0,
    used: bool = false,
};

/// On-path PATH_CHALLENGE state for one generation, bounded by a fixed table.
pub const ChallengeState = struct {
    pending_challenge: bool = false,
    lost_count: u32 = 0,
    slots: [max_path_challenges]ChallengeSlot = [_]ChallengeSlot{.{}} ** max_path_challenges,

    /// Request another PATH_CHALLENGE on the next transmit poll.
    pub fn armPending(self: *ChallengeState) void {
        self.pending_challenge = true;
    }

    /// Consume the pending flag; true means emit a fresh challenge now.
    pub fn takePending(self: *ChallengeState) bool {
        if (!self.pending_challenge) return false;
        self.pending_challenge = false;
        return true;
    }

    /// Record a transmitted challenge token. Bounded: a full table drops the
    /// oldest slot to keep outstanding state fixed-size.
    pub fn recordSent(self: *ChallengeState, token: [8]u8, now_ns: i64) void {
        self.pending_challenge = false;
        for (&self.slots) |*slot| {
            if (!slot.used) {
                slot.* = .{ .token = token, .sent_at_ns = now_ns, .used = true };
                return;
            }
        }
        var oldest: usize = 0;
        var i: usize = 1;
        while (i < self.slots.len) : (i += 1) {
            if (self.slots[i].sent_at_ns < self.slots[oldest].sent_at_ns) oldest = i;
        }
        self.slots[oldest] = .{ .token = token, .sent_at_ns = now_ns, .used = true };
    }

    /// PATH_RESPONSE matching: consumes the slot and reports a match.
    pub fn onResponse(self: *ChallengeState, token: [8]u8) bool {
        for (&self.slots) |*slot| {
            if (slot.used and std.mem.eql(u8, &slot.token, &token)) {
                slot.used = false;
                return true;
            }
        }
        return false;
    }

    /// A challenge was deemed lost: re-arm and back off.
    pub fn onLost(self: *ChallengeState) void {
        self.lost_count +|= 1;
        self.pending_challenge = true;
    }

    pub fn outstanding(self: *const ChallengeState) usize {
        var count: usize = 0;
        for (&self.slots) |*slot| {
            if (slot.used) count += 1;
        }
        return count;
    }
};

// ── Path generation ─────────────────────────────────────────────────────────

pub const EcnState = enum { testing, confirmed, failed };

/// State for one 4-tuple generation of a path. A migration replaces this
/// block while the `PathId` stays the same (DESIGN §2.3, §2.8).
pub const PathGeneration = struct {
    generation_id: u64,
    four_tuple: FourTuple,
    validated: bool = false,
    validation_deadline_ns: ?i64 = null,

    rtt: RttState,
    // Congestion / pacing (the live controller attaches in S3; state shape is
    // fixed here so per-generation reset/migration is expressible).
    cc_window: u64 = initial_congestion_window,
    cc_ssthresh: ?u64 = null,
    bytes_in_flight: u64 = 0,
    pacer_tokens: u64 = 0,
    pacer_last_refill_ns: ?i64 = null,
    app_limited: bool = false,

    // DPLPMTUD / black-hole state.
    mtu: u16 = min_mtu,
    mtu_probe_size: ?u16 = null,
    mtu_black_hole_suspicious: u8 = 0,
    mtu_search_resume_at_ns: ?i64 = null,

    // ECN.
    ecn_state: EcnState = .testing,
    sending_ecn: bool = true,

    pto_count: u32 = 0,
    challenge: ChallengeState = .{},
    idle_deadline_ns: ?i64 = null,
    keep_alive_deadline_ns: ?i64 = null,

    pub fn init(generation_id: u64, four_tuple: FourTuple, initial_rtt_ns: i64) PathGeneration {
        return .{
            .generation_id = generation_id,
            .four_tuple = four_tuple,
            .rtt = RttState.init(initial_rtt_ns),
        };
    }

    pub fn ptoBaseNs(self: *const PathGeneration, max_ack_delay_ns: i64) i64 {
        return self.rtt.ptoBaseNs(max_ack_delay_ns);
    }

    /// Reset volatile congestion/pacing state (used when a generation is
    /// replaced, unless a NAT rebinding reuses it).
    pub fn resetCongestion(self: *PathGeneration) void {
        self.cc_window = initial_congestion_window;
        self.cc_ssthresh = null;
        self.bytes_in_flight = 0;
        self.pacer_tokens = 0;
        self.pacer_last_refill_ns = null;
        self.app_limited = false;
        self.pto_count = 0;
    }

    /// Black-hole evidence threshold: reports whether the path MTU must fall
    /// back to `min_mtu` (same outcome semantics as the engine detector).
    pub fn mtuBlackHoleDetected(self: *const PathGeneration) bool {
        return self.mtu_black_hole_suspicious > mtu_black_hole_threshold;
    }
};

// ── Path state ──────────────────────────────────────────────────────────────

pub const MigrateOptions = struct {
    initial_rtt_ns: i64,
    max_ack_delay_ns: i64 = 0,
    /// Pinned NAT-rebinding reuse: keep the previous RTT estimate and
    /// congestion window instead of resetting them.
    reuse_nat_rebinding_state: bool = false,
};

pub const PathState = struct {
    path_id: PathId,
    local_status: PathStatus = .available,
    /// Sequence number of the next local PATH_STATUS frame (noq
    /// `PathStatusState.local_seq`).
    local_status_seq: u64 = 0,
    remote_status: ?PathStatus = null,
    remote_status_seq: ?u64 = null,
    open_status: PathOpenStatus = .opening,
    abandon_code: ?u64 = null,
    drain_deadline_ns: ?i64 = null,

    current: PathGeneration,
    previous: ?PathGeneration = null,

    local_cids: path_cid.LocalCidQueue = .{},
    remote_cids: path_cid.RemoteCidQueue = .{},

    pub fn init(path_id: PathId, four_tuple: FourTuple, initial_rtt_ns: i64, generation_id: u64) PathState {
        return .{
            .path_id = path_id,
            .current = PathGeneration.init(generation_id, four_tuple, initial_rtt_ns),
        };
    }

    /// Local status update: same status is a no-op; a change increments the
    /// sent sequence number and returns the previous status (noq
    /// `PathStatusState.local_update`).
    pub fn setLocalStatus(self: *PathState, status: PathStatus) ?PathStatus {
        if (self.local_status == status) return null;
        const previous = self.local_status;
        self.local_status = status;
        self.local_status_seq +|= 1;
        return previous;
    }

    /// Remote PATH_STATUS_AVAILABLE/BACKUP: update only for a strictly newer
    /// sequence number; equal or stale updates are ignored (noq
    /// `PathStatusState.remote_update`).
    pub fn applyRemoteStatus(self: *PathState, status: PathStatus, status_seq_no: u64) bool {
        if (self.remote_status_seq) |current_seq| {
            if (current_seq >= status_seq_no) return false;
        }
        self.remote_status = status;
        self.remote_status_seq = status_seq_no;
        return true;
    }

    /// A PATH_RESPONSE (or server handshake state) validated the current
    /// generation.
    pub fn markValidated(self: *PathState) void {
        self.current.validated = true;
        self.current.validation_deadline_ns = null;
    }

    /// Transition opening → open; only a validated current generation may
    /// establish (DESIGN §4.2 step 10).
    pub fn establish(self: *PathState) !void {
        if (self.open_status != .opening) return error.NotOpening;
        if (!self.current.validated) return error.NotValidated;
        self.open_status = .open;
    }

    /// Path-local application-data gate: open, validated current generation,
    /// a remote CID available, and BACKUP suppressed while a validated
    /// AVAILABLE path exists (DESIGN §2.6, §5).
    pub fn canCarryApplicationData(self: *const PathState, hasValidatedAvailablePath: bool) bool {
        if (self.open_status != .open or !self.current.validated) return false;
        if (self.remote_cids.activeCount() == 0) return false;
        if (self.local_status == .backup and hasValidatedAvailablePath) return false;
        return true;
    }

    /// Per-path migration: keep the `PathId`, retain the previous generation
    /// (one deep; bounded), create an unvalidated new generation, and arm
    /// validation failure at 3·max(new PTO, previous PTO). Returns the
    /// validation delay (`3·max(new PTO, previous PTO)`) from `now_ns`; the
    /// deadline itself is stored in the new generation.
    pub fn migrate(self: *PathState, four_tuple: FourTuple, generation_id: u64, now_ns: i64, options: MigrateOptions) !i64 {
        if (self.open_status != .open) return error.PathNotOpen;
        const old = self.current;
        var new_gen = PathGeneration.init(generation_id, four_tuple, options.initial_rtt_ns);
        if (options.reuse_nat_rebinding_state) {
            new_gen.rtt = old.rtt;
            new_gen.cc_window = old.cc_window;
            new_gen.cc_ssthresh = old.cc_ssthresh;
        }
        const delay = 3 *| @max(new_gen.ptoBaseNs(options.max_ack_delay_ns), old.ptoBaseNs(options.max_ack_delay_ns));
        new_gen.validation_deadline_ns = now_ns +| delay;
        self.previous = old;
        self.current = new_gen;
        return delay;
    }

    /// Mark abandoned and arm the 3·PTO drain deadline. Returns the deadline.
    pub fn abandon(self: *PathState, now_ns: i64, pto_ns: i64, error_code: u64) !i64 {
        if (self.open_status == .abandoned or self.open_status == .drained) return error.AlreadyAbandoned;
        self.open_status = .abandoned;
        self.abandon_code = error_code;
        const deadline = now_ns +| (@as(i64, drain_pto_multiple) *| pto_ns);
        self.drain_deadline_ns = deadline;
        return deadline;
    }

    /// Drain expiry: discard the previous generation (volatile CC/PMTUD state
    /// is no longer needed); CID retirement state remains until the slot is
    /// released by `PathTable.expireDrains`.
    pub fn expireDrain(self: *PathState, now_ns: i64) bool {
        if (self.open_status != .abandoned) return false;
        const deadline = self.drain_deadline_ns orelse return false;
        if (now_ns < deadline) return false;
        self.open_status = .drained;
        self.previous = null;
        return true;
    }
};

// ── Fixed-capacity path table ───────────────────────────────────────────────

/// Ordered PATH_ACK / path-ID classification (DESIGN §2.7). The order is
/// load-bearing: number space exists; above the smaller of both maxima;
/// allowed and unused; everything else inside the window was used and given up.
pub const PathIdClass = enum {
    /// (1) Number space exists: a live path (opening or open). PATH_ACK
    /// validates normally.
    live,
    /// (2) No number space and `path_id > min(local_max_path_id,
    /// remote_max_path_id)`: PROTOCOL_VIOLATION.
    above_window,
    /// (3) No number space and a member of the allowed-unused set:
    /// unused-admissible (a first authenticated packet may create state in S3;
    /// a PATH_ACK for it is PROTOCOL_VIOLATION per noq).
    allowed_unused,
    /// (4) No number space and not allowed-unused inside the effective window:
    /// the ID was used and given up — silently ignore.
    abandoned,
};

/// Which side opens the path (S2c `openWithId` gates, DESIGN §2.7).
pub const OpenGate = enum {
    /// We open: the ID must be at or below `min(local_max, remote_max)`.
    local,
    /// The peer opens: the ID must be at or below our `local_max_path_id`
    /// (the peer may already have bumped its own maximum and its MAX_PATH_ID
    /// is still in flight).
    peer,
};

pub const LocalAbandon = struct {
    error_code: u64,
    drain_deadline_ns: i64,
};

pub const AbandonOutcome = struct {
    drain_deadline_ns: i64,
    local_max_path_id_bumped: bool,
    no_available_path_deadline_ns: ?i64,
};

/// Result of receiving a peer PATH_ABANDON. `already_abandoned` is the normal
/// echo case (the peer echoes a PATH_ABANDON we sent, or repeats one): a no-op
/// that must not be treated as an error / connection close.
pub const ReceiveAbandonResult = union(enum) {
    abandoned: AbandonOutcome,
    already_abandoned,
};

/// Fixed-capacity path table with the allowed-unused ID set (DESIGN §2.7),
/// never-recycled IDs, drain expiry, ordered PATH_ACK classification, and
/// last-path grace.
pub const PathTable = struct {
    slots: [max_concurrent_paths]?PathState = [_]?PathState{null} ** max_concurrent_paths,
    /// Fixed set of unused numbers up to OUR maximum (at most eight: that
    /// maximum starts at seven and grows by one per given-up number). The
    /// peer's maximum is no part of it: it bounds what we open and how a
    /// PATH_ACK is judged, but the peer may open a number whose MAX_PATH_ID is
    /// still on its way to us.
    allowed_unused: [max_concurrent_paths]?PathId = [_]?PathId{null} ** max_concurrent_paths,
    /// Our maximum as last reflected in `allowed_unused`; null before the
    /// first sync. It only grows, so a used number never comes back.
    synced_window: ?PathId = null,
    local_max_path_id: PathId = .{ .value = default_initial_max_path_id },
    /// The peer's maximum (its `initial_max_path_id` / MAX_PATH_ID). The
    /// effective window is `min(local_max_path_id, remote_max_path_id)`.
    remote_max_path_id: PathId = .{ .value = default_initial_max_path_id },
    /// Set by the first `setRemoteMaxPathId`; from then on the maximum only grows.
    remote_max_known: bool = false,
    no_available_path_deadline_ns: ?i64 = null,

    pub fn init(initial_max_path_id: PathId) PathTable {
        return initWithLimits(initial_max_path_id, initial_max_path_id);
    }

    pub fn initWithLimits(local_max: PathId, remote_max: PathId) PathTable {
        var table: PathTable = .{
            .local_max_path_id = local_max,
            .remote_max_path_id = remote_max,
        };
        table.syncAllowedUnused();
        return table;
    }

    /// `min(local_max_path_id, remote_max_path_id)`: the effective path-ID
    /// window (DESIGN §2.7; noq `Connection::max_path_id`).
    pub fn effectiveMaxPathId(self: *const PathTable) PathId {
        return if (self.remote_max_path_id.value < self.local_max_path_id.value)
            self.remote_max_path_id
        else
            self.local_max_path_id;
    }

    fn isLiveSlot(self: *const PathTable, id: PathId) bool {
        for (&self.slots) |*slot| {
            if (slot.*) |*path| {
                if (path.path_id.value == id.value and
                    (path.open_status == .opening or path.open_status == .open)) return true;
            }
        }
        return false;
    }

    fn isAbandonedSlot(self: *const PathTable, id: PathId) bool {
        for (&self.slots) |*slot| {
            if (slot.*) |*path| {
                if (path.path_id.value == id.value and
                    (path.open_status == .abandoned or path.open_status == .drained)) return true;
            }
        }
        return false;
    }

    fn allowedUnusedIndex(self: *const PathTable, id: PathId) ?usize {
        var i: usize = 0;
        while (i < self.allowed_unused.len) : (i += 1) {
            if (self.allowed_unused[i]) |member| {
                if (member.value == id.value) return i;
            }
        }
        return null;
    }

    pub fn isAllowedUnused(self: *const PathTable, id: PathId) bool {
        return self.allowedUnusedIndex(id) != null;
    }

    fn addAllowedUnused(self: *PathTable, id: PathId) void {
        if (self.allowedUnusedIndex(id) != null) return;
        if (self.isLiveSlot(id) or self.isAbandonedSlot(id)) return;
        var i: usize = 0;
        while (i < self.allowed_unused.len) : (i += 1) {
            if (self.allowed_unused[i] == null) {
                self.allowed_unused[i] = id;
                return;
            }
        }
    }

    fn removeAllowedUnused(self: *PathTable, id: PathId) void {
        if (self.allowedUnusedIndex(id)) |i| self.allowed_unused[i] = null;
    }

    /// Add the numbers that a larger maximum of ours newly allows; the first
    /// call fills in `0..=local_max_path_id`.
    pub fn syncAllowedUnused(self: *PathTable) void {
        const max = self.local_max_path_id.value;
        var v: u64 = if (self.synced_window) |w| @as(u64, w.value) + 1 else 0;
        if (v > max) return;
        while (v <= max) : (v += 1) self.addAllowedUnused(PathId.init(@intCast(v)));
        self.synced_window = self.local_max_path_id;
    }

    /// The peer's maximum: first from its transport parameter (may be lower than
    /// the default here), then from MAX_PATH_ID. After the first call it only
    /// grows, as in noq.
    pub fn setRemoteMaxPathId(self: *PathTable, remote_max: PathId) void {
        if (self.remote_max_known and remote_max.value <= self.remote_max_path_id.value) return;
        self.remote_max_known = true;
        self.remote_max_path_id = remote_max;
    }

    pub fn count(self: *const PathTable) usize {
        var n: usize = 0;
        for (&self.slots) |*slot| {
            if (slot.* != null) n += 1;
        }
        return n;
    }

    pub fn liveCount(self: *const PathTable) usize {
        var n: usize = 0;
        for (&self.slots) |*slot| {
            if (slot.*) |*path| {
                if (path.open_status == .opening or path.open_status == .open) n += 1;
            }
        }
        return n;
    }

    pub fn find(self: *PathTable, path_id: PathId) ?*PathState {
        for (&self.slots) |*slot| {
            if (slot.*) |*path| {
                if (path.path_id.value == path_id.value and path.open_status != .drained) return path;
            }
        }
        return null;
    }

    fn findLive(self: *PathTable, path_id: PathId) ?*PathState {
        for (&self.slots) |*slot| {
            if (slot.*) |*path| {
                if (path.path_id.value == path_id.value and
                    (path.open_status == .opening or path.open_status == .open)) return path;
            }
        }
        return null;
    }

    /// S2c (DESIGN §2.7, API plus tests only — S3 admits first packets with
    /// it): open a path with an EXPLICIT path ID. `gate` selects the side:
    /// `.local` checks `id <= min(local_max, remote_max)`; `.peer` checks
    /// `id <= local_max_path_id`. Both require allowed-unused membership and a
    /// free fixed slot; an ID that was used or given up is never recycled.
    pub fn openWithId(
        self: *PathTable,
        id: PathId,
        four_tuple: FourTuple,
        initial_rtt_ns: i64,
        generation_id: u64,
        gate: OpenGate,
    ) !*PathState {
        const limit = switch (gate) {
            .local => self.effectiveMaxPathId(),
            .peer => self.local_max_path_id,
        };
        if (id.value > limit.value) return error.PathIdAboveLimit;
        if (self.find(id) != null or self.isAbandonedSlot(id)) return error.PathIdAlreadyUsed;
        if (!self.isAllowedUnused(id)) return error.PathIdNotAllowed;
        var target: ?usize = null;
        for (&self.slots, 0..) |*slot, i| {
            if (slot.* == null) {
                target = i;
                break;
            }
        }
        if (target == null) return error.PathTableFull;
        self.removeAllowedUnused(id);
        self.slots[target.?] = PathState.init(id, four_tuple, initial_rtt_ns, generation_id);
        self.no_available_path_deadline_ns = null;
        return &self.slots[target.?].?;
    }

    /// Allocate the lowest allowed-unused path ID (local gate) and a free
    /// slot. `path 0` is the first ID allocated; IDs are never reused.
    /// Opening a path cancels any last-path grace timer.
    pub fn open(self: *PathTable, four_tuple: FourTuple, initial_rtt_ns: i64, generation_id: u64) !*PathState {
        var target: ?usize = null;
        for (&self.slots, 0..) |*slot, i| {
            if (slot.* == null) {
                target = i;
                break;
            }
        }
        if (target == null) return error.PathTableFull;
        var best: ?PathId = null;
        const limit = self.effectiveMaxPathId().value;
        for (self.allowed_unused) |member| {
            if (member) |id| {
                if (id.value > limit) continue;
                if (best == null or id.value < best.?.value) best = id;
            }
        }
        const id = best orelse return error.PathIdExhausted;
        return self.openWithId(id, four_tuple, initial_rtt_ns, generation_id, .local);
    }

    /// Ordered PATH_ACK / path-ID classification (DESIGN §2.7):
    /// (1) number space exists (live slot) → `.live`;
    /// (2) above `min(local_max, remote_max)` → `.above_window`;
    /// (3) allowed-unused set member → `.allowed_unused`;
    /// (4) everything else inside the window was used and given up →
    ///     `.abandoned` (silently ignored).
    pub fn classifyPathId(self: *const PathTable, path_id: PathId) PathIdClass {
        for (&self.slots) |*slot| {
            if (slot.*) |*path| {
                if (path.path_id.value == path_id.value) {
                    return switch (path.open_status) {
                        .opening, .open => .live,
                        .abandoned, .drained => .abandoned,
                    };
                }
            }
        }
        if (path_id.value > self.effectiveMaxPathId().value) return .above_window;
        if (self.isAllowedUnused(path_id)) return .allowed_unused;
        return .abandoned;
    }

    /// Local abandon: closing the last open path is `LastOpenPath`; a remote
    /// abandon of the last path is allowed (handled in `receiveAbandon`).
    pub fn abandonLocal(
        self: *PathTable,
        path_id: PathId,
        reason: PathAbandonReason,
        application_code: u64,
        now_ns: i64,
        max_ack_delay_ns: i64,
    ) !LocalAbandon {
        const path = self.findLive(path_id) orelse return error.UnknownPath;
        if (self.liveCount() == 1) return error.LastOpenPath;
        const pto = path.current.ptoBaseNs(max_ack_delay_ns);
        const code = abandonErrorCode(reason, application_code);
        const deadline = try path.abandon(now_ns, pto, code);
        return .{ .error_code = code, .drain_deadline_ns = deadline };
    }

    /// Receive PATH_ABANDON: abandon + drain at `now + 3·PTO`, bump
    /// `local_max_path_id` by one on the first drain, and start the 3·PTO
    /// last-path grace (fresh initial RTT) when the abandoned path was the
    /// last live path (noq `connection/mod.rs:5304-5349`, `:621-668`).
    /// A PATH_ABANDON for a path already abandoned locally returns
    /// `.already_abandoned` (no state change, not an error); an ID never
    /// opened returns `error.UnknownPath`.
    pub fn receiveAbandon(
        self: *PathTable,
        path_id: PathId,
        now_ns: i64,
        max_ack_delay_ns: i64,
        error_code: u64,
    ) !ReceiveAbandonResult {
        const path = self.find(path_id) orelse {
            if (self.classifyPathId(path_id) == .abandoned) return .already_abandoned;
            return error.UnknownPath;
        };
        switch (path.open_status) {
            .abandoned => return .already_abandoned,
            .opening, .open => {},
            .drained => unreachable, // `find` skips drained slots
        }
        const is_last = self.liveCount() == 1;
        const pto = path.current.ptoBaseNs(max_ack_delay_ns);
        const deadline = try path.abandon(now_ns, pto, error_code);
        var bumped = false;
        const next_max = self.local_max_path_id.next();
        if (next_max.value > self.local_max_path_id.value) {
            self.local_max_path_id = next_max;
            bumped = true;
            // The effective window may have grown: the new ID becomes
            // allowed-unused (the abandoned ID never returns to the set).
            self.syncAllowedUnused();
        }
        var grace_deadline: ?i64 = null;
        if (is_last) {
            const fresh = RttState.init(initial_rtt_default_ns);
            grace_deadline = now_ns +| (@as(i64, last_path_grace_pto_multiple) *| fresh.ptoBaseNs(max_ack_delay_ns));
            self.no_available_path_deadline_ns = grace_deadline;
        }
        return .{ .abandoned = .{
            .drain_deadline_ns = deadline,
            .local_max_path_id_bumped = bumped,
            .no_available_path_deadline_ns = grace_deadline,
        } };
    }

    /// Drop every slot whose drain deadline has elapsed; returns how many
    /// were released. A given-up ID never re-enters `allowed_unused`, so a
    /// PATH_ACK for the discarded ID is still classified abandoned.
    pub fn expireDrains(self: *PathTable, now_ns: i64) usize {
        var released: usize = 0;
        for (&self.slots) |*slot| {
            if (slot.*) |*path| {
                if (path.expireDrain(now_ns)) {
                    slot.* = null;
                    released += 1;
                }
            }
        }
        return released;
    }

    /// Last-path grace expired: connection closes with NO_VIABLE_PATH unless a
    /// replacement path opened (which cancels the deadline).
    pub fn noAvailablePathExpired(self: *const PathTable, now_ns: i64) bool {
        const deadline = self.no_available_path_deadline_ns orelse return false;
        return now_ns >= deadline and self.liveCount() == 0;
    }
};

// ── n0 NAT traversal retry model (nine sends per round candidate) ───────────

/// noq `retry_delay` (n0_nat_traversal.rs:306-342): base `initial_rtt/10`,
/// exponential backoff difference, capped at 2 s. With `attempt = 0` the
/// first retry timer fires after `base`; attempt 1 also yields `base`, etc.
pub fn natRetryDelayNs(initial_rtt_ns: i64, attempt: u8) i64 {
    const base = @divTrunc(initial_rtt_ns, nat_retry_base_divisor);
    const exponent: u6 = @intCast(@min(attempt, nat_retry_max_backoff_exponent));
    const interval: i64 = if (exponent == 0)
        base
    else
        base *| ((@as(i64, 1) << exponent) - (@as(i64, 1) << (exponent - 1)));
    return @min(interval, nat_retry_max_interval_ns);
}

/// Per-candidate NAT probe budget for one round (noq `ProbeState`).
pub const NatProbeState = union(enum) {
    active: u8,
    succeeded,

    /// Fresh round: the initial probe is sent immediately (`queue_retries` is
    /// not called for it), leaving `MAX - 1 = 8` retries → nine total sends.
    pub fn afterInitialSend() NatProbeState {
        return .{ .active = nat_max_probe_attempts - 1 };
    }

    /// Candidate admitted mid-round (`add_remote_address`): no immediate probe
    /// is queued; `queue_retries` decrements then sends, so `Active(9)` yields
    /// exactly nine sends, not ten (confirm-review N1).
    pub fn admittedMidRound() NatProbeState {
        return .{ .active = nat_max_probe_attempts };
    }

    /// One retry tick: decrement remaining and report whether a probe is owed
    /// this tick (noq `queue_retries`: decrement then send).
    pub fn queueRetry(self: *NatProbeState) bool {
        switch (self.*) {
            .active => |left| {
                if (left > 0) {
                    self.* = .{ .active = left - 1 };
                    return true;
                }
                return false;
            },
            .succeeded => return false,
        }
    }

    pub fn markSucceeded(self: *NatProbeState) void {
        self.* = .succeeded;
    }

    pub fn remaining(self: NatProbeState) u8 {
        return switch (self) {
            .active => |r| r,
            .succeeded => 0,
        };
    }
};

// ── Compile-time size assertions ────────────────────────────────────────────

comptime {
    // PathId is exactly the wire u32.
    if (@sizeOf(PathId) != 4) @compileError("PathId must be 4 bytes (u32)");
    if (@sizeOf(PathStatus) != 1) @compileError("PathStatus must be 1 byte");
    if (@sizeOf(PathOpenStatus) != 1) @compileError("PathOpenStatus must be 1 byte");
    if (@sizeOf(PathIdClass) != 1) @compileError("PathIdClass must be 1 byte");
    // Per-path fixed caps: a generation/state/table stays within its budget so
    // the eight-slot table is a bounded, peer-uninfluenceable allocation.
    if (@sizeOf(PathGeneration) > 512) @compileError("PathGeneration exceeds its 512-byte budget");
    if (@sizeOf(PathState) > 2048) @compileError("PathState exceeds its 2048-byte budget");
    if (@sizeOf(PathTable) > 24 * 1024) @compileError("PathTable exceeds its 24 KiB budget");
}

// ── Tests ───────────────────────────────────────────────────────────────────

const test_local_tuple: FourTuple = .{
    .local = .{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .port = 4433 },
    .remote = .{ .ip = .{ .v4 = .{ 10, 0, 0, 2 } }, .port = 4434 },
};

const test_remote_tuple: FourTuple = .{
    .local = .{ .ip = .{ .v4 = .{ 10, 0, 0, 1 } }, .port = 4433 },
    .remote = .{ .ip = .{ .v4 = .{ 10, 0, 0, 3 } }, .port = 4435 },
};

fn testCid(byte: u8) !@import("packet.zig").ConnectionId {
    return @import("packet.zig").ConnectionId.init(&.{ byte, 0xaa, 0xbb });
}

test "S1 PathId: u32 varint round-trip and above-u32::MAX rejection" {
    const values = [_]u32{ 0, 1, 63, 64, 16_383, 16_384, 0x3fff_ffff, 0xffff_ffff };
    var buf: [8]u8 = undefined;
    for (values) |value| {
        const id = PathId.init(value);
        const len = try id.encode(&buf);
        try std.testing.expectEqual(id.size(), len);
        var index: usize = 0;
        const decoded = try PathId.decode(&buf, &index);
        try std.testing.expectEqual(value, decoded.value);
        try std.testing.expectEqual(len, index);
    }

    // Varint above u32::MAX is a decode error, never a truncation.
    var overflow_buf: [8]u8 = undefined;
    var overflow_index: usize = 0;
    const overflow_len = try varint.encode(@as(u64, 1) << 32, &overflow_buf);
    overflow_index = 0;
    try std.testing.expectError(error.PathIdOverflow, PathId.decode(overflow_buf[0..overflow_len], &overflow_index));
    try std.testing.expectEqual(@as(u64, 1) << 32, (try varint.decode(overflow_buf[0..overflow_len])).value);
    // Truncated varint is rejected too.
    overflow_index = 0;
    try std.testing.expectError(error.TruncatedVarInt, PathId.decode(&.{0x40}, &overflow_index));

    // Saturating arithmetic and monotone next.
    try std.testing.expectEqual(@as(u32, 1), PathId.zero.next().value);
    try std.testing.expectEqual(std.math.maxInt(u32), PathId.max.next().value);
    try std.testing.expectEqual(std.math.maxInt(u32), PathId.max.saturatingAdd(PathId.init(5)).value);
    try std.testing.expectEqual(@as(u32, 0), PathId.zero.saturatingSub(PathId.init(5)).value);
}

test "S1 path status transitions mirror noq PathStatusState" {
    var path = PathState.init(PathId.zero, test_local_tuple, initial_rtt_default_ns, 1);
    try std.testing.expectEqual(PathStatus.available, path.local_status);
    try std.testing.expectEqual(@as(u64, 0), path.local_status_seq);

    // Same status is a no-op; a change bumps the sent sequence number.
    try std.testing.expect(path.setLocalStatus(.available) == null);
    try std.testing.expectEqual(@as(u64, 0), path.local_status_seq);
    try std.testing.expectEqual(PathStatus.available, path.setLocalStatus(.backup).?);
    try std.testing.expectEqual(PathStatus.backup, path.local_status);
    try std.testing.expectEqual(@as(u64, 1), path.local_status_seq);

    // Remote status requires a strictly newer sequence number.
    try std.testing.expect(path.applyRemoteStatus(.backup, 5));
    try std.testing.expectEqual(PathStatus.backup, path.remote_status.?);
    try std.testing.expect(!path.applyRemoteStatus(.available, 5));
    try std.testing.expect(!path.applyRemoteStatus(.available, 4));
    try std.testing.expect(path.applyRemoteStatus(.available, 6));
    try std.testing.expectEqual(PathStatus.available, path.remote_status.?);
}

test "S1 path lifecycle: validation gates open and application data; abandon drains 3*PTO" {
    var path = PathState.init(PathId.zero, test_local_tuple, initial_rtt_default_ns, 1);
    try std.testing.expectError(error.NotValidated, path.establish());
    try std.testing.expect(!path.canCarryApplicationData(false));

    path.markValidated();
    try std.testing.expect(path.current.validated);
    try path.establish();
    try std.testing.expectEqual(PathOpenStatus.open, path.open_status);

    // Application data needs a remote CID; BACKUP is suppressed while an
    // AVAILABLE path exists.
    try std.testing.expect(!path.canCarryApplicationData(false));
    _ = try path.remote_cids.push(try testCid(1), [_]u8{1} ** 16);
    try std.testing.expect(path.canCarryApplicationData(false));
    _ = path.setLocalStatus(.backup);
    try std.testing.expect(!path.canCarryApplicationData(true));
    try std.testing.expect(path.canCarryApplicationData(false));

    // Abandon: code mapping, 3*PTO drain deadline, no double abandon.
    const error_code = abandonErrorCode(.timed_out, 42);
    try std.testing.expectEqual(path_unstable_or_poor_error_code, error_code);
    const pto: i64 = 50_000_000;
    const now: i64 = 1_000_000_000;
    const deadline = try path.abandon(now, pto, error_code);
    try std.testing.expectEqual(now + 3 * pto, deadline);
    try std.testing.expectEqual(PathOpenStatus.abandoned, path.open_status);
    try std.testing.expectError(error.AlreadyAbandoned, path.abandon(now, pto, error_code));
    try std.testing.expect(!path.expireDrain(now + 3 * pto - 1));
    try std.testing.expect(path.expireDrain(now + 3 * pto));
    try std.testing.expectEqual(PathOpenStatus.drained, path.open_status);

    // Abandon-code contract: application close keeps the caller code;
    // timeout/unstable/network-change map to 0x3e76; remote preserves peer code.
    try std.testing.expectEqual(@as(u64, 0x4242), abandonErrorCode(.application_closed, 0x4242));
    try std.testing.expectEqual(path_unstable_or_poor_error_code, abandonErrorCode(.validation_failed, 0));
    try std.testing.expectEqual(path_unstable_or_poor_error_code, abandonErrorCode(.unusable_after_network_change, 0));
    try std.testing.expectEqual(@as(u64, 0x77), abandonErrorCode(.remote_abandoned, 0x77));
}

test "S1 migration: keeps path id, retains previous generation, arms 3*max(new,prev PTO)" {
    var path = PathState.init(PathId.init(3), test_local_tuple, initial_rtt_default_ns, 1);
    path.markValidated();
    try path.establish();

    // Collect an RTT sample so the previous PTO differs from the fresh one.
    // 400 ms sample → old PTO 400 + 800 + ack_delay > fresh 333 + 666 + ack_delay.
    path.current.rtt.update(5_000_000, 400_000_000);
    path.current.cc_window = 30_000;
    path.current.bytes_in_flight = 4_000;
    path.current.mtu = 1400;
    path.current.mtu_probe_size = 1452;

    const now: i64 = 5_000_000_000;
    const ack_delay: i64 = 10_000_000;
    const delay = try path.migrate(test_remote_tuple, 2, now, .{
        .initial_rtt_ns = initial_rtt_default_ns,
        .max_ack_delay_ns = ack_delay,
    });

    try std.testing.expectEqual(@as(u32, 3), path.path_id.value);
    try std.testing.expectEqual(@as(u64, 1), path.previous.?.generation_id);
    try std.testing.expect(path.previous.?.validated);
    try std.testing.expectEqual(@as(u64, 2), path.current.generation_id);
    try std.testing.expect(!path.current.validated);
    try std.testing.expectEqual(test_remote_tuple.remote.port, path.current.four_tuple.remote.port);

    // New generation resets RTT/CC/MTU volatile state.
    try std.testing.expectEqual(initial_rtt_default_ns, path.current.rtt.get());
    try std.testing.expectEqual(initial_congestion_window, path.current.cc_window);
    try std.testing.expectEqual(@as(u64, 0), path.current.bytes_in_flight);
    try std.testing.expectEqual(min_mtu, path.current.mtu);
    try std.testing.expect(path.current.mtu_probe_size == null);

    // Validation failure deadline is 3*max(new PTO, previous PTO).
    const old_pto = path.previous.?.ptoBaseNs(ack_delay);
    const new_pto = path.current.ptoBaseNs(ack_delay);
    try std.testing.expectEqual(3 * @max(new_pto, old_pto), delay);
    try std.testing.expectEqual(now + delay, path.current.validation_deadline_ns.?);
    try std.testing.expect(old_pto > new_pto);

    // A second migration replaces the retained previous generation (bounded).
    _ = try path.migrate(test_local_tuple, 3, now + 1, .{ .initial_rtt_ns = initial_rtt_default_ns });
    try std.testing.expectEqual(@as(u64, 2), path.previous.?.generation_id);
    try std.testing.expectEqual(@as(u64, 3), path.current.generation_id);

    // NAT-rebinding reuse keeps the previous RTT estimate and congestion window.
    var reused = PathState.init(PathId.init(4), test_local_tuple, initial_rtt_default_ns, 1);
    reused.markValidated();
    try reused.establish();
    reused.current.rtt.update(0, 80_000_000);
    reused.current.cc_window = 25_000;
    _ = try reused.migrate(test_remote_tuple, 2, 100, .{
        .initial_rtt_ns = initial_rtt_default_ns,
        .reuse_nat_rebinding_state = true,
    });
    try std.testing.expectEqual(@as(i64, 80_000_000), reused.current.rtt.get());
    try std.testing.expectEqual(@as(u64, 25_000), reused.current.cc_window);
}

test "S1 abandon: 3*PTO saturates on a huge PTO instead of overflowing" {
    var path = PathState.init(PathId.zero, test_local_tuple, initial_rtt_default_ns, 1);
    path.markValidated();
    try path.establish();
    const deadline = try path.abandon(1_000_000_000, std.math.maxInt(i64), 0);
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), deadline);
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), path.drain_deadline_ns.?);
}

test "S1 migrate: 3*max PTO saturates on a huge PTO instead of overflowing" {
    // initial RTT 1.1e18 yields PTO ~3.3e18 (no overflow inside the estimator)
    // while 3*PTO exceeds i64::MAX.
    const huge_rtt: i64 = 1_100_000_000_000_000_000;
    var path = PathState.init(PathId.zero, test_local_tuple, huge_rtt, 1);
    path.markValidated();
    try path.establish();
    const delay = try path.migrate(test_remote_tuple, 2, 0, .{ .initial_rtt_ns = huge_rtt });
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), delay);
    try std.testing.expectEqual(@as(i64, std.math.maxInt(i64)), path.current.validation_deadline_ns.?);
}

test "S1 saturating PTO arithmetic: huge max_ack_delay / RTT does not overflow" {
    const max_i64: i64 = std.math.maxInt(i64);

    // ptoBaseNs: the variance multiply and both adds saturate.
    const rtt = RttState.init(initial_rtt_default_ns);
    try std.testing.expectEqual(max_i64, rtt.ptoBaseNs(max_i64));

    // RttState.update: 3*variance + sample and 7*smoothed + adjusted saturate.
    var extreme = RttState.init(initial_rtt_default_ns);
    extreme.update(max_i64, max_i64);
    extreme.update(max_i64, max_i64);
    try std.testing.expectEqual(@divTrunc(max_i64, 4), extreme.variance_ns);
    try std.testing.expectEqual(@divTrunc(max_i64, 8), extreme.smoothed_ns.?);

    // Last-path grace: ptoBaseNs add saturates with max_ack_delay = i64::MAX.
    var table_max = PathTable.init(PathId.init(default_initial_max_path_id));
    const pm = try table_max.open(test_local_tuple, initial_rtt_default_ns, 1);
    pm.markValidated();
    try pm.establish();
    const out_max = (try table_max.receiveAbandon(PathId.zero, 1_000_000_000, max_i64, 0xbeef)).abandoned;
    try std.testing.expectEqual(max_i64, out_max.no_available_path_deadline_ns.?);
    try std.testing.expectEqual(max_i64, out_max.drain_deadline_ns);

    // Last-path grace: 3*PTO saturates when PTO itself fits in i64.
    var table_mul = PathTable.init(PathId.init(default_initial_max_path_id));
    const p3 = try table_mul.open(test_local_tuple, initial_rtt_default_ns, 1);
    p3.markValidated();
    try p3.establish();
    const out_mul = (try table_mul.receiveAbandon(PathId.zero, 0, 3_100_000_000_000_000_000, 0xbeef)).abandoned;
    try std.testing.expectEqual(max_i64, out_mul.no_available_path_deadline_ns.?);
    try std.testing.expectEqual(max_i64, out_mul.drain_deadline_ns);

    // natRetryDelayNs: the exponential backoff multiply saturates, then caps at 2 s.
    try std.testing.expectEqual(nat_retry_max_interval_ns, natRetryDelayNs(max_i64, 8));
}

test "S1 path table: eight-slot cap, monotone IDs, drain, allowed-unused classification (N6/S2c)" {
    var table = PathTable.init(PathId.init(default_initial_max_path_id));
    try std.testing.expectEqual(@as(usize, 8), max_concurrent_paths);
    try std.testing.expectEqual(@as(u32, 7), table.local_max_path_id.value);

    var gen: u64 = 1;
    var i: u32 = 0;
    while (i < max_concurrent_paths) : (i += 1) {
        const p = try table.open(test_local_tuple, initial_rtt_default_ns, gen);
        gen += 1;
        try std.testing.expectEqual(i, p.path_id.value);
        p.markValidated();
        try p.establish();
        p.current.rtt.update(0, 40_000_000); // PTO = 40ms + max(80ms,1ms)
    }
    try std.testing.expectEqual(@as(usize, 8), table.count());
    try std.testing.expectEqual(@as(usize, 8), table.liveCount());
    try std.testing.expectEqual(PathIdClass.live, table.classifyPathId(PathId.init(3)));
    try std.testing.expectError(error.PathTableFull, table.open(test_local_tuple, initial_rtt_default_ns, gen));

    // Remote abandon of a non-last path: drain 3*PTO and bump local max by one.
    const now: i64 = 10_000_000_000;
    const pto = table.find(PathId.init(3)).?.current.ptoBaseNs(0);
    const out = try table.receiveAbandon(PathId.init(3), now, 0, 0x99);
    try std.testing.expectEqual(now + 3 * pto, out.abandoned.drain_deadline_ns);
    try std.testing.expect(out.abandoned.local_max_path_id_bumped);
    try std.testing.expectEqual(@as(u32, 8), table.local_max_path_id.value);
    try std.testing.expect(out.abandoned.no_available_path_deadline_ns == null);
    try std.testing.expectEqual(@as(usize, 7), table.liveCount());
    try std.testing.expectEqual(PathIdClass.abandoned, table.classifyPathId(PathId.init(3)));
    try std.testing.expectEqual(@as(usize, 8), table.count()); // still draining

    // Echo: a peer PATH_ABANDON for an already-abandoned path is a distinct
    // no-op outcome (not an error), with no second bump/drain or state change.
    const echo = try table.receiveAbandon(PathId.init(3), now + 1, 0, 0);
    switch (echo) {
        .already_abandoned => {},
        .abandoned => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u32, 8), table.local_max_path_id.value);
    try std.testing.expectEqual(@as(usize, 7), table.liveCount());
    try std.testing.expect(table.no_available_path_deadline_ns == null);

    // An ID that was never opened stays an error.
    try std.testing.expectError(error.UnknownPath, table.receiveAbandon(PathId.init(99), now, 0, 0));

    // Drain expiry frees the slot; high-water survives so the ID stays abandoned.
    try std.testing.expectEqual(@as(usize, 0), table.expireDrains(now + 3 * pto - 1));
    try std.testing.expectEqual(@as(usize, 1), table.expireDrains(now + 3 * pto));
    try std.testing.expectEqual(@as(usize, 7), table.count());
    try std.testing.expect(table.find(PathId.init(3)) == null);
    try std.testing.expectEqual(PathIdClass.abandoned, table.classifyPathId(PathId.init(3)));

    // IDs are monotone and never recycled. The local bump to 8 is not usable
    // until the peer's maximum allows it too (local gate = min(local, remote)):
    // the effective window is still 0..=7, so no ID is allowed-unused yet.
    try std.testing.expectEqual(@as(u32, 8), table.local_max_path_id.value);
    try std.testing.expectError(error.PathIdExhausted, table.open(test_local_tuple, initial_rtt_default_ns, gen));
    // A peer MAX_PATH_ID of 8 grows the effective window: ID 8 is allowed-unused
    // and the freed slot accepts it. ID 3 (given up) never returns to the set.
    table.setRemoteMaxPathId(PathId.init(8));
    try std.testing.expectEqual(PathIdClass.allowed_unused, table.classifyPathId(PathId.init(8)));
    const next = try table.open(test_local_tuple, initial_rtt_default_ns, gen);
    try std.testing.expectEqual(@as(u32, 8), next.path_id.value);
    try std.testing.expectEqual(PathIdClass.live, table.classifyPathId(PathId.init(8)));
    try std.testing.expectEqual(PathIdClass.abandoned, table.classifyPathId(PathId.init(3)));
    try std.testing.expect(!table.isAllowedUnused(PathId.init(3)));

    // Ordered classification: a window grown to 10 makes 9 and 10 allowed-unused
    // (unused-admissible) while 11 is above the smaller of both maxima. A lower
    // maximum afterwards changes nothing.
    table.local_max_path_id = PathId.init(10);
    table.syncAllowedUnused();
    table.setRemoteMaxPathId(PathId.init(10));
    table.setRemoteMaxPathId(PathId.init(2));
    try std.testing.expectEqual(PathIdClass.allowed_unused, table.classifyPathId(PathId.init(9)));
    try std.testing.expectEqual(PathIdClass.allowed_unused, table.classifyPathId(PathId.init(10)));
    try std.testing.expectEqual(PathIdClass.above_window, table.classifyPathId(PathId.init(11)));
}

test "S1 path table: local abandon of last path is LastOpenPath; remote abandon starts grace" {
    var table = PathTable.init(PathId.init(default_initial_max_path_id));
    const p0 = try table.open(test_local_tuple, initial_rtt_default_ns, 1);
    p0.markValidated();
    try p0.establish();

    // Closing the only open path locally is LastOpenPath.
    try std.testing.expectError(error.LastOpenPath, table.abandonLocal(PathId.zero, .application_closed, 7, 1000, 0));

    const p1 = try table.open(test_remote_tuple, initial_rtt_default_ns, 2);
    p1.markValidated();
    try p1.establish();

    // Closing a non-last path locally uses the caller code and drains 3*PTO.
    const local_out = try table.abandonLocal(PathId.init(1), .application_closed, 0x4242, 1000, 0);
    try std.testing.expectEqual(@as(u64, 0x4242), local_out.error_code);
    try std.testing.expectEqual(@as(usize, 1), table.liveCount());

    // Remote abandon of the last live path is allowed and arms the 3*PTO
    // grace using a fresh initial RTT.
    const ack_delay: i64 = 25_000_000;
    const now: i64 = 2_000_000_000;
    const out = (try table.receiveAbandon(PathId.zero, now, ack_delay, 0xbeef)).abandoned;
    try std.testing.expect(out.no_available_path_deadline_ns != null);
    const fresh_pto = RttState.init(initial_rtt_default_ns).ptoBaseNs(ack_delay);
    try std.testing.expectEqual(now + 3 * fresh_pto, out.no_available_path_deadline_ns.?);
    try std.testing.expectEqual(@as(usize, 0), table.liveCount());
    try std.testing.expect(!table.noAvailablePathExpired(now + 3 * fresh_pto - 1));
    try std.testing.expect(table.noAvailablePathExpired(now + 3 * fresh_pto));

    // Opening a replacement path cancels the grace deadline.
    const replacement = try table.open(test_remote_tuple, initial_rtt_default_ns, 3);
    try std.testing.expectEqual(PathId.init(2), replacement.path_id);
    try std.testing.expect(table.no_available_path_deadline_ns == null);
    try std.testing.expect(!table.noAvailablePathExpired(now + 100 * fresh_pto));
}

test "S1 challenge state: bounded table, response matching, loss re-arm" {
    var challenge: ChallengeState = .{};
    challenge.armPending();
    try std.testing.expect(challenge.takePending());
    try std.testing.expect(!challenge.takePending());

    var token: [8]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8 };
    var len: usize = 0;
    while (len < max_path_challenges + 3) : (len += 1) {
        token[7] = @intCast(len);
        challenge.recordSent(token, 100 + @as(i64, @intCast(len)));
    }
    try std.testing.expectEqual(max_path_challenges, challenge.outstanding());
    // Token 0 was the oldest and was displaced by the bounded table.
    try std.testing.expect(!challenge.onResponse(.{ 't', 'o', 'k', 0, 0, 0, 0, 0 }));
    token[7] = @intCast(max_path_challenges + 2);
    try std.testing.expect(challenge.onResponse(token));
    try std.testing.expectEqual(max_path_challenges - 1, challenge.outstanding());
    challenge.onLost();
    try std.testing.expectEqual(@as(u32, 1), challenge.lost_count);
    try std.testing.expect(challenge.takePending());
}

test "S1 NAT retry: nine sends per candidate per round including mid-round N1" {
    // Normal round: one immediate initial send + Active(8) retries = 9 sends.
    var normal = NatProbeState.afterInitialSend();
    var sends: usize = 1;
    while (normal.queueRetry()) : (sends += 1) {}
    try std.testing.expectEqual(@as(usize, nat_max_probe_attempts), sends);
    try std.testing.expectEqual(@as(usize, 9), sends);

    // Mid-round admission: no immediate probe; Active(9) decrements-then-sends
    // yields nine sends, NOT ten (N1).
    var mid_round = NatProbeState.admittedMidRound();
    var mid_sends: usize = 0;
    while (mid_round.queueRetry()) : (mid_sends += 1) {}
    try std.testing.expectEqual(@as(usize, 9), mid_sends);
    try std.testing.expect(mid_sends != 10);

    var done = NatProbeState.afterInitialSend();
    while (done.queueRetry()) {}
    try std.testing.expectEqual(@as(u8, 0), done.remaining());
    done.markSucceeded();
    try std.testing.expect(!done.queueRetry());

    // Retry cadence at the engine's 333 ms initial RTT: base = 33.3 ms,
    // intervals [33.3, 33.3, 66.6, 133.2, 266.4, 532.8, 1065.6, 2000] ms,
    // summing to 4131.2 ms (~4.13 s); attempts >= 7 stay capped at 2 s.
    const expected_ns = [_]i64{
        33_300_000,
        33_300_000,
        66_600_000,
        133_200_000,
        266_400_000,
        532_800_000,
        1_065_600_000,
        2_000_000_000,
    };
    var total: i64 = 0;
    for (expected_ns, 0..) |expected, attempt| {
        const got = natRetryDelayNs(initial_rtt_default_ns, @intCast(attempt));
        try std.testing.expectEqual(expected, got);
        total += got;
    }
    try std.testing.expectEqual(@as(i64, 4_131_200_000), total);
    try std.testing.expectEqual(@as(i64, 2_000_000_000), natRetryDelayNs(initial_rtt_default_ns, 8));
    try std.testing.expectEqual(@as(i64, 2_000_000_000), natRetryDelayNs(initial_rtt_default_ns, 200));
}

test "S1 fixed caps and compile-time sizes" {
    try std.testing.expectEqual(@as(usize, 8), max_concurrent_paths);
    try std.testing.expectEqual(@as(u8, 32), max_nat_addresses);
    try std.testing.expectEqual(@as(usize, 5), max_local_cid_slots);
    try std.testing.expectEqual(@as(usize, 5), max_remote_cid_slots);
    try std.testing.expectEqual(@as(u32, 7), default_initial_max_path_id);
    try std.testing.expectEqual(@as(u64, 0x3e76), path_unstable_or_poor_error_code);
    try std.testing.expectEqual(@as(u64, 0x10), no_viable_path_error_code);
    try std.testing.expect(@sizeOf(PathId) == 4);
    try std.testing.expect(@sizeOf(PathGeneration) <= 512);
    try std.testing.expect(@sizeOf(PathState) <= 2048);
    try std.testing.expect(@sizeOf(PathTable) <= 24 * 1024);
}

test "S2c: openWithId never reuses a number, admits out-of-order IDs 2 then 1, and enforces both gates" {
    var table = PathTable.initWithLimits(PathId.init(7), PathId.init(7));
    var allowed: usize = 0;
    for (table.allowed_unused) |member| {
        if (member != null) allowed += 1;
    }
    try std.testing.expectEqual(@as(usize, 8), allowed);

    // The peer opens ID 2 then ID 1 (out of order): both are legal and live.
    const p2 = try table.openWithId(PathId.init(2), test_local_tuple, initial_rtt_default_ns, 1, .peer);
    try std.testing.expectEqual(@as(u32, 2), p2.path_id.value);
    const p1 = try table.openWithId(PathId.init(1), test_local_tuple, initial_rtt_default_ns, 2, .peer);
    try std.testing.expectEqual(@as(u32, 1), p1.path_id.value);
    try std.testing.expectEqual(PathIdClass.live, table.classifyPathId(PathId.init(2)));
    try std.testing.expectEqual(PathIdClass.live, table.classifyPathId(PathId.init(1)));

    // A number is never used twice, whichever gate opens it.
    try std.testing.expectError(error.PathIdAlreadyUsed, table.openWithId(PathId.init(2), test_local_tuple, initial_rtt_default_ns, 3, .peer));
    try std.testing.expectError(error.PathIdAlreadyUsed, table.openWithId(PathId.init(2), test_local_tuple, initial_rtt_default_ns, 4, .local));

    // Local allocation advances through the lowest allowed-unused ID (0), not 3.
    const p0 = try table.open(test_local_tuple, initial_rtt_default_ns, 5);
    try std.testing.expectEqual(@as(u32, 0), p0.path_id.value);

    // Give up ID 1: never recycled (live slot, then after drain expiry too).
    p1.markValidated();
    try p1.establish();
    const out = try table.receiveAbandon(PathId.init(1), 1_000_000, 0, 0x99);
    try std.testing.expect(out.abandoned.local_max_path_id_bumped);
    try std.testing.expectError(error.PathIdAlreadyUsed, table.openWithId(PathId.init(1), test_local_tuple, initial_rtt_default_ns, 6, .peer));
    try std.testing.expectEqual(@as(usize, 1), table.expireDrains(out.abandoned.drain_deadline_ns));
    try std.testing.expectError(error.PathIdNotAllowed, table.openWithId(PathId.init(1), test_local_tuple, initial_rtt_default_ns, 7, .peer));
    try std.testing.expectEqual(PathIdClass.abandoned, table.classifyPathId(PathId.init(1)));
    try std.testing.expect(!table.isAllowedUnused(PathId.init(1)));

    // The two gates differ when local_max > remote_max: local = min(local,
    // remote) = 3, peer = local_max = 7. We may not open ID 4; the peer may
    // (its MAX_PATH_ID can still be on the way). ID 8 is above our maximum.
    var gated = PathTable.initWithLimits(PathId.init(7), PathId.init(3));
    try std.testing.expectEqual(@as(u32, 3), gated.effectiveMaxPathId().value);
    try std.testing.expectError(error.PathIdAboveLimit, gated.openWithId(PathId.init(4), test_local_tuple, initial_rtt_default_ns, 1, .local));
    const g4 = try gated.openWithId(PathId.init(4), test_local_tuple, initial_rtt_default_ns, 2, .peer);
    try std.testing.expectEqual(PathIdClass.live, gated.classifyPathId(PathId.init(4)));
    try std.testing.expectError(error.PathIdAboveLimit, gated.openWithId(PathId.init(8), test_local_tuple, initial_rtt_default_ns, 3, .peer));
    const g3 = try gated.openWithId(PathId.init(3), test_local_tuple, initial_rtt_default_ns, 4, .peer);
    try std.testing.expectEqual(@as(u32, 3), g3.path_id.value);
    const g2 = try gated.openWithId(PathId.init(2), test_local_tuple, initial_rtt_default_ns, 5, .local);
    try std.testing.expectEqual(@as(u32, 2), g2.path_id.value);
    // ID 4 was used once: after its end it stays used, also when the peer's
    // maximum arrives late and passes over it.
    g4.markValidated();
    try g4.establish();
    const g4_out = try gated.receiveAbandon(PathId.init(4), 1_000_000, 0, 0x99);
    try std.testing.expectEqual(@as(usize, 1), gated.expireDrains(g4_out.abandoned.drain_deadline_ns));
    gated.setRemoteMaxPathId(PathId.init(8));
    try std.testing.expectError(error.PathIdNotAllowed, gated.openWithId(PathId.init(4), test_local_tuple, initial_rtt_default_ns, 6, .peer));
    try std.testing.expectError(error.PathIdNotAllowed, gated.openWithId(PathId.init(4), test_local_tuple, initial_rtt_default_ns, 7, .local));
    _ = try gated.openWithId(PathId.init(8), test_local_tuple, initial_rtt_default_ns, 8, .local);
}

test "S2c: ordered PATH_ACK classification (live; above window; allowed-unused; used and given up)" {
    var table = PathTable.initWithLimits(PathId.init(7), PathId.init(7));
    const p0 = try table.open(test_local_tuple, initial_rtt_default_ns, 1);
    p0.markValidated();
    try p0.establish();
    const p1 = try table.open(test_local_tuple, initial_rtt_default_ns, 2);
    p1.markValidated();
    try p1.establish();
    // (1) number space exists.
    try std.testing.expectEqual(PathIdClass.live, table.classifyPathId(PathId.zero));
    try std.testing.expectEqual(PathIdClass.live, table.classifyPathId(PathId.init(1)));
    // (3) inside the window, allowed and unused.
    try std.testing.expectEqual(PathIdClass.allowed_unused, table.classifyPathId(PathId.init(2)));
    try std.testing.expectEqual(PathIdClass.allowed_unused, table.classifyPathId(PathId.init(7)));
    // (2) above the smaller of both maxima.
    try std.testing.expectEqual(PathIdClass.above_window, table.classifyPathId(PathId.init(8)));
    try std.testing.expectEqual(PathIdClass.above_window, table.classifyPathId(PathId.init(99)));

    // Give up ID 1: (4) inside the window, not allowed-unused -> abandoned.
    const out = try table.receiveAbandon(PathId.init(1), 2_000_000, 0, 0x99);
    try std.testing.expectEqual(PathIdClass.abandoned, table.classifyPathId(PathId.init(1)));
    // The bumped local max (8) is usable only once the peer's max also allows it.
    try std.testing.expectEqual(PathIdClass.above_window, table.classifyPathId(PathId.init(8)));
    table.setRemoteMaxPathId(PathId.init(8));
    try std.testing.expectEqual(PathIdClass.allowed_unused, table.classifyPathId(PathId.init(8)));
    try std.testing.expectEqual(PathIdClass.abandoned, table.classifyPathId(PathId.init(1)));
    // Drain expiry keeps the given-up ID abandoned (never back in the set).
    try std.testing.expectEqual(@as(usize, 1), table.expireDrains(out.abandoned.drain_deadline_ns));
    try std.testing.expectEqual(PathIdClass.abandoned, table.classifyPathId(PathId.init(1)));
}
