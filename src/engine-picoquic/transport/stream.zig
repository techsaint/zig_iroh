//! Stream state types + Send/Recv handle impls for the greenfield single-owner
//! transport endpoint (design §2.2 layout). The endpoint's event loop owns
//! these structs; the vtable adapters here are thin command submitters onto
//! the loop's inbox (see endpoint.zig for the loop + Command/Completion).
//!
//! ## O2 (S3b): bounded per-stream impl reclamation — handle tokens
//!
//! Picoquic's `SendStream`/`RecvStream` handles are pinned to stay one pointer
//! wide with NO live generation field (`HND-1: pico SendStream/RecvStream stay
//! pointer-sized`, `has_stream_generation` absent), so there is no room to
//! carry a generation cookie in the handle struct. To reclaim per-stream impl
//! objects on a long-lived connection without ever letting a stale handle or
//! caller-owned adapter act on a recycled impl, a handle IS an opaque 64-bit
//! token (`*SendImpl`/`*RecvImpl` point at zero-sized marker types and are
//! never dereferenced; the pointer VALUE encodes slot index + generation).
//!
//! - Handles/adapter copies are immutable token values: `writer()`/`reader()`
//!   copies the token, so a stale copy always compares its OLD generation
//!   against the slot and fails closed, even after the slot is recycled.
//! - `SendSlot`/`RecvSlot` live in a process-wide chunked table (portable
//!   encoding: index bits low, generation bits high — no address bits are
//!   reused, so it works on any pointer width). Endpoints own their live
//!   tokens in `Endpoint.sends`/`Endpoint.recvs`. The index+generation encoding
//!   reuses no address bits; it is defined at the 64-bit-only token boundary
//!   (`slot_token.zig`, which also carries the 32-bit compile-time rejection).
//! - Reclamation is loop-only: a terminal slot (`used == false`) with no
//!   in-flight command/completion/waiter (`inflight == 0`) is removed from the
//!   endpoint's live collection and returned to the global free list. Its
//!   tombstone fields (`used`, reset-code cache, `pending_kind`, `stopped`,
//!   `torn_down`, and the generation) are PRESERVED so a stale handle keeps
//!   failing closed and stays readable until the slot is rebound. Re-binding
//!   bumps the generation and resets the tombstone, so the old token now
//!   mismatches and can never observe the new occupant.
//! - The endpoint's live lists are only the non-reclaimed slots; endpoint
//!   deinit is the final backstop that releases leaked/abandoned slots.

const std = @import("std");
const builtin = @import("builtin");
const tr = @import("transport");
const c = @import("../connection/c.zig").c;
const endpoint_mod = @import("endpoint.zig");
const atomic_u64 = @import("shared").atomic_u64;
const StoppedInfo = @import("shared").transport_contract.StoppedInfo;

const Endpoint = endpoint_mod.Endpoint;
const Command = endpoint_mod.Command;
const Completion = endpoint_mod.Completion;
const submit = endpoint_mod.submit;
const VoidResult = endpoint_mod.VoidResult;
const SendSomeResult = tr.Error!usize;
const StoppedResult = tr.Error!StoppedInfo;
const RecvFill = endpoint_mod.RecvFill;

// =============================================================================
// Identity + kept-answer lock (B1)
// =============================================================================
//
// A slot's kept terminal answer (`ended_*`, `prev_ended_*` and the terminal
// flags that go with it) is written by the loop and read by any caller thread.
// Field-by-field reads are not a snapshot: a reader that has checked its
// generation can see the next stream's answer while the loop rewrites the
// record. The same lock guards the slot's identity (bind/release) and a
// caller's "check the generation, then pin/use the slot" sequence, so a call
// never acts on the next occupant.
//
// It is a short spinlock, NOT std.Io.Mutex: a caller thread reading a released
// tombstone has no Endpoint/Io instance to wait on, and nothing here is ever
// held over a submit, a wait or a blocking allocation. Lock order: the slot
// table mutex (`slot_mu`) may be held when taking this lock; this lock is never
// held while taking `slot_mu`.
var answers_mu: std.atomic.Value(u32) = .init(0);

/// The answer lock: a short spinlock because a reader of an ended answer
/// (`pubStopped`, `pendingFailure`, `resetCode`, ...) has no `Io` to build a
/// sleeping lock with. It is held only for a handful of atomic loads/stores on
/// one slot (at most the ~20 in the slot allocators, 2-11 elsewhere); nothing
/// under it allocates, blocks, waits, or calls back into the engine. A thread
/// that spins yields every 256 spins, so a holder the scheduler preempted (or
/// the test-only park hook in Q19) cannot starve the waiter.
inline fn lockAnswers() void {
    var spins: usize = 0;
    while (answers_mu.cmpxchgWeak(0, 1, .acquire, .monotonic) != null) {
        while (answers_mu.load(.monotonic) != 0) {
            spins +%= 1;
            if ((spins & 0xff) == 0) {
                std.Thread.yield() catch {};
            } else {
                std.atomic.spinLoopHint();
            }
        }
    }
}

inline fn unlockAnswers() void {
    answers_mu.store(0, .release);
}

/// Test-only hook (B1): parks a reader inside the locked answer read, after it
/// has matched its generation and before it reads `ended_kind`/`ended_code`,
/// so a test can have the slot used again meanwhile. The reader holds
/// `answers_mu` while parked, so a writer cannot change the record under it.
pub const TestParkReaderHook = struct {
    enabled: std.atomic.Value(bool) = .init(false),
    parked: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    pub fn reset(self: *@This()) void {
        self.enabled.store(false, .release);
        self.parked.store(false, .release);
        self.release.store(false, .release);
    }
};

pub var test_park_reader_hook: TestParkReaderHook = .{};

/// Test-only hook (B1 edge): parks the loop inside `releaseSendSlot` after
/// the sweep's in-flight check and before the answer lock, so a caller can
/// pin the slot and snapshot it as live in that window.
pub const TestParkReleaseHook = struct {
    enabled: std.atomic.Value(bool) = .init(false),
    parked: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),

    pub fn reset(self: *@This()) void {
        self.enabled.store(false, .release);
        self.parked.store(false, .release);
        self.release.store(false, .release);
    }
};

pub var test_park_release_hook: TestParkReleaseHook = .{};

fn testParkReleaseBeforeUnuse() void {
    if (comptime !builtin.is_test) return;
    if (!test_park_release_hook.enabled.load(.acquire)) return;
    test_park_release_hook.parked.store(true, .release);
    var spins: usize = 0;
    while (!test_park_release_hook.release.load(.acquire)) : (spins += 1) {
        if ((spins & 0xff) == 0) {
            std.Thread.yield() catch {};
        } else {
            std.atomic.spinLoopHint();
        }
    }
}

fn testParkReaderBetweenCheckAndRead() void {
    if (comptime !builtin.is_test) return;
    if (!test_park_reader_hook.enabled.load(.acquire)) return;
    test_park_reader_hook.parked.store(true, .release);
    var spins: usize = 0;
    while (!test_park_reader_hook.release.load(.acquire)) : (spins += 1) {
        if ((spins & 0xff) == 0) {
            std.Thread.yield() catch {};
        } else {
            std.atomic.spinLoopHint();
        }
    }
}

/// Per-stream receive queue: a deque of byte chunks (one engine->chunk copy
/// per callback event, then no further copies). The reader consumes from the
/// head; `takeInto` advances and frees whole chunks. Bounded in-flight bytes
/// are enforced by the sliding flow-control window (the endpoint opens credit
/// as the reader consumes), not by this queue.
pub const RecvQueue = struct {
    chunks: std.ArrayListUnmanaged([]u8) = .empty,
    /// Index of the first live chunk in `chunks` (popped prefix is dropped
    /// lazily, in bulk — pops are O(1) amortized, not O(n) memmoves).
    head_index: usize = 0,
    head_offset: usize = 0,
    buffered: usize = 0,
    consumed_total: u64 = 0,

    const compact_threshold = 64;

    pub fn append(self: *RecvQueue, allocator: std.mem.Allocator, bytes: []const u8) !void {
        if (bytes.len == 0) return;
        const copy = try allocator.dupe(u8, bytes);
        errdefer allocator.free(copy);
        try self.chunks.append(allocator, copy);
        self.buffered += bytes.len;
    }

    /// Copy and consume up to `dest.len` bytes, then compact dead queue heads.
    /// This is the same primitive as `takeInto`; the neutral poll adapter uses
    /// it directly so transport ownership and flow-control accounting stay here.
    pub fn takeSomeInto(self: *RecvQueue, allocator: std.mem.Allocator, dest: []u8) usize {
        return self.takeInto(allocator, dest);
    }

    /// Copy up to `dest.len` unconsumed bytes into `dest` and consume them.
    /// Returns the number of bytes copied.
    pub fn takeInto(self: *RecvQueue, allocator: std.mem.Allocator, dest: []u8) usize {
        var copied: usize = 0;
        while (copied < dest.len and self.head_index < self.chunks.items.len) {
            const chunk = self.chunks.items[self.head_index];
            const avail = chunk[self.head_offset..];
            const n = @min(avail.len, dest.len - copied);
            @memcpy(dest[copied..][0..n], avail[0..n]);
            copied += n;
            self.head_offset += n;
            self.buffered -= n;
            self.consumed_total += n;
            if (self.head_offset == chunk.len) {
                allocator.free(chunk);
                self.head_index += 1;
                self.head_offset = 0;
            }
        }
        if (self.head_index >= compact_threshold) self.compact(allocator);
        return copied;
    }

    fn compact(self: *RecvQueue, allocator: std.mem.Allocator) void {
        _ = allocator;
        const keep = self.chunks.items[self.head_index..];
        std.mem.copyForwards([]u8, self.chunks.items[0..keep.len], keep);
        self.chunks.items.len = keep.len;
        self.head_index = 0;
    }

    pub fn deinit(self: *RecvQueue, allocator: std.mem.Allocator) void {
        for (self.chunks.items[self.head_index..]) |chunk| allocator.free(chunk);
        self.chunks.deinit(allocator);
        self.* = .{};
    }
};

pub const StreamState = struct {
    // Loop-only owner of unread data after native teardown. `used` is false:
    // the native stream lookup must never see this queue again.
    tail_owner: ?*endpoint_mod.ConnectionImpl = null,
    cnx: ?*c.picoquic_cnx_t = null,
    id: u64 = 0,
    used: bool = false,
    /// S3c loop-only: picoquic has fully retired the native stream node for this
    /// state. Set when `picoquic_callback_stream_released` fires (the node is
    /// deleted in the same picoquic call) or when the owning native cnx was
    /// deleted (picoquic_delete_cnx frees every stream node without a release
    /// callback). A state is reclaimable only once `released` is true.
    released: bool = false,
    fin: bool = false,
    reset: bool = false,
    send_stopped: bool = false,
    /// True when the peer's STOP_SENDING arrived (distinct from our own
    /// reset, which also sets `send_stopped`): a send slot created after the
    /// callback seeds its `stopped()` answer from this.
    peer_stopped: bool = false,
    /// Peer RESET_STREAM application error (recv direction). Distinct from
    /// `reset` so a legal code of 0 is still observable.
    recv_reset_code: ?u64 = null,
    /// Peer STOP_SENDING application error (send direction).
    stop_code: ?u64 = null,
    handed_off: bool = false,
    recvq: RecvQueue = .{},
};

/// Release the recv queue and clear the slot. Called from `Endpoint.deinit` and
/// from the reclaim sweep immediately before destroying the StreamState.
pub fn reset(slot: *StreamState, allocator: std.mem.Allocator) void {
    slot.recvq.deinit(allocator);
    slot.* = .{};
}

// =============================================================================
// O2 handle-token slot table (process-wide, growable chunk directory)
// =============================================================================
//
// A handle value is an opaque token: low `index_bits` select a slot, the
// remaining bits carry the generation (see `slot_token.zig` for the token math
// and the 64-bit pointer-width gate). Handles are `*SendImpl`/`*RecvImpl`
// where those types are zero-sized marker structs (`@alignOf == 1`,
// `@sizeOf == 0`) — the pointer value is only ever converted to/from `usize`
// and is NEVER dereferenced. Token 0 is impossible (generation starts at 1).
//
// The chunk-pointer directory is two-level and grows on demand:
//   dir[page] -> page.chunks[chunk] -> [chunk_slots]Slot
// `max_dir_pages` pages of `dir_page_chunks` chunk pointers each cover the
// full index space (2^24 slots per direction). Pages and chunks are published
// with release stores under `slot_mu`, and read lock-free with acquire loads
// from caller threads. Pages and chunks are never freed or moved, so a
// published pointer stays valid for the process lifetime. The free-list
// recycle path is unchanged: sequential release/reuse does not touch the
// directory or consume new index space.

pub const slot_token = @import("slot_token.zig");

const max_slots = slot_token.max_slots;
const chunk_bits = 8;
const chunk_slots = 1 << chunk_bits;
const dir_page_bits = 10;
const dir_page_chunks = 1 << dir_page_bits;
const max_dir_pages: usize = @as(usize, max_slots) >> (chunk_bits + dir_page_bits);
const no_index: u32 = std.math.maxInt(u32);

const TokenRef = slot_token.TokenRef;

inline fn encodeToken(index: u32, gen: u64) usize {
    return slot_token.encodeToken(index, gen);
}

inline fn decodeToken(token: anytype) TokenRef {
    return slot_token.decodeTokenValue(@intFromPtr(token));
}

inline fn genMatches(generation: *const atomic_u64.AtomicU64, token_gen: u64) bool {
    return slot_token.genMatches(generation.load(.acquire), token_gen);
}

inline fn nextGeneration(previous: u64) u64 {
    return slot_token.nextGeneration(previous);
}

const SendChunk = [chunk_slots]SendSlot;
const SendDirPage = struct {
    chunks: [dir_page_chunks]std.atomic.Value(?*SendChunk) =
        [_]std.atomic.Value(?*SendChunk){std.atomic.Value(?*SendChunk).init(null)} ** dir_page_chunks,
};
const RecvChunk = [chunk_slots]RecvSlot;
const RecvDirPage = struct {
    chunks: [dir_page_chunks]std.atomic.Value(?*RecvChunk) =
        [_]std.atomic.Value(?*RecvChunk){std.atomic.Value(?*RecvChunk).init(null)} ** dir_page_chunks,
};

var slot_mu: std.Io.Mutex = .init;
var send_dir: [max_dir_pages]std.atomic.Value(?*SendDirPage) =
    [_]std.atomic.Value(?*SendDirPage){std.atomic.Value(?*SendDirPage).init(null)} ** max_dir_pages;
var recv_dir: [max_dir_pages]std.atomic.Value(?*RecvDirPage) =
    [_]std.atomic.Value(?*RecvDirPage){std.atomic.Value(?*RecvDirPage).init(null)} ** max_dir_pages;
var send_free_head: u32 = no_index;
var send_next_index: u32 = 0;
var recv_free_head: u32 = no_index;
var recv_next_index: u32 = 0;

fn sendSlotAt(index: u32) ?*SendSlot {
    if (index >= max_slots) return null;
    const chunk_index = index >> chunk_bits;
    const page = send_dir[chunk_index >> dir_page_bits].load(.acquire) orelse return null;
    const chunk = page.chunks[chunk_index & (dir_page_chunks - 1)].load(.acquire) orelse return null;
    return &chunk[index & (chunk_slots - 1)];
}

fn recvSlotAt(index: u32) ?*RecvSlot {
    if (index >= max_slots) return null;
    const chunk_index = index >> chunk_bits;
    const page = recv_dir[chunk_index >> dir_page_bits].load(.acquire) orelse return null;
    const chunk = page.chunks[chunk_index & (dir_page_chunks - 1)].load(.acquire) orelse return null;
    return &chunk[index & (chunk_slots - 1)];
}

/// Caller holds `slot_mu`. Allocates + publishes the directory page and chunk
/// for `index` (pages/chunks are stable and never freed).
fn ensureSendChunkLocked(index: u32) bool {
    const ci = index >> chunk_bits;
    const pi = ci >> dir_page_bits;
    var page = send_dir[pi].load(.monotonic);
    if (page == null) {
        const new_page = std.heap.page_allocator.create(SendDirPage) catch return false;
        new_page.* = .{};
        send_dir[pi].store(new_page, .release);
        page = new_page;
    }
    const entry = &page.?.chunks[ci & (dir_page_chunks - 1)];
    if (entry.load(.monotonic) != null) return true;
    const chunk = std.heap.page_allocator.create(SendChunk) catch return false;
    for (0..chunk_slots) |i| chunk[i] = .{};
    entry.store(chunk, .release);
    return true;
}

fn ensureRecvChunkLocked(index: u32) bool {
    const ci = index >> chunk_bits;
    const pi = ci >> dir_page_bits;
    var page = recv_dir[pi].load(.monotonic);
    if (page == null) {
        const new_page = std.heap.page_allocator.create(RecvDirPage) catch return false;
        new_page.* = .{};
        recv_dir[pi].store(new_page, .release);
        page = new_page;
    }
    const entry = &page.?.chunks[ci & (dir_page_chunks - 1)];
    if (entry.load(.monotonic) != null) return true;
    const chunk = std.heap.page_allocator.create(RecvChunk) catch return false;
    for (0..chunk_slots) |i| chunk[i] = .{};
    entry.store(chunk, .release);
    return true;
}

/// Loop-only: allocate/reuse a send slot for `(endpoint, cnx, stream_id)`.
/// Bumps the generation, resets the tombstone fields, publishes the slot as
/// live, and returns the opaque handle token. Never resets `inflight` (a stale
/// racing increment/decrement pair stays balanced on the slot).
pub fn allocSendSlot(io: std.Io, endpoint: *Endpoint, cnx: ?*c.picoquic_cnx_t, stream_id: u64) ?*SendImpl {
    slot_mu.lockUncancelable(io);
    defer slot_mu.unlock(io);
    var index: u32 = undefined;
    if (send_free_head != no_index) {
        index = send_free_head;
        const slot = sendSlotAt(index) orelse return null;
        send_free_head = slot.free_next;
    } else {
        if (send_next_index >= max_slots) return null;
        index = send_next_index;
        if (!ensureSendChunkLocked(index)) return null;
        send_next_index += 1;
    }
    const slot = sendSlotAt(index) orelse return null;
    lockAnswers();
    defer unlockAnswers();
    const gen = nextGeneration(slot.generation.load(.monotonic));
    slot.generation.store(gen, .release);
    slot.used.store(true, .monotonic);
    slot.endpoint.store(endpoint, .release);
    slot.reset_code.store(0, .monotonic);
    slot.has_reset_code.store(false, .monotonic);
    slot.pending_kind.store(0, .monotonic);
    slot.peer_stopped.store(false, .monotonic);
    slot.peer_stop_code.store(0, .monotonic);
    slot.torn_down.store(false, .monotonic);
    slot.reclaim_waiting.store(false, .seq_cst);
    slot.timeout_ns.store(timeout_inherit, .monotonic);
    slot.cnx = cnx;
    slot.stream_id = stream_id;
    slot.live = true;
    slot.handed = 0;
    slot.fin_queued = false;
    slot.free_next = no_index;
    return @ptrFromInt(encodeToken(index, gen));
}

pub fn allocRecvSlot(io: std.Io, endpoint: *Endpoint, cnx: ?*c.picoquic_cnx_t, stream_id: u64) ?*RecvImpl {
    slot_mu.lockUncancelable(io);
    defer slot_mu.unlock(io);
    var index: u32 = undefined;
    if (recv_free_head != no_index) {
        index = recv_free_head;
        const slot = recvSlotAt(index) orelse return null;
        recv_free_head = slot.free_next;
    } else {
        if (recv_next_index >= max_slots) return null;
        index = recv_next_index;
        if (!ensureRecvChunkLocked(index)) return null;
        recv_next_index += 1;
    }
    const slot = recvSlotAt(index) orelse return null;
    lockAnswers();
    defer unlockAnswers();
    const gen = nextGeneration(slot.generation.load(.monotonic));
    slot.generation.store(gen, .release);
    slot.used.store(true, .monotonic);
    slot.tail = null;
    slot.fin_read.store(false, .monotonic);
    slot.stopped.store(false, .monotonic);
    slot.endpoint.store(endpoint, .release);
    slot.reset_code.store(0, .monotonic);
    slot.has_reset_code.store(false, .monotonic);
    slot.pending_kind.store(0, .monotonic);
    slot.torn_down.store(false, .monotonic);
    slot.reclaim_waiting.store(false, .seq_cst);
    slot.timeout_ns.store(timeout_inherit, .monotonic);
    slot.cnx = cnx;
    slot.stream_id = stream_id;
    slot.live = true;
    slot.free_next = no_index;
    return @ptrFromInt(encodeToken(index, gen));
}

/// Program-set per-handle wait limit encoding (atomic u64):
///  - `timeout_inherit` (0): not set, inherit the endpoint default;
///  - `timeout_none` (maxInt): explicitly no limit (`setTimeout(null)`);
///  - otherwise the limit in nanoseconds.
pub const timeout_inherit: u64 = 0;
pub const timeout_none: u64 = std.math.maxInt(u64);

fn encodeTimeoutNs(timeout_ns: ?i64) u64 {
    const t = timeout_ns orelse return timeout_none;
    if (t <= 0) return timeout_none;
    return @intCast(t);
}

/// Effective limit in microseconds for a slot (0 = no limit). `raw` is the
/// slot's encoded atomic value; `endpoint_default_us` is the engine default.
/// The nanosecond-to-microsecond rounding saturates, so the largest stored
/// value cannot wrap to a small limit.
pub fn effectiveTimeoutUs(raw: u64, endpoint_default_us: u64) u64 {
    if (raw == timeout_inherit) return endpoint_default_us;
    if (raw == timeout_none) return 0;
    return @intCast((raw +| 999) / 1000);
}

/// Loop-only lookup: resolves a token to its slot ONLY while the slot is live
/// for THIS endpoint and its generation still matches. A stale token (reused
/// or retired) resolves to null, so loop command/wait-path code never touches
/// another occupant.
/// Test-only: the send slot's in-flight pin count for this handle's index.
pub fn sendSlotInflightForTest(token: *SendImpl) ?u32 {
    const ref = decodeToken(token);
    const slot = sendSlotAt(ref.index) orelse return null;
    return slot.inflight.load(.seq_cst);
}

pub fn loopSendSlot(endpoint: *Endpoint, token: *SendImpl) ?*SendSlot {
    const ref = decodeToken(token);
    const slot = sendSlotAt(ref.index) orelse return null;
    if (!genMatches(&slot.generation, ref.gen)) return null;
    if (!slot.live) return null;
    if (slot.endpoint.load(.acquire) != endpoint) return null;
    return slot;
}

pub fn loopRecvSlot(endpoint: *Endpoint, token: *RecvImpl) ?*RecvSlot {
    const ref = decodeToken(token);
    const slot = recvSlotAt(ref.index) orelse return null;
    if (!genMatches(&slot.generation, ref.gen)) return null;
    if (!slot.live) return null;
    if (slot.endpoint.load(.acquire) != endpoint) return null;
    return slot;
}

/// Loop-only: routine retirement of a terminal send slot. Removes it from the
/// live registry (`live=false`), clears the back-pointer, returns the index to
/// the free list, and PRESERVES the generation + tombstone/reset-code cache so
/// a stale handle fails closed (or reads its cached reset code) until the slot
/// is rebound.
pub fn releaseSendSlot(io: std.Io, token: *SendImpl) void {
    releaseSendSlotImpl(io, token, false);
}

/// Deinit backstop only: the endpoint is being destroyed, so release
/// regardless of a leaked pin (a slot still naming the freed endpoint would
/// be worse). No caller thread may be in flight at deinit by contract.
pub fn forceReleaseSendSlot(io: std.Io, token: *SendImpl) void {
    releaseSendSlotImpl(io, token, true);
}

fn releaseSendSlotImpl(io: std.Io, token: *SendImpl, force: bool) void {
    if (!force) testParkReleaseBeforeUnuse();
    const ref = decodeToken(token);
    slot_mu.lockUncancelable(io);
    defer slot_mu.unlock(io);
    const slot = sendSlotAt(ref.index) orelse return;
    lockAnswers();
    defer unlockAnswers();
    if (!slot.live) return;
    // B1 edge: look at the pin again under the answer lock. A caller that
    // pinned this slot between the sweep's in-flight check and this lock has
    // already snapshotted it as live; keep the slot live so its command still
    // runs and its kept answer is returned, and let the next sweep retire it.
    if (!force and slot.inflight.load(.seq_cst) != 0) return;
    slot.live = false;
    slot.used.store(false, .release);
    slot.endpoint.store(null, .release);
    slot.free_next = send_free_head;
    send_free_head = ref.index;
}

pub fn releaseRecvSlot(io: std.Io, token: *RecvImpl) void {
    releaseRecvSlotImpl(io, token, false);
}

/// Deinit backstop only (see `forceReleaseSendSlot`).
pub fn forceReleaseRecvSlot(io: std.Io, token: *RecvImpl) void {
    releaseRecvSlotImpl(io, token, true);
}

fn releaseRecvSlotImpl(io: std.Io, token: *RecvImpl, force: bool) void {
    const ref = decodeToken(token);
    slot_mu.lockUncancelable(io);
    defer slot_mu.unlock(io);
    const slot = recvSlotAt(ref.index) orelse return;
    lockAnswers();
    defer unlockAnswers();
    if (!slot.live) return;
    // B1 edge: the pin is looked at again under the answer lock (see
    // `releaseSendSlotImpl`).
    if (!force and slot.inflight.load(.seq_cst) != 0) return;
    slot.live = false;
    slot.used.store(false, .release);
    slot.endpoint.store(null, .release);
    slot.free_next = recv_free_head;
    recv_free_head = ref.index;
}

/// Loop-side helper: mark a live slot as connection-torn-down before release
/// (deinit backstop for leaked/abandoned handles: no further engine work, and
/// `stop()` reports NotConnected rather than the post-EOF no-op).
pub fn abandonSendSlot(io: std.Io, token: *SendImpl) void {
    if (loopSendSlotKeepEndpoint(token)) |slot| {
        slot.torn_down.store(true, .monotonic);
        // Keep the answer for `stopped()` of this generation even after the
        // slot is rebound (an unfinished send ends with the endpoint).
        slot.recordEnded(SendSlot.ended_connection_lost, 0);
    }
    forceReleaseSendSlot(io, token);
}

pub fn abandonRecvSlot(io: std.Io, token: *RecvImpl) void {
    // Endpoint abandonment is NOT a local stop(): it must not manufacture a
    // clean `stopped` end for an unfinished stream. A real prior stop()
    // (`stopped` already set) stays; an unfinished stream fails closed
    // (ReadFailed) through `!used` with `fin_read == false`.
    if (loopRecvSlotKeepEndpoint(token)) |slot| {
        slot.torn_down.store(true, .monotonic);
    }
    forceReleaseRecvSlot(io, token);
}

fn loopSendSlotKeepEndpoint(token: *SendImpl) ?*SendSlot {
    const ref = decodeToken(token);
    const slot = sendSlotAt(ref.index) orelse return null;
    if (!genMatches(&slot.generation, ref.gen)) return null;
    return slot;
}

fn loopRecvSlotKeepEndpoint(token: *RecvImpl) ?*RecvSlot {
    const ref = decodeToken(token);
    const slot = recvSlotAt(ref.index) orelse return null;
    if (!genMatches(&slot.generation, ref.gen)) return null;
    return slot;
}

/// Caller side: balance an `inflight` increment made before an engine op. When
/// the count drops to zero on a slot the loop marked as awaiting quiescence,
/// wake the loop so its reclaim sweep releases the slot.
fn finishSendInflight(slot: *SendSlot) void {
    if (slot.inflight.fetchSub(1, .seq_cst) == 1 and slot.reclaim_waiting.load(.seq_cst)) {
        if (slot.endpoint.load(.acquire)) |ep| ep.signalReclaimWake();
    }
}

fn finishRecvInflight(slot: *RecvSlot) void {
    if (slot.inflight.fetchSub(1, .seq_cst) == 1 and slot.reclaim_waiting.load(.seq_cst)) {
        if (slot.endpoint.load(.acquire)) |ep| ep.signalReclaimWake();
    }
}

// =============================================================================
// Send handle
// =============================================================================

/// Send-half slot (loop-owned fields + atomics read by caller threads).
/// A handle token resolves to this through the process-wide table, never
/// through a dereferenced pointer.
pub const SendSlot = struct {
    /// Generation cookie, bumped on every bind; never 0. Masked to gen_bits in
    /// the handle token (40 bits on 64-bit). Atomic (64-bit) so caller threads
    /// can validate before use.
    generation: atomic_u64.AtomicU64 = .init(0),
    /// Tombstone: true while the send half accepts engine ops. Loop-written,
    /// caller-read. Monotonic: cleared by finish/reset/reclaim, set on bind.
    used: std.atomic.Value(bool) = .init(false),
    /// Back-pointer, cleared when the slot is released (tombstone ops never
    /// need the endpoint; live ops load it atomically).
    endpoint: std.atomic.Value(?*Endpoint) = .init(null),
    /// Number of in-flight commands/completions/waiters referencing this slot.
    /// Incremented before an engine op, decremented after its completion; a
    /// loop reclaim sweep only releases the slot at zero.
    inflight: std.atomic.Value(u32) = .init(0),
    /// Reset-code cache, first-writer-wins (0 is a legal QUIC app error, so
    /// presence is a separate flag).
    reset_code: atomic_u64.AtomicU64 = .init(0),
    has_reset_code: std.atomic.Value(bool) = .init(false),
    /// 0 = none, 1 = StreamReset, 2 = ConnectionLost.
    pending_kind: std.atomic.Value(u8) = .init(0),
    /// Connection torn down (stop() -> NotConnected instead of the post-EOF
    /// no-op). Preserved across tombstone release.
    torn_down: std.atomic.Value(bool) = .init(false),
    /// Set by the loop when the slot is terminal but an in-flight op blocks
    /// reclaim; the caller wakes the loop when its last op completes.
    reclaim_waiting: std.atomic.Value(bool) = .init(false),
    /// Program-set wait limit for this send handle (writes, finish, stopped):
    /// encoded (0 inherit, maxInt none, else ns).
    timeout_ns: atomic_u64.AtomicU64 = .init(0),
    /// Peer STOP_SENDING answer for this generation (its application code;
    /// 0 is legal). Distinct from our own reset (`pending_kind == 1`,
    /// `peer_stopped == false`). Cleared on bind, preserved across release.
    peer_stopped: std.atomic.Value(bool) = .init(false),
    peer_stop_code: atomic_u64.AtomicU64 = .init(0),
    /// Terminal answer of `ended_generation`, kept across slot reuse so a
    /// handle whose stream ended still gets its own answer and never the
    /// next occupant's state.
    ended_generation: atomic_u64.AtomicU64 = .init(0),
    /// 0 none, 1 acked, 2 peer stopped (code), 3 self reset, 4 connection lost.
    ended_kind: std.atomic.Value(u8) = .init(0),
    ended_code: atomic_u64.AtomicU64 = .init(0),
    /// Terminal answer of the PREVIOUS generation, kept when a second reuse
    /// replaces `ended_generation` (same shape as `ended_*`): an old handle
    /// still gets its own answer, never the next occupant's state.
    prev_ended_generation: atomic_u64.AtomicU64 = .init(0),
    /// 0 none, 1 acked, 2 peer stopped (code), 3 self reset, 4 connection lost.
    prev_ended_kind: std.atomic.Value(u8) = .init(0),
    prev_ended_code: atomic_u64.AtomicU64 = .init(0),

    // --- loop-only fields ---
    cnx: ?*c.picoquic_cnx_t = null,
    stream_id: u64 = 0,
    live: bool = false,
    free_next: u32 = no_index,
    /// Loop-only: bytes handed over to picoquic on this send stream (every
    /// send_bytes and send_some command). Waiting bytes = handed - sent_offset.
    handed: u64 = 0,
    /// Loop-only: `finish` queued the FIN and its acknowledgement is not
    /// recorded yet. The reclaim sweep keeps the slot live until the peer
    /// ACKs it (or the stream ends another way), so `stopped()` can answer.
    fin_queued: bool = false,

    pub const ended_none: u8 = 0;
    pub const ended_acked: u8 = 1;
    pub const ended_peer_stopped: u8 = 2;
    pub const ended_self_reset: u8 = 3;
    pub const ended_connection_lost: u8 = 4;

    /// Loop-only. Record this generation's terminal answer (first terminal
    /// event wins; a peer STOP_SENDING replaces a local reset). The whole
    /// record (this generation + the previous one it displaces) is written as
    /// one thing under the short answer lock, so a concurrent reader never
    /// sees a half-moved record.
    pub fn recordEnded(self: *SendSlot, kind: u8, code: u64) void {
        lockAnswers();
        defer unlockAnswers();
        const gen = self.generation.load(.monotonic) & slot_token.gen_mask;
        if (gen == 0) return;
        if (self.ended_generation.load(.monotonic) == gen) {
            const prev = self.ended_kind.load(.monotonic);
            if (prev == ended_acked or prev == ended_connection_lost or prev == ended_peer_stopped) return;
            if (prev == ended_self_reset and kind != ended_peer_stopped) return;
        } else {
            const old_gen = self.ended_generation.load(.monotonic);
            const old_kind = self.ended_kind.load(.monotonic);
            if (old_gen != 0 and old_kind != ended_none) {
                // Keep the previous occupant's answer before this generation's
                // terminal record replaces it.
                self.prev_ended_code.store(self.ended_code.load(.monotonic), .monotonic);
                self.prev_ended_kind.store(old_kind, .monotonic);
                self.prev_ended_generation.store(old_gen, .release);
            }
        }
        self.ended_generation.store(gen, .monotonic);
        self.ended_code.store(code, .monotonic);
        self.ended_kind.store(kind, .release);
    }

    /// Loop-only. Records the first stop/reset code that lands on this send
    /// half (local `resetWithCode` or peer STOP_SENDING).
    pub fn recordReset(self: *SendSlot, code: u64) void {
        lockAnswers();
        defer unlockAnswers();
        if (self.has_reset_code.load(.monotonic)) return;
        self.reset_code.store(code, .monotonic);
        self.has_reset_code.store(true, .monotonic);
        self.pending_kind.store(1, .monotonic);
    }

    /// Answer `SendStream.stopped()` for a released tombstone of the SAME
    /// generation (token generation matched the slot). What came first counts:
    /// the kept answer for this generation, then a recorded peer stop, and
    /// only then the loss (`pending_kind` / `torn_down`) — a FIN acknowledgement
    /// or peer stop that came before the connection went away is never hidden.
    /// Caller holds `answers_mu`.
    fn terminalStoppedLocked(self: *SendSlot, token_gen: u64) tr.Error!StoppedInfo {
        if (self.ended_generation.load(.acquire) == token_gen) {
            testParkReaderBetweenCheckAndRead();
            switch (self.ended_kind.load(.acquire)) {
                ended_acked => return .{ .stopped_by_peer = false, .code = 0 },
                ended_peer_stopped => return .{ .stopped_by_peer = true, .code = self.ended_code.load(.acquire) },
                ended_self_reset => return error.StreamReset,
                ended_connection_lost => return error.ConnectionLost,
                else => {},
            }
        }
        if (self.peer_stopped.load(.acquire)) {
            return .{ .stopped_by_peer = true, .code = self.peer_stop_code.load(.acquire) };
        }
        switch (self.pending_kind.load(.acquire)) {
            1 => return error.StreamReset,
            2 => return error.ConnectionLost,
            else => {},
        }
        if (self.torn_down.load(.acquire)) return error.ConnectionLost;
        return self.endedStoppedLocked(token_gen);
    }

    pub fn terminalStopped(self: *SendSlot, token_gen: u64) tr.Error!StoppedInfo {
        lockAnswers();
        defer unlockAnswers();
        return self.terminalStoppedLocked(token_gen);
    }

    /// Answer `SendStream.stopped()` for an ended generation whose slot was
    /// rebound to a later stream: only the answer kept for `token_gen`, never
    /// the new occupant's live state. Caller holds `answers_mu`.
    fn endedStoppedLocked(self: *SendSlot, token_gen: u64) tr.Error!StoppedInfo {
        if (self.ended_generation.load(.acquire) == token_gen) {
            testParkReaderBetweenCheckAndRead();
            switch (self.ended_kind.load(.acquire)) {
                ended_acked => return .{ .stopped_by_peer = false, .code = 0 },
                ended_peer_stopped => return .{ .stopped_by_peer = true, .code = self.ended_code.load(.acquire) },
                ended_self_reset => return error.StreamReset,
                ended_connection_lost => return error.ConnectionLost,
                else => {},
            }
        }
        if (self.prev_ended_generation.load(.acquire) == token_gen) {
            testParkReaderBetweenCheckAndRead();
            switch (self.prev_ended_kind.load(.acquire)) {
                ended_acked => return .{ .stopped_by_peer = false, .code = 0 },
                ended_peer_stopped => return .{ .stopped_by_peer = true, .code = self.prev_ended_code.load(.acquire) },
                ended_self_reset => return error.StreamReset,
                ended_connection_lost => return error.ConnectionLost,
                else => {},
            }
        }
        return error.NotConnected;
    }

    pub fn endedStopped(self: *SendSlot, token_gen: u64) tr.Error!StoppedInfo {
        lockAnswers();
        defer unlockAnswers();
        return self.endedStoppedLocked(token_gen);
    }
};

fn sendTokenDrain(token: *SendImpl, bytes: []const u8) std.Io.Writer.Error!usize {
    const ref = decodeToken(token);
    const slot = sendSlotAt(ref.index) orelse return error.WriteFailed;
    _ = slot.inflight.fetchAdd(1, .seq_cst);
    defer finishSendInflight(slot);
    const endpoint = blk: {
        lockAnswers();
        defer unlockAnswers();
        if (!genMatches(&slot.generation, ref.gen)) return error.WriteFailed;
        if (!slot.used.load(.acquire)) return error.WriteFailed;
        break :blk slot.endpoint.load(.acquire) orelse return error.WriteFailed;
    };
    if (bytes.len == 0) return 0;
    try submitSendBytesChunked(endpoint, token, bytes);
    return bytes.len;
}

/// Send-half handle. Zero-sized: the handle VALUE is the token; every method
/// decodes `@intFromPtr(self)` and resolves the slot in the table. Never
/// dereferenced. `has_stream_generation` is deliberately absent (stay-GREEN
/// `HND-1: pico SendStream/RecvStream stay pointer-sized`).
pub const SendImpl = struct {
    /// A2 H5 adapter drain hook: hand the caller-owned adapter's bytes to the
    /// loop as send-bytes commands. The token generation is validated before
    /// any engine state; a finished/stale token fails closed (`WriteFailed`).
    pub fn pubAdapterDrain(self: *SendImpl, _: void, bytes: []const u8) std.Io.Writer.Error!usize {
        return sendTokenDrain(self, bytes);
    }
    /// Non-waiting bounded hand-off (gossip slow-reader): one loop command,
    /// answered at once. Returns how many bytes the loop took (0 is normal).
    pub fn pubSendSome(self: *SendImpl, max_held: usize, bytes: []const u8) tr.Error!usize {
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return error.NotConnected;
        _ = slot.inflight.fetchAdd(1, .seq_cst);
        defer finishSendInflight(slot);
        const endpoint = blk: {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) return error.NotConnected;
            if (!slot.used.load(.acquire)) return error.NotConnected;
            break :blk slot.endpoint.load(.acquire) orelse return error.NotConnected;
        };
        if (bytes.len == 0) return 0;
        var completion: Completion(SendSomeResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(endpoint, .{ .send_some = .{ .send = self, .data = bytes, .max_held = max_held, .completion = &completion } }, &node);
        return completion.awaitResult(endpoint.io_inst);
    }
    pub fn pubAdapterFlush(self: *SendImpl, _: void, writer: *std.Io.Writer) tr.Error!void {
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return error.NotConnected;
        _ = slot.inflight.fetchAdd(1, .seq_cst);
        defer finishSendInflight(slot);
        {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) return error.NotConnected;
            if (!slot.used.load(.acquire)) return error.NotConnected;
        }
        writer.flush() catch return error.ConnectionLost;
    }
    /// A2 H5: flush the EXACT caller-owned adapter and submit FIN. N6.1:
    /// `adapter_send == self` (token equality, generation included) is the
    /// identity check; the slot generation is validated against the token.
    pub fn pubAdapterFinish(
        self: *SendImpl,
        expected_gen: void,
        adapter_send: *SendImpl,
        adapter_gen: void,
        writer: *std.Io.Writer,
    ) tr.Error!void {
        _ = expected_gen;
        _ = adapter_gen;
        if (@intFromPtr(adapter_send) != @intFromPtr(self)) return error.NotConnected;
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return error.NotConnected;
        _ = slot.inflight.fetchAdd(1, .seq_cst);
        defer finishSendInflight(slot);
        {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) return error.NotConnected;
            // Second finish on a finished terminal is a harmless no-op (legacy
            // parity); a finished handle must fail closed, not resurrect.
            if (!slot.used.load(.acquire)) return;
        }
        // Align with noq `queueFinishWith`: a failed exact-adapter flush
        // returns BEFORE queueing FIN (no FIN submitted on a flush error, and
        // the send half stays live).
        writer.flush() catch return error.ConnectionLost;
        // The in-flight reference taken above keeps this generation's slot from
        // being released and rebound while the flush runs.
        const endpoint = blk: {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) return error.NotConnected;
            if (!slot.used.load(.acquire)) return;
            break :blk slot.endpoint.load(.acquire) orelse return error.NotConnected;
        };
        var completion: Completion(VoidResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(endpoint, .{ .send_fin = .{ .send = self, .completion = &completion } }, &node);
        const fin_err = completion.awaitResult(endpoint.io_inst);
        if (fin_err) |_| {} else |err| return err;
    }
    pub fn pubReset(self: *SendImpl) void {
        self.pubResetWithCode(0);
    }
    /// RESET_STREAM with application error code (peer-visible on the wire).
    pub fn pubResetWithCode(self: *SendImpl, code: u64) void {
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return;
        _ = slot.inflight.fetchAdd(1, .seq_cst);
        defer finishSendInflight(slot);
        const endpoint = blk: {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) return;
            if (!slot.used.load(.acquire)) return;
            break :blk slot.endpoint.load(.acquire) orelse return;
        };
        var completion: Completion(void) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(endpoint, .{ .send_reset = .{ .send = self, .code = code, .completion = &completion } }, &node);
        completion.awaitResult(endpoint.io_inst);
    }
    /// Program-set wait limit for this send handle (writes, finish, stopped):
    /// `null` clears it. A stale handle is a no-op. The generation check and
    /// the store are one thing under the answer lock, so a slot used again
    /// never receives this handle's limit.
    pub fn pubSetTimeout(self: *SendImpl, timeout_ns: ?i64) void {
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return;
        lockAnswers();
        defer unlockAnswers();
        if (!genMatches(&slot.generation, ref.gen)) return;
        if (!slot.live) return;
        slot.timeout_ns.store(encodeTimeoutNs(timeout_ns), .release);
    }
    pub fn pubPendingFailure(self: *SendImpl) ?tr.Error {
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return error.NotConnected;
        lockAnswers();
        defer unlockAnswers();
        if (!genMatches(&slot.generation, ref.gen)) return error.NotConnected;
        return switch (slot.pending_kind.load(.acquire)) {
            1 => error.StreamReset,
            2 => error.ConnectionLost,
            else => null,
        };
    }
    pub fn pubResetCode(self: *SendImpl) ?u64 {
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return null;
        lockAnswers();
        defer unlockAnswers();
        if (!genMatches(&slot.generation, ref.gen)) return null;
        if (!slot.has_reset_code.load(.acquire)) return null;
        return slot.reset_code.load(.acquire);
    }
    /// Wait until the peer acknowledged every byte and the end of this stream
    /// (`stopped_by_peer = false`), or the peer stopped it
    /// (`stopped_by_peer = true`, its code), or the connection was lost or
    /// closed first (`ConnectionLost`), or this stream was reset by ourselves
    /// (`StreamReset`). May be called before or after `finish()`, more than
    /// once, and from another thread than the writer's. Wait limit as in
    /// part 1: none unless `setTimeout` set one; `Timeout` leaves the stream
    /// usable and the call may be repeated. A handle whose stream ended still
    /// gets its own answer after the slot is reused (never the next stream's
    /// state).
    pub fn pubStopped(self: *SendImpl) tr.Error!StoppedInfo {
        const ref = decodeToken(self);
        const slot = sendSlotAt(ref.index) orelse return error.NotConnected;
        // Pin first: the in-flight reference keeps a live slot from being
        // released by the loop's reclaim sweep while this call uses it. The
        // identity check and the kept-answer read are one snapshot under the
        // answer lock, so a slot used again never answers for this generation
        // and this call never acts on the next stream.
        _ = slot.inflight.fetchAdd(1, .seq_cst);
        defer finishSendInflight(slot);
        const endpoint = blk: {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) {
                // The slot was rebound to another stream: only the answer kept
                // for the old generation, never the new occupant's state.
                return slot.endedStoppedLocked(ref.gen);
            }
            if (!slot.live) {
                // Released tombstone (generation preserved): the answer it kept.
                return slot.terminalStoppedLocked(ref.gen);
            }
            // Live slot: the loop owns picoquic and the stream's sack list, so
            // the loop checks the terminal answer and parks a waiter if needed.
            break :blk slot.endpoint.load(.acquire) orelse return error.NotConnected;
        };
        var completion: Completion(StoppedResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(endpoint, .{ .send_stopped = .{ .send = self, .completion = &completion } }, &node);
        return completion.awaitResult(endpoint.io_inst);
    }
};

pub const send_buffer_len = 16 * 1024;
/// Largest slice handed to the loop per send-bytes command (bounds the
/// caller-borrowed in-flight bytes and the loop's per-command work).
pub const send_command_chunk_max = 1024 * 1024;

/// Hand caller-owned adapter bytes to the loop as send-bytes commands
/// (borrowed slices — the caller is blocked on each command, so the loop
/// reads them safely; no intermediate re-buffering). The caller-owned buffer
/// lives in the Seam's `SendWriter`, not in this impl (A2 H5).
fn submitSendBytesChunked(endpoint: *Endpoint, token: *SendImpl, bytes: []const u8) std.Io.Writer.Error!void {
    var offset: usize = 0;
    while (offset < bytes.len) {
        const chunk = bytes[offset..@min(offset + send_command_chunk_max, bytes.len)];
        try submitSendBytes(endpoint, token, chunk);
        offset += chunk.len;
    }
}

fn submitSendBytes(endpoint: *Endpoint, token: *SendImpl, data: []const u8) std.Io.Writer.Error!void {
    if (data.len == 0) return;
    var completion: Completion(VoidResult) = .{};
    var node: Command.Node = .{ .command = undefined };
    submit(endpoint, .{ .send_bytes = .{ .send = token, .data = data, .completion = &completion } }, &node);
    completion.awaitResult(endpoint.io_inst) catch return error.WriteFailed;
}

// =============================================================================
// Recv handle
// =============================================================================

pub const RecvSlot = struct {
    // Valid only on the owner loop while the receive slot is live.
    tail: ?*StreamState = null,
    /// "FIN was read to the end": the ONE clean terminal read end. Set when a
    /// read drains the queue with the peer's FIN already present (the final
    /// positive fill, `RecvFill.data_end`) or observes the empty FIN (`eof`),
    /// for a live `stream` or a detached tail. Every other end (read timeout,
    /// our own close, peer close or loss, peer reset, dead endpoint) leaves it
    /// false and fails with ReadFailed. Tombstone-preserved across slot release
    /// so a re-read after the end gives the same answer.
    fin_read: std.atomic.Value(bool) = .init(false),
    generation: atomic_u64.AtomicU64 = .init(0),
    /// Tombstone: true while the recv half accepts engine ops. Cleared at
    /// stop / peer reset / EOF / connection teardown; preserved as tombstone.
    used: std.atomic.Value(bool) = .init(false),
    stopped: std.atomic.Value(bool) = .init(false),
    endpoint: std.atomic.Value(?*Endpoint) = .init(null),
    inflight: std.atomic.Value(u32) = .init(0),
    reset_code: atomic_u64.AtomicU64 = .init(0),
    has_reset_code: std.atomic.Value(bool) = .init(false),
    /// 0 = none, 1 = StreamReset, 2 = ConnectionLost, 3 = Timeout. The reason
    /// the last read failed, reported by `pubPendingFailure` (the
    /// `std.Io.Reader` interface can only say `ReadFailed`).
    pending_kind: std.atomic.Value(u8) = .init(0),
    /// Program-set wait limit for this receive handle (reads): encoded (0
    /// inherit, maxInt none, else ns).
    timeout_ns: atomic_u64.AtomicU64 = .init(0),
    torn_down: std.atomic.Value(bool) = .init(false),
    reclaim_waiting: std.atomic.Value(bool) = .init(false),

    // --- loop-only fields ---
    cnx: ?*c.picoquic_cnx_t = null,
    stream_id: u64 = 0,
    live: bool = false,
    free_next: u32 = no_index,

    /// Loop-only. First-writer-wins peer RESET_STREAM code.
    pub fn recordReset(self: *RecvSlot, code: u64) void {
        lockAnswers();
        defer unlockAnswers();
        if (self.has_reset_code.load(.monotonic)) return;
        self.reset_code.store(code, .monotonic);
        self.has_reset_code.store(true, .monotonic);
        self.pending_kind.store(1, .monotonic);
    }
};

/// Recv-half handle token (zero-sized; see `SendImpl`).
pub const RecvImpl = struct {
    /// A2 H5 adapter fill hook: wait on the loop to copy the next chunk of
    /// stream data into the caller's own destination (or EOF / degraded).
    /// Never blocks the loop; never FIN-gates — data flows as it arrives.
    pub fn pubAdapterFill(self: *RecvImpl, _: void, dest: []u8) std.Io.Reader.StreamError!usize {
        return self.fillForReader({}, dest, null);
    }
    /// The reader that drained the final data owns the EOF observation: switch
    /// it to the ending vtable when the fill observed a clean end (an explicit
    /// `eof`, or the final positive fill `.data_end` that settled the end with
    /// the last bytes — noq `fillForReader` parity). Bytes already staged in
    /// the reader's own buffer stay readable (the Reader drains its buffer
    /// before consulting the vtable); a re-read after a clean end stays
    /// EndOfStream even after another stream reuses the slot.
    pub fn fillForReader(self: *RecvImpl, _: void, dest: []u8, reader: ?*std.Io.Reader) std.Io.Reader.StreamError!usize {
        const ref = decodeToken(self);
        // A stale handle (slot gone, recycled to another stream, or retired)
        // fails closed with ReadFailed, as noq does for a stale copy.
        const slot = recvSlotAt(ref.index) orelse return error.ReadFailed;
        // The identity check, the terminal-flag snapshot and the in-flight
        // reference are one thing under the answer lock: a slot used again can
        // never decide this reader's answer, and the pin keeps the live slot
        // from being released while the read is in flight.
        const Decision = enum { stopped_end, fin_end, failed, live };
        var decision: Decision = .failed;
        var endpoint: ?*Endpoint = null;
        var pinned = false;
        {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) return error.ReadFailed;
            // Our own stop() reads as a clean end on noq too (pubStop sets
            // finished/used and leaves no reset): the local stop decides the read.
            // A reset observed BEFORE the stop is not a stop (it terminalizes
            // `used` without `stopped`), so it keeps failing with ReadFailed.
            if (slot.stopped.load(.acquire)) {
                slot.pending_kind.store(0, .release);
                decision = .stopped_end;
            } else if (!slot.used.load(.acquire)) {
                if (slot.fin_read.load(.acquire)) {
                    slot.pending_kind.store(0, .release);
                    decision = .fin_end;
                } else {
                    decision = .failed;
                }
            } else {
                endpoint = slot.endpoint.load(.acquire) orelse return error.ReadFailed;
                _ = slot.inflight.fetchAdd(1, .seq_cst);
                pinned = true;
                decision = .live;
            }
        }
        defer if (pinned) finishRecvInflight(slot);
        switch (decision) {
            .stopped_end, .fin_end => {
                if (reader) |r| r.vtable = std.Io.Reader.ending.vtable;
                return error.EndOfStream;
            },
            .failed => return error.ReadFailed,
            .live => {},
        }
        if (dest.len == 0) return 0;
        const ep = endpoint orelse return error.ReadFailed;
        var completion: Completion(RecvFill) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(ep, .{ .recv_read = .{ .recv = self, .dest = dest, .completion = &completion } }, &node);
        const fill = completion.awaitResult(ep.io_inst);
        switch (fill) {
            .data => |n| {
                slot.pending_kind.store(0, .release);
                return n;
            },
            // Final bytes drained with FIN present: the end is settled with
            // these bytes. Tell the reader so a re-read is the end.
            .data_end => |n| {
                slot.pending_kind.store(0, .release);
                if (reader) |r| r.vtable = std.Io.Reader.ending.vtable;
                return n;
            },
            .eof => {
                slot.pending_kind.store(0, .release);
                if (reader) |r| r.vtable = std.Io.Reader.ending.vtable;
                return error.EndOfStream;
            },
            // The wait limit set by `setTimeout` ran out. The stream stays
            // usable (the loop recorded `pending_kind = 3`): the Reader can
            // only say ReadFailed; `pendingFailure()` reports Timeout.
            .timeout => return error.ReadFailed,
            // Every other degraded end (our own close, peer close or loss,
            // peer reset, dead endpoint) is ReadFailed unless the clean FIN
            // end was already latched for this slot or a successful local
            // stop() decided the answer. Every completion path a waiting read
            // can take (checkWaiter, sweepCnxWaiters, shutdown) arrives here,
            // so the stopped check lives in this one place.
            .degraded => {
                if (slot.fin_read.load(.acquire) or slot.stopped.load(.acquire)) {
                    slot.pending_kind.store(0, .release);
                    if (reader) |r| r.vtable = std.Io.Reader.ending.vtable;
                    return error.EndOfStream;
                }
                return error.ReadFailed;
            },
        }
    }
    pub fn pubStop(self: *RecvImpl) tr.Error!void {
        const ref = decodeToken(self);
        const slot = recvSlotAt(ref.index) orelse return error.NotConnected;
        const endpoint = blk: {
            lockAnswers();
            defer unlockAnswers();
            if (!genMatches(&slot.generation, ref.gen)) return error.NotConnected;
            if (!slot.used.load(.acquire)) {
                // Terminal already observed: connection teardown reports
                // NotConnected; EOF/stop/peer-reset is a success no-op (noq
                // `pubStop` parity on a finished generation).
                if (slot.torn_down.load(.acquire)) return error.NotConnected;
                return {};
            }
            const ep = slot.endpoint.load(.acquire) orelse return error.NotConnected;
            _ = slot.inflight.fetchAdd(1, .seq_cst);
            break :blk ep;
        };
        defer finishRecvInflight(slot);
        var completion: Completion(VoidResult) = .{};
        var node: Command.Node = .{ .command = undefined };
        submit(endpoint, .{ .recv_stop = .{ .recv = self, .completion = &completion } }, &node);
        return completion.awaitResult(endpoint.io_inst);
    }
    pub fn pubResetCode(self: *RecvImpl) ?u64 {
        const ref = decodeToken(self);
        const slot = recvSlotAt(ref.index) orelse return null;
        lockAnswers();
        defer unlockAnswers();
        if (!genMatches(&slot.generation, ref.gen)) return null;
        if (!slot.has_reset_code.load(.acquire)) return null;
        return slot.reset_code.load(.acquire);
    }
    /// Program-set wait limit for this receive handle (reads): `null` clears
    /// it. A stale handle is a no-op. The generation check and the store are
    /// one thing under the answer lock, so a slot used again never receives
    /// this handle's limit.
    pub fn pubSetTimeout(self: *RecvImpl, timeout_ns: ?i64) void {
        const ref = decodeToken(self);
        const slot = recvSlotAt(ref.index) orelse return;
        lockAnswers();
        defer unlockAnswers();
        if (!genMatches(&slot.generation, ref.gen)) return;
        if (!slot.live) return;
        slot.timeout_ns.store(encodeTimeoutNs(timeout_ns), .release);
    }
    /// The reason the last read failed (the `std.Io.Reader` interface can only
    /// say `ReadFailed`). Null when no read failed, including a clean end and
    /// a local `stop()`.
    pub fn pubPendingFailure(self: *RecvImpl) ?tr.Error {
        const ref = decodeToken(self);
        const slot = recvSlotAt(ref.index) orelse return error.NotConnected;
        lockAnswers();
        defer unlockAnswers();
        if (!genMatches(&slot.generation, ref.gen)) return error.NotConnected;
        return switch (slot.pending_kind.load(.acquire)) {
            1 => error.StreamReset,
            2 => error.ConnectionLost,
            3 => error.Timeout,
            else => null,
        };
    }
};

pub const recv_buffer_len = 16 * 1024;

/// Test-only: the slot index encoded in a handle token (two tokens with the
/// same index are two generations of the same recycled slot).
pub fn slotIndexForTest(token: anytype) u32 {
    return decodeToken(token).index;
}

test "HND-1: pico SendStream/RecvStream stay pointer-sized (no live generation)" {
    try std.testing.expect(!@hasDecl(SendImpl, "has_stream_generation"));
    try std.testing.expect(!@hasDecl(RecvImpl, "has_stream_generation"));
    try std.testing.expectEqual(@sizeOf(*anyopaque), @sizeOf(tr.SendStream));
    try std.testing.expectEqual(@sizeOf(*anyopaque), @sizeOf(tr.RecvStream));
}
