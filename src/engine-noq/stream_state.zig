//! Stream send/recv state extracted from connection.zig (N1 reorientation).
//! Pure stream half-state — no Connection coupling. Connection remains the
//! orchestrator for open/limit/FC/events.

const std = @import("std");
const builtin = @import("builtin");
const crypto = @import("crypto.zig");

/// Shared stream-table size. Partitioned into four concurrent budgets
/// (peer bidi/uni + local bidi/uni); slots are reused as streams settle, so
/// this is a concurrency bound, never a connection-lifetime bound (design §5.1).
pub const max_streams: usize = 400;
/// Concurrent stream budgets (design A2): 100 in each class, peer and local,
/// bidi and uni. The credit we advertise can always be backed by a table
/// slot; a generous remote grant cannot spend the slots promised to incoming
/// streams. Derived: 300 sending handles, 300 receiving handles, 200 pending
/// peer stream IDs.
pub const peer_bidi_stream_budget: u64 = 100;
pub const peer_uni_stream_budget: u64 = 100;
pub const local_bidi_stream_budget: u64 = 100;
pub const local_uni_stream_budget: u64 = 100;
comptime {
    if (peer_bidi_stream_budget + peer_uni_stream_budget +
        local_bidi_stream_budget + local_uni_stream_budget != max_streams)
        @compileError("stream budgets must sum to max_streams");
}

/// Slice 1: per-connection stream handle bank capacities, derived from the
/// four concurrent budgets above (never independent literals).
///   sending handles  = peer bidi (both halves) + local bidi + local uni
///   receiving handles = peer bidi + peer uni + local bidi
///   pending peer IDs  = peer bidi + peer uni
pub const send_handle_budget: usize =
    @as(usize, @intCast(peer_bidi_stream_budget)) +
    @as(usize, @intCast(local_bidi_stream_budget)) +
    @as(usize, @intCast(local_uni_stream_budget));
pub const recv_handle_budget: usize =
    @as(usize, @intCast(peer_bidi_stream_budget)) +
    @as(usize, @intCast(peer_uni_stream_budget)) +
    @as(usize, @intCast(local_bidi_stream_budget));
pub const pending_peer_budget: usize =
    @as(usize, @intCast(peer_bidi_stream_budget)) +
    @as(usize, @intCast(peer_uni_stream_budget));
/// RFC 9000 §19.11: the largest cumulative MAX_STREAMS value a peer may
/// advertise or we may send (2^60). One canonical used by advertised grant
/// clamping, received MAX_STREAMS validation, and transport-parameter
/// validation (design §7.2).
pub const max_stream_count: u64 = 1 << 60;
pub const max_stream_data: usize = 4096;
pub const max_recv_pending_bytes: usize = 4 * 1024 * 1024;
/// Aggregate retained send payload per connection covered by the peer's
/// stream credit (design B5): at most 10,000,000 bytes across all sending
/// halves, so 300 halves cannot retain 300 × 2 MiB. Bytes beyond the peer's
/// stream credit are the per-half blocked suffix below and never spend this
/// room.
pub const max_send_retained_credit: usize = 10_000_000;
/// Retained send payload allowed beyond the peer's stream credit on one
/// sending half while it waits for MAX_STREAM_DATA. Not charged to the
/// per-connection aggregate.
pub const max_send_blocked_suffix: usize = 65_536;

pub const StreamDir = enum { bidi, uni };

/// A single (offset,len,fin) chunk queued for (re)transmission on a stream.
pub const Chunk = struct { offset: u64, len: u64, fin: bool };

/// Send half of one stream.
pub const StreamSend = struct {
    buf: std.ArrayList(u8) = .empty, // retained bytes beginning at buf_offset
    buf_offset: u64 = 0,
    /// Absolute end of the charged prefix: retained bytes in
    /// `[buf_offset, charged_end)` are covered by the peer's stream credit and
    /// count against `Connection.send_retained_credit`; bytes in
    /// `[charged_end, endOffset)` are the uncharged blocked suffix waiting for
    /// credit (at most `max_send_blocked_suffix`). Invariant:
    /// `buf_offset <= charged_end <= endOffset`; only Connection mutates it.
    charged_end: u64 = 0,
    send_next: u64 = 0, // next fresh offset to transmit
    fin: bool = false, // finish() requested
    fin_sent: bool = false, // FIN has been put on the wire at least once
    buffer_released: bool = false,
    max_data: u64 = 0, // peer's advertised per-stream window (send limit)
    reset_code: ?u64 = null, // reset() requested → send RESET_STREAM
    reset_final_size: ?u64 = null,
    reset_sent: bool = false,
    rtx: std.Deque(Chunk) = .empty, // lost chunks pending resend (before fresh data)
    blocked_at: u64 = 0, // last window we already emitted STREAM_DATA_BLOCKED for

    pub fn deinit(self: *StreamSend, allocator: std.mem.Allocator) void {
        self.buf.deinit(allocator);
        self.rtx.deinit(allocator);
    }

    pub fn endOffset(self: *const StreamSend) u64 {
        return self.buf_offset + @as(u64, @intCast(self.buf.items.len));
    }

    pub fn sliceAt(self: *const StreamSend, offset: u64, len: usize) []const u8 {
        std.debug.assert(offset >= self.buf_offset);
        const start: usize = @intCast(offset - self.buf_offset);
        std.debug.assert(start + len <= self.buf.items.len);
        return self.buf.items[start .. start + len];
    }

    /// Discard an ACK-safe absolute-offset prefix. Compaction is geometric:
    /// defer copying until the dead prefix is at least as large as the live
    /// suffix, so continuously ACKed streams copy each byte only O(1) times.
    /// Exception (design B5): when the entire charged (credit-backed) prefix
    /// is ACK-safe, drop it at once even if it is smaller than the uncharged
    /// staged suffix, so the charge is released without waiting for the
    /// geometric threshold. The absolute offsets and the suffix are preserved.
    pub fn reclaimBefore(self: *StreamSend, allocator: std.mem.Allocator, offset: u64) void {
        const end = self.endOffset();
        const safe_offset = @min(offset, self.send_next);
        const clamped = @min(@max(safe_offset, self.buf_offset), end);
        const discard: usize = @intCast(clamped - self.buf_offset);
        if (discard == 0) return;
        const retained = self.buf.items.len - discard;
        const whole_charged_prefix_safe = self.charged_end > self.buf_offset and clamped >= self.charged_end;
        if (discard < retained and !whole_charged_prefix_safe) return;
        if (retained == 0) {
            self.buf.clearAndFree(allocator);
        } else {
            std.mem.copyForwards(u8, self.buf.items[0..retained], self.buf.items[discard..]);
            self.buf.shrinkAndFree(allocator, retained);
        }
        self.buf_offset = clamped;
    }
};

/// Receive half of one stream (in-order reassembly by offset).
///
/// Pending (out-of-order) bytes use a circular, offset-indexed receive window
/// (A2 v2.1 N1). A byte may lie at most `cap = min(recv_window, 4 MiB)` beyond
/// the contiguous end; the ring has as many slots as the farthest byte needs:
///   * slot = offset % ring length. `pending_storage[slot]` holds the byte at stream
///     offset congruent to slot; `pending_bits` marks present slots (1 bit per
///     slot). Present offsets are kept inside `(contiguousEnd, contiguousEnd +
///     ring length]`, where the slot map is injective, so the ring never shifts:
///     as the application consumes, the window slides without copying. A lagging
///     dense base (the F1 defect) cannot build up.
///   * The ring starts at the first out-of-order byte and doubles when a byte
///     lies farther away, up to `cap`. So it is at most twice as long as the
///     distance the peer has spent flow control on (or 4 KiB), and all rings of
///     a connection together are bounded by its receive window, not by the
///     number of its streams. The bitset adds an eighth. Both go to length 0
///     when no pending bytes remain; the storage is kept for the next gap.
pub const StreamRecv = struct {
    /// Slice 1 (A6.3): a receive handle owns this half until it releases the
    /// lease (final byte/EOF, committed stop or non-null resetCode).
    /// Settlement requires this clear, so a retained reset-read lease keeps
    /// the engine stream (and its slot/credit) alive.
    recv_owned: bool = false,
    data: std.ArrayList(u8) = .empty, // contiguous bytes from base_offset
    base_offset: u64 = 0,
    /// Our advertised per-stream receive window W for this half
    /// (`initial_max_stream_data_*`); bounds the pending ring and metadata.
    recv_window: u64 = max_recv_pending_bytes,
    pending_storage: std.ArrayList(u8) = .empty, // ring bytes indexed by offset % length
    pending_bits: std.ArrayList(u8) = .empty, // presence bitset, one bit per ring slot
    pending_bytes: usize = 0, // count of present (set) pending bytes
    pending_end: u64 = 0, // upper bound (highest pending offset + 1); 0 when empty
    highest_offset: u64 = 0, // max offset+len ever seen (for FC accounting)
    fin_offset: ?u64 = null, // final size once FIN observed
    fin_delivered: bool = false, // FIN reached contiguously + surfaced
    reset_code: ?u64 = null, // RESET_STREAM received
    stop_code: ?u64 = null, // stop() requested -> send STOP_SENDING
    stop_sent: bool = false,
    max_data: u64 = 0, // our advertised per-stream window (receive limit)
    /// noq `Retransmits.max_stream_data`: a sent MAX_STREAM_DATA advances
    /// `max_data` immediately, so a LOST grant is invisible to the
    /// "desired > max_data" emission test. Loss re-arms this flag and the
    /// builder re-emits the CURRENT window (monotone, >= the lost value).
    max_data_resend: bool = false,
    consumed: u64 = 0, // bytes delivered to the application

    pub fn deinit(self: *StreamRecv, allocator: std.mem.Allocator) void {
        self.data.deinit(allocator);
        self.pending_storage.deinit(allocator);
        self.pending_bits.deinit(allocator);
    }

    /// Length of the first pending ring.
    const min_pending_ring: usize = 4096;
    /// Storage an idle receive half may keep once its connection has many
    /// streams open (`trimPending`, `trimIdleData`).
    const idle_keep: usize = 64 * 1024;

    /// How far an out-of-order byte may lie beyond the contiguous end.
    fn pendingCap(self: *const StreamRecv) usize {
        const cap_u64 = @min(self.recv_window, @as(u64, max_recv_pending_bytes));
        return @intCast(cap_u64);
    }

    fn slotOf(cap: usize, offset: u64) usize {
        return @intCast(offset % @as(u64, @intCast(cap)));
    }

    fn bitGetSlot(self: *const StreamRecv, slot: usize) bool {
        const byte = slot >> 3;
        if (byte >= self.pending_bits.items.len) return false;
        const bit: u3 = @intCast(slot & 7);
        return (self.pending_bits.items[byte] & (@as(u8, 1) << bit)) != 0;
    }

    fn bitSetSlot(self: *StreamRecv, slot: usize) void {
        const byte = slot >> 3;
        const bit: u3 = @intCast(slot & 7);
        self.pending_bits.items[byte] |= @as(u8, 1) << bit;
    }

    fn bitClearSlot(self: *StreamRecv, slot: usize) void {
        const byte = slot >> 3;
        if (byte >= self.pending_bits.items.len) return;
        const bit: u3 = @intCast(slot & 7);
        self.pending_bits.items[byte] &= ~(@as(u8, 1) << bit);
    }

    /// Make the pending ring long enough for a byte `span` beyond the
    /// contiguous end (`span <= pendingCap()`). Transactional: every fallible
    /// allocation completes before anything changes. Ring lengths are multiples
    /// of 8, so eight neighbouring offsets share one bitset byte in every ring.
    fn ensurePendingRing(self: *StreamRecv, allocator: std.mem.Allocator, span: usize) !void {
        const old = self.pending_storage.items.len;
        if (span <= old) return;
        if (self.pending_bytes == 0 and span <= self.pending_storage.capacity) {
            // The ring of an earlier gap: every presence bit was cleared.
            self.pending_storage.items.len = self.pending_storage.capacity;
            self.pending_bits.items.len = self.pending_bits.capacity;
            return;
        }
        try self.replacePendingRing(allocator, span);
    }

    /// Move to a ring of the smallest length that holds `span`.
    fn replacePendingRing(self: *StreamRecv, allocator: std.mem.Allocator, span: usize) !void {
        const whole = std.mem.alignForward(usize, self.pendingCap(), 8);
        const len = @min(whole, @max(min_pending_ring, std.math.ceilPowerOfTwoAssert(usize, span)));
        const storage = try allocator.alloc(u8, len);
        errdefer allocator.free(storage);
        const bits = try allocator.alloc(u8, len / 8);
        @memset(bits, 0);
        if (self.pending_bytes != 0) self.movePending(storage, bits);
        self.pending_storage.deinit(allocator);
        self.pending_bits.deinit(allocator);
        self.pending_storage = .fromOwnedSlice(storage);
        self.pending_bits = .fromOwnedSlice(bits);
    }

    /// Copy every present byte into another ring, eight offsets at a time. The
    /// new ring is at least 8 longer than the distance of the farthest byte, or
    /// the first and the last eight could meet in it.
    fn movePending(self: *const StreamRecv, storage: []u8, bits: []u8) void {
        const old = self.pending_storage.items.len;
        const first = self.contiguousEnd() + 1;
        var off = first & ~@as(u64, 7);
        while (off < self.pending_end) : (off += 8) {
            const from = slotOf(old, off);
            var present = self.pending_bits.items[from / 8];
            // Slots of offsets outside [first, pending_end) may hold live bytes
            // one ring length away; those are copied at their own offset.
            if (off < first) present &= @as(u8, 0xff) << @intCast(first - off);
            if (self.pending_end - off < 8) present &= ~(@as(u8, 0xff) << @intCast(self.pending_end - off));
            if (present == 0) continue;
            const to = slotOf(storage.len, off);
            storage[to..][0..8].* = self.pending_storage.items[from..][0..8].*;
            bits[to / 8] = present;
        }
    }

    /// Give back a large ring that holds nothing, or most of one whose bytes
    /// all lie close by.
    pub fn trimPending(self: *StreamRecv, allocator: std.mem.Allocator) void {
        if (self.pending_storage.capacity <= idle_keep) return;
        if (self.pending_bytes == 0) return self.clearPendingStorage(allocator);
        const span: usize = @intCast(self.pending_end - 1 - self.contiguousEnd());
        if (span > self.pending_storage.items.len / 4) return;
        // Without memory for the short ring the long one stays.
        self.replacePendingRing(allocator, @max(2 * span, idle_keep / 2)) catch {};
    }

    /// Give back most of a large buffer that holds little. Invalidates slices
    /// of `data`, like pruning.
    pub fn trimIdleData(self: *StreamRecv, allocator: std.mem.Allocator) void {
        if (self.data.capacity <= idle_keep or self.data.items.len > self.data.capacity / 4) return;
        self.data.shrinkAndFree(allocator, self.data.items.len);
    }

    /// Drop all pending reassembly state and release its storage. No absolute
    /// pending base is retained: every pending ingest is validated against the
    /// current `contiguousEnd()`, so a post-abandon frame cannot allocate at a
    /// stale absolute offset (F8).
    pub fn clearPendingStorage(self: *StreamRecv, allocator: std.mem.Allocator) void {
        self.pending_storage.deinit(allocator);
        self.pending_storage = .empty;
        self.pending_bits.deinit(allocator);
        self.pending_bits = .empty;
        self.pending_bytes = 0;
        self.pending_end = 0;
    }

    /// Discard every buffered byte (contiguous + pending) while preserving
    /// logical stream positions (`base_offset`, `consumed`, `highest_offset`,
    /// final-size state). Used when stop abandons bytes and when a received
    /// reset clears the assembler (A2 H3).
    pub fn abandonBufferedData(self: *StreamRecv, allocator: std.mem.Allocator) void {
        self.clearPendingStorage(allocator);
        self.pruneConsumed();
        if (self.data.items.len != 0) {
            // Keep contiguousEnd() anchored at the logical end of the
            // discarded buffer so offsets stay monotone for every caller.
            self.base_offset += @as(u64, @intCast(self.data.items.len));
        }
        self.data.deinit(allocator);
        self.data = .empty;
    }

    /// Ingest one STREAM frame chunk. Returns the count of NEW contiguous bytes
    /// appended (for connection-level delivery accounting). `error.FinalSizeError`
    /// / overflow are caught by the caller as a protocol violation.
    pub fn ingest(self: *StreamRecv, allocator: std.mem.Allocator, offset: u64, bytes: []const u8, fin: bool) !usize {
        const end = std.math.add(u64, offset, @intCast(bytes.len)) catch return error.StreamTooLarge;
        if (self.fin_offset) |fo| {
            if (end > fo) return error.FinalSizeError;
        }
        if (fin) {
            if (self.fin_offset) |fo| {
                if (fo != end) return error.FinalSizeError;
            } else {
                if (self.highest_offset > end) return error.FinalSizeError;
            }
        }
        const cur = self.contiguousEnd();
        const before = self.data.items.len;
        if (offset > cur) {
            // Out of order (or empty): buffer into the circular pending window.
            if (bytes.len == 0) {
                if (fin and self.fin_offset == null) self.fin_offset = end;
                if (end > self.highest_offset) self.highest_offset = end;
                return 0;
            }
            const span = end - 1 - cur;
            if (span > self.pendingCap()) return error.NoSpaceLeft;
            // Reserve before mutation. Present offsets then lie in
            // (cur, cur + cap], where offset % cap is injective.
            try self.ensurePendingRing(allocator, @intCast(span));
            const cap = self.pending_storage.items.len;
            var slot = slotOf(cap, offset);
            var i: usize = 0;
            while (i < bytes.len) : (i += 1) {
                if (!self.bitGetSlot(slot)) {
                    self.pending_storage.items[slot] = bytes[i];
                    self.bitSetSlot(slot);
                    self.pending_bytes += 1;
                }
                slot += 1;
                if (slot == cap) slot = 0;
            }
            if (end > self.pending_end) self.pending_end = end;
            if (fin and self.fin_offset == null) self.fin_offset = end;
            if (end > self.highest_offset) self.highest_offset = end;
            return 0;
        }
        if (end > cur) {
            // In-order extension (possibly overlapping the pending window).
            const skip: usize = @intCast(cur - offset);
            const cap = self.pending_storage.items.len;
            // How far the contiguous prefix extends through pending bits.
            var k = end;
            if (self.pending_bytes > 0) {
                var slot = slotOf(cap, end);
                while (k < self.pending_end and self.bitGetSlot(slot)) : (k += 1) {
                    slot += 1;
                    if (slot == cap) slot = 0;
                }
            }
            const added_total = k - cur;
            const reserve = std.math.cast(usize, added_total) orelse return error.NoSpaceLeft;
            try self.data.ensureUnusedCapacity(allocator, reserve);
            // Append the new in-order bytes.
            self.data.appendSliceAssumeCapacity(bytes[skip..]);
            if (self.pending_bytes > 0) {
                const cap_u64: u64 = @intCast(cap);
                // Clear pending bits covered by the incoming frame [cur, end).
                // Offset cur is never pending and its slot may hold the live
                // offset cur + cap, so the scan starts at cur + 1.
                const window_limit = std.math.add(u64, cur, cap_u64) catch std.math.maxInt(u64);
                const clear_end = @min(end, window_limit +| 1);
                var q = cur + 1;
                if (q < clear_end) {
                    var slot = slotOf(cap, q);
                    while (q < clear_end) : (q += 1) {
                        if (self.bitGetSlot(slot)) {
                            self.bitClearSlot(slot);
                            self.pending_bytes -= 1;
                        }
                        slot += 1;
                        if (slot == cap) slot = 0;
                    }
                }
                // Absorb contiguous pending bytes [end, k).
                var r = end;
                if (r < k) {
                    var slot = slotOf(cap, r);
                    while (r < k) : (r += 1) {
                        std.debug.assert(self.bitGetSlot(slot));
                        self.data.appendAssumeCapacity(self.pending_storage.items[slot]);
                        self.bitClearSlot(slot);
                        self.pending_bytes -= 1;
                        slot += 1;
                        if (slot == cap) slot = 0;
                    }
                }
                if (self.pending_bytes == 0) {
                    self.pending_end = 0;
                    // Drop logical lengths (storage kept). Every presence bit
                    // was cleared, so the zeroed bitset is reusable as-is.
                    self.pending_storage.items.len = 0;
                    self.pending_bits.items.len = 0;
                }
            }
            if (fin and self.fin_offset == null) self.fin_offset = end;
            if (end > self.highest_offset) self.highest_offset = end;
            return self.data.items.len - before;
        }
        // Fully duplicate frame: only final-size / high-water accounting.
        if (fin and self.fin_offset == null) self.fin_offset = end;
        if (end > self.highest_offset) self.highest_offset = end;
        return 0;
    }

    /// Number of contiguous pending runs currently buffered (0 when empty).
    pub fn pendingCount(self: *const StreamRecv) usize {
        if (self.pending_bytes == 0) return 0;
        const cap = self.pending_storage.items.len;
        const cur = self.contiguousEnd();
        if (self.pending_end <= cur) return 0;
        var runs: usize = 0;
        var in_run = false;
        var off: u64 = cur + 1;
        var slot = slotOf(cap, off);
        while (off < self.pending_end) : (off += 1) {
            const set = self.bitGetSlot(slot);
            if (set and !in_run) runs += 1;
            in_run = set;
            slot += 1;
            if (slot == cap) slot = 0;
        }
        return runs;
    }

    pub fn contiguousEnd(self: *const StreamRecv) u64 {
        return self.base_offset + @as(u64, @intCast(self.data.items.len));
    }

    pub fn pruneConsumed(self: *StreamRecv) void {
        if (self.consumed <= self.base_offset) return;
        const drop_u64 = @min(self.consumed - self.base_offset, self.data.items.len);
        const drop: usize = @intCast(drop_u64);
        if (drop == 0) return;
        const keep = self.data.items.len - drop;
        std.mem.copyForwards(u8, self.data.items[0..keep], self.data.items[drop..]);
        self.data.shrinkRetainingCapacity(keep);
        self.base_offset += drop;
    }

    /// True once all data through FIN has been reassembled contiguously.
    pub fn finReached(self: *const StreamRecv) bool {
        return if (self.fin_offset) |fo| self.contiguousEnd() >= fo else false;
    }
};

/// One live stream (bidi carries both halves; uni carries the relevant half).
pub const StreamEntry = struct {
    id: u64 = 0,
    dir: StreamDir = .bidi,
    used: bool = false,
    opened_emitted: bool = false,
    /// Peer-initiated stream accepted by the application. Peer credit is only
    /// renewed after acceptance (design §3.4).
    peer_accepted: bool = false,
    /// The application explicitly consumed the receive terminal state (FIN or
    /// reset), or a stopped stream's final size became known. Receiving a FIN
    /// or RESET_STREAM does not by itself complete the receive half.
    recv_terminal_consumed: bool = false,
    send: StreamSend = .{},
    recv: StreamRecv = .{},

    /// Number of `SentPacket` records in `Connection.sent` that still name
    /// this stream (STREAM, RESET_STREAM, STOP_SENDING, MAX_STREAM_DATA).
    /// Raised when a packet is tracked and lowered whenever that record leaves
    /// the send history for any reason (ACK, loss requeue, PTO requeue, space
    /// discard, Retry reset, 0-RTT rejection). A failed loss requeue keeps the
    /// record and therefore keeps its reference. A stream is reclaimable only
    /// when this is 0 (design A3: no send-history walk per stream).
    sent_refs: u32 = 0,
    /// Number of `SentPacket` records in `Connection.sent` that still name
    /// this stream in a STREAM or RESET_STREAM frame only — the send
    /// direction's own delivery. Raised and lowered beside `sent_refs`, which
    /// also counts STOP_SENDING and MAX_STREAM_DATA for the OTHER direction's
    /// control traffic; `streamSendAllAcked` asks this one so an
    /// unacknowledged reverse-direction control frame cannot report an
    /// acknowledged send as lost. `sent_refs` stays the reclamation gate.
    send_data_refs: u32 = 0,

    /// Return the slot to the free pool, releasing all owned buffers.
    pub fn deinit(self: *StreamEntry, allocator: std.mem.Allocator) void {
        self.send.deinit(allocator);
        self.recv.deinit(allocator);
        self.* = .{};
    }
};

// RFC 9000 §2.1 stream-id bit layout.
pub fn streamIsUni(id: u64) bool {
    return (id & 0x02) != 0;
}
pub fn streamInitiator(id: u64) crypto.Role {
    return if ((id & 0x01) == 0) .client else .server;
}

/// Class of one live stream-table place: who opened it and its direction.
pub const StreamClass = enum(u2) {
    peer_bidi = 0,
    peer_uni = 1,
    local_bidi = 2,
    local_uni = 3,
};

/// Classify a stream ID against the local role (RFC 9000 §2.1: bit 0 is the
/// initiator, bit 1 is uni).
pub fn streamClassOf(role: crypto.Role, id: u64) StreamClass {
    const peer = streamInitiator(id) != role;
    const uni = streamIsUni(id);
    if (peer) return if (uni) .peer_uni else .peer_bidi;
    return if (uni) .local_uni else .local_bidi;
}

/// Number of u64 occupancy words covering `places` table places (design A3:
/// seven words cover a 400-place table).
pub fn occupancyWordCount(comptime places: usize) usize {
    return (places + 63) / 64;
}

/// Visit the set bits of an occupancy bitmap in ascending order, starting at
/// bit `from`. The number of steps is the number of set bits (live places),
/// never the number of words or places, so the same loop serves a 96-place
/// and a 400-place table.
pub fn nextOccupiedBit(words: []const u64, from: usize) ?usize {
    const total_bits = words.len * 64;
    if (from >= total_bits) return null;
    var wi = from / 64;
    const shift: u6 = @intCast(from % 64);
    var w = words[wi] & (@as(u64, std.math.maxInt(u64)) << shift);
    while (true) {
        if (w != 0) return wi * 64 + @as(usize, @ctz(w));
        wi += 1;
        if (wi >= words.len) return null;
        w = words[wi];
    }
}

/// Bounded stream-table index (design A3): an occupancy bitmap, four per-class
/// live counts, and a sorted directory mapping the full u64 stream ID to its
/// table place. Fixed arrays sized from the table constant; no heap; place
/// indices are u16 (widened for access, never u8). Every stream that appears
/// or disappears goes through `add` / `remove` (Connection's
/// `addStreamPlace` / `removeStreamPlace`).
pub fn StreamIndex(comptime places: usize) type {
    return struct {
        pub const capacity: usize = places;
        pub const word_count: usize = occupancyWordCount(places);
        /// Valid bits in the final occupancy word.
        pub const last_word_mask: u64 = if (places % 64 == 0)
            std.math.maxInt(u64)
        else
            (@as(u64, 1) << @intCast(places % 64)) - 1;

        const Self = @This();

        occupied: [word_count]u64 = .{0} ** word_count,
        /// Sorted directory: `dir_len` entries, ascending by full u64 stream ID.
        dir_ids: [places]u64 = undefined,
        dir_places: [places]u16 = undefined,
        dir_len: u16 = 0,
        /// Live places per StreamClass.
        counts: [4]u32 = .{ 0, 0, 0, 0 },
        /// Test-only probe counter: directory entries compared and occupancy
        /// words examined (compiled out of production builds).
        test_probes: u64 = 0,

        fn probe(self: *const Self) void {
            if (comptime builtin.is_test) @constCast(self).test_probes += 1;
        }

        pub fn isOccupied(self: *const Self, place: usize) bool {
            return (self.occupied[place / 64] & (@as(u64, 1) << @intCast(place % 64))) != 0;
        }

        /// Lowest free place, or null when the table is full.
        pub fn freePlace(self: *const Self) ?u16 {
            var wi: usize = 0;
            while (wi < word_count) : (wi += 1) {
                self.probe();
                var free = ~self.occupied[wi];
                if (wi == word_count - 1) free &= last_word_mask;
                if (free != 0) return @intCast(wi * 64 + @ctz(free));
            }
            return null;
        }

        /// Place of `id`, or null when no live stream has that full u64 ID.
        pub fn lookup(self: *const Self, id: u64) ?u16 {
            var lo: usize = 0;
            var hi: usize = self.dir_len;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                self.probe();
                const mid_id = self.dir_ids[mid];
                if (mid_id == id) return self.dir_places[mid];
                if (mid_id < id) lo = mid + 1 else hi = mid;
            }
            return null;
        }

        /// Claim the lowest free place for `id`. Returns null when the table is
        /// full or `id` is already present (callers check with `lookup`).
        pub fn add(self: *Self, id: u64, class: StreamClass) ?u16 {
            if (self.lookup(id) != null) return null;
            const place = self.freePlace() orelse return null;
            // Sorted insertion position by full u64 ID.
            var lo: usize = 0;
            var hi: usize = self.dir_len;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                self.probe();
                if (self.dir_ids[mid] < id) lo = mid + 1 else hi = mid;
            }
            const n: usize = self.dir_len;
            var k: usize = n;
            while (k > lo) : (k -= 1) {
                self.probe();
                self.dir_ids[k] = self.dir_ids[k - 1];
                self.dir_places[k] = self.dir_places[k - 1];
            }
            self.dir_ids[lo] = id;
            self.dir_places[lo] = place;
            self.dir_len = @intCast(n + 1);
            self.occupied[place / 64] |= @as(u64, 1) << @intCast(place % 64);
            self.counts[@intFromEnum(class)] += 1;
            return place;
        }

        /// Release `id`: clear its occupancy bit, decrement its class count and
        /// remove its directory entry. Returns false when `id` is not live.
        pub fn remove(self: *Self, id: u64, class: StreamClass) bool {
            var lo: usize = 0;
            var hi: usize = self.dir_len;
            while (lo < hi) {
                const mid = lo + (hi - lo) / 2;
                self.probe();
                const mid_id = self.dir_ids[mid];
                if (mid_id == id) {
                    const place = self.dir_places[mid];
                    std.debug.assert(self.isOccupied(place));
                    self.occupied[place / 64] &= ~(@as(u64, 1) << @intCast(place % 64));
                    self.counts[@intFromEnum(class)] -= 1;
                    var k = mid;
                    while (k + 1 < @as(usize, self.dir_len)) : (k += 1) {
                        self.probe();
                        self.dir_ids[k] = self.dir_ids[k + 1];
                        self.dir_places[k] = self.dir_places[k + 1];
                    }
                    self.dir_len -= 1;
                    return true;
                }
                if (mid_id < id) lo = mid + 1 else hi = mid;
            }
            return false;
        }

        pub fn count(self: *const Self, class: StreamClass) u32 {
            return self.counts[@intFromEnum(class)];
        }

        pub fn liveCount(self: *const Self) usize {
            return self.dir_len;
        }

        /// Lowest occupied place at or after `from`.
        pub fn nextOccupied(self: *const Self, from: usize) ?usize {
            return nextOccupiedBit(&self.occupied, from);
        }
    };
}
