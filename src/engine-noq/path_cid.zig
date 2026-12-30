//! Path challenge / CID slot / n0 NAT address types (N1 reorientation).
//! Extracted from connection.zig — no Connection poll/tx logic lives here.

const std = @import("std");
const packet = @import("packet.zig");

pub const max_path_tokens: usize = 8;
/// noq parity: `CidQueue::LEN` is 5 — the engine holds (and therefore
/// advertises) that many local CIDs (E13).
pub const max_local_cid_slots: usize = 5;
/// Per-path remote CID capacity (DESIGN §3.1: `active_connection_id_limit=5`
/// per path). Kept distinct from the local cap so each side's bound is named.
pub const max_remote_cid_slots: usize = 5;

pub const NatKind = enum { observed, add, reach_out, remove };

/// A decoded n0 NAT-traversal address frame, surfaced to the transport's
/// magicsock layer (RFC-less n0 custom frames; decoded in `frame.zig`).
pub const NatAddress = struct {
    kind: NatKind,
    seq: u64 = 0,
    ip: [4]u8 = .{ 0, 0, 0, 0 },
    /// H7: set for the IPv6 frame variants (ip is then meaningless).
    ip6: ?[16]u8 = null,
    port: u16 = 0,
};

pub const LocalCidSlot = struct {
    sequence: u64 = 0,
    cid: packet.ConnectionId = .{},
    reset_token: [packet.stateless_reset_token_len]u8 = .{0} ** packet.stateless_reset_token_len,
    retired: bool = false,
    /// S2e: true once a (PATH_)NEW_CONNECTION_ID naming this slot rode a
    /// sealed packet. Loss clears it again so the same sequence, ID and token
    /// are sent again. The create-time handshake CID (and a preferred-address
    /// CID from the transport parameters) start announced.
    announced: bool = false,
};

pub const RemoteCidSlot = struct {
    sequence: u64 = 0,
    cid: packet.ConnectionId = .{},
    /// null until the peer supplies a token (transport parameters, preferred
    /// address or NEW_CONNECTION_ID). A peer-supplied all-zero token is a
    /// real token, not absence.
    reset_token: ?[packet.stateless_reset_token_len]u8 = null,
    retired: bool = false,
};

/// S2d: outcome of `insertRemote` (DESIGN §2.6.1 rules 0-4).
pub const RemoteInsert = union(enum) {
    /// Identical duplicate at an installed sequence: idempotent.
    duplicate,
    /// Installed; nothing retired.
    installed,
    /// Installed and the active CID advanced: sequences `[start, end)` are owed
    /// RETIRE_CONNECTION_ID (gaps inside the range included, as noq does), and
    /// `new_active` is the sequence of the new active CID.
    retired: struct { start: u64, end: u64, new_active: u64 },
    /// The frame names a path that was given up: ignored (rule 0).
    ignored_given_up,
};

/// S2d: `insertRemote` failure classes (each maps to one transport error).
pub const RemoteInsertError = error{
    /// A zero-length CID means CIDs are not in use: PROTOCOL_VIOLATION.
    EmptyCid,
    /// Rule 1: `sequence < active_seq`; the caller owes RETIRE_CONNECTION_ID
    /// for `sequence` and must not install the CID.
    AlreadyRetired,
    /// Rule 2: `sequence - active_seq >= capacity + max(0, retire_prior_to - active_seq)`.
    ExceedsLimit,
    /// Rule 3: the retired range would push the pending-retire count past 50.
    TooManyPendingRetires,
    /// Rule 4: an installed CID at this sequence differs (Zig fail-closed
    /// superset over noq's overwrite).
    ConflictingCid,
    /// No free per-path table entry for a new nonzero path.
    PathTableFull,
};

/// Fixed-capacity CID queue (S1 path model). One queue per direction per path;
/// peer-controlled growth is bounded at `capacity` slots (five, noq
/// `CidQueue::LEN`). Pure value transitions — no allocator.
fn CidQueue(comptime Slot: type, comptime capacity: usize) type {
    return struct {
        const Self = @This();

        slots: [capacity]Slot = [_]Slot{.{}} ** capacity,
        len: u8 = 0,
        /// Sequence number assigned to the next pushed CID. Monotonic.
        next_sequence: u64 = 0,
        /// noq `CidQueue::offset` (S2d): sequence number of the active REMOTE
        /// CID (the lowest known non-retired sequence). Only `insertRemote`
        /// advances it; the local queue leaves it 0.
        active_seq: u64 = 0,

        /// Add a CID, reusing the first retired slot before reporting
        /// exhaustion. Returns the assigned sequence number.
        pub fn push(
            self: *Self,
            cid: packet.ConnectionId,
            reset_token: [packet.stateless_reset_token_len]u8,
        ) !u64 {
            var target: ?usize = null;
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].retired) {
                    target = i;
                    break;
                }
            }
            if (target == null) {
                if (self.len >= capacity) return error.CidQueueFull;
                target = self.len;
                self.len += 1;
            }
            const sequence = self.next_sequence;
            self.next_sequence += 1;
            self.slots[target.?] = .{
                .sequence = sequence,
                .cid = cid,
                .reset_token = reset_token,
                .retired = false,
            };
            return sequence;
        }

        /// S2e: push a local CID the peer already knows (the create-time
        /// handshake CID, or a preferred-address CID carried in the transport
        /// parameters). It needs no NEW_CONNECTION_ID, so it starts announced.
        pub fn pushAnnounced(
            self: *Self,
            cid: packet.ConnectionId,
            reset_token: [packet.stateless_reset_token_len]u8,
        ) !u64 {
            const sequence = try self.push(cid, reset_token);
            if (self.find(sequence)) |slot| slot.announced = true;
            return sequence;
        }

        /// Insert a CID carrying an externally assigned sequence number
        /// (peer-issued NEW_CONNECTION_ID). Reuses the first retired slot,
        /// else appends; the sequence is stored verbatim (never rewound).
        /// Returns the slot index. Mirrors `CidQueue::insert`'s slot reuse.
        pub fn insertWithSequence(
            self: *Self,
            sequence: u64,
            cid: packet.ConnectionId,
            reset_token: @FieldType(Slot, "reset_token"),
        ) !usize {
            var target: ?usize = null;
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].retired) {
                    target = i;
                    break;
                }
            }
            if (target == null) {
                if (self.len >= capacity) return error.CidQueueFull;
                target = self.len;
                self.len += 1;
            }
            self.slots[target.?] = .{
                .sequence = sequence,
                .cid = cid,
                .reset_token = reset_token,
                .retired = false,
            };
            return target.?;
        }

        /// S2d (DESIGN §2.6.1 rules 0-4): insert a peer-issued CID carrying an
        /// externally assigned sequence number, applying noq's rules in order.
        ///
        /// `pending_retires` is the connection-wide count of retirements
        /// already waiting to be sent; `max_pending` is the bound (50). Rule 3
        /// refuses BEFORE the queue is extended (noq `connection/mod.rs:5213-5235`).
        pub fn insertRemote(
            self: *Self,
            sequence: u64,
            retire_prior_to: u64,
            cid: packet.ConnectionId,
            reset_token: [packet.stateless_reset_token_len]u8,
            pending_retires: usize,
            max_pending: usize,
        ) RemoteInsertError!RemoteInsert {
            // Rule 0: a zero-length CID means CIDs are not in use.
            if (cid.len == 0) return error.EmptyCid;
            // Rule 1: below the active sequence the CID was already retired.
            if (sequence < self.active_seq) return error.AlreadyRetired;
            // Rule 2: noq's checked-subtraction window (`cid_queue.rs:60-72`):
            // reject `sequence - offset >= capacity + max(0, retire_prior_to - offset)`.
            const index = sequence - self.active_seq;
            const retired_count = retire_prior_to -| self.active_seq;
            const window = @as(u64, capacity) +| retired_count;
            if (index >= window) return error.ExceedsLimit;
            // Rule 4 (identity): an installed CID at this sequence must match;
            // a conflicting duplicate fails closed (noq overwrites).
            var duplicate = false;
            if (self.findConst(sequence)) |existing| {
                if (!existing.retired) {
                    if (!std.mem.eql(u8, existing.cid.slice(), cid.slice())) return error.ConflictingCid;
                    duplicate = true;
                }
            }
            // Rule 3: retire every slot below retire_prior_to; the active CID
            // becomes the first known sequence at or above retire_prior_to (the
            // new CID is one candidate, so one always exists).
            const effective_rpt = @min(retire_prior_to, sequence);
            const old_active = self.active_seq;
            var new_active: u64 = old_active;
            if (effective_rpt > old_active) {
                new_active = sequence;
                var i: usize = 0;
                while (i < self.len) : (i += 1) {
                    const slot = self.slots[i];
                    if (slot.retired) continue;
                    if (slot.sequence >= effective_rpt and slot.sequence < new_active) new_active = slot.sequence;
                }
                const end = @min(new_active, old_active +| @as(u64, capacity));
                const range_len = end - old_active;
                const pending_u64: u64 = @intCast(pending_retires);
                if (pending_u64 +| range_len > @as(u64, @intCast(max_pending))) return error.TooManyPendingRetires;
            }
            if (effective_rpt > old_active) {
                var i: usize = 0;
                while (i < self.len) : (i += 1) {
                    if (self.slots[i].sequence < effective_rpt) self.slots[i].retired = true;
                }
            }
            // Rule 4: an identical duplicate is idempotent — never allocate a
            // second slot for the same sequence. A retirement still applies.
            if (duplicate) {
                if (effective_rpt > old_active) {
                    self.active_seq = new_active;
                    const end = @min(new_active, old_active +| @as(u64, capacity));
                    return .{ .retired = .{ .start = old_active, .end = end, .new_active = new_active } };
                }
                return .duplicate;
            }
            // Install the CID: reuse the first retired slot, else append.
            var target: ?usize = null;
            var j: usize = 0;
            while (j < self.len) : (j += 1) {
                if (self.slots[j].retired) {
                    target = j;
                    break;
                }
            }
            if (target == null) {
                if (self.len >= capacity) return error.ExceedsLimit;
                target = self.len;
                self.len += 1;
            }
            self.slots[target.?] = .{
                .sequence = sequence,
                .cid = cid,
                .reset_token = reset_token,
                .retired = false,
            };
            if (effective_rpt > old_active) {
                self.active_seq = new_active;
                const end = @min(new_active, old_active +| @as(u64, capacity));
                return .{ .retired = .{ .start = old_active, .end = end, .new_active = new_active } };
            }
            return .installed;
        }

        /// Replace the CID stored at `sequence` in place (upstream
        /// `CidQueue::update_initial_cid`), keeping its slot and token.
        pub fn updateCidAt(self: *Self, sequence: u64, cid: packet.ConnectionId) void {
            if (self.find(sequence)) |slot| slot.cid = cid;
        }

        /// Replace the reset token stored at `sequence` in place. The peer's
        /// transport-parameter token belongs to its sequence-0 CID
        /// (RFC 9000 §10.3.1), so storing it in that slot makes the token die
        /// with the CID.
        pub fn updateResetTokenAt(self: *Self, sequence: u64, token: [packet.stateless_reset_token_len]u8) void {
            if (self.find(sequence)) |slot| slot.reset_token = token;
        }

        /// Newest active slot (highest sequence), or null when every slot is
        /// retired. This is OUR choice, older than the CID lifecycle work: it
        /// is not noq's `CidQueue::active`, which returns `buffer[cursor]` —
        /// the LOWEST sequence not yet retired (`offset`). A peer cannot tell
        /// which active CID we pick as a destination.
        pub fn newestActive(self: *const Self) ?*const Slot {
            var best: ?*const Slot = null;
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].retired) continue;
                if (best == null or self.slots[i].sequence >= best.?.sequence) best = &self.slots[i];
            }
            return best;
        }

        /// Mark every active slot with `sequence < retire_prior_to` retired
        /// and write the newly retired sequence numbers to `out`. Returns how
        /// many. `retirePriorTo` below keeps its count-only meaning for
        /// `path.zig`.
        pub fn retirePriorToCollect(self: *Self, retire_prior_to: u64, out: *[capacity]u64) usize {
            var count: usize = 0;
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].sequence < retire_prior_to and !self.slots[i].retired) {
                    self.slots[i].retired = true;
                    out[count] = self.slots[i].sequence;
                    count += 1;
                }
            }
            return count;
        }

        pub fn find(self: *Self, sequence: u64) ?*Slot {
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].sequence == sequence) return &self.slots[i];
            }
            return null;
        }

        pub fn findConst(self: *const Self, sequence: u64) ?*const Slot {
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].sequence == sequence) return &self.slots[i];
            }
            return null;
        }

        pub fn retire(self: *Self, sequence: u64) !void {
            const slot = self.find(sequence) orelse return error.UnknownCidSequence;
            if (slot.retired) return error.AlreadyRetired;
            slot.retired = true;
        }

        /// Mark every slot with `sequence < retire_prior_to` retired. Returns
        /// how many active slots transitioned.
        pub fn retirePriorTo(self: *Self, retire_prior_to: u64) usize {
            var count: usize = 0;
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].sequence < retire_prior_to and !self.slots[i].retired) {
                    self.slots[i].retired = true;
                    count += 1;
                }
            }
            return count;
        }

        pub fn activeCount(self: *const Self) usize {
            var count: usize = 0;
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (!self.slots[i].retired) count += 1;
            }
            return count;
        }

        /// Reset-token routing lookup: reports a live slot carrying `token`.
        /// Only slots whose peer supplied a token are considered.
        pub fn findByResetToken(
            self: *const Self,
            token: *const [packet.stateless_reset_token_len]u8,
        ) ?*const Slot {
            var i: usize = 0;
            while (i < self.len) : (i += 1) {
                if (self.slots[i].retired) continue;
                const slot_token = self.slots[i].reset_token orelse continue;
                if (std.mem.eql(u8, &slot_token, token)) return &self.slots[i];
            }
            return null;
        }
    };
}

pub const LocalCidQueue = CidQueue(LocalCidSlot, max_local_cid_slots);
pub const RemoteCidQueue = CidQueue(RemoteCidSlot, max_remote_cid_slots);

// ── S2e: per-path local CID inventory ──────────────────────────────────────

/// One bounded local-CID list for a path above 0 (S2e). Path 0 keeps the
/// connection's existing `local_cids` queue (its sequence 0 is the create-time
/// handshake CID, which counts toward the peer's limit).
pub const LocalPathCidEntry = struct {
    used: bool = false,
    path_id: u32 = 0,
    queue: LocalCidQueue = .{},
};

/// S2e: the local CIDs we hand out for paths 1..=7. Heap-allocated lazily by
/// the connection only once multipath is negotiated with an allowed maximum
/// above 0, so a connection that never reaches that state carries none of it.
pub const LocalCidTable = struct {
    entries: [max_table_paths]LocalPathCidEntry = [_]LocalPathCidEntry{.{}} ** max_table_paths,

    pub fn queueFor(self: *LocalCidTable, path_id: u32) ?*LocalCidQueue {
        if (path_id == 0) return null;
        for (&self.entries) |*e| {
            if (e.used and e.path_id == path_id) return &e.queue;
        }
        return null;
    }

    pub fn ensureQueue(self: *LocalCidTable, path_id: u32) !*LocalCidQueue {
        if (path_id == 0) return error.LocalPathTableFull;
        if (self.queueFor(path_id)) |q| return q;
        for (&self.entries) |*e| {
            if (!e.used) {
                e.* = .{ .used = true, .path_id = path_id, .queue = .{} };
                return &e.queue;
            }
        }
        return error.LocalPathTableFull;
    }
};

test "S1 CID queue: five-slot cap, retired-slot reuse, monotonic sequence" {
    var queue: LocalCidQueue = .{};
    var seq: u64 = 0;
    while (seq < max_local_cid_slots) : (seq += 1) {
        const cid = try packet.ConnectionId.init(&.{ 0x10 + @as(u8, @intCast(seq)), 0xaa });
        const token: [packet.stateless_reset_token_len]u8 = .{@as(u8, @intCast(seq))} ** packet.stateless_reset_token_len;
        const assigned = try queue.push(cid, token);
        try std.testing.expectEqual(seq, assigned);
    }
    try std.testing.expectEqual(max_local_cid_slots, queue.activeCount());
    const overflow_cid = try packet.ConnectionId.init(&.{0xff});
    try std.testing.expectError(error.CidQueueFull, queue.push(overflow_cid, [_]u8{0xff} ** 16));

    // Retiring one slot lets the next push reuse it while the sequence keeps
    // increasing (IDs are never recycled).
    try queue.retire(2);
    try std.testing.expectEqual(@as(usize, max_local_cid_slots - 1), queue.activeCount());
    const reused = try queue.push(overflow_cid, [_]u8{0x55} ** 16);
    try std.testing.expectEqual(@as(u64, max_local_cid_slots), reused);
    try std.testing.expect(queue.find(2) == null);
    try std.testing.expectEqual(@as(usize, max_local_cid_slots), queue.activeCount());
    try std.testing.expect(queue.findConst(reused) != null);
}

test "S1 CID queue: retirePriorTo and reset-token lookup skip retired slots" {
    var queue: RemoteCidQueue = .{};
    var seq: u64 = 0;
    while (seq < max_remote_cid_slots) : (seq += 1) {
        const cid = try packet.ConnectionId.init(&.{0x20 + @as(u8, @intCast(seq))});
        const token: [packet.stateless_reset_token_len]u8 = .{@as(u8, @intCast(seq))} ** packet.stateless_reset_token_len;
        _ = try queue.push(cid, token);
    }
    try std.testing.expectEqual(@as(usize, 2), queue.retirePriorTo(2));
    try std.testing.expectEqual(@as(usize, max_remote_cid_slots - 2), queue.activeCount());
    const token0: [packet.stateless_reset_token_len]u8 = .{0} ** packet.stateless_reset_token_len;
    try std.testing.expect(queue.findByResetToken(&token0) == null); // seq 0 is retired
    // A live slot whose peer supplied an all-zero token matches that token; a
    // slot with no token (null) never matches, even all zeros.
    const cid_bare = try packet.ConnectionId.init(&.{0x66});
    var bare: RemoteCidQueue = .{};
    _ = try bare.insertWithSequence(0, cid_bare, null);
    try std.testing.expect(bare.findByResetToken(&token0) == null);
    try std.testing.expect(bare.findConst(0).?.reset_token == null);
    var zero_supplied: RemoteCidQueue = .{};
    _ = try zero_supplied.insertWithSequence(0, cid_bare, token0);
    try std.testing.expect(zero_supplied.findByResetToken(&token0) != null);
    const token3: [packet.stateless_reset_token_len]u8 = .{3} ** packet.stateless_reset_token_len;
    const slot = queue.findByResetToken(&token3).?;
    try std.testing.expectEqual(@as(u64, 3), slot.sequence);
    try std.testing.expectError(error.UnknownCidSequence, queue.retire(99));
}

test "S1 CID queue: double retire reports AlreadyRetired, unknown sequence stays UnknownCidSequence" {
    var queue: RemoteCidQueue = .{};
    const cid0 = try packet.ConnectionId.init(&.{0x42});
    const seq0 = try queue.push(cid0, [_]u8{0x42} ** packet.stateless_reset_token_len);
    try queue.retire(seq0);
    try std.testing.expectError(error.AlreadyRetired, queue.retire(seq0));
    try std.testing.expectError(error.UnknownCidSequence, queue.retire(7));

    // A retirePriorTo-triggered retirement is also reported on a later explicit retire.
    const cid1 = try packet.ConnectionId.init(&.{0x43});
    const seq1 = try queue.push(cid1, [_]u8{0x43} ** packet.stateless_reset_token_len);
    try std.testing.expectEqual(@as(usize, 1), queue.retirePriorTo(seq1 + 1));
    try std.testing.expectError(error.AlreadyRetired, queue.retire(seq1));
}

// ── S2d: per-path peer CID table ────────────────────────────────────────────

/// Upstream `MAX_PENDING_RETIRED_CIDS` (`CidQueue::LEN * 10` = 50): the
/// connection-wide bound on retirements waiting to be sent, shared by path 0's
/// queue and the per-path table below.
pub const max_pending_retired_cids: usize = max_remote_cid_slots * 10;
/// Nonzero paths the table can hold (paths 1..=7; path 0 keeps the connection's
/// existing `remote_cids` queue so its behavior is unchanged).
pub const max_table_paths: usize = 7;
/// Bounded set of given-up path IDs (DESIGN §2.6.1 rule 0; noq 1.0.1 ignores a
/// PATH_CIDS_BLOCKED for a given-up path).
pub const max_given_up_paths: usize = 8;
/// Bounded set of paths waiting for a PATH_CIDS_BLOCKED frame.
pub const max_blocked_path_ids: usize = 8;

pub const PendingPathRetire = struct {
    path_id: u32 = 0,
    sequence: u64 = 0,
};

pub const PathCidEntry = struct {
    used: bool = false,
    path_id: u32 = 0,
    queue: RemoteCidQueue = .{},
};

/// S2d: one bounded peer-CID queue per nonzero path, plus the bounded pending
/// retirement list, the bounded blocked-path set, and the bounded given-up set.
/// Lazily allocated by the connection only after multipath activation, so a
/// connection that never negotiates multipath carries none of it.
pub const PathCidTable = struct {
    entries: [max_table_paths]PathCidEntry = [_]PathCidEntry{.{}} ** max_table_paths,
    given_up: [max_given_up_paths]u32 = [_]u32{0} ** max_given_up_paths,
    given_up_len: usize = 0,
    /// LIFO pending PATH_RETIRE_CONNECTION_ID entries. LIFO so a rolled-back
    /// packet build restores the pending queue by restoring `pending_len`.
    pending: [max_pending_retired_cids]PendingPathRetire = [_]PendingPathRetire{.{}} ** max_pending_retired_cids,
    pending_len: usize = 0,
    /// Paths waiting for a PATH_CIDS_BLOCKED frame; the `next_seq` value is
    /// computed at send time from the current queue state, never stored here.
    blocked: [max_blocked_path_ids]u32 = [_]u32{0} ** max_blocked_path_ids,
    blocked_len: usize = 0,

    pub fn init() PathCidTable {
        return .{};
    }

    pub fn queueFor(self: *PathCidTable, path_id: u32) ?*RemoteCidQueue {
        if (path_id == 0) return null;
        for (&self.entries) |*e| {
            if (e.used and e.path_id == path_id) return &e.queue;
        }
        return null;
    }

    pub fn ensureQueue(self: *PathCidTable, path_id: u32) !*RemoteCidQueue {
        if (path_id == 0) return error.PathTableFull;
        if (self.queueFor(path_id)) |q| return q;
        for (&self.entries) |*e| {
            if (!e.used) {
                e.* = .{ .used = true, .path_id = path_id, .queue = .{} };
                return &e.queue;
            }
        }
        return error.PathTableFull;
    }

    /// Mark a path as given up. Late frames for it are ignored (rule 0).
    pub fn markGivenUp(self: *PathCidTable, path_id: u32) void {
        if (self.isGivenUp(path_id)) return;
        if (self.given_up_len < self.given_up.len) {
            self.given_up[self.given_up_len] = path_id;
            self.given_up_len += 1;
            return;
        }
        std.mem.copyForwards(u32, self.given_up[0 .. self.given_up.len - 1], self.given_up[1..]);
        self.given_up[self.given_up.len - 1] = path_id;
    }

    pub fn isGivenUp(self: *const PathCidTable, path_id: u32) bool {
        var i: usize = 0;
        while (i < self.given_up_len) : (i += 1) {
            if (self.given_up[i] == path_id) return true;
        }
        return false;
    }

    /// Multipath S3c step 4 (noq `abandoned_paths.max()`): the largest path
    /// number marked given up, so a new path never reuses an abandoned ID.
    pub fn maxGivenUp(self: *const PathCidTable) ?u32 {
        if (self.given_up_len == 0) return null;
        var m: u32 = 0;
        for (self.given_up[0..self.given_up_len]) |id| m = @max(m, id);
        return m;
    }

    pub fn pendingCount(self: *const PathCidTable) usize {
        return self.pending_len;
    }

    pub fn enqueueRetire(self: *PathCidTable, path_id: u32, sequence: u64) !void {
        if (self.pending_len >= self.pending.len) return error.PendingRetireFull;
        self.pending[self.pending_len] = .{ .path_id = path_id, .sequence = sequence };
        self.pending_len += 1;
    }

    pub fn peekRetire(self: *const PathCidTable) ?PendingPathRetire {
        if (self.pending_len == 0) return null;
        return self.pending[self.pending_len - 1];
    }

    pub fn popRetire(self: *PathCidTable) ?PendingPathRetire {
        if (self.pending_len == 0) return null;
        self.pending_len -= 1;
        return self.pending[self.pending_len];
    }

    /// Record that `path_id` is waiting for a PATH_CIDS_BLOCKED frame.
    pub fn markBlocked(self: *PathCidTable, path_id: u32) void {
        var i: usize = 0;
        while (i < self.blocked_len) : (i += 1) {
            if (self.blocked[i] == path_id) return;
        }
        if (self.blocked_len >= self.blocked.len) return;
        self.blocked[self.blocked_len] = path_id;
        self.blocked_len += 1;
    }

    pub fn peekBlocked(self: *const PathCidTable) ?u32 {
        if (self.blocked_len == 0) return null;
        return self.blocked[self.blocked_len - 1];
    }

    pub fn popBlocked(self: *PathCidTable) ?u32 {
        if (self.blocked_len == 0) return null;
        self.blocked_len -= 1;
        return self.blocked[self.blocked_len];
    }

    pub fn hasPending(self: *const PathCidTable) bool {
        return self.pending_len != 0 or self.blocked_len != 0;
    }

    pub fn findByResetToken(self: *const PathCidTable, token: *const [packet.stateless_reset_token_len]u8) bool {
        for (&self.entries) |*e| {
            if (!e.used) continue;
            if (e.queue.findByResetToken(token) != null) return true;
        }
        return false;
    }

    /// Rule wrapper for one path: a NEW/PATH_NEW_CONNECTION_ID for a given-up
    /// path is ignored; the 50-entry pending-retire bound is connection-wide
    /// (`pending_retires` is the path-0 count, this table's own entries are
    /// added). On a retired range the owed retirements are queued here.
    pub fn insertRemote(
        self: *PathCidTable,
        path_id: u32,
        sequence: u64,
        retire_prior_to: u64,
        cid: packet.ConnectionId,
        reset_token: [packet.stateless_reset_token_len]u8,
        pending_retires: usize,
    ) RemoteInsertError!RemoteInsert {
        if (self.isGivenUp(path_id)) return .ignored_given_up;
        const queue = try self.ensureQueue(path_id);
        const total = pending_retires + self.pending_len;
        const outcome = try queue.insertRemote(sequence, retire_prior_to, cid, reset_token, total, max_pending_retired_cids);
        switch (outcome) {
            .retired => |r| {
                var seq = r.start;
                while (seq < r.end) : (seq += 1) {
                    self.enqueueRetire(path_id, seq) catch return error.TooManyPendingRetires;
                }
            },
            .duplicate, .installed, .ignored_given_up => {},
        }
        return outcome;
    }
};

const s2d_token: [packet.stateless_reset_token_len]u8 = [_]u8{0x5d} ** packet.stateless_reset_token_len;

fn s2dCid(byte: u8) !packet.ConnectionId {
    return packet.ConnectionId.init(&.{ byte, 0xaa, 0xbb, 0xcc });
}

test "S2d: remote CID insert window formula, order 2 then 1, and the retired range" {
    var queue: RemoteCidQueue = .{};
    _ = try queue.insertWithSequence(0, try s2dCid(1), null);
    try std.testing.expectEqual(@as(u64, 0), queue.active_seq);

    // Order 2 then 1 are both inside the window (offset 0, capacity 5).
    const r2 = try queue.insertRemote(2, 0, try s2dCid(2), s2d_token, 0, max_pending_retired_cids);
    try std.testing.expect(std.meta.activeTag(r2) == .installed);
    const r1 = try queue.insertRemote(1, 0, try s2dCid(1), s2d_token, 0, max_pending_retired_cids);
    try std.testing.expect(std.meta.activeTag(r1) == .installed);
    // sequence - offset == capacity + max(0, retire_prior_to - offset) is refused.
    try std.testing.expectError(error.ExceedsLimit, queue.insertRemote(5, 0, try s2dCid(5), s2d_token, 0, max_pending_retired_cids));
    // One below the boundary is accepted.
    const r4 = try queue.insertRemote(4, 0, try s2dCid(4), s2d_token, 0, max_pending_retired_cids);
    try std.testing.expect(std.meta.activeTag(r4) == .installed);

    // Rule 2 with retire_prior_to: window = capacity + (retire_prior_to - offset).
    var q2: RemoteCidQueue = .{};
    _ = try q2.insertWithSequence(0, try s2dCid(1), null);
    // rpt 2, offset 0: window = 5 + 2 = 7; sequence 7 is refused, 6 accepted.
    try std.testing.expectError(error.ExceedsLimit, q2.insertRemote(7, 2, try s2dCid(7), s2d_token, 0, max_pending_retired_cids));
    const r6 = try q2.insertRemote(6, 2, try s2dCid(6), s2d_token, 0, max_pending_retired_cids);
    switch (r6) {
        .retired => |r| {
            // The retired range includes the gaps (noq): 0..min(6, 0+5) = 0..5.
            try std.testing.expectEqual(@as(u64, 0), r.start);
            try std.testing.expectEqual(@as(u64, 5), r.end);
            try std.testing.expectEqual(@as(u64, 6), r.new_active);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(u64, 6), q2.active_seq);

    // Rule 1: below the active sequence is Retired (never installed).
    try std.testing.expectError(error.AlreadyRetired, q2.insertRemote(3, 0, try s2dCid(3), s2d_token, 0, max_pending_retired_cids));
    try std.testing.expect(q2.findConst(3) == null);

    // Rule 4: identical duplicate is idempotent; a conflicting CID fails closed.
    const dup = try q2.insertRemote(6, 0, try s2dCid(6), s2d_token, 0, max_pending_retired_cids);
    try std.testing.expect(std.meta.activeTag(dup) == .duplicate);
    try std.testing.expectError(error.ConflictingCid, q2.insertRemote(6, 0, try s2dCid(9), s2d_token, 0, max_pending_retired_cids));

    // Rule 0: a zero-length CID is refused.
    try std.testing.expectError(error.EmptyCid, q2.insertRemote(7, 0, try packet.ConnectionId.init(&.{}), s2d_token, 0, max_pending_retired_cids));
}

test "S2d: remote CID insert bounds pending retirements at 50 and refuses before mutating" {
    var queue: RemoteCidQueue = .{};
    _ = try queue.insertWithSequence(0, try s2dCid(1), null);
    // pending 46 + range 5 = 51 > 50: refused, queue untouched.
    try std.testing.expectError(error.TooManyPendingRetires, queue.insertRemote(6, 2, try s2dCid(6), s2d_token, 46, max_pending_retired_cids));
    try std.testing.expectEqual(@as(u64, 0), queue.active_seq);
    try std.testing.expect(queue.findConst(6) == null);
    // pending 45 + range 5 = 50: accepted exactly at the bound.
    const ok = try queue.insertRemote(6, 2, try s2dCid(6), s2d_token, 45, max_pending_retired_cids);
    try std.testing.expect(std.meta.activeTag(ok) == .retired);
    try std.testing.expectEqual(@as(u64, 6), queue.active_seq);
}

test "S2d: per-path table keeps one bounded queue per path, ignores given-up paths, bounds blocked and pending" {
    var table = PathCidTable.init();
    // Path 1 and path 3 get their own queues; path 2 stays empty.
    const o1 = try table.insertRemote(1, 0, 0, try s2dCid(1), s2d_token, 0);
    try std.testing.expect(std.meta.activeTag(o1) == .installed);
    const o3 = try table.insertRemote(3, 0, 0, try s2dCid(3), s2d_token, 0);
    try std.testing.expect(std.meta.activeTag(o3) == .installed);
    try std.testing.expect(table.queueFor(2) == null);
    try std.testing.expect(table.queueFor(1) != null);
    try std.testing.expectEqual(@as(usize, 1), table.queueFor(1).?.len);
    try std.testing.expectEqual(@as(usize, 1), table.queueFor(3).?.len);

    // Path 1's retirement range is queued against path 1 only.
    const r = try table.insertRemote(1, 4, 2, try s2dCid(4), s2d_token, 0);
    switch (r) {
        .retired => |rr| {
            try std.testing.expectEqual(@as(u64, 0), rr.start);
            try std.testing.expectEqual(@as(u64, 4), rr.end);
        },
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expectEqual(@as(usize, 4), table.pendingCount());
    var k: usize = 0;
    while (k < 4) : (k += 1) {
        const p = table.popRetire() orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(u32, 1), p.path_id);
    }
    try std.testing.expect(table.peekRetire() == null);

    // A given-up path ignores new CIDs (no queue created, no error).
    table.markGivenUp(5);
    const ignored = try table.insertRemote(5, 0, 0, try s2dCid(5), s2d_token, 0);
    try std.testing.expect(std.meta.activeTag(ignored) == .ignored_given_up);
    try std.testing.expect(table.queueFor(5) == null);

    // Connection-wide 50 bound: path-0 pending count counts toward it.
    try std.testing.expectError(error.TooManyPendingRetires, table.insertRemote(3, 5, 3, try s2dCid(5), s2d_token, 47));
    // Blocked set is bounded and deduplicated.
    table.markBlocked(1);
    table.markBlocked(1);
    table.markBlocked(2);
    try std.testing.expectEqual(@as(u32, 2), table.peekBlocked().?);
    _ = table.popBlocked();
    try std.testing.expectEqual(@as(u32, 1), table.peekBlocked().?);
    _ = table.popBlocked();
    try std.testing.expect(table.peekBlocked() == null);
    var bi: u32 = 0;
    while (bi < max_blocked_path_ids + 4) : (bi += 1) table.markBlocked(bi);
    try std.testing.expectEqual(@as(usize, max_blocked_path_ids), table.blocked_len);
    try std.testing.expect(table.hasPending());
}
