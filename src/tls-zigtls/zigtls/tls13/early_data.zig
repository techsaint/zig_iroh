const std = @import("std");

pub const InitError = error{
    InvalidBitCount,
    OutOfMemory,
};

/// Bloom-filter single-use ticket identity store for 0-RTT / resumption replay
/// protection.
///
/// ## Lifetime contract (load-bearing)
/// `EarlyDataConfig.replay_filter` is a **borrowed** `?*ReplayFilter`. The
/// engine does NOT own or free it. Callers MUST keep the pointed-to filter
/// alive for the full window during which any Engine that borrowed it may
/// still process early-data / PSK ClientHellos — typically **process-long**
/// (or at least cross-connection server lifetime), not per-connection.
///
/// A per-connection-lifetime filter silently disables single-use enforcement:
/// each new connection sees an empty filter, so a replayed ticket identity is
/// admitted again. Prefer one shared filter per accepting server (or process)
/// when `early_data.enabled` is true (`validateConfig` already requires a
/// non-null filter when early data is enabled).
///
/// ## Strike TTL / epoch rotate (tls OBS-4 — UNWIRED GROUNDWORK)
/// The filter does not timestamp individual strikes (Bloom filters cannot).
/// `clear` / `rotateEpoch` / `currentScope` below are **unit-proven groundwork
/// only** — no production 0-RTT accept path calls them today.
/// `decideQuicEarlyDataAcceptance` still scopes on
/// `config.early_data.replay_epoch` (default 0), so rotating the filter epoch
/// does not change live accept scope. Wiring production accept to
/// `filter.currentScope(...)` + a process-long rotate/clear schedule is a
/// tracked follow-up; do NOT treat these APIs as closing OBS-4.
/// Without rotation a long-lived server can saturate and false-reject fresh
/// tickets (availability) — that residual remains open.
pub const ReplayFilter = struct {
    allocator: std.mem.Allocator,
    words: []u64,
    bit_count: usize,
    /// Monotonic epoch for scoped inserts. **Unwired groundwork:** production
    /// 0-RTT still uses `EarlyDataConfig.replay_epoch`, not this field.
    epoch: u64 = 0,

    pub fn init(allocator: std.mem.Allocator, bit_count: usize) InitError!ReplayFilter {
        if (bit_count < 64 or !std.math.isPowerOfTwo(bit_count)) {
            return error.InvalidBitCount;
        }

        const word_count = bit_count / 64;
        const words = try allocator.alloc(u64, word_count);
        @memset(words, 0);

        return .{
            .allocator = allocator,
            .words = words,
            .bit_count = bit_count,
            .epoch = 0,
        };
    }

    pub fn deinit(self: *ReplayFilter) void {
        self.allocator.free(self.words);
        self.words = &.{};
        self.bit_count = 0;
        self.epoch = 0;
    }

    /// UNWIRED GROUNDWORK (tls OBS-4): wipe all strikes. No production caller
    /// yet — process-long rotate/clear schedule is a tracked follow-up.
    /// Does not free storage.
    pub fn clear(self: *ReplayFilter) void {
        @memset(self.words, 0);
    }

    /// UNWIRED GROUNDWORK (tls OBS-4): bump the filter-owned scoped epoch.
    /// Production `decideQuicEarlyDataAcceptance` does NOT read `self.epoch`.
    pub fn rotateEpoch(self: *ReplayFilter) void {
        self.epoch +%= 1;
    }

    /// UNWIRED GROUNDWORK (tls OBS-4): build a scope from filter-owned epoch.
    /// Production still builds scope from `config.early_data.replay_epoch`.
    pub fn currentScope(self: ReplayFilter, node_id: u32) ReplayScopeKey {
        return .{ .node_id = node_id, .epoch = self.epoch };
    }

    pub fn seenOrInsert(self: *ReplayFilter, token: []const u8) bool {
        const idx0 = self.index(0x91e10da5c79e7b1d, token);
        const idx1 = self.index(0xd6e8feb86659fd93, token);
        const idx2 = self.index(0xa0761d6478bd642f, token);

        const seen = self.isSet(idx0) and self.isSet(idx1) and self.isSet(idx2);
        self.set(idx0);
        self.set(idx1);
        self.set(idx2);
        return seen;
    }

    pub fn seenOrInsertScoped(self: *ReplayFilter, scope: ReplayScopeKey, token: []const u8) bool {
        const idx0 = self.indexScoped(0x91e10da5c79e7b1d, scope, token);
        const idx1 = self.indexScoped(0xd6e8feb86659fd93, scope, token);
        const idx2 = self.indexScoped(0xa0761d6478bd642f, scope, token);

        const seen = self.isSet(idx0) and self.isSet(idx1) and self.isSet(idx2);
        self.set(idx0);
        self.set(idx1);
        self.set(idx2);
        return seen;
    }

    fn index(self: ReplayFilter, seed: u64, token: []const u8) usize {
        const h = std.hash.Wyhash.hash(seed, token);
        return @as(usize, @intCast(h)) & (self.bit_count - 1);
    }

    fn indexScoped(self: ReplayFilter, seed: u64, scope: ReplayScopeKey, token: []const u8) usize {
        var scope_bytes: [12]u8 = undefined;
        std.mem.writeInt(u32, scope_bytes[0..4], scope.node_id, .big);
        std.mem.writeInt(u64, scope_bytes[4..12], scope.epoch, .big);

        var hasher = std.hash.Wyhash.init(seed);
        hasher.update(&scope_bytes);
        hasher.update(token);
        const h = hasher.final();
        return @as(usize, @intCast(h)) & (self.bit_count - 1);
    }

    fn isSet(self: ReplayFilter, bit_index: usize) bool {
        const word_idx = bit_index / 64;
        const bit = @as(u6, @intCast(bit_index % 64));
        return (self.words[word_idx] & (@as(u64, 1) << bit)) != 0;
    }

    fn set(self: *ReplayFilter, bit_index: usize) void {
        const word_idx = bit_index / 64;
        const bit = @as(u6, @intCast(bit_index % 64));
        self.words[word_idx] |= (@as(u64, 1) << bit);
    }
};

pub const ReplayScopeKey = struct {
    node_id: u32,
    epoch: u64,
};

test "replay filter rejects invalid bit count" {
    try std.testing.expectError(error.InvalidBitCount, ReplayFilter.init(std.testing.allocator, 1000));
}

test "replay filter marks duplicate token as seen" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    try std.testing.expect(!filter.seenOrInsert("ticket-1"));
    try std.testing.expect(filter.seenOrInsert("ticket-1"));
}

test "scoped replay filter isolates tokens across scope keys" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    const a: ReplayScopeKey = .{ .node_id = 1, .epoch = 10 };
    const b: ReplayScopeKey = .{ .node_id = 2, .epoch = 10 };

    try std.testing.expect(!filter.seenOrInsertScoped(a, "ticket-1"));
    try std.testing.expect(filter.seenOrInsertScoped(a, "ticket-1"));
    try std.testing.expect(!filter.seenOrInsertScoped(b, "ticket-1"));
}

// Groundwork unit tests for unwired clear/rotateEpoch/currentScope APIs.
// These do NOT prove production 0-RTT accept-scope wiring (OBS-4 remains open).
test "ReplayFilter groundwork: clear wipes strikes so a fresh ticket is admitted again" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    try std.testing.expect(!filter.seenOrInsert("ticket-ttl"));
    try std.testing.expect(filter.seenOrInsert("ticket-ttl"));
    filter.clear();
    try std.testing.expect(!filter.seenOrInsert("ticket-ttl"));
}

test "ReplayFilter groundwork: rotateEpoch isolates scoped tickets across generations" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    const scope0 = filter.currentScope(7);
    try std.testing.expect(!filter.seenOrInsertScoped(scope0, "ticket-e"));
    try std.testing.expect(filter.seenOrInsertScoped(scope0, "ticket-e"));

    filter.rotateEpoch();
    const scope1 = filter.currentScope(7);
    try std.testing.expect(scope1.epoch == scope0.epoch + 1);
    // New epoch admits the same token again (logical TTL via epoch rotate).
    try std.testing.expect(!filter.seenOrInsertScoped(scope1, "ticket-e"));
    // Old epoch still sees the prior strike (bits not cleared — intentional).
    try std.testing.expect(filter.seenOrInsertScoped(scope0, "ticket-e"));
}
