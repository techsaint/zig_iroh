const std = @import("std");

pub const InitError = error{
    InvalidBitCount,
    InvalidStrikeTtl,
    OutOfMemory,
};

/// Lifetime kinds for the replay strike register.
///
/// `EarlyDataConfig.replay_filter` is `?*ReplayFilter` — an alias of
/// `ReplayFilterOf(.process)`. A `ReplayFilterOf(.connection)` is a distinct
/// type and cannot be installed there, so a per-connection filter cannot
/// silently disable single-use enforcement.
pub const FilterLifetime = enum {
    /// Process-long / cross-connection. Required wherever early data is enabled.
    process,
    /// Per-connection. Exists so the type system can reject installing one
    /// where a process-lifetime filter is required.
    connection,
};

/// Default strike TTL: 2× the default `EarlyDataConfig.max_ticket_age_sec` (600s).
/// A strike then lives one-to-two TTL windows (dual-generation Bloom), which
/// outlives a default-age ticket. `validateConfig` still requires the
/// installed filter's TTL ≥ the configured ticket-age window.
pub const default_max_ticket_age_sec: u64 = 600;
pub const default_strike_ttl_ns: u64 = 2 * default_max_ticket_age_sec * std.time.ns_per_s;

/// Bloom-filter single-use ticket identity store for 0-RTT / resumption replay
/// protection.
///
/// ## Lifetime contract (type-level, load-bearing)
/// `EarlyDataConfig.replay_filter` is a **borrowed** `?*ReplayFilter`
/// (`ReplayFilterOf(.process)`). The engine does NOT own or free it. The
/// pointed-to filter must stay alive for the full window during which any
/// Engine that borrowed it may still process early-data / PSK ClientHellos —
/// process-long / cross-connection, not per-connection.
///
/// A per-connection-lifetime filter is a different type (`ReplayFilterOf(.connection)`)
/// and cannot be stored in `EarlyDataConfig.replay_filter`. Prefer one shared
/// filter per accepting server (or process) when `early_data.enabled` is true
/// (`validateConfig` already requires a non-null process-lifetime filter).
///
/// ## Strike TTL (dual-generation Bloom)
/// Individual Bloom bits cannot carry timestamps. Expiry is a rotating pair of
/// bit arrays: insert into `current`; a token is seen if all of its bits are
/// set in `current` OR all of them are set in `previous`. When `strike_ttl_ns`
/// elapses the generations rotate (`current` → `previous`, `current` wiped).
/// A 2×TTL jump wipes both. A strike therefore lives at most two TTL windows
/// and a long-lived server cannot saturate into a permanent deny/accept
/// collapse. TTL `0` is rejected — no "never expires" mode.
///
/// `rotateEpoch` / `currentScope` remain scoped-key helpers. Production
/// `decideQuicEarlyDataAcceptance` still builds scope from
/// `config.early_data.replay_epoch` (0-RTT accept-scope wiring is a distinct
/// item). Strike TTL is independent of that scope key: `seenOrInsert*` take
/// an explicit `now_ns` (Zig 0.16 has no global `std.time.nanoTimestamp`).
pub fn ReplayFilterOf(comptime lifetime: FilterLifetime) type {
    return struct {
        const Self = @This();
        pub const lifetime_kind: FilterLifetime = lifetime;

        allocator: std.mem.Allocator,
        current: []u64,
        previous: []u64,
        bit_count: usize,
        /// Monotonic epoch for scoped inserts. Production 0-RTT still uses
        /// `EarlyDataConfig.replay_epoch`, not this field.
        epoch: u64 = 0,
        strike_ttl_ns: u64,
        last_rotate_ns: i128,

        pub fn init(allocator: std.mem.Allocator, bit_count: usize) InitError!Self {
            return initWithTtl(allocator, bit_count, default_strike_ttl_ns);
        }

        pub fn initWithTtl(
            allocator: std.mem.Allocator,
            bit_count: usize,
            strike_ttl_ns: u64,
        ) InitError!Self {
            if (bit_count < 64 or !std.math.isPowerOfTwo(bit_count)) {
                return error.InvalidBitCount;
            }
            if (strike_ttl_ns == 0) return error.InvalidStrikeTtl;

            const word_count = bit_count / 64;
            const current = try allocator.alloc(u64, word_count);
            errdefer allocator.free(current);
            const previous = try allocator.alloc(u64, word_count);
            errdefer allocator.free(previous);
            @memset(current, 0);
            @memset(previous, 0);

            return .{
                .allocator = allocator,
                .current = current,
                .previous = previous,
                .bit_count = bit_count,
                .epoch = 0,
                .strike_ttl_ns = strike_ttl_ns,
                .last_rotate_ns = 0,
            };
        }

        pub fn deinit(self: *Self) void {
            self.allocator.free(self.current);
            self.allocator.free(self.previous);
            self.current = &.{};
            self.previous = &.{};
            self.bit_count = 0;
            self.epoch = 0;
            self.strike_ttl_ns = 0;
            self.last_rotate_ns = 0;
        }

        /// Wipe all strikes in both generations. Does not free storage.
        /// Resets the rotate clock so the next insert starts a fresh TTL window.
        pub fn clear(self: *Self) void {
            @memset(self.current, 0);
            @memset(self.previous, 0);
            self.last_rotate_ns = 0;
        }

        /// Bump the filter-owned scoped epoch. Production
        /// `decideQuicEarlyDataAcceptance` does NOT read `self.epoch`.
        pub fn rotateEpoch(self: *Self) void {
            self.epoch +%= 1;
        }

        /// Build a scope from the filter-owned epoch. Production still builds
        /// scope from `config.early_data.replay_epoch`.
        pub fn currentScope(self: Self, node_id: u32) ReplayScopeKey {
            return .{ .node_id = node_id, .epoch = self.epoch };
        }

        pub fn seenOrInsert(self: *Self, now_ns: i128, token: []const u8) bool {
            self.maybeRotateAt(now_ns);
            const idx0 = self.index(0x91e10da5c79e7b1d, token);
            const idx1 = self.index(0xd6e8feb86659fd93, token);
            const idx2 = self.index(0xa0761d6478bd642f, token);
            const seen = bitsSeen(self.current, idx0, idx1, idx2) or
                bitsSeen(self.previous, idx0, idx1, idx2);
            bitsSet(self.current, idx0, idx1, idx2);
            return seen;
        }

        pub fn seenOrInsertScoped(
            self: *Self,
            now_ns: i128,
            scope: ReplayScopeKey,
            token: []const u8,
        ) bool {
            self.maybeRotateAt(now_ns);
            const idx0 = self.indexScoped(0x91e10da5c79e7b1d, scope, token);
            const idx1 = self.indexScoped(0xd6e8feb86659fd93, scope, token);
            const idx2 = self.indexScoped(0xa0761d6478bd642f, scope, token);
            const seen = bitsSeen(self.current, idx0, idx1, idx2) or
                bitsSeen(self.previous, idx0, idx1, idx2);
            bitsSet(self.current, idx0, idx1, idx2);
            return seen;
        }

        fn maybeRotateAt(self: *Self, now_ns: i128) void {
            if (now_ns < self.last_rotate_ns) return; // clock rollback: keep strikes
            const elapsed: u128 = @intCast(now_ns - self.last_rotate_ns);
            const ttl: u128 = self.strike_ttl_ns;
            if (elapsed >= ttl * 2) {
                @memset(self.current, 0);
                @memset(self.previous, 0);
                self.last_rotate_ns = now_ns;
                return;
            }
            if (elapsed >= ttl) {
                const tmp = self.previous;
                self.previous = self.current;
                self.current = tmp;
                @memset(self.current, 0);
                self.last_rotate_ns = now_ns;
            }
        }

        fn index(self: Self, seed: u64, token: []const u8) usize {
            const h = std.hash.Wyhash.hash(seed, token);
            // Truncate (not intCast): Wyhash is a full u64; on 32-bit usize the
            // high bits are discarded by design for the bloom index.
            return @as(usize, @truncate(h)) & (self.bit_count - 1);
        }

        fn indexScoped(self: Self, seed: u64, scope: ReplayScopeKey, token: []const u8) usize {
            var scope_bytes: [12]u8 = undefined;
            std.mem.writeInt(u32, scope_bytes[0..4], scope.node_id, .big);
            std.mem.writeInt(u64, scope_bytes[4..12], scope.epoch, .big);

            var hasher = std.hash.Wyhash.init(seed);
            hasher.update(&scope_bytes);
            hasher.update(token);
            const h = hasher.final();
            // Truncate (not intCast): Wyhash is a full u64; on 32-bit usize the
            // high bits are discarded by design for the bloom index.
            return @as(usize, @truncate(h)) & (self.bit_count - 1);
        }
    };
}

/// Process-lifetime strike register — the only type `EarlyDataConfig` accepts.
pub const ReplayFilter = ReplayFilterOf(.process);

/// Per-connection type. Not installable on `EarlyDataConfig.replay_filter`.
pub const ConnectionReplayFilter = ReplayFilterOf(.connection);

pub const ReplayScopeKey = struct {
    node_id: u32,
    epoch: u64,
};

fn isSet(words: []const u64, bit_index: usize) bool {
    const word_idx = bit_index / 64;
    const bit = @as(u6, @intCast(bit_index % 64));
    return (words[word_idx] & (@as(u64, 1) << bit)) != 0;
}

fn setBit(words: []u64, bit_index: usize) void {
    const word_idx = bit_index / 64;
    const bit = @as(u6, @intCast(bit_index % 64));
    words[word_idx] |= @as(u64, 1) << bit;
}

fn bitsSeen(words: []const u64, idx0: usize, idx1: usize, idx2: usize) bool {
    return isSet(words, idx0) and isSet(words, idx1) and isSet(words, idx2);
}

fn bitsSet(words: []u64, idx0: usize, idx1: usize, idx2: usize) void {
    setBit(words, idx0);
    setBit(words, idx1);
    setBit(words, idx2);
}

test "replay filter rejects invalid bit count" {
    try std.testing.expectError(error.InvalidBitCount, ReplayFilter.init(std.testing.allocator, 1000));
}

test "replay filter rejects zero strike TTL" {
    try std.testing.expectError(
        error.InvalidStrikeTtl,
        ReplayFilter.initWithTtl(std.testing.allocator, 4096, 0),
    );
}

test "replay filter marks duplicate token as seen" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    // seenOrInsert hashes with Wyhash (full u64). index() MUST @truncate, not
    // @intCast, or this panics on 32-bit usize. Running this test on
    // x86-linux-musl is the bloom-index 32-bit proof.
    try std.testing.expect(!filter.seenOrInsert(0, "ticket-1"));
    try std.testing.expect(filter.seenOrInsert(0, "ticket-1"));
}

test "scoped replay filter isolates tokens across scope keys" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    const a: ReplayScopeKey = .{ .node_id = 1, .epoch = 10 };
    const b: ReplayScopeKey = .{ .node_id = 2, .epoch = 10 };

    try std.testing.expect(!filter.seenOrInsertScoped(0, a, "ticket-1"));
    try std.testing.expect(filter.seenOrInsertScoped(0, a, "ticket-1"));
    try std.testing.expect(!filter.seenOrInsertScoped(0, b, "ticket-1"));
}

test "ReplayFilter clear wipes strikes so a fresh ticket is admitted again" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    try std.testing.expect(!filter.seenOrInsert(0, "ticket-ttl"));
    try std.testing.expect(filter.seenOrInsert(0, "ticket-ttl"));
    filter.clear();
    try std.testing.expect(!filter.seenOrInsert(0, "ticket-ttl"));
}

test "ReplayFilter rotateEpoch isolates scoped tickets across generations" {
    var filter = try ReplayFilter.init(std.testing.allocator, 4096);
    defer filter.deinit();

    const scope0 = filter.currentScope(7);
    try std.testing.expect(!filter.seenOrInsertScoped(0, scope0, "ticket-e"));
    try std.testing.expect(filter.seenOrInsertScoped(0, scope0, "ticket-e"));

    filter.rotateEpoch();
    const scope1 = filter.currentScope(7);
    try std.testing.expect(scope1.epoch == scope0.epoch + 1);
    // New epoch admits the same token again (logical TTL via epoch rotate).
    try std.testing.expect(!filter.seenOrInsertScoped(0, scope1, "ticket-e"));
    // Old epoch still sees the prior strike (bits not cleared — intentional).
    try std.testing.expect(filter.seenOrInsertScoped(0, scope0, "ticket-e"));
}

test "ReplayFilter strike TTL: one window keeps the strike in the previous generation" {
    const ttl: u64 = 1_000;
    var filter = try ReplayFilter.initWithTtl(std.testing.allocator, 4096, ttl);
    defer filter.deinit();

    try std.testing.expect(!filter.seenOrInsert(0, "ticket-ttl"));
    try std.testing.expect(filter.seenOrInsert(ttl - 1, "ticket-ttl"));
    try std.testing.expect(filter.seenOrInsert(ttl, "ticket-ttl"));
}

test "ReplayFilter strike TTL: a 2×TTL jump expires the strike" {
    const ttl: u64 = 1_000;
    var filter = try ReplayFilter.initWithTtl(std.testing.allocator, 4096, ttl);
    defer filter.deinit();

    try std.testing.expect(!filter.seenOrInsert(0, "ticket-ttl"));
    // No intermediate lookup — a 2×TTL jump wipes both generations.
    try std.testing.expect(!filter.seenOrInsert(2 * ttl, "ticket-ttl"));
    try std.testing.expect(filter.seenOrInsert(2 * ttl, "ticket-ttl"));
}

test "ReplayFilter strike TTL: scoped insert expires the same way" {
    const ttl: u64 = 1_000;
    var filter = try ReplayFilter.initWithTtl(std.testing.allocator, 4096, ttl);
    defer filter.deinit();
    const scope: ReplayScopeKey = .{ .node_id = 3, .epoch = 9 };

    try std.testing.expect(!filter.seenOrInsertScoped(0, scope, "ticket-s"));
    try std.testing.expect(!filter.seenOrInsertScoped(2 * ttl, scope, "ticket-s"));
}

test "ReplayFilter strike TTL: clock rollback keeps strikes" {
    const ttl: u64 = 1_000;
    var filter = try ReplayFilter.initWithTtl(std.testing.allocator, 4096, ttl);
    defer filter.deinit();

    try std.testing.expect(!filter.seenOrInsert(1_000, "ticket-rb"));
    try std.testing.expect(filter.seenOrInsert(500, "ticket-rb"));
}

test "ReplayFilter type is process-lifetime; connection lifetime is a distinct type" {
    try std.testing.expectEqual(FilterLifetime.process, ReplayFilter.lifetime_kind);
    try std.testing.expectEqual(FilterLifetime.connection, ConnectionReplayFilter.lifetime_kind);
    try std.testing.expect(ReplayFilter != ConnectionReplayFilter);
    comptime {
        if (?*ReplayFilter == ?*ConnectionReplayFilter) {
            @compileError("process and connection ReplayFilter pointer types collapsed");
        }
    }
}
