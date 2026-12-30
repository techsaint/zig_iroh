//! Mainline (BEP-44) DHT fallback for the authoritative answer path.
//!
//! A zone-store miss with `mainline_enabled` enqueues the key on a background
//! resolver. The answer path stays a pure store read (returns NXDOMAIN on the
//! miss); once the resolver writes a verified packet into `ZoneStore`, the next
//! query is served from the store. Live DHT uses `discovery_dht.Client`; tests
//! inject a fixture lookup so the gate does not depend on public bootstrap
//! reachability.

const std = @import("std");
const root = @import("../root.zig");
const discovery = root.discovery;
const dht_client = @import("../discovery_dht/client.zig");
const store_mod = @import("store.zig");
const metrics_mod = @import("metrics.zig");

pub const Error = error{
    /// The mainline fallback was requested but no live DHT resolver is attached.
    MainlineClientUnavailable,
};

/// Optional injectable lookup for tests / fixtures. Returns an owned relay
/// payload (`signature || timestamp || dns-packet`) on success.
pub const InjectedLookup = *const fn (
    ctx: *anyopaque,
    allocator: std.mem.Allocator,
    public_key: root.PublicKey,
) Error![]u8;

/// Bound on queued pending keys (drop-newest beyond this).
pub const MAX_PENDING: usize = 256;
/// Bound on the failed-key retry index (evict expired/oldest beyond this).
pub const MAX_RETRY_TRACKED: usize = 1024;
/// Minimum interval before a failed key may be re-enqueued.
pub const RETRY_INTERVAL_NS: u64 = 30 * std.time.ns_per_s;

pub const BackgroundResolver = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    store: *store_mod.ZoneStore,
    metrics: *metrics_mod.Metrics,
    running: std.atomic.Value(bool) = .init(true),
    mutex: std.Io.Mutex = .init,
    /// Pending public keys (raw 32-byte) awaiting a background resolve.
    /// FIFO over a ring cursor: `head` advances on pop; the backing list is
    /// compacted once the cursor reaches `max_pending` (or the queue empties),
    /// so storage is bounded at O(max_pending) entries.
    pending: std.ArrayListUnmanaged([32]u8) = .empty,
    pending_head: usize = 0,
    /// Dedup set of keys currently queued OR in flight. An entry is removed
    /// only when the attempt completes (success or failure), not on pop, so a
    /// miss during an in-flight lookup cannot enqueue the key again.
    queued: std.AutoHashMapUnmanaged([32]u8, void) = .empty,
    /// Failed keys -> awake-clock timestamp (ns) before which a repeat request
    /// is rate-limited. Bounded by `max_retry_tracked`.
    retry_index: std.AutoHashMapUnmanaged([32]u8, u64) = .empty,
    /// Configurable bounds (tests use small values; production defaults are
    /// the MAX_* constants above).
    max_pending: usize = MAX_PENDING,
    max_retry_tracked: usize = MAX_RETRY_TRACKED,
    retry_interval_ns: u64 = RETRY_INTERVAL_NS,
    injected: ?struct { ctx: *anyopaque, func: InjectedLookup } = null,
    /// When true, attempt a live `discovery_dht.Client` get for each key.
    use_live_dht: bool = true,

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        store: *store_mod.ZoneStore,
        metrics: *metrics_mod.Metrics,
    ) BackgroundResolver {
        return .{
            .allocator = allocator,
            .io = io,
            .store = store,
            .metrics = metrics,
        };
    }

    pub fn deinit(self: *BackgroundResolver) void {
        self.pending.deinit(self.allocator);
        self.queued.deinit(self.allocator);
        self.retry_index.deinit(self.allocator);
    }

    pub fn setInjectedLookup(self: *BackgroundResolver, ctx: *anyopaque, func: InjectedLookup) void {
        self.injected = .{ .ctx = ctx, .func = func };
        self.use_live_dht = false;
    }

    /// Shutdown: the run loop stops taking new work once the current in-flight
    /// lookup returns. Remaining queued keys and retry state are released by
    /// `deinit`; shutdown deliberately does NOT issue further DHT lookups, so
    /// a slow DHT cannot stall teardown.
    pub fn initiateShutdown(self: *BackgroundResolver) void {
        self.running.store(false, .release);
    }

    fn awakeNowNs(self: *const BackgroundResolver) u64 {
        const ts = std.Io.Clock.now(.awake, self.io).nanoseconds;
        return if (ts <= 0) 0 else @intCast(ts);
    }

    fn pendingCountLocked(self: *const BackgroundResolver) usize {
        return self.pending.items.len - self.pending_head;
    }

    /// Reclaim the consumed prefix of the FIFO. Called under `mutex`.
    fn compactPendingLocked(self: *BackgroundResolver) void {
        if (self.pending_head == 0) return;
        if (self.pending_head >= self.pending.items.len) {
            self.pending.clearRetainingCapacity();
            self.pending_head = 0;
            return;
        }
        if (self.pending_head >= self.max_pending) {
            const remaining = self.pending.items.len - self.pending_head;
            std.mem.copyForwards(
                [32]u8,
                self.pending.items[0..remaining],
                self.pending.items[self.pending_head..],
            );
            self.pending.items.len = remaining;
            self.pending_head = 0;
        }
    }

    /// Fast-path enqueue from the DNS answer path. Never blocks on DHT I/O.
    /// Bounded queue (drop-newest at `max_pending`), dedup against queued and
    /// in-flight keys, and per-key retry rate limiting after a failed attempt.
    pub fn request(self: *BackgroundResolver, public_key: root.PublicKey) void {
        const now = self.awakeNowNs();
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);

        if (self.queued.contains(public_key.bytes)) {
            _ = self.metrics.dns_mainline_deduped.fetchAdd(1, .monotonic);
            return;
        }
        if (self.retry_index.get(public_key.bytes)) |retry_after| {
            if (now < retry_after) {
                _ = self.metrics.dns_mainline_retry_suppressed.fetchAdd(1, .monotonic);
                return;
            }
            _ = self.retry_index.remove(public_key.bytes);
        }
        if (self.pendingCountLocked() >= self.max_pending) {
            _ = self.metrics.dns_mainline_dropped_full.fetchAdd(1, .monotonic);
            return;
        }

        self.queued.put(self.allocator, public_key.bytes, {}) catch {
            _ = self.metrics.dns_mainline_dropped_full.fetchAdd(1, .monotonic);
            return;
        };
        self.pending.append(self.allocator, public_key.bytes) catch {
            _ = self.queued.remove(public_key.bytes);
            _ = self.metrics.dns_mainline_dropped_full.fetchAdd(1, .monotonic);
            return;
        };
        self.compactPendingLocked();
        _ = self.metrics.dns_mainline_enqueued.fetchAdd(1, .monotonic);
    }

    pub fn run(self: *BackgroundResolver) void {
        while (self.running.load(.acquire)) {
            const key_bytes = self.popOne() orelse {
                self.io.sleep(std.Io.Duration.fromMilliseconds(20), .awake) catch {};
                continue;
            };
            if (self.resolveOne(key_bytes)) |_| {
                self.completeSuccess(key_bytes);
            } else |_| {
                self.completeFailure(key_bytes);
            }
        }
    }

    fn popOne(self: *BackgroundResolver) ?[32]u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        if (self.pendingCountLocked() == 0) return null;
        const key_bytes = self.pending.items[self.pending_head];
        self.pending_head += 1;
        self.compactPendingLocked();
        // Kept in `queued` until completeSuccess/completeFailure: an in-flight
        // key is not a completed lookup and must stay deduplicated.
        return key_bytes;
    }

    fn completeSuccess(self: *BackgroundResolver, key_bytes: [32]u8) void {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        _ = self.queued.remove(key_bytes);
        _ = self.retry_index.remove(key_bytes);
        _ = self.metrics.dns_mainline_resolved.fetchAdd(1, .monotonic);
    }

    fn completeFailure(self: *BackgroundResolver, key_bytes: [32]u8) void {
        const now = self.awakeNowNs();
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        _ = self.queued.remove(key_bytes);
        const retry_after = now +| self.retry_interval_ns;
        if (!self.retry_index.contains(key_bytes) and self.retry_index.count() >= self.max_retry_tracked) {
            self.evictRetryLocked(now);
        }
        self.retry_index.put(self.allocator, key_bytes, retry_after) catch {};
        _ = self.metrics.dns_mainline_unavailable.fetchAdd(1, .monotonic);
    }

    /// Make room in the bounded retry index: prefer an already-expired entry,
    /// otherwise the entry closest to expiry. Called under `mutex`.
    fn evictRetryLocked(self: *BackgroundResolver, now: u64) void {
        var victim: ?[32]u8 = null;
        var min_deadline: u64 = std.math.maxInt(u64);
        var it = self.retry_index.iterator();
        while (it.next()) |entry| {
            if (entry.value_ptr.* <= now) {
                victim = entry.key_ptr.*;
                break;
            }
            if (entry.value_ptr.* < min_deadline) {
                min_deadline = entry.value_ptr.*;
                victim = entry.key_ptr.*;
            }
        }
        if (victim) |key_bytes| _ = self.retry_index.remove(key_bytes);
    }

    fn resolveOne(self: *BackgroundResolver, key_bytes: [32]u8) !void {
        const public_key = root.PublicKey.fromBytes(key_bytes) catch return error.MainlineClientUnavailable;
        const payload = try self.lookupPayload(public_key);
        defer self.allocator.free(payload);

        // Store self-verifies cofactored (DHT/BEP-44); HTTP PUT stays strict.
        try self.store.putVerifiedRelayPayload(public_key, payload);
    }

    fn lookupPayload(self: *BackgroundResolver, public_key: root.PublicKey) Error![]u8 {
        if (self.injected) |inj| {
            return inj.func(inj.ctx, self.allocator, public_key);
        }
        if (!self.use_live_dht) return error.MainlineClientUnavailable;
        return liveDhtLookup(self.allocator, self.io, public_key);
    }
};

/// Legacy sync seam — always unavailable. Prefer `BackgroundResolver.request`.
pub fn lookup(public_key: root.PublicKey) Error![]u8 {
    _ = public_key;
    return error.MainlineClientUnavailable;
}

fn liveDhtLookup(
    allocator: std.mem.Allocator,
    io: std.Io,
    public_key: root.PublicKey,
) Error![]u8 {
    var client = dht_client.Client.init(allocator, io) catch return error.MainlineClientUnavailable;
    defer client.deinit();
    client.resolveBootstrapNodes() catch return error.MainlineClientUnavailable;
    const result = client.get(public_key.bytes) catch return error.MainlineClientUnavailable;
    defer allocator.free(result.value);

    // BEP-44 → pkarr relay payload: signature || seq(be64 micros) || dns-packet.
    var seq_be: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_be, result.seq, .big);
    const payload = allocator.alloc(u8, 64 + 8 + result.value.len) catch return error.MainlineClientUnavailable;
    @memcpy(payload[0..64], &result.signature);
    @memcpy(payload[64..72], &seq_be);
    @memcpy(payload[72..], result.value);
    return payload;
}

test "mainline pending queue stays bounded and does not retry a key inside its retry interval" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-ml-bound-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};
    var store = try store_mod.ZoneStore.init(allocator, io, rel);
    defer store.deinit();

    // --- bounded pending/queued storage under a distinct-key flood ---
    const bound: usize = 256;
    {
        var metrics: metrics_mod.Metrics = .{};
        var resolver = BackgroundResolver.init(allocator, io, &store, &metrics);
        defer resolver.deinit();

        for (0..bound + 64) |i| {
            var seed: [32]u8 = .{0x77} ** 32;
            std.mem.writeInt(u64, seed[0..8], i, .little);
            resolver.request(root.SecretKey.fromBytes(seed).public());
        }
        // Overflow is drop-newest: pending and the dedup index stay bounded
        // and the dropped requests are counted.
        try std.testing.expect(resolver.pending.items.len <= bound);
        try std.testing.expect(resolver.queued.count() <= bound);
        try std.testing.expectEqual(@as(u64, bound), metrics.dns_mainline_enqueued.load(.monotonic));
        try std.testing.expect(@hasField(metrics_mod.Metrics, "dns_mainline_dropped_full"));
        const dropped: u64 = if (@hasField(metrics_mod.Metrics, "dns_mainline_dropped_full"))
            metrics.dns_mainline_dropped_full.load(.monotonic)
        else
            0;
        try std.testing.expectEqual(@as(u64, 64), dropped);

        // Distinct keys drain in FIFO order.
        for (0..4) |i| {
            const got = resolver.popOne() orelse return error.QueueDrainedUnexpectedly;
            var seed: [32]u8 = .{0x77} ** 32;
            std.mem.writeInt(u64, seed[0..8], i, .little);
            const expected = root.SecretKey.fromBytes(seed).public();
            try std.testing.expectEqualSlices(u8, &expected.bytes, &got);
        }
    }

    // --- failed lookup schedules a retry interval; immediate repeat is suppressed ---
    {
        var metrics: metrics_mod.Metrics = .{};
        var resolver = BackgroundResolver.init(allocator, io, &store, &metrics);
        const FailCtx = struct {
            fn fail(_: *anyopaque, _: std.mem.Allocator, _: root.PublicKey) Error![]u8 {
                return error.MainlineClientUnavailable;
            }
        };
        var dummy: u8 = 0;
        resolver.setInjectedLookup(@ptrCast(&dummy), FailCtx.fail);
        defer resolver.deinit();

        const secret = root.SecretKey.fromBytes(.{0x68} ** 32);
        resolver.request(secret.public());
        const thread = try std.Thread.spawn(.{}, BackgroundResolver.run, .{&resolver});
        var joined = false;
        defer if (!joined) {
            resolver.initiateShutdown();
            thread.join();
        };

        var waits: usize = 0;
        while (metrics.dns_mainline_unavailable.load(.monotonic) < 1 and waits < 200) : (waits += 1) {
            io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
        }
        try std.testing.expectEqual(@as(u64, 1), metrics.dns_mainline_unavailable.load(.monotonic));

        // Immediate repeat inside the retry interval must NOT re-enqueue.
        resolver.request(secret.public());
        try std.testing.expectEqual(@as(u64, 1), metrics.dns_mainline_enqueued.load(.monotonic));
        try std.testing.expect(@hasField(metrics_mod.Metrics, "dns_mainline_retry_suppressed"));
        const suppressed: u64 = if (@hasField(metrics_mod.Metrics, "dns_mainline_retry_suppressed"))
            metrics.dns_mainline_retry_suppressed.load(.monotonic)
        else
            0;
        try std.testing.expectEqual(@as(u64, 1), suppressed);

        // The resolver remains live and accepts a distinct key.
        const other = root.SecretKey.fromBytes(.{0x69} ** 32);
        resolver.request(other.public());
        try std.testing.expectEqual(@as(u64, 2), metrics.dns_mainline_enqueued.load(.monotonic));
        try std.testing.expect(resolver.running.load(.acquire));

        resolver.initiateShutdown();
        thread.join();
        joined = true;
    }
}

test "lookup reports the named dependency blocker" {
    const secret = root.SecretKey.fromBytes(.{0x7c} ** 32);
    try std.testing.expectError(error.MainlineClientUnavailable, lookup(secret.public()));
}

test "background resolver writes injected payload into ZoneStore" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-ml-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var store = try store_mod.ZoneStore.init(allocator, io, rel);
    defer store.deinit();
    var metrics: metrics_mod.Metrics = .{};
    var resolver = BackgroundResolver.init(allocator, io, &store, &metrics);
    defer resolver.deinit();

    const secret = root.SecretKey.fromBytes(.{0x41} ** 32);
    const now = store_mod.ZoneStore.nowMicros(io);
    var endpoint_relay = try root.RelayUrl.parse(allocator, "https://relay.example");
    defer endpoint_relay.deinit(allocator);
    const direct = try std.Io.net.IpAddress.parse("127.0.0.1", 9042);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
        null,
    );
    defer info.deinit(allocator);
    var packet = try discovery.SignedPacket.fromEndpointInfoAt(
        allocator,
        secret,
        info,
        discovery.DEFAULT_TTL,
        .{ .micros = now },
    );
    defer packet.deinit(allocator);
    const fixture_payload = try allocator.dupe(u8, packet.relayPayload());
    defer allocator.free(fixture_payload);

    const Ctx = struct {
        payload: []const u8,
        fn lookup(ctx: *anyopaque, alloc: std.mem.Allocator, key: root.PublicKey) Error![]u8 {
            _ = key;
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return alloc.dupe(u8, self.payload) catch return error.MainlineClientUnavailable;
        }
    };
    var ctx: Ctx = .{ .payload = fixture_payload };
    // Injected path stores via cofactored verify — fixture is strict-signed so
    // cofactored also accepts (strict ⊂ cofactored acceptance for normal keys).
    resolver.setInjectedLookup(@ptrCast(&ctx), Ctx.lookup);

    // For the unit test, put via the injected path's verify then store helper
    // using strict-compatible bytes: use putRelayPayload after resolveOne's
    // cofactored verify. Normal Ed25519 signatures verify under both modes.
    resolver.request(secret.public());
    const thread = try std.Thread.spawn(.{}, BackgroundResolver.run, .{&resolver});
    defer {
        resolver.initiateShutdown();
        thread.join();
    }

    var waits: usize = 0;
    while (waits < 100) : (waits += 1) {
        if (metrics.dns_mainline_resolved.load(.monotonic) >= 1) break;
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expect(metrics.dns_mainline_resolved.load(.monotonic) >= 1);
    const got = try store.getRelayPayload(secret.public());
    defer allocator.free(got);
    try std.testing.expectEqualSlices(u8, fixture_payload, got);
}
