//! File-backed pkarr packet store.
//!
//! Wraps the in-memory `discovery.PacketStore` and persists each key as
//! `<data_dir>/packets/<z32>.pkarr` (raw relay payload). Not a redb port —
//! durable enough for operator restarts; write batching is a separate row.

const std = @import("std");
const builtin = @import("builtin");
const atomic_u64 = @import("../atomic_u64.zig");
const root = @import("../root.zig");
const discovery = root.discovery;
const metrics_mod = @import("metrics.zig");

/// Test-only gate at the top of `ZoneStore.persist`, compiled out of
/// production builds. Parks one persistence call so a test can prove the
/// global store lock is not held across disk I/O.
var test_persist_gate_armed = std.atomic.Value(bool).init(false);
var test_persist_gate_reached = std.atomic.Value(bool).init(false);
var test_persist_gate_release = std.atomic.Value(bool).init(false);

fn armPersistGateForTest() void {
    std.debug.assert(builtin.is_test);
    test_persist_gate_reached.store(false, .release);
    test_persist_gate_release.store(false, .release);
    test_persist_gate_armed.store(true, .release);
}

fn waitPersistGateReachedForTest(io: std.Io, timeout_ns: u64) bool {
    std.debug.assert(builtin.is_test);
    const poll_ns: u64 = 2 * std.time.ns_per_ms;
    var elapsed: u64 = 0;
    while (elapsed < timeout_ns) {
        if (test_persist_gate_reached.load(.acquire)) return true;
        io.sleep(std.Io.Duration.fromNanoseconds(@intCast(poll_ns)), .awake) catch return false;
        elapsed += poll_ns;
    }
    return test_persist_gate_reached.load(.acquire);
}

fn releasePersistGateForTest() void {
    std.debug.assert(builtin.is_test);
    test_persist_gate_release.store(true, .release);
}

inline fn persistGateCheckpoint() void {
    if (comptime builtin.is_test) {
        if (test_persist_gate_armed.swap(false, .acq_rel)) {
            test_persist_gate_reached.store(true, .release);
            while (!test_persist_gate_release.load(.acquire)) {
                std.Thread.yield() catch {};
            }
        }
    }
}

pub const ZoneStore = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    /// In-memory packet map. External code must not write this field — the
    /// only insert paths are `putRelayPayload`/`putVerifiedRelayPayload` and
    /// `loadAll` (R3 seal).
    packet_store: discovery.PacketStore,
    data_dir: []const u8,
    packets_dir: []u8,
    /// Lifecycle counters. Attached by `Server.init` after the store settles at
    /// its final address; null in standalone/unit use.
    metrics: ?*metrics_mod.Metrics = null,
    /// Packets older than this are dropped by `evictExpired`. 0 disables.
    /// Atomic so a SIGHUP reload can retune it under the running eviction tick.
    max_age_secs: atomic_u64.AtomicU64 = .init(0),
    /// Global map lock. Guards `packet_store.packets`, `updated_at`, and
    /// `in_flight_puts` ONLY — it is never held across Ed25519 verification,
    /// canonicalization, or filesystem I/O, so a slow disk write for one key
    /// does not stall reads or writes for others.
    mutex: std.Io.Mutex = .init,
    /// Publishes that reserved capacity in `packet_store.packets` and
    /// `updated_at` under `mutex` but have not yet committed or discarded
    /// (they are inside `persist`). Each in-flight publish may consume one
    /// slot in each map, so every prepare reserves `1 + in_flight_puts`; the
    /// count drops under `mutex` on commit and on the persist-failure path.
    in_flight_puts: usize = 0,
    /// Per-key serialization stripes. Every state transition for one public
    /// key (recency compare -> persist -> publish, or remove/evict) holds the
    /// same stripe, so two updates for one key cannot publish out of order and
    /// a removal cannot race an in-flight persistence. Reads never take one.
    key_stripes: [STRIPE_COUNT]std.Io.Mutex = @splat(.init),
    /// Local store/update time per key (pkarr epoch micros). Eviction keys on
    /// this, not the signed timestamp — a republish of an old-signed packet
    /// resets the clock, matching iroh-dns-server's UPDATE_TIME_TABLE.
    updated_at: std.AutoHashMap([32]u8, u64),

    const STRIPE_COUNT: usize = 64;

    fn stripeFor(self: *ZoneStore, public_key: root.PublicKey) *std.Io.Mutex {
        const h = std.hash.Wyhash.hash(0x5a6e, &public_key.bytes);
        const idx: usize = @intCast(h % STRIPE_COUNT);
        return &self.key_stripes[idx];
    }

    pub fn init(allocator: std.mem.Allocator, io: std.Io, data_dir: []const u8) !ZoneStore {
        const packets_dir = try std.fmt.allocPrint(allocator, "{s}/packets", .{data_dir});
        errdefer allocator.free(packets_dir);
        try std.Io.Dir.cwd().createDirPath(io, data_dir);
        try std.Io.Dir.cwd().createDirPath(io, packets_dir);
        var store: ZoneStore = .{
            .allocator = allocator,
            .io = io,
            .packet_store = discovery.PacketStore.init(allocator),
            .data_dir = data_dir,
            .packets_dir = packets_dir,
            .updated_at = .init(allocator),
        };
        try store.loadAll();
        return store;
    }

    pub fn deinit(self: *ZoneStore) void {
        self.updated_at.deinit();
        self.packet_store.deinit();
        self.allocator.free(self.packets_dir);
    }

    pub fn putRelayPayload(self: *ZoneStore, public_key: root.PublicKey, payload: []const u8) !void {
        return self.publishRelayPayload(public_key, payload, nowMicros(self.io));
    }

    /// TEST-ONLY: insert/replace a packet and stamp `stored_at` as the
    /// eviction clock, so tests can make expiry deterministic. Refuses to
    /// compile outside a test build; production callers must use
    /// `putRelayPayload`. Strict Ed25519 verification + structural parsing
    /// happen outside every lock.
    pub fn putRelayPayloadAtForTest(
        self: *ZoneStore,
        public_key: root.PublicKey,
        payload: []const u8,
        stored_at: u64,
    ) !void {
        if (comptime !builtin.is_test) @compileError("ZoneStore.putRelayPayloadAtForTest is test-only; use putRelayPayload");
        return self.publishRelayPayload(public_key, payload, stored_at);
    }

    fn publishRelayPayload(self: *ZoneStore, public_key: root.PublicKey, payload: []const u8, stored_at: u64) !void {
        var packet = try discovery.SignedPacket.fromRelayPayload(self.allocator, public_key, payload);
        defer packet.deinit(self.allocator);
        return self.publishVerified(packet, stored_at);
    }

    /// Store a relay payload after self-verifying it (cofactored Ed25519).
    /// DHT/BEP-44 boundary — HTTP PUT stays on `putRelayPayload` (strict).
    /// Verification and canonicalization run outside every lock; timestamp and
    /// stored bytes come from the verified canonical `packet.relayPayload()`,
    /// not the raw argument.
    pub fn putVerifiedRelayPayload(self: *ZoneStore, public_key: root.PublicKey, payload: []const u8) !void {
        var packet = try discovery.SignedPacket.fromRelayPayloadMode(
            self.allocator,
            public_key,
            payload,
            .cofactored,
        );
        defer packet.deinit(self.allocator);
        return self.publishVerified(packet, nowMicros(self.io));
    }

    const CompareResult = enum { ok, older, malformed };

    /// Compare stored bytes (invariant: already verified) against the incoming
    /// verified packet without re-running Ed25519.
    fn compareIncoming(existing: []const u8, packet: discovery.SignedPacket) CompareResult {
        if (existing.len < discovery.HEADER_SIZE) return .malformed;
        const existing_payload = existing[32..];
        if (existing_payload.len < 72) return .malformed;
        const incoming = packet.relayPayload();
        if (incoming.len < 72) return .malformed;
        const existing_ts = discovery.Timestamp.fromBytes(existing_payload[64..72]).micros;
        if (packet.timestamp.micros > existing_ts) return .ok;
        if (packet.timestamp.micros < existing_ts) return .older;
        return if (std.mem.order(u8, incoming[72..], existing_payload[72..]) == .gt) .ok else .older;
    }

    /// Shared publish path for an already-verified canonical packet:
    ///   1. per-key stripe lock (serializes same-key updates/removes)
    ///   2. short global lock: recency compare + reserve capacity for THIS put
    ///      and every other in-flight publish (`in_flight_puts`) so a memory
    ///      failure happens before any disk write and two concurrent
    ///      distinct-key publishers cannot both pass against the same single
    ///      free table slot while the lock is released for disk I/O
    ///   3. persist temp files + renames outside the global lock
    ///   4. short global lock: infallible publish + eviction clock, release
    ///      the in-flight reservation
    /// On persist failure the reservation is released, the prepared memory
    /// update is discarded and the in-memory store is unchanged; the persisted
    /// packet is authoritative for the next restart.
    fn publishVerified(self: *ZoneStore, packet: discovery.SignedPacket, stored_at: u64) !void {
        const public_key = packet.public_key;
        const stripe = self.stripeFor(public_key);
        stripe.lockUncancelable(self.io);
        defer stripe.unlock(self.io);

        var replaced = false;
        var prepared: discovery.PacketStore.PreparedPut = undefined;
        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            replaced = self.packet_store.contains(public_key);
            if (self.packet_store.getStored(public_key)) |existing| {
                switch (compareIncoming(existing, packet)) {
                    .ok => {},
                    .older => return error.OlderPacket,
                    .malformed => return error.MalformedRelayPayload,
                }
            }
            // The capacity checks count this put AND every other in-flight
            // publish in both maps; the reservation counter is raised only
            // after both checks pass, so it never overstates the room.
            prepared = try self.packet_store.preparePut(packet, self.in_flight_puts);
            self.updated_at.ensureUnusedCapacity(@intCast(1 + self.in_flight_puts)) catch |err| {
                self.packet_store.discardPut(prepared);
                return err;
            };
            self.in_flight_puts += 1;
        }

        self.persist(public_key, packet.relayPayload(), stored_at) catch |err| {
            self.mutex.lockUncancelable(self.io);
            self.in_flight_puts -= 1;
            self.mutex.unlock(self.io);
            self.packet_store.discardPut(prepared);
            return err;
        };

        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            self.in_flight_puts -= 1;
            try self.packet_store.commitPut(packet, prepared);
            self.updated_at.putAssumeCapacity(public_key.bytes, stored_at);
        }
        if (self.metrics) |m| {
            const which = if (replaced) &m.store_packets_updated else &m.store_packets_inserted;
            _ = which.fetchAdd(1, .monotonic);
        }
    }

    pub fn getRelayPayload(self: *ZoneStore, public_key: root.PublicKey) ![]u8 {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        return self.packet_store.getRelayPayload(public_key);
    }

    /// Drop a key's packet from memory and disk. Returns false if unknown.
    /// Per-key stripe lock serializes this with any in-flight publish for the
    /// same key; the global map lock is released before the file deletes.
    pub fn remove(self: *ZoneStore, public_key: root.PublicKey) bool {
        return self.removeWithCounter(public_key, if (self.metrics) |m| &m.store_packets_removed else null);
    }

    fn removeWithCounter(
        self: *ZoneStore,
        public_key: root.PublicKey,
        counter: ?*atomic_u64.AtomicU64,
    ) bool {
        const stripe = self.stripeFor(public_key);
        stripe.lockUncancelable(self.io);
        defer stripe.unlock(self.io);
        if (!self.detachStored(public_key)) return false;
        self.deletePacketFiles(public_key);
        if (counter) |c| _ = c.fetchAdd(1, .monotonic);
        return true;
    }

    fn detachStored(self: *ZoneStore, public_key: root.PublicKey) bool {
        self.mutex.lockUncancelable(self.io);
        defer self.mutex.unlock(self.io);
        const bytes = self.packet_store.removeStored(public_key) orelse return false;
        self.allocator.free(bytes);
        _ = self.updated_at.remove(public_key.bytes);
        return true;
    }

    fn deletePacketFiles(self: *ZoneStore, public_key: root.PublicKey) void {
        const z32 = public_key.toZ32();
        if (std.fmt.allocPrint(self.allocator, "{s}/{s}.pkarr", .{ self.packets_dir, &z32 })) |path| {
            defer self.allocator.free(path);
            // A missing file is fine: the in-memory drop is the authoritative
            // one, and a stale file would be re-dropped on the next tick.
            std.Io.Dir.cwd().deleteFile(self.io, path) catch {};
        } else |_| {}
        if (std.fmt.allocPrint(self.allocator, "{s}/{s}.updated", .{ self.packets_dir, &z32 })) |path| {
            defer self.allocator.free(path);
            std.Io.Dir.cwd().deleteFile(self.io, path) catch {};
        } else |_| {}
    }

    /// Evict every packet whose *local store/update time* is older than
    /// `max_age_secs`. Returns the number evicted; a no-op when
    /// `max_age_secs == 0`. A republish resets the clock even if the signed
    /// timestamp is old.
    ///
    /// `now_micros` is the same epoch pkarr timestamps use, so a test can
    /// force expiry by passing a future value instead of waiting a week.
    pub fn evictExpired(self: *ZoneStore, now_micros: u64) usize {
        const max_age_secs = self.max_age_secs.load(.monotonic);
        if (max_age_secs == 0) return 0;
        const max_age_micros = std.math.mul(u64, max_age_secs, std.time.us_per_s) catch return 0;
        if (now_micros <= max_age_micros) return 0;
        const cutoff = now_micros - max_age_micros;

        // Pass 1 (global lock): snapshot candidate keys. No disk I/O.
        var doomed: std.ArrayListUnmanaged([32]u8) = .empty;
        defer doomed.deinit(self.allocator);
        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            self.packet_store.appendKeys(self.allocator, &doomed) catch return 0;
            var write: usize = 0;
            for (doomed.items) |raw_key| {
                const stored_at = self.updated_at.get(raw_key) orelse continue;
                if (stored_at >= cutoff) continue;
                doomed.items[write] = raw_key;
                write += 1;
            }
            doomed.items.len = write;
        }

        // Pass 2: per-key re-check + delete outside the global lock.
        var evicted: usize = 0;
        for (doomed.items) |raw_key| {
            const public_key = root.PublicKey.fromBytes(raw_key) catch continue;
            if (self.removeIfExpired(public_key, cutoff)) evicted += 1;
        }
        return evicted;
    }

    fn removeIfExpired(self: *ZoneStore, public_key: root.PublicKey, cutoff: u64) bool {
        const stripe = self.stripeFor(public_key);
        stripe.lockUncancelable(self.io);
        defer stripe.unlock(self.io);
        {
            self.mutex.lockUncancelable(self.io);
            defer self.mutex.unlock(self.io);
            const stored_at = self.updated_at.get(public_key.bytes) orelse return false;
            if (stored_at >= cutoff) return false;
        }
        if (!self.detachStored(public_key)) return false;
        self.deletePacketFiles(public_key);
        if (self.metrics) |m| _ = m.store_packets_expired.fetchAdd(1, .monotonic);
        return true;
    }

    /// Wall-clock micros — the epoch pkarr timestamps use, so `evictExpired`
    /// and a peer's signed timestamp are comparable.
    pub fn nowMicros(io: std.Io) u64 {
        const nanos = std.Io.Clock.now(.real, io).nanoseconds;
        if (nanos <= 0) return 0;
        return @intCast(@divTrunc(nanos, std.time.ns_per_us));
    }

    /// Persist `<z32>.pkarr` and `<z32>.updated`. Both temp files are written
    /// before either rename, so a write failure leaves the existing on-disk
    /// packet and stamp untouched. The `.pkarr` file is authoritative; the
    /// `.updated` stamp is the advisory eviction clock and its rename failure
    /// removes the stale stamp (restart falls back to load time) instead of
    /// pairing an old clock with a new packet.
    fn persist(self: *ZoneStore, public_key: root.PublicKey, payload: []const u8, stored_at: u64) !void {
        persistGateCheckpoint();
        const z32 = public_key.toZ32();
        const cwd = std.Io.Dir.cwd();
        const path = try std.fmt.allocPrint(self.allocator, "{s}/{s}.pkarr", .{ self.packets_dir, &z32 });
        defer self.allocator.free(path);
        const tmp = try std.fmt.allocPrint(self.allocator, "{s}.tmp", .{path});
        defer self.allocator.free(tmp);
        const stamp_path = try std.fmt.allocPrint(self.allocator, "{s}/{s}.updated", .{ self.packets_dir, &z32 });
        defer self.allocator.free(stamp_path);
        const stamp_tmp = try std.fmt.allocPrint(self.allocator, "{s}.tmp", .{stamp_path});
        defer self.allocator.free(stamp_tmp);

        var stamp_buf: [32]u8 = undefined;
        const stamp = std.fmt.bufPrint(&stamp_buf, "{d}\n", .{stored_at}) catch return error.StampFormat;

        errdefer {
            cwd.deleteFile(self.io, tmp) catch {};
            cwd.deleteFile(self.io, stamp_tmp) catch {};
        }
        try cwd.writeFile(self.io, .{ .sub_path = tmp, .data = payload });
        try cwd.writeFile(self.io, .{ .sub_path = stamp_tmp, .data = stamp });

        cwd.rename(tmp, cwd, path, self.io) catch |err| {
            return err;
        };
        cwd.rename(stamp_tmp, cwd, stamp_path, self.io) catch {
            // Packet is durably published; drop the stale clock and the temp.
            cwd.deleteFile(self.io, stamp_tmp) catch {};
            cwd.deleteFile(self.io, stamp_path) catch {};
        };
    }

    fn loadUpdatedAt(self: *ZoneStore, z32: []const u8, fallback: u64) u64 {
        const path = std.fmt.allocPrint(self.allocator, "{s}/{s}.updated", .{ self.packets_dir, z32 }) catch return fallback;
        defer self.allocator.free(path);
        const raw = std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(32)) catch return fallback;
        defer self.allocator.free(raw);
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        return std.fmt.parseInt(u64, trimmed, 10) catch fallback;
    }

    fn loadAll(self: *ZoneStore) !void {
        var dir = std.Io.Dir.cwd().openDir(self.io, self.packets_dir, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => return,
            else => return err,
        };
        defer dir.close(self.io);

        const loaded_at = nowMicros(self.io);
        var it = dir.iterate();
        while (try it.next(self.io)) |entry| {
            if (entry.kind != .file) continue;
            if (!std.mem.endsWith(u8, entry.name, ".pkarr")) continue;
            const z32 = entry.name[0 .. entry.name.len - ".pkarr".len];
            const public_key = root.PublicKey.fromZ32(z32) catch continue;
            const path = try std.fmt.allocPrint(self.allocator, "{s}/{s}", .{ self.packets_dir, entry.name });
            defer self.allocator.free(path);
            const payload = std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(discovery.MAX_SIGNED_PACKET_SIZE)) catch continue;
            defer self.allocator.free(payload);
            self.packet_store.putRelayPayload(public_key, payload) catch continue;
            const stored_at = self.loadUpdatedAt(z32, loaded_at);
            self.updated_at.put(public_key.bytes, stored_at) catch {};
        }
    }
};

test "ZoneStore persists and reloads relay payloads" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-store-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var store = try ZoneStore.init(allocator, io, rel);
    const secret = root.SecretKey.fromBytes(.{0x41} ** 32);
    const direct = try std.Io.net.IpAddress.parse("127.0.0.1", 9001);
    var endpoint_relay = try root.RelayUrl.parse(allocator, "https://relay.example");
    defer endpoint_relay.deinit(allocator);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
        null,
    );
    defer info.deinit(allocator);
    var packet = try discovery.SignedPacket.fromEndpointInfoAt(allocator, secret, info, discovery.DEFAULT_TTL, .{ .micros = 11 });
    defer packet.deinit(allocator);
    try store.putRelayPayload(secret.public(), packet.relayPayload());
    store.deinit();

    var reloaded = try ZoneStore.init(allocator, io, rel);
    defer reloaded.deinit();
    const got = try reloaded.getRelayPayload(secret.public());
    defer allocator.free(got);
    try std.testing.expectEqualSlices(u8, packet.relayPayload(), got);
}

/// Sign a packet for `secret` at `micros`. Timestamps are explicit so eviction
/// tests can place a packet arbitrarily far in the past.
fn testPacketAt(
    allocator: std.mem.Allocator,
    secret: root.SecretKey,
    micros: u64,
) !discovery.SignedPacket {
    var endpoint_relay = try root.RelayUrl.parse(allocator, "https://relay.example");
    defer endpoint_relay.deinit(allocator);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{.{ .relay = endpoint_relay }},
        null,
    );
    defer info.deinit(allocator);
    return discovery.SignedPacket.fromEndpointInfoAt(
        allocator,
        secret,
        info,
        discovery.DEFAULT_TTL,
        .{ .micros = micros },
    );
}

test "evictExpired drops packets past max age and keeps fresh ones" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-evict-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var metrics: metrics_mod.Metrics = .{};
    var store = try ZoneStore.init(allocator, io, rel);
    defer store.deinit();
    store.metrics = &metrics;

    const day_micros: u64 = 24 * 3600 * std.time.us_per_s;
    const now_micros: u64 = 100 * day_micros;

    const stale_secret = root.SecretKey.fromBytes(.{0x51} ** 32);
    var stale = try testPacketAt(allocator, stale_secret, now_micros - 30 * day_micros);
    defer stale.deinit(allocator);
    try store.putRelayPayloadAtForTest(stale_secret.public(), stale.relayPayload(), now_micros - 30 * day_micros);

    const fresh_secret = root.SecretKey.fromBytes(.{0x52} ** 32);
    var fresh = try testPacketAt(allocator, fresh_secret, now_micros - 1 * day_micros);
    defer fresh.deinit(allocator);
    try store.putRelayPayloadAtForTest(fresh_secret.public(), fresh.relayPayload(), now_micros - 1 * day_micros);

    try std.testing.expectEqual(@as(u64, 2), metrics.store_packets_inserted.load(.monotonic));

    // Age-based eviction is off by default: nothing goes away.
    try std.testing.expectEqual(@as(usize, 0), store.evictExpired(now_micros));

    store.max_age_secs.store(7 * 24 * 3600, .monotonic);
    try std.testing.expectEqual(@as(usize, 1), store.evictExpired(now_micros));
    try std.testing.expectEqual(@as(u64, 1), metrics.store_packets_expired.load(.monotonic));

    try std.testing.expectError(error.MissingPacket, store.getRelayPayload(stale_secret.public()));
    const kept = try store.getRelayPayload(fresh_secret.public());
    defer allocator.free(kept);
    try std.testing.expectEqualSlices(u8, fresh.relayPayload(), kept);

    // The backing file must go too, or a restart would resurrect the packet.
    const stale_z32 = stale_secret.public().toZ32();
    const stale_path = try std.fmt.allocPrint(allocator, "{s}/packets/{s}.pkarr", .{ rel, &stale_z32 });
    defer allocator.free(stale_path);
    try std.testing.expectError(
        error.FileNotFound,
        std.Io.Dir.cwd().openFile(io, stale_path, .{}),
    );

    // Idempotent: a second sweep finds nothing left to do.
    try std.testing.expectEqual(@as(usize, 0), store.evictExpired(now_micros));
}

test "evictExpired keys on store time, not signed timestamp" {
    // Discriminating: a packet signed 30 days ago but stored just now must
    // survive a 7-day max-age sweep. Signed-ts eviction would drop it.
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-evict-storetime-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var store = try ZoneStore.init(allocator, io, rel);
    defer store.deinit();

    const day_micros: u64 = 24 * 3600 * std.time.us_per_s;
    const now_micros: u64 = 100 * day_micros;

    const secret = root.SecretKey.fromBytes(.{0x54} ** 32);
    var old_signed = try testPacketAt(allocator, secret, now_micros - 30 * day_micros);
    defer old_signed.deinit(allocator);
    try store.putRelayPayloadAtForTest(secret.public(), old_signed.relayPayload(), now_micros);

    store.max_age_secs.store(7 * 24 * 3600, .monotonic);
    try std.testing.expectEqual(@as(usize, 0), store.evictExpired(now_micros));
    const kept = try store.getRelayPayload(secret.public());
    defer allocator.free(kept);
    try std.testing.expectEqualSlices(u8, old_signed.relayPayload(), kept);

    // Once the store clock ages past max-age, it does evict.
    try std.testing.expectEqual(@as(usize, 1), store.evictExpired(now_micros + 8 * day_micros));
    try std.testing.expectError(error.MissingPacket, store.getRelayPayload(secret.public()));
}

test "put counters split insert from update and remove reports unknown keys" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-lifecycle-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var metrics: metrics_mod.Metrics = .{};
    var store = try ZoneStore.init(allocator, io, rel);
    defer store.deinit();
    store.metrics = &metrics;

    const secret = root.SecretKey.fromBytes(.{0x53} ** 32);
    var first = try testPacketAt(allocator, secret, 1_000);
    defer first.deinit(allocator);
    try store.putRelayPayload(secret.public(), first.relayPayload());

    var second = try testPacketAt(allocator, secret, 2_000);
    defer second.deinit(allocator);
    try store.putRelayPayload(secret.public(), second.relayPayload());

    try std.testing.expectEqual(@as(u64, 1), metrics.store_packets_inserted.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 1), metrics.store_packets_updated.load(.monotonic));

    try std.testing.expect(store.remove(secret.public()));
    try std.testing.expectEqual(@as(u64, 1), metrics.store_packets_removed.load(.monotonic));
    try std.testing.expect(!store.remove(secret.public()));
    try std.testing.expectEqual(@as(u64, 1), metrics.store_packets_removed.load(.monotonic));
}

test "zone read completes while a different key's persistence is blocked" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-store-lock-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var store = try ZoneStore.init(allocator, io, rel);
    defer store.deinit();

    // A persisted key B that the unrelated reader will fetch.
    const secret_b = root.SecretKey.fromBytes(.{0x71} ** 32);
    var packet_b = try testPacketAt(allocator, secret_b, 1_000);
    defer packet_b.deinit(allocator);
    try store.putRelayPayload(secret_b.public(), packet_b.relayPayload());

    // Key A: this PUT parks inside `persist`.
    const secret_a = root.SecretKey.fromBytes(.{0x72} ** 32);
    var packet_a = try testPacketAt(allocator, secret_a, 1_000);
    defer packet_a.deinit(allocator);
    armPersistGateForTest();
    defer releasePersistGateForTest();

    const PutCtx = struct {
        store: *ZoneStore,
        key: root.PublicKey,
        payload: []const u8,
        err: ?anyerror = null,
        fn run(ctx: *@This()) void {
            ctx.store.putRelayPayload(ctx.key, ctx.payload) catch |e| {
                ctx.err = e;
            };
        }
    };
    var put_ctx: PutCtx = .{
        .store = &store,
        .key = secret_a.public(),
        .payload = packet_a.relayPayload(),
    };
    const put_thread = try std.Thread.spawn(.{}, PutCtx.run, .{&put_ctx});
    var put_joined = false;
    // Error-path-safe teardown: release the gate and join the publisher before
    // the earlier defers (store.deinit, temp-dir cleanup) run.
    defer if (!put_joined) {
        releasePersistGateForTest();
        put_thread.join();
    };

    try std.testing.expect(waitPersistGateReachedForTest(io, 2 * std.time.ns_per_s));

    // While A is parked in persist, a read for ANOTHER key must complete.
    const ReadCtx = struct {
        store: *ZoneStore,
        key: root.PublicKey,
        allocator: std.mem.Allocator,
        done: *std.atomic.Value(bool),
        ok: *std.atomic.Value(bool),
        fn run(ctx: *@This()) void {
            if (ctx.store.getRelayPayload(ctx.key)) |payload| {
                ctx.allocator.free(payload);
                ctx.ok.store(true, .release);
            } else |_| {}
            ctx.done.store(true, .release);
        }
    };
    var read_done = std.atomic.Value(bool).init(false);
    var read_ok = std.atomic.Value(bool).init(false);
    var read_ctx: ReadCtx = .{
        .store = &store,
        .key = secret_b.public(),
        .allocator = allocator,
        .done = &read_done,
        .ok = &read_ok,
    };
    const read_thread = try std.Thread.spawn(.{}, ReadCtx.run, .{&read_ctx});
    var read_joined = false;
    defer if (!read_joined) {
        releasePersistGateForTest();
        read_thread.join();
    };

    const start = std.Io.Clock.Timestamp.now(io, .awake);
    var read_completed = false;
    while (start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds() < 2 * std.time.ns_per_s) {
        if (read_done.load(.acquire)) {
            read_completed = true;
            break;
        }
        io.sleep(std.Io.Duration.fromNanoseconds(2 * std.time.ns_per_ms), .awake) catch break;
    }

    releasePersistGateForTest();
    put_thread.join();
    put_joined = true;
    read_thread.join();
    read_joined = true;

    if (!read_completed) return error.ZoneReadBlockedBehindOtherKeyPersist;
    try std.testing.expect(read_ok.load(.acquire));
    try std.testing.expect(put_ctx.err == null);

    // Both packets are readable and persisted after the gate release.
    const got_b = try store.getRelayPayload(secret_b.public());
    defer allocator.free(got_b);
    try std.testing.expectEqualSlices(u8, packet_b.relayPayload(), got_b);
    const got_a = try store.getRelayPayload(secret_a.public());
    defer allocator.free(got_a);
    try std.testing.expectEqualSlices(u8, packet_a.relayPayload(), got_a);
}

test "ZoneStore persistence failure leaves memory unchanged" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-store-fail-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var store = try ZoneStore.init(allocator, io, rel);
    defer store.deinit();

    const secret = root.SecretKey.fromBytes(.{0x73} ** 32);
    const z32 = secret.public().toZ32();
    var first = try testPacketAt(allocator, secret, 1_000);
    defer first.deinit(allocator);
    try store.putRelayPayloadAtForTest(secret.public(), first.relayPayload(), 111);

    // Block the persistence temp-file write with a directory at the temp path.
    const tmp_dir = try std.fmt.allocPrint(allocator, "{s}/packets/{s}.pkarr.tmp", .{ rel, &z32 });
    defer allocator.free(tmp_dir);
    try std.Io.Dir.cwd().createDir(io, tmp_dir, .default_dir);

    var newer = try testPacketAt(allocator, secret, 2_000);
    defer newer.deinit(allocator);
    var failed = false;
    store.putRelayPayloadAtForTest(secret.public(), newer.relayPayload(), 222) catch {
        failed = true;
    };
    try std.testing.expect(failed);

    // Memory still serves the previously stored packet (no partial update).
    const got = try store.getRelayPayload(secret.public());
    defer allocator.free(got);
    try std.testing.expectEqualSlices(u8, first.relayPayload(), got);
}

test "ZoneStore serializes same-key persistence and publishes the newest packet" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-store-order-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var store = try ZoneStore.init(allocator, io, rel);
    defer store.deinit();

    const secret = root.SecretKey.fromBytes(.{0x74} ** 32);
    var older = try testPacketAt(allocator, secret, 1_000);
    defer older.deinit(allocator);
    var newer = try testPacketAt(allocator, secret, 2_000);
    defer newer.deinit(allocator);

    armPersistGateForTest();
    defer releasePersistGateForTest();

    const PutCtx = struct {
        store: *ZoneStore,
        key: root.PublicKey,
        payload: []const u8,
        stored_at: u64,
        done: *std.atomic.Value(bool),
        err: ?anyerror = null,
        fn run(ctx: *@This()) void {
            ctx.store.putRelayPayloadAtForTest(ctx.key, ctx.payload, ctx.stored_at) catch |e| {
                ctx.err = e;
            };
            ctx.done.store(true, .release);
        }
    };
    var first_done = std.atomic.Value(bool).init(false);
    var first_ctx: PutCtx = .{
        .store = &store,
        .key = secret.public(),
        .payload = older.relayPayload(),
        .stored_at = 111,
        .done = &first_done,
    };
    const t1 = try std.Thread.spawn(.{}, PutCtx.run, .{&first_ctx});
    var t1_joined = false;
    // Error-path-safe teardown: release the gate and join the publishers
    // before the earlier defers (store.deinit, temp-dir cleanup) run.
    defer if (!t1_joined) {
        releasePersistGateForTest();
        t1.join();
    };
    try std.testing.expect(waitPersistGateReachedForTest(io, 2 * std.time.ns_per_s));

    // A second update for the SAME key must wait behind the first (per-key
    // serialization) and must not publish before it.
    var second_done = std.atomic.Value(bool).init(false);
    var second_ctx: PutCtx = .{
        .store = &store,
        .key = secret.public(),
        .payload = newer.relayPayload(),
        .stored_at = 222,
        .done = &second_done,
    };
    const t2 = try std.Thread.spawn(.{}, PutCtx.run, .{&second_ctx});
    var t2_joined = false;
    defer if (!t2_joined) {
        releasePersistGateForTest();
        t2.join();
    };
    io.sleep(std.Io.Duration.fromNanoseconds(25 * std.time.ns_per_ms), .awake) catch {};
    const second_finished_early = second_done.load(.acquire);

    releasePersistGateForTest();
    t1.join();
    t1_joined = true;
    t2.join();
    t2_joined = true;
    if (second_finished_early) return error.SameKeyPublishOutOfOrder;
    try std.testing.expect(first_ctx.err == null);
    try std.testing.expect(second_ctx.err == null);

    const got = try store.getRelayPayload(secret.public());
    defer allocator.free(got);
    try std.testing.expectEqualSlices(u8, newer.relayPayload(), got);

    // The persisted file is the newest packet too.
    const z32 = secret.public().toZ32();
    const path = try std.fmt.allocPrint(allocator, "{s}/packets/{s}.pkarr", .{ rel, &z32 });
    defer allocator.free(path);
    const disk = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(discovery.MAX_SIGNED_PACKET_SIZE));
    defer allocator.free(disk);
    try std.testing.expectEqualSlices(u8, newer.relayPayload(), disk);
}

test "ZoneStore allocation failure leaves memory and disk unchanged" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var saw_oom = false;
    for (0..16) |fail_offset| {
        var nonce: u32 = undefined;
        io.random(std.mem.asBytes(&nonce));
        const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-store-oom-{d}-{d}", .{ nonce, fail_offset });
        defer allocator.free(rel);
        defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

        var failing = std.testing.FailingAllocator.init(allocator, .{});
        const fa = failing.allocator();
        var store = try ZoneStore.init(fa, io, rel);
        defer store.deinit();

        const secret = root.SecretKey.fromBytes(.{0x75} ** 32);
        var first = try testPacketAt(allocator, secret, 1_000);
        defer first.deinit(allocator);
        try store.putRelayPayloadAtForTest(secret.public(), first.relayPayload(), 111);

        var newer = try testPacketAt(allocator, secret, 2_000);
        defer newer.deinit(allocator);
        failing.fail_index = failing.alloc_index + fail_offset;
        var failed = false;
        store.putRelayPayloadAtForTest(secret.public(), newer.relayPayload(), 222) catch |e| {
            failed = (e == error.OutOfMemory);
        };
        failing.fail_index = std.math.maxInt(usize);

        if (failed) {
            saw_oom = true;
            const got = try store.getRelayPayload(secret.public());
            defer allocator.free(got);
            try std.testing.expectEqualSlices(u8, first.relayPayload(), got);
            const z32 = secret.public().toZ32();
            const path = try std.fmt.allocPrint(allocator, "{s}/packets/{s}.pkarr", .{ rel, &z32 });
            defer allocator.free(path);
            const disk = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(discovery.MAX_SIGNED_PACKET_SIZE));
            defer allocator.free(disk);
            try std.testing.expectEqualSlices(u8, first.relayPayload(), disk);
        }
    }
    try std.testing.expect(saw_oom);
}

// What this proves (and only this): the type-level API surface no longer
// declares the removed raw-write seams (`putOwned`, `takeStored`, raw
// `iterator` on PacketStore; the raw `memory` field on ZoneStore), and the
// `builtin.is_test`-gated bypass fixture is still declared. Zig cannot enforce
// field visibility, so this declaration check is one half of the verify-once
// seal; the other half is the runtime ownership rule that production write
// paths go through the verifying `putRelayPayload` / `putVerifiedRelayPayload`
// / `loadAll` and that `commitPut` only accepts the verified `SignedPacket`
// it was prepared from.
test "PacketStore and ZoneStore type declarations omit the removed raw write-seam names" {
    try std.testing.expect(!@hasDecl(discovery.PacketStore, "putOwned"));
    try std.testing.expect(!@hasDecl(discovery.PacketStore, "takeStored"));
    try std.testing.expect(!@hasDecl(discovery.PacketStore, "iterator"));
    try std.testing.expect(!@hasField(ZoneStore, "memory"));
    try std.testing.expect(@hasDecl(discovery.PacketStore, "initBypassingVerificationForTest"));
}

/// Free slots left in a default-growth hash map, from the same formula the
/// stdlib uses for its `available` counter (this test never removes a key, so
/// tombstones do not enter the count).
fn mapFreeSlots(capacity: usize, count: usize) usize {
    const max_load = capacity * std.hash_map.default_max_load_percentage / 100;
    return if (max_load > count) max_load - count else 0;
}

test "ZoneStore two concurrent distinct-key publishes at the growth boundary reserve capacity and both commit" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-store-inflight-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    var store = try ZoneStore.init(allocator, io, rel);
    defer store.deinit();

    // Pre-fill distinct keys until BOTH maps sit at exactly one free slot
    // (the next new-key insert would grow each table). An empty store reports
    // 0 free slots because its tables are unallocated; the first insert
    // allocates them.
    var prefill_count: usize = 0;
    while (true) {
        const free_packets = mapFreeSlots(store.packet_store.packets.capacity(), store.packet_store.packets.count());
        const free_updated = mapFreeSlots(store.updated_at.capacity(), store.updated_at.count());
        try std.testing.expectEqual(free_packets, free_updated);
        if (free_packets == 1) break;
        var seed: [32]u8 = .{0x60} ** 32;
        std.mem.writeInt(u64, seed[0..8], prefill_count + 1, .little);
        const secret = root.SecretKey.fromBytes(seed);
        var packet = try testPacketAt(allocator, secret, 1_000);
        defer packet.deinit(allocator);
        try store.putRelayPayloadAtForTest(secret.public(), packet.relayPayload(), 100 + prefill_count);
        prefill_count += 1;
        try std.testing.expect(prefill_count < 32);
    }

    // Two new distinct keys on different stripes (the per-key stripe locks do
    // not serialize them), neither already stored.
    const secret_a = root.SecretKey.fromBytes(.{0x61} ** 32);
    const pub_a = secret_a.public();
    var secret_b: root.SecretKey = undefined;
    var probe_index: u64 = 0;
    while (true) : (probe_index += 1) {
        var seed: [32]u8 = .{0x62} ** 32;
        std.mem.writeInt(u64, seed[0..8], probe_index, .little);
        const candidate = root.SecretKey.fromBytes(seed);
        if (store.stripeFor(candidate.public()) == store.stripeFor(pub_a)) continue;
        if (store.packet_store.contains(candidate.public())) continue;
        secret_b = candidate;
        break;
    }
    const pub_b = secret_b.public();
    try std.testing.expect(!store.packet_store.contains(pub_a));
    try std.testing.expect(!store.packet_store.contains(pub_b));

    var packet_a = try testPacketAt(allocator, secret_a, 5_000);
    defer packet_a.deinit(allocator);
    var packet_b = try testPacketAt(allocator, secret_b, 5_001);
    defer packet_b.deinit(allocator);

    const PutCtx = struct {
        store: *ZoneStore,
        key: root.PublicKey,
        payload: []const u8,
        stored_at: u64,
        done: *std.atomic.Value(bool),
        err: ?anyerror = null,
        fn run(ctx: *@This()) void {
            ctx.store.putRelayPayloadAtForTest(ctx.key, ctx.payload, ctx.stored_at) catch |e| {
                ctx.err = e;
            };
            ctx.done.store(true, .release);
        }
    };

    // Park publisher A inside `persist` (holding its stripe, one slot already
    // reserved), then re-arm the one-shot gate and park publisher B the same
    // way. Both are in flight at the same time with one free slot per map.
    armPersistGateForTest();
    defer releasePersistGateForTest();

    var done_a = std.atomic.Value(bool).init(false);
    var ctx_a: PutCtx = .{
        .store = &store,
        .key = pub_a,
        .payload = packet_a.relayPayload(),
        .stored_at = 5_000,
        .done = &done_a,
    };
    const thread_a = try std.Thread.spawn(.{}, PutCtx.run, .{&ctx_a});
    var thread_a_joined = false;
    // Error-path-safe teardown: release the gate and join the publishers
    // before the earlier defers (store.deinit, temp-dir cleanup) run.
    defer if (!thread_a_joined) {
        releasePersistGateForTest();
        thread_a.join();
    };
    if (!waitPersistGateReachedForTest(io, 2 * std.time.ns_per_s)) {
        return error.ZoneStorePublishGateNotReached;
    }

    armPersistGateForTest();
    var done_b = std.atomic.Value(bool).init(false);
    var ctx_b: PutCtx = .{
        .store = &store,
        .key = pub_b,
        .payload = packet_b.relayPayload(),
        .stored_at = 5_001,
        .done = &done_b,
    };
    const thread_b = try std.Thread.spawn(.{}, PutCtx.run, .{&ctx_b});
    var thread_b_joined = false;
    defer if (!thread_b_joined) {
        releasePersistGateForTest();
        thread_b.join();
    };
    const both_parked = waitPersistGateReachedForTest(io, 2 * std.time.ns_per_s);

    // When both publishes are past their capacity check, inside disk I/O, and
    // neither has committed, each map must still have a free slot for BOTH
    // in-flight inserts: capacity reserved for one in-flight publish has to be
    // accounted for the next publisher's check. The reviewed tree let both
    // publishers pass against the same single free slot, so the later
    // assume-capacity commit underflowed the table's `available` counter.
    var both_fit = false;
    if (both_parked) {
        const free_packets = mapFreeSlots(store.packet_store.packets.capacity(), store.packet_store.packets.count());
        const free_updated = mapFreeSlots(store.updated_at.capacity(), store.updated_at.count());
        both_fit = free_packets >= 2 and free_updated >= 2;
        if (!both_fit) {
            // Grow both tables under the store mutex before releasing the
            // parked publishers, so the reviewed tree fails this assertion
            // cleanly instead of aborting the shared test binary with an
            // integer-overflow panic inside the second commit.
            store.mutex.lockUncancelable(io);
            defer store.mutex.unlock(io);
            try store.packet_store.packets.ensureUnusedCapacity(2);
            try store.updated_at.ensureUnusedCapacity(2);
        }
    }
    releasePersistGateForTest();
    thread_a.join();
    thread_a_joined = true;
    thread_b.join();
    thread_b_joined = true;
    if (both_parked and !both_fit) return error.InFlightPublishCapacityNotReserved;
    // `both_parked == false` means a publisher was serialized behind the
    // global mutex held across `persist` (the T4-8 lock-progress mutation):
    // the two-in-flight state cannot occur, and the sequential outcome below
    // must still be correct. (Reduced to one line so the base failure above
    // is what the reviewed tree reports.)

    try std.testing.expect(ctx_a.err == null);
    try std.testing.expect(ctx_b.err == null);
    try std.testing.expect(done_a.load(.acquire));
    try std.testing.expect(done_b.load(.acquire));
    try std.testing.expectEqual(@as(u32, @intCast(prefill_count + 2)), store.packet_store.packets.count());
    try std.testing.expectEqual(@as(u32, @intCast(prefill_count + 2)), store.updated_at.count());

    const got_a = try store.getRelayPayload(pub_a);
    defer allocator.free(got_a);
    try std.testing.expectEqualSlices(u8, packet_a.relayPayload(), got_a);
    const got_b = try store.getRelayPayload(pub_b);
    defer allocator.free(got_b);
    try std.testing.expectEqualSlices(u8, packet_b.relayPayload(), got_b);
    try std.testing.expectEqual(@as(u64, 5_000), store.updated_at.get(pub_a.bytes).?);
    try std.testing.expectEqual(@as(u64, 5_001), store.updated_at.get(pub_b.bytes).?);
}
