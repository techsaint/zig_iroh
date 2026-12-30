//! Public Endpoint facade above the product-selected transport engine.
//!
//! The feature set follows iroh's public endpoint surface; the shape is Zig:
//! one `Options` struct with defaults and named-field initialization instead
//! of a chained builder object.

const std = @import("std");
const builtin = @import("builtin");
const key = @import("key.zig");
const addr_mod = @import("addr.zig");
const tls_wrapper = @import("relay/tls_wrapper.zig");
const https_client = @import("https_client.zig");
// Fork-isolation S3: the frozen transport surface + the engine-select factory
// arrive through the per-product DOOR module (`transport`) — the ONE named
// seam `shared` may import. Same declarations the legacy `transport.zig` /
// `transport/factory.zig` re-export; type identity preserved.
const tr = @import("transport");
const factory = @import("transport").factory;
const discovery = @import("root.zig").discovery;
const discovery_connect = @import("root.zig").discovery_connect;
const discovery_product = @import("root.zig").discovery_product;
const discovery_address_lookup = @import("root.zig").discovery_address_lookup;
const discovery_republish = @import("root.zig").discovery_republish;
const product_flags = @import("product_flags.zig");
const discovery_mdns = @import("root.zig").discovery_mdns;
const endpoint_relay = @import("endpoint_relay.zig");
const defaults = @import("defaults.zig");
const net_report_mod = @import("root.zig").net_report;
const portmapper_mod = @import("root.zig").portmapper;
const runtime_alloc = @import("runtime_alloc.zig");
const atomic_u64 = @import("atomic_u64.zig");
const AtomicU64 = atomic_u64.AtomicU64;

const net = std.Io.net;
const EndpointAddr = addr_mod.EndpointAddr;
const TransportAddr = addr_mod.TransportAddr;

/// Test-only (builtin.is_test; compiled out of production): deterministic
/// interleaving seams for the T2-9 proofs. `DialAlpnPause` parks up to two
/// callers at the post-offer per-dial ALPN seam (after the per-dial candidate
/// list is computed, before any engine dial); `StateMutationPause` parks one
/// caller inside `addExternalAddr` between the membership scan and the append.
/// Both compile to nothing in release products (L4 `test_hooks_enabled`
/// pattern). Disclosed in RESULT.md / FIXROUND-1.md.
const test_hooks_enabled = builtin.is_test;
pub const DialAlpnPause = if (test_hooks_enabled) struct {
    pub const max_slots = 2;
    var spin: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
    var armed_mask: u32 = 0;
    var entered_bits: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
    var released_bits: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
    /// FR1 R5: public `connectWithOpts` calls currently in flight (entered the
    /// facade dial path, not yet returned) and their observed peak. Proves the
    /// concurrent-offer test really overlaps the public calls on both engines.
    var inflight: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
    var max_inflight: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);

    fn lock() void {
        while (spin.cmpxchgWeak(0, 1, .acq_rel, .acquire) != null) std.atomic.spinLoopHint();
    }
    fn unlock() void {
        spin.store(0, .release);
    }

    pub fn reset() void {
        lock();
        armed_mask = 0;
        entered_bits.store(0, .release);
        released_bits.store(0, .release);
        max_inflight.store(0, .release);
        unlock();
    }

    pub fn enter() void {
        const now = inflight.fetchAdd(1, .acq_rel) + 1;
        var cur = max_inflight.load(.acquire);
        while (now > cur) {
            if (max_inflight.cmpxchgWeak(cur, now, .acq_rel, .acquire)) |actual| {
                cur = actual;
            } else break;
        }
    }

    pub fn leave() void {
        _ = inflight.fetchSub(1, .release);
    }

    pub fn maxInFlight() u32 {
        return max_inflight.load(.acquire);
    }

    /// Arm a pause slot. The next caller to reach `hit()` claims the lowest
    /// armed slot and parks until `release(slot)` runs.
    pub fn arm(slot: usize) void {
        std.debug.assert(slot < max_slots);
        const bit = @as(u32, 1) << @intCast(slot);
        lock();
        armed_mask |= bit;
        _ = entered_bits.fetchAnd(~bit, .acq_rel);
        _ = released_bits.fetchAnd(~bit, .acq_rel);
        unlock();
    }

    pub fn release(slot: usize) void {
        std.debug.assert(slot < max_slots);
        _ = released_bits.fetchOr(@as(u32, 1) << @intCast(slot), .acq_rel);
    }

    pub fn entered(slot: usize) bool {
        return (entered_bits.load(.acquire) & (@as(u32, 1) << @intCast(slot))) != 0;
    }

    fn hit() void {
        lock();
        if (armed_mask == 0) {
            unlock();
            return;
        }
        const slot: usize = @intCast(@ctz(armed_mask));
        const bit = @as(u32, 1) << @intCast(slot);
        armed_mask &= armed_mask - 1;
        unlock();
        _ = entered_bits.fetchOr(bit, .acq_rel);
        var spins: usize = 0;
        while ((released_bits.load(.acquire) & bit) == 0) {
            spins += 1;
            if ((spins & 0xff) == 0) std.Thread.yield() catch {};
            std.atomic.spinLoopHint();
        }
    }
} else struct {};

pub const StateMutationPause = if (test_hooks_enabled) struct {
    var spin: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
    var armed: bool = false;
    var claimed: bool = false;
    var entered_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
    var released_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

    fn lock() void {
        while (spin.cmpxchgWeak(0, 1, .acq_rel, .acquire) != null) std.atomic.spinLoopHint();
    }
    fn unlock() void {
        spin.store(0, .release);
    }

    pub fn reset() void {
        lock();
        armed = false;
        claimed = false;
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        unlock();
    }

    /// Arm the one-shot pause: the first caller to reach `hit()` parks until
    /// `release()`; later callers pass straight through.
    pub fn arm() void {
        lock();
        armed = true;
        claimed = false;
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        unlock();
    }

    pub fn release() void {
        released_flag.store(true, .release);
    }

    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }

    fn hit() void {
        lock();
        if (!armed or claimed) {
            unlock();
            return;
        }
        claimed = true;
        armed = false;
        unlock();
        entered_flag.store(true, .release);
        var spins: usize = 0;
        while (!released_flag.load(.acquire)) {
            spins += 1;
            if ((spins & 0xff) == 0) std.Thread.yield() catch {};
            std.atomic.spinLoopHint();
        }
    }
} else struct {};

/// Test-only (builtin.is_test; compiled out of production): deterministic
/// seams for the L6 FR1 R2 pin proof and FR1 R3 online proof. One
/// parameterized one-shot gate (FR3 nit: replaces the two near-identical
/// pause structs): `arm()` makes the first `hit()` park until `release()`;
/// distinct instantiations have independent statics (the tag field keeps
/// the types distinct). `ConnectionPinPause` additionally records the
/// destroyed endpoint address so a pin-less mutant fails closed.
fn TestPause(comptime Tag: type) type {
    return if (test_hooks_enabled) struct {
        tag: Tag = .{},
        var spin: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
        var armed_flag: bool = false;
        var entered_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
        var released_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
        var destroyed_addr: std.atomic.Value(usize) = std.atomic.Value(usize).init(0);

        fn lock() void {
            while (spin.cmpxchgWeak(0, 1, .acq_rel, .acquire) != null) std.atomic.spinLoopHint();
        }
        fn unlock() void {
            spin.store(0, .release);
        }
        pub fn reset() void {
            lock();
            armed_flag = false;
            entered_flag.store(false, .release);
            // As in `SendThreadPause.reset`: a thread that is still parked must
            // never lose its release (`arm` takes it back for the next round).
            released_flag.store(true, .release);
            destroyed_addr.store(0, .release);
            unlock();
        }
        pub fn arm() void {
            lock();
            armed_flag = true;
            entered_flag.store(false, .release);
            released_flag.store(false, .release);
            destroyed_addr.store(0, .release);
            unlock();
        }
        pub fn entered() bool {
            return entered_flag.load(.acquire);
        }
        pub fn release() void {
            released_flag.store(true, .release);
        }
        pub fn noteEndpointDestroyed(addr: usize) void {
            destroyed_addr.store(addr, .release);
        }
        pub fn wasDestroyedDuring(addr: usize) bool {
            return destroyed_addr.load(.acquire) == addr;
        }
        /// Parks the first caller after `arm()` until `release()`; returns
        /// true only for that caller. Callers that ignore the result still
        /// park (the R3 online seam).
        fn hit() bool {
            lock();
            if (!armed_flag) {
                unlock();
                return false;
            }
            armed_flag = false;
            unlock();
            entered_flag.store(true, .release);
            var spins: usize = 0;
            while (!released_flag.load(.acquire)) {
                spins += 1;
                if ((spins & 0xff) == 0) std.Thread.yield() catch {};
                std.atomic.spinLoopHint();
            }
            return true;
        }
    } else struct {};
}

/// FR1 R2 pin proof seam (see `TestPause`).
pub const ConnectionPinPause = TestPause(struct { pin: u8 = 0 });
/// FR1 R3 online-attach proof seam (see `TestPause`).
pub const OnlineAttachPause = TestPause(struct { online: u8 = 0 });

/// Test-only (builtin.is_test; compiled out of production): parks the
/// first facade close() inside its close sequence so a test can hold a
/// fixed point while a second close()/deinit() races it (R6 test 6).
pub const Fr3CloseGate = if (test_hooks_enabled) struct {
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    fn park(self: *Fr3CloseGate) void {
        self.entered.store(true, .release);
        var spins: usize = 0;
        while (!self.release.load(.acquire)) {
            spins += 1;
            if ((spins & 0xff) == 0) std.Thread.yield() catch {};
            std.atomic.spinLoopHint();
        }
    }
} else struct {};

pub const RelayMode = endpoint_relay.RelayMode;
pub const defaults_mod = defaults;

pub const max_alpns = 8;
pub const max_alpn_len = 64;
pub const max_proxy_url_len = 256;
pub const default_alpn: [:0]const u8 = "iroh-interop-test";
pub const default_alpns: []const []const u8 = &.{default_alpn};

pub const DatagramError = factory.DatagramError;

pub const ConnectOptions = struct {
    /// Public guard matching the upstream observable behavior, expressed as a
    /// plain option instead of a separate Rust future/Connecting state.
    reject_self_connect: bool = true,
    /// For `connectWithOpts`, false rejects a caller-supplied direct IP. For
    /// `connectByIdWithOpts`, false rejects a resolver-returned direct IP
    /// before dialing so relay-only rows cannot pass through direct fallback.
    allow_direct_addresses: bool = true,
    /// Additional ALPNs offered in the same ClientHello as `alpn` (accept-side
    /// preference picks among the intersection). Each must already be in the
    /// endpoint's configured ALPN set (via `Options.alpns` / `setAlpns`).
    /// Empty = offer only the primary (default).
    alpn_fallback: []const []const u8 = &.{},
    /// Opt in to 0-RTT early data on this dial (noq+zigtls only). When true and
    /// a 0-RTT-capable resumption ticket is cached for the peer, the dial may
    /// return a connection with early write keys live before the handshake
    /// completes. Default false — never offers early data without explicit opt-in.
    enable_0rtt: bool = false,
};

pub const DnsResolver = enum {
    system,
    custom,
};

/// Endpoint home-relay / pkarr TLS trust selection. The type is owned by
/// `relay/tls_wrapper.zig`: production variants are system roots or an
/// explicit caller-supplied anchor (PEM path or DER bundle); there is no
/// boolean skip-verify. Test-build-only fixture policies live on the same
/// type under `builtin.is_test`. X.509 FR4: the explicit build-time test-utils
/// option (`-Dtest_utils=true`, default off; upstream iroh `test-utils`
/// parity) is the one exception — only that build compiles the
/// `insecure_skip_verify` variant; default/release builds have no skip path.
pub const CaTlsConfig = tls_wrapper.CaTlsConfig;

pub const EndpointMetrics = struct {
    engine: factory.Engine,
    connect_attempts: u64 = 0,
    connect_successes: u64 = 0,
    accept_successes: u64 = 0,
    datagrams_sent: u64 = 0,
    datagrams_received: u64 = 0,
};

const MetricsCounters = struct {
    // Portable 64-bit atomics (atomic_u64.AtomicU64: native on 64-bit,
    // spinlock-backed on 32-bit targets where @atomicRmw rejects u64).
    connect_attempts: AtomicU64 = AtomicU64.init(0),
    connect_successes: AtomicU64 = AtomicU64.init(0),
    accept_successes: AtomicU64 = AtomicU64.init(0),
    datagrams_sent: AtomicU64 = AtomicU64.init(0),
    datagrams_received: AtomicU64 = AtomicU64.init(0),
};

/// FR3 R7: endpoint lifetime slots. A `Connection` carries the address of its
/// endpoint's slot plus the slot generation; a pin is atomic fetch-adds on
/// that one word (no process-wide lock, no search, no fixed endpoint count).
/// Slots are allocated from a mutex-guarded free list and NEVER freed, only
/// reused with a bumped generation, so a stale `Connection` can always read
/// its slot safely. Word layout (one AtomicU64): bit 63 closing, bits 21-62
/// generation, bits 0-20 in-use count (2M+ concurrent pins; overflow fails
/// closed). `deinit` sets closing, then waits for the count to reach zero
/// before freeing endpoint storage.
pub const LifetimeSlot = struct {
    word: AtomicU64 = AtomicU64.init(0),
    next: ?*LifetimeSlot = null,

    const word_closing_bit: u64 = @as(u64, 1) << 63;
    const word_gen_shift: u6 = 21;
    const word_gen_mask: u64 = ((@as(u64, 1) << 42) - 1) << word_gen_shift;
    const word_count_mask: u64 = (@as(u64, 1) << word_gen_shift) - 1;

    fn pack(gen: u64, closing: bool, count: u64) u64 {
        return ((gen << word_gen_shift) & word_gen_mask) |
            @as(u64, @intFromBool(closing)) * word_closing_bit |
            (count & word_count_mask);
    }
    fn generationOf(word: u64) u64 {
        return (word & word_gen_mask) >> word_gen_shift;
    }
    fn isClosing(word: u64) bool {
        return word & word_closing_bit != 0;
    }
    fn countOf(word: u64) u64 {
        return word & word_count_mask;
    }
};

/// Free list for lifetime slots (R7). Mutex-guarded intrusive list; slots
/// themselves are never freed, so growth is bounded by concurrent endpoint
/// count.
const LifetimeSlotPool = struct {
    var mutex: std.Io.Mutex = .init;
    var free_list: ?*LifetimeSlot = null;

    fn alloc(io: std.Io) !*LifetimeSlot {
        mutex.lockUncancelable(io);
        defer mutex.unlock(io);
        if (free_list) |slot| {
            free_list = slot.next;
            slot.next = null;
            // Bump generation for reuse; clear closing/count.
            const old = slot.word.load(.acquire);
            const gen = (LifetimeSlot.generationOf(old) + 1) & ((@as(u64, 1) << 42) - 1);
            slot.word.store(LifetimeSlot.pack(gen, false, 0), .release);
            return slot;
        }
        const slot = try std.heap.c_allocator.create(LifetimeSlot);
        slot.word.store(LifetimeSlot.pack(1, false, 0), .release);
        return slot;
    }

    fn release(io: std.Io, slot: *LifetimeSlot) void {
        mutex.lockUncancelable(io);
        defer mutex.unlock(io);
        slot.next = free_list;
        free_list = slot;
    }
};

fn slotAcquire(slot: *LifetimeSlot, generation: u64) bool {
    while (true) {
        const cur = slot.word.load(.acquire);
        if (LifetimeSlot.generationOf(cur) != generation) return false;
        if (LifetimeSlot.isClosing(cur)) return false;
        const count = LifetimeSlot.countOf(cur);
        if (count >= LifetimeSlot.word_count_mask) return false;
        const next = cur +% 1;
        if (slot.word.cmpxchgWeak(cur, next, .acq_rel, .acquire) == null) return true;
    }
}

fn slotRelease(slot: *LifetimeSlot) void {
    while (true) {
        const cur = slot.word.load(.acquire);
        const count = LifetimeSlot.countOf(cur);
        if (count == 0) return;
        const next = cur -% 1;
        if (slot.word.cmpxchgWeak(cur, next, .acq_rel, .acquire) == null) return;
    }
}

fn slotMarkClosing(slot: *LifetimeSlot) void {
    while (true) {
        const cur = slot.word.load(.acquire);
        if (cur & LifetimeSlot.word_closing_bit != 0) return;
        if (slot.word.cmpxchgWeak(cur, cur | LifetimeSlot.word_closing_bit, .acq_rel, .acquire) == null) return;
    }
}

fn slotDrain(io: std.Io, slot: *LifetimeSlot) void {
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    var warned = false;
    while (true) {
        const word = slot.word.load(.acquire);
        const count = LifetimeSlot.countOf(word);
        if (count == 0) return;
        const now_ns = std.Io.Clock.now(.awake, io).nanoseconds;
        if (!warned and now_ns - started_ns >= 3 * std.time.ns_per_s) {
            warned = true;
            std.log.scoped(.iroh_endpoint).warn(
                "endpoint teardown drain still waiting after {d} ms; {d} pinned operation(s) still in flight",
                .{ @divTrunc(now_ns - started_ns, std.time.ns_per_ms), count },
            );
        }
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
}

/// A held endpoint pin (FR1 R2; FR3 R7 slot form). The endpoint storage is
/// guaranteed alive until `release()`; `Connection.pinEndpoint` returns one
/// and the holder releases it before returning. `Endpoint.deinit` drains the slot before engine
/// quiescence and storage free.
pub const OperationPin = struct {
    endpoint: *Endpoint,
    slot: *LifetimeSlot,

    pub fn release(self: OperationPin) void {
        slotRelease(self.slot);
    }
};

pub const HomeRelayState = endpoint_relay.HomeRelayState;

pub const HomeRelayStatus = struct {
    mode: RelayMode,
    url: ?[]const u8,
    state: HomeRelayState,
    last_error: ?anyerror = null,
};

pub const AddressSnapshot = struct {
    endpoint_addr: EndpointAddr,
    version: u64,

    pub fn deinit(self: *AddressSnapshot, allocator: std.mem.Allocator) void {
        self.endpoint_addr.deinit(allocator);
        self.* = undefined;
    }
};

/// Blocking change feed over the endpoint address set (upstream
/// `Endpoint::watch_addr` watcher semantics): `get()` snapshots the current
/// `EndpointAddr`; `updated()` parks the caller until the address set differs
/// from the version of the last snapshot this watcher returned (home relay
/// learned or lost, external addresses added/removed), then returns the new
/// snapshot. Endpoint close terminates the feed with `error.EndpointClosed`.
pub const AddressWatcher = struct {
    ep: *Endpoint,
    version: u64,

    /// Finish with the watcher (stop calling `get`/`updated`) before
    /// `Endpoint.deinit` (R8): a parked `updated` racing deinit is a caller
    /// error at this layer.
    /// Current address snapshot; advances the watcher's version marker.
    pub fn get(self: *AddressWatcher) !AddressSnapshot {
        const snap = try self.ep.addressSnapshot();
        self.version = snap.version;
        return snap;
    }

    /// Block until the address set differs from the last snapshot this
    /// watcher returned, then return the new snapshot.
    pub fn updated(self: *AddressWatcher) !AddressSnapshot {
        const io_inst = self.ep.io_inst;
        self.ep.state_mu.lockUncancelable(io_inst);
        while (self.ep.address_version == self.version and !self.ep.closed_state) {
            self.ep.state_cond.waitUncancelable(io_inst, &self.ep.state_mu);
        }
        const terminated = self.ep.closed_state;
        self.ep.state_mu.unlock(io_inst);
        if (terminated) return error.EndpointClosed;
        return self.get();
    }
};

const max_ca_tls_pem_path_len = 1024;

const RuntimeConfig = struct {
    dns_resolver: ?DnsResolver = null,
    proxy_from_env: bool = false,
    proxy_url_set: bool = false,
    proxy_url_storage: [max_proxy_url_len]u8 = undefined,
    proxy_url_len: usize = 0,
    ca_tls_config: ?CaTlsConfig = null,
    /// Owned copy of the explicit anchor PEM path (the caller's slice need
    /// not outlive `Endpoint.init`).
    ca_tls_pem_storage: [max_ca_tls_pem_path_len]u8 = undefined,
    ca_tls_pem_len: usize = 0,

    fn init(options: EndpointOptions) !RuntimeConfig {
        var config: RuntimeConfig = .{
            .dns_resolver = options.dns_resolver,
            .proxy_from_env = options.proxy_from_env,
            .ca_tls_config = options.ca_tls_config,
        };
        if (options.ca_tls_config) |cfg| {
            // The test-utils skip variant (compiled only with -Dtest_utils=true)
            // and the test-only plaintext/fixture policies carry no anchor path.
            const pem_path: ?[]const u8 = if (comptime builtin.is_test) switch (cfg) {
                .pem_path => |p| p,
                .fixture_pem_plaintext_for_test => |p| p,
                else => null,
            } else switch (cfg) {
                .pem_path => |p| p,
                else => null,
            };
            if (pem_path) |p| {
                if (p.len > config.ca_tls_pem_storage.len) return error.InvalidCaTlsAnchorPath;
                @memcpy(config.ca_tls_pem_storage[0..p.len], p);
                config.ca_tls_pem_len = p.len;
            }
        }
        if (options.proxy_url) |url| {
            try config.copyProxyUrl(url);
        } else if (options.proxy_from_env) {
            const env_names = [_][*:0]const u8{ "HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy" };
            inline for (env_names) |name| {
                if (std.c.getenv(name)) |ptr| {
                    try config.copyProxyUrl(std.mem.span(ptr));
                    break;
                }
            }
        }
        return config;
    }

    fn copyProxyUrl(self: *RuntimeConfig, value: []const u8) !void {
        if (value.len > self.proxy_url_storage.len) return error.InvalidProxyUrl;
        @memcpy(self.proxy_url_storage[0..value.len], value);
        self.proxy_url_len = value.len;
        self.proxy_url_set = true;
    }

    fn proxyUrl(self: *const RuntimeConfig) ?[]const u8 {
        if (!self.proxy_url_set) return null;
        return self.proxy_url_storage[0..self.proxy_url_len];
    }

    /// Effective trust selection: the stored PEM path slice points at this
    /// RuntimeConfig's owned storage. `insecure_skip_verify` (test-utils
    /// builds only) passes through unchanged; every other variant is mapped
    /// through the test/prod table below.
    fn caTlsConfig(self: *const RuntimeConfig) CaTlsConfig {
        const cfg = self.ca_tls_config orelse return .system_roots;
        if (comptime product_flags.test_utils) {
            switch (cfg) {
                .insecure_skip_verify => return .insecure_skip_verify,
                else => {},
            }
        }
        return if (comptime builtin.is_test) self.caTlsConfigForTest(cfg) else self.caTlsConfigProd(cfg);
    }

    fn caTlsConfigProd(self: *const RuntimeConfig, cfg: CaTlsConfig) CaTlsConfig {
        return switch (cfg) {
            .pem_path => .{ .pem_path = self.ca_tls_pem_storage[0..self.ca_tls_pem_len] },
            else => cfg,
        };
    }

    fn caTlsConfigForTest(self: *const RuntimeConfig, cfg: CaTlsConfig) CaTlsConfig {
        return switch (cfg) {
            .pem_path => .{ .pem_path = self.ca_tls_pem_storage[0..self.ca_tls_pem_len] },
            .fixture_pem_plaintext_for_test => .{
                .fixture_pem_plaintext_for_test = self.ca_tls_pem_storage[0..self.ca_tls_pem_len],
            },
            else => cfg,
        };
    }
};

/// Endpoint-aware address-lookup provider factory (upstream iroh builder-passed
/// discovery services, e.g. `Endpoint::builder().address_lookup(...)`): the
/// builder is invoked with the constructed `*Endpoint` during `Endpoint.init`,
/// so providers that need the endpoint's own identity (mDNS self-exclusion,
/// DHT key reuse) can read it before their resolver joins the registry.
pub const AddressLookupBuilder = struct {
    context: *anyopaque,
    buildFn: *const fn (context: *anyopaque, ep: *Endpoint) anyerror!discovery_address_lookup.AddressLookup,

    pub fn build(self: AddressLookupBuilder, ep: *Endpoint) !discovery_address_lookup.AddressLookup {
        return self.buildFn(self.context, ep);
    }
};

pub const EndpointOptions = struct {
    engine: factory.Engine = factory.productEngine(),
    secret_key: ?key.SecretKey = null,
    bind_address: net.IpAddress = .{ .ip4 = .loopback(0) },
    /// Peer-authentication policy (L6 T1-3 / FR1 R1; FR3 R10 default flip).
    /// `expected_peer` pins the peer identity: inbound handshakes must present
    /// this key and outbound dials to any other NodeId fail with
    /// `error.ExpectedPeerMismatch` — a pin wins whatever
    /// `accept_unknown_peer` says. `accept_unknown_peer` defaults to TRUE
    /// (FR3 R10, like upstream): any peer that proves its key is accepted
    /// unless told otherwise. Set it false to refuse unpinned keys
    /// (picoquic at the RPK verifier; noq before `Connection.create`).
    /// Forwarded to the engine at construction; immutable afterwards
    /// (inspectable as `Endpoint.expected_peer` /
    /// `Endpoint.accept_unknown_peer`).
    expected_peer: ?key.NodeId = null,
    accept_unknown_peer: bool = true,
    tls_backend: factory.TlsBackend = factory.productTlsBackend(),
    congestion_kind: factory.CongestionKind = .cubic,
    alpns: []const []const u8 = default_alpns,
    /// Optional caller-owned concrete discovery client for `connectById*`.
    /// Type is product-selected (`DiscoveryClient` when `has_discovery`); there
    /// is no runtime `*anyopaque` resolver vtable. Single-source sugar:
    /// registered into the endpoint's address-lookup registry ahead of
    /// `address_lookup_services`.
    discovery_client: ?*const discovery_product.ProductDiscovery = null,
    /// Multi-source discovery composition (upstream `AddressLookupServices`):
    /// every provider listed here is registered at construction and lookups
    /// merge (union of addresses) across all sources. Providers may also be
    /// added/cleared at runtime via `Endpoint.addAddressLookupService` /
    /// `Endpoint.clearAddressLookupServices`.
    address_lookup_services: []const discovery_address_lookup.AddressLookup = &.{},
    /// Endpoint-aware provider factories: invoked with the constructed
    /// `*Endpoint` during init (after the transport exists), each returned
    /// provider is registered into the address-lookup registry behind
    /// `discovery_client` + `address_lookup_services`.
    address_lookup_builders: []const AddressLookupBuilder = &.{},
    dns_resolver: ?DnsResolver = null,
    proxy_url: ?[]const u8 = null,
    proxy_from_env: bool = false,
    ca_tls_config: ?CaTlsConfig = null,
    /// Home-relay policy. `.custom` requires `home_relay_url`. `.default` /
    /// `.staging` resolve from `defaults.{prod,staging}`. All relay modes
    /// other than `.disabled` need an engine that can attach a relay client.
    relay_mode: RelayMode = .disabled,
    home_relay_url: ?[]const u8 = null,
    /// Test-only (builtin.is_test; compiled out of production): relay redial
    /// timing (attempt deadline, idle ping, pong limits, backoff). The
    /// defaults are the policy; tests shorten them by option. Production
    /// builds have no such option and use the policy's own defaults (S6).
    relay_redial: if (test_hooks_enabled) endpoint_relay.RelayRedialOptions else void =
        if (test_hooks_enabled) .{} else {},
    /// Optional pkarr HTTP base (`…/pkarr`). When set (or when mode is
    /// `.default`/`.staging` and `publish_on_online` is true), `online()`
    /// publishes the home relay plus any advertised external addresses as an
    /// `EndpointInfo` after the home relay connects.
    /// Local tests pass a loopback pkarr base; production uses n0 defaults.
    pkarr_relay_url: ?[]const u8 = null,
    /// Publish home-relay address via pkarr after a successful online().
    /// Default true — matches upstream PkarrPublisher-on-online. Set false
    /// to connect the home relay without publishing (e.g. pure transport tests).
    publish_on_online: bool = true,
    /// Relay publication controls (upstream `PkarrPublisherBuilder` knobs).
    /// TTL of the TXT records inside the published pkarr signed packet
    /// (upstream `ttl`, default `DEFAULT_PKARR_TTL` = 30). Observable on the
    /// wire: the DNS reply embedded in the signed packet carries this TTL.
    pkarr_ttl: u32 = discovery.DEFAULT_TTL,
    /// Background republish interval in ms (upstream `republish_interval`,
    /// default `DEFAULT_REPUBLISH_INTERVAL` = 5 minutes): the record is
    /// re-announced on this interval even when unchanged.
    pkarr_republish_interval_ms: u64 = discovery_republish.DEFAULT_REPUBLISH_INTERVAL_MS,
    /// Which addresses enter the published record (upstream `addr_filter`).
    /// Default `.relay_only` matches iroh's publisher default: advertise only
    /// the home relay so IPs are not leaked to the pkarr relay; `.unfiltered`
    /// also publishes the operator-added external addresses.
    pkarr_address_filter: discovery.PublishAddressFilter = .relay_only,
    /// NAT port-mapping (upstream `portmapper_config`): when true, online()
    /// probes the configured/env gateway with ALL mapping protocols iroh
    /// implements (NAT-PMP, PCP, UPnP), maps with the best that answers
    /// (preference PCP, then NAT-PMP, then UPnP), publishes the learned
    /// external address, and maintains the mapping (renew at half lifetime,
    /// delete on close). Best-effort: probe failures never fail online();
    /// inspect `portmapperLastError()`.
    portmapper: bool = false,
    /// NAT-PMP/PCP gateway IPv4 literal; falls back to the
    /// IROH_PORTMAPPER_GATEWAY environment variable when null.
    portmapper_gateway: ?[]const u8 = null,
    /// UPnP SSDP discovery target ("ip" or "ip:port"); null → the standard
    /// 239.255.255.250:1900 multicast. The hermetic test seam (loopback
    /// gateways) — production leaves it null.
    portmapper_upnp_target: ?[]const u8 = null,
    /// Shrink the portmapper probe/map timeouts (ms); 0 → module defaults
    /// (500ms PCP/NAT-PMP, 1s UPnP discovery/delete, 3s UPnP mapping).
    /// Test knob for fast hermetic gates.
    portmapper_probe_timeout_ms: u64 = 0,
    /// Enable 0-RTT early data on this endpoint (noq+zigtls only). Server
    /// acceptance stays fail-closed on the replay filter; client dials still
    /// require `ConnectOptions.enable_0rtt` to offer early data.
    zero_rtt: bool = false,
    /// iroh-actor-style background pump (noq engine). ON by default: product
    /// endpoints drive send/receive/timers continuously in a background task,
    /// independent of caller stream operations — matching iroh's tokio-driven
    /// quinn endpoint driver (the picoquic engine is already a spawned
    /// single-owner actor loop, so this is a no-op there). Deterministic
    /// harnesses that need the inline-only pump set this false.
    background_pump: bool = true,
    /// S2b: multipath runtime opt-in (noq only; default OFF). The
    /// `-Dnoq_multipath` build flag is a hard ceiling over it: a flags-off
    /// build cannot enable multipath even with this true. The picoquic
    /// branch ignores it; picoquic behavior stays unchanged.
    enable_multipath: bool = false,
};

/// Compatibility symbol for callers scanning for iroh's public `Builder`.
/// In Zig this is deliberately the same defaulted-options value, not a chained
/// builder workaround.
pub const Options = EndpointOptions;
pub const Builder = EndpointOptions;

pub const Endpoint = struct {
    allocator: std.mem.Allocator,
    io_inst: std.Io,
    inner: factory.AnyEndpoint,
    config: RuntimeConfig,
    discovery_client: ?*const discovery_product.ProductDiscovery,
    /// Composable address-lookup registry used by `connectById` (upstream
    /// `AddressLookupServices`): seeded from `options.discovery_client` +
    /// `options.address_lookup_services` (+ builders), runtime-mutable via
    /// `addAddressLookupService` / `clearAddressLookupServices`.
    address_lookup: discovery_connect.AddressLookupServices,
    /// Endpoint-owned adapter that registers `discovery_client` into the
    /// address-lookup registry as its first (tie-winning) provider. Owned
    /// here so the registry's borrowed context stays valid for the
    /// endpoint's lifetime.
    discovery_lookup: ?discovery_address_lookup.PkarrLookup,
    alpn_storage: [max_alpns][max_alpn_len:0]u8,
    alpn_lens: [max_alpns]usize,
    alpn_z: [max_alpns][:0]const u8,
    alpn_slices: [max_alpns][]const u8,
    alpn_count: usize,
    /// Immutable construction inputs / identity (never mutated after init).
    engine: factory.Engine,
    expected_peer: ?key.NodeId,
    accept_unknown_peer: bool,
    /// FR3 R7 lifetime slot + generation (T2-10 lineage); immutable after
    /// init publishes them. The slot outlives this endpoint (never freed).
    lifetime_slot: *LifetimeSlot,
    lifetime_generation: u64,
    /// Atomic facade counters (T2-9): each metric is an independent
    /// `fetchAdd` (no lost updates, no torn reads); `metrics()` loads them.
    metrics_state: MetricsCounters,
    secret_key: key.SecretKey,
    relay_mode: RelayMode,
    relay_redial: endpoint_relay.RelayRedialOptions,
    home_relay_url_storage: ?[]u8,
    pkarr_relay_url_storage: ?[]u8,
    publish_on_online: bool,
    /// Relay publication controls (upstream `PkarrPublisherBuilder` knobs).
    pkarr_ttl: u32,
    pkarr_republish_interval_ms: u64,
    pkarr_address_filter: discovery.PublishAddressFilter,
    portmapper_enabled: bool,
    portmapper_gateway_storage: ?[]u8,
    portmapper_upnp_target_storage: ?[]u8,
    portmapper_probe_timeout_ms: u64,
    port_mapping_state: ?TransportAddr,
    portmapper_probe_error: ?anyerror,
    /// Mapping lifecycle client (allocated on the first successful acquire;
    /// torn down idempotently in close/deinit).
    portmapper_client: ?*portmapper_mod.Client,
    home_relay: ?*endpoint_relay.HomeRelay,
    home_relay_last_error: ?anyerror,
    /// Public relay state (under `state_mu`): idle/never online is
    /// `disconnected`; an attempt is `connecting`; a usable current session is
    /// `connected`; a failed pass waiting in backoff is `failed`.
    relay_state: HomeRelayState = .disconnected,
    /// True once the stable relay handle was handed to the engine.
    relay_attached: bool = false,
    /// Monotonic relay-status version for `watchHomeRelayStatus()`; bumped on
    /// every state/last-error transition (including a reconnect to the same
    /// URL, so a waiter notices it).
    relay_status_version: u64 = 0,
    /// FR1 R3: relays already attached to the engine that lost the
    /// `online()`-vs-`close()` race. Both engines keep their relay client
    /// until their own deinit, so these are released only after
    /// `inner.deinit()` quiescence in `deinit()`. Intrusive list via
    /// `HomeRelay.retired_next` (no allocation). Under `state_mu`.
    retired_relays: ?*endpoint_relay.HomeRelay,
    online_state: bool,
    published_on_online: bool,
    closed_state: bool,
    /// R6: first close() in flight (under state_mu). Later callers wait on
    /// state_cond until the first clears it — two-phase close.
    close_in_progress: bool = false,
    /// Test-only gate: parks the first closer inside its close sequence
    /// (after closed_state, before beginClose) via Fr3CloseGate. Compiled
    /// out of release products (test_hooks_enabled field type).
    fr3_close_gate: if (test_hooks_enabled) ?*Fr3CloseGate else void = if (test_hooks_enabled) null else {},
    address_version: u64,
    external_addrs: std.ArrayList(TransportAddr),
    /// Runtime relay set (upstream relay map): owned canonical URL strings,
    /// seeded from the relay mode's static map and mutated by
    /// addRelay/removeRelay after construction.
    relay_urls: std.ArrayList([]u8),
    remote_infos: std.AutoHashMap([32]u8, discovery.EndpointInfo),
    /// Background pkarr republish lifecycle (wired from `publishHomeRelay`).
    /// Null until the first successful online publish; stopped in close/deinit.
    pkarr_republish: ?*discovery_republish.BackgroundRepublishTask,
    /// THE endpoint state lock (T2-9). Ownership table:
    /// - under `state_mu`: `closed_state`, `online_state`, `address_version`,
    ///   `home_relay`, `retired_relays`, `home_relay_last_error`,
    ///   `home_relay_url_storage`,
    ///   `published_on_online`, `pkarr_republish`, `portmapper_client`,
    ///   `port_mapping_state`, `portmapper_probe_error`, the `alpn_*` set,
    ///   `external_addrs`, `relay_urls`, `remote_infos`, `address_lookup`.
    /// - atomic (no lock): `metrics_state` counters.
    /// - immutable after init: `allocator`, `io_inst`, `config`, `inner`,
    ///   `secret_key`, `relay_mode`, `expected_peer`, `accept_unknown_peer`,
    ///   `lifetime_generation`, the pkarr/portmapper option strings.
    /// - engine-owned (engine synchronizes internally): connection/stream
    ///   state behind `inner`.
    /// - lifetime pin (FR1 R2; FR3 R7 slot form): the endpoint's
    ///   `LifetimeSlot` word holds closing/generation/count; every
    ///   `Connection` operation holds a pin (atomic slot ops, scoped
    ///   release) and `deinit` drains the slot before engine quiescence and
    ///   free. Every pinned operation ends once `close()` has run:
    ///   * `openBi` / `acceptBi` / `openUni` / `acceptUni`: noq stream
    ///     open/accept parks in <= 1 ms slices and revalidates the conn entry;
    ///     `closeAllConnections` reclaims the entry → `ConnectionLost`. pico
    ///     open is a bounded loop command; accept_bi/accept_uni are cnx-bound
    ///     waiters completed `ConnectionLost` by `closeConnImpl`'s
    ///     `sweepCnxWaiters`.
    ///   * `remoteNodeId` / `alpn` / `remoteAddress` / `selectedPath` /
    ///     `stats` / `maxDatagramSize` / `io`: bounded engine state
    ///     reads/commands under the engine lock; never wait on the network.
    ///   * `close` / `closeDefault`: bounded close command (queues
    ///     CONNECTION_CLOSE; pump/loop flushes it).
    ///   * `sendDatagram`: bounded engine send + pump slice; returns
    ///     WriteFailed/ConnectionLost once the conn is closed.
    ///   * `readDatagram` (noq only; pico returns `DatagramUnsupported`):
    ///     parks in <= 1 ms slices with the pump lock released and
    ///     revalidates the conn entry, so `close()` ends it promptly.
    ///   The C API needs no pins of its own: every exported call and every
    ///   child box holds the endpoint box through its lifetime count
    ///   (`c_api.zig`, R1), so `Endpoint.deinit` cannot run before they are
    ///   done, and `close()` ends their stream waits with an error.
    ///   If the drain is still waiting after 3 s it logs the held count
    ///   once and keeps waiting.
    /// Critical sections are short and never span dial/relay/network I/O or a
    /// thread join. Documented exception: `setAlpns` holds `state_mu` across
    /// the engine `setAlpns` round-trip so the engine and facade ALPN sets
    /// change as one ordered transition; that call is a bounded engine command
    /// (pico loop command / noq pump lock), never network I/O or a join, and
    /// no engine path takes `state_mu`. Lock order: `state_mu` ->
    /// `portmapper.Client.mu` (leaf) / engine pump lock (leaf). `close()` from
    /// any thread wakes `waitClosed()` waiters and every published address-set
    /// change wakes parked `AddressWatcher.updated()` callers.
    state_mu: std.Io.Mutex,
    state_cond: std.Io.Condition,
    /// Fault B: serializes whole `online()` calls. Held for the entire
    /// call (dials run with state_mu released, never this lock's owner
    /// dropped). `close()` never takes it, so close may overlap online().
    /// The second caller waits, then only finishes the tail.
    online_mu: std.Io.Mutex = .init,

    pub const Options = EndpointOptions;

    pub fn init(allocator: std.mem.Allocator, io: std.Io, options: EndpointOptions) !*Endpoint {
        try validateAlpns(options.alpns);
        if (options.relay_mode == .custom and options.home_relay_url == null)
            return error.HomeRelayUrlRequired;
        if (comptime test_hooks_enabled) try endpoint_relay.validateRelayRedialOptions(options.relay_redial);

        const endpoint = try allocator.create(Endpoint);
        errdefer allocator.destroy(endpoint);

        const secret = options.secret_key orelse key.SecretKey.generate(io);
        var home_url: ?[]u8 = null;
        errdefer if (home_url) |u| allocator.free(u);
        if (options.home_relay_url) |u| home_url = try allocator.dupe(u8, u);
        var pkarr_url: ?[]u8 = null;
        errdefer if (pkarr_url) |u| allocator.free(u);
        if (options.pkarr_relay_url) |u| pkarr_url = try allocator.dupe(u8, u);
        var portmapper_gateway: ?[]u8 = null;
        errdefer if (portmapper_gateway) |u| allocator.free(u);
        if (options.portmapper_gateway) |u| portmapper_gateway = try allocator.dupe(u8, u);
        var portmapper_upnp_target: ?[]u8 = null;
        errdefer if (portmapper_upnp_target) |u| allocator.free(u);
        if (options.portmapper_upnp_target) |u| portmapper_upnp_target = try allocator.dupe(u8, u);

        // Force-staging env remaps Default → Staging (upstream force_staging_infra).
        var mode = options.relay_mode;
        if (mode == .default and defaults.forceStagingInfra()) mode = .staging;

        endpoint.* = .{
            .allocator = allocator,
            .io_inst = io,
            .inner = undefined,
            .config = try RuntimeConfig.init(options),
            .discovery_client = if (comptime product_flags.has_discovery) options.discovery_client else null,
            .address_lookup = discovery_connect.AddressLookupServices.init(allocator),
            .discovery_lookup = null,
            .alpn_storage = undefined,
            .alpn_lens = [_]usize{0} ** max_alpns,
            .alpn_z = undefined,
            .alpn_slices = undefined,
            .alpn_count = 0,
            .engine = options.engine,
            .expected_peer = options.expected_peer,
            .accept_unknown_peer = options.accept_unknown_peer,
            .lifetime_slot = undefined,
            .lifetime_generation = 0,
            .metrics_state = .{},
            .secret_key = secret,
            .relay_mode = mode,
            .relay_redial = if (comptime test_hooks_enabled) options.relay_redial else .{},
            .home_relay_url_storage = home_url,
            .pkarr_relay_url_storage = pkarr_url,
            .publish_on_online = options.publish_on_online,
            .pkarr_ttl = options.pkarr_ttl,
            .pkarr_republish_interval_ms = options.pkarr_republish_interval_ms,
            .pkarr_address_filter = options.pkarr_address_filter,
            .portmapper_enabled = options.portmapper,
            .portmapper_gateway_storage = portmapper_gateway,
            .portmapper_upnp_target_storage = portmapper_upnp_target,
            .portmapper_probe_timeout_ms = options.portmapper_probe_timeout_ms,
            .port_mapping_state = null,
            .portmapper_probe_error = null,
            .portmapper_client = null,
            .home_relay = null,
            .home_relay_last_error = null,
            .relay_state = .disconnected,
            .relay_attached = false,
            .relay_status_version = 0,
            .retired_relays = null,
            .online_state = false,
            .published_on_online = false,
            .closed_state = false,
            .close_in_progress = false,
            .address_version = 0,
            .external_addrs = .empty,
            .relay_urls = .empty,
            .remote_infos = std.AutoHashMap([32]u8, discovery.EndpointInfo).init(allocator),
            .pkarr_republish = null,
            .state_mu = .init,
            .state_cond = .init,
            .online_mu = .init,
        };
        // Ownership of the home URL moved into the endpoint: from here on a
        // builder may pin, replace or clear `home_relay_url_storage` (B1), so
        // the way out frees the endpoint's own field, never the pointer kept
        // above.
        home_url = null;
        errdefer if (endpoint.home_relay_url_storage) |u| allocator.free(u);
        errdefer endpoint.secret_key.deinit();
        errdefer endpoint.address_lookup.deinit();
        if (comptime product_flags.has_discovery) {
            if (endpoint.discovery_client) |client| {
                endpoint.discovery_lookup = .{ .client = client };
                try endpoint.address_lookup.add((&endpoint.discovery_lookup.?).asLookup());
            }
        }
        for (options.address_lookup_services) |service| try endpoint.address_lookup.add(service);
        try endpoint.loadAlpns(options.alpns);
        errdefer {
            for (endpoint.relay_urls.items) |u| allocator.free(u);
            endpoint.relay_urls.deinit(allocator);
        }
        try endpoint.seedRelayUrls();

        endpoint.inner = try factory.createForProduct(allocator, io, secret, endpoint.alpn_z[0], .{
            .bind_address = options.bind_address,
            .expected_peer = options.expected_peer,
            .accept_unknown_peer = options.accept_unknown_peer,
            .congestion_kind = options.congestion_kind,
            .zero_rtt = options.zero_rtt,
            .background_pump = options.background_pump,
            .enable_multipath = options.enable_multipath,
        });
        var engine_ended = false;
        errdefer if (!engine_ended) endpoint.inner.deinit();
        if (endpoint.alpn_count > 1) {
            var alpn_storage: [max_alpns][max_alpn_len]u8 = undefined;
            var alpn_out: [max_alpns][]const u8 = undefined;
            try endpoint.inner.setAlpns(endpoint.alpns(&alpn_storage, &alpn_out));
        }
        // R7: claim the lifetime slot before the builders run. They receive
        // the endpoint and may already dial or pin with it.
        endpoint.lifetime_slot = try LifetimeSlotPool.alloc(io);
        endpoint.lifetime_generation = LifetimeSlot.generationOf(endpoint.lifetime_slot.word.load(.acquire));
        errdefer {
            // Same order as `deinit`: a builder may have started work that
            // still holds a pin, so end it and wait before the slot and the
            // storage are given back. A builder may also have called
            // `online()`, which started the relay supervisor: stop and join
            // it, end the engine, then release the controller, as `deinit`
            // does (B1).
            slotMarkClosing(endpoint.lifetime_slot);
            endpoint.close();
            slotDrain(io, endpoint.lifetime_slot);
            LifetimeSlotPool.release(io, endpoint.lifetime_slot);
            engine_ended = true;
            endpoint.stopEngineAndReleaseRelays();
        }
        for (options.address_lookup_builders) |builder| {
            try endpoint.address_lookup.add(try builder.build(endpoint));
        }
        return endpoint;
    }

    /// Stop and join the relay supervisor, end the engine, then release the
    /// home relay controller(s). Shared by `deinit` and the constructor's
    /// error path so both unwind in the same order: the supervisor joins
    /// before the engine ends, and the controller is released only after the
    /// engine can no longer call through it.
    fn stopEngineAndReleaseRelays(self: *Endpoint) void {
        // Relay supervisor teardown: stop the one supervisor thread, cancel an
        // in-flight dial and join its workers.
        const ctrl: ?*endpoint_relay.HomeRelay = blk: {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            break :blk self.home_relay;
        };
        if (ctrl) |c| c.stopAndJoin();
        // Engine quiescence: joins the pump/event loop so no engine thread can
        // touch relay, portmapper or facade state after this returns.
        self.inner.deinit();
        // Relay release follows engine quiescence (T2-8); FR1 R3: a relay
        // retained by the online()/close() race rides the same release.
        if (self.home_relay) |relay| {
            self.home_relay = null;
            relay.deinit();
        }
        var retired = self.retired_relays;
        self.retired_relays = null;
        while (retired) |relay| {
            const next = relay.retired_next;
            relay.retired_next = null;
            relay.deinit();
            retired = next;
        }
    }

    /// Final owner teardown. Runs the same close sequence as `close()`, then
    /// quiesces the engine (stops + joins its background pump / event loop),
    /// and only then releases the home relay and the remaining facade storage.
    /// T2-8: relay destruction is deferred here because no engine exposes an
    /// independent pump-stop; until `inner.deinit()` joins the pump it may
    /// still call through the relay vtable. T2-10 / FR1 R2: the lifetime fence
    /// closes FIRST (new Connection operations fail closed), then `close()`
    /// unblocks any in-flight operation, then `deinit` waits for the in-use
    /// count to reach zero before engine quiescence and storage release.
    /// Other endpoint API calls (not Connection operations) must not race
    /// deinit.
    ///
    /// FR3 R8: finish with every stream and watcher obtained from this
    /// endpoint BEFORE calling deinit. Streams/watchers are not pinned
    /// across deinit: a live stream read or a parked `AddressWatcher.updated`
    /// racing deinit is a caller error at this layer. (The C API does not
    /// depend on it: R1 lifetime counts keep the endpoint box alive until
    /// every entered call and child has released.) A follow-up covers
    /// streams that outlive the endpoint, which upstream allows.
    pub fn deinit(self: *Endpoint) void {
        // FR1 R2 / R7: stop admitting new Connection operations first.
        slotMarkClosing(self.lifetime_slot);
        // Shared close sequence (idempotent when close() already ran); also
        // unblocks in-flight engine operations.
        self.close();
        // Pin drain: no pinned operation is in flight after this returns
        // (R7: after 3 s it logs the held count once, then keeps waiting;
        // never a timeout that frees under a held pin).
        slotDrain(self.io_inst, self.lifetime_slot);
        LifetimeSlotPool.release(self.io_inst, self.lifetime_slot);
        // Relay supervisor teardown: stop the one supervisor thread, cancel an
        // in-flight dial and join its workers. `close()` never waits for a
        // dial; this join is the barrier. A blocked read/write ends at once
        // (the registered stream is shut down) and TCP connect is bounded by
        // the attempt deadline and cancellation (non-blocking connect + poll
        // slices of at most 20 ms; Windows keeps the blocking connect). Name
        // lookup is the one unbounded-by-us stage: on Linux `HostName.lookup`
        // uses Threaded's built-in resolver (`/etc/hosts`, localhost, then
        // `lookupDnsSearch` bounded by `/etc/resolv.conf` `options timeout:N`,
        // default 5 s, max 60 s per search-domain candidate; libc is not used
        // even when linked). That lookup cannot be cancelled, so this join can
        // wait up to that resolver bound when a dial is blocked in DNS.
        self.stopEngineAndReleaseRelays();
        for (self.external_addrs.items) |item| item.deinit(self.allocator);
        self.external_addrs.deinit(self.allocator);
        for (self.relay_urls.items) |u| self.allocator.free(u);
        self.relay_urls.deinit(self.allocator);
        var remote_it = self.remote_infos.valueIterator();
        while (remote_it.next()) |info| info.deinit(self.allocator);
        self.remote_infos.deinit();
        self.address_lookup.deinit();
        if (self.home_relay_url_storage) |u| self.allocator.free(u);
        if (self.pkarr_relay_url_storage) |u| self.allocator.free(u);
        if (self.portmapper_gateway_storage) |u| self.allocator.free(u);
        if (self.portmapper_upnp_target_storage) |u| self.allocator.free(u);
        if (self.port_mapping_state) |*pm| pm.deinit(self.allocator);
        self.secret_key.deinit();
        if (comptime test_hooks_enabled) ConnectionPinPause.noteEndpointDestroyed(@intFromPtr(self));
        self.allocator.destroy(self);
    }

    /// Request endpoint shutdown. Idempotent and two-phase (R6): every
    /// caller returns only after the first close() has finished its
    /// sequence. On return:
    /// - future dial/accept/mutation through the public API fails closed;
    /// - every live backend connection has been deterministically closed
    ///   (CONNECTION_CLOSE flushed toward each peer), not merely marked at
    ///   the facade;
    /// - threads parked in `waitClosed()` have been woken.
    /// The home relay is NOT freed here: the engine pump may still be calling
    /// through the relay vtable until `deinit()` stops and joins it (T2-8).
    /// `deinit` remains the single owner of relay/backend destruction.
    pub fn close(self: *Endpoint) void {
        self.state_mu.lockUncancelable(self.io_inst);
        if (self.close_in_progress) {
            // R6 two-phase: a first close() is running its sequence; wait
            // until it finishes instead of returning early (the N1 hole:
            // shutdown+close freeing the engine under the first closer).
            while (self.close_in_progress) {
                self.state_cond.waitUncancelable(self.io_inst, &self.state_mu);
            }
            self.state_mu.unlock(self.io_inst);
            return;
        }
        if (self.closed_state) {
            self.state_mu.unlock(self.io_inst);
            return;
        }
        self.closed_state = true;
        self.close_in_progress = true;
        self.online_state = false;
        self.address_version +%= 1;
        self.relay_status_version +%= 1;
        self.state_cond.broadcast(self.io_inst);
        const relay_ctrl = self.home_relay;
        const gate = if (comptime test_hooks_enabled) self.fr3_close_gate else null;
        self.state_mu.unlock(self.io_inst);
        // Tell the relay supervisor to stop retries/health probes and cancel an
        // in-flight dial without waiting for it: `close()` returns at once,
        // and the dial's registered stream is shut down so a blocked read or
        // write ends. `deinit()` is the join barrier. A live session's writer
        // stays alive for the engine's close packets below.
        if (relay_ctrl) |c| c.beginEndpointClose();
        // R6 test seam: park the first closer here (state_mu released) so
        // a second close()/deinit() can be held at this fixed point.
        if (gate) |g| g.park();
        // Fault c: publish the sticky final-close state FIRST. Taking a
        // port mapping away can take seconds (a router that does not
        // answer); that delay must not keep a parked connect/accept
        // waiting. Parked callers end within one wait slice (noq) or by
        // waiter completion (pico) once beginClose lands.
        self.inner.beginClose();
        // Once close starts, the home relay's send queue stops dropping the
        // newest datagram: a full queue pushes out the oldest queued ones so
        // the CONNECTION_CLOSE the engine emits below cannot be lost behind a
        // backlog.
        if (relay_ctrl) |relay| relay.beginClosing();
        self.inner.closeAllConnections();
        // A CONNECTION_CLOSE the engine just sent over the home relay must
        // still go out when the relay reads: give the relay's writer thread a
        // short limit (250 ms) to empty its send queue before deinit shuts the
        // socket down. With a relay that does not read, this is all close may
        // wait for.
        if (relay_ctrl) |relay| relay.flushSendQueue(250);
        self.stopPkarrRepublish();
        self.teardownPortmapper();
        // R6 phase two: publish completion; waiting closers return now.
        self.state_mu.lockUncancelable(self.io_inst);
        self.close_in_progress = false;
        self.state_cond.broadcast(self.io_inst);
        self.state_mu.unlock(self.io_inst);
    }

    pub fn closed(self: *const Endpoint) bool {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        return m.closed_state;
    }

    /// Block until `close()` has run (upstream `closed().await`). Returns
    /// immediately when the endpoint is already closed.
    pub fn waitClosed(self: *Endpoint) void {
        self.state_mu.lockUncancelable(self.io_inst);
        while (!self.closed_state) {
            self.state_cond.waitUncancelable(self.io_inst, &self.state_mu);
        }
        self.state_mu.unlock(self.io_inst);
    }

    pub fn wait_closed(self: *Endpoint) void {
        return self.waitClosed();
    }

    /// Attach a home relay (unless direct-only), then finish any configured
    /// pkarr publication and start periodic republication.
    ///
    /// Racing `online()` calls serialize on `online_mu` (fault B): the
    /// second waits for the first, then only runs `finishOnline`. There is
    /// no second dial and no loser-free path.
    /// `online()` may overlap `close()`: the dials and the portmapper probe
    /// run with `state_mu` released, a relay (or probe client) that loses
    /// the race against `close()` is retained in endpoint teardown storage
    /// released by `deinit()` after engine quiescence (never freed under the
    /// live engine), and `online()` then fails with `error.EndpointClosed`.
    /// Do not overlap `online()` with `deinit()`.
    ///
    /// A relay can be usable even when this returns an error. isOnline()
    /// distinguishes an attached relay from a failed dial. Record creation,
    /// HTTP publication or worker startup (error.ConcurrencyUnavailable)
    /// can fail after attachment; didPublishOnOnline() distinguishes a
    /// successful initial publish from one still pending. Call online() again
    /// to retry only unfinished work. A fully online endpoint still pins the
    /// home URL (cheap, no I/O) and then does no I/O.
    /// Port mapping is best effort (see portmapperLastError); a failed probe
    /// keeps the one portmapper client across dial retries and is retried on
    /// the next dial while no client is held, not on calls to an already
    /// connected endpoint.
    pub fn online(self: *Endpoint) !void {
        // Fault B: one mutex for the whole call. A second caller waits here,
        // then joins the running pass (or only finishes the publication tail).
        // `close()` never takes online_mu.
        self.online_mu.lockUncancelable(self.io_inst);
        defer self.online_mu.unlock(self.io_inst);
        {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (self.closed_state) return error.EndpointClosed;
        }
        {
            const need_probe = blk: {
                self.state_mu.lockUncancelable(self.io_inst);
                defer self.state_mu.unlock(self.io_inst);
                break :blk self.portmapper_enabled and self.portmapper_client == null;
            };
            if (need_probe) {
                self.state_mu.lockUncancelable(self.io_inst);
                self.portmapper_probe_error = null;
                self.state_mu.unlock(self.io_inst);
                self.probePortMapping();
            }
        }
        switch (self.relay_mode) {
            .disabled => {
                self.state_mu.lockUncancelable(self.io_inst);
                if (!self.closed_state) self.online_state = true;
                self.state_mu.unlock(self.io_inst);
                return;
            },
            .default, .staging, .custom => {},
        }

        // NOTE: the custom-dns_resolver refusal is NOT here. It lives at the actual lookup boundary
        // (`relay/client.zig:connectRelayHost`), because DNS use is path-dependent: a literal-IP
        // relay URL is dialled without any lookup, and under an HTTP proxy only the proxy host is
        // resolved locally. The knob is refused where it would actually be consulted.

        // One stable relay controller per relay-enabled endpoint, created
        // lazily here. The engine's pointer to it never changes; sessions are
        // replaced inside it. The supervisor thread is started once.
        const ctrl: *endpoint_relay.HomeRelay = blk: {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (self.closed_state) return error.EndpointClosed;
            if (self.home_relay == null) {
                const h = try endpoint_relay.HomeRelay.createManaged(
                    self.allocator,
                    self.io_inst,
                    .{
                        .ctx = self,
                        .snapshot = relayHookSnapshot,
                        .candidates = relayHookCandidates,
                        .isMember = relayHookIsMember,
                        .attach = relayHookAttach,
                        .established = relayHookEstablished,
                        .report = relayHookReport,
                    },
                    self.relay_redial,
                );
                self.home_relay = h;
                self.relay_state = .disconnected;
            }
            break :blk self.home_relay.?;
        };
        try ctrl.startSupervisor();

        // Ask the controller whether it is usable, not the endpoint's cached
        // status copy (a lost session may still be retiring).
        if (ctrl.isUsable()) return self.finishOnline();
        // Wait for one pass: join the running attempt, or request a pass when
        // the controller is waiting. Returns the last concrete error of a
        // failed pass; the endpoint stays eligible for retry until closed.
        try ctrl.onlinePass();
        if (!ctrl.isUsable()) return error.ConnectionFailed;
        return self.finishOnline();
    }

    /// Finish the parts of `online()` that can still fail after the home
    /// relay is established: pin the URL (already pinned on establishment) and
    /// publish once and start periodic republication. Idempotent — a fully
    /// finished endpoint does no I/O. On a publication failure the relay stays
    /// connected and a later `online()` retries only this tail.
    fn finishOnline(self: *Endpoint) !void {
        {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (self.closed_state) return error.EndpointClosed;
            if (self.home_relay == null) return; // direct-only
            const url = self.home_relay_url_storage orelse return;
            try self.pinHomeRelayUrlLocked(url);
        }
        if (self.publish_on_online and !self.pkarrRepublishRunning()) {
            try self.publishHomeRelay();
        }
    }

    // ── Relay controller hooks: each takes `state_mu` only for a short
    // snapshot/update; `snapshot`, `candidates` and `attach` run with the
    // controller lock released, `isMember` both ways, and `established` and
    // `report` with it held (lock order `ctl_mu -> state_mu`) ──

    fn relayHookSnapshot(ctx: *anyopaque, out: *endpoint_relay.DialConfig) anyerror!void {
        const self: *Endpoint = @ptrCast(@alignCast(ctx));
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        out.* = .{
            .secret_key = self.secret_key,
            .ca_tls_config = self.config.caTlsConfig(),
            .proxy_url = self.config.proxyUrl(),
            .custom_dns_resolver = (self.config.dns_resolver orelse .system) == .custom,
        };
    }

    fn relayHookCandidates(ctx: *anyopaque, allocator: std.mem.Allocator, out: *std.ArrayList([]u8)) anyerror!void {
        const self: *Endpoint = @ptrCast(@alignCast(ctx));
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        if (self.relay_urls.items.len > 0) {
            for (self.relay_urls.items) |u| {
                const copy = try allocator.dupe(u8, u);
                errdefer allocator.free(copy);
                try out.append(allocator, copy);
            }
        } else if (self.home_relay_url_storage) |u| {
            const copy = try allocator.dupe(u8, u);
            errdefer allocator.free(copy);
            try out.append(allocator, copy);
        }
    }

    /// Caller holds `state_mu`. Membership in the runtime relay set (or the
    /// single fallback home URL when the set is empty).
    fn relayIsMemberLocked(self: *const Endpoint, url: []const u8) bool {
        if (self.relay_urls.items.len > 0) {
            for (self.relay_urls.items) |u| {
                if (std.mem.eql(u8, u, url)) return true;
            }
            return false;
        }
        if (self.home_relay_url_storage) |u| return std.mem.eql(u8, u, url);
        return false;
    }

    fn relayHookIsMember(ctx: *anyopaque, url: []const u8) bool {
        const self: *Endpoint = @ptrCast(@alignCast(ctx));
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        return self.relayIsMemberLocked(url);
    }

    fn relayHookAttach(ctx: *anyopaque, home: *endpoint_relay.HomeRelay) anyerror!void {
        const self: *Endpoint = @ptrCast(@alignCast(ctx));
        if (comptime product_flags.is_mono_noq) {
            try factory.setNoqRelay(self.inner, home.relayClient());
        } else {
            try factory.setPicoquicRelay(self.inner, home.relayClient());
        }
        // FR1 R3 test seam: park between the engine relay attach and the
        // closed-state install so the test can race close() exactly here.
        if (comptime test_hooks_enabled) _ = OnlineAttachPause.hit();
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        self.relay_attached = true;
        if (self.closed_state) return error.EndpointClosed;
    }

    fn relayHookEstablished(ctx: *anyopaque, url: []const u8, home: *endpoint_relay.HomeRelay, generation: u64) anyerror!void {
        const self: *Endpoint = @ptrCast(@alignCast(ctx));
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        // Membership is checked in the SAME critical section that pins the URL,
        // admits the generation and says "connected": a relay removed between
        // the pong and this point is never pinned, admitted or reported
        // connected.
        if (!self.relayIsMemberLocked(url)) return error.RelayRemoved;
        const changed = blk: {
            if (self.home_relay_url_storage) |u| break :blk !std.mem.eql(u8, u, url);
            break :blk true;
        };
        try self.pinHomeRelayUrlLocked(url);
        // Admission is stored inside this critical section after the
        // membership check (B4): on refusal nothing was admitted.
        home.admitGeneration(generation);
        self.relay_state = .connected;
        self.home_relay_last_error = null;
        self.relay_status_version +%= 1;
        if (changed) self.address_version +%= 1;
        self.state_cond.broadcast(self.io_inst);
    }

    fn relayHookReport(ctx: *anyopaque, state: HomeRelayState, err: ?anyerror) void {
        const self: *Endpoint = @ptrCast(@alignCast(ctx));
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return;
        self.relay_state = state;
        if (err) |e| self.home_relay_last_error = e;
        if (state == .connected) self.home_relay_last_error = null;
        self.relay_status_version +%= 1;
        self.state_cond.broadcast(self.io_inst);
    }

    /// The learned external address: the LIVE view of the portmapper client
    /// (renewals can change it) when a mapping is held, else the
    /// snapshot from the last successful acquire. Null when portmapping is
    /// disabled or no mapping was obtained.
    pub fn portMapping(self: *const Endpoint) ?TransportAddr {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        if (m.portmapper_client) |client| {
            if (client.externalAddress()) |ext| {
                return .{ .ip = .{ .ip4 = .{ .bytes = ext.ip, .port = ext.port } } };
            }
            return null;
        }
        return m.port_mapping_state;
    }

    pub fn port_mapping(self: *const Endpoint) ?TransportAddr {
        return self.portMapping();
    }

    pub fn portmapperLastError(self: *const Endpoint) ?anyerror {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        return m.portmapper_probe_error;
    }

    pub fn portmapper_last_error(self: *const Endpoint) ?anyerror {
        return self.portmapperLastError();
    }

    /// Best-effort NAT port-mapping (upstream magicsock portmapper task /
    /// `portmapper::Client`): resolve the gateway (option, else
    /// IROH_PORTMAPPER_GATEWAY), probe ALL mapping protocols iroh implements
    /// (NAT-PMP, PCP, UPnP), map the bind port with the best that answers
    /// (preference PCP, then NAT-PMP, then UPnP), publish the learned
    /// external address (address-watcher bump + pkarr inclusion are the
    /// existing addExternalAddr semantics), and keep the mapping renewed in
    /// the background until close/deinit deletes it. Failures never fail
    /// online(); they land in `portmapper_probe_error`.
    fn probePortMapping(self: *Endpoint) void {
        self.probePortMappingInner() catch |err| {
            self.state_mu.lockUncancelable(self.io_inst);
            self.portmapper_probe_error = err;
            self.state_mu.unlock(self.io_inst);
        };
    }

    fn probePortMappingInner(self: *Endpoint) !void {
        const gateway = if (self.portmapper_gateway_storage) |text|
            try portmapper_mod.parseGatewayText(text)
        else
            (try portmapper_mod.gatewayFromEnv()) orelse return error.MissingGatewayEnv;
        const local = self.localAddress();
        const local_ip: [4]u8 = switch (local) {
            .ip4 => |a| a.bytes,
            .ip6 => return error.NatPmpIpv4Only,
        };
        const upnp_target: ?net.IpAddress = if (self.portmapper_upnp_target_storage) |text|
            try portmapper_mod.parseUpnpTargetText(text)
        else
            null;

        const client = try self.allocator.create(portmapper_mod.Client);
        client.* = portmapper_mod.Client.init(self.allocator, self.io_inst, gateway, local_ip, local.getPort());
        var client_owned = true;
        // One probe client, one cleanup path (T3-12): any failure before
        // hand-off releases the client (idempotent; joins any renewal group)
        // before destroying it, so every client-owned resource (UPnP gateway
        // arena, mapping) is released exactly once on every retry. After
        // hand-off `teardownPortmapper` owns it exactly once.
        errdefer {
            if (client_owned) {
                client.release();
                self.allocator.destroy(client);
            }
        }
        client.upnp_search_target = upnp_target;
        if (self.portmapper_probe_timeout_ms != 0) {
            client.recv_timeout_ms = self.portmapper_probe_timeout_ms;
            client.upnp_search_budget_ms = self.portmapper_probe_timeout_ms;
            client.renew_backoff_ms = self.portmapper_probe_timeout_ms;
        }
        // Renewal seam (upstream feeds the client's watch channel into
        // magicsock): a renewal/reacquire whose granted external CHANGES is
        // re-published through this hook, which re-adds the address to the
        // advertised set (address_version bump wakes parked watchAddr
        // consumers). Installed BEFORE acquire() so it is live for every
        // renew the loop observes. Lifetime safety: teardownPortmapper() →
        // client.release() joins the renewal group (group.cancel blocks
        // until the loop task finishes), so after teardown returns no hook
        // can fire into a closed/deinit'd endpoint.
        client.on_external_change = endpointExternalChanged;
        client.external_change_ctx = self;
        const ext = try client.acquire();
        // Install under state_mu; a concurrent close() owns the teardown.
        self.state_mu.lockUncancelable(self.io_inst);
        if (self.closed_state) {
            self.state_mu.unlock(self.io_inst);
            return error.EndpointClosed;
        }
        // Fault B: no racing-probe branch — `online_mu` serializes
        // online(), so no other probe can have installed the kept client.
        // (The old branch returned while the errdefer released this probe
        // client, deleting the winner's same-port mapping.)
        self.portmapper_client = client;
        client_owned = false;
        self.state_mu.unlock(self.io_inst);
        errdefer self.teardownPortmapper();

        const learned: TransportAddr = .{ .ip = .{ .ip4 = .{ .bytes = ext.ip, .port = ext.port } } };
        const owned_mapping = try learned.clone(self.allocator);
        self.state_mu.lockUncancelable(self.io_inst);
        if (self.port_mapping_state) |*existing| existing.deinit(self.allocator);
        self.port_mapping_state = owned_mapping;
        self.state_mu.unlock(self.io_inst);
        _ = try self.addExternalAddr(learned);
    }

    /// Portmapper change hook (installed in probePortMappingInner): the
    /// renewal loop re-publishes an external address that CHANGED on renew
    /// or reacquire by re-adding it here. Best-effort: addExternalAddr only
    /// errors when the endpoint is closed, which cannot outlive the hook
    /// (release() joins the loop; see probePortMappingInner).
    fn endpointExternalChanged(context: *anyopaque, external: portmapper_mod.ExternalAddr) void {
        const self: *Endpoint = @ptrCast(@alignCast(context));
        const learned: TransportAddr = .{ .ip = .{ .ip4 = .{ .bytes = external.ip, .port = external.port } } };
        _ = self.addExternalAddr(learned) catch {};
    }

    /// Stop the renewal loop and delete the mapping on the gateway (protocol-
    /// specific: NAT-PMP lifetime-0, PCP nonce-lifetime-0 MAP, UPnP
    /// DeletePortMapping). Idempotent; safe from both close() and deinit().
    fn teardownPortmapper(self: *Endpoint) void {
        self.state_mu.lockUncancelable(self.io_inst);
        const client = self.portmapper_client;
        self.portmapper_client = null;
        self.state_mu.unlock(self.io_inst);
        if (client) |c| {
            c.release();
            self.allocator.destroy(c);
        }
    }

    /// Seed the runtime relay set from the relay mode's static map (called
    /// once from init; later mutations go through addRelay/removeRelay).
    fn seedRelayUrls(self: *Endpoint) !void {
        switch (self.relay_mode) {
            .disabled => return,
            .custom => {
                if (self.home_relay_url_storage) |u| {
                    try self.relay_urls.append(self.allocator, try self.allocator.dupe(u8, u));
                }
            },
            .default, .staging => {
                var map = switch (self.relay_mode) {
                    .default => try defaults.prod.defaultRelayMap(self.allocator),
                    else => try defaults.staging.defaultRelayMap(self.allocator),
                };
                defer map.deinit();
                for (map.urls()) |url| {
                    try self.relay_urls.append(self.allocator, try self.allocator.dupe(u8, url.asString()));
                }
            },
        }
    }

    /// Pin the home-relay URL. Caller holds `state_mu`. Copies first: when
    /// the allocation fails, the URL pinned before stays in use.
    fn pinHomeRelayUrlLocked(self: *Endpoint, url: []const u8) !void {
        if (self.home_relay_url_storage) |u| {
            if (std.mem.eql(u8, u, url)) return;
        }
        const text = try self.allocator.dupe(u8, url);
        if (self.home_relay_url_storage) |old| self.allocator.free(old);
        self.home_relay_url_storage = text;
    }

    /// Resolve the URL at `candidate_index` in the runtime relay set.
    /// `online()` walks indices in order until one connects; a stored
    /// `home_relay_url` is only a fallback when the runtime set is empty
    /// (should not happen after seed for custom). Does not pin.
    /// Caller holds `state_mu`.
    fn resolveHomeRelayCandidateLocked(self: *Endpoint, candidate_index: usize) ![]const u8 {
        if (self.relay_urls.items.len > 0) {
            if (candidate_index >= self.relay_urls.items.len) return error.HomeRelayUrlRequired;
            return self.relay_urls.items[candidate_index];
        }
        if (candidate_index == 0) {
            if (self.home_relay_url_storage) |u| return u;
        }
        return error.HomeRelayUrlRequired;
    }

    /// The pinned URL, else the first runtime candidate (which is then
    /// pinned). An owned copy made under `state_mu`; the caller frees it.
    fn resolveHomeRelayUrl(self: *Endpoint) ![]u8 {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.home_relay_url_storage == null) {
            const candidate = try self.resolveHomeRelayCandidateLocked(0);
            try self.pinHomeRelayUrlLocked(candidate);
        }
        return self.allocator.dupe(u8, self.home_relay_url_storage.?);
    }

    /// Publish the home relay and advertised external addresses via
    /// the configured (or mode-default) pkarr HTTP base. The initial publish
    /// happens once (`published_on_online`, set under `state_mu`); later
    /// calls (from a retrying `online()`) only refresh the republish task.
    fn publishHomeRelay(self: *Endpoint) !void {
        var home_buf: ?[]u8 = null;
        defer if (home_buf) |u| self.allocator.free(u);
        var external_snapshot: std.ArrayList(TransportAddr) = .empty;
        defer {
            for (external_snapshot.items) |*item| item.deinit(self.allocator);
            external_snapshot.deinit(self.allocator);
        }
        {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (self.closed_state) return error.EndpointClosed;
            if (self.home_relay_url_storage) |u| home_buf = try self.allocator.dupe(u8, u);
            for (self.external_addrs.items) |item| {
                try external_snapshot.append(self.allocator, try item.clone(self.allocator));
            }
        }
        const home = home_buf orelse return error.HomeRelayUrlRequired;
        const pkarr_base = self.pkarr_relay_url_storage orelse switch (self.relay_mode) {
            .default => defaults.prod.PKARR_RELAY_URL,
            .staging => defaults.staging.PKARR_RELAY_URL,
            // Custom without an explicit pkarr base: skip (local transport tests).
            .custom, .disabled => {
                return;
            },
        };

        var relay_url = try addr_mod.RelayUrl.parse(self.allocator, home);
        defer relay_url.deinit(self.allocator);
        // The published record advertises the home relay plus every external
        // address the operator added at runtime (upstream: the endpoint's
        // advertised direct addresses travel in the discovery record). The
        // raw bind address is NOT included — it is an interface address, not
        // an advertised external one.
        var publish_addrs: std.ArrayList(TransportAddr) = .empty;
        defer publish_addrs.deinit(self.allocator);
        try publish_addrs.append(self.allocator, .{ .relay = relay_url });
        for (external_snapshot.items) |item| {
            try publish_addrs.append(self.allocator, item);
        }
        const info = try discovery.EndpointInfo.fromParts(
            self.allocator,
            self.secret_key.public(),
            publish_addrs.items,
            null,
        );
        defer info.deinit(self.allocator);

        const already_published = blk: {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            break :blk self.published_on_online;
        };
        if (!already_published) {
            try self.publishPkarrInfo(pkarr_base, info);
            self.state_mu.lockUncancelable(self.io_inst);
            self.published_on_online = true;
            self.state_mu.unlock(self.io_inst);
        }
        try self.ensurePkarrRepublish(info);
    }

    /// Start (or refresh) the background pkarr republish lifecycle for `info`.
    /// The first publish already happened above; the task is configured with
    /// `publish_on_start=false` so it only re-announces on the interval.
    fn ensurePkarrRepublish(self: *Endpoint, info: discovery.EndpointInfo) !void {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        if (self.pkarr_republish) |task| {
            try task.setEndpointInfo(info);
            if (!task.isRunning()) try task.start();
            return;
        }
        const task = try self.allocator.create(discovery_republish.BackgroundRepublishTask);
        errdefer self.allocator.destroy(task);
        task.* = discovery_republish.BackgroundRepublishTask.init(self.allocator, self.io_inst, .{
            .interval_ms = self.pkarr_republish_interval_ms,
            .publish_on_start = false,
        });
        errdefer task.deinit();
        try task.setEndpointInfo(info);
        task.setPublishFn(self, republishPkarrCallback);
        try task.start();
        self.pkarr_republish = task;
    }

    fn stopPkarrRepublish(self: *Endpoint) void {
        self.state_mu.lockUncancelable(self.io_inst);
        const task = self.pkarr_republish;
        self.pkarr_republish = null;
        self.state_mu.unlock(self.io_inst);
        if (task) |t| {
            t.deinit();
            self.allocator.destroy(t);
        }
    }

    fn republishPkarrCallback(context: *anyopaque, info: discovery.EndpointInfo) anyerror!void {
        const self: *Endpoint = @ptrCast(@alignCast(context));
        const pkarr_base = self.pkarr_relay_url_storage orelse switch (self.relay_mode) {
            .default => defaults.prod.PKARR_RELAY_URL,
            .staging => defaults.staging.PKARR_RELAY_URL,
            .custom, .disabled => return error.PublishFailed,
        };
        try self.publishPkarrInfo(pkarr_base, info);
    }

    fn publishPkarrInfo(self: *Endpoint, pkarr_base: []const u8, info: discovery.EndpointInfo) !void {
        var client = https_client.Client.init(.{
            .allocator = self.allocator,
            .io = self.io_inst,
            .trust = self.config.caTlsConfig(),
        });
        try discovery.publishPkarrRelayWithOptions(
            self.allocator,
            &client,
            pkarr_base,
            self.secret_key,
            info,
            self.pkarr_ttl,
            discovery.Timestamp.now(),
            .{ .address_filter = self.pkarr_address_filter },
        );
    }

    /// True when the background pkarr republish task is running (for gates).
    pub fn pkarrRepublishRunning(self: *const Endpoint) bool {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        const task = m.pkarr_republish orelse return false;
        return task.isRunning();
    }

    /// Number of publishes the background republish task has performed
    /// (for gates; the on-online publish is NOT counted here).
    pub fn pkarrRepublishCount(self: *const Endpoint) usize {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        const task = m.pkarr_republish orelse return 0;
        return task.publishCount();
    }

    pub fn isOnline(self: *const Endpoint) bool {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        if (m.closed_state) return false;
        if (m.relay_mode == .disabled) return m.online_state;
        return m.relay_state == .connected;
    }

    /// True when `online()` completed a pkarr publish of the home relay.
    pub fn didPublishOnOnline(self: *const Endpoint) bool {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        return m.published_on_online;
    }

    /// FR3 R9: owned copy of the home-relay URL (caller frees with the
    /// endpoint allocator); null when no URL is pinned. Never borrows
    /// storage another call may free.
    pub fn homeRelayUrl(self: *const Endpoint) !?[]u8 {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        const stored = m.home_relay_url_storage orelse return null;
        return try m.allocator.dupe(u8, stored);
    }

    pub fn home_relay_url(self: *const Endpoint) !?[]u8 {
        return self.homeRelayUrl();
    }

    /// Caller holds `state_mu`.
    fn homeRelayStatusLocked(self: *Endpoint) !HomeRelayStatus {
        const state: HomeRelayState = if (self.relay_mode == .disabled)
            .disabled
        else if (self.closed_state)
            .disconnected
        else
            self.relay_state;
        const owned_url: ?[]const u8 = if (self.home_relay_url_storage) |u| try self.allocator.dupe(u8, u) else null;
        return .{
            .mode = self.relay_mode,
            .url = owned_url,
            .state = state,
            .last_error = self.home_relay_last_error,
        };
    }

    /// FR3 R9: returned `url` is an owned copy (free via `deinitStatus`).
    pub fn homeRelayStatus(self: *const Endpoint) !HomeRelayStatus {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        return m.homeRelayStatusLocked();
    }

    /// Blocking change feed over the home-relay status (built like
    /// `AddressWatcher`): `get()` snapshots the current status; `updated()`
    /// parks until the status changed since the last snapshot (state or last
    /// error; a reconnect to the same URL bumps the version, so it is
    /// noticed), then returns it. Endpoint close ends the feed with
    /// `error.EndpointClosed`.
    pub const HomeRelayStatusWatcher = struct {
        ep: *Endpoint,
        version: u64,

        /// Owned status snapshot; advances the watcher's version marker.
        pub fn get(self: *HomeRelayStatusWatcher) !HomeRelayStatus {
            self.ep.state_mu.lockUncancelable(self.ep.io_inst);
            defer self.ep.state_mu.unlock(self.ep.io_inst);
            const status = try self.ep.homeRelayStatusLocked();
            self.version = self.ep.relay_status_version;
            return status;
        }

        /// Block until the relay status version differs from the last snapshot
        /// this watcher returned, then return the new status.
        pub fn updated(self: *HomeRelayStatusWatcher) !HomeRelayStatus {
            const io_inst = self.ep.io_inst;
            self.ep.state_mu.lockUncancelable(io_inst);
            while (self.ep.relay_status_version == self.version and !self.ep.closed_state) {
                self.ep.state_cond.waitUncancelable(io_inst, &self.ep.state_mu);
            }
            const terminated = self.ep.closed_state;
            self.ep.state_mu.unlock(io_inst);
            if (terminated) return error.EndpointClosed;
            return self.get();
        }
    };

    /// Watch the home-relay status (state + last error). The returned watcher
    /// starts at the current version, so every later transition wakes
    /// `updated()`.
    pub fn watchHomeRelayStatus(self: *Endpoint) HomeRelayStatusWatcher {
        self.state_mu.lockUncancelable(self.io_inst);
        const version = self.relay_status_version;
        self.state_mu.unlock(self.io_inst);
        return .{ .ep = self, .version = version };
    }

    pub fn watch_home_relay_status(self: *Endpoint) HomeRelayStatusWatcher {
        return self.watchHomeRelayStatus();
    }

    /// Explicit network-change wake: ends a retry pause at once and, when
    /// connected, asks the relay for an immediate health ping.
    pub fn networkChange(self: *Endpoint) void {
        const ctrl = blk: {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (self.closed_state) return;
            break :blk self.home_relay;
        };
        if (ctrl) |c| c.onNetworkChange();
    }

    pub fn network_change(self: *Endpoint) void {
        self.networkChange();
    }

    /// Free a status obtained from `homeRelayStatus` (R9 owned `url`).
    pub fn deinitStatus(self: *const Endpoint, status: HomeRelayStatus) void {
        const m: *Endpoint = @constCast(self);
        if (status.url) |u| m.allocator.free(u);
    }

    pub fn home_relay_status(self: *const Endpoint) !HomeRelayStatus {
        return self.homeRelayStatus();
    }

    pub fn relayMode(self: *const Endpoint) RelayMode {
        return self.relay_mode;
    }

    /// Borrowed. The configured address never changes after `init`, so the
    /// slice is valid until `deinit`.
    pub fn pkarrRelayUrl(self: *const Endpoint) ?[]const u8 {
        return self.pkarr_relay_url_storage;
    }

    pub fn transport(self: *Endpoint) tr.Transport {
        return self.inner.transport();
    }

    pub fn localAddress(self: *Endpoint) net.IpAddress {
        return self.inner.localAddress();
    }

    /// Owned snapshot of the current address set (local + pinned relay +
    /// external addresses) built under `state_mu`.
    pub fn endpointAddr(self: *Endpoint) !EndpointAddr {
        return self.addressSnapshotInner(null);
    }

    fn addressSnapshotInner(self: *Endpoint, version_out: ?*u64) !EndpointAddr {
        const local = self.localAddress();
        var list: std.ArrayList(TransportAddr) = .empty;
        defer list.deinit(self.allocator);
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        try list.append(self.allocator, .{ .ip = local });
        if (self.home_relay_url_storage) |url| {
            try list.append(self.allocator, .{ .relay = addr_mod.RelayUrl.borrowed(url) });
        }
        for (self.external_addrs.items) |item| {
            try list.append(self.allocator, item);
        }
        if (version_out) |v| v.* = self.address_version;
        return EndpointAddr.fromParts(self.allocator, self.id(), list.items);
    }

    pub fn endpoint_addr(self: *Endpoint) !EndpointAddr {
        return self.endpointAddr();
    }

    pub fn addr(self: *Endpoint) !EndpointAddr {
        return self.endpointAddr();
    }

    fn addressSnapshot(self: *Endpoint) !AddressSnapshot {
        var version: u64 = 0;
        const snapshot_addr = try self.addressSnapshotInner(&version);
        return .{
            .endpoint_addr = snapshot_addr,
            .version = version,
        };
    }

    /// Watch the endpoint address set (upstream `Endpoint::watch_addr`). The
    /// returned watcher starts at the current version, so every relay or
    /// direct-address change published after this call wakes `updated()`.
    pub fn watchAddr(self: *Endpoint) AddressWatcher {
        self.state_mu.lockUncancelable(self.io_inst);
        const version = self.address_version;
        self.state_mu.unlock(self.io_inst);
        return .{ .ep = self, .version = version };
    }

    pub fn watch_addr(self: *Endpoint) AddressWatcher {
        return self.watchAddr();
    }

    pub fn addExternalAddr(self: *Endpoint, item: TransportAddr) !bool {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        for (self.external_addrs.items) |existing| {
            if (existing.eql(item)) return false;
        }
        if (comptime test_hooks_enabled) StateMutationPause.hit();
        try self.external_addrs.append(self.allocator, try item.clone(self.allocator));
        self.address_version +%= 1;
        self.state_cond.broadcast(self.io_inst);
        return true;
    }

    pub fn add_external_addr(self: *Endpoint, item: TransportAddr) !bool {
        return self.addExternalAddr(item);
    }

    pub fn removeExternalAddr(self: *Endpoint, item: TransportAddr) !bool {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        for (self.external_addrs.items, 0..) |existing, i| {
            if (existing.eql(item)) {
                var removed = self.external_addrs.orderedRemove(i);
                removed.deinit(self.allocator);
                self.address_version +%= 1;
                self.state_cond.broadcast(self.io_inst);
                return true;
            }
        }
        return false;
    }

    pub fn remove_external_addr(self: *Endpoint, item: TransportAddr) !bool {
        return self.removeExternalAddr(item);
    }

    /// Add a relay to the endpoint's runtime relay set (upstream
    /// `Endpoint::add_relay`). The URL is canonicalized before comparison and
    /// storage; returns false when it is already present. The set is seeded
    /// from the relay mode's static map at construction and consulted when
    /// resolving the home relay for `.default` / `.staging` modes.
    pub fn addRelay(self: *Endpoint, url: []const u8) !bool {
        var parsed = try addr_mod.RelayUrl.parse(self.allocator, url);
        defer parsed.deinit(self.allocator);
        const canonical = parsed.asString();
        const owned = try self.allocator.dupe(u8, canonical);
        self.state_mu.lockUncancelable(self.io_inst);
        if (self.closed_state) {
            self.state_mu.unlock(self.io_inst);
            self.allocator.free(owned);
            return error.EndpointClosed;
        }
        for (self.relay_urls.items) |existing| {
            if (std.mem.eql(u8, existing, canonical)) {
                self.state_mu.unlock(self.io_inst);
                self.allocator.free(owned);
                return false;
            }
        }
        self.relay_urls.append(self.allocator, owned) catch |err| {
            self.state_mu.unlock(self.io_inst);
            self.allocator.free(owned);
            return err;
        };
        self.address_version +%= 1;
        const ctrl = self.home_relay;
        self.state_cond.broadcast(self.io_inst);
        self.state_mu.unlock(self.io_inst);
        // A newly eligible candidate wakes an idle/paused controller.
        if (ctrl) |c| c.onRelayAdded();
        return true;
    }

    pub fn add_relay(self: *Endpoint, url: []const u8) !bool {
        return self.addRelay(url);
    }

    /// Remove a relay from the runtime relay set (upstream
    /// `Endpoint::remove_relay`). Returns false when absent.
    pub fn removeRelay(self: *Endpoint, url: []const u8) !bool {
        var parsed = try addr_mod.RelayUrl.parse(self.allocator, url);
        defer parsed.deinit(self.allocator);
        const canonical = parsed.asString();
        self.state_mu.lockUncancelable(self.io_inst);
        if (self.closed_state) {
            self.state_mu.unlock(self.io_inst);
            return error.EndpointClosed;
        }
        for (self.relay_urls.items, 0..) |existing, i| {
            if (std.mem.eql(u8, existing, canonical)) {
                self.allocator.free(self.relay_urls.orderedRemove(i));
                self.address_version +%= 1;
                // Removing the selected/pinned relay clears the obsolete
                // advertised address immediately. Which record is published
                // after a change of relay is lane 2; until then the already
                // published pkarr record keeps the old URL.
                if (self.home_relay_url_storage) |u| {
                    if (std.mem.eql(u8, u, canonical)) {
                        self.allocator.free(u);
                        self.home_relay_url_storage = null;
                    }
                }
                self.relay_status_version +%= 1;
                const ctrl = self.home_relay;
                self.state_cond.broadcast(self.io_inst);
                self.state_mu.unlock(self.io_inst);
                // Invalidate a dial/session for this URL and wake selection.
                if (ctrl) |c| {
                    if (comptime test_hooks_enabled) endpoint_relay.TestRelayRemovedNotifyPause.hit();
                    c.onRelayRemoved(canonical);
                }
                return true;
            }
        }
        self.state_mu.unlock(self.io_inst);
        return false;
    }

    pub fn remove_relay(self: *Endpoint, url: []const u8) !bool {
        return self.removeRelay(url);
    }

    /// Owned snapshot of the runtime relay set. Caller frees each string and
    /// the slice with `allocator`.
    pub fn relayMap(self: *Endpoint, allocator: std.mem.Allocator) ![][]u8 {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        const out = try allocator.alloc([]u8, self.relay_urls.items.len);
        var filled: usize = 0;
        errdefer {
            for (out[0..filled]) |s| allocator.free(s);
            allocator.free(out);
        }
        for (self.relay_urls.items, 0..) |item, i| {
            out[i] = try allocator.dupe(u8, item);
            filled += 1;
        }
        return out;
    }

    pub fn relay_map(self: *Endpoint, allocator: std.mem.Allocator) ![][]u8 {
        return self.relayMap(allocator);
    }

    /// Register an additional address-lookup provider at runtime (upstream
    /// `AddressLookupServices` composition). Lookups merge across all
    /// registered sources. The provider's context is borrowed — it must
    /// outlive its registration.
    pub fn addAddressLookupService(self: *Endpoint, service: discovery_address_lookup.AddressLookup) !void {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        try self.address_lookup.add(service);
    }

    pub fn add_address_lookup_service(self: *Endpoint, service: discovery_address_lookup.AddressLookup) !void {
        return self.addAddressLookupService(service);
    }

    /// Drop every registered address-lookup provider (upstream
    /// `AddressLookupServices::clear`). Subsequent `connectById` fails with
    /// `error.DiscoveryUnavailable` until a provider is re-added.
    pub fn clearAddressLookupServices(self: *Endpoint) !void {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        self.address_lookup.clear();
    }

    pub fn clear_address_lookup_services(self: *Endpoint) !void {
        return self.clearAddressLookupServices();
    }

    pub fn addressLookupServiceCount(self: *const Endpoint) usize {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        return m.address_lookup.len();
    }

    pub fn address_lookup_service_count(self: *const Endpoint) usize {
        return self.addressLookupServiceCount();
    }

    pub fn id(self: *Endpoint) key.NodeId {
        return self.transport().localNodeId();
    }

    /// Atomic snapshot of the facade metrics (T2-9: counters cannot tear or
    /// lose updates; each counter is an independent `fetchAdd`).
    pub fn metrics(self: *const Endpoint) EndpointMetrics {
        return .{
            .engine = self.engine,
            .connect_attempts = self.metrics_state.connect_attempts.load(.monotonic),
            .connect_successes = self.metrics_state.connect_successes.load(.monotonic),
            .accept_successes = self.metrics_state.accept_successes.load(.monotonic),
            .datagrams_sent = self.metrics_state.datagrams_sent.load(.monotonic),
            .datagrams_received = self.metrics_state.datagrams_received.load(.monotonic),
        };
    }

    /// Network-condition report for THIS endpoint (upstream `Endpoint::net_report`):
    /// the endpoint's configured home relay URL, whether a live home-relay
    /// session is held right now, and a measured handshake latency against
    /// that configured relay — plus local UDP path facts. Relay-disabled
    /// endpoints report `relay_url == null`.
    pub fn netReport(self: *Endpoint) !net_report_mod.Report {
        // FR3 R9: a copy, because a concurrent pin/removal may free the
        // endpoint's own string while runEndpointReport does network I/O. URL
        // and connected state come from one snapshot under one lock; before
        // the first online() there may be no pin yet, so a current candidate
        // is copied without repinning (S4).
        var url: ?[]u8 = null;
        var connected = false;
        {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (!self.closed_state) {
                connected = if (self.relay_mode == .disabled)
                    self.online_state
                else
                    self.relay_state == .connected;
            }
            if (self.relay_mode != .disabled) {
                if (self.home_relay_url_storage) |u| {
                    url = try self.allocator.dupe(u8, u);
                } else if (self.relay_urls.items.len > 0) {
                    url = try self.allocator.dupe(u8, self.relay_urls.items[0]);
                }
            }
        }
        defer if (url) |u| self.allocator.free(u);
        return net_report_mod.runEndpointReport(
            self.allocator,
            self.io_inst,
            url,
            connected,
            self.config.caTlsConfig(),
        );
    }

    pub fn net_report(self: *Endpoint) !net_report_mod.Report {
        return self.netReport();
    }

    pub fn dns_resolver(self: *const Endpoint) ?DnsResolver {
        return self.config.dns_resolver;
    }

    pub fn proxy_url(self: *const Endpoint) ?[]const u8 {
        return self.config.proxyUrl();
    }

    pub fn ca_tls_config(self: *const Endpoint) ?CaTlsConfig {
        if (self.config.ca_tls_config == null) return null;
        return self.config.caTlsConfig();
    }

    /// TEST-UTILS ONLY (`-Dtest_utils=true`; upstream iroh parity with
    /// `Endpoint::builder().ca_tls_config(CaTlsConfig::insecure_skip_verify())`,
    /// which exists only behind iroh's `test-utils` feature): switch THIS
    /// endpoint's relay/pkarr TLS trust selection to skip certificate
    /// verification, or (`enabled == false`) restore the default system-roots
    /// policy when the skip policy is active. Fails closed on a closed endpoint
    /// (`error.EndpointClosed`), like every other mutation path.
    /// Takes effect before the first relay TLS handshake: the relay dial starts
    /// in `online()` (`HomeRelay.connect` reads `config.caTlsConfig()` at
    /// connect time), so call this before `online()` / relay use. The closed
    /// check and the write hold `state_mu`, like the other config mutators, but
    /// `online()` reads the trust config without it, so a call that races
    /// `online()` on another thread may or may not affect that dial. In a
    /// default or release build this method is never analyzed and calling it
    /// with `enabled == true` fails to compile.
    pub fn setInsecureSkipRelayCertVerify(self: *Endpoint, enabled: bool) error{EndpointClosed}!void {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        if (comptime product_flags.test_utils) {
            if (enabled) {
                self.config.ca_tls_config = .insecure_skip_verify;
            } else if (self.config.ca_tls_config) |cfg| {
                switch (cfg) {
                    .insecure_skip_verify => self.config.ca_tls_config = null,
                    else => {},
                }
            }
        } else {
            if (enabled) @compileError("Endpoint.setInsecureSkipRelayCertVerify requires the -Dtest_utils=true build option (test-utils only)");
        }
    }

    /// Replace the endpoint's configured/server ALPN set (server preference +
    /// default outbound offer). The engine list and the facade list update
    /// together under `state_mu`. A dial never mutates this set (T2-9).
    pub fn setAlpns(self: *Endpoint, new_alpns: []const []const u8) factory.AnyEndpoint.SetAlpnsError!void {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        if (self.closed_state) return error.EndpointClosed;
        try validateAlpns(new_alpns);
        try self.inner.setAlpns(new_alpns);
        try self.loadAlpns(new_alpns);
    }

    pub fn connect(self: *Endpoint, peer: EndpointAddr, alpn: []const u8) !Connection {
        return self.connectWithOpts(peer, alpn, .{});
    }

    pub fn connectWithOpts(self: *Endpoint, peer: EndpointAddr, alpn: []const u8, options: ConnectOptions) !Connection {
        if (comptime test_hooks_enabled) DialAlpnPause.enter();
        defer {
            if (comptime test_hooks_enabled) DialAlpnPause.leave();
        }
        // Snapshot the configured ALPN set under state_mu (copies: the live
        // storage may be replaced by a concurrent setAlpns).
        var cfg_storage: [max_alpns][max_alpn_len]u8 = undefined;
        var configured: [max_alpns][]const u8 = undefined;
        var configured_count: usize = 0;
        {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (self.closed_state) return error.EndpointClosed;
            configured_count = self.alpn_count;
            for (0..configured_count) |i| {
                const src = self.alpn_slices[i];
                @memcpy(cfg_storage[i][0..src.len], src);
                configured[i] = cfg_storage[i][0..src.len];
            }
        }
        _ = self.metrics_state.connect_attempts.fetchAdd(1, .monotonic);
        if (options.reject_self_connect and peer.id.eql(self.id())) return error.SelfConnect;
        if (!options.allow_direct_addresses and peer.firstIpAddr() != null) return error.DirectAddressDisabled;
        if (!alpnInSet(configured[0..configured_count], alpn)) return error.InvalidAlpn;
        for (options.alpn_fallback) |fb| {
            if (!alpnInSet(configured[0..configured_count], fb)) return error.InvalidAlpn;
        }

        // Per-dial ALPN candidate list: primary first, then deduped fallbacks.
        // The offer is carried through the comptime seam; endpoint-global
        // ALPN storage is never mutated by a dial and no restore is needed
        // (T2-9: no swallowed restore paths, no un-restored 0-RTT return).
        var candidates: [max_alpns][]const u8 = undefined;
        var candidate_count: usize = 0;
        candidates[candidate_count] = alpn;
        candidate_count += 1;
        for (options.alpn_fallback) |fb| {
            // FR1 R4: an explicit offer over the bounded candidate capacity is
            // rejected loudly, never silently truncated.
            if (candidate_count >= max_alpns) return error.InvalidAlpn;
            if (std.mem.eql(u8, fb, alpn)) continue;
            var dup = false;
            for (candidates[0..candidate_count]) |c| {
                if (std.mem.eql(u8, c, fb)) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            candidates[candidate_count] = fb;
            candidate_count += 1;
        }
        const offer: []const []const u8 = candidates[0..candidate_count];
        // Fast path is preserved ONLY when the per-dial offer is byte-identical
        // to the configured list (dialing through the configured engine list is
        // then semantically identical — never a second ALPN owner).
        const same_as_configured = blk: {
            if (candidate_count != configured_count) break :blk false;
            for (offer, 0..) |cand, i| {
                if (!std.mem.eql(u8, cand, configured[i])) break :blk false;
            }
            break :blk true;
        };
        const dial_offer: ?[]const []const u8 = if (same_as_configured) null else offer;
        // FR1 R5 test seam: the per-dial offer is fixed at this point; the
        // hook lets a test park one call here while another dial completes.
        if (comptime test_hooks_enabled) DialAlpnPause.hit();

        if (options.enable_0rtt) {
            if (try self.tryConnectZeroRtt(peer, dial_offer)) |early| return early;
        }
        const inner_conn = try self.connectAttempt(peer, dial_offer);
        errdefer inner_conn.close();
        // FR3 R2: a dial that finishes while close() ran is not handed out.
        if (self.closed()) return error.EndpointClosed;
        try self.rememberRemoteAddr(peer, "connect");
        if (inner_conn.remoteAddress()) |ip| {
            try self.rememberRemoteObservedAddr(inner_conn.remoteNodeId(), ip, "connect");
        }
        _ = self.metrics_state.connect_successes.fetchAdd(1, .monotonic);
        return self.connectionFrom(inner_conn);
    }

    /// Dial `peer`, falling back to its relay-only address subset when the
    /// full address fails. `offer` is the per-dial ALPN candidate list (null =
    /// the endpoint's configured ALPN list).
    fn connectAttempt(self: *Endpoint, peer: EndpointAddr, offer: ?[]const []const u8) !tr.Connection {
        const tr_impl = self.inner.transport();
        return dialWithOffer(tr_impl, peer, offer) catch |err| blk: {
            if (peer.firstIpAddr() == null or peer.firstRelayUrl() == null) return err;
            var relay_only = discovery_connect.relayOnlySubset(self.allocator, peer) catch return err;
            defer relay_only.deinit(self.allocator);
            break :blk try dialWithOffer(tr_impl, relay_only, offer);
        };
    }

    fn dialWithOffer(tr_impl: tr.Transport, peer: EndpointAddr, offer: ?[]const []const u8) tr.Error!tr.Connection {
        if (offer) |list| return tr_impl.connectWithOptions(peer, .{ .alpn_offer = list });
        return tr_impl.connect(peer);
    }

    fn connectionFrom(self: *Endpoint, inner: tr.Connection) Connection {
        return .{
            .endpoint = self,
            .lifetime_slot = self.lifetime_slot,
            .endpoint_generation = self.lifetime_generation,
            .io_inst = self.io_inst,
            .inner = inner,
        };
    }

    /// Attempt a 0-RTT dial against `peer`'s first IP when a ticket is cached.
    /// Returns null when no offer can materialize (no ticket / wrong backend),
    /// before allocating a speculative noQ connection entry. This keeps an
    /// opted-in first dial on the ordinary one-connection path.
    fn tryConnectZeroRtt(self: *Endpoint, peer: EndpointAddr, offer: ?[]const []const u8) !?Connection {
        const ip = peer.firstIpAddr() orelse return null;
        if (!self.inner.canOfferZeroRtt(peer.id)) return null;
        const maybe = if (offer) |list|
            try self.inner.connectZeroRttWithAlpn(peer.id, ip, list)
        else
            try self.inner.connectZeroRtt(peer.id, ip);
        const inner_conn = maybe orelse return null;
        errdefer inner_conn.close();
        if (self.closed()) return error.EndpointClosed; // FR3 R2, as in `connect`/`accept`
        try self.rememberRemoteAddr(peer, "connect-0rtt");
        if (inner_conn.remoteAddress()) |observed| {
            try self.rememberRemoteObservedAddr(inner_conn.remoteNodeId(), observed, "connect-0rtt");
        }
        _ = self.metrics_state.connect_successes.fetchAdd(1, .monotonic);
        return self.connectionFrom(inner_conn);
    }

    pub fn connect_with_opts(self: *Endpoint, peer: EndpointAddr, alpn: []const u8, options: ConnectOptions) !Connection {
        return self.connectWithOpts(peer, alpn, options);
    }

    pub fn connectById(self: *Endpoint, node_id: key.NodeId, alpn: []const u8) !Connection {
        return self.connectByIdWithOpts(node_id, alpn, .{});
    }

    pub fn connectByIdWithOpts(self: *Endpoint, node_id: key.NodeId, alpn: []const u8, options: ConnectOptions) !Connection {
        if (comptime !product_flags.has_discovery) {
            @compileError("connectById requires a discovery-enabled product");
        }
        {
            self.state_mu.lockUncancelable(self.io_inst);
            const is_closed = self.closed_state;
            self.state_mu.unlock(self.io_inst);
            if (is_closed) return error.EndpointClosed;
        }
        _ = self.metrics_state.connect_attempts.fetchAdd(1, .monotonic);
        if (options.reject_self_connect and node_id.eql(self.id())) return error.SelfConnect;
        // 0-RTT early data is honoured after resolution (below): the same
        // "try early data when a ticket fits, else dial normally" rule as
        // `connectWithOpts` (RULING-2 point 2). Never a refusal.
        if (!self.connectAlpnMatches(alpn)) return error.InvalidAlpn;
        for (options.alpn_fallback) |fb| {
            if (!self.connectAlpnMatches(fb)) return error.InvalidAlpn;
        }
        // Per-dial ALPN candidate list: primary first, then deduped fallbacks
        // (the same list `connectWithOpts` builds). The offer reaches the dial
        // exactly; the endpoint's whole configured list is offered only when
        // the candidate list is byte-identical to it.
        var candidates: [max_alpns][]const u8 = undefined;
        var candidate_count: usize = 0;
        candidates[candidate_count] = alpn;
        candidate_count += 1;
        for (options.alpn_fallback) |fb| {
            // FR1 R4: an explicit offer over the bounded candidate capacity is
            // rejected loudly, never silently truncated.
            if (candidate_count >= max_alpns) return error.InvalidAlpn;
            if (std.mem.eql(u8, fb, alpn)) continue;
            var dup = false;
            for (candidates[0..candidate_count]) |c| {
                if (std.mem.eql(u8, c, fb)) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            candidates[candidate_count] = fb;
            candidate_count += 1;
        }
        const offer: []const []const u8 = candidates[0..candidate_count];
        const same_as_configured = blk: {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (candidate_count != self.alpn_count) break :blk false;
            for (offer, 0..) |cand, i| {
                if (!std.mem.eql(u8, cand, self.alpn_slices[i])) break :blk false;
            }
            break :blk true;
        };
        const dial_offer: []const []const u8 = if (same_as_configured) &.{} else offer;
        // The composable address-lookup registry is the resolution source:
        // snapshot the provider list under state_mu, then resolve/dial with
        // the lock released (the lookup performs network I/O).
        var lookup_snapshot: discovery_connect.AddressLookupServices = .{
            .allocator = self.allocator,
            .providers = .empty,
        };
        defer lookup_snapshot.deinit();
        {
            self.state_mu.lockUncancelable(self.io_inst);
            defer self.state_mu.unlock(self.io_inst);
            if (self.closed_state) return error.EndpointClosed;
            if (self.address_lookup.isEmpty()) return error.DiscoveryUnavailable;
            try lookup_snapshot.providers.appendSlice(self.allocator, self.address_lookup.providers.items);
        }

        // Resolve first: once the address is known, honour `enable_0rtt`
        // exactly as `connectWithOpts` does — offer early data when a ticket
        // fits (same per-dial offer), then the ordinary dial (RULING-2
        // point 2).
        var resolved: EndpointAddr = undefined;
        try discovery_connect.resolveById(self.allocator, &lookup_snapshot, node_id, &resolved, .{
            .allow_resolved_direct_addresses = options.allow_direct_addresses,
        });
        defer resolved.deinit(self.allocator);
        if (options.enable_0rtt) {
            const zero_offer: ?[]const []const u8 = if (dial_offer.len == 0) null else dial_offer;
            if (try self.tryConnectZeroRtt(resolved, zero_offer)) |early| return early;
        }
        const inner_conn = try discovery_connect.dialByIdResolved(
            self.allocator,
            self.inner.transport(),
            resolved,
            .{
                .fallback_to_relay_on_failure = true,
                .alpn_offer = dial_offer,
            },
        );
        errdefer inner_conn.close();
        if (self.closed()) return error.EndpointClosed; // FR3 R2, as in `connect`/`accept`
        try self.rememberRemoteAddr(resolved, "connect-by-id");
        if (inner_conn.remoteAddress()) |ip| {
            try self.rememberRemoteObservedAddr(inner_conn.remoteNodeId(), ip, "connect-by-id");
        }

        _ = self.metrics_state.connect_successes.fetchAdd(1, .monotonic);
        return self.connectionFrom(inner_conn);
    }

    pub fn connect_by_id(self: *Endpoint, node_id: key.NodeId, alpn: []const u8) !Connection {
        return self.connectById(node_id, alpn);
    }

    pub fn accept(self: *Endpoint) !Connection {
        {
            self.state_mu.lockUncancelable(self.io_inst);
            const is_closed = self.closed_state;
            self.state_mu.unlock(self.io_inst);
            if (is_closed) return error.EndpointClosed;
        }
        const inner_conn = try self.inner.transport().accept();
        errdefer inner_conn.close();
        // FR3 R2: an accept that finishes while close() ran is not handed out.
        if (self.closed()) return error.EndpointClosed;
        try self.rememberRemoteNode(inner_conn.remoteNodeId(), "accept");
        if (inner_conn.remoteAddress()) |ip| {
            try self.rememberRemoteObservedAddr(inner_conn.remoteNodeId(), ip, "accept");
        }
        _ = self.metrics_state.accept_successes.fetchAdd(1, .monotonic);
        return self.connectionFrom(inner_conn);
    }

    pub fn tryAcceptReady(self: *Endpoint) !?Connection {
        {
            self.state_mu.lockUncancelable(self.io_inst);
            const is_closed = self.closed_state;
            self.state_mu.unlock(self.io_inst);
            if (is_closed) return error.EndpointClosed;
        }
        const inner_conn = (try self.inner.tryAcceptReady()) orelse return null;
        errdefer inner_conn.close();
        if (self.closed()) return error.EndpointClosed; // FR3 R2, as in `connect`/`accept`
        try self.rememberRemoteNode(inner_conn.remoteNodeId(), "accept-ready");
        if (inner_conn.remoteAddress()) |ip| {
            try self.rememberRemoteObservedAddr(inner_conn.remoteNodeId(), ip, "accept-ready");
        }
        _ = self.metrics_state.accept_successes.fetchAdd(1, .monotonic);
        return self.connectionFrom(inner_conn);
    }

    /// Accept-side 0-RTT handoff: a server connection with early read keys live
    /// before the full handshake. Null when no early accept is ready.
    pub fn tryAcceptReadyZeroRtt(self: *Endpoint) !?Connection {
        {
            self.state_mu.lockUncancelable(self.io_inst);
            const is_closed = self.closed_state;
            self.state_mu.unlock(self.io_inst);
            if (is_closed) return error.EndpointClosed;
        }
        const inner_conn = (try self.inner.tryAcceptReadyZeroRtt()) orelse return null;
        errdefer inner_conn.close();
        if (self.closed()) return error.EndpointClosed; // FR3 R2, as in `connect`/`accept`
        try self.rememberRemoteNode(inner_conn.remoteNodeId(), "accept-0rtt");
        if (inner_conn.remoteAddress()) |ip| {
            try self.rememberRemoteObservedAddr(inner_conn.remoteNodeId(), ip, "accept-0rtt");
        }
        _ = self.metrics_state.accept_successes.fetchAdd(1, .monotonic);
        return self.connectionFrom(inner_conn);
    }

    /// Borrowed slice of the configured/server ALPN set (valid until the next
    /// `setAlpns`).
    /// FR3 R9: snapshot copy of the configured ALPN set. The returned
    /// slices point into `out_storage` (caller-owned stack storage copied
    /// under `state_mu`), never into endpoint storage another call may
    /// replace via `setAlpns`.
    pub fn alpns(self: *const Endpoint, out_storage: *[max_alpns][max_alpn_len]u8, out: *[max_alpns][]const u8) []const []const u8 {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        for (m.alpn_slices[0..m.alpn_count], 0..) |slice, i| {
            @memcpy(out_storage[i][0..slice.len], slice);
            out.*[i] = out_storage[i][0..slice.len];
        }
        return out.*[0..m.alpn_count];
    }

    fn validateAlpns(source: []const []const u8) error{InvalidAlpn}!void {
        if (source.len == 0 or source.len > max_alpns) return error.InvalidAlpn;
        for (source) |alpn| {
            if (alpn.len == 0 or alpn.len > max_alpn_len) return error.InvalidAlpn;
        }
    }

    /// Caller holds `state_mu` (init or setAlpns).
    fn loadAlpns(self: *Endpoint, source: []const []const u8) error{InvalidAlpn}!void {
        try validateAlpns(source);
        self.alpn_count = source.len;
        for (source, 0..) |alpn, i| {
            @memcpy(self.alpn_storage[i][0..alpn.len], alpn);
            self.alpn_storage[i][alpn.len] = 0;
            self.alpn_lens[i] = alpn.len;
            self.alpn_z[i] = self.alpn_storage[i][0..alpn.len :0];
            self.alpn_slices[i] = self.alpn_storage[i][0..alpn.len];
        }
    }

    fn connectAlpnMatches(self: *const Endpoint, alpn: []const u8) bool {
        return self.alpnConfigured(alpn);
    }

    fn alpnConfigured(self: *const Endpoint, alpn: []const u8) bool {
        const m: *Endpoint = @constCast(self);
        m.state_mu.lockUncancelable(m.io_inst);
        defer m.state_mu.unlock(m.io_inst);
        var i: usize = 0;
        while (i < m.alpn_count) : (i += 1) {
            if (std.mem.eql(u8, m.alpn_slices[i], alpn)) return true;
        }
        return false;
    }

    fn alpnInSet(set: []const []const u8, alpn: []const u8) bool {
        for (set) |item| {
            if (std.mem.eql(u8, item, alpn)) return true;
        }
        return false;
    }

    fn rememberRemoteAddr(self: *Endpoint, remote_addr: EndpointAddr, provenance: []const u8) !void {
        const info = try discovery.EndpointInfo.fromNodeAddrWithMetadata(self.allocator, remote_addr, null, .{
            .provenance = provenance,
            .last_updated = discovery.Timestamp.now(),
        });
        try self.putRemoteInfo(info);
    }

    fn rememberRemoteNode(self: *Endpoint, node_id: key.NodeId, provenance: []const u8) !void {
        const info = try discovery.EndpointInfo.fromPartsWithMetadata(self.allocator, node_id, &.{}, null, .{
            .provenance = provenance,
            .last_updated = discovery.Timestamp.now(),
        });
        try self.putRemoteInfo(info);
    }

    /// Merge a transport-observed peer socket address into the remote-info
    /// cache: the observed address AUGMENTS the record (union with already
    /// known addrs, existing user_data preserved) rather than replacing it,
    /// so a relay-URL record from discovery is never clobbered by the direct
    /// path observation. Read-merge-write happens under `state_mu`.
    fn rememberRemoteObservedAddr(self: *Endpoint, node_id: key.NodeId, ip: net.IpAddress, provenance: []const u8) !void {
        const observed: TransportAddr = .{ .ip = ip };
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        var addrs: std.ArrayList(TransportAddr) = .empty;
        defer addrs.deinit(self.allocator);
        try addrs.append(self.allocator, observed);
        var user_data: ?[]const u8 = null;
        if (self.remote_infos.get(node_id.bytes)) |existing| {
            for (existing.addrs) |item| {
                if (!item.eql(observed)) try addrs.append(self.allocator, item);
            }
            user_data = existing.user_data;
        }
        const info = try discovery.EndpointInfo.fromPartsWithMetadata(self.allocator, node_id, addrs.items, user_data, .{
            .provenance = provenance,
            .last_updated = discovery.Timestamp.now(),
        });
        try self.putRemoteInfoLocked(info);
    }

    fn putRemoteInfo(self: *Endpoint, info: discovery.EndpointInfo) !void {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        return self.putRemoteInfoLocked(info);
    }

    /// Caller holds `state_mu`.
    fn putRemoteInfoLocked(self: *Endpoint, info: discovery.EndpointInfo) !void {
        var owned = info;
        errdefer owned.deinit(self.allocator);
        const gop = try self.remote_infos.getOrPut(owned.node_id.bytes);
        if (gop.found_existing) gop.value_ptr.deinit(self.allocator);
        gop.value_ptr.* = owned;
    }

    pub fn remoteInfo(self: *Endpoint, node_id: key.NodeId) !?discovery.EndpointInfo {
        self.state_mu.lockUncancelable(self.io_inst);
        defer self.state_mu.unlock(self.io_inst);
        const info = self.remote_infos.get(node_id.bytes) orelse return null;
        const owned = try info.clone(self.allocator);
        return owned;
    }

    pub fn remote_info(self: *Endpoint, node_id: key.NodeId) !?discovery.EndpointInfo {
        return self.remoteInfo(node_id);
    }
};

pub const Connection = struct {
    endpoint: *Endpoint,
    /// FR3 R7 lifetime fence captured at bind (L6 T2-10 lineage): the
    /// endpoint's never-freed slot plus its generation. Every operation pins
    /// the slot with atomic fetch-adds (no process-wide lock, no search)
    /// before touching endpoint or engine memory; `Endpoint.deinit` marks
    /// the slot closing first (new operations fail closed: NotConnected /
    /// null / zeroed / no-op) and waits for the count to reach zero before
    /// stopping the engine and freeing storage. The slot outlives the
    /// endpoint, so a stale Connection always reads valid memory.
    lifetime_slot: *LifetimeSlot,
    endpoint_generation: u64,
    /// Caller-visible IO snapshot so `io()` stays answerable after teardown.
    io_inst: std.Io,
    inner: tr.Connection,

    /// FR1 R2 / FR3 R7: acquire a lifetime pin for the duration of one
    /// operation. The pin increments the slot count atomically, so
    /// `Endpoint.deinit` cannot free the endpoint/engine storage until
    /// `release()` runs. Returns null (fail closed) when the slot generation
    /// moved on (endpoint deinited and slot reused) or is closing.
    fn pinEndpoint(self: Connection) ?OperationPin {
        if (!slotAcquire(self.lifetime_slot, self.endpoint_generation)) return null;
        return .{ .endpoint = self.endpoint, .slot = self.lifetime_slot };
    }

    /// Test-only fence probe (FR3 nit: compiled out of release products;
    /// only tests call it). True only while the endpoint that produced this
    /// Connection is still live (not yet `deinit`ed).
    pub fn endpointLive(self: Connection) bool {
        if (comptime !test_hooks_enabled) @compileError("endpointLive is test-only");
        const pin = self.pinEndpoint() orelse return false;
        pin.release();
        return true;
    }

    // Receive-stream terminal-consumption obligation (design §8.1): these
    // wrappers hand streams to library users and do not consume them. A
    // receive stream MUST be read through terminal delivery (EOF or reset
    // observed) or explicitly stopped (`stop()`); dropping the handle without
    // either action does not release engine stream credit and can pin the
    // peer's slot/credit. For bidi streams the send half must also settle
    // before the engine slot is reusable.
    /// Returned bidi stream: finish with it (terminal send settle + receive
    /// terminal delivery or `stop()`) before `Endpoint.deinit` (R8).
    pub fn openBi(self: Connection) tr.Error!tr.BiStream {
        const pin = self.pinEndpoint() orelse return error.NotConnected;
        defer pin.release();
        return self.inner.openBi();
    }

    /// Returned bidi stream: finish with it before `Endpoint.deinit` (R8).
    pub fn acceptBi(self: Connection) tr.Error!tr.BiStream {
        const pin = self.pinEndpoint() orelse return error.NotConnected;
        defer pin.release();
        return self.inner.acceptBi();
    }

    /// Returned send stream: finish with it before `Endpoint.deinit` (R8).
    pub fn openUni(self: Connection) tr.Error!tr.SendStream {
        const pin = self.pinEndpoint() orelse return error.NotConnected;
        defer pin.release();
        return self.inner.openUni();
    }

    /// Returned receive stream: read through terminal delivery (EOF/reset) or
    /// call `stop()` before dropping it (design §8.1), and finish with it
    /// before `Endpoint.deinit` (R8).
    pub fn acceptUni(self: Connection) tr.Error!tr.RecvStream {
        const pin = self.pinEndpoint() orelse return error.NotConnected;
        defer pin.release();
        return self.inner.acceptUni();
    }

    /// Limit the waits on this connection's stream accepts (`acceptBi` /
    /// `acceptUni`); `null` clears the limit. See `tr.Connection.setAcceptTimeout`.
    pub fn setAcceptTimeout(self: Connection, timeout_ns: ?i64) void {
        const pin = self.pinEndpoint() orelse return;
        defer pin.release();
        self.inner.setAcceptTimeout(timeout_ns);
    }

    pub fn remoteNodeId(self: Connection) key.NodeId {
        const pin = self.pinEndpoint() orelse return std.mem.zeroes(key.NodeId);
        defer pin.release();
        return self.inner.remoteNodeId();
    }

    /// FR3c: owned by-value negotiated-ALPN snapshot (see `tr.Connection`).
    /// Post-teardown returns null.
    pub fn alpn(self: Connection) ?tr.Connection.Alpn {
        const pin = self.pinEndpoint() orelse return null;
        defer pin.release();
        if (comptime test_hooks_enabled) {
            if (ConnectionPinPause.hit() and ConnectionPinPause.wasDestroyedDuring(@intFromPtr(pin.endpoint))) return null;
        }
        return self.inner.alpn();
    }

    /// The peer's socket address as observed by the transport, or null when
    /// the path has none (e.g. pure relay). Post-teardown returns null.
    pub fn remoteAddress(self: Connection) ?net.IpAddress {
        const pin = self.pinEndpoint() orelse return null;
        defer pin.release();
        return self.inner.remoteAddress();
    }

    /// Closes immediately with a peer-visible QUIC application error code and
    /// reason, matching iroh's `Connection::close(error_code, reason)`.
    pub fn close(self: Connection, error_code: u64, reason: []const u8) void {
        const pin = self.pinEndpoint() orelse return;
        defer pin.release();
        self.inner.closeWith(error_code, reason);
    }

    /// Convenience for legacy call sites that need the engine's historical
    /// default application close (code 0). New callers that communicate a
    /// close cause should use `close`.
    pub fn closeDefault(self: Connection) void {
        const pin = self.pinEndpoint() orelse return;
        defer pin.release();
        self.inner.close();
    }

    pub fn io(self: Connection) std.Io {
        const pin = self.pinEndpoint() orelse return self.io_inst;
        defer pin.release();
        return self.inner.io();
    }

    pub fn sendDatagram(self: Connection, bytes: []const u8) DatagramError!void {
        const pin = self.pinEndpoint() orelse return error.NotConnected;
        defer pin.release();
        const ep = pin.endpoint;
        try factory.connectionSendDatagram(ep.inner, self.inner, bytes);
        _ = ep.metrics_state.datagrams_sent.fetchAdd(1, .monotonic);
    }

    pub fn send_datagram(self: Connection, bytes: []const u8) DatagramError!void {
        return self.sendDatagram(bytes);
    }

    /// Reads one DATAGRAM into caller-owned storage. The returned slice points
    /// into `buffer`; null means the bounded wait elapsed without a datagram.
    pub fn readDatagram(self: Connection, buffer: []u8, timeout_ns: i64) DatagramError!?[]u8 {
        const pin = self.pinEndpoint() orelse return error.NotConnected;
        defer pin.release();
        const ep = pin.endpoint;
        const out = try factory.connectionReadDatagram(ep.inner, self.inner, buffer, timeout_ns);
        if (out != null) _ = ep.metrics_state.datagrams_received.fetchAdd(1, .monotonic);
        return out;
    }

    pub fn read_datagram(self: Connection, buffer: []u8, timeout_ns: i64) DatagramError!?[]u8 {
        return self.readDatagram(buffer, timeout_ns);
    }

    pub fn maxDatagramSize(self: Connection) ?usize {
        const pin = self.pinEndpoint() orelse return null;
        defer pin.release();
        return factory.connectionMaxDatagramSize(pin.endpoint.inner, self.inner);
    }

    /// Currently selected path (relay vs direct IP), or null if the engine
    /// has not selected one / does not yet expose selection. Required by
    /// patchbay NAT/path-migration oracle rows — connectivity alone is not
    /// enough evidence for those scenarios.
    pub fn selectedPath(self: Connection) ?factory.SelectedPath {
        const pin = self.pinEndpoint() orelse return null;
        defer pin.release();
        return factory.connectionSelectedPath(pin.endpoint.inner, self.inner);
    }

    pub fn selected_path(self: Connection) ?factory.SelectedPath {
        return self.selectedPath();
    }

    pub fn stats(self: Connection) tr.ConnectionStats {
        const pin = self.pinEndpoint() orelse return .{};
        defer pin.release();
        return self.inner.stats();
    }
};

test "public Endpoint Options are a Zig-native builder/config facade" {
    const opts = Options{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xAB} ** 32),
        .congestion_kind = .new_reno,
        .alpns = &.{ "one", "two" },
        .dns_resolver = .system,
        .proxy_url = "http://127.0.0.1:8080",
        .ca_tls_config = .{ .pem_path = "relay-testdata/test-cert.pem" },
    };
    var config = try RuntimeConfig.init(opts);
    try std.testing.expectEqual(@as(usize, 2), opts.alpns.len);
    try std.testing.expectEqual(factory.CongestionKind.new_reno, opts.congestion_kind);
    try std.testing.expectEqual(DnsResolver.system, config.dns_resolver.?);
    try std.testing.expectEqualStrings("http://127.0.0.1:8080", config.proxyUrl().?);
    switch (config.caTlsConfig()) {
        .pem_path => |p| try std.testing.expectEqualStrings("relay-testdata/test-cert.pem", p),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(@TypeOf(Builder{}) == Options);
}

test "public Endpoint connectById requires a configured discovery client" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xCD} ** 32),
        .alpns = &.{default_alpn},
    });
    defer ep.deinit();

    const remote = key.SecretKey.fromBytes([_]u8{0xCE} ** 32).public();
    try std.testing.expectError(error.DiscoveryUnavailable, ep.connectById(remote, default_alpn));
    try std.testing.expectEqual(@as(u64, 1), ep.metrics().connect_attempts);
    try std.testing.expectEqual(@as(u64, 0), ep.metrics().connect_successes);
}

test "public Endpoint deinit zeroizes facade secret_key without touching caller copy" {
    const backing = try std.heap.page_allocator.alloc(u8, 32 * 1024 * 1024);
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const seed = [_]u8{0x42} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const endpoint = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = caller_secret,
        .alpns = &.{default_alpn},
    });
    try std.testing.expectEqual(seed, endpoint.secret_key.toBytes());
    endpoint.deinit();

    try std.testing.expectEqual([_]u8{0} ** 32, endpoint.secret_key.toBytes());
    try std.testing.expectEqual(seed, caller_secret.toBytes());
}

fn failingAddressLookupBuilder(ctx: *anyopaque, ep: *Endpoint) anyerror!discovery_address_lookup.AddressLookup {
    _ = ctx;
    _ = ep;
    return error.AddressLookupBuilderFailed;
}

test "public Endpoint init-failure zeroizes facade secret_key without touching caller copy" {
    const backing = try std.heap.page_allocator.alloc(u8, 32 * 1024 * 1024);
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const seed = [_]u8{0x6b} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    var ctx: u8 = 0;
    const builder = AddressLookupBuilder{ .context = &ctx, .buildFn = failingAddressLookupBuilder };

    const result = Endpoint.init(allocator, std.testing.io, .{
        .secret_key = caller_secret,
        .alpns = &.{default_alpn},
        .address_lookup_builders = &.{builder},
    });
    try std.testing.expectError(error.AddressLookupBuilderFailed, result);

    const endpoint: *Endpoint = @ptrCast(@alignCast(backing.ptr));
    try std.testing.expectEqual([_]u8{0} ** 32, endpoint.secret_key.toBytes());
    try std.testing.expectEqual(seed, caller_secret.toBytes());
}

test "public Endpoint address watch, runtime external addrs, relay status, and close waiter" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
    });
    defer ep.deinit();

    var watcher = ep.watchAddr();
    var initial = try watcher.get();
    defer initial.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 0), initial.version);
    try std.testing.expect(initial.endpoint_addr.id.eql(ep.id()));
    try std.testing.expect(initial.endpoint_addr.firstIpAddr() != null);
    {
        const status = try ep.homeRelayStatus();
        defer ep.deinitStatus(status);
        try std.testing.expectEqual(HomeRelayState.disabled, status.state);
    }

    const external_ip = try net.IpAddress.parse("203.0.113.7", 12345);
    try std.testing.expect(try ep.addExternalAddr(.{ .ip = external_ip }));
    try std.testing.expect(!try ep.addExternalAddr(.{ .ip = external_ip }));

    // The external-addr add published version 1 while the watcher sat at
    // version 0, so updated() returns it without blocking.
    var changed = try watcher.updated();
    defer changed.deinit(allocator);
    try std.testing.expectEqual(@as(u64, 1), changed.version);
    var ips = changed.endpoint_addr.ipAddrs();
    var saw_external = false;
    while (ips.next()) |ip| {
        if (std.meta.eql(ip, external_ip)) saw_external = true;
    }
    try std.testing.expect(saw_external);

    try std.testing.expect(try ep.removeExternalAddr(.{ .ip = external_ip }));
    var removed = try ep.addr();
    defer removed.deinit(allocator);
    var after_ips = removed.ipAddrs();
    while (after_ips.next()) |ip| {
        try std.testing.expect(!std.meta.eql(ip, external_ip));
    }

    ep.close();
    try std.testing.expect(ep.closed());
    ep.wait_closed();
    {
        const closed_status = try ep.home_relay_status();
        defer ep.deinitStatus(closed_status);
        try std.testing.expectEqual(HomeRelayState.disabled, closed_status.state);
    }
    try std.testing.expectError(error.EndpointClosed, ep.setAlpns(&.{default_alpn}));
    // Post-close address mutation is rejected too (close-waiter parity: the
    // public API fails closed on every mutation path, not just dial/accept).
    try std.testing.expectError(error.EndpointClosed, ep.addExternalAddr(.{ .ip = external_ip }));
    try std.testing.expectError(error.EndpointClosed, ep.removeExternalAddr(.{ .ip = external_ip }));
    // FR4: the test-utils-only relay-certificate skip setter fails closed too.
    // Default builds do not compile the skip variant, so the guard is
    // comptime-dead there.
    if (comptime product_flags.test_utils) {
        try std.testing.expectError(error.EndpointClosed, ep.setInsecureSkipRelayCertVerify(true));
    }
}

test "public Endpoint netReport is endpoint-composed" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xCF} ** 32),
        .alpns = &.{default_alpn},
    });
    defer ep.deinit();

    // Relay-disabled endpoint: the report names no relay and still collects
    // real UDP path facts (never a throwaway-relay stand-in).
    const report = try ep.netReport();
    defer report.deinit(allocator);
    try std.testing.expect(report.relay_url == null);
    try std.testing.expect(!report.relay_connected);
    try std.testing.expect(report.relay_latency_us == null);
    try std.testing.expect(report.udp_ipv4_loopback);
}

// Mutation-red control for core-net-report: the report MUST reflect the
// endpoint's live state — a throwaway-relay probe would report a URL the
// endpoint never configured and connected=false after online(); both are
// asserted against the endpoint's real configured home relay.
test "Endpoint netReport reflects the live configured home relay" {
    const allocator = std.testing.allocator;
    const relay_server = @import("root.zig").relay.server;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const relay_accept = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        relay_accept.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});

    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD0} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .ca_tls_config = .{ .pem_path = "relay-testdata/test-cert.pem" },
        .publish_on_online = false,
    });
    defer ep.deinit();

    // Pre-online: configured but not connected.
    {
        const report = try ep.netReport();
        defer report.deinit(allocator);
        try std.testing.expectEqualStrings(relay_url, report.relay_url.?);
        try std.testing.expect(!report.relay_connected);
        try std.testing.expect(report.relay_latency_us != null);
    }

    try ep.online();
    try std.testing.expect(ep.isOnline());

    // Post-online: the live session shows through.
    {
        const report = try ep.netReport();
        defer report.deinit(allocator);
        try std.testing.expectEqualStrings(relay_url, report.relay_url.?);
        try std.testing.expect(report.relay_connected);
        try std.testing.expect(report.relay_latency_us != null);
        try std.testing.expect(report.udp_ipv4_loopback);
    }
}

test "Endpoint.online disabled mode is immediate" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD1} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(ep.isOnline());
}

test "Endpoint.online custom home relay applies ca_tls_config (wss effect)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const relay_server = @import("root.zig").relay.server;

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});

    // system_roots must REJECT the self-signed test cert.
    // publish_on_online=false: this test isolates DERP TLS, not pkarr.
    const strict = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD2} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .ca_tls_config = .system_roots,
        .publish_on_online = false,
    });
    defer strict.deinit();
    try std.testing.expectError(error.TlsHandshakeFailed, strict.online());
    try std.testing.expect(!strict.isOnline());
    const failed_status = try strict.home_relay_status();
    defer strict.deinitStatus(failed_status);
    try std.testing.expectEqual(HomeRelayState.failed, failed_status.state);
    try std.testing.expectEqual(error.TlsHandshakeFailed, failed_status.last_error.?);

    // An EXPLICIT fixture anchor must ACCEPT the same cert — effect, not
    // retention (the trust input threads to the shared validator).
    const loose = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD3} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .ca_tls_config = .{ .pem_path = "relay-testdata/test-cert.pem" },
        .publish_on_online = false,
    });
    defer loose.deinit();
    try loose.online();
    try std.testing.expect(loose.isOnline());
    {
        const owned = (try loose.homeRelayUrl()) orelse return error.TestUnexpectedResult;
        defer allocator.free(owned);
        try std.testing.expectEqualStrings(relay_url, owned);
    }
    try std.testing.expect(!loose.didPublishOnOnline());
}

test "Endpoint.online custom + local pkarr publishes relay-only record" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const relay_server = @import("root.zig").relay.server;
    const discovery_server = @import("root.zig").discovery_server;

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();
    var pkarr_listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer pkarr_listener.deinit(io);
    const pkarr_port = pkarr_listener.socket.address.getPort();
    const ServeCtx = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        listener: *std.Io.net.Server,
        store: *discovery.PacketStore,
        count: usize,
    };
    var sctx: ServeCtx = .{
        .io = io,
        .allocator = allocator,
        .listener = &pkarr_listener,
        .store = &store,
        .count = 2, // PUT + GET
    };
    const pkarr_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *ServeCtx) void {
            var i: usize = 0;
            while (i < c.count) : (i += 1) {
                const stream = c.listener.accept(c.io) catch continue;
                defer stream.close(c.io);
                discovery_server.handleStream(c.io, c.allocator, c.store, stream) catch {};
            }
        }
    }.run, .{&sctx});
    defer pkarr_thread.join();

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var pkarr_buf: [64]u8 = undefined;
    const pkarr_url = try std.fmt.bufPrint(&pkarr_buf, "http://127.0.0.1:{d}/pkarr", .{pkarr_port});

    const ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD4} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(ep.isOnline());
    try std.testing.expect(ep.didPublishOnOnline());

    // Resolve what was published — must be relay-only (no IP).
    var http = https_client.Client.init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });
    var resolved = try discovery.resolvePkarrRelay(allocator, &http, pkarr_url, ep.id());
    defer resolved.deinit(allocator);
    try std.testing.expect(resolved.firstRelayUrl() != null);
    var ip_it = resolved.ipAddrs();
    try std.testing.expect(ip_it.next() == null);
}

test "Endpoint.online default mode resolves first prod map URL without dialing n0" {
    // Structural: resolveHomeRelayUrl path for .default without network.
    // We do not call online() here (would dial public n0).
    const allocator = std.testing.allocator;
    var first = try defaults.prod.firstRelayUrl(allocator);
    defer first.deinit(allocator);
    try std.testing.expect(std.mem.indexOf(u8, first.asString(), "relay.n0.iroh.link") != null);

    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD5} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .default,
        .publish_on_online = false,
    });
    defer ep.deinit();
    try std.testing.expect(ep.relayMode() == .default or ep.relayMode() == .staging);
}

// REAL NodeId-only path: local wss home relay + local pkarr + two public
// Endpoints. Client dials server.id() with allow_direct_addresses=false and
// completes a bi-stream transfer. No caller-supplied direct IP.
test "Endpoint NodeId-only connect via home relay + pkarr (no direct address)" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const relay_server = @import("root.zig").relay.server;
    const discovery_server = @import("root.zig").discovery_server;

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const relay_accept = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        relay_accept.join();
    }

    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();
    var pkarr_listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer pkarr_listener.deinit(io);
    const pkarr_port = pkarr_listener.socket.address.getPort();
    // Serve several HTTP requests (server publish PUT, client resolve GET, retries).
    const ServeCtx = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        listener: *std.Io.net.Server,
        store: *discovery.PacketStore,
        stopped: *std.atomic.Value(bool),
    };
    var stopped = std.atomic.Value(bool).init(false);
    var sctx: ServeCtx = .{
        .io = io,
        .allocator = allocator,
        .listener = &pkarr_listener,
        .store = &store,
        .stopped = &stopped,
    };
    const pkarr_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *ServeCtx) void {
            while (!c.stopped.load(.acquire)) {
                const stream = c.listener.accept(c.io) catch continue;
                defer stream.close(c.io);
                discovery_server.handleStream(c.io, c.allocator, c.store, stream) catch {};
            }
        }
    }.run, .{&sctx});
    defer {
        stopped.store(true, .release);
        // Unblock accept with a dummy connection.
        if (pkarr_listener.socket.address.connect(io, .{ .mode = .stream }) catch null) |s| {
            s.close(io);
        }
        pkarr_thread.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var pkarr_buf: [64]u8 = undefined;
    const pkarr_url = try std.fmt.bufPrint(&pkarr_buf, "http://127.0.0.1:{d}/pkarr", .{pkarr_port});

    const node_id_alpn: [:0]const u8 = "iroh-node-id-only/0";
    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xE0} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{node_id_alpn},
        .accept_unknown_peer = true,
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
    });
    defer server_ep.deinit();
    try server_ep.online();
    try std.testing.expect(server_ep.didPublishOnOnline());
    const server_id = server_ep.id();

    var http = https_client.Client.init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });
    var discovery_client = discovery.DiscoveryClient{
        .allocator = allocator,
        .http_client = &http,
        .pkarr_relay_url = pkarr_url,
        .doh_url = null, // force pkarr path only
    };

    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{node_id_alpn},
        .discovery_client = &discovery_client,
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = false, // client need not publish for this proof
    });
    defer client_ep.deinit();
    try client_ep.online();

    // Preflight: resolve is relay-only.
    {
        var info = try discovery_client.resolve(server_id);
        defer info.deinit(allocator);
        try std.testing.expect(info.firstRelayUrl() != null);
        var ip_it = info.ipAddrs();
        try std.testing.expect(ip_it.next() == null);
    }

    var accept_future = io.async(struct {
        fn run(ep: *Endpoint) !Connection {
            return ep.accept();
        }
    }.run, .{server_ep});

    const client_conn = try client_ep.connectByIdWithOpts(server_id, node_id_alpn, .{
        .allow_direct_addresses = false,
    });
    defer client_conn.closeDefault();

    const server_conn = try accept_future.await(io);
    defer server_conn.closeDefault();

    const payload = "node-id-only-hello";
    const client_stream = try client_conn.openBi();
    var client_wbuf: [64]u8 = undefined;
    var client_sw = client_stream.send.writer(client_wbuf[0..]);
    try client_sw.writer().writeAll(payload);
    try client_stream.send.finish(&client_sw);

    const server_stream = try server_conn.acceptBi();
    var server_rbuf: [64]u8 = undefined;
    var server_sr = server_stream.recv.reader(server_rbuf[0..]);
    var buf: [64]u8 = undefined;
    const n = try server_sr.reader().readSliceShort(&buf);
    try std.testing.expectEqualStrings(payload, buf[0..n]);

    var client_remote = (try client_ep.remoteInfo(server_id)).?;
    defer client_remote.deinit(allocator);
    try std.testing.expectEqualStrings("connect-by-id", client_remote.provenance.?);
    try std.testing.expect(client_remote.last_updated != null);
    try std.testing.expect(client_remote.firstRelayUrl() != null);

    var server_remote = (try server_ep.remoteInfo(client_ep.id())).?;
    defer server_remote.deinit(allocator);
    try std.testing.expectEqualStrings("accept", server_remote.provenance.?);
    try std.testing.expect(server_remote.last_updated != null);
}

// Mutation-red control for core-close-waiters: close() must deterministically
// close LIVE backend connections (peer observes ConnectionLost, not a
// facade-only flag), wake waitClosed() waiters, and reject post-close
// mutation. A facade-only close leaves the peer's acceptBi blocking to its
// deadline (error.Timeout), which this test distinguishes.
test "Endpoint.close closes live backend connections, wakes waiters, rejects mutation" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const close_alpn: [:0]const u8 = "iroh-close-waiters/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xF0} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{close_alpn},
                .accept_unknown_peer = true,
            });
            defer server_ep.deinit();
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xF1} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{close_alpn},
            });
            defer client_ep.deinit();

            var accept_future = io.async(struct {
                fn run(ep: *Endpoint) !Connection {
                    return ep.accept();
                }
            }.run, .{server_ep});

            var remote = try EndpointAddr.fromParts(
                allocator,
                server_ep.id(),
                &.{.{ .ip = server_ep.localAddress() }},
            );
            defer remote.deinit(allocator);
            const client_conn = try client_ep.connect(remote, close_alpn);
            defer client_conn.closeDefault();
            const server_conn = try accept_future.await(io);
            defer server_conn.closeDefault();

            // A waiter parked in waitClosed() before close() must be woken.
            var done = std.atomic.Value(bool).init(false);
            const waiter_thread = try std.Thread.spawn(.{}, struct {
                fn run(ep: *Endpoint, flag: *std.atomic.Value(bool)) void {
                    ep.waitClosed();
                    flag.store(true, .release);
                }
            }.run, .{ server_ep, &done });

            server_ep.close();
            try std.testing.expect(server_ep.closed());
            try std.testing.expectError(error.EndpointClosed, server_ep.accept());
            const post_close_addr = try net.IpAddress.parse("203.0.113.9", 9999);
            try std.testing.expectError(error.EndpointClosed, server_ep.addExternalAddr(.{ .ip = post_close_addr }));

            var waited: usize = 0;
            while (!done.load(.acquire) and waited < 200) : (waited += 1) {
                io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
            }
            try std.testing.expect(done.load(.acquire));
            waiter_thread.join();

            // The peer observes the deterministic backend close, never the
            // Timeout a facade-only close would leave it to. The error is
            // engine-defined: ConnectionLost (picoquic waiter sweep) or
            // NotConnected (noq reclaims the entry before the accept runs).
            if (client_conn.acceptBi()) |_| {
                return error.TestUnexpectedResult; // close did not reach the backend
            } else |err| switch (err) {
                error.ConnectionLost, error.NotConnected => {},
                else => return err,
            }
        }
    }
}

// Mutation-RED: route Connection.close through the legacy parameterless
// transport close (or hard-code code 0) and this peer observes 0 instead of
// close_code. Drop the reason plumbing and the peer's exact reason differs.
test "public Connection.close carries application code and reason to a Zig peer" {
    if (comptime !product_flags.has_noq) return;

    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const close_alpn: [:0]const u8 = "iroh-close-code-reason/0";

    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{close_alpn},
        .accept_unknown_peer = true,
    });
    defer server_ep.deinit();
    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0xC2} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{close_alpn},
    });
    defer client_ep.deinit();

    var accept_future = io.async(struct {
        fn run(ep: *Endpoint) !Connection {
            return ep.accept();
        }
    }.run, .{server_ep});
    var remote = try EndpointAddr.fromParts(
        allocator,
        server_ep.id(),
        &.{.{ .ip = server_ep.localAddress() }},
    );
    defer remote.deinit(allocator);
    const client_conn = try client_ep.connect(remote, close_alpn);
    defer client_conn.closeDefault();
    const server_conn = try accept_future.await(io);
    defer server_conn.closeDefault();

    const close_code: u64 = 0x6a;
    const close_reason = "application shutdown";
    client_conn.close(close_code, close_reason);

    for (0..200) |_| {
        server_conn.inner.impl.endpoint.pumpForTest() catch |err| switch (err) {
            error.ConnectionLost => {},
            else => return err,
        };
        if (server_conn.inner.impl.entry.?.driver.peerCloseFrameForTest()) |observed| {
            try std.testing.expect(observed.is_app);
            try std.testing.expectEqual(close_code, observed.error_code);
            try std.testing.expectEqualStrings(close_reason, observed.reason);
            return;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    return error.TestExpectedPeerClose;
}

// Mutation-red control for core-endpoint-address-watch: updated() must BLOCK
// until a real mutation publishes a new address version — a snapshot-only
// stub or a missing condvar broadcast leaves the watcher thread parked and
// fails the bounded-wait assertion — and close() must terminate the feed.
test "Endpoint address watcher blocks until mutation and terminates on close" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xC3} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
    });
    defer ep.deinit();

    var watcher = ep.watchAddr();
    var initial = try watcher.get();
    defer initial.deinit(allocator);

    const WatchCtx = struct {
        watcher: *AddressWatcher,
        result: ?AddressSnapshot = null,
        // 0 = still parked/running, 1 = woke with a snapshot, 2 = feed terminated.
        state: std.atomic.Value(u8) = .init(0),

        fn run(ctx: *@This()) void {
            const got = ctx.watcher.updated() catch {
                ctx.state.store(2, .release);
                return;
            };
            ctx.result = got;
            ctx.state.store(1, .release);
        }
    };

    // Phase 1: a parked watcher wakes with the new version on mutation.
    var ctx1: WatchCtx = .{ .watcher = &watcher };
    const t1 = try std.Thread.spawn(.{}, WatchCtx.run, .{&ctx1});
    io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    try std.testing.expectEqual(@as(u8, 0), ctx1.state.load(.acquire)); // no spurious wake
    const watched_ip = try net.IpAddress.parse("203.0.113.8", 12345);
    try std.testing.expect(try ep.addExternalAddr(.{ .ip = watched_ip }));
    var waited: usize = 0;
    while (ctx1.state.load(.acquire) == 0 and waited < 200) : (waited += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u8, 1), ctx1.state.load(.acquire));
    t1.join();
    try std.testing.expect(ctx1.result != null);
    var snap1 = ctx1.result.?;
    defer snap1.deinit(allocator);
    try std.testing.expect(snap1.version > initial.version);
    var saw_watched = false;
    var ips = snap1.endpoint_addr.ipAddrs();
    while (ips.next()) |ip| {
        if (std.meta.eql(ip, watched_ip)) saw_watched = true;
    }
    try std.testing.expect(saw_watched);

    // Phase 2: close() terminates a parked feed with error.EndpointClosed.
    var ctx2: WatchCtx = .{ .watcher = &watcher };
    const t2 = try std.Thread.spawn(.{}, WatchCtx.run, .{&ctx2});
    io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    try std.testing.expectEqual(@as(u8, 0), ctx2.state.load(.acquire)); // still parked
    ep.close();
    waited = 0;
    while (ctx2.state.load(.acquire) == 0 and waited < 200) : (waited += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u8, 2), ctx2.state.load(.acquire));
    t2.join();
    try std.testing.expect(ctx2.result == null);
}

// Mutation-red control for core-endpoint-remote-info-cache: after a real
// connect/accept, the ACCEPT side's remote-info record must carry the
// transport-observed peer socket address — pre-seam it was NodeId-only, so
// an assertion on the observed loopback addr fails without the seam.
test "Endpoint remote info caches transport-observed accept-side addresses" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const info_alpn: [:0]const u8 = "iroh-remote-info/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xF2} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{info_alpn},
                .accept_unknown_peer = true,
            });
            defer server_ep.deinit();
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xF3} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{info_alpn},
            });
            defer client_ep.deinit();

            var accept_future = io.async(struct {
                fn run(ep: *Endpoint) !Connection {
                    return ep.accept();
                }
            }.run, .{server_ep});

            var remote = try EndpointAddr.fromParts(
                allocator,
                server_ep.id(),
                &.{.{ .ip = server_ep.localAddress() }},
            );
            defer remote.deinit(allocator);
            const client_conn = try client_ep.connect(remote, info_alpn);
            defer client_conn.closeDefault();
            const server_conn = try accept_future.await(io);
            defer server_conn.closeDefault();

            // The transport-observed address is also readable off the conn.
            try std.testing.expect(server_conn.remoteAddress() != null);

            // Accept side: the server record carries the client's observed
            // socket address (its bound loopback addr), not just the NodeId.
            var server_rec = (try server_ep.remoteInfo(client_ep.id())) orelse return error.TestUnexpectedResult;
            defer server_rec.deinit(allocator);
            const client_local = client_ep.localAddress();
            var found_observed = false;
            var server_ips = server_rec.ipAddrs();
            while (server_ips.next()) |ip| {
                if (std.meta.eql(ip, client_local)) found_observed = true;
            }
            try std.testing.expect(found_observed);

            // Connect side: the client record carries the server's address
            // (dialed == observed on loopback).
            var client_rec = (try client_ep.remoteInfo(server_ep.id())) orelse return error.TestUnexpectedResult;
            defer client_rec.deinit(allocator);
            var found_server = false;
            var client_ips = client_rec.ipAddrs();
            while (client_ips.next()) |ip| {
                if (std.meta.eql(ip, server_ep.localAddress())) found_server = true;
            }
            try std.testing.expect(found_server);
        }
    }
}

// Mutation-red control for core-endpoint-runtime-relay-map: addRelay must
// actually store (the relayMap snapshot proves it — a registry that stores
// nothing fails), removeRelay must actually drop it, the watcher feed must
// wake on both, and post-close mutation must fail closed.
test "Endpoint runtime relay map add/remove, watcher wake, close guard" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xC4} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
    });
    defer ep.deinit();

    // Disabled mode seeds an empty set.
    {
        const urls = try ep.relayMap(allocator);
        defer {
            for (urls) |u| allocator.free(u);
            allocator.free(urls);
        }
        try std.testing.expectEqual(@as(usize, 0), urls.len);
    }

    var watcher = ep.watchAddr();
    var before = try watcher.get();
    defer before.deinit(allocator);

    const relay_url = "https://relay.example.com";
    try std.testing.expect(try ep.addRelay(relay_url));
    try std.testing.expect(!try ep.addRelay(relay_url)); // dedup, no version bump

    // The add published a new address version; the parked feed observes it.
    var after_add = try watcher.updated();
    defer after_add.deinit(allocator);
    try std.testing.expectEqual(before.version + 1, after_add.version);

    // The stored URL is the canonicalized form.
    {
        const urls = try ep.relayMap(allocator);
        defer {
            for (urls) |u| allocator.free(u);
            allocator.free(urls);
        }
        try std.testing.expectEqual(@as(usize, 1), urls.len);
        try std.testing.expect(std.mem.startsWith(u8, urls[0], "https://relay.example.com"));
    }

    try std.testing.expect(try ep.removeRelay(relay_url));
    try std.testing.expect(!try ep.removeRelay(relay_url)); // already gone
    var after_remove = try watcher.updated();
    defer after_remove.deinit(allocator);
    try std.testing.expectEqual(after_add.version + 1, after_remove.version);

    ep.close();
    try std.testing.expectError(error.EndpointClosed, ep.addRelay(relay_url));
    try std.testing.expectError(error.EndpointClosed, ep.removeRelay(relay_url));
}

// The runtime set is seeded from the mode's static map and is what home-relay
// resolution consults: emptying it resolves no home relay (upstream relay-map
// removal behavior).
test "Endpoint runtime relay map seeded from mode map and consulted" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xC5} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .staging,
        .publish_on_online = false,
    });
    defer ep.deinit();

    const urls = try ep.relayMap(allocator);
    defer {
        for (urls) |u| allocator.free(u);
        allocator.free(urls);
    }
    try std.testing.expect(urls.len > 0);

    // Remove every seeded relay; home-relay resolution then has nothing to
    // pick from and online() cannot proceed.
    for (urls) |u| {
        try std.testing.expect(try ep.remove_relay(u));
    }
    const empty = try ep.relayMap(allocator);
    defer allocator.free(empty);
    try std.testing.expectEqual(@as(usize, 0), empty.len);
    try std.testing.expectError(error.HomeRelayUrlRequired, ep.online());
}

// Mutation-red control for relay-multi-relay-map-config: online() must probe
// past a dead first candidate to a live second. Collapsing selection to
// "first URL only" (the pre-fix gap) fails this gate with ConnectionRefused
// (or similar) and never reaches isOnline.
test "online probes past a dead first relay to a live second" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const relay_server = @import("root.zig").relay.server;

    // Live local relay (self-signed test certs).
    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }
    const live_port = server.localAddress().getPort();

    // Bind an ephemeral port then release it so connect is refused (fast).
    const dead_port: u16 = blk: {
        var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
        const port = listener.socket.address.getPort();
        listener.deinit(io);
        break :blk port;
    };

    var dead_buf: [64]u8 = undefined;
    const dead_url = try std.fmt.bufPrint(&dead_buf, "wss://127.0.0.1:{d}/relay", .{dead_port});
    var live_buf: [64]u8 = undefined;
    const live_url = try std.fmt.bufPrint(&live_buf, "wss://127.0.0.1:{d}/relay", .{live_port});

    // Staging seeds a multi-entry n0 map; replace it with dead-then-live so
    // the probe order is controlled and we never dial public infra.
    const ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xC6} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .staging,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = false,
    });
    defer ep.deinit();

    const seeded = try ep.relayMap(allocator);
    defer {
        for (seeded) |u| allocator.free(u);
        allocator.free(seeded);
    }
    try std.testing.expect(seeded.len >= 2); // staging map is multi-home
    for (seeded) |u| {
        try std.testing.expect(try ep.removeRelay(u));
    }
    try std.testing.expect(try ep.addRelay(dead_url));
    try std.testing.expect(try ep.addRelay(live_url));
    {
        const map = try ep.relayMap(allocator);
        defer {
            for (map) |u| allocator.free(u);
            allocator.free(map);
        }
        try std.testing.expectEqual(@as(usize, 2), map.len);
    }

    try ep.online();
    try std.testing.expect(ep.isOnline());
    // Must have pinned the LIVE second candidate, not the dead first.
    const home_owned = (try ep.homeRelayUrl()) orelse return error.TestUnexpectedResult;
    defer allocator.free(home_owned);
    const home = home_owned;
    var live_port_buf: [8]u8 = undefined;
    const live_port_s = try std.fmt.bufPrint(&live_port_buf, "{d}", .{live_port});
    var dead_port_buf: [8]u8 = undefined;
    const dead_port_s = try std.fmt.bufPrint(&dead_port_buf, "{d}", .{dead_port});
    try std.testing.expect(std.mem.indexOf(u8, home, live_port_s) != null);
    try std.testing.expect(std.mem.indexOf(u8, home, dead_port_s) == null);
}

// Mutation-red control for core-endpoint-runtime-external-addrs: a runtime
// external address added before online() must travel in the published pkarr
// record — a relay-only publish (the pre-change behavior, or a missing
// .unfiltered filter) resolves back with zero IP addrs and fails here.
test "Endpoint.online publishes advertised external addresses via pkarr" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const relay_server = @import("root.zig").relay.server;
    const discovery_server = @import("root.zig").discovery_server;

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();
    var pkarr_listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer pkarr_listener.deinit(io);
    const pkarr_port = pkarr_listener.socket.address.getPort();
    const ServeCtx = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        listener: *std.Io.net.Server,
        store: *discovery.PacketStore,
        count: usize,
    };
    var sctx: ServeCtx = .{
        .io = io,
        .allocator = allocator,
        .listener = &pkarr_listener,
        .store = &store,
        .count = 2, // PUT + GET
    };
    const pkarr_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *ServeCtx) void {
            var i: usize = 0;
            while (i < c.count) : (i += 1) {
                const stream = c.listener.accept(c.io) catch continue;
                defer stream.close(c.io);
                discovery_server.handleStream(c.io, c.allocator, c.store, stream) catch {};
            }
        }
    }.run, .{&sctx});
    defer pkarr_thread.join();

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var pkarr_buf: [64]u8 = undefined;
    const pkarr_url = try std.fmt.bufPrint(&pkarr_buf, "http://127.0.0.1:{d}/pkarr", .{pkarr_port});

    const ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD6} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
        // Upstream's default filter is relay_only (no IP leak to the pkarr
        // relay); publishing advertised external addresses is an explicit
        // opt-in through the same filter control iroh exposes.
        .pkarr_address_filter = .unfiltered,
    });
    defer ep.deinit();

    const external_ip = try net.IpAddress.parse("203.0.113.20", 4321);
    try std.testing.expect(try ep.addExternalAddr(.{ .ip = external_ip }));
    try ep.online();
    try std.testing.expect(ep.didPublishOnOnline());

    // Resolve what was published: the advertised external address must be in
    // the record alongside the home relay.
    var http = https_client.Client.init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });
    var resolved = try discovery.resolvePkarrRelay(allocator, &http, pkarr_url, ep.id());
    defer resolved.deinit(allocator);
    try std.testing.expect(resolved.firstRelayUrl() != null);
    var found_external = false;
    var ip_it = resolved.ipAddrs();
    while (ip_it.next()) |ip| {
        if (std.meta.eql(ip, external_ip)) found_external = true;
    }
    try std.testing.expect(found_external);
}

/// Raw pkarr relay GET: fetch the stored relay payload bytes for `node` so a
/// test can inspect the WIRE record (TTL, timestamp) — not just the parsed
/// `EndpointInfo`. Mirrors the client GET in `discovery.resolvePkarrRelay`.
fn getPkarrRelayPayload(
    allocator: std.mem.Allocator,
    io: std.Io,
    relay_url: []const u8,
    node: key.NodeId,
) ![]u8 {
    const url = try discovery.pkarrRelayUrl(allocator, relay_url, node);
    defer allocator.free(url);
    // Test-only raw GET through the production in-tree client (was
    // std.http.Client.fetch, whose chunked drain inherits the
    // `chunk_len + 2` overflow from std.http on a hostile relay response).
    var client: https_client.Client = .init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });
    var body_buf: [discovery.MAX_SIGNED_PACKET_SIZE]u8 = undefined;
    var body: std.Io.Writer = .fixed(&body_buf);
    const result = try client.get(.{
        .url = url,
        .accept = discovery.RELAY_CONTENT_TYPE,
        .body = &body,
        .max_body = body_buf.len,
    });
    if (result.status != .ok) return error.UnexpectedHttpStatus;
    return try allocator.dupe(u8, body.buffered());
}

// Publish controls (upstream `PkarrPublisherBuilder`): the TTL knob must be
// OBSERVABLE ON THE WIRE — the signed packet's embedded DNS reply carries the
// configured TTL — and the address filter must control what enters the record
// with iroh's relay-only default (no IP leak unless opted in).
// Mutation control: if `pkarr_ttl` were not wired (hardcoded default), the
// read-back TTL would be 30 != 3600 and this test fails; if the default
// filter were unfiltered, the second record would carry the external IP.
test "Endpoint.online pkarr publish controls: configured TTL observed on the wire record, relay-only filter default" {
    const allocator = std.testing.allocator;
    // x86-linux-musl / 32-bit under qemu: Zig 0.16 Debug panics on accept() after
    // the listening fd is closed (BADF errnoBug), and the self-connect wake used
    // on 64-bit does not reliably unblock accept under qemu-user — either path
    // fails the suite (crash or hang). The controls themselves are covered on
    // native 64-bit; 32-bit portability is proven by the compile matrix + the
    // handshake varint gate. Skip only this online socket-race test on 32-bit.
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    const io = std.testing.io;
    const relay_server = @import("root.zig").relay.server;
    const discovery_server = @import("root.zig").discovery_server;

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();
    var pkarr_listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer pkarr_listener.deinit(io);
    const pkarr_port = pkarr_listener.socket.address.getPort();
    // Unbounded stop-flag serve loop: a fixed accept count turns any mid-test
    // assertion failure into a silent hang at the join.
    var pkarr_stop: std.atomic.Value(bool) = .init(false);
    const ServeCtx = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        listener: *std.Io.net.Server,
        store: *discovery.PacketStore,
        stop: *std.atomic.Value(bool),
    };
    var sctx: ServeCtx = .{
        .io = io,
        .allocator = allocator,
        .listener = &pkarr_listener,
        .store = &store,
        .stop = &pkarr_stop,
    };
    const pkarr_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *ServeCtx) void {
            while (!c.stop.load(.acquire)) {
                const stream = c.listener.accept(c.io) catch continue;
                defer stream.close(c.io);
                discovery_server.handleStream(c.io, c.allocator, c.store, stream) catch {};
            }
        }
    }.run, .{&sctx});
    defer {
        pkarr_stop.store(true, .release);
        // Unblock accept with a dummy connection (do NOT deinit the listener
        // first: under Zig 0.16 Debug, accept() on a closed fd panics BADF
        // instead of returning — observed on x86-linux-musl). Listener deinit
        // is a separate defer so it runs after this join.
        if (pkarr_listener.socket.address.connect(io, .{ .mode = .stream }) catch null) |s| {
            s.close(io);
        }
        pkarr_thread.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var pkarr_buf: [64]u8 = undefined;
    const pkarr_url = try std.fmt.bufPrint(&pkarr_buf, "http://127.0.0.1:{d}/pkarr", .{pkarr_port});

    const external_ip = try net.IpAddress.parse("203.0.113.30", 4321);

    // Custom TTL + explicit unfiltered: both controls must reach the wire.
    const ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD7} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
        .pkarr_ttl = 3600,
        .pkarr_address_filter = .unfiltered,
    });
    defer ep.deinit();
    try std.testing.expect(try ep.addExternalAddr(.{ .ip = external_ip }));
    try ep.online();

    const payload = try getPkarrRelayPayload(allocator, io, pkarr_url, ep.id());
    defer allocator.free(payload);
    var packet = try discovery.SignedPacket.fromRelayPayload(allocator, ep.id(), payload);
    defer packet.deinit(allocator);
    // THE wire-observed TTL of the published record equals the configured one.
    const ttl = try discovery.dns_wire.parseFirstAnswerTtl(allocator, packet.bytes[discovery.HEADER_SIZE..]);
    try std.testing.expectEqual(@as(?u32, 3600), ttl);
    var info = try discovery.EndpointInfo.fromSignedPacket(allocator, packet);
    defer info.deinit(allocator);
    var found_external = false;
    var ip_it = info.ipAddrs();
    while (ip_it.next()) |ip| {
        if (std.meta.eql(ip, external_ip)) found_external = true;
    }
    try std.testing.expect(found_external);

    // Default controls (no knobs set): relay-only filter must NOT leak the
    // operator-added external IP, and the TTL is iroh's DEFAULT_PKARR_TTL (30).
    const ep_default = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD8} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
    });
    defer ep_default.deinit();
    try std.testing.expect(try ep_default.addExternalAddr(.{ .ip = external_ip }));
    try ep_default.online();

    const payload_d = try getPkarrRelayPayload(allocator, io, pkarr_url, ep_default.id());
    defer allocator.free(payload_d);
    var packet_d = try discovery.SignedPacket.fromRelayPayload(allocator, ep_default.id(), payload_d);
    defer packet_d.deinit(allocator);
    try std.testing.expectEqual(
        @as(?u32, discovery.DEFAULT_TTL),
        try discovery.dns_wire.parseFirstAnswerTtl(allocator, packet_d.bytes[discovery.HEADER_SIZE..]),
    );
    var info_d = try discovery.EndpointInfo.fromSignedPacket(allocator, packet_d);
    defer info_d.deinit(allocator);
    var ip_it_d = info_d.ipAddrs();
    try std.testing.expect(ip_it_d.next() == null); // relay-only: no IP published
    try std.testing.expect(info_d.firstRelayUrl() != null);
}

// Republish lifecycle (upstream `republish_interval`): with a short interval
// the background task RE-PUBLISHES the record on the wire (the stored
// packet's timestamp strictly advances) and the lifecycle is running; with a
// far-future interval the record stays STALE (no re-publish in the window).
// Mutation control: if `pkarr_republish_interval_ms` were not wired into the
// task (or the task never started), the fast endpoint's republish count stays
// 0 and the stored timestamp never advances — this gate fails.
test "Endpoint.online pkarr republish: configured interval re-publishes; far interval keeps the record stale" {
    const allocator = std.testing.allocator;
    // x86-linux-musl / 32-bit under qemu: Zig 0.16 Debug panics on accept() after
    // the listening fd is closed (BADF errnoBug), and the self-connect wake used
    // on 64-bit does not reliably unblock accept under qemu-user — either path
    // fails the suite (crash or hang). The controls themselves are covered on
    // native 64-bit; 32-bit portability is proven by the compile matrix + the
    // handshake varint gate. Skip only this online socket-race test on 32-bit.
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const relay_server = @import("root.zig").relay.server;
    const discovery_server = @import("root.zig").discovery_server;

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();
    var pkarr_listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer pkarr_listener.deinit(io);
    const pkarr_port = pkarr_listener.socket.address.getPort();
    // Unbounded stop-flag serve loop (a fixed accept COUNT deadlocks the join
    // when an asserted request legitimately never happens; closing the listener
    // wakes the blocked accept so the unwind is always finite).
    var pkarr_stop: std.atomic.Value(bool) = .init(false);
    const ServeCtx = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        listener: *std.Io.net.Server,
        store: *discovery.PacketStore,
        stop: *std.atomic.Value(bool),
    };
    var sctx: ServeCtx = .{
        .io = io,
        .allocator = allocator,
        .listener = &pkarr_listener,
        .store = &store,
        .stop = &pkarr_stop,
    };
    const pkarr_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *ServeCtx) void {
            while (!c.stop.load(.acquire)) {
                const stream = c.listener.accept(c.io) catch continue;
                defer stream.close(c.io);
                discovery_server.handleStream(c.io, c.allocator, c.store, stream) catch {};
            }
        }
    }.run, .{&sctx});
    defer {
        pkarr_stop.store(true, .release);
        // Unblock accept with a dummy connection (do NOT deinit the listener
        // first: under Zig 0.16 Debug, accept() on a closed fd panics BADF
        // instead of returning — observed on x86-linux-musl). Listener deinit
        // is a separate defer so it runs after this join.
        if (pkarr_listener.socket.address.connect(io, .{ .mode = .stream }) catch null) |s| {
            s.close(io);
        }
        pkarr_thread.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var pkarr_buf: [64]u8 = undefined;
    const pkarr_url = try std.fmt.bufPrint(&pkarr_buf, "http://127.0.0.1:{d}/pkarr", .{pkarr_port});

    // Fast republish: the interval control is wired into the background task.
    const ep_fast = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD9} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
        .pkarr_republish_interval_ms = 50,
    });
    defer ep_fast.deinit();
    try ep_fast.online();
    try std.testing.expect(ep_fast.pkarrRepublishRunning());

    const t0_payload = try getPkarrRelayPayload(allocator, io, pkarr_url, ep_fast.id());
    defer allocator.free(t0_payload);
    var t0_packet = try discovery.SignedPacket.fromRelayPayload(allocator, ep_fast.id(), t0_payload);
    defer t0_packet.deinit(allocator);
    const t0 = t0_packet.timestamp.micros;

    // Wait for the background re-publish to fire (interval 50ms; the cap is
    // generous so a loaded host cannot flake the gate into a false red).
    var spins: usize = 0;
    while (ep_fast.pkarrRepublishCount() < 1 and spins < 3000) : (spins += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expect(ep_fast.pkarrRepublishCount() >= 1);

    const t1_payload = try getPkarrRelayPayload(allocator, io, pkarr_url, ep_fast.id());
    defer allocator.free(t1_payload);
    var t1_packet = try discovery.SignedPacket.fromRelayPayload(allocator, ep_fast.id(), t1_payload);
    defer t1_packet.deinit(allocator);
    // The STORED wire record moved: a newer signed packet actually re-published.
    try std.testing.expect(t1_packet.timestamp.micros > t0);

    // Far interval: within the same window the record must stay stale.
    const ep_slow = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xDA} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
        .pkarr_republish_interval_ms = 60 * 60 * 1000,
    });
    defer ep_slow.deinit();
    try ep_slow.online();
    try std.testing.expect(ep_slow.pkarrRepublishRunning());
    io.sleep(std.Io.Duration.fromMilliseconds(300), .awake) catch {};
    try std.testing.expectEqual(@as(usize, 0), ep_slow.pkarrRepublishCount());
    // And the fast endpoint kept re-publishing in the meantime (lifecycle live,
    // not a one-shot): at least one more re-publish landed.
    try std.testing.expect(ep_fast.pkarrRepublishCount() >= 2);
}

// ---------------------------------------------------------------------------
// Worker-limit gates: Endpoint.online() must return, publish, run its
// background loops on real workers, and stop them again when the process has
// no free `async` worker budget (std.Io.Threaded async_limit 0 then 1).
// A red run must not hang the test run: the watchdog ends the process.
// ---------------------------------------------------------------------------

fn onlineRepublishUnderAsyncLimit(limit: std.Io.Limit, mode: enum { normal, no_worker, first_publish }, label: []const u8) !void {
    const allocator = std.testing.allocator;
    // Same 32-bit qemu skip as the sibling online socket-race tests above.
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(allocator, .{
        .async_limit = limit,
        .concurrent_limit = if (mode == .no_worker) .limited(2) else .unlimited,
    });
    defer threaded.deinit();
    const io = threaded.io();

    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, label);
    defer watchdog.stop();

    const relay_server = @import("root.zig").relay.server;
    const discovery_server = @import("root.zig").discovery_server;

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        accept_thread.join();
    }

    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();
    var pkarr_listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer pkarr_listener.deinit(io);
    const pkarr_port = pkarr_listener.socket.address.getPort();
    var pkarr_stop: std.atomic.Value(bool) = .init(false);
    const ServeCtx = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        listener: *std.Io.net.Server,
        store: *discovery.PacketStore,
        stop: *std.atomic.Value(bool),
        reject: std.atomic.Value(bool),
        requests: std.atomic.Value(usize) = .init(0),
    };
    var sctx: ServeCtx = .{
        .io = io,
        .allocator = allocator,
        .listener = &pkarr_listener,
        .store = &store,
        .stop = &pkarr_stop,
        .reject = .init(mode == .first_publish),
    };
    const pkarr_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *ServeCtx) void {
            while (!c.stop.load(.acquire)) {
                const stream = c.listener.accept(c.io) catch continue;
                defer stream.close(c.io);
                _ = c.requests.fetchAdd(1, .acq_rel);
                if (c.reject.load(.acquire)) continue;
                discovery_server.handleStream(c.io, c.allocator, c.store, stream) catch {};
            }
        }
    }.run, .{&sctx});
    defer {
        pkarr_stop.store(true, .release);
        // Unblock accept with a dummy connection (same unwind as the sibling tests).
        if (pkarr_listener.socket.address.connect(io, .{ .mode = .stream }) catch null) |s| {
            s.close(io);
        }
        pkarr_thread.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var pkarr_buf: [64]u8 = undefined;
    const pkarr_url = try std.fmt.bufPrint(&pkarr_buf, "http://127.0.0.1:{d}/pkarr", .{pkarr_port});

    const ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xDB} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .pkarr_relay_url = pkarr_url,
        .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
        .publish_on_online = true,
        .pkarr_republish_interval_ms = if (mode == .normal) 50 else 500,
    });
    defer ep.deinit();

    // RED without the fix: this call runs the endless republish loop on the
    // caller's thread and never returns.
    if (mode == .no_worker) {
        var gate: std.Io.Event = .unset;
        var blocker = try io.concurrent(std.Io.Event.waitUncancelable, .{ &gate, io });
        defer {
            gate.set(io);
            blocker.await(io);
        }
        try std.testing.expectError(error.ConcurrencyUnavailable, ep.online());
        try std.testing.expect(ep.isOnline() and ep.didPublishOnOnline());
        try std.testing.expect(!ep.pkarrRepublishRunning());
        try std.testing.expectError(error.ConcurrencyUnavailable, ep.online());
        try std.testing.expectEqual(@as(usize, 1), sctx.requests.load(.acquire));
        gate.set(io);
        blocker.await(io);
        // Io.Threaded completes a task before it counts its worker as free, so
        // the next launch can still be refused for a moment. Only that error is
        // retried; the watchdog ends the test if it never stops.
        while (true) {
            ep.online() catch |err| switch (err) {
                error.ConcurrencyUnavailable => {
                    io.sleep(.fromMilliseconds(1), .awake) catch {};
                    continue;
                },
                else => return err,
            };
            break;
        }
    } else if (mode == .first_publish) {
        if (ep.online()) |_| return error.TestUnexpectedResult else |_| {}
        try std.testing.expect(ep.isOnline() and !ep.didPublishOnOnline());
        try std.testing.expect(!ep.pkarrRepublishRunning());
        sctx.reject.store(false, .release);
    }
    try ep.online();
    try std.testing.expect(ep.isOnline());
    try std.testing.expect(ep.didPublishOnOnline());
    try std.testing.expect(ep.pkarrRepublishRunning());

    if (mode != .normal) {
        const requests = sctx.requests.load(.acquire);
        if (mode == .no_worker) try std.testing.expectEqual(@as(usize, 1), requests);
        try ep.online();
        try std.testing.expectEqual(requests, sctx.requests.load(.acquire));
        while (ep.pkarrRepublishCount() == 0) io.sleep(.fromMilliseconds(10), .awake) catch {};
        try std.testing.expect(sctx.requests.load(.acquire) > requests);
    }

    // The first record is published: read it back over the local pkarr HTTP.
    const t0_payload = try getPkarrRelayPayload(allocator, io, pkarr_url, ep.id());
    defer allocator.free(t0_payload);
    var t0_packet = try discovery.SignedPacket.fromRelayPayload(allocator, ep.id(), t0_payload);
    defer t0_packet.deinit(allocator);
    var info0 = try discovery.EndpointInfo.fromSignedPacket(allocator, t0_packet);
    defer info0.deinit(allocator);
    try std.testing.expect(info0.firstRelayUrl() != null);

    // The background republish loop runs on its own worker.
    var spins: usize = 0;
    while (ep.pkarrRepublishCount() < 1 and spins < 1000) : (spins += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expect(ep.pkarrRepublishCount() >= 1);

    // close() stops it: the loop joins and no further request reaches the server.
    ep.close();
    try std.testing.expect(!ep.pkarrRepublishRunning());
    try std.testing.expect(!ep.isOnline());
    io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    const requests_after_close = sctx.requests.load(.acquire);
    io.sleep(std.Io.Duration.fromMilliseconds(300), .awake) catch {};
    try std.testing.expectEqual(requests_after_close, sctx.requests.load(.acquire));
}

test "online async-limit: retry republisher after repeated worker exhaustion" {
    try onlineRepublishUnderAsyncLimit(.nothing, .no_worker, "Republish worker unavailable");
}

test "online async-limit 0: online returns, publishes, republish loop runs, close stops it" {
    try onlineRepublishUnderAsyncLimit(.nothing, .normal, "republish async_limit=0");
}

test "online async-limit 1: online returns, publishes, republish loop runs, close stops it" {
    try onlineRepublishUnderAsyncLimit(.limited(1), .normal, "republish async_limit=1");
}

test "online async-limit: retry failed first publish on the connected relay" {
    try onlineRepublishUnderAsyncLimit(.nothing, .first_publish, "retry first publish");
}

// Mutation-red control for core-address-lookup-services-runtime-merge +
// core-discovery-composition: two providers each holding HALF the reachability
// (one the direct IP, one a relay URL + a duplicate of the IP) must merge into
// one dialed address set — a "first provider only" stub connects but the
// remoteInfo record would lack the relay kind, and missing dedup would record
// the IP twice; both are asserted on the merged record.
test "Endpoint connectById merges composed address-lookup services over a real loopback" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const compose_alpn: [:0]const u8 = "iroh-discovery-compose/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xA0} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{compose_alpn},
                .accept_unknown_peer = true,
            });
            defer server_ep.deinit();
            const server_id = server_ep.id();

            // Provider 1: direct IP only. Provider 2: (inert) loopback relay
            // URL + the SAME direct IP (cross-provider dedup proof).
            var ip_only = discovery_address_lookup.StaticLookup.init(allocator);
            defer ip_only.deinit();
            {
                var ea = try EndpointAddr.fromParts(allocator, server_id, &.{.{ .ip = server_ep.localAddress() }});
                defer ea.deinit(allocator);
                try ip_only.setEndpointAddr(ea, null);
            }
            var dead_relay = try addr_mod.RelayUrl.parse(allocator, "wss://127.0.0.1:1/relay");
            defer dead_relay.deinit(allocator);
            var relay_plus_ip = discovery_address_lookup.StaticLookup.init(allocator);
            defer relay_plus_ip.deinit();
            {
                var ea = try EndpointAddr.fromParts(allocator, server_id, &.{
                    .{ .relay = dead_relay },
                    .{ .ip = server_ep.localAddress() },
                });
                defer ea.deinit(allocator);
                try relay_plus_ip.setEndpointAddr(ea, null);
            }

            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xA1} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{compose_alpn},
                .address_lookup_services = &.{ ip_only.asLookup(), relay_plus_ip.asLookup() },
            });
            defer client_ep.deinit();
            try std.testing.expectEqual(@as(usize, 2), client_ep.addressLookupServiceCount());

            var accept_future = io.async(struct {
                fn run(ep: *Endpoint) !Connection {
                    return ep.accept();
                }
            }.run, .{server_ep});

            const client_conn = try client_ep.connectById(server_id, compose_alpn);
            defer client_conn.closeDefault();
            const server_conn = try accept_future.await(io);
            defer server_conn.closeDefault();

            const payload = "composed-discovery-hello";
            const client_stream = try client_conn.openBi();
            var client_wbuf: [64]u8 = undefined;
            var client_sw = client_stream.send.writer(client_wbuf[0..]);
            try client_sw.writer().writeAll(payload);
            try client_stream.send.finish(&client_sw);
            const server_stream = try server_conn.acceptBi();
            var server_rbuf: [64]u8 = undefined;
            var server_sr = server_stream.recv.reader(server_rbuf[0..]);
            var buf: [64]u8 = undefined;
            const n = try server_sr.reader().readSliceShort(&buf);
            try std.testing.expectEqualStrings(payload, buf[0..n]);

            // The merged record carries BOTH kinds exactly once each.
            var merged = (try client_ep.remoteInfo(server_id)).?;
            defer merged.deinit(allocator);
            var relay_count: usize = 0;
            var ip_count: usize = 0;
            for (merged.addrs) |ta| {
                if (ta.isRelay()) relay_count += 1;
                if (ta.isIp()) ip_count += 1;
            }
            try std.testing.expectEqual(@as(usize, 1), relay_count);
            try std.testing.expectEqual(@as(usize, 1), ip_count);
            try std.testing.expectEqualStrings("connect-by-id", merged.provenance.?);
        }
    }
}

// Mutation-red control for runtime add/clear: connectById must fail closed
// with DiscoveryUnavailable when the registry is empty, succeed after a
// runtime addAddressLookupService, fail again after clearAddressLookupServices,
// and reject registry mutation after close(). A registry that ignores runtime
// mutation fails at least one of these transitions.
test "Endpoint runtime address-lookup add and clear gate connectById" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const runtime_alpn: [:0]const u8 = "iroh-discovery-runtime/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xA2} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{runtime_alpn},
                .accept_unknown_peer = true,
            });
            defer server_ep.deinit();
            const server_id = server_ep.id();

            var static = discovery_address_lookup.StaticLookup.init(allocator);
            defer static.deinit();
            {
                var ea = try EndpointAddr.fromParts(allocator, server_id, &.{.{ .ip = server_ep.localAddress() }});
                defer ea.deinit(allocator);
                try static.setEndpointAddr(ea, null);
            }

            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xA3} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{runtime_alpn},
            });
            defer client_ep.deinit();

            // Empty registry: explicit DiscoveryUnavailable, no dial attempted.
            try std.testing.expectEqual(@as(usize, 0), client_ep.addressLookupServiceCount());
            try std.testing.expectError(
                error.DiscoveryUnavailable,
                client_ep.connectById(server_id, runtime_alpn),
            );

            // Runtime add makes the same call connect for real.
            try client_ep.addAddressLookupService(static.asLookup());
            try std.testing.expectEqual(@as(usize, 1), client_ep.addressLookupServiceCount());
            var accept_future = io.async(struct {
                fn run(ep: *Endpoint) !Connection {
                    return ep.accept();
                }
            }.run, .{server_ep});
            const client_conn = try client_ep.connectById(server_id, runtime_alpn);
            defer client_conn.closeDefault();
            const server_conn = try accept_future.await(io);
            defer server_conn.closeDefault();

            // Clear returns to the fail-closed state.
            try client_ep.clearAddressLookupServices();
            try std.testing.expectEqual(@as(usize, 0), client_ep.addressLookupServiceCount());
            try std.testing.expectError(
                error.DiscoveryUnavailable,
                client_ep.connectById(server_id, runtime_alpn),
            );

            // Post-close registry mutation is rejected.
            client_ep.close();
            try std.testing.expectError(error.EndpointClosed, client_ep.addAddressLookupService(static.asLookup()));
            try std.testing.expectError(error.EndpointClosed, client_ep.clearAddressLookupServices());
        }
    }
}

// Mutation-red control for core-address-lookup-endpoint-aware-builder: the
// builder MUST be invoked with the fully-constructed endpoint during init —
// asserted by capturing the endpoint's own NodeId inside buildFn — and its
// resolver must actually join the registry (a skipped registration leaves
// connectById at DiscoveryUnavailable).
test "Endpoint address-lookup builder receives the constructed endpoint and joins the registry" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const BuilderProbe = struct {
        allocator: std.mem.Allocator,
        server_id: key.NodeId,
        server_ip: net.IpAddress,
        static: discovery_address_lookup.StaticLookup,
        saw_endpoint_id: ?key.NodeId = null,
        build_calls: usize = 0,

        fn build(context: *anyopaque, ep: *Endpoint) anyerror!discovery_address_lookup.AddressLookup {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.build_calls += 1;
            self.saw_endpoint_id = ep.id();
            var ea = try EndpointAddr.fromParts(self.allocator, self.server_id, &.{.{ .ip = self.server_ip }});
            defer ea.deinit(self.allocator);
            try self.static.setEndpointAddr(ea, null);
            return self.static.asLookup();
        }
    };

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const builder_alpn: [:0]const u8 = "iroh-discovery-builder/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xA4} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{builder_alpn},
                .accept_unknown_peer = true,
            });
            defer server_ep.deinit();

            var probe: BuilderProbe = .{
                .allocator = allocator,
                .server_id = server_ep.id(),
                .server_ip = server_ep.localAddress(),
                .static = discovery_address_lookup.StaticLookup.init(allocator),
            };
            defer probe.static.deinit();

            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xA5} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{builder_alpn},
                .address_lookup_builders = &.{.{ .context = &probe, .buildFn = BuilderProbe.build }},
            });
            defer client_ep.deinit();

            try std.testing.expectEqual(@as(usize, 1), probe.build_calls);
            try std.testing.expect(probe.saw_endpoint_id.?.eql(client_ep.id()));
            try std.testing.expectEqual(@as(usize, 1), client_ep.addressLookupServiceCount());

            var accept_future = io.async(struct {
                fn run(ep: *Endpoint) !Connection {
                    return ep.accept();
                }
            }.run, .{server_ep});
            const client_conn = try client_ep.connectById(server_ep.id(), builder_alpn);
            defer client_conn.closeDefault();
            const server_conn = try accept_future.await(io);
            defer server_conn.closeDefault();
        }
    }
}

// Mutation-red control for core-portmapper: online() must REALLY probe the
// configured NAT-PMP gateway and publish the learned mapping — a no-op probe
// leaves portMapping() null and the address snapshot without the external
// addr; a probe that skips the gateway never trips the responder's saw-flags.
// The responder speaks the real NAT-PMP wire format over loopback UDP sockets.
test "Endpoint online with portmapper probes the gateway and publishes the learned mapping" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Responder = struct {
        io: std.Io,
        socket: net.Socket,
        stopped: std.atomic.Value(bool) = .init(false),
        saw_external_request: std.atomic.Value(bool) = .init(false),
        saw_mapping_request: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            defer self.socket.close(self.io);
            var buf: [64]u8 = undefined;
            while (!self.stopped.load(.acquire)) {
                const msg = self.socket.receiveTimeout(self.io, &buf, .{
                    .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
                }) catch continue;
                if (msg.data.len >= 2 and msg.data[0] == 0 and msg.data[1] == 0) {
                    _ = self.saw_external_request.swap(true, .acq_rel);
                    var resp: [12]u8 = .{ 0, 128, 0, 0, 0, 0, 0, 42, 203, 0, 113, 7 };
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                } else if (msg.data.len >= 12 and msg.data[0] == 0 and msg.data[1] == 1) {
                    _ = self.saw_mapping_request.swap(true, .acq_rel);
                    var resp: [16]u8 = undefined;
                    resp[0] = 0;
                    resp[1] = 129;
                    @memset(resp[2..4], 0);
                    std.mem.writeInt(u32, resp[4..8], 42, .big);
                    @memcpy(resp[8..10], msg.data[4..6]);
                    std.mem.writeInt(u16, resp[10..12], 40000, .big);
                    std.mem.writeInt(u32, resp[12..16], 60, .big);
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                }
            }
        }
    };

    // Ephemeral responder port: two fixed-port (5351) responders collide
    // when the runner schedules this test alongside portmapper.zig's probe
    // test; the endpoint is pointed at the explicit host:port instead.
    var responder_bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const responder_socket = try responder_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var gateway_buf: [24]u8 = undefined;
    const gateway_text = try std.fmt.bufPrint(&gateway_buf, "127.0.0.1:{d}", .{responder_socket.address.getPort()});

    var responder: Responder = .{ .io = io, .socket = responder_socket };
    const responder_thread = try std.Thread.spawn(.{}, Responder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        responder_thread.join();
    }

    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB0} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
        .portmapper = true,
        .portmapper_gateway = gateway_text,
        // Hermetic discovery: the client now probes ALL protocols; point the
        // UPnP SSDP search at the NAT-PMP responder, which ignores
        // M-SEARCH, so no real multicast leaves the host and the search
        // times out within the test budget. Short timeouts keep the PCP /
        // UPnP leg failures fast.
        .portmapper_upnp_target = gateway_text,
        .portmapper_probe_timeout_ms = 200,
    });
    defer ep.deinit();

    try ep.online();
    try std.testing.expect(ep.portmapperLastError() == null);
    const learned = ep.portMapping().?;
    const learned_ip: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 40000 } };
    try std.testing.expect(learned.eql(.{ .ip = learned_ip }));
    try std.testing.expect(responder.saw_external_request.load(.acquire));
    try std.testing.expect(responder.saw_mapping_request.load(.acquire));

    // The learned mapping rides the endpoint's advertised address set.
    var watcher = ep.watchAddr();
    var snap = try watcher.get();
    defer snap.deinit(allocator);
    var found = false;
    for (snap.endpoint_addr.addrs) |ta| {
        if (ta.eql(learned)) found = true;
    }
    try std.testing.expect(found);

    // Portmapper disabled (default): no probe, no mapping.
    const ep_plain = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB1} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
    });
    defer ep_plain.deinit();
    try ep_plain.online();
    try std.testing.expect(ep_plain.portMapping() == null);
    try std.testing.expect(ep_plain.portmapperLastError() == null);

    // Enabled with no gateway configured anywhere: online() still succeeds
    // (best-effort), and the failure is observable.
    const ep_nogw = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB2} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
        .portmapper = true,
    });
    defer ep_nogw.deinit();
    try ep_nogw.online();
    try std.testing.expect(ep_nogw.portMapping() == null);
    try std.testing.expectEqual(error.MissingGatewayEnv, ep_nogw.portmapperLastError().?);
}

fn stalledRouter(stall: portmapper_mod.TestIgd.Stall) !void {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    // The engine pump and reserved renewal loop consume both workers.
    var threaded: std.Io.Threaded = .init(allocator, .{ .async_limit = .nothing, .concurrent_limit = .limited(2) });
    defer threaded.deinit();
    const io = threaded.io();
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, @tagName(stall));
    defer watchdog.stop();
    var igd = portmapper_mod.TestIgd.init(io);
    igd.stall = stall;
    try igd.start();
    defer igd.stopAndJoin();
    var buf: [32]u8 = undefined;
    const target = try std.fmt.bufPrint(&buf, "127.0.0.1:{d}", .{igd.ssdp_socket.address.getPort()});
    const budget = 160;
    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB4} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
        .portmapper = true,
        .portmapper_gateway = target,
        .portmapper_upnp_target = target,
        .portmapper_probe_timeout_ms = budget,
    });
    defer ep.deinit();
    const start = std.Io.Clock.now(.awake, io);
    try ep.online();
    const online = std.Io.Clock.now(.awake, io);
    const mapped = ep.portMapping() != null;
    ep.close();
    const closed = std.Io.Clock.now(.awake, io);
    const online_ms = start.durationTo(online).toMilliseconds();
    const close_ms = online.durationTo(closed).toMilliseconds();
    std.debug.print("IGD {s}: online {d} ms, close {d} ms, added {d}, deleted {d}\n", .{ @tagName(stall), online_ms, close_ms, igd.added.load(.acquire), igd.deleted.load(.acquire) });
    try std.testing.expect(igd.stalled.load(.acquire));
    try std.testing.expectEqual(stall == .delete, mapped);
    // UDP rejects immediately. Two discoveries, a triple mapping budget
    // and cleanup; the silent server's independent backstop is 1500ms.
    try std.testing.expect(online_ms < 6 * budget + 500);
    try std.testing.expect(close_ms < 2 * budget + 500);
    if (stall == .add) {
        try std.testing.expect(igd.added.load(.acquire) != 0);
        try std.testing.expectEqual(igd.added.load(.acquire), igd.deleted.load(.acquire));
    }
}

test "UPnP deadline: connect with full listen queue" {
    if (@import("builtin").os.tag != .linux) return error.SkipZigTest;
    try stalledRouter(.connect);
}
test "UPnP deadline: device" {
    try stalledRouter(.device);
}
test "UPnP deadline: service" {
    try stalledRouter(.service);
}
test "UPnP deadline: external" {
    try stalledRouter(.external);
}
test "UPnP deadline: add" {
    try stalledRouter(.add);
}
test "UPnP deadline: delete" {
    try stalledRouter(.delete);
}
test "UPnP deadline: drip" {
    try stalledRouter(.drip);
}

// Worker-limit gate for the port-mapping renewal loop: the same online() call
// with `portmapper = true` against the loopback NAT-PMP fake gateway. RED
// without the fix: the renewal loop starts inline while the caller holds the
// client mutex and the loop locks it — deadlock on the caller's thread.
fn onlinePortmapperUnderAsyncLimit(limit: std.Io.Limit, mode: enum { normal, no_worker, relay_retry }, label: []const u8) !void {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{
        .async_limit = limit,
        // Only the engine pump fits; the new loop must report failure.
        .concurrent_limit = if (mode == .no_worker) .limited(1) else .unlimited,
    });
    defer threaded.deinit();
    const io = threaded.io();

    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, label);
    defer watchdog.stop();

    const Responder = struct {
        io: std.Io,
        socket: net.Socket,
        stopped: std.atomic.Value(bool) = .init(false),
        saw_external_request: std.atomic.Value(bool) = .init(false),
        map_count: std.atomic.Value(u32) = .init(0),
        deletes: std.atomic.Value(u32) = .init(0),
        lifetime: u32,

        fn run(self: *@This()) void {
            defer self.socket.close(self.io);
            var buf: [64]u8 = undefined;
            while (!self.stopped.load(.acquire)) {
                const msg = self.socket.receiveTimeout(self.io, &buf, .{
                    .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
                }) catch continue;
                if (msg.data.len >= 2 and msg.data[0] == 0 and msg.data[1] == 0) {
                    _ = self.saw_external_request.swap(true, .acq_rel);
                    var resp: [12]u8 = .{ 0, 128, 0, 0, 0, 0, 0, 42, 203, 0, 113, 7 };
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                } else if (msg.data.len >= 12 and msg.data[0] == 0 and msg.data[1] == 1) {
                    const lifetime = std.mem.readInt(u32, msg.data[8..12], .big);
                    if (lifetime == 0) {
                        _ = self.deletes.fetchAdd(1, .acq_rel);
                    } else {
                        _ = self.map_count.fetchAdd(1, .acq_rel);
                    }
                    var resp: [16]u8 = undefined;
                    resp[0] = 0;
                    resp[1] = 129;
                    @memset(resp[2..4], 0);
                    std.mem.writeInt(u32, resp[4..8], 42, .big);
                    @memcpy(resp[8..10], msg.data[4..6]);
                    std.mem.writeInt(u16, resp[10..12], 40000, .big);
                    std.mem.writeInt(u32, resp[12..16], self.lifetime, .big);
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                }
            }
        }
    };

    var responder_bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const responder_socket = try responder_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var gateway_buf: [24]u8 = undefined;
    const gateway_text = try std.fmt.bufPrint(&gateway_buf, "127.0.0.1:{d}", .{responder_socket.address.getPort()});
    var responder: Responder = .{ .io = io, .socket = responder_socket, .lifetime = if (mode == .relay_retry) 3600 else 2 };
    const responder_thread = try std.Thread.spawn(.{}, Responder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        responder_thread.join();
    }

    if (mode == .relay_retry) {
        const relay_server = @import("root.zig").relay.server;
        var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
        const port = listener.socket.address.getPort();
        listener.deinit(io);
        var buf: [64]u8 = undefined;
        const relay_url = try std.fmt.bufPrint(&buf, "wss://127.0.0.1:{d}/relay", .{port});
        const ep = try Endpoint.init(allocator, io, .{
            .secret_key = key.SecretKey.fromBytes([_]u8{0xB4} ** 32),
            .alpns = &.{default_alpn},
            .relay_mode = .custom,
            .home_relay_url = relay_url,
            .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
            .publish_on_online = false,
            .portmapper = true,
            .portmapper_gateway = gateway_text,
            .portmapper_upnp_target = gateway_text,
            .portmapper_probe_timeout_ms = 200,
        });
        var active = true;
        defer if (active) ep.deinit();
        if (ep.online()) |_| return error.TestUnexpectedResult else |_| {}
        try std.testing.expect(!ep.isOnline() and ep.portMapping() != null);
        const first = ep.portmapper_client.?;
        var server = try relay_server.Server.init(allocator, io, .{
            .bind_host = "127.0.0.1",
            .bind_port = port,
            .tls_cert_path = "relay-testdata/test-cert.pem",
            .tls_key_path = "relay-testdata/test-key.pem",
        });
        const accept_thread = try std.Thread.spawn(.{}, struct {
            fn run(srv: *relay_server.Server) void {
                while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
            }
        }.run, .{&server});
        defer {
            server.deinit();
            accept_thread.join();
        }
        // Reclaim the orphan on a regression so a red run cannot strand its worker.
        defer if (active and ep.portmapper_client != first) {
            first.release();
            allocator.destroy(first);
        };
        try ep.online();
        try std.testing.expect(ep.isOnline());
        try std.testing.expectEqual(@as(u32, 1), responder.map_count.load(.acquire));
        try std.testing.expect(ep.portmapper_client == first);
        ep.deinit();
        active = false;
        while (responder.deletes.load(.acquire) == 0) io.sleep(.fromMilliseconds(10), .awake) catch {};
        try std.testing.expectEqual(@as(u32, 1), responder.deletes.load(.acquire));
        return;
    }

    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB4} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
        .portmapper = true,
        .portmapper_gateway = gateway_text,
        .portmapper_upnp_target = gateway_text,
        .portmapper_probe_timeout_ms = 200,
    });
    defer ep.deinit();

    // RED without the fix: acquire() starts the renewal loop inline while it
    // holds the client mutex; the loop locks that mutex and never yields.
    if (mode == .no_worker) {
        try ep.online();
        try std.testing.expect(ep.isOnline());
        try std.testing.expectEqual(error.ConcurrencyUnavailable, ep.portmapperLastError().?);
        try std.testing.expect(ep.portmapper_client == null and ep.portMapping() == null);
        try std.testing.expectEqual(@as(u32, 0), responder.map_count.load(.acquire));
        try std.testing.expectEqual(@as(u32, 0), responder.deletes.load(.acquire));
        return;
    }
    try ep.online();
    try std.testing.expect(ep.isOnline());
    try std.testing.expect(ep.portmapperLastError() == null);
    try std.testing.expect(responder.saw_external_request.load(.acquire));
    const learned = ep.portMapping().?;
    const learned_ip: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 40000 } };
    try std.testing.expect(learned.eql(.{ .ip = learned_ip }));

    // The renewal loop runs on its own worker (NAT-PMP renew MAP after 1s).
    var spins: usize = 0;
    while (responder.map_count.load(.acquire) < 2 and spins < 600) : (spins += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expect(responder.map_count.load(.acquire) >= 2);

    // close() stops it: release joins the renewal loop and deletes the mapping.
    ep.close();
    spins = 0;
    while (responder.deletes.load(.acquire) == 0 and spins < 200) : (spins += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expect(responder.deletes.load(.acquire) == 1);
    io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    const maps_after_close = responder.map_count.load(.acquire);
    // Longer than the 1s half-life: a still-running loop would renew again.
    io.sleep(std.Io.Duration.fromMilliseconds(1300), .awake) catch {};
    try std.testing.expectEqual(maps_after_close, responder.map_count.load(.acquire));
}

test "online async-limit: Portmapper worker unavailable is observable and cleaned up" {
    try onlinePortmapperUnderAsyncLimit(.nothing, .no_worker, "Portmapper worker unavailable");
}

test "online async-limit 0: portmapper mapping acquired, renewal loop runs, close stops it" {
    try onlinePortmapperUnderAsyncLimit(.nothing, .normal, "portmapper async_limit=0");
}

test "online async-limit 1: portmapper mapping acquired, renewal loop runs, close stops it" {
    try onlinePortmapperUnderAsyncLimit(.limited(1), .normal, "portmapper async_limit=1");
}

test "online async-limit: relay retry keeps one mapping and deinit deletes it once" {
    try onlinePortmapperUnderAsyncLimit(.nothing, .relay_retry, "relay retry with port mapping");
}

// Mutation-red control for the renew → re-advertise seam: a NAT-PMP renewal
// that CHANGES the gateway's external address must reach the endpoint's
// advertised set — a parked watchAddr consumer wakes with the new address,
// and portMapping() agrees. The responder speaks the real NAT-PMP wire over
// loopback UDP: it grants a 2s lifetime (half-life 1s makes renewal arrive
// inside the test budget) and switches its published public IP on the first
// RENEWAL MAP — exactly the upstream watch-channel scenario, exercised end
// to end through the endpoint without any test-only flag.
test "Endpoint re-advertises the external address when a portmapper renew changes it" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Responder = struct {
        io: std.Io,
        socket: net.Socket,
        stopped: std.atomic.Value(bool) = .init(false),
        map_count: std.atomic.Value(u32) = .init(0),
        grant_lifetime: u32,
        /// External-address responses switch from `public_ip` to
        /// `switched_public_ip` once `map_count >= switch_after_maps` (the
        /// NAT-PMP renew path re-queries the external address after each
        /// renewal MAP).
        switch_after_maps: u32,
        public_ip: [4]u8,
        switched_public_ip: [4]u8,

        fn run(self: *@This()) void {
            defer self.socket.close(self.io);
            var buf: [64]u8 = undefined;
            while (!self.stopped.load(.acquire)) {
                const msg = self.socket.receiveTimeout(self.io, &buf, .{
                    .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
                }) catch continue;
                if (msg.data.len >= 2 and msg.data[0] == 0 and msg.data[1] == 0) {
                    // External-address request → the gateway's current
                    // public IP (flips after the renewal threshold).
                    const count = self.map_count.load(.acquire);
                    const ip = if (count >= self.switch_after_maps) self.switched_public_ip else self.public_ip;
                    var resp: [12]u8 = undefined;
                    resp[0] = 0;
                    resp[1] = 128;
                    @memset(resp[2..4], 0);
                    std.mem.writeInt(u32, resp[4..8], 42, .big);
                    @memcpy(resp[8..12], &ip);
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                } else if (msg.data.len >= 12 and msg.data[0] == 0 and msg.data[1] == 1) {
                    _ = self.map_count.fetchAdd(1, .acq_rel);
                    var resp: [16]u8 = undefined;
                    resp[0] = 0;
                    resp[1] = 129;
                    @memset(resp[2..4], 0);
                    std.mem.writeInt(u32, resp[4..8], 42, .big);
                    @memcpy(resp[8..10], msg.data[4..6]);
                    std.mem.writeInt(u16, resp[10..12], 40000, .big);
                    std.mem.writeInt(u32, resp[12..16], self.grant_lifetime, .big);
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                }
            }
        }
    };

    var responder_bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const responder_socket = try responder_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var gateway_buf: [24]u8 = undefined;
    const gateway_text = try std.fmt.bufPrint(&gateway_buf, "127.0.0.1:{d}", .{responder_socket.address.getPort()});

    var responder: Responder = .{
        .io = io,
        .socket = responder_socket,
        .grant_lifetime = 2, // half-life 1s → renewal observable in-test
        .switch_after_maps = 2, // MAP #2 (the renewal) flips the public IP
        .public_ip = .{ 203, 0, 113, 7 },
        .switched_public_ip = .{ 203, 0, 113, 88 },
    };
    const responder_thread = try std.Thread.spawn(.{}, Responder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        responder_thread.join();
    }

    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB3} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
        .portmapper = true,
        .portmapper_gateway = gateway_text,
        // Hermetic probe: PCP ANNOUNCE is ignored by the NAT-PMP responder
        // and the UPnP M-SEARCH times out within budget (no real multicast).
        .portmapper_upnp_target = gateway_text,
        .portmapper_probe_timeout_ms = 200,
    });
    defer ep.deinit();

    try ep.online();
    try std.testing.expect(ep.portmapperLastError() == null);
    const initial = ep.portMapping().?;
    const initial_ip: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 7 }, .port = 40000 } };
    try std.testing.expect(initial.eql(.{ .ip = initial_ip }));

    // Park a watcher at the acquire-time version: the renew-changed address
    // must wake it (upstream watch-channel semantics).
    var watcher = ep.watchAddr();
    var snap0 = try watcher.get();
    defer snap0.deinit(allocator);

    const WatchCtx = struct {
        watcher: *AddressWatcher,
        result: ?AddressSnapshot = null,
        state: std.atomic.Value(u8) = .init(0), // 0 parked, 1 snapshot, 2 terminated

        fn run(ctx: *@This()) void {
            const got = ctx.watcher.updated() catch {
                ctx.state.store(2, .release);
                return;
            };
            ctx.result = got;
            ctx.state.store(1, .release);
        }
    };
    var ctx: WatchCtx = .{ .watcher = &watcher };
    const watcher_thread = try std.Thread.spawn(.{}, WatchCtx.run, .{&ctx});

    // The renewal flips the gateway's public IP → the client's published
    // address (portMapping()) moves with it.
    const renewed_ip: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 203, 0, 113, 88 }, .port = 40000 } };
    var waited: u64 = 0;
    var live = ep.portMapping().?;
    while (!live.eql(.{ .ip = renewed_ip }) and waited < 15000) : (waited += 100) {
        io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
        live = ep.portMapping().?;
    }
    try std.testing.expect(live.eql(.{ .ip = renewed_ip }));

    // ... and the renew-changed address rides the advertised set: the parked
    // watcher wakes with a snapshot containing the new external.
    waited = 0;
    while (ctx.state.load(.acquire) == 0 and waited < 15000) : (waited += 100) {
        io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u8, 1), ctx.state.load(.acquire));
    watcher_thread.join();
    var snap1 = ctx.result orelse return error.TestUnexpectedResult;
    defer snap1.deinit(allocator);
    try std.testing.expect(snap1.version > snap0.version);
    var saw_renewed = false;
    for (snap1.endpoint_addr.addrs) |ta| {
        if (ta.eql(.{ .ip = renewed_ip })) saw_renewed = true;
    }
    try std.testing.expect(saw_renewed);
}

// Mutation-red control for core-relay-fallback: the resolved record points
// the direct dial at a DECOY endpoint (bound but never online, so the direct
// path blackholes into an unread socket and the dial fails at the connect
// deadline) and the relay URL at the real server. Without the fallback retry
// the connect returns the direct-dial error; with it, the client lands on
// the REAL server through the relay — proven by a bi-stream echo with the
// real server while the decoy holds no accepted connection. A fallback that
// redials the direct address (or never retries) fails here.
test "Endpoint connectById falls back to relay when the direct path fails" {
    const allocator = std.testing.allocator;
    const relay_server = @import("root.zig").relay.server;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const relay_accept = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        relay_accept.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var relay_url_owned = try addr_mod.RelayUrl.parse(allocator, relay_url);
    defer relay_url_owned.deinit(allocator);

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const fb_alpn: [:0]const u8 = "iroh-relay-fallback/0";

            // Decoy: live direct listener with the WRONG identity — the
            // direct handshake dies fast at peer validation.
            const decoy_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xD0} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{fb_alpn},
                .accept_unknown_peer = true,
            });
            defer decoy_ep.deinit();

            const real_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xD1} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{fb_alpn},
                .accept_unknown_peer = true,
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
                .publish_on_online = false,
            });
            defer real_ep.deinit();
            try real_ep.online();
            const real_id = real_ep.id();

            var static = discovery_address_lookup.StaticLookup.init(allocator);
            defer static.deinit();
            {
                var ea = try EndpointAddr.fromParts(allocator, real_id, &.{
                    .{ .ip = decoy_ep.localAddress() },
                    .{ .relay = relay_url_owned },
                });
                defer ea.deinit(allocator);
                try static.setEndpointAddr(ea, null);
            }

            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xD2} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{fb_alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
                .publish_on_online = false,
                .address_lookup_services = &.{static.asLookup()},
            });
            defer client_ep.deinit();
            try client_ep.online();

            // Park the accept BEFORE the dial: noq drives its pump from
            // foreground calls only, so the server never sees the relay
            // retry unless an accept (or another drive call) is active.
            // Re-park on Timeout: the accept deadline equals the shorter
            // connect timeout, so one parked accept can expire before the
            // fallback relay dial lands; established conns stay queued for
            // handoff, so the retry loop picks the conn up deterministically.
            var accept_future = io.async(struct {
                fn run(ep: *Endpoint) !Connection {
                    var attempts: u8 = 0;
                    while (true) {
                        return ep.accept() catch |err| switch (err) {
                            error.Timeout => {
                                attempts += 1;
                                if (attempts >= 8) return err;
                                continue;
                            },
                            else => return err,
                        };
                    }
                }
            }.run, .{real_ep});

            // The direct dial targets the decoy and MUST fail; the relay
            // fallback must carry the connect to the real server. The failed
            // direct dial only surfaces at the client's handshake deadline
            // (the engine does not fail the connect waiter early on a
            // blackholed direct path), so this takes one connect-timeout.
            const client_conn = try client_ep.connectById(real_id, fb_alpn);
            defer client_conn.closeDefault();
            const server_conn = try accept_future.await(io);
            defer server_conn.closeDefault();

            const payload = "fell-back-to-relay";
            const client_stream = try client_conn.openBi();
            var client_wbuf: [64]u8 = undefined;
            var client_sw = client_stream.send.writer(client_wbuf[0..]);
            try client_sw.writer().writeAll(payload);
            try client_stream.send.finish(&client_sw);
            const server_stream = try server_conn.acceptBi();
            var server_rbuf: [64]u8 = undefined;
            var server_sr = server_stream.recv.reader(server_rbuf[0..]);
            var buf: [64]u8 = undefined;
            const n = try server_sr.reader().readSliceShort(&buf);
            try std.testing.expectEqualStrings(payload, buf[0..n]);

            // The resolved record gave the client no other direct address,
            // so reaching the real server proves the relay carried it — and
            // the direct dial must NOT have landed on the decoy (no
            // established connection may be waiting there).
            try std.testing.expect(client_conn.remoteNodeId().eql(real_id));
            try std.testing.expect((try decoy_ep.tryAcceptReady()) == null);
        }
    }
}

// Mutation-red control for core-mdns-discovery at the endpoint seam: the
// client is seeded with NO direct addresses and NO static resolver — the only
// path to the server's address is a real multicast mDNS exchange. A provider
// that never answers (or a resolver that never ingests) leaves the bare
// control client at DiscoveryUnavailable and the mDNS client without a route.
test "Endpoint connectById resolves a peer over real mDNS multicast" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const mdns_alpn: [:0]const u8 = "iroh-discovery-mdns/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xE0} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{mdns_alpn},
                .accept_unknown_peer = true,
            });
            defer server_ep.deinit();
            const server_id = server_ep.id();

            // Server-side provider advertises ONLY its loopback address.
            const server_mdns = try discovery_mdns.MdnsAddressLookup.init(allocator, io, server_id, .{});
            defer server_mdns.deinit();
            {
                var ea = try EndpointAddr.fromParts(allocator, server_id, &.{.{ .ip = server_ep.localAddress() }});
                defer ea.deinit(allocator);
                try server_mdns.publish(ea, "mdns-e2e");
            }

            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{mdns_alpn},
            });
            defer client_ep.deinit();

            // Client-side provider resolves server_id over the wire; its own
            // advertised id is irrelevant (publish is never called on it) but
            // must differ from the server's so it never answers itself.
            const client_mdns = try discovery_mdns.MdnsAddressLookup.init(
                allocator,
                io,
                key.SecretKey.fromBytes([_]u8{0xE2} ** 32).public(),
                .{},
            );
            defer client_mdns.deinit();
            try client_ep.addAddressLookupService(client_mdns.asLookup());

            var accept_future = io.async(struct {
                fn run(ep: *Endpoint) !Connection {
                    return ep.accept();
                }
            }.run, .{server_ep});

            const client_conn = try client_ep.connectById(server_id, mdns_alpn);
            defer client_conn.closeDefault();
            const server_conn = try accept_future.await(io);
            defer server_conn.closeDefault();

            const payload = "mdns-carried-this-address";
            const client_stream = try client_conn.openBi();
            var client_wbuf: [64]u8 = undefined;
            var client_sw = client_stream.send.writer(client_wbuf[0..]);
            try client_sw.writer().writeAll(payload);
            try client_stream.send.finish(&client_sw);
            const server_stream = try server_conn.acceptBi();
            var server_rbuf: [64]u8 = undefined;
            var server_sr = server_stream.recv.reader(server_rbuf[0..]);
            var buf: [64]u8 = undefined;
            const n = try server_sr.reader().readSliceShort(&buf);
            try std.testing.expectEqualStrings(payload, buf[0..n]);

            // The mDNS record is what the client merged: exactly one ip addr,
            // the server's own loopback address.
            var info = (try client_ep.remoteInfo(server_id)).?;
            defer info.deinit(allocator);
            var ip_count: usize = 0;
            for (info.addrs) |ta| {
                if (ta.isIp()) ip_count += 1;
            }
            try std.testing.expectEqual(@as(usize, 1), ip_count);

            // Bare control: no lookup services -> fail closed, proving the
            // connect above really went through the mDNS resolver.
            const bare_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xE3} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{mdns_alpn},
            });
            defer bare_ep.deinit();
            try std.testing.expectError(
                error.DiscoveryUnavailable,
                bare_ep.connectById(server_id, mdns_alpn),
            );
        }
    }
}

// ===========================================================================
// L6 (shared-endpoint-encapsulation) tests
// ===========================================================================

/// Test helper (builtin.is_test; compiled out of production): collect accepted
/// connections through the public facade with non-blocking `tryAcceptReady`
/// polling, so a test never parks a blocking accept waiter it would have to
/// unwind. `TestAcceptRun` owns the collector's thread and joins it on deinit
/// (also on an early test return).
const TestAcceptCollector = if (test_hooks_enabled) struct {
    io: std.Io,
    conns: [8]?Connection = [_]?Connection{null} ** 8,
    count: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    err: ?anyerror = null,
    stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),

    fn run(self: *TestAcceptCollector, ep: *Endpoint, want: usize, timeout_ms: u64) void {
        var waited: u64 = 0;
        while (!self.stop.load(.acquire) and self.count.load(.acquire) < want and waited < timeout_ms) : (waited += 1) {
            if (ep.tryAcceptReady()) |maybe| {
                if (maybe) |c| {
                    const idx = self.count.fetchAdd(1, .acq_rel);
                    if (idx < self.conns.len) {
                        self.conns[idx] = c;
                    } else {
                        c.closeDefault();
                    }
                }
            } else |err| {
                if (err == error.EndpointClosed) break;
                self.err = err;
                break;
            }
            std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
        }
    }

    fn deinit(self: *TestAcceptCollector) void {
        const n = @min(self.count.load(.acquire), self.conns.len);
        for (self.conns[0..n]) |maybe| {
            if (maybe) |c| c.closeDefault();
        }
    }
} else struct {};

const TestAcceptRun = if (test_hooks_enabled) struct {
    collector: TestAcceptCollector = undefined,
    thread: ?std.Thread = null,
    deinited: bool = false,

    fn start(self: *TestAcceptRun, io: std.Io, ep: *Endpoint, want: usize, timeout_ms: u64) !void {
        self.collector = .{ .io = io };
        self.thread = try std.Thread.spawn(.{}, TestAcceptCollector.run, .{ &self.collector, ep, want, timeout_ms });
    }

    /// Signal the collector to stop and join its thread (idempotent).
    fn stop(self: *TestAcceptRun) void {
        if (self.thread) |t| {
            self.collector.stop.store(true, .release);
            t.join();
            self.thread = null;
        }
    }

    /// Wait for the collector to finish its bounded loop and join it.
    fn join(self: *TestAcceptRun) void {
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
    }

    fn deinit(self: *TestAcceptRun) void {
        if (self.deinited) return;
        self.deinited = true;
        self.stop();
        self.collector.deinit();
    }

    fn count(self: *const TestAcceptRun) usize {
        return self.collector.count.load(.acquire);
    }

    fn conn(self: *const TestAcceptRun, i: usize) ?Connection {
        return self.collector.conns[i];
    }
} else struct {};

fn testWaitUntil(io: std.Io, flag: *const std.atomic.Value(bool), timeout_ms: u64) bool {
    var waited: u64 = 0;
    while (!flag.load(.acquire) and waited < timeout_ms) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return flag.load(.acquire);
}

// L6 T2-8: close() must not free the HomeRelay while engine pumps can still
// call through its relay vtable. Base order: home_relay.deinit() precedes
// inner.closeAllConnections(), so the pump's next relay.recv runs on freed
// memory. The test-only lifetime sentinel (`TestRelayLifetime`) counts any
// relay-vtable call whose context is no longer registered and fails it closed
// without dereferencing freed memory, making the old order deterministically
// RED; the fixed order (relay released only in deinit, after the engine is
// quiesced) leaves the sentinel at zero under concurrent close + traffic.
test "relay-selected traffic with concurrent close never calls through freed HomeRelay" {
    const allocator = std.testing.allocator;
    const relay_server = @import("root.zig").relay.server;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const relay_accept = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        relay_accept.join();
    }

    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});
    var relay_url_owned = try addr_mod.RelayUrl.parse(allocator, relay_url);
    defer relay_url_owned.deinit(allocator);

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const dead_before = endpoint_relay.TestRelayLifetime.deadUseCount();
            const race_alpn: [:0]const u8 = "iroh-relay-close-race/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x51} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{race_alpn},
                .accept_unknown_peer = true,
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
                .publish_on_online = false,
            });
            var server_deinited = false;
            defer if (!server_deinited) server_ep.deinit();
            try server_ep.online();
            const server_id = server_ep.id();

            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x52} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{race_alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
                .publish_on_online = false,
            });
            var client_deinited = false;
            defer if (!client_deinited) client_ep.deinit();
            try client_ep.online();

            var peer = try EndpointAddr.fromParts(allocator, server_id, &.{.{ .relay = relay_url_owned }});
            defer peer.deinit(allocator);

            var accept = TestAcceptRun{};
            defer accept.deinit();
            try accept.start(io, server_ep, 1, 5000);
            const client_conn = try client_ep.connectWithOpts(peer, race_alpn, .{ .allow_direct_addresses = false });
            var client_conn_open = true;
            defer if (client_conn_open) client_conn.closeDefault();
            accept.join();
            const server_conn = accept.conn(0) orelse return error.TestExpectedRelaySelectedConnection;
            try std.testing.expect(server_conn.remoteNodeId().eql(client_ep.id()));

            // Keep traffic active on the relay-selected connection while the
            // endpoint is closed from another thread.
            var stop_traffic = std.atomic.Value(bool).init(false);
            const Traffic = struct {
                io: std.Io,
                conn: Connection,
                stop: *std.atomic.Value(bool),
                fn run(self: *@This()) void {
                    var i: usize = 0;
                    while (!self.stop.load(.acquire) and i < 2000) : (i += 1) {
                        const stream = self.conn.openBi() catch break;
                        var wbuf: [64]u8 = undefined;
                        var sw = stream.send.writer(wbuf[0..]);
                        sw.writer().writeAll("relay-close-race") catch break;
                        stream.send.finish(&sw) catch break;
                        stream.recv.stop() catch {};
                        std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
                    }
                }
            };
            var traffic = Traffic{ .io = io, .conn = client_conn, .stop = &stop_traffic };
            const traffic_thread = try std.Thread.spawn(.{}, Traffic.run, .{&traffic});

            // Close from another thread with a bounded wait (a deadlock fails).
            var closed_done = std.atomic.Value(bool).init(false);
            const CloseCtx = struct {
                ep: *Endpoint,
                done: *std.atomic.Value(bool),
                fn run(self: *@This()) void {
                    self.ep.close();
                    self.done.store(true, .release);
                }
            };
            var close_ctx = CloseCtx{ .ep = server_ep, .done = &closed_done };
            const close_thread = try std.Thread.spawn(.{}, CloseCtx.run, .{&close_ctx});
            const close_finished = testWaitUntil(io, &closed_done, 10_000);
            if (!close_finished) {
                stop_traffic.store(true, .release);
                traffic_thread.join();
                return error.TestCloseDeadline;
            }
            close_thread.join();
            stop_traffic.store(true, .release);
            traffic_thread.join();
            try std.testing.expect(server_ep.closed());
            try std.testing.expectError(error.EndpointClosed, server_ep.accept());

            // Deterministic probe: the engine pump must not reach the relay
            // through a freed HomeRelay. On base, the very next pump round
            // (noq pollOnce here, pico's actor loop) hits the sentinel.
            var polls: usize = 0;
            while (polls < 300) : (polls += 1) {
                if (endpoint_relay.TestRelayLifetime.deadUseCount() != dead_before) break;
                server_ep.inner.pollOnce() catch {};
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expectEqual(dead_before, endpoint_relay.TestRelayLifetime.deadUseCount());

            // Repeated close is safe.
            server_ep.close();
            try std.testing.expect(server_ep.closed());

            // Deinit after close quiesces the engine before releasing the relay.
            // Close the connection handles while their endpoints are alive.
            client_conn.closeDefault();
            client_conn_open = false;
            accept.deinit();
            server_ep.deinit();
            server_deinited = true;
            client_ep.deinit();
            client_deinited = true;
            try std.testing.expectEqual(dead_before, endpoint_relay.TestRelayLifetime.deadUseCount());
        }
    }
}

// L6 T2-9 (ALPN) + FR1 R5: connectWithOpts must not mutate endpoint-global
// ALPN state, and two concurrent connectWithOpts calls with distinct
// per-dial offers must each send their own offer while the configured list is
// unchanged. The FR1 R5 schedule overlaps the two public calls on every
// engine: noq parks both calls at the seam after each has fixed its own offer
// and releases them together (both engine dials in flight); picoquic parks
// dial A after its offer is fixed while dial B runs to completion, then dials
// A — the pico engine serialises its connects on the single loop and
// simultaneous client handshakes can stall to error.Timeout (hand-off P2),
// so the facade proof overlaps the public calls and the seam serialises the
// engine handshakes. `DialAlpnPause.maxInFlight() >= 2` proves the overlap.
test "concurrent dials keep per-connection ALPN offers isolated" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn_a: [:0]const u8 = "iroh-l6-alpn/a";
    const alpn_b: [:0]const u8 = "iroh-l6-alpn/b";
    const alpn_x: [:0]const u8 = "iroh-l6-alpn/x";
    const alpn_y: [:0]const u8 = "iroh-l6-alpn/y";

    const server_a = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x61} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn_a},
        .accept_unknown_peer = true,
    });
    defer server_a.deinit();
    const server_b = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x62} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn_b},
        .accept_unknown_peer = true,
    });
    defer server_b.deinit();
    const client_ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x63} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{ alpn_a, alpn_b, alpn_x, alpn_y },
        .accept_unknown_peer = true,
    });
    defer client_ep.deinit();

    var peer_a = try EndpointAddr.fromParts(allocator, server_a.id(), &.{.{ .ip = server_a.localAddress() }});
    defer peer_a.deinit(allocator);
    var peer_b = try EndpointAddr.fromParts(allocator, server_b.id(), &.{.{ .ip = server_b.localAddress() }});
    defer peer_b.deinit(allocator);

    var accept_a = TestAcceptRun{};
    defer accept_a.deinit();
    try accept_a.start(io, server_a, 1, 4000);
    var accept_b = TestAcceptRun{};
    defer accept_b.deinit();
    try accept_b.start(io, server_b, 1, 4000);

    const DialSlot = struct {
        ep: *Endpoint,
        peer: EndpointAddr,
        primary: []const u8,
        fallback: []const u8,
        conn: ?Connection = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            const r = self.ep.connectWithOpts(self.peer, self.primary, .{ .alpn_fallback = &.{self.fallback} });
            if (r) |c| {
                self.conn = c;
            } else |err| {
                self.err = err;
            }
        }
    };
    var dial_a = DialSlot{ .ep = client_ep, .peer = peer_a, .primary = alpn_a, .fallback = alpn_x };
    var dial_b = DialSlot{ .ep = client_ep, .peer = peer_b, .primary = alpn_b, .fallback = alpn_y };

    if (comptime test_hooks_enabled) DialAlpnPause.reset();
    var thread_a: std.Thread = undefined;
    var thread_b: std.Thread = undefined;
    var thread_b_joined = false;
    if (comptime product_flags.is_mono_noq) {
        // noq: both calls overlap end-to-end. Park both after their per-dial
        // offers are fixed, then release them together so both engine dials
        // are in flight concurrently.
        if (comptime test_hooks_enabled) {
            DialAlpnPause.arm(0);
            DialAlpnPause.arm(1);
        }
        thread_a = try std.Thread.spawn(.{}, DialSlot.run, .{&dial_a});
        thread_b = try std.Thread.spawn(.{}, DialSlot.run, .{&dial_b});
        if (comptime test_hooks_enabled) {
            var waited: u64 = 0;
            while ((!DialAlpnPause.entered(0) or !DialAlpnPause.entered(1)) and waited < 4000) : (waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(DialAlpnPause.entered(0) and DialAlpnPause.entered(1));
            DialAlpnPause.release(0);
            DialAlpnPause.release(1);
        }
    } else {
        // picoquic: overlap the public calls; dial A parks with its offer
        // fixed while dial B runs to completion, then A dials.
        if (comptime test_hooks_enabled) DialAlpnPause.arm(0);
        thread_a = try std.Thread.spawn(.{}, DialSlot.run, .{&dial_a});
        if (comptime test_hooks_enabled) {
            var waited: u64 = 0;
            while (!DialAlpnPause.entered(0) and waited < 4000) : (waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(DialAlpnPause.entered(0));
        }
        thread_b = try std.Thread.spawn(.{}, DialSlot.run, .{&dial_b});
        thread_b.join();
        thread_b_joined = true;
        if (comptime test_hooks_enabled) DialAlpnPause.release(0);
    }
    thread_a.join();
    if (!thread_b_joined) thread_b.join();
    if (comptime test_hooks_enabled) {
        try std.testing.expect(DialAlpnPause.maxInFlight() >= 2);
        DialAlpnPause.reset();
    }

    accept_a.join();
    accept_b.join();
    defer if (dial_a.conn) |c| c.closeDefault();
    defer if (dial_b.conn) |c| c.closeDefault();

    // Each dial negotiates its own intended protocol.
    try std.testing.expectEqual(@as(?anyerror, null), dial_a.err);
    try std.testing.expectEqual(@as(?anyerror, null), dial_b.err);
    const conn_a = dial_a.conn orelse return error.TestExpectedDialASucceeded;
    const conn_b = dial_b.conn orelse return error.TestExpectedDialBSucceeded;
    const neg_a = conn_a.alpn() orelse return error.TestExpectedNegotiatedAlpnA;
    try std.testing.expectEqualStrings(alpn_a, neg_a.slice());
    const neg_b = conn_b.alpn() orelse return error.TestExpectedNegotiatedAlpnB;
    try std.testing.expectEqualStrings(alpn_b, neg_b.slice());

    // The configured server/default ALPN list is unchanged by the dials.
    var cfg_storage: [max_alpns][max_alpn_len]u8 = undefined;
    var cfg_out: [max_alpns][]const u8 = undefined;
    const configured = client_ep.alpns(&cfg_storage, &cfg_out);
    try std.testing.expectEqual(@as(usize, 4), configured.len);
    try std.testing.expectEqualStrings(alpn_a, configured[0]);
    try std.testing.expectEqualStrings(alpn_b, configured[1]);
    try std.testing.expectEqualStrings(alpn_x, configured[2]);
    try std.testing.expectEqualStrings(alpn_y, configured[3]);
}

// L6 T2-9 (state): every facade collection/flag/counter has one synchronization
// rule. Deterministic base-RED: the test-only `StateMutationPause` parks the
// first addExternalAddr caller between its membership scan and its append, so
// a second concurrent add of the same address observes the unsynchronized base
// path and both return `true` (duplicate entry). Fixed: the mutation is under
// `state_mu`, the second caller observes the append and returns `false`. The
// concurrent stress leg then checks exact collection/counter totals and
// closed-state fail-closed behavior with bounded waits.
test "concurrent facade operations preserve collections and metrics" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x77} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
    });
    defer ep.deinit();

    // ── Deterministic base-RED: duplicate add under the one-shot pause ────
    const first_item = TransportAddr{ .ip = try net.IpAddress.parse("203.0.113.40", 4242) };
    if (comptime test_hooks_enabled) {
        StateMutationPause.reset();
        StateMutationPause.arm();
    }
    const AddSlot = struct {
        ep: *Endpoint,
        item: TransportAddr,
        result: ?bool = null,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(self: *@This()) void {
            const r = self.ep.addExternalAddr(self.item);
            if (r) |changed| {
                self.result = changed;
            } else |err| {
                self.err = err;
            }
            self.done.store(true, .release);
        }
    };
    var add_a = AddSlot{ .ep = ep, .item = first_item };
    var add_b = AddSlot{ .ep = ep, .item = first_item };
    const add_a_thread = try std.Thread.spawn(.{}, AddSlot.run, .{&add_a});
    if (comptime test_hooks_enabled) {
        var waited: u64 = 0;
        while (!StateMutationPause.entered() and waited < 400) : (waited += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
    }
    const add_b_thread = try std.Thread.spawn(.{}, AddSlot.run, .{&add_b});
    // Fixed code: B blocks on state_mu until A is released. Base: B completes
    // while A is still parked. Bounded wait, then release A.
    _ = testWaitUntil(io, &add_b.done, 200);
    if (comptime test_hooks_enabled) StateMutationPause.release();
    add_a_thread.join();
    add_b_thread.join();
    if (comptime test_hooks_enabled) StateMutationPause.reset();
    try std.testing.expectEqual(@as(?anyerror, null), add_a.err);
    try std.testing.expectEqual(@as(?anyerror, null), add_b.err);
    const changed_total: u32 = @as(u32, @intFromBool(add_a.result orelse false)) +
        @as(u32, @intFromBool(add_b.result orelse false));
    try std.testing.expectEqual(@as(u32, 1), changed_total);
    {
        var snap = try ep.endpointAddr();
        defer snap.deinit(allocator);
        var matching: usize = 0;
        var it = snap.ipAddrs();
        while (it.next()) |ip| {
            if (std.meta.eql(ip, first_item.ip)) matching += 1;
        }
        try std.testing.expectEqual(@as(usize, 1), matching);
    }

    // ── Concurrent stress with exact totals ───────────────────────────────
    const race_server = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x78} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{default_alpn},
        .accept_unknown_peer = true,
    });
    defer race_server.deinit();
    var server_peer = try EndpointAddr.fromParts(allocator, race_server.id(), &.{.{ .ip = race_server.localAddress() }});
    defer server_peer.deinit(allocator);
    const bad_peer_id = key.SecretKey.fromBytes([_]u8{0x79} ** 32).public();
    var bad_peer = try EndpointAddr.fromParts(allocator, bad_peer_id, &.{});
    defer bad_peer.deinit(allocator);

    const Stress = struct {
        io: std.Io,
        allocator: std.mem.Allocator,
        ep: *Endpoint,
        bad_peer: EndpointAddr,
        failures: std.atomic.Value(u32) = std.atomic.Value(u32).init(0),
        stop_readers: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        external_added: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        relay_added: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        relay_removed: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
        invalid_attempts: AtomicU64 = AtomicU64.init(0),

        fn fail(self: *@This()) void {
            _ = self.failures.fetchAdd(1, .acq_rel);
        }

        fn addExternalThread(self: *@This(), base_octet: u8) void {
            var k: usize = 0;
            while (k < 25) : (k += 1) {
                const ip = net.IpAddress{ .ip4 = .{ .bytes = .{ 198, 51, base_octet, @intCast(k + 1) }, .port = 5000 + @as(u16, @intCast(k)) } };
                const changed = self.ep.addExternalAddr(.{ .ip = ip }) catch {
                    self.fail();
                    return;
                };
                if (changed) {
                    _ = self.external_added.fetchAdd(1, .acq_rel);
                } else {
                    self.fail();
                }
                std.Io.sleep(self.io, .fromMilliseconds(0), .awake) catch {};
            }
        }

        fn relayThread(self: *@This(), tid: usize) void {
            var buf: [64]u8 = undefined;
            var k: usize = 0;
            while (k < 25) : (k += 1) {
                const url = std.fmt.bufPrint(&buf, "https://relay-{d}-{d}.example", .{ tid, k }) catch {
                    self.fail();
                    return;
                };
                const added = self.ep.addRelay(url) catch {
                    self.fail();
                    return;
                };
                if (!added) self.fail();
                const removed = self.ep.removeRelay(url) catch {
                    self.fail();
                    return;
                };
                if (!removed) self.fail();
                _ = self.relay_added.fetchAdd(1, .acq_rel);
                _ = self.relay_removed.fetchAdd(1, .acq_rel);
            }
        }

        fn invalidConnectThread(self: *@This()) void {
            var k: usize = 0;
            while (k < 25) : (k += 1) {
                if (self.ep.connectWithOpts(self.bad_peer, "unconfigured-alpn/0", .{})) |c| {
                    c.closeDefault();
                    self.fail();
                    return;
                } else |err| switch (err) {
                    error.InvalidAlpn => _ = self.invalid_attempts.fetchAdd(1, .acq_rel),
                    error.EndpointClosed => return,
                    else => {
                        self.fail();
                        return;
                    },
                }
            }
        }

        fn readerThread(self: *@This()) void {
            while (!self.stop_readers.load(.acquire)) {
                const m = self.ep.metrics();
                if (m.connect_successes > 1) {
                    self.fail();
                    return;
                }
                var addr = self.ep.endpointAddr() catch {
                    self.fail();
                    return;
                };
                addr.deinit(self.allocator);
                if (self.ep.remoteInfo(self.bad_peer.id)) |maybe| {
                    if (maybe) |info| {
                        var owned = info;
                        owned.deinit(self.allocator);
                        self.fail();
                        return;
                    }
                } else |_| {
                    self.fail();
                    return;
                }
                std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
            }
        }
    };

    var stress = Stress{
        .io = io,
        .allocator = allocator,
        .ep = ep,
        .bad_peer = bad_peer,
    };

    var race_accept = TestAcceptRun{};
    defer race_accept.deinit();
    try race_accept.start(io, race_server, 1, 5000);

    const TAdd = struct {
        s: *Stress,
        octet: u8,
        fn run(self: *@This()) void {
            self.s.addExternalThread(self.octet);
        }
    };
    const TRelay = struct {
        s: *Stress,
        tid: usize,
        fn run(self: *@This()) void {
            self.s.relayThread(self.tid);
        }
    };
    const TInvalid = struct {
        s: *Stress,
        fn run(self: *@This()) void {
            self.s.invalidConnectThread();
        }
    };
    var t_add0 = TAdd{ .s = &stress, .octet = 100 };
    var t_add1 = TAdd{ .s = &stress, .octet = 101 };
    var t_relay0 = TRelay{ .s = &stress, .tid = 0 };
    var t_relay1 = TRelay{ .s = &stress, .tid = 1 };
    var t_inv0 = TInvalid{ .s = &stress };
    var t_inv1 = TInvalid{ .s = &stress };

    const reader_thread = try std.Thread.spawn(.{}, Stress.readerThread, .{&stress});
    const th_add0 = try std.Thread.spawn(.{}, TAdd.run, .{&t_add0});
    const th_add1 = try std.Thread.spawn(.{}, TAdd.run, .{&t_add1});
    const th_relay0 = try std.Thread.spawn(.{}, TRelay.run, .{&t_relay0});
    const th_relay1 = try std.Thread.spawn(.{}, TRelay.run, .{&t_relay1});
    const th_inv0 = try std.Thread.spawn(.{}, TInvalid.run, .{&t_inv0});
    const th_inv1 = try std.Thread.spawn(.{}, TInvalid.run, .{&t_inv1});

    // One real dial/accept pair alongside the mutations (remote-info write +
    // connect/accept metrics under the same lock).
    const race_conn = try ep.connect(server_peer, default_alpn);
    race_accept.join();
    if (try ep.remoteInfo(race_server.id())) |info| {
        var owned = info;
        owned.deinit(allocator);
    } else {
        return error.TestExpectedRemoteInfo;
    }
    try std.testing.expectEqual(@as(usize, 1), race_accept.count());

    th_add0.join();
    th_add1.join();
    th_relay0.join();
    th_relay1.join();
    th_inv0.join();
    th_inv1.join();
    stress.stop_readers.store(true, .release);
    reader_thread.join();
    race_conn.closeDefault();
    try std.testing.expectEqual(@as(u32, 0), stress.failures.load(.acquire));

    // Exact collection and counter totals.
    try std.testing.expectEqual(@as(usize, 50), stress.external_added.load(.acquire));
    {
        var snap = try ep.endpointAddr();
        defer snap.deinit(allocator);
        var external_count: usize = 0;
        var it = snap.ipAddrs();
        while (it.next()) |ip| {
            switch (ip) {
                .ip4 => |v| {
                    if (v.bytes[0] == 198 and v.bytes[1] == 51) external_count += 1;
                },
                else => {},
            }
        }
        try std.testing.expectEqual(@as(usize, 50), external_count);
    }
    {
        const urls = try ep.relayMap(allocator);
        defer {
            for (urls) |u| allocator.free(u);
            allocator.free(urls);
        }
        try std.testing.expectEqual(@as(usize, 0), urls.len);
    }
    {
        const m = ep.metrics();
        try std.testing.expectEqual(@as(u64, 51), m.connect_attempts);
        try std.testing.expectEqual(@as(u64, 1), m.connect_successes);
        // The accepted side is `race_server`; the client endpoint never accepts.
        try std.testing.expectEqual(@as(u64, 1), race_server.metrics().accept_successes);
    }

    // ── Concurrent close against live readers/connectors ──────────────────
    const invalid_after_phase_a = stress.invalid_attempts.load(.acquire);
    stress.stop_readers.store(false, .release);
    const reader_thread2 = try std.Thread.spawn(.{}, Stress.readerThread, .{&stress});
    const th_inv2 = try std.Thread.spawn(.{}, TInvalid.run, .{&t_inv0});
    var close_done = std.atomic.Value(bool).init(false);
    const CloseCtx = struct {
        ep: *Endpoint,
        done: *std.atomic.Value(bool),
        fn run(self: *@This()) void {
            self.ep.close();
            self.done.store(true, .release);
        }
    };
    var close_ctx = CloseCtx{ .ep = ep, .done = &close_done };
    const close_thread = try std.Thread.spawn(.{}, CloseCtx.run, .{&close_ctx});
    if (!testWaitUntil(io, &close_done, 10_000)) {
        stress.stop_readers.store(true, .release);
        th_inv2.join();
        reader_thread2.join();
        return error.TestCloseDeadline;
    }
    close_thread.join();
    th_inv2.join();
    stress.stop_readers.store(true, .release);
    reader_thread2.join();
    try std.testing.expectEqual(@as(u32, 0), stress.failures.load(.acquire));
    {
        // Every connector call that reached the counter is accounted for:
        // InvalidAlpn attempts in the close-racing phase increment it;
        // EndpointClosed returns do not.
        const m = ep.metrics();
        try std.testing.expectEqual(@as(u64, 51) + (stress.invalid_attempts.load(.acquire) - invalid_after_phase_a), m.connect_attempts);
        try std.testing.expectEqual(@as(u64, 1), m.connect_successes);
    }
    // Closed-state fail-closed behavior.
    const post_item = TransportAddr{ .ip = try net.IpAddress.parse("203.0.113.99", 4243) };
    try std.testing.expectError(error.EndpointClosed, ep.addExternalAddr(post_item));
    try std.testing.expectError(error.EndpointClosed, ep.addRelay("https://relay-closed.example"));
    try std.testing.expectError(error.EndpointClosed, ep.setAlpns(&.{default_alpn}));
    try std.testing.expectError(error.EndpointClosed, ep.connect(bad_peer, default_alpn));
    try std.testing.expectError(error.EndpointClosed, ep.accept());
    try std.testing.expectEqual(@as(u64, 51) + (stress.invalid_attempts.load(.acquire) - invalid_after_phase_a), ep.metrics().connect_attempts);
}

// L6 T2-10: a Connection value must fail closed once its endpoint is torn
// down, never dereference freed endpoint/engine storage. The fence is the
// process-wide endpoint-lifetime registry: Connection captures
// (endpoint, generation) at bind and every operation resolves it first.
// Safe-base control: the fence API does not exist on the pre-fix tree, so the
// test fails at the `@hasDecl` probe without ever invoking UB on a stale
// handle; the comptime-true branch is analyzed only once the fence exists.
test "Connection use after endpoint teardown fails closed" {
    if (comptime !@hasDecl(Connection, "endpointLive")) return error.TestExpectedConnectionLifetimeFence;

    if (comptime @hasDecl(Connection, "endpointLive")) {
        const allocator = std.testing.allocator;
        var threaded: std.Io.Threaded = .init(allocator, .{});
        defer threaded.deinit();
        const io = threaded.io();

        const fence_alpn: [:0]const u8 = "iroh-lifetime-fence/0";
        const server_ep = try Endpoint.init(allocator, io, .{
            .secret_key = key.SecretKey.fromBytes([_]u8{0x91} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{fence_alpn},
            .accept_unknown_peer = true,
        });
        defer server_ep.deinit();
        const client_ep = try Endpoint.init(allocator, io, .{
            .secret_key = key.SecretKey.fromBytes([_]u8{0x92} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{fence_alpn},
        });
        var client_deinited = false;
        defer if (!client_deinited) client_ep.deinit();

        var accept = TestAcceptRun{};
        defer accept.deinit();
        try accept.start(io, server_ep, 1, 4000);
        var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
        defer peer.deinit(allocator);
        const client_conn = try client_ep.connect(peer, fence_alpn);
        accept.join();
        const server_conn = accept.conn(0) orelse return error.TestExpectedAcceptedConnection;

        try std.testing.expect(client_conn.endpointLive());
        try std.testing.expect(server_conn.endpointLive());

        // Tear down the client endpoint while its Connection value is held.
        client_ep.deinit();
        client_deinited = true;
        try std.testing.expect(!client_conn.endpointLive());
        try std.testing.expectError(error.NotConnected, client_conn.openBi());
        try std.testing.expectError(error.NotConnected, client_conn.acceptBi());
        try std.testing.expectError(error.NotConnected, client_conn.openUni());
        try std.testing.expectError(error.NotConnected, client_conn.acceptUni());
        try std.testing.expectError(error.NotConnected, client_conn.sendDatagram("post-teardown"));
        var dbuf: [32]u8 = undefined;
        try std.testing.expectError(error.NotConnected, client_conn.readDatagram(&dbuf, 1));
        try std.testing.expect(client_conn.alpn() == null);
        try std.testing.expect(client_conn.remoteAddress() == null);
        try std.testing.expect(std.meta.eql(client_conn.remoteNodeId(), std.mem.zeroes(key.NodeId)));
        try std.testing.expect(client_conn.maxDatagramSize() == null);
        try std.testing.expect(client_conn.selectedPath() == null);
        const st = client_conn.stats();
        try std.testing.expect(st.smoothed_rtt_ns == null);
        client_conn.close(0, "post-teardown");
        client_conn.closeDefault();
        _ = client_conn.io();

        // Rebinding: a fresh endpoint allocated after teardown (possibly at
        // the same address) must not make the stale handle live.
        const rebound = try Endpoint.init(allocator, io, .{
            .secret_key = key.SecretKey.fromBytes([_]u8{0x93} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{fence_alpn},
        });
        defer rebound.deinit();
        try std.testing.expect(!client_conn.endpointLive());
        try std.testing.expectError(error.NotConnected, client_conn.openBi());

        // The still-live server endpoint's Connection keeps working.
        try std.testing.expect(server_conn.endpointLive());
        const server_alpn = server_conn.alpn() orelse return error.TestExpectedServerAlpn;
        try std.testing.expectEqualStrings(fence_alpn, server_alpn.slice());
    }
}

// L6 FR1 R2 (F2): the endpoint lifetime check must PIN the endpoint across the
// whole Connection operation. Base: `liveEndpoint()` released the registry lock
// and every operation then dereferenced endpoint/engine memory, so a
// concurrent `deinit` could stop the engine and free the endpoint between the
// check and the use. The test-only `ConnectionPinPause` parks one `alpn()` call
// after its lifetime check and before the engine read; `deinit` runs on another
// thread. With the pin, `deinit` unregisters (new operations fail closed) and
// waits for the in-use count to reach zero before engine quiescence/free, so
// the call returns its clean negotiated ALPN; without the pin, `deinit`
// finishes while the call is parked and the test detects it (the test-only
// destroyed marker keeps the mutant run UB-free).
test "Connection operation pins the endpoint across a concurrent deinit" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const pin_alpn: [:0]const u8 = "iroh-fr1-lifetime-pin/0";
    const server_ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x94} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{pin_alpn},
        .accept_unknown_peer = true,
    });
    defer server_ep.deinit();
    const client_ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x95} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{pin_alpn},
    });
    var client_deinited = false;
    defer if (!client_deinited) client_ep.deinit();

    var accept = TestAcceptRun{};
    defer accept.deinit();
    try accept.start(io, server_ep, 1, 4000);
    var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
    defer peer.deinit(allocator);
    const client_conn = try client_ep.connect(peer, pin_alpn);
    accept.join();
    const server_conn = accept.conn(0) orelse return error.TestExpectedAcceptedConnection;
    try std.testing.expect(client_conn.endpointLive());

    const AlpnOp = struct {
        conn: Connection,
        result: ?tr.Connection.Alpn = null,
        fn run(self: *@This()) void {
            self.result = self.conn.alpn();
        }
    };
    if (comptime test_hooks_enabled) {
        ConnectionPinPause.reset();
        ConnectionPinPause.arm();
    }
    var op = AlpnOp{ .conn = client_conn };
    const op_thread = try std.Thread.spawn(.{}, AlpnOp.run, .{&op});
    if (comptime test_hooks_enabled) {
        var waited: u64 = 0;
        while (!ConnectionPinPause.entered() and waited < 2000) : (waited += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(ConnectionPinPause.entered());
    }
    const DeinitCtx = struct {
        ep: *Endpoint,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(self: *@This()) void {
            self.ep.deinit();
            self.done.store(true, .release);
        }
    };
    var dctx = DeinitCtx{ .ep = client_ep };
    const deinit_thread = try std.Thread.spawn(.{}, DeinitCtx.run, .{&dctx});
    // A pinned operation must block deinit until it releases its pin. Deinit
    // completing inside this bounded window means the fence is check-then-use.
    const deinit_finished_early = testWaitUntil(io, &dctx.done, 500);
    if (comptime test_hooks_enabled) ConnectionPinPause.release();
    op_thread.join();
    deinit_thread.join();
    client_deinited = true;
    try std.testing.expect(!deinit_finished_early);
    if (comptime test_hooks_enabled) ConnectionPinPause.reset();
    const got = op.result orelse return error.TestExpectedPinnedOperationResult;
    try std.testing.expectEqualStrings(pin_alpn, got.slice());
    try std.testing.expect(!client_conn.endpointLive());
    try std.testing.expectError(error.NotConnected, client_conn.openBi());
    // The still-live server endpoint's Connection keeps working.
    const server_alpn = server_conn.alpn() orelse return error.TestExpectedServerAlpn;
    try std.testing.expectEqualStrings(pin_alpn, server_alpn.slice());
    server_conn.closeDefault();
}

// L6 FR1 R3 (F3): `online()` attaches the HomeRelay to the engine BEFORE the
// closed-state check; base freed it immediately on the closed branch while the
// engine still held the relay client (engines clear their relay pointer only
// in their own deinit), so the next engine pump round called through a freed
// HomeRelay. The fix retains a relay the engine holds in endpoint-owned
// teardown storage freed by `deinit` after `inner.deinit()` quiescence. The
// test-only `OnlineAttachPause` parks online() between attach and the closed
// check; close() runs on another thread; the engine is then pumped and the
// relay-lifetime sentinel must record zero dead uses.
test "online attach racing endpoint close retains the relay until engine quiescence" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const relay_server = @import("root.zig").relay.server;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const relay_accept = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        relay_accept.join();
    }
    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const dead_before = endpoint_relay.TestRelayLifetime.deadUseCount();
            const race_alpn: [:0]const u8 = "iroh-fr1-online-close/0";
            const ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x56} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{race_alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
                .publish_on_online = false,
            });
            var ep_deinited = false;
            defer if (!ep_deinited) ep.deinit();

            if (comptime test_hooks_enabled) {
                OnlineAttachPause.reset();
                OnlineAttachPause.arm();
            }
            const OnlineOp = struct {
                ep: *Endpoint,
                err: ?anyerror = null,
                fn run(self: *@This()) void {
                    self.ep.online() catch |err| {
                        self.err = err;
                    };
                }
            };
            var online_op = OnlineOp{ .ep = ep };
            const online_thread = try std.Thread.spawn(.{}, OnlineOp.run, .{&online_op});
            if (comptime test_hooks_enabled) {
                var waited: u64 = 0;
                while (!OnlineAttachPause.entered() and waited < 3000) : (waited += 1) {
                    std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
                }
                try std.testing.expect(OnlineAttachPause.entered());
            }
            const CloseOp = struct {
                ep: *Endpoint,
                fn run(self: *@This()) void {
                    self.ep.close();
                }
            };
            var close_op = CloseOp{ .ep = ep };
            const close_thread = try std.Thread.spawn(.{}, CloseOp.run, .{&close_op});
            close_thread.join();
            if (comptime test_hooks_enabled) OnlineAttachPause.release();
            online_thread.join();
            if (comptime test_hooks_enabled) OnlineAttachPause.reset();
            try std.testing.expectEqual(@as(?anyerror, error.EndpointClosed), online_op.err);
            try std.testing.expect(ep.closed());

            // Pump after close: both engines keep the attached relay client
            // until their own deinit. The retained relay must stay live.
            var polls: usize = 0;
            while (polls < 200) : (polls += 1) {
                ep.inner.pollOnce() catch {};
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expectEqual(dead_before, endpoint_relay.TestRelayLifetime.deadUseCount());

            ep.deinit();
            ep_deinited = true;
            try std.testing.expectEqual(dead_before, endpoint_relay.TestRelayLifetime.deadUseCount());
        }
    }
}

// L6 FR1 R4 (F4): picoquic must offer the COMPLETE ALPN list in the
// ClientHello for both per-dial offers and the configured multi-ALPN list.
// The built picoquic tree is the in-tree `deps/` export, whose
// `picoquic_initialize_tls_stream` (tls_api.c:2674+) seeds alpn_vec[0] from
// cnx->alpn and then always invokes the `request_alpn_list` callback; FR1
// primes cnx->alpn with `offer.storage[0]` and appends `offer.storage[1..]`
// there (an older upstream copy's `else if (callback)` branch
// is NOT the linked tree). Each leg below uses a server that accepts exactly
// ONE ALPN: the dial succeeds only when the offer actually carries that entry.
// The fallback leg is GREEN at base on the linked fork tree; the primary-only
// mutation `m-f4` is what proves this test pins the callback (FIXROUND-1.md).
test "fallback ALPN is offered in the ClientHello and negotiated" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn_a: [:0]const u8 = "iroh-fr1-alpn/a";
    const alpn_x: [:0]const u8 = "iroh-fr1-alpn/x";
    const alpn_y: [:0]const u8 = "iroh-fr1-alpn/y";

    const server_x = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB1} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn_x},
        .accept_unknown_peer = true,
    });
    defer server_x.deinit();
    const server_y = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB2} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn_y},
        .accept_unknown_peer = true,
    });
    defer server_y.deinit();
    const server_a = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB3} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn_a},
        .accept_unknown_peer = true,
    });
    defer server_a.deinit();

    var peer_x = try EndpointAddr.fromParts(allocator, server_x.id(), &.{.{ .ip = server_x.localAddress() }});
    defer peer_x.deinit(allocator);
    var peer_y = try EndpointAddr.fromParts(allocator, server_y.id(), &.{.{ .ip = server_y.localAddress() }});
    defer peer_y.deinit(allocator);
    var peer_a = try EndpointAddr.fromParts(allocator, server_a.id(), &.{.{ .ip = server_a.localAddress() }});
    defer peer_a.deinit(allocator);

    const Leg = struct {
        io: std.Io,
        client: *Endpoint,
        server: *Endpoint,
        peer: EndpointAddr,
        primary: []const u8,
        fallback: []const []const u8,
        expect: []const u8,
        fn run(self: @This()) !void {
            var accept = TestAcceptRun{};
            defer accept.deinit();
            try accept.start(self.io, self.server, 1, 4000);
            const conn = try self.client.connectWithOpts(self.peer, self.primary, .{ .alpn_fallback = self.fallback });
            defer conn.closeDefault();
            accept.join();
            try std.testing.expectEqual(@as(usize, 1), accept.count());
            const neg = conn.alpn() orelse return error.TestExpectedNegotiatedFallback;
            try std.testing.expectEqualStrings(self.expect, neg.slice());
        }
    };

    const client_dial = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB4} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{ alpn_a, alpn_x, alpn_y },
    });
    defer client_dial.deinit();

    // (a) Per-dial offer: configured [A, X, Y], the dial offers [A, X] (the
    // per-dial seam path); the server accepts only X.
    var leg_a = Leg{ .io = io, .client = client_dial, .server = server_x, .peer = peer_x, .primary = alpn_a, .fallback = &.{alpn_x}, .expect = alpn_x };
    try leg_a.run();

    // (b) Configured multi-ALPN list (offer == configured, fast path): [A, X];
    // the server accepts only X.
    const client_cfg2 = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB5} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{ alpn_a, alpn_x },
    });
    defer client_cfg2.deinit();
    var leg_b = Leg{ .io = io, .client = client_cfg2, .server = server_x, .peer = peer_x, .primary = alpn_a, .fallback = &.{alpn_x}, .expect = alpn_x };
    try leg_b.run();

    // (c) Three-entry offer [A, X, Y] (configured list); the server accepts
    // only Y.
    var leg_c = Leg{ .io = io, .client = client_dial, .server = server_y, .peer = peer_y, .primary = alpn_a, .fallback = &.{ alpn_x, alpn_y }, .expect = alpn_y };
    try leg_c.run();

    // (d) Primary happy path: the server accepts A.
    var leg_d = Leg{ .io = io, .client = client_dial, .server = server_a, .peer = peer_a, .primary = alpn_a, .fallback = &.{alpn_x}, .expect = alpn_a };
    try leg_d.run();

    // The configured list is unchanged by the dials.
    var cfg_storage2: [max_alpns][max_alpn_len]u8 = undefined;
    var cfg_out2: [max_alpns][]const u8 = undefined;
    const configured = client_dial.alpns(&cfg_storage2, &cfg_out2);
    try std.testing.expectEqual(@as(usize, 3), configured.len);
    try std.testing.expectEqualStrings(alpn_a, configured[0]);
    try std.testing.expectEqualStrings(alpn_x, configured[1]);
    try std.testing.expectEqualStrings(alpn_y, configured[2]);
}

// L6 FR1 R4: an explicit ALPN offer over the bounded offer capacity, or with
// an empty/oversize entry, is rejected loudly with error.InvalidAlpn at the
// shared connect seam — never silently truncated or skipped by an engine.
test "explicit ALPN offers over the limit are rejected loudly" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xB6} ** 32),
        .alpns = &.{default_alpn},
    });
    defer ep.deinit();
    const peer_id = key.SecretKey.fromBytes([_]u8{0xB7} ** 32).public();
    var peer = try EndpointAddr.fromParts(allocator, peer_id, &.{});
    defer peer.deinit(allocator);
    const tr_impl = ep.inner.transport();

    // More than the offer capacity (max_alpns = 8).
    const nine = [_][]const u8{
        "iroh-fr1-over-0", "iroh-fr1-over-1", "iroh-fr1-over-2",
        "iroh-fr1-over-3", "iroh-fr1-over-4", "iroh-fr1-over-5",
        "iroh-fr1-over-6", "iroh-fr1-over-7", "iroh-fr1-over-8",
    };
    try std.testing.expectError(error.InvalidAlpn, tr_impl.connectWithOptions(peer, .{ .alpn_offer = &nine }));

    // Empty entry.
    const empty = [_][]const u8{""};
    try std.testing.expectError(error.InvalidAlpn, tr_impl.connectWithOptions(peer, .{ .alpn_offer = &empty }));

    // Oversize entry (> max_alpn_len = 64).
    const oversize_buf = [_]u8{'x'} ** 65;
    const oversize = [_][]const u8{oversize_buf[0..]};
    try std.testing.expectError(error.InvalidAlpn, tr_impl.connectWithOptions(peer, .{ .alpn_offer = &oversize }));
}

// L6 T1-3 (+ facade half of the ALPN/peer seam) / FR1 R1: every compiled
// engine must honor (or reject loudly) `expected_peer` / `accept_unknown_peer`,
// never silently accept or drop them. noq parity: the endpoint-level
// `expected_peer` is enforced on outbound dials, and a noq server with
// `accept_unknown_peer = false` and no pin refuses an unknown client key
// (FR1: refused in the Initial space before Connection.create). Both
// server-role negative legs run on every engine (base guarded them pico-only).
test "picoquic peer policy is honored or rejected loudly" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const policy_alpn: [:0]const u8 = "iroh-peer-policy/0";
    const server_key = key.SecretKey.fromBytes([_]u8{0xA1} ** 32);
    const client_key = key.SecretKey.fromBytes([_]u8{0xA2} ** 32);
    const other_key = key.SecretKey.fromBytes([_]u8{0xA3} ** 32);

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const server = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = server_key,
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{policy_alpn},
                .accept_unknown_peer = true,
            });
            defer server.deinit();
            var peer = try EndpointAddr.fromParts(allocator, server_key.public(), &.{.{ .ip = server.localAddress() }});
            defer peer.deinit(allocator);

            // (1) Wrong endpoint expected_peer on a client dial: the dial must
            // fail. Base dropped the option (and noq never consulted it), so
            // the handshake succeeded.
            const wrong_pin_client = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = client_key,
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{policy_alpn},
                .expected_peer = other_key.public(),
            });
            defer wrong_pin_client.deinit();
            if (wrong_pin_client.connectWithOpts(peer, policy_alpn, .{})) |bad_conn| {
                bad_conn.closeDefault();
                return error.TestExpectedWrongPinRejected;
            } else |_| {
                // Any error is an acceptable refusal (the fixed engines return
                // a named ExpectedPeerMismatch before dialing).
            }

            // (2) A valid pin succeeds.
            const pinned_client = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = client_key,
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{policy_alpn},
                .expected_peer = server_key.public(),
            });
            defer pinned_client.deinit();
            var accept = TestAcceptRun{};
            defer accept.deinit();
            try accept.start(io, server, 1, 4000);
            const good_conn = try pinned_client.connectWithOpts(peer, policy_alpn, .{});
            defer good_conn.closeDefault();
            accept.join();
            try std.testing.expectEqual(@as(usize, 1), accept.count());

            // (3) Server-role fail-closed: accept_unknown_peer=false with no
            // expected_peer refuses an unknown client key on every engine.
            {
                const strict_server = try Endpoint.init(allocator, io, .{
                    .engine = eng,
                    .secret_key = other_key,
                    .bind_address = .{ .ip4 = .loopback(0) },
                    .alpns = &.{policy_alpn},
                    .accept_unknown_peer = false,
                });
                defer strict_server.deinit();
                var strict_peer = try EndpointAddr.fromParts(allocator, strict_server.id(), &.{.{ .ip = strict_server.localAddress() }});
                defer strict_peer.deinit(allocator);
                const unknown_client = try Endpoint.init(allocator, io, .{
                    .engine = eng,
                    .secret_key = client_key,
                    .bind_address = .{ .ip4 = .loopback(0) },
                    .alpns = &.{policy_alpn},
                    .accept_unknown_peer = true,
                });
                defer unknown_client.deinit();
                var strict_accept = TestAcceptRun{};
                defer strict_accept.deinit();
                try strict_accept.start(io, strict_server, 1, 1500);
                if (unknown_client.connectWithOpts(strict_peer, policy_alpn, .{})) |refused_conn| {
                    refused_conn.closeDefault();
                    strict_accept.stop();
                    return error.TestExpectedUnknownPeerRefused;
                } else |err| switch (err) {
                    error.ConnectionLost, error.Timeout, error.NotConnected => {},
                    else => return err,
                }
                strict_accept.join();
                try std.testing.expectEqual(@as(usize, 0), strict_accept.count());
            }

            // (4) Server-role pin: expected_peer admits the pinned client key
            // and refuses a different client key.
            const pinned_server = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = server_key,
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{policy_alpn},
                .expected_peer = client_key.public(),
            });
            defer pinned_server.deinit();
            var pinned_peer = try EndpointAddr.fromParts(allocator, server_key.public(), &.{.{ .ip = pinned_server.localAddress() }});
            defer pinned_peer.deinit(allocator);
            var pin_accept = TestAcceptRun{};
            defer pin_accept.deinit();
            try pin_accept.start(io, pinned_server, 1, 4000);
            const client_ok = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = client_key,
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{policy_alpn},
            });
            defer client_ok.deinit();
            const pin_conn = try client_ok.connectWithOpts(pinned_peer, policy_alpn, .{});
            defer pin_conn.closeDefault();
            pin_accept.join();
            try std.testing.expectEqual(@as(usize, 1), pin_accept.count());

            {
                const client_bad = try Endpoint.init(allocator, io, .{
                    .engine = eng,
                    .secret_key = other_key,
                    .bind_address = .{ .ip4 = .loopback(0) },
                    .alpns = &.{policy_alpn},
                });
                defer client_bad.deinit();
                var pin_bad_accept = TestAcceptRun{};
                defer pin_bad_accept.deinit();
                try pin_bad_accept.start(io, pinned_server, 1, 1500);
                // Server-side admission is the authority: a noq client can
                // reach its own handshake-complete (sent Finished) before the
                // server's post-Finished client-certificate rejection alert
                // lands, so the dial may return a handle that the server then
                // closes. The accepted count must be zero on every engine.
                if (client_bad.connectWithOpts(pinned_peer, policy_alpn, .{})) |bad_pin_conn| {
                    bad_pin_conn.closeDefault();
                } else |err| switch (err) {
                    error.ConnectionLost, error.Timeout, error.NotConnected => {},
                    else => return err,
                }
                pin_bad_accept.join();
                try std.testing.expectEqual(@as(usize, 0), pin_bad_accept.count());
            }
        }
    }
}

// L6 T3-12: a failed portmapper acquire must release the UPnP gateway/client
// ownership on every attempt. A fresh endpoint per attempt (online() probes
// once — it short-circuits on online_state) against the SOAP-faulting
// loopback IGD; a counting allocator proves zero live gateway/client bytes
// after each failed online() and after deinit.
test "failed portmapper acquire frees gateway arena on every retry" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var igd = portmapper_mod.TestIgd.init(io);
    igd.external_ip_str = "198.51.100.7";
    igd.fault_mapping = true;
    try igd.start();
    defer igd.stopAndJoin();

    var gateway_buf: [32]u8 = undefined;
    const gateway_text = try std.fmt.bufPrint(&gateway_buf, "127.0.0.1:{d}", .{igd.http_port});
    var upnp_buf: [32]u8 = undefined;
    const upnp_text = try std.fmt.bufPrint(&upnp_buf, "127.0.0.1:{d}", .{igd.ssdp_socket.address.getPort()});

    var counting = runtime_alloc.CountingAllocator.init(allocator);
    const counting_alloc = counting.allocator();

    var attempt: usize = 0;
    while (attempt < 3) : (attempt += 1) {
        const baseline_bytes = counting.liveBytes();
        const baseline_allocs = counting.liveAllocs();
        const ep = try Endpoint.init(counting_alloc, io, .{
            .secret_key = key.SecretKey.fromBytes([_]u8{0x84} ** 32),
            .alpns = &.{default_alpn},
            .relay_mode = .disabled,
            .portmapper = true,
            .portmapper_gateway = gateway_text,
            .portmapper_upnp_target = upnp_text,
            .portmapper_probe_timeout_ms = 150,
        });
        const after_init_bytes = counting.liveBytes();
        const after_init_allocs = counting.liveAllocs();
        try ep.online();
        try std.testing.expect(ep.portmapperLastError() != null);
        try std.testing.expect(ep.portMapping() == null);
        try std.testing.expectEqual(after_init_bytes, counting.liveBytes());
        try std.testing.expectEqual(after_init_allocs, counting.liveAllocs());
        ep.deinit();
        try std.testing.expectEqual(baseline_bytes, counting.liveBytes());
        try std.testing.expectEqual(baseline_allocs, counting.liveAllocs());
    }
    try std.testing.expect(igd.saw_ssdp_search.load(.acquire));
    try std.testing.expect(igd.saw_add_any_port.load(.acquire));
}

test "FR3 R7 stale slot generation fails closed and pool exceeds 1024 slots" {
    // R7 (RULING-4 test 9): a stale generation never acquires; the pool
    // hands out far more than the old 1024-entry registry ever could.
    const io = std.testing.io;
    const slot = try LifetimeSlotPool.alloc(io);
    defer LifetimeSlotPool.release(io, slot);
    const gen = LifetimeSlot.generationOf(slot.word.load(.acquire));
    try std.testing.expect(slotAcquire(slot, gen));
    slotRelease(slot);
    // Stale (previous) generation fails closed.
    try std.testing.expect(!slotAcquire(slot, gen -% 1));
    // Closing fails closed too.
    slotMarkClosing(slot);
    try std.testing.expect(!slotAcquire(slot, gen));

    // More than 1024 live slots at once (the old registry cap).
    var slots: [1500]*LifetimeSlot = undefined;
    var n: usize = 0;
    defer while (n > 0) {
        n -= 1;
        LifetimeSlotPool.release(io, slots[n]);
    };
    while (n < slots.len) : (n += 1) {
        slots[n] = try LifetimeSlotPool.alloc(io);
    }
    try std.testing.expectEqual(@as(usize, 1500), n);
    std.debug.print("FR3-R7-SLOTS pooled={d} stale_gen_closed=true\n", .{n});
}

test "stream-r3: Endpoint concurrent dial and accept remember and read remote peers" {
    const ep = try Endpoint.init(std.testing.allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD5} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
    });
    defer ep.deinit();
    const Worker = struct {
        endpoint: *Endpoint,
        peer: key.NodeId,
        shared_peer: key.NodeId,
        port: u16,
        start: *std.atomic.Value(bool),
        failure: ?anyerror = null,

        fn run(self: *@This()) void {
            while (!self.start.load(.acquire)) std.Thread.yield() catch {};
            self.exercise() catch |err| {
                self.failure = err;
            };
        }

        fn exercise(self: *@This()) !void {
            const ip: net.IpAddress = .{ .ip4 = .loopback(self.port) };
            for (0..64) |_| {
                try self.endpoint.rememberRemoteNode(self.peer, "accept");
                try self.endpoint.rememberRemoteObservedAddr(self.shared_peer, ip, "connect");
                const snapshot = (try self.endpoint.remoteInfo(self.shared_peer)) orelse return error.MissingPeer;
                defer snapshot.deinit(self.endpoint.allocator);
                for (snapshot.addrs) |addr| {
                    if (addr.eql(.{ .ip = ip })) break;
                } else return error.MissingObservation;
            }
        }
    };
    const shared_peer = key.SecretKey.fromBytes([_]u8{0xD6} ** 32).public();
    var start = std.atomic.Value(bool).init(false);
    var workers: [4]Worker = undefined;
    var threads: [workers.len]std.Thread = undefined;
    var spawned: usize = 0;
    {
        defer {
            start.store(true, .release);
            for (threads[0..spawned]) |thread| thread.join();
        }
        for (&workers, &threads, 0..) |*worker, *thread, i| {
            worker.* = .{
                .endpoint = ep,
                .peer = key.SecretKey.fromBytes([_]u8{@intCast(i + 1)} ** 32).public(),
                .shared_peer = shared_peer,
                .port = @intCast(4100 + i),
                .start = &start,
            };
            thread.* = try std.Thread.spawn(.{}, Worker.run, .{worker});
            spawned += 1;
        }
    }
    for (workers) |worker| if (worker.failure) |err| return err;
    const final = (try ep.remoteInfo(shared_peer)) orelse return error.MissingPeer;
    defer final.deinit(ep.allocator);
    try std.testing.expectEqual(workers.len, final.addrs.len);
}

// ── Saved-ticket redial (noq-zigtls-saved-ticket-breaks-redial) ────────────
// A saved TLS ticket may speed up a later dial; it must never make a dial
// fail that would succeed without it. Every dial/accept below goes through
// the public Endpoint API (connect / connectWithOpts / tryAcceptReady /
// setAlpns); engine internals are only read back as evidence. The accept
// side is POLLED (never a blocking accept) so a red dial failure cannot
// deadlock the test.

fn savedTicketPollAccept(server_ep: *Endpoint, io: std.Io) !Connection {
    var polls: usize = 0;
    while (polls < 10000) : (polls += 1) {
        if (try server_ep.tryAcceptReady()) |conn| return conn;
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    return error.Timeout;
}

/// Wait until the endpoint reports a 0-RTT-capable cached ticket for `peer`.
/// Both endpoints must run with `zero_rtt = true` so the issued ticket is
/// 0-RTT-capable; the report is the ticket-arrived signal on base and fix
/// alike (the dial shape is unchanged while waiting, so the ticket fits).
fn savedTicketAwaitTicket(client_ep: *Endpoint, peer: key.NodeId, io: std.Io) !void {
    var polls: usize = 0;
    while (polls < 10000) : (polls += 1) {
        if (client_ep.inner.canOfferZeroRtt(peer)) return;
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    return error.Timeout;
}

fn savedTicketExpectAlpn(conn: Connection, want: []const u8) !void {
    const negotiated = conn.alpn() orelse return error.TestExpectedAlpn;
    try std.testing.expectEqualStrings(want, negotiated.slice());
}

test "saved zigtls ticket: public Endpoint redials same peer with another ALPN then the first ALPN" {
    if (comptime !(product_flags.has_noq and product_flags.has_zigtls)) return;

    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn_a: [:0]const u8 = "ticket-redial-a/0";
    const alpn_b: [:0]const u8 = "ticket-redial-b/0";

    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x71} ** 32),
        .alpns = &.{ alpn_a, alpn_b },
        .accept_unknown_peer = true,
        .zero_rtt = true,
    });
    defer server_ep.deinit();
    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x72} ** 32),
        .alpns = &.{alpn_a},
        .zero_rtt = true,
    });
    defer client_ep.deinit();

    var remote = try EndpointAddr.fromParts(
        allocator,
        server_ep.id(),
        &.{.{ .ip = server_ep.localAddress() }},
    );
    defer remote.deinit(allocator);

    // Dial 1 (ALPN A): plain first contact, seeds the ticket cache.
    const c1 = try client_ep.connect(remote, alpn_a);
    const s1 = try savedTicketPollAccept(server_ep, io);
    try savedTicketExpectAlpn(c1, alpn_a);
    try savedTicketExpectAlpn(s1, alpn_a);

    // Kickoff order: wait until the ticket is stored, THEN close. The ticket
    // rides post-handshake frames on the open connection; closing first races
    // its arrival.
    try savedTicketAwaitTicket(client_ep, server_ep.id(), io);
    c1.closeDefault();
    s1.closeDefault();

    // Dial 2 (ALPN B): the cached ticket is bound to A. It must not fail the
    // dial — a ticket that does not fit is a reason for a full handshake.
    try client_ep.setAlpns(&.{alpn_b});
    const c2 = try client_ep.connect(remote, alpn_b);
    const s2 = try savedTicketPollAccept(server_ep, io);
    try savedTicketExpectAlpn(c2, alpn_b);
    try savedTicketExpectAlpn(s2, alpn_b);
    c2.closeDefault();
    s2.closeDefault();

    // Dial 3 (ALPN A again): the first protocol still dials cleanly.
    try client_ep.setAlpns(&.{alpn_a});
    const c3 = try client_ep.connect(remote, alpn_a);
    const s3 = try savedTicketPollAccept(server_ep, io);
    try savedTicketExpectAlpn(c3, alpn_a);
    try savedTicketExpectAlpn(s3, alpn_a);
    c3.closeDefault();
    s3.closeDefault();
}

test "saved zigtls ticket: public Endpoint redials with an expired ticket" {
    if (comptime !(product_flags.has_noq and product_flags.has_zigtls)) return;

    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn_a: [:0]const u8 = "ticket-expired-a/0";

    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x73} ** 32),
        .alpns = &.{alpn_a},
        .accept_unknown_peer = true,
        .zero_rtt = true,
    });
    defer server_ep.deinit();
    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x74} ** 32),
        .alpns = &.{alpn_a},
        .zero_rtt = true,
    });
    defer client_ep.deinit();

    var remote = try EndpointAddr.fromParts(
        allocator,
        server_ep.id(),
        &.{.{ .ip = server_ep.localAddress() }},
    );
    defer remote.deinit(allocator);

    const c1 = try client_ep.connect(remote, alpn_a);
    const s1 = try savedTicketPollAccept(server_ep, io);
    try savedTicketExpectAlpn(c1, alpn_a);

    try savedTicketAwaitTicket(client_ep, server_ep.id(), io);
    c1.closeDefault();
    s1.closeDefault();

    // Age the cached ticket past its lifetime (test-only hook, compiled out
    // of shipped products). An expired ticket must be dropped, not offered:
    // the endpoint stops reporting 0-RTT as possible...
    client_ep.inner.noqPtr().expireCachedZigtlsTicketForTest(server_ep.id());
    try std.testing.expect(!client_ep.inner.canOfferZeroRtt(server_ep.id()));

    // ...and the redial succeeds on a full handshake instead of dying inside
    // the TLS engine's ticket validation.
    const c2 = try client_ep.connect(remote, alpn_a);
    const s2 = try savedTicketPollAccept(server_ep, io);
    try savedTicketExpectAlpn(c2, alpn_a);
    try savedTicketExpectAlpn(s2, alpn_a);
    c2.closeDefault();
    s2.closeDefault();
}

test "saved zigtls ticket: public Endpoint redials after the server restarted with the same key" {
    if (comptime !(product_flags.has_noq and product_flags.has_zigtls)) return;

    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn_a: [:0]const u8 = "ticket-restart-a/0";
    const server_key = key.SecretKey.fromBytes([_]u8{0x75} ** 32);

    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = server_key,
        .alpns = &.{alpn_a},
        .accept_unknown_peer = true,
        .zero_rtt = true,
    });
    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x76} ** 32),
        .alpns = &.{alpn_a},
        .zero_rtt = true,
    });
    defer client_ep.deinit();

    const server_id = server_ep.id();
    var remote = try EndpointAddr.fromParts(
        allocator,
        server_id,
        &.{.{ .ip = server_ep.localAddress() }},
    );

    const c1 = try client_ep.connect(remote, alpn_a);
    const s1 = try savedTicketPollAccept(server_ep, io);
    try savedTicketExpectAlpn(c1, alpn_a);

    try savedTicketAwaitTicket(client_ep, server_id, io);
    c1.closeDefault();
    s1.closeDefault();

    // Server restarts: same secret key (same NodeId) but a fresh endpoint —
    // new ticket keys, so it cannot decrypt the saved ticket and must fall
    // back to a full handshake server-side. Control: green on base and fix.
    remote.deinit(allocator);
    server_ep.deinit();
    const server_ep2 = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = server_key,
        .alpns = &.{alpn_a},
        .accept_unknown_peer = true,
        .zero_rtt = true,
    });
    defer server_ep2.deinit();
    try std.testing.expect(server_ep2.id().eql(server_id));

    var remote2 = try EndpointAddr.fromParts(
        allocator,
        server_id,
        &.{.{ .ip = server_ep2.localAddress() }},
    );
    defer remote2.deinit(allocator);

    const c2 = try client_ep.connect(remote2, alpn_a);
    const s2 = try savedTicketPollAccept(server_ep2, io);
    try savedTicketExpectAlpn(c2, alpn_a);
    try savedTicketExpectAlpn(s2, alpn_a);
    // The restarted server cannot recognize the saved ticket, so the second
    // connection must be a full handshake on both sides — not resumed. The
    // client DID offer the (fitting) ticket and early data; the server
    // declined both, which is exactly the not-resumed outcome to pin.
    try std.testing.expect(!c2.inner.impl.entry.?.driver.wasZigtlsResumed());
    try std.testing.expect(!s2.inner.impl.entry.?.driver.wasZigtlsResumed());
    try std.testing.expect(!c2.inner.impl.entry.?.driver.zeroRttAcceptedClient());
    try std.testing.expect(!s2.inner.impl.entry.?.driver.zeroRttAcceptedServer());
    c2.closeDefault();
    s2.closeDefault();
}

test "zero-rtt: public Endpoint 0-RTT dial falls back to a full handshake when the saved ticket does not fit" {
    if (comptime !(product_flags.has_noq and product_flags.has_zigtls)) return;

    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn_a: [:0]const u8 = "ticket-0rtt-a/0";
    const alpn_b: [:0]const u8 = "ticket-0rtt-b/0";

    // Case ALPN: a ticket bound to A does not fit a dial offering B — the
    // 0-RTT entry point must decline it quietly and connect at full cost.
    {
        const server_ep = try Endpoint.init(allocator, io, .{
            .engine = .noq,
            .secret_key = key.SecretKey.fromBytes([_]u8{0x77} ** 32),
            .alpns = &.{ alpn_a, alpn_b },
            .accept_unknown_peer = true,
            .zero_rtt = true,
        });
        defer server_ep.deinit();
        const client_ep = try Endpoint.init(allocator, io, .{
            .engine = .noq,
            .secret_key = key.SecretKey.fromBytes([_]u8{0x78} ** 32),
            .alpns = &.{alpn_a},
            .zero_rtt = true,
        });
        defer client_ep.deinit();

        var remote = try EndpointAddr.fromParts(
            allocator,
            server_ep.id(),
            &.{.{ .ip = server_ep.localAddress() }},
        );
        defer remote.deinit(allocator);

        const c1 = try client_ep.connect(remote, alpn_a);
        const s1 = try savedTicketPollAccept(server_ep, io);

        try savedTicketAwaitTicket(client_ep, server_ep.id(), io);
        c1.closeDefault();
        s1.closeDefault();

        try client_ep.setAlpns(&.{alpn_b});
        // "not reported as possible": the 0-RTT offer gate sees the mismatch.
        try std.testing.expect(!client_ep.inner.canOfferZeroRtt(server_ep.id()));

        const c2 = try client_ep.connectWithOpts(remote, alpn_b, .{ .enable_0rtt = true });
        const s2 = try savedTicketPollAccept(server_ep, io);
        try savedTicketExpectAlpn(c2, alpn_b);
        try savedTicketExpectAlpn(s2, alpn_b);
        // "not accepted": no early data was offered, none was accepted — the
        // connection is an ordinary full-handshake one.
        try std.testing.expect(!c2.inner.impl.entry.?.driver.zero_rtt_offered);
        try std.testing.expect(!c2.inner.impl.entry.?.driver.zeroRttAcceptedClient());
        try std.testing.expect(!s2.inner.impl.entry.?.driver.zeroRttAcceptedServer());
        c2.closeDefault();
        s2.closeDefault();
    }

    // Case expired: same rule for a ticket whose lifetime is over.
    {
        const server_ep = try Endpoint.init(allocator, io, .{
            .engine = .noq,
            .secret_key = key.SecretKey.fromBytes([_]u8{0x79} ** 32),
            .alpns = &.{alpn_a},
            .accept_unknown_peer = true,
            .zero_rtt = true,
        });
        defer server_ep.deinit();
        const client_ep = try Endpoint.init(allocator, io, .{
            .engine = .noq,
            .secret_key = key.SecretKey.fromBytes([_]u8{0x7a} ** 32),
            .alpns = &.{alpn_a},
            .zero_rtt = true,
        });
        defer client_ep.deinit();

        var remote = try EndpointAddr.fromParts(
            allocator,
            server_ep.id(),
            &.{.{ .ip = server_ep.localAddress() }},
        );
        defer remote.deinit(allocator);

        const c1 = try client_ep.connect(remote, alpn_a);
        const s1 = try savedTicketPollAccept(server_ep, io);

        try savedTicketAwaitTicket(client_ep, server_ep.id(), io);
        c1.closeDefault();
        s1.closeDefault();

        client_ep.inner.noqPtr().expireCachedZigtlsTicketForTest(server_ep.id());
        try std.testing.expect(!client_ep.inner.canOfferZeroRtt(server_ep.id()));

        const c2 = try client_ep.connectWithOpts(remote, alpn_a, .{ .enable_0rtt = true });
        const s2 = try savedTicketPollAccept(server_ep, io);
        try savedTicketExpectAlpn(c2, alpn_a);
        try std.testing.expect(!c2.inner.impl.entry.?.driver.zero_rtt_offered);
        try std.testing.expect(!c2.inner.impl.entry.?.driver.zeroRttAcceptedClient());
        try std.testing.expect(!s2.inner.impl.entry.?.driver.zeroRttAcceptedServer());
        c2.closeDefault();
        s2.closeDefault();
    }
}

// ── FR3 R2 tests (part 3): close() ends parked connect/accept promptly ──────
// Each parked call runs on its own thread with a bounded join: without the
// R2 fix it would wait out the 10s/15s handshake deadline (noq parks in 1ms
// slices and only notices the reclaimed entry on its next wake; picoquic
// endpoint waiters were never failed by close_all_conns at all), and the
// bounded join fails the test instead of hanging the suite.

fn fr3R2JoinBounded(thread: std.Thread, done: *const std.atomic.Value(bool), timeout_ms: usize) !void {
    const io = std.testing.io;
    var waited: usize = 0;
    while (!done.load(.acquire) and waited < timeout_ms) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    if (!done.load(.acquire)) {
        std.debug.print("FR3-R2-WATCHDOG parked call did not finish within {d} ms\n", .{timeout_ms});
        return error.ParkedCallNotEnded;
    }
    thread.join();
}

test "FR3 R2 close ends a parked connect promptly on both engines" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "fr3-r2-connect/0";
            // A bound UDP socket that nobody reads: no answer and no ICMP
            // refusal, so both dials park in their handshake.
            var silent_bind: net.IpAddress = .{ .ip4 = .loopback(0) };
            const silent = try silent_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
            defer silent.close(io);
            const silent_id = key.SecretKey.fromBytes([_]u8{0x53} ** 32).public();
            const ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x54} ** 32),
                .alpns = &.{alpn},
                .relay_mode = .disabled,
            });
            defer ep.deinit();
            var peer = try EndpointAddr.fromParts(allocator, silent_id, &.{.{ .ip = silent.address }});
            defer peer.deinit(allocator);

            const ParkedDial = struct {
                ep: *Endpoint,
                peer: EndpointAddr,
                alpn: [:0]const u8,
                err: ?anyerror = null,
                got_conn: bool = false,
                done: std.atomic.Value(bool) = .init(false),
                fn run(self: *@This()) void {
                    const conn = self.ep.connectWithOpts(self.peer, self.alpn, .{}) catch |err| {
                        self.err = err;
                        self.done.store(true, .release);
                        return;
                    };
                    conn.closeDefault();
                    self.got_conn = true;
                    self.done.store(true, .release);
                }
            };
            // Two parked dials: the shared wake descriptor must reach both.
            var dial_a: ParkedDial = .{ .ep = ep, .peer = peer, .alpn = alpn };
            var dial_b: ParkedDial = .{ .ep = ep, .peer = peer, .alpn = alpn };
            const thread_a = try std.Thread.spawn(.{}, ParkedDial.run, .{&dial_a});
            const thread_b = try std.Thread.spawn(.{}, ParkedDial.run, .{&dial_b});
            // Time for both to send their first packet and wait for an answer.
            io.sleep(.fromMilliseconds(200), .awake) catch {};
            const a_parked = !dial_a.done.load(.acquire);
            const b_parked = !dial_b.done.load(.acquire);
            std.debug.print("FR3-R2-CONNECT-PARK engine={s} a_parked={} b_parked={}\n", .{ @tagName(eng), a_parked, b_parked });

            ep.close();
            try fr3R2JoinBounded(thread_a, &dial_a.done, 5_000);
            try fr3R2JoinBounded(thread_b, &dial_b.done, 5_000);
            std.debug.print(
                "FR3-R2-CONNECT engine={s} a_err={?s} b_err={?s} a_conn={} b_conn={}\n",
                .{ @tagName(eng), if (dial_a.err) |e| @errorName(e) else null, if (dial_b.err) |e| @errorName(e) else null, dial_a.got_conn, dial_b.got_conn },
            );
            try std.testing.expect(a_parked and b_parked);
            try std.testing.expect(dial_a.err != null and dial_b.err != null);
            try std.testing.expect(!dial_a.got_conn and !dial_b.got_conn);
        }
    }
}

test "FR3 R2 close ends a parked accept promptly on both engines" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "fr3-r2-accept/0";
            const ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x55} ** 32),
                .alpns = &.{alpn},
                .relay_mode = .disabled,
            });
            defer ep.deinit();

            const ParkedAccept = struct {
                ep: *Endpoint,
                err: ?anyerror = null,
                got_conn: bool = false,
                done: std.atomic.Value(bool) = .init(false),
                fn run(self: *@This()) void {
                    const conn = self.ep.accept() catch |err| {
                        self.err = err;
                        self.done.store(true, .release);
                        return;
                    };
                    conn.closeDefault();
                    self.got_conn = true;
                    self.done.store(true, .release);
                }
            };
            var acc: ParkedAccept = .{ .ep = ep };
            const thread = try std.Thread.spawn(.{}, ParkedAccept.run, .{&acc});
            io.sleep(.fromMilliseconds(300), .awake) catch {};
            try std.testing.expect(!acc.done.load(.acquire));

            ep.close();
            try fr3R2JoinBounded(thread, &acc.done, 5_000);
            std.debug.print(
                "FR3-R2-ACCEPT engine={s} err={?s} conn={}\n",
                .{ @tagName(eng), if (acc.err) |e| @errorName(e) else null, acc.got_conn },
            );
            try std.testing.expect(acc.err != null);
            try std.testing.expect(!acc.got_conn);
        }
    }
}

test "FR3 R2 closeAllConnections on a live endpoint leaves dials working" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "fr3-r2-live/0";
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x61} ** 32),
                .accept_unknown_peer = true,
                .alpns = &.{alpn},
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer server_ep.deinit();
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x62} ** 32),
                .accept_unknown_peer = true,
                .alpns = &.{alpn},
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer client_ep.deinit();
            var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
            defer peer.deinit(allocator);
            // First dial through the engine directly (facade close paths
            // are not involved): exercises the live-endpoint primitive.
            const c1 = try fr3R2DialViaFacade(client_ep, server_ep, peer, alpn);
            c1.closeDefault();
            // Live-endpoint close primitive: must not poison the endpoint.
            client_ep.inner.closeAllConnections();
            server_ep.inner.closeAllConnections();
            io.sleep(.fromMilliseconds(50), .awake) catch {};
            const c2 = try fr3R2DialViaFacade(client_ep, server_ep, peer, alpn);
            c2.closeDefault();
            std.debug.print("FR3-R2-LIVE engine={s} ok=true\n", .{@tagName(eng)});
            try std.testing.expect(!client_ep.closed());
        }
    }
}

test "FR3 R2 idle endpoint does not spin after close" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "fr3-r2-idle/0";
            const ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x63} ** 32),
                .alpns = &.{alpn},
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer ep.deinit();
            // Measure the time that really passed and compare rates
            // (fault e): on a busy host the nominal 200 ms sleep takes
            // longer, so a fixed rounds<200 bound flakes (pico polls at
            // ~120-160 rounds per 200 ms nominally). A spinning loop
            // rounds thousands of times per second; a parked one does
            // not. Bound: fewer than 2000 rounds per measured second (pico polls ~800/s legitimately; a spin is far above that).
            ep.close();
            const t0_ns = std.Io.Clock.now(.awake, io).nanoseconds;
            const r0 = ep.inner.loopRoundsForTest();
            io.sleep(.fromMilliseconds(200), .awake) catch {};
            const elapsed_ns = std.Io.Clock.now(.awake, io).nanoseconds - t0_ns;
            const rounds = ep.inner.loopRoundsForTest() - r0;
            const rate_per_s = if (elapsed_ns > 0) @divTrunc(@as(i128, @intCast(rounds)) * std.time.ns_per_s, elapsed_ns) else 0;
            std.debug.print("FR3-R2-IDLE engine={s} rounds={d} elapsed_ms={d} rate_per_s={d}\n", .{ @tagName(eng), rounds, @divTrunc(elapsed_ns, std.time.ns_per_ms), rate_per_s });
            try std.testing.expect(rate_per_s < 2000);
        }
    }
}

const Fr3R2AcceptSlot = struct {
    conn: ?Connection = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),
};

fn fr3R2DialViaFacade(client_ep: *Endpoint, server_ep: *Endpoint, peer: EndpointAddr, alpn: []const u8) !Connection {
    const io = std.testing.io;
    const conn = try client_ep.connectWithOpts(peer, alpn, .{});
    const srv = try savedTicketPollAccept(server_ep, io);
    srv.closeDefault();
    return conn;
}

test "FR3 B two racing online calls keep one relay and one mapping" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const relay_server = @import("root.zig").relay.server;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try relay_server.Server.init(allocator, io, .{
        .bind_host = "127.0.0.1",
        .bind_port = 0,
        .tls_cert_path = "relay-testdata/test-cert.pem",
        .tls_key_path = "relay-testdata/test-key.pem",
    });
    const relay_accept = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
        }
    }.run, .{&server});
    defer {
        server.deinit();
        relay_accept.join();
    }
    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const dead_before = endpoint_relay.TestRelayLifetime.deadUseCount();
            const faultb_alpn: [:0]const u8 = "iroh-fr3-faultb/0";
            const ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x64} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{faultb_alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .ca_tls_config = .{ .fixture_pem_plaintext_for_test = "relay-testdata/test-cert.pem" },
                .publish_on_online = false,
            });
            var ep_deinited = false;
            defer if (!ep_deinited) ep.deinit();

            if (comptime test_hooks_enabled) {
                OnlineAttachPause.reset();
                OnlineAttachPause.arm();
            }
            const OnlineOp = struct {
                ep: *Endpoint,
                err: ?anyerror = null,
                done: std.atomic.Value(bool) = .init(false),
                fn run(self: *@This()) void {
                    defer self.done.store(true, .release);
                    self.ep.online() catch |err| {
                        self.err = err;
                    };
                }
            };
            var op_a = OnlineOp{ .ep = ep };
            var op_b = OnlineOp{ .ep = ep };
            const thread_a = try std.Thread.spawn(.{}, OnlineOp.run, .{&op_a});
            if (comptime test_hooks_enabled) {
                var waited: u64 = 0;
                while (!OnlineAttachPause.entered() and waited < 3000) : (waited += 1) {
                    std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
                }
                try std.testing.expect(OnlineAttachPause.entered());
            }
            const thread_b = try std.Thread.spawn(.{}, OnlineOp.run, .{&op_b});
            // Give B time to reach the serialization point / race window.
            std.Io.sleep(io, .fromMilliseconds(100), .awake) catch {};
            if (comptime test_hooks_enabled) OnlineAttachPause.release();
            // Bounded joins: a serialized second call finishes promptly
            // after the first; a racing second call must not wedge.
            thread_a.join();
            thread_b.join();
            if (comptime test_hooks_enabled) OnlineAttachPause.reset();
            try std.testing.expectEqual(@as(?anyerror, null), op_a.err);
            try std.testing.expectEqual(@as(?anyerror, null), op_b.err);
            try std.testing.expect(ep.isOnline());
            // Engine pumps through the one installed relay after both
            // calls: any loser-free would show as a dead use here.
            var polls: usize = 0;
            while (polls < 100) : (polls += 1) {
                ep.inner.pollOnce() catch {};
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            const dead_after = endpoint_relay.TestRelayLifetime.deadUseCount();
            std.debug.print("FR3-B-ONLINE engine={s} dead_before={d} dead_after={d} relays=1\n", .{ @tagName(eng), dead_before, dead_after });
            try std.testing.expectEqual(dead_before, dead_after);

            ep.deinit();
            ep_deinited = true;
            try std.testing.expectEqual(dead_before, endpoint_relay.TestRelayLifetime.deadUseCount());
        }
    }
}

test "FR3 R6 second close waits for first close to finish" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "fr3-r6-close/0";
            const ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x66} ** 32),
                .alpns = &.{alpn},
                .relay_mode = .disabled,
                .background_pump = false,
            });
            var ep_deinited = false;
            defer if (!ep_deinited) ep.deinit();
            var gate: Fr3CloseGate = .{};
            if (comptime test_hooks_enabled) ep.fr3_close_gate = &gate;
            const CloseOp = struct {
                ep: *Endpoint,
                done: std.atomic.Value(bool) = .init(false),
                fn run(self: *@This()) void {
                    self.ep.close();
                    self.done.store(true, .release);
                }
            };
            var first = CloseOp{ .ep = ep };
            var second = CloseOp{ .ep = ep };
            const t1 = try std.Thread.spawn(.{}, CloseOp.run, .{&first});
            var waited: usize = 0;
            while (!gate.entered.load(.acquire) and waited < 3_000) : (waited += 1) {
                io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(gate.entered.load(.acquire));
            const t2 = try std.Thread.spawn(.{}, CloseOp.run, .{&second});
            io.sleep(.fromMilliseconds(200), .awake) catch {};
            const second_early = second.done.load(.acquire);
            const first_early = first.done.load(.acquire);
            std.debug.print("FR3-R6-CLOSE engine={s} first_early={} second_early={}\n", .{ @tagName(eng), first_early, second_early });
            try std.testing.expect(!first_early);
            try std.testing.expect(!second_early);
            gate.release.store(true, .release);
            t1.join();
            t2.join();
            try std.testing.expect(first.done.load(.acquire) and second.done.load(.acquire));
            try std.testing.expect(ep.closed());
            ep.deinit();
            ep_deinited = true;
        }
    }
}

test "FR3 R6 deinit during a running close waits for it, then frees" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "fr3-r6-deinit/0";
            const ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x67} ** 32),
                .alpns = &.{alpn},
                .relay_mode = .disabled,
                .background_pump = false,
            });
            var gate: Fr3CloseGate = .{};
            if (comptime test_hooks_enabled) ep.fr3_close_gate = &gate;
            const Op = struct {
                ep: *Endpoint,
                final: bool,
                done: std.atomic.Value(bool) = .init(false),
                fn run(self: *@This()) void {
                    if (self.final) self.ep.deinit() else self.ep.close();
                    self.done.store(true, .release);
                }
            };
            var closer = Op{ .ep = ep, .final = false };
            var owner = Op{ .ep = ep, .final = true };
            const t1 = try std.Thread.spawn(.{}, Op.run, .{&closer});
            const parked = testWaitUntil(io, &gate.entered, 3_000);
            const t2 = try std.Thread.spawn(.{}, Op.run, .{&owner});
            io.sleep(.fromMilliseconds(200), .awake) catch {};
            const deinit_early = owner.done.load(.acquire);
            gate.release.store(true, .release);
            t1.join();
            t2.join();
            std.debug.print("FR3-R6-DEINIT engine={s} parked={} deinit_early={}\n", .{ @tagName(eng), parked, deinit_early });
            try std.testing.expect(parked);
            try std.testing.expect(!deinit_early);
        }
    }
}

// The picoquic half is an engine test: its client reports a refused dial only
// when its handshake time is over, and only the engine can shorten that time.
test "FR3 R2 a closed noq endpoint refuses a new dial at once" {
    if (comptime !product_flags.has_noq) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "fr3-r2-refuse/0";
    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x68} ** 32),
        .alpns = &.{alpn},
        .relay_mode = .disabled,
    });
    defer server_ep.deinit();
    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x69} ** 32),
        .alpns = &.{alpn},
        .relay_mode = .disabled,
    });
    defer client_ep.deinit();
    var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
    defer peer.deinit(allocator);
    // Control: the same dial works while the server is open.
    const open_conn = try fr3R2DialViaFacade(client_ep, server_ep, peer, alpn);
    open_conn.closeDefault();

    server_ep.close();
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    var refused: ?anyerror = null;
    if (client_ep.connectWithOpts(peer, alpn, .{})) |conn| conn.closeDefault() else |err| refused = err;
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("FR3-R2-REFUSE err={?s} took_ms={d}\n", .{ if (refused) |e| @errorName(e) else null, took_ms });
    // Refused by an answer, not by the client's handshake timeout.
    try std.testing.expectEqual(@as(?anyerror, error.ConnectionLost), refused);
    try std.testing.expect(took_ms < 3_000);
}

test "FR3 R10 default options accept an unknown client that proves its key" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "fr3-r10-default/0";
            const client_key = key.SecretKey.fromBytes([_]u8{0x6B} ** 32);
            // Neither side sets a peer policy.
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x6A} ** 32),
                .alpns = &.{alpn},
                .relay_mode = .disabled,
            });
            defer server_ep.deinit();
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = client_key,
                .alpns = &.{alpn},
                .relay_mode = .disabled,
            });
            defer client_ep.deinit();
            var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
            defer peer.deinit(allocator);
            const conn = try client_ep.connectWithOpts(peer, alpn, .{});
            defer conn.closeDefault();
            const accepted = try savedTicketPollAccept(server_ep, io);
            defer accepted.closeDefault();
            try std.testing.expect(accepted.remoteNodeId().eql(client_key.public()));
        }
    }
}

test "FR3 R7 a failing builder's running work ends before init gives the endpoint back" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const Late = struct {
        thread: ?std.Thread = null,
        released: std.atomic.Value(bool) = .init(false),

        fn build(ctx: *anyopaque, ep: *Endpoint) anyerror!discovery_address_lookup.AddressLookup {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            if (!slotAcquire(ep.lifetime_slot, ep.lifetime_generation)) return error.UnexpectedState;
            self.thread = std.Thread.spawn(.{}, hold, .{ self, ep.lifetime_slot }) catch |err| {
                slotRelease(ep.lifetime_slot);
                return err;
            };
            return error.AddressLookupBuilderFailed;
        }

        fn hold(self: *@This(), slot: *LifetimeSlot) void {
            std.testing.io.sleep(.fromMilliseconds(150), .awake) catch {};
            self.released.store(true, .release);
            slotRelease(slot);
        }
    };
    var late: Late = .{};
    const result = Endpoint.init(std.testing.allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x6C} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .disabled,
        .address_lookup_builders = &.{.{ .context = &late, .buildFn = Late.build }},
    });
    const waited = late.released.load(.acquire);
    if (late.thread) |t| t.join();
    try std.testing.expectError(error.AddressLookupBuilderFailed, result);
    try std.testing.expect(waited);
}

// ── picoend facade: stream end semantics on both engines ─────────────────────

fn picoendAcceptFacade(ep: *Endpoint) !Connection {
    return ep.accept();
}

/// Parked-read observation for the facade A2/A10 barriers: pico reports
/// parked waiter nodes, noq counts reads parked inside `recvReadInto`.
fn picoendFacadeWaitingReads(conn: Connection) usize {
    if (comptime product_flags.has_noq) {
        return conn.inner.impl.endpoint.waitingReadsForTest();
    } else {
        return conn.inner.impl.endpoint.testSnapshot().waiters_parked;
    }
}

/// Delivery barrier: wait until the receiving side holds the stream bytes and
/// the FIN (the reader's side, not the sender's bytes in flight). Fails the
/// test when the wait runs out.
fn picoendFacadeWaitReaderBytesAndFin(io: std.Io, server_conn: Connection, send: tr.SendStream, want: usize) !void {
    var spins: usize = 0;
    while (spins < 3_000) : (spins += 1) {
        if (comptime product_flags.has_noq) {
            const held = server_conn.inner.impl.endpoint.finishedRecvBytesForTest(.server, send.impl.stream_id);
            if (held != null and held.? >= want) return;
        } else {
            const snap = server_conn.inner.impl.endpoint.testSnapshot();
            if (snap.finished_tails >= 1 and snap.buffered_bytes >= want) return;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.TestExpectedReaderBytesAndFin;
}

const PicoendFacadeRead = struct {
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

test "picoend A5 facade: FIN after data gives the data then EndOfStream twice on both engines" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "picoend-a5-facade/0";
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer client_ep.deinit();
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xC2} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer server_ep.deinit();
            var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
            defer peer.deinit(allocator);
            var accept_fut = try io.concurrent(picoendAcceptFacade, .{server_ep});
            const client_conn = try client_ep.connectWithOpts(peer, alpn, .{});
            defer client_conn.closeDefault();
            const server_conn = try accept_fut.await(io);
            defer server_conn.closeDefault();

            const stream = try client_conn.openBi();
            var wbuf: [32]u8 = undefined;
            var sw = stream.send.writer(wbuf[0..]);
            try sw.writer().writeAll("hello");
            try stream.send.finish(&sw);
            const accepted = try server_conn.acceptBi();
            var rbuf: [32]u8 = undefined;
            var sr = accepted.recv.reader(rbuf[0..]);
            var buf: [16]u8 = undefined;
            const n = try sr.reader().readSliceShort(buf[0..5]);
            try std.testing.expectEqualStrings("hello", buf[0..n]);
            try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
            try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
        }
    }
}

test "picoend A2 facade: our own close during a read fails with ReadFailed on both engines" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "picoend-a2-facade/0";
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xC3} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer client_ep.deinit();
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xC4} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer server_ep.deinit();
            var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
            defer peer.deinit(allocator);
            var accept_fut = try io.concurrent(picoendAcceptFacade, .{server_ep});
            const client_conn = try client_ep.connectWithOpts(peer, alpn, .{});
            defer client_conn.closeDefault();
            const server_conn = try accept_fut.await(io);
            defer server_conn.closeDefault();

            const stream = try client_conn.openBi();
            var wbuf: [32]u8 = undefined;
            var sw = stream.send.writer(wbuf[0..]);
            try sw.writer().writeAll("x");
            try sw.flush();
            const accepted = try server_conn.acceptBi();
            var rbuf: [32]u8 = undefined;
            var sr = accepted.recv.reader(rbuf[0..]);
            var buf: [16]u8 = undefined;
            const n = try sr.reader().readSliceShort(buf[0..1]);
            try std.testing.expectEqual(@as(usize, 1), n);

            var read: PicoendFacadeRead = .{ .recv = accepted.recv };
            const reader_thread = try std.Thread.spawn(.{}, PicoendFacadeRead.run, .{&read});
            var joined = false;
            defer if (!joined) {
                // Join on every way out: closing the connection unblocks the
                // parked read so the thread never outlives test-local storage.
                server_conn.closeDefault();
                reader_thread.join();
            };
            // Barrier: wait for the engine to report the parked read.
            var armed: usize = 0;
            while (armed < 3_000 and picoendFacadeWaitingReads(server_conn) == 0) : (armed += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(picoendFacadeWaitingReads(server_conn) >= 1);
            const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
            server_conn.closeDefault();
            var waited: usize = 0;
            while (!read.done.load(.acquire) and waited < 3_000) : (waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            const finished = read.done.load(.acquire);
            if (finished) {
                reader_thread.join();
                joined = true;
            }
            try std.testing.expect(finished);
            const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
            std.debug.print("PICOEND-A2-FACADE engine={s} err={?s} n={d} took_ms={d}\n", .{
                @tagName(eng), if (read.err) |e| @errorName(e) else null, read.n, took_ms,
            });
            try std.testing.expectEqual(@as(?anyerror, error.ReadFailed), read.err);
            try std.testing.expect(took_ms < 1_500);
        }
    }
}

test "picoend A9 facade: exact-size read of the last bytes then our own close reads as ended twice on both engines" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "picoend-a9-facade/0";
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xD5} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer client_ep.deinit();
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xD6} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer server_ep.deinit();
            var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
            defer peer.deinit(allocator);
            var accept_fut = try io.concurrent(picoendAcceptFacade, .{server_ep});
            const client_conn = try client_ep.connectWithOpts(peer, alpn, .{});
            defer client_conn.closeDefault();
            const server_conn = try accept_fut.await(io);
            defer server_conn.closeDefault();

            const stream = try client_conn.openBi();
            var wbuf: [32]u8 = undefined;
            var sw = stream.send.writer(wbuf[0..]);
            try sw.writer().writeAll("hello");
            try stream.send.finish(&sw);
            try picoendFacadeWaitReaderBytesAndFin(io, server_conn, stream.send, 5);
            const accepted = try server_conn.acceptBi();
            var rbuf: [32]u8 = undefined;
            var sr = accepted.recv.reader(rbuf[0..]);
            var buf: [16]u8 = undefined;
            const n = try sr.reader().readSliceShort(buf[0..5]);
            try std.testing.expectEqualStrings("hello", buf[0..n]);
            // Our own close after the exact-size final read.
            server_conn.closeDefault();
            try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
            try std.testing.expectEqual(@as(usize, 0), try sr.reader().readSliceShort(buf[0..1]));
        }
    }
}

test "picoend A10 facade: stop() ends a waiting read at once and twice on both engines" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const alpn: [:0]const u8 = "picoend-a10-facade/0";
            const client_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xD7} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer client_ep.deinit();
            const server_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0xD8} ** 32),
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .bind_address = .{ .ip4 = .loopback(0) },
                .relay_mode = .disabled,
                .background_pump = true,
            });
            defer server_ep.deinit();
            var peer = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
            defer peer.deinit(allocator);
            var accept_fut = try io.concurrent(picoendAcceptFacade, .{server_ep});
            const client_conn = try client_ep.connectWithOpts(peer, alpn, .{});
            defer client_conn.closeDefault();
            const server_conn = try accept_fut.await(io);
            defer server_conn.closeDefault();

            const stream = try client_conn.openBi();
            var wbuf: [32]u8 = undefined;
            var sw = stream.send.writer(wbuf[0..]);
            try sw.writer().writeAll("x");
            try sw.flush();
            const accepted = try server_conn.acceptBi();
            var rbuf: [32]u8 = undefined;
            var sr = accepted.recv.reader(rbuf[0..]);
            var buf: [16]u8 = undefined;
            const n = try sr.reader().readSliceShort(buf[0..1]);
            try std.testing.expectEqual(@as(usize, 1), n);

            var read: PicoendFacadeRead = .{ .recv = accepted.recv };
            const reader_thread = try std.Thread.spawn(.{}, PicoendFacadeRead.run, .{&read});
            var joined = false;
            defer if (!joined) {
                server_conn.closeDefault();
                reader_thread.join();
            };
            var armed: usize = 0;
            while (armed < 3_000 and picoendFacadeWaitingReads(server_conn) == 0) : (armed += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(picoendFacadeWaitingReads(server_conn) >= 1);
            const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
            try accepted.recv.stop();
            var waited: usize = 0;
            while (!read.done.load(.acquire) and waited < 2_000) : (waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            const finished = read.done.load(.acquire);
            if (finished) {
                reader_thread.join();
                joined = true;
            }
            try std.testing.expect(finished);
            const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
            std.debug.print("PICOEND-A10-FACADE engine={s} err={?s} n={d} took_ms={d}\n", .{
                @tagName(eng), if (read.err) |e| @errorName(e) else null, read.n, took_ms,
            });
            try std.testing.expect(read.err == null);
            try std.testing.expectEqual(@as(usize, 0), read.n);
            try std.testing.expect(took_ms < 1_000);
            // Twice, through the same handle.
            var rbuf2: [32]u8 = undefined;
            var sr2 = accepted.recv.reader(rbuf2[0..]);
            var b2: [1]u8 = undefined;
            try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));
            try std.testing.expectEqual(@as(usize, 0), try sr2.reader().readSliceShort(&b2));
            if (eng == .noq) {
                // The peer answers the stop with a reset. Once it is here, a
                // new reader still sees the end.
                var answered: usize = 0;
                while (accepted.recv.resetCode() == null and answered < 3_000) : (answered += 1) {
                    std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
                }
                try std.testing.expect(accepted.recv.resetCode() != null);
                var rbuf3: [32]u8 = undefined;
                var sr3 = accepted.recv.reader(rbuf3[0..]);
                try std.testing.expectEqual(@as(usize, 0), try sr3.reader().readSliceShort(&b2));
            }
        }
    }
}

// ===========================================================================
// Relay send queue: a stalled relay must not stop the endpoint
// ===========================================================================

// A relay that completes the handshake and then never reads must not stop
// direct traffic or `close`: relay sends go into HomeRelay's bounded queue
// (drained by its own writer thread), so the engine lock/loop never waits on
// the relay. The test relay's listening socket has a small receive buffer and
// the client relay socket a small send buffer, so the relay path reaches real
// kernel backpressure after a few KB (not after a whole congestion window);
// the test waits for that backpressure instead of sleeping.
test "relay-send: stalled relay does not stop direct traffic or endpoint close" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            // Backpressure proof: the relay path is blocked at the socket when
            // the client relay socket can take no more bytes (POLLOUT clear),
            // and on the queued-send code the writer thread is inside a batch
            // write with a non-empty queue.
            const Backpressure = struct {
                fn socketBlocked(io_: std.Io, home: *endpoint_relay.HomeRelay, timeout_ms: u64) bool {
                    var waited: u64 = 0;
                    while (waited < timeout_ms) : (waited += 1) {
                        const blocked = home.sessionSocketBlockedForTest() orelse return false;
                        if (blocked) return true;
                        std.Io.sleep(io_, .fromMilliseconds(1), .awake) catch {};
                    }
                    return false;
                }
                fn writerBlocked(io_: std.Io, home: *endpoint_relay.HomeRelay, timeout_ms: u64) bool {
                    if (comptime !@hasField(endpoint_relay.HomeRelay, "sender_writing")) return false;
                    var waited: u64 = 0;
                    while (waited < timeout_ms) : (waited += 1) {
                        if (comptime @hasField(endpoint_relay.HomeRelay, "sender_writing")) {
                            home.send_mu.lockUncancelable(home.io);
                            const blocked = home.sender_writing or home.send_len != 0;
                            home.send_mu.unlock(home.io);
                            if (blocked) return true;
                        }
                        std.Io.sleep(io_, .fromMilliseconds(1), .awake) catch {};
                    }
                    return false;
                }
                fn writerStillBlocked(home: *endpoint_relay.HomeRelay) bool {
                    if (comptime !@hasField(endpoint_relay.HomeRelay, "sender_writing")) return true;
                    home.send_mu.lockUncancelable(home.io);
                    defer home.send_mu.unlock(home.io);
                    return home.sender_writing or home.send_len != 0;
                }
            };
            const relay = try endpoint_relay.TestRelay.init(allocator, io, false);
            defer relay.deinit();
            var url_buf: [64]u8 = undefined;
            const relay_url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
            var relay_url_owned = try addr_mod.RelayUrl.parse(allocator, relay_url);
            defer relay_url_owned.deinit(allocator);
            const alpn: [:0]const u8 = "iroh-relaysend-stall/0";

            const b_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x71} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .publish_on_online = false,
            });
            defer b_ep.deinit();
            try b_ep.online();

            const c_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x72} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
            });
            defer c_ep.deinit();

            const a_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x73} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .publish_on_online = false,
            });
            defer a_ep.deinit();

            var writer_thread: ?std.Thread = null;
            var client_thread: ?std.Thread = null;
            var echo_thread: ?std.Thread = null;
            var close_thread: ?std.Thread = null;
            var client_done = std.atomic.Value(bool).init(false);
            var client_ok = std.atomic.Value(bool).init(false);
            var echo_ok = std.atomic.Value(bool).init(false);
            var close_done = std.atomic.Value(bool).init(false);

            try a_ep.online();
            if (builtin.os.tag == .linux) {
                _ = a_ep.home_relay.?.setSessionSndBufForTest(2048);
            }

            // Relay-selected connection A -> B over the test relay.
            var peer_b = try EndpointAddr.fromParts(allocator, b_ep.id(), &.{.{ .relay = relay_url_owned }});
            defer peer_b.deinit(allocator);
            var accept_b = TestAcceptRun{};
            defer accept_b.deinit();
            try accept_b.start(io, b_ep, 1, 5000);
            const a_to_b = try a_ep.connectWithOpts(peer_b, alpn, .{ .allow_direct_addresses = false });
            defer a_to_b.closeDefault();
            accept_b.join();
            const b_conn = accept_b.conn(0) orelse return error.TestExpectedRelaySelectedConnection;
            try std.testing.expect(b_conn.remoteNodeId().eql(a_ep.id()));

            // Direct connection A -> C.
            var peer_c = try EndpointAddr.fromParts(allocator, c_ep.id(), &.{.{ .ip = c_ep.localAddress() }});
            defer peer_c.deinit(allocator);
            var accept_c = TestAcceptRun{};
            defer accept_c.deinit();
            try accept_c.start(io, c_ep, 1, 5000);
            const a_to_c = try a_ep.connectWithOpts(peer_c, alpn, .{});
            defer a_to_c.closeDefault();
            accept_c.join();
            const c_conn = accept_c.conn(0) orelse return error.TestExpectedDirectConnection;

            // The relay stops reading; data for the relay connection waits.
            relay.setStall(true);
            const RelayWriter = struct {
                conn: Connection,
                fn run(self: *@This()) void {
                    const stream = self.conn.openBi() catch return;
                    var src: [64 * 1024]u8 = undefined;
                    @memset(&src, 0x5a);
                    var wbuf: [64 * 1024]u8 = undefined;
                    var sw = stream.send.writer(wbuf[0..]);
                    var sent: usize = 0;
                    while (sent < 1024 * 1024) : (sent += 64 * 1024) {
                        sw.writer().writeAll(&src) catch return;
                        sw.flush() catch return;
                    }
                    stream.send.finish(&sw) catch return;
                }
            };
            var relay_writer = RelayWriter{ .conn = a_to_b };
            // Clean-up order (registered after the connection defers above, so
            // it runs before them): shut the relay's socket first, which
            // unblocks any relay write the engine or the writer thread holds
            // on code with the fault, then join the threads, then the
            // engine-dependent connection/endpoint defers.
            defer {
                if (a_ep.home_relay) |h| h.shutdownSessionStreamForTest();
                if (writer_thread) |t| t.join();
                if (client_thread) |t| t.join();
                if (echo_thread) |t| t.join();
                if (close_thread) |t| t.join();
            }
            writer_thread = try std.Thread.spawn(.{}, RelayWriter.run, .{&relay_writer});
            // No fixed sleep: wait until the relay path is backpressured at the
            // socket (a relay write now blocks in the kernel), and on the
            // queued-send code until the writer thread is inside a batch write
            // with a non-empty queue.
            if (!Backpressure.socketBlocked(io, a_ep.home_relay.?, 5000)) return error.TestRelayNeverBackpressured;
            if (comptime @hasField(endpoint_relay.HomeRelay, "sender_writing")) {
                if (!Backpressure.writerBlocked(io, a_ep.home_relay.?, 5000)) return error.TestRelayWriterNotBlocked;
            }

            // Meanwhile the direct connection must carry 1 MiB there and back.
            const EchoServer = struct {
                conn: Connection,
                ok: *std.atomic.Value(bool),
                fn run(self: *@This()) void {
                    const stream = self.conn.acceptBi() catch return;
                    var rbuf: [16 * 1024]u8 = undefined;
                    var dst: [16 * 1024]u8 = undefined;
                    var rr = stream.recv.reader(rbuf[0..]);
                    var got: usize = 0;
                    while (got < 1024 * 1024) {
                        const n = rr.reader().readSliceShort(dst[0..]) catch return;
                        if (n == 0) return;
                        got += n;
                    }
                    var src: [16 * 1024]u8 = undefined;
                    @memset(&src, 0x3c);
                    var wbuf: [16 * 1024]u8 = undefined;
                    var sw = stream.send.writer(wbuf[0..]);
                    var sent: usize = 0;
                    while (sent < 1024 * 1024) : (sent += 16 * 1024) {
                        sw.writer().writeAll(&src) catch return;
                        sw.flush() catch return;
                    }
                    stream.send.finish(&sw) catch return;
                    self.ok.store(true, .release);
                }
            };
            var echo_server = EchoServer{ .conn = c_conn, .ok = &echo_ok };
            echo_thread = try std.Thread.spawn(.{}, EchoServer.run, .{&echo_server});

            const DirectClient = struct {
                conn: Connection,
                done: *std.atomic.Value(bool),
                ok: *std.atomic.Value(bool),
                fn run(self: *@This()) void {
                    defer self.done.store(true, .release);
                    const stream = self.conn.openBi() catch return;
                    var src: [16 * 1024]u8 = undefined;
                    @memset(&src, 0xa5);
                    var wbuf: [16 * 1024]u8 = undefined;
                    var sw = stream.send.writer(wbuf[0..]);
                    var sent: usize = 0;
                    while (sent < 1024 * 1024) : (sent += 16 * 1024) {
                        sw.writer().writeAll(&src) catch return;
                        sw.flush() catch return;
                    }
                    stream.send.finish(&sw) catch return;
                    var rbuf: [16 * 1024]u8 = undefined;
                    var dst: [16 * 1024]u8 = undefined;
                    var rr = stream.recv.reader(rbuf[0..]);
                    var got: usize = 0;
                    while (got < 1024 * 1024) {
                        const n = rr.reader().readSliceShort(dst[0..]) catch return;
                        if (n == 0) return;
                        got += n;
                    }
                    self.ok.store(true, .release);
                }
            };
            var direct_client = DirectClient{ .conn = a_to_c, .done = &client_done, .ok = &client_ok };
            client_thread = try std.Thread.spawn(.{}, DirectClient.run, .{&direct_client});
            if (!testWaitUntil(io, &client_done, 15_000)) return error.TestDirectTrafficStalled;
            // The client first: without its bytes the echo has nothing to end on.
            try std.testing.expect(client_ok.load(.acquire));
            if (echo_thread) |t| {
                t.join();
                echo_thread = null;
            }
            try std.testing.expect(echo_ok.load(.acquire));
            // The relay path was still backpressured while the direct traffic
            // ran (the queue stayed non-empty on the queued-send code).
            if (comptime @hasField(endpoint_relay.HomeRelay, "sender_writing")) {
                try std.testing.expect(Backpressure.writerStillBlocked(a_ep.home_relay.?));
            }

            // close must end within a bound far below the engines' 60 s.
            const CloseOp = struct {
                ep: *Endpoint,
                done: *std.atomic.Value(bool),
                fn run(self: *@This()) void {
                    self.ep.close();
                    self.done.store(true, .release);
                }
            };
            var close_op = CloseOp{ .ep = a_ep, .done = &close_done };
            close_thread = try std.Thread.spawn(.{}, CloseOp.run, .{&close_op});
            if (!testWaitUntil(io, &close_done, 10_000)) return error.TestCloseStalled;
            try std.testing.expect(a_ep.closed());
        }
    }
}

// A CONNECTION_CLOSE the engine emits over the relay must reach the peer when
// the endpoint closes with a known backlog: the writer is parked and the send
// queue is full at the moment of close, so the close has to displace the
// oldest queued datagram, and close's bounded drain has to hold until the
// writer has written everything. The peer must observe the close frame's code
// and reason, not merely a closed connection.
test "relay-send: CONNECTION_CLOSE over the relay arrives at the peer when the endpoint closes with a full queue" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    inline for ([_]factory.Engine{ .picoquic, .noq }) |eng| {
        const compiled = switch (eng) {
            .picoquic => product_flags.has_picoquic,
            .noq => product_flags.has_noq,
        };
        if (compiled) {
            const relay = try endpoint_relay.TestRelay.init(allocator, io, false);
            defer relay.deinit();
            var url_buf: [64]u8 = undefined;
            const relay_url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
            var relay_url_owned = try addr_mod.RelayUrl.parse(allocator, relay_url);
            defer relay_url_owned.deinit(allocator);
            const alpn: [:0]const u8 = "iroh-relaysend-close/0";

            const b_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x81} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{alpn},
                .accept_unknown_peer = true,
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .publish_on_online = false,
            });
            defer b_ep.deinit();
            try b_ep.online();

            const a_ep = try Endpoint.init(allocator, io, .{
                .engine = eng,
                .secret_key = key.SecretKey.fromBytes([_]u8{0x82} ** 32),
                .bind_address = .{ .ip4 = .loopback(0) },
                .alpns = &.{alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .publish_on_online = false,
            });
            var a_deinited = false;
            defer if (!a_deinited) a_ep.deinit();
            try a_ep.online();

            var peer_b = try EndpointAddr.fromParts(allocator, b_ep.id(), &.{.{ .relay = relay_url_owned }});
            defer peer_b.deinit(allocator);
            var accept_b = TestAcceptRun{};
            defer accept_b.deinit();
            try accept_b.start(io, b_ep, 1, 5000);
            const a_conn = try a_ep.connectWithOpts(peer_b, alpn, .{ .allow_direct_addresses = false });
            var a_conn_open = true;
            defer if (a_conn_open) a_conn.closeDefault();
            accept_b.join();
            const b_conn = accept_b.conn(0) orelse return error.TestExpectedRelaySelectedConnection;

            // Park the writer at the top of its loop and fill the send queue,
            // so the CONNECTION_CLOSE has to displace a queued datagram.
            // Only A's writer: B's is awake as well.
            const home_relay = a_ep.home_relay.?;
            endpoint_relay.SendThreadPause.reset();
            endpoint_relay.SendThreadPause.arm(home_relay);
            defer endpoint_relay.SendThreadPause.reset();
            defer endpoint_relay.SendThreadPause.release();
            // The backlog is addressed to a node the relay has no connection
            // for, so the relay drops it: the peer's own inbound queue (128
            // slots) cannot drop the CONNECTION_CLOSE that follows the backlog.
            const junk_dst = key.SecretKey.fromBytes([_]u8{0x99} ** 32).public();
            var payload: [4]u8 = undefined;
            payload[0] = 0;
            payload[1] = 0;
            payload[2] = 0;
            payload[3] = 0;
            // Wake the writer and wait until it is parked before it takes
            // anything.
            try home_relay.relayClient().send(junk_dst, &payload);
            var paused_waited: u64 = 0;
            while (!endpoint_relay.SendThreadPause.entered() and paused_waited < 3000) : (paused_waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(endpoint_relay.SendThreadPause.entered());
            // Fill until a send is dropped (queue full).
            var drops_before_close: u64 = 0;
            const fill_start = std.Io.Clock.now(.awake, io).nanoseconds;
            while (std.Io.Clock.now(.awake, io).nanoseconds - fill_start < 5 * std.time.ns_per_s) {
                const before = home_relay.dropCounts().send_queue_full;
                try home_relay.relayClient().send(junk_dst, &payload);
                if (home_relay.dropCounts().send_queue_full != before) {
                    drops_before_close = home_relay.dropCounts().send_queue_full;
                    break;
                }
            }
            try std.testing.expect(drops_before_close != 0);

            // Let the parked writer go 50 ms after close() has begun: a
            // close() that waits for the writer returns after that, one that
            // does not wait returns before it.
            var released: std.atomic.Value(bool) = .init(false);
            const ReleaseOp = struct {
                io: std.Io,
                relay: *endpoint_relay.HomeRelay,
                released: *std.atomic.Value(bool),
                fn run(self: @This()) void {
                    var waited: u32 = 0;
                    while (!self.relay.closing.load(.acquire) and waited < 5000) : (waited += 1) {
                        std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
                    }
                    std.Io.sleep(self.io, .fromMilliseconds(50), .awake) catch {};
                    self.released.store(true, .release);
                    endpoint_relay.SendThreadPause.release();
                }
            };
            var release_thread: ?std.Thread = null;
            defer if (release_thread) |t| t.join();
            release_thread = try std.Thread.spawn(.{}, ReleaseOp.run, .{ReleaseOp{ .io = io, .relay = home_relay, .released = &released }});

            a_ep.close();
            const waited_for_writer = released.load(.acquire);
            // The close displaced the oldest queued datagram instead of being
            // dropped itself (engine keepalives/acks while the queue is full
            // may add further drops, so at least one push-out is required).
            try std.testing.expect(home_relay.dropCounts().send_queue_full > drops_before_close);
            // How much of the queue is written within close()'s time limit
            // depends on the machine; that it waited does not.
            try std.testing.expect(waited_for_writer);

            // The peer must observe the CONNECTION_CLOSE frame with the
            // engine's application close code and reason, not merely a closed
            // connection. Poll BEFORE deinit closes A's socket: the last frame
            // written by the writer is still in the kernel send buffer when
            // close() returns, and closing the socket right away can discard
            // it.
            var reason_buf: [factory.FfiCloseReasonMax]u8 = undefined;
            var closed = false;
            var code: u64 = 0;
            var reason_len: usize = 0;
            var peer_waited: u64 = 0;
            while (!closed and peer_waited < 3000) : (peer_waited += 1) {
                b_ep.inner.pollOnce() catch {};
                const r = factory.fr3FfiReadClose(b_conn.inner, &reason_buf);
                if (r.closed) {
                    closed = true;
                    code = r.code;
                    reason_len = @min(r.needed, reason_buf.len);
                }
                if (!closed) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            a_ep.deinit();
            a_deinited = true;
            a_conn_open = false;
            try std.testing.expect(closed);
            try std.testing.expectEqual(@as(u64, 0), code);
            const expected_reason: []const u8 = switch (eng) {
                .noq => "closed",
                .picoquic => "",
            };
            try std.testing.expectEqualStrings(expected_reason, reason_buf[0..reason_len]);
            b_conn.closeDefault();
        }
    }
}

test "S2b: public Endpoint forwards enable_multipath and the build flag is the ceiling" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    if (comptime product_flags.has_noq) {
        const alpn: [:0]const u8 = "s2b-endpoint-option/0";
        const default_ep = try Endpoint.init(allocator, io, .{
            .engine = .noq,
            .secret_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32),
            .alpns = &.{alpn},
            .bind_address = .{ .ip4 = .loopback(0) },
            .relay_mode = .disabled,
            .background_pump = false,
        });
        defer default_ep.deinit();
        try std.testing.expect(!default_ep.inner.noqPtr().enable_multipath);

        const opted_ep = try Endpoint.init(allocator, io, .{
            .engine = .noq,
            .secret_key = key.SecretKey.fromBytes([_]u8{0xC2} ** 32),
            .alpns = &.{alpn},
            .bind_address = .{ .ip4 = .loopback(0) },
            .relay_mode = .disabled,
            .background_pump = false,
            .enable_multipath = true,
        });
        defer opted_ep.deinit();
        try std.testing.expectEqual(product_flags.noq_multipath, opted_ep.inner.noqPtr().enable_multipath);
    }
    if (comptime product_flags.has_picoquic) {
        // picoquic ignores the option and behaves as before.
        const alpn: [:0]const u8 = "s2b-endpoint-option-pico/0";
        const pico_ep = try Endpoint.init(allocator, io, .{
            .engine = .picoquic,
            .secret_key = key.SecretKey.fromBytes([_]u8{0xC3} ** 32),
            .alpns = &.{alpn},
            .bind_address = .{ .ip4 = .loopback(0) },
            .relay_mode = .disabled,
            .enable_multipath = true,
        });
        defer pico_ep.deinit();
        try std.testing.expect(pico_ep.localAddress().getPort() != 0);
    }
}

test "relay-redial: silent handshake is bounded and cancellable" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const stages = [_]endpoint_relay.SilentStage{ .silent_proxy, .silent_tls, .silent_upgrade, .silent_challenge };
    for (stages) |stage| {
        // Deadline case: one short whole-attempt limit ends the blocked stage.
        {
            const silent = try endpoint_relay.SilentServer.init(allocator, io, stage);
            var url_buf: [64]u8 = undefined;
            const relay_url = switch (stage) {
                .silent_proxy => try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:1/relay", .{}),
                .silent_tls => try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{silent.port()}),
                .silent_upgrade, .silent_challenge => try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{silent.port()}),
            };
            var proxy_buf: [64]u8 = undefined;
            const proxy_url: ?[]const u8 = if (stage == .silent_proxy)
                try std.fmt.bufPrint(&proxy_buf, "http://127.0.0.1:{d}", .{silent.port()})
            else
                null;
            const ep = try Endpoint.init(allocator, io, .{
                .secret_key = key.SecretKey.fromBytes([_]u8{0x44} ** 32),
                .alpns = &.{default_alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .proxy_url = proxy_url,
                .publish_on_online = false,
                .relay_redial = .{ .attempt_timeout_ms = 150 },
            });
            const OnlineRun = struct {
                ep: *Endpoint,
                err: ?anyerror = null,
                done: std.atomic.Value(bool) = .init(false),
                fn run(self: *@This()) void {
                    defer self.done.store(true, .release);
                    self.ep.online() catch |err| {
                        self.err = err;
                    };
                }
            };
            var op = OnlineRun{ .ep = ep };
            const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
            var spins: usize = 0;
            while (silent.acceptedCount() == 0 and spins < 3000) : (spins += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            const accepted = silent.acceptedCount();
            var waited: usize = 0;
            while (!op.done.load(.acquire) and waited < 3000) : (waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            if (!op.done.load(.acquire)) {
                // Base (no deadline) blocks forever: unblock the read, join,
                // and fail without hanging.
                silent.deinit();
                t.join();
                ep.deinit();
                return error.TestDialNotBounded;
            }
            t.join();
            silent.deinit();
            const online_ok = ep.isOnline();
            ep.deinit();
            try std.testing.expect(accepted > 0);
            try std.testing.expectEqual(@as(?anyerror, error.Timeout), op.err);
            try std.testing.expect(!online_ok);
        }

        // Cancellation case: close() during the blocked stage ends the dial
        // promptly (not at the long attempt deadline).
        {
            const silent = try endpoint_relay.SilentServer.init(allocator, io, stage);
            var url_buf: [64]u8 = undefined;
            const relay_url = switch (stage) {
                .silent_proxy => try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:1/relay", .{}),
                .silent_tls => try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{silent.port()}),
                .silent_upgrade, .silent_challenge => try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{silent.port()}),
            };
            var proxy_buf: [64]u8 = undefined;
            const proxy_url: ?[]const u8 = if (stage == .silent_proxy)
                try std.fmt.bufPrint(&proxy_buf, "http://127.0.0.1:{d}", .{silent.port()})
            else
                null;
            const ep = try Endpoint.init(allocator, io, .{
                .secret_key = key.SecretKey.fromBytes([_]u8{0x45} ** 32),
                .alpns = &.{default_alpn},
                .relay_mode = .custom,
                .home_relay_url = relay_url,
                .proxy_url = proxy_url,
                .publish_on_online = false,
                .relay_redial = .{ .attempt_timeout_ms = 5000 },
            });
            const OnlineRun = struct {
                ep: *Endpoint,
                err: ?anyerror = null,
                done: std.atomic.Value(bool) = .init(false),
                fn run(self: *@This()) void {
                    defer self.done.store(true, .release);
                    self.ep.online() catch |err| {
                        self.err = err;
                    };
                }
            };
            var op = OnlineRun{ .ep = ep };
            const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
            var spins: usize = 0;
            while (silent.acceptedCount() == 0 and spins < 3000) : (spins += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            const accepted = silent.acceptedCount();
            // Let the dial reach the blocked stage (the server accepted the
            // TCP connection; the client then writes its request/ClientHello).
            var settle: usize = 0;
            while (settle < 50) : (settle += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            ep.close();
            var waited: usize = 0;
            while (!op.done.load(.acquire) and waited < 2000) : (waited += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            const finished = op.done.load(.acquire);
            if (!finished) {
                silent.deinit();
                t.join();
                ep.deinit();
                return error.TestDialNotCancelled;
            }
            t.join();
            // deinit() is the join barrier: measure it while the server is
            // STILL silent (the stream was registered and shut down, so the
            // join is bounded; stopping the server first would not prove it).
            const deinit_started = std.Io.Clock.now(.awake, io).nanoseconds;
            ep.deinit();
            const deinit_elapsed_ns = std.Io.Clock.now(.awake, io).nanoseconds - deinit_started;
            silent.deinit();
            try std.testing.expect(accepted > 0);
            try std.testing.expectEqual(@as(?anyerror, error.EndpointClosed), op.err);
            // Bounded well below the 5 s attempt limit (a cancelled dial must
            // end at once, not at the deadline).
            try std.testing.expect(deinit_elapsed_ns < 2000 * std.time.ns_per_ms);
        }
    }
}

// ===========================================================================
// Relay redial (lane 1): recovery tests over real loopback sockets
// ===========================================================================

fn relayRedialWaitState(io: std.Io, ep: *Endpoint, want: HomeRelayState, timeout_ms: u64) bool {
    var waited: u64 = 0;
    while (waited < timeout_ms) : (waited += 1) {
        const st = ep.homeRelayStatus() catch break;
        defer ep.deinitStatus(st);
        if (st.state == want) return true;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return false;
}

fn relayRedialWaitNotConnected(io: std.Io, ep: *Endpoint, timeout_ms: u64) bool {
    var waited: u64 = 0;
    while (waited < timeout_ms) : (waited += 1) {
        const st = ep.homeRelayStatus() catch break;
        defer ep.deinitStatus(st);
        if (st.state != .connected) return true;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return false;
}

/// Wait for a genuine replacement session: connected AND admitted to send on
/// a generation newer than `old_gen`. Read in one snapshot under the
/// controller lock (S5): a stale `.connected` status can never be combined
/// with a newly installed, not-yet-admitted generation.
fn relayRedialWaitReconnected(io: std.Io, ep: *Endpoint, old_gen: u64, timeout_ms: u64) bool {
    var waited: u64 = 0;
    while (waited < timeout_ms) : (waited += 1) {
        if (ep.home_relay.?.admittedGenerationForTest()) |gen| {
            if (gen > old_gen) return true;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return false;
}

fn relayRedialExchange(io: std.Io, client_conn: Connection, server_conn: Connection, msg: []const u8) !void {
    _ = io;
    const st = try client_conn.openBi();
    var wbuf: [256]u8 = undefined;
    var sw = st.send.writer(wbuf[0..]);
    try sw.writer().writeAll(msg);
    try st.send.finish(&sw);
    const rs = try server_conn.acceptBi();
    var rbuf: [256]u8 = undefined;
    var sr = rs.recv.reader(rbuf[0..]);
    var out: [256]u8 = undefined;
    const n = try sr.reader().readSliceShort(&out);
    try std.testing.expectEqualStrings(msg, out[0..n]);
}

/// Open one stream and write `msg` (its delivery is observed separately).
fn relayRedialSend(conn: Connection, msg: []const u8) !void {
    const st = try conn.openBi();
    var wbuf: [256]u8 = undefined;
    var sw = st.send.writer(wbuf[0..]);
    try sw.writer().writeAll(msg);
    try st.send.finish(&sw);
}

/// Accept one stream and check its payload.
fn relayRedialRecv(conn: Connection, expected: []const u8) !void {
    const rs = try conn.acceptBi();
    var rbuf: [256]u8 = undefined;
    var sr = rs.recv.reader(rbuf[0..]);
    var out: [256]u8 = undefined;
    const n = try sr.reader().readSliceShort(&out);
    try std.testing.expectEqualStrings(expected, out[0..n]);
}

fn relayRedialWaitThreads(io: std.Io) bool {
    var waited: u64 = 0;
    while (waited < 3000) : (waited += 1) {
        if (endpoint_relay.TestRelayThreads.count() == 0) return true;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return endpoint_relay.TestRelayThreads.count() == 0;
}

const RelayRedialPair = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    alpn: [:0]const u8,
    port: u16,
    url_buf: [64]u8 = undefined,
    url_len: usize = 0,
    relay: ?*endpoint_relay.TestRelay = null,

    fn url(self: *const RelayRedialPair) []const u8 {
        return self.url_buf[0..self.url_len];
    }

    fn bind(self: *RelayRedialPair, stall: bool) !void {
        const r = if (self.port == 0)
            try endpoint_relay.TestRelay.init(self.allocator, self.io, stall)
        else
            try endpoint_relay.TestRelay.initOnPort(self.allocator, self.io, self.port, stall);
        self.port = r.port();
        self.relay = r;
        self.url_len = (try std.fmt.bufPrint(&self.url_buf, "ws://127.0.0.1:{d}/relay", .{self.port})).len;
    }

    fn stop(self: *RelayRedialPair) void {
        if (self.relay) |r| {
            r.deinit();
            self.relay = null;
        }
    }

    fn makeEndpoint(self: *RelayRedialPair, seed_byte: u8, timing: endpoint_relay.RelayRedialOptions) !*Endpoint {
        return Endpoint.init(self.allocator, self.io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{seed_byte} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{self.alpn},
            .accept_unknown_peer = true,
            .relay_mode = .custom,
            .home_relay_url = self.url(),
            .publish_on_online = false,
            .relay_redial = timing,
        });
    }
};

test "relay-redial: restart same port keeps connection" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn: [:0]const u8 = "iroh-relay-redial-restart/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const timing = endpoint_relay.RelayRedialOptions{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 200,
    };
    const a_ep = try pair.makeEndpoint(0xA1, timing);
    defer a_ep.deinit();
    const b_ep = try pair.makeEndpoint(0xA2, timing);
    defer b_ep.deinit();
    try a_ep.online();
    try b_ep.online();
    try std.testing.expect(pair.relay.?.waitConnCount(2, 5000));

    var relay_url_owned = try addr_mod.RelayUrl.parse(allocator, pair.url());
    defer relay_url_owned.deinit(allocator);
    var peer_b = try EndpointAddr.fromParts(allocator, b_ep.id(), &.{.{ .relay = relay_url_owned }});
    defer peer_b.deinit(allocator);

    var accept_b = TestAcceptRun{};
    defer accept_b.deinit();
    try accept_b.start(io, b_ep, 1, 5000);
    const a_conn = try a_ep.connectWithOpts(peer_b, alpn, .{ .allow_direct_addresses = false });
    defer a_conn.closeDefault();
    accept_b.join();
    const b_conn = accept_b.conn(0) orelse return error.TestExpectedRelaySelectedConnection;
    defer b_conn.closeDefault();
    try relayRedialExchange(io, a_conn, b_conn, "before-restart");

    const gen_a_before = a_ep.home_relay.?.currentGeneration();
    const gen_b_before = b_ep.home_relay.?.currentGeneration();

    // Stop and join the relay, wait until both endpoints noticed the loss,
    // then restart on the exact same port.
    pair.stop();
    try std.testing.expect(relayRedialWaitNotConnected(io, a_ep, 5000));
    try std.testing.expect(relayRedialWaitNotConnected(io, b_ep, 5000));
    // A stream write during the gap must survive: the relay send returns
    // success and drops, and QUIC retransmits after recovery (a ConnectionLost
    // returned to the engine here would kill the connection instead).
    try relayRedialSend(a_conn, "sent-during-gap");
    try pair.bind(false);
    try std.testing.expect(pair.relay.?.waitConnCount(2, 15000));
    try std.testing.expect(relayRedialWaitState(io, a_ep, .connected, 5000));
    try std.testing.expect(relayRedialWaitState(io, b_ep, .connected, 5000));
    try std.testing.expect(a_ep.home_relay.?.currentGeneration() > gen_a_before);
    try std.testing.expect(b_ep.home_relay.?.currentGeneration() > gen_b_before);

    // The SAME QUIC connection keeps working over the replacement session;
    // the gap write arrives first (streams open in order).
    try relayRedialRecv(b_conn, "sent-during-gap");
    try relayRedialExchange(io, a_conn, b_conn, "after-restart-same-conn");

    // A fresh ID-only endpoint can connect to B over the restarted relay.
    const c_ep = try pair.makeEndpoint(0xA3, timing);
    defer c_ep.deinit();
    try c_ep.online();
    try std.testing.expect(relayRedialWaitState(io, c_ep, .connected, 5000));
    var peer_b2 = try EndpointAddr.fromParts(allocator, b_ep.id(), &.{.{ .relay = relay_url_owned }});
    defer peer_b2.deinit(allocator);
    var accept_b2 = TestAcceptRun{};
    defer accept_b2.deinit();
    try accept_b2.start(io, b_ep, 1, 5000);
    const c_conn = try c_ep.connectWithOpts(peer_b2, alpn, .{ .allow_direct_addresses = false });
    defer c_conn.closeDefault();
    accept_b2.join();
    const b_conn2 = accept_b2.conn(0) orelse return error.TestExpectedRelaySelectedConnection;
    defer b_conn2.closeDefault();
    try relayRedialExchange(io, c_conn, b_conn2, "fresh-id-only");
}

test "relay-redial: cut client and server independently" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn: [:0]const u8 = "iroh-relay-redial-cut/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const timing = endpoint_relay.RelayRedialOptions{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 200,
    };
    const a_ep = try pair.makeEndpoint(0xB1, timing);
    defer a_ep.deinit();
    const b_ep = try pair.makeEndpoint(0xB2, timing);
    defer b_ep.deinit();
    try a_ep.online();
    try b_ep.online();
    try std.testing.expect(pair.relay.?.waitConnCount(2, 5000));

    var relay_url_owned = try addr_mod.RelayUrl.parse(allocator, pair.url());
    defer relay_url_owned.deinit(allocator);
    var peer_b = try EndpointAddr.fromParts(allocator, b_ep.id(), &.{.{ .relay = relay_url_owned }});
    defer peer_b.deinit(allocator);
    var accept_b = TestAcceptRun{};
    defer accept_b.deinit();
    try accept_b.start(io, b_ep, 1, 5000);
    const a_conn = try a_ep.connectWithOpts(peer_b, alpn, .{ .allow_direct_addresses = false });
    defer a_conn.closeDefault();
    accept_b.join();
    const b_conn = accept_b.conn(0) orelse return error.TestExpectedRelaySelectedConnection;
    defer b_conn.closeDefault();
    try relayRedialExchange(io, a_conn, b_conn, "before-cut");

    const gen_a0 = a_ep.home_relay.?.currentGeneration();
    const gen_b0 = b_ep.home_relay.?.currentGeneration();

    // Cut only A's relay TCP connection; B stays registered.
    try std.testing.expect(pair.relay.?.cutConnFor(a_ep.id()));
    try std.testing.expect(pair.relay.?.waitConnCount(3, 8000));
    try std.testing.expect(relayRedialWaitReconnected(io, a_ep, gen_a0, 5000));
    try std.testing.expect(a_ep.home_relay.?.currentGeneration() > gen_a0);
    try std.testing.expectEqual(gen_b0, b_ep.home_relay.?.currentGeneration());
    try relayRedialExchange(io, a_conn, b_conn, "after-cut-a");

    const gen_a1 = a_ep.home_relay.?.currentGeneration();
    // Cut only B's relay TCP connection; A stays on its replacement session.
    try std.testing.expect(pair.relay.?.cutConnFor(b_ep.id()));
    try std.testing.expect(pair.relay.?.waitConnCount(4, 8000));
    try std.testing.expect(relayRedialWaitReconnected(io, b_ep, gen_b0, 5000));
    try std.testing.expect(b_ep.home_relay.?.currentGeneration() > gen_b0);
    try std.testing.expectEqual(gen_a1, a_ep.home_relay.?.currentGeneration());
    try relayRedialExchange(io, a_conn, b_conn, "after-cut-b");
}

test "relay-redial: an endpoint without traffic notices a cut at once" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = "iroh-relay-redial-quiet/0", .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    // Nothing is sent before the first ping, a minute away: only the reader
    // can see that the relay closed the connection.
    const ep = try pair.makeEndpoint(0xB7, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 200,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(pair.relay.?.waitConnCount(1, 5000));
    const gen = ep.home_relay.?.currentGeneration();
    try std.testing.expect(pair.relay.?.cutConnFor(ep.id()));
    try std.testing.expect(relayRedialWaitReconnected(io, ep, gen, 5000));
    try std.testing.expect(pair.relay.?.waitConnCount(2, 1000));
}

test "relay-redial: stale queue entries are dropped with the old session" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn: [:0]const u8 = "iroh-relay-redial-stale/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const timing = endpoint_relay.RelayRedialOptions{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 200,
    };
    const ep = try pair.makeEndpoint(0xE9, timing);
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const gen0 = ep.home_relay.?.currentGeneration();

    // Park the session writer before it takes anything, then queue datagrams
    // that the old session never writes.
    const home = ep.home_relay.?;
    endpoint_relay.SendThreadPause.reset();
    endpoint_relay.SendThreadPause.arm(home);
    defer endpoint_relay.SendThreadPause.reset();
    defer endpoint_relay.SendThreadPause.release();
    const junk_dst = key.SecretKey.fromBytes([_]u8{0x98} ** 32).public();
    var payload: [4]u8 = .{ 9, 8, 7, 6 };
    var queued: usize = 0;
    while (queued < 32) : (queued += 1) {
        try home.relayClient().send(junk_dst, &payload);
    }
    var spins: usize = 0;
    while (!endpoint_relay.SendThreadPause.entered() and spins < 3000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.SendThreadPause.entered());
    // While connected the counter holds the supervisor, the reader and the
    // writer. Cut the relay connection; the reader exits and the supervisor
    // tears the session down (it blocks joining the parked writer).
    try std.testing.expect(pair.relay.?.cutConnFor(ep.id()));
    var waited: usize = 0;
    while (endpoint_relay.TestRelayThreads.count() > 2 and waited < 3000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u64, 2), endpoint_relay.TestRelayThreads.count());
    // Now let the writer go: it must exit without sending the stale entries.
    pair.relay.?.enableRecording();
    endpoint_relay.SendThreadPause.release();
    try std.testing.expect(pair.relay.?.waitConnCount(2, 15000));
    try std.testing.expect(relayRedialWaitReconnected(io, ep, gen0, 5000));
    // Barrier on the replacement writer actually making progress: send one
    // fresh datagram on the NEW session and wait until the relay records it.
    // The old session's queued datagrams must never have reached the relay.
    const fresh_payload = "fresh-after-reconnect";
    try ep.home_relay.?.relayClient().send(junk_dst, fresh_payload);
    var record_wait: usize = 0;
    while (pair.relay.?.recordedCount() == 0 and record_wait < 5000) : (record_wait += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 1), pair.relay.?.recordedCount());
    const rec = pair.relay.?.recordedDatagram(0) orelse return error.TestExpectedRecordedDatagram;
    try std.testing.expectEqual(@as(u16, fresh_payload.len), rec.len);
    try std.testing.expectEqualStrings(fresh_payload, rec.bytes[0..fresh_payload.len]);
    endpoint_relay.SendThreadPause.reset();
}

test "relay-redial: silent established relay" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn: [:0]const u8 = "iroh-relay-redial-silent/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const timing = endpoint_relay.RelayRedialOptions{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 400,
        .min_pong_timeout_ms = 100,
        .max_pong_timeout_ms = 400,
        .backoff_base_ms = 20,
        .backoff_max_ms = 100,
    };
    const ep = try pair.makeEndpoint(0xC1, timing);
    defer ep.deinit();
    // Complete authentication, then withhold every answer (TCP stays open).
    pair.relay.?.setPingMode(.manual);
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});

    // Observe the real 8-byte challenge on the wire.
    var spins: usize = 0;
    while (pair.relay.?.clientPingCount() == 0 and spins < 3000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(pair.relay.?.clientPingCount() >= 1);
    const challenge = pair.relay.?.lastClientPing() orelse return error.TestExpectedPing;
    // A mismatched pong must not establish the session.
    var bad = challenge;
    bad[0] ^= 0xff;
    pair.relay.?.sendPongTo(ep.id(), bad);
    // The first pass must fail at the ping deadline (not succeed).
    var waited: usize = 0;
    while (!op.done.load(.acquire) and waited < 3000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(op.done.load(.acquire));
    t.join();
    try std.testing.expectEqual(@as(?anyerror, error.Timeout), op.err);
    try std.testing.expect(!ep.isOnline());

    // Restore answers: a new authenticated connection is established.
    pair.relay.?.setPingMode(.answer);
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    try std.testing.expect(pair.relay.?.waitConnCount(2, 5000));
    try std.testing.expect(pair.relay.?.clientPingCount() >= 2);
}

test "relay-redial: direct survives relay recovery" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn: [:0]const u8 = "iroh-relay-redial-direct/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const timing = endpoint_relay.RelayRedialOptions{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 200,
    };
    const a_ep = try pair.makeEndpoint(0xD1, timing);
    defer a_ep.deinit();
    const direct_ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0xD2} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn},
        .accept_unknown_peer = true,
    });
    defer direct_ep.deinit();
    try a_ep.online();
    try std.testing.expect(relayRedialWaitState(io, a_ep, .connected, 5000));
    const gen0 = a_ep.home_relay.?.currentGeneration();

    var peer_direct = try EndpointAddr.fromParts(allocator, direct_ep.id(), &.{.{ .ip = direct_ep.localAddress() }});
    defer peer_direct.deinit(allocator);
    var accept_d = TestAcceptRun{};
    defer accept_d.deinit();
    try accept_d.start(io, direct_ep, 1, 5000);
    const a_direct = try a_ep.connectWithOpts(peer_direct, alpn, .{});
    defer a_direct.closeDefault();
    accept_d.join();
    const d_conn = accept_d.conn(0) orelse return error.TestExpectedDirectConnection;
    defer d_conn.closeDefault();
    try relayRedialExchange(io, a_direct, d_conn, "direct-before");

    // Relay goes away and comes back; direct traffic flows during the gap,
    // during retries and after replacement.
    pair.stop();
    try std.testing.expect(relayRedialWaitNotConnected(io, a_ep, 5000));
    try relayRedialExchange(io, a_direct, d_conn, "direct-during-gap");
    try pair.bind(false);
    try std.testing.expect(pair.relay.?.waitConnCount(1, 15000));
    try std.testing.expect(relayRedialWaitState(io, a_ep, .connected, 5000));
    try std.testing.expect(a_ep.home_relay.?.currentGeneration() > gen0);
    try relayRedialExchange(io, a_direct, d_conn, "direct-after-recovery");
}

/// Test-only (S5): whether the engine reports that this connection ended by
/// its own idle timer rather than by a close frame. Noq keeps the cause
/// ("idle-timeout") in the driver's draining state; picoquic records no cause
/// for an engine death, so there the assertion is the engine's silent close:
/// closed without any peer application close (code 0, empty reason).
///
/// The closed state and the cause are read together through the backend's
/// synchronization boundary, so a close can never be observed with a cause
/// sampled a moment before it: on noq the engine's own `connectionIsClosed`
/// predicate and the driver state are read under one pump lock; on picoquic
/// one loop command returns the generation-validated close record.
const RelayRedialTerminal = struct {
    closed: bool,
    idle_cause: bool,
};

fn relayRedialTerminal(conn: Connection) RelayRedialTerminal {
    if (comptime !test_hooks_enabled) @compileError("relayRedialTerminal is test-only");
    if (comptime factory.productEngine() == .noq) {
        const impl = conn.inner.impl;
        const endp = impl.endpoint;
        endp.pump_mu.lockUncancelable(endp.io_inst);
        defer endp.pump_mu.unlock(endp.io_inst);
        // The same terminal predicate as the engine's `connectionIsClosed`
        // (`closeReadStateLocked` with the handle's identity cookie), read
        // under the same pump lock as the cause.
        const closed = blk: {
            if (conn.inner.generation == 0 or conn.inner.slot_index != impl.slot_index or
                conn.inner.generation != impl.generation or impl.poisoned or impl.native_exhausted)
                break :blk true;
            if (impl.in_use and !impl.retired) {
                if (impl.entry) |entry| {
                    if (entry.conn_wrapper == impl and
                        entry.conn_wrapper_generation == conn.inner.generation and
                        entry.generation == impl.entry_generation and entry.used and !entry.lost)
                        break :blk false;
                }
            }
            break :blk true;
        };
        const idle = if (impl.entry) |entry| switch (entry.driver.state) {
            .draining, .closed => |ci| std.mem.eql(u8, ci.reason, "idle-timeout"),
            else => false,
        } else false;
        return .{ .closed = closed, .idle_cause = closed and idle };
    } else {
        var reason_buf: [factory.FfiCloseReasonMax]u8 = undefined;
        const r = factory.fr3FfiReadClose(conn.inner, &reason_buf);
        return .{ .closed = r.closed, .idle_cause = r.closed and r.code == 0 and r.needed == 0 };
    }
}

test "relay-redial: outage longer than idle" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    if (@sizeOf(usize) < 8) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const alpn: [:0]const u8 = "iroh-relay-redial-idle/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    // No engine idle option is plumbed through the shared endpoint options
    // (the engine files are out of this lane's scope); the default QUIC idle
    // limit is 30 s and this test observes the actual closure, not a sleep.
    const timing = endpoint_relay.RelayRedialOptions{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 200,
    };
    const a_ep = try pair.makeEndpoint(0xE1, timing);
    defer a_ep.deinit();
    const b_ep = try pair.makeEndpoint(0xE2, timing);
    defer b_ep.deinit();
    try a_ep.online();
    try b_ep.online();
    try std.testing.expect(pair.relay.?.waitConnCount(2, 5000));

    var relay_url_owned = try addr_mod.RelayUrl.parse(allocator, pair.url());
    defer relay_url_owned.deinit(allocator);
    var peer_b = try EndpointAddr.fromParts(allocator, b_ep.id(), &.{.{ .relay = relay_url_owned }});
    defer peer_b.deinit(allocator);
    var accept_b = TestAcceptRun{};
    defer accept_b.deinit();
    try accept_b.start(io, b_ep, 1, 5000);
    const a_conn = try a_ep.connectWithOpts(peer_b, alpn, .{ .allow_direct_addresses = false });
    var a_conn_open = true;
    defer if (a_conn_open) a_conn.closeDefault();
    accept_b.join();
    const b_conn = accept_b.conn(0) orelse return error.TestExpectedRelaySelectedConnection;
    defer b_conn.closeDefault();
    try relayRedialExchange(io, a_conn, b_conn, "before-outage");

    // Keep the relay absent until the original QUIC connection actually
    // reports idle closure (observed, not a fixed sleep).
    pair.stop();
    const started = std.Io.Clock.now(.awake, io).nanoseconds;
    var closed = false;
    var idle_cause = false;
    var closed_elapsed_ns: i96 = 0;
    while (std.Io.Clock.now(.awake, io).nanoseconds - started < 55 * std.time.ns_per_s) {
        // Read the close and its idle cause together under the backend's
        // synchronization boundary (S5): a close can never be seen with a
        // cause sampled a moment earlier.
        const ta = relayRedialTerminal(a_conn);
        const tb = relayRedialTerminal(b_conn);
        if (ta.idle_cause or tb.idle_cause) idle_cause = true;
        if (ta.closed or tb.closed) {
            closed = true;
            closed_elapsed_ns = std.Io.Clock.now(.awake, io).nanoseconds - started;
            break;
        }
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(closed);
    // Ask for the idle time-out, not for any close: the default QUIC idle
    // limit is 30 s, so a connection closed immediately on relay loss (or for
    // any other reason early in the outage) fails here.
    try std.testing.expect(closed_elapsed_ns >= 20 * std.time.ns_per_s);
    // The backend reports its own idle cause (noq: reason "idle-timeout";
    // picoquic: the engine's silent close), not a close frame.
    try std.testing.expect(idle_cause);
    a_conn_open = false;

    // Restore the relay and prove a new ID-only connection works.
    try pair.bind(false);
    try std.testing.expect(pair.relay.?.waitConnCount(2, 15000));
    try std.testing.expect(relayRedialWaitState(io, a_ep, .connected, 5000));
    try std.testing.expect(relayRedialWaitState(io, b_ep, .connected, 5000));
    var peer_b2 = try EndpointAddr.fromParts(allocator, b_ep.id(), &.{.{ .relay = relay_url_owned }});
    defer peer_b2.deinit(allocator);
    var accept_b2 = TestAcceptRun{};
    defer accept_b2.deinit();
    try accept_b2.start(io, b_ep, 1, 5000);
    const a_conn2 = try a_ep.connectWithOpts(peer_b2, alpn, .{ .allow_direct_addresses = false });
    defer a_conn2.closeDefault();
    accept_b2.join();
    const b_conn2 = accept_b2.conn(0) orelse return error.TestExpectedRelaySelectedConnection;
    defer b_conn2.closeDefault();
    try relayRedialExchange(io, a_conn2, b_conn2, "after-long-outage");
}

test "relay-redial: close each state" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-close/0";

    // 1. Close while a dial is parked at the silent WebSocket upgrade.
    {
        const silent = try endpoint_relay.SilentServer.init(allocator, io, .silent_upgrade);
        var url_buf: [64]u8 = undefined;
        const relay_url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{silent.port()});
        const ep = try Endpoint.init(allocator, io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{0xF1} ** 32),
            .alpns = &.{alpn},
            .relay_mode = .custom,
            .home_relay_url = relay_url,
            .publish_on_online = false,
            .relay_redial = .{ .attempt_timeout_ms = 5000 },
        });
        const OnlineRun = struct {
            ep: *Endpoint,
            err: ?anyerror = null,
            done: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                defer self.done.store(true, .release);
                self.ep.online() catch |err| {
                    self.err = err;
                };
            }
        };
        var op = OnlineRun{ .ep = ep };
        const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
        var spins: usize = 0;
        while (silent.acceptedCount() == 0 and spins < 3000) : (spins += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        var settle: usize = 0;
        while (settle < 50) : (settle += 1) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        ep.close();
        ep.close();
        var waited: usize = 0;
        while (!op.done.load(.acquire) and waited < 2000) : (waited += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        t.join();
        const accepted_after_close = silent.acceptedCount();
        ep.deinit();
        try std.testing.expectEqual(@as(?anyerror, error.EndpointClosed), op.err);
        try std.testing.expect(relayRedialWaitThreads(io));
        // No later dial after close.
        var later: usize = 0;
        while (later < 100) : (later += 1) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        try std.testing.expectEqual(accepted_after_close, silent.acceptedCount());
        silent.deinit();
    }

    // 2. Close during backoff (dead relay).
    {
        const dead_port: u16 = blk: {
            var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
            const port = listener.socket.address.getPort();
            listener.deinit(io);
            break :blk port;
        };
        var url_buf: [64]u8 = undefined;
        const relay_url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{dead_port});
        const ep = try Endpoint.init(allocator, io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{0xF2} ** 32),
            .alpns = &.{alpn},
            .relay_mode = .custom,
            .home_relay_url = relay_url,
            .publish_on_online = false,
            .relay_redial = .{ .attempt_timeout_ms = 500, .backoff_base_ms = 2000, .backoff_max_ms = 4000 },
        });
        try std.testing.expectError(error.ConnectionFailed, ep.online());
        try std.testing.expect(relayRedialWaitState(io, ep, .failed, 2000));
        ep.close();
        ep.deinit();
        try std.testing.expect(relayRedialWaitThreads(io));
    }

    // 3. Close parked at the engine attach seam.
    {
        const relay = try endpoint_relay.TestRelay.init(allocator, io, false);
        var relay_deinited = false;
        defer if (!relay_deinited) relay.deinit();
        var url_buf: [64]u8 = undefined;
        const relay_url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{relay.port()});
        const ep = try Endpoint.init(allocator, io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{0xF3} ** 32),
            .alpns = &.{alpn},
            .relay_mode = .custom,
            .home_relay_url = relay_url,
            .publish_on_online = false,
            .relay_redial = .{ .attempt_timeout_ms = 2000 },
        });
        if (comptime test_hooks_enabled) {
            OnlineAttachPause.reset();
            OnlineAttachPause.arm();
        }
        const OnlineRun = struct {
            ep: *Endpoint,
            err: ?anyerror = null,
            fn run(self: *@This()) void {
                self.ep.online() catch |err| {
                    self.err = err;
                };
            }
        };
        var op = OnlineRun{ .ep = ep };
        const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
        if (comptime test_hooks_enabled) {
            var spins: usize = 0;
            while (!OnlineAttachPause.entered() and spins < 3000) : (spins += 1) {
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            try std.testing.expect(OnlineAttachPause.entered());
        }
        ep.close();
        if (comptime test_hooks_enabled) OnlineAttachPause.release();
        t.join();
        try std.testing.expectEqual(@as(?anyerror, error.EndpointClosed), op.err);
        ep.deinit();
        // Only now: the supervisor thread is the one parked in the seam, and
        // `online()` returns without it. A reset before it has seen the
        // release takes the release back and leaves it parked for ever.
        if (comptime test_hooks_enabled) OnlineAttachPause.reset();
        try std.testing.expect(relayRedialWaitThreads(io));
        relay.deinit();
        relay_deinited = true;
    }

    // 4. Connected: blocked batch, loss, successful replacement, close twice.
    {
        const alpn4: [:0]const u8 = "iroh-relay-redial-close4/0";
        var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn4, .port = 0 };
        defer pair.stop();
        try pair.bind(false);
        const timing = endpoint_relay.RelayRedialOptions{
            .attempt_timeout_ms = 2000,
            .idle_ping_ms = 60_000,
            .initial_pong_timeout_ms = 2000,
            .backoff_base_ms = 10,
            .backoff_max_ms = 100,
        };
        const ep = try pair.makeEndpoint(0xF4, timing);
        var ep_deinited = false;
        defer if (!ep_deinited) ep.deinit();
        try ep.online();
        try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
        const gen0 = ep.home_relay.?.currentGeneration();
        // Loss while connected: cut the relay side; recovery reconnects.
        try std.testing.expect(pair.relay.?.cutConnFor(ep.id()));
        try std.testing.expect(relayRedialWaitReconnected(io, ep, gen0, 8000));
        try std.testing.expect(ep.home_relay.?.currentGeneration() > gen0);
        // Park the writer with a queued datagram, then close within the
        // 250 ms drain budget and deinit cleanly.
        const home = ep.home_relay.?;
        endpoint_relay.SendThreadPause.reset();
        endpoint_relay.SendThreadPause.arm(home);
        defer endpoint_relay.SendThreadPause.reset();
        defer endpoint_relay.SendThreadPause.release();
        const junk_dst = key.SecretKey.fromBytes([_]u8{0x99} ** 32).public();
        var payload: [4]u8 = .{ 1, 2, 3, 4 };
        try home.relayClient().send(junk_dst, &payload);
        var spins: usize = 0;
        while (!endpoint_relay.SendThreadPause.entered() and spins < 3000) : (spins += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(endpoint_relay.SendThreadPause.entered());
        ep.close();
        endpoint_relay.SendThreadPause.release();
        ep.close();
        ep.deinit();
        ep_deinited = true;
        endpoint_relay.SendThreadPause.reset();
        try std.testing.expect(relayRedialWaitThreads(io));
    }
}


// ── Correction round 1 tests (lane relay-redial) ────────────────────────────

/// Loopback listener with a full accept queue: further connects stay pending
/// (the kernel drops their SYN), so a dial with no connect limit hangs.
const SilentBacklog = struct {
    io: std.Io,
    listener: std.Io.net.Server,
    streams: [24]?std.Io.net.Stream = [_]?std.Io.net.Stream{null} ** 24,
    count: usize = 0,

    fn init(io: std.Io) !SilentBacklog {
        const bind_addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        const listener = try bind_addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 1 });
        return .{ .io = io, .listener = listener };
    }

    fn port(self: *const SilentBacklog) u16 {
        return self.listener.socket.address.getPort();
    }

    fn fill(self: *SilentBacklog) !void {
        const posix = std.posix;
        const sys = posix.system;
        const addr = self.listener.socket.address;
        while (self.count < self.streams.len) {
            const bind_addr: std.Io.net.IpAddress = switch (addr) {
                .ip4 => .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } },
                .ip6 => .{ .ip6 = .unspecified(0) },
            };
            const sock = bind_addr.bind(self.io, .{ .mode = .stream, .protocol = .tcp }) catch break;
            var stream: std.Io.net.Stream = .{ .socket = sock };
            const flags = sys.fcntl(sock.handle, posix.F.GETFL, @as(usize, 0));
            if (posix.errno(flags) != .SUCCESS) {
                stream.close(self.io);
                break;
            }
            const nonblock: u32 = @bitCast(posix.O{ .NONBLOCK = true });
            if (posix.errno(sys.fcntl(sock.handle, posix.F.SETFL, @as(usize, @intCast(flags)) | nonblock)) != .SUCCESS) {
                stream.close(self.io);
                break;
            }
            var storage: std.Io.Threaded.PosixAddress = undefined;
            const len = std.Io.Threaded.addressToPosix(&addr, &storage);
            _ = posix.errno(sys.connect(sock.handle, &storage.any, len));
            self.streams[self.count] = stream;
            self.count += 1;
        }
        // Wait until at least one connect is still pending (queue full).
        var waited: usize = 0;
        while (waited < 500) : (waited += 1) {
            var pending = false;
            for (self.streams[0..self.count]) |maybe| {
                const st = maybe orelse continue;
                var fds = [_]posix.pollfd{.{ .fd = st.socket.handle, .events = posix.POLL.OUT, .revents = 0 }};
                const rc = sys.poll(&fds, 1, 0);
                if (posix.errno(rc) == .SUCCESS and rc == 0) pending = true;
            }
            if (pending) return;
            std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
        }
        return error.TestBacklogNotFilled;
    }

    /// Unblock a pending connect in a failing test: free one accept-queue
    /// slot so the kernel completes the pending handshake (B6).
    fn release(self: *SilentBacklog) void {
        const stream = self.listener.accept(self.io) catch return;
        stream.close(self.io);
    }

    fn deinit(self: *SilentBacklog) void {
        for (self.streams[0..self.count]) |maybe| {
            if (maybe) |st| st.close(self.io);
        }
        self.listener.deinit(self.io);
    }
};

test "relay-redial: connect to an address that never answers is bounded on close and deinit" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-never/0";

    const Case = enum { literal, hostname, proxy };
    for ([_]Case{ .literal, .hostname, .proxy }) |case| {
        var backlog = try SilentBacklog.init(io);
        defer backlog.deinit();
        try backlog.fill();
        var url_buf: [96]u8 = undefined;
        const relay_url = switch (case) {
            .literal => try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{backlog.port()}),
            .hostname => try std.fmt.bufPrint(&url_buf, "ws://localhost:{d}/relay", .{backlog.port()}),
            .proxy => try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:1/relay", .{}),
        };
        var proxy_buf: [96]u8 = undefined;
        const proxy_url: ?[]const u8 = if (case == .proxy)
            try std.fmt.bufPrint(&proxy_buf, "http://127.0.0.1:{d}", .{backlog.port()})
        else
            null;
        const ep = try Endpoint.init(allocator, io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{0x71} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{alpn},
            .relay_mode = .custom,
            .home_relay_url = relay_url,
            .proxy_url = proxy_url,
            .publish_on_online = false,
            .relay_redial = .{ .attempt_timeout_ms = 1500 },
        });
        const OnlineRun = struct {
            ep: *Endpoint,
            err: ?anyerror = null,
            done: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                defer self.done.store(true, .release);
                self.ep.online() catch |err| {
                    self.err = err;
                };
            }
        };
        var op = OnlineRun{ .ep = ep };
        const online_thread = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
        var online_joined = false;
        defer if (!online_joined) {
            ep.close();
            online_thread.join();
        };
        try std.testing.expect(relayRedialWaitState(io, ep, .connecting, 2000));
        // Let the dial reach the pending connect wait.
        var settle: usize = 0;
        while (settle < 50) : (settle += 1) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        // close() returns at once.
        const close_started = std.Io.Clock.now(.awake, io).nanoseconds;
        ep.close();
        const close_elapsed = std.Io.Clock.now(.awake, io).nanoseconds - close_started;
        try std.testing.expect(close_elapsed < 200 * std.time.ns_per_ms);
        var online_wait: usize = 0;
        while (!op.done.load(.acquire) and online_wait < 2000) : (online_wait += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(op.done.load(.acquire));
        online_thread.join();
        online_joined = true;
        try std.testing.expect(op.err != null);
        // deinit() is the join barrier: within the attempt limit plus a little
        // while the address is still silent.
        const DeinitRun = struct {
            ep: *Endpoint,
            done: std.atomic.Value(bool) = .init(false),
            fn run(self: *@This()) void {
                defer self.done.store(true, .release);
                self.ep.deinit();
            }
        };
        var dr = DeinitRun{ .ep = ep };
        const deinit_started = std.Io.Clock.now(.awake, io).nanoseconds;
        const deinit_thread = try std.Thread.spawn(.{}, DeinitRun.run, .{&dr});
        var deinit_wait: usize = 0;
        while (!dr.done.load(.acquire) and deinit_wait < 2600) : (deinit_wait += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        if (!dr.done.load(.acquire)) {
            // A failing bound must still join its thread before unwinding:
            // free an accept-queue slot so a blocked connect can finish, then
            // join (B6).
            backlog.release();
            deinit_thread.join();
            return error.TestDeinitNotBounded;
        }
        deinit_thread.join();
        const deinit_elapsed = std.Io.Clock.now(.awake, io).nanoseconds - deinit_started;
        try std.testing.expect(deinit_elapsed < 2500 * std.time.ns_per_ms);
    }
}

test "relay-redial: relay removed between the check and the dial is never dialed" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-rm-check/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x72, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    endpoint_relay.TestPassPause.reset();
    defer endpoint_relay.TestPassPause.reset();
    endpoint_relay.TestPassPause.arm(.after_member_check);
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
    var spins: usize = 0;
    while (!endpoint_relay.TestPassPause.entered() and spins < 3000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.TestPassPause.entered());
    try std.testing.expect(try ep.removeRelay(pair.url()));
    endpoint_relay.TestPassPause.release();
    var waits: usize = 0;
    while (!op.done.load(.acquire) and waits < 3000) : (waits += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(op.done.load(.acquire));
    t.join();
    try std.testing.expect(op.err != null);
    var times: [8]i64 = undefined;
    try std.testing.expectEqual(@as(usize, 0), pair.relay.?.acceptedTimes(&times));
    try std.testing.expect(!ep.isOnline());
    const pinned = try ep.homeRelayUrl();
    defer if (pinned) |u| allocator.free(u);
    try std.testing.expect(pinned == null);
}

test "relay-redial: relay removed during the dial is cancelled and never pinned" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-rm-dial/0";
    const silent = try endpoint_relay.SilentServer.init(allocator, io, .silent_upgrade);
    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{silent.port()});
    const ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0x73} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn},
        .relay_mode = .custom,
        .home_relay_url = relay_url,
        .publish_on_online = false,
        .relay_redial = .{ .attempt_timeout_ms = 5000, .backoff_base_ms = 10, .backoff_max_ms = 100 },
    });
    var ep_deinited = false;
    defer if (!ep_deinited) ep.deinit();
    defer silent.deinit();
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
    var spins: usize = 0;
    while (silent.acceptedCount() == 0 and spins < 3000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(silent.acceptedCount() > 0);
    var settle: usize = 0;
    while (settle < 30) : (settle += 1) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    try std.testing.expect(try ep.removeRelay(relay_url));
    var waits: usize = 0;
    while (!op.done.load(.acquire) and waits < 3000) : (waits += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(op.done.load(.acquire));
    t.join();
    try std.testing.expect(op.err != null);
    try std.testing.expect(!ep.isOnline());
    const pinned = try ep.homeRelayUrl();
    defer if (pinned) |u| allocator.free(u);
    try std.testing.expect(pinned == null);
    const accepted_after = silent.acceptedCount();
    var later: usize = 0;
    while (later < 150) : (later += 1) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    try std.testing.expectEqual(accepted_after, silent.acceptedCount());
    ep.deinit();
    ep_deinited = true;
}

test "relay-redial: relay removed between pong and connected is never connected or pinned" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-rm-pong/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x74, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    endpoint_relay.TestPassPause.reset();
    defer endpoint_relay.TestPassPause.reset();
    endpoint_relay.TestPassPause.arm(.before_established_hook);
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
    var spins: usize = 0;
    while (!endpoint_relay.TestPassPause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.TestPassPause.entered());
    // Removal runs on its own thread: removeRelay updates the relay set under
    // state_mu, then onRelayRemoved waits for ctl_mu (held by the paused
    // supervisor), so only the membership check at "connected" can catch it.
    const RemoveRun = struct {
        ep: *Endpoint,
        url: []const u8,
        result: bool = false,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.result = self.ep.removeRelay(self.url) catch |e| blk: {
                self.err = e;
                break :blk false;
            };
        }
    };
    var rr = RemoveRun{ .ep = ep, .url = pair.url() };
    const rt = try std.Thread.spawn(.{}, RemoveRun.run, .{&rr});
    var removed_wait: usize = 0;
    var removed_from_set = false;
    while (removed_wait < 3000) : (removed_wait += 1) {
        ep.state_mu.lockUncancelable(ep.io_inst);
        var still = false;
        for (ep.relay_urls.items) |u| {
            if (std.mem.eql(u8, u, pair.url())) {
                still = true;
                break;
            }
        }
        ep.state_mu.unlock(ep.io_inst);
        if (!still) {
            removed_from_set = true;
            break;
        }
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(removed_from_set);
    endpoint_relay.TestPassPause.release();
    var waits: usize = 0;
    while (!op.done.load(.acquire) and waits < 5000) : (waits += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(op.done.load(.acquire));
    t.join();
    rt.join();
    try std.testing.expect(rr.err == null and rr.result);
    try std.testing.expect(op.err != null);
    try std.testing.expect(!ep.isOnline());
    const pinned = try ep.homeRelayUrl();
    defer if (pinned) |u| allocator.free(u);
    try std.testing.expect(pinned == null);
}

test "relay-redial: a relay that keeps sending to us and reads nothing is lost and dialed again" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-blocked-writer/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x75, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 300,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    try std.testing.expect(home.setSessionSndBufForTest(4096));
    // Relay stops reading client frames, but the test thread keeps sending
    // datagrams to the client so inbound activity continues.
    pair.relay.?.setStall(true);
    defer pair.relay.?.setStall(false);
    const Filler = struct {
        home: *endpoint_relay.HomeRelay,
        dst: key.NodeId,
        fn run(self: *@This()) void {
            var payload: [8192]u8 = undefined;
            @memset(&payload, 0x6b);
            var n: usize = 0;
            while (n < 200) : (n += 1) {
                self.home.relayClient().send(self.dst, &payload) catch break;
            }
        }
    };
    var filler = Filler{ .home = home, .dst = key.SecretKey.fromBytes([_]u8{0x76} ** 32).public() };
    const filler_thread = try std.Thread.spawn(.{}, Filler.run, .{&filler});
    defer filler_thread.join();

    const inbound_src = key.SecretKey.fromBytes([_]u8{0x77} ** 32).public();
    const started = std.Io.Clock.now(.awake, io).nanoseconds;
    var redialed = false;
    var inbound_sent: usize = 0;
    while (std.Io.Clock.now(.awake, io).nanoseconds - started < 5000 * std.time.ns_per_ms) {
        pair.relay.?.sendTo(ep.id(), .{ .datagram = .{
            .src = inbound_src,
            .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = "inbound-while-writer-blocked" },
        } });
        inbound_sent += 1;
        var times: [8]i64 = undefined;
        if (pair.relay.?.acceptedTimes(&times) >= 2) {
            redialed = true;
            break;
        }
        std.Io.sleep(io, .fromMilliseconds(10), .awake) catch {};
    }
    try std.testing.expect(inbound_sent > 0);
    try std.testing.expect(redialed);
}

test "relay-redial: a healthy session that goes silent is lost and replaced" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-silent-established/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x78, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 200,
        .initial_pong_timeout_ms = 300,
        .min_pong_timeout_ms = 100,
        .max_pong_timeout_ms = 300,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const gen0 = ep.home_relay.?.currentGeneration();
    // Established session (first pong answered). Now the relay keeps the TCP
    // connection open but answers nothing: the idle ping must be answered or
    // the session is lost.
    pair.relay.?.setPingMode(.manual);
    var waited: usize = 0;
    while (waited < 3000) : (waited += 1) {
        var times: [8]i64 = undefined;
        if (pair.relay.?.acceptedTimes(&times) >= 2) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    var times: [8]i64 = undefined;
    try std.testing.expect(pair.relay.?.acceptedTimes(&times) >= 2);
    pair.relay.?.setPingMode(.answer);
    try std.testing.expect(relayRedialWaitReconnected(io, ep, gen0, 5000));
    try std.testing.expect(ep.home_relay.?.currentGeneration() > gen0);
}

/// Cut the current session and wait for the replacement session to be
/// connected and admitted to send. No wall-clock gap is measured: the pause
/// the supervisor computed is observed through the policy (S5), so the
/// replacement handshake cannot stretch an asserted bound.
fn relayRedialCutAndWait(io: std.Io, pair: *RelayRedialPair, ep: *Endpoint, gen: *u64) !void {
    try std.testing.expect(pair.relay.?.cutConnFor(ep.id()));
    try std.testing.expect(relayRedialWaitReconnected(io, ep, gen.*, 5000));
    gen.* = ep.home_relay.?.currentGeneration();
}

test "relay-redial: short sessions grow the pause; one real session resets it" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-short-sessions/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    // A pause is base + jitter with jitter in [0, base/2]. The test asserts
    // the pause values the policy computed (S5), not a wall-clock gap that
    // would also include the replacement handshake; `short_session_ms` (1 s)
    // is far above the poll-and-cut latency of a session cut right after
    // establishment.
    const ms = std.time.ns_per_ms;
    const base: i64 = 300 * ms;
    const ep = try pair.makeEndpoint(0x79, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 300,
        .backoff_max_ms = 1200,
        .short_session_ms = 1000,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    var gen = ep.home_relay.?.currentGeneration();
    ep.home_relay.?.resetLossPausesForTest();

    // S1..S4 are short sessions, each cut right after establishment: the
    // first loss redials at once, the next three pause base, 2*base, 4*base.
    for (0..4) |_| try relayRedialCutAndWait(io, &pair, ep, &gen);
    // S5 lives longer than short_session_ms: a real session.
    std.Io.sleep(io, .fromMilliseconds(1300), .awake) catch {};
    try relayRedialCutAndWait(io, &pair, ep, &gen);
    // S6 and S7 are short again: the first redial after the long session's
    // loss is immediate, then the pause starts again from the base.
    for (0..2) |_| try relayRedialCutAndWait(io, &pair, ep, &gen);
    var times: [64]i64 = undefined;
    try std.testing.expectEqual(@as(usize, 8), pair.relay.?.acceptedTimes(&times));

    var pauses: [16]i64 = undefined;
    const pauses_n = ep.home_relay.?.lossPausesForTest(&pauses);
    try std.testing.expectEqual(@as(usize, 7), pauses_n);
    // Immediate redials (first short loss, long-session loss, first short
    // after the reset) pause nothing.
    try std.testing.expectEqual(@as(i64, 0), pauses[0]);
    try std.testing.expectEqual(@as(i64, 0), pauses[4]);
    try std.testing.expectEqual(@as(i64, 0), pauses[5]);
    // Short-session pauses grow: base, 2*base, 4*base (a pause is
    // base..1.5*base, so each upper bound is also below the next pause's
    // lower bound).
    try std.testing.expect(pauses[1] >= base and pauses[1] < 2 * base);
    try std.testing.expect(pauses[2] >= 2 * base and pauses[2] < 4 * base);
    try std.testing.expect(pauses[3] >= 4 * base);
    // A session that lived longer resets it: the pause starts again from the
    // base, far below the grown pause.
    try std.testing.expect(pauses[6] >= base and pauses[6] < 2 * base);
}

const RelayRedialGenSendArgs = struct {
    home: *endpoint_relay.HomeRelay,
    dst: key.NodeId,
    payload: []const u8,
    err: ?anyerror = null,
};

fn relayRedialGenSend(args: *RelayRedialGenSendArgs) void {
    args.home.relayClient().send(args.dst, args.payload) catch |e| {
        args.err = e;
    };
}

test "relay-redial: a sender paused between admission checks does not enter the next session" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-gensend/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x80, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    const gen0 = home.currentGeneration();
    const dst = key.SecretKey.fromBytes([_]u8{0x81} ** 32).public();
    const stale = "stale-admitted-datagram";
    const fresh = "fresh-next-session-datagram";

    endpoint_relay.SendAdmitPause.reset();
    endpoint_relay.SendAdmitPause.arm(home);
    defer endpoint_relay.SendAdmitPause.reset();
    defer endpoint_relay.SendAdmitPause.release();

    // One sender passes its first admission check (old generation) and stops
    // before the queue lock.
    var args = RelayRedialGenSendArgs{ .home = home, .dst = dst, .payload = stale };
    const sender = try std.Thread.spawn(.{}, relayRedialGenSend, .{&args});
    var spins: usize = 0;
    while (!endpoint_relay.SendAdmitPause.entered() and spins < 3000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.SendAdmitPause.entered());
    // Replace the session while the sender is parked: cut the old one and
    // wait for the new generation to be established.
    try std.testing.expect(pair.relay.?.cutConnFor(ep.id()));
    try std.testing.expect(relayRedialWaitReconnected(io, ep, gen0, 5000));
    try std.testing.expect(home.currentGeneration() > gen0);
    // Let the parked sender go. Its generation was admitted by the old
    // session, so the datagram must be dropped, not queued into the new one.
    pair.relay.?.enableRecording();
    endpoint_relay.SendAdmitPause.release();
    sender.join();
    try std.testing.expectEqual(@as(?anyerror, null), args.err);
    try std.testing.expectEqual(@as(u64, 1), home.dropCounts().send_disconnected);
    // Barrier: one fresh datagram on the new session is the only datagram
    // the relay ever records.
    try home.relayClient().send(dst, fresh);
    var record_wait: usize = 0;
    while (pair.relay.?.recordedCount() == 0 and record_wait < 5000) : (record_wait += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 1), pair.relay.?.recordedCount());
    const rec = pair.relay.?.recordedDatagram(0) orelse return error.TestExpectedRecordedDatagram;
    try std.testing.expectEqual(@as(u16, fresh.len), rec.len);
    try std.testing.expectEqualStrings(fresh, rec.bytes[0..fresh.len]);
    // Nothing else appears later either.
    std.Io.sleep(io, .fromMilliseconds(100), .awake) catch {};
    try std.testing.expectEqual(@as(usize, 1), pair.relay.?.recordedCount());
}

test "relay-redial: waiter of a failed pass gets its result while the next pass runs" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-waiter/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    pair.relay.?.setPingMode(.manual);
    const ep = try pair.makeEndpoint(0x7A, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 150,
        .min_pong_timeout_ms = 100,
        .max_pong_timeout_ms = 200,
        .backoff_base_ms = 100,
        .backoff_max_ms = 400,
    });
    defer ep.deinit();
    endpoint_relay.TestWaiterPause.reset();
    defer endpoint_relay.TestWaiterPause.reset();
    endpoint_relay.TestPassPause.reset();
    defer endpoint_relay.TestPassPause.reset();
    endpoint_relay.TestWaiterPause.arm();
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
    // Any assertion exit must release the seams and join the thread before
    // unwinding (B6).
    var joined = false;
    defer if (!joined) {
        endpoint_relay.TestWaiterPause.release();
        endpoint_relay.TestPassPause.release();
        t.join();
    };
    var spins: usize = 0;
    while (!endpoint_relay.TestWaiterPause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.TestWaiterPause.entered());
    // Park the next pass after its membership check (pass_active is true),
    // then let the waiter consume its result.
    endpoint_relay.TestPassPause.arm(.after_member_check);
    var p2: usize = 0;
    while (!endpoint_relay.TestPassPause.entered() and p2 < 5000) : (p2 += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.TestPassPause.entered());
    endpoint_relay.TestWaiterPause.release();
    var done_wait: usize = 0;
    while (!op.done.load(.acquire) and done_wait < 500) : (done_wait += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    if (!op.done.load(.acquire)) {
        // The defer releases the seams and joins the waiter thread first.
        return error.TestWaiterBlockedThroughNextPass;
    }
    t.join();
    joined = true;
    endpoint_relay.TestPassPause.release();
    try std.testing.expectEqual(@as(?anyerror, error.Timeout), op.err);
}

test "relay-redial: online and isOnline during the retirement of a lost session" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-retirement/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x7B, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    // Park the session writer so retirement blocks in the join.
    endpoint_relay.SendThreadPause.reset();
    defer endpoint_relay.SendThreadPause.reset();
    defer endpoint_relay.SendThreadPause.release();
    endpoint_relay.SendThreadPause.arm(home);
    // A retire-entry barrier (S5): the supervisor enters teardownSession only
    // after it published the loss to the endpoint; the reader exiting alone
    // is not that barrier.
    endpoint_relay.TestRetirePause.reset();
    defer endpoint_relay.TestRetirePause.reset();
    defer endpoint_relay.TestRetirePause.release();
    endpoint_relay.TestRetirePause.arm();
    const junk_dst = key.SecretKey.fromBytes([_]u8{0x7C} ** 32).public();
    var payload: [4]u8 = .{ 5, 6, 7, 8 };
    try home.relayClient().send(junk_dst, &payload);
    var spins: usize = 0;
    while (!endpoint_relay.SendThreadPause.entered() and spins < 3000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.SendThreadPause.entered());
    try std.testing.expect(pair.relay.?.cutConnFor(ep.id()));
    var wait_retire: usize = 0;
    while (!endpoint_relay.TestRetirePause.entered() and wait_retire < 3000) : (wait_retire += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.TestRetirePause.entered());
    try std.testing.expect(!ep.isOnline());
    {
        const st = try ep.homeRelayStatus();
        defer ep.deinitStatus(st);
        try std.testing.expect(st.state != .connected);
    }
    endpoint_relay.TestRetirePause.release();
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
    var early: usize = 0;
    while (early < 100) : (early += 1) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    if (op.done.load(.acquire)) {
        endpoint_relay.SendThreadPause.release();
        t.join();
        return error.TestOnlineReturnedDuringRetirement;
    }
    endpoint_relay.SendThreadPause.release();
    var done_wait: usize = 0;
    while (!op.done.load(.acquire) and done_wait < 5000) : (done_wait += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(op.done.load(.acquire));
    t.join();
    try std.testing.expect(op.err == null);
    try std.testing.expect(ep.isOnline());
}

test "relay-redial: supervisor wake-ups while 10,000 datagrams arrive" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-wakeups/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x7D, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    const src = key.SecretKey.fromBytes([_]u8{0x7E} ** 32).public();
    const payload = "wakeup-test-datagram";
    home.resetSupervisorWakeupsForTest();
    home.resetInboundNotesForTest();
    var sent: usize = 0;
    while (sent < 10_000) : (sent += 1) {
        pair.relay.?.sendTo(ep.id(), .{ .datagram = .{
            .src = src,
            .datagrams = .{ .ecn = .not_ect, .segment_size = null, .contents = payload },
        } });
    }
    // Wait (bounded) until the reader has noted all 10,000 inbound messages.
    var waited: usize = 0;
    while (home.inboundNotesForTest() < 10_000 and waited < 20_000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u64, 10_000), home.inboundNotesForTest());
    const wakeups = home.supervisorWakeupsForTest();
    try std.testing.expect(wakeups <= 5);
}

test "relay-redial: candidate snapshot frees the copy when append fails" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-cand-oom/0";
    const ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0x7F} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{alpn},
        .relay_mode = .custom,
        .home_relay_url = "ws://127.0.0.1:9/relay",
        .publish_on_online = false,
    });
    defer ep.deinit();
    var state = std.testing.FailingAllocator.init(allocator, .{ .fail_index = 1 });
    var out: std.ArrayList([]u8) = .empty;
    defer out.deinit(state.allocator());
    try std.testing.expectError(
        error.OutOfMemory,
        Endpoint.relayHookCandidates(ep, state.allocator(), &out),
    );
    try std.testing.expectEqual(@as(usize, 0), out.items.len);
    try std.testing.expectEqual(state.allocated_bytes, state.freed_bytes);
}

test "relay-redial: a failing constructor joins the relay supervisor and releases the controller" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-b1/0";
    const live_before = endpoint_relay.TestRelayLifetime.liveCount();

    // Case 1: the builder's `online()` reached a connected relay and the
    // supervisor parked with a live session.
    {
        var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
        defer pair.stop();
        try pair.bind(false);
        const Ctx = struct {
            connected: bool = false,
            fn build(ctx: *anyopaque, ep: *Endpoint) anyerror!discovery_address_lookup.AddressLookup {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                try ep.online();
                self.connected = ep.isOnline();
                return error.AddressLookupBuilderFailed;
            }
        };
        var ctx: Ctx = .{};
        const result = Endpoint.init(allocator, io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{0x6D} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{alpn},
            .accept_unknown_peer = true,
            .relay_mode = .custom,
            .home_relay_url = pair.url(),
            .publish_on_online = false,
            .relay_redial = .{ .attempt_timeout_ms = 2000 },
            .address_lookup_builders = &.{.{ .context = &ctx, .buildFn = Ctx.build }},
        });
        try std.testing.expectError(error.AddressLookupBuilderFailed, result);
        try std.testing.expect(ctx.connected);
        // The failed constructor must have joined the supervisor and released
        // the controller before it returned (B1).
        try std.testing.expectEqual(@as(u64, 0), endpoint_relay.TestRelayThreads.count());
        try std.testing.expectEqual(live_before, endpoint_relay.TestRelayLifetime.liveCount());
    }

    // Case 2: a background retry dial is under way when the builder fails.
    {
        const silent = try endpoint_relay.SilentServer.init(allocator, io, .silent_upgrade);
        defer silent.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{silent.port()});
        const Ctx = struct {
            silent: *endpoint_relay.SilentServer,
            io: std.Io,
            accepted: u64 = 0,
            fn build(ctx: *anyopaque, ep: *Endpoint) anyerror!discovery_address_lookup.AddressLookup {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                ep.online() catch {};
                // The supervisor retries after its pause; wait until that
                // retry dial has reached the relay.
                var spins: usize = 0;
                while (self.silent.acceptedCount() < 2 and spins < 5000) : (spins += 1) {
                    std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
                }
                self.accepted = self.silent.acceptedCount();
                return error.AddressLookupBuilderFailed;
            }
        };
        var ctx: Ctx = .{ .silent = silent, .io = io };
        const result = Endpoint.init(allocator, io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{0x6E} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{alpn},
            .accept_unknown_peer = true,
            .relay_mode = .custom,
            .home_relay_url = url,
            .publish_on_online = false,
            .relay_redial = .{
                .attempt_timeout_ms = 150,
                .backoff_base_ms = 20,
                .backoff_max_ms = 40,
            },
            .address_lookup_builders = &.{.{ .context = &ctx, .buildFn = Ctx.build }},
        });
        try std.testing.expectError(error.AddressLookupBuilderFailed, result);
        try std.testing.expect(ctx.accepted >= 2);
        try std.testing.expectEqual(@as(u64, 0), endpoint_relay.TestRelayThreads.count());
        try std.testing.expectEqual(live_before, endpoint_relay.TestRelayLifetime.liveCount());
    }
}

test "relay-redial: a failing constructor after the builder removed the relay frees the endpoint's own URL once" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-b1-url/0";
    const live_before = endpoint_relay.TestRelayLifetime.liveCount();
    {
        var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
        defer pair.stop();
        try pair.bind(false);
        const Ctx = struct {
            url: []const u8,
            connected: bool = false,
            removed: bool = false,
            fn build(ctx: *anyopaque, ep: *Endpoint) anyerror!discovery_address_lookup.AddressLookup {
                const self: *@This() = @ptrCast(@alignCast(ctx));
                try ep.online();
                self.connected = ep.isOnline();
                self.removed = try ep.removeRelay(self.url);
                return error.AddressLookupBuilderFailed;
            }
        };
        var ctx: Ctx = .{ .url = pair.url() };
        const result = Endpoint.init(allocator, io, .{
            .engine = factory.productEngine(),
            .secret_key = key.SecretKey.fromBytes([_]u8{0x6F} ** 32),
            .bind_address = .{ .ip4 = .loopback(0) },
            .alpns = &.{alpn},
            .accept_unknown_peer = true,
            .relay_mode = .custom,
            .home_relay_url = pair.url(),
            .publish_on_online = false,
            .relay_redial = .{ .attempt_timeout_ms = 2000 },
            .address_lookup_builders = &.{.{ .context = &ctx, .buildFn = Ctx.build }},
        });
        try std.testing.expectError(error.AddressLookupBuilderFailed, result);
        try std.testing.expect(ctx.connected);
        try std.testing.expect(ctx.removed);
        // The failed constructor freed the endpoint's own URL field (B1):
        // nothing was freed twice and the testing allocator sees no leak.
        try std.testing.expectEqual(@as(u64, 0), endpoint_relay.TestRelayThreads.count());
        try std.testing.expectEqual(live_before, endpoint_relay.TestRelayLifetime.liveCount());
    }
}

test "relay-redial: a relay added in the gap after an empty snapshot is dialed" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-b3/0";
    var first = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer first.stop();
    try first.bind(false);
    var second = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer second.stop();
    try second.bind(false);
    const ep = try first.makeEndpoint(0x71, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 40,
    });
    defer ep.deinit();
    // Empty the relay set so the next pass snapshots an empty candidate list.
    try std.testing.expect(try ep.removeRelay(first.url()));
    endpoint_relay.TestPassPause.reset();
    defer endpoint_relay.TestPassPause.reset();
    endpoint_relay.TestPassPause.arm(.after_snapshot);
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
    var spins: usize = 0;
    while (!endpoint_relay.TestPassPause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const entered = endpoint_relay.TestPassPause.entered();
    // The pass has snapshotted the empty list; add a relay before it ends.
    // Keep the add error instead of returning: the helper thread must be
    // joined on every path (B6).
    var added = false;
    var add_err: ?anyerror = null;
    if (entered) {
        added = ep.addRelay(second.url()) catch |err| blk: {
            add_err = err;
            break :blk false;
        };
    }
    endpoint_relay.TestPassPause.release();
    var waited: usize = 0;
    while (!op.done.load(.acquire) and waited < 5000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const finished = op.done.load(.acquire);
    if (!finished) endpoint_relay.TestPassPause.release();
    t.join();
    if (add_err) |err| return err;
    if (!entered or !added or !finished) return error.TestAddedRelayNotDialed;
    // No second online() call: the added relay is dialed on its own.
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const pinned = try ep.homeRelayUrl();
    defer if (pinned) |u| allocator.free(u);
    try std.testing.expect(pinned != null);
    try std.testing.expect(std.mem.eql(u8, pinned.?, second.url()));
}

test "relay-redial: whoever sees connected can send at once" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-b4/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    pair.relay.?.enableRecording();
    const ep = try pair.makeEndpoint(0x82, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    endpoint_relay.TestPassPause.reset();
    defer endpoint_relay.TestPassPause.reset();
    endpoint_relay.TestPassPause.arm(.after_established_hook);
    const OnlineRun = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var op = OnlineRun{ .ep = ep };
    const t = try std.Thread.spawn(.{}, OnlineRun.run, .{&op});
    var spins: usize = 0;
    while (!endpoint_relay.TestPassPause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const entered = endpoint_relay.TestPassPause.entered();
    // The endpoint already reports connected while the pass has not woken
    // its waiters yet. A sender that sees that state must be admitted.
    const connected = if (entered) ep.isOnline() else false;
    const home = if (entered) ep.home_relay.? else null;
    const dst = key.SecretKey.fromBytes([_]u8{0x83} ** 32).public();
    const msg = "send-as-soon-as-connected";
    var dropped: u64 = 0;
    if (home) |h| {
        h.relayClient().send(dst, msg) catch {};
        dropped = h.dropCounts().send_disconnected;
    }
    endpoint_relay.TestPassPause.release();
    var waited: usize = 0;
    while (!op.done.load(.acquire) and waited < 5000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const finished = op.done.load(.acquire);
    if (!finished) endpoint_relay.TestPassPause.release();
    t.join();
    try std.testing.expect(entered);
    try std.testing.expect(connected);
    try std.testing.expect(finished);
    try std.testing.expect(op.err == null);
    try std.testing.expectEqual(@as(u64, 0), dropped);
    var rec_wait: usize = 0;
    while (pair.relay.?.recordedCount() == 0 and rec_wait < 5000) : (rec_wait += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 1), pair.relay.?.recordedCount());
    const rec = pair.relay.?.recordedDatagram(0) orelse return error.TestExpectedRecordedDatagram;
    try std.testing.expectEqual(@as(u16, msg.len), rec.len);
    try std.testing.expectEqualStrings(msg, rec.bytes[0..rec.len]);
}

test "relay-redial: a ping queued behind a slow batch does not cut the session" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-b5/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    // The answer limit for later pings is 3 x the first RTT clamped to
    // 300..400 ms; the idle ping fires 2 s after the last inbound message and
    // the batch's own write limit is also 2 s.
    const ep = try pair.makeEndpoint(0x84, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 2000,
        .initial_pong_timeout_ms = 2000,
        .min_pong_timeout_ms = 300,
        .max_pong_timeout_ms = 400,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    const gen0 = home.currentGeneration();
    try std.testing.expect(home.setSessionSndBufForTest(4096));
    const t0 = std.Io.Clock.now(.awake, io).nanoseconds;
    // Wait until shortly before the idle ping is due, then stall the relay's
    // reader and fill the send buffer so the writer starts a batch that
    // cannot finish until the relay reads again.
    std.Io.sleep(io, .fromMilliseconds(1000), .awake) catch {};
    pair.relay.?.setStall(true);
    defer pair.relay.?.setStall(false);
    const Filler = struct {
        home: *endpoint_relay.HomeRelay,
        dst: key.NodeId,
        fn run(self: *@This()) void {
            var payload: [8192]u8 = undefined;
            @memset(&payload, 0x6d);
            var n: usize = 0;
            while (n < 200) : (n += 1) {
                self.home.relayClient().send(self.dst, &payload) catch break;
            }
        }
    };
    var filler = Filler{ .home = home, .dst = key.SecretKey.fromBytes([_]u8{0x85} ** 32).public() };
    const filler_thread = try std.Thread.spawn(.{}, Filler.run, .{&filler});
    // The idle ping is now queued behind the blocked batch. Hold the batch
    // past the answer limit (the old rule cut the session here), then let the
    // relay read again; the batch is still inside its own 2 s write limit.
    std.Io.sleep(io, .fromMilliseconds(1700), .awake) catch {};
    pair.relay.?.setStall(false);
    filler_thread.join();
    // Wait past the point where an answer limit started at the request would
    // have ended the session, then check it is the same generation.
    std.Io.sleep(io, .fromMilliseconds(700), .awake) catch {};
    const elapsed_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - t0, std.time.ns_per_ms);
    try std.testing.expect(elapsed_ms >= 3300);
    try std.testing.expectEqual(gen0, home.currentGeneration());
    try std.testing.expect(ep.isOnline());
    // The queued probe went out once the batch finished and was answered.
    var ping_wait: usize = 0;
    while (pair.relay.?.clientPingCount() < 2 and ping_wait < 3000) : (ping_wait += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(pair.relay.?.clientPingCount() >= 2);
    var times: [8]i64 = undefined;
    try std.testing.expectEqual(@as(usize, 1), pair.relay.?.acceptedTimes(&times));
}

test "relay-redial: a delayed removal note does not retire a re-added relay" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-s1/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x86, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    const gen0 = home.currentGeneration();
    endpoint_relay.TestRelayRemovedNotifyPause.reset();
    defer endpoint_relay.TestRelayRemovedNotifyPause.reset();
    endpoint_relay.TestRelayRemovedNotifyPause.arm();
    const RemoveRun = struct {
        ep: *Endpoint,
        url: []const u8,
        removed: bool = false,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.removed = self.ep.removeRelay(self.url) catch |e| blk: {
                self.err = e;
                break :blk false;
            };
        }
    };
    var rr = RemoveRun{ .ep = ep, .url = pair.url() };
    const rt = try std.Thread.spawn(.{}, RemoveRun.run, .{&rr});
    var spins: usize = 0;
    while (!endpoint_relay.TestRelayRemovedNotifyPause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const entered = endpoint_relay.TestRelayRemovedNotifyPause.entered();
    // Re-add the same URL and replace the session before the old note lands.
    // Keep the add error instead of returning: the helper thread must be
    // joined on every path (B6).
    var readded = false;
    var add_err: ?anyerror = null;
    if (entered) {
        readded = ep.addRelay(pair.url()) catch |err| blk: {
            add_err = err;
            break :blk false;
        };
    }
    const cut = if (readded) pair.relay.?.cutConnFor(ep.id()) else false;
    var gen1 = gen0;
    if (cut) {
        _ = relayRedialWaitReconnected(io, ep, gen0, 5000);
        gen1 = home.currentGeneration();
    }
    endpoint_relay.TestRelayRemovedNotifyPause.release();
    var waited: usize = 0;
    while (!rr.done.load(.acquire) and waited < 5000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const finished = rr.done.load(.acquire);
    if (!finished) endpoint_relay.TestRelayRemovedNotifyPause.release();
    rt.join();
    if (add_err) |err| return err;
    try std.testing.expect(entered);
    try std.testing.expect(readded);
    try std.testing.expect(cut);
    try std.testing.expect(finished);
    try std.testing.expect(gen1 > gen0);
    // Give a wrongly delivered note time to invalidate the new session.
    std.Io.sleep(io, .fromMilliseconds(200), .awake) catch {};
    try std.testing.expectEqual(gen1, home.currentGeneration());
    try std.testing.expect(ep.isOnline());
    var times: [8]i64 = undefined;
    try std.testing.expectEqual(@as(usize, 2), pair.relay.?.acceptedTimes(&times));
}

test "relay-redial: a removal note for a re-added relay restores its pin from the live session" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-s1-pin/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x8C, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    const gen0 = home.currentGeneration();
    endpoint_relay.TestRelayRemovedNotifyPause.reset();
    defer endpoint_relay.TestRelayRemovedNotifyPause.reset();
    endpoint_relay.TestRelayRemovedNotifyPause.arm();
    const RemoveRun = struct {
        ep: *Endpoint,
        url: []const u8,
        removed: bool = false,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            self.removed = self.ep.removeRelay(self.url) catch |e| blk: {
                self.err = e;
                break :blk false;
            };
        }
    };
    var rr = RemoveRun{ .ep = ep, .url = pair.url() };
    const rt = try std.Thread.spawn(.{}, RemoveRun.run, .{&rr});
    var spins: usize = 0;
    while (!endpoint_relay.TestRelayRemovedNotifyPause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const entered = endpoint_relay.TestRelayRemovedNotifyPause.entered();
    // Re-add the same URL before the removal note lands; the session is not
    // cut and stays alive.
    var readded = false;
    var add_err: ?anyerror = null;
    if (entered) {
        readded = ep.addRelay(pair.url()) catch |err| blk: {
            add_err = err;
            break :blk false;
        };
    }
    endpoint_relay.TestRelayRemovedNotifyPause.release();
    var waited: usize = 0;
    while (!rr.done.load(.acquire) and waited < 5000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const finished = rr.done.load(.acquire);
    if (!finished) endpoint_relay.TestRelayRemovedNotifyPause.release();
    rt.join();
    if (add_err) |err| return err;
    try std.testing.expect(entered);
    try std.testing.expect(readded);
    try std.testing.expect(finished);
    try std.testing.expect(rr.err == null);
    try std.testing.expect(rr.removed);
    // The note set the pin again from the live session (S1/S4): the address
    // names the relay and netReport reports its URL and connected state.
    try std.testing.expectEqual(gen0, home.currentGeneration());
    try std.testing.expect(ep.isOnline());
    {
        var snap = try ep.endpointAddr();
        defer snap.deinit(allocator);
        const relay_url = snap.firstRelayUrl() orelse return error.TestExpectedRelayUrl;
        try std.testing.expectEqualStrings(pair.url(), relay_url.asString());
    }
    const report = try ep.netReport();
    defer report.deinit(allocator);
    try std.testing.expect(report.relay_connected);
    try std.testing.expect(report.relay_url != null);
    try std.testing.expectEqualStrings(pair.url(), report.relay_url.?);
}

test "relay-redial: netReport before the first online copies a current candidate" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const ep = try Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x87} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = "ws://127.0.0.1:9/relay",
        .publish_on_online = false,
    });
    defer ep.deinit();
    // Drop the initial URL (and its pin) and add another: a runtime candidate
    // exists, nothing is pinned, and online() never ran (S4).
    try std.testing.expect(try ep.removeRelay("ws://127.0.0.1:9/relay"));
    try std.testing.expect(try ep.addRelay("ws://127.0.0.1:10/relay"));
    const report = try ep.netReport();
    defer report.deinit(allocator);
    try std.testing.expect(report.relay_url != null);
    try std.testing.expectEqualStrings("ws://127.0.0.1:10/relay", report.relay_url.?);
    try std.testing.expect(!report.relay_connected);
    // Copying the candidate does not pin it.
    const pinned = try ep.homeRelayUrl();
    defer if (pinned) |u| allocator.free(u);
    try std.testing.expect(pinned == null);
}

test "relay-redial: retirement unpublishes the session before it shuts the socket down" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-retire-unpublish/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x7F, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    const home = ep.home_relay.?;
    const gen0 = home.currentGeneration();
    // Park the supervisor at the entry of teardownSession: after the session
    // left `self.session` under `ctl_mu`, before its socket is shut down or
    // closed (S2).
    endpoint_relay.TestRetirePause.reset();
    defer endpoint_relay.TestRetirePause.reset();
    defer endpoint_relay.TestRetirePause.release();
    endpoint_relay.TestRetirePause.arm();
    try std.testing.expect(pair.relay.?.cutConnFor(ep.id()));
    var spins: usize = 0;
    while (!endpoint_relay.TestRetirePause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(endpoint_relay.TestRetirePause.entered());
    // The socket operations a test may use cannot reach the descriptor that
    // is being retired: it is already out of sight under `ctl_mu`.
    try std.testing.expect(!home.setSessionSndBufForTest(4096));
    try std.testing.expect(home.sessionSocketBlockedForTest() == null);
    try std.testing.expect(!home.isUsable());
    endpoint_relay.TestRetirePause.release();
    try std.testing.expect(relayRedialWaitReconnected(io, ep, gen0, 5000));
}

test "relay-redial: invalid timing options are rejected at construction" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Inverted pong bounds would hit clamp's assertion once a round trip is
    // measured.
    try std.testing.expectError(error.InvalidRelayRedialTiming, Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x88} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = "ws://127.0.0.1:9/relay",
        .publish_on_online = false,
        .relay_redial = .{ .min_pong_timeout_ms = 6000, .max_pong_timeout_ms = 5000 },
    }));
    // A millisecond value whose nanosecond conversion would trap.
    try std.testing.expectError(error.InvalidRelayRedialTiming, Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x89} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = "ws://127.0.0.1:9/relay",
        .publish_on_online = false,
        .relay_redial = .{ .idle_ping_ms = std.math.maxInt(u64) / 2 },
    }));
    // Inverted backoff bounds would make the pause base exceed its maximum.
    try std.testing.expectError(error.InvalidRelayRedialTiming, Endpoint.init(allocator, io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x8A} ** 32),
        .alpns = &.{default_alpn},
        .relay_mode = .custom,
        .home_relay_url = "ws://127.0.0.1:9/relay",
        .publish_on_online = false,
        .relay_redial = .{ .backoff_base_ms = 2000, .backoff_max_ms = 1000 },
    }));
}

test "relay-redial: the largest accepted idle ping does not overflow the supervisor wait" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-s6-max/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    // The largest millisecond value whose nanosecond conversion fits: the
    // supervisor's connected wait adds it to "now" (S6, saturating addition).
    const limit_ms: u64 = @intCast(@divTrunc(std.math.maxInt(i64), std.time.ns_per_ms));
    const ep = try pair.makeEndpoint(0x8E, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = limit_ms,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    // Let the supervisor run its connected wait with the saturated cap.
    std.Io.sleep(io, .fromMilliseconds(50), .awake) catch {};
    try std.testing.expect(ep.isOnline());
}

test "relay-redial: the writer answers a relay WebSocket Close as its last frame" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "iroh-relay-redial-ws-close/0";
    var pair = RelayRedialPair{ .allocator = allocator, .io = io, .alpn = alpn, .port = 0 };
    defer pair.stop();
    try pair.bind(false);
    const ep = try pair.makeEndpoint(0x8B, .{
        .attempt_timeout_ms = 2000,
        .idle_ping_ms = 60_000,
        .initial_pong_timeout_ms = 2000,
        .backoff_base_ms = 10,
        .backoff_max_ms = 100,
    });
    defer ep.deinit();
    try ep.online();
    try std.testing.expect(relayRedialWaitState(io, ep, .connected, 5000));
    // Hold the supervisor at the entry of retirement so the writer's answer
    // is not raced by the socket shutdown (S3: the answer is opportunistic in
    // production and the reader never waits for it).
    endpoint_relay.TestRetirePause.reset();
    defer endpoint_relay.TestRetirePause.reset();
    defer endpoint_relay.TestRetirePause.release();
    endpoint_relay.TestRetirePause.arm();
    const close_payload = "\x03\xe8bye";
    try std.testing.expect(pair.relay.?.sendWsClose(close_payload));
    var spins: usize = 0;
    while (!endpoint_relay.TestRetirePause.entered() and spins < 5000) : (spins += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    // The reader reported the loss without waiting for a write: the
    // supervisor is already at the retirement entry.
    try std.testing.expect(endpoint_relay.TestRetirePause.entered());
    var buf: [125]u8 = undefined;
    var waited: usize = 0;
    while (pair.relay.?.wsClose(&buf) == null and waited < 3000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    const n = pair.relay.?.wsClose(&buf) orelse return error.TestNoCloseReply;
    try std.testing.expectEqualStrings(close_payload, buf[0..n]);
    endpoint_relay.TestRetirePause.release();
}

test "net-faults: connectById offers only the requested protocol, not the whole configured list" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const primary: [:0]const u8 = "net-faults/connect-by-id/primary/0";
    const trap: [:0]const u8 = "net-faults/connect-by-id/trap/0";
    // The server prefers `trap` (its list order): it selects `trap` whenever
    // the client offers it. Only a dial that offers the requested protocol
    // alone negotiates `primary`.
    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0x51} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{ trap, primary },
        .accept_unknown_peer = true,
    });
    defer server_ep.deinit();
    const server_id = server_ep.id();

    var lookup = discovery_address_lookup.StaticLookup.init(allocator);
    defer lookup.deinit();
    {
        var ea = try EndpointAddr.fromParts(allocator, server_id, &.{.{ .ip = server_ep.localAddress() }});
        defer ea.deinit(allocator);
        try lookup.setEndpointAddr(ea, null);
    }

    // The client is configured with BOTH protocols; the request is `primary`.
    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = factory.productEngine(),
        .secret_key = key.SecretKey.fromBytes([_]u8{0x52} ** 32),
        .bind_address = .{ .ip4 = .loopback(0) },
        .alpns = &.{ primary, trap },
        .address_lookup_services = &.{lookup.asLookup()},
    });
    defer client_ep.deinit();

    var accept_future = io.async(struct {
        fn run(ep: *Endpoint) !Connection {
            return ep.accept();
        }
    }.run, .{server_ep});

    const conn = try client_ep.connectById(server_id, primary);
    defer conn.closeDefault();
    const server_conn = try accept_future.await(io);
    defer server_conn.closeDefault();

    const negotiated = conn.alpn() orelse return error.TestExpectedAlpn;
    try std.testing.expectEqualStrings(primary, negotiated.slice());
}

test "net-faults: connectByIdWithOpts refuses an unconfigured fallback protocol" {
    const allocator = std.testing.allocator;
    const ep = try Endpoint.init(allocator, std.testing.io, .{
        .secret_key = key.SecretKey.fromBytes([_]u8{0x53} ** 32),
        .alpns = &.{default_alpn},
    });
    defer ep.deinit();
    const remote = key.SecretKey.fromBytes([_]u8{0x54} ** 32).public();
    try std.testing.expectError(error.InvalidAlpn, ep.connectByIdWithOpts(remote, default_alpn, .{
        .alpn_fallback = &.{"net-faults/not-configured/0"},
    }));
}

test "net-faults: connectByIdWithOpts sends early data with a ticket and dials normally without one" {
    if (comptime !(product_flags.has_noq and product_flags.has_zigtls)) return;

    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn_a: [:0]const u8 = "net-faults/connect-by-id/0rtt/0";

    const server_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x55} ** 32),
        .alpns = &.{alpn_a},
        .accept_unknown_peer = true,
        .zero_rtt = true,
    });
    defer server_ep.deinit();

    // Resolution for the dial by ID.
    var lookup = discovery_address_lookup.StaticLookup.init(allocator);
    defer lookup.deinit();
    {
        var ea = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
        defer ea.deinit(allocator);
        try lookup.setEndpointAddr(ea, null);
    }

    // No ticket yet: `enable_0rtt` dials normally (full handshake).
    {
        const fresh_ep = try Endpoint.init(allocator, io, .{
            .engine = .noq,
            .secret_key = key.SecretKey.fromBytes([_]u8{0x56} ** 32),
            .alpns = &.{alpn_a},
            .zero_rtt = true,
            .address_lookup_services = &.{lookup.asLookup()},
        });
        defer fresh_ep.deinit();
        const c0 = try fresh_ep.connectByIdWithOpts(server_ep.id(), alpn_a, .{ .enable_0rtt = true });
        const s0 = try savedTicketPollAccept(server_ep, io);
        try savedTicketExpectAlpn(c0, alpn_a);
        try savedTicketExpectAlpn(s0, alpn_a);
        try std.testing.expect(!c0.inner.impl.entry.?.driver.zero_rtt_offered);
        try std.testing.expect(!c0.inner.impl.entry.?.driver.zeroRttAcceptedClient());
        try std.testing.expect(!s0.inner.impl.entry.?.driver.zeroRttAcceptedServer());
        c0.closeDefault();
        s0.closeDefault();
    }

    // A ticket from an earlier connection: the dial by ID sends early data.
    const client_ep = try Endpoint.init(allocator, io, .{
        .engine = .noq,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x57} ** 32),
        .alpns = &.{alpn_a},
        .zero_rtt = true,
        .address_lookup_services = &.{lookup.asLookup()},
    });
    defer client_ep.deinit();
    var remote = try EndpointAddr.fromParts(allocator, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
    defer remote.deinit(allocator);
    const c1 = try client_ep.connect(remote, alpn_a);
    const s1 = try savedTicketPollAccept(server_ep, io);
    try savedTicketExpectAlpn(c1, alpn_a);
    try savedTicketAwaitTicket(client_ep, server_ep.id(), io);
    c1.closeDefault();
    s1.closeDefault();

    const c2 = try client_ep.connectByIdWithOpts(server_ep.id(), alpn_a, .{ .enable_0rtt = true });
    const s2 = try savedTicketPollAccept(server_ep, io);
    try std.testing.expect(c2.inner.impl.entry.?.driver.zero_rtt_offered);
    try std.testing.expect(s2.inner.impl.entry.?.driver.zeroRttAcceptedServer());
    var polls: usize = 0;
    while (!c2.inner.impl.entry.?.driver.zeroRttAcceptedClient() and polls < 2000) : (polls += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(c2.inner.impl.entry.?.driver.zeroRttAcceptedClient());
    // The early connection is bound before the handshake completes, so its
    // wrapper ALPN snapshot is null; the negotiated protocol is read off the
    // driver (client) and the accepted server connection.
    try std.testing.expectEqualStrings(alpn_a, c2.inner.impl.entry.?.driver.negotiatedProtocol() orelse return error.TestExpectedAlpn);
    try savedTicketExpectAlpn(s2, alpn_a);
    c2.closeDefault();
    s2.closeDefault();
}
