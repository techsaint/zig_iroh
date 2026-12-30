//! Process orchestration: HTTP + UDP/TCP DNS + optional metrics listeners.
//!
//! `Server` points at heap-owned `Shared` state; detached connection handlers
//! retain `Shared` so they cannot outlive stack `Server` storage.

const std = @import("std");
const atomic_u64 = @import("../atomic_u64.zig");
const builtin = @import("builtin");
const root = @import("../root.zig");
const ip_text = @import("x509_validation").ip_text;
const discovery = root.discovery;
const dns_wire = root.dns_wire;
const config_mod = @import("config.zig");
const dns_handler = @import("dns.zig");
const http_mod = @import("http.zig");
const mainline_mod = @import("mainline.zig");
const metrics_mod = @import("metrics.zig");
const store_mod = @import("store.zig");
const tls_mod = @import("tls.zig");
const tls_wrapper = @import("../relay/tls_wrapper.zig");
const udp_cmsg = @import("../transport/udp_cmsg.zig");

const net = std.Io.net;

const udp_idle_timeout: std.Io.Timeout = .{
    .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake },
};

/// How often `run` sweeps the zone store for packets past `packet_max_age_secs`.
const evict_interval_ms: u64 = 1_000;
const handler_drain_poll_ms: u64 = 10;
const handler_drain_max_waits: usize = 500;

pub const Server = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    shared: *Shared,
    config: *config_mod.Config,
    /// Config generation the serve threads read. Points at `config` until a
    /// reload publishes a newer one.
    config_live: *dns_handler.ConfigSource,
    store: *store_mod.ZoneStore,
    metrics: *metrics_mod.Metrics,
    dns: *dns_handler.Handler,
    put_limiter: *http_mod.PutRateLimiter,
    running: std.atomic.Value(bool) = .init(true),
    data_dir_owned: []u8,
    /// In-flight TCP DNS + HTTP(+HTTPS) handler threads (bounded concurrency).
    active_handlers: *std.atomic.Value(u32),
    /// Optional PEM material for the live HTTPS listener (self_signed/manual).
    tls_cert_path: ?[]const u8 = null,
    tls_key_path: ?[]const u8 = null,
    /// Background mainline DHT resolver; null when mainline is disabled.
    mainline_resolver: ?*mainline_mod.BackgroundResolver = null,
    /// Filled after `run` binds (for tests / operator introspection).
    bound_http_port: std.atomic.Value(u16) = .init(0),
    bound_https_port: std.atomic.Value(u16) = .init(0),
    // Per-instance fault injection, absent from non-test builds.
    first_receive_error: if (builtin.is_test) ?net.Socket.ReceiveTimeoutError else void = if (builtin.is_test) null else {},
    first_dns_port: if (builtin.is_test) u16 else void = if (builtin.is_test) 0 else {},
    bound_dns_port: std.atomic.Value(u16) = .init(0),
    bound_metrics_port: std.atomic.Value(u16) = .init(0),
    /// Bumped by each completed reload so a test can wait for one to land.
    reload_generation: std.atomic.Value(u32) = .init(0),
    /// Config generations published by `reloadFromFile`, newest last.
    generations: *std.ArrayList(*Generation),

    /// One reloaded config plus the arena holding its strings. Kept alive after
    /// it is superseded because an in-flight request may still be reading it;
    /// released in `deinit`, once the serve threads have joined.
    pub const Generation = struct {
        arena: std.heap.ArenaAllocator,
        config: config_mod.Config,
    };

    const Shared = struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        config: config_mod.Config,
        config_live: dns_handler.ConfigSource = undefined,
        store: store_mod.ZoneStore,
        metrics: metrics_mod.Metrics = .{},
        dns: dns_handler.Handler = undefined,
        put_limiter: http_mod.PutRateLimiter = .{},
        data_dir_owned: []u8,
        active_handlers: std.atomic.Value(u32) = .init(0),
        tls_cert_path: ?[]const u8 = null,
        tls_key_path: ?[]const u8 = null,
        mainline_resolver: ?*mainline_mod.BackgroundResolver = null,
        generations: std.ArrayList(*Generation) = .empty,
        refs: std.atomic.Value(u32) = .init(1),

        fn create(allocator: std.mem.Allocator, io: std.Io, config: config_mod.Config) !*Shared {
            const shared = try allocator.create(Shared);
            errdefer allocator.destroy(shared);

            const data_dir = try config_mod.resolveDataDir(allocator, &config);
            errdefer allocator.free(data_dir);

            var store = try store_mod.ZoneStore.init(allocator, io, data_dir);
            errdefer store.deinit();

            shared.* = .{
                .allocator = allocator,
                .io = io,
                .config = config,
                .store = store,
                .data_dir_owned = data_dir,
                .put_limiter = .{ .limit_per_window = .init(config.pkarr_put_rate_limit) },
            };
            shared.config_live = .init(&shared.config);
            shared.store.metrics = &shared.metrics;
            shared.store.max_age_secs = .init(config.packet_max_age_secs);
            shared.dns = .{
                .allocator = allocator,
                .config = &shared.config,
                .store = &shared.store,
                .metrics = &shared.metrics,
                .config_source = &shared.config_live,
                .mainline_resolver = null,
            };
            // Shared OWNS the resolver when mainline is enabled at init (a
            // SIGHUP reload only gates the answer path; existence stays an
            // init-time decision, as before). Freed in release, so a detached
            // handler retaining Shared also keeps the resolver alive.
            if (config.mainline_enabled) {
                const resolver = try allocator.create(mainline_mod.BackgroundResolver);
                resolver.* = mainline_mod.BackgroundResolver.init(allocator, io, &shared.store, &shared.metrics);
                shared.mainline_resolver = resolver;
                shared.dns.mainline_resolver = resolver;
            }
            return shared;
        }

        fn retain(self: *Shared) *Shared {
            _ = self.refs.fetchAdd(1, .acq_rel);
            return self;
        }

        fn release(self: *Shared) void {
            const prev = self.refs.fetchSub(1, .acq_rel);
            std.debug.assert(prev > 0);
            if (prev != 1) return;

            // Free the Shared-owned resolver before the store it borrows, and
            // only here: the last handler released, so no late `answer` can
            // still reach `request`.
            if (self.mainline_resolver) |resolver| {
                resolver.deinit();
                self.allocator.destroy(resolver);
            }
            self.store.deinit();
            // Safe here and only here: either run drained every handler, or late
            // detached handlers retained this Shared block and are now done.
            for (self.generations.items) |gen| {
                gen.arena.deinit();
                self.allocator.destroy(gen);
            }
            self.generations.deinit(self.allocator);
            // The PEM path strings are Shared-owned copies taken by
            // `Server.setTlsMaterial`: freed here, only after the last
            // detached handler released, so a handler that reads them in
            // `handleHttpsStream` stays valid even if it outlives `run()`.
            if (self.tls_cert_path) |p| self.allocator.free(p);
            if (self.tls_key_path) |p| self.allocator.free(p);
            self.allocator.free(self.data_dir_owned);
            self.allocator.destroy(self);
        }
    };

    /// Out-pointer init: pointers inside `dns` target heap-owned Shared storage
    /// so detached handlers cannot outlive stack `Server` storage.
    pub fn init(self: *Server, allocator: std.mem.Allocator, io: std.Io, config: config_mod.Config) !void {
        try config_mod.validate(&config);
        const shared = try Shared.create(allocator, io, config);
        self.* = .{
            .io = io,
            .allocator = allocator,
            .shared = shared,
            .config = &shared.config,
            .config_live = &shared.config_live,
            .store = &shared.store,
            .metrics = &shared.metrics,
            .dns = &shared.dns,
            .put_limiter = &shared.put_limiter,
            .data_dir_owned = shared.data_dir_owned,
            .active_handlers = &shared.active_handlers,
            .mainline_resolver = shared.mainline_resolver,
            .generations = &shared.generations,
        };
    }

    /// Attach PEM paths for the HTTPS accept loop (self_signed / manual).
    /// `Shared` takes its own copies and frees them when the last handler
    /// releases, so detached handlers that read `shared.tls_cert_path` /
    /// `shared.tls_key_path` stay valid even if they outlive `run()` and the
    /// caller's `Activated` buffers. Callers may release the passed slices
    /// once this returns.
    pub fn setTlsMaterial(self: *Server, cert_path: []const u8, key_path: []const u8) !void {
        const cert_copy = try self.shared.allocator.dupe(u8, cert_path);
        errdefer self.shared.allocator.free(cert_copy);
        const key_copy = try self.shared.allocator.dupe(u8, key_path);
        if (self.shared.tls_cert_path) |old| self.shared.allocator.free(old);
        if (self.shared.tls_key_path) |old| self.shared.allocator.free(old);
        self.shared.tls_cert_path = cert_copy;
        self.shared.tls_key_path = key_copy;
        self.tls_cert_path = cert_copy;
        self.tls_key_path = key_copy;
    }

    /// Adopt the reloadable fields of `path` into a new config generation.
    ///
    /// Publishing is one atomic pointer store, so a concurrent request sees
    /// either the whole old generation or the whole new one — never a half-updated
    /// struct. The superseded generation is retired rather than freed for the same
    /// reason; `deinit` releases them all. Fails without changing anything if the
    /// file is unparseable or invalid.
    pub fn reloadFromFile(self: *Server, path: []const u8) !void {
        const gen = try self.allocator.create(Generation);
        errdefer self.allocator.destroy(gen);
        gen.* = .{ .arena = .init(self.allocator), .config = undefined };
        errdefer gen.arena.deinit();

        const fields = try config_mod.reloadableFromFile(gen.arena.allocator(), self.io, path);
        gen.config = self.config_live.load(.acquire).*;
        config_mod.applyReloadable(&gen.config, fields);

        try self.generations.append(self.allocator, gen);
        self.config_live.store(&gen.config, .release);

        // Both live outside the config struct, so retune them explicitly.
        self.put_limiter.limit_per_window.store(gen.config.pkarr_put_rate_limit, .monotonic);
        self.store.max_age_secs.store(gen.config.packet_max_age_secs, .monotonic);
        _ = self.reload_generation.fetchAdd(1, .release);
    }

    pub fn deinit(self: *Server) void {
        self.shared.release();
    }

    pub fn initiateShutdown(self: *Server) void {
        self.running.store(false, .release);
    }

    const DnsSockets = struct { udp: net.Socket, tcp: net.Server };

    fn bindDns(self: *Server, addr: net.IpAddress) !DnsSockets {
        // UDP and TCP have independent ephemeral port spaces. Only a TCP
        // collision on a kernel-chosen port permits choosing another number.
        const attempts: usize = if (addr.getPort() == 0) 8 else 1;
        for (0..attempts) |i| {
            var candidate = addr;
            if (builtin.is_test and i == 0 and addr.getPort() == 0) candidate.setPort(self.first_dns_port);
            const udp = try candidate.bind(self.io, .{ .mode = .dgram, .protocol = .udp });
            const tcp = udp.address.listen(self.io, .{ .reuse_address = true }) catch |err| {
                udp.close(self.io);
                if (err == error.AddressInUse and i + 1 < attempts) continue;
                return err;
            };
            return .{ .udp = udp, .tcp = tcp };
        }
        unreachable;
    }

    pub fn run(self: *Server) !void {
        const http_addr = try parseIp(self.config.http_addr orelse return error.NothingToServe);
        var http_listener = try http_addr.listen(self.io, .{ .reuse_address = true });
        defer http_listener.deinit(self.io);
        self.bound_http_port.store(http_listener.socket.address.getPort(), .release);

        var https_listener: ?net.Server = null;
        defer if (https_listener) |*l| l.deinit(self.io);
        if (self.tls_cert_path != null and self.tls_key_path != null) {
            if (self.config.https_addr) |https_s| {
                const https_addr = try parseIp(https_s);
                https_listener = try https_addr.listen(self.io, .{ .reuse_address = true });
                self.bound_https_port.store(https_listener.?.socket.address.getPort(), .release);
            }
        }

        var dns = try self.bindDns(try parseIp(self.config.dns_addr));
        defer dns.udp.close(self.io);
        defer dns.tcp.deinit(self.io);

        var metrics_listener: ?net.Server = null;
        defer if (metrics_listener) |*l| l.deinit(self.io);
        if (!self.config.metrics_disabled) {
            if (self.config.metrics_addr) |addr_s| {
                const maddr = try parseIp(addr_s);
                metrics_listener = try maddr.listen(self.io, .{ .reuse_address = true });
                self.bound_metrics_port.store(metrics_listener.?.socket.address.getPort(), .release);
            }
        }

        var mainline_thread: ?std.Thread = null;
        if (self.mainline_resolver) |resolver| {
            mainline_thread = try std.Thread.spawn(.{}, mainline_mod.BackgroundResolver.run, .{resolver});
        }
        defer if (mainline_thread) |t| {
            if (self.mainline_resolver) |resolver| resolver.initiateShutdown();
            t.join();
        };

        // Any later spawn can fail. Stop and join every started loop before
        // its stack-owned listener goes away. UDP wakes on its receive timeout;
        // closing it concurrently with receiveTimeout would be a BADF race.
        var udp_failure: ?net.Socket.ReceiveTimeoutError = null;
        {
            var threads: [5]std.Thread = undefined;
            var started: usize = 0;
            defer {
                self.initiateShutdown();
                wakeListener(self.io, http_listener);
                if (https_listener) |l| wakeListener(self.io, l);
                wakeListener(self.io, dns.tcp);
                if (metrics_listener) |l| wakeListener(self.io, l);
                for (threads[0..started]) |thread| thread.join();
                _ = drainActiveHandlersBounded(self.io, self.active_handlers, handler_drain_max_waits);
            }
            threads[started] = try std.Thread.spawn(.{}, httpAcceptLoop, .{ self, &http_listener });
            started += 1;
            if (https_listener) |*hl| {
                threads[started] = try std.Thread.spawn(.{}, httpsAcceptLoop, .{ self, hl });
                started += 1;
            }
            threads[started] = try std.Thread.spawn(.{}, dnsUdpLoop, .{ self, dns.udp, &udp_failure });
            started += 1;
            threads[started] = try std.Thread.spawn(.{}, dnsTcpAcceptLoop, .{ self, &dns.tcp });
            started += 1;
            if (metrics_listener) |*ml| {
                threads[started] = try std.Thread.spawn(.{}, metricsAcceptLoop, .{ self, ml });
                started += 1;
            }
            self.bound_dns_port.store(dns.udp.address.getPort(), .release);

            // Supervisor loop: also the eviction tick, so no extra thread is needed.
            var since_evict_ms: u64 = 0;
            while (self.running.load(.acquire)) {
                self.io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
                since_evict_ms += 50;
                if (since_evict_ms >= evict_interval_ms) {
                    since_evict_ms = 0;
                    _ = self.store.evictExpired(store_mod.ZoneStore.nowMicros(self.io));
                }
            }
        }
        // The join above synchronizes the receive thread's result.
        if (udp_failure) |err| return err;
    }

    fn wakeListener(io: std.Io, listener: net.Server) void {
        const stream: net.Stream = .{ .socket = listener.socket };
        stream.shutdown(io, .both) catch {};
    }
};

fn drainActiveHandlersBounded(io: std.Io, active_handlers: *std.atomic.Value(u32), max_waits: usize) bool {
    var waits: usize = 0;
    while (active_handlers.load(.acquire) > 0 and waits < max_waits) : (waits += 1) {
        io.sleep(std.Io.Duration.fromMilliseconds(@intCast(handler_drain_poll_ms)), .awake) catch {};
    }
    return active_handlers.load(.acquire) == 0;
}

fn reserveHandlerSlot(self: *Server) bool {
    const max = self.config.max_concurrent_connections;
    while (self.running.load(.acquire)) {
        const cur = self.active_handlers.load(.acquire);
        if (cur >= max) return false;
        if (self.active_handlers.cmpxchgWeak(cur, cur + 1, .acq_rel, .acquire) == null) return true;
    }
    return false;
}

fn releaseHandlerSlot(shared: *Server.Shared) void {
    _ = shared.active_handlers.fetchSub(1, .acq_rel);
}

fn httpAcceptLoop(self: *Server, listener: *net.Server) void {
    while (self.running.load(.acquire)) {
        var stream = listener.accept(self.io) catch break;
        if (!reserveHandlerSlot(self)) {
            stream.close(self.io);
            continue;
        }
        const shared = self.shared.retain();
        const thread = std.Thread.spawn(.{}, httpConnThread, .{ shared, stream }) catch {
            shared.release();
            releaseHandlerSlot(self.shared);
            stream.close(self.io);
            continue;
        };
        thread.detach();
    }
}

fn httpConnThread(shared: *Server.Shared, stream: net.Stream) void {
    defer shared.release();
    defer releaseHandlerSlot(shared);
    defer stream.close(shared.io);
    handleHttpStream(shared, stream) catch {};
}

fn httpsAcceptLoop(self: *Server, listener: *net.Server) void {
    while (self.running.load(.acquire)) {
        var stream = listener.accept(self.io) catch break;
        if (!reserveHandlerSlot(self)) {
            stream.close(self.io);
            continue;
        }
        const shared = self.shared.retain();
        const thread = std.Thread.spawn(.{}, httpsConnThread, .{ shared, stream }) catch {
            shared.release();
            releaseHandlerSlot(self.shared);
            stream.close(self.io);
            continue;
        };
        thread.detach();
    }
}

fn httpsConnThread(shared: *Server.Shared, stream: net.Stream) void {
    defer shared.release();
    defer releaseHandlerSlot(shared);
    // TlsServer.close owns the TCP stream close.
    handleHttpsStream(shared, stream) catch {
        stream.close(shared.io);
    };
}

const ConnWatchdog = struct {
    stream: *net.Stream,
    io: std.Io,
    timeout_ms: u64,
    timed_out: *std.atomic.Value(bool),
    /// Set when the handler finishes so join does not wait out the full envelope.
    cancel: *std.atomic.Value(bool),
    fn run(wd: *@This()) void {
        // Slice the sleep so a finished handler can cancel without paying the
        // full deadline (otherwise every successful request stalls ~timeout_ms).
        var remaining = wd.timeout_ms;
        while (remaining > 0) {
            if (wd.cancel.load(.acquire)) return;
            const slice: u64 = @min(remaining, 20);
            wd.io.sleep(std.Io.Duration.fromMilliseconds(@intCast(slice)), .awake) catch {};
            remaining -= slice;
        }
        if (wd.cancel.load(.acquire)) return;
        wd.timed_out.store(true, .release);
        wd.stream.shutdown(wd.io, .both) catch {};
    }
};

fn armConnWatchdog(
    stream: *net.Stream,
    io: std.Io,
    timeout_ms: u64,
    timed_out: *std.atomic.Value(bool),
    cancel: *std.atomic.Value(bool),
    watchdog: *ConnWatchdog,
) ?std.Thread {
    if (timeout_ms == 0) return null;
    watchdog.* = .{
        .stream = stream,
        .io = io,
        .timeout_ms = timeout_ms,
        .timed_out = timed_out,
        .cancel = cancel,
    };
    return std.Thread.spawn(.{}, ConnWatchdog.run, .{watchdog}) catch null;
}

fn disarmConnWatchdog(cancel: *std.atomic.Value(bool), wd_thread: ?std.Thread) void {
    cancel.store(true, .release);
    if (wd_thread) |t| t.join();
}

fn handleHttpsStream(shared: *Server.Shared, stream: net.Stream) !void {
    const cert = shared.tls_cert_path orelse return error.SelfSignedListenerNotWired;
    const key = shared.tls_key_path orelse return error.SelfSignedListenerNotWired;

    var timed_out = std.atomic.Value(bool).init(false);
    var cancel = std.atomic.Value(bool).init(false);
    var watchdog_stream = stream;
    var watchdog: ConnWatchdog = undefined;
    const wd_thread = armConnWatchdog(
        &watchdog_stream,
        shared.io,
        shared.config.connection_read_timeout_ms,
        &timed_out,
        &cancel,
        &watchdog,
    );
    defer disarmConnWatchdog(&cancel, wd_thread);

    const tls_srv = tls_wrapper.TlsServer.accept(shared.allocator, shared.io, stream, cert, key) catch {
        if (timed_out.load(.acquire)) return error.ConnectionTimedOut;
        return error.TlsHandshakeFailed;
    };
    defer tls_srv.deinit();

    var http_server = std.http.Server.init(tls_srv.reader(), tls_srv.writer());
    var request = http_server.receiveHead() catch {
        if (timed_out.load(.acquire)) return error.ConnectionTimedOut;
        return error.HttpRequestFailed;
    };

    var ip_buf: [64]u8 = undefined;
    const client_ip = formatClientIp(stream.socket.address, &ip_buf);
    var app: http_mod.App = .{
        .allocator = shared.allocator,
        .io = shared.io,
        .store = &shared.store,
        .dns = &shared.dns,
        .metrics = &shared.metrics,
        .put_limiter = &shared.put_limiter,
        .client_ip = client_ip,
        .rate_limit_mode = shared.config_live.load(.acquire).pkarr_put_rate_limit_mode,
    };
    try http_mod.handleRequest(&app, &request);
    try tls_srv.writer().flush();
}

fn handleHttpStream(shared: *Server.Shared, stream: net.Stream) !void {
    var timed_out = std.atomic.Value(bool).init(false);
    var cancel = std.atomic.Value(bool).init(false);
    var watchdog_stream = stream;
    var watchdog: ConnWatchdog = undefined;
    const wd_thread = armConnWatchdog(
        &watchdog_stream,
        shared.io,
        shared.config.connection_read_timeout_ms,
        &timed_out,
        &cancel,
        &watchdog,
    );
    defer disarmConnWatchdog(&cancel, wd_thread);

    var read_buf: [8192]u8 = undefined;
    var write_buf: [8192]u8 = undefined;
    var stream_reader = stream.reader(shared.io, &read_buf);
    var stream_writer = stream.writer(shared.io, &write_buf);
    var http_server = std.http.Server.init(&stream_reader.interface, &stream_writer.interface);
    var request = http_server.receiveHead() catch {
        if (timed_out.load(.acquire)) return error.ConnectionTimedOut;
        return error.HttpRequestFailed;
    };

    // `accept` fills the socket's address with the PEER's, which is the rate
    // limit key. Host only: a client's source port changes per connection, so
    // keying on it would hand every reconnect a fresh budget.
    var ip_buf: [64]u8 = undefined;
    const client_ip = formatClientIp(stream.socket.address, &ip_buf);

    var app: http_mod.App = .{
        .allocator = shared.allocator,
        .io = shared.io,
        .store = &shared.store,
        .dns = &shared.dns,
        .metrics = &shared.metrics,
        .put_limiter = &shared.put_limiter,
        .client_ip = client_ip,
        .rate_limit_mode = shared.config_live.load(.acquire).pkarr_put_rate_limit_mode,
    };
    try http_mod.handleRequest(&app, &request);
    try stream_writer.interface.flush();
}

/// Textual host part of `address`. `IpAddress.format` appends `:port` (and
/// brackets for v6), so trim that off to get a stable per-client key.
fn formatClientIp(address: net.IpAddress, buf: []u8) []const u8 {
    var w: std.Io.Writer = .fixed(buf);
    w.print("{f}", .{address}) catch return "";
    const text = w.buffered();
    if (text.len != 0 and text[0] == '[') {
        // "[2001:db8::1]:443" → "2001:db8::1"
        if (std.mem.lastIndexOfScalar(u8, text, ']')) |close| return text[1..close];
        return text;
    }
    if (std.mem.lastIndexOfScalar(u8, text, ':')) |colon| return text[0..colon];
    return text;
}

fn dnsUdpLoop(self: *Server, socket: net.Socket, failure: *?net.Socket.ReceiveTimeoutError) void {
    var buf: [2048]u8 = undefined;
    while (self.running.load(.acquire)) {
        const result: net.Socket.ReceiveTimeoutError!net.IncomingMessage = if (builtin.is_test and self.first_receive_error != null) blk: {
            const err = self.first_receive_error.?;
            self.first_receive_error = null;
            break :blk err;
        } else socket.receiveTimeout(self.io, &buf, udp_idle_timeout);
        const recv = result catch |err| switch (err) {
            // Errors attributable to one datagram or a previous peer's ICMP
            // reply do not invalidate the shared unconnected UDP socket.
            error.Timeout, error.MessageOversize, error.PortUnreachable, error.ConnectionResetByPeer => continue,
            else => {
                failure.* = err;
                self.initiateShutdown();
                return;
            },
        };
        _ = self.metrics.dns_requests_udp.fetchAdd(1, .monotonic);
        const resp = self.dns.answer(recv.data) catch {
            _ = self.metrics.dns_query_errors.fetchAdd(1, .monotonic);
            continue;
        };
        defer self.allocator.free(resp);
        var from = recv.from;
        udp_cmsg.sendDatagram(socket.handle, &from, resp, &.{}, false) catch {};
    }
}

fn dnsTcpAcceptLoop(self: *Server, listener: *net.Server) void {
    while (self.running.load(.acquire)) {
        var stream = listener.accept(self.io) catch break;
        if (!reserveHandlerSlot(self)) {
            stream.close(self.io);
            continue;
        }
        const shared = self.shared.retain();
        const thread = std.Thread.spawn(.{}, dnsTcpConnThread, .{ shared, stream }) catch {
            shared.release();
            releaseHandlerSlot(self.shared);
            stream.close(self.io);
            continue;
        };
        thread.detach();
    }
}

fn dnsTcpConnThread(shared: *Server.Shared, stream: net.Stream) void {
    defer shared.release();
    defer releaseHandlerSlot(shared);
    defer stream.close(shared.io);
    handleDnsTcp(shared, stream) catch {
        _ = shared.metrics.dns_query_errors.fetchAdd(1, .monotonic);
    };
}

fn handleDnsTcp(shared: *Server.Shared, stream: net.Stream) !void {
    _ = shared.metrics.dns_requests_tcp.fetchAdd(1, .monotonic);

    var timed_out = std.atomic.Value(bool).init(false);
    var cancel = std.atomic.Value(bool).init(false);
    var watchdog_stream = stream;
    var watchdog: ConnWatchdog = undefined;
    const wd_thread = armConnWatchdog(
        &watchdog_stream,
        shared.io,
        shared.config.connection_read_timeout_ms,
        &timed_out,
        &cancel,
        &watchdog,
    );
    defer disarmConnWatchdog(&cancel, wd_thread);

    var len_buf: [2]u8 = undefined;
    var read_buf: [64]u8 = undefined;
    var reader = stream.reader(shared.io, &read_buf);
    reader.interface.readSliceAll(&len_buf) catch {
        if (timed_out.load(.acquire)) return error.ConnectionTimedOut;
        return error.DnsTcpReadFailed;
    };
    const msg_len = std.mem.readInt(u16, &len_buf, .big);
    if (msg_len == 0 or msg_len > 4096) return error.DnsTcpTooLarge;
    const query = try shared.allocator.alloc(u8, msg_len);
    defer shared.allocator.free(query);
    reader.interface.readSliceAll(query) catch {
        if (timed_out.load(.acquire)) return error.ConnectionTimedOut;
        return error.DnsTcpReadFailed;
    };

    const resp = try shared.dns.answer(query);
    defer shared.allocator.free(resp);
    if (resp.len > 65535) return error.DnsTcpTooLarge;

    var write_buf: [64]u8 = undefined;
    var writer = stream.writer(shared.io, &write_buf);
    var out_len: [2]u8 = undefined;
    std.mem.writeInt(u16, &out_len, @intCast(resp.len), .big);
    try writer.interface.writeAll(&out_len);
    try writer.interface.writeAll(resp);
    try writer.interface.flush();
}

fn metricsAcceptLoop(self: *Server, listener: *net.Server) void {
    while (self.running.load(.acquire)) {
        const stream = listener.accept(self.io) catch break;
        metrics_mod.serveOne(self.io, stream, self.metrics);
    }
}

fn parseIp(addr: []const u8) !net.IpAddress {
    const parts = try config_mod.splitBindAddr(addr);
    return ip_text.parse(parts.host, parts.port);
}

test "Server.init out-pointer keeps handler pointers live" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-srv-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};
    const cfg: config_mod.Config = .{ .data_dir = rel, .metrics_disabled = true };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();
    try std.testing.expect(server.running.load(.acquire));
    // Touch every self-pointer the UAF used to dangle.
    try std.testing.expectEqual(@as(usize, 1), server.dns.config.origins.len);
    try std.testing.expect(server.dns.store == server.store);
    try std.testing.expect(server.dns.metrics == server.metrics);
}

const Serving = struct {
    server: *Server,
    thread: ?std.Thread = null,
    failed: std.atomic.Value(bool) = .init(false),
    failure: anyerror = undefined,

    fn start(self: *Serving, server: *Server) !void {
        self.* = .{ .server = server };
        self.thread = try std.Thread.spawn(.{}, run, .{self});
        const io = server.io;
        const started = std.Io.Clock.Timestamp.now(io, .awake);
        // DNS is published last, after every configured worker has started.
        while (server.bound_dns_port.load(.acquire) == 0) {
            const elapsed = started.durationTo(std.Io.Clock.Timestamp.now(io, .awake));
            if (self.failed.load(.acquire) or elapsed.raw.toMilliseconds() >= test_wait_deadline_ms) {
                try self.finish();
                return error.BindTimeout;
            }
            io.sleep(.fromMilliseconds(test_wait_poll_ms), .awake) catch {};
        }
    }

    fn run(self: *Serving) void {
        self.server.run() catch |err| {
            self.failure = err;
            self.failed.store(true, .release);
        };
    }

    fn finish(self: *Serving) !void {
        const thread = self.thread orelse return;
        self.server.initiateShutdown();
        thread.join();
        self.thread = null;
        if (self.failed.load(.acquire)) return self.failure;
    }

    fn stop(self: *Serving) void {
        self.finish() catch |err| std.log.err("DNS server exited: {s}", .{@errorName(err)});
    }
};

fn collisionListener() !net.Server {
    const io = std.testing.io;
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    while (true) {
        var listener = try addr.listen(io, .{});
        const udp = listener.socket.address.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch |err| {
            listener.deinit(io);
            if (err == error.AddressInUse) continue;
            return err;
        };
        udp.close(io);
        return listener;
    }
}

fn checkDnsCollision(comptime mode: enum { ephemeral, fixed, helper }) !void {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var buf: [64]u8 = undefined;
    var nonce: u64 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const dir = try std.fmt.bufPrint(&buf, "zig-cache/tmp/dns-port-{d}", .{nonce});
    var cfg: config_mod.Config = .{
        .data_dir = dir,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .rr_a = "127.0.0.1",
    };
    var address: [32]u8 = undefined;
    var server: Server = undefined;
    var serving: Serving = undefined;
    {
        var blocker = try collisionListener();
        defer blocker.deinit(io);
        const taken = blocker.socket.address.getPort();
        const fixed = try std.fmt.bufPrint(&address, "127.0.0.1:{d}", .{taken});
        if (mode == .fixed) cfg.dns_addr = fixed;
        if (mode == .helper) cfg.http_addr = fixed;
        try server.init(allocator, io, cfg);
        defer server.deinit();
        switch (mode) {
            .ephemeral => {
                server.first_dns_port = taken;
                try serving.start(&server);
                defer serving.stop();
                const port = server.bound_dns_port.load(.acquire);
                try std.testing.expect(port != taken);
                try waitDnsUdpServing(allocator, io, port, cfg.origins[0]);
                const reply = try dnsOverTcp(allocator, io, port, cfg.origins[0], dns_wire.TYPE_A);
                defer allocator.free(reply);
                try std.testing.expect(ancountOf(reply) > 0);
                return;
            },
            .helper => {
                if (serving.start(&server)) |_| {
                    serving.stop();
                    return error.ExpectedBindFailure;
                } else |err| try std.testing.expectEqual(error.AddressInUse, err);
                return;
            },
            .fixed => {
                try std.testing.expectError(error.AddressInUse, server.run());
                const http: net.IpAddress = .{ .ip4 = .loopback(server.bound_http_port.load(.acquire)) };
                var rebound = try http.listen(io, .{});
                defer rebound.deinit(io);
                const udp = try blocker.socket.address.bind(io, .{ .mode = .dgram, .protocol = .udp });
                udp.close(io);
                try std.testing.expectEqual(0, server.bound_dns_port.load(.acquire));
            },
        }
    }
    try server.init(allocator, io, cfg);
    defer server.deinit();
    try serving.start(&server);
    defer serving.stop();
    try waitDnsUdpServing(allocator, io, server.bound_dns_port.load(.acquire), cfg.origins[0]);
}

test "DNS port: ephemeral collision retries and serves both transports" {
    try checkDnsCollision(.ephemeral);
}

test "DNS port: fixed collision releases sockets for immediate reuse" {
    try checkDnsCollision(.fixed);
}

test "DNS port: helper returns startup error" {
    try checkDnsCollision(.helper);
}

test "DNS port: peer error permits next query; socket failure reaches run" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var nonce: u64 = undefined;
    io.random(std.mem.asBytes(&nonce));
    var buf: [64]u8 = undefined;
    const cfg: config_mod.Config = .{
        .data_dir = try std.fmt.bufPrint(&buf, "zig-cache/tmp/dns-recv-{d}", .{nonce}),
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .rr_a = "127.0.0.1",
    };
    var server: Server = undefined;
    {
        try server.init(allocator, io, cfg);
        defer server.deinit();
        server.first_receive_error = error.PortUnreachable;
        var serving: Serving = undefined;
        try serving.start(&server);
        defer serving.stop();
        try waitDnsUdpServing(allocator, io, server.bound_dns_port.load(.acquire), cfg.origins[0]);
    }
    try server.init(allocator, io, cfg);
    defer server.deinit();
    server.first_receive_error = error.SocketUnconnected;
    try std.testing.expectError(error.SocketUnconnected, server.run());
}

// Permanent UAF guard: construct via out-pointer, SERVE a real UDP + DoH query
// against the returned server, assert answers. Prefer ReleaseSafe
// (`zig build dns-server-serve-gate`).
test "Server serves UDP A and DoH against returned instance" {
    try serveUdpAndDohOnce(std.testing.allocator, std.testing.io);
}

pub fn serveUdpAndDohOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-live-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    // Ephemeral ports (0) — read back from Server.bound_* after start.
    const origin = "irohdns.example.";
    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{origin},
        .rr_a = "127.0.0.1",
        .rr_aaaa = "::1",
        .default_ttl = 60,
        // Loaded-host margin for the HTTP/TCP handler watchdog: this helper
        // does not exercise the read deadline (serveSlowClientGateOnce does),
        // so a handler thread waiting seconds for a core must not be cut off.
        .connection_read_timeout_ms = 30_000,
    };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();

    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const http_port = server.bound_http_port.load(.acquire);
    const dns_port = server.bound_dns_port.load(.acquire);
    if (http_port == 0 or dns_port == 0) return error.BindTimeout;
    try waitDnsUdpServing(allocator, io, dns_port, origin);

    // --- UDP A query ---
    {
        const resp = try dnsOverUdp(allocator, io, dns_port, origin, dns_wire.TYPE_A);
        defer allocator.free(resp);
        try std.testing.expect(resp.len >= 12);
        const flags = std.mem.readInt(u16, resp[2..4], .big);
        try std.testing.expect((flags & 0x8000) != 0); // QR
        try std.testing.expectEqual(@as(u16, 0), flags & 0xf); // NOERROR
        try std.testing.expect(std.mem.readInt(u16, resp[6..8], .big) >= 1); // ancount
    }

    // --- TCP DNS (RFC 1035 length-prefixed) ---
    {
        const query = try buildRawQuery(allocator, "irohdns.example.", 1);
        defer allocator.free(query);
        const dest = try net.IpAddress.parse("127.0.0.1", dns_port);
        var stream = try dest.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var wbuf: [64]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        var len_be: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_be, @intCast(query.len), .big);
        try writer.interface.writeAll(&len_be);
        try writer.interface.writeAll(query);
        try writer.interface.flush();
        var rbuf: [64]u8 = undefined;
        var reader = stream.reader(io, &rbuf);
        var resp_len_be: [2]u8 = undefined;
        try reader.interface.readSliceAll(&resp_len_be);
        const resp_len = std.mem.readInt(u16, &resp_len_be, .big);
        const resp = try allocator.alloc(u8, resp_len);
        defer allocator.free(resp);
        try reader.interface.readSliceAll(resp);
        try std.testing.expect(resp.len >= 12);
        try std.testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, resp[2..4], .big) & 0xf);
    }

    // --- DoH GET /dns-query ---
    {
        const query = try buildRawQuery(allocator, "irohdns.example.", 1);
        defer allocator.free(query);
        var b64_buf: [512]u8 = undefined;
        const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(query.len);
        _ = std.base64.url_safe_no_pad.Encoder.encode(b64_buf[0..enc_len], query);
        const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/dns-query?dns={s}", .{ http_port, b64_buf[0..enc_len] });
        defer allocator.free(url);

        var client: std.http.Client = .{ .allocator = allocator, .io = io };
        defer client.deinit();
        var body_buf: [512]u8 = undefined;
        var body_w: std.Io.Writer = .fixed(&body_buf);
        const result = try client.fetch(.{
            .location = .{ .url = url },
            .method = .GET,
            .response_writer = &body_w,
        });
        try std.testing.expectEqual(.ok, result.status);
        const body = body_w.buffered();
        try std.testing.expect(body.len >= 12);
        const flags = std.mem.readInt(u16, body[2..4], .big);
        try std.testing.expectEqual(@as(u16, 0), flags & 0xf);
    }

    // Safety mode note for emit: this test is also driven under ReleaseSafe via
    // `zig build dns-server-serve-gate`. Debug runs still exercise the serve path.
    _ = builtin.mode;
    try serving.finish();
}

fn buildRawQuery(allocator: std.mem.Allocator, name: []const u8, typ: u16) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try writeU16(&out, allocator, 0x1234);
    try writeU16(&out, allocator, 0x0100);
    try writeU16(&out, allocator, 1);
    try writeU16(&out, allocator, 0);
    try writeU16(&out, allocator, 0);
    try writeU16(&out, allocator, 0);
    try dns_wire.appendName(&out, allocator, name);
    try writeU16(&out, allocator, typ);
    try writeU16(&out, allocator, dns_wire.CLASS_IN);
    return out.toOwnedSlice(allocator);
}

fn writeU16(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u16) !void {
    var buf: [2]u8 = undefined;
    std.mem.writeInt(u16, &buf, value, .big);
    try out.appendSlice(allocator, &buf);
}

// ---------------------------------------------------------------------------
// Hunter gate: the operator-visible surfaces, each driven over a real socket
// against a running `Server`.
//
// Everything below asserts a WIRE-OBSERVABLE outcome (status code, RCODE,
// answer count, response header), never an internal call. Several checks are
// mutation-red by construction — most importantly the tampered-PUT leg, which
// goes green only while `SignedPacket.fromRelayPayload` still verifies the
// signature.
// ---------------------------------------------------------------------------

test "Server refuses AXFR, serves published zones, and rejects forged packets" {
    try serveHunterGatesOnce(std.testing.allocator, std.testing.io);
}

pub fn serveHunterGatesOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-hunter-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    const origin = "irohdns.example.";
    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{origin},
        .rr_a = "127.0.0.1",
        .default_ttl = 60,
        // Loaded-host margin for the HTTP/TCP handler watchdog: this helper
        // does not exercise the read deadline (serveSlowClientGateOnce does),
        // so a handler thread waiting seconds for a core must not be cut off.
        .connection_read_timeout_ms = 30_000,
    };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();

    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const http_port = server.bound_http_port.load(.acquire);
    const dns_port = server.bound_dns_port.load(.acquire);
    if (http_port == 0 or dns_port == 0) return error.BindTimeout;
    try waitDnsUdpServing(allocator, io, dns_port, origin);

    // --- AXFR is REFUSED on both transports ---
    {
        const udp = try dnsOverUdp(allocator, io, dns_port, origin, dns_wire.TYPE_AXFR);
        defer allocator.free(udp);
        try std.testing.expectEqual(@as(u16, dns_wire.RCODE_REFUSED), rcodeOf(udp));

        const tcp = try dnsOverTcp(allocator, io, dns_port, origin, dns_wire.TYPE_AXFR);
        defer allocator.free(tcp);
        try std.testing.expectEqual(@as(u16, dns_wire.RCODE_REFUSED), rcodeOf(tcp));
    }

    // Wall-clock timestamps so the run loop's age-based eviction treats these
    // packets as fresh, exactly as it would a real peer's publish.
    const now_micros = store_mod.ZoneStore.nowMicros(io);

    // --- PUT a valid signed packet, then resolve it by both zone names ---
    const secret = root.SecretKey.fromBytes(.{0x31} ** 32);
    const z32 = secret.public().toZ32();
    {
        var packet = try signedEndpointPacket(allocator, secret, now_micros);
        defer packet.deinit(allocator);

        var put = try pkarrPut(allocator, io, http_port, &z32, packet.relayPayload());
        defer put.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 204), put.status);
        // CORS is on every response, not just the preflight.
        try std.testing.expect(put.header("access-control-allow-origin") != null);

        for ([_][]const u8{ "_iroh.", "" }) |prefix| {
            const qname = try std.fmt.allocPrint(allocator, "{s}{s}.{s}", .{ prefix, &z32, origin });
            defer allocator.free(qname);
            const resp = try dnsOverUdp(allocator, io, dns_port, qname, dns_wire.TYPE_TXT);
            defer allocator.free(resp);
            try std.testing.expectEqual(@as(u16, dns_wire.RCODE_NOERROR), rcodeOf(resp));
            if (ancountOf(resp) == 0) {
                std.debug.print("no answers for {s}\n", .{qname});
                return error.NoPkarrAnswers;
            }
            const values = try dns_wire.parseTxtAnswers(allocator, resp, qname);
            defer {
                for (values) |v| allocator.free(v);
                allocator.free(values);
            }
            try std.testing.expect(values.len >= 1);
        }
    }

    // --- A byte-flipped signature must be rejected, not stored ---
    {
        // Newer than the stored packet, so only the signature can reject it — a
        // stale-timestamp rejection would prove nothing about verification.
        var newer = try signedEndpointPacket(allocator, secret, now_micros + 1_000);
        defer newer.deinit(allocator);
        const forged = try allocator.dupe(u8, newer.relayPayload());
        defer allocator.free(forged);
        // Byte 0 of a relay payload is the first signature byte
        // (signature ++ timestamp ++ packet).
        forged[0] ^= 0x01;

        var put = try pkarrPut(allocator, io, http_port, &z32, forged);
        defer put.deinit(allocator);
        // MUTATION GUARD: drop the verify in `SignedPacket.fromRelayPayload` and
        // this becomes 204, failing here.
        try std.testing.expectEqual(@as(u16, 400), put.status);

        // The originally published packet must still be the one served — the
        // forged PUT must not have replaced it.
        var original = try signedEndpointPacket(allocator, secret, now_micros);
        defer original.deinit(allocator);
        var get = try pkarrGet(allocator, io, http_port, &z32);
        defer get.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), get.status);
        try std.testing.expectEqualSlices(u8, original.relayPayload(), get.body);
    }

    // --- A signed non-TXT zone record is served with the publisher's RDATA ---
    {
        const a_secret = root.SecretKey.fromBytes(.{0x32} ** 32);
        const a_z32 = a_secret.public().toZ32();
        const owner = try std.fmt.allocPrint(allocator, "_iroh.{s}", .{&a_z32});
        defer allocator.free(owner);
        const want_addr = [4]u8{ 203, 0, 113, 7 };
        const zone = try zoneRecordPacket(allocator, owner, dns_wire.TYPE_A, &want_addr);
        defer allocator.free(zone);
        var packet = try discovery.SignedPacket.fromEncodedDnsPacketAt(
            allocator,
            a_secret,
            zone,
            .{ .micros = now_micros },
        );
        defer packet.deinit(allocator);

        var put = try pkarrPut(allocator, io, http_port, &a_z32, packet.relayPayload());
        defer put.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 204), put.status);

        const qname = try std.fmt.allocPrint(allocator, "{s}.{s}", .{ &a_z32, origin });
        defer allocator.free(qname);
        const resp = try dnsOverUdp(allocator, io, dns_port, qname, dns_wire.TYPE_A);
        defer allocator.free(resp);
        try std.testing.expectEqual(@as(u16, dns_wire.RCODE_NOERROR), rcodeOf(resp));
        try std.testing.expectEqual(@as(u16, 1), ancountOf(resp));
        const answers = try dns_handler.parseRawAnswers(allocator, resp);
        defer dns_handler.freeRawAnswers(allocator, answers);
        try std.testing.expectEqualSlices(u8, &want_addr, answers[0].rdata);

        // Same record through JSON DoH.
        const target = try std.fmt.allocPrint(allocator, "/dns-query?name={s}&type=A", .{qname});
        defer allocator.free(target);
        var json = try httpGet(allocator, io, http_port, target, "");
        defer json.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), json.status);
        try std.testing.expectEqualStrings("application/dns-json", json.header("content-type").?);
        try std.testing.expect(std.mem.indexOf(u8, json.body, "\"Status\":0") != null);
        try std.testing.expect(std.mem.indexOf(u8, json.body, "\"data\":\"203.0.113.7\"") != null);
    }

    // --- JSON DoH via the Accept header, for a TXT zone ---
    {
        const qname = try std.fmt.allocPrint(allocator, "_iroh.{s}.{s}", .{ &z32, origin });
        defer allocator.free(qname);
        const target = try std.fmt.allocPrint(allocator, "/dns-query?name={s}&type=TXT", .{qname});
        defer allocator.free(target);
        var json = try httpGet(allocator, io, http_port, target, "accept: application/dns-json\r\n");
        defer json.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), json.status);
        try std.testing.expect(std.mem.indexOf(u8, json.body, "\"Status\":0") != null);
        // A relay= TXT string proves the answer came out of the signed zone.
        try std.testing.expect(std.mem.indexOf(u8, json.body, "relay=") != null);
    }

    // --- Binary DoH still works and is cacheable ---
    {
        var doh = try dohBinary(allocator, io, http_port, origin, dns_wire.TYPE_A);
        defer doh.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), doh.status);
        try std.testing.expectEqualStrings("application/dns-message", doh.header("content-type").?);
        try std.testing.expectEqualStrings("s-maxage=60", doh.header("cache-control").?);
        try std.testing.expectEqual(@as(u16, dns_wire.RCODE_NOERROR), rcodeOf(doh.body));
    }

    // --- CORS preflight ---
    {
        const target = try std.fmt.allocPrint(allocator, "/pkarr/{s}", .{&z32});
        defer allocator.free(target);
        var pre = try httpRequest(allocator, io, http_port, "OPTIONS", target, "origin: https://example.com\r\n", "", null);
        defer pre.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 204), pre.status);
        try std.testing.expectEqualStrings("*", pre.header("access-control-allow-origin").?);
        try std.testing.expectEqualStrings("GET, POST, PUT, OPTIONS", pre.header("access-control-allow-methods").?);
    }

    // --- /healthz reports the build stamp the binary was compiled with ---
    {
        var health = try httpGet(allocator, io, http_port, "/healthz", "");
        defer health.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), health.status);
        const needle = try std.fmt.allocPrint(allocator, "\"git_hash\":\"{s}\"", .{http_mod.GIT_HASH});
        defer allocator.free(needle);
        if (std.mem.indexOf(u8, health.body, needle) == null) {
            std.debug.print("healthz body {s} lacks {s}\n", .{ health.body, needle });
            return error.MissingGitHash;
        }
    }

    // --- SIGHUP-style reload reaches the live serve path ---
    {
        const path = try std.fmt.allocPrint(allocator, "{s}/reload.toml", .{rel});
        defer allocator.free(path);
        try std.Io.Dir.cwd().writeFile(io, .{
            .sub_path = path,
            .data =
            \\pkarr_put_rate_limit = 1
            \\
            \\[dns]
            \\default_ttl = 123
            \\origins = ["irohdns.example."]
            \\rr_a = "127.0.0.1"
            \\
            ,
        });
        try server.reloadFromFile(path);

        // The new TTL is observable in the DoH cache directive.
        var doh = try dohBinary(allocator, io, http_port, origin, dns_wire.TYPE_A);
        defer doh.deinit(allocator);
        try std.testing.expectEqual(@as(u16, 200), doh.status);
        try std.testing.expectEqualStrings("s-maxage=123", doh.header("cache-control").?);
    }

    // --- The reloaded per-IP PUT budget is enforced ---
    {
        var packet = try signedEndpointPacket(allocator, secret, now_micros);
        defer packet.deinit(allocator);
        // Budget is now 1 per second for this client IP; a burst must be clipped.
        var limited: usize = 0;
        for (0..4) |_| {
            var put = try pkarrPut(allocator, io, http_port, &z32, packet.relayPayload());
            defer put.deinit(allocator);
            if (put.status == 429) limited += 1;
        }
        if (limited == 0) return error.RateLimitNotEnforced;
    }

    _ = builtin.mode;
    try serving.finish();
}

/// F1: a stalled TCP DNS client is dropped within the read deadline while a
/// concurrent well-behaved UDP query is still answered promptly.
pub fn serveSlowClientGateOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-slow-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{"irohdns.example."},
        .rr_a = "127.0.0.1",
        .default_ttl = 60,
        .connection_read_timeout_ms = 200,
        .max_concurrent_connections = 16,
    };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();

    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const dns_port = server.bound_dns_port.load(.acquire);
    if (dns_port == 0) return error.BindTimeout;

    const addr = try net.IpAddress.parse("127.0.0.1", dns_port);
    var stall = try addr.connect(io, .{ .mode = .stream });
    defer stall.close(io);

    // Concurrent well-behaved client must still be served promptly.
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    const udp = try dnsOverUdp(allocator, io, dns_port, "irohdns.example.", dns_wire.TYPE_A);
    defer allocator.free(udp);
    try std.testing.expectEqual(@as(u16, dns_wire.RCODE_NOERROR), rcodeOf(udp));
    const well_behaved_ns = started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
    if (well_behaved_ns > 500 * std.time.ns_per_ms) return error.WellBehavedClientStarved;

    // Stalled client (sent nothing) must be dropped within a small multiple of the deadline.
    var read_buf: [8]u8 = undefined;
    var reader = stall.reader(io, &read_buf);
    const stall_started = std.Io.Clock.Timestamp.now(io, .awake);
    const dropped = if (reader.interface.readSliceAll(read_buf[0..1])) |_| false else |_| true;
    const stall_ns = stall_started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
    if (!dropped) return error.SlowClientNotDropped;
    // MUTATION GUARD: remove the connection watchdog → this hangs past ~1s.
    if (stall_ns > 1500 * std.time.ns_per_ms) return error.SlowClientDeadlineMissed;
    if (stall_ns < 50 * std.time.ns_per_ms) return error.SlowClientDroppedTooFast;
    try serving.finish();
}

/// H3 sendback guard: a handler can remain active after the bounded drain
/// without keeping stack `Server` storage alive. The synthetic handler is stuck
/// outside socket read/write and has no watchdog, matching timeout=0 or watchdog
/// spawn failure/null paths.
pub fn serveDetachedHandlerLifetimeGateOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-lifetime-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .connection_read_timeout_ms = 0,
    };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    var server_released = false;
    errdefer if (!server_released) server.deinit();

    var dummy_stream: net.Stream = undefined;
    var timed_out = std.atomic.Value(bool).init(false);
    var cancel = std.atomic.Value(bool).init(false);
    var watchdog: ConnWatchdog = undefined;
    if (armConnWatchdog(&dummy_stream, io, 0, &timed_out, &cancel, &watchdog) != null)
        return error.TimeoutZeroArmedWatchdog;

    const shared = server.shared.retain();
    _ = shared.active_handlers.fetchAdd(1, .acq_rel);

    var release_stuck = std.atomic.Value(bool).init(false);
    var touched_after_deinit = std.atomic.Value(bool).init(false);
    const Ctx = struct {
        shared: *Server.Shared,
        io: std.Io,
        release_stuck: *std.atomic.Value(bool),
        touched_after_deinit: *std.atomic.Value(bool),

        fn run(ctx: *@This()) void {
            defer ctx.shared.release();
            defer releaseHandlerSlot(ctx.shared);
            while (!ctx.release_stuck.load(.acquire)) {
                ctx.io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
            }
            _ = ctx.shared.store.max_age_secs.load(.monotonic);
            if (ctx.shared.data_dir_owned.len != 0) {
                ctx.touched_after_deinit.store(true, .release);
            }
        }
    };
    var ctx: Ctx = .{
        .shared = shared,
        .io = io,
        .release_stuck = &release_stuck,
        .touched_after_deinit = &touched_after_deinit,
    };
    const thread = try std.Thread.spawn(.{}, Ctx.run, .{&ctx});
    var joined = false;
    defer if (!joined) {
        release_stuck.store(true, .release);
        thread.join();
    };

    const started = std.Io.Clock.Timestamp.now(io, .awake);
    if (drainActiveHandlersBounded(io, server.active_handlers, 2)) return error.DetachedHandlerDrainedUnexpectedly;
    const drain_ns = started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
    if (drain_ns > 250 * std.time.ns_per_ms) return error.DetachedHandlerDrainUnbounded;

    server.deinit();
    server_released = true;
    release_stuck.store(true, .release);
    thread.join();
    joined = true;

    if (!touched_after_deinit.load(.acquire)) return error.DetachedHandlerLifetimeNotProven;
}

/// Re-SENDBACK guard: with `mainline_enabled`, a stalled detached handler can
/// still reach the mainline resolver through the real answer path AFTER the
/// main thread's teardown. The resolver is Shared-owned, so it is freed only
/// when the last handler releases — never under a late `answer`. Same shape as
/// the H3 gate above: the synthetic handler is stuck outside socket read/write
/// and outlasts the bounded drain.
pub fn serveMainlineResolverLifetimeGateOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-ml-lifetime-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    const origin = "irohdns.example.";
    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{origin},
        .connection_read_timeout_ms = 0,
        .mainline_enabled = true,
    };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    var server_released = false;
    errdefer if (!server_released) server.deinit();

    // Shared owns the resolver when mainline is enabled at init.
    if (server.mainline_resolver == null) return error.MainlineResolverMissing;
    const enqueued_before = server.metrics.dns_mainline_enqueued.load(.monotonic);

    const shared = server.shared.retain();
    _ = shared.active_handlers.fetchAdd(1, .acq_rel);

    const secret = root.SecretKey.fromBytes(.{0x66} ** 32);
    const z32 = secret.public().toZ32();
    const qname = try std.fmt.allocPrint(allocator, "_iroh.{s}.{s}", .{ &z32, origin });
    defer allocator.free(qname);

    var release_stuck = std.atomic.Value(bool).init(false);
    var enqueued_after = atomic_u64.AtomicU64.init(0);
    const Ctx = struct {
        shared: *Server.Shared,
        allocator: std.mem.Allocator,
        io: std.Io,
        qname: []const u8,
        release_stuck: *std.atomic.Value(bool),
        enqueued_after: *atomic_u64.AtomicU64,

        fn run(ctx: *@This()) void {
            defer ctx.shared.release();
            defer releaseHandlerSlot(ctx.shared);
            while (!ctx.release_stuck.load(.acquire)) {
                ctx.io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
            }
            // The hazard path: a pkarr-miss `answer` enqueues on the mainline
            // resolver. It must still be served after main-thread teardown.
            const query = buildRawQuery(ctx.allocator, ctx.qname, dns_wire.TYPE_TXT) catch return;
            defer ctx.allocator.free(query);
            const resp = ctx.shared.dns.answer(query) catch return;
            defer ctx.allocator.free(resp);
            if (rcodeOf(resp) != dns_wire.RCODE_NXDOMAIN) return;
            ctx.enqueued_after.store(ctx.shared.metrics.dns_mainline_enqueued.load(.monotonic), .release);
        }
    };
    var ctx: Ctx = .{
        .shared = shared,
        .allocator = allocator,
        .io = io,
        .qname = qname,
        .release_stuck = &release_stuck,
        .enqueued_after = &enqueued_after,
    };
    const thread = try std.Thread.spawn(.{}, Ctx.run, .{&ctx});
    var joined = false;
    defer if (!joined) {
        release_stuck.store(true, .release);
        thread.join();
    };

    // Force the bounded-drain miss, then the main thread's teardown ordering:
    // server.deinit() releases the main ref while the handler is still stuck.
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    if (drainActiveHandlersBounded(io, server.active_handlers, 2)) return error.DetachedHandlerDrainedUnexpectedly;
    const drain_ns = started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
    if (drain_ns > 250 * std.time.ns_per_ms) return error.DetachedHandlerDrainUnbounded;

    server.deinit();
    server_released = true;
    release_stuck.store(true, .release);
    thread.join();
    joined = true;

    // The late answer must have been served (NXDOMAIN miss) and must have
    // enqueued exactly once on a LIVE resolver — MUTATION GUARD: free the
    // resolver at server.deinit() and `request` runs on torn-down state.
    if (enqueued_after.load(.acquire) != enqueued_before + 1)
        return error.MainlineResolverLifetimeNotProven;
}

/// F2: Dockerfile EXPOSE ports match the shipped example config binds.
pub fn checkDockerPortCoherence(allocator: std.mem.Allocator, io: std.Io) !void {
    const dockerfile = try std.Io.Dir.cwd().readFileAlloc(io, "deploy/iroh-dns-server/Dockerfile", allocator, .limited(64 * 1024));
    defer allocator.free(dockerfile);
    const example = try std.Io.Dir.cwd().readFileAlloc(io, "dns_server.example.toml", allocator, .limited(64 * 1024));
    defer allocator.free(example);

    // Example binds: dns 5300, http 8080, metrics 9117.
    if (std.mem.indexOf(u8, example, "port = 5300") == null) return error.ExampleDnsPortMissing;
    if (std.mem.indexOf(u8, example, "port = 8080") == null) return error.ExampleHttpPortMissing;
    if (std.mem.indexOf(u8, example, "9117") == null) return error.ExampleMetricsPortMissing;

    // Dockerfile must expose the same container ports (not privileged 53 alone).
    // MUTATION GUARD: revert EXPOSE to 53/udp → this fails.
    if (std.mem.indexOf(u8, dockerfile, "EXPOSE 5300/udp 5300/tcp 8080 9117") == null)
        return error.DockerExposeIncoherent;
    if (std.mem.indexOf(u8, dockerfile, "EXPOSE 53/") != null)
        return error.DockerExposePrivilegedWithoutMap;
}

/// Live HTTPS DoH for self_signed mode (listener composition, not ACME policy).
pub fn serveHttpsSelfSignedGateOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-https-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};
    const cert_cache = try std.fmt.allocPrint(allocator, "{s}/certs", .{rel});
    defer allocator.free(cert_cache);

    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .https_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{"irohdns.example."},
        .rr_a = "127.0.0.1",
        .default_ttl = 60,
        .cert_mode = .self_signed,
        .cert_cache = cert_cache,
        .tls_domains = &.{"localhost"},
        .connection_read_timeout_ms = 5_000,
    };
    const plan = try tls_mod.planFromConfig(&cfg);
    var activated = try tls_mod.activate(allocator, io, plan);
    defer activated.deinit();

    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();
    server.setTlsMaterial(activated.cert_path, activated.key_path) catch |err| {
        std.debug.print("[dns] setTlsMaterial failed: {}\n", .{err});
        return err;
    };

    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const https_port = server.bound_https_port.load(.acquire);
    if (https_port == 0) return error.HttpsBindTimeout;

    // MUTATION GUARD: skip setTlsMaterial → bound_https_port stays 0 / SelfSignedListenerNotWired.
    const query = try buildRawQuery(allocator, "irohdns.example.", dns_wire.TYPE_A);
    defer allocator.free(query);

    const addr = try net.IpAddress.parse("127.0.0.1", https_port);
    const stream = try addr.connect(io, .{ .mode = .stream });
    // Explicit pinned-anchor trust (the self-signed service leaf itself),
    // still verified through the shared X.509 validator; no skip-verify.
    var anchor_bundle: std.crypto.Certificate.Bundle = .empty;
    defer anchor_bundle.deinit(allocator);
    anchor_bundle.addCertsFromFilePath(allocator, io, std.Io.Clock.real.now(io), std.Io.Dir.cwd(), activated.cert_path) catch {
        stream.close(io);
        return error.HttpsTrustAnchorLoadFailed;
    };
    const tls_client = tls_wrapper.TlsClient.connectWithTrust(allocator, io, stream, "localhost", &anchor_bundle) catch |err| {
        stream.close(io);
        return err;
    };
    defer tls_client.deinit();

    var req_buf: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "POST /dns-query HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/dns-message\r\ncontent-length: {d}\r\nconnection: close\r\n\r\n", .{query.len});
    try tls_client.writer().writeAll(req);
    try tls_client.writer().writeAll(query);
    try tls_client.writer().flush();

    var resp_buf: [4096]u8 = undefined;
    const n = tls_client.reader().readSliceShort(resp_buf[0..]) catch 0;
    if (n == 0) return error.HttpsNoResponse;
    if (std.mem.indexOf(u8, resp_buf[0..n], "200") == null) return error.HttpsNotOk;
    try serving.finish();
}

/// Hostile chunk size over the REAL HTTPS accept loop
/// (`handleHttpsStream`), then an ordinary HTTPS request. Mirrors
/// `serveHttpsSelfSignedGateOnce`'s fixture; the hostile round must get a
/// typed 400 (not a crash) and the control must still answer 200.
pub fn serveHttpsHttpcrashGateOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-httpscrash-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};
    const cert_cache = try std.fmt.allocPrint(allocator, "{s}/certs", .{rel});
    defer allocator.free(cert_cache);
    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .https_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{"irohdns.example."},
        .rr_a = "127.0.0.1",
        .default_ttl = 60,
        .cert_mode = .self_signed,
        .cert_cache = cert_cache,
        .tls_domains = &.{"localhost"},
        .connection_read_timeout_ms = 5_000,
    };
    const plan = try tls_mod.planFromConfig(&cfg);
    var activated = try tls_mod.activate(allocator, io, plan);
    defer activated.deinit();
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();
    try server.setTlsMaterial(activated.cert_path, activated.key_path);
    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const https_port = server.bound_https_port.load(.acquire);
    if (https_port == 0) return error.HttpsBindTimeout;

    var anchor_bundle: std.crypto.Certificate.Bundle = .empty;
    defer anchor_bundle.deinit(allocator);
    anchor_bundle.addCertsFromFilePath(allocator, io, std.Io.Clock.real.now(io), std.Io.Dir.cwd(), activated.cert_path) catch return error.HttpsTrustAnchorLoadFailed;

    const Round = struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        port: u16,
        anchor: *std.crypto.Certificate.Bundle,
        fn run(self: *@This(), label: []const u8, wire: []const u8) ![]u8 {
            std.debug.print("httpcrash-case https {s}\n", .{label});
            const addr = try net.IpAddress.parse("127.0.0.1", self.port);
            const stream = try addr.connect(self.io, .{ .mode = .stream });
            var tls_client = tls_wrapper.TlsClient.connectWithTrust(self.allocator, self.io, stream, "localhost", self.anchor) catch |err| {
                stream.close(self.io);
                return err;
            };
            defer tls_client.deinit();
            try tls_client.writer().writeAll(wire);
            try tls_client.writer().flush();
            var resp: std.Io.Writer.Allocating = .init(self.allocator);
            errdefer resp.deinit();
            var scratch: [1024]u8 = undefined;
            while (true) {
                const n = tls_client.reader().readSliceShort(&scratch) catch break;
                if (n == 0) break;
                try resp.writer.writeAll(scratch[0..n]);
                if (resp.writer.buffered().len > 64 * 1024) break;
            }
            return resp.toOwnedSlice();
        }
    };
    var round: Round = .{ .allocator = allocator, .io = io, .port = https_port, .anchor = &anchor_bundle };

    const hostile = "POST /dns-query HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/dns-message\r\ntransfer-encoding: chunked\r\nconnection: close\r\n\r\nffffffffffffffff\r\nAB";
    const raw = try round.run("https doh chunk ffffffffffffffff first", hostile);
    defer allocator.free(raw);
    if (!crashStatusIs(raw, 400)) {
        std.debug.print("httpcrash https doh chunk ffffffffffffffff first: expected 400, got {s}\n", .{raw[0..@min(raw.len, 80)]});
        return error.HttpCrashUnexpectedStatus;
    }

    const query = try buildRawQuery(allocator, "irohdns.example.", dns_wire.TYPE_A);
    defer allocator.free(query);
    var req_buf: [512]u8 = undefined;
    const req = try std.fmt.bufPrint(&req_buf, "POST /dns-query HTTP/1.1\r\nhost: localhost\r\ncontent-type: application/dns-message\r\ncontent-length: {d}\r\nconnection: close\r\n\r\n", .{query.len});
    var control_wire: std.ArrayList(u8) = .empty;
    defer control_wire.deinit(allocator);
    try control_wire.appendSlice(allocator, req);
    try control_wire.appendSlice(allocator, query);
    const ok = try round.run("https doh ordinary control after hostile", control_wire.items);
    defer allocator.free(ok);
    if (!crashStatusIs(ok, 200)) {
        std.debug.print("httpcrash https doh ordinary control: expected 200, got {s}\n", .{ok[0..@min(ok.len, 80)]});
        return error.HttpCrashUnexpectedStatus;
    }
    try serving.finish();
}

/// Mainline background resolver fills ZoneStore off the answer path.
pub fn serveMainlineBackgroundGateOnce(allocator: std.mem.Allocator, io: std.Io) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-mlgate-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    const origin = "irohdns.example.";
    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{origin},
        .rr_a = "127.0.0.1",
        .default_ttl = 60,
        .mainline_enabled = true,
    };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();

    const secret = root.SecretKey.fromBytes(.{0x55} ** 32);
    const now = store_mod.ZoneStore.nowMicros(io);
    var packet = try signedEndpointPacket(allocator, secret, now);
    defer packet.deinit(allocator);
    const fixture = try allocator.dupe(u8, packet.relayPayload());
    defer allocator.free(fixture);

    const Ctx = struct {
        payload: []const u8,
        fn lookup(ctx: *anyopaque, alloc: std.mem.Allocator, key: root.PublicKey) mainline_mod.Error![]u8 {
            _ = key;
            const self: *@This() = @ptrCast(@alignCast(ctx));
            return alloc.dupe(u8, self.payload) catch return error.MainlineClientUnavailable;
        }
    };
    var ctx: Ctx = .{ .payload = fixture };
    // Shared created the resolver at init (mainline_enabled); inject the
    // fixture before any query can reach it.
    const resolver = server.mainline_resolver orelse return error.MainlineResolverMissing;
    resolver.setInjectedLookup(@ptrCast(&ctx), Ctx.lookup);

    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const dns_port = server.bound_dns_port.load(.acquire);
    if (dns_port == 0) return error.BindTimeout;
    try waitDnsUdpServing(allocator, io, dns_port, origin);

    const z32 = secret.public().toZ32();
    const qname = try std.fmt.allocPrint(allocator, "_iroh.{s}.{s}", .{ &z32, origin });
    defer allocator.free(qname);

    // Miss → NXDOMAIN (fast path); enqueue happens in background. The readiness
    // probe above proved the loop is live; a reply that is merely delayed stays
    // queued on this socket, so the helper's re-send only fires if the first
    // reply was never delivered (loopback UDP does not drop a one-packet reply
    // into an empty socket buffer), keeping the NXDOMAIN expectation exact.
    const miss = try dnsOverUdp(allocator, io, dns_port, qname, dns_wire.TYPE_TXT);
    defer allocator.free(miss);
    try std.testing.expectEqual(@as(u16, dns_wire.RCODE_NXDOMAIN), rcodeOf(miss));

    // Wait for the background fill on a wall-clock deadline sized for a loaded
    // host (the previous fixed 1 s poll count could expire under starvation).
    const resolved_started = std.Io.Clock.Timestamp.now(io, .awake);
    while (server.metrics.dns_mainline_resolved.load(.monotonic) == 0) {
        const elapsed_ns = resolved_started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
        if (elapsed_ns >= @as(i96, test_wait_deadline_ms) * std.time.ns_per_ms) break;
        io.sleep(std.Io.Duration.fromMilliseconds(test_wait_poll_ms), .awake) catch {};
    }
    // MUTATION GUARD: force MainlineClientUnavailable in injected lookup → resolved stays 0.
    if (server.metrics.dns_mainline_resolved.load(.monotonic) == 0) return error.MainlineNotResolved;

    const hit = try dnsOverUdp(allocator, io, dns_port, qname, dns_wire.TYPE_TXT);
    defer allocator.free(hit);
    try std.testing.expectEqual(@as(u16, dns_wire.RCODE_NOERROR), rcodeOf(hit));
    try serving.finish();
}

/// Drive the shipped `iroh-dns-pkarr` binary against a live server: publish a
/// signed packet, then resolve it back. Exercises the CLI as an operator does —
/// a separate process talking real HTTP — rather than re-testing the in-process
/// library it links. `cli_path` is the built executable.
pub fn serveCliRoundTripOnce(allocator: std.mem.Allocator, io: std.Io, cli_path: []const u8) !void {
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-cli-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    const cert_cache = try std.fmt.allocPrint(allocator, "{s}/certs", .{rel});
    defer allocator.free(cert_cache);
    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .https_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{"irohdns.example."},
        .rr_a = "127.0.0.1",
        .cert_mode = .self_signed,
        .cert_cache = cert_cache,
        .tls_domains = &.{"localhost"},
    };
    const plan = try tls_mod.planFromConfig(&cfg);
    var activated = try tls_mod.activate(allocator, io, plan);
    defer activated.deinit();

    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();
    try server.setTlsMaterial(activated.cert_path, activated.key_path);

    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const https_port = server.bound_https_port.load(.acquire);
    if (https_port == 0) return error.BindTimeout;

    // The production CLI verifies TLS (system roots or --ca-pem); drive it
    // against the live HTTPS server with an explicit fixture anchor.
    const relay_base = try std.fmt.allocPrint(allocator, "https://127.0.0.1:{d}", .{https_port});
    defer allocator.free(relay_base);
    const secret = root.SecretKey.fromBytes(.{0x5c} ** 32);
    const secret_hex = std.fmt.bytesToHex(secret.toBytes(), .lower);
    const z32 = secret.public().toZ32();

    const publish = try runCli(allocator, io, &.{
        cli_path,      "--publish",
        "--relay",     relay_base,
        "--ca-pem",    activated.cert_path,
        "--secret",    &secret_hex,
        "--relay-url", "https://relay.example",
        "--addr",      "127.0.0.1:9042",
    });
    defer allocator.free(publish.output);
    if (publish.code != 0 or std.mem.indexOf(u8, publish.output, "-> 204") == null) {
        std.debug.print("iroh-dns-pkarr --publish exit={d} output:\n{s}\n", .{ publish.code, publish.output });
        return error.CliPublishFailed;
    }

    const resolve = try runCli(allocator, io, &.{
        cli_path, "--resolve", "--relay", relay_base, "--ca-pem", activated.cert_path, "--key", &z32,
    });
    defer allocator.free(resolve.output);
    // The CLI verifies the fetched packet's signature before printing records, so
    // any `relay=` line here is signed data that survived a real round-trip.
    if (resolve.code != 0 or std.mem.indexOf(u8, resolve.output, "relay=https://relay.example/") == null) {
        std.debug.print("iroh-dns-pkarr --resolve exit={d} output:\n{s}\n", .{ resolve.code, resolve.output });
        return error.CliResolveFailed;
    }

    // SR-PU-1: the CLI reads a relay response into a fixed
    // MAX_SIGNED_PACKET_SIZE buffer. The exit code alone cannot prove the cap
    // (an oversize body is never a valid signed packet, so the resolve fails
    // either way) — the failure must come from the bounded body rejection
    // (`BodyTooLarge`), so match it in the captured output.
    {
        var fixture: OversizeRelayFixture = undefined;
        try fixture.start(io, allocator, activated.cert_path, activated.key_path, discovery.MAX_SIGNED_PACKET_SIZE + 1);
        defer fixture.stop(io);

        const bad_base = try std.fmt.allocPrint(allocator, "https://127.0.0.1:{d}", .{fixture.port});
        defer allocator.free(bad_base);
        const oversize = try runCli(allocator, io, &.{
            cli_path, "--resolve", "--relay", bad_base, "--ca-pem", activated.cert_path, "--key", &z32,
        });
        defer allocator.free(oversize.output);
        if (oversize.code == 0) {
            std.debug.print("iroh-dns-pkarr --resolve against oversize relay unexpectedly SUCCEEDED:\n{s}\n", .{oversize.output});
            return error.CliOversizeResponseNotRejected;
        }
        if (std.mem.indexOf(u8, oversize.output, "BodyTooLarge") == null) {
            std.debug.print("iroh-dns-pkarr --resolve against oversize relay failed WITHOUT the bounded-body rejection:\n{s}\n", .{oversize.output});
            return error.CliOversizeNotCapRejection;
        }
    }
    try serving.finish();
}

const CliRun = struct { code: u8, output: []u8 };

/// One-shot HTTP fixture serving a fixed-size body of zero bytes: the "rogue
/// relay" for the SR-PU-1 oversize-response rejection leg.
const OversizeRelayFixture = struct {
    listener: net.Server,
    port: u16,
    thread: std.Thread,
    allocator: std.mem.Allocator,
    cert_path: []const u8,
    key_path: []const u8,

    fn start(
        self: *@This(),
        io: std.Io,
        allocator: std.mem.Allocator,
        cert_path: []const u8,
        key_path: []const u8,
        body_len: usize,
    ) !void {
        const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.listener = try addr.listen(io, .{ .reuse_address = true });
        errdefer self.listener.deinit(io);
        self.port = self.listener.socket.address.getPort();
        self.allocator = allocator;
        self.cert_path = cert_path;
        self.key_path = key_path;
        self.thread = try std.Thread.spawn(.{}, serveOnce, .{ io, self, body_len });
    }

    fn stop(self: *@This(), io: std.Io) void {
        self.thread.join();
        self.listener.deinit(io);
    }

    fn serveOnce(io: std.Io, self: *OversizeRelayFixture, body_len: usize) void {
        const stream = self.listener.accept(io) catch return;
        const srv = root.relay.tls_wrapper.TlsServer.accept(self.allocator, io, stream, self.cert_path, self.key_path) catch {
            stream.close(io);
            return;
        };
        defer srv.deinit();
        const r = srv.reader();
        // Drain the request head (ends at the blank line).
        while (true) {
            const line = r.takeDelimiter('\n') catch return;
            const l = line orelse return;
            if (l.len <= 1) break;
        }
        const out = srv.writer();
        out.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{body_len}) catch return;
        const chunk = [_]u8{0} ** 1024;
        var remaining = body_len;
        while (remaining > 0) {
            const n = @min(remaining, chunk.len);
            // The CLI resets the connection once its bounded buffer rejects
            // the body; a failed write here is the expected shape of a pass.
            out.writeAll(chunk[0..n]) catch return;
            remaining -= n;
        }
        out.flush() catch return;
    }
};

fn runCli(allocator: std.mem.Allocator, io: std.Io, argv: []const []const u8) !CliRun {
    var child = try std.process.spawn(io, .{
        .argv = argv,
        .stdin = .ignore,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    errdefer _ = child.wait(io) catch {};

    var buf: [4096]u8 = undefined;
    var reader = child.stdout.?.reader(io, &buf);
    const out_bytes = try reader.interface.allocRemaining(allocator, .limited(64 * 1024));
    defer allocator.free(out_bytes);
    // stderr carries the error return trace (e.g. the oversize leg's
    // WriteFailed); it is small, so sequential draining cannot deadlock.
    var ebuf: [4096]u8 = undefined;
    var ereader = child.stderr.?.reader(io, &ebuf);
    const err_bytes = try ereader.interface.allocRemaining(allocator, .limited(64 * 1024));
    defer allocator.free(err_bytes);
    const output = try std.mem.concat(allocator, u8, &.{ out_bytes, err_bytes });
    errdefer allocator.free(output);

    const term = try child.wait(io);
    return .{
        .code = switch (term) {
            .exited => |code| code,
            else => 0xff,
        },
        .output = output,
    };
}

fn signedEndpointPacket(
    allocator: std.mem.Allocator,
    secret: root.SecretKey,
    micros: u64,
) !discovery.SignedPacket {
    var endpoint_relay = try root.RelayUrl.parse(allocator, "https://relay.example");
    defer endpoint_relay.deinit(allocator);
    const direct = try net.IpAddress.parse("127.0.0.1", 9042);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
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

/// A one-record DNS reply, shaped like the packets `buildTxtReply` emits so it
/// can be signed into a pkarr zone.
fn zoneRecordPacket(
    allocator: std.mem.Allocator,
    owner: []const u8,
    typ: u16,
    rdata: []const u8,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    try out.appendSlice(allocator, &[_]u8{ 0, 0, 0x80, 0x00, 0, 0, 0, 1, 0, 0, 0, 0 });
    try dns_wire.appendName(&out, allocator, owner);
    try writeU16(&out, allocator, typ);
    try writeU16(&out, allocator, dns_wire.CLASS_IN);
    try writeU32(&out, allocator, discovery.DEFAULT_TTL);
    try writeU16(&out, allocator, @intCast(rdata.len));
    try out.appendSlice(allocator, rdata);
    return out.toOwnedSlice(allocator);
}

fn writeU32(out: *std.ArrayList(u8), allocator: std.mem.Allocator, value: u32) !void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .big);
    try out.appendSlice(allocator, &buf);
}

fn rcodeOf(packet: []const u8) u16 {
    if (packet.len < 12) return 0xffff;
    return std.mem.readInt(u16, packet[2..4], .big) & 0xf;
}

fn ancountOf(packet: []const u8) u16 {
    if (packet.len < 12) return 0;
    return std.mem.readInt(u16, packet[6..8], .big);
}

// Test-side wall-clock budgets for the real-socket serve helpers below. A CI
// host runs several test binaries and compilers on two CPUs, so a server
// thread can wait seconds for a core; a single short receive turns that into a
// spurious timeout. These bound test waits only, never production code.
const test_wait_deadline_ms: u64 = 20_000;
const test_wait_poll_ms: u64 = 10;
const udp_reply_attempt_ms: u64 = 500;

/// Send one DNS query and wait for its reply inside a wall-clock deadline.
/// Every attempt re-sends the query, so a reply lost while the serve thread was
/// starved or still starting is recovered; expiry fails with a named error
/// instead of a bare `error.Timeout` from a single short receive.
fn dnsOverUdpDeadline(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    name: []const u8,
    typ: u16,
    deadline_ms: u64,
    attempt_ms: u64,
) ![]u8 {
    const query = try buildRawQuery(allocator, name, typ);
    defer allocator.free(query);
    const dest = try net.IpAddress.parse("127.0.0.1", port);
    const sock = try (net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer sock.close(io);
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    var buf: [4096]u8 = undefined;
    while (true) {
        try sock.send(io, &dest, query);
        const recv = sock.receiveTimeout(io, &buf, .{
            .duration = .{ .raw = .fromMilliseconds(@intCast(attempt_ms)), .clock = .awake },
        }) catch |err| switch (err) {
            error.Timeout => {
                const elapsed_ns = started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
                if (elapsed_ns >= @as(i96, @intCast(deadline_ms)) * std.time.ns_per_ms)
                    return error.DnsUdpReplyTimeout;
                continue;
            },
            else => return err,
        };
        return allocator.dupe(u8, recv.data);
    }
}

fn dnsOverUdp(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    name: []const u8,
    typ: u16,
) ![]u8 {
    return dnsOverUdpDeadline(allocator, io, port, name, typ, test_wait_deadline_ms, udp_reply_attempt_ms);
}

/// Explicit readiness for the DNS UDP serve loop: `Server.run` publishes
/// `bound_dns_port` after spawning the loop thread, but that thread may not
/// have run yet, so the port alone does not mean the loop is answering. Probe
/// with a query the static zone records answer (no pkarr/mainline side
/// effects) until it replies; a reply lost to a starved host is recovered by
/// the re-send.
fn waitDnsUdpServing(allocator: std.mem.Allocator, io: std.Io, dns_port: u16, origin: []const u8) !void {
    const resp = try dnsOverUdpDeadline(
        allocator,
        io,
        dns_port,
        origin,
        dns_wire.TYPE_A,
        test_wait_deadline_ms,
        udp_reply_attempt_ms,
    );
    defer allocator.free(resp);
    if (rcodeOf(resp) != dns_wire.RCODE_NOERROR) return error.DnsUdpReadinessProbeFailed;
}

fn dnsOverTcp(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    name: []const u8,
    typ: u16,
) ![]u8 {
    const query = try buildRawQuery(allocator, name, typ);
    defer allocator.free(query);
    const dest = try net.IpAddress.parse("127.0.0.1", port);
    var stream = try dest.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var wbuf: [64]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    var len_be: [2]u8 = undefined;
    std.mem.writeInt(u16, &len_be, @intCast(query.len), .big);
    try writer.interface.writeAll(&len_be);
    try writer.interface.writeAll(query);
    try writer.interface.flush();

    var rbuf: [64]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    var resp_len_be: [2]u8 = undefined;
    try reader.interface.readSliceAll(&resp_len_be);
    const resp = try allocator.alloc(u8, std.mem.readInt(u16, &resp_len_be, .big));
    errdefer allocator.free(resp);
    try reader.interface.readSliceAll(resp);
    return resp;
}

/// A parsed HTTP/1.1 response. Header names are compared case-insensitively.
const RawHttpResponse = struct {
    status: u16,
    /// Status line + header block, owned.
    head: []u8,
    /// Body slice into `head`'s backing buffer.
    body: []const u8,
    raw: []u8,

    fn deinit(self: *RawHttpResponse, allocator: std.mem.Allocator) void {
        allocator.free(self.raw);
        self.* = undefined;
    }

    fn header(self: *const RawHttpResponse, name: []const u8) ?[]const u8 {
        var lines = std.mem.splitSequence(u8, self.head, "\r\n");
        _ = lines.next(); // status line
        while (lines.next()) |line| {
            const colon = std.mem.indexOfScalar(u8, line, ':') orelse continue;
            if (!std.ascii.eqlIgnoreCase(std.mem.trim(u8, line[0..colon], " \t"), name)) continue;
            return std.mem.trim(u8, line[colon + 1 ..], " \t");
        }
        return null;
    }
};

/// Speak HTTP/1.1 directly rather than through `std.http.Client`, because
/// `Client.fetch` surfaces only the status — these gates assert on response
/// headers (CORS, cache-control, content-type).
fn httpRequest(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    method: []const u8,
    target: []const u8,
    extra_headers: []const u8,
    body: []const u8,
    content_type: ?[]const u8,
) !RawHttpResponse {
    var request: std.ArrayList(u8) = .empty;
    defer request.deinit(allocator);
    try request.print(allocator, "{s} {s} HTTP/1.1\r\nhost: 127.0.0.1:{d}\r\nconnection: close\r\n", .{ method, target, port });
    if (content_type) |ct| try request.print(allocator, "content-type: {s}\r\n", .{ct});
    try request.print(allocator, "content-length: {d}\r\n", .{body.len});
    try request.appendSlice(allocator, extra_headers);
    try request.appendSlice(allocator, "\r\n");
    try request.appendSlice(allocator, body);

    const dest = try net.IpAddress.parse("127.0.0.1", port);
    var stream = try dest.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var wbuf: [1024]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    try writer.interface.writeAll(request.items);
    try writer.interface.flush();

    var rbuf: [1024]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    var response: std.Io.Writer.Allocating = .init(allocator);
    errdefer response.deinit();
    // `connection: close` means the server closes after responding, so
    // "stream until EOF" is the whole response.
    _ = reader.interface.streamRemaining(&response.writer) catch |err| switch (err) {
        error.ReadFailed => return error.HttpReadFailed,
        error.WriteFailed => return error.OutOfMemory,
    };

    const raw = try response.toOwnedSlice();
    errdefer allocator.free(raw);
    const split = std.mem.indexOf(u8, raw, "\r\n\r\n") orelse return error.MalformedHttpResponse;
    const head = raw[0..split];
    const rest = raw[split + 4 ..];
    // "HTTP/1.1 204 No Content"
    var status_parts = std.mem.splitScalar(u8, head, ' ');
    _ = status_parts.next() orelse return error.MalformedHttpResponse;
    const status_text = status_parts.next() orelse return error.MalformedHttpResponse;
    return .{
        .status = try std.fmt.parseInt(u16, status_text, 10),
        .head = head,
        .body = rest,
        .raw = raw,
    };
}

fn httpGet(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    target: []const u8,
    extra_headers: []const u8,
) !RawHttpResponse {
    return httpRequest(allocator, io, port, "GET", target, extra_headers, "", null);
}

fn pkarrPut(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    z32: []const u8,
    payload: []const u8,
) !RawHttpResponse {
    const target = try std.fmt.allocPrint(allocator, "/pkarr/{s}", .{z32});
    defer allocator.free(target);
    return httpRequest(allocator, io, port, "PUT", target, "", payload, discovery.RELAY_CONTENT_TYPE);
}

fn pkarrGet(allocator: std.mem.Allocator, io: std.Io, port: u16, z32: []const u8) !RawHttpResponse {
    const target = try std.fmt.allocPrint(allocator, "/pkarr/{s}", .{z32});
    defer allocator.free(target);
    return httpGet(allocator, io, port, target, "");
}

// ---------------------------------------------------------------------------
// httpcrash: hostile raw requests against the REAL `Server` accept loop
// (handleHttpStream spawns detached handler threads; a panic in one handler
// thread kills the whole test binary, so each case is named in the log
// before it is sent and bracketed by an ordinary request after it).
// ---------------------------------------------------------------------------

/// Send `bytes` verbatim on a fresh loopback connection and return everything
/// received until EOF, bounded. A watchdog thread shuts the stream down after
/// `timeout_ms` so a handler that blocks reading a cut-off body cannot hang
/// the test; the returned bytes then simply lack the expected status and the
/// following ordinary-request check fails named.
fn crashRawHttpRound(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    label: []const u8,
    bytes: []const u8,
    timeout_ms: u64,
) ![]u8 {
    std.debug.print("httpcrash-case {s}\n", .{label});
    const dest = try net.IpAddress.parse("127.0.0.1", port);
    var stream = try dest.connect(io, .{ .mode = .stream });
    defer stream.close(io);

    const Watchdog = struct {
        stream: *net.Stream,
        io: std.Io,
        timeout_ms: u64,
        cancel: *std.atomic.Value(bool),
        fn run(wd: *@This()) void {
            var remaining = wd.timeout_ms;
            while (remaining > 0) {
                if (wd.cancel.load(.acquire)) return;
                const slice: u64 = @min(remaining, 20);
                wd.io.sleep(std.Io.Duration.fromMilliseconds(@intCast(slice)), .awake) catch {};
                remaining -= slice;
            }
            if (wd.cancel.load(.acquire)) return;
            wd.stream.shutdown(wd.io, .both) catch {};
        }
    };
    var cancel = std.atomic.Value(bool).init(false);
    var wd_stream = stream;
    var watchdog: Watchdog = .{ .stream = &wd_stream, .io = io, .timeout_ms = timeout_ms, .cancel = &cancel };
    const wd_thread = std.Thread.spawn(.{}, Watchdog.run, .{&watchdog}) catch null;
    defer {
        cancel.store(true, .release);
        if (wd_thread) |t| t.join();
    }

    var wbuf: [8192]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    writer.interface.writeAll(bytes) catch return error.HttpWriteFailed;
    writer.interface.flush() catch return error.HttpWriteFailed;
    // Cut-off cases close the write side already: the handler reads EOF.
    stream.shutdown(io, .send) catch {};

    var rbuf: [4096]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    var response: std.Io.Writer.Allocating = .init(allocator);
    errdefer response.deinit();
    var scratch: [1024]u8 = undefined;
    while (true) {
        const n = reader.interface.readSliceShort(&scratch) catch break;
        if (n == 0) break;
        try response.writer.writeAll(scratch[0..n]);
        if (response.writer.buffered().len > 64 * 1024) break;
    }
    return response.toOwnedSlice();
}

/// `HTTP/1.1 <code> ` prefix check for a raw round response.
fn crashStatusIs(raw: []const u8, code: u16) bool {
    var buf: [32]u8 = undefined;
    const head = std.fmt.bufPrint(&buf, "HTTP/1.1 {d} ", .{code}) catch return false;
    return std.mem.startsWith(u8, raw, head);
}

fn crashExpectHealth(allocator: std.mem.Allocator, io: std.Io, port: u16, after: []const u8) !void {
    const raw = try crashRawHttpRound(allocator, io, port, after, "GET /healthz HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n", 10_000);
    defer allocator.free(raw);
    if (!crashStatusIs(raw, 200)) {
        std.debug.print("httpcrash-after {s}: expected 200 healthz, got {s}\n", .{ after, raw[0..@min(raw.len, 80)] });
        return error.HttpCrashServerDead;
    }
}

fn crashExpectOrdinaryPkarr(allocator: std.mem.Allocator, io: std.Io, port: u16, z32: []const u8, after: []const u8) !void {
    var get = try pkarrGet(allocator, io, port, z32);
    defer get.deinit(allocator);
    if (get.status != 200) {
        std.debug.print("httpcrash-after {s}: expected ordinary pkarr GET 200, got {d}\n", .{ after, get.status });
        return error.HttpCrashServerDead;
    }
}

test "httpcrash: DNS server accept loop survives hostile Expect and chunk sizes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const watchdog_mod = @import("../online_test_watchdog.zig");
    var watchdog: watchdog_mod.Watchdog = .{};
    try watchdog.start(io, "httpcrash DNS accept loop");
    defer watchdog.stop();
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const rel = try std.fmt.allocPrint(allocator, "zig-cache/tmp/dns-httpcrash-{d}", .{nonce});
    defer allocator.free(rel);
    defer std.Io.Dir.cwd().deleteTree(io, rel) catch {};

    const origin = "irohdns.example.";
    const cfg: config_mod.Config = .{
        .data_dir = rel,
        .http_addr = "127.0.0.1:0",
        .dns_addr = "127.0.0.1:0",
        .metrics_disabled = true,
        .origins = &.{origin},
        .rr_a = "127.0.0.1",
        .default_ttl = 60,
        // Generous: handler threads may wait seconds for a core on a loaded
        // CI host; cut-off cases are ended by the client's write-side shutdown.
        .connection_read_timeout_ms = 30_000,
        .pkarr_put_rate_limit = 0,
    };
    var server: Server = undefined;
    try Server.init(&server, allocator, io, cfg);
    defer server.deinit();
    var serving: Serving = undefined;
    try serving.start(&server);
    errdefer serving.stop();
    const http_port = server.bound_http_port.load(.acquire);
    if (http_port == 0) return error.BindTimeout;

    // One real signed packet so the ordinary pkarr GET control is meaningful.
    const now_micros = store_mod.ZoneStore.nowMicros(io);
    const secret = root.SecretKey.fromBytes(.{0x41} ** 32);
    const z32 = secret.public().toZ32();
    var packet = try signedEndpointPacket(allocator, secret, now_micros);
    defer packet.deinit(allocator);
    var seeded = try pkarrPut(allocator, io, http_port, &z32, packet.relayPayload());
    defer seeded.deinit(allocator);
    try std.testing.expectEqual(@as(u16, 204), seeded.status);
    try crashExpectOrdinaryPkarr(allocator, io, http_port, &z32, "seed");

    const target = try std.fmt.allocPrint(allocator, "/pkarr/{s}", .{&z32});
    defer allocator.free(target);

    const Case = struct { label: []const u8, bytes: []const u8, expect_first: u16 };
    // Ordinary-check routing: `d:` labels end with a DoH control, `p:` with a
    // pkarr GET control; both always also get a healthz control.
    const doh_cases = [_]Case{
        .{ .label = "dns expect-100-continue small body", .bytes = "POST /dns-query HTTP/1.1\r\nhost: x\r\ncontent-type: application/dns-message\r\nexpect: 100-continue\r\ncontent-length: 2\r\n\r\nAB", .expect_first = 100 },
        .{ .label = "dns expect-other", .bytes = "POST /dns-query HTTP/1.1\r\nhost: x\r\nexpect: banana\r\ncontent-length: 2\r\n\r\nAB", .expect_first = 417 },
    };
    const pkarr_cases = [_]Case{
        .{ .label = "dns pkarr put expect-100-continue well-formed signed chunked", .bytes = "", .expect_first = 100 },
        .{ .label = "dns pkarr put expect-other", .bytes = "", .expect_first = 417 },
        .{ .label = "dns pkarr put chunk ffffffffffffffff first", .bytes = "", .expect_first = 413 },
        .{ .label = "dns pkarr put chunk fffffffffffffffe first", .bytes = "", .expect_first = 413 },
        .{ .label = "dns pkarr put chunk ffffffffffffffff later", .bytes = "", .expect_first = 413 },
        .{ .label = "dns pkarr put cut-off content-length body", .bytes = "", .expect_first = 400 },
        .{ .label = "dns pkarr put content-encoding gzip chunked", .bytes = "", .expect_first = 400 },
        .{ .label = "dns pkarr put duplicate content-length", .bytes = "", .expect_first = 0 },
    };
    const doh_chunk_labels = [_][]const u8{
        "dns doh chunk ffffffffffffffff first",
        "dns doh chunk fffffffffffffffe first",
        "dns doh chunk ffffffffffffffff later",
        "dns doh cut-off chunked body",
        "dns doh cut-off content-length body",
        "dns doh content-encoding gzip content-length",
    };

    for (doh_cases) |c| {
        const raw = try crashRawHttpRound(allocator, io, http_port, c.label, c.bytes, 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, c.expect_first)) {
            std.debug.print("httpcrash {s}: expected first status {d}, got {s}\n", .{ c.label, c.expect_first, raw[0..@min(raw.len, 80)] });
            return error.HttpCrashUnexpectedStatus;
        }
        // For 100-continue the normal answer must follow on the same
        // connection: the 2-byte junk body fails DNS parsing, which the
        // handler answers 500 ("dns error").
        if (c.expect_first == 100 and std.mem.indexOf(u8, raw, "HTTP/1.1 500") == null) {
            std.debug.print("httpcrash {s}: 100 not followed by 500, got {s}\n", .{ c.label, raw[0..@min(raw.len, 120)] });
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, c.label);
    }

    // Chunk-size rounds against POST /dns-query (budget 2048 there). The
    // last two labels are the standalone rounds below (content-length
    // cut-off and content-encoding), so zip only the first four.
    const doh_chunk_bodies = [_][]const u8{
        "ffffffffffffffff\r\nAB",
        "fffffffffffffffe\r\nAB",
        "2\r\nAB\r\nffffffffffffffff\r\nAB",
        "4\r\nWi",
    };
    for (doh_chunk_bodies, doh_chunk_labels[0..doh_chunk_bodies.len]) |body, label| {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        try req.print(allocator, "POST /dns-query HTTP/1.1\r\nhost: x\r\ncontent-type: application/dns-message\r\ntransfer-encoding: chunked\r\n\r\n{s}", .{body});
        const raw = try crashRawHttpRound(allocator, io, http_port, label, req.items, 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, 400)) {
            std.debug.print("httpcrash {s}: expected 400, got {s}\n", .{ label, raw[0..@min(raw.len, 80)] });
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, label);
    }
    {
        const label = doh_chunk_labels[doh_chunk_labels.len - 1];
        const raw = try crashRawHttpRound(allocator, io, http_port, label, "POST /dns-query HTTP/1.1\r\nhost: x\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\nAB", 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, 400)) {
            std.debug.print("httpcrash {s}: expected 400, got {s}\n", .{ label, raw[0..@min(raw.len, 80)] });
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, label);
    }
    {
        const raw = try crashRawHttpRound(allocator, io, http_port, "dns doh cut-off content-length body", "POST /dns-query HTTP/1.1\r\nhost: x\r\ncontent-type: application/dns-message\r\ncontent-length: 10\r\n\r\nAB", 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, 400)) {
            std.debug.print("httpcrash dns doh cut-off content-length body: expected 400, got {s}\n", .{raw[0..@min(raw.len, 80)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, "dns doh cut-off content-length body");
    }
    // Refused before the body is read: the expectation still gets its answer.
    for ([_]struct { label: []const u8, wire: []const u8, first: u16, then: ?[]const u8 }{
        .{ .label = "dns pkarr put bad key expect-other", .first = 417, .then = null, .wire = "PUT /pkarr/nope HTTP/1.1\r\nhost: x\r\nexpect: banana\r\ncontent-length: 2\r\n\r\nAB" },
        .{ .label = "dns pkarr put bad key expect-100-continue", .first = 100, .then = "HTTP/1.1 400", .wire = "PUT /pkarr/nope HTTP/1.1\r\nhost: x\r\nexpect: 100-continue\r\ncontent-length: 2\r\n\r\nAB" },
    }) |c| {
        const raw = try crashRawHttpRound(allocator, io, http_port, c.label, c.wire, 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, c.first) or (c.then != null and std.mem.indexOf(u8, raw, c.then.?) == null)) {
            std.debug.print("httpcrash {s}: got {s}\n", .{ c.label, raw[0..@min(raw.len, 120)] });
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, c.label);
    }
    // Nobody reads these bodies: `100-continue` gets a 100 and then the
    // normal answer, any other value 417, and the server lives on.
    {
        const raw = try crashRawHttpRound(allocator, io, http_port, "dns get healthz expect-100-continue", "GET /healthz HTTP/1.1\r\nhost: x\r\nexpect: 100-continue\r\nconnection: close\r\n\r\n", 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, 100) or std.mem.indexOf(u8, raw, "HTTP/1.1 200") == null) {
            std.debug.print("httpcrash dns get healthz expect-100-continue: expected 100 then 200, got {s}\n", .{raw[0..@min(raw.len, 120)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, "dns get healthz expect-100-continue");
    }
    {
        const raw = try crashRawHttpRound(allocator, io, http_port, "dns get healthz expect-other", "GET /healthz HTTP/1.1\r\nhost: x\r\nexpect: banana\r\nconnection: close\r\n\r\n", 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, 417)) {
            std.debug.print("httpcrash dns get healthz expect-other: expected 417, got {s}\n", .{raw[0..@min(raw.len, 80)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, "dns get healthz expect-other");
    }
    {
        const raw = try crashRawHttpRound(allocator, io, http_port, "dns post unknown-path expect-100-continue", "POST /nope HTTP/1.1\r\nhost: x\r\nexpect: 100-continue\r\ncontent-length: 2\r\nconnection: close\r\n\r\nAB", 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, 100) or std.mem.indexOf(u8, raw, "HTTP/1.1 404") == null) {
            std.debug.print("httpcrash dns post unknown-path expect-100-continue: expected 100 then 404, got {s}\n", .{raw[0..@min(raw.len, 120)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, "dns post unknown-path expect-100-continue");
    }
    {
        const raw = try crashRawHttpRound(allocator, io, http_port, "dns post unknown-path expect-other", "POST /nope HTTP/1.1\r\nhost: x\r\nexpect: banana\r\ncontent-length: 2\r\nconnection: close\r\n\r\nAB", 10_000);
        defer allocator.free(raw);
        if (!crashStatusIs(raw, 417)) {
            std.debug.print("httpcrash dns post unknown-path expect-other: expected 417, got {s}\n", .{raw[0..@min(raw.len, 80)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectHealth(allocator, io, http_port, "dns post unknown-path expect-other");
    }

    // PUT /pkarr rounds: build each request from the valid signed payload.
    const payload = packet.relayPayload();
    for (pkarr_cases, 0..) |c, idx| {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        switch (idx) {
            0 => { // Expect 100-continue, well-formed signed body, chunked.
                try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\nexpect: 100-continue\r\ntransfer-encoding: chunked\r\n\r\n{x}\r\n", .{ target, discovery.RELAY_CONTENT_TYPE, payload.len });
                try req.appendSlice(allocator, payload);
                try req.appendSlice(allocator, "\r\n0\r\n\r\n");
            },
            1 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\nexpect: banana\r\ncontent-length: {d}\r\n\r\n", .{ target, discovery.RELAY_CONTENT_TYPE, payload.len }),
            2 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ntransfer-encoding: chunked\r\n\r\nffffffffffffffff\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
            3 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ntransfer-encoding: chunked\r\n\r\nfffffffffffffffe\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
            4 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ntransfer-encoding: chunked\r\n\r\n2\r\nAB\r\nffffffffffffffff\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
            5 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ncontent-length: {d}\r\n\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE, payload.len }),
            6 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ncontent-encoding: gzip\r\ntransfer-encoding: chunked\r\n\r\n2\r\nAB\r\n0\r\n\r\n", .{ target, discovery.RELAY_CONTENT_TYPE }),
            else => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ncontent-length: 2\r\ncontent-length: 2\r\n\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
        }
        const raw = try crashRawHttpRound(allocator, io, http_port, c.label, req.items, 10_000);
        defer allocator.free(raw);
        if (c.expect_first == 100) {
            if (!crashStatusIs(raw, 100) or std.mem.indexOf(u8, raw, "HTTP/1.1 204") == null) {
                std.debug.print("httpcrash {s}: expected 100 then 204, got {s}\n", .{ c.label, raw[0..@min(raw.len, 120)] });
                return error.HttpCrashUnexpectedStatus;
            }
        } else if (c.expect_first != 0 and !crashStatusIs(raw, c.expect_first)) {
            std.debug.print("httpcrash {s}: expected {d}, got {s}\n", .{ c.label, c.expect_first, raw[0..@min(raw.len, 80)] });
            return error.HttpCrashUnexpectedStatus;
        }
        try crashExpectOrdinaryPkarr(allocator, io, http_port, &z32, c.label);
        try crashExpectHealth(allocator, io, http_port, c.label);
    }

    try serving.finish();
}

test "dns server runtime allocator is reclaiming; cycles leave zero live bytes" {
    const runtime = @import("runtime.zig");

    // Synthetic process.Init: only `arena` and `gpa` are read by select().
    // The arena is backed by the counting allocator too, so an arena's no-op
    // free leaves an observable live-byte count behind.
    var arena_state = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena_state.deinit();
    var counting = runtime.CountingAllocator.init(std.testing.allocator);
    var init: std.process.Init = undefined;
    init.arena = &arena_state;
    init.gpa = counting.allocator();
    const allocs = runtime.select(&init);

    // (a) The selected runtime allocator reclaims freed memory.
    {
        const probe = try allocs.runtime.alloc(u8, 64);
        try std.testing.expect(counting.liveBytes() >= 64);
        allocs.runtime.free(probe);
        try std.testing.expectEqual(@as(isize, 0), counting.liveBytes());
    }

    const io = std.testing.io;

    // (b) Repeated UDP A / TCP DNS / DoH + pkarr PUT/resolve cycles, then
    // mainline-background cycles, all through the selected runtime allocator.
    for (0..2) |_| {
        try serveUdpAndDohOnce(allocs.runtime, io);
        try serveHunterGatesOnce(allocs.runtime, io);
        try std.testing.expectEqual(@as(isize, 0), counting.liveBytes());
    }
    for (0..2) |_| {
        try serveMainlineBackgroundGateOnce(allocs.runtime, io);
        try std.testing.expectEqual(@as(isize, 0), counting.liveBytes());
    }
}

fn dohBinary(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    name: []const u8,
    typ: u16,
) !RawHttpResponse {
    const query = try buildRawQuery(allocator, name, typ);
    defer allocator.free(query);
    var b64: [1024]u8 = undefined;
    const enc_len = std.base64.url_safe_no_pad.Encoder.calcSize(query.len);
    if (enc_len > b64.len) return error.QueryTooLarge;
    _ = std.base64.url_safe_no_pad.Encoder.encode(b64[0..enc_len], query);
    const target = try std.fmt.allocPrint(allocator, "/dns-query?dns={s}", .{b64[0..enc_len]});
    defer allocator.free(target);
    return httpGet(allocator, io, port, target, "");
}

/// Test-local UDP responder that drops the first `drop` datagrams and then
/// answers each datagram with a fixed reply. Models a serve loop that is still
/// warming up (or a reply lost) on a loaded host, without touching production
/// code.
const DropFirstUdpResponder = struct {
    socket: net.Socket,
    port: u16,
    reply: []const u8,
    drop: usize,
    stop: std.atomic.Value(bool) = .init(false),
    thread: ?std.Thread = null,

    fn start(self: *@This(), io: std.Io, reply: []const u8, drop: usize) !void {
        self.* = .{
            .socket = undefined,
            .port = 0,
            .reply = reply,
            .drop = drop,
        };
        self.socket = try (net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram, .protocol = .udp });
        errdefer self.socket.close(io);
        self.port = self.socket.address.getPort();
        self.thread = try std.Thread.spawn(.{}, run, .{ io, self });
    }

    fn run(io: std.Io, self: *@This()) void {
        var buf: [512]u8 = undefined;
        var dropped: usize = 0;
        while (!self.stop.load(.acquire)) {
            const recv = self.socket.receiveTimeout(io, &buf, .{
                .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake },
            }) catch |err| switch (err) {
                error.Timeout => continue,
                else => return,
            };
            if (dropped < self.drop) {
                dropped += 1;
                continue;
            }
            udp_cmsg.sendDatagram(self.socket.handle, &recv.from, self.reply, &.{}, false) catch {};
        }
    }

    /// Stop the responder thread before closing the socket: Debug Io treats a
    /// concurrent close + receiveTimeout as a BADF programmer error.
    fn stopAndClose(self: *@This(), io: std.Io) void {
        self.stop.store(true, .release);
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.socket.close(io);
    }
};

test "dnsOverUdp retries a dropped datagram within its reply deadline" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    // Minimal NOERROR response; dnsOverUdp treats the payload as opaque bytes.
    const reply = [_]u8{ 0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 };
    var responder: DropFirstUdpResponder = undefined;
    try responder.start(io, &reply, 2);
    defer responder.stopAndClose(io);

    // The pre-FR2 helper sends once and waits a single 3 s receive, so the two
    // dropped attempts turn this RED with error.Timeout on the FR1 tip.
    const got = try dnsOverUdp(allocator, io, responder.port, "retry.example.", dns_wire.TYPE_A);
    defer allocator.free(got);
    try std.testing.expectEqualSlices(u8, &reply, got);
}

test "dnsOverUdpDeadline fails named once its wall-clock deadline expires" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    // A responder that drops everything models a serve loop that never answers:
    // the wait must end at the deadline with the named error, not hang.
    const reply = [_]u8{0} ** 12;
    var responder: DropFirstUdpResponder = undefined;
    try responder.start(io, &reply, 1024);
    defer responder.stopAndClose(io);

    try std.testing.expectError(
        error.DnsUdpReplyTimeout,
        dnsOverUdpDeadline(allocator, io, responder.port, "never.example.", dns_wire.TYPE_A, 1_200, 250),
    );
}
