//! Self-hostable pkarr relay resolver over HTTP.

const std = @import("std");
const root = @import("../root.zig");
const discovery = @import("discovery.zig");
const http_body = @import("../http_body.zig");
const tls_wrapper = @import("../relay/tls_wrapper.zig");

const net = std.Io.net;

pub const ServerOptions = struct {
    address: net.IpAddress = .{ .ip4 = .loopback(8080) },
    /// 0 disables the process-local accept-loop limiter.
    max_requests_per_second: usize = 256,
    /// Per-connection read timeout in milliseconds. A watchdog thread shuts
    /// down the stream after this deadline so one idle client cannot block
    /// the serial accept loop indefinitely. 0 disables the watchdog.
    read_timeout_ms: u64 = 10_000,
};

const RateLimiter = struct {
    max_requests: usize,
    window_start_us: ?i64 = null,
    used: usize = 0,

    fn init(max_requests: usize) RateLimiter {
        return .{ .max_requests = max_requests };
    }

    fn allow(self: *RateLimiter, io: std.Io) bool {
        return self.allowAt(std.Io.Clock.Timestamp.now(io, .awake).raw.toMicroseconds());
    }

    fn allowAt(self: *RateLimiter, now_us: i64) bool {
        if (self.max_requests == 0) return true;
        if (self.window_start_us == null or now_us - self.window_start_us.? >= std.time.us_per_s) {
            self.window_start_us = now_us;
            self.used = 0;
        }
        if (self.used >= self.max_requests) return false;
        self.used += 1;
        return true;
    }
};

pub fn serve(io: std.Io, allocator: std.mem.Allocator, options: ServerOptions) !void {
    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();

    var listener = try options.address.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    var limiter = RateLimiter.init(options.max_requests_per_second);
    while (true) {
        var stream = listener.accept(io) catch continue;
        defer stream.close(io);
        handleAcceptedStream(io, allocator, &store, stream, &limiter, options.read_timeout_ms);
    }
}

const ReadWatchdog = struct {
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

fn handleAcceptedStream(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    stream: net.Stream,
    limiter: *RateLimiter,
    read_timeout_ms: u64,
) void {
    if (!limiter.allow(io)) {
        respondRateLimited(io, stream) catch {};
        return;
    }

    var cancel = std.atomic.Value(bool).init(false);
    var wd_stream = stream;
    var watchdog: ReadWatchdog = .{
        .stream = &wd_stream,
        .io = io,
        .timeout_ms = read_timeout_ms,
        .cancel = &cancel,
    };
    const wd_thread: ?std.Thread = if (read_timeout_ms > 0)
        std.Thread.spawn(.{}, ReadWatchdog.run, .{&watchdog}) catch null
    else
        null;
    defer {
        cancel.store(true, .release);
        if (wd_thread) |t| t.join();
    }

    handleStream(io, allocator, store, stream) catch return;
}

fn respondRateLimited(io: std.Io, stream: net.Stream) !void {
    var write_buf: [256]u8 = undefined;
    var writer = stream.writer(io, &write_buf);
    try writer.interface.writeAll(
        "HTTP/1.1 429 Too Many Requests\r\n" ++
            "connection: close\r\n" ++
            "content-length: 20\r\n" ++
            "\r\n" ++
            "rate limit exceeded\n",
    );
    try writer.interface.flush();
}

/// Serve one HTTP/1.1 request from an already-established reader/writer pair
/// (plain TCP, a TLS-wrapped stream, or a test transport).
pub fn handleIo(
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
) !void {
    var http_server = std.http.Server.init(reader, writer);
    var request = try http_server.receiveHead();
    try handleRequest(allocator, store, &request);
    try writer.flush();
}

pub fn handleStream(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    stream: net.Stream,
) !void {
    var read_buf: [8192]u8 = undefined;
    var write_buf: [4096]u8 = undefined;
    var stream_reader = stream.reader(io, &read_buf);
    var stream_writer = stream.writer(io, &write_buf);
    try handleIo(allocator, store, &stream_reader.interface, &stream_writer.interface);
}

/// HTTPS pkarr relay fixture connection: wrap `stream` in TLS with the
/// supplied cert/key (production-path fixtures for non-test callers such as
/// the oracle and patchbay, which cannot use plaintext loopback HTTP),
/// serve exactly one HTTP request, and close the stream on every path.
pub fn handleStreamTls(
    io: std.Io,
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    stream: net.Stream,
    cert_path: []const u8,
    key_path: []const u8,
) void {
    var tls_srv = tls_wrapper.TlsServer.accept(allocator, io, stream, cert_path, key_path) catch {
        stream.close(io);
        return;
    };
    defer tls_srv.deinit();
    handleIo(allocator, store, tls_srv.reader(), tls_srv.writer()) catch {};
}

pub fn handleRequest(
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    request: *std.http.Server.Request,
) !void {
    const path = request.head.target;
    // Once, before any route: `respond` fails on an unsettled expectation.
    if (try http_body.settleExpect(request) == .failed) return;
    if (!std.mem.startsWith(u8, path, "/pkarr/")) {
        try request.respond("not found\n", .{ .status = .not_found, .keep_alive = false });
        return;
    }

    const z32 = path["/pkarr/".len..];
    const public_key = root.PublicKey.fromZ32(z32) catch {
        try request.respond("bad node id\n", .{ .status = .bad_request, .keep_alive = false });
        return;
    };

    switch (request.head.method) {
        .PUT => try handlePut(allocator, store, request, public_key),
        .GET => try handleGet(allocator, store, request, public_key),
        else => try request.respond("method not allowed\n", .{ .status = .method_not_allowed, .keep_alive = false }),
    }
}

fn handlePut(
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    request: *std.http.Server.Request,
    public_key: root.PublicKey,
) !void {
    _ = allocator;
    if (request.head.content_type) |content_type| {
        if (!std.ascii.eqlIgnoreCase(content_type, discovery.RELAY_CONTENT_TYPE)) {
            try request.respond("unsupported media type\n", .{ .status = .unsupported_media_type, .keep_alive = false });
            return;
        }
    }

    // Cap PUT body to the max signed-packet size (
    // unbounded Allocating stream was a memory DoS). Fixed writer rejects
    // oversize without heap growth proportional to attacker input.
    var body_storage: [discovery.MAX_SIGNED_PACKET_SIZE]u8 = undefined;
    var body: std.Io.Writer = .fixed(&body_storage);
    var read_buf: [1024]u8 = undefined;
    http_body.readRequestBody(request, &body, body_storage.len, &read_buf) catch |err| switch (err) {
        error.BodyTooLarge, error.WriteFailed => return request.respond("payload too large\n", .{ .status = .payload_too_large, .keep_alive = false }),
        else => return request.respond("read failed\n", .{ .status = .bad_request, .keep_alive = false }),
    };
    const payload = body.buffered();

    store.putRelayPayload(public_key, payload) catch |err| switch (err) {
        error.OlderPacket => {
            try request.respond("", .{ .status = .no_content, .keep_alive = false });
            return;
        },
        else => {
            try request.respond("bad packet\n", .{ .status = .bad_request, .keep_alive = false });
            return;
        },
    };

    try request.respond("", .{ .status = .no_content, .keep_alive = false });
}

fn handleGet(
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    request: *std.http.Server.Request,
    public_key: root.PublicKey,
) !void {
    const payload = store.getRelayPayload(public_key) catch |err| switch (err) {
        error.MissingPacket => {
            try request.respond("not found\n", .{ .status = .not_found, .keep_alive = false });
            return;
        },
        else => return err,
    };
    defer allocator.free(payload);

    try request.respond(payload, .{
        .status = .ok,
        .keep_alive = false,
        .extra_headers = &.{
            .{ .name = "content-type", .value = discovery.RELAY_CONTENT_TYPE },
        },
    });
}

const TestServerContext = struct {
    io: std.Io,
    allocator: std.mem.Allocator,
    listener: *net.Server,
    store: *discovery.PacketStore,
    count: usize,
};

fn testServeN(ctx: *TestServerContext) !void {
    var limiter = RateLimiter.init(0);
    var i: usize = 0;
    while (i < ctx.count) : (i += 1) {
        var stream = try ctx.listener.accept(ctx.io);
        defer stream.close(ctx.io);
        handleAcceptedStream(ctx.io, ctx.allocator, ctx.store, stream, &limiter, 0);
    }
}

// httpcrash: hostile raw requests against the REAL pkarr accept loop
// (`serve`'s loop body: accept -> handleAcceptedStream, serial; a panic
// kills the whole test binary, so each case is named in the log before it
// is sent and bracketed by an ordinary round-trip after it). The loop here
// mirrors `serve` exactly but takes a stop flag so the thread joins at test
// end instead of leaking into later tests in the same binary.

const CrashServeCtx = struct {
    listener: *net.Server,
    store: *discovery.PacketStore,
    stop: std.atomic.Value(bool) = .init(false),
};

fn crashServeRun(ctx: *CrashServeCtx) void {
    const io = std.testing.io;
    var limiter = RateLimiter.init(0);
    while (!ctx.stop.load(.acquire)) {
        var stream = ctx.listener.accept(io) catch break;
        if (ctx.stop.load(.acquire)) {
            stream.close(io);
            break;
        }
        defer stream.close(io);
        handleAcceptedStream(io, std.testing.allocator, ctx.store, stream, &limiter, 30_000);
    }
}

/// Stop a `crashServeRun` thread: set the flag, then wake `accept` with a
/// self-connect (the loop closes the wake stream and exits), then join.
fn crashServeStop(ctx: *CrashServeCtx, thread: std.Thread) void {
    const io = std.testing.io;
    ctx.stop.store(true, .release);
    if (ctx.listener.socket.address.connect(io, .{ .mode = .stream })) |wake| {
        wake.close(io);
    } else |_| {}
    thread.join();
}

fn crashRawRound(
    allocator: std.mem.Allocator,
    io: std.Io,
    port: u16,
    label: []const u8,
    bytes: []const u8,
    timeout_ms: u64,
) ![]u8 {
    std.debug.print("httpcrash-case pkarr {s}\n", .{label});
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

fn crashPkarrStatusIs(raw: []const u8, code: u16) bool {
    var buf: [32]u8 = undefined;
    const head = std.fmt.bufPrint(&buf, "HTTP/1.1 {d} ", .{code}) catch return false;
    return std.mem.startsWith(u8, raw, head);
}

test "httpcrash: pkarr serve loop survives hostile Expect and chunk sizes" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const watchdog_mod = @import("../online_test_watchdog.zig");
    var watchdog: watchdog_mod.Watchdog = .{};
    try watchdog.start(io, "httpcrash pkarr serve loop");
    defer watchdog.stop();

    var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();

    var ctx: CrashServeCtx = .{ .listener = &listener, .store = &store };
    const serve_thread = try std.Thread.spawn(.{}, crashServeRun, .{&ctx});
    defer crashServeStop(&ctx, serve_thread);

    // Seed one valid packet through the ordinary client path.
    var client: root.https_client.Client = .init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });
    const secret = root.SecretKey.fromBytes(.{0x51} ** 32);
    const direct = try net.IpAddress.parse("127.0.0.1", 7777);
    var endpoint_relay = try root.RelayUrl.parse(allocator, "https://relay.example");
    defer endpoint_relay.deinit(allocator);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
        null,
    );
    defer info.deinit(allocator);
    const relay_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/pkarr", .{port});
    defer allocator.free(relay_url);
    // Wait for the listener by retrying the seed publish briefly.
    var seeded = false;
    for (0..100) |_| {
        discovery.publishPkarrRelay(allocator, &client, relay_url, secret, info, discovery.DEFAULT_TTL, .{ .micros = 200 }) catch |err| {
            if (err == error.ConnectionFailed or err == error.ReadFailed) {
                io.sleep(.fromMilliseconds(20), .awake) catch {};
                continue;
            }
            return err;
        };
        seeded = true;
        break;
    }
    if (!seeded) return error.HttpCrashServerDead;

    const z32 = secret.public().toZ32();
    const target = try std.fmt.allocPrint(allocator, "/pkarr/{s}", .{&z32});
    defer allocator.free(target);
    // Valid payload bytes for the well-formed chunked Expect round.
    var packet = try discovery.SignedPacket.fromEndpointInfoAt(allocator, secret, info, discovery.DEFAULT_TTL, .{ .micros = 300 });
    defer packet.deinit(allocator);
    const payload = packet.relayPayload();

    const ordinary = struct {
        fn check(alloc: std.mem.Allocator, c: *root.https_client.Client, url: []const u8, sec: root.SecretKey, after: []const u8) !void {
            var resolved = discovery.resolvePkarrRelay(alloc, c, url, sec.public()) catch |err| {
                std.debug.print("httpcrash-after pkarr {s}: ordinary resolve failed {s}\n", .{ after, @errorName(err) });
                return error.HttpCrashServerDead;
            };
            resolved.deinit(alloc);
        }
    };

    const Case = struct { label: []const u8, expect_first: u16 };
    const cases = [_]Case{
        .{ .label = "pkarr put expect-100-continue well-formed signed chunked", .expect_first = 100 },
        .{ .label = "pkarr put expect-other", .expect_first = 417 },
        .{ .label = "pkarr put chunk ffffffffffffffff first", .expect_first = 413 },
        .{ .label = "pkarr put chunk fffffffffffffffe first", .expect_first = 413 },
        .{ .label = "pkarr put chunk ffffffffffffffff later", .expect_first = 413 },
        .{ .label = "pkarr put cut-off content-length body", .expect_first = 400 },
        .{ .label = "pkarr put cut-off chunked body", .expect_first = 400 },
        .{ .label = "pkarr put content-encoding gzip chunked", .expect_first = 400 },
        .{ .label = "pkarr put duplicate content-length", .expect_first = 0 },
    };
    for (cases, 0..) |c, idx| {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(allocator);
        switch (idx) {
            0 => {
                try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\nexpect: 100-continue\r\ntransfer-encoding: chunked\r\n\r\n{x}\r\n", .{ target, discovery.RELAY_CONTENT_TYPE, payload.len });
                try req.appendSlice(allocator, payload);
                try req.appendSlice(allocator, "\r\n0\r\n\r\n");
            },
            1 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\nexpect: banana\r\ncontent-length: {d}\r\n\r\n", .{ target, discovery.RELAY_CONTENT_TYPE, payload.len }),
            2 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ntransfer-encoding: chunked\r\n\r\nffffffffffffffff\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
            3 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ntransfer-encoding: chunked\r\n\r\nfffffffffffffffe\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
            4 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ntransfer-encoding: chunked\r\n\r\n2\r\nAB\r\nffffffffffffffff\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
            5 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ncontent-length: {d}\r\n\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE, payload.len }),
            6 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ntransfer-encoding: chunked\r\n\r\n4\r\nWi", .{ target, discovery.RELAY_CONTENT_TYPE }),
            7 => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ncontent-encoding: gzip\r\ntransfer-encoding: chunked\r\n\r\n2\r\nAB\r\n0\r\n\r\n", .{ target, discovery.RELAY_CONTENT_TYPE }),
            else => try req.print(allocator, "PUT {s} HTTP/1.1\r\nhost: x\r\ncontent-type: {s}\r\ncontent-length: 2\r\ncontent-length: 2\r\n\r\nAB", .{ target, discovery.RELAY_CONTENT_TYPE }),
        }
        const raw = try crashRawRound(allocator, io, port, c.label, req.items, 10_000);
        defer allocator.free(raw);
        if (c.expect_first == 100) {
            if (!crashPkarrStatusIs(raw, 100) or std.mem.indexOf(u8, raw, "HTTP/1.1 204") == null) {
                std.debug.print("httpcrash pkarr {s}: expected 100 then 204, got {s}\n", .{ c.label, raw[0..@min(raw.len, 120)] });
                return error.HttpCrashUnexpectedStatus;
            }
        } else if (c.expect_first != 0 and !crashPkarrStatusIs(raw, c.expect_first)) {
            std.debug.print("httpcrash pkarr {s}: expected {d}, got {s}\n", .{ c.label, c.expect_first, raw[0..@min(raw.len, 80)] });
            return error.HttpCrashUnexpectedStatus;
        }
        // Ordinary round-trip after every hostile message.
        try ordinary.check(allocator, &client, relay_url, secret, c.label);
    }
    // Refused before the body is read: the expectation still gets its answer.
    for ([_]struct { label: []const u8, wire: []const u8, first: u16, then: ?[]const u8 }{
        .{ .label = "pkarr put bad key expect-other", .first = 417, .then = null, .wire = "PUT /pkarr/nope HTTP/1.1\r\nhost: x\r\nexpect: banana\r\ncontent-length: 2\r\n\r\nAB" },
        .{ .label = "pkarr put bad key expect-100-continue", .first = 100, .then = "HTTP/1.1 400", .wire = "PUT /pkarr/nope HTTP/1.1\r\nhost: x\r\nexpect: 100-continue\r\ncontent-length: 2\r\n\r\nAB" },
    }) |c| {
        const raw = try crashRawRound(allocator, io, port, c.label, c.wire, 10_000);
        defer allocator.free(raw);
        if (!crashPkarrStatusIs(raw, c.first) or (c.then != null and std.mem.indexOf(u8, raw, c.then.?) == null)) {
            std.debug.print("httpcrash {s}: got {s}\n", .{ c.label, raw[0..@min(raw.len, 120)] });
            return error.HttpCrashUnexpectedStatus;
        }
        try ordinary.check(allocator, &client, relay_url, secret, c.label);
    }
    // GET and an unknown path, whose bodies nobody reads.
    {
        const wire = try std.fmt.allocPrint(allocator, "GET {s} HTTP/1.1\r\nhost: x\r\nexpect: 100-continue\r\nconnection: close\r\n\r\n", .{target});
        defer allocator.free(wire);
        const raw = try crashRawRound(allocator, io, port, "pkarr get expect-100-continue", wire, 10_000);
        defer allocator.free(raw);
        if (!crashPkarrStatusIs(raw, 100) or std.mem.indexOf(u8, raw, "HTTP/1.1 200") == null) {
            std.debug.print("httpcrash pkarr get expect-100-continue: expected 100 then 200, got {s}\n", .{raw[0..@min(raw.len, 120)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try ordinary.check(allocator, &client, relay_url, secret, "pkarr get expect-100-continue");
    }
    {
        const wire = try std.fmt.allocPrint(allocator, "GET {s} HTTP/1.1\r\nhost: x\r\nexpect: banana\r\nconnection: close\r\n\r\n", .{target});
        defer allocator.free(wire);
        const raw = try crashRawRound(allocator, io, port, "pkarr get expect-other", wire, 10_000);
        defer allocator.free(raw);
        if (!crashPkarrStatusIs(raw, 417)) {
            std.debug.print("httpcrash pkarr get expect-other: expected 417, got {s}\n", .{raw[0..@min(raw.len, 80)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try ordinary.check(allocator, &client, relay_url, secret, "pkarr get expect-other");
    }
    {
        const raw = try crashRawRound(allocator, io, port, "pkarr post unknown-path expect-other", "POST /nope HTTP/1.1\r\nhost: x\r\nexpect: banana\r\ncontent-length: 2\r\nconnection: close\r\n\r\nAB", 10_000);
        defer allocator.free(raw);
        if (!crashPkarrStatusIs(raw, 417)) {
            std.debug.print("httpcrash pkarr post unknown-path expect-other: expected 417, got {s}\n", .{raw[0..@min(raw.len, 80)]});
            return error.HttpCrashUnexpectedStatus;
        }
        try ordinary.check(allocator, &client, relay_url, secret, "pkarr post unknown-path expect-other");
    }
}

test "pkarr relay rate limiter enforces per-window budget" {
    var limiter = RateLimiter.init(2);
    try std.testing.expect(limiter.allowAt(0));
    try std.testing.expect(limiter.allowAt(1));
    try std.testing.expect(!limiter.allowAt(2));
    try std.testing.expect(limiter.allowAt(std.time.us_per_s));
}

test "pkarr relay HTTP server round-trips through std.http.Client" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();

    var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    var ctx: TestServerContext = .{
        .io = io,
        .allocator = allocator,
        .listener = &listener,
        .store = &store,
        .count = 2,
    };
    const thread = try std.Thread.spawn(.{}, testServeN, .{&ctx});
    defer thread.join();

    var client: root.https_client.Client = .init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });

    const secret = root.SecretKey.fromBytes(.{0x33} ** 32);
    const direct = try net.IpAddress.parse("127.0.0.1", 7777);
    var endpoint_relay = try root.RelayUrl.parse(allocator, "https://relay.example");
    defer endpoint_relay.deinit(allocator);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
        null,
    );
    defer info.deinit(allocator);

    const relay_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/pkarr", .{
        listener.socket.address.getPort(),
    });
    defer allocator.free(relay_url);

    try discovery.publishPkarrRelay(allocator, &client, relay_url, secret, info, discovery.DEFAULT_TTL, .{ .micros = 200 });
    const resolved = try discovery.resolvePkarrRelay(allocator, &client, relay_url, secret.public());
    defer resolved.deinit(allocator);
    try std.testing.expect(resolved.node_id.eql(secret.public()));
    try std.testing.expectEqualStrings("https://relay.example/", resolved.firstRelayUrl().?.asString());
    var resolved_ips = resolved.ipAddrs();
    try std.testing.expect(resolved_ips.next() == null);
}

test "pkarr relay HTTP server ignores stale PUT with no-content" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();

    var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    var ctx: TestServerContext = .{
        .io = io,
        .allocator = allocator,
        .listener = &listener,
        .store = &store,
        .count = 2,
    };
    const thread = try std.Thread.spawn(.{}, testServeN, .{&ctx});
    defer thread.join();

    var client: root.https_client.Client = .init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });

    const secret = root.SecretKey.fromBytes(.{0x35} ** 32);
    const direct = try net.IpAddress.parse("127.0.0.1", 7778);
    const relay_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/pkarr", .{
        listener.socket.address.getPort(),
    });
    defer allocator.free(relay_url);
    var endpoint_relay = try root.RelayUrl.parse(allocator, relay_url);
    defer endpoint_relay.deinit(allocator);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
        null,
    );
    defer info.deinit(allocator);

    try discovery.publishPkarrRelay(allocator, &client, relay_url, secret, info, discovery.DEFAULT_TTL, .{ .micros = 300 });
    try discovery.publishPkarrRelay(allocator, &client, relay_url, secret, info, discovery.DEFAULT_TTL, .{ .micros = 200 });
}

test "pkarr relay HTTP server continues after malformed connection" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();

    var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    var ctx: TestServerContext = .{
        .io = io,
        .allocator = allocator,
        .listener = &listener,
        .store = &store,
        .count = 2,
    };
    const thread = try std.Thread.spawn(.{}, testServeN, .{&ctx});
    defer thread.join();

    var bad_stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    bad_stream.close(io);

    var client: root.https_client.Client = .init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });

    const secret = root.SecretKey.fromBytes(.{0x36} ** 32);
    const direct = try net.IpAddress.parse("127.0.0.1", 7779);
    const relay_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/pkarr", .{
        listener.socket.address.getPort(),
    });
    defer allocator.free(relay_url);
    var endpoint_relay = try root.RelayUrl.parse(allocator, relay_url);
    defer endpoint_relay.deinit(allocator);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
        null,
    );
    defer info.deinit(allocator);

    try discovery.publishPkarrRelay(allocator, &client, relay_url, secret, info, discovery.DEFAULT_TTL, .{ .micros = 300 });
}

test "DiscoveryClient publishes and resolves through self-host relay" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();

    var listener = try (net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    var ctx: TestServerContext = .{
        .io = io,
        .allocator = allocator,
        .listener = &listener,
        .store = &store,
        .count = 2,
    };
    const thread = try std.Thread.spawn(.{}, testServeN, .{&ctx});
    defer thread.join();

    var http_client: root.https_client.Client = .init(.{
        .allocator = allocator,
        .io = io,
        .trust = .plaintext_for_test,
    });

    const relay_url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/pkarr", .{
        listener.socket.address.getPort(),
    });
    defer allocator.free(relay_url);
    const client: discovery.DiscoveryClient = .{
        .allocator = allocator,
        .http_client = &http_client,
        .pkarr_relay_url = relay_url,
        .doh_url = null,
    };

    const secret = root.SecretKey.fromBytes(.{0x44} ** 32);
    const direct = try net.IpAddress.parse("127.0.0.1", 8888);
    var endpoint_relay = try root.RelayUrl.parse(allocator, relay_url);
    defer endpoint_relay.deinit(allocator);
    const info = try discovery.EndpointInfo.fromParts(
        allocator,
        secret.public(),
        &.{ .{ .relay = endpoint_relay }, .{ .ip = direct } },
        null,
    );
    defer info.deinit(allocator);

    try client.publish(secret, info, discovery.DEFAULT_TTL, .{ .micros = 300 });
    const resolved = try client.resolve(secret.public());
    defer resolved.deinit(allocator);
    try std.testing.expect(resolved.node_id.eql(secret.public()));
    try std.testing.expectEqualStrings(relay_url, resolved.firstRelayUrl().?.asString());
    var resolved_ips = resolved.ipAddrs();
    try std.testing.expect(resolved_ips.next() == null);
}
