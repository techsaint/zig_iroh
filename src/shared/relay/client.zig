//! DERP relay client — connect, authenticate, send/recv relay frames.
//!
//! Wire stack: TCP → TLS (optional) → HTTP/1.1 WS upgrade → binary WS messages.
//! Each WS binary message = one DERP protocol frame.

const std = @import("std");
const builtin = @import("builtin");
const addr_mod = @import("../addr.zig");
const ip_text = @import("x509_validation").ip_text;
const key = @import("../key.zig");
const proto = @import("proto.zig");
const handshake = @import("handshake.zig");
const ws = @import("ws.zig");
const tls_wrapper = @import("tls_wrapper.zig");
const relay_server = @import("server.zig");

/// Explicit TLS trust selection (system roots or a caller-supplied anchor
/// PEM/DER bundle); threaded into `tls_wrapper` and the shared X.509 path
/// validator. Default and release builds have no boolean skip-verify; the
/// explicit `-Dtest_utils=true` build option (default off, test-only FFI
/// surface) is the one exception on the `tls_wrapper.CaTlsConfig` type.
pub const CaTlsConfig = tls_wrapper.CaTlsConfig;

/// Re-exported so callers can name `ClientConfig.url`'s type from the same
/// module they import the client from.
pub const RelayUrl = addr_mod.RelayUrl;

/// Deliberate design decision: an options struct with defaults, NOT a port of
/// upstream iroh-relay's `ClientBuilder` (`client.rs`) — nothing about the
/// Rust builder is wire-observable, and the Zig idiom for a builder is a
/// defaulted struct. Upstream knobs still absent (no capability behind them):
/// `address_family_selector`, `key_cache_capacity`. `proxy_url` is wired
/// (HTTP CONNECT). `dns_resolver` is owned by the public Endpoint, not here.
pub const ClientConfig = struct {
    /// Canonical relay URL (`ws://`/`wss://`); host/port/scheme are parsed
    /// from `url.asString()` at connect time.
    url: addr_mod.RelayUrl,
    secret_key: key.SecretKey,
    /// Trust selection for wss:// dials: system roots or an explicit anchor
    /// PEM/DER bundle threaded to the shared X.509 path validator. No
    /// boolean skip-verify field exists (no `insecure_skip_verify` field on
    /// this config outside `builtin.is_test`; the build-time test-utils skip
    /// lives on `CaTlsConfig` only under `-Dtest_utils=true`).
    ca_tls_config: CaTlsConfig = .system_roots,
    auth_token: ?[]const u8 = null,
    /// Optional HTTP proxy URL (`http://host:port`). When set, the TCP
    /// connection to the relay is established via HTTP CONNECT through the
    /// proxy — a dead proxy makes connect fail (effect, not retention).
    proxy_url: ?[]const u8 = null,
    /// True when the caller selected a CUSTOM DNS resolver. That knob is not
    /// plumbed into `HostName.lookup` yet, so a dial that would actually PERFORM
    /// a hostname lookup must refuse observably rather than silently resolve via
    /// the system resolver. Checked at the lookup boundary in `connectRelayHost`,
    /// NOT at the top of the dial: a literal-IP host never reaches DNS, and under
    /// an HTTP proxy only the PROXY host is resolved locally (the relay hostname
    /// travels inside CONNECT). Rejecting earlier refused configurations that
    /// would have worked — covered by a regression test,
    /// which covered a case that passed in isolation and failed after integration.
    custom_dns_resolver: bool = false,

    /// Sets the auth token, consuming-builder style (see
    /// `relay_map.RelayConfig.withAuthToken` for the wire contract).
    pub fn withAuthToken(self: ClientConfig, token: []const u8) ClientConfig {
        var out = self;
        out.auth_token = token;
        return out;
    }
};

pub const ClientError = error{
    ConnectionFailed,
    HandshakeFailed,
    AuthDenied,
    ProtocolError,
    FrameTooLarge,
    ConnectionClosed,
    ReadFailed,
    WriteFailed,
    OutOfMemory,
    TlsHandshakeFailed,
    /// A hostname dial was required but the caller selected a custom DNS resolver, which is not
    /// plumbed into `HostName.lookup`. Refused observably rather than silently resolved via the
    /// system resolver — see `ClientConfig.custom_dns_resolver`. Belongs to THIS error set because
    /// the lookup boundary is here; the public Endpoint surfaces it unchanged.
    CustomDnsResolverUnwired,
    /// The whole-attempt deadline expired (name, TCP, proxy, TLS, upgrade, login).
    Timeout,
    /// Another thread cancelled the attempt (endpoint close / relay shutdown).
    DialCancelled,
};

/// Default limit for one whole relay dial attempt: name lookup, TCP connect,
/// proxy CONNECT, TLS, WebSocket upgrade and challenge authentication share it.
pub const default_attempt_timeout_ms: u64 = 10_000;

/// One dial attempt's budget and cancellation handle, shared between the
/// thread that dials and any thread that cancels it (endpoint close / relay
/// supervisor shutdown).
///
/// The deadline covers the whole attempt and is never reset per stage. A
/// watchdog thread shuts down the registered TCP stream at the deadline, which
/// ends a blocked read or write. TCP connect is bounded too: `connectWithDeadline`
/// connects non-blocking and waits with `poll` in short (<= 20 ms) slices that
/// recheck `cancelled` and the deadline, then restores blocking mode before the
/// stream is handed on. `cancel()` therefore ends a blocked connect within one
/// slice (a portable choice: no extra descriptor or thread, and a shutdown on
/// a connecting socket does not wake `poll` on Linux). On Windows the old
/// blocking `addr.connect` is kept (the posix calls do not exist there).
///
/// Name lookup: on Linux `HostName.lookup` takes the built-in resolver path in
/// `std/Io/Threaded.zig` (`netLookupFallible`), with or without libc linked:
/// the glibc `getaddrinfo_a` branch is a TODO and musl is bypassed. It reads
/// `/etc/hosts`, special-cases `localhost`, then runs `lookupDnsSearch` /
/// `lookupDns`, which bounds each query by `/etc/resolv.conf` `options
/// timeout:N` (default 5 s, capped at 60 s) per search-domain candidate, so
/// several search domains multiply that bound. That lookup is not
/// interruptible: a dial blocked in DNS can outlive the attempt deadline and
/// `cancel()`, up to the resolver bound, and `deinit()` waits for it. A dial
/// that succeeds after cancellation or the deadline is closed, never installed.
pub const Dial = struct {
    io: std.Io,
    deadline_ns: i96,
    mu: std.Io.Mutex = .init,
    cancelled: std.atomic.Value(bool) = .init(false),
    timed_out: std.atomic.Value(bool) = .init(false),
    stream: ?std.Io.net.Stream = null,
    finished: std.atomic.Value(bool) = .init(false),
    done: std.Io.Event = .unset,
    watchdog: ?std.Thread = null,
    /// Test-only (builtin.is_test; compiled out of production): number of
    /// `shutdownStream` calls made while a stream was still registered.
    test_shutdown_calls: if (builtin.is_test) std.atomic.Value(u32) else void =
        if (builtin.is_test) std.atomic.Value(u32).init(0) else {},

    pub fn init(io: std.Io, timeout_ms: u64) Dial {
        return .{
            .io = io,
            .deadline_ns = std.Io.Clock.now(.awake, io).nanoseconds +
                @as(i96, timeout_ms) * std.time.ns_per_ms,
        };
    }

    pub fn start(self: *Dial) !void {
        self.finished.store(false, .release);
        self.done.reset();
        self.watchdog = try std.Thread.spawn(.{}, watchdogMain, .{self});
    }

    fn watchdogMain(self: *Dial) void {
        while (true) {
            if (self.finished.load(.acquire)) return;
            const remaining = self.deadline_ns - std.Io.Clock.now(.awake, self.io).nanoseconds;
            if (remaining <= 0) break;
            self.done.waitTimeout(self.io, .{
                .duration = .{ .raw = std.Io.Duration.fromNanoseconds(remaining), .clock = .awake },
            }) catch {};
        }
        if (!self.finished.load(.acquire)) {
            self.timed_out.store(true, .release);
            self.shutdownStream();
        }
    }

    fn shutdownStream(self: *Dial) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.stream) |s| {
            if (comptime builtin.is_test) _ = self.test_shutdown_calls.fetchAdd(1, .acq_rel);
            s.shutdown(self.io, .both) catch {};
        }
    }

    /// Cancel the attempt and shut down its registered stream so a blocked
    /// read or write ends. Never waits for the dialling thread.
    pub fn cancel(self: *Dial) void {
        self.cancelled.store(true, .release);
        self.shutdownStream();
    }

    /// End the watchdog after the dial has returned.
    pub fn finish(self: *Dial) void {
        self.finished.store(true, .release);
        self.done.set(self.io);
        if (self.watchdog) |t| {
            t.join();
            self.watchdog = null;
        }
    }

    /// Register the raw TCP stream for cancellation/deadline shutdown. Returns
    /// false when the attempt was already cancelled, timed out or past its
    /// deadline; the caller then closes the stream itself (never registered).
    pub fn registerStream(self: *Dial, stream: std.Io.net.Stream) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        if (self.cancelled.load(.acquire)) return false;
        if (self.timed_out.load(.acquire) or
            std.Io.Clock.now(.awake, self.io).nanoseconds >= self.deadline_ns)
        {
            self.timed_out.store(true, .release);
            return false;
        }
        self.stream = stream;
        return true;
    }

    /// Unregister under the same lock the canceller holds across the shutdown,
    /// so a later cancel cannot touch a closed or reused descriptor. The caller
    /// closes the stream only after this returns.
    pub fn unregisterStream(self: *Dial) void {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        self.stream = null;
    }

    /// Test-only probe: true while a stream is still registered with the dial.
    pub fn streamRegistered(self: *Dial) bool {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.stream != null;
    }

    pub fn remainingNs(self: *const Dial) i96 {
        return self.deadline_ns - std.Io.Clock.now(.awake, self.io).nanoseconds;
    }

    pub fn check(self: *const Dial) ClientError!void {
        if (self.cancelled.load(.acquire)) return error.DialCancelled;
        if (self.timed_out.load(.acquire) or self.remainingNs() <= 0) return error.Timeout;
    }
};

/// The concrete dial error when the attempt was cancelled or timed out,
/// otherwise `fallback` (preserves the stage-specific error on a real failure).
fn dialStatus(dial: *const Dial, fallback: ClientError) ClientError {
    if (dial.cancelled.load(.acquire)) return error.DialCancelled;
    if (dial.timed_out.load(.acquire) or dial.remainingNs() <= 0) return error.Timeout;
    return fallback;
}

/// Test-only (builtin.is_test; compiled out of production) seam for the
/// dial-cleanup order test: pauses the dial thread after its descriptor has
/// been closed (so a concurrent cancel would hit a stale registration in the
/// buggy order), and can force the frame-buffer allocation to fail.
const DialTestHook = if (builtin.is_test) struct {
    var pause_after_close: std.atomic.Value(bool) = .init(false);
    var entered_after_close: std.atomic.Value(bool) = .init(false);
    var release_after_close: std.atomic.Value(bool) = .init(false);
    var force_frame_alloc_fail: std.atomic.Value(bool) = .init(false);

    pub fn armPauseAfterClose() void {
        entered_after_close.store(false, .release);
        release_after_close.store(false, .release);
        pause_after_close.store(true, .release);
    }
    pub fn enteredAfterClose() bool {
        return entered_after_close.load(.acquire);
    }
    pub fn releaseAfterClose() void {
        release_after_close.store(true, .release);
    }
    pub fn armFrameAllocFail() void {
        force_frame_alloc_fail.store(true, .release);
    }
    fn takeFrameAllocFail() bool {
        return force_frame_alloc_fail.swap(false, .acq_rel);
    }
    pub fn reset() void {
        pause_after_close.store(false, .release);
        entered_after_close.store(false, .release);
        release_after_close.store(true, .release);
        force_frame_alloc_fail.store(false, .release);
    }
    fn hitAfterClose() void {
        if (!pause_after_close.swap(false, .acq_rel)) return;
        entered_after_close.store(true, .release);
        while (!release_after_close.load(.acquire)) std.Thread.yield() catch {};
    }
} else struct {};

/// Owns its socket, optional TLS transport, and receive frame buffer.
///
/// A connected Client must remain at a stable address and must not be copied;
/// use it through `*Client` until every concurrent method call has returned.
/// Sends may run concurrently with the single serialized receive stream;
/// concurrent close callers wait for the same completed teardown.
pub const Client = struct {
    stream: std.Io.net.Stream,
    tls_conn: ?*tls_wrapper.TlsClient,
    io: std.Io,
    version: proto.ProtocolVersion,
    secret_key: key.SecretKey,
    local_node_id: key.PublicKey,
    read_buf: [proto.MAX_FRAME_SIZE + 256]u8,
    write_buf: [proto.MAX_FRAME_SIZE + 256]u8,
    frame_buf: []u8,
    ws_decoder: ws.Decoder,
    raw_reader: std.Io.net.Stream.Reader,
    raw_writer: std.Io.net.Stream.Writer,
    write_mu: std.Io.Mutex = .init,
    read_mu: std.Io.Mutex = .init,
    closed: std.atomic.Value(bool),
    close_complete: std.atomic.Value(bool),
    active_reads: std.atomic.Value(u32),

    pub fn connectInPlace(self: *Client, io: std.Io, config: ClientConfig) ClientError!void {
        var dial = Dial.init(io, default_attempt_timeout_ms);
        dial.start() catch return error.ConnectionFailed;
        defer dial.finish();
        return self.connectInPlaceDialed(io, config, &dial);
    }

    /// Connect with a caller-owned `Dial` (deadline + cancellation). The caller
    /// starts and finishes the dial's watchdog; a successful return has already
    /// unregistered the stream from the dial, and the client owns it.
    pub fn connectInPlaceDialed(self: *Client, io: std.Io, config: ClientConfig, dial: *Dial) ClientError!void {
        try dial.check();
        // Dial-boundary validator: the same WHATWG accept/reject set as
        // `RelayUrl.parse`. `RelayUrl.borrowed` of untrusted text cannot bypass it.
        var parsed = addr_mod.parseDialRelayUrl(std.heap.page_allocator, config.url.asString()) catch
            return error.ProtocolError;
        defer parsed.deinit(std.heap.page_allocator);
        const use_tls = parsed.tls;
        // TCP connect (through the proxy's own host when a proxy is configured).
        // `connectWithDeadline` bounds the connect by the dial's deadline and
        // cancellation and leaves the socket in blocking mode.
        var stream: std.Io.net.Stream = undefined;
        if (config.proxy_url) |proxy| {
            const p = parseHttpProxyUrl(proxy) orelse return error.ProtocolError;
            stream = try connectRelayHost(io, p.host, p.port, config.custom_dns_resolver, dial);
        } else {
            stream = try connectRelayHost(io, parsed.host, parsed.port, config.custom_dns_resolver, dial);
        }
        // Register the raw stream for cancellation/deadline shutdown BEFORE the
        // proxy CONNECT, TLS, WebSocket upgrade and authentication stages.
        if (!dial.registerStream(stream)) {
            stream.close(io);
            return dialStatus(dial, error.ConnectionFailed);
        }
        // ONE clean-up owner for every way out: unregister under the dial's
        // lock BEFORE the descriptor is closed/deinitialized, so a concurrent
        // cancel can never shut down a closed or reused descriptor.
        var tls_conn: ?*tls_wrapper.TlsClient = null;
        var frame_buf: ?[]u8 = null;
        var installed = false;
        errdefer {
            dial.unregisterStream();
            if (installed) {
                self.close();
            } else {
                if (tls_conn) |tc| tc.deinit() else stream.close(io);
                if (frame_buf) |fb| std.heap.page_allocator.free(fb);
            }
            if (comptime builtin.is_test) DialTestHook.hitAfterClose();
        }
        if (config.proxy_url != null) {
            try proxyConnect(io, stream, parsed.host, parsed.port, dial);
        }
        if (use_tls) {
            try dial.check();
            tls_conn = tls_wrapper.TlsClient.connect(std.heap.page_allocator, io, stream, parsed.host, config.ca_tls_config) catch
                return dialStatus(dial, error.TlsHandshakeFailed);
            try dial.check();
        }
        if (comptime builtin.is_test) {
            if (DialTestHook.takeFrameAllocFail()) return error.OutOfMemory;
        }
        frame_buf = std.heap.page_allocator.alloc(u8, proto.MAX_FRAME_SIZE) catch return error.OutOfMemory;
        try dial.check();

        self.* = Client{
            .stream = stream,
            .tls_conn = tls_conn,
            .io = io,
            .version = .v2,
            .secret_key = config.secret_key,
            .local_node_id = config.secret_key.public(),
            .read_buf = undefined,
            .write_buf = undefined,
            .frame_buf = frame_buf.?,
            .ws_decoder = .{},
            .raw_reader = undefined,
            .raw_writer = undefined,
            .closed = .init(false),
            .close_complete = .init(false),
            .active_reads = .init(0),
        };
        installed = true;
        self.rebindIoBuffers();

        try self.wsUpgrade(parsed.host, parsed.port, config.auth_token, dial);
        try self.challengeHandshake(dial);
        // A dial that succeeds too late is closed, never installed.
        try dial.check();
        dial.unregisterStream();
    }

    pub fn rebindIoBuffers(self: *Client) void {
        if (self.tls_conn == null) {
            self.raw_reader = self.stream.reader(self.io, &self.read_buf);
            self.raw_writer = self.stream.writer(self.io, &self.write_buf);
        }
    }

    fn getReader(self: *Client) *std.Io.Reader {
        if (self.tls_conn) |tc| return tc.reader();
        return &self.raw_reader.interface;
    }

    fn getWriter(self: *Client) *std.Io.Writer {
        if (self.tls_conn) |tc| return tc.writer();
        return &self.raw_writer.interface;
    }

    pub fn send(self: *Client, msg: proto.ClientToRelayMsg) !void {
        self.write_mu.lockUncancelable(self.io);
        defer self.write_mu.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        const writer = self.getWriter();
        var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
        var frame_writer = std.Io.Writer.fixed(&frame_buf);
        try proto.encodeClientToRelay(msg, &frame_writer);
        const frame = frame_writer.buffered();
        try ws.writeFrame(self.io, writer, .binary, frame, true);
        try writer.flush();
    }

    /// One frame written by `sendBatch`.
    pub const SendItem = union(enum) {
        /// A DERP protocol message (encoded as one masked binary WS frame).
        msg: proto.ClientToRelayMsg,
        /// A WebSocket-level pong payload (already copied by the caller).
        ws_pong: []const u8,
        /// A WebSocket-level Close answer (already copied by the caller),
        /// sent as the batch's last frame (S3).
        ws_close: []const u8,
    };

    /// Write every item in order under one write-lock acquisition and flush
    /// once at the end. Used by HomeRelay's writer thread so a batch of queued
    /// datagrams (and a ping answer) costs one flush; single-message callers
    /// keep `send` / `sendWsPong`.
    pub fn sendBatch(self: *Client, items: []const SendItem) !void {
        if (items.len == 0) return;
        self.write_mu.lockUncancelable(self.io);
        defer self.write_mu.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        const writer = self.getWriter();
        var frame_buf: [proto.MAX_FRAME_SIZE]u8 = undefined;
        for (items) |item| {
            switch (item) {
                .msg => |msg| {
                    var frame_writer = std.Io.Writer.fixed(&frame_buf);
                    try proto.encodeClientToRelay(msg, &frame_writer);
                    try ws.writeFrame(self.io, writer, .binary, frame_writer.buffered(), true);
                },
                .ws_pong => |payload| {
                    try ws.writeFrame(self.io, writer, .pong, payload, true);
                },
                .ws_close => |payload| {
                    try ws.writeFrame(self.io, writer, .close, payload, true);
                },
            }
        }
        try writer.flush();
    }

    /// Result of `recvDeferPong`: a decoded relay message, or a WebSocket ping
    /// whose pong the caller must send. `ws_ping` borrows `frame_buf` and is
    /// valid only until the next recv or close.
    pub const RecvItem = union(enum) {
        msg: proto.RelayToClientMsg,
        ws_ping: []const u8,
        /// A peer-initiated WebSocket Close. The deferred path returns it to
        /// its writer, which answers it as its last frame (S3); the reader
        /// never waits for a write.
        ws_close: []const u8,
    };

    /// Returned message slices borrow `frame_buf` and remain valid only until
    /// the next call to `recv` or until `close`.
    pub fn recv(self: *Client) ClientError!proto.RelayToClientMsg {
        while (true) {
            switch (try self.recvImpl(true)) {
                .msg => |msg| return msg,
                .ws_ping, .ws_close => unreachable,
            }
        }
    }

    /// Like `recv`, but does not answer pings on the calling thread: a
    /// WebSocket ping is returned as `.ws_ping` and a DERP `ping` message is
    /// returned as `.msg`, so the caller can answer through its own writer.
    /// Used by HomeRelay, whose receiver thread must never wait for the relay.
    pub fn recvDeferPong(self: *Client) ClientError!RecvItem {
        return self.recvImpl(false);
    }

    fn recvImpl(self: *Client, answer_pings: bool) ClientError!RecvItem {
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        _ = self.active_reads.fetchAdd(1, .acq_rel);
        defer _ = self.active_reads.fetchSub(1, .acq_rel);
        self.read_mu.lockUncancelable(self.io);
        defer self.read_mu.unlock(self.io);
        // Close may have won between the optimistic check and reader
        // registration. In that case no transport or frame storage is touched.
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        while (true) {
            const frame = self.readWsFrame() catch |err| switch (err) {
                error.ConnectionClosed, error.EndOfStream => return error.ConnectionClosed,
                error.FrameTooLarge => return error.FrameTooLarge,
                else => return error.ProtocolError,
            };

            if (frame.op == .close) {
                // The deferred receiver path (HomeRelay) hands the Close to its
                // writer, which answers it as its last frame (S3). A blocking
                // close echo (write lock held by a stuck writer) must not
                // delay recovery; the reader never writes here.
                if (!answer_pings) return .{ .ws_close = frame.payload };
                self.echoClose(frame.payload);
                return error.ConnectionClosed;
            }
            if (frame.op == .ping) {
                if (!answer_pings) return .{ .ws_ping = frame.payload };
                self.sendWsPong(frame.payload) catch return error.ProtocolError;
                continue;
            }
            if (frame.op == .pong) continue;
            if (frame.op == .text) continue;
            if (frame.op != .binary) return error.ProtocolError;

            const msg = proto.decodeRelayToClient(frame.payload, self.version) catch return error.ProtocolError;
            if (msg == .ping) {
                if (!answer_pings) return .{ .msg = msg };
                self.sendPong(msg.ping) catch return error.ProtocolError;
                continue;
            }
            return .{ .msg = msg };
        }
    }

    fn readWsFrame(self: *Client) !ws.ReadFrameResult {
        return self.ws_decoder.readFrame(self.getReader(), self.frame_buf, .client);
    }

    fn sendWsPong(self: *Client, payload: []const u8) !void {
        // V3-D: pong must take the same write lock as send() (no bypass).
        self.write_mu.lockUncancelable(self.io);
        defer self.write_mu.unlock(self.io);
        if (self.closed.load(.acquire)) return error.ConnectionClosed;
        const writer = self.getWriter();
        try ws.writeFrame(self.io, writer, .pong, payload, true);
        try writer.flush();
    }

    fn sendPong(self: *Client, data: [8]u8) !void {
        try self.send(.{ .pong = data });
    }

    fn echoClose(self: *Client, payload: []const u8) void {
        self.write_mu.lockUncancelable(self.io);
        defer self.write_mu.unlock(self.io);
        if (self.closed.load(.acquire)) return;
        const writer = self.getWriter();
        ws.writeFrame(self.io, writer, .close, payload, true) catch return;
        writer.flush() catch {};
    }

    fn wsUpgrade(self: *Client, host: []const u8, port: u16, auth_token: ?[]const u8, dial: *Dial) !void {
        try dial.check();
        const reader = self.getReader();
        const writer = self.getWriter();

        var key_bytes: [16]u8 = undefined;
        self.io.random(&key_bytes);
        var ws_key_buf: [32]u8 = undefined;
        const ws_key = std.base64.standard.Encoder.encode(&ws_key_buf, &key_bytes);

        try writer.print("GET /relay HTTP/1.1\r\n", .{});
        try writer.print("Host: {s}:{d}\r\n", .{ host, port });
        try writer.writeAll("Upgrade: websocket\r\n");
        try writer.writeAll("Connection: Upgrade\r\n");
        try writer.print("Sec-WebSocket-Key: {s}\r\n", .{ws_key});
        try writer.writeAll("Sec-WebSocket-Version: 13\r\n");
        try writer.print("Sec-WebSocket-Protocol: iroh-relay-v2, iroh-relay-v1\r\n", .{});
        if (auth_token) |tok| {
            if (!isValidHeaderValue(tok)) return error.ProtocolError;
            try writer.print("Authorization: Bearer {s}\r\n", .{tok});
        }
        try writer.writeAll("\r\n");
        writer.flush() catch return dialStatus(dial, error.ConnectionFailed);
        try dial.check();

        // Read response headers
        var expected_accept_buf: [28]u8 = undefined;
        const expected_accept = ws.computeAccept(ws_key, &expected_accept_buf);
        var saw_status_101 = false;
        var saw_upgrade = false;
        var saw_connection_upgrade = false;
        var saw_valid_accept = false;
        var saw_accept_header = false;
        var saw_protocol_header = false;
        var negotiated_version: ?proto.ProtocolVersion = null;
        var line_index: usize = 0;
        var total_header_bytes: usize = 0;
        while (true) {
            try dial.check();
            var hdr_line: [1024]u8 = undefined;
            var hdr_len: usize = 0;
            var terminated = false;
            while (hdr_len < hdr_line.len) {
                const b = reader.takeByte() catch return dialStatus(dial, error.ConnectionFailed);
                hdr_line[hdr_len] = b;
                hdr_len += 1;
                if (hdr_len >= 2 and hdr_line[hdr_len - 2] == '\r' and hdr_line[hdr_len - 1] == '\n') {
                    terminated = true;
                    break;
                }
            }
            if (!terminated) return error.ProtocolError;
            total_header_bytes += hdr_len;
            if (total_header_bytes > 16 * 1024) return error.ProtocolError;
            if (hdr_len <= 2) break;
            const h = hdr_line[0 .. hdr_len - 2];
            if (line_index == 0) {
                saw_status_101 = validSwitchingProtocolsStatus(h);
                line_index += 1;
                continue;
            }
            line_index += 1;
            if (headerValue(h, "upgrade")) |val| {
                saw_upgrade = saw_upgrade or containsHttpToken(val, "websocket");
            } else if (headerValue(h, "connection")) |val| {
                saw_connection_upgrade = saw_connection_upgrade or containsHttpToken(val, "upgrade");
            } else if (headerValue(h, "sec-websocket-accept")) |val| {
                if (saw_accept_header) return error.ProtocolError;
                saw_accept_header = true;
                saw_valid_accept = std.mem.eql(u8, val, expected_accept);
            } else if (headerValue(h, "sec-websocket-protocol")) |val| {
                if (saw_protocol_header) return error.ProtocolError;
                saw_protocol_header = true;
                negotiated_version = proto.ProtocolVersion.fromString(val);
            }
        }
        if (!saw_status_101 or !saw_upgrade or !saw_connection_upgrade or !saw_valid_accept) {
            return error.ProtocolError;
        }
        try dial.check();
        self.version = negotiated_version orelse return error.ProtocolError;
    }

    fn challengeHandshake(self: *Client, dial: *Dial) ClientError!void {
        try dial.check();
        const writer = self.getWriter();

        // Read ServerChallenge
        const sc_payload = try self.readHandshakeBinary(256, dial);
        const sc = handshake.decodeHandshakeFrame(sc_payload) catch return error.HandshakeFailed;
        if (sc != .server_challenge) return error.HandshakeFailed;
        try dial.check();

        // Create and send ClientAuth
        const ca = handshake.clientAuthFor(self.secret_key, sc.server_challenge.challenge);
        var auth_buf: [128]u8 = undefined;
        var auth_writer = std.Io.Writer.fixed(&auth_buf);
        handshake.encodeClientAuth(ca, &auth_writer) catch return error.HandshakeFailed;
        ws.writeFrame(self.io, writer, .binary, auth_writer.buffered(), true) catch
            return dialStatus(dial, error.HandshakeFailed);
        writer.flush() catch return dialStatus(dial, error.HandshakeFailed);
        try dial.check();

        // Read ServerConfirmsAuth or ServerDeniesAuth
        const result_payload = try self.readHandshakeBinary(1024, dial);
        const result = handshake.decodeHandshakeFrame(result_payload) catch return error.HandshakeFailed;
        switch (result) {
            .server_confirms_auth => return,
            .server_denies_auth => return error.AuthDenied,
            else => return error.HandshakeFailed,
        }
    }

    fn readHandshakeBinary(self: *Client, max_payload: usize, dial: *Dial) ClientError![]u8 {
        while (true) {
            try dial.check();
            const frame = self.readWsFrame() catch return dialStatus(dial, error.HandshakeFailed);
            switch (frame.op) {
                .close => {
                    self.echoClose(frame.payload);
                    return error.HandshakeFailed;
                },
                .ping => {
                    self.sendWsPong(frame.payload) catch return dialStatus(dial, error.HandshakeFailed);
                    continue;
                },
                .pong, .text => continue,
                .binary => {
                    if (frame.payload.len > max_payload) return error.HandshakeFailed;
                    return frame.payload;
                },
                else => return error.HandshakeFailed,
            }
        }
    }

    pub fn close(self: *Client) void {
        if (self.closed.swap(true, .acq_rel)) {
            while (!self.close_complete.load(.acquire)) std.Thread.yield() catch {};
            return;
        }
        defer self.close_complete.store(true, .release);

        // Wake a blocked read or write without destroying the TLS state it is
        // still using. The ownership barriers below then make destruction and
        // frame-buffer release safe against concurrent send/recv.
        self.stream.shutdown(self.io, .both) catch {};
        self.write_mu.lockUncancelable(self.io);
        self.write_mu.unlock(self.io);
        while (self.active_reads.load(.acquire) != 0) std.Thread.yield() catch {};
        // Readers may briefly take the write lock to answer ping/close while
        // unwinding. Reacquire only after they quiesce, then hold the lock
        // across final resource destruction.
        self.write_mu.lockUncancelable(self.io);
        defer self.write_mu.unlock(self.io);

        if (self.tls_conn) |tc| {
            tc.deinit();
            self.tls_conn = null;
        } else {
            self.stream.close(self.io);
        }
        if (self.frame_buf.len != 0) {
            std.heap.page_allocator.free(self.frame_buf);
            self.frame_buf = &.{};
        }
        self.secret_key.deinit();
    }

    pub fn nodeId(self: *const Client) key.PublicKey {
        return self.local_node_id;
    }
};

fn connectRelayHost(io: std.Io, host: []const u8, port: u16, custom_dns: bool, dial: *Dial) ClientError!std.Io.net.Stream {
    try dial.check();
    if (ip_text.parse(host, port)) |addr| {
        // Literal address: bounded connect (deadline + cancellation).
        return try connectWithDeadline(io, addr, dial);
    } else |_| {}

    // THE DNS BOUNDARY — everything above this line reached its peer without a lookup.
    //
    // A custom resolver is not wired into `HostName.lookup`, so refuse observably rather than
    // silently falling back to the system resolver (mutation-RED). It matters that the refusal lives
    // HERE and not at the top of `Endpoint.online()`: a literal-IP relay URL returns above and never
    // consults DNS, so rejecting it would fail a configuration that works. Under an HTTP proxy this
    // is called with the PROXY host — correct, since that is the name actually resolved locally.
    if (custom_dns) return error.CustomDnsResolverUnwired;

    const host_name = std.Io.net.HostName.init(host) catch return error.ProtocolError;
    // DNS bound (see `Dial`): on Linux `HostName.lookup` takes Threaded's
    // built-in resolver path (`/etc/hosts`, localhost, then `lookupDnsSearch`
    // bounded by `/etc/resolv.conf` `options timeout:N`, default 5 s / max
    // 60 s per search-domain candidate). That lookup is not cancellable, so a
    // blocked lookup can outlive the attempt deadline and `cancel()` until the
    // resolver returns; no thread is abandoned. The pinned resolver publishes
    // one address per blocking `putOne`, and `/etc/hosts` has no bound, so the
    // result queue is drained while the lookup runs (B2).
    var host_lookup = HostLookup{ .host_name = host_name, .port = port };
    var results_buf: [max_lookup_addresses]std.Io.net.HostName.LookupResult = undefined;
    var results: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results_buf);
    var kept: [max_lookup_addresses]std.Io.net.IpAddress = undefined;
    const kept_len = drainLookup(
        io,
        .{ .context = &host_lookup, .run = HostLookup.produce },
        &results,
        &kept,
    ) catch return dialStatus(dial, error.ConnectionFailed);
    try dial.check();

    for (kept[0..kept_len]) |addr| {
        // Every address of the name shares the one attempt deadline.
        try dial.check();
        if (connectWithDeadline(io, addr, dial)) |stream| {
            return stream;
        } else |_| {
            try dial.check();
        }
    }
    return dialStatus(dial, error.ConnectionFailed);
}

/// How many resolved addresses one attempt keeps for connecting; the result
/// queue has the same capacity. Extra answers are drained and discarded so the
/// producer never blocks in `putOne` (B2).
const max_lookup_addresses = 16;

/// One resolver result producer: fills `results` and closes it, even on error
/// (the `HostName.lookup` contract).
const LookupProducer = struct {
    context: *anyopaque,
    run: *const fn (context: *anyopaque, io: std.Io, results: *std.Io.Queue(std.Io.net.HostName.LookupResult)) anyerror!void,
};

const HostLookup = struct {
    host_name: std.Io.net.HostName,
    port: u16,

    fn produce(context: *anyopaque, io: std.Io, results: *std.Io.Queue(std.Io.net.HostName.LookupResult)) anyerror!void {
        const self: *HostLookup = @ptrCast(@alignCast(context));
        return std.Io.net.HostName.lookup(self.host_name, io, results, .{ .port = self.port });
    }
};

const LookupRun = struct {
    producer: LookupProducer,
    io: std.Io,
    results: *std.Io.Queue(std.Io.net.HostName.LookupResult),
};

fn runLookupProducer(run: LookupRun) anyerror!void {
    return run.producer.run(run.producer.context, run.io, run.results);
}

/// Run `producer` concurrently while draining its result queue, keeping at
/// most `kept.len` addresses. Draining continues after `kept` is full so the
/// producer never blocks in `putOne`; the producer is awaited and its error
/// returned. `io.concurrent` is used, not `io.async`, because `async` may run
/// the producer inline (single-threaded, OOM, busy limit, spawn failure), and
/// then draining later would not help (B2).
fn drainLookup(
    io: std.Io,
    producer: LookupProducer,
    results: *std.Io.Queue(std.Io.net.HostName.LookupResult),
    kept: []std.Io.net.IpAddress,
) anyerror!usize {
    var future = io.concurrent(runLookupProducer, .{LookupRun{
        .producer = producer,
        .io = io,
        .results = results,
    }}) catch return error.ConnectionFailed;
    var kept_len: usize = 0;
    while (true) {
        var result: [1]std.Io.net.HostName.LookupResult = undefined;
        _ = results.getUncancelable(io, &result, 1) catch |err| switch (err) {
            error.Closed => break,
        };
        switch (result[0]) {
            .address => |addr| {
                if (kept_len < kept.len) {
                    kept[kept_len] = addr;
                    kept_len += 1;
                }
            },
            .canonical_name => {},
        }
    }
    future.await(io) catch |err| return err;
    return kept_len;
}

/// Bounded, cancellable TCP connect. Non-blocking connect + `poll` in short
/// slices rechecks the dial's `cancelled` flag and deadline, so `cancel()` and
/// the deadline end the wait at once without a wake-up descriptor or thread.
/// The socket is returned in blocking mode. Windows keeps the old blocking
/// connect because the posix calls used here do not exist there.
fn connectWithDeadline(io: std.Io, addr: std.Io.net.IpAddress, dial: *Dial) ClientError!std.Io.net.Stream {
    try dial.check();
    if (comptime builtin.os.tag == .windows) {
        const stream = addr.connect(io, .{ .mode = .stream }) catch return dialStatus(dial, error.ConnectionFailed);
        if (dial.cancelled.load(.acquire) or dial.timed_out.load(.acquire) or dial.remainingNs() <= 0) {
            stream.close(io);
            return dialStatus(dial, error.ConnectionFailed);
        }
        return stream;
    } else {
        return connectWithDeadlinePosix(io, addr, dial);
    }
}

fn connectWithDeadlinePosix(io: std.Io, addr: std.Io.net.IpAddress, dial: *Dial) ClientError!std.Io.net.Stream {
    const posix = std.posix;
    const sys = posix.system;
    const bind_addr: std.Io.net.IpAddress = switch (addr) {
        .ip4 => .{ .ip4 = .{ .bytes = .{ 0, 0, 0, 0 }, .port = 0 } },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    const sock = bind_addr.bind(io, .{ .mode = .stream, .protocol = .tcp }) catch
        return error.ConnectionFailed;
    var stream: std.Io.net.Stream = .{ .socket = sock };
    var keep = false;
    defer if (!keep) stream.close(io);

    const flags = sys.fcntl(sock.handle, posix.F.GETFL, @as(usize, 0));
    if (posix.errno(flags) != .SUCCESS) return error.ConnectionFailed;
    const nonblock: u32 = @bitCast(posix.O{ .NONBLOCK = true });
    if (posix.errno(sys.fcntl(sock.handle, posix.F.SETFL, @as(usize, @intCast(flags)) | nonblock)) != .SUCCESS)
        return error.ConnectionFailed;

    var storage: std.Io.Threaded.PosixAddress = undefined;
    const len = std.Io.Threaded.addressToPosix(&addr, &storage);
    switch (posix.errno(sys.connect(sock.handle, &storage.any, len))) {
        .SUCCESS => {},
        .INPROGRESS, .INTR => try waitConnectSlice(sock.handle, dial),
        else => return dialStatus(dial, error.ConnectionFailed),
    }

    // Back to blocking mode before anybody else uses the stream.
    const flags2 = sys.fcntl(sock.handle, posix.F.GETFL, @as(usize, 0));
    if (posix.errno(flags2) != .SUCCESS) return error.ConnectionFailed;
    if (posix.errno(sys.fcntl(sock.handle, posix.F.SETFL, @as(usize, @intCast(flags2)) & ~@as(usize, nonblock))) != .SUCCESS)
        return error.ConnectionFailed;
    keep = true;
    return stream;
}

fn waitConnectSlice(fd: std.posix.fd_t, dial: *Dial) ClientError!void {
    const posix = std.posix;
    const sys = posix.system;
    var fds = [_]posix.pollfd{.{ .fd = fd, .events = posix.POLL.OUT, .revents = 0 }};
    while (true) {
        try dial.check();
        const remaining_ns = dial.remainingNs();
        if (remaining_ns <= 0) return error.Timeout;
        const slice_ms: i32 = @intCast(@min(@divTrunc(remaining_ns, std.time.ns_per_ms), 20));
        const wait_ms: i32 = @max(slice_ms, 1);
        const rc = sys.poll(&fds, 1, wait_ms);
        switch (posix.errno(rc)) {
            .INTR => continue,
            .SUCCESS => {
                if (rc == 0) continue; // slice elapsed; recheck cancel/deadline
                var err: c_int = 0;
                var size: posix.socklen_t = @sizeOf(c_int);
                if (posix.errno(sys.getsockopt(fd, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&err), &size)) != .SUCCESS or err != 0)
                    return dialStatus(dial, error.ConnectionFailed);
                try dial.check();
                return;
            },
            else => return dialStatus(dial, error.ConnectionFailed),
        }
    }
}

/// HTTP CONNECT on an already-connected proxy stream (registered with the
/// dial by the caller, so cancellation/deadline shutdown can end a blocked
/// response read). `proxy_url` must be `http://host[:port]` (default port 80).
/// A dead or refusing proxy returns `error.ConnectionFailed`.
fn proxyConnect(
    io: std.Io,
    stream: std.Io.net.Stream,
    target_host: []const u8,
    target_port: u16,
    dial: *Dial,
) ClientError!void {
    try dial.check();
    var req_buf: [512]u8 = undefined;
    const req = std.fmt.bufPrint(&req_buf, "CONNECT {s}:{d} HTTP/1.1\r\nHost: {s}:{d}\r\n\r\n", .{
        target_host,
        target_port,
        target_host,
        target_port,
    }) catch return error.ProtocolError;

    var write_buf: [256]u8 = undefined;
    var writer = stream.writer(io, &write_buf);
    writer.interface.writeAll(req) catch return dialStatus(dial, error.ConnectionFailed);
    writer.interface.flush() catch return dialStatus(dial, error.ConnectionFailed);
    try dial.check();

    // CONNECT response is headers-only; the proxy then tunnels bytes. A dead
    // proxy fails at TCP connect above. Read headers with takeDelimiter — after
    // the blank line the next bytes are our TLS ClientHello (we write them).
    var read_buf: [512]u8 = undefined;
    var reader = stream.reader(io, &read_buf);
    const r = &reader.interface;
    try dial.check();
    const status_line = r.takeDelimiter('\n') catch return dialStatus(dial, error.ConnectionFailed);
    const line = status_line orelse return dialStatus(dial, error.ConnectionFailed);
    const trimmed = std.mem.trimEnd(u8, line, "\r");
    if (!validConnectOkStatus(trimmed)) return error.ConnectionFailed;
    while (true) {
        try dial.check();
        const hdr = r.takeDelimiter('\n') catch return dialStatus(dial, error.ConnectionFailed);
        const h = hdr orelse return dialStatus(dial, error.ConnectionFailed);
        if (std.mem.trimEnd(u8, h, "\r").len == 0) break;
    }
    try dial.check();
}

const ParsedHttpProxy = struct { host: []const u8, port: u16 };

fn parseHttpProxyUrl(url: []const u8) ?ParsedHttpProxy {
    const prefix = "http://";
    if (!std.mem.startsWith(u8, url, prefix)) return null;
    var rest = url[prefix.len..];
    if (rest.len == 0) return null;
    if (std.mem.indexOfScalar(u8, rest, '/')) |slash| {
        if (slash == 0) return null;
        // Allow a single trailing slash only.
        if (slash != rest.len - 1) return null;
        rest = rest[0..slash];
    }
    if (rest.len == 0) return null;
    if (std.mem.indexOfScalar(u8, rest, ':')) |colon| {
        const host = rest[0..colon];
        const port_str = rest[colon + 1 ..];
        if (host.len == 0 or port_str.len == 0) return null;
        const port = std.fmt.parseInt(u16, port_str, 10) catch return null;
        return .{ .host = host, .port = port };
    }
    return .{ .host = rest, .port = 80 };
}

fn validConnectOkStatus(line: []const u8) bool {
    var fields = std.mem.splitScalar(u8, line, ' ');
    const http_version = fields.next() orelse return false;
    const status = fields.next() orelse return false;
    if (!std.mem.startsWith(u8, http_version, "HTTP/1.")) return false;
    return std.mem.eql(u8, status, "200");
}

fn validSwitchingProtocolsStatus(line: []const u8) bool {
    var fields = std.mem.splitScalar(u8, line, ' ');
    const http_version = fields.next() orelse return false;
    const status = fields.next() orelse return false;
    return std.mem.eql(u8, http_version, "HTTP/1.1") and std.mem.eql(u8, status, "101");
}

fn headerValue(line: []const u8, name: []const u8) ?[]const u8 {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return null;
    const field_name = line[0..colon];
    if (field_name.len == 0 or std.mem.indexOfAny(u8, field_name, " \t") != null) return null;
    if (!std.ascii.eqlIgnoreCase(field_name, name)) return null;
    return std.mem.trim(u8, line[colon + 1 ..], " \t");
}

fn containsHttpToken(value: []const u8, token: []const u8) bool {
    var tokens = std.mem.splitScalar(u8, value, ',');
    while (tokens.next()) |candidate| {
        if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, candidate, " \t"), token)) return true;
    }
    return false;
}

fn isValidHeaderValue(value: []const u8) bool {
    for (value) |byte| {
        if (byte == '\r' or byte == '\n' or byte == 0x7f or (byte < 0x20 and byte != '\t')) return false;
    }
    return true;
}

fn parseRelayUrl(allocator: std.mem.Allocator, url: []const u8) ?addr_mod.DialRelayTarget {
    return addr_mod.parseDialRelayUrl(allocator, url) catch null;
}

const testing = std.testing;

test "parseRelayUrl basic" {
    var parsed = parseRelayUrl(testing.allocator, "ws://127.0.0.1:8080") orelse return error.TestFailed;
    defer parsed.deinit(testing.allocator);
    try testing.expectEqualStrings("127.0.0.1", parsed.host);
    try testing.expectEqual(@as(u16, 8080), parsed.port);
    try testing.expect(!parsed.tls);
}

test "parseRelayUrl wss" {
    var parsed = parseRelayUrl(testing.allocator, "wss://relay.example.com:443/relay") orelse return error.TestFailed;
    defer parsed.deinit(testing.allocator);
    try testing.expectEqualStrings("relay.example.com", parsed.host);
    try testing.expectEqual(@as(u16, 443), parsed.port);
    try testing.expect(parsed.tls);
}

test "parseRelayUrl maps http(s) like iroh and rejects non-websocket schemes" {
    var http = parseRelayUrl(testing.allocator, "http://example.com") orelse return error.TestFailed;
    defer http.deinit(testing.allocator);
    try testing.expectEqualStrings("example.com", http.host);
    try testing.expectEqual(@as(u16, 80), http.port);
    try testing.expect(!http.tls);

    var https = parseRelayUrl(testing.allocator, "https://relay.example.com/") orelse return error.TestFailed;
    defer https.deinit(testing.allocator);
    try testing.expectEqualStrings("relay.example.com", https.host);
    try testing.expectEqual(@as(u16, 443), https.port);
    try testing.expect(https.tls);

    try testing.expect(parseRelayUrl(testing.allocator, "ftp://example.com") == null);
}

test "parseRelayUrl rejects invalid and header-injecting hosts" {
    try testing.expect(parseRelayUrl(testing.allocator, "ws://:8080/relay") == null);
    // Underscore hosts are valid WHATWG / iroh (`foo_bar.com`); RFC 1123 HostName.init
    // used to reject them. Keep a truly WHATWG-invalid host here.
    try testing.expect(parseRelayUrl(testing.allocator, "ws://[gggg::1]:8080/relay") == null);
    try testing.expect(parseRelayUrl(testing.allocator, "ws://relay.example.com\r\nInjected: yes:8080/relay") == null);
    try testing.expect(parseRelayUrl(testing.allocator, "ws://relay.example.com\x1f:8080/relay") == null);
}

test "parseRelayUrl rejects overflow numeric last labels HostName.init would accept" {
    // Mutation-RED: the old HostName.init dial validator accepted these.
    try testing.expect(parseRelayUrl(testing.allocator, "wss://example.com.0x100000000:443/relay") == null);
    try testing.expect(parseRelayUrl(testing.allocator, "wss://example.com.0xfffffffff:443/relay") == null);
    try testing.expect(parseRelayUrl(testing.allocator, "wss://foo.0x100000000:443/relay") == null);
    try testing.expect(parseRelayUrl(testing.allocator, "https://example.com.0x100000000") == null);
}

test "websocket upgrade helpers require exact status, headers, and tokens" {
    try testing.expect(validSwitchingProtocolsStatus("HTTP/1.1 101 Switching Protocols"));
    try testing.expect(!validSwitchingProtocolsStatus("HTTP/1.1 200 OK"));
    try testing.expect(!validSwitchingProtocolsStatus("HTTP/1.0 101 Switching Protocols"));
    try testing.expect(containsHttpToken("keep-alive, Upgrade", "upgrade"));
    try testing.expect(!containsHttpToken("not-an-upgrade", "upgrade"));
    try testing.expectEqualStrings("iroh-relay-v2", headerValue("Sec-WebSocket-Protocol: iroh-relay-v2", "sec-websocket-protocol").?);
    try testing.expect(headerValue("Sec-WebSocket-Protocol : iroh-relay-v2", "sec-websocket-protocol") == null);
    try testing.expect(!isValidHeaderValue("token\r\nInjected: yes"));
}

test "Client close zeroizes stored secret without touching caller copy" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    const io = threaded.io();
    var server = try relay_server.Server.init(testing.allocator, io, .{ .bind_host = "127.0.0.1", .bind_port = 0 });
    defer server.deinit();

    var watchdog_done = std.atomic.Value(bool).init(false);
    const watchdog = try std.Thread.spawn(.{}, struct {
        fn run(done: *std.atomic.Value(bool)) void {
            var wd_io = std.Io.Threaded.init(std.heap.page_allocator, .{});
            for (0..100) |_| {
                wd_io.io().sleep(std.Io.Duration.fromMilliseconds(100), .real) catch {};
                if (done.load(.acquire)) return;
            }
            std.debug.panic("relay client zeroize test watchdog timeout", .{});
        }
    }.run, .{&watchdog_done});
    defer {
        watchdog_done.store(true, .release);
        watchdog.join();
    }

    const accept_thread = try std.Thread.spawn(.{}, struct {
        fn run(srv: *relay_server.Server) void {
            srv.acceptOne() catch {};
        }
    }.run, .{&server});
    defer accept_thread.join();

    const seed = [_]u8{0x24} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    var url_buf: [64]u8 = undefined;
    const relay_url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{server.localAddress().getPort()});

    var client: Client = undefined;
    try client.connectInPlace(io, .{ .url = RelayUrl.borrowed(relay_url), .secret_key = caller_secret });
    try testing.expectEqual(seed, client.secret_key.toBytes());

    // A concurrent close must wake and quiesce the blocked receiver before it
    // destroys TLS/frame storage.
    const recv_thread = try std.Thread.spawn(.{}, struct {
        fn run(c: *Client) void {
            _ = c.recv() catch {};
        }
    }.run, .{&client});
    while (client.active_reads.load(.acquire) == 0) std.Thread.yield() catch {};
    client.close();
    recv_thread.join();
    client.close();

    try testing.expectEqual([_]u8{0} ** 32, client.secret_key.toBytes());
    try testing.expectEqual(seed, caller_secret.toBytes());
}

// ── Bounded connect / clean-up order tests (lane relay-redial) ─────────────

const TestListener = struct {
    allocator: std.mem.Allocator,
    listener: std.Io.net.Server,
    io: std.Io,
    stop: std.atomic.Value(bool) = .init(false),
    accepted: std.atomic.Value(u32) = .init(0),
    thread: ?std.Thread = null,

    fn init(allocator: std.mem.Allocator, io: std.Io) !*TestListener {
        const self = try allocator.create(TestListener);
        errdefer allocator.destroy(self);
        const bind_addr = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        const listener = try bind_addr.listen(io, .{ .reuse_address = true, .kernel_backlog = 8 });
        self.* = .{ .allocator = allocator, .listener = listener, .io = io };
        self.thread = try std.Thread.spawn(.{ .stack_size = 512 * 1024 }, acceptLoop, .{self});
        return self;
    }
    fn port(self: *const TestListener) u16 {
        return self.listener.socket.address.getPort();
    }
    fn acceptLoop(self: *TestListener) void {
        while (!self.stop.load(.acquire)) {
            const stream = self.listener.accept(self.io) catch return;
            _ = self.accepted.fetchAdd(1, .acq_rel);
            // Hold the accepted socket open and silent.
            while (!self.stop.load(.acquire)) std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
            stream.close(self.io);
            return;
        }
    }
    fn deinit(self: *TestListener) void {
        self.stop.store(true, .release);
        const ls: std.Io.net.Stream = .{ .socket = self.listener.socket };
        ls.shutdown(self.io, .both) catch {};
        if (self.thread) |t| {
            t.join();
            self.thread = null;
        }
        self.listener.deinit(self.io);
        self.allocator.destroy(self);
    }
};

test "relay-redial: dial clean-up unregisters before closing (TLS and alloc failure)" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    if (comptime builtin.os.tag == .windows) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const seed = [_]u8{0x51} ** 32;
    const sk = key.SecretKey.fromBytes(seed);

    const DialRun = struct {
        io: std.Io,
        url: []const u8,
        sk: key.SecretKey,
        dial: *Dial,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            var client: Client = undefined;
            client.connectInPlaceDialed(self.io, .{ .url = RelayUrl.borrowed(self.url), .secret_key = self.sk }, self.dial) catch |err| {
                self.err = err;
            };
        }
    };

    // 1. Allocation-failure path (plaintext): frame_buf allocation fails after
    // the TCP connect; the clean-up owner must unregister before closing.
    {
        const srv = try TestListener.init(allocator, io);
        defer srv.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "ws://127.0.0.1:{d}/relay", .{srv.port()});
        var dial = Dial.init(io, 5000);
        try dial.start();
        defer dial.finish();
        DialTestHook.reset();
        DialTestHook.armFrameAllocFail();
        DialTestHook.armPauseAfterClose();
        defer DialTestHook.reset();
        var run = DialRun{ .io = io, .url = url, .sk = sk, .dial = &dial };
        const t = try std.Thread.spawn(.{}, DialRun.run, .{&run});
        var spins: usize = 0;
        while (!DialTestHook.enteredAfterClose() and spins < 3000) : (spins += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        const entered = DialTestHook.enteredAfterClose();
        const registered = dial.streamRegistered();
        const before = dial.test_shutdown_calls.load(.acquire);
        if (entered) dial.cancel();
        const after_cancel = dial.test_shutdown_calls.load(.acquire);
        DialTestHook.releaseAfterClose();
        t.join();
        try std.testing.expect(entered);
        try std.testing.expect(!registered);
        try std.testing.expectEqual(before, after_cancel);
        try std.testing.expectEqual(@as(?anyerror, error.OutOfMemory), run.err);
        try std.testing.expectEqual(before, dial.test_shutdown_calls.load(.acquire));
    }

    // 2. TLS stage: cancel during a silent TLS handshake ends the dial; the
    // clean-up after the failed handshake unregisters before closing, so a
    // second cancel cannot shut down the already-closed descriptor.
    {
        const srv = try TestListener.init(allocator, io);
        defer srv.deinit();
        var url_buf: [64]u8 = undefined;
        const url = try std.fmt.bufPrint(&url_buf, "wss://127.0.0.1:{d}/relay", .{srv.port()});
        var dial = Dial.init(io, 5000);
        try dial.start();
        defer dial.finish();
        DialTestHook.reset();
        DialTestHook.armPauseAfterClose();
        defer DialTestHook.reset();
        var run = DialRun{ .io = io, .url = url, .sk = sk, .dial = &dial };
        const t = try std.Thread.spawn(.{}, DialRun.run, .{&run});
        var spins: usize = 0;
        while (srv.accepted.load(.acquire) == 0 and spins < 3000) : (spins += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        const accepted = srv.accepted.load(.acquire) > 0;
        if (accepted) {
            // Let the TLS ClientHello be sent and the handshake block on the answer.
            var settle: usize = 0;
            while (settle < 30) : (settle += 1) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        dial.cancel();
        var waits: usize = 0;
        while (!DialTestHook.enteredAfterClose() and waits < 3000) : (waits += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        const entered = DialTestHook.enteredAfterClose();
        const registered = dial.streamRegistered();
        const before = dial.test_shutdown_calls.load(.acquire);
        if (entered) dial.cancel();
        const after_cancel = dial.test_shutdown_calls.load(.acquire);
        DialTestHook.releaseAfterClose();
        t.join();
        try std.testing.expect(accepted);
        try std.testing.expect(entered);
        try std.testing.expect(!registered);
        try std.testing.expectEqual(before, after_cancel);
        try std.testing.expect(run.err != null);
        try std.testing.expectEqual(before, dial.test_shutdown_calls.load(.acquire));
    }
}

test "relay-redial: a name with 40 addresses is drained while the lookup runs" {
    if (comptime builtin.single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Fake = struct {
        published: usize = 0,
        fn run(context: *anyopaque, io_: std.Io, results: *std.Io.Queue(std.Io.net.HostName.LookupResult)) anyerror!void {
            const self: *@This() = @ptrCast(@alignCast(context));
            defer results.close(io_);
            var i: usize = 0;
            while (i < 40) : (i += 1) {
                const addr = std.Io.net.IpAddress.parse("127.0.0.1", @intCast(10000 + i)) catch unreachable;
                // One blocking putOne per address, as the pinned resolver
                // does for DNS answers and `/etc/hosts` entries.
                try results.putOne(io_, .{ .address = addr });
                self.published = i + 1;
            }
        }
    };
    var fake: Fake = .{};
    var results_buf: [max_lookup_addresses]std.Io.net.HostName.LookupResult = undefined;
    var results: std.Io.Queue(std.Io.net.HostName.LookupResult) = .init(&results_buf);
    var kept: [max_lookup_addresses]std.Io.net.IpAddress = undefined;
    const Drain = struct {
        io: std.Io,
        fake: *Fake,
        results: *std.Io.Queue(std.Io.net.HostName.LookupResult),
        kept: *[max_lookup_addresses]std.Io.net.IpAddress,
        kept_len: usize = 0,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            const producer = LookupProducer{ .context = self.fake, .run = Fake.run };
            self.kept_len = drainLookup(self.io, producer, self.results, self.kept) catch |err| blk: {
                self.err = err;
                break :blk 0;
            };
        }
    };
    var d = Drain{ .io = io, .fake = &fake, .results = &results, .kept = &kept };
    const t = try std.Thread.spawn(.{}, Drain.run, .{&d});
    var waited: usize = 0;
    while (!d.done.load(.acquire) and waited < 2000) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    // A producer that nobody drains blocks in putOne; drain here so a tree
    // without the fix fails the assertion below instead of hanging.
    var unblock: usize = 0;
    while (!d.done.load(.acquire) and unblock < 5000) : (unblock += 1) {
        var r: [1]std.Io.net.HostName.LookupResult = undefined;
        const n = results.getUncancelable(io, &r, 0) catch 0;
        if (n == 0) std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    t.join();
    try std.testing.expect(d.err == null);
    try std.testing.expectEqual(@as(usize, 40), fake.published);
    try std.testing.expectEqual(@as(usize, max_lookup_addresses), d.kept_len);
    try std.testing.expectEqual(@as(u16, 10000), std.Io.net.IpAddress.getPort(kept[0]));
    try std.testing.expectEqual(@as(u16, 10015), std.Io.net.IpAddress.getPort(kept[max_lookup_addresses - 1]));
}

comptime {
    if (!@import("builtin").is_test) {
        // The production skip-verify surface is closed: no boolean field.
        for (@typeInfo(ClientConfig).@"struct".fields) |f| {
            if (std.mem.eql(u8, f.name, "insecure_skip_verify"))
                @compileError("relay.ClientConfig.insecure_skip_verify must be absent outside builtin.is_test");
        }
    }
}
