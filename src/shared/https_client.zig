//! In-tree HTTPS client (GET/PUT) over the X.509-validated TLS path.
//!
//! Replaces `std.http.Client` for DoH, pkarr publish/resolve, the pkarr CLI
//! and endpoint publish. Deliberately small:
//!   * one request per connection (`Connection: close`), no pooling;
//!   * bounded header / body handling (content-length, chunked, read-to-EOF);
//!   * returns on the head alone for 1xx/204/304 (so a bare `204 No Content`
//!     keep-alive response can never trigger a body-drain hang);
//!   * does NOT follow redirects — a 3xx is returned as its status and callers
//!     treat a non-success status as `error.UnexpectedHttpStatus` (a deliberate
//!     deviation from `std.http.Client.fetch`'s redirect following, chosen to
//!     avoid re-targeting a validated TLS connection to a different host);
//!   * trust selection is explicit (`tls_wrapper.CaTlsConfig`): system roots
//!     or a caller-supplied anchor PEM/DER bundle, threaded into
//!     `tls_wrapper.TlsClient` whose handshake validates the peer chain via
//!     the shared X.509 path validator.
//!
//! Production builds accept HTTPS only. Plaintext `http://` and fixture trust
//! overrides exist ONLY under `builtin.is_test` as explicit caller-supplied
//! `CaTlsConfig` values (never hostname- or environment-derived). X.509 FR4:
//! the explicit build-time `-Dtest_utils=true` option (default off, upstream
//! iroh `test-utils` parity) is the one exception on `CaTlsConfig`; default
//! and release builds have no skip variant or skip path.

const std = @import("std");
const builtin = @import("builtin");
const http_body = @import("http_body.zig");
const ip_text = @import("x509_validation").ip_text;
const tls_wrapper = @import("relay/tls_wrapper.zig");

pub const CaTlsConfig = tls_wrapper.CaTlsConfig;

pub const Error = error{
    InvalidUrl,
    UnsupportedScheme,
    UnsupportedTrustMode,
    InvalidTrustAnchor,
    ConnectionFailed,
    TlsHandshakeFailed,
    WriteFailed,
    ReadFailed,
    ProtocolError,
    HeadersTooLarge,
    BodyTooLarge,
    OutOfMemory,
};

/// Maximum total response-header bytes (status line + headers + trailers).
pub const max_header_bytes: usize = 16 * 1024;
/// Maximum single header/status line bytes.
pub const max_line_bytes: usize = 4 * 1024;

pub const Options = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    trust: CaTlsConfig = .system_roots,
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    trust: CaTlsConfig,

    pub fn init(options: Options) Client {
        return .{
            .allocator = options.allocator,
            .io = options.io,
            .trust = options.trust,
        };
    }

    pub const GetOptions = struct {
        url: []const u8,
        /// Optional `Accept` header value.
        accept: ?[]const u8 = null,
        /// Fixed/bounded caller-owned writer for the response body.
        body: *std.Io.Writer,
        /// Caller-supplied bound on the response body bytes; exceeding it is
        /// `error.BodyTooLarge` (never an unbounded allocation).
        max_body: usize,
    };

    pub const GetResult = struct {
        status: std.http.Status,
    };

    /// GET `url`, streaming the body into `options.body` (bounded by
    /// `options.max_body`). Returns the HTTP status; callers apply their own
    /// status policy (`UnexpectedHttpStatus` etc.).
    pub fn get(self: *Client, options: GetOptions) Error!GetResult {
        const status = try self.exchange(.{
            .method = "GET",
            .url = options.url,
            .accept = options.accept,
            .payload = null,
            .content_type = null,
            .body = options.body,
            .max_body = options.max_body,
        });
        return .{ .status = status };
    }

    pub const PutOptions = struct {
        url: []const u8,
        content_type: []const u8,
        payload: []const u8,
        /// Optional body sink; null drains/discards the response body. The
        /// bound still applies.
        body: ?*std.Io.Writer = null,
        max_body: usize = 4096,
    };

    /// PUT `payload` to `url`; returns the response status. A bare 204 returns
    /// on the response head alone.
    pub fn put(self: *Client, options: PutOptions) Error!std.http.Status {
        return self.exchange(.{
            .method = "PUT",
            .url = options.url,
            .accept = null,
            .payload = options.payload,
            .content_type = options.content_type,
            .body = options.body,
            .max_body = options.max_body,
        });
    }

    const ExchangeOptions = struct {
        method: []const u8,
        url: []const u8,
        accept: ?[]const u8,
        payload: ?[]const u8,
        content_type: ?[]const u8,
        body: ?*std.Io.Writer,
        max_body: usize,
    };

    fn exchange(self: *Client, options: ExchangeOptions) Error!std.http.Status {
        const uri = std.Uri.parse(options.url) catch return error.InvalidUrl;
        const is_https = std.ascii.eqlIgnoreCase(uri.scheme, "https");
        const is_http = std.ascii.eqlIgnoreCase(uri.scheme, "http");
        if (!is_https and !is_http) return error.UnsupportedScheme;
        const plaintext_allowed = tls_wrapper.allowsPlaintextFixture(self.trust);
        if (is_http and !plaintext_allowed) return error.UnsupportedScheme;

        var host_buf: [std.Io.net.HostName.max_len]u8 = undefined;
        const host_name = uri.getHost(&host_buf) catch return error.InvalidUrl;
        const host = host_name.bytes;
        const default_port: u16 = if (is_https) 443 else 80;
        const port = uri.port orelse default_port;

        const stream = connectHost(self.io, host, port) catch return error.ConnectionFailed;
        var stream_open = true;
        defer if (stream_open) stream.close(self.io);

        var tls_client: ?*tls_wrapper.TlsClient = null;
        if (is_https) {
            tls_client = tls_wrapper.TlsClient.connect(self.allocator, self.io, stream, host, self.trust) catch |err| {
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    error.InvalidTrustAnchor => error.InvalidTrustAnchor,
                    error.UnsupportedTrustMode => error.UnsupportedTrustMode,
                    else => error.TlsHandshakeFailed,
                };
            };
            stream_open = false; // TlsClient owns and closes the stream
        }
        defer if (tls_client) |tc| tc.deinit();

        // Plain-fixture path buffers (test-only); TLS path uses TlsClient's own.
        var plain_rbuf: [8192]u8 = undefined;
        var plain_wbuf: [8192]u8 = undefined;
        var plain_reader: std.Io.net.Stream.Reader = undefined;
        var plain_writer: std.Io.net.Stream.Writer = undefined;
        var reader: *std.Io.Reader = undefined;
        var writer: *std.Io.Writer = undefined;
        if (tls_client) |tc| {
            reader = tc.reader();
            writer = tc.writer();
        } else {
            plain_reader = stream.reader(self.io, &plain_rbuf);
            plain_writer = stream.writer(self.io, &plain_wbuf);
            reader = &plain_reader.interface;
            writer = &plain_writer.interface;
        }

        // ---- request ----
        writeHead(writer, options, uri, host, port, default_port) catch |err| return mapWriteError(err);
        if (options.payload) |payload| {
            writer.writeAll(payload) catch |err| return mapWriteError(err);
        }
        writer.flush() catch |err| return mapWriteError(err);

        // ---- response head ----
        var head_total: usize = 0;
        var status: std.http.Status = undefined;
        var content_length: ?u64 = null;
        var chunked = false;
        while (true) {
            const status_line = (try readLine(reader, &head_total, max_line_bytes)) orelse return error.ProtocolError;
            status = parseStatusLine(status_line) catch return error.ProtocolError;
            content_length = null;
            chunked = false;
            while (true) {
                const header_line = (try readLine(reader, &head_total, max_line_bytes)) orelse return error.ProtocolError;
                if (header_line.len == 0) break;
                try parseResponseHeader(header_line, &content_length, &chunked);
            }
            if (chunked and content_length != null) return error.ProtocolError;
            // 1xx (except 101 Switching Protocols, which is a final status for
            // our purposes) precede the real response head: keep reading.
            if (status.class() == .informational and status != .switching_protocols) continue;
            break;
        }

        const bodiless = status.class() == .informational or
            status == .no_content or
            status == .not_modified or
            std.mem.eql(u8, options.method, "HEAD");
        if (bodiless) return status;

        // ---- body ----
        {
            var scratch: [4096]u8 = undefined;
            http_body.readResponseBody(reader, options.body, options.max_body, .{
                .content_length = content_length,
                .chunked = chunked,
            }, &scratch) catch |err| return mapBodyError(err);
        }
        return status;
    }
};

fn mapWriteError(err: std.Io.Writer.Error) Error {
    return switch (err) {
        error.WriteFailed => error.WriteFailed,
    };
}

fn stripBrackets(host: []const u8) []const u8 {
    if (host.len >= 2 and host[0] == '[' and host[host.len - 1] == ']') return host[1 .. host.len - 1];
    return host;
}

fn connectHost(io: std.Io, host: []const u8, port: u16) !std.Io.net.Stream {
    const bare = stripBrackets(host);
    if (ip_text.parse(bare, port)) |addr| {
        return addr.connect(io, .{ .mode = .stream });
    } else |_| {}
    const host_name = std.Io.net.HostName.init(host) catch return error.InvalidUrl;
    return host_name.connect(io, port, .{ .mode = .stream });
}

fn writeHead(
    writer: *std.Io.Writer,
    options: Client.ExchangeOptions,
    uri: std.Uri,
    host: []const u8,
    port: u16,
    default_port: u16,
) std.Io.Writer.Error!void {
    try writer.print("{s} ", .{options.method});
    if (uri.path.isEmpty()) {
        try writer.writeAll("/");
    } else {
        try writer.print("{f}", .{std.fmt.alt(uri.path, .formatPath)});
    }
    if (uri.query) |q| try writer.print("?{f}", .{std.fmt.alt(q, .formatQuery)});
    try writer.writeAll(" HTTP/1.1\r\nHost: ");
    if (std.mem.indexOfScalar(u8, host, ':') != null and (host.len == 0 or host[0] != '[')) {
        try writer.print("[{s}]", .{host});
    } else {
        try writer.writeAll(host);
    }
    if (port != default_port) try writer.print(":{d}", .{port});
    try writer.writeAll("\r\nConnection: close\r\n");
    if (options.accept) |accept| {
        try writer.print("Accept: {s}\r\n", .{accept});
    }
    if (options.payload) |payload| {
        try writer.print("Content-Type: {s}\r\nContent-Length: {d}\r\n", .{
            options.content_type orelse "application/octet-stream",
            payload.len,
        });
    }
    try writer.writeAll("\r\n");
}

fn readLine(reader: *std.Io.Reader, total: *usize, line_limit: usize) Error!?[]const u8 {
    const maybe = reader.takeDelimiter('\n') catch |err| switch (err) {
        error.ReadFailed => return error.ReadFailed,
        error.StreamTooLong => return error.HeadersTooLarge,
    };
    const raw = maybe orelse return null;
    if (raw.len > line_limit) return error.HeadersTooLarge;
    total.* += raw.len + 1;
    if (total.* > max_header_bytes) return error.HeadersTooLarge;
    return std.mem.trimEnd(u8, raw, "\r");
}

fn parseStatusLine(line: []const u8) !std.http.Status {
    if (line.len < 12) return error.ProtocolError;
    if (!std.mem.startsWith(u8, line, "HTTP/1.")) return error.ProtocolError;
    if (line[7] != '0' and line[7] != '1') return error.ProtocolError;
    if (line[8] != ' ') return error.ProtocolError;
    const code_txt = line[9..12];
    for (code_txt) |c| {
        if (!std.ascii.isDigit(c)) return error.ProtocolError;
    }
    const code = std.fmt.parseInt(u16, code_txt, 10) catch return error.ProtocolError;
    if (code < 100 or code > 599) return error.ProtocolError;
    return @enumFromInt(@as(u10, @intCast(code)));
}

fn parseResponseHeader(line: []const u8, content_length: *?u64, chunked: *bool) Error!void {
    const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.ProtocolError;
    const name = std.mem.trim(u8, line[0..colon], " \t");
    const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
    if (std.ascii.eqlIgnoreCase(name, "content-encoding")) {
        // No Accept-Encoding is sent: only identity is lawful here.
        if (!std.ascii.eqlIgnoreCase(value, "identity")) return error.ProtocolError;
    } else if (std.ascii.eqlIgnoreCase(name, "content-length")) {
        if (std.mem.indexOfScalar(u8, value, ',') != null) return error.ProtocolError;
        const n = std.fmt.parseInt(u64, value, 10) catch return error.ProtocolError;
        if (content_length.*) |existing| {
            if (existing != n) return error.ProtocolError;
        }
        content_length.* = n;
    } else if (std.ascii.eqlIgnoreCase(name, "transfer-encoding")) {
        var tokens = std.mem.splitScalar(u8, value, ',');
        var saw_chunked = false;
        while (tokens.next()) |tok| {
            const t = std.mem.trim(u8, tok, " \t");
            if (t.len == 0) continue;
            if (std.ascii.eqlIgnoreCase(t, "chunked")) {
                saw_chunked = true;
            } else if (std.ascii.eqlIgnoreCase(t, "identity")) {
                continue;
            } else {
                return error.ProtocolError;
            }
        }
        if (!saw_chunked) return error.ProtocolError;
        chunked.* = true;
    }
}

fn mapBodyError(err: http_body.Error) Error {
    return switch (err) {
        error.BodyTooLarge => error.BodyTooLarge,
        error.ProtocolError, error.UnsupportedContentEncoding => error.ProtocolError,
        error.ReadFailed => error.ReadFailed,
        error.WriteFailed => error.WriteFailed,
        error.ExpectationFailed => error.ProtocolError,
    };
}

// ---------------------------------------------------------------------------
// Tests: real loopback TLS fixtures through the production client path.
// ---------------------------------------------------------------------------

const testing = std.testing;

// httpcrash: a tiny hostile plaintext server (test fixture policy) that
// answers each connection with a fixed byte string, then closes. The client
// must error (not crash) on every hostile framing, and an ordinary response
// after each must still parse — proving the process survived.
const CrashHostileServer = struct {
    listener: *std.Io.net.Server,
    io: std.Io,
    reply: []const u8,
    count: usize,
    fn run(self: *@This()) void {
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            var stream = self.listener.accept(self.io) catch return;
            defer stream.close(self.io);
            var wbuf: [4096]u8 = undefined;
            var writer = stream.writer(self.io, &wbuf);
            // Drain the request head line by line until the empty line.
            // (readSliceShort on a 2048 buffer waited for the buffer to fill
            // or EOF — the client, waiting for our reply, never sent more:
            // the hang the coordinator's stacks showed.)
            var rbuf: [4096]u8 = undefined;
            var reader = stream.reader(self.io, &rbuf);
            while (true) {
                const line = reader.interface.takeDelimiterInclusive('\n') catch break;
                if (std.mem.eql(u8, line, "\r\n") or std.mem.eql(u8, line, "\n")) break;
            }
            writer.interface.writeAll(self.reply) catch {};
            writer.interface.flush() catch {};
        }
    }
};

test "httpcrash: https_client survives hostile chunk sizes from server" {
    const allocator = testing.allocator;
    const io = testing.io;
    // Self-limiting: a hang fails this test by name in 30 s instead of
    // holding a build slot (pattern: online_test_watchdog.zig).
    const watchdog_mod = @import("online_test_watchdog.zig");
    var watchdog: watchdog_mod.Watchdog = .{};
    try watchdog.start(io, "httpcrash https_client hostile server");
    defer watchdog.stop();

    const Case = struct { label: []const u8, reply: []const u8, expect_error: ?anyerror };
    const cases = [_]Case{
        .{ .label = "client chunk ffffffffffffffff first", .reply = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nffffffffffffffff\r\nAB", .expect_error = error.BodyTooLarge },
        .{ .label = "client chunk fffffffffffffffe first", .reply = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nfffffffffffffffe\r\nAB", .expect_error = error.BodyTooLarge },
        .{ .label = "client chunk ffffffffffffffff later", .reply = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nAB\r\nffffffffffffffff\r\nAB", .expect_error = error.BodyTooLarge },
        .{ .label = "client cut-off chunked body", .reply = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n4\r\nWi", .expect_error = error.ReadFailed },
        .{ .label = "client cut-off content-length body", .reply = "HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\nAB", .expect_error = error.ReadFailed },
        .{ .label = "client duplicate differing content-length", .reply = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\ncontent-length: 3\r\n\r\nAB", .expect_error = error.ProtocolError },
        .{ .label = "client content-length plus chunked", .reply = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\ntransfer-encoding: chunked\r\n\r\n2\r\nAB\r\n0\r\n\r\n", .expect_error = error.ProtocolError },
        .{ .label = "client content-encoding gzip", .reply = "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: 2\r\n\r\nAB", .expect_error = error.ProtocolError },
        .{ .label = "client honest chunked control", .reply = "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n2\r\nAB\r\n0\r\nX-T: v\r\n\r\n", .expect_error = null },
    };

    var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    const url = try std.fmt.allocPrint(allocator, "http://127.0.0.1:{d}/", .{port});
    defer allocator.free(url);

    // One server thread per case (serve exactly one connection, then exit):
    // a crash in the client would kill this binary, which is the point.
    for (cases) |c| {
        std.debug.print("httpcrash-case {s}\n", .{c.label});
        var server: CrashHostileServer = .{ .listener = &listener, .io = io, .reply = c.reply, .count = 1 };
        const thread = try std.Thread.spawn(.{}, CrashHostileServer.run, .{&server});
        defer thread.join();
        var client: Client = .init(.{ .allocator = allocator, .io = io, .trust = .plaintext_for_test });
        var body_buf: [64]u8 = undefined;
        var body: std.Io.Writer = .fixed(&body_buf);
        const got = client.get(.{ .url = url, .body = &body, .max_body = 1024 });
        if (c.expect_error) |want| {
            try testing.expectError(want, got);
        } else {
            const result = try got;
            try testing.expectEqual(.ok, result.status);
            try testing.expectEqualStrings("AB", body.buffered());
        }
        // Ordinary control after each hostile message (fresh server+client).
        std.debug.print("httpcrash-control-after {s}\n", .{c.label});
        var control: CrashHostileServer = .{ .listener = &listener, .io = io, .reply = "HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nOK", .count = 1 };
        const cthread = try std.Thread.spawn(.{}, CrashHostileServer.run, .{&control});
        defer cthread.join();
        var body2_buf: [64]u8 = undefined;
        var body2: std.Io.Writer = .fixed(&body2_buf);
        const ok = try client.get(.{ .url = url, .body = &body2, .max_body = 1024 });
        try testing.expectEqual(.ok, ok.status);
        try testing.expectEqualStrings("OK", body2.buffered());
    }
}

test "https_client: rejects non-https schemes outside plaintext fixture policy" {
    // In a test build the plaintext policy is still EXPLICIT: without it,
    // http:// is refused just like a production build.
    var sink_buf: [64]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var client: Client = .init(.{ .allocator = testing.allocator, .io = testing.io, .trust = .system_roots });
    try testing.expectError(error.UnsupportedScheme, client.get(.{
        .url = "http://127.0.0.1:1/",
        .body = &sink,
        .max_body = sink_buf.len,
    }));
    try testing.expectError(error.UnsupportedScheme, client.get(.{
        .url = "ftp://127.0.0.1:1/",
        .body = &sink,
        .max_body = sink_buf.len,
    }));
}
