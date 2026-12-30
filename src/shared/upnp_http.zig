//! One plain HTTP exchange, no connection pool, redirects or worker. Zig 0.16
//! Threaded doesn't implement connect timeouts. Keep the fd nonblocking even
//! after poll: readiness is advisory, and progress never resets the deadline.
//!
//! Compile-check the Darwin socket calls without running a cross binary:
//! zig test -target aarch64-macos -lc -fno-emit-bin --test-filter "UPnP deadline:" src/shared/portmapper.zig
const std = @import("std");
const posix = std.posix;
const sys = posix.system;
const Io = std.Io;
const Ip = Io.net.IpAddress;
const ip_text = @import("x509_validation").ip_text;

pub const Budget = struct {
    end_ms: u64,
    stop: ?*const std.atomic.Value(bool) = null,
    responder: ?Ip = null,

    fn check(self: Budget, io: Io) !void {
        if (self.stop) |flag| if (flag.load(.acquire)) return error.AlreadyReleased;
        if (nowMs(io) >= self.end_ms) return error.Timeout;
    }
};

pub fn nowMs(io: Io) u64 {
    return @intCast(Io.Clock.now(.awake, io).toMilliseconds());
}

const Socket = struct {
    io: Io,
    fd: posix.fd_t,
    end_ms: u64,
    reader: Io.Reader,

    fn wait(self: *Socket, events: i16) !void {
        var fds = [_]posix.pollfd{.{ .fd = self.fd, .events = events, .revents = 0 }};
        while (true) {
            const left = self.end_ms -| nowMs(self.io);
            if (left == 0) return error.Timeout;
            const rc = sys.poll(&fds, 1, std.math.lossyCast(i32, left));
            switch (posix.errno(rc)) {
                .INTR => continue,
                .SUCCESS => if (rc != 0 and nowMs(self.io) < self.end_ms) return else return error.Timeout,
                else => return error.HttpFailed,
            }
        }
    }

    fn connect(self: *Socket, addr: Ip) !void {
        const flags = sys.fcntl(self.fd, posix.F.GETFL, @as(usize, 0));
        if (posix.errno(flags) != .SUCCESS) return error.HttpFailed;
        const nonblock: u32 = @bitCast(posix.O{ .NONBLOCK = true });
        if (posix.errno(sys.fcntl(self.fd, posix.F.SETFL, @as(usize, @intCast(flags)) | nonblock)) != .SUCCESS) return error.HttpFailed;
        var storage: Io.Threaded.PosixAddress = undefined;
        const len = Io.Threaded.addressToPosix(&addr, &storage);
        switch (posix.errno(sys.connect(self.fd, &storage.any, len))) {
            .SUCCESS => return,
            .INPROGRESS, .INTR => try self.wait(posix.POLL.OUT),
            else => return error.HttpFailed,
        }
        var err: c_int = 0;
        var size: posix.socklen_t = @sizeOf(c_int);
        if (posix.errno(sys.getsockopt(self.fd, posix.SOL.SOCKET, posix.SO.ERROR, @ptrCast(&err), &size)) != .SUCCESS or err != 0) return error.HttpFailed;
    }

    fn send(self: *Socket, bytes: []const u8) !void {
        var rest = bytes;
        while (rest.len != 0) {
            try self.wait(posix.POLL.OUT);
            const rc = sys.sendto(self.fd, rest.ptr, rest.len, posix.MSG.NOSIGNAL, null, 0);
            switch (posix.errno(rc)) {
                .INTR, .AGAIN => continue,
                .SUCCESS => if (rc == 0) return error.HttpFailed else {
                    rest = rest[@intCast(rc)..];
                },
                else => return error.HttpFailed,
            }
        }
    }

    fn stream(r: *Io.Reader, _: *Io.Writer, _: Io.Limit) Io.Reader.StreamError!usize {
        const self: *Socket = @alignCast(@fieldParentPtr("reader", r));
        if (r.seek == r.end) {
            r.seek = 0;
            r.end = 0;
        }
        const dst = r.buffer[r.end..];
        if (dst.len == 0) return error.ReadFailed;
        while (true) {
            self.wait(posix.POLL.IN) catch return error.ReadFailed;
            const rc = sys.recvfrom(self.fd, dst.ptr, dst.len, 0, null, null);
            switch (posix.errno(rc)) {
                .INTR, .AGAIN => continue,
                .SUCCESS => {
                    if (rc == 0) return error.EndOfStream;
                    r.end += @intCast(rc);
                    return 0;
                },
                else => return error.ReadFailed,
            }
        }
    }
};

pub const Reply = struct { ok_status: bool, body: []u8 };
pub const Soap = struct { action: []const u8, body: []const u8 };

pub const ExchangeError = Ip.BindError || Io.Writer.Error || error{ HttpFailed, AlreadyReleased, Timeout, ReplyLost };

pub fn exchange(allocator: std.mem.Allocator, io: Io, budget: Budget, host: []const u8, port: u16, uri: std.Uri, soap: ?Soap, max_body: usize) ExchangeError!Reply {
    if (@import("builtin").os.tag == .windows) return error.HttpFailed;
    // SSDP already supplied an address. For a named IGD use its responder
    // address and preserve the HTTP Host, never do unbounded DNS here.
    var addr = ip_text.parseLiteral(host) catch budget.responder orelse return error.HttpFailed;
    addr.setPort(port);
    if (std.mem.indexOfAny(u8, host, "\r\n ") != null) return error.HttpFailed;
    try budget.check(io);
    const bind: Ip = switch (addr) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    const sock = try bind.bind(io, .{ .mode = .stream, .protocol = .tcp });
    defer sock.close(io);
    var buf: [16 * 1024]u8 = undefined;
    var socket: Socket = .{
        .fd = sock.handle,
        .io = io,
        .end_ms = budget.end_ms,
        .reader = .{ .vtable = &.{ .stream = Socket.stream }, .buffer = &buf, .seek = 0, .end = 0 },
    };
    var head = Io.Writer.fixed(&buf);
    try head.writeAll(if (soap != null) "POST " else "GET ");
    try uri.writeToStream(&head, .{ .path = true, .query = true });
    if (std.mem.indexOfAny(u8, head.buffered(), "\r\n") != null) return error.HttpFailed;
    try head.print(" HTTP/1.1\r\nHost: {s}:{d}\r\nConnection: close\r\n", .{ host, port });
    if (soap) |post| try head.print("Content-Type: text/xml\r\nSOAPAction: {s}\r\nContent-Length: {d}\r\n", .{ post.action, post.body.len });
    try head.writeAll("\r\n");
    try budget.check(io);
    try socket.connect(addr);
    try socket.send(head.buffered());
    if (soap) |post| try socket.send(post.body);
    // Before the last send a failure cannot have created a mapping. After
    // it, timeout, EOF and transport failure are all ambiguous.
    return receive(allocator, &socket, max_body) catch return error.ReplyLost;
}

fn receive(allocator: std.mem.Allocator, socket: *Socket, max_body: usize) !Reply {
    var reader: std.http.Reader = .{ .in = &socket.reader, .interface = undefined, .state = .ready, .max_head_len = socket.reader.buffer.len };
    const head = try std.http.Client.Response.Head.parse(try reader.receiveHead());
    if (head.transfer_encoding == .chunked) return .{
        .ok_status = head.status == .ok,
        .body = try readChunks(allocator, &socket.reader, max_body),
    };
    const body = reader.bodyReader(&.{}, .none, head.content_length);
    const bytes = try body.allocRemaining(allocator, .limited(max_body + 1));
    errdefer allocator.free(bytes);
    if (bytes.len > max_body or (head.content_length != null and head.content_length.? != bytes.len)) return error.HttpFailed;
    return .{ .ok_status = head.status == .ok, .body = bytes };
}

// Validate the payload length before adding any framing bytes. Zig 0.16's
// HTTP body reader adds two to the untrusted u64 size before consuming it.
fn readChunks(allocator: std.mem.Allocator, in: *Io.Reader, max_body: usize) ![]u8 {
    var body: std.ArrayList(u8) = .empty;
    defer body.deinit(allocator);
    while (true) {
        const line = try in.takeDelimiterInclusive('\n');
        var parser: std.http.ChunkParser = .init;
        if (parser.feed(line) != line.len or parser.state != .data) return error.HttpFailed;
        if (parser.chunk_len > max_body - body.items.len) return error.HttpFailed;
        if (parser.chunk_len == 0) break;
        try in.appendExact(allocator, &body, @intCast(parser.chunk_len));
        if (!std.mem.eql(u8, try in.take(2), "\r\n")) return error.HttpFailed;
    }
    var remaining = in.buffer.len;
    while (true) {
        const trailer = try in.takeDelimiterInclusive('\n');
        if (trailer.len > remaining) return error.HttpFailed;
        remaining -= trailer.len;
        if (std.mem.eql(u8, trailer, "\r\n")) return body.toOwnedSlice(allocator);
    }
}
