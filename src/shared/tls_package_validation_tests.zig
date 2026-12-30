//! Fetched `ianic/tls.zig` package (materialized with
//! `patches/tls-x509-validation.patch`) X.509 validation tests.
//!
//! Runs the real production `tls.client` parser path with `insecure_skip_verify
//! = false`:
//!   * TLS 1.3 in-process `tls.server` fixtures (real loopback TCP sockets);
//!   * TLS 1.2 against a loopback `openssl s_server` fixture.
//! The exact attack chains `[F, L]` and `[F, L, I]` must fail inside the client
//! at certificate validation (typed error), not later.

const std = @import("std");
const testing = std.testing;
const tls = @import("tls");
const x509 = @import("x509_validation");

const corpus = "relay-testdata/x509-corpus";
const test_clock: i64 = 1797681600; // 2026-12-19T12:00:00Z

fn clockTsAt(sec: i64) std.Io.Timestamp {
    return std.Io.Timestamp.fromNanoseconds(@as(i96, sec) * @as(i96, std.time.ns_per_s));
}

fn clockTs() std.Io.Timestamp {
    return clockTsAt(test_clock);
}

fn readCorpusFile(alloc: std.mem.Allocator, io: std.Io, name: []const u8) ![]u8 {
    const path = try std.fmt.allocPrint(alloc, corpus ++ "/{s}", .{name});
    defer alloc.free(path);
    return std.Io.Dir.cwd().readFileAlloc(io, path, alloc, .limited(512 * 1024));
}

fn joinPems(alloc: std.mem.Allocator, io: std.Io, cert_names: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(alloc);
    for (cert_names) |name| {
        const p = try std.fmt.allocPrint(alloc, "{s}.pem", .{name});
        defer alloc.free(p);
        const pem = try readCorpusFile(alloc, io, p);
        defer alloc.free(pem);
        try out.appendSlice(alloc, pem);
    }
    return out.toOwnedSlice(alloc);
}

fn anchorBundle(alloc: std.mem.Allocator, io: std.Io, anchor_names: []const []const u8) !tls.config.cert.Bundle {
    var bundle: tls.config.cert.Bundle = .empty;
    errdefer bundle.deinit(alloc);
    for (anchor_names) |name| {
        const rel = try std.fmt.allocPrint(alloc, corpus ++ "/{s}.pem", .{name});
        defer alloc.free(rel);
        const abs = try std.Io.Dir.cwd().realPathFileAlloc(io, rel, alloc);
        defer alloc.free(abs);
        try bundle.addCertsFromFilePathAbsolute(alloc, io, clockTs(), abs);
    }
    return bundle;
}

const ServerCtx = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    listener: *std.Io.net.Server,
    cert_pem: []const u8,
    key_pem: []const u8,
    result: ?anyerror = null,

    fn run(self: *ServerCtx) void {
        const stream = self.listener.accept(self.io) catch |err| {
            self.result = err;
            return;
        };
        defer stream.close(self.io);
        self.serve(stream) catch |err| {
            self.result = err;
        };
    }

    fn serve(self: *ServerCtx, stream: std.Io.net.Stream) !void {
        var rbuf: [tls.input_buffer_len]u8 = undefined;
        var wbuf: [tls.output_buffer_len]u8 = undefined;
        var r = stream.reader(self.io, &rbuf);
        var w = stream.writer(self.io, &wbuf);
        var auth = try tls.config.CertKeyPair.fromSlice(self.allocator, self.io, self.cert_pem, self.key_pem);
        defer auth.deinit(self.allocator);
        var rng_impl: std.Random.IoSource = .{ .io = self.io };
        var conn = try tls.server(&r.interface, &w.interface, .{
            .auth = &auth,
            .now = clockTs(),
            .rng = rng_impl.interface(),
        });
        defer conn.close() catch {};
        var cr_buf: [256]u8 = undefined;
        var cw_buf: [256]u8 = undefined;
        var cr = conn.reader(&cr_buf);
        var cw = conn.writer(&cw_buf);
        var msg: [4]u8 = undefined;
        try cr.interface.readSliceAll(&msg);
        try cw.interface.writeAll(&msg);
        try cw.interface.flush();
    }
};

const HandshakeCase = struct {
    chain: []const []const u8,
    key_name: []const u8,
    anchors: []const []const u8,
    host: []const u8 = "localhost",
    skip_verify: bool = false,
    cipher_suites: []const tls.config.CipherSuite = tls.config.cipher_suites.all,
    now: ?i64 = null,
    expect_err: ?anyerror = null,
};

fn runTls13Handshake(c: HandshakeCase) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;

    const cert_pem = try joinPems(a, io, c.chain);
    const key_path = try std.fmt.allocPrint(a, "key_{s}.pem", .{c.key_name});
    const key_pem = try readCorpusFile(a, io, key_path);

    var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);

    var ctx: ServerCtx = .{
        .allocator = a,
        .io = io,
        .listener = &listener,
        .cert_pem = cert_pem,
        .key_pem = key_pem,
    };
    const thread = try std.Thread.spawn(.{}, ServerCtx.run, .{&ctx});

    const stream = try listener.socket.address.connect(io, .{ .mode = .stream });
    var stream_closed = false;
    defer if (!stream_closed) stream.close(io);

    const bundle = try anchorBundle(a, io, c.anchors);
    var rbuf: [tls.input_buffer_len]u8 = undefined;
    var wbuf: [tls.output_buffer_len]u8 = undefined;
    var r = stream.reader(io, &rbuf);
    var w = stream.writer(io, &wbuf);

    var rng_impl: std.Random.IoSource = .{ .io = io };
    const res = tls.client(&r.interface, &w.interface, .{
        .host = c.host,
        .root_ca = bundle,
        .insecure_skip_verify = c.skip_verify,
        .now = clockTsAt(c.now orelse test_clock),
        .rng = rng_impl.interface(),
        .cipher_suites = c.cipher_suites,
    });

    var conn: ?tls.Connection = null;
    var got_err: ?anyerror = null;
    if (res) |v| {
        conn = v;
        var cr_buf: [256]u8 = undefined;
        var cw_buf: [256]u8 = undefined;
        var cr = conn.?.reader(&cr_buf);
        var cw = conn.?.writer(&cw_buf);
        cw.interface.writeAll("ping") catch |e| {
            got_err = e;
        };
        if (got_err == null) cw.interface.flush() catch |e| {
            got_err = e;
        };
        var resp: [4]u8 = undefined;
        if (got_err == null) cr.interface.readSliceAll(&resp) catch |e| {
            got_err = e;
        };
        if (got_err == null and !std.mem.eql(u8, &resp, "ping")) got_err = error.EchoMismatch;
    } else |err| {
        got_err = err;
    }

    if (conn) |*v| {
        v.close() catch {};
    }
    stream.close(io);
    stream_closed = true;
    thread.join();

    if (c.expect_err) |want| {
        if (got_err) |got| {
            if (got != want) {
                std.debug.print("expected {s}, got {s}\n", .{ @errorName(want), @errorName(got) });
                return error.TestUnexpectedError;
            }
        } else {
            std.debug.print("expected {s}, handshake accepted\n", .{@errorName(want)});
            return error.TestExpectedRejection;
        }
    } else {
        if (got_err) |got| {
            std.debug.print("expected success, got {s}\n", .{@errorName(got)});
            return error.TestUnexpectedError;
        }
    }
}

// ---- TLS 1.2 via a loopback openssl s_server fixture ------------------------

const Tls12Case = struct {
    chain: []const []const u8,
    key_name: []const u8,
    anchors: []const []const u8,
    host: []const u8 = "localhost",
    expect_err: ?anyerror = null,
    skip_verify: bool = false,
};

fn freeLoopbackPort(io: std.Io) !u16 {
    var probe = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    const port = probe.socket.address.getPort();
    probe.deinit(io);
    return port;
}

fn runTls12Handshake(c: Tls12Case) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();

    const leaf_name = c.chain[0];
    const cert_pem = try joinPems(a, io, c.chain);
    const key_path = try std.fmt.allocPrint(a, "key_{s}.pem", .{c.key_name});
    const key_pem = try readCorpusFile(a, io, key_path);
    const leaf_pem = try joinPems(a, io, c.chain[0..1]);
    _ = leaf_name;

    _ = cert_pem;
    const chain_tail_pem = try joinPems(a, io, c.chain[1..]);
    try tmp.dir.writeFile(io, .{ .sub_path = "leaf.pem", .data = leaf_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "chain.pem", .data = chain_tail_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = key_pem });
    var base_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const base_len = try tmp.dir.realPath(io, &base_buf);
    const base = base_buf[0..base_len];
    const leaf_path = try std.fmt.allocPrint(a, "{s}/leaf.pem", .{base});
    const chain_path = try std.fmt.allocPrint(a, "{s}/chain.pem", .{base});
    const key_abs = try std.fmt.allocPrint(a, "{s}/key.pem", .{base});

    const port = try freeLoopbackPort(io);
    const listen_addr = try std.fmt.allocPrint(a, "127.0.0.1:{d}", .{port});
    var child = try std.process.spawn(io, .{
        .argv = &.{
            "openssl", "s_server",
            "-accept", listen_addr,
            "-cert", leaf_path,
            "-key", key_abs,
            "-cert_chain", chain_path,
            "-tls1_2",
            "-quiet",
        },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    var child_alive = true;
    defer if (child_alive) child.kill(io);

    var stream: ?std.Io.net.Stream = null;
    var attempt: usize = 0;
    while (attempt < 100) : (attempt += 1) {
        var addr = try std.Io.net.IpAddress.parse("127.0.0.1", port);
        if (addr.connect(io, .{ .mode = .stream })) |s| {
            stream = s;
            break;
        } else |_| {
            std.Io.sleep(io, .fromMilliseconds(20), .awake) catch {};
        }
    }
    const stream_val = stream orelse return error.OpensslServerDidNotStart;
    var stream_closed = false;
    defer if (!stream_closed) stream_val.close(io);

    const bundle = try anchorBundle(a, io, c.anchors);
    var rbuf: [tls.input_buffer_len]u8 = undefined;
    var wbuf: [tls.output_buffer_len]u8 = undefined;
    var r = stream_val.reader(io, &rbuf);
    var w = stream_val.writer(io, &wbuf);
    var rng_impl: std.Random.IoSource = .{ .io = io };
    const res = tls.client(&r.interface, &w.interface, .{
        .host = c.host,
        .root_ca = bundle,
        .insecure_skip_verify = c.skip_verify,
        .now = clockTs(),
        .rng = rng_impl.interface(),
        .cipher_suites = tls.config.cipher_suites.tls12,
    });
    var got_err: ?anyerror = null;
    if (res) |conn_val| {
        var conn = conn_val;
        // Send an HTTP request byte; opening succeeded is enough for validation.
        var cw_buf: [256]u8 = undefined;
        var cw = conn.writer(&cw_buf);
        cw.interface.writeAll("HEAD / HTTP/1.0\r\n\r\n") catch {};
        cw.interface.flush() catch {};
        conn.close() catch {};
    } else |err| {
        got_err = err;
    }
    stream_val.close(io);
    stream_closed = true;
    child.kill(io);
    child_alive = false;

    if (c.expect_err) |want| {
        if (got_err) |got| {
            if (got != want) {
                std.debug.print("tls1.2: expected {s}, got {s}\n", .{ @errorName(want), @errorName(got) });
                return error.TestUnexpectedError;
            }
        } else {
            std.debug.print("tls1.2: expected {s}, handshake accepted\n", .{@errorName(want)});
            return error.TestExpectedRejection;
        }
    } else if (got_err) |got| {
        std.debug.print("tls1.2: expected success, got {s}\n", .{@errorName(got)});
        return error.TestUnexpectedError;
    }
}

// ---- tests ------------------------------------------------------------------

test "tls-package: materialized module carries the X.509 wiring marker" {
    try testing.expect(tls.iroh_x509_validation_wired);
    try testing.expect(@hasDecl(tls, "iroh_x509_validation"));
    try testing.expectEqual(@as(usize, 8), tls.iroh_x509_validation.max_chain_depth);
    _ = x509;
}

test "tls-package: TLS 1.3 positive chain completes handshake (leaf issued by root)" {
    try runTls13Handshake(.{
        .chain = &.{ "ecdsa_leaf", "root" },
        .key_name = "ecdsa_leaf",
        .anchors = &.{"root"},
    });
}

test "tls-package: TLS 1.3 forged chain [F, L] rejected at certificate validation" {
    try runTls13Handshake(.{
        .chain = &.{ "ecdsa_forged", "legit" },
        .key_name = "ecdsa_forged",
        .anchors = &.{"root"},
        .host = "victim.example",
        .expect_err = error.TlsCertificatePolicyRejected,
    });
}

test "tls-package: TLS 1.3 forged chain [F, L, I] rejected at certificate validation" {
    try runTls13Handshake(.{
        .chain = &.{ "ecdsa_forged", "legit", "int1" },
        .key_name = "ecdsa_forged",
        .anchors = &.{"root"},
        .host = "victim.example",
        .expect_err = error.TlsCertificatePolicyRejected,
    });
}

test "tls-package: TLS 1.3 untrusted anchor rejected (unknown issuer)" {
    try runTls13Handshake(.{
        .chain = &.{ "ecdsa_leaf", "root" },
        .key_name = "ecdsa_leaf",
        .anchors = &.{"other_ca"},
        .expect_err = error.TlsCertificateUnknownIssuer,
    });
}

test "tls-package: TLS 1.3 hostname mismatch rejected" {
    try runTls13Handshake(.{
        .chain = &.{ "ecdsa_leaf", "root" },
        .key_name = "ecdsa_leaf",
        .anchors = &.{"root"},
        .host = "wrong.example",
        .expect_err = error.TlsCertificateHostMismatch,
    });
}

test "tls-package: TLS 1.3 expired leaf rejected with certificate expired cause" {
    // The server's CertKeyPair loader drops certs already expired at load
    // time, so present a leaf valid until 2027-01-01 and verify at 2028-01-01.
    const t2028: i64 = 1830297600;
    try runTls13Handshake(.{
        .chain = &.{ "ecdsa_short_leaf", "root" },
        .key_name = "ecdsa_leaf",
        .anchors = &.{"root"},
        .now = t2028,
        .expect_err = error.TlsCertificateExpired,
    });
}

test "tls-package: TLS 1.2 positive chain completes handshake" {
    try runTls12Handshake(.{
        .chain = &.{ "ecdsa_leaf", "root" },
        .key_name = "ecdsa_leaf",
        .anchors = &.{"root"},
    });
}

test "tls-package: TLS 1.2 forged chain [F, L] rejected at certificate validation" {
    try runTls12Handshake(.{
        .chain = &.{ "ecdsa_forged", "legit" },
        .key_name = "ecdsa_forged",
        .anchors = &.{"root"},
        .host = "victim.example",
        .expect_err = error.TlsCertificatePolicyRejected,
    });
}

test "tls-package: TLS 1.2 forged chain [F, L, I] rejected at certificate validation" {
    try runTls12Handshake(.{
        .chain = &.{ "ecdsa_forged", "legit", "int1" },
        .key_name = "ecdsa_forged",
        .anchors = &.{"root"},
        .host = "victim.example",
        .expect_err = error.TlsCertificatePolicyRejected,
    });
}

test "tls-package: TLS 1.2 expired leaf rejected" {
    try runTls12Handshake(.{
        .chain = &.{ "ecdsa_expired_leaf", "root" },
        .key_name = "ecdsa_leaf",
        .anchors = &.{"root"},
        .expect_err = error.TlsCertificateExpired,
    });
}
