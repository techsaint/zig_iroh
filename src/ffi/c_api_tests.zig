//! FFI constructor regressions (`zig build test-ffi`): run the C entrypoints
//! under `builtin.is_test` against real loopback wss relay fixtures.
//!
//!   * the stable `iroh_endpoint_create_with_opts` custom-relay constructor
//!     verifies against SYSTEM ROOTS and rejects the self-signed fixture relay;
//!   * the additive explicit local-dev constructor
//!     `iroh_endpoint_create_custom_relay_with_ca` ACCEPTS a relay whose cert
//!     chains to the supplied fixture anchor;
//!   * the same constructor REJECTS a relay whose cert does not chain to the
//!     supplied anchor (verification still runs; there is no skip bit).

const std = @import("std");
const testing = std.testing;
const build_options = @import("build_options");
const c_api = @import("c_api.zig");
const zig_iroh = @import("zig_iroh");

const alloc = std.heap.c_allocator;

fn cstrZ(comptime N: usize, s: []const u8, buf: *[N:0]u8) [*:0]const u8 {
    @memcpy(buf[0..s.len], s);
    buf[s.len] = 0;
    return buf[0 .. s.len :0].ptr;
}

const RelayFixture = struct {
    // Held at its final address in the calling test (`start` takes *Self):
    // the accept thread receives &self.server and must never point at a
    // stack-local Server copied out by a by-value return.
    server: zig_iroh.relay.server.Server = undefined,
    thread: std.Thread = undefined,
    url_buf: [64]u8 = undefined,
    url: []const u8 = &.{},

    fn start(self: *RelayFixture, io: std.Io) !void {
        self.server = try zig_iroh.relay.server.Server.init(alloc, io, .{
            .bind_host = "127.0.0.1",
            .bind_port = 0,
            .tls_cert_path = "relay-testdata/test-cert.pem",
            .tls_key_path = "relay-testdata/test-key.pem",
        });
        self.thread = try std.Thread.spawn(.{}, struct {
            fn run(srv: *zig_iroh.relay.server.Server) void {
                while (srv.running.load(.acquire)) srv.acceptAndSpawn() catch {};
            }
        }.run, .{&self.server});
        self.url = try std.fmt.bufPrint(&self.url_buf, "wss://127.0.0.1:{d}/relay", .{self.server.localAddress().getPort()});
    }

    fn deinit(self: *RelayFixture) void {
        self.server.deinit();
        self.thread.join();
    }
};

fn lastErrorContains(needle: []const u8) bool {
    const msg = std.mem.span(c_api.iroh_ffi_last_error());
    return std.mem.indexOf(u8, msg, needle) != null;
}

fn createWithRelay(relay_url: [*:0]const u8, out_ep: *?*anyopaque) c_int {
    var alpn_buf: [256:0]u8 = undefined;
    var alpn = [_]?[*:0]const u8{cstrZ(256, "iroh-interop-test", &alpn_buf)};
    const opts = c_api.CEndpointOptions{
        .bind_ip_port = null,
        .alpns = &alpn,
        .alpns_len = 1,
        .relay_url = relay_url,
    };
    return c_api.iroh_endpoint_create_with_opts(&opts, out_ep);
}

fn onlineWithOpts(relay_url: [*:0]const u8, out_ep: *?*anyopaque) c_int {
    const rc = createWithRelay(relay_url, out_ep);
    if (rc != 0) return rc;
    return c_api.iroh_endpoint_online(out_ep.*.?);
}

test "ffi: stable create + online succeeds without a relay (direct-only control)" {
    var ep: ?*anyopaque = null;
    try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_create(&ep));
    defer c_api.iroh_endpoint_close(ep.?);
    try testing.expect(ep != null);
    try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_online(ep.?));
}

test "ffi: stable custom-relay constructor verifies system roots and rejects the self-signed relay" {
    const io = c_api.ffiTestingIo();
    var fixture: RelayFixture = .{};
    try fixture.start(io);
    defer fixture.deinit();

    var url_buf: [64:0]u8 = undefined;
    const url_z = cstrZ(64, fixture.url, &url_buf);
    var ep: ?*anyopaque = null;
    const rc = onlineWithOpts(url_z, &ep);
    if (ep) |e| c_api.iroh_endpoint_close(e);
    try testing.expect(rc != 0);
    try testing.expect(lastErrorContains("TlsHandshakeFailed"));
}

test "ffi: local-dev explicit-anchor constructor accepts a relay chaining to the supplied fixture anchor" {
    const io = c_api.ffiTestingIo();
    var fixture: RelayFixture = .{};
    try fixture.start(io);
    defer fixture.deinit();

    const anchor_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, "relay-testdata/test-cert.pem", alloc);
    defer alloc.free(anchor_abs);

    var url_buf: [64:0]u8 = undefined;
    var ca_buf: [256:0]u8 = undefined;
    const url_z = cstrZ(64, fixture.url, &url_buf);
    const ca_z = cstrZ(256, anchor_abs, &ca_buf);
    var ep: ?*anyopaque = null;
    try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_create_custom_relay_with_ca(url_z, ca_z, &ep));
    defer c_api.iroh_endpoint_close(ep.?);
    try testing.expect(ep != null);
    try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_online(ep.?));
}

test "ffi: local-dev explicit-anchor constructor rejects a relay that does not chain to the supplied anchor" {
    const io = c_api.ffiTestingIo();
    var fixture: RelayFixture = .{};
    try fixture.start(io);
    defer fixture.deinit();

    // other-ca.pem is a self-signed CA that did NOT sign the fixture relay leaf.
    const anchor_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, "relay-testdata/x509-matrix/other-ca.pem", alloc);
    defer alloc.free(anchor_abs);

    var url_buf: [64:0]u8 = undefined;
    var ca_buf: [256:0]u8 = undefined;
    const url_z = cstrZ(64, fixture.url, &url_buf);
    const ca_z = cstrZ(256, anchor_abs, &ca_buf);
    var ep: ?*anyopaque = null;
    try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_create_custom_relay_with_ca(url_z, ca_z, &ep));
    defer c_api.iroh_endpoint_close(ep.?);
    const rc = c_api.iroh_endpoint_online(ep.?);
    try testing.expect(rc != 0);
    try testing.expect(lastErrorContains("TlsHandshakeFailed"));
}

// X.509 FR4 (RULING-4 Required 1): the test-utils-only relay-certificate skip
// (`-Dtest_utils=true`; the Rust behavioral projection's own FFI library build)
// switches ONE endpoint's relay TLS trust to skip verification BEFORE the first
// relay handshake (`online()` dials). Exercised locally with
// `zig build -Dproduct=noq-zigtls -Dtest_utils=true test-ffi`; a default build
// skips this test because the export does not exist there.
test "ffi: test-utils skip setter accepts the self-signed fixture relay" {
    if (comptime !build_options.test_utils) return error.SkipZigTest;
    if (comptime build_options.test_utils) {
        const io = c_api.ffiTestingIo();
        var fixture: RelayFixture = .{};
        try fixture.start(io);
        defer fixture.deinit();

        var url_buf: [64:0]u8 = undefined;
        const url_z = cstrZ(64, fixture.url, &url_buf);

        // Per-endpoint opt-in: this endpoint's online() dials the self-signed
        // fixture relay and succeeds.
        var ep: ?*anyopaque = null;
        try testing.expectEqual(@as(c_int, 0), createWithRelay(url_z, &ep));
        defer c_api.iroh_endpoint_close(ep.?);
        try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_set_insecure_skip_relay_cert_verify(ep.?, 1));
        try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_online(ep.?));

        // Negative control: a second endpoint that never calls the setter keeps
        // the system-roots policy and rejects the self-signed relay.
        var verifier: ?*anyopaque = null;
        try testing.expectEqual(@as(c_int, 0), createWithRelay(url_z, &verifier));
        defer c_api.iroh_endpoint_close(verifier.?);
        try testing.expect(c_api.iroh_endpoint_online(verifier.?) != 0);
        try testing.expect(lastErrorContains("TlsHandshakeFailed"));

        // Toggling the policy back off restores system-roots verification.
        var restored: ?*anyopaque = null;
        try testing.expectEqual(@as(c_int, 0), createWithRelay(url_z, &restored));
        defer c_api.iroh_endpoint_close(restored.?);
        try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_set_insecure_skip_relay_cert_verify(restored.?, 1));
        try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_set_insecure_skip_relay_cert_verify(restored.?, 0));
        try testing.expect(c_api.iroh_endpoint_online(restored.?) != 0);
        try testing.expect(lastErrorContains("TlsHandshakeFailed"));

        // Argument validation: anything other than 0/1 and a null handle are
        // rejected with IROH_ERR_INVALID.
        try testing.expectEqual(@as(c_int, -1), c_api.iroh_endpoint_set_insecure_skip_relay_cert_verify(ep.?, 2));
        try testing.expectEqual(@as(c_int, -1), c_api.iroh_endpoint_set_insecure_skip_relay_cert_verify(null, 1));

        // Closed endpoint: a shutdown-marked handle is refused with
        // IROH_ERR_INVALID (asEndpoint), like every other FFI endpoint call.
        var closed: ?*anyopaque = null;
        try testing.expectEqual(@as(c_int, 0), createWithRelay(url_z, &closed));
        defer c_api.iroh_endpoint_close(closed.?);
        try testing.expectEqual(@as(c_int, 0), c_api.iroh_endpoint_shutdown(closed.?));
        try testing.expectEqual(@as(c_int, -1), c_api.iroh_endpoint_set_insecure_skip_relay_cert_verify(closed.?, 1));
        try testing.expect(lastErrorContains("endpoint is closed"));
    }
}
