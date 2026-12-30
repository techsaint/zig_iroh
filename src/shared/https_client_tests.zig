//! X.509 production-path tests for the in-tree HTTPS client (Slice 6):
//! DoH GET and pkarr publish/resolve through real loopback TLS fixtures and
//! the production wrappers in `discovery.zig`.
//!
//! `[F, L]` anchor `int1` (direct issuer of L); `[F, L, I]` anchor `root`.

const std = @import("std");
const testing = std.testing;
const https_client = @import("https_client.zig");
const discovery = @import("discovery/discovery.zig");
const discovery_server = @import("discovery/server.zig");
const dns_wire = @import("discovery/dns_wire.zig");
const tls_wrapper = @import("relay/tls_wrapper.zig");

const key = @import("key.zig");

const corpus = "relay-testdata/x509-corpus";
const origin = "fixture.iroh-port.local.";

fn readCorpus(allocator: std.mem.Allocator, io: std.Io, name: []const u8) ![]u8 {
    const path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ corpus, name });
    defer allocator.free(path);
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(512 * 1024));
}

fn joinPems(allocator: std.mem.Allocator, io: std.Io, names: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (names) |name| {
        const p = try std.fmt.allocPrint(allocator, "{s}.pem", .{name});
        defer allocator.free(p);
        const pem = try readCorpus(allocator, io, p);
        defer allocator.free(pem);
        try out.appendSlice(allocator, pem);
    }
    return out.toOwnedSlice(allocator);
}

fn tmpAbs(allocator: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, name: []const u8) ![]u8 {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try dir.realPath(io, &buf);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], name });
}

const FixtureFiles = struct {
    cert_path: []u8,
    key_path: []u8,
    anchor_path: []u8,
    tmp: testing.TmpDir,

    fn deinit(self: *FixtureFiles, allocator: std.mem.Allocator) void {
        allocator.free(self.cert_path);
        allocator.free(self.key_path);
        allocator.free(self.anchor_path);
        self.tmp.cleanup();
    }
};

fn prepareFiles(
    allocator: std.mem.Allocator,
    io: std.Io,
    chain_names: []const []const u8,
    key_name: []const u8,
    anchor_names: []const []const u8,
) !FixtureFiles {
    var tmp = testing.tmpDir(.{});
    errdefer tmp.cleanup();
    const chain_pem = try joinPems(allocator, io, chain_names);
    defer allocator.free(chain_pem);
    try tmp.dir.writeFile(io, .{ .sub_path = "chain.pem", .data = chain_pem });
    const key_file = try std.fmt.allocPrint(allocator, "key_{s}.pem", .{key_name});
    defer allocator.free(key_file);
    const key_pem = try readCorpus(allocator, io, key_file);
    defer allocator.free(key_pem);
    try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = key_pem });
    const anchor_pem = try joinPems(allocator, io, anchor_names);
    defer allocator.free(anchor_pem);
    try tmp.dir.writeFile(io, .{ .sub_path = "anchor.pem", .data = anchor_pem });
    return .{
        .cert_path = try tmpAbs(allocator, io, tmp.dir, "chain.pem"),
        .key_path = try tmpAbs(allocator, io, tmp.dir, "key.pem"),
        .anchor_path = try tmpAbs(allocator, io, tmp.dir, "anchor.pem"),
        .tmp = tmp,
    };
}

const DohFixture = struct {
    listener: *std.Io.net.Server,
    io: std.Io,
    allocator: std.mem.Allocator,
    cert_path: []const u8,
    key_path: []const u8,
    reply_packet: []const u8,

    fn run(self: *@This()) void {
        const stream = self.listener.accept(self.io) catch return;
        const srv = tls_wrapper.TlsServer.accept(self.allocator, self.io, stream, self.cert_path, self.key_path) catch {
            stream.close(self.io);
            return;
        };
        defer srv.deinit();
        var http_server = std.http.Server.init(srv.reader(), srv.writer());
        var req = http_server.receiveHead() catch return;
        req.respond(self.reply_packet, .{
            .status = .ok,
            .keep_alive = false,
            .extra_headers = &.{
                .{ .name = "content-type", .value = discovery.DNS_MESSAGE_CONTENT_TYPE },
            },
        }) catch return;
        srv.writer().flush() catch {};
    }
};

/// Returns true when resolveDohTxt succeeded; false only for a TLS certificate
/// rejection (any other error propagates).
fn dohAttempt(
    allocator: std.mem.Allocator,
    io: std.Io,
    chain_names: []const []const u8,
    key_name: []const u8,
    anchor_names: []const []const u8,
) !bool {
    var files = try prepareFiles(allocator, io, chain_names, key_name, anchor_names);
    defer files.deinit(allocator);

    const node_id = key.SecretKey.fromBytes(.{0xD7} ** 32).public();
    const query_name = try discovery.txtLookupName(allocator, node_id, origin);
    defer allocator.free(query_name);
    const txt_values = [_][]const u8{
        "relay=https://relay.fixture.iroh-port.local./",
        "addr=127.0.0.1:4242",
    };
    const reply_packet = try dns_wire.buildTxtReply(allocator, query_name, &txt_values, 60);
    defer allocator.free(reply_packet);

    var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var fixture: DohFixture = .{
        .listener = &listener,
        .io = io,
        .allocator = allocator,
        .cert_path = files.cert_path,
        .key_path = files.key_path,
        .reply_packet = reply_packet,
    };
    const thread = try std.Thread.spawn(.{}, DohFixture.run, .{&fixture});
    defer thread.join();

    var client = https_client.Client.init(.{
        .allocator = allocator,
        .io = io,
        .trust = .{ .pem_path = files.anchor_path },
    });
    const doh_url = try std.fmt.allocPrint(allocator, "https://127.0.0.1:{d}/dns-query", .{port});
    defer allocator.free(doh_url);
    const info = discovery.resolveDohTxt(allocator, &client, doh_url, node_id, origin) catch |err| switch (err) {
        error.TlsHandshakeFailed => return false,
        else => return err,
    };
    defer info.deinit(allocator);
    try testing.expect(info.node_id.eql(node_id));
    return true;
}

test "x509-path: HTTPS DoH positive — valid chain resolves TXT through the in-tree client" {
    try testing.expect(try dohAttempt(testing.allocator, testing.io, &.{ "ecdsa_leaf", "root" }, "ecdsa_leaf", &.{"root"}));
}

test "x509-path: HTTPS DoH attack [F, L] rejected at certificate validation" {
    try testing.expect(!try dohAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_forged_localhost", "legit" },
        "ecdsa_forged",
        &.{"int1"},
    ));
}

test "x509-path: HTTPS DoH attack [F, L, I] rejected at certificate validation" {
    try testing.expect(!try dohAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_forged_localhost", "legit", "int1" },
        "ecdsa_forged",
        &.{"root"},
    ));
}

test "x509-path: HTTPS DoH [leaf, expired-CA] rejected (expired CA anchor)" {
    try testing.expect(!try dohAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_leaf_under_expired_ca", "expired_ca" },
        "ecdsa_leaf",
        &.{"expired_ca"},
    ));
}

const PkarrFixture = struct {
    listener: *std.Io.net.Server,
    io: std.Io,
    allocator: std.mem.Allocator,
    store: *discovery.PacketStore,
    cert_path: []const u8,
    key_path: []const u8,
    count: usize,

    fn run(self: *@This()) void {
        var i: usize = 0;
        while (i < self.count) : (i += 1) {
            const stream = self.listener.accept(self.io) catch break;
            discovery_server.handleStreamTls(self.io, self.allocator, self.store, stream, self.cert_path, self.key_path);
        }
    }
};

fn pkarrEndpointInfo(allocator: std.mem.Allocator, secret: key.SecretKey, url: []const u8) !discovery.EndpointInfo {
    var relay = try @import("addr.zig").RelayUrl.parse(allocator, url);
    defer relay.deinit(allocator);
    const direct = std.Io.net.IpAddress.parse("127.0.0.1", 4242) catch unreachable;
    return discovery.EndpointInfo.fromParts(allocator, secret.public(), &.{ .{ .relay = relay }, .{ .ip = direct } }, null);
}

/// Runs one pkarr operation against a TLS loopback pkarr relay fixture.
/// Returns true when the operation succeeded; false only for a TLS
/// certificate rejection (any other error propagates).
fn pkarrAttempt(
    allocator: std.mem.Allocator,
    io: std.Io,
    chain_names: []const []const u8,
    key_name: []const u8,
    anchor_names: []const []const u8,
    op: enum { put, get },
) !bool {
    var files = try prepareFiles(allocator, io, chain_names, key_name, anchor_names);
    defer files.deinit(allocator);

    var store = discovery.PacketStore.init(allocator);
    defer store.deinit();
    const secret = key.SecretKey.fromBytes(.{0xE7} ** 32);
    if (op == .get) {
        // Seed the relay fixture so the GET resolves a real signed packet.
        const seeded = try pkarrEndpointInfo(allocator, secret, "https://127.0.0.1:0/pkarr");
        defer seeded.deinit(allocator);
        var packet = try discovery.SignedPacket.fromEndpointInfoAt(
            allocator,
            secret,
            seeded,
            discovery.DEFAULT_TTL,
            .{ .micros = 100 },
        );
        defer packet.deinit(allocator);
        try store.putRelayPayload(secret.public(), packet.relayPayload());
    }

    var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();
    var fixture: PkarrFixture = .{
        .listener = &listener,
        .io = io,
        .allocator = allocator,
        .store = &store,
        .cert_path = files.cert_path,
        .key_path = files.key_path,
        .count = 1,
    };
    const thread = try std.Thread.spawn(.{}, PkarrFixture.run, .{&fixture});
    defer thread.join();

    const relay_url = try std.fmt.allocPrint(allocator, "https://127.0.0.1:{d}/pkarr", .{port});
    defer allocator.free(relay_url);
    var client = https_client.Client.init(.{
        .allocator = allocator,
        .io = io,
        .trust = .{ .pem_path = files.anchor_path },
    });

    switch (op) {
        .put => {
            const info = try pkarrEndpointInfo(allocator, secret, relay_url);
            defer info.deinit(allocator);
            discovery.publishPkarrRelayWithOptions(
                allocator,
                &client,
                relay_url,
                secret,
                info,
                discovery.DEFAULT_TTL,
                .{ .micros = 200 },
                .{},
            ) catch |err| switch (err) {
                error.TlsHandshakeFailed => return false,
                else => return err,
            };
            return true;
        },
        .get => {
            const info = discovery.resolvePkarrRelay(allocator, &client, relay_url, secret.public()) catch |err| switch (err) {
                error.TlsHandshakeFailed => return false,
                else => return err,
            };
            defer info.deinit(allocator);
            return true;
        },
    }
}

test "x509-path: HTTPS pkarr PUT/GET positive — valid chain round-trips through the in-tree client" {
    const allocator = testing.allocator;
    const io = testing.io;
    try testing.expect(try pkarrAttempt(allocator, io, &.{ "ecdsa_leaf", "root" }, "ecdsa_leaf", &.{"root"}, .put));
    try testing.expect(try pkarrAttempt(allocator, io, &.{ "ecdsa_leaf", "root" }, "ecdsa_leaf", &.{"root"}, .get));
}

test "x509-path: HTTPS pkarr PUT attack [F, L] rejected at certificate validation" {
    try testing.expect(!try pkarrAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_forged_localhost", "legit" },
        "ecdsa_forged",
        &.{"int1"},
        .put,
    ));
}

test "x509-path: HTTPS pkarr PUT attack [F, L, I] rejected at certificate validation" {
    try testing.expect(!try pkarrAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_forged_localhost", "legit", "int1" },
        "ecdsa_forged",
        &.{"root"},
        .put,
    ));
}

test "x509-path: HTTPS pkarr PUT [leaf, expired-CA] rejected" {
    try testing.expect(!try pkarrAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_leaf_under_expired_ca", "expired_ca" },
        "ecdsa_leaf",
        &.{"expired_ca"},
        .put,
    ));
}

test "x509-path: HTTPS pkarr GET attack [F, L] rejected at certificate validation" {
    try testing.expect(!try pkarrAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_forged_localhost", "legit" },
        "ecdsa_forged",
        &.{"int1"},
        .get,
    ));
}

test "x509-path: HTTPS pkarr GET attack [F, L, I] rejected at certificate validation" {
    try testing.expect(!try pkarrAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_forged_localhost", "legit", "int1" },
        "ecdsa_forged",
        &.{"root"},
        .get,
    ));
}

test "x509-path: HTTPS pkarr GET [leaf, expired-CA] rejected" {
    try testing.expect(!try pkarrAttempt(
        testing.allocator,
        testing.io,
        &.{ "ecdsa_leaf_under_expired_ca", "expired_ca" },
        "ecdsa_leaf",
        &.{"expired_ca"},
        .get,
    ));
}
