//! S1 loopback handshake driver over real UDP sockets.

const std = @import("std");
const c = @import("c.zig").c;
const context = @import("context.zig");
const tls_name = @import("shared").tls_name;
const key = @import("shared").key;

const net = std.Io.net;

const Endpoint = struct {
    quic: *c.picoquic_quic_t,
    socket: net.Socket,
    local: net.IpAddress,

    fn deinit(self: *Endpoint, io: std.Io) void {
        self.socket.close(io);
        c.picoquic_free(self.quic);
    }
};

fn callback(
    cnx: ?*c.picoquic_cnx_t,
    stream_id: u64,
    bytes: [*c]u8,
    length: usize,
    event: c.picoquic_call_back_event_t,
    callback_ctx: ?*anyopaque,
    stream_ctx: ?*anyopaque,
) callconv(.c) c_int {
    _ = cnx;
    _ = stream_id;
    _ = bytes;
    _ = length;
    _ = event;
    _ = callback_ctx;
    _ = stream_ctx;
    return 0;
}

fn makeEndpoint(io: std.Io, alpn: [*:0]const u8, local_key: key.SecretKey, require_client_auth: bool) !Endpoint {
    var reset_seed = [_]u8{0} ** c.PICOQUIC_RESET_SECRET_SIZE;
    const now = c.picoquic_current_time();
    const quic = c.picoquic_create(
        8,
        null,
        null,
        null,
        alpn,
        callback,
        null,
        null,
        null,
        &reset_seed,
        now,
        null,
        null,
        null,
        0,
    ) orelse return error.PicoquicCreateFailed;
    errdefer c.picoquic_free(quic);

    try context.applyTransportParams(quic, context.default_transport_params);
    const local_seed = local_key.toBytes();
    const local_public = local_key.public().toBytes();
    // expectations are per connection. The verifier matrix below must
    // explicitly opt in to one, never receive an endpoint-global default.
    if (c.iroh_picoquic_configure_raw_public_key(
        quic,
        &local_seed,
        &local_public,
        null,
        @intFromBool(require_client_auth),
    ) != 0) return error.RawPublicKeyConfigFailed;

    var bind_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind_addr.bind(io, .{ .mode = .dgram, .protocol = .udp });
    return .{ .quic = quic, .socket = socket, .local = socket.address };
}

fn sockaddrFromIp4(address: net.IpAddress) !c.struct_sockaddr_in {
    const ip4 = switch (address) {
        .ip4 => |ip4| ip4,
        .ip6 => return error.Ipv6NotSupportedInS1Loopback,
    };

    return .{
        .sin_family = c.AF_INET,
        .sin_port = std.mem.nativeToBig(u16, ip4.port),
        .sin_addr = .{ .s_addr = std.mem.nativeToBig(u32, std.mem.readInt(u32, &ip4.bytes, .big)) },
        .sin_zero = [_]u8{0} ** 8,
    };
}

fn ip4FromSockaddr(storage: c.struct_sockaddr_storage) !net.IpAddress {
    const sin: *const c.struct_sockaddr_in = @ptrCast(@alignCast(&storage));
    if (sin.sin_family != c.AF_INET) return error.Ipv6NotSupportedInS1Loopback;
    const addr_be = std.mem.bigToNative(u32, sin.sin_addr.s_addr);
    var bytes: [4]u8 = undefined;
    std.mem.writeInt(u32, &bytes, addr_be, .big);
    return .{ .ip4 = .{
        .bytes = bytes,
        .port = std.mem.bigToNative(u16, sin.sin_port),
    } };
}

fn pumpOutgoing(io: std.Io, endpoint: *Endpoint) !bool {
    var sent = false;
    while (true) {
        var buffer: [c.PICOQUIC_MAX_PACKET_SIZE]u8 = undefined;
        var send_len: usize = 0;
        var to: c.struct_sockaddr_storage = undefined;
        var from: c.struct_sockaddr_storage = undefined;
        var if_index: c_int = 0;
        var log_cid: c.picoquic_connection_id_t = undefined;
        var last_cnx: ?*c.picoquic_cnx_t = null;

        if (c.picoquic_prepare_next_packet(
            endpoint.quic,
            c.picoquic_current_time(),
            &buffer,
            buffer.len,
            &send_len,
            &to,
            &from,
            &if_index,
            &log_cid,
            &last_cnx,
        ) != 0) return error.PicoquicPrepareFailed;

        if (send_len == 0) return sent;
        var dest = try ip4FromSockaddr(to);
        try endpoint.socket.send(io, &dest, buffer[0..send_len]);
        sent = true;
    }
}

fn pumpIncoming(io: std.Io, endpoint: *Endpoint) !bool {
    var buffer: [2048]u8 = undefined;
    const msg = endpoint.socket.receiveTimeout(io, &buffer, .{ .duration = .{
        .raw = .fromMilliseconds(1),
        .clock = .awake,
    } }) catch |err| switch (err) {
        error.Timeout => return false,
        else => return err,
    };

    var from = try sockaddrFromIp4(msg.from);
    var to = try sockaddrFromIp4(endpoint.local);
    if (c.picoquic_incoming_packet(
        endpoint.quic,
        msg.data.ptr,
        msg.data.len,
        @ptrCast(&from),
        @ptrCast(&to),
        0,
        0,
        c.picoquic_current_time(),
    ) != 0) return error.PicoquicIncomingFailed;
    return true;
}

const VerifierHandshakeCase = enum {
    valid_sni_no_expected_pin,
    absent_sni_no_expected_pin,
    malformed_sni_no_expected_pin,
    wrong_decodable_sni_no_expected_pin,
    correct_sni_wrong_expected_pin,
};

const VerifierHandshakeObservation = struct {
    client_ready: bool,
    server_ready: bool,
    client_local_error: u64,
};

fn observeHandshake(client_cnx: *c.picoquic_cnx_t, server: *Endpoint) VerifierHandshakeObservation {
    return .{
        .client_ready = c.picoquic_get_cnx_state(client_cnx) == c.picoquic_state_ready,
        .server_ready = if (c.picoquic_get_first_cnx(server.quic)) |server_cnx|
            c.picoquic_get_cnx_state(server_cnx) == c.picoquic_state_ready
        else
            false,
        .client_local_error = c.picoquic_get_local_error(client_cnx),
    };
}

/// Drive a real picoquic+picotls verifier handshake over UDP. This intentionally
/// has no implicit per-connection pin registration: only the wrong-pin case
/// calls `iroh_picoquic_set_cnx_expected_peer` below.
fn runVerifierHandshake(io: std.Io, case_: VerifierHandshakeCase) !VerifierHandshakeObservation {
    const alpn = "iroh-loopback-test";
    const client_key = key.SecretKey.fromBytes([_]u8{1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{2} ** 32);
    const wrong_key = key.SecretKey.fromBytes([_]u8{3} ** 32);

    var client = try makeEndpoint(io, alpn, client_key, false);
    defer client.deinit(io);
    var server = try makeEndpoint(io, alpn, server_key, true);
    defer server.deinit(io);

    var server_addr = try sockaddrFromIp4(server.local);
    const zero_cid: c.picoquic_connection_id_t = .{ .id = [_]u8{0} ** 20, .id_len = 0 };
    const actual_sni = tls_name.serverName(server_key.public());
    const wrong_sni = tls_name.serverName(wrong_key.public());
    var actual_sni_z: [tls_name.encoded_name_len + 1]u8 = undefined;
    var wrong_sni_z: [tls_name.encoded_name_len + 1]u8 = undefined;
    @memcpy(actual_sni_z[0..tls_name.encoded_name_len], &actual_sni);
    actual_sni_z[tls_name.encoded_name_len] = 0;
    @memcpy(wrong_sni_z[0..tls_name.encoded_name_len], &wrong_sni);
    wrong_sni_z[tls_name.encoded_name_len] = 0;
    const server_name: ?[*:0]const u8 = switch (case_) {
        .valid_sni_no_expected_pin, .correct_sni_wrong_expected_pin => actual_sni_z[0..tls_name.encoded_name_len :0].ptr,
        .absent_sni_no_expected_pin => null,
        .malformed_sni_no_expected_pin => "not-an-iroh-sni",
        .wrong_decodable_sni_no_expected_pin => wrong_sni_z[0..tls_name.encoded_name_len :0].ptr,
    };

    const cnx = c.picoquic_create_cnx(
        client.quic,
        zero_cid,
        zero_cid,
        @ptrCast(&server_addr),
        c.picoquic_current_time(),
        c.PICOQUIC_V1_VERSION,
        server_name,
        alpn,
        1,
    ) orelse return error.PicoquicConnectionCreateFailed;
    if (case_ == .correct_sni_wrong_expected_pin) {
        const wrong_expected = wrong_key.public().toBytes();
        if (c.iroh_picoquic_set_cnx_expected_peer(cnx, &wrong_expected) != 0) {
            return error.RawPublicKeyConfigFailed;
        }
    }
    if (c.picoquic_start_client_cnx(cnx) != 0) return error.PicoquicStartClientFailed;

    const deadline = c.picoquic_current_time() + 5 * std.time.us_per_s;
    while (c.picoquic_current_time() < deadline) {
        _ = try pumpOutgoing(io, &client);
        _ = try pumpOutgoing(io, &server);
        _ = try pumpIncoming(io, &server);
        _ = try pumpIncoming(io, &client);

        const observation = observeHandshake(cnx, &server);
        if (observation.client_ready and observation.server_ready) return observation;
        if (observation.client_local_error != 0) return observation;
    }
    return observeHandshake(cnx, &server);
}

fn expectVerifierHandshake(case_: VerifierHandshakeCase, should_connect: bool) !void {
    const observation = try runVerifierHandshake(std.testing.io, case_);
    if (should_connect) {
        try std.testing.expect(observation.client_ready);
        try std.testing.expect(observation.server_ready);
        try std.testing.expectEqual(@as(u64, 0), observation.client_local_error);
        return;
    }

    // The verifier callback returns PTLS_ALERT_BAD_CERTIFICATE. picoquic maps
    // it to this wire-visible QUIC CRYPTO_ERROR; no connection may become ready.
    const bad_certificate_wire_error = @as(u64, c.PICOQUIC_TRANSPORT_CRYPTO_ERROR(c.PTLS_ALERT_BAD_CERTIFICATE));
    try std.testing.expectEqual(@as(u64, 0x12a), bad_certificate_wire_error);
    try std.testing.expect(!observation.client_ready);
    try std.testing.expect(!observation.server_ready);
    try std.testing.expectEqual(bad_certificate_wire_error, observation.client_local_error);
}

pub fn runHandshake(io: std.Io) !void {
    const observation = try runVerifierHandshake(io, .valid_sni_no_expected_pin);
    try std.testing.expect(observation.client_ready);
    try std.testing.expect(observation.server_ready);
}

test "RPK verifier handshake: valid SNI without expected pin connects" {
    try expectVerifierHandshake(.valid_sni_no_expected_pin, true);
}

test "RPK verifier handshake: absent SNI rejects with bad certificate" {
    try expectVerifierHandshake(.absent_sni_no_expected_pin, false);
}

test "RPK verifier handshake: malformed SNI rejects with bad certificate" {
    try expectVerifierHandshake(.malformed_sni_no_expected_pin, false);
}

test "RPK verifier handshake: wrong decodable SNI rejects with bad certificate" {
    try expectVerifierHandshake(.wrong_decodable_sni_no_expected_pin, false);
}

test "RPK verifier handshake: wrong expected pin rejects with bad certificate" {
    try expectVerifierHandshake(.correct_sni_wrong_expected_pin, false);
}
