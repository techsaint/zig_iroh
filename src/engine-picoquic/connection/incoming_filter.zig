//! Real-UDP wire proof for picoquic pre-handshake admission.
//!
//! Reject must emit Initial-space CONNECTION_CLOSE with RFC CONNECTION_REFUSED
//! (0x02). picoquic names that code SERVER_BUSY; the wire value is the match.

const std = @import("std");
const c = @import("c.zig").c;
const context = @import("context.zig");
const tls_name = @import("shared").tls_name;
const key = @import("shared").key;

const net = std.Io.net;

comptime {
    if (c.PICOQUIC_TRANSPORT_SERVER_BUSY != 0x2) {
        @compileError("picoquic SERVER_BUSY is not RFC CONNECTION_REFUSED 0x02");
    }
}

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
        .ip6 => return error.Ipv6NotSupportedInFilterLoopback,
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
    if (sin.sin_family != c.AF_INET) return error.Ipv6NotSupportedInFilterLoopback;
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

const FilterDecision = struct {
    outcome: c_int,
    calls: std.atomic.Value(u32) = .init(0),
    validated_true: std.atomic.Value(u32) = .init(0),
};

fn filterC(ctx: ?*anyopaque, validated: c_int) callconv(.c) c_int {
    const self: *FilterDecision = @ptrCast(@alignCast(ctx.?));
    _ = self.calls.fetchAdd(1, .monotonic);
    if (validated != 0) _ = self.validated_true.fetchAdd(1, .monotonic);
    return self.outcome;
}

fn pumpIncomingFiltered(io: std.Io, endpoint: *Endpoint, decision: *FilterDecision) !bool {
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
    if (c.iroh_picoquic_incoming_packet_filtered(
        endpoint.quic,
        msg.data.ptr,
        msg.data.len,
        @ptrCast(&from),
        @ptrCast(&to),
        0,
        0,
        c.picoquic_current_time(),
        filterC,
        decision,
        null,
    ) != 0) return error.PicoquicIncomingFailed;
    return true;
}

fn pumpIncomingPlain(io: std.Io, endpoint: *Endpoint) !bool {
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

fn startClient(client: *Endpoint, server: *Endpoint, server_key: key.SecretKey, alpn: [*:0]const u8) !*c.picoquic_cnx_t {
    var server_addr = try sockaddrFromIp4(server.local);
    const zero_cid: c.picoquic_connection_id_t = .{ .id = [_]u8{0} ** 20, .id_len = 0 };
    const actual_sni = tls_name.serverName(server_key.public());
    var actual_sni_z: [tls_name.encoded_name_len + 1]u8 = undefined;
    @memcpy(actual_sni_z[0..tls_name.encoded_name_len], &actual_sni);
    actual_sni_z[tls_name.encoded_name_len] = 0;
    const cnx = c.picoquic_create_cnx(
        client.quic,
        zero_cid,
        zero_cid,
        @ptrCast(&server_addr),
        c.picoquic_current_time(),
        c.PICOQUIC_V1_VERSION,
        actual_sni_z[0..tls_name.encoded_name_len :0].ptr,
        alpn,
        1,
    ) orelse return error.PicoquicConnectionCreateFailed;
    if (c.picoquic_start_client_cnx(cnx) != 0) return error.PicoquicStartClientFailed;
    return cnx;
}

fn drive(
    io: std.Io,
    client: *Endpoint,
    server: *Endpoint,
    client_cnx: *c.picoquic_cnx_t,
    decision: *FilterDecision,
    deadline_us: u64,
) !void {
    while (c.picoquic_current_time() < deadline_us) {
        _ = try pumpOutgoing(io, client);
        _ = try pumpOutgoing(io, server);
        _ = try pumpIncomingFiltered(io, server, decision);
        _ = try pumpIncomingPlain(io, client);
        if (c.picoquic_get_cnx_state(client_cnx) == c.picoquic_state_ready) return;
        if (c.picoquic_get_remote_error(client_cnx) != 0) return;
        if (c.picoquic_get_local_error(client_cnx) != 0) return;
    }
}

test "filtered reject close is RFC CONNECTION_REFUSED 0x02" {
    const io = std.testing.io;
    const alpn = "iroh-filter-reject-wire";
    const client_key = key.SecretKey.fromBytes([_]u8{0x11} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x12} ** 32);

    var client = try makeEndpoint(io, alpn, client_key, false);
    defer client.deinit(io);
    var server = try makeEndpoint(io, alpn, server_key, true);
    defer server.deinit(io);

    var decision = FilterDecision{ .outcome = 2 };
    const cnx = try startClient(&client, &server, server_key, alpn);
    try drive(io, &client, &server, cnx, &decision, c.picoquic_current_time() + 5 * std.time.us_per_s);

    try std.testing.expect(decision.calls.load(.monotonic) >= 1);
    try std.testing.expect(c.picoquic_get_cnx_state(cnx) != c.picoquic_state_ready);
    try std.testing.expectEqual(@as(u64, 0x2), c.picoquic_get_remote_error(cnx));
    try std.testing.expect(c.picoquic_get_first_cnx(server.quic) == null);
}

test "filtered always-retry then validated connects" {
    const io = std.testing.io;
    const alpn = "iroh-filter-retry-wire";
    const client_key = key.SecretKey.fromBytes([_]u8{0x13} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x14} ** 32);

    var client = try makeEndpoint(io, alpn, client_key, false);
    defer client.deinit(io);
    var server = try makeEndpoint(io, alpn, server_key, true);
    defer server.deinit(io);

    var decision = FilterDecision{ .outcome = 1 };
    const cnx = try startClient(&client, &server, server_key, alpn);
    try drive(io, &client, &server, cnx, &decision, c.picoquic_current_time() + 5 * std.time.us_per_s);

    try std.testing.expect(decision.calls.load(.monotonic) >= 2);
    try std.testing.expect(decision.validated_true.load(.monotonic) >= 1);
    try std.testing.expect(c.picoquic_get_cnx_state(cnx) == c.picoquic_state_ready);
    const server_cnx = c.picoquic_get_first_cnx(server.quic) orelse return error.ServerCnxMissing;
    try std.testing.expect(c.picoquic_get_cnx_state(server_cnx) == c.picoquic_state_ready);
}

test "filtered ignore drops Initial with no server cnx" {
    const io = std.testing.io;
    const alpn = "iroh-filter-ignore-wire";
    const client_key = key.SecretKey.fromBytes([_]u8{0x15} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x16} ** 32);

    var client = try makeEndpoint(io, alpn, client_key, false);
    defer client.deinit(io);
    var server = try makeEndpoint(io, alpn, server_key, true);
    defer server.deinit(io);

    var decision = FilterDecision{ .outcome = 3 };
    const cnx = try startClient(&client, &server, server_key, alpn);
    try drive(io, &client, &server, cnx, &decision, c.picoquic_current_time() + 2 * std.time.us_per_s);

    try std.testing.expect(decision.calls.load(.monotonic) >= 1);
    try std.testing.expect(c.picoquic_get_cnx_state(cnx) != c.picoquic_state_ready);
    try std.testing.expectEqual(@as(u64, 0), c.picoquic_get_remote_error(cnx));
    try std.testing.expect(c.picoquic_get_first_cnx(server.quic) == null);
}

// pico-relay contract nit: every filter door (retry, reject, ignore, default)
// writes NULL to a caller's reused `first_cnx` out pointer, never a stale value.
test "pico-relay: filter doors clear first_cnx on retry, reject and ignore" {
    const io = std.testing.io;
    const alpn = "iroh-filter-first-cnx-doors";
    const client_key = key.SecretKey.fromBytes([_]u8{0x21} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x22} ** 32);
    var client = try makeEndpoint(io, alpn, client_key, false);
    defer client.deinit(io);
    var server = try makeEndpoint(io, alpn, server_key, true);
    defer server.deinit(io);

    const cnx = try startClient(&client, &server, server_key, alpn);
    _ = cnx;
    _ = try pumpOutgoing(io, &client);
    var buffer: [2048]u8 = undefined;
    const msg = server.socket.receiveTimeout(io, &buffer, .{ .duration = .{
        .raw = .fromMilliseconds(500),
        .clock = .awake,
    } }) catch |err| switch (err) {
        error.Timeout => return error.TestExpectedInitial,
        else => return err,
    };
    var from = try sockaddrFromIp4(msg.from);
    var to = try sockaddrFromIp4(server.local);
    const outcomes = [_]c_int{ 1, 2, 3, 4 };
    for (outcomes) |outcome| {
        var decision = FilterDecision{ .outcome = outcome };
        var first_cnx: ?*c.picoquic_cnx_t = @as(?*c.picoquic_cnx_t, @ptrFromInt(0x1000));
        const ret = c.iroh_picoquic_incoming_packet_filtered(
            server.quic,
            msg.data.ptr,
            msg.data.len,
            @ptrCast(&from),
            @ptrCast(&to),
            0,
            0,
            c.picoquic_current_time(),
            filterC,
            &decision,
            &first_cnx,
        );
        try std.testing.expectEqual(@as(c_int, 0), ret);
        try std.testing.expect(first_cnx == null);
    }
}
