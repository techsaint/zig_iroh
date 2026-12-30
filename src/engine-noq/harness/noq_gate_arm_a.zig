//! Arm-A path-probe security gates (5e-SEC1 / 5e-SEC2).
//!
//! Product gate: these tests exercise the picotls-backed noq path-probe stack.
//! They are ONLY collected under picotls products via a comptime-conditional
//! import from `noq_gate.zig`. Under noq-zigtls they are absent entirely —
//! never silent SkipZigTest (false-green) and never panic-crash the product
//! suite. Run with `-Dproduct=noq-picotls` (or another picotls product).

const std = @import("std");
const tr = @import("transport");
const key = @import("shared").key;
const magicsock = @import("shared").magicsock;
const crypto = @import("../crypto.zig");
const path_cid = @import("../path_cid.zig");
const factory = @import("transport").factory;
const noq_ep = @import("../transport_noq.zig");

fn acceptOne(server: factory.AnyEndpoint) tr.Error!tr.Connection {
    return server.transport().accept();
}

fn client_any_noq(any: factory.AnyEndpoint) *noq_ep.Endpoint {
    return any.noqPtr();
}

const Established = struct {
    client_conn: tr.Connection,
    server_conn: tr.Connection,
};

fn establish(client_any: factory.AnyEndpoint, server_any: factory.AnyEndpoint, server_pub: key.NodeId) !Established {
    const io = std.testing.io;
    var accept_future = try io.concurrent(acceptOne, .{server_any});
    const client_conn = client_any.transport().connect(.{
        .id = server_pub,
        .addrs = &.{.{ .ip = server_any.localAddress() }},
    }) catch |err| {
        _ = accept_future.await(io) catch {};
        return err;
    };
    const server_conn = try accept_future.await(io);
    return .{ .client_conn = client_conn, .server_conn = server_conn };
}

test "5e-SEC1: 9 candidates vs the 8-token challenge queue — probe admission stays atomic (overflow candidate stays idle)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "iroh-noq-5e-sec1";
    const client_key = key.SecretKey.fromBytes([_]u8{0x35} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x36} ** 32);

    const server_any = try factory.create(.noq, allocator, io, server_key, alpn, .{ .expected_peer = client_key.public() });
    defer server_any.deinit();
    const client_any = try factory.create(.noq, allocator, io, client_key, alpn, .{});
    defer client_any.deinit();

    const conns = try establish(client_any, server_any, server_key.public());
    defer conns.client_conn.close();
    defer conns.server_conn.close();
    const client_noq = client_any_noq(client_any);
    const server_noq = client_any_noq(server_any);

    // The client advertises NINE direct-path candidates over the wire (n0
    // add_address frames, distinct loopback ports — nothing listens there;
    // the assertion is about admission state, not reachability). The driver's
    // pending-challenge queue holds only max_path_tokens: the 9th candidate's
    // token can never be admitted.
    const client_drv = client_noq.testDriver(.client) orelse return error.UnexpectedState;
    var advertised: usize = 0;
    var k: usize = 0;
    while (k < 400 and server_noq.magicCandidateCount() < 9) : (k += 1) {
        if (advertised < 9) {
            // nat_out drains into the next packet; pump between advertises so
            // the client's own nat queue never silently drops a frame.
            client_drv.advertiseAddress(.{
                .kind = .add,
                .seq = advertised + 1,
                .ip = .{ 127, 0, 0, 1 },
                .port = @intCast(41000 + advertised),
            });
            advertised += 1;
        }
        try client_noq.pumpForTest();
        try server_noq.pumpForTest();
    }
    try std.testing.expectEqual(@as(usize, 9), server_noq.magicCandidateCount());
    // An add_address candidate starts idle (only reach_out activates).
    for (0..9) |i| {
        try std.testing.expectEqual(magicsock.ProbeState.idle, server_noq.magicCandidateState(i).?);
    }

    // SEC-1/COV-2: probe admission is atomic with candidate state. The first
    // 8 candidates are admitted (token queued → probe slot recorded → marked
    // probed); the 9th MUST NOT be credited: no probe slot consumed, still
    // idle, and the driver holds exactly the 8 admitted challenges.
    server_noq.probeCandidates();
    try std.testing.expectEqual(path_cid.max_path_tokens, server_noq.magicProbeCount());
    for (0..path_cid.max_path_tokens) |i| {
        try std.testing.expectEqual(magicsock.ProbeState.active, server_noq.magicCandidateState(i).?);
    }
    try std.testing.expectEqual(magicsock.ProbeState.idle, server_noq.magicCandidateState(path_cid.max_path_tokens).?);
    // Nothing was transmitted, so nothing may be selected.
    try std.testing.expect(server_noq.magicSelectedAddr() == null);
    const server_drv = server_noq.testDriver(.server) orelse return error.UnexpectedState;
    try std.testing.expectEqual(path_cid.max_path_tokens, server_drv.p0.challenge_pending_len);
    // The fixed-table hint mapping stays consistent end to end: pending
    // challenge i carries hint 2+i, i.e. probe slot i — a hint can never map
    // to a token that was never queued.
    for (0..path_cid.max_path_tokens) |i| {
        try std.testing.expectEqual(@as(?u64, @intCast(2 + i)), server_drv.p0.challenge_pending_hints[i]);
    }
}

// Arm-A product gate: see 5e-SEC1 — comptime-elide under non-picotls products.
test "5e-SEC2: candidate selected ONLY via a probe to the CANDIDATE address — third-socket raw relay (mutation proof for probes[hint-2].addr)" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const alpn: [:0]const u8 = "iroh-noq-5e-sec2";
    const client_key = key.SecretKey.fromBytes([_]u8{0x37} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x38} ** 32);
    const relay_key = key.SecretKey.fromBytes([_]u8{0x39} ** 32);

    const server_any = try factory.create(.noq, allocator, io, server_key, alpn, .{ .expected_peer = client_key.public() });
    defer server_any.deinit();
    const client_any = try factory.create(.noq, allocator, io, client_key, alpn, .{});
    defer client_any.deinit();
    // The third socket the test owns: a real endpoint bound on 127.0.0.1 with
    // an ephemeral port, used ONLY through its raw socket hooks — it never
    // handshakes. The advertised candidate is THIS address, never the
    // client's own (the same-socket hole that kept the routing mutation
    // green in 5e-S3).
    const relay_any = try factory.create(.noq, allocator, io, relay_key, alpn, .{});
    defer relay_any.deinit();

    const conns = try establish(client_any, server_any, server_key.public());
    defer conns.client_conn.close();
    defer conns.server_conn.close();
    const client_noq = client_any_noq(client_any);
    const server_noq = client_any_noq(server_any);
    const relay_noq = client_any_noq(relay_any);

    const rip = relay_any.localAddress().ip4;
    const cip = client_any.localAddress().ip4;
    try std.testing.expect(rip.port != cip.port);

    // The client advertises the third socket's address via reach_out; the
    // server learns it in magicsock (real n0 frame over the real socket).
    client_noq.advertiseReachOut(1, rip.bytes, rip.port);
    var k: usize = 0;
    while (k < 200 and server_noq.magicCandidateCount() == 0) : (k += 1) {
        try client_noq.pumpForTest();
        try server_noq.pumpForTest();
    }
    try std.testing.expectEqual(@as(usize, 1), server_noq.magicCandidateCount());

    // (a) THE DISCRIMINATOR: pump BOTH endpoints with the relay NOT
    // forwarding. The challenge can only reach the client via the relay, so
    // selection must stay null. Under the `e.probes[hint - 2].addr` →
    // `e.remote` mutation the challenge rides the established path straight
    // to the client, the echo validates, and this loop turns RED.
    server_noq.probeCandidates();
    k = 0;
    while (k < 8) : (k += 1) {
        try server_noq.pumpForTest();
        try client_noq.pumpForTest();
        try std.testing.expect(server_noq.magicSelectedAddr() == null);
    }

    // (b) The third socket captured the 1200-padded PATH_CHALLENGE datagram —
    // the only copy of the token anywhere off the server.
    const batch = try noq_ep.RawReceiveScratch.create(allocator, relay_noq.gro_segments);
    defer batch.destroy(allocator);
    var probe_bytes: ?[]const u8 = null;
    k = 0;
    while (k < 40 and probe_bytes == null) : (k += 1) {
        try server_noq.pumpForTest();
        var payloads: [4][]const u8 = undefined;
        var codepoints: [4]?@import("shared").udp_cmsg.EcnCodepoint = undefined;
        const n = relay_noq.receiveRawForTest(&payloads, &codepoints, 10 * std.time.ns_per_ms, batch) catch 0;
        for (payloads[0..n]) |p| {
            if (p.len >= 1200) probe_bytes = p;
        }
    }
    const probe = probe_bytes orelse return error.UnexpectedState;
    const probe_copy = try allocator.dupe(u8, probe);
    defer allocator.free(probe_copy);
    try std.testing.expect(server_noq.magicSelectedAddr() == null);

    // Forward the raw bytes (no parsing) to the client's REAL address: the
    // client now sees the challenge arriving FROM the candidate address.
    try relay_noq.sendRawForTest(client_any.localAddress(), probe_copy, null, null);

    // (c) Pump ONLY the client and watch the third socket. The client owes a
    // PATH_RESPONSE, and this port emits it on the CURRENT path (token-bound,
    // straight to the server — see adjacent-observations note in the run
    // ticket); what proves the client attributed the challenge to the
    // candidate address is its OWN production migration machinery: the
    // authenticated challenge from the unknown address arms a hinted
    // migration probe TO that address. The relay must capture it. (It is NOT
    // forwarded onward — completing the client's own migration is not needed
    // for the server-side assertion.)
    var client_probe_at_relay = false;
    k = 0;
    while (k < 40 and !client_probe_at_relay) : (k += 1) {
        try client_noq.pumpForTest();
        var payloads: [4][]const u8 = undefined;
        var codepoints: [4]?@import("shared").udp_cmsg.EcnCodepoint = undefined;
        const n = relay_noq.receiveRawForTest(&payloads, &codepoints, 10 * std.time.ns_per_ms, batch) catch 0;
        for (payloads[0..n]) |p| {
            if (p.len >= 1200) client_probe_at_relay = true;
        }
    }
    try std.testing.expect(client_probe_at_relay);
    // The server has not ingested the echo yet (it has not been pumped since
    // the response was emitted) — still nothing selected.
    try std.testing.expect(server_noq.magicSelectedAddr() == null);

    // (d) Drive the echo home; ONLY NOW is the candidate selected — and the
    // selected address is the third socket's, NOT the client's.
    k = 0;
    while (k < 200 and server_noq.magicSelectedAddr() == null) : (k += 1) {
        try server_noq.pumpForTest();
        try client_noq.pumpForTest();
    }
    const selected = server_noq.magicSelectedAddr() orelse return error.PathNeverValidated;
    try std.testing.expectEqual(rip.port, selected.ip4.port);
    try std.testing.expectEqualSlices(u8, &rip.bytes, &selected.ip4.bytes);
    try std.testing.expect(selected.ip4.port != cip.port);
}

