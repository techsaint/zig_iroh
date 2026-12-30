//! Test-only support for the stream-r3 M6 delayed-FIN consumer checks.
//!
//! Shared by the blobs-get, docs-net and remote-store delayed-FIN tests.
//! Nothing here is called from production code; the pair helper mirrors
//! remote_store.zig's existing openPair for a real product Endpoint pair.

const std = @import("std");
const endpoint_mod = @import("endpoint.zig");
const addr_mod = @import("addr.zig");
const key_mod = @import("key.zig");
const product_flags = @import("product_flags.zig");

pub const test_alpn: [:0]const u8 = "/iroh-stream-r3-m6/1";

pub const Pair = struct {
    client_ep: *endpoint_mod.Endpoint,
    server_ep: *endpoint_mod.Endpoint,
    client_conn: endpoint_mod.Connection,
    server_conn: endpoint_mod.Connection,

    pub fn close(self: Pair) void {
        self.client_conn.closeDefault();
        self.server_conn.closeDefault();
        self.client_ep.deinit();
        self.server_ep.deinit();
    }
};

fn acceptConnForTest(ep: *endpoint_mod.Endpoint) !endpoint_mod.Connection {
    return ep.accept();
}

fn connectLocalForTest(
    alloc: std.mem.Allocator,
    client_ep: *endpoint_mod.Endpoint,
    server_ep: *endpoint_mod.Endpoint,
    alpn: [:0]const u8,
) !endpoint_mod.Connection {
    var remote_addr = try addr_mod.EndpointAddr.fromParts(
        alloc,
        server_ep.id(),
        &.{.{ .ip = server_ep.localAddress() }},
    );
    defer remote_addr.deinit(alloc);
    return client_ep.connect(remote_addr, alpn);
}

pub fn openPairForTest(
    alloc: std.mem.Allocator,
    io: std.Io,
    client_seed: u8,
    server_seed: u8,
) !Pair {
    const client_key = key_mod.SecretKey.fromBytes([_]u8{client_seed} ** 32);
    const server_key = key_mod.SecretKey.fromBytes([_]u8{server_seed} ** 32);
    const client_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = client_key,
        .alpns = &.{test_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
        .relay_mode = .disabled,
        .background_pump = true,
    });
    errdefer client_ep.deinit();
    const server_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = server_key,
        .alpns = &.{test_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
        .relay_mode = .disabled,
        .background_pump = true,
    });
    errdefer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConnForTest, .{server_ep});
    errdefer _ = accept_future.cancel(io) catch {};
    const client_conn = try connectLocalForTest(alloc, client_ep, server_ep, test_alpn);
    errdefer client_conn.closeDefault();
    const server_conn = try accept_future.await(io);
    return .{
        .client_ep = client_ep,
        .server_ep = server_ep,
        .client_conn = client_conn,
        .server_conn = server_conn,
    };
}

/// Test-only peer-state observation: true once the client's transport has
/// observed a peer RESET_STREAM (or cached a reset code) on any receive
/// handle — proof the server received a STOP_SENDING. Reads under the pump
/// lock on noq. On picoquic it reads the loop-published per-connection
/// atomic latch set by `noteRecvReset` (never an unlocked recvs scan: the
/// event loop may reclaim terminal slots concurrently).
pub fn clientObservedPeerResetForTest(conn: endpoint_mod.Connection) bool {
    if (comptime product_flags.has_noq) {
        const ep = conn.inner.impl.endpoint;
        ep.pump_mu.lockUncancelable(ep.io_inst);
        defer ep.pump_mu.unlock(ep.io_inst);
        // Slice 1: stream handles live in per-position banks on the permanent
        // wrapper slots, not in an endpoint-wide recv table.
        for (ep.conn_wrappers) |*w| {
            if (w.bank) |bank| {
                for (&bank.recvs) |*r| {
                    if (r.reset_code_cache != null) return true;
                }
            }
        }
        return false;
    } else {
        // FR3 A-6 / §4.4: pico reads loop-owned state only through a
        // generation-keyed loop command, never a caller-thread field read.
        const impl = conn.inner.impl;
        return impl.pubRecvResetObservedForTest(conn.inner.generation, conn.inner.slot_index);
    }
}

/// Test-only (M6 reclamation evidence): true once the engine's live slot
/// table no longer holds a receive slot for `recv`. Picoquic reclaims
/// terminal recv slots asynchronously in `sweepReclaimable`; noq keeps a
/// receive handle bound until connection reclaim (no per-stream recv-slot
/// reclamation), so the predicate is immediately true there.
pub fn recvSlotReclaimedForTest(conn: endpoint_mod.Connection, recv: anytype) bool {
    if (comptime product_flags.has_noq) {
        return true;
    } else {
        // FR3 A-6 / §4.4: route the loop-owned slot-table observation through
        // the command seam.
        const impl = conn.inner.impl;
        return impl.pubRecvSlotReclaimedForTest(conn.inner.generation, conn.inner.slot_index, recv.impl);
    }
}

/// Bounded-wait (1 ms poll up to `timeout_ms`) until the terminal recv slot
/// is reclaimed. Pokes one loop round-trip per iteration so the pico actor
/// runs its reclaim sweep.
pub fn waitRecvSlotReclaimedForTest(
    io: std.Io,
    conn: endpoint_mod.Connection,
    recv: anytype,
    timeout_ms: u64,
) bool {
    var waited: u64 = 0;
    while (waited < timeout_ms) : (waited += 1) {
        if (recvSlotReclaimedForTest(conn, recv)) return true;
        _ = conn.selectedPath();
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return recvSlotReclaimedForTest(conn, recv);
}

/// Poll for the full held-FIN window (400 ms) while a peer holds FIN. Stops
/// early only once BOTH signals (the peer send half's reset code and the
/// consumer-side observer) report a reset, so a product that surfaces the
/// signal at a different line still reaches the client-observer assertion.
pub fn pollHeldFinForResetForTest(
    io: std.Io,
    conn: endpoint_mod.Connection,
    peer_send: anytype,
) void {
    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
        if (peer_send.resetCode() != null and clientObservedPeerResetForTest(conn)) break;
    }
}
