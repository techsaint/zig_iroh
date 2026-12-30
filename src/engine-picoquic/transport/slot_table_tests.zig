//! Dedicated picoquic stream slot-table test target (isolated process).
//!
//! The send/recv slot tables are process-wide, so the >65,536-live-slot
//! capacity controls live in their own test binary (`test-pico-slot-table`):
//! a failure there cannot poison the ordinary engine test binary's free lists.
//! Every slot allocated by a test is released before the test returns.

const std = @import("std");
const build_options = @import("build_options");
const engine = @import("engine");
const shared = @import("shared");
const transport = @import("transport");

const key = shared.key;
const Endpoint = engine.transport_endpoint.Endpoint;
const stream = engine.transport_stream;
const SendImpl = stream.SendImpl;
const RecvImpl = stream.RecvImpl;
const SendSlot = stream.SendSlot;

/// `*c.picoquic_cnx_t` without importing the engine's C binding: the production
/// allocators only store the pointer (they never dereference it).
const CnxPtr = @typeInfo(@TypeOf(@as(SendSlot, undefined).cnx)).optional.child;

/// The pre-fix per-direction hard ceiling (`index_bits = 16`).
const old_cap: usize = 65_536;

/// Directory-page geometry (mirrors `stream.zig`): a page holds 1024 chunk
/// pointers and a chunk holds 256 slots, so one directory page spans
/// 2^18 = 262,144 slot indices and page `p` covers indices `[p << 18, (p+1) << 18)`.
const dir_page_shift: u5 = 18;
const slots_per_dir_page: u32 = @as(u32, 1) << dir_page_shift;
/// Top directory page index at the 24-bit index-space bound (64 pages total).
const max_dir_page: u32 = 63;

fn fakeEndpoint() *Endpoint {
    return @ptrFromInt(0x1000);
}

fn fakeCnx() CnxPtr {
    return @ptrFromInt(0x2000);
}

fn acceptConn(t: transport.Transport) transport.Error!transport.Connection {
    return t.accept();
}

test "pico-slot-table: production allocators hold more than 65,536 live slots per direction" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;

    const sends = try allocator.alloc(*SendImpl, old_cap + 1);
    var live_sends: usize = 0;
    defer {
        for (sends[0..live_sends]) |tok| stream.releaseSendSlot(io, tok);
        allocator.free(sends);
    }
    for (sends, 0..) |*out, i| {
        const maybe = stream.allocSendSlot(io, fakeEndpoint(), fakeCnx(), 1_000_000 + i);
        if (maybe == null) {
            std.debug.print(
                "pico-slot-table: allocSendSlot returned null at live slot i={d} (old ceiling {d})\n",
                .{ i, old_cap },
            );
        }
        try std.testing.expect(maybe != null);
        out.* = maybe.?;
        live_sends += 1;
    }

    const recvs = try allocator.alloc(*RecvImpl, old_cap + 1);
    var live_recvs: usize = 0;
    defer {
        for (recvs[0..live_recvs]) |tok| stream.releaseRecvSlot(io, tok);
        allocator.free(recvs);
    }
    for (recvs, 0..) |*out, i| {
        const maybe = stream.allocRecvSlot(io, fakeEndpoint(), fakeCnx(), 2_000_000 + i);
        if (maybe == null) {
            std.debug.print(
                "pico-slot-table: allocRecvSlot returned null at live slot i={d} (old ceiling {d})\n",
                .{ i, old_cap },
            );
        }
        try std.testing.expect(maybe != null);
        out.* = maybe.?;
        live_recvs += 1;
    }
    // B-N3: log the chunk-storage figure behind the past-cap capacity claim.
    // 65,537 live slots per direction = 257 chunks of 256 slots (256 full +
    // one partial), all inside directory page 0 (1 page per direction).
    const chunks_per_direction: usize = (old_cap + 1 + 255) / 256;
    const slot_bytes: usize = @sizeOf(SendSlot) + @sizeOf(stream.RecvSlot);
    const chunk_storage_bytes: usize = chunks_per_direction * 256 * slot_bytes;
    const dir_pages_per_direction: usize = (chunks_per_direction + 1023) / 1024;
    const dir_page_bytes: usize = 1024 * @sizeOf(?*anyopaque);
    const dir_storage_bytes: usize = dir_pages_per_direction * dir_page_bytes;
    std.debug.print(
        "pico-slot-table: past-cap storage: {d} live sends + {d} live recvs; {d} chunks/direction x 256 slots x (@sizeOf(SendSlot)={d} + @sizeOf(RecvSlot)={d}) = {d} B chunk storage; {d} dir page(s)/direction x {d} B = {d} B dir storage\n",
        .{
            live_sends,
            live_recvs,
            chunks_per_direction,
            @sizeOf(SendSlot),
            @sizeOf(stream.RecvSlot),
            chunk_storage_bytes,
            dir_pages_per_direction,
            dir_page_bytes,
            dir_storage_bytes,
        },
    );
}

test "pico-slot-table: directory page-boundary crossing holds 262,145 live slots per direction" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    // Page 0 is full at 262,144 live slots (indices 0..262,143); the 262,145th
    // live slot is index 262,144, the first slot of directory page 1.
    const live_target: usize = @as(usize, slots_per_dir_page) + 1;

    const sends = try allocator.alloc(*SendImpl, live_target);
    var live_sends: usize = 0;
    defer {
        for (sends[0..live_sends]) |tok| stream.releaseSendSlot(io, tok);
        allocator.free(sends);
    }
    for (sends, 0..) |*out, i| {
        const maybe = stream.allocSendSlot(io, fakeEndpoint(), fakeCnx(), 6_000_000 + i);
        if (maybe == null) {
            std.debug.print(
                "pico-slot-table: allocSendSlot returned null at live slot i={d} (page-boundary target {d})\n",
                .{ i, live_target },
            );
        }
        try std.testing.expect(maybe != null);
        out.* = maybe.?;
        live_sends += 1;
    }
    // The last two live send slots straddle directory page 0 -> page 1.
    const prev_send_index = stream.slotIndexForTest(sends[live_sends - 2]);
    const last_send_index = stream.slotIndexForTest(sends[live_sends - 1]);
    try std.testing.expectEqual(slots_per_dir_page - 1, prev_send_index);
    try std.testing.expectEqual(slots_per_dir_page, last_send_index);
    try std.testing.expectEqual(@as(u32, 0), prev_send_index >> dir_page_shift);
    try std.testing.expectEqual(@as(u32, 1), last_send_index >> dir_page_shift);

    const recvs = try allocator.alloc(*RecvImpl, live_target);
    var live_recvs: usize = 0;
    defer {
        for (recvs[0..live_recvs]) |tok| stream.releaseRecvSlot(io, tok);
        allocator.free(recvs);
    }
    for (recvs, 0..) |*out, i| {
        const maybe = stream.allocRecvSlot(io, fakeEndpoint(), fakeCnx(), 7_000_000 + i);
        if (maybe == null) {
            std.debug.print(
                "pico-slot-table: allocRecvSlot returned null at live slot i={d} (page-boundary target {d})\n",
                .{ i, live_target },
            );
        }
        try std.testing.expect(maybe != null);
        out.* = maybe.?;
        live_recvs += 1;
    }
    const prev_recv_index = stream.slotIndexForTest(recvs[live_recvs - 2]);
    const last_recv_index = stream.slotIndexForTest(recvs[live_recvs - 1]);
    try std.testing.expectEqual(slots_per_dir_page - 1, prev_recv_index);
    try std.testing.expectEqual(slots_per_dir_page, last_recv_index);
    try std.testing.expectEqual(@as(u32, 0), prev_recv_index >> dir_page_shift);
    try std.testing.expectEqual(@as(u32, 1), last_recv_index >> dir_page_shift);
}

test "pico-slot-table: public stream creation succeeds past 65,536 live slots" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC2} ** 32);
    const alpn: [:0]const u8 = "iroh-pst-public-cap";
    const client_ep = try Endpoint.init(allocator, io, client_key, alpn);
    defer client_ep.deinit();
    const server_ep = try Endpoint.init(allocator, io, server_key, alpn);
    defer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep.transport()});
    const client_conn = try client_ep.transport().connect(.{
        .id = server_key.public(),
        .addrs = &.{.{ .ip = server_ep.localAddress() }},
    });
    defer client_conn.close();
    const server_conn = try accept_future.await(io);
    defer server_conn.close();

    // Hold the process-wide tables at the old 65,536-live-slot ceiling in BOTH
    // directions through the production allocators (no intervening release).
    const send_tokens = try allocator.alloc(*SendImpl, old_cap);
    var live_sends: usize = 0;
    defer {
        for (send_tokens[0..live_sends]) |tok| stream.releaseSendSlot(io, tok);
        allocator.free(send_tokens);
    }
    for (send_tokens, 0..) |*out, i| {
        const maybe = stream.allocSendSlot(io, fakeEndpoint(), fakeCnx(), 3_000_000 + i);
        if (maybe == null) {
            std.debug.print("pico-slot-table: send prefill failed at i={d}\n", .{i});
        }
        try std.testing.expect(maybe != null);
        out.* = maybe.?;
        live_sends += 1;
    }
    const recv_tokens = try allocator.alloc(*RecvImpl, old_cap);
    var live_recvs: usize = 0;
    defer {
        for (recv_tokens[0..live_recvs]) |tok| stream.releaseRecvSlot(io, tok);
        allocator.free(recv_tokens);
    }
    for (recv_tokens, 0..) |*out, i| {
        const maybe = stream.allocRecvSlot(io, fakeEndpoint(), fakeCnx(), 4_000_000 + i);
        if (maybe == null) {
            std.debug.print("pico-slot-table: recv prefill failed at i={d}\n", .{i});
        }
        try std.testing.expect(maybe != null);
        out.* = maybe.?;
        live_recvs += 1;
    }

    // Public stream creation at the old ceiling: openBi (client) and acceptBi
    // (server) must both allocate a slot past the old ceiling and exchange
    // bytes on the wire.
    const bi = client_conn.openBi() catch |err| {
        std.debug.print(
            "pico-slot-table: public openBi at {d} live slots failed: {s}\n",
            .{ old_cap, @errorName(err) },
        );
        return err;
    };
    var wbuf: [16]u8 = undefined;
    var w = bi.send.writer(wbuf[0..]);
    try w.writer().writeAll("past-cap");
    try bi.send.finish(&w);

    const srv_bi = server_conn.acceptBi() catch |err| {
        std.debug.print(
            "pico-slot-table: public acceptBi at {d} live slots failed: {s}\n",
            .{ old_cap, @errorName(err) },
        );
        return err;
    };
    var rbuf: [16]u8 = undefined;
    var r = srv_bi.recv.reader(rbuf[0..]);
    var got: [16]u8 = undefined;
    const n = try r.reader().readSliceShort(&got);
    try std.testing.expectEqualStrings("past-cap", got[0..n]);
    try bi.recv.stop();
}

test "pico-slot-table: deterministic 16-bit generation wrap aliases a retained token" {
    const tok = stream.slot_token;
    const mask16: u64 = 0xFFFF;
    const idx_bits16 = 16;

    // 16-bit generation width (the old 32-bit pointer target's width with a
    // 16-bit slot index): 65,535 advances to 0, which the step maps to 1.
    try std.testing.expectEqual(@as(u64, 1), tok.nextGenerationFor(mask16, 65_535));
    try std.testing.expectEqual(@as(u64, 2), tok.nextGenerationFor(mask16, 1));

    // A slot first bound at generation 1 hands out this token.
    const stale_value = tok.encodeTokenFor(idx_bits16, mask16, 5, 1);
    const stale = tok.decodeTokenValueFor(idx_bits16, mask16, stale_value);
    try std.testing.expectEqual(@as(u32, 5), stale.index);
    try std.testing.expectEqual(@as(u64, 1), stale.gen);

    // Reuse the same slot 65,535 more times: the 16-bit generation wraps to 1.
    var g: u64 = 1;
    for (0..65_535) |_| g = tok.nextGenerationFor(mask16, g);
    try std.testing.expectEqual(@as(u64, 1), g);

    // The rebound occupant gets the SAME token value, and the stale token's
    // generation matches the new slot generation: the alias hazard.
    const rebound_value = tok.encodeTokenFor(idx_bits16, mask16, 5, g);
    try std.testing.expectEqual(stale_value, rebound_value);
    try std.testing.expect(tok.genMatchesFor(mask16, g, stale.gen));
}

test "pico-slot-table: production generation width and token round-trip" {
    const tok = stream.slot_token;

    // The chosen 64-bit support boundary: 24 index bits + 40 generation bits.
    try std.testing.expect(tok.gen_bits == 40);
    try std.testing.expect(tok.gen_bits >= 32);
    try std.testing.expect(tok.max_slots == 1 << 24);

    // No 16-bit wrap at the production width: 65,535 advances to 65,536.
    try std.testing.expectEqual(@as(u64, 65_536), tok.nextGenerationFor(tok.gen_mask, 65_535));
    // Wrap only after 2^40 binds, and to 1 (generation 0 is unissuable).
    try std.testing.expectEqual(@as(u64, 1), tok.nextGenerationFor(tok.gen_mask, tok.gen_mask));

    // encodeToken / decodeToken at the production width.
    const cases = [_]struct { index: u32, gen: u64 }{
        .{ .index = 0, .gen = 1 },
        .{ .index = old_cap, .gen = 1 },
        .{ .index = tok.max_slots - 1, .gen = tok.gen_mask },
        .{ .index = 12_345, .gen = 42 },
    };
    for (cases) |case| {
        const value = tok.encodeToken(case.index, case.gen);
        try std.testing.expect(value != 0);
        const ref = tok.decodeTokenValue(value);
        try std.testing.expectEqual(case.index, ref.index);
        try std.testing.expectEqual(case.gen, ref.gen);
        try std.testing.expect(tok.genMatchesFor(tok.gen_mask, case.gen, case.gen));
        try std.testing.expect(!tok.genMatchesFor(tok.gen_mask, tok.nextGenerationFor(tok.gen_mask, case.gen), case.gen));
    }
    // Generation 0 is never a valid token generation.
    try std.testing.expect(!tok.genMatchesFor(tok.gen_mask, 1, 0));
}

test "pico-slot-table: production-width same-slot stale token rejected after reuse" {
    const io = std.testing.io;
    const ep = fakeEndpoint();
    const cx = fakeCnx();

    // Send direction: release, rebind the same slot index, generation bumps.
    const first = stream.allocSendSlot(io, ep, cx, 77) orelse return error.AllocFailed;
    const first_ref = stream.slot_token.decodeTokenValue(@intFromPtr(first));
    stream.releaseSendSlot(io, first);

    const second = stream.allocSendSlot(io, ep, cx, 78) orelse return error.AllocFailed;
    defer stream.releaseSendSlot(io, second);
    const second_ref = stream.slot_token.decodeTokenValue(@intFromPtr(second));

    try std.testing.expectEqual(first_ref.index, second_ref.index);
    try std.testing.expectEqual(
        stream.slot_token.nextGenerationFor(stream.slot_token.gen_mask, first_ref.gen),
        second_ref.gen,
    );
    try std.testing.expect(@intFromPtr(first) != @intFromPtr(second));
    try std.testing.expect(!stream.slot_token.genMatchesFor(
        stream.slot_token.gen_mask,
        second_ref.gen,
        first_ref.gen,
    ));
    try std.testing.expect(stream.loopSendSlot(ep, first) == null);
    try std.testing.expect(stream.loopSendSlot(ep, second) != null);

    // Recv mirror.
    const r1 = stream.allocRecvSlot(io, ep, cx, 79) orelse return error.AllocFailed;
    const r1_ref = stream.slot_token.decodeTokenValue(@intFromPtr(r1));
    stream.releaseRecvSlot(io, r1);
    const r2 = stream.allocRecvSlot(io, ep, cx, 80) orelse return error.AllocFailed;
    defer stream.releaseRecvSlot(io, r2);
    const r2_ref = stream.slot_token.decodeTokenValue(@intFromPtr(r2));
    try std.testing.expectEqual(r1_ref.index, r2_ref.index);
    try std.testing.expect(@intFromPtr(r1) != @intFromPtr(r2));
    try std.testing.expect(stream.loopRecvSlot(ep, r1) == null);
    try std.testing.expect(stream.loopRecvSlot(ep, r2) != null);
}

test "pico-slot-table: sequential release/reuse recycles one slot without directory growth" {
    const io = std.testing.io;
    const ep = fakeEndpoint();
    const cx = fakeCnx();

    var recycled_index: ?u32 = null;
    var prev: ?*SendImpl = null;
    for (0..1024) |i| {
        const tok = stream.allocSendSlot(io, ep, cx, 5_000 + i) orelse return error.AllocFailed;
        const idx = stream.slotIndexForTest(tok);
        if (recycled_index) |fi| {
            // Every allocation recycles the same freed slot index: no new
            // index space / directory page / chunk is consumed.
            try std.testing.expectEqual(fi, idx);
        } else {
            recycled_index = idx;
        }
        if (prev) |p| try std.testing.expect(@intFromPtr(p) != @intFromPtr(tok));
        prev = tok;
        stream.releaseSendSlot(io, tok);
    }
}

test "pico-slot-table: full-fill 16,777,216 live send slots then the next returns null (opt-in)" {
    if (!build_options.pico_slot_table_full_fill) return error.SkipZigTest;
    const io = std.testing.io;
    const tok = stream.slot_token;
    const capacity: usize = tok.max_slots;

    // page_allocator for the handle array: the table itself is the ~1 GB
    // payload; the tracking allocator would add per-allocation metadata.
    const tokens = try std.heap.page_allocator.alloc(*SendImpl, capacity);
    var live: usize = 0;
    defer {
        for (tokens[0..live]) |t| stream.releaseSendSlot(io, t);
        std.heap.page_allocator.free(tokens);
    }
    for (tokens, 0..) |*out, i| {
        const maybe = stream.allocSendSlot(io, fakeEndpoint(), fakeCnx(), 8_000_000 + i);
        if (maybe == null) {
            std.debug.print(
                "pico-slot-table: full-fill allocSendSlot returned null at live slot i={d} (capacity {d})\n",
                .{ i, capacity },
            );
        }
        try std.testing.expect(maybe != null);
        out.* = maybe.?;
        live += 1;
    }
    // The last live slot occupies the top index in the top directory page.
    const last_index = stream.slotIndexForTest(tokens[capacity - 1]);
    try std.testing.expectEqual(tok.max_slots - 1, last_index);
    try std.testing.expectEqual(max_dir_page, last_index >> dir_page_shift);

    // One past the index-space bound: the table is full, so the next allocation
    // returns null (not a recycled slot, not an out-of-bounds directory index).
    try std.testing.expect(stream.allocSendSlot(io, fakeEndpoint(), fakeCnx(), 9_000_000) == null);
}
