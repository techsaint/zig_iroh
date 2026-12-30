//! Test-only cross-engine close ordering. Each engine supplies a synchronized
//! observation of receive readiness; the application never races a close.
const std = @import("std");
const tr = @import("transport");

fn dial(from: anytype, to: anytype) !tr.Connection {
    return from.transport().connect(.{ .id = to.pubLocalNodeId(), .addrs = &.{.{ .ip = to.localAddress() }} });
}

fn send(stream: tr.SendStream, data: []const u8, fin: bool) !void {
    var buf: [64]u8 = undefined;
    var w = stream.writer(&buf);
    try w.writer().writeAll(data);
    if (fin) try stream.finish(&w) else try w.flush();
}

fn read(stream: tr.RecvStream, expected: []const u8) !void {
    var buf: [32]u8 = undefined;
    var backing: [8]u8 = undefined;
    var reader = stream.reader(&backing);
    const n = try reader.reader().readSliceShort(&buf);
    try std.testing.expectEqualStrings(expected, buf[0..n]);
}

fn echo(client: tr.Connection, server: tr.Connection) !void {
    const request = try client.openBi();
    try send(request.send, "echo", true);
    const accepted = try server.acceptBi();
    try read(accepted.recv, "echo");
    try send(accepted.send, "echo", true);
    try read(request.recv, "echo");
}

pub fn pressure(comptime Engine: type, comptime mode: enum { inbound, dial_out, open }) !void {
    const hub = try Engine.init(0x43, 2);
    defer hub.deinit();
    const peer = try Engine.init(0x44, 8);
    defer peer.deinit();
    if (mode == .open) {
        const first = try dial(peer, hub);
        defer first.close();
        const second = try dial(peer, hub);
        defer second.close();
        try Engine.wait(hub, 0, 0, 2);
        try std.testing.expectError(Engine.full, dial(hub, peer));
        const a = try hub.transport().accept();
        defer a.close();
        const b = try hub.transport().accept();
        defer b.close();
        try std.testing.expect(!Engine.closed(a) and !Engine.closed(b));
        return;
    }
    for ([_][]const u8{ "oldest", "survivor" }, 0..) |payload, i| {
        const conn = try dial(peer, hub);
        defer conn.close();
        try send(try conn.openUni(), payload, true);
        try Engine.wait(hub, i + 1, i, 1);
        conn.closeWith(7, "busy");
        try Engine.wait(hub, i + 1, i + 1, 0);
    }
    const newcomer = if (mode == .inbound) try dial(peer, hub) else try dial(hub, peer);
    defer newcomer.close();
    if (mode == .inbound) try Engine.wait(hub, 1, 1, 1);
    const first = try hub.transport().accept();
    defer first.close();
    const second = if (mode == .inbound) try hub.transport().accept() else try peer.transport().accept();
    defer second.close();
    const survivor = if (Engine.closed(first)) first else second;
    const live = if (Engine.closed(first)) second else first;
    try std.testing.expect(Engine.closed(survivor) and !Engine.closed(live));
    try read(try survivor.acceptUni(), "survivor");
    try echo(newcomer, live);
    try std.testing.expectEqual(1, Engine.displaced(hub));
}

pub fn cutoff(comptime Engine: type, comptime before_close: usize) !void {
    const hub = try Engine.init(0x45, 2);
    defer hub.deinit();
    const peer = try Engine.init(0x46, 2);
    defer peer.deinit();
    const sender = try dial(peer, hub);
    defer sender.close();
    try send(try sender.openUni(), "partial", false);
    try Engine.wait(hub, 1, 0, 1);
    const conn = try hub.transport().accept();
    defer conn.close();
    var buf: [7]u8 = undefined;
    var backing: [1]u8 = undefined;
    const early = if (before_close != 0) try conn.acceptUni() else {};
    var reader: tr.RecvReader = undefined;
    if (before_close != 0) {
        reader = early.reader(&backing);
        try reader.reader().readSliceAll(buf[0..before_close]);
    }
    sender.closeWith(7, "cut");
    for (0..5000) |_| {
        if (Engine.closed(conn)) break;
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    } else return error.NoPeerClose;
    if (before_close == 0) reader = (try conn.acceptUni()).reader(&backing);
    try reader.reader().readSliceAll(buf[before_close..]);
    try std.testing.expectEqualStrings("partial", &buf);
    try std.testing.expectError(error.ReadFailed, reader.reader().readSliceShort(buf[0..1]));
}

/// A stream the application stopped while it was still open reads as a clean
/// end after the peer closes, never as the lost-data `ReadFailed` error. The
/// peer has not finished its stream, so its transport answers the local stop
/// with a reset; the local stop still decides the read.
pub fn stopped(comptime Engine: type) !void {
    const hub = try Engine.init(0x47, 2);
    defer hub.deinit();
    const peer = try Engine.init(0x48, 2);
    defer peer.deinit();
    const sender = try dial(peer, hub);
    defer sender.close();
    try send(try sender.openUni(), "discarded", false);
    try Engine.wait(hub, 1, 0, 1);
    const conn = try hub.transport().accept();
    defer conn.close();
    const stream = try conn.acceptUni();
    try stream.stop();
    sender.closeWith(7, "cut");
    for (0..5000) |_| {
        if (Engine.closed(conn)) break;
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    } else return error.NoPeerClose;
    var buf: [16]u8 = undefined;
    var backing: [1]u8 = undefined;
    var reader = stream.reader(&backing);
    const n = try reader.reader().readSliceShort(&buf);
    try std.testing.expectEqual(@as(usize, 0), n);
}

/// A stream that ended cleanly keeps reading as a clean end after its peer
/// closes: a fresh reader made from the same `RecvStream` reads the end again,
/// not `ReadFailed`.
pub fn reread_end(comptime Engine: type) !void {
    const hub = try Engine.init(0x49, 2);
    defer hub.deinit();
    const peer = try Engine.init(0x4a, 2);
    defer peer.deinit();
    const sender = try dial(peer, hub);
    defer sender.close();
    try send(try sender.openUni(), "done", true);
    try Engine.wait(hub, 1, 0, 1);
    const conn = try hub.transport().accept();
    defer conn.close();
    const stream = try conn.acceptUni();
    sender.closeWith(7, "cut");
    for (0..5000) |_| {
        if (Engine.closed(conn)) break;
        try std.testing.io.sleep(.fromMilliseconds(1), .awake);
    } else return error.NoPeerClose;
    var buf: [16]u8 = undefined;
    var backing: [1]u8 = undefined;
    var reader = stream.reader(&backing);
    try reader.reader().readSliceAll(buf[0..4]);
    try std.testing.expectEqualStrings("done", buf[0..4]);
    try std.testing.expectEqual(@as(usize, 0), try reader.reader().readSliceShort(buf[0..1]));
    var backing2: [1]u8 = undefined;
    var reader2 = stream.reader(&backing2);
    try std.testing.expectEqual(@as(usize, 0), try reader2.reader().readSliceShort(buf[0..1]));
}
