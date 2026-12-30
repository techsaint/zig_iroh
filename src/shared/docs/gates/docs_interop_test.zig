//! Live iroh-docs interop gate: a Zig `/iroh-sync/1` client reconciles with
//! a real Rust `iroh_docs::net::handle_connection` ProtocolHandler.
//!
//! The normal leg requires the Rust peer's own replica to print the full
//! paper-overlap survivor set and its observed ContentStatus values. The two
//! control legs must fail: a Rust peer with a different ALPN cannot connect,
//! and one which closes before Init/Sync cannot be mistaken for convergence.

const std = @import("std");
const zig_iroh = @import("zig_iroh");
const lifecycle = @import("interop_lifecycle");

const docs = zig_iroh.docs;
const key = zig_iroh.key;
const factory = zig_iroh.transport_factory;

const InteropError = error{
    WrongProductEngine,
    WrongProductTls,
    MissingRustNodeId,
    MissingRustBind,
    WrongNamespace,
    WrongAlpn,
    UnexpectedRustOutput,
    MissingRustSyncDone,
    MissingContentStatusEvidence,
    RustSurvivorCount,
    RustSurvivorDuplicate,
    MissingRustSurvivor,
    MutationUnexpectedlyPassed,
};

const ns_seed = [_]u8{0x11} ** 32;
const author_seed = [_]u8{0x22} ** 32;
const content = "1";
const content_hash_hex = "d63bd9a826af91c1fea371965a64e11ee20f13e46b5f52c59901136605b3a487";
const alice_keys = [_][]const u8{ "ape", "eel", "fox", "gnu" };
const rust_keys = [_][]const u8{ "ape", "bee", "cat", "doe", "eel", "fox", "gnu", "hog" };
const rust_key_hex = [_][]const u8{ "617065", "626565", "636174", "646f65", "65656c", "666f78", "676e75", "686f67" };

fn assertProductIdentity(endpoint: factory.AnyEndpoint) !void {
    if (endpoint.engine() != factory.productEngine()) return InteropError.WrongProductEngine;
    if (endpoint.tlsBackend() != factory.productTlsBackend()) return InteropError.WrongProductTls;
}

fn seedAlice(store: *docs.MemoryStore, namespace: docs.NamespaceSecret) !void {
    const author = docs.Author.fromBytes(author_seed);
    var canonical: [256]u8 = undefined;
    for (alice_keys) |entry_key| {
        const signed = try docs.SignedEntry.fromParts(
            namespace,
            author,
            entry_key,
            docs.Record.fromContent(content, 1),
            &canonical,
        );
        _ = try store.insert(signed);
    }
}

fn peerCommand(buffer: []u8, manifest: []const u8, mode: Mode) ![]const u8 {
    return switch (mode) {
        .normal => std.fmt.bufPrint(buffer, "exec cargo run --manifest-path {s} --example docs_interop_peer", .{manifest}),
        .wrong_alpn => std.fmt.bufPrint(buffer, "exec cargo run --manifest-path {s} --example docs_interop_peer -- --wrong-alpn", .{manifest}),
        .drop_sync => std.fmt.bufPrint(buffer, "exec cargo run --manifest-path {s} --example docs_interop_peer -- --drop-sync", .{manifest}),
    };
}

const Mode = enum { normal, wrong_alpn, drop_sync };

const Ready = struct {
    endpoint: factory.AnyEndpoint,
    rust_id: ?key.NodeId = null,
    rust_addr: ?std.Io.net.IpAddress = null,
    namespace: ?docs.NamespaceId = null,
    ready: bool = false,
};

fn startupPredicate(ctx: *Ready, line: []const u8) !bool {
    // This is deliberately a cooperative pump while the Rust peer is compiling
    // and emitting readiness. The connection must run through the product endpoint,
    // not only through a local codec test.
    try ctx.endpoint.pollOnce();
    if (std.mem.startsWith(u8, line, "SERVER_NODE_ID: ")) {
        var bytes: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&bytes, line["SERVER_NODE_ID: ".len..]);
        ctx.rust_id = try key.PublicKey.fromBytes(bytes);
    } else if (std.mem.startsWith(u8, line, "SERVER_BOUND: ")) {
        ctx.rust_addr = try lifecycle.parseHostPort(line["SERVER_BOUND: ".len..]);
    } else if (std.mem.startsWith(u8, line, "NAMESPACE: ")) {
        var bytes: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&bytes, line["NAMESPACE: ".len..]);
        ctx.namespace = .fromBytes(bytes);
    } else if (std.mem.eql(u8, line, "READY")) {
        // READY alone is not enough; all parameters must be parsed first.
        ctx.ready = true;
    } else {
        return InteropError.UnexpectedRustOutput;
    }
    return ctx.ready and ctx.rust_id != null and ctx.rust_addr != null and ctx.namespace != null;
}

const Outcome = struct {
    endpoint: factory.AnyEndpoint,
    rust_author: docs.AuthorId,
    survivor_seen: [rust_keys.len]bool = [_]bool{false} ** rust_keys.len,
    survivor_count: usize = 0,
    content_status_seen: bool = false,
    sync_done: bool = false,
};

fn survivorIndex(key_hex: []const u8) ?usize {
    for (rust_key_hex, 0..) |want, i| {
        if (std.mem.eql(u8, key_hex, want)) return i;
    }
    return null;
}

fn completionPredicate(ctx: *Outcome, line: []const u8) !bool {
    try ctx.endpoint.pollOnce();
    if (std.mem.startsWith(u8, line, "SURVIVOR author=")) {
        const author_start = "SURVIVOR author=".len;
        const key_mark = " key=";
        const ts_mark = " ts=1 hash=";
        const key_offset = std.mem.indexOfPos(u8, line, author_start, key_mark) orelse return InteropError.UnexpectedRustOutput;
        const ts_offset = std.mem.indexOfPos(u8, line, key_offset + key_mark.len, ts_mark) orelse return InteropError.UnexpectedRustOutput;
        var author_bytes: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&author_bytes, line[author_start..key_offset]);
        if (!std.mem.eql(u8, &author_bytes, &ctx.rust_author.bytes)) return InteropError.UnexpectedRustOutput;
        const entry_key = line[key_offset + key_mark.len .. ts_offset];
        const index = survivorIndex(entry_key) orelse return InteropError.UnexpectedRustOutput;
        if (ctx.survivor_seen[index]) return InteropError.RustSurvivorDuplicate;
        const hash = line[ts_offset + ts_mark.len ..];
        if (!std.mem.eql(u8, hash, content_hash_hex)) return InteropError.UnexpectedRustOutput;
        ctx.survivor_seen[index] = true;
        ctx.survivor_count += 1;
    } else if (std.mem.eql(u8, line, "CONTENT_STATUS_SEEN complete=0 incomplete=0 missing=2")) {
        // This closes the live-observability obligation for the current no-blob-fetch
        // behavior: the Rust replica inserted Alice's two non-overlap records as missing.
        ctx.content_status_seen = true;
    } else if (std.mem.eql(u8, line, "SYNC_DONE")) {
        ctx.sync_done = true;
        return true;
    } else {
        return InteropError.UnexpectedRustOutput;
    }
    return false;
}

fn expectRustOutcome(outcome: *const Outcome) !void {
    if (!outcome.sync_done) return InteropError.MissingRustSyncDone;
    if (!outcome.content_status_seen) return InteropError.MissingContentStatusEvidence;
    if (outcome.survivor_count != rust_keys.len) return InteropError.RustSurvivorCount;
    for (outcome.survivor_seen) |seen| if (!seen) return InteropError.MissingRustSurvivor;
}

fn spawnPeer(peer: *lifecycle.Peer, allocator: std.mem.Allocator, io: std.Io, mode: Mode) !void {
    try lifecycle.probeCargo(io);
    const manifest = try lifecycle.findManifest(io, "iroh-docs/Cargo.toml");
    var command: [1024]u8 = undefined;
    const cmd = try peerCommand(&command, manifest, mode);
    try peer.spawn(allocator, io, .{ .argv = &.{ "sh", "-c", cmd }, .echo_prefix = "docs-rust" });
}

fn runGreen(allocator: std.mem.Allocator, io: std.Io) !void {
    const client_secret = key.SecretKey.fromBytes([_]u8{0xD1} ** 32);
    const client_endpoint = try factory.createForProduct(allocator, io, client_secret, docs.ALPN, .{
        .background_pump = true,
        .accept_unknown_peer = true,
    });
    defer client_endpoint.deinit();
    try assertProductIdentity(client_endpoint);

    var peer: lifecycle.Peer = undefined;
    try spawnPeer(&peer, allocator, io, .normal);
    defer peer.deinit();

    var ready: Ready = .{ .endpoint = client_endpoint };
    try peer.waitLines(lifecycle.cargo_startup_window, &ready, startupPredicate);
    const rust_id = ready.rust_id orelse return InteropError.MissingRustNodeId;
    const rust_addr = ready.rust_addr orelse return InteropError.MissingRustBind;
    const namespace = ready.namespace orelse return InteropError.WrongNamespace;
    const ns = docs.NamespaceSecret.fromBytes(ns_seed);
    if (!namespace.eql(ns.id())) return InteropError.WrongNamespace;

    var store = docs.MemoryStore.init(allocator);
    defer store.deinit();
    try seedAlice(&store, ns);

    const conn = try client_endpoint.transport().connect(.{
        .id = rust_id,
        .addrs = &.{.{ .ip = rust_addr }},
    });
    defer conn.close();
    const negotiated = conn.alpn() orelse return InteropError.WrongAlpn;
    if (!std.mem.eql(u8, negotiated.slice(), docs.ALPN)) return InteropError.WrongAlpn;

    const stream = try conn.openBi();
    var wbuf: [4096]u8 = undefined;
    var sw = stream.send.writer(wbuf[0..]);
    var rbuf: [4096]u8 = undefined;
    var sr = stream.recv.reader(rbuf[0..]);
    const stats = try docs.net.runAlice(allocator, io, stream.send, &sw, &sr, &store, ns.id());
    stream.send.finish(&sw) catch {};
    if (stats.sent == 0 or stats.recv == 0) return InteropError.MissingRustSyncDone;

    var outcome: Outcome = .{ .endpoint = client_endpoint, .rust_author = docs.Author.fromBytes(author_seed).id() };
    try peer.waitLines(lifecycle.post_startup_window, &outcome, completionPredicate);
    // The exact remote survivor set is the ranger-drive discriminator: a broken
    // processMessage/insert path cannot produce all eight Rust-observed records.
    try expectRustOutcome(&outcome);
    std.debug.print("PASS: Rust replica observed all {d} paper-overlap survivors and missing ContentStatus\n", .{rust_keys.len});
    _ = try peer.waitTerm(lifecycle.post_startup_window);
}

fn runExpectedFailure(allocator: std.mem.Allocator, io: std.Io, mode: Mode) !void {
    const client_secret = key.SecretKey.fromBytes([_]u8{0xD3} ** 32);
    const client_endpoint = try factory.createForProduct(allocator, io, client_secret, docs.ALPN, .{
        .background_pump = true,
        .accept_unknown_peer = true,
    });
    defer client_endpoint.deinit();
    try assertProductIdentity(client_endpoint);

    var peer: lifecycle.Peer = undefined;
    try spawnPeer(&peer, allocator, io, mode);
    defer peer.deinit();
    var ready: Ready = .{ .endpoint = client_endpoint };
    try peer.waitLines(lifecycle.cargo_startup_window, &ready, startupPredicate);
    const rust_id = ready.rust_id orelse return InteropError.MissingRustNodeId;
    const rust_addr = ready.rust_addr orelse return InteropError.MissingRustBind;

    const connect = client_endpoint.transport().connect(.{
        .id = rust_id,
        .addrs = &.{.{ .ip = rust_addr }},
    });
    const conn = connect catch |err| {
        std.debug.print("PASS: docs interop mutation {s} rejected before stream ({s})\n", .{ @tagName(mode), @errorName(err) });
        return;
    };
    defer conn.close();
    if (mode == .wrong_alpn) return InteropError.MutationUnexpectedlyPassed;

    var store = docs.MemoryStore.init(allocator);
    defer store.deinit();
    const ns = docs.NamespaceSecret.fromBytes(ns_seed);
    try seedAlice(&store, ns);
    const stream = conn.openBi() catch |err| {
        std.debug.print("PASS: docs interop mutation {s} rejected before Init ({s})\n", .{ @tagName(mode), @errorName(err) });
        return;
    };
    var wbuf: [4096]u8 = undefined;
    var sw = stream.send.writer(wbuf[0..]);
    var rbuf: [4096]u8 = undefined;
    var sr = stream.recv.reader(rbuf[0..]);
    const result = docs.net.runAlice(allocator, io, stream.send, &sw, &sr, &store, ns.id());
    stream.send.finish(&sw) catch {};
    _ = result catch |err| {
        std.debug.print("PASS: docs interop mutation {s} rejected during Init/Sync ({s})\n", .{ @tagName(mode), @errorName(err) });
        return;
    };
    return InteropError.MutationUnexpectedlyPassed;
}

pub fn main(init: std.process.Init) !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer {
        if (gpa.deinit() == .leak) {
            std.debug.print("FAIL: docs interop leaked (see reports above)\n", .{});
            std.process.exit(1);
        }
    }
    const allocator = gpa.allocator();
    const io = init.io;

    try runGreen(allocator, io);
    try runExpectedFailure(allocator, io, .wrong_alpn);
    try runExpectedFailure(allocator, io, .drop_sync);
    std.debug.print("PASS: Zig /iroh-sync/1 reconciled with real Rust iroh-docs; ALPN and Init/Sync controls were rejected\n", .{});
}
