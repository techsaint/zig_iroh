//! Real iroh-blobs large-blob provider interop gate (exe form).
//!
//! A separate Rust example (`blob_provider_large`) from the pinned
//! `iroh-blobs` crate serves deterministic content larger than 64 MiB
//! (64 MiB + 12,345 bytes). This gate streams it into a durable FsStore with
//! bounded allocator peak, verifies exact content, and runs corrupt/truncated
//! large-provider controls proving fail-closed cleanup.

const std = @import("std");
const iroh = @import("zig_iroh");
const key = iroh.key;
const factory = iroh.transport_factory;
const Hash = iroh.hash.Hash;
const get = iroh.blobs.get;
const bao = iroh.blobs.bao;
const FsStore = iroh.blobs.FsStore;
const wire_controls = iroh.blobs.wire_controls;
const telemetry = @import("bench_telemetry");
const lifecycle = @import("interop_lifecycle");

const large_blob_size: usize = 64 * 1024 * 1024 + 12_345;

const InteropError = error{
    MissingBlobHash,
    MissingBlobSize,
    MissingServerNodeId,
    MissingServerBound,
    BlobSizeMismatch,
    BlobHashMismatch,
    BlobContentMismatch,
    BoundedMemoryExceeded,
    ProviderBenchMissing,
    ControlDidNotFail,
    ControlPublishedBlob,
    ControlLeakedTemp,
};

const PeakAllocator = wire_controls.PeakAllocator;

const ProviderReady = struct {
    hash: ?Hash = null,
    size: ?u64 = null,
    node_id: ?key.PublicKey = null,
    addr: ?std.Io.net.IpAddress = null,
};

fn providerPredicate(ctx: *ProviderReady, line: []const u8) !bool {
    if (std.mem.startsWith(u8, line, "BLOB_HASH: ")) {
        var raw: [32]u8 = undefined;
        _ = try std.fmt.hexToBytes(&raw, line["BLOB_HASH: ".len..]);
        ctx.hash = Hash.fromBytes(raw);
    } else if (std.mem.startsWith(u8, line, "BLOB_SIZE: ")) {
        ctx.size = std.fmt.parseInt(u64, line["BLOB_SIZE: ".len..], 10) catch null;
    } else if (std.mem.startsWith(u8, line, "SERVER_NODE_ID: ")) {
        ctx.node_id = try key.PublicKey.parse(line["SERVER_NODE_ID: ".len..]);
    } else if (std.mem.startsWith(u8, line, "SERVER_BOUND: ")) {
        ctx.addr = try lifecycle.parseHostPort(line["SERVER_BOUND: ".len..]);
    }
    return ctx.hash != null and ctx.size != null and ctx.node_id != null and ctx.addr != null;
}

fn computeExpectedHash(allocator: std.mem.Allocator, size: usize) !Hash {
    _ = allocator;
    var hasher = std.crypto.hash.Blake3.init(.{});
    var buf: [64 * 1024]u8 = undefined;
    var off: usize = 0;
    while (off < size) {
        const n = @min(buf.len, size - off);
        for (buf[0..n], 0..) |*b, i| b.* = @intCast((off + i) % 256);
        hasher.update(buf[0..n]);
        off += n;
    }
    var out: [32]u8 = undefined;
    hasher.final(&out);
    return Hash.fromBytes(out);
}

pub fn main(init: std.process.Init) !void {
    var gpa: std.heap.DebugAllocator(.{}) = .init;
    defer {
        if (gpa.deinit() == .leak) {
            std.debug.print("FAIL: blobs large interop leaked (see reports above)\n", .{});
            std.process.exit(1);
        }
    }
    const allocator = gpa.allocator();
    const io = init.io;

    var out_buf: [1024]u8 = undefined;
    var stdout_writer = std.Io.File.stdout().writer(io, &out_buf);
    const stdout = &stdout_writer.interface;
    defer stdout.flush() catch {};

    try lifecycle.probeCargo(io);
    const manifest = try lifecycle.findManifest(io, "iroh-blobs/Cargo.toml");
    var peer: lifecycle.Peer = undefined;
    try peer.spawn(allocator, io, .{
        .argv = &.{
            "cargo",              "run",             "--manifest-path", manifest,
            "--example",          "blob_provider_large", "--",        "--mode",
            "get",
        },
        .tee_drain = true,
    });
    defer peer.deinit();

    var ready: ProviderReady = .{};
    try peer.waitLines(lifecycle.cargo_startup_window, &ready, providerPredicate);
    const hash = ready.hash orelse return InteropError.MissingBlobHash;
    const declared_size = ready.size orelse return InteropError.MissingBlobSize;
    const node_id = ready.node_id orelse return InteropError.MissingServerNodeId;
    const addr = ready.addr orelse return InteropError.MissingServerBound;
    if (declared_size != large_blob_size) return InteropError.BlobSizeMismatch;

    const expected_hash = try computeExpectedHash(allocator, large_blob_size);
    if (!expected_hash.eql(hash)) return InteropError.BlobHashMismatch;

    const client_key = key.SecretKey.fromBytes([_]u8{0xA7} ** 32);
    const alpn: [:0]const u8 = "/iroh-bytes/4";
    const client_ep = try factory.createForProduct(allocator, io, client_key, alpn, .{});
    defer client_ep.deinit();
    const conn = try client_ep.transport().connect(.{
        .id = node_id,
        .addrs = &.{.{ .ip = addr }},
    });
    defer conn.close();

    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const base_root = try std.fmt.allocPrint(allocator, "zig-cache/tmp/blobs-large-interop-{d}", .{nonce});
    defer allocator.free(base_root);
    try std.Io.Dir.cwd().createDirPath(io, base_root);
    defer std.Io.Dir.cwd().deleteTree(io, base_root) catch {};

    // ── Real provider: stream >64 MiB into a durable store with bounded peak.
    const store_root = try std.fmt.allocPrint(allocator, "{s}/store", .{base_root});
    defer allocator.free(store_root);
    var peak = PeakAllocator.init(allocator);
    var store = try FsStore.open(peak.allocator(), io, store_root);
    defer store.deinit();
    const baseline = peak.live;
    const start_ts = std.Io.Clock.Timestamp.now(io, .awake);
    try get.getBlobToStore(peak.allocator(), conn, hash, hash, &store, null);
    const elapsed_i = start_ts.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
    const transfer_ns: u64 = if (elapsed_i > 0) @intCast(elapsed_i) else 0;
    const peak_alloc = peak.peak - baseline;
    if (peak_alloc > 1024 * 1024) return InteropError.BoundedMemoryExceeded;

    // Exact content verification through the verified store reader, streamed
    // in 64 KiB chunks (no whole-blob client buffer).
    {
        var reader = try store.openReader(allocator, hash);
        defer reader.close();
        if (reader.size() != large_blob_size) return InteropError.BlobSizeMismatch;
        var buf: [64 * 1024]u8 = undefined;
        var off: usize = 0;
        while (off < large_blob_size) {
            const n = try reader.read(&buf);
            if (n == 0) return InteropError.BlobContentMismatch;
            for (buf[0..n], 0..) |b, i| {
                if (b != @as(u8, @intCast((off + i) % 256))) return InteropError.BlobContentMismatch;
            }
            off += n;
        }
    }

    // The receiver has verified the complete response; close the connection so
    // the provider can shut down cleanly. The receiver is the only side that
    // can confirm delivery: a sender's CONNECTION_CLOSE can discard data the
    // peer received but has not yet read, so the provider waits for this close
    // instead of closing right after writing.
    conn.close();

    try telemetry.emitWithEnviron(stdout, init.minimal.environ, .{
        .event = "transfer_done",
        .role = "getter",
        .impl = "zig_iroh",
        .scenario = "blobs-large-interop-get",
        .transfer_ns = transfer_ns,
        .app_bytes = large_blob_size,
    });
    try stdout.flush();
    std.debug.print("LARGE_INTEROP bytes={d} hash={s} transfer_ns={d} peak_alloc_bytes={d}\n", .{
        large_blob_size,
        &hash.toHex(),
        transfer_ns,
        peak_alloc,
    });

    try waitForProviderBench(stdout, init.minimal.environ, allocator, &peer, "blobs-large-interop-get");

    // ── Corrupt and truncated large-provider controls (local wire file).
    const wire_path = try std.fmt.allocPrint(allocator, "{s}/wire.bin", .{base_root});
    defer allocator.free(wire_path);
    {
        const data = try allocator.alloc(u8, large_blob_size);
        defer allocator.free(data);
        for (data, 0..) |*b, i| b.* = @intCast(i % 256);
        const created = try bao.createOutboard(allocator, data);
        defer if (created.outboard.len > 0) allocator.free(created.outboard);
        if (!created.root.eql(hash)) return InteropError.BlobHashMismatch;
        const file = try std.Io.Dir.cwd().createFile(io, wire_path, .{});
        defer file.close(io);
        var wbuf: [4096]u8 = undefined;
        var fw = file.writer(io, &wbuf);
        var size_buf: [8]u8 = undefined;
        std.mem.writeInt(u64, &size_buf, data.len, .little);
        try fw.interface.writeAll(&size_buf);
        try bao.encodeAllToWriter(allocator, &fw.interface, data, created.outboard);
        try fw.interface.flush();
    }
    const wire_stat = try std.Io.Dir.cwd().statFile(io, wire_path, .{});
    const wire_len = wire_stat.size;
    const corrupt_path = try std.fmt.allocPrint(allocator, "{s}/corrupt.bin", .{base_root});
    defer allocator.free(corrupt_path);
    const trunc_path = try std.fmt.allocPrint(allocator, "{s}/trunc.bin", .{base_root});
    defer allocator.free(trunc_path);
    try wire_controls.copyWire(io, wire_path, corrupt_path, null, 8 + (wire_len - 8) / 2);
    try wire_controls.copyWire(io, wire_path, trunc_path, 8 + (wire_len - 8) / 2, null);

    const corrupt_root = try std.fmt.allocPrint(allocator, "{s}/ctl-corrupt", .{base_root});
    defer allocator.free(corrupt_root);
    const trunc_root = try std.fmt.allocPrint(allocator, "{s}/ctl-trunc", .{base_root});
    defer allocator.free(trunc_root);
    const corrupt_peak = try wire_controls.runWireControl(allocator, io, corrupt_root, corrupt_path, hash, error.LeafHashMismatch, 1024 * 1024);
    const trunc_peak = try wire_controls.runWireControl(allocator, io, trunc_root, trunc_path, hash, error.EndOfStream, 1024 * 1024);
    std.debug.print("CONTROLS corrupt_fail_closed=true peak_alloc_bytes={d} truncated_fail_closed=true peak_alloc_bytes={d}\n", .{ corrupt_peak, trunc_peak });

    std.debug.print("PASS: Zig streamed a >64 MiB blob from the real iroh-blobs provider and rejected corrupt/truncated controls\n", .{});
}

fn waitForProviderBench(
    stdout: *std.Io.Writer,
    environ: std.process.Environ,
    allocator: std.mem.Allocator,
    peer: *lifecycle.Peer,
    scenario: []const u8,
) !void {
    peer.armWatchdog(lifecycle.post_startup_window);
    defer peer.disarmWatchdog();
    while (try peer.nextLine()) |line| {
        if (std.mem.startsWith(u8, line, "BENCH ")) {
            const parsed = try telemetry.parseLine(allocator, line);
            defer parsed.deinit();
            if (std.mem.eql(u8, parsed.value.scenario, scenario)) {
                try telemetry.emitWithEnviron(stdout, environ, parsed.value);
                try stdout.flush();
                return;
            }
        }
    }
    return InteropError.ProviderBenchMissing;
}
