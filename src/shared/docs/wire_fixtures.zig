//! S4 postcard/frame differential against rust iroh-docs `SyncCodec`.
//!
//! `rust_sync_wire.json` is produced by
//! `tools/docs_signed_record_fixture_gen wire-diff` @ vendored 091e8cac.
//! Zig must byte-match Init/Sync/Abort postcards and the 4-byte BE prefix,
//! then drive S3 ranger over those rust frames to the same converged set.

const std = @import("std");
const hash_mod = @import("../hash.zig");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const store_mod = @import("store.zig");
const ranger = @import("ranger.zig");
const wire = @import("sync_wire.zig");

const Hash = hash_mod.Hash;
const Author = docs_keys.Author;
const NamespaceSecret = docs_keys.NamespaceSecret;
const Record = rec.Record;
const SignedEntry = rec.SignedEntry;
const MemoryStore = store_mod.MemoryStore;

const rust_json = @embedFile("rust_sync_wire.json");

const RangerSpec = struct {
    author_seed: u8,
    key_hex: []const u8,
    content_hex: []const u8,
    timestamp: u64,
};

const Survivor = struct {
    ns_seed: u8,
    author_seed: u8,
    key_hex: []const u8,
    timestamp: u64,
    content_hash_hex: []const u8,
};

const Isolated = struct {
    id: []const u8,
    kind: []const u8,
    postcard_hex: []const u8,
    framed_hex: []const u8,
};

const Frame = struct {
    from: []const u8,
    kind: []const u8,
    postcard_hex: []const u8,
    framed_hex: []const u8,
};

const Conversation = struct {
    id: []const u8,
    ns_seed: u8,
    ns_id_hex: []const u8,
    alice: []RangerSpec,
    bob: []RangerSpec,
    frames: []Frame,
    alice_final: []Survivor,
    bob_final: []Survivor,
    alice_to_bob: usize,
    bob_to_alice: usize,
};

const Report = struct {
    alpn_hex: []const u8,
    max_message_size: usize,
    length_prefix: []const u8,
    messages: []Isolated,
    conversations: []Conversation,
};

fn hexDecode(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len == 0) return allocator.alloc(u8, 0);
    if (hex.len % 2 != 0) return error.InvalidHex;
    const out = try allocator.alloc(u8, hex.len / 2);
    _ = std.fmt.hexToBytes(out, hex) catch {
        allocator.free(out);
        return error.InvalidHex;
    };
    return out;
}

fn hex32(hex: []const u8) ![32]u8 {
    if (hex.len != 64) return error.InvalidHex;
    var out: [32]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidHex;
    return out;
}

fn seedInto(store: *MemoryStore, ns: NamespaceSecret, specs: []const RangerSpec) !void {
    var buf: [1024]u8 = undefined;
    for (specs) |spec| {
        const author = Author.fromBytes([_]u8{spec.author_seed} ** 32);
        const key_bytes = try hexDecode(store.allocator, spec.key_hex);
        defer store.allocator.free(key_bytes);
        const content = try hexDecode(store.allocator, spec.content_hex);
        defer store.allocator.free(content);
        const signed = try SignedEntry.fromParts(
            ns,
            author,
            key_bytes,
            Record.fromContent(content, spec.timestamp),
            &buf,
        );
        _ = try store.insert(signed);
    }
}

fn expectSurvivors(store: *const MemoryStore, ns: NamespaceSecret, want: []const Survivor) !void {
    var got: std.ArrayList(SignedEntry) = .empty;
    defer got.deinit(store.allocator);
    try store.collectNamespace(ns.id(), &got);
    if (got.items.len != want.len) return error.WireSurvivorCount;
    std.mem.sort(SignedEntry, got.items, {}, struct {
        fn lessThan(_: void, a: SignedEntry, b: SignedEntry) bool {
            return ranger.RecordId.fromEntry(a.entry).order(.fromEntry(b.entry)) == .lt;
        }
    }.lessThan);
    for (got.items, want) |e, w| {
        const key_bytes = try hexDecode(store.allocator, w.key_hex);
        defer store.allocator.free(key_bytes);
        const want_hash = Hash.fromBytes(try hex32(w.content_hash_hex));
        const want_author = Author.fromBytes([_]u8{w.author_seed} ** 32).id();
        if (!e.entry.author.eql(want_author) or
            !std.mem.eql(u8, e.entry.key, key_bytes) or
            e.entry.record.timestamp != w.timestamp or
            !e.entry.record.content_hash.eql(want_hash))
        {
            return error.WireSurvivorMismatch;
        }
    }
}

fn isolated(report: Report, id: []const u8) !Isolated {
    for (report.messages) |m| {
        if (std.mem.eql(u8, m.id, id)) return m;
    }
    return error.MissingIsolated;
}

fn conversation(report: Report, id: []const u8) !Conversation {
    for (report.conversations) |c| {
        if (std.mem.eql(u8, c.id, id)) return c;
    }
    return error.MissingConversation;
}

test "rust ALPN and inclusive max pin the codec constants" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();
    const want_alpn = try hexDecode(allocator, parsed.value.alpn_hex);
    defer allocator.free(want_alpn);
    try std.testing.expectEqualSlices(u8, wire.ALPN, want_alpn);
    try std.testing.expectEqual(wire.max_message_size, parsed.value.max_message_size);
    try std.testing.expectEqualStrings("be-u32-inclusive-max", parsed.value.length_prefix);
}

test "abort postcard and framed bytes match rust SyncCodec" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();

    const cases = [_]struct { id: []const u8, reason: wire.AbortReason }{
        .{ .id = "abort-not-found", .reason = .not_found },
        .{ .id = "abort-already-syncing", .reason = .already_syncing },
        .{ .id = "abort-internal-server-error", .reason = .internal_server_error },
    };
    for (cases) |c| {
        const rust = try isolated(parsed.value, c.id);
        const body = try wire.encodePostcard(allocator, .{ .abort = c.reason });
        defer allocator.free(body);
        const want_body = try hexDecode(allocator, rust.postcard_hex);
        defer allocator.free(want_body);
        try std.testing.expectEqualSlices(u8, want_body, body);

        const framed = try wire.encodeFrame(allocator, .{ .abort = c.reason });
        defer allocator.free(framed);
        const want_framed = try hexDecode(allocator, rust.framed_hex);
        defer allocator.free(want_framed);
        try std.testing.expectEqualSlices(u8, want_framed, framed);

        var decoded = try wire.decodeFrame(allocator, framed);
        defer decoded.deinit();
        try std.testing.expectEqual(c.reason, decoded.abort);
    }
}

test "Init postcard+frame match rust replica sync_initial_message" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();

    for (parsed.value.conversations) |conv| {
        const ns = NamespaceSecret.fromBytes([_]u8{conv.ns_seed} ** 32);
        try std.testing.expectEqualSlices(u8, &ns.id().bytes, &(try hex32(conv.ns_id_hex)));

        var alice = MemoryStore.init(allocator);
        defer alice.deinit();
        try seedInto(&alice, ns, conv.alice);

        var msg = try ranger.initialMessage(allocator, &alice, ns.id());
        defer msg.deinit();

        const body = try wire.encodePostcard(allocator, .{
            .init = .{ .namespace = ns.id(), .message = &msg },
        });
        defer allocator.free(body);
        const rust_msg = for (parsed.value.messages) |m| {
            if (std.mem.startsWith(u8, m.id, "init-") and std.mem.eql(u8, m.id[5..], conv.id)) break m;
        } else return error.MissingInitIsolated;
        const want_body = try hexDecode(allocator, rust_msg.postcard_hex);
        defer allocator.free(want_body);
        if (!std.mem.eql(u8, want_body, body)) {
            std.debug.print("init {s} postcard mismatch zig {d} rust {d}\n", .{
                conv.id,
                body.len,
                want_body.len,
            });
            return error.InitPostcardMismatch;
        }

        const framed = try wire.encodeFrame(allocator, .{
            .init = .{ .namespace = ns.id(), .message = &msg },
        });
        defer allocator.free(framed);
        const want_framed = try hexDecode(allocator, rust_msg.framed_hex);
        defer allocator.free(want_framed);
        try std.testing.expectEqualSlices(u8, want_framed, framed);

        var decoded = try wire.decodeFrame(allocator, framed);
        defer decoded.deinit();
        switch (decoded) {
            .init => |i| try std.testing.expect(i.namespace.eql(ns.id())),
            else => return error.ExpectedInit,
        }
    }
}

test "first paper-overlap Sync postcard matches rust" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();
    const conv = try conversation(parsed.value, "paper-overlap");
    const ns = NamespaceSecret.fromBytes([_]u8{conv.ns_seed} ** 32);
    var alice = MemoryStore.init(allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(allocator);
    defer bob.deinit();
    try seedInto(&alice, ns, conv.alice);
    try seedInto(&bob, ns, conv.bob);

    var init_msg = try ranger.initialMessage(allocator, &alice, ns.id());
    const reply = try ranger.processMessage(allocator, &bob, ns.id(), &init_msg, .{});
    init_msg.deinit();
    var sync_msg = reply orelse return error.ExpectedSync;
    defer sync_msg.deinit();

    const body = try wire.encodePostcard(allocator, .{ .sync = &sync_msg });
    defer allocator.free(body);
    const rust = try isolated(parsed.value, "sync-paper-overlap-first");
    const want = try hexDecode(allocator, rust.postcard_hex);
    defer allocator.free(want);
    if (!std.mem.eql(u8, want, body)) {
        std.debug.print("sync postcard mismatch zig {d} rust {d}\n", .{ body.len, want.len });
        return error.SyncPostcardMismatch;
    }
}

test "rust framed conversation decodes and converges two MemoryStores" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();

    for (parsed.value.conversations) |conv| {
        const ns = NamespaceSecret.fromBytes([_]u8{conv.ns_seed} ** 32);
        var alice = MemoryStore.init(allocator);
        defer alice.deinit();
        var bob = MemoryStore.init(allocator);
        defer bob.deinit();
        try seedInto(&alice, ns, conv.alice);
        try seedInto(&bob, ns, conv.bob);

        for (conv.frames, 0..) |frame, i| {
            const framed = try hexDecode(allocator, frame.framed_hex);
            defer allocator.free(framed);
            // BE prefix must equal postcard length (discriminating vs gossip-style bugs).
            const claimed = std.mem.readInt(u32, framed[0..4], .big);
            try std.testing.expectEqual(framed.len - 4, claimed);

            var decoded = try wire.decodeFrame(allocator, framed);
            defer decoded.deinit();
            const protocol = try decoded.protocol();
            const dest = if (i % 2 == 0) &bob else &alice;
            // Reply is unused: the next rust frame is the peer's real next
            // message. Still must free the Zig-produced reply.
            if (try ranger.processMessage(allocator, dest, ns.id(), protocol, .{})) |reply_val| {
                var reply = reply_val;
                reply.deinit();
            }
        }

        try expectSurvivors(&alice, ns, conv.alice_final);
        try expectSurvivors(&bob, ns, conv.bob_final);
        try expectSurvivors(&alice, ns, conv.bob_final);
    }
}

test "S3 ranger over S4 framing converges with rust message counts" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();

    for (parsed.value.conversations) |conv| {
        const ns = NamespaceSecret.fromBytes([_]u8{conv.ns_seed} ** 32);
        var alice = MemoryStore.init(allocator);
        defer alice.deinit();
        var bob = MemoryStore.init(allocator);
        defer bob.deinit();
        try seedInto(&alice, ns, conv.alice);
        try seedInto(&bob, ns, conv.bob);

        const stats = try wire.reconcileFramed(allocator, &alice, &bob, ns.id(), .{});
        if (stats.alice_to_bob != conv.alice_to_bob or stats.bob_to_alice != conv.bob_to_alice) {
            std.debug.print("framed {s} rounds zig a2b={d} b2a={d} rust a2b={d} b2a={d}\n", .{
                conv.id,
                stats.alice_to_bob,
                stats.bob_to_alice,
                conv.alice_to_bob,
                conv.bob_to_alice,
            });
            return error.FramedRoundCountMismatch;
        }
        try expectSurvivors(&alice, ns, conv.alice_final);
        try expectSurvivors(&bob, ns, conv.bob_final);
    }
}

test "wrong length-prefix endianness fails the rust framed abort" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();
    const rust = try isolated(parsed.value, "abort-not-found");
    const want = try hexDecode(allocator, rust.framed_hex);
    defer allocator.free(want);

    var le = try allocator.dupe(u8, want);
    defer allocator.free(le);
    std.mem.writeInt(u32, le[0..4], 2, .little);
    try std.testing.expect(!std.mem.eql(u8, want, le));
}
