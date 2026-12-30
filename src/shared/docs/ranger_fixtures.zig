//! Ranger differential: rust iroh-docs replica `sync_*` vs Zig ranger.
//!
//! `rust_ranger_outcomes.json` is produced by
//! `tools/docs_signed_record_fixture_gen ranger-diff` against vendored
//! iroh-docs @ 091e8cac. Zig reseeds the same alice/bob stores, asserts
//! pre-sync fingerprints match, runs ranger, and asserts BOTH stores match
//! rust's converged set AND the rust message counts. A send-everything stub
//! or a false-equal fingerprint fails this. Self-consistency is not enough.

const std = @import("std");
const hash_mod = @import("../hash.zig");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const store_mod = @import("store.zig");
const ranger = @import("ranger.zig");

const Hash = hash_mod.Hash;
const Author = docs_keys.Author;
const NamespaceSecret = docs_keys.NamespaceSecret;
const Record = rec.Record;
const SignedEntry = rec.SignedEntry;
const MemoryStore = store_mod.MemoryStore;

const rust_json = @embedFile("rust_ranger_outcomes.json");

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

const RangerCase = struct {
    id: []const u8,
    ns_seed: u8,
    alice: []RangerSpec,
    bob: []RangerSpec,
    alice_final: []Survivor,
    bob_final: []Survivor,
    alice_to_bob: usize,
    bob_to_alice: usize,
    alice_fp_hex: []const u8,
    bob_fp_hex: []const u8,
};

const Report = struct {
    cases: []RangerCase,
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

fn fpHex(fp: ranger.Fingerprint) [64]u8 {
    return std.fmt.bytesToHex(fp.bytes, .lower);
}

fn expectSurvivors(store: *const MemoryStore, ns: NamespaceSecret, want: []const Survivor) !void {
    var got: std.ArrayList(SignedEntry) = .empty;
    defer got.deinit(store.allocator);
    try store.collectNamespace(ns.id(), &got);
    if (got.items.len != want.len) {
        std.debug.print("survivor count got {d} want {d}\n", .{ got.items.len, want.len });
        return error.RangerDiffMismatch;
    }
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
            std.debug.print("survivor mismatch key want {s} got {s} ts want {d} got {d}\n", .{
                w.key_hex,
                e.entry.key,
                w.timestamp,
                e.entry.record.timestamp,
            });
            return error.RangerDiffMismatch;
        }
    }
}

test "ranger replays rust iroh-docs replica sync outcomes" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();

    for (parsed.value.cases) |case| {
        const ns = NamespaceSecret.fromBytes([_]u8{case.ns_seed} ** 32);
        var alice = MemoryStore.init(allocator);
        defer alice.deinit();
        var bob = MemoryStore.init(allocator);
        defer bob.deinit();
        try seedInto(&alice, ns, case.alice);
        try seedInto(&bob, ns, case.bob);

        const alice_fp = try ranger.fingerprintStore(&alice, ns.id());
        const bob_fp = try ranger.fingerprintStore(&bob, ns.id());
        if (!std.mem.eql(u8, &fpHex(alice_fp), case.alice_fp_hex) or
            !std.mem.eql(u8, &fpHex(bob_fp), case.bob_fp_hex))
        {
            std.debug.print("case {s} fingerprint mismatch alice want {s} got {s}\n", .{
                case.id,
                case.alice_fp_hex,
                &fpHex(alice_fp),
            });
            return error.RangerFingerprintMismatch;
        }

        const stats = try ranger.reconcile(allocator, &alice, &bob, ns.id(), .{});
        if (stats.alice_to_bob != case.alice_to_bob or stats.bob_to_alice != case.bob_to_alice) {
            std.debug.print("case {s} rounds zig a2b={d} b2a={d} rust a2b={d} b2a={d}\n", .{
                case.id,
                stats.alice_to_bob,
                stats.bob_to_alice,
                case.alice_to_bob,
                case.bob_to_alice,
            });
            return error.RangerRoundCountMismatch;
        }

        try expectSurvivors(&alice, ns, case.alice_final);
        try expectSurvivors(&bob, ns, case.bob_final);
        try expectSurvivors(&alice, ns, case.bob_final);
    }
}

test "force-match fingerprints fail the rust paper-overlap case" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(Report, allocator, rust_json, .{});
    defer parsed.deinit();

    const case = for (parsed.value.cases) |c| {
        if (std.mem.eql(u8, c.id, "paper-overlap")) break c;
    } else return error.MissingPaperOverlap;

    const ns = NamespaceSecret.fromBytes([_]u8{case.ns_seed} ** 32);
    var alice = MemoryStore.init(allocator);
    defer alice.deinit();
    var bob = MemoryStore.init(allocator);
    defer bob.deinit();
    try seedInto(&alice, ns, case.alice);
    try seedInto(&bob, ns, case.bob);

    _ = try ranger.reconcile(allocator, &alice, &bob, ns.id(), .{
        .force_fingerprint_match = true,
    });

    var got: std.ArrayList(SignedEntry) = .empty;
    defer got.deinit(allocator);
    try alice.collectNamespace(ns.id(), &got);
    if (got.items.len == case.alice_final.len) {
        // If counts match, hashes must still differ from the rust union.
        const ok = expectSurvivors(&alice, ns, case.alice_final);
        if (ok) |_| {
            return error.FalseEqualFingerprintsMustNotConverge;
        } else |_| {}
    }
}
