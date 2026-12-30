//! Store-level differential: rust iroh-docs `Store::memory()` outcomes vs Zig MemoryStore.
//!
//! `rust_store_outcomes.json` is produced by
//! `tools/docs_signed_record_fixture_gen store-diff` against vendored iroh-docs
//! @ 091e8cac. Zig replays the same insert steps; a wrong tie-break, a missed
//! signature check, or a tombstone/empty-key exact-key rule that diverges from
//! rust `prefixes_of`+`entry_put` makes this RED. Cases A/B/E1/I are load-bearing.
//!
//! Also inserts the S1 rust-signed record fixtures and gets them back.

const std = @import("std");
const hash_mod = @import("../hash.zig");
const key = @import("../key.zig");
const docs_keys = @import("keys.zig");
const rec = @import("record.zig");
const store_mod = @import("store.zig");

const Hash = hash_mod.Hash;
const Author = docs_keys.Author;
const NamespaceSecret = docs_keys.NamespaceSecret;
const Record = rec.Record;
const SignedEntry = rec.SignedEntry;
const Signature = key.Signature;
const MemoryStore = store_mod.MemoryStore;
const InsertOutcome = store_mod.InsertOutcome;

const rust_signed_json = @embedFile("rust_signed_records.json");
const rust_store_json = @embedFile("rust_store_outcomes.json");

const SignedFixture = struct {
    id: []const u8,
    namespace_secret_hex: []const u8,
    author_secret_hex: []const u8,
    key_hex: []const u8,
    content_hex: []const u8,
    content_len: u64,
    content_hash_hex: []const u8,
    timestamp: u64,
    canonical_entry_hex: []const u8,
    author_signature_hex: []const u8,
    namespace_signature_hex: []const u8,
};

const StoreStep = struct {
    ns_seed: u8,
    author_seed: u8,
    key_hex: []const u8,
    content_hex: []const u8,
    timestamp: u64,
    outcome: []const u8,
};

const StoreSurvivor = struct {
    ns_seed: u8,
    author_seed: u8,
    key_hex: []const u8,
    timestamp: u64,
    content_hash_hex: []const u8,
};

const StoreCase = struct {
    id: []const u8,
    steps: []StoreStep,
    survivors: []StoreSurvivor,
    query_prefix_hex: ?[]const u8 = null,
    query_keys_hex: [][]const u8,
};

const StoreDiffReport = struct {
    cases: []StoreCase,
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

fn hex64(hex: []const u8) ![64]u8 {
    if (hex.len != 128) return error.InvalidHex;
    var out: [64]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, hex) catch return error.InvalidHex;
    return out;
}

fn fmtOutcome(outcome: InsertOutcome) []const u8 {
    return switch (outcome) {
        .inserted => |n| switch (n) {
            0 => "inserted:0",
            1 => "inserted:1",
            2 => "inserted:2",
            else => "inserted:n",
        },
        .not_inserted => "not_inserted",
    };
}

fn outcomeMatches(outcome: InsertOutcome, want: []const u8) bool {
    if (std.mem.eql(u8, want, "not_inserted")) return outcome == .not_inserted;
    if (std.mem.startsWith(u8, want, "inserted:")) {
        const n = std.fmt.parseInt(usize, want["inserted:".len..], 10) catch return false;
        return switch (outcome) {
            .inserted => |got| got == n,
            .not_inserted => false,
        };
    }
    return false;
}

test "memory store inserts rust-signed S1 fixtures and gets them back" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice([]SignedFixture, allocator, rust_signed_json, .{});
    defer parsed.deinit();

    var store = MemoryStore.init(allocator);
    defer store.deinit();

    for (parsed.value) |f| {
        const ns = NamespaceSecret.fromBytes(try hex32(f.namespace_secret_hex));
        const author = Author.fromBytes(try hex32(f.author_secret_hex));
        const key_bytes = try hexDecode(allocator, f.key_hex);
        defer allocator.free(key_bytes);
        const rec_val = Record.init(
            Hash.fromBytes(try hex32(f.content_hash_hex)),
            f.content_len,
            f.timestamp,
        );
        const signed = SignedEntry{
            .entry = rec.Entry.init(ns.id(), author.id(), key_bytes, rec_val),
            .author_signature = Signature.fromBytes(try hex64(f.author_signature_hex)),
            .namespace_signature = Signature.fromBytes(try hex64(f.namespace_signature_hex)),
        };
        const outcome = try store.insert(signed);
        try std.testing.expect(outcome == .inserted);
        const got = store.get(ns.id(), author.id(), key_bytes, true).?;
        try std.testing.expectEqual(f.timestamp, got.entry.record.timestamp);
        try std.testing.expect(got.entry.record.content_hash.eql(rec_val.content_hash));
        try std.testing.expectEqualSlices(u8, &signed.author_signature.bytes, &got.author_signature.bytes);
    }
}

test "memory store insert of rust fixture with swapped sigs is RED" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice([]SignedFixture, allocator, rust_signed_json, .{});
    defer parsed.deinit();
    const f = parsed.value[1]; // ascii-hello, non-empty

    const ns = NamespaceSecret.fromBytes(try hex32(f.namespace_secret_hex));
    const author = Author.fromBytes(try hex32(f.author_secret_hex));
    const key_bytes = try hexDecode(allocator, f.key_hex);
    defer allocator.free(key_bytes);
    const rec_val = Record.init(
        Hash.fromBytes(try hex32(f.content_hash_hex)),
        f.content_len,
        f.timestamp,
    );
    const signed = SignedEntry{
        .entry = rec.Entry.init(ns.id(), author.id(), key_bytes, rec_val),
        .author_signature = Signature.fromBytes(try hex64(f.namespace_signature_hex)),
        .namespace_signature = Signature.fromBytes(try hex64(f.author_signature_hex)),
    };

    var store = MemoryStore.init(allocator);
    defer store.deinit();
    try std.testing.expectError(error.BadSignature, store.insert(signed));
}

test "memory store replays rust iroh-docs Store::memory() latest-wins outcomes" {
    const allocator = std.testing.allocator;
    const parsed = try std.json.parseFromSlice(StoreDiffReport, allocator, rust_store_json, .{});
    defer parsed.deinit();

    for (parsed.value.cases) |case| {
        var mem = MemoryStore.init(allocator);
        defer mem.deinit();
        var buf: [1024]u8 = undefined;

        for (case.steps) |step| {
            const ns = NamespaceSecret.fromBytes([_]u8{step.ns_seed} ** 32);
            const author = Author.fromBytes([_]u8{step.author_seed} ** 32);
            const key_bytes = try hexDecode(allocator, step.key_hex);
            defer allocator.free(key_bytes);
            const content = try hexDecode(allocator, step.content_hex);
            defer allocator.free(content);
            const signed = try SignedEntry.fromParts(
                ns,
                author,
                key_bytes,
                Record.fromContent(content, step.timestamp),
                &buf,
            );
            const outcome = mem.insert(signed) catch |err| {
                std.debug.print("case {s} step {s} zig-error {s} want {s}\n", .{
                    case.id,
                    step.key_hex,
                    @errorName(err),
                    step.outcome,
                });
                return err;
            };
            if (!outcomeMatches(outcome, step.outcome)) {
                std.debug.print("case {s} key {s} got {s} want {s}\n", .{
                    case.id,
                    step.key_hex,
                    fmtOutcome(outcome),
                    step.outcome,
                });
                return error.StoreDiffMismatch;
            }
        }

        var got: std.ArrayList(SignedEntry) = .empty;
        defer got.deinit(allocator);

        // Collect survivors across namespaces used in the case.
        var seen_ns: [8]u8 = undefined;
        var seen_n: usize = 0;
        for (case.steps) |step| {
            var already = false;
            for (seen_ns[0..seen_n]) |s| {
                if (s == step.ns_seed) already = true;
            }
            if (already) continue;
            seen_ns[seen_n] = step.ns_seed;
            seen_n += 1;
            const ns = NamespaceSecret.fromBytes([_]u8{step.ns_seed} ** 32);
            try mem.query(.{ .namespace = ns.id(), .include_empty = true }, &got);
        }

        try std.testing.expectEqual(case.survivors.len, got.items.len);
        // Survivors in the rust JSON are sorted (ns, author, key). Zig query is
        // per-namespace author-then-key; with one namespace that matches.
        for (case.survivors, got.items) |want, se| {
            const want_key = try hexDecode(allocator, want.key_hex);
            defer allocator.free(want_key);
            const want_hash = Hash.fromBytes(try hex32(want.content_hash_hex));
            const want_author = Author.fromBytes([_]u8{want.author_seed} ** 32);
            try std.testing.expect(se.entry.author.eql(want_author.id()));
            try std.testing.expectEqualSlices(u8, want_key, se.entry.key);
            try std.testing.expectEqual(want.timestamp, se.entry.record.timestamp);
            try std.testing.expect(se.entry.record.content_hash.eql(want_hash));
        }

        if (case.query_prefix_hex) |prefix_hex| {
            const prefix = try hexDecode(allocator, prefix_hex);
            defer allocator.free(prefix);
            const ns = NamespaceSecret.fromBytes([_]u8{case.steps[0].ns_seed} ** 32);
            var qout: std.ArrayList(SignedEntry) = .empty;
            defer qout.deinit(allocator);
            try mem.query(.{ .namespace = ns.id(), .prefix = prefix }, &qout);
            try std.testing.expectEqual(case.query_keys_hex.len, qout.items.len);
            for (case.query_keys_hex, qout.items) |want_hex, se| {
                const want_key = try hexDecode(allocator, want_hex);
                defer allocator.free(want_key);
                try std.testing.expectEqualSlices(u8, want_key, se.entry.key);
            }
        }
    }
}
