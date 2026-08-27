//! Picoquic-specific SNI decoder verification tail.
//!
//! The pure SNI encoder lives in `shared/tls_name.zig`; this module keeps the
//! picoquic RPK C-decoder cross-check beside the `rpk.c` ownership boundary.

const std = @import("std");
const shared = @import("shared");
const c = @import("connection/c.zig").c;

pub const encoded_name_len = shared.tls_name.encoded_name_len;
pub const serverName = shared.tls_name.serverName;

test "SNI encode/decode roundtrip via C iroh_decode_iroh_sni" {
    const node_id = shared.key.SecretKey.fromBytes([_]u8{0xab} ** 32).public();
    const name = serverName(node_id);
    var sni_z: [encoded_name_len + 1]u8 = undefined;
    @memcpy(sni_z[0..encoded_name_len], &name);
    sni_z[encoded_name_len] = 0;

    var out: [32]u8 = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.iroh_decode_iroh_sni(&sni_z, &out));
    try std.testing.expectEqualSlices(u8, &node_id.toBytes(), &out);

    // Malformed SNI must fail closed (non-zero).
    try std.testing.expect(c.iroh_decode_iroh_sni("not-an-iroh-sni", &out) != 0);
}

test "RPK pin predicates use CRYPTO_memcmp, never memcmp" {
    // This deliberately gates production source rather than noisy timing. The
    // two exact predicates are independent protections: per-dial expected-pin
    // verification and client SNI-to-RPK verification.
    const rpk_source = @embedFile("rpk.c");
    const expected_pin = "if (entry != NULL && entry->has_expected &&\n        CRYPTO_memcmp(raw, entry->expected, sizeof(raw)) != 0)";
    const expected_pin_memcmp = "if (entry != NULL && entry->has_expected &&\n        memcmp(raw, entry->expected, sizeof(raw)) != 0)";
    const sni_pin = "if (CRYPTO_memcmp(raw, sni_expected, sizeof(raw)) != 0)";
    const sni_pin_memcmp = "if (memcmp(raw, sni_expected, sizeof(raw)) != 0)";

    try std.testing.expect(std.mem.indexOf(u8, rpk_source, expected_pin) != null);
    try std.testing.expect(std.mem.indexOf(u8, rpk_source, expected_pin_memcmp) == null);
    try std.testing.expect(std.mem.indexOf(u8, rpk_source, sni_pin) != null);
    try std.testing.expect(std.mem.indexOf(u8, rpk_source, sni_pin_memcmp) == null);
}

test "RPK verifier scrub zeros verifier and peer table before free" {
    const verifier = c.iroh_picoquic_test_new_dirty_raw_pubkey_verifier() orelse return error.OutOfMemory;
    defer c.iroh_picoquic_test_free_raw_pubkey_verifier(verifier);

    c.iroh_picoquic_test_scrub_raw_pubkey_verifier(verifier);
    // Inspection is intentionally before the fixture's deferred free.
    try std.testing.expectEqual(@as(c_int, 1), c.iroh_picoquic_test_raw_pubkey_verifier_is_zeroed(verifier));
}
