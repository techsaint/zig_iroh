//! C-free handle-token and generation arithmetic for the picoquic stream slot
//! table (`stream.zig`).
//!
//! Pure comptime-parameterized helpers, so the production step (`nextGeneration`,
//! `genMatches`, `encodeToken`, `decodeToken`) can be exercised directly at a
//! 16-bit generation width on the host (the deterministic wrap/alias control)
//! while production always uses the `index_bits` / `gen_mask` constants below.
//! This file imports only `std` so the 32-bit rejection gate
//! (`zig build pico-slot-token-compile -Dtarget=x86-linux-musl`) can compile
//! this boundary without the picoquic/picotls C graph.

const std = @import("std");

// 64-bit pointer-width gate: picoquic-picotls is supported only on 64-bit
// pointer targets. The handle token packs a slot index (low bits) and a
// generation (high bits) into one pointer-sized value. On 32-bit the old
// 16-bit index layout left only 16 generation bits (and the widened index
// space leaves even fewer), so a retained stale token can alias a recycled
// slot after 65,536 reuses of one slot. Reject the configuration at compile
// time instead of silently weakening generation isolation.
comptime {
    if (@bitSizeOf(usize) != 64)
        @compileError("picoquic-picotls is supported only on 64-bit pointer targets: the stream slot handle token packs a slot index and generation into one pointer-sized value and 32-bit targets leave too few generation bits");
}

/// Production slot-index width. 24 bits address 16,777,216 live slots per
/// direction (256x the pre-fix 65,536 ceiling), kept well inside the
/// pointer-wide token so the generation keeps 40 bits on 64-bit.
pub const index_bits: comptime_int = 24;
/// Generation bits available in a pointer-sized token on this target.
pub const gen_bits: comptime_int = @bitSizeOf(usize) - index_bits;
/// Mask for a generation value (generations are 1..=gen_mask; never 0).
pub const gen_mask: u64 = if (gen_bits >= 64) 0xFFFF_FFFF_FFFF_FFFF else (@as(u64, 1) << gen_bits) - 1;
/// Maximum simultaneous live slots per direction (each direction has its own
/// table; both are process-wide and shared across every endpoint/connection).
pub const max_slots: u32 = @as(u32, 1) << index_bits;

pub const TokenRef = struct {
    index: u32,
    gen: u64,
};

/// Token encoder for a given layout: low `idx_bits` = slot, remaining bits =
/// masked generation.
pub inline fn encodeTokenFor(comptime idx_bits: comptime_int, comptime g_mask: u64, index: u32, gen: u64) usize {
    const g: u64 = gen & g_mask;
    const value: u64 = (g << idx_bits) | @as(u64, index);
    return @intCast(value);
}

/// Token decoder for a given layout and raw token value.
pub inline fn decodeTokenValueFor(comptime idx_bits: comptime_int, comptime g_mask: u64, value: usize) TokenRef {
    const i_mask: usize = (@as(usize, 1) << idx_bits) - 1;
    return .{
        .index = @intCast(value & i_mask),
        .gen = @as(u64, @intCast(value >> idx_bits)) & g_mask,
    };
}

/// Generation step: advance `previous` by one inside the mask, skipping 0
/// (generation 0 means "never bound" and is unissuable). Wraps to 1 after
/// `g_mask` generations.
pub inline fn nextGenerationFor(comptime g_mask: u64, previous: u64) u64 {
    var g: u64 = (previous & g_mask) +% 1;
    g &= g_mask;
    if (g == 0) g = 1;
    return g;
}

/// Generation comparison: token generation 0 never matches; the live slot
/// generation is masked to the token width before comparing.
pub inline fn genMatchesFor(comptime g_mask: u64, generation: u64, token_gen: u64) bool {
    if (token_gen == 0) return false;
    return (generation & g_mask) == token_gen;
}

/// Production-width token encoder.
pub inline fn encodeToken(index: u32, gen: u64) usize {
    return encodeTokenFor(index_bits, gen_mask, index, gen);
}

/// Production-width token decoder (raw token value).
pub inline fn decodeTokenValue(value: usize) TokenRef {
    return decodeTokenValueFor(index_bits, gen_mask, value);
}

/// Production-width generation step.
pub inline fn nextGeneration(previous: u64) u64 {
    return nextGenerationFor(gen_mask, previous);
}

/// Production-width generation comparison.
pub inline fn genMatches(generation: u64, token_gen: u64) bool {
    return genMatchesFor(gen_mask, generation, token_gen);
}
