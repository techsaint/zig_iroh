//! Linux UDP ancillary-data (cmsg) plumbing for the noq socket path.
//!
//! Two capabilities live here, both of which are *socket ABI*, not protocol:
//!
//!   * **ECN** — stamping the RFC 3168 codepoint on an outgoing IP header
//!     (`IP_TOS` / `IPV6_TCLASS`) and reading the codepoint back off an
//!     inbound datagram (`IP_RECVTOS` / `IPV6_RECVTCLASS`). The protocol layer
//!     (`quic/connection.zig`) is sans-io and deals only in the two ECN bits;
//!     this module is the only place that knows how the kernel spells them.
//!   * **GSO** — the `UDP_SEGMENT` control message that lets one `sendmsg`
//!     hand the kernel a run of equally-sized datagrams.
//!
//! ## The payload-width rule (a real, kernel-enforced ABI constraint)
//!
//! `IP_TOS` and `IPV6_TCLASS` cmsg payloads are a **4-byte `c_int`**, NOT a
//! 1-byte `u8`. The reference implementation types this explicitly
//! (`unix.rs:37-40`, `IpTosTy = libc::c_int` on every
//! platform except FreeBSD) and pushes a `c_int` for both option types
//! (`unix.rs:741,:745`). Empirically on Linux a 1-byte `IPV6_TCLASS` payload is
//! rejected with `EINVAL`; `IP_TOS` happens to be forgiving of both widths,
//! which makes a too-narrow payload a *latent* bug that only bites on v6.
//! `ecn_payload_size` below is the single place that width is decided, and
//! `@sizeOf(c_int)` is asserted at comptime so a hostile target cannot make it
//! silently narrow.
//!
//! `UDP_SEGMENT` is a separate ABI: its payload is a `u16` (the kernel reads
//! `*(__u16 *)CMSG_DATA(cmsg)`), matching `unix.rs:1063-1068`.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;

pub const is_supported = builtin.os.tag == .linux;

/// RFC 3168 ECN codepoints, as carried in the low two bits of the IPv4 TOS /
/// IPv6 traffic-class octet. Values are the wire bit patterns
/// (`lib.rs:239-246`).
pub const EcnCodepoint = enum(u8) {
    ect1 = 0b01,
    ect0 = 0b10,
    ce = 0b11,

    /// Decode the two ECN bits of a TOS/TCLASS octet. `0b00` (Not-ECT) is
    /// `null` — it is the absence of a codepoint, not a codepoint.
    pub fn fromBits(x: u8) ?EcnCodepoint {
        return switch (x & 0b11) {
            0b01 => .ect1,
            0b10 => .ect0,
            0b11 => .ce,
            else => null,
        };
    }

    pub fn bits(self: EcnCodepoint) u8 {
        return @intFromEnum(self);
    }
};

// ── cmsg geometry (the CMSG_* macros, which are not exposed by std) ──────────

const Cmsghdr = if (is_supported) std.os.linux.cmsghdr else extern struct {
    len: usize,
    level: i32,
    type: i32,
};

const cmsg_align_to = @sizeOf(usize);

fn cmsgAlign(len: usize) usize {
    return (len + cmsg_align_to - 1) & ~@as(usize, cmsg_align_to - 1);
}

/// `CMSG_LEN(len)` — the value the kernel wants in `cmsghdr.len`: the header
/// (aligned) plus the *unpadded* payload.
fn cmsgLen(payload: usize) usize {
    return cmsgAlign(@sizeOf(Cmsghdr)) + payload;
}

/// `CMSG_SPACE(len)` — bytes this cmsg consumes in the control buffer,
/// including the trailing pad that aligns the next header.
fn cmsgSpace(payload: usize) usize {
    return cmsgAlign(@sizeOf(Cmsghdr)) + cmsgAlign(payload);
}

/// The one place the ECN cmsg payload width is decided. See the module doc.
pub const ecn_payload_size: usize = @sizeOf(c_int);

comptime {
    // A narrow `c_int` would silently reintroduce the EINVAL bug this module
    // exists to prevent. Fail the build instead.
    std.debug.assert(ecn_payload_size == 4);
}

/// Control-buffer size for a send carrying an ECN cmsg AND a GSO cmsg AND a
/// source-IP pktinfo cmsg (the larger of the v4/v6 pktinfo structs).
pub const send_control_space: usize = cmsgSpace(ecn_payload_size) + cmsgSpace(@sizeOf(u16)) +
    cmsgSpace(if (is_supported) @sizeOf(std.os.linux.in6_pktinfo) else 24);

// ── receive control-buffer geometry ─────────────────────────────────────────

/// Target facts that determine the Linux timestamp cmsg ABI. Kept as data so
/// the classifier can be unit-tested against pinned-toolchain header facts for
/// non-native targets (RULING-4 item 1d).
pub const TimestampAbiFacts = struct {
    is_linux: bool,
    arch: std.Target.Cpu.Arch,
    abi: std.Target.Abi,
    /// Width of the target's C `long` in bits.
    long_bits: u16,
    /// Width of the target's pointer (`usize`) in bits.
    pointer_bits: u16,
};

/// Whether the libc's `recvmsg` (the symbol Zig binds) appends a converted
/// time64 timestamp cmsg when the endpoint requests `SO_TIMESTAMPNS_OLD`.
pub const LibcTime64Conversion = enum {
    /// Pinned libc headers/source establish the conversion is appended.
    applies,
    /// Pinned libc headers/source establish no conversion is appended.
    absent,
    /// Not establishable from target facts alone (glibc ILP32): reserve the
    /// allowance conservatively and do not assert an exact runtime length.
    unknown,
};

fn isMuslAbi(abi: std.Target.Abi) bool {
    return switch (abi) {
        .musl,
        .muslabin32,
        .muslabi64,
        .musleabi,
        .musleabihf,
        .muslf32,
        .muslsf,
        .muslx32,
        => true,
        else => false,
    };
}

fn isX32Facts(f: TimestampAbiFacts) bool {
    return f.arch == .x86_64 and (f.abi == .muslx32 or f.abi == .gnux32);
}

/// Width of `__kernel_long_t` (the element type of the kernel's old timespec).
/// Pinned kernel uapi: `typedef long __kernel_long_t`
/// (`libc/include/any-linux-any/asm-generic/posix_types.h:14-17`) except x32,
/// where `x86-linux-any/asm/posix_types_x32.h:14-15` typedefs it to
/// `long long` (selected by `posix_types.h:4-5` for `__ILP32__`).
pub fn kernelOldLongBits(f: TimestampAbiFacts) u16 {
    return if (isX32Facts(f)) 64 else f.long_bits;
}

/// Payload bytes of `struct __kernel_old_timespec` returned by the requested
/// `SO_TIMESTAMPNS_OLD`: two kernel longs
/// (`any-linux-any/linux/time_types.h:31-34`, `asm-generic/posix_types.h:90`).
/// This is NOT Zig's `std.os.linux.timespec`, which is `kernel_timespec`
/// (two i64) on riscv32/hexagon.
pub fn oldTimespecPayloadBytes(f: TimestampAbiFacts) usize {
    return @as(usize, kernelOldLongBits(f)) / 8 * 2;
}

/// Classify whether the libc appends a converted time64 timestamp cmsg for a
/// request of `SO_TIMESTAMPNS_OLD`, from the libc timestamp-option ABI.
///
/// musl (`lib/libc/musl/src/network/recvmsg.c:10-12`) returns immediately when
/// `SCM_TIMESTAMP == SCM_TIMESTAMP_OLD`; otherwise it appends a `SO_TIMESTAMPNS`
/// cmsg of two `long long`s (`recvmsg.c:33-47`). In pinned generic musl
/// `SO_TIMESTAMP` is 63 when `__LONG_MAX == 0x7fffffff` and 29 otherwise
/// (`generic-musl/sys/socket.h:237-245,260-264`), while `SO_TIMESTAMP_OLD` is
/// 29 (`musl/src/internal/syscall.h:362-367`). Every ILP32 musl target has
/// `__LONG_MAX == 0x7fffffff` (`bits/alltypes.h` per target: x86-linux-musl:7,
/// riscv32-linux-musl:6, hexagon-linux-musl:6, arm-linux-musl:12,
/// mips-linux-musl:12, m68k-linux-musl:7) — except `x86_64-linux-muslx32`,
/// whose `bits/socket.h:3-5` overrides `SO_TIMESTAMP` to 29 (== OLD), so musl
/// does not convert there.
///
/// glibc ILP32: the pinned glibc headers make the option numbers depend on the
/// libc build's `__TIMESIZE`/`__WORDSIZE`/`__SYSCALL_WORDSIZE`
/// (`generic-glibc/bits/socket-constants.h:40-76`), and redirect `recvmsg` to
/// `__recvmsg64` only under `__USE_TIME64_REDIRECTS`
/// (`generic-glibc/sys/socket.h:215-225`) while Zig binds the un-redirected
/// `recvmsg` directly (`lib/std/c.zig:10766-10769,11489`). Those are glibc
/// build-time flags, not target facts, so classify `.unknown` and reserve the
/// allowance conservatively. GNU x32 (`x86_64-linux-gnux32`) has
/// `__TIMESIZE=64` (`x86-linux-gnu/bits/timesize.h:21-23`) and
/// `__WORDSIZE=32`/`__SYSCALL_WORDSIZE=64` (`wordsize.h:3-6,13-15`), so
/// `generic-glibc/bits/socket-constants.h:40-46` does not apply and lines 48-53
/// select the old option numbers (SO_TIMESTAMP=29); glibc's own `recvmsg`
/// conversion source is not in the pinned headers, so x32 stays `.unknown`
/// (conservative 28-byte conversion reservation, required 144 / space 176).
pub fn classifyLibcTime64Conversion(f: TimestampAbiFacts) LibcTime64Conversion {
    if (!f.is_linux) return .absent;
    // LP64: long is 64-bit so __LONG_MAX != 0x7fffffff -> SO_TIMESTAMP = 29
    // == SO_TIMESTAMP_OLD -> musl returns without converting; glibc LP64 also
    // uses the old numbers and timestamps are already time64.
    if (f.pointer_bits == 64) return .absent;
    if (isMuslAbi(f.abi)) {
        // Pinned x86_64-linux-muslx32/bits/socket.h:3-5 sets SO_TIMESTAMP=29.
        if (isX32Facts(f)) return .absent;
        // Pinned per-target __LONG_MAX == 0x7fffffff iff long is 32-bit.
        return if (f.long_bits == 32) .applies else .absent;
    }
    return .unknown;
}

/// Receive-control-buffer sizing derived purely from target ABI facts:
/// `{required, slack, space}` in `CMSG_SPACE` bytes. This is the fact-
/// parameterized form of the native constants below (a comptime assertion ties
/// them for the current target), so the independent classification table can
/// check classification, old-timespec payload, required size and allocation
/// together for non-native targets such as GNU x32.
pub const RecvControlSizing = struct { required: usize, slack: usize, space: usize };

fn alignUpTo(x: usize, a: usize) usize {
    return (x + a - 1) & ~(a - 1);
}

/// `CMSG_SPACE(payload)` for a target whose pointer alignment is `align_to`
/// (`sizeof(size_t)` = 8 LP64 / 4 ILP32).
fn cmsgSpaceFor(payload: usize, align_to: usize) usize {
    // cmsghdr: size_t cmsg_len + int cmsg_level + int cmsg_type, aligned to the
    // target pointer width (16 LP64 / 12 ILP32).
    const cmsghdr = alignUpTo(align_to + 8, align_to);
    return cmsghdr + alignUpTo(payload, align_to);
}

pub fn recvControlSizingForFacts(f: TimestampAbiFacts) RecvControlSizing {
    const align_to: usize = @max(@as(usize, @intCast(f.pointer_bits / 8)), 1);
    // Old timespec payload: two kernel longs (x32 = long long -> 16). On a
    // non-Linux target the geometry keeps the fallback widths.
    const ts_payload: usize = if (f.is_linux) oldTimespecPayloadBytes(f) else 16;
    const ts = cmsgSpaceFor(ts_payload, align_to);
    const gro = cmsgSpaceFor(4, align_to); // c_int
    const v4_pktinfo = cmsgSpaceFor(12, align_to);
    const v6_pktinfo = cmsgSpaceFor(20, align_to);
    const tos_v4 = cmsgSpaceFor(1, align_to);
    const tos_v6 = cmsgSpaceFor(4, align_to);
    const v4_gro = ts + gro + v4_pktinfo + tos_v4;
    const v6_gro = ts + gro + v6_pktinfo + tos_v6;
    // IPv4-mapped on a dual-stack IPv6 socket: both pktinfos + IPv4 TOS.
    const mapped_gro = ts + gro + v6_pktinfo + v4_pktinfo + tos_v4;
    const conv: usize = if (classifyLibcTime64Conversion(f) != .absent)
        cmsgSpaceFor(16, align_to)
    else
        0;
    const required = @max(@max(v4_gro, v6_gro), mapped_gro) + conv;
    const slack = v6_pktinfo;
    return .{ .required = required, .slack = slack, .space = required + slack };
}

pub const native_timestamp_abi: TimestampAbiFacts = .{
    .is_linux = builtin.os.tag == .linux,
    .arch = builtin.cpu.arch,
    .abi = builtin.abi,
    .long_bits = @bitSizeOf(c_long),
    .pointer_bits = @bitSizeOf(usize),
};

pub const libc_time64_conversion: LibcTime64Conversion = classifyLibcTime64Conversion(native_timestamp_abi);
/// True when the classification is known for this target (not `.unknown`), so
/// an exact received-control length may be asserted.
pub const libc_time64_conversion_known: bool = libc_time64_conversion != .unknown;
/// Width of `__kernel_long_t` on this target (32 except x32 = 64).
pub const kernel_old_long_bits: u16 = kernelOldLongBits(native_timestamp_abi);

/// Receive-cmsg payload widths for the options this module arms. A native
/// datagram carries one address family's pktinfo+TOS pair, BUT an IPv4-mapped
/// datagram on a dual-stack IPv6 socket carries BOTH pktinfos (A-R1; measured
/// on this kernel: Linux v6.12 net/ipv6/udp.c:427-439 calls the common v6
/// handler which builds IPV6_PKTINFO for an IPv4-mapped destination
/// (net/ipv6/datagram.c:595-618), then the v4 handler supplies IP_PKTINFO +
/// IP_TOS (net/ipv4/ip_sockglue.c:169-199); the v6 TCLASS handler is not
/// called for that IPv4 packet).
const recv_timestamp_payload: usize = if (is_supported) oldTimespecPayloadBytes(native_timestamp_abi) else 16;
pub const recv_old_timespec_payload: usize = recv_timestamp_payload;
const recv_gro_payload: usize = @sizeOf(c_int);
const recv_pktinfo_v4_payload: usize = if (is_supported) @sizeOf(std.os.linux.in_pktinfo) else 12;
const recv_pktinfo_v6_payload: usize = if (is_supported) @sizeOf(std.os.linux.in6_pktinfo) else 20;
/// Linux delivers IPv4 `IP_TOS`/`IP_RECVTOS` as a single byte and IPv6
/// `IPV6_TCLASS` as a `c_int` (see `readTosOctet`); the larger is the v6
/// `c_int` width.
const recv_tos_v4_payload: usize = 1;
const recv_tos_v6_payload: usize = ecn_payload_size;

const recv_timestamp_space: usize = cmsgSpace(recv_timestamp_payload);
const recv_gro_space: usize = cmsgSpace(recv_gro_payload);
const recv_pktinfo_v4_space: usize = cmsgSpace(recv_pktinfo_v4_payload);
const recv_pktinfo_v6_space: usize = cmsgSpace(recv_pktinfo_v6_payload);
const recv_tos_v4_space: usize = cmsgSpace(recv_tos_v4_payload);
const recv_tos_v6_space: usize = cmsgSpace(recv_tos_v6_payload);

/// Native IPv4 datagram with GRO: timestamp + GRO + IP_PKTINFO + IP_TOS.
const recv_layout_v4_gro: usize =
    recv_timestamp_space + recv_gro_space + recv_pktinfo_v4_space + recv_tos_v4_space;

/// Native IPv6 datagram with GRO: timestamp + GRO + IPV6_PKTINFO + IPV6_TCLASS.
const recv_layout_v6_gro: usize =
    recv_timestamp_space + recv_gro_space + recv_pktinfo_v6_space + recv_tos_v6_space;

/// IPv4-mapped datagram on a dual-stack IPv6 socket with GRO: BOTH pktinfos
/// (`IPV6_PKTINFO` + `IP_PKTINFO`) plus the IPv4 `IP_TOS`. Measured on Linux
/// x86_64 LP64: 32 + 24 + 40 + 32 + 24 = 152 bytes (5 cmsgs).
const recv_layout_mapped_gro: usize =
    recv_timestamp_space + recv_gro_space + recv_pktinfo_v6_space + recv_pktinfo_v4_space + recv_tos_v4_space;

/// A libc whose `recvmsg` converts `SO_TIMESTAMPNS_OLD` to time64 appends a
/// second timestamp cmsg with a 16-byte payload (two 64-bit ints):
/// `CMSG_SPACE(16)` = 28 bytes on ILP32 / 32 on LP64 (musl recvmsg.c,
/// `__convert_scm_timestamps`; see `classifyLibcTime64Conversion` for the
/// exact per-target option-ABI rule). When the appended cmsg cannot fit, the
/// libc ITSELF sets `MSG_CTRUNC`. The allowance is reserved wherever the
/// classification is `.applies` or `.unknown` (conservative for glibc ILP32),
/// and zero where pinned headers establish `.absent` (LP64, musl x32).
const recv_libc_time64_conversion_payload: usize = @sizeOf(i64) * 2;
const recv_libc_time64_conversion_space: usize = if (is_supported and libc_time64_conversion != .absent)
    cmsgSpace(recv_libc_time64_conversion_payload)
else
    0;

/// Worst-case `CMSG_SPACE` sum for one received datagram on this target: the
/// maximum of the native IPv4, native IPv6 and IPv4-mapped dual-stack GRO
/// layouts (derived from this target's own payload struct sizes and the kernel
/// old-timespec payload of two kernel longs), PLUS the libc time64-conversion
/// cmsg where the target's libc timestamp-option ABI triggers one (or is
/// unknown, reserved conservatively). Built values: 152 LP64 (mapped GRO);
/// 136 ILP32 (108 mapped + 28 conversion: musl x86/arm/mips/ppc/riscv32/
/// hexagon/m68k, and conservative glibc ILP32); 116 musl x32 (28-byte old
/// timespec cmsg from two `long long` kernel longs, no conversion); 144 GNU
/// x32 (same 116 mapped + 28-byte conservative conversion reservation).
pub const recv_control_required: usize =
    @max(@max(recv_layout_v4_gro, recv_layout_v6_gro), recv_layout_mapped_gro) +
    recv_libc_time64_conversion_space;

/// Named, explicit slack AFTER the true maximum: room for one additional cmsg
/// of the largest size this module decodes today (`in6_pktinfo`), so a future
/// kernel-added option cannot silently reintroduce `MSG_CTRUNC` before the sum
/// above is updated.
pub const recv_control_slack: usize = cmsgSpace(recv_pktinfo_v6_payload);

/// Control-buffer size for a receive: the true worst-case sum plus named
/// slack (the same discipline as `send_control_space`).
///
/// History: `cmsgSpace(ecn_payload_size) * 4` = 96 was short on GRO; round 2's
/// `max(v4, v6) + slack` = 160 LP64 / 116 ILP32 drew its max from one family
/// only, leaving 8 bytes beyond the 152-byte mapped layout on LP64 and being
/// 20 bytes SHORT of the ILP32 mapped + libc-conversion layout. Round 4 keyed
/// the conversion on Zig's `linux.timespec`, misclassifying riscv32/hexagon
/// (which do convert) and x32 (which does not). Built values with slack AFTER
/// the true maximum: 192 LP64; 168 ILP32 with conversion (or unknown/
/// conservative); 148 musl x32; 176 GNU x32 (144 + 32-byte slack).
pub const recv_control_space: usize = recv_control_required + recv_control_slack;

comptime {
    // B-N4: the first assertion is only a tripwire if `recv_control_space`
    // were later replaced by a literal. The REAL tie is the re-derivation
    // below against the concrete stdlib payload structs (sizes the kernel ABI
    // fixes), pinning the required term to the max INCLUDING the mapped and
    // libc-conversion layouts and pinning the per-target totals. The
    // independent sizing test in transport_noq.zig re-derives the same
    // arithmetic with its own CMSG_SPACE helper.
    std.debug.assert(recv_control_space == recv_control_required + recv_control_slack);
    // The native constants must agree with the fact-parameterized sizing
    // function (`recvControlSizingForFacts`), so the independent target-fact
    // table test covers the same derivation for non-native targets.
    const native_sizing = recvControlSizingForFacts(native_timestamp_abi);
    std.debug.assert(recv_control_required == native_sizing.required);
    std.debug.assert(recv_control_slack == native_sizing.slack);
    std.debug.assert(recv_control_space == native_sizing.space);
    if (is_supported) {
        const ts = cmsgSpace(recv_old_timespec_payload);
        const gro = cmsgSpace(@sizeOf(c_int));
        const v4 = ts + gro + cmsgSpace(@sizeOf(std.os.linux.in_pktinfo)) + cmsgSpace(1);
        const v6 = ts + gro + cmsgSpace(@sizeOf(std.os.linux.in6_pktinfo)) + cmsgSpace(ecn_payload_size);
        const mapped = ts + gro + cmsgSpace(@sizeOf(std.os.linux.in6_pktinfo)) +
            cmsgSpace(@sizeOf(std.os.linux.in_pktinfo)) + cmsgSpace(1);
        const libc_conv: usize = if (libc_time64_conversion != .absent) cmsgSpace(@sizeOf(i64) * 2) else 0;
        const worst = @max(@max(v4, v6), mapped) + libc_conv;
        std.debug.assert(recv_control_required == worst);
        std.debug.assert(recv_control_space > worst); // the slack is real
        std.debug.assert(recv_control_space - worst == recv_control_slack);
        // RULING-4 item 1: exact constants are pinned for each established
        // layout. Other configurations keep the ABI-derived tie above.
        if (@sizeOf(usize) == 8) {
            // LP64: 16-byte old timespec, no conversion.
            std.debug.assert(recv_control_required == 152);
            std.debug.assert(recv_control_space == 192);
        } else if (recv_old_timespec_payload == 8 and libc_time64_conversion != .absent) {
            // 32-bit-old-timespec ILP32 with libc conversion (or conservative):
            // mapped 108 + conversion 28 = 136; slack 32 -> 168.
            std.debug.assert(recv_control_required == 136);
            std.debug.assert(recv_control_space == 168);
        } else if (recv_old_timespec_payload == 16 and libc_time64_conversion == .absent) {
            // musl x32: two long long kernel longs (28-byte cmsg), no conversion.
            std.debug.assert(recv_control_required == 116);
            std.debug.assert(recv_control_space == 148);
        } else if (recv_old_timespec_payload == 16 and libc_time64_conversion != .absent) {
            // GNU x32 (glibc): two long long kernel longs (28-byte old cmsg)
            // with a conservatively reserved conversion cmsg (28):
            // mapped 116 + 28 = 144; slack 32 -> 176 (RULING-5 item 1).
            std.debug.assert(recv_control_required == 144);
            std.debug.assert(recv_control_space == 176);
        } else {
            std.debug.assert(recv_control_required == @max(@max(v4, v6), mapped));
        }
    } else {
        std.debug.assert(recv_control_space > recv_control_required);
    }
}

// ── encode ──────────────────────────────────────────────────────────────────

/// Appends control messages to a caller-owned buffer. `finish()` yields the
/// exact prefix to hand to `sendmsg` as `msg_control` / `msg_controllen`.
pub const Encoder = struct {
    buffer: []u8,
    len: usize = 0,

    pub fn init(buffer: []u8) Encoder {
        return .{ .buffer = buffer };
    }

    /// Push one cmsg whose payload is `T`. The header records the *unpadded*
    /// `CMSG_LEN`, while the cursor advances by the padded `CMSG_SPACE`, which
    /// is what keeps the next header 8-byte aligned.
    fn push(self: *Encoder, comptime T: type, level: i32, cmsg_type: i32, value: T) error{NoSpaceLeft}!void {
        const space = cmsgSpace(@sizeOf(T));
        if (self.len + space > self.buffer.len) return error.NoSpaceLeft;
        const slot = self.buffer[self.len..][0..space];
        // Zero first: the pad bytes are handed to the kernel, and stale stack
        // contents in ancillary data is an information leak.
        @memset(slot, 0);
        const hdr: *align(1) Cmsghdr = @ptrCast(slot.ptr);
        hdr.* = .{
            .len = @intCast(cmsgLen(@sizeOf(T))),
            .level = level,
            .type = cmsg_type,
        };
        const data = slot[cmsgAlign(@sizeOf(Cmsghdr))..][0..@sizeOf(T)];
        @memcpy(data, std.mem.asBytes(&value));
        self.len += space;
    }

    /// Stamp the ECN codepoint on the outgoing IP header. `is_ip4` selects
    /// `IP_TOS` vs `IPV6_TCLASS`; the payload is a 4-byte `c_int` either way
    /// (`unix.rs:741,:745`).
    pub fn pushEcn(self: *Encoder, is_ip4: bool, ecn: EcnCodepoint) error{NoSpaceLeft}!void {
        if (!is_supported) return;
        const linux = std.os.linux;
        const value: c_int = @intCast(ecn.bits());
        if (is_ip4) {
            try self.push(c_int, linux.IPPROTO.IP, linux.IP.TOS, value);
        } else {
            try self.push(c_int, linux.IPPROTO.IPV6, linux.IPV6.TCLASS, value);
        }
    }

    /// Ask the kernel to split this `sendmsg`'s payload into `segment_size`
    /// datagrams (`unix.rs:1063-1068`). Payload is a `u16`, not a `c_int`.
    pub fn pushSegmentSize(self: *Encoder, segment_size: u16) error{NoSpaceLeft}!void {
        if (!is_supported) return;
        const linux = std.os.linux;
        try self.push(u16, linux.IPPROTO.UDP, linux.UDP.SEGMENT, segment_size);
    }

    /// Pin the source address of this send (`Transmit.src_ip`, `unix.rs:630-667`).
    /// A wildcard/multi-homed socket otherwise lets the kernel pick the source;
    /// `IP_PKTINFO` / `IPV6_PKTINFO` force the intended one. `ipi_ifindex` stays
    /// 0 (unspecified interface) and, on v4, `ipi_addr` stays 0 — only
    /// `ipi_spec_dst` carries the source, matching the reference exactly.
    pub fn pushSrcIp(self: *Encoder, src: std.Io.net.IpAddress) error{NoSpaceLeft}!void {
        if (!is_supported) return;
        const linux = std.os.linux;
        switch (src) {
            .ip4 => |a| {
                const pktinfo: linux.in_pktinfo = .{
                    .ifindex = 0,
                    .spec_dst = std.mem.readInt(u32, &a.bytes, .little),
                    .addr = 0,
                };
                try self.push(linux.in_pktinfo, linux.IPPROTO.IP, linux.IP.PKTINFO, pktinfo);
            },
            .ip6 => |a| {
                const pktinfo: linux.in6_pktinfo = .{ .addr = a.bytes, .ifindex = 0 };
                try self.push(linux.in6_pktinfo, linux.IPPROTO.IPV6, linux.IPV6.PKTINFO, pktinfo);
            },
        }
    }

    pub fn finish(self: *const Encoder) []const u8 {
        return self.buffer[0..self.len];
    }
};

// ── decode ──────────────────────────────────────────────────────────────────

/// Walk a received control buffer and return the ECN codepoint the kernel
/// reported, if any. Mirrors `ControlMetadata::decode`
/// (`unix.rs:927-950`): `IP_TOS`, `IP_RECVTOS` and
/// `IPV6_TCLASS` all carry the TOS/TCLASS octet.
///
/// Width is read defensively: Linux delivers `IP_RECVTOS` as a single byte but
/// `IPV6_TCLASS` as a `c_int`, so the payload length decides how to read it
/// rather than a hardcoded assumption.
pub fn decodeEcn(control: []const u8) ?EcnCodepoint {
    if (!is_supported) return null;
    const linux = std.os.linux;
    var it = Iterator.init(control);
    while (it.next()) |cmsg| {
        const matches = switch (cmsg.level) {
            linux.IPPROTO.IP => cmsg.cmsg_type == linux.IP.TOS or cmsg.cmsg_type == linux.IP.RECVTOS,
            linux.IPPROTO.IPV6 => cmsg.cmsg_type == linux.IPV6.TCLASS,
            else => false,
        };
        if (!matches) continue;
        const bits = readTosOctet(cmsg.data) orelse continue;
        if (EcnCodepoint.fromBits(bits)) |cp| return cp;
    }
    return null;
}

/// The TOS/TCLASS value is the low byte of the payload on every little-endian
/// width the kernel uses (1 or 4 bytes), so read the first byte once the
/// length is known to be sane.
fn readTosOctet(data: []const u8) ?u8 {
    if (data.len == 0) return null;
    if (data.len >= @sizeOf(c_int)) {
        const v = std.mem.readInt(c_int, data[0..@sizeOf(c_int)], builtin.cpu.arch.endian());
        return @truncate(@as(u32, @bitCast(v)));
    }
    return data[0];
}

/// ECN codepoint observed for a received datagram, given its control buffer
/// and the kernel's `MSG_CTRUNC` flag.
///
/// Rule (R2-1, RFC 9000 §13.4.1 / §19.3.2):
///   * An **observed** ECN cmsg is authoritative — including an observed
///     `0b00` (Not-ECT), which returns `null` (no codepoint, not unknown).
///   * If **no** ECN cmsg was delivered the codepoint is **unknown** — whether
///     the control buffer was truncated (`MSG_CTRUNC`) or simply carried no
///     ECN option. Return `null`: do NOT invent CE, ECT(0) or ECT(1).
///
/// RFC 9000 §13.4.1: "If an endpoint does not implement ECN support or does
/// not have access to received ECN fields, it does not report ECN counts for
/// packets it receives" — and failing to report counts is what causes the
/// sender to disable ECN, the expected benign fallback that leaves loss-based
/// congestion control working. §19.3.2 defines the ECN-CE Count as "the total
/// number of packets received with the ECN-CE codepoint in the packet number
/// space of the ACK frame"; a truncated datagram supplies no such observation,
/// so reporting CE would be a false count (and could describe a packet the
/// sender sent Not-ECT). A systematic truncation (the only realistic trigger
/// for this fallback — a cmsg-geometry mismatch) counted as CE would turn
/// every marked packet into a congestion signal, collapsing the peer's window
/// every RTT while ECN never disables; reporting nothing lets §13.4.2.1's
/// ECT+CE increase check disable ECN once. The packet itself is still
/// processed and ACKed normally; the endpoint counts the truncation loudly in
/// `stats_recv_ctrunc`.
pub fn recvEcn(control: []const u8, truncated: bool) ?EcnCodepoint {
    _ = truncated;
    if (!is_supported) return null;
    const linux = std.os.linux;
    var it = Iterator.init(control);
    while (it.next()) |cmsg| {
        const matches = switch (cmsg.level) {
            linux.IPPROTO.IP => cmsg.cmsg_type == linux.IP.TOS or cmsg.cmsg_type == linux.IP.RECVTOS,
            linux.IPPROTO.IPV6 => cmsg.cmsg_type == linux.IPV6.TCLASS,
            else => false,
        };
        if (!matches) continue;
        const bits = readTosOctet(cmsg.data) orelse continue;
        // An ECN cmsg was delivered, so it is authoritative: 0b00 is an
        // observed Not-ECT (no codepoint), not an unknown value.
        return EcnCodepoint.fromBits(bits);
    }
    // No ECN cmsg was delivered: UNKNOWN metadata (truncated or simply not
    // reported). Report no codepoint — never invent CE (see the doc above).
    return null;
}

/// Receive metadata decoded from one datagram's control buffer, the Zig
/// counterpart of `RecvMeta`'s cmsg-derived fields (`unix.rs:725-747`). `len`
/// (the datagram length) is NOT here — the caller already has it; only the
/// cmsg-carried extras are decoded.
pub const RecvMeta = struct {
    ecn: ?EcnCodepoint = null,
    /// Local/destination address the datagram was received on (`dst_ip`).
    dst_ip: ?std.Io.net.IpAddress = null,
    /// GRO segment stride (`UDP_GRO` cmsg). `null` or a value >= the datagram
    /// length means the datagram was not coalesced.
    stride: ?usize = null,
    /// Kernel receive timestamp (`SO_TIMESTAMPNS`) as nanoseconds since epoch.
    timestamp_ns: ?u64 = null,
    interface_index: ?u32 = null,
};

/// Decode every cmsg this module understands into a `RecvMeta`
/// Decode the kernel's old timespec (`SO_TIMESTAMPNS_OLD`): two signed kernel
/// longs (`__kernel_old_time_t tv_sec; long tv_nsec;`,
/// `any-linux-any/linux/time_types.h:31-34`). `long_bits` is the target's
/// `__kernel_long_t` width (`kernelOldLongBits`: 32 on ILP32 except x32 = 64).
/// Rejects a short payload instead of reading across its end.
fn oldTimespecNs(payload: []const u8, long_bits: u16, endian: std.builtin.Endian) ?u64 {
    const lb: usize = switch (long_bits) {
        32 => 4,
        64 => 8,
        else => return null,
    };
    if (payload.len < 2 * lb) return null;
    const sec: i64 = if (long_bits == 32)
        std.mem.readInt(i32, payload[0..4], endian)
    else
        std.mem.readInt(i64, payload[0..8], endian);
    const nsec: i64 = if (long_bits == 32)
        std.mem.readInt(i32, payload[4..8], endian)
    else
        std.mem.readInt(i64, payload[8..16], endian);
    const secs: u64 = @intCast(@max(sec, 0));
    const nsecs: u64 = @intCast(@max(nsec, 0));
    return secs * std.time.ns_per_s + nsecs;
}

/// Decode the converted/new timestamp cmsg: two 64-bit ints (musl's appended
/// `struct { long long tvts[2]; }` / `struct __kernel_timespec`).
fn time64TimespecNs(payload: []const u8, endian: std.builtin.Endian) ?u64 {
    if (payload.len < 16) return null;
    const sec = std.mem.readInt(i64, payload[0..8], endian);
    const nsec = std.mem.readInt(i64, payload[8..16], endian);
    const secs: u64 = @intCast(@max(sec, 0));
    const nsecs: u64 = @intCast(@max(nsec, 0));
    return secs * std.time.ns_per_s + nsecs;
}

/// (`ControlMetadata::decode`, `unix.rs:748-792`). Unknown cmsgs are skipped.
pub fn decodeRecvMeta(control: []const u8) RecvMeta {
    var meta: RecvMeta = .{};
    if (!is_supported) return meta;
    const linux = std.os.linux;
    var it = Iterator.init(control);
    while (it.next()) |cmsg| {
        switch (cmsg.level) {
            linux.IPPROTO.IP => switch (cmsg.cmsg_type) {
                linux.IP.TOS, linux.IP.RECVTOS => {
                    if (readTosOctet(cmsg.data)) |bits| {
                        if (EcnCodepoint.fromBits(bits)) |cp| meta.ecn = cp;
                    }
                },
                linux.IP.PKTINFO => {
                    if (cmsg.data.len >= @sizeOf(linux.in_pktinfo)) {
                        const pkt: linux.in_pktinfo = @bitCast(cmsg.data[0..@sizeOf(linux.in_pktinfo)].*);
                        meta.dst_ip = .{ .ip4 = .{ .bytes = @bitCast(pkt.addr), .port = 0 } };
                        meta.interface_index = @intCast(@max(pkt.ifindex, 0));
                    }
                },
                else => {},
            },
            linux.IPPROTO.IPV6 => switch (cmsg.cmsg_type) {
                linux.IPV6.TCLASS => {
                    if (readTosOctet(cmsg.data)) |bits| {
                        if (EcnCodepoint.fromBits(bits)) |cp| meta.ecn = cp;
                    }
                },
                linux.IPV6.PKTINFO => {
                    if (cmsg.data.len >= @sizeOf(linux.in6_pktinfo)) {
                        const pkt: linux.in6_pktinfo = @bitCast(cmsg.data[0..@sizeOf(linux.in6_pktinfo)].*);
                        const ifindex: u32 = @intCast(@max(pkt.ifindex, 0));
                        meta.dst_ip = .{ .ip6 = .{ .bytes = pkt.addr, .port = 0, .flow = 0, .interface = .{ .index = ifindex } } };
                        meta.interface_index = ifindex;
                    }
                },
                else => {},
            },
            // SOL_UDP == IPPROTO_UDP == 17 on Linux; the GRO cmsg carries a c_int stride.
            linux.IPPROTO.UDP => {
                if (cmsg.cmsg_type == linux.UDP.GRO and cmsg.data.len >= @sizeOf(c_int)) {
                    const v = std.mem.readInt(c_int, cmsg.data[0..@sizeOf(c_int)], builtin.cpu.arch.endian());
                    meta.stride = @intCast(@max(v, 0));
                }
            },
            linux.SOL.SOCKET => switch (cmsg.cmsg_type) {
                linux.SO.TIMESTAMPNS_OLD => {
                    // RULING-4 item 1b: the old-option payload is the kernel's
                    // old timespec (two kernel longs), not Zig's linux.timespec
                    // (which is two i64 on riscv32/hexagon). Decode it with the
                    // target kernel-long width so a valid old timestamp is not
                    // dropped there.
                    if (oldTimespecNs(cmsg.data, kernel_old_long_bits, builtin.cpu.arch.endian())) |ns| {
                        meta.timestamp_ns = ns;
                    }
                },
                linux.SO.TIMESTAMPNS_NEW => {
                    // Converted (libc-appended) or new-format timestamp cmsg.
                    if (time64TimespecNs(cmsg.data, builtin.cpu.arch.endian())) |ns| {
                        meta.timestamp_ns = ns;
                    }
                },
                else => {},
            },
            else => {},
        }
    }
    return meta;
}

pub const Cmsg = struct {
    level: i32,
    cmsg_type: i32,
    data: []const u8,
};

/// Iterates the cmsgs in a control buffer (`CMSG_FIRSTHDR` / `CMSG_NXTHDR`).
pub const Iterator = struct {
    control: []const u8,
    offset: usize = 0,

    pub fn init(control: []const u8) Iterator {
        return .{ .control = control };
    }

    pub fn next(self: *Iterator) ?Cmsg {
        const hdr_space = cmsgAlign(@sizeOf(Cmsghdr));
        if (self.offset + hdr_space > self.control.len) return null;
        const hdr: *align(1) const Cmsghdr = @ptrCast(self.control.ptr + self.offset);
        const len: usize = @intCast(hdr.len);
        // A malformed/truncated buffer must terminate the walk, never wrap the
        // cursor or index past the end.
        if (len < hdr_space) return null;
        if (self.offset + len > self.control.len) return null;
        const data = self.control[self.offset + hdr_space ..][0 .. len - hdr_space];
        const advance = cmsgSpace(len - hdr_space);
        // Guard against a zero/backwards advance looping forever.
        if (advance == 0) return null;
        self.offset += advance;
        return .{ .level = hdr.level, .cmsg_type = hdr.type, .data = data };
    }
};

// ── socket options ──────────────────────────────────────────────────────────

/// Result of arming a receive socket option: the primary arm and, on a
/// dual-stack IPv6 socket, whether the best-effort IPv4 arm took too (B-F7:
/// the dual-stack mapped test skips — never hard-fails — when a host refused
/// the best-effort IPv4 companion option).
pub const ReceiveArm = struct {
    enabled: bool = false,
    v4_best_effort: bool = false,
};

/// Ask the kernel to deliver the inbound TOS/TCLASS octet as ancillary data.
/// Without this, `decodeEcn` sees an empty control buffer and CE marking is
/// invisible to the receiver. Best-effort: a kernel that refuses the option
/// leaves ECN receive off rather than failing endpoint construction
/// (`unix.rs:107-109` does the same).
pub fn enableEcnReceive(handle: posix.socket_t, is_ip4: bool) ReceiveArm {
    if (!is_supported) return .{};
    const linux = std.os.linux;
    const on: c_int = 1;
    const bytes = std.mem.asBytes(&on);
    if (is_ip4) {
        posix.setsockopt(handle, linux.IPPROTO.IP, linux.IP.RECVTOS, bytes) catch return .{};
        return .{ .enabled = true, .v4_best_effort = true };
    }
    // A v6 socket may receive v4-mapped traffic, so arm both: the v6 option is
    // the primary arm, the v4 companion is best-effort (B-F7).
    posix.setsockopt(handle, linux.IPPROTO.IPV6, linux.IPV6.RECVTCLASS, bytes) catch return .{};
    const v4_ok = blk: {
        posix.setsockopt(handle, linux.IPPROTO.IP, linux.IP.RECVTOS, bytes) catch break :blk false;
        break :blk true;
    };
    return .{ .enabled = true, .v4_best_effort = v4_ok };
}

/// Suppress IP-layer fragmentation so PMTUD observes loss/`EMSGSIZE` instead of
/// hidden fragments (`UdpSocketState::new`, `unix.rs:110-127`). Best-effort:
/// returns false when the kernel lacks the option, in which case the socket
/// `may_fragment` and PMTUD must tolerate that.
pub fn disableFragmentation(handle: posix.socket_t, is_ip4: bool) bool {
    if (!is_supported) return false;
    const linux = std.os.linux;
    var ok = true;
    // IPv4: IP_MTU_DISCOVER = IP_PMTUDISC_PROBE. Set even on a v6 socket to
    // cover v4-mapped sends (`unix.rs:110-114`).
    {
        const probe: c_int = linux.IP.PMTUDISC_PROBE;
        posix.setsockopt(handle, linux.IPPROTO.IP, linux.IP.MTU_DISCOVER, std.mem.asBytes(&probe)) catch {
            ok = false;
        };
    }
    if (!is_ip4) {
        const probe: c_int = linux.IPV6.PMTUDISC_PROBE;
        posix.setsockopt(handle, linux.IPPROTO.IPV6, linux.IPV6.MTU_DISCOVER, std.mem.asBytes(&probe)) catch {
            ok = false;
        };
    }
    return ok;
}

/// Ask the kernel to coalesce same-flow UDP datagrams (`UDP_GRO`). Returns the
/// segment count to size receive buffers against: 64 (`UDP_GRO_CNT_MAX`) on
/// success — the kernel may produce a list that long, and the buffer must hold
/// it (`unix.rs:128-137`, quinn#1354) — or 1 when GRO is unavailable.
pub fn enableGro(handle: posix.socket_t) usize {
    if (!is_supported) return 1;
    const linux = std.os.linux;
    const on: c_int = 1;
    posix.setsockopt(handle, linux.IPPROTO.UDP, linux.UDP.GRO, std.mem.asBytes(&on)) catch return 1;
    return 64;
}

/// Ask the kernel to report the local/destination address of each received
/// datagram via `IP_PKTINFO`/`IPV6_PKTINFO` (`unix.rs:115-122`).
pub fn enablePktinfoReceive(handle: posix.socket_t, is_ip4: bool) ReceiveArm {
    if (!is_supported) return .{};
    const linux = std.os.linux;
    const on: c_int = 1;
    const bytes = std.mem.asBytes(&on);
    if (is_ip4) {
        posix.setsockopt(handle, linux.IPPROTO.IP, linux.IP.PKTINFO, bytes) catch return .{};
        return .{ .enabled = true, .v4_best_effort = true };
    }
    posix.setsockopt(handle, linux.IPPROTO.IPV6, linux.IPV6.RECVPKTINFO, bytes) catch return .{};
    // A v6 socket may still receive v4-mapped traffic; arm v4 pktinfo too
    // (best-effort; B-F7 reports whether the companion arm took).
    const v4_ok = blk: {
        posix.setsockopt(handle, linux.IPPROTO.IP, linux.IP.PKTINFO, bytes) catch break :blk false;
        break :blk true;
    };
    return .{ .enabled = true, .v4_best_effort = v4_ok };
}

/// Ask the kernel to attach a nanosecond receive timestamp (`SCM_TIMESTAMPNS`)
/// to each datagram (`unix.rs:139-143`). Best-effort.
pub fn enableTimestampReceive(handle: posix.socket_t) bool {
    if (!is_supported) return false;
    const linux = std.os.linux;
    const on: c_int = 1;
    posix.setsockopt(handle, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, std.mem.asBytes(&on)) catch return false;
    return true;
}

pub const BufferError = error{ Unsupported, SockoptFailed };

/// `UdpSocketState::set_send_buffer_size` (`unix.rs:300-302`). The kernel
/// doubles the requested value for bookkeeping; callers read back with
/// `sendBufferSize` rather than assuming the request took.
pub fn setSendBufferSize(handle: posix.socket_t, bytes: c_int) BufferError!void {
    if (!is_supported) return error.Unsupported;
    const linux = std.os.linux;
    posix.setsockopt(handle, linux.SOL.SOCKET, linux.SO.SNDBUF, std.mem.asBytes(&bytes)) catch
        return error.SockoptFailed;
}

pub fn setRecvBufferSize(handle: posix.socket_t, bytes: c_int) BufferError!void {
    if (!is_supported) return error.Unsupported;
    const linux = std.os.linux;
    posix.setsockopt(handle, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&bytes)) catch
        return error.SockoptFailed;
}

fn getBufferSize(handle: posix.socket_t, optname: u32) BufferError!c_int {
    if (!is_supported) return error.Unsupported;
    const linux = std.os.linux;
    var value: c_int = 0;
    var len: linux.socklen_t = @sizeOf(c_int);
    const rc = linux.getsockopt(handle, linux.SOL.SOCKET, optname, std.mem.asBytes(&value), &len);
    if (linux.errno(rc) != .SUCCESS) return error.SockoptFailed;
    return value;
}

pub fn sendBufferSize(handle: posix.socket_t) BufferError!c_int {
    return getBufferSize(handle, std.os.linux.SO.SNDBUF);
}

pub fn recvBufferSize(handle: posix.socket_t) BufferError!c_int {
    return getBufferSize(handle, std.os.linux.SO.RCVBUF);
}

// ── send ────────────────────────────────────────────────────────────────────

pub const SendError = error{
    /// The kernel refused the `UDP_SEGMENT` batch (EIO/EINVAL). Recoverable:
    /// the caller disables GSO and re-sends per datagram.
    GsoRejected,
    /// `EMSGSIZE` — the datagram exceeded the path MTU. Expected from an MTU
    /// probe; the caller swallows it as ordinary loss, never a connection
    /// teardown (`unix.rs:212-213`).
    MsgSize,
    /// A transient, non-WouldBlock send failure (EPERM/EHOSTUNREACH/ENETUNREACH/
    /// EACCES/...). The datagram did not go out, but retransmission covers the
    /// loss, so the caller swallows it rather than failing the connection
    /// (`unix.rs:214-218`, `log_sendmsg_error`).
    Transient,
    /// Non-GSO `EINVAL` from `sendmsg` — on old kernels the `IP_TOS` cmsg is
    /// rejected (`sendmsg_einval`, `unix.rs:447-458`). The caller re-encodes
    /// without the offending cmsg and retries once. Internal to the send path;
    /// `sendWithControl` maps it to `Transient`.
    Inval,
    /// Any other send failure. The datagram did not go out.
    SendFailed,
    /// The socket handle itself is gone (`EBADF`/`ENOTSOCK`: the descriptor is
    /// closed or is not a socket). This is not a destination refusal — it is
    /// the end of the endpoint's own socket, and `std` classifies `EBADF` as a
    /// programmer bug ("File descriptor used after closed"). Callers report an
    /// endpoint end; the datagram did not go out.
    SocketClosed,
    /// The destination address has port 0. Nothing was sent and the socket
    /// was not touched: the kernel refuses a send to port 0 with EINVAL.
    PortZero,
};

/// The port of an IP address (both families carry one).
pub fn addressPort(a: std.Io.net.IpAddress) u16 {
    return switch (a) {
        .ip4 => |v| v.port,
        .ip6 => |v| v.port,
    };
}

/// The ONE send door for every own UDP datagram.
///
/// It refuses a port-0 destination before touching the socket (a stranger's
/// datagram can arrive with source port 0, and a peer-supplied address can
/// carry port 0; the kernel refuses a send to it with `EINVAL`, which
/// `std.Io.net.Socket.send` classifies as a programmer bug and panics on in a
/// Debug build), and it classifies the raw `sendmsg` errno itself instead of
/// going through `std`'s send.
pub fn sendDatagram(
    handle: posix.socket_t,
    dest: *const std.Io.net.IpAddress,
    payload: []const u8,
    control: []const u8,
    has_gso: bool,
) SendError!void {
    if (addressPort(dest.*) == 0) return error.PortZero;
    return rawSendmsg(handle, dest, payload, control, has_gso);
}

/// Test hook: when non-null, replaces the raw `sendmsg` errno. The L11 gate
/// injects `EINVAL` for the cmsg-carrying send and `SUCCESS` for the retry,
/// proving the old-kernel IP_TOS fallback without needing a Linux <3.13 host.
/// Only a test build has the switch: `rawSendmsg` reads it under
/// `comptime builtin.is_test`, and in a product build the storage is `void`
/// (the comptime check below proves no product build carries it).
pub var test_inject_errno: if (builtin.is_test) ?std.os.linux.E else void =
    if (builtin.is_test) null else {};
/// How many `rawSendmsg` calls the injected errno applies to. 1 (the default)
/// keeps the historical one-shot behaviour; 2 lets a test refuse BOTH the
/// ECN-carrying send and the retry without the mark.
pub var test_inject_errno_remaining: if (builtin.is_test) usize else void =
    if (builtin.is_test) 1 else {};

comptime {
    // A product build carries no errno-injection switch at all.
    if (!builtin.is_test) {
        if (@TypeOf(test_inject_errno) != void) @compileError("test_inject_errno must not exist in a product build");
        if (@TypeOf(test_inject_errno_remaining) != void) @compileError("test_inject_errno_remaining must not exist in a product build");
    }
}

/// One raw `sendmsg`, returning the classified errno. Separated from
/// `sendWithControl` so the caller can re-encode the control buffer and retry
/// (the L11 IP_TOS EINVAL path).
pub fn rawSendmsg(
    handle: posix.socket_t,
    dest: *const std.Io.net.IpAddress,
    payload: []const u8,
    control: []const u8,
    has_gso: bool,
) SendError!void {
    if (!is_supported) return error.SendFailed;
    var storage: std.Io.Threaded.PosixAddress = undefined;
    const namelen = std.Io.Threaded.addressToPosix(dest, &storage);
    var iov: posix.iovec_const = .{ .base = payload.ptr, .len = payload.len };
    const msg: posix.msghdr_const = .{
        .name = &storage.any,
        .namelen = namelen,
        .iov = (&iov)[0..1],
        .iovlen = 1,
        .control = if (control.len == 0) null else control.ptr,
        .controllen = @intCast(control.len),
        .flags = 0,
    };
    while (true) {
        // The errno-injection switch is a test-only seam: a product build
        // compiles this read out entirely.
        if (comptime builtin.is_test) {
            if (test_inject_errno) |injected| {
                if (test_inject_errno_remaining <= 1) {
                    test_inject_errno = null; // one-shot
                    test_inject_errno_remaining = 1;
                } else {
                    test_inject_errno_remaining -= 1;
                }
                return classifySendErrno(injected, has_gso);
            }
        }
        const rc = posix.system.sendmsg(handle, &msg, posix.MSG.NOSIGNAL);
        const e = posix.errno(rc);
        if (e == .INTR) continue;
        return classifySendErrno(e, has_gso);
    }
}

fn classifySendErrno(e: std.os.linux.E, has_gso: bool) SendError!void {
    switch (e) {
        .SUCCESS => return,
        .INTR => unreachable, // handled by the caller's loop
        // The GSO batch was declined. Every other meaning of these errnos on a
        // bound UDP socket with a valid buffer is already excluded, so
        // attributing them to GSO is safe — and if we are wrong, the fallback
        // still delivers the bytes.
        .INVAL, .IO => return if (has_gso) error.GsoRejected else error.Inval,
        // Payload exceeds what the path will take in one datagram. For a GSO
        // batch that is a "send it smaller" signal; otherwise it is the PMTUD
        // probe outcome the sender swallows as loss (`unix.rs:212`).
        .MSGSIZE => return if (has_gso) error.GsoRejected else error.MsgSize,
        // Transient delivery failures. Retransmission, not a connection
        // teardown, is the correct response (`unix.rs:214-218`).
        .PERM, .HOSTUNREACH, .NETUNREACH, .ACCES, .NOMEM, .NOBUFS => return error.Transient,
        // The socket handle is gone: a closed descriptor or a non-socket is the
        // endpoint's own end, never a refusal of one destination.
        .BADF, .NOTSOCK => return error.SocketClosed,
        else => return error.SendFailed,
    }
}

/// `sendmsg` with ancillary data.
///
/// This deliberately bypasses `std.Io.net.Socket.sendMany`, which classifies
/// `EINVAL` as a programmer bug (`Threaded.errnoBug` → panic in debug builds).
/// For a GSO send `EINVAL`/`EIO` is not a bug: it is the documented way a
/// kernel, an interface, or a route MTU declines the batch, and the caller is
/// required to fall back rather than crash. So the errno is classified here.
pub fn sendWithControl(
    handle: posix.socket_t,
    dest: *const std.Io.net.IpAddress,
    payload: []const u8,
    control: []const u8,
    /// True when `control` carries a `UDP_SEGMENT` cmsg, so `EINVAL`/`EIO`
    /// should be reported as `GsoRejected` rather than a hard failure.
    has_gso: bool,
) SendError!void {
    // Non-GSO EINVAL (the old-kernel IP_TOS case, L11) is the caller's signal
    // to re-encode without the offending cmsg and retry; map it back to the
    // recoverable transient class here. GSO EINVAL stays GsoRejected.
    return sendDatagram(handle, dest, payload, control, has_gso) catch |err| switch (err) {
        error.Inval => error.Transient,
        else => err,
    };
}

/// Probe whether this kernel accepts `UDP_SEGMENT` at all. Rust does the same
/// setsockopt probe and falls back to `max_gso_segments = 1`
/// (`unix.rs:1046-1060`); we mirror that by reporting false and letting the
/// caller send per-datagram.
pub fn gsoSupported(handle: posix.socket_t) bool {
    if (!is_supported) return false;
    const linux = std.os.linux;
    const probe: c_int = 1500;
    posix.setsockopt(handle, linux.IPPROTO.UDP, linux.UDP.SEGMENT, std.mem.asBytes(&probe)) catch return false;
    // Leave the socket-wide option off; the per-send cmsg is what we use.
    const off: c_int = 0;
    posix.setsockopt(handle, linux.IPPROTO.UDP, linux.UDP.SEGMENT, std.mem.asBytes(&off)) catch {};
    return true;
}

// ── tests ───────────────────────────────────────────────────────────────────

test "ECN cmsg payload is a 4-byte c_int (the ABI bug this module fixes)" {
    // The bug was a 1-byte payload. Assert the width at the source of truth AND
    // in the bytes actually produced, so neither can drift alone.
    try std.testing.expectEqual(@as(usize, 4), @sizeOf(c_int));
    try std.testing.expectEqual(@as(usize, 4), ecn_payload_size);

    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;

    var buf: [send_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.pushEcn(true, .ect0);
    const control = enc.finish();

    var it = Iterator.init(control);
    const cmsg = it.next() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, linux.IPPROTO.IP), cmsg.level);
    try std.testing.expectEqual(@as(i32, linux.IP.TOS), cmsg.cmsg_type);
    try std.testing.expectEqual(@as(usize, 4), cmsg.data.len);
    try std.testing.expectEqual(@as(c_int, 0b10), std.mem.readInt(c_int, cmsg.data[0..4], builtin.cpu.arch.endian()));
    try std.testing.expect(it.next() == null);
}

test "IPV6_TCLASS also uses the 4-byte width (the v6 leg the kernel rejects at 1 byte)" {
    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;

    var buf: [send_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.pushEcn(false, .ce);
    var it = Iterator.init(enc.finish());
    const cmsg = it.next() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, linux.IPPROTO.IPV6), cmsg.level);
    try std.testing.expectEqual(@as(i32, linux.IPV6.TCLASS), cmsg.cmsg_type);
    try std.testing.expectEqual(@as(usize, 4), cmsg.data.len);
}

test "cmsg header length is CMSG_LEN (unpadded) while the cursor advances CMSG_SPACE" {
    if (!is_supported) return error.SkipZigTest;
    var buf: [send_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.pushEcn(true, .ect0);
    try enc.pushSegmentSize(1200);

    const control = enc.finish();
    try std.testing.expectEqual(cmsgSpace(4) + cmsgSpace(2), control.len);

    const hdr: *align(1) const Cmsghdr = @ptrCast(control.ptr);
    try std.testing.expectEqual(cmsgLen(4), @as(usize, @intCast(hdr.len)));

    // Second header must land on an 8-byte boundary.
    try std.testing.expectEqual(@as(usize, 0), cmsgSpace(4) % cmsg_align_to);
}

test "GSO segment size is a u16 payload, not a c_int" {
    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;
    var buf: [send_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.pushSegmentSize(1350);
    var it = Iterator.init(enc.finish());
    const cmsg = it.next() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, linux.IPPROTO.UDP), cmsg.level);
    try std.testing.expectEqual(@as(i32, linux.UDP.SEGMENT), cmsg.cmsg_type);
    try std.testing.expectEqual(@as(usize, 2), cmsg.data.len);
    try std.testing.expectEqual(@as(u16, 1350), std.mem.readInt(u16, cmsg.data[0..2], builtin.cpu.arch.endian()));
}

test "decodeEcn round-trips every codepoint at both kernel widths" {
    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;
    for ([_]EcnCodepoint{ .ect0, .ect1, .ce }) |cp| {
        var buf: [send_control_space]u8 = undefined;
        var enc = Encoder.init(&buf);
        try enc.pushEcn(true, cp);
        try std.testing.expectEqual(cp, decodeEcn(enc.finish()).?);
    }

    // Linux delivers IP_RECVTOS as a single byte; the decoder must accept it.
    var narrow: [cmsgSpace(1)]u8 = undefined;
    @memset(&narrow, 0);
    const hdr: *align(1) Cmsghdr = @ptrCast(&narrow);
    hdr.* = .{ .len = @intCast(cmsgLen(1)), .level = linux.IPPROTO.IP, .type = linux.IP.RECVTOS };
    narrow[cmsgAlign(@sizeOf(Cmsghdr))] = 0b11;
    try std.testing.expectEqual(EcnCodepoint.ce, decodeEcn(&narrow).?);
}

test "decodeEcn ignores Not-ECT, foreign cmsgs, and truncated buffers" {
    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;

    // Not-ECT (0b00) is an absent codepoint, not a decode failure.
    var buf: [send_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.push(c_int, linux.IPPROTO.IP, linux.IP.TOS, 0);
    try std.testing.expect(decodeEcn(enc.finish()) == null);

    // A cmsg we do not care about must be skipped, not misread.
    var buf2: [send_control_space]u8 = undefined;
    var enc2 = Encoder.init(&buf2);
    try enc2.pushSegmentSize(1200);
    try std.testing.expect(decodeEcn(enc2.finish()) == null);

    // An empty buffer and a header claiming more bytes than exist both stop.
    try std.testing.expect(decodeEcn(&.{}) == null);
    var bogus: [cmsgSpace(ecn_payload_size)]u8 = undefined;
    @memset(&bogus, 0);
    const hdr: *align(1) Cmsghdr = @ptrCast(&bogus);
    hdr.* = .{ .len = 4096, .level = linux.IPPROTO.IP, .type = linux.IP.TOS };
    try std.testing.expect(decodeEcn(&bogus) == null);
}

test "Encoder reports NoSpaceLeft rather than overrunning its buffer" {
    if (!is_supported) return error.SkipZigTest;
    var small: [cmsgSpace(ecn_payload_size)]u8 = undefined;
    var enc = Encoder.init(&small);
    try enc.pushEcn(true, .ect0);
    try std.testing.expectError(error.NoSpaceLeft, enc.pushSegmentSize(1200));
    try std.testing.expectEqual(small.len, enc.finish().len);
}

test "EcnCodepoint bit patterns match RFC 3168" {
    try std.testing.expectEqual(@as(u8, 0b10), EcnCodepoint.ect0.bits());
    try std.testing.expectEqual(@as(u8, 0b01), EcnCodepoint.ect1.bits());
    try std.testing.expectEqual(@as(u8, 0b11), EcnCodepoint.ce.bits());
    try std.testing.expect(EcnCodepoint.fromBits(0b00) == null);
    // High DSCP bits must not leak into the codepoint.
    try std.testing.expectEqual(EcnCodepoint.ce, EcnCodepoint.fromBits(0xFF).?);
}

test "ECN: recvEcn reports no codepoint for truncated unknown metadata, never CE" {
    // RFC 9000 §13.4.1: an endpoint without access to received ECN fields
    // does NOT report ECN counts for those packets; §19.3.2: the CE count is
    // packets RECEIVED with the CE codepoint. An unknown (truncated) field
    // must therefore NOT be invented as CE (or any other codepoint).
    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;

    // No ECN cmsg at all: Not-ECT when intact, UNKNOWN (no codepoint) when
    // truncated — the packet is still processed and ACKed by the caller.
    try std.testing.expect(recvEcn(&.{}, false) == null);
    try std.testing.expect(recvEcn(&.{}, true) == null);

    // An observed codepoint always wins, even when some other cmsg truncated.
    var buf: [send_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.pushEcn(true, .ect1);
    try std.testing.expectEqual(@as(?EcnCodepoint, .ect1), recvEcn(enc.finish(), true));

    // Explicit Not-ECT payload (0b00) is an OBSERVED codepoint — no codepoint
    // — so it stays null even when some other cmsg truncated the buffer.
    var not_ect_buf: [send_control_space]u8 = undefined;
    var not_ect_enc = Encoder.init(&not_ect_buf);
    try not_ect_enc.push(c_int, linux.IPPROTO.IP, linux.IP.TOS, 0);
    try std.testing.expect(recvEcn(not_ect_enc.finish(), false) == null);
    try std.testing.expect(recvEcn(not_ect_enc.finish(), true) == null);
}

test "ECN: recv_control_space sizes the mapped + libc-converted worst cases with slack after them" {
    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;

    // RULING-4 item 1: the timestamp option we arm is SO_TIMESTAMPNS_OLD, so
    // the kernel writes the OLD timespec (two kernel longs), not Zig's
    // linux.timespec (which is two i64 on riscv32/hexagon).
    const ts = cmsgSpace(recv_old_timespec_payload);
    const gro = cmsgSpace(@sizeOf(c_int));
    const v4_gro = ts + gro + cmsgSpace(@sizeOf(linux.in_pktinfo)) + cmsgSpace(1);
    const v6_gro = ts + gro + cmsgSpace(@sizeOf(linux.in6_pktinfo)) + cmsgSpace(ecn_payload_size);
    // A-R1: an IPv4-mapped datagram on a dual-stack IPv6 socket gets BOTH
    // pktinfos — IPV6_PKTINFO from the common v6 handler, then IP_PKTINFO +
    // IP_TOS from the v4 handler (Linux v6.12 net/ipv6/udp.c:427-439,
    // net/ipv6/datagram.c:595-618, net/ipv4/ip_sockglue.c:169-199).
    const mapped_gro = ts + gro + cmsgSpace(@sizeOf(linux.in6_pktinfo)) +
        cmsgSpace(@sizeOf(linux.in_pktinfo)) + cmsgSpace(1);
    // RULING-4 item 1: reserve the appended time64 conversion cmsg wherever
    // the libc option ABI says the bound recvmsg converts (or where that is
    // unknown and we reserve conservatively); never on a class known absent.
    const conv_space = if (libc_time64_conversion != .absent) cmsgSpace(@sizeOf(i64) * 2) else 0;
    const worst = @max(@max(v4_gro, v6_gro), mapped_gro) + conv_space;
    const slack = cmsgSpace(@sizeOf(linux.in6_pktinfo));

    // The required term is the true maximum across native v4/v6, mapped, and
    // libc-converted layouts (NOT the round-2 max(v4, v6)).
    try std.testing.expectEqual(worst, recv_control_required);
    try std.testing.expect(recv_control_space >= worst);
    // The named slack sits AFTER the true maximum: round-2's 160 LP64 left
    // only 8 bytes beyond the 152-byte mapped layout, not a full slack term.
    try std.testing.expectEqual(worst + slack, recv_control_space);
    if (@sizeOf(usize) == 8) {
        try std.testing.expectEqual(@as(usize, 152), worst);
        try std.testing.expectEqual(@as(usize, 192), recv_control_space);
    } else if (recv_old_timespec_payload == 8 and libc_time64_conversion != .absent) {
        // x86/arm/mips/ppc/riscv32/hexagon musl and conservative glibc ILP32:
        // 108-byte mapped + 28-byte conversion = 136, slack 32 -> 168.
        try std.testing.expectEqual(@as(usize, 136), worst);
        try std.testing.expectEqual(@as(usize, 168), recv_control_space);
    } else if (recv_old_timespec_payload == 16 and libc_time64_conversion != .absent) {
        // GNU x32 (glibc): 16-byte old timespec (two long long kernel longs)
        // + conservative 28-byte conversion cmsg: 116 mapped + 28 = 144,
        // slack 32 -> 176 (RULING-5 item 1).
        try std.testing.expectEqual(@as(usize, 144), worst);
        try std.testing.expectEqual(@as(usize, 176), recv_control_space);
    } else {
        // musl x32 (16-byte old timespec = two long long kernel longs, no
        // conversion): ABI-derived expression is the tie (116/148).
        try std.testing.expectEqual(@max(@max(v4_gro, v6_gro), mapped_gro), worst);
        try std.testing.expectEqual(worst + slack, recv_control_space);
    }

    // Round-trip the native IPv6 GRO-coalesced ancillary set through the real
    // Encoder/Iterator/decoder.
    var buf: [recv_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.push([recv_old_timespec_payload]u8, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, testOldTimestampBytes(12, 345));
    try enc.push(c_int, linux.IPPROTO.UDP, linux.UDP.GRO, @as(c_int, 300));
    try enc.push(linux.in6_pktinfo, linux.IPPROTO.IPV6, linux.IPV6.PKTINFO, .{
        .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 },
        .ifindex = 0,
    });
    try enc.push(c_int, linux.IPPROTO.IPV6, linux.IPV6.TCLASS, @as(c_int, 0b10));
    const control = enc.finish();
    try std.testing.expect(control.len <= v6_gro);
    try std.testing.expect(control.len < recv_control_space); // slack remains

    var it = Iterator.init(control);
    var cmsg_count: usize = 0;
    while (it.next()) |_| cmsg_count += 1;
    try std.testing.expectEqual(@as(usize, 4), cmsg_count);

    const meta = decodeRecvMeta(control);
    try std.testing.expectEqual(@as(?EcnCodepoint, .ect0), meta.ecn);
    try std.testing.expectEqual(@as(?usize, 300), meta.stride);
    try std.testing.expect(meta.dst_ip != null);
    try std.testing.expectEqual(@as(?u64, 12 * std.time.ns_per_s + 345), meta.timestamp_ns);

    // Round-trip the mapped layout too: both pktinfos + IPv4 IP_TOS (1 byte) +
    // timestamps + GRO must fit and decode.
    var mapped_buf: [recv_control_space]u8 = undefined;
    var mapped_enc = Encoder.init(&mapped_buf);
    try mapped_enc.push([recv_old_timespec_payload]u8, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, testOldTimestampBytes(7, 89));
    try mapped_enc.push(c_int, linux.IPPROTO.UDP, linux.UDP.GRO, @as(c_int, 300));
    try mapped_enc.push(linux.in6_pktinfo, linux.IPPROTO.IPV6, linux.IPV6.PKTINFO, .{
        .addr = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 },
        .ifindex = 0,
    });
    try mapped_enc.push(linux.in_pktinfo, linux.IPPROTO.IP, linux.IP.PKTINFO, .{
        .ifindex = 0,
        .spec_dst = 0,
        .addr = std.mem.readInt(u32, &[_]u8{ 127, 0, 0, 1 }, .little),
    });
    try mapped_enc.push(u8, linux.IPPROTO.IP, linux.IP.TOS, @as(u8, 0b10));
    const mapped_control = mapped_enc.finish();
    try std.testing.expectEqual(mapped_gro, mapped_control.len);
    try std.testing.expect(mapped_control.len < recv_control_space); // slack remains

    var mapped_it = Iterator.init(mapped_control);
    var mapped_count: usize = 0;
    while (mapped_it.next()) |_| mapped_count += 1;
    try std.testing.expectEqual(@as(usize, 5), mapped_count);

    const mapped_meta = decodeRecvMeta(mapped_control);
    try std.testing.expectEqual(@as(?EcnCodepoint, .ect0), mapped_meta.ecn);
    try std.testing.expectEqual(@as(?usize, 300), mapped_meta.stride);
    try std.testing.expect(mapped_meta.dst_ip != null);
    try std.testing.expectEqual(@as(?u64, 7 * std.time.ns_per_s + 89), mapped_meta.timestamp_ns);
}

fn testOldTimestampBytes(sec: i64, nsec: i64) [recv_old_timespec_payload]u8 {
    var raw: [recv_old_timespec_payload]u8 = @splat(0);
    const endian = builtin.cpu.arch.endian();
    if (kernel_old_long_bits == 64) {
        std.mem.writeInt(i64, raw[0..8], sec, endian);
        std.mem.writeInt(i64, raw[8..16], nsec, endian);
    } else {
        std.mem.writeInt(i32, raw[0..4], @intCast(sec), endian);
        std.mem.writeInt(i32, raw[4..8], @intCast(nsec), endian);
    }
    return raw;
}

test "ECN: libc time64 conversion classification matches pinned toolchain header facts" {
    // RULING-4 item 1d: independent of the production predicate — each row is
    // built from pinned-toolchain header facts (cited below), not from the
    // production classifier's expression.
    //
    // Pinned facts:
    //  * musl conversion guard: lib/libc/musl/src/network/recvmsg.c:10-12
    //    (`if (SCM_TIMESTAMP == SCM_TIMESTAMP_OLD) return;`), append at 33-47.
    //  * generic musl SO_TIMESTAMP=63 iff __LONG_MAX == 0x7fffffff:
    //    lib/libc/include/generic-musl/sys/socket.h:237-245; SCM_TIMESTAMP =
    //    SO_TIMESTAMP at 260-264; SO_TIMESTAMP_OLD=29:
    //    lib/libc/musl/src/internal/syscall.h:362-367.
    //  * per-target __LONG_MAX 0x7fffffff: x86-linux-musl/bits/alltypes.h:7;
    //    riscv32-linux-musl/bits/alltypes.h:6; hexagon-linux-musl/bits/alltypes.h:6;
    //    arm-linux-musl/bits/alltypes.h:12; mips-linux-musl/bits/alltypes.h:12;
    //    m68k-linux-musl/bits/alltypes.h:7.
    //  * mips-linux-musl option selection: mips asm/socket.h:125-131 defines
    //    SO_TIMESTAMP_OLD=29 / SO_TIMESTAMP_NEW=63; :178-179 select the NEW
    //    number on ILP32 because mips time_t is 64-bit while __kernel_long_t is
    //    32-bit (mips-linux-musl/bits/alltypes.h:77-78) -> SO_TIMESTAMP=63 != OLD.
    //  * musl x32 override: x86_64-linux-muslx32/bits/socket.h:3-5 defines
    //    SO_TIMESTAMP=29 (== OLD) despite __LONG_MAX at bits/alltypes.h:6;
    //    Zig pointer width 32: lib/std/Target.zig:2842.
    //  * kernel old timespec = two kernel longs:
    //    any-linux-any/linux/time_types.h:31-34, asm-generic/posix_types.h:14-17,90;
    //    x32 overrides __kernel_long_t to long long:
    //    x86-linux-any/asm/posix_types_x32.h:14-15 (+ posix_types.h:4-5).
    //  * glibc ILP32: generic-glibc/sys/socket.h:215-225 redirects recvmsg to
    //    __recvmsg64 only under __USE_TIME64_REDIRECTS; Zig binds recvmsg
    //    directly (lib/std/c.zig:10766-10769,11489); generic-glibc/bits/
    //    socket-constants.h:40-76 makes the option ABI depend on glibc build
    //    flags (__TIMESIZE/__WORDSIZE/__SYSCALL_WORDSIZE); x86-linux-gnu/bits/
    //    timesize.h:24-27 and wordsize.h:3-6,15 give __TIMESIZE=32/__WORDSIZE=32
    //    for the default x86 glibc -> conservative unknown.
    //  * GNU x32 (x86_64-linux-gnux32): Zig lists the libc target with a
    //    glibc triple (lib/std/zig/target.zig:115) and gives it a 32-bit
    //    pointer and 32-bit C long (lib/std/Target.zig:2842,3182;
    //    lib/std/Target.zig:3093). The pinned glibc headers give x32
    //    __TIMESIZE=64 (x86-linux-gnu/bits/timesize.h:21-23), __WORDSIZE=32
    //    and __SYSCALL_WORDSIZE=64 (wordsize.h:3-6,13-15), so the first
    //    socket-constants.h branch (lines 40-46, requiring
    //    __SYSCALL_WORDSIZE==32) does not apply and SO_TIMESTAMP=29 is selected
    //    (lines 48-53). glibc's own recvmsg conversion implementation is not in
    //    the pinned headers, so classification stays `.unknown` (conservative
    //    28-byte conversion reservation): required 144, allocation 176.
    //    Kernel old timespec is two long longs (16 bytes) via
    //    posix_types_x32.h:14-15, selected by posix_types.h:4-5.
    const Case = struct {
        name: []const u8,
        facts: TimestampAbiFacts,
        expected: LibcTime64Conversion,
        old_payload: usize,
        required: usize,
        space: usize,
    };
    const cases = [_]Case{
        .{ .name = "x86-linux-musl", .facts = .{ .is_linux = true, .arch = .x86, .abi = .musl, .long_bits = 32, .pointer_bits = 32 }, .expected = .applies, .old_payload = 8, .required = 136, .space = 168 },
        .{ .name = "riscv32-linux-musl", .facts = .{ .is_linux = true, .arch = .riscv32, .abi = .musl, .long_bits = 32, .pointer_bits = 32 }, .expected = .applies, .old_payload = 8, .required = 136, .space = 168 },
        .{ .name = "hexagon-linux-musl", .facts = .{ .is_linux = true, .arch = .hexagon, .abi = .musl, .long_bits = 32, .pointer_bits = 32 }, .expected = .applies, .old_payload = 8, .required = 136, .space = 168 },
        .{ .name = "arm-linux-musleabihf", .facts = .{ .is_linux = true, .arch = .arm, .abi = .musleabihf, .long_bits = 32, .pointer_bits = 32 }, .expected = .applies, .old_payload = 8, .required = 136, .space = 168 },
        .{ .name = "mips-linux-musl", .facts = .{ .is_linux = true, .arch = .mips, .abi = .musleabi, .long_bits = 32, .pointer_bits = 32 }, .expected = .applies, .old_payload = 8, .required = 136, .space = 168 },
        .{ .name = "m68k-linux-musl", .facts = .{ .is_linux = true, .arch = .m68k, .abi = .musl, .long_bits = 32, .pointer_bits = 32 }, .expected = .applies, .old_payload = 8, .required = 136, .space = 168 },
        .{ .name = "x86_64-linux-muslx32", .facts = .{ .is_linux = true, .arch = .x86_64, .abi = .muslx32, .long_bits = 32, .pointer_bits = 32 }, .expected = .absent, .old_payload = 16, .required = 116, .space = 148 },
        .{ .name = "x86_64-linux-gnux32", .facts = .{ .is_linux = true, .arch = .x86_64, .abi = .gnux32, .long_bits = 32, .pointer_bits = 32 }, .expected = .unknown, .old_payload = 16, .required = 144, .space = 176 },
        .{ .name = "x86-linux-gnu", .facts = .{ .is_linux = true, .arch = .x86, .abi = .gnu, .long_bits = 32, .pointer_bits = 32 }, .expected = .unknown, .old_payload = 8, .required = 136, .space = 168 },
        .{ .name = "x86_64-linux-musl (LP64)", .facts = .{ .is_linux = true, .arch = .x86_64, .abi = .musl, .long_bits = 64, .pointer_bits = 64 }, .expected = .absent, .old_payload = 16, .required = 152, .space = 192 },
        .{ .name = "x86_64-linux-gnu (LP64)", .facts = .{ .is_linux = true, .arch = .x86_64, .abi = .gnu, .long_bits = 64, .pointer_bits = 64 }, .expected = .absent, .old_payload = 16, .required = 152, .space = 192 },
    };
    for (cases) |c| {
        try std.testing.expectEqual(c.expected, classifyLibcTime64Conversion(c.facts));
        try std.testing.expectEqual(c.old_payload, oldTimespecPayloadBytes(c.facts));
        // RULING-5 item 1: classification, old payload, required size and the
        // allocation are checked TOGETHER from the target facts (the GNU x32
        // combination old-payload-16 + unknown was missing).
        const sizing = recvControlSizingForFacts(c.facts);
        try std.testing.expectEqual(c.required, sizing.required);
        try std.testing.expectEqual(c.space, sizing.space);
        try std.testing.expectEqual(c.space, sizing.required + sizing.slack);
    }
}

test "ECN: old timespec decode uses two kernel longs (32-bit old payload is valid, not dropped)" {
    if (!is_supported) return error.SkipZigTest;
    // struct __kernel_old_timespec: two kernel longs. On ILP32 (x86, arm,
    // riscv32, hexagon) that is 8 bytes; on riscv32/hexagon Zig's
    // linux.timespec is two i64 (16 bytes), so decoding the old payload with
    // @sizeOf(linux.timespec) dropped a valid timestamp.
    const endian = builtin.cpu.arch.endian();
    var raw32: [8]u8 = undefined;
    std.mem.writeInt(i32, raw32[0..4], 123, endian);
    std.mem.writeInt(i32, raw32[4..8], 456, endian);
    try std.testing.expectEqual(@as(?u64, 123 * std.time.ns_per_s + 456), oldTimespecNs(&raw32, 32, endian));
    var raw64: [16]u8 = undefined;
    std.mem.writeInt(i64, raw64[0..8], 7, endian);
    std.mem.writeInt(i64, raw64[8..16], 89, endian);
    try std.testing.expectEqual(@as(?u64, 7 * std.time.ns_per_s + 89), oldTimespecNs(&raw64, 64, endian));
    // Truncated payloads are rejected, not misread across the boundary.
    try std.testing.expectEqual(@as(?u64, null), oldTimespecNs(raw32[0..7], 32, endian));
}

test "ECN: decodeRecvMeta reads the appended libc time64 timestamp cmsg (SO_TIMESTAMPNS_NEW)" {
    // A libc that converts SO_TIMESTAMPNS_OLD appends a second timestamp cmsg
    // with cmsg_type SO_TIMESTAMPNS (SO_TIMESTAMPNS_NEW) and a 16-byte payload
    // of two 64-bit ints (musl recvmsg.c __convert_scm_timestamps).
    if (!is_supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const Time64 = extern struct { sec: i64, nsec: i64 };
    var buf: [recv_control_space]u8 = undefined;
    var enc = Encoder.init(&buf);
    try enc.push(Time64, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_NEW, .{ .sec = 42, .nsec = 7 });
    const control = enc.finish();
    const meta = decodeRecvMeta(control);
    try std.testing.expectEqual(@as(?u64, 42 * std.time.ns_per_s + 7), meta.timestamp_ns);
}
