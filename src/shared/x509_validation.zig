//! Project-owned X.509 path validator (RFC 5280 profile, webpki-equivalent
//! policy plus the documented stricter rules).
//!
//! This module is std-only and dependency-free: it imports nothing from
//! zigtls, the fetched `tls` package, or product code, so it can be wired into
//! every TLS backend without creating a module cycle.
//!
//! Security boundary: `parseCert` is the ONLY parser allowed to make structure
//! and bounds decisions about untrusted peer DER. `std.crypto.Certificate`'s
//! DER element parser (which has unchecked `bytes[i]` indexing and
//! `end = i + long_form_size`) is consulted ONLY after this module has
//! strictly validated the whole certificate, and only as a signature-verify
//! primitive.
//!
//! Policy summary (see the kickoff for the full contract):
//!   * Strict DER: definite minimal lengths, bounds checked, no trailing bytes,
//!     minimal integers/booleans/OIDs, strict known extension payloads.
//!   * Duplicate extension OIDs rejected; unknown CRITICAL extensions rejected;
//!     unknown non-critical extensions ignored.
//!   * Path = ONE ordered chain (leaf first) terminating at ONE configured
//!     anchor. Cycles/duplicates/unordered entries/ambiguous anchors fail closed.
//!   * Every presented certificate's validity is checked (including the top
//!     presented cert, even when it is also a trust anchor) - the acceptance
//!     test `[leaf, expired-CA]` with the expired CA in the trust store.
//!   * Non-anchor issuers require basicConstraints cA=true and, when keyUsage is
//!     present, keyCertSign.
//!   * Leaf must NOT have cA=true (no self-signed or leaf==anchor exemption);
//!     leaf keyUsage, when present, requires digitalSignature.
//!   * EKU: absent = unrestricted; present must contain the exact role OID
//!     (serverAuth 1.3.6.1.5.5.7.3.1 / clientAuth 1.3.6.1.5.5.7.3.2).
//!     anyExtendedKeyUsage alone does NOT satisfy the required purpose.
//!     Applied to leaf, presented issuers, and the anchor when present.
//!   * pathLenConstraint: RFC 5280 counting (non-self-issued intermediate CAs
//!     below the constrained CA; not the leaf, not the constrained CA, not
//!     self-issued intermediates).
//!   * nameConstraints: every presented cert below a constrained CA is checked:
//!     every dNSName/iPAddress in its SAN and its subject name as a
//!     DirectoryName presented identifier. Any unsupported constraint form
//!     (otherName/rfc822/x400/ediParty/URI/registeredID) and any directoryName
//!     constraint fail closed.
//!   * Hostname: DNS reference names match ONLY dNSName subjectAltName
//!     entries (leftmost-label wildcard, SOA wildcard rules); a certificate
//!     with no SAN, or no matching dNSName SAN, is refused and the subject
//!     common name is never used (rustls-webpki parity, TLS audit F-01).
//!     iPAddress SAN matching for IP literal reference names.
//!   * Trust anchors terminate pathLen counting; their signature, validity,
//!     name constraints, and EKU (when present) are applied, but an anchor is
//!     not required to carry cA (a pinned self-signed CA:FALSE leaf anchor is
//!     accepted). Unpresented anchors are strict-parsed like everything else.
//!     Anchor validity is applied (stricter than rustls-webpki, which ignores
//!     trust-anchor validity); deliberately recorded in the EMIT.
//!     A malformed, expired or otherwise non-viable anchor candidate that is
//!     not the anchor the path terminates in is SKIPPED (it does not poison
//!     the set); validation fails closed when no viable anchor remains.
//!   * Certificate signature algorithms: explicit allow-list matching
//!     rustls-webpki (restricted to what std can verify): RSA PKCS#1 v1.5
//!     SHA-256/384/512, ECDSA SHA-256/384/512, Ed25519. SHA-1-RSA,
//!     SHA-224-RSA and ECDSA-SHA224 are rejected by OID before std verification.
//!   * `server_auth` requires a non-empty `server_name` (an RPK-pinned peer
//!     never reaches this module); a null/empty name is `EmptyServerName`.

const std = @import("std");
const builtin = @import("builtin");
/// Bounded address-text parsing, hosted by this std-only module because a file
/// may belong to only one module of a compilation and `shared`, this validator
/// and the relay binary all parse untrusted address text.
pub const ip_text = @import("ip_text.zig");
const Certificate = std.crypto.Certificate;
const Parsed = Certificate.Parsed;

pub const Role = enum { server_auth, client_auth };

/// Presented-chain ceiling (matches zigtls `max_peer_chain_depth`).
pub const max_chain_depth: usize = 8;
const max_extensions: usize = 128;
const max_sequence_entries: usize = 256;

pub const ValidationError = error{
    EmptyChain,
    ChainTooLong,
    TrailingData,
    MalformedDer,
    DuplicateCertificate,
    InvalidValidity,
    UnsupportedCriticalExtension,
    DuplicateExtension,
    MalformedExtension,
    Expired,
    NotYetValid,
    IssuerMismatch,
    UnknownIssuer,
    AmbiguousPath,
    SignatureInvalid,
    SignatureAlgorithmUnsupported,
    NotACa,
    MissingKeyCertSign,
    PathLenExceeded,
    NameConstraintsViolation,
    LeafIsCa,
    LeafMissingDigitalSignature,
    LeafMissingEku,
    IssuerMissingEku,
    HostnameMismatch,
    EmptyServerName,
    MalformedAnchor,
    NonMinimalLength,
    Truncated,
    Overflow,
};

pub const Bypass = struct {
    /// Test-only mutation hook: skip issuer-name/signature checks between the
    /// presented chain links (the anchor check still runs unless `skip_trust`).
    skip_chain: bool = false,
    /// Test-only mutation hook: skip hostname verification.
    skip_hostname: bool = false,
    /// Test-only mutation hook: skip trust-anchor matching entirely.
    skip_trust: bool = false,
};

pub const AnchorSet = union(enum) {
    /// Read-only list of DER certificates.
    list: []const []const u8,
    /// Concatenated DER certificates (exactly the layout of
    /// `std.crypto.Certificate.Bundle.bytes`).
    bundle_der: []const u8,

    pub fn fromBundle(bundle: *const Certificate.Bundle) AnchorSet {
        return .{ .bundle_der = bundle.bytes.items };
    }
};

pub const Options = struct {
    role: Role,
    /// Expected reference identity for a TLS client validating a server
    /// (`server_auth`). Ignored for `client_auth`.
    server_name: ?[]const u8 = null,
    now_sec: i64,
    anchors: AnchorSet = .{ .list = &.{} },
    /// Test-only. Present as `?Bypass` only under `builtin.is_test`; a `void`
    /// field outside test builds (asserted above).
    bypass: if (builtin.is_test) ?Bypass else void = if (builtin.is_test) null else {},
};

comptime {
    // X.509 FR1 (B-4): the validator bypass hooks are test-only. Compiled in
    // every non-test build of this module (relay/ffi/oracle/CLI/package
    // executables and the probe gate); fails compilation if a production build
    // can set a bypass hook.
    if (!builtin.is_test) {
        if (@FieldType(Options, "bypass") != void) {
            @compileError("x509_validation.Options.bypass must be void (test-only) outside builtin.is_test");
        }
    }
}

pub const Result = struct {
    anchor_der: []const u8,
    anchor_index: usize,
    presented_len: usize,
    /// Index of the presented certificate matched against the anchor
    /// (`presented_len - 1`).
    path_depth: usize,
};

const server_auth_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01 };
const client_auth_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
const any_eku_oid = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x00 };

const oid_basic_constraints = [_]u8{ 0x55, 0x1D, 0x13 };
const oid_key_usage = [_]u8{ 0x55, 0x1D, 0x0F };
const oid_ext_key_usage = [_]u8{ 0x55, 0x1D, 0x25 };
const oid_subject_alt_name = [_]u8{ 0x55, 0x1D, 0x11 };
const oid_name_constraints = [_]u8{ 0x55, 0x1D, 0x1E };
const oid_subject_key_identifier = [_]u8{ 0x55, 0x1D, 0x0E };
const oid_authority_key_identifier = [_]u8{ 0x55, 0x1D, 0x23 };
const oid_common_name = [_]u8{ 0x55, 0x04, 0x03 };

// ============================================================================
// Strict DER parser
// ============================================================================
const Class = enum(u2) { universal = 0, application = 1, context_specific = 2, private = 3 };

const Tlv = struct {
    class: Class,
    constructed: bool,
    tag: u32,
    content: []const u8,
    raw: []const u8,

    fn isUniversal(self: Tlv, tag: u32, constructed: bool) bool {
        return self.class == .universal and self.tag == tag and self.constructed == constructed;
    }
};

const DerError = error{ MalformedDer, TrailingData, NonMinimalLength, Truncated, Overflow };

fn parseTlv(input: []const u8, pos: *usize) DerError!Tlv {
    const start = pos.*;
    if (start >= input.len) return error.Truncated;
    const b0 = input[start];
    var p = start + 1;
    const class: Class = @enumFromInt(@as(u2, @truncate(b0 >> 6)));
    const constructed = (b0 & 0x20) != 0;
    var tag: u32 = b0 & 0x1f;
    if (tag == 0x1f) {
        tag = 0;
        var count: usize = 0;
        while (true) {
            if (p >= input.len) return error.Truncated;
            const b = input[p];
            p += 1;
            count += 1;
            if (count == 1 and (b & 0x7f) == 0) return error.MalformedDer; // non-minimal high tag
            if (count > 5) return error.Overflow;
            if (tag > (std.math.maxInt(u32) >> 7)) return error.Overflow;
            tag = (tag << 7) | @as(u32, b & 0x7f);
            if ((b & 0x80) == 0) break;
        }
        if (tag < 0x1f) return error.MalformedDer;
    }
    if (p >= input.len) return error.Truncated;
    const len_byte = input[p];
    p += 1;
    var len: usize = 0;
    if ((len_byte & 0x80) == 0) {
        len = len_byte;
    } else {
        const n: usize = len_byte & 0x7f;
        if (n == 0) return error.MalformedDer; // indefinite length
        if (n > 4) return error.Overflow; // certificates are far below 4 GiB
        if (p + n > input.len) return error.Truncated;
        if (input[p] == 0) return error.NonMinimalLength;
        var i: usize = 0;
        while (i < n) : (i += 1) {
            len = (len << 8) | input[p + i];
        }
        p += n;
        if (len < 128) return error.NonMinimalLength;
    }
    const end = std.math.add(usize, p, len) catch return error.Overflow;
    if (end > input.len) return error.Truncated;
    pos.* = end;
    return .{
        .class = class,
        .constructed = constructed,
        .tag = tag,
        .content = input[p..end],
        .raw = input[start..end],
    };
}

const Reader = struct {
    buf: []const u8,
    pos: usize = 0,

    fn atEnd(self: *const Reader) bool {
        return self.pos >= self.buf.len;
    }

    fn next(self: *Reader) DerError!Tlv {
        return parseTlv(self.buf, &self.pos);
    }

    fn expectEnd(self: *const Reader) DerError!void {
        if (self.pos != self.buf.len) return error.TrailingData;
    }
};

fn parseTop(input: []const u8) DerError!Tlv {
    var pos: usize = 0;
    const t = try parseTlv(input, &pos);
    if (pos != input.len) return error.TrailingData;
    return t;
}

fn expectUniversal(t: Tlv, tag: u32, constructed: bool) DerError!void {
    if (!t.isUniversal(tag, constructed)) return error.MalformedDer;
}

fn validateIntegerMinimal(content: []const u8, max_len: usize) DerError!void {
    if (content.len == 0 or content.len > max_len) return error.MalformedDer;
    // DER INTEGER: a leading 0x00 is only allowed when the next byte's high
    // bit is set; a leading 0xFF only for negative (which we reject below).
    if (content.len > 1) {
        if (content[0] == 0x00 and (content[1] & 0x80) == 0) return error.MalformedDer;
        if (content[0] == 0xFF and (content[1] & 0x80) != 0) return error.MalformedDer;
    }
    if (content[0] & 0x80 != 0) return error.MalformedDer; // negative
}

fn parseUintMinimal(content: []const u8, max_bits: u16) DerError!u64 {
    try validateIntegerMinimal(content, 9);
    var bytes = content;
    if (bytes.len > 1 and bytes[0] == 0x00) bytes = bytes[1..]; // sign byte
    if (bytes.len > 8) return error.Overflow;
    var v: u64 = 0;
    for (bytes) |b| v = (v << 8) | b;
    if (max_bits < 64) {
        const shift: u6 = @intCast(max_bits);
        if (v > (@as(u64, 1) << shift) - 1) return error.Overflow;
    }
    return v;
}

fn parseBoolMinimal(content: []const u8) DerError!bool {
    if (content.len != 1) return error.MalformedDer;
    return switch (content[0]) {
        0x00 => false,
        0xFF => true,
        else => error.MalformedDer,
    };
}

fn validateOidContent(content: []const u8) DerError!void {
    if (content.len == 0) return error.MalformedDer;
    var i: usize = 0;
    while (i < content.len) {
        if (content[i] == 0x80) return error.MalformedDer; // non-minimal subidentifier
        var n: usize = 0;
        while (true) {
            if (i >= content.len) return error.MalformedDer;
            const b = content[i];
            i += 1;
            n += 1;
            if (n > 10) return error.Overflow;
            if ((b & 0x80) == 0) break;
        }
    }
}

fn parseOidTlv(t: Tlv) DerError![]const u8 {
    try expectUniversal(t, 6, false);
    try validateOidContent(t.content);
    return t.content;
}

// ============================================================================
// Time parsing
// ============================================================================
fn digit(c: u8) ?i64 {
    if (c < '0' or c > '9') return null;
    return @as(i64, c - '0');
}

fn parseDigits(buf: []const u8, n: usize) ?i64 {
    if (buf.len != n) return null;
    var v: i64 = 0;
    for (buf) |c| {
        const d = digit(c) orelse return null;
        v = v * 10 + d;
    }
    return v;
}

fn isLeap(y: i64) bool {
    return (@mod(y, 4) == 0 and @mod(y, 100) != 0) or @mod(y, 400) == 0;
}

fn daysInMonth(y: i64, m: i64) i64 {
    return switch (m) {
        1, 3, 5, 7, 8, 10, 12 => 31,
        4, 6, 9, 11 => 30,
        2 => if (isLeap(y)) 29 else 28,
        else => 0,
    };
}

fn daysFromCivil(y: i64, m: i64, d: i64) i64 {
    const yy = y - @as(i64, if (m <= 2) 1 else 0);
    const era = @divFloor(yy, 400);
    const yoe = yy - era * 400;
    const mp = m + (if (m > 2) @as(i64, -3) else 9);
    const doy = @divFloor(153 * mp + 2, 5) + d - 1;
    const doe = yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy;
    return era * 146097 + doe - 719468;
}

fn parseTime(t: Tlv) DerError!i64 {
    if (t.class != .universal or t.constructed) return error.MalformedDer;
    var year: i64 = undefined;
    var rest: []const u8 = undefined;
    if (t.tag == 23) { // UTCTime: YYMMDDHHMMSSZ
        if (t.content.len != 13 or t.content[12] != 'Z') return error.MalformedDer;
        var yy = parseDigits(t.content[0..2], 2) orelse return error.MalformedDer;
        if (yy >= 50) yy += 1900 else yy += 2000;
        year = yy;
        rest = t.content[2..12];
    } else if (t.tag == 24) { // GeneralizedTime: YYYYMMDDHHMMSSZ
        if (t.content.len != 15 or t.content[14] != 'Z') return error.MalformedDer;
        year = parseDigits(t.content[0..4], 4) orelse return error.MalformedDer;
        rest = t.content[4..14];
    } else {
        return error.MalformedDer;
    }
    const month = parseDigits(rest[0..2], 2) orelse return error.MalformedDer;
    const day = parseDigits(rest[2..4], 2) orelse return error.MalformedDer;
    const hour = parseDigits(rest[4..6], 2) orelse return error.MalformedDer;
    const minute = parseDigits(rest[6..8], 2) orelse return error.MalformedDer;
    const second = parseDigits(rest[8..10], 2) orelse return error.MalformedDer;
    if (month < 1 or month > 12) return error.MalformedDer;
    if (day < 1 or day > daysInMonth(year, month)) return error.MalformedDer;
    if (hour > 23 or minute > 59 or second > 60) return error.MalformedDer;
    if (second == 60) return error.MalformedDer;
    return daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second;
}

// ============================================================================
// Certificate parsing
// ============================================================================
pub const Cert = struct {
    der: []const u8 = &.{},
    issuer_der: []const u8 = &.{},
    subject_der: []const u8 = &.{},
    spki_der: []const u8 = &.{},
    /// Certificate signatureAlgorithm OID content (strict-parsed; TBS and
    /// outer AlgorithmIdentifier OIDs must be equal). Checked against the
    /// shared signature-algorithm allow-list before std verification.
    sig_alg_oid: []const u8 = &.{},
    not_before: i64 = 0,
    not_after: i64 = 0,
    cn: ?[]const u8 = null,

    has_basic_constraints: bool = false,
    is_ca: bool = false,
    path_len: ?u32 = null,
    ku_present: bool = false,
    ku_bits: u16 = 0,
    eku_present: bool = false,
    eku_content: []const u8 = &.{},
    san_present: bool = false,
    san_content: []const u8 = &.{},
    nc_present: bool = false,
    nc_permitted: ?[]const u8 = null,
    nc_excluded: ?[]const u8 = null,
    ski: ?[]const u8 = null,
    aki_key_id: ?[]const u8 = null,

    fn hasKuBit(self: Cert, bit: u4) bool {
        return (self.ku_bits & (@as(u16, 1) << bit)) != 0;
    }

    fn isSelfIssued(self: Cert) bool {
        return std.mem.eql(u8, self.subject_der, self.issuer_der);
    }

    fn pubKeyBits(self: Cert) []const u8 {
        // spki = SEQ { algID, BIT STRING }; return the BIT STRING content minus
        // the unused-bits byte.
        var pos: usize = 0;
        const spki = parseTlv(self.spki_der, &pos) catch return &.{};
        var r = Reader{ .buf = spki.content };
        _ = r.next() catch return &.{};
        const bs = r.next() catch return &.{};
        if (bs.content.len < 1) return &.{};
        return bs.content[1..];
    }
};

const ExtKind = enum {
    basic_constraints,
    key_usage,
    ext_key_usage,
    subject_alt_name,
    name_constraints,
    subject_key_identifier,
    authority_key_identifier,
    unknown,
};

fn extKind(oid_content: []const u8) ExtKind {
    if (std.mem.eql(u8, oid_content, &oid_basic_constraints)) return .basic_constraints;
    if (std.mem.eql(u8, oid_content, &oid_key_usage)) return .key_usage;
    if (std.mem.eql(u8, oid_content, &oid_ext_key_usage)) return .ext_key_usage;
    if (std.mem.eql(u8, oid_content, &oid_subject_alt_name)) return .subject_alt_name;
    if (std.mem.eql(u8, oid_content, &oid_name_constraints)) return .name_constraints;
    if (std.mem.eql(u8, oid_content, &oid_subject_key_identifier)) return .subject_key_identifier;
    if (std.mem.eql(u8, oid_content, &oid_authority_key_identifier)) return .authority_key_identifier;
    return .unknown;
}

fn validateAlgorithmIdentifier(content: []const u8) DerError![]const u8 {
    var r = Reader{ .buf = content };
    const oid_t = try r.next();
    const oid_content = try parseOidTlv(oid_t);
    if (!r.atEnd()) {
        const params = try r.next();
        _ = params; // ANY (usually NULL or curve OID); must be a single well-formed TLV
        try r.expectEnd();
    }
    return oid_content;
}

fn validateName(content: []const u8, cn_out: *?[]const u8) DerError!void {
    var r = Reader{ .buf = content };
    var count: usize = 0;
    while (!r.atEnd()) {
        const rdn = try r.next();
        try expectUniversal(rdn, 17, true); // SET
        count += 1;
        if (count > max_sequence_entries) return error.MalformedDer;
        var rr = Reader{ .buf = rdn.content };
        var rdn_entries: usize = 0;
        while (!rr.atEnd()) {
            const atv = try rr.next();
            try expectUniversal(atv, 16, true); // SEQUENCE
            rdn_entries += 1;
            if (rdn_entries > max_sequence_entries) return error.MalformedDer;
            var ar = Reader{ .buf = atv.content };
            const oid_t = try ar.next();
            const oid_content = try parseOidTlv(oid_t);
            const val_t = try ar.next();
            try ar.expectEnd();
            if (std.mem.eql(u8, oid_content, &oid_common_name)) {
                if (val_t.class == .universal and !val_t.constructed) {
                    switch (val_t.tag) {
                        12, 19, 20, 22 => cn_out.* = val_t.content, // UTF8/Printable/T61/IA5
                        else => {},
                    }
                }
            }
        }
        if (rdn_entries == 0) return error.MalformedDer;
    }
}

fn parseBitStringContent(t: Tlv, max_bits: usize) DerError!struct { bits: []const u8, unused: u3 } {
    try expectUniversal(t, 3, false);
    if (t.content.len < 1) return error.MalformedDer;
    const unused = t.content[0];
    if (unused > 7) return error.MalformedDer;
    const data = t.content[1..];
    if (data.len == 0) {
        if (unused != 0) return error.MalformedDer;
    } else {
        if (unused > 0) {
            const mask: u8 = (@as(u8, 1) << @as(u3, @intCast(unused))) - 1;
            if ((data[data.len - 1] & mask) != 0) return error.MalformedDer;
        }
    }
    const total_bits = data.len * 8 - unused;
    if (total_bits > max_bits) return error.MalformedDer;
    return .{ .bits = data, .unused = @intCast(unused) };
}

fn parseBasicConstraints(value: []const u8, cert: *Cert) DerError!void {
    const outer = try parseTop(value);
    try expectUniversal(outer, 16, true);
    var r = Reader{ .buf = outer.content };
    cert.has_basic_constraints = true;
    if (!r.atEnd()) {
        const first = try r.next();
        if (first.class == .universal and first.tag == 1 and !first.constructed) {
            cert.is_ca = try parseBoolMinimal(first.content);
        } else if (first.class == .universal and first.tag == 2 and !first.constructed) {
            // pathLen without cA boolean (tolerated; cA stays false)
            const v = try parseUintMinimal(first.content, 32);
            cert.path_len = @intCast(v);
        } else {
            return error.MalformedDer;
        }
    }
    if (!r.atEnd()) {
        const second = try r.next();
        if (second.class == .universal and second.tag == 2 and !second.constructed) {
            if (cert.path_len != null) return error.MalformedDer;
            const v = try parseUintMinimal(second.content, 32);
            cert.path_len = @intCast(v);
        } else {
            return error.MalformedDer;
        }
    }
    try r.expectEnd();
}

fn parseKeyUsage(value: []const u8, cert: *Cert) DerError!void {
    const outer = try parseTop(value);
    const bs = try parseBitStringContent(outer, 9);
    const total_bits = bs.bits.len * 8 - @as(usize, bs.unused);
    if (total_bits == 0) return error.MalformedDer;
    cert.ku_present = true;
    cert.ku_bits = 0;
    var bit: usize = 0;
    while (bit < total_bits) : (bit += 1) {
        const byte = bs.bits[bit / 8];
        const mask: u8 = @as(u8, 0x80) >> @intCast(bit % 8);
        if ((byte & mask) != 0) cert.ku_bits |= @as(u16, 1) << @intCast(bit);
    }
}

fn parseEku(value: []const u8, cert: *Cert) DerError!void {
    const outer = try parseTop(value);
    try expectUniversal(outer, 16, true);
    var r = Reader{ .buf = outer.content };
    var count: usize = 0;
    while (!r.atEnd()) {
        const t = try r.next();
        _ = try parseOidTlv(t);
        count += 1;
        if (count > max_sequence_entries) return error.MalformedDer;
    }
    if (count == 0) return error.MalformedDer; // Empty EKU extension rejected (webpki parity)
    cert.eku_present = true;
    cert.eku_content = outer.content;
}

fn parseSan(value: []const u8, cert: *Cert) DerError!void {
    const outer = try parseTop(value);
    try expectUniversal(outer, 16, true);
    var r = Reader{ .buf = outer.content };
    var count: usize = 0;
    while (!r.atEnd()) {
        const gn = try r.next();
        if (gn.class != .context_specific) return error.MalformedDer;
        const ok = switch (gn.tag) {
            0, 3, 4, 5 => gn.constructed,
            1, 2, 6, 7, 8 => !gn.constructed,
            else => false,
        };
        if (!ok) return error.MalformedDer;
        if (gn.tag == 4) {
            // directoryName [4] EXPLICIT Name: a complete Name SEQUENCE TLV
            var nr = Reader{ .buf = gn.content };
            const nm = try nr.next();
            try nr.expectEnd();
            try expectUniversal(nm, 16, true);
            var cn: ?[]const u8 = null;
            try validateName(nm.content, &cn);
        }
        count += 1;
        if (count > max_sequence_entries) return error.MalformedDer;
    }
    cert.san_present = true;
    cert.san_content = outer.content;
}

fn parseNameConstraints(value: []const u8, cert: *Cert) DerError!void {
    const outer = try parseTop(value);
    try expectUniversal(outer, 16, true);
    var r = Reader{ .buf = outer.content };
    var permitted: ?[]const u8 = null;
    var excluded: ?[]const u8 = null;
    var elems: usize = 0;
    while (!r.atEnd()) {
        const t = try r.next();
        if (t.class != .context_specific or !t.constructed) return error.MalformedDer;
        if (t.tag != 0 and t.tag != 1) return error.MalformedDer;
        if (t.tag == 0) {
            if (permitted != null) return error.MalformedDer;
            try validateGeneralSubtrees(t.content);
            permitted = t.content;
        } else {
            if (excluded != null) return error.MalformedDer;
            try validateGeneralSubtrees(t.content);
            excluded = t.content;
        }
        elems += 1;
    }
    if (elems == 0) return error.MalformedDer;
    cert.nc_present = true;
    cert.nc_permitted = permitted;
    cert.nc_excluded = excluded;
}

fn validateGeneralNameForm(gn: Tlv) DerError!void {
    if (gn.class != .context_specific) return error.MalformedDer;
    const ok = switch (gn.tag) {
        0, 3, 4, 5 => gn.constructed,
        1, 2, 6, 7, 8 => !gn.constructed,
        else => false,
    };
    if (!ok) return error.MalformedDer;
    if (gn.tag == 4) {
        var nr = Reader{ .buf = gn.content };
        const nm = try nr.next();
        try nr.expectEnd();
        try expectUniversal(nm, 16, true);
        var cn: ?[]const u8 = null;
        try validateName(nm.content, &cn);
    }
    if (gn.tag == 8) {
        // registeredID is an OID body
        try validateOidContent(gn.content);
    }
}

fn validateGeneralSubtrees(content: []const u8) DerError!void {
    var r = Reader{ .buf = content };
    var count: usize = 0;
    while (!r.atEnd()) {
        const subtree = try r.next();
        try expectUniversal(subtree, 16, true);
        var sr = Reader{ .buf = subtree.content };
        const base = try sr.next();
        try validateGeneralNameForm(base);
        // RFC 5280: minimum MUST be zero and maximum MUST be absent; DER also
        // forbids encoding DEFAULT values, so any trailing element fails closed.
        if (!sr.atEnd()) return error.MalformedDer;
        count += 1;
        if (count > max_sequence_entries) return error.MalformedDer;
    }
    if (count == 0) return error.MalformedDer;
}

fn parseSki(value: []const u8, cert: *Cert) DerError!void {
    const outer = try parseTop(value);
    try expectUniversal(outer, 4, false);
    cert.ski = outer.content;
}

fn parseAki(value: []const u8, cert: *Cert) DerError!void {
    const outer = try parseTop(value);
    try expectUniversal(outer, 16, true);
    var r = Reader{ .buf = outer.content };
    var last_tag: u32 = 0;
    var have_any = false;
    while (!r.atEnd()) {
        const t = try r.next();
        if (t.class != .context_specific) return error.MalformedDer;
        if (t.tag > 2) return error.MalformedDer;
        if (have_any and t.tag <= last_tag) return error.MalformedDer;
        last_tag = t.tag;
        have_any = true;
        switch (t.tag) {
            0 => {
                if (t.constructed) return error.MalformedDer;
                cert.aki_key_id = t.content;
            },
            1 => {
                if (!t.constructed) return error.MalformedDer;
                // authorityCertIssuer: GeneralNames (sequence of GeneralName bodies)
                var gr = Reader{ .buf = t.content };
                var c: usize = 0;
                while (!gr.atEnd()) : (c += 1) {
                    if (c >= max_sequence_entries) return error.MalformedDer;
                    try validateGeneralNameForm(try gr.next());
                }
            },
            2 => {
                if (t.constructed) return error.MalformedDer;
                _ = try parseUintMinimal(t.content, 64);
            },
            else => return error.MalformedDer,
        }
    }
}

fn parseCertificateInner(der: []const u8) ValidationError!Cert {
    var cert: Cert = .{ .der = der };
    const outer = try parseTop(der);
    try expectUniversal(outer, 16, true);
    var or_ = Reader{ .buf = outer.content };
    const tbs = try or_.next();
    try expectUniversal(tbs, 16, true);
    const sig_alg = try or_.next();
    try expectUniversal(sig_alg, 16, true);
    const sig_alg_oid = try validateAlgorithmIdentifier(sig_alg.content);
    const sig_val = try or_.next();
    _ = try parseBitStringContent(sig_val, 64 * 1024);
    try or_.expectEnd();

    var r = Reader{ .buf = tbs.content };
    var version: u64 = 0;
    var first = try r.next();
    if (first.class == .context_specific and first.constructed and first.tag == 0) {
        var vr = Reader{ .buf = first.content };
        const vt = try vr.next();
        try vr.expectEnd();
        try expectUniversal(vt, 2, false);
        version = try parseUintMinimal(vt.content, 2);
        first = try r.next();
    }
    // serialNumber: RFC 5280 caps the value at 20 octets (21 with the DER sign byte)
    try expectUniversal(first, 2, false);
    try validateIntegerMinimal(first.content, 21);
    // signature
    const tbs_sig_alg = try r.next();
    try expectUniversal(tbs_sig_alg, 16, true);
    const tbs_sig_oid = try validateAlgorithmIdentifier(tbs_sig_alg.content);
    if (!std.mem.eql(u8, tbs_sig_oid, sig_alg_oid)) return error.MalformedDer;
    cert.sig_alg_oid = sig_alg_oid;
    // issuer
    const issuer = try r.next();
    try expectUniversal(issuer, 16, true);
    var issuer_cn_dummy: ?[]const u8 = null;
    try validateName(issuer.content, &issuer_cn_dummy);
    cert.issuer_der = issuer.raw;
    // validity
    const validity = try r.next();
    try expectUniversal(validity, 16, true);
    var vr2 = Reader{ .buf = validity.content };
    const nb = try vr2.next();
    const na = try vr2.next();
    try vr2.expectEnd();
    cert.not_before = try parseTime(nb);
    cert.not_after = try parseTime(na);
    // subject
    const subject = try r.next();
    try expectUniversal(subject, 16, true);
    try validateName(subject.content, &cert.cn);
    cert.subject_der = subject.raw;
    // subjectPublicKeyInfo
    const spki = try r.next();
    try expectUniversal(spki, 16, true);
    var sr = Reader{ .buf = spki.content };
    const pk_alg = try sr.next();
    try expectUniversal(pk_alg, 16, true);
    _ = try validateAlgorithmIdentifier(pk_alg.content);
    const pk = try sr.next();
    try sr.expectEnd();
    const pk_bs = try parseBitStringContent(pk, 64 * 1024);
    if (pk_bs.bits.len == 0) return error.MalformedDer;
    cert.spki_der = spki.raw;

    // optional unique IDs and extensions in strict order
    var last_opt: u32 = 0;
    while (!r.atEnd()) {
        const t = try r.next();
        if (t.class != .context_specific) return error.MalformedDer;
        if (t.tag <= last_opt or t.tag < 1 or t.tag > 3) return error.MalformedDer;
        last_opt = t.tag;
        switch (t.tag) {
            1, 2 => {
                if (t.constructed) return error.MalformedDer; // IMPLICIT BIT STRING primitive
                _ = try parseBitStringContent(.{
                    .class = .universal,
                    .constructed = false,
                    .tag = 3,
                    .content = t.content,
                    .raw = t.raw,
                }, 64 * 1024);
            },
            3 => {
                if (!t.constructed) return error.MalformedDer;
                if (version != 2) return error.MalformedDer; // extensions only in v3
                var er = Reader{ .buf = t.content };
                const exts_seq = try er.next();
                try er.expectEnd();
                try expectUniversal(exts_seq, 16, true);
                try parseExtensions(exts_seq.content, &cert);
            },
            else => return error.MalformedDer,
        }
    }
    return cert;
}

fn parseExtensions(content: []const u8, cert: *Cert) ValidationError!void {
    var r = Reader{ .buf = content };
    var seen: [max_extensions][]const u8 = undefined;
    var seen_len: usize = 0;
    while (!r.atEnd()) {
        if (seen_len >= max_extensions) return error.MalformedExtension;
        const ext_t = try r.next();
        try expectUniversal(ext_t, 16, true);
        var er = Reader{ .buf = ext_t.content };
        const oid_t = try er.next();
        const oid_content = try parseOidTlv(oid_t);
        // duplicate OID?
        for (seen[0..seen_len]) |prev| {
            if (std.mem.eql(u8, prev, oid_content)) return error.DuplicateExtension;
        }
        seen[seen_len] = oid_content;
        seen_len += 1;

        var critical = false;
        var next_t = try er.next();
        if (next_t.class == .universal and next_t.tag == 1 and !next_t.constructed) {
            critical = parseBoolMinimal(next_t.content) catch return error.MalformedExtension;
            next_t = try er.next();
        }
        try expectUniversal(next_t, 4, false); // extnValue OCTET STRING
        try er.expectEnd();
        const value = next_t.content;

        const kind = extKind(oid_content);
        switch (kind) {
            .basic_constraints => parseBasicConstraints(value, cert) catch return error.MalformedExtension,
            .key_usage => parseKeyUsage(value, cert) catch return error.MalformedExtension,
            .ext_key_usage => parseEku(value, cert) catch return error.MalformedExtension,
            .subject_alt_name => parseSan(value, cert) catch return error.MalformedExtension,
            .name_constraints => parseNameConstraints(value, cert) catch return error.MalformedExtension,
            .subject_key_identifier => parseSki(value, cert) catch return error.MalformedExtension,
            .authority_key_identifier => parseAki(value, cert) catch return error.MalformedExtension,
            .unknown => {
                if (critical) return error.UnsupportedCriticalExtension;
            },
        }
    }
}

pub fn parseCert(der: []const u8) ValidationError!Cert {
    return parseCertificateInner(der) catch |err| return switch (err) {
        error.TrailingData => error.TrailingData,
        error.MalformedDer, error.NonMinimalLength, error.Truncated, error.Overflow => error.MalformedDer,
        else => err,
    };
}

// ============================================================================
// EKU helpers
// ============================================================================
fn ekuIterHas(content: []const u8, target: []const u8) bool {
    var r = Reader{ .buf = content };
    while (!r.atEnd()) {
        const t = r.next() catch return false;
        if (t.class == .universal and t.tag == 6 and !t.constructed) {
            if (std.mem.eql(u8, t.content, target)) return true;
        }
    }
    return false;
}

fn roleOid(role: Role) []const u8 {
    return switch (role) {
        .server_auth => &server_auth_oid,
        .client_auth => &client_auth_oid,
    };
}

fn checkEku(cert: Cert, role: Role) bool {
    if (!cert.eku_present) return true;
    return ekuIterHas(cert.eku_content, roleOid(role));
}

// ============================================================================
// Name-constraint matching (webpki-equivalent)
// ============================================================================
const GnKind = enum { dns, ip, dir, unsupported };

const GeneralName = struct {
    kind: GnKind,
    value: []const u8,
    tag: u32,
};

fn readGeneralName(t: Tlv) ValidationError!GeneralName {
    if (t.class != .context_specific) return error.NameConstraintsViolation;
    return switch (t.tag) {
        2 => .{ .kind = .dns, .value = t.content, .tag = 2 },
        7 => .{ .kind = .ip, .value = t.content, .tag = 7 },
        4 => .{ .kind = .dir, .value = t.content, .tag = 4 },
        else => .{ .kind = .unsupported, .value = t.content, .tag = t.tag },
    };
}

fn asciiLower(c: u8) u8 {
    return if (c >= 'A' and c <= 'Z') c + ('a' - 'A') else c;
}

fn validDnsId(id: []const u8, allow_wildcard: bool, allow_leading_dot: bool) bool {
    if (id.len > 253) return false;
    if (id.len == 0) return false;
    var s = id;
    if (s[0] == '.') {
        if (!allow_leading_dot) return false;
        s = s[1..];
        if (s.len == 0) return false;
    }
    if (s[s.len - 1] == '.') return false; // no absolute names
    var label_len: usize = 0;
    var first_label = true;
    var wildcard = false;
    var dot_count: usize = 0;
    for (s, 0..) |c, i| {
        if (c == '.') {
            if (label_len == 0 or label_len > 63) return false;
            label_len = 0;
            first_label = false;
            dot_count += 1;
            continue;
        }
        if (c == '*') {
            // only an entire leftmost label is a wildcard
            if (!allow_wildcard or !first_label) return false;
            if (i + 1 < s.len and s[i + 1] != '.') return false;
            if (i != 0) return false;
            label_len += 1;
            wildcard = true;
            continue;
        }
        const ok = (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
            (c >= '0' and c <= '9') or c == '-' or c == '_';
        if (!ok) return false;
        label_len += 1;
        if (label_len > 63) return false;
    }
    if (label_len == 0 or label_len > 63) return false;
    // TLS audit F-16 (RFC 6125 §6.4.3, as rustls-webpki): a wildcard must leave
    // at least two labels after it — never a bare `*`, never a top-level
    // wildcard such as `*.com`. Only presented (certificate) names pass
    // `allow_wildcard = true`; constraint and reference names are unchanged.
    if (wildcard and dot_count < 2) return false;
    return true;
}

/// Presented dNSName vs a constraint base (dNSName). `permitted` selects
/// webpki's wildcard semantics for permitted subtrees.
fn dnsPresentedMatchesConstraint(presented_raw: []const u8, constraint_raw: []const u8, permitted: bool) ValidationError!bool {
    if (!validDnsId(presented_raw, true, false)) return error.NameConstraintsViolation;
    if (constraint_raw.len != 0 and !validDnsId(constraint_raw, false, true)) return error.NameConstraintsViolation;

    var p = presented_raw;
    var c = constraint_raw;

    if (c.len == 0) {
        // An empty constraint matches everything.
        return true;
    }
    if (p.len > c.len) {
        const start = p.len - c.len;
        if (c[0] == '.') {
            p = p[start..];
        } else {
            if (start == 0 or p[start - 1] != '.') return false;
            p = p[start..];
        }
    }
    if (p.len > 0 and p[0] == '*' and !permitted) {
        p = p[1..];
        while (true) {
            if (c.len == 0 or c[0] == '.') break;
            c = c[1..];
        }
    }
    // compare bytewise case-insensitively; exact length must match at the end
    var i: usize = 0;
    while (true) {
        if (i == p.len and i == c.len) return true;
        if (i == p.len or i == c.len) return false;
        if (p[i] == '.' and i == p.len - 1) return false;
        if (asciiLower(p[i]) != asciiLower(c[i])) return false;
        i += 1;
    }
}

/// Reference hostname vs presented dNSName (SAN entry).
fn dnsPresentedMatchesReference(presented_raw: []const u8, reference_raw: []const u8) bool {
    if (!validDnsId(presented_raw, true, false)) return false;
    var reference = reference_raw;
    // A single trailing dot on the reference makes it absolute; relative
    // presented names match absolute references (webpki).
    if (reference.len > 0 and reference[reference.len - 1] == '.') {
        reference = reference[0 .. reference.len - 1];
    }
    if (!validDnsId(reference, false, false)) return false;
    var p = presented_raw;
    var c = reference;
    if (p.len > 0 and p[0] == '*') {
        p = p[1..];
        while (c.len > 0 and c[0] != '.') c = c[1..];
    }
    var i: usize = 0;
    while (true) {
        if (i == p.len and i == c.len) return true;
        if (i == p.len or i == c.len) return false;
        if (p[i] == '.' and i == p.len - 1) return false;
        if (asciiLower(p[i]) != asciiLower(c[i])) return false;
        i += 1;
    }
}

fn ipPresentedMatchesConstraint(presented: []const u8, constraint: []const u8) ValidationError!bool {
    // RFC 5280 §4.2.1.10: an iPAddress constraint is 8 octets (IPv4 address +
    // mask) or 32 octets (IPv6 address + mask). Any other length is a malformed
    // constraint and stays an error.
    if (constraint.len != 8 and constraint.len != 32) return error.NameConstraintsViolation;
    if (presented.len != 4 and presented.len != 16) return false;
    const addr_len = presented.len;
    // TLS audit F-16: a constraint of the OTHER address family does not match
    // this address. It is neither an error nor skipped: `matchSubtrees` has
    // already marked the constraint relevant, so a permitted IPv6-only subtree
    // refuses an IPv4 name instead of leaving it unconstrained.
    if (constraint.len != addr_len * 2) return false;
    const mask = constraint[addr_len..];
    var i: usize = 0;
    while (i < addr_len) : (i += 1) {
        if ((presented[i] & mask[i]) != (constraint[i] & mask[i])) return false;
    }
    return true;
}

const ConstraintSide = enum { permitted, excluded };

/// Check one presented GeneralName against one subtrees blob. Returns:
///   null  -> no base of the same form present (this presented id is not
///            constrained by that form)
///   Ok(true)  -> matched
///   Ok(false) -> did not match any base of the relevant form
/// Any unsupported constraint form in the blob fails closed.
fn matchSubtrees(presented: GeneralName, subtrees_content: []const u8, side: ConstraintSide) ValidationError!?bool {
    var r = Reader{ .buf = subtrees_content };
    var relevant = false;
    var matched = false;
    while (!r.atEnd()) {
        const subtree = r.next() catch return error.NameConstraintsViolation;
        try expectUniversal(subtree, 16, true);
        var sr = Reader{ .buf = subtree.content };
        const base_t = sr.next() catch return error.NameConstraintsViolation;
        const base = try readGeneralName(base_t);
        if (base.kind == .unsupported) return error.NameConstraintsViolation;
        if (base.kind == .dir) {
            // DirectoryName constraints: fail closed (webpki: permitted never
            // matches, excluded always matches -> any directoryName constraint
            // rejects the path).
            return error.NameConstraintsViolation;
        }
        switch (presented.kind) {
            .dir => {
                // DNS/IP/URI constraints do not match a DirectoryName subject.
                continue;
            },
            .dns => {
                if (base.kind != .dns) continue;
                relevant = true;
                const m = try dnsPresentedMatchesConstraint(presented.value, base.value, side == .permitted);
                if (m) matched = true;
            },
            .ip => {
                if (base.kind != .ip) continue;
                relevant = true;
                const m = try ipPresentedMatchesConstraint(presented.value, base.value);
                if (m) matched = true;
            },
            .unsupported => {
                // An unsupported presented SAN form only matches a constraint of
                // the same form; if a constraint uses it, fail closed.
                return error.NameConstraintsViolation;
            },
        }
    }
    if (!relevant) return null;
    return matched;
}

fn checkNameConstraintsForCert(constrained: Cert, presented: Cert) ValidationError!void {
    // 1. Subject name as a DirectoryName presented identifier.
    if (constrained.nc_permitted) |p| {
        _ = try matchSubtrees(.{ .kind = .dir, .value = presented.subject_der, .tag = 4 }, p, .permitted);
    }
    if (constrained.nc_excluded) |e| {
        _ = try matchSubtrees(.{ .kind = .dir, .value = presented.subject_der, .tag = 4 }, e, .excluded);
    }
    // 2. Every SAN entry.
    if (!presented.san_present) return;
    var r = Reader{ .buf = presented.san_content };
    var count: usize = 0;
    while (!r.atEnd()) {
        const gn_t = parseTlv(presented.san_content, &r.pos) catch return error.NameConstraintsViolation;
        const gn = try readGeneralName(gn_t);
        count += 1;
        if (count > max_sequence_entries) return error.NameConstraintsViolation;
        if (constrained.nc_permitted) |p| {
            if (try matchSubtrees(gn, p, .permitted)) |matched| {
                if (!matched) return error.NameConstraintsViolation;
            }
        }
        if (constrained.nc_excluded) |e| {
            if (try matchSubtrees(gn, e, .excluded)) |matched| {
                if (matched) return error.NameConstraintsViolation;
            }
        }
    }
}

// ============================================================================
// Hostname verification
// ============================================================================
fn parseIpv4(host: []const u8) ?[4]u8 {
    var octets: [4]u8 = undefined;
    var idx: usize = 0;
    var it = std.mem.splitScalar(u8, host, '.');
    while (it.next()) |part| {
        if (idx >= 4) return null;
        if (part.len == 0 or part.len > 3) return null;
        var v: u32 = 0;
        for (part) |c| {
            if (c < '0' or c > '9') return null;
            v = v * 10 + (c - '0');
        }
        if (v > 255) return null;
        octets[idx] = @intCast(v);
        idx += 1;
    }
    if (idx != 4) return null;
    return octets;
}

fn matchIpv4San(octets: [4]u8, san_content: []const u8) bool {
    var r = Reader{ .buf = san_content };
    while (!r.atEnd()) {
        const t = parseTlv(san_content, &r.pos) catch return false;
        if (t.class == .context_specific and t.tag == 7 and !t.constructed) {
            if (t.content.len == 4 and std.mem.eql(u8, t.content, &octets)) return true;
        }
    }
    return false;
}

fn matchIpv6San(bytes: [16]u8, san_content: []const u8) bool {
    var r = Reader{ .buf = san_content };
    while (!r.atEnd()) {
        const t = parseTlv(san_content, &r.pos) catch return false;
        if (t.class == .context_specific and t.tag == 7 and !t.constructed) {
            if (t.content.len == 16 and std.mem.eql(u8, t.content, &bytes)) return true;
        }
    }
    return false;
}

pub fn matchServerName(cert: Cert, expected: []const u8) ValidationError!void {
    return matchServerNameInner(cert, expected);
}

fn matchServerNameInner(cert: Cert, expected: []const u8) ValidationError!void {
    if (expected.len == 0) return error.EmptyServerName;
    // An IPv4/IPv6 literal reference matches iPAddress SANs.
    if (parseIpv4(expected)) |octets| {
        if (!cert.san_present) return error.HostnameMismatch;
        return if (matchIpv4San(octets, cert.san_content)) {} else error.HostnameMismatch;
    }
    if (std.mem.indexOfScalar(u8, expected, ':') != null) {
        const parsed = switch (ip_text.parse(expected, 0) catch return error.HostnameMismatch) {
            .ip6 => |a| a,
            .ip4 => return error.HostnameMismatch,
        };
        if (!cert.san_present) return error.HostnameMismatch;
        return if (matchIpv6San(parsed.bytes, cert.san_content)) {} else error.HostnameMismatch;
    }
    // DNS reference name: only a matching dNSName SAN entry is accepted. The
    // subject common name is never used (rustls-webpki parity; TLS audit F-01:
    // a CN-only leaf bypassed DNS NameConstraints).
    if (!cert.san_present) return error.HostnameMismatch;
    var r = Reader{ .buf = cert.san_content };
    while (!r.atEnd()) {
        const t = parseTlv(cert.san_content, &r.pos) catch return error.HostnameMismatch;
        if (t.class == .context_specific and t.tag == 2 and !t.constructed) {
            if (dnsPresentedMatchesReference(t.content, expected)) return;
        }
    }
    return error.HostnameMismatch;
}

// ============================================================================
// Signature verification (after strict parse)
// ============================================================================
// Certificate signature-algorithm allow-list (rustls-webpki 0.103
// `ALL_VERIFICATION_ALGS` restricted to what std.crypto.Certificate.Parsed.verify
// can verify: RSA PKCS#1 v1.5 SHA-256/384/512, ECDSA SHA-256/384/512, Ed25519).
// std ALSO accepts SHA-1-RSA, SHA-224-RSA and ECDSA-SHA224; rustls-webpki
// rejects them, so the validator rejects them by signature-algorithm OID
// before delegating to std. MD2/MD5 were already unsupported in std.
const sig_alg_sha256_rsa = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B };
const sig_alg_sha384_rsa = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C };
const sig_alg_sha512_rsa = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D };
const sig_alg_ecdsa_sha256 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
const sig_alg_ecdsa_sha384 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03 };
const sig_alg_ecdsa_sha512 = [_]u8{ 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04 };
const sig_alg_ed25519 = [_]u8{ 0x2B, 0x65, 0x70 };

fn signatureAlgorithmAllowed(oid_content: []const u8) bool {
    return std.mem.eql(u8, oid_content, &sig_alg_sha256_rsa) or
        std.mem.eql(u8, oid_content, &sig_alg_sha384_rsa) or
        std.mem.eql(u8, oid_content, &sig_alg_sha512_rsa) or
        std.mem.eql(u8, oid_content, &sig_alg_ecdsa_sha256) or
        std.mem.eql(u8, oid_content, &sig_alg_ecdsa_sha384) or
        std.mem.eql(u8, oid_content, &sig_alg_ecdsa_sha512) or
        std.mem.eql(u8, oid_content, &sig_alg_ed25519);
}

fn stdVerify(child: *const Cert, issuer_der: []const u8, now_sec: i64) ValidationError!void {
    if (!signatureAlgorithmAllowed(child.sig_alg_oid)) return error.SignatureAlgorithmUnsupported;
    const child_parsed = (Certificate{ .buffer = child.der, .index = 0 }).parse() catch return error.SignatureInvalid;
    const issuer_parsed = (Certificate{ .buffer = issuer_der, .index = 0 }).parse() catch return error.SignatureAlgorithmUnsupported;
    child_parsed.verify(issuer_parsed, now_sec) catch |err| switch (err) {
        error.CertificateIssuerMismatch => return error.IssuerMismatch,
        error.CertificateNotYetValid => return error.NotYetValid,
        error.CertificateExpired => return error.Expired,
        error.CertificateSignatureAlgorithmUnsupported,
        error.CertificateSignatureAlgorithmMismatch,
        error.CertificateSignatureUnsupportedBitCount,
        error.CertificateSignatureNamedCurveUnsupported,
        => return error.SignatureAlgorithmUnsupported,
        error.CertificateSignatureInvalid,
        error.CertificateSignatureInvalidLength,
        error.CertificatePublicKeyInvalid,
        error.CertificateFieldHasInvalidLength,
        error.CertificateFieldHasWrongDataType,
        => return error.SignatureInvalid,
    };
}

// ============================================================================
// Anchor iteration
// ============================================================================
const AnchorCursor = struct {
    set: AnchorSet,
    pos: usize = 0,
    index: usize = 0,

    fn next(self: *AnchorCursor) ValidationError!?[]const u8 {
        switch (self.set) {
            .list => |l| {
                if (self.index >= l.len) return null;
                const v = l[self.index];
                self.index += 1;
                return v;
            },
            .bundle_der => |bytes| {
                if (self.pos >= bytes.len) return null;
                var p = self.pos;
                const tlv_ = parseTlv(bytes, &p) catch return error.MalformedAnchor;
                if (!tlv_.isUniversal(16, true)) return error.MalformedAnchor;
                self.pos = p;
                self.index += 1;
                return tlv_.raw;
            },
        }
    }
};

fn candidateAnchorSubject(cert: *const Cert, issuer_der: []const u8) bool {
    return std.mem.eql(u8, cert.subject_der, issuer_der);
}

// ============================================================================
// Path validation
// ============================================================================
fn checkIssuerPolicy(
    cert: Cert,
    presented: []const Cert,
    below_end: usize,
    role: Role,
) ValidationError!void {
    if (!cert.has_basic_constraints or !cert.is_ca) return error.NotACa;
    if (cert.ku_present and !cert.hasKuBit(5)) return error.MissingKeyCertSign;
    if (!checkEku(cert, role)) return error.IssuerMissingEku;
    if (cert.path_len) |limit| {
        var count: usize = 0;
        // Presented certs below this issuer: indices [1, below_end) are
        // non-leaf issuers; the leaf (index 0) never counts; self-issued
        // intermediates do not count.
        var k: usize = 1;
        while (k < below_end) : (k += 1) {
            if (!presented[k].isSelfIssued()) count += 1;
        }
        if (count > limit) return error.PathLenExceeded;
    }
    // Name constraints over every cert below this issuer.
    if (cert.nc_present) {
        var k: usize = 0;
        while (k < below_end) : (k += 1) {
            try checkNameConstraintsForCert(cert, presented[k]);
        }
    }
}

pub fn validate(chain_raw: []const []const u8, opts: Options) ValidationError!Result {
    const n = chain_raw.len;
    if (n == 0) return error.EmptyChain;
    if (n > max_chain_depth) return error.ChainTooLong;

    var certs: [max_chain_depth]Cert = undefined;
    for (chain_raw, 0..) |der, i| {
        certs[i] = try parseCert(der);
    }
    const presented = certs[0..n];

    const bypass: Bypass = if (comptime builtin.is_test) (opts.bypass orelse Bypass{}) else .{};
    const skip_links = bypass.skip_chain;
    const skip_trust = bypass.skip_trust;

    // Duplicates / cycles among presented certificates.
    for (0..n) |i| {
        for (i + 1..n) |j| {
            if (std.mem.eql(u8, chain_raw[i], chain_raw[j])) return error.DuplicateCertificate;
            if (std.mem.eql(u8, presented[i].subject_der, presented[j].subject_der) and
                std.mem.eql(u8, presented[i].spki_der, presented[j].spki_der))
                return error.DuplicateCertificate;
        }
    }

    // Ordered presented path (unless the test-only skip_chain hook is set).
    if (!skip_links) {
        for (0..n - 1) |i| {
            if (!std.mem.eql(u8, presented[i].issuer_der, presented[i + 1].subject_der)) return error.IssuerMismatch;
        }
    }

    // Validity of EVERY presented certificate, including the top presented cert
    // even when it is also a configured trust anchor.
    for (presented) |cert| {
        if (cert.not_before > cert.not_after) return error.InvalidValidity;
        if (opts.now_sec < cert.not_before) return error.NotYetValid;
        if (opts.now_sec > cert.not_after) return error.Expired;
    }

    // Leaf policy.
    const leaf = presented[0];
    if (leaf.is_ca) return error.LeafIsCa;
    if (leaf.ku_present and !leaf.hasKuBit(0)) return error.LeafMissingDigitalSignature;
    if (!checkEku(leaf, opts.role)) return error.LeafMissingEku;
    if (opts.role == .server_auth and !bypass.skip_hostname) {
        // `server_auth` always names the expected server identity. A null or
        // empty name is an error, never a silent hostname skip. (An RPK-pinned
        // peer never reaches the shared validator: the RPK path returns before
        // path validation in zigtls and the package.)
        const expected = opts.server_name orelse return error.EmptyServerName;
        if (expected.len == 0) return error.EmptyServerName;
        try matchServerNameInner(leaf, expected);
    }

    // Link signatures between presented certificates.
    if (!skip_links) {
        for (0..n - 1) |i| {
            try stdVerify(&presented[i], presented[i + 1].der, opts.now_sec);
        }
    }

    // Presented issuers: indices 1..n-1 are issuers (non-anchor).
    var idx: usize = 1;
    while (idx < n) : (idx += 1) {
        try checkIssuerPolicy(presented[idx], presented, idx, opts.role);
    }

    if (skip_trust) {
        return .{
            .anchor_der = &.{},
            .anchor_index = 0,
            .presented_len = n,
            .path_depth = n - 1,
        };
    }

    // Terminate at ONE configured anchor. Candidates must share the top
    // presented certificate's issuer name. A malformed, expired or otherwise
    // non-viable anchor candidate that is NOT the anchor the path terminates
    // in is SKIPPED (it must not poison the set); validation still fails
    // closed when no viable anchor remains.
    const top = presented[n - 1];
    var cursor = AnchorCursor{ .set = opts.anchors };
    const Candidate = struct { index: usize, raw: []const u8, cert: Cert };
    var candidates: [16]Candidate = undefined;
    var candidate_count: usize = 0;
    var anchor_index: usize = 0;
    var saw_malformed = false;
    var subject_failure: ?ValidationError = null;
    while (true) {
        const maybe_raw = cursor.next() catch |err| switch (err) {
            // A malformed TLV in the concatenated bundle cannot be
            // resynchronised; record it and stop scanning this source.
            error.MalformedAnchor => {
                saw_malformed = true;
                break;
            },
            else => return err,
        };
        const raw = maybe_raw orelse break;
        const this_index = anchor_index;
        anchor_index += 1;
        const acert = parseCertificateInner(raw) catch {
            saw_malformed = true;
            continue;
        };
        if (!candidateAnchorSubject(&acert, top.issuer_der)) continue;
        const invalid_reason: ?ValidationError = blk: {
            if (acert.not_before > acert.not_after) break :blk error.InvalidValidity;
            if (opts.now_sec < acert.not_before) break :blk error.NotYetValid;
            if (opts.now_sec > acert.not_after) break :blk error.Expired;
            if (!checkEku(acert, opts.role)) break :blk error.IssuerMissingEku;
            break :blk null;
        };
        if (invalid_reason) |why| {
            if (subject_failure == null) subject_failure = why;
            continue;
        }
        if (candidate_count >= candidates.len) return error.AmbiguousPath;
        candidates[candidate_count] = .{ .index = this_index, .raw = raw, .cert = acert };
        candidate_count += 1;
    }
    if (candidate_count == 0) {
        // No viable subject-matching anchor: fail closed with the most
        // specific recorded cause.
        if (subject_failure) |why| return why;
        if (saw_malformed) return error.MalformedAnchor;
        return error.UnknownIssuer;
    }

    var chosen: ?Candidate = null;
    var chosen_verified = false;
    var last_failure: ?ValidationError = null;
    for (candidates[0..candidate_count]) |cand| {
        // Verify the top presented cert's signature with this anchor's key.
        stdVerify(&top, cand.raw, opts.now_sec) catch |err| switch (err) {
            error.SignatureInvalid, error.SignatureAlgorithmUnsupported, error.IssuerMismatch => {
                last_failure = err;
                continue;
            },
            else => return err,
        };
        if (!chosen_verified) {
            chosen = cand;
            chosen_verified = true;
        } else {
            // Multiple viable anchors: equivalent iff identical SPKI;
            // distinct SPKIs for the same path are ambiguous -> fail closed.
            const prev = chosen.?;
            if (!std.mem.eql(u8, prev.cert.spki_der, cand.cert.spki_der)) return error.AmbiguousPath;
        }
    }
    if (!chosen_verified) return last_failure orelse error.UnknownIssuer;
    const anchor = chosen.?;

    // Anchor name constraints apply over every presented certificate below it.
    if (anchor.cert.nc_present) {
        for (presented) |pc| {
            try checkNameConstraintsForCert(anchor.cert, pc);
        }
    }
    // Anchor must not be the end-entity itself with cA=true - already caught by
    // LeafIsCa; no separate leaf==anchor exemption exists.

    return .{
        .anchor_der = anchor.raw,
        .anchor_index = anchor.index,
        .presented_len = n,
        .path_depth = n - 1,
    };
}

// ============================================================================
// Tests
// ============================================================================
const testing = std.testing;
const test_clock: i64 = 1797681600; // 2026-12-19T12:00:00Z
const corpus_dir = "relay-testdata/x509-corpus";

const Case = struct {
    chain: []const []const u8,
    anchors: []const []const u8,
    host: ?[]const u8 = "localhost",
    role: Role = .server_auth,
    expect_err: ?ValidationError = null,
    bypass: ?Bypass = null,
    now: i64 = test_clock,
};

fn runCase(c: Case) !void {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;

    var chain_buf: [16][]u8 = undefined;
    for (c.chain, 0..) |name, i| {
        const path = try std.fmt.allocPrint(a, corpus_dir ++ "/{s}.der", .{name});
        chain_buf[i] = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(256 * 1024));
    }
    var chain: [16][]const u8 = undefined;
    for (0..c.chain.len) |i| chain[i] = chain_buf[i];

    var anchor_buf: [16][]u8 = undefined;
    var anchors: [16][]const u8 = undefined;
    for (c.anchors, 0..) |name, i| {
        const path = try std.fmt.allocPrint(a, corpus_dir ++ "/{s}.der", .{name});
        anchor_buf[i] = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(256 * 1024));
        anchors[i] = anchor_buf[i];
    }

    const opts: Options = .{
        .role = c.role,
        .server_name = if (c.role == .server_auth) c.host else null,
        .now_sec = c.now,
        .anchors = .{ .list = anchors[0..c.anchors.len] },
        .bypass = c.bypass,
    };
    const res = validate(chain[0..c.chain.len], opts);
    if (c.expect_err) |want| {
        if (res) |_| {
            std.debug.print("expected {s} but accepted chain\n", .{@errorName(want)});
            return error.TestExpectedRejection;
        } else |got| {
            if (got != want) {
                std.debug.print("expected {s}, got {s}\n", .{ @errorName(want), @errorName(got) });
                return error.TestUnexpectedError;
            }
        }
    } else {
        if (res) |_| {} else |got| {
            std.debug.print("expected accept, got {s}\n", .{@errorName(got)});
            return error.TestUnexpectedError;
        }
    }
}

fn expectAccepts(chain: []const []const u8, anchors: []const []const u8, host: ?[]const u8) !void {
    try runCase(.{ .chain = chain, .anchors = anchors, .host = host });
}

fn expectRejects(chain: []const []const u8, anchors: []const []const u8, host: ?[]const u8, want: ValidationError) !void {
    try runCase(.{ .chain = chain, .anchors = anchors, .host = host, .expect_err = want });
}

// ---- positive chains ------------------------------------------------------
test "x509: direct root-issued leaf accepts" {
    try expectAccepts(&.{ "leaf_direct", "root" }, &.{"root"}, "localhost");
    try expectAccepts(&.{ "leaf_direct" }, &.{"root"}, "localhost");
}

test "x509: three-level CA chain accepts" {
    try expectAccepts(&.{ "leaf_3lvl", "int2", "int1" }, &.{"root"}, "localhost");
    try expectAccepts(&.{ "leaf_3lvl", "int2", "int1", "root" }, &.{"root"}, "localhost");
}

test "x509: pinned self-signed CA:FALSE leaf anchor accepts" {
    try expectAccepts(&.{ "self_signed_leaf" }, &.{"self_signed_leaf"}, "localhost");
    // Same subject, different key: the pinned anchor's signature check fails.
    try expectRejects(&.{ "self_signed_other" }, &.{"self_signed_leaf"}, "localhost", error.SignatureInvalid);
}

test "x509: duplicate equivalent anchors accepted" {
    try expectAccepts(&.{ "leaf_direct" }, &.{ "root", "root" }, "localhost");
}

test "x509: IP literal matches iPAddress SAN" {
    try expectAccepts(&.{ "leaf_direct" }, &.{"root"}, "127.0.0.1");
    try expectAccepts(&.{ "ip_leaf" }, &.{"root"}, "127.0.0.1");
    try expectRejects(&.{ "ip_leaf" }, &.{"root"}, "localhost", error.HostnameMismatch);
    try expectRejects(&.{ "leaf_direct" }, &.{"root"}, "127.0.0.2", error.HostnameMismatch);
}

// ---- the exact attack chains ----------------------------------------------
test "x509: attack [forged leaf, legitimate CA:FALSE leaf] rejected" {
    try expectRejects(&.{ "forged", "legit" }, &.{"root"}, "victim.example", error.NotACa);
    try runCase(.{ .chain = &.{ "forged", "legit" }, .anchors = &.{"root"}, .host = "victim.example", .expect_err = error.NotACa });
}

test "x509: attack [forged leaf, legitimate CA:FALSE leaf, intermediate] rejected" {
    try expectRejects(&.{ "forged", "legit", "int1" }, &.{"root"}, "victim.example", error.NotACa);
}

test "x509: forged leaf alone without the CA:FALSE bearer is untrusted" {
    try expectRejects(&.{ "forged" }, &.{"root"}, "victim.example", error.UnknownIssuer);
}

test "x509: attacker precondition - legit leaf satisfies positive control against int1" {
    try expectAccepts(&.{ "legit", "int1" }, &.{"root"}, "legit.example");
}

// ---- basicConstraints / keyUsage ------------------------------------------
test "x509: issuer without basicConstraints rejected" {
    try expectRejects(&.{ "leaf_under_unauth", "unauth_ca" }, &.{"root"}, "localhost", error.NotACa);
}

test "x509: issuer with CA:FALSE rejected" {
    // The CA:FALSE bearer (legit) is wired to a trusted root via int1; the
    // chain reaches the anchor but the CA:FALSE issuer is not authorized.
    try expectRejects(&.{ "forged", "legit", "int1" }, &.{"root"}, "victim.example", error.NotACa);
}

test "x509: CA keyUsage lacking keyCertSign rejected" {
    try expectRejects(&.{ "leaf_under_kubad", "ca_ku_nokcs" }, &.{"root"}, "localhost", error.MissingKeyCertSign);
}

test "x509: leaf CA:TRUE rejected without exemption (even against its own anchor)" {
    try expectRejects(&.{ "ca_true_leaf" }, &.{"root"}, "localhost", error.LeafIsCa);
    // root presented as leaf: CA:TRUE rejected too
    try expectRejects(&.{ "root" }, &.{"root"}, "localhost", error.LeafIsCa);
}

test "x509: leaf keyUsage present without digitalSignature rejected; absent accepted" {
    try expectRejects(&.{ "leaf_noku_ds" }, &.{"root"}, "localhost", error.LeafMissingDigitalSignature);
    try expectAccepts(&.{ "leaf_no_ku" }, &.{"root"}, "localhost");
}

// ---- EKU ------------------------------------------------------------------
test "x509: leaf EKU rules" {
    try expectRejects(&.{ "leaf_eku_client" }, &.{"root"}, "localhost", error.LeafMissingEku);
    try expectRejects(&.{ "leaf_eku_any" }, &.{"root"}, "localhost", error.LeafMissingEku);
    try expectAccepts(&.{ "leaf_eku_server_any" }, &.{"root"}, "localhost");
    try expectAccepts(&.{ "leaf_eku_both" }, &.{"root"}, "localhost");
    try expectAccepts(&.{ "leaf_no_eku" }, &.{"root"}, "localhost");
}

test "x509: client_auth role requires clientAuth EKU" {
    try runCase(.{ .chain = &.{"leaf_eku_client_only"}, .anchors = &.{"root"}, .role = .client_auth, .expect_err = null });
    try runCase(.{ .chain = &.{"leaf_eku_both"}, .anchors = &.{"root"}, .role = .client_auth, .expect_err = null });
    try runCase(.{ .chain = &.{"leaf_eku_server_any"}, .anchors = &.{"root"}, .role = .client_auth, .expect_err = error.LeafMissingEku });
    try runCase(.{ .chain = &.{"leaf_eku_any"}, .anchors = &.{"root"}, .role = .client_auth, .expect_err = error.LeafMissingEku });
    // server-role validation of a clientAuth-only leaf
    try expectRejects(&.{ "leaf_eku_client_only" }, &.{"root"}, null, error.LeafMissingEku);
}

test "x509: issuer EKU rules" {
    try expectRejects(&.{ "leaf_under_eku_client", "int_eku_client" }, &.{"root"}, "localhost", error.IssuerMissingEku);
    try expectRejects(&.{ "leaf_under_eku_any", "int_eku_any" }, &.{"root"}, "localhost", error.IssuerMissingEku);
}

// ---- pathLen --------------------------------------------------------------
test "x509: pathLen 0 accepts direct leaf and rejects one intermediate; anchors terminate counting" {
    try expectAccepts(&.{ "leaf_direct_p0", "root_p0" }, &.{"root_p0"}, "localhost");
    try expectRejects(&.{ "leaf_under_p0_int", "int_under_p0", "root_p0" }, &.{"root_p0"}, "localhost", error.PathLenExceeded);
}

test "x509: pathLen maximum allowed positive control" {
    try expectAccepts(&.{ "leaf_under_p1", "p1_mid", "root_p1" }, &.{"root_p1"}, "localhost");
    try expectRejects(&.{ "leaf_under_p1_2ints", "int_b_p1", "int_a_p1", "root_p1" }, &.{"root_p1"}, "localhost", error.PathLenExceeded);
}

test "x509: self-issued intermediate excluded from pathLen count" {
    try expectAccepts(&.{ "leaf_under_selfint", "self_issued", "root_p0" }, &.{"root_p0"}, "localhost");
}

// ---- name constraints -----------------------------------------------------
test "x509: permitted DNS subtree" {
    try expectAccepts(&.{ "leaf_nc_perm_ok", "nc_perm" }, &.{"root"}, "api.example.com");
    try expectRejects(&.{ "leaf_nc_perm_bad", "nc_perm" }, &.{"root"}, "evil.other", error.NameConstraintsViolation);
    try expectRejects(&.{ "leaf_nc_perm_2nd_bad", "nc_perm" }, &.{"root"}, "api.example.com", error.NameConstraintsViolation);
}

test "x509: excluded DNS subtree incl. leading dot semantics" {
    try expectRejects(&.{ "leaf_nc_excl_bad", "nc_excl" }, &.{"root"}, "dev.example.com", error.NameConstraintsViolation);
    try expectAccepts(&.{ "leaf_nc_excl_ok", "nc_excl" }, &.{"root"}, "app.example.com");
    try expectAccepts(&.{ "leaf_nc_excl_dot_apex", "nc_dot" }, &.{"root"}, "example.com");
    try expectRejects(&.{ "leaf_nc_excl_dot_sub", "nc_dot" }, &.{"root"}, "sub.example.com", error.NameConstraintsViolation);
}

test "x509: permitted IP subtree" {
    try expectAccepts(&.{ "leaf_nc_ip_ok", "nc_ip" }, &.{"root"}, "127.0.0.1");
    // hostname matches the leaf's DNS SAN; the IP SAN still violates the
    // permitted 127.0.0.0/8 subtree.
    try expectRejects(&.{ "leaf_nc_ip_bad", "nc_ip" }, &.{"root"}, "localhost", error.NameConstraintsViolation);
}

test "x509: unsupported and malformed constraint forms fail closed" {
    try expectRejects(&.{ "leaf_nc_uri", "nc_uri" }, &.{"root"}, "localhost", error.NameConstraintsViolation);
    // A GeneralSubtree carrying minimum=0 is malformed DER for the constraint
    // extension: rejected while strict-parsing the CA (MalformedExtension).
    try expectRejects(&.{ "leaf_nc_malformed", "nc_malformed" }, &.{"root"}, "api.example.com", error.MalformedExtension);
    try testing.expectError(error.EmptyChain, validate(&.{}, .{ .role = .server_auth, .now_sec = test_clock }));
}

test "x509: DirectoryName excluded constraint fails closed on intermediate subject" {
    try expectRejects(&.{ "leaf_nc_dir", "int_named_evil", "nc_dir" }, &.{"root"}, "localhost", error.NameConstraintsViolation);
}

test "x509: every SAN of every node below a constrained CA is checked" {
    try expectRejects(&.{ "leaf_under_int_san_bad", "int_san_bad", "nc_perm" }, &.{"root"}, "api.example.com", error.NameConstraintsViolation);
    try expectAccepts(&.{ "leaf_under_int_san_ok", "int_san_ok", "nc_perm" }, &.{"root"}, "api.example.com");
    try expectRejects(&.{ "leaf_under_int_san_excl_bad", "int_san_excl_bad", "nc_excl" }, &.{"root"}, "app.example.com", error.NameConstraintsViolation);
    try expectAccepts(&.{ "leaf_under_int_san_excl_ok", "int_san_excl_ok", "nc_excl" }, &.{"root"}, "app.example.com");
}

// ---- extension hygiene ----------------------------------------------------
test "x509: unknown critical extension rejected; unknown non-critical accepted" {
    try expectRejects(&.{ "leaf_unknown_crit" }, &.{"root"}, "localhost", error.UnsupportedCriticalExtension);
    try expectAccepts(&.{ "leaf_unknown_noncrit" }, &.{"root"}, "localhost");
}

test "x509: duplicate extension OID rejected" {
    try expectRejects(&.{ "leaf_dup_ext" }, &.{"root"}, "localhost", error.DuplicateExtension);
}

test "x509: malformed known non-critical extension rejected" {
    try expectRejects(&.{ "leaf_malformed_ext" }, &.{"root"}, "localhost", error.MalformedExtension);
}

test "x509: non-DER critical boolean rejected" {
    try expectRejects(&.{ "leaf_bad_critical_bool" }, &.{"root"}, "localhost", error.MalformedExtension);
}

// ---- validity -------------------------------------------------------------
test "x509: expired / not-yet-valid leaf, intermediate, top presented cert" {
    try expectRejects(&.{ "leaf_expired" }, &.{"root"}, "localhost", error.Expired);
    try expectRejects(&.{ "leaf_notyet" }, &.{"root"}, "localhost", error.NotYetValid);
    try expectRejects(&.{ "leaf_under_expired_int", "expired_int" }, &.{"root"}, "localhost", error.Expired);
    try expectRejects(&.{ "leaf_under_root_expired", "root_expired" }, &.{"root_expired"}, "localhost", error.Expired);
    try expectRejects(&.{ "leaf_under_notyet_ca", "notyet_ca" }, &.{"notyet_ca"}, "localhost", error.NotYetValid);
}

test "x509: acceptance test - [leaf, expired-CA] with expired CA in trust store rejected with expired" {
    try runCase(.{ .chain = &.{ "leaf_under_expired_ca", "expired_ca" }, .anchors = &.{ "expired_ca", "root" }, .expect_err = error.Expired });
    // and with the expired CA as the only configured anchor
    try runCase(.{ .chain = &.{ "leaf_under_expired_ca", "expired_ca" }, .anchors = &.{"expired_ca"}, .expect_err = error.Expired });
}

test "x509: unpresented expired anchor rejected (stricter than webpki; documented)" {
    try expectRejects(&.{ "leaf_under_expired_ca" }, &.{"expired_ca"}, "localhost", error.Expired);
}

// ---- chain structure ------------------------------------------------------
test "x509: untrusted root / stale root rejected" {
    try expectRejects(&.{ "leaf_other_ca", "other_ca" }, &.{"root"}, "localhost", error.UnknownIssuer);
    try expectRejects(&.{ "leaf_other_ca" }, &.{"root"}, "localhost", error.UnknownIssuer);
}

test "x509: bad signature rejected" {
    try expectRejects(&.{ "leaf_bad_sig" }, &.{"root"}, "localhost", error.SignatureInvalid);
}

test "x509: wrong hostname rejected" {
    try expectRejects(&.{ "leaf_wrong_san" }, &.{"root"}, "localhost", error.HostnameMismatch);
}

test "x509: duplicate, out-of-order, unrelated entries and depth > 8 rejected" {
    try expectRejects(&.{ "leaf_3lvl", "int2", "int2", "int1" }, &.{"root"}, "localhost", error.DuplicateCertificate);
    try expectRejects(&.{ "leaf_3lvl", "int1", "int2" }, &.{"root"}, "localhost", error.IssuerMismatch);
    try expectRejects(&.{ "leaf_direct", "other_ca" }, &.{"root"}, "localhost", error.IssuerMismatch);
    try expectRejects(&.{
        "leaf_deep", "deep_int1", "deep_int2", "deep_int3", "deep_int4", "deep_int5", "deep_int6", "deep_int7", "deep_int8",
    }, &.{"root"}, "localhost", error.ChainTooLong);
}

test "x509: EC-key corpus leaf rows (tls-package fixtures)" {
    try expectRejects(&.{ "ecdsa_expired_leaf", "root" }, &.{"root"}, "localhost", error.Expired);
    try runCase(.{ .chain = &.{ "ecdsa_short_leaf", "root" }, .anchors = &.{"root"}, .now = 1830297600, .expect_err = error.Expired });
    try expectAccepts(&.{ "ecdsa_short_leaf", "root" }, &.{"root"}, "localhost");
    try expectRejects(&.{ "ecdsa_notyet_leaf", "root" }, &.{"root"}, "localhost", error.NotYetValid);
    try expectAccepts(&.{ "ecdsa_leaf", "root" }, &.{"root"}, "localhost");
    try expectRejects(&.{ "ecdsa_forged", "legit" }, &.{"root"}, "victim.example", error.NotACa);
    try expectRejects(&.{ "ecdsa_forged", "legit", "int1" }, &.{"root"}, "victim.example", error.NotACa);
}

test "x509: SHA-1-RSA-signed intermediate rejected (signature algorithm allow-list)" {
    // A GENUINE sha1WithRSAEncryption certificate signature (std's verifier
    // accepts SHA-1 RSA; rustls-webpki does not). The shared validator must
    // reject it by signature-algorithm OID BEFORE delegating to std, on both
    // the presented link and the top-presented-to-anchor link.
    try expectRejects(&.{ "leaf_under_sha1_int", "int_sha1_rsa" }, &.{"rsa_root"}, "localhost", error.SignatureAlgorithmUnsupported);
    try expectRejects(&.{ "leaf_under_sha1_int", "int_sha1_rsa", "rsa_root" }, &.{"rsa_root"}, "localhost", error.SignatureAlgorithmUnsupported);
    // RSA-SHA256 positive control: the same RSA root signing a leaf with
    // sha256WithRSAEncryption still verifies (the allow-list is not RSA-wide).
    try expectAccepts(&.{ "leaf_under_rsa_root" }, &.{"rsa_root"}, "localhost");
    try expectAccepts(&.{ "leaf_under_rsa_root", "rsa_root" }, &.{"rsa_root"}, "localhost");
    // Ed25519 corpus chains stay green; ECDSA-SHA256 chains stay green through
    // the qad x509-matrix rows (relay-testdata/x509-matrix/chain-ok.pem).
    try expectAccepts(&.{ "leaf_direct", "root" }, &.{"root"}, "localhost");
    try expectAccepts(&.{ "ecdsa_leaf", "root" }, &.{"root"}, "localhost");
}

test "x509: one bad anchor candidate does not poison the set (B-1)" {
    // A malformed anchor candidate that is not the one the path terminates in
    // is skipped, not fatal.
    try expectAccepts(&.{ "leaf_direct" }, &.{ "der_overflow_len", "root" }, "localhost");
    // An expired same-subject rollover duplicate (same subject AND key as the
    // valid root) is skipped; the valid root anchors the path.
    try expectAccepts(&.{ "leaf_direct" }, &.{ "root_expired_same_subject", "root" }, "localhost");
    try expectAccepts(&.{ "leaf_direct" }, &.{ "root", "root_expired_same_subject" }, "localhost");
    // Fail closed when no viable anchor remains:
    try expectRejects(&.{ "leaf_direct" }, &.{"root_expired_same_subject"}, "localhost", error.Expired);
    try expectRejects(&.{ "leaf_direct" }, &.{"der_overflow_len"}, "localhost", error.MalformedAnchor);
    // A non-matching candidate stays skipped and an empty viable set is
    // UnknownIssuer (unchanged).
    try expectRejects(&.{ "leaf_direct" }, &.{"other_ca"}, "localhost", error.UnknownIssuer);
}

test "x509: server_auth with a null or empty server_name is an error (B-5)" {
    // Was a silent hostname skip: a leaf for the wrong name was accepted.
    try runCase(.{ .chain = &.{"leaf_wrong_san"}, .anchors = &.{"root"}, .host = null, .expect_err = error.EmptyServerName });
    try runCase(.{ .chain = &.{ "leaf_direct", "root" }, .anchors = &.{"root"}, .host = null, .expect_err = error.EmptyServerName });
    try runCase(.{ .chain = &.{"leaf_direct"}, .anchors = &.{"root"}, .host = "", .expect_err = error.EmptyServerName });
    // client_auth never needs a server name.
    try runCase(.{ .chain = &.{"leaf_eku_client_only"}, .anchors = &.{"root"}, .role = .client_auth, .expect_err = null });
    // The hostname check itself is unchanged when a name is supplied.
    try expectRejects(&.{ "leaf_wrong_san" }, &.{"root"}, "localhost", error.HostnameMismatch);
    try expectAccepts(&.{ "leaf_direct" }, &.{"root"}, "localhost");
}

test "x509: unpresented-anchor pathLen/keyUsage not enforced; anchor signature/validity/EKU/name constraints are (B-3 pinned)" {
    // webpki parity: trust anchors carry no pathLen/keyUsage. An UNPRESENTED
    // pathLen-0 root accepts one intermediate below it (its own pathLen is not
    // applied)...
    try expectAccepts(&.{ "leaf_under_p0_int", "int_under_p0" }, &.{"root_p0"}, "localhost");
    // ...while the same pathLen-0 root PRESENTED as the top cert rejects it.
    try expectRejects(&.{ "leaf_under_p0_int", "int_under_p0", "root_p0" }, &.{"root_p0"}, "localhost", error.PathLenExceeded);
    // The anchor's signature, validity, EKU and name constraints still apply.
    try expectRejects(&.{ "self_signed_other" }, &.{"self_signed_leaf"}, "localhost", error.SignatureInvalid);
    try expectRejects(&.{ "leaf_under_expired_ca" }, &.{"expired_ca"}, "localhost", error.Expired);
    try expectRejects(&.{ "leaf_under_eku_client" }, &.{"int_eku_client"}, "localhost", error.IssuerMissingEku);
    try expectAccepts(&.{ "leaf_nc_perm_ok" }, &.{"nc_perm"}, "api.example.com");
    try expectRejects(&.{ "leaf_nc_perm_bad" }, &.{"nc_perm"}, "evil.other", error.NameConstraintsViolation);
}

test "x509: malformed DER rejected without trapping" {
    try expectRejects(&.{"der_trailing"}, &.{"root"}, "localhost", error.TrailingData);
    try expectRejects(&.{"der_overrun"}, &.{"root"}, "localhost", error.MalformedDer);
    try expectRejects(&.{"der_truncated"}, &.{"root"}, "localhost", error.MalformedDer);
    try expectRejects(&.{"der_nonminimal_len"}, &.{"root"}, "localhost", error.MalformedDer);
    try expectRejects(&.{"der_leading_zero_len"}, &.{"root"}, "localhost", error.MalformedDer);
    try expectRejects(&.{"der_overflow_len"}, &.{"root"}, "localhost", error.MalformedDer);
    try expectRejects(&.{"der_inner_overrun"}, &.{"root"}, "localhost", error.MalformedDer);
}

// ---- hostname rules -------------------------------------------------------
test "x509: wildcard matches one leftmost label only" {
    try expectAccepts(&.{ "wildcard_leaf" }, &.{"root"}, "api.example.com");
    try expectRejects(&.{ "wildcard_leaf" }, &.{"root"}, "example.com", error.HostnameMismatch);
    try expectRejects(&.{ "wildcard_leaf" }, &.{"root"}, "a.b.example.com", error.HostnameMismatch);
}

test "x509: SAN-first / CN-fallback" {
    // TLS audit F-01: the common name is never used as a host name (no
    // CN-fallback); a leaf with no SAN is refused. SAN-first is unchanged.
    try expectRejects(&.{ "cn_only_leaf" }, &.{"root"}, "cn.example.com", error.HostnameMismatch);
    try expectRejects(&.{ "cn_and_san_leaf" }, &.{"root"}, "cn.example.com", error.HostnameMismatch);
    try expectAccepts(&.{ "cn_and_san_leaf" }, &.{"root"}, "wrong.example");
    try expectAccepts(&.{ "multi_san_leaf" }, &.{"root"}, "api.example.com");
    try expectAccepts(&.{ "multi_san_leaf" }, &.{"root"}, "first.example");
}

test "TLS-AUDIT: F-01 a certificate with no host name in its subjectAltName is refused; the common name is never used" {
    // nc_perm may only sign for .example.com. Before the repair a leaf with no
    // SAN and CN=evil.other was accepted: the CN matched the reference name
    // and the DNS NameConstraints skipped the SAN-less leaf.
    try expectRejects(&.{ "leaf_nc_perm_cn_outside", "nc_perm" }, &.{"root"}, "evil.other", error.HostnameMismatch);
    // A leaf with no SAN and a common name inside the permitted subtree is
    // refused too: the common name is never looked at.
    try expectRejects(&.{ "leaf_nc_perm_cn_inside", "nc_perm" }, &.{"root"}, "api.example.com", error.HostnameMismatch);
    // A SAN-bearing leaf under the same authority still accepts its permitted name.
    try expectAccepts(&.{ "leaf_nc_perm_ok", "nc_perm" }, &.{"root"}, "api.example.com");
}

// ---- test-only bypass hooks ----------------------------------------------
test "x509: bypass hooks neutralise exactly one defense" {
    try runCase(.{ .chain = &.{"leaf_wrong_san"}, .anchors = &.{"root"}, .host = "localhost", .expect_err = null, .bypass = .{ .skip_hostname = true } });
    try runCase(.{ .chain = &.{"leaf_direct"}, .anchors = &.{"other_ca"}, .host = "localhost", .expect_err = null, .bypass = .{ .skip_trust = true } });
    try runCase(.{ .chain = &.{ "leaf_bad_sig", "root" }, .anchors = &.{"root"}, .host = "localhost", .expect_err = null, .bypass = .{ .skip_chain = true } });
    // controls stay green without the hook
    try expectRejects(&.{ "leaf_wrong_san" }, &.{"root"}, "localhost", error.HostnameMismatch);
    try expectRejects(&.{ "leaf_direct" }, &.{"other_ca"}, "localhost", error.UnknownIssuer);
}

// ---- bundle anchor source parity -----------------------------------------
test "x509: AnchorSet.bundle_der walks concatenated DER anchors" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const io = testing.io;
    const root_der = try std.Io.Dir.cwd().readFileAlloc(io, corpus_dir ++ "/root.der", a, .limited(256 * 1024));
    const int1_der = try std.Io.Dir.cwd().readFileAlloc(io, corpus_dir ++ "/int1.der", a, .limited(256 * 1024));
    const leaf_der = try std.Io.Dir.cwd().readFileAlloc(io, corpus_dir ++ "/leaf_direct.der", a, .limited(256 * 1024));

    var bundle = std.ArrayList(u8).empty;
    try bundle.appendSlice(a, int1_der);
    try bundle.appendSlice(a, root_der);
    _ = try validate(&.{leaf_der}, .{
        .role = .server_auth,
        .server_name = "localhost",
        .now_sec = test_clock,
        .anchors = .{ .bundle_der = bundle.items },
    });

    // Bundle with an untrusted CA whose subject shares nothing rejects.
    const other_der = try std.Io.Dir.cwd().readFileAlloc(io, corpus_dir ++ "/other_ca.der", a, .limited(256 * 1024));
    var bad_bundle = std.ArrayList(u8).empty;
    try bad_bundle.appendSlice(a, other_der);
    try testing.expectError(error.UnknownIssuer, validate(&.{leaf_der}, .{
        .role = .server_auth,
        .server_name = "localhost",
        .now_sec = test_clock,
        .anchors = .{ .bundle_der = bad_bundle.items },
    }));
    // Malformed bundle bytes fail closed.
    try testing.expectError(error.MalformedAnchor, validate(&.{leaf_der}, .{
        .role = .server_auth,
        .server_name = "localhost",
        .now_sec = test_clock,
        .anchors = .{ .bundle_der = &.{ 0x30, 0xff, 0xff } },
    }));
}

// ── TLS audit F-16: wildcard certificate names and dual-stack IP constraints ─

test "TLS-AUDIT: F-16 a certificate wildcard needs two labels after it, never bare * or *.tld" {
    // Presented names (certificate SANs / CN) are the only ones that may carry
    // a wildcard.
    try testing.expect(!validDnsId("*", true, false));
    try testing.expect(!validDnsId("*.com", true, false));
    try testing.expect(!validDnsId("*.", true, false));
    try testing.expect(validDnsId("*.example.com", true, false));
    try testing.expect(validDnsId("*.a.b", true, false));

    // Before the repair a bare `*` matched any single-label hostname and
    // `*.com` matched `example.com`.
    try testing.expect(!dnsPresentedMatchesReference("*", "localhost"));
    try testing.expect(!dnsPresentedMatchesReference("*.com", "example.com"));
    try testing.expect(dnsPresentedMatchesReference("*.example.com", "api.example.com"));
    try testing.expect(!dnsPresentedMatchesReference("*.example.com", "example.com"));

    // Constraint names and the reference name keep today's rules: no wildcard.
    try testing.expect(!validDnsId("*.example.com", false, false));
    try testing.expect(!validDnsId("*.example.com", false, true));
    try testing.expect(validDnsId(".example.com", false, true));
    try testing.expectError(error.NameConstraintsViolation, dnsPresentedMatchesConstraint("*.com", "com", true));
    try testing.expectError(error.NameConstraintsViolation, dnsPresentedMatchesConstraint("*", ".", true));
}

test "TLS-AUDIT: F-16 an address constraint of the other family does not match and is not skipped" {
    const v4_constraint = [_]u8{ 10, 0, 0, 0, 255, 0, 0, 0 };
    const v6_constraint = [_]u8{
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0xff, 0xff, 0,    0,    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    };
    // GeneralSubtree ::= SEQUENCE { base GeneralName [7] iPAddress }
    const v4_subtree = [_]u8{ 0x30, 0x0a, 0x87, 0x08 } ++ v4_constraint;
    const v6_subtree = [_]u8{ 0x30, 0x22, 0x87, 0x20 } ++ v6_constraint;
    const both = v4_subtree ++ v6_subtree;

    const ipv4_name = [_]u8{ 10, 0, 0, 1 };
    const ipv4_other = [_]u8{ 192, 168, 1, 1 };
    const ipv6_name = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const gn4: GeneralName = .{ .kind = .ip, .value = &ipv4_name, .tag = 7 };
    const gn4_other: GeneralName = .{ .kind = .ip, .value = &ipv4_other, .tag = 7 };
    const gn6: GeneralName = .{ .kind = .ip, .value = &ipv6_name, .tag = 7 };

    // Direct: the other family is false, never an error.
    try testing.expectEqual(false, try ipPresentedMatchesConstraint(&ipv4_name, &v6_constraint));
    try testing.expectEqual(false, try ipPresentedMatchesConstraint(&ipv6_name, &v4_constraint));
    try testing.expectEqual(true, try ipPresentedMatchesConstraint(&ipv4_name, &v4_constraint));

    // Permitted [IPv4 10/8, IPv6 2001:db8::/32]: an IPv4 name in 10/8 passes.
    try testing.expectEqual(@as(?bool, true), try matchSubtrees(gn4, &both, .permitted));
    try testing.expectEqual(@as(?bool, false), try matchSubtrees(gn4_other, &both, .permitted));
    // Permitted [IPv6 only]: an IPv4 name is refused (relevant, not matched) —
    // it is NOT left unconstrained.
    try testing.expectEqual(@as(?bool, false), try matchSubtrees(gn4, &v6_subtree, .permitted));
    // Permitted [IPv4 only]: an IPv6 name is refused the same way.
    try testing.expectEqual(@as(?bool, false), try matchSubtrees(gn6, &v4_subtree, .permitted));
    // Excluded: an IPv6 constraint does not exclude an IPv4 name; a matching
    // IPv4 constraint does.
    try testing.expectEqual(@as(?bool, false), try matchSubtrees(gn4, &v6_subtree, .excluded));
    try testing.expectEqual(@as(?bool, true), try matchSubtrees(gn4, &v4_subtree, .excluded));
}

test "TLS-AUDIT: F-16 an address constraint whose length is neither 8 nor 32 stays an error" {
    const ipv4_name = [_]u8{ 10, 0, 0, 1 };
    const ipv6_name = [_]u8{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 };
    const gn4: GeneralName = .{ .kind = .ip, .value = &ipv4_name, .tag = 7 };

    const len7 = [_]u8{0} ** 7;
    const len16 = [_]u8{0} ** 16;
    const len31 = [_]u8{0} ** 31;
    try testing.expectError(error.NameConstraintsViolation, ipPresentedMatchesConstraint(&ipv4_name, &len7));
    try testing.expectError(error.NameConstraintsViolation, ipPresentedMatchesConstraint(&ipv4_name, &len16));
    try testing.expectError(error.NameConstraintsViolation, ipPresentedMatchesConstraint(&ipv6_name, &len31));

    const bad7_subtree = [_]u8{ 0x30, 0x09, 0x87, 0x07 } ++ len7;
    const bad16_subtree = [_]u8{ 0x30, 0x12, 0x87, 0x10 } ++ len16;
    try testing.expectError(error.NameConstraintsViolation, matchSubtrees(gn4, &bad7_subtree, .permitted));
    try testing.expectError(error.NameConstraintsViolation, matchSubtrees(gn4, &bad16_subtree, .permitted));
}

test "TLS-AUDIT: FR2 a certificate whose subjectAltName has only names of another kind is refused for a named server" {
    // ip_leaf carries only an iPAddress SAN (127.0.0.1) and no dNSName entry:
    // a named server is refused, while the IP literal still matches.
    try expectRejects(&.{"ip_leaf"}, &.{"root"}, "localhost", error.HostnameMismatch);
    try expectAccepts(&.{ "ip_leaf" }, &.{"root"}, "127.0.0.1");
    // A certificate with no subjectAltName extension at all is refused for the
    // name in its common name.
    try expectRejects(&.{"cn_only_leaf"}, &.{"root"}, "cn.example.com", error.HostnameMismatch);
    // Positive control: a dNSName SAN under the same anchor accepts its name.
    try expectAccepts(&.{ "leaf_direct" }, &.{"root"}, "localhost");
}

test "net-faults: ip text bounded parser is wired into this module" {
    _ = ip_text;
    try std.testing.expectEqual(@as(usize, 64), ip_text.max_text_len);
}
