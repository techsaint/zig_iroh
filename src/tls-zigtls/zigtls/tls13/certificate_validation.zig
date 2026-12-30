//! Thin facade over the shared X.509 path validator + stapled-OCSP policy.
//!
//! The historical hand-built `CertificateView` checker (no DER parser, pathLen
//! off-by-one, one-name-only constraints, ignored policy argument) was a
//! second, dormant policy implementation and has been removed. The one
//! project-owned policy implementation is `src/shared/x509_validation.zig`,
//! wired as `@import("x509_validation")` and operating on real DER
//! certificates. This module keeps only the OCSP response policy that the
//! zigtls session applies after path validation (OCSP is not a substitute for
//! path validation).

const std = @import("std");
const ocsp = @import("ocsp.zig");
pub const x509 = @import("x509_validation");

pub const ValidationPolicy = struct {
    allow_expired: bool = false,
    allow_soft_fail_ocsp: bool = false,
};

pub const max_chain_depth: usize = x509.max_chain_depth;

pub const ValidationError = ocsp.CheckError;

pub const ValidationResult = ocsp.ValidationResult;

pub fn validateStapledOcsp(
    response: ?ocsp.ResponseView,
    now_sec: i64,
    policy: ValidationPolicy,
) ValidationError!ValidationResult {
    return ocsp.checkStapled(response, now_sec, policy.allow_soft_fail_ocsp);
}

test "ocsp policy delegates hard/soft fail behavior" {
    const now: i64 = 1_700_000_000;

    const soft = try validateStapledOcsp(null, now, .{ .allow_soft_fail_ocsp = true });
    try std.testing.expectEqual(ocsp.ValidationResult.soft_fail, soft);

    try std.testing.expectError(error.MissingResponse, validateStapledOcsp(null, now, .{ .allow_soft_fail_ocsp = false }));
}

test "facade re-exports the shared path validator" {
    // The facade holds no policy implementation of its own: chain policy is
    // the shared module's, exercised against real DER in
    // `src/shared/x509_validation.zig`.
    try std.testing.expectEqual(@as(usize, 8), max_chain_depth);
    const der = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, "relay-testdata/x509-corpus/leaf_direct.der", std.testing.allocator, .limited(256 * 1024));
    defer std.testing.allocator.free(der);
    const parsed = try x509.parseCert(der);
    try std.testing.expect(!parsed.is_ca);
    try std.testing.expect(parsed.has_basic_constraints);
}
