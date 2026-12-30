//! Neutral product-agnostic size / capacity constants.
//!
//! Home for values that shared modules must not read from a concrete engine
//! (CP-2). It became the canonical home in fork-isolation S3; the former
//! top-level forwarder was retired in the S7 cutover.
//!
//! Do NOT put engine policy here that diverges per product without an
//! accompanying per-product assert (see migration plan A6 / EngineBundle).

const std = @import("std");

/// Largest UDP datagram the QUIC engine builds or accepts (F19). Raised from
/// the Ethernet-only 1472 to 8192 so DPLPMTUD can discover larger path MTUs
/// (loopback, jumbo frames) while keeping the per-connection scratch buffers
/// cache-friendly (3 × 8 KiB vs 3 × 64 KiB at the RFC ceiling of 65527).
///
/// Also the HomeRelay datagram queue cap: the relay path must track this
/// ceiling so a raised PMTUD budget cannot silently drop on the relay.
pub const max_datagram: usize = 8192;

/// Service wait limit for stream I/O, the same on every product (60 s).
///
/// A stream wait has no limit unless the program sets one. A SERVICE must not
/// be held for ever by a peer that opens a stream and is silent: the shared
/// services (docs sync, blobs, gossip) set this as their stream and stream
/// accept wait limit (`SendStream.setTimeout`, `RecvStream.setTimeout`,
/// `Connection.setAcceptTimeout`). It is the same number on every product; a
/// program that uses the library directly still has no limit unless it sets
/// one.
pub const service_stream_wait_ns: i64 = 60 * std.time.ns_per_s;

/// Test-only override of `service_stream_wait_ns` (0 = use the constant).
/// Lets a test prove a service releases a silent peer without waiting a
/// minute. Only read by `serviceStreamWaitNs()` under `builtin.is_test`.
var service_stream_wait_override_ns: i64 = 0;

/// The service stream wait limit in force: the constant, or the test-only
/// override when a test set one. Services that honour the override read this
/// (the blobs helpers `boundServiceStreams`/`boundServiceAccept`).
pub fn serviceStreamWaitNs() i64 {
    if (@import("builtin").is_test) {
        if (service_stream_wait_override_ns > 0) return service_stream_wait_override_ns;
    }
    return service_stream_wait_ns;
}

/// Test-only: shorten the service stream wait limit (0 restores the constant).
/// Only affects callers that read `serviceStreamWaitNs()`.
pub fn setServiceStreamWaitNsForTest(timeout_ns: i64) void {
    service_stream_wait_override_ns = if (timeout_ns > 0) timeout_ns else 0;
}
