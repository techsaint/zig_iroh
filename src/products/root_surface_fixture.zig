//! S7 public-root surface lock.
//!
//! This records the legacy `src/shared/root.zig` public declaration set verbatim and
//! is instantiated by every product root. It guards the cutover from silently
//! dropping or widening `zig_iroh.*` while the backing graph is replaced.

const std = @import("std");

pub const locked_surface = [_][]const u8{
    "product_flags",
    "hash",
    "Hash",
    "key",
    "PublicKey",
    "SecretKey",
    "NodeId",
    "EndpointId",
    "Signature",
    "addr",
    "EndpointAddr",
    "NodeAddr",
    "TransportAddr",
    "RelayUrl",
    "CustomAddr",
    "ticket",
    "base_postcard",
    "discovery",
    "discovery_connect",
    "discovery_product",
    "discovery_server",
    "discovery_address_lookup",
    "discovery_dns_resolver",
    "discovery_republish",
    "discovery_mdns",
    "dns_wire",
    "dns_server",
    "discovery_dht",
    "net_report",
    "net_report_stun",
    "portmapper",
    "transport",
    "Transport",
    "Connection",
    "BiStream",
    "endpoint",
    "endpoint_relay",
    "defaults",
    "Endpoint",
    "EndpointConnection",
    "EndpointOptions",
    "Builder",
    "ConnectOptions",
    "EndpointMetrics",
    "EndpointAddressSnapshot",
    "HomeRelayStatus",
    "HomeRelayState",
    "ProductDiscovery",
    "StaticDiscoveryResolver",
    "AddressLookup",
    "MemoryLookup",
    "StaticLookup",
    "CompositeLookup",
    "DiscoveryDnsResolver",
    "DnsTransportMode",
    "BackgroundRepublish",
    "BackgroundRepublishTask",
    "RelayMode",
    "protocol",
    "Router",
    "ProtocolHandler",
    "relay",
    "blobs",
    "connection",
    "transport_endpoint",
    "quic",
    "transport_factory",
    "magicsock",
    "path_observability",
    "SelectedPath",
    "SelectedPathKind",
    "noq_quic",
    "stream_capability_vectors",
    "transport_noq",
    "udp_cmsg",
    "quic_crypto",
    "quic_crypto_zigtls",
    "quic_crypto_picotls",
    "tls_name",
    "gossip",
    "docs",
};

pub fn assertExact(comptime root: type) void {
    @setEvalBranchQuota(10_000);
    const decls = @typeInfo(root).@"struct".decls;
    for (decls) |decl| {
        for (locked_surface) |name| {
            if (std.mem.eql(u8, decl.name, name)) break;
        } else @compileError("S7 root surface widened beyond legacy root: " ++ decl.name);
    }
    if (decls.len != locked_surface.len) {
        @compileError(std.fmt.comptimePrint(
            "S7 root surface count {d} != legacy root count {d}",
            .{ decls.len, locked_surface.len },
        ));
    }
}

/// X.509 fix-round-1 (A-B1) public-API closure check: NO product root may
/// reach the raw patched `tls` package (its client options carry
/// `insecure_skip_verify`) or any boolean skip-verify field on its public
/// trust-configuration surface. Compiled from every product root's top-level
/// `comptime` block, so it executes in the non-test product executables built
/// by `package-compile`, `ffi`, `nat-endpoint-peer` and
/// `check-mono-iroh-oracle-compile`, and in every product test build.
///
/// X.509 FR4: the explicit build-time `-Dtest_utils=true` option (default off;
/// the test-only FFI surface, upstream `test-utils` parity) is the single
/// exception — it adds exactly `CaTlsConfig.insecure_skip_verify`. Every other
/// skip field name, and the raw `tls` package, stay forbidden in every build.
pub fn assertNoSkipVerifySurface(comptime root: type) void {
    @setEvalBranchQuota(100_000);
    const test_utils_build = root.product_flags.test_utils;
    const skip_field_names = [_][]const u8{
        "insecure_skip_verify",
        "skip_verify",
        "skip_trust",
        "x509_bypass_chain_verify",
        "x509_bypass_hostname_verify",
        "x509_bypass_trust_anchor",
        "x509_bypass_ocsp_check",
    };
    if (@hasDecl(root, "relay")) {
        const relay = root.relay;
        for (@typeInfo(relay).@"struct".decls) |d| {
            const T = @TypeOf(@field(relay, d.name));
            if (@typeInfo(T) != .@"struct") continue;
            if (@hasDecl(T, "tls")) {
                @compileError("product root exposes the raw tls package via relay." ++ d.name ++ ".tls (insecure_skip_verify reachable)");
            }
        }
        if (@hasDecl(relay, "tls_wrapper")) {
            const w = relay.tls_wrapper;
            if (@hasDecl(w, "tls")) {
                @compileError("product root exposes the raw tls package via relay.tls_wrapper.tls (insecure_skip_verify reachable)");
            }
            assertNoSkipFields(w.CaTlsConfig, "relay.tls_wrapper.CaTlsConfig", &skip_field_names, test_utils_build);
            assertNoSkipFields(w.TlsClient, "relay.tls_wrapper.TlsClient", &skip_field_names, false);
            assertNoSkipFields(w.TlsServer, "relay.tls_wrapper.TlsServer", &skip_field_names, false);
        }
        if (@hasDecl(relay, "client")) {
            assertNoSkipFields(relay.client.ClientConfig, "relay.client.ClientConfig", &skip_field_names, false);
        }
    }
    if (@hasDecl(root, "net_report")) {
        assertNoSkipFields(root.net_report.ReportOptions, "net_report.ReportOptions", &skip_field_names, false);
    }
    assertNoSkipFields(root.EndpointOptions, "EndpointOptions", &skip_field_names, false);
}

fn assertNoSkipFields(
    comptime T: type,
    comptime label: []const u8,
    comptime names: []const []const u8,
    comptime allow_test_utils_skip: bool,
) void {
    const fields = switch (@typeInfo(T)) {
        .@"struct" => |s| s.fields,
        .@"union" => |u| u.fields,
        else => return,
    };
    for (fields) |f| {
        for (names) |name| {
            if (std.mem.eql(u8, f.name, name)) {
                // FR4: only the explicit `-Dtest_utils=true` build may carry
                // `CaTlsConfig.insecure_skip_verify` (upstream test-utils
                // parity). Default/release builds keep every skip field out.
                if (allow_test_utils_skip and std.mem.eql(u8, name, "insecure_skip_verify")) continue;
                @compileError("product root can reach skip-verify field " ++ label ++ "." ++ f.name);
            }
        }
    }
}
