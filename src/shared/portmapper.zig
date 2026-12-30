//! Port mapping at iroh protocol parity: NAT-PMP + PCP + UPnP (IGD).
//!
//! iroh's `portmapper` crate probes ALL THREE protocols and maps with the
//! best one that answers (preference PCP, then NAT-PMP, then UPnP — the
//! most-deployed but least-reliable). The protocols iroh implements are not
//! a menu: this module replicates the full feature set, probe-all-use-
//! what-answers, plus the mapping lifecycle (renew at half the granted
//! lifetime, delete on release). NAT-PMP/PCP share UDP port 5351
//! (RFC 6887 §19); UPnP discovery is SSDP + SOAP/XML over HTTP.

const std = @import("std");
const net = std.Io.net;
const atomic_u64 = @import("atomic_u64.zig");
const ip_text = @import("x509_validation").ip_text;

// ==========================================================================
// Constants — the upstream `portmapper` crate's `defaults` and RFC values.
// ==========================================================================

/// NAT-PMP and PCP share UDP port 5351 (RFC 6887 §19).
pub const nat_pmp_port: u16 = 5351;
/// PCP's well-known server port (the IANA-shared NAT-PMP port).
pub const pcp_port: u16 = nat_pmp_port;

/// Maximum duration a UPnP search can take (crate UPNP_SEARCH_TIMEOUT).
pub const upnp_search_timeout_ms: u64 = 1_000;
/// Timeout for a PCP server response (crate PCP_RECV_TIMEOUT).
pub const pcp_recv_timeout_ms: u64 = 500;
/// Timeout for a NAT-PMP server response (crate NAT_PMP_RECV_TIMEOUT).
pub const nat_pmp_recv_timeout_ms: u64 = 500;

/// NAT-PMP mapping lifetime asked from the gateway (RFC 6886 recommends 2h).
pub const nat_pmp_requested_lifetime_seconds: u32 = 2 * 60 * 60;
/// PCP mapping lifetime asked from the gateway (the crate asks 1h).
pub const pcp_requested_lifetime_seconds: u32 = 60 * 60;
/// UPnP lease requested from the IGD (crate PORT_MAPPING_LEASE_DURATION_SECONDS).
pub const upnp_lease_duration_seconds: u32 = 2 * 60 * 60;
/// UPnP mappings assume a fixed half-lifetime of 1h (crate HALF_LIFETIME).
pub const upnp_half_lifetime_ms: u64 = upnp_lease_duration_seconds * 500;
/// Description the mapping registers under on the IGD.
pub const upnp_mapping_description: []const u8 = "iroh-portmap";
/// Backoff before re-acquiring after a renewal expired the mapping.
/// Upstream waits for the next external procure; the retry loop is a
/// hardening superset (the endpoint re-establishes without outside prods).
pub const renew_failure_backoff_ms: u64 = 5_000;

/// Standard SSDP discovery target (UPnP Device Architecture).
pub const ssdp_default_target: []const u8 = "239.255.255.250:1900";

pub const ProbeError = error{
    MissingGatewayEnv,
    InvalidGatewayEnv,
    NatPmpIpv4Only,
    UnsupportedVersion,
    UnsupportedOpcode,
    GatewayRefused,
    ShortResponse,
    UnexpectedSource,
    UnexpectedResponse,
    NonceMismatch,
    ProtocolMismatch,
    PortMismatch,
    ZeroExternalPort,
    NotIpv4,
    InvalidAnnounce,
    InvalidUrl,
    HttpFailed,
    ReplyLost,
    UpnpDiscoveryFailed,
    UpnpInvalidResponse,
    UpnpFault,
    UpnpNoPorts,
    AlreadyReleased,
    MappingUnavailable,
    AllProtocolsFailed,
    /// The runtime could not start a worker for the renewal loop (e.g.
    /// `std.Io.Threaded` with `concurrent_limit = .nothing`). Propagated
    /// instead of running the endless loop on the caller's thread.
    ConcurrencyUnavailable,
} || net.IpAddress.BindError || net.Socket.SendError || net.Socket.ReceiveTimeoutError;

// ==========================================================================
// NAT-PMP (RFC 6886)
// ==========================================================================

pub const NatPmpExternalAddressRequest = [2]u8{ 0, 0 };

pub const NatPmpExternalAddress = struct {
    gateway: net.IpAddress,
    public_ip: [4]u8,
    epoch_seconds: u32,
    latency_us: u64,
};

pub const NatPmpUdpMapping = struct {
    gateway: net.IpAddress,
    internal_port: u16,
    external_port: u16,
    lifetime_seconds: u32,
    epoch_seconds: u32,
    latency_us: u64,
};

/// Gateway text is either a bare IP ("192.0.2.1" → NAT-PMP's well-known
/// port) or IPv4-with-port ("192.0.2.1:5352"). The explicit-port form keeps
/// loopback test responders off the fixed well-known port, which collides
/// under the parallel test runner. (std's IpAddress.parse rejects "ip:port".)
pub fn parseGatewayText(text: []const u8) ProbeError!net.IpAddress {
    if (std.mem.count(u8, text, ":") == 1) {
        const colon = std.mem.indexOfScalar(u8, text, ':').?;
        const port = std.fmt.parseUnsigned(u16, text[colon + 1 ..], 10) catch return error.InvalidGatewayEnv;
        return net.IpAddress.parseIp4(text[0..colon], port) catch return error.InvalidGatewayEnv;
    }
    return ip_text.parse(text, nat_pmp_port) catch return error.InvalidGatewayEnv;
}

/// UPnP SSDP discovery target text ("ip" → port 1900, or "ip:port").
pub fn parseUpnpTargetText(text: []const u8) ProbeError!net.IpAddress {
    if (std.mem.count(u8, text, ":") == 1) {
        const colon = std.mem.indexOfScalar(u8, text, ':').?;
        const port = std.fmt.parseUnsigned(u16, text[colon + 1 ..], 10) catch return error.InvalidGatewayEnv;
        return net.IpAddress.parseIp4(text[0..colon], port) catch return error.InvalidGatewayEnv;
    }
    return ip_text.parse(text, 1900) catch return error.InvalidGatewayEnv;
}

pub fn gatewayFromEnv() ProbeError!?net.IpAddress {
    const raw = std.c.getenv("IROH_PORTMAPPER_GATEWAY") orelse return null;
    const text = std.mem.span(raw);
    if (text.len == 0) return null;
    return try parseGatewayText(text);
}

fn msTimeout(ms: u64) std.Io.Timeout {
    return .{ .duration = .{ .raw = .fromMilliseconds(@intCast(ms)), .clock = .awake } };
}

pub fn probeNatPmpFromEnv(io: std.Io) ProbeError!NatPmpExternalAddress {
    const gateway = (try gatewayFromEnv()) orelse return error.MissingGatewayEnv;
    return probeNatPmpExternalAddress(io, gateway, msTimeout(2000));
}

pub fn probeNatPmpExternalAddress(
    io: std.Io,
    gateway: net.IpAddress,
    timeout: std.Io.Timeout,
) ProbeError!NatPmpExternalAddress {
    if (gateway != .ip4) return error.NatPmpIpv4Only;
    var gw = gateway;
    // NAT-PMP's well-known port is the default; an explicit port on the
    // configured gateway is honored so loopback responders can live on
    // ephemeral ports (fixed-port responders collide under parallel tests).
    if (gw.getPort() == 0) gw.setPort(nat_pmp_port);

    var bind: net.IpAddress = .{ .ip4 = .unspecified(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);

    const before = std.Io.Clock.Timestamp.now(io, .awake).raw.toMicroseconds();
    try socket.send(io, &gw, &NatPmpExternalAddressRequest);
    var buf: [64]u8 = undefined;
    const msg = try socket.receiveTimeout(io, &buf, timeout);
    const after = std.Io.Clock.Timestamp.now(io, .awake).raw.toMicroseconds();
    if (!sameHost(msg.from, gw)) return error.UnexpectedSource;
    const parsed = try parseNatPmpExternalAddressResponse(msg.data);
    return .{
        .gateway = gw,
        .public_ip = parsed.public_ip,
        .epoch_seconds = parsed.epoch_seconds,
        .latency_us = if (after >= before) @intCast(after - before) else 0,
    };
}

/// Encode an RFC 6886 §3.3 mapping request (opcode 1).
/// `requested_external_port` 0 lets the gateway choose; `lifetime_seconds`
/// 0 requests deletion (§3.4 — then the suggested external port MUST be 0).
pub fn encodeNatPmpMappingRequest(
    out: *[12]u8,
    internal_port: u16,
    requested_external_port: u16,
    lifetime_seconds: u32,
) void {
    out[0] = 0; // version
    out[1] = 1; // UDP mapping opcode
    std.mem.writeInt(u16, out[2..4], 0, .big); // reserved
    std.mem.writeInt(u16, out[4..6], internal_port, .big);
    std.mem.writeInt(u16, out[6..8], requested_external_port, .big);
    std.mem.writeInt(u32, out[8..12], lifetime_seconds, .big);
}

/// Real NAT-PMP UDP port-mapping request (RFC 6886 §3.3, opcode 1): asks the
/// gateway to map `internal_port` (requested external port 0 = gateway picks)
/// and returns the granted external port + lifetime.
pub fn probeNatPmpUdpMapping(
    io: std.Io,
    gateway: net.IpAddress,
    internal_port: u16,
    requested_external_port: u16,
    lifetime_seconds: u32,
    timeout: std.Io.Timeout,
) ProbeError!NatPmpUdpMapping {
    if (gateway != .ip4) return error.NatPmpIpv4Only;
    var gw = gateway;
    // Same explicit-port honor as probeNatPmpExternalAddress.
    if (gw.getPort() == 0) gw.setPort(nat_pmp_port);

    var request: [12]u8 = undefined;
    encodeNatPmpMappingRequest(&request, internal_port, requested_external_port, lifetime_seconds);

    var bind: net.IpAddress = .{ .ip4 = .unspecified(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);

    const before = std.Io.Clock.Timestamp.now(io, .awake).raw.toMicroseconds();
    try socket.send(io, &gw, &request);
    var buf: [64]u8 = undefined;
    const msg = try socket.receiveTimeout(io, &buf, timeout);
    const after = std.Io.Clock.Timestamp.now(io, .awake).raw.toMicroseconds();
    if (!sameHost(msg.from, gw)) return error.UnexpectedSource;
    const parsed = try parseNatPmpUdpMappingResponse(msg.data);
    return .{
        .gateway = gw,
        .internal_port = parsed.internal_port,
        .external_port = parsed.external_port,
        .lifetime_seconds = parsed.lifetime_seconds,
        .epoch_seconds = parsed.epoch_seconds,
        .latency_us = if (after >= before) @intCast(after - before) else 0,
    };
}

/// RFC 6886 §3.4 delete notification: a mapping request with lifetime 0 and
/// suggested external port 0. Fire-and-forget, as upstream.
pub fn releaseNatPmpUdpMapping(io: std.Io, gateway: net.IpAddress, internal_port: u16) void {
    if (gateway != .ip4) return;
    var gw = gateway;
    if (gw.getPort() == 0) gw.setPort(nat_pmp_port);

    var request: [12]u8 = undefined;
    encodeNatPmpMappingRequest(&request, internal_port, 0, 0);

    var bind: net.IpAddress = .{ .ip4 = .unspecified(0) };
    const socket = bind.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch return;
    defer socket.close(io);
    socket.send(io, &gw, &request) catch {};
}

const ParsedNatPmpUdpMapping = struct {
    internal_port: u16,
    external_port: u16,
    lifetime_seconds: u32,
    epoch_seconds: u32,
};

pub fn parseNatPmpUdpMappingResponse(bytes: []const u8) ProbeError!ParsedNatPmpUdpMapping {
    if (bytes.len < 16) return error.ShortResponse;
    if (bytes[0] != 0) return error.UnsupportedVersion;
    if (bytes[1] != 129) return error.UnsupportedOpcode;
    const result = std.mem.readInt(u16, bytes[2..4], .big);
    if (result != 0) return error.GatewayRefused;
    return .{
        .epoch_seconds = std.mem.readInt(u32, bytes[4..8], .big),
        .internal_port = std.mem.readInt(u16, bytes[8..10], .big),
        .external_port = std.mem.readInt(u16, bytes[10..12], .big),
        .lifetime_seconds = std.mem.readInt(u32, bytes[12..16], .big),
    };
}

const ParsedNatPmpExternalAddress = struct {
    public_ip: [4]u8,
    epoch_seconds: u32,
};

pub fn parseNatPmpExternalAddressResponse(bytes: []const u8) ProbeError!ParsedNatPmpExternalAddress {
    if (bytes.len < 12) return error.ShortResponse;
    if (bytes[0] != 0) return error.UnsupportedVersion;
    if (bytes[1] != 128) return error.UnsupportedOpcode;
    const result = std.mem.readInt(u16, bytes[2..4], .big);
    if (result != 0) return error.GatewayRefused;
    return .{
        .epoch_seconds = std.mem.readInt(u32, bytes[4..8], .big),
        .public_ip = bytes[8..12].*,
    };
}

fn sameHost(a: net.IpAddress, b: net.IpAddress) bool {
    return switch (a) {
        .ip4 => |a4| switch (b) {
            .ip4 => |b4| std.mem.eql(u8, &a4.bytes, &b4.bytes),
            .ip6 => false,
        },
        .ip6 => |a6| switch (b) {
            .ip4 => false,
            .ip6 => |b6| std.mem.eql(u8, &a6.bytes, &b6.bytes),
        },
    };
}

fn udpRequestResponse(
    io: std.Io,
    gateway: net.IpAddress,
    request: []const u8,
    buffer: []u8,
    timeout: std.Io.Timeout,
) ProbeError![]u8 {
    if (gateway != .ip4) return error.NatPmpIpv4Only;
    var gw = gateway;
    if (gw.getPort() == 0) gw.setPort(nat_pmp_port);

    var bind: net.IpAddress = .{ .ip4 = .unspecified(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);

    try socket.send(io, &gw, request);
    const msg = try socket.receiveTimeout(io, buffer, timeout);
    if (!sameHost(msg.from, gw)) return error.UnexpectedSource;
    return msg.data;
}

// ==========================================================================
// PCP (RFC 6887) — MAP + ANNOUNCE opcodes over the shared port 5351.
// ==========================================================================

pub const PcpMapProtocol = enum(u8) { udp = 17, tcp = 6 };

const pcp_version: u8 = 2;
pub const pcp_response_indicator: u8 = 0x80;

fn writeIpv4Mapped(dst: []u8, ip: [4]u8) void {
    @memset(dst[0..16], 0);
    dst[10] = 0xff;
    dst[11] = 0xff;
    @memcpy(dst[12..16], &ip);
}

/// PCP ANNOUNCE request: 24-byte header, lifetime 0, no opcode payload.
/// Used as the availability probe (a PCP server answers with an ANNOUNCE).
pub fn encodePcpAnnounceRequest(out: *[24]u8, local_ip: [4]u8) void {
    out[0] = pcp_version;
    out[1] = 0; // ANNOUNCE opcode
    out[2] = 0;
    out[3] = 0;
    std.mem.writeInt(u32, out[4..8], 0, .big);
    writeIpv4Mapped(out[8..24], local_ip);
}

pub const PcpMapRequestOptions = struct {
    nonce: [12]u8,
    protocol: PcpMapProtocol,
    local_ip: [4]u8,
    local_port: u16,
    preferred_external_port: u16 = 0,
    preferred_external_ip: [4]u8 = .{ 0, 0, 0, 0 },
    lifetime_seconds: u32,
};

/// PCP MAP request (RFC 6887 §11): 24-byte header + 36-byte MAP payload.
pub fn encodePcpMapRequest(out: *[60]u8, opts: PcpMapRequestOptions) void {
    out[0] = pcp_version;
    out[1] = 1; // MAP opcode
    out[2] = 0;
    out[3] = 0;
    std.mem.writeInt(u32, out[4..8], opts.lifetime_seconds, .big);
    writeIpv4Mapped(out[8..24], opts.local_ip);
    // MAP opcode-specific payload:
    @memcpy(out[24..36], &opts.nonce);
    out[36] = @intFromEnum(opts.protocol);
    out[37] = 0;
    out[38] = 0;
    out[39] = 0;
    std.mem.writeInt(u16, out[40..42], opts.local_port, .big);
    std.mem.writeInt(u16, out[42..44], opts.preferred_external_port, .big);
    writeIpv4Mapped(out[44..60], opts.preferred_external_ip);
}

pub const PcpMapData = struct {
    nonce: [12]u8,
    protocol: u8,
    local_port: u16,
    external_port: u16,
    external_ip: [4]u8,
};

pub const PcpResponse = struct {
    /// Opcode WITHOUT the response-indicator bit.
    opcode: u8,
    lifetime_seconds: u32,
    epoch_seconds: u32,
    map: ?PcpMapData,
};

pub fn parsePcpResponse(bytes: []const u8) ProbeError!PcpResponse {
    if (bytes.len < 24) return error.ShortResponse;
    if (bytes[0] != pcp_version) return error.UnsupportedVersion;
    const opcode_raw = bytes[1];
    if (opcode_raw & pcp_response_indicator == 0) return error.UnsupportedOpcode;
    const opcode = opcode_raw & ~pcp_response_indicator;
    const result = bytes[3];
    if (result == 1) return error.UnsupportedVersion; // UNSUPP_VERSION
    if (result != 0) return error.GatewayRefused;
    const lifetime = std.mem.readInt(u32, bytes[4..8], .big);
    const epoch = std.mem.readInt(u32, bytes[8..12], .big);
    if (opcode == 0) {
        return .{ .opcode = 0, .lifetime_seconds = lifetime, .epoch_seconds = epoch, .map = null };
    }
    if (opcode != 1) return error.UnsupportedOpcode;
    if (bytes.len < 24 + 36) return error.ShortResponse;
    const md = bytes[24..];
    const ext = md[20..36];
    for (ext[0..10]) |b| {
        if (b != 0) return error.UnexpectedResponse;
    }
    if (ext[10] != 0xff or ext[11] != 0xff) return error.UnexpectedResponse;
    return .{
        .opcode = 1,
        .lifetime_seconds = lifetime,
        .epoch_seconds = epoch,
        .map = .{
            .nonce = md[0..12].*,
            .protocol = md[12],
            .local_port = std.mem.readInt(u16, md[16..18], .big),
            .external_port = std.mem.readInt(u16, md[18..20], .big),
            .external_ip = ext[12..16].*,
        },
    };
}

/// PCP availability probe (upstream pcp::probe_available): an ANNOUNCE
/// request that a PCP server answers with an ANNOUNCE response.
pub fn probePcpAnnounce(
    io: std.Io,
    gateway: net.IpAddress,
    local_ip: [4]u8,
    timeout: std.Io.Timeout,
) ProbeError!void {
    var request: [24]u8 = undefined;
    encodePcpAnnounceRequest(&request, local_ip);
    var buf: [1100]u8 = undefined;
    const data = try udpRequestResponse(io, gateway, &request, &buf, timeout);
    const parsed = try parsePcpResponse(data);
    if (parsed.opcode != 0) return error.InvalidAnnounce;
}

pub const PcpUdpMapping = struct {
    nonce: [12]u8,
    external_ip: [4]u8,
    external_port: u16,
    lifetime_seconds: u32,
};

/// Create or renew a PCP UDP mapping with the supplied mapping identity.
/// RFC 6887 MAP renewal and lifetime-zero deletion must retain the original
/// nonce; only the lifecycle owner may mint a nonce for a new acquisition.
/// Validates the echoed nonce/protocol/local port and rejects a zero external
/// port, as upstream pcp::Mapping::new.
pub fn pcpMapUdp(
    io: std.Io,
    gateway: net.IpAddress,
    local_ip: [4]u8,
    local_port: u16,
    nonce: [12]u8,
    preferred_external_ip: ?[4]u8,
    preferred_external_port: u16,
    timeout: std.Io.Timeout,
) ProbeError!PcpUdpMapping {
    var request: [60]u8 = undefined;
    encodePcpMapRequest(&request, .{
        .nonce = nonce,
        .protocol = .udp,
        .local_ip = local_ip,
        .local_port = local_port,
        .preferred_external_port = preferred_external_port,
        .preferred_external_ip = preferred_external_ip orelse .{ 0, 0, 0, 0 },
        .lifetime_seconds = pcp_requested_lifetime_seconds,
    });

    var buf: [1100]u8 = undefined;
    const data = try udpRequestResponse(io, gateway, &request, &buf, timeout);
    const parsed = try parsePcpResponse(data);
    const map = parsed.map orelse return error.InvalidAnnounce;
    if (!std.mem.eql(u8, &map.nonce, &nonce)) return error.NonceMismatch;
    if (map.protocol != @intFromEnum(PcpMapProtocol.udp)) return error.ProtocolMismatch;
    if (map.local_port != local_port) return error.PortMismatch;
    if (map.external_port == 0) return error.ZeroExternalPort;
    return .{
        .nonce = nonce,
        .external_ip = map.external_ip,
        .external_port = map.external_port,
        .lifetime_seconds = parsed.lifetime_seconds,
    };
}

/// PCP delete: a MAP with the mapping's nonce and lifetime 0. Fire-and-
/// forget, as upstream pcp::Mapping::release.
pub fn releasePcpUdpMapping(
    io: std.Io,
    gateway: net.IpAddress,
    local_ip: [4]u8,
    local_port: u16,
    nonce: [12]u8,
) void {
    if (gateway != .ip4) return;
    var gw = gateway;
    if (gw.getPort() == 0) gw.setPort(pcp_port);

    var request: [60]u8 = undefined;
    encodePcpMapRequest(&request, .{
        .nonce = nonce,
        .protocol = .udp,
        .local_ip = local_ip,
        .local_port = local_port,
        .lifetime_seconds = 0,
    });

    var bind: net.IpAddress = .{ .ip4 = .unspecified(0) };
    const socket = bind.bind(io, .{ .mode = .dgram, .protocol = .udp }) catch return;
    defer socket.close(io);
    socket.send(io, &gw, &request) catch {};
}

// ==========================================================================
// UPnP IGD — SSDP discovery + device description + SOAP/XML control.
// ==========================================================================

/// The exact SSDP M-SEARCH the igd crate puts on the wire (searching for
/// InternetGatewayDevice:1).
pub const ssdp_search_request: []const u8 =
    "M-SEARCH * HTTP/1.1\r\n" ++
    "Host:239.255.255.250:1900\r\n" ++
    "ST:urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" ++
    "Man:\"ssdp:discover\"\r\n" ++
    "MX:3\r\n" ++
    "\r\n";

const wan_connection_services = [_][]const u8{
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANIPConnection:2",
};

const wan_service_namespace = "urn:schemas-upnp-org:service:WANIPConnection:1";

// --- minimal XML extraction (UPnP control is well-formed XML; the parser
// --- matches tag LOCAL names, so namespace prefixes don't matter) ---

fn isTagDelim(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r' or c == '>' or c == '/';
}

fn tagLocalName(name: []const u8) []const u8 {
    if (std.mem.indexOfScalar(u8, name, ':')) |colon| return name[colon + 1 ..];
    return name;
}

pub const XmlElement = struct {
    inner: []const u8,
    end: usize,
};

/// Find the next `<local_name>` element at or after `start` (any namespace
/// prefix, any attributes). Returns its inner text and the offset past the
/// closing tag. Comments/declarations are skipped; a non-matching tag is
/// descended into (document-order scan).
pub fn xmlFindElement(buf: []const u8, start: usize, local_name: []const u8) ?XmlElement {
    var pos = start;
    while (pos < buf.len) {
        const open = std.mem.indexOfScalarPos(u8, buf, pos, '<') orelse return null;
        if (open + 1 >= buf.len) return null;
        if (buf[open + 1] == '!' or buf[open + 1] == '?') {
            const close = std.mem.indexOfScalarPos(u8, buf, open, '>') orelse return null;
            pos = close + 1;
            continue;
        }
        if (buf[open + 1] == '/') {
            // A closing tag encountered while descending; not a match here.
            const close = std.mem.indexOfScalarPos(u8, buf, open, '>') orelse return null;
            pos = close + 1;
            continue;
        }
        var i = open + 1;
        while (i < buf.len and !isTagDelim(buf[i])) i += 1;
        const tag = buf[open + 1 .. i];
        const content_start = (std.mem.indexOfScalarPos(u8, buf, i, '>') orelse return null) + 1;
        const self_closing = content_start >= 2 and buf[content_start - 2] == '/';
        if (std.ascii.eqlIgnoreCase(tagLocalName(tag), local_name)) {
            if (self_closing) return .{ .inner = "", .end = content_start };
            var scan = content_start;
            while (scan < buf.len) {
                const lt = std.mem.indexOfScalarPos(u8, buf, scan, '<') orelse return null;
                if (lt + 1 < buf.len and buf[lt + 1] == '/') {
                    var j = lt + 2;
                    while (j < buf.len and buf[j] != '>' and !isTagDelim(buf[j])) j += 1;
                    const close_name = buf[lt + 2 .. j];
                    const gt = std.mem.indexOfScalarPos(u8, buf, j, '>') orelse return null;
                    if (std.ascii.eqlIgnoreCase(tagLocalName(close_name), local_name)) {
                        return .{ .inner = buf[content_start..lt], .end = gt + 1 };
                    }
                    scan = gt + 1;
                    continue;
                }
                const gt = std.mem.indexOfScalarPos(u8, buf, lt, '>') orelse return null;
                scan = gt + 1;
            }
            return null;
        }
        pos = content_start;
    }
    return null;
}

/// First `<local_name>` element's trimmed inner text in `buf`.
pub fn xmlElementText(buf: []const u8, local_name: []const u8) ?[]const u8 {
    const el = xmlFindElement(buf, 0, local_name) orelse return null;
    return std.mem.trim(u8, el.inner, " \t\r\n");
}

fn ssdpLocationUrl(datagram: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, datagram, '\n');
    while (lines.next()) |raw_line| {
        const line = std.mem.trim(u8, raw_line, " \t\r");
        if (line.len < 9) continue;
        if (!std.ascii.eqlIgnoreCase(line[0..9], "location:")) continue;
        return std.mem.trim(u8, line[9..], " \t\r");
    }
    return null;
}

const HttpUrlParts = struct {
    uri: std.Uri,
    host: []const u8,
    port: u16,
    path: []const u8,
};

fn splitHttpUrl(url: []const u8) ProbeError!HttpUrlParts {
    const uri = std.Uri.parse(url) catch return error.InvalidUrl;
    if (!std.ascii.eqlIgnoreCase(uri.scheme, "http")) return error.InvalidUrl;
    const host_comp = uri.host orelse return error.InvalidUrl;
    const host = switch (host_comp) {
        .raw => |s| s,
        .percent_encoded => |s| s,
    };
    if (host.len == 0) return error.InvalidUrl;
    const path = switch (uri.path) {
        .raw => |s| s,
        .percent_encoded => |s| s,
    };
    return .{
        .uri = uri,
        .host = host,
        .port = uri.port orelse 80,
        .path = if (path.len == 0) "/" else path,
    };
}

const http = @import("upnp_http.zig");
const Stop = ?*const std.atomic.Value(bool);
// SSDP supplies the URLs. Never let a response grow memory without a cap;
// allow the exact 1 MiB boundary and probe one byte beyond it for EOF.
const MAX_UPNP_BODY: usize = 1 << 20;
const upnp_http_timeout_ms = upnp_search_timeout_ms;
/// GetExternalIPAddress, Add and any conflict retries share this cap.
pub const upnp_mapping_timeout_ms: u64 = 3_000;

fn httpRequest(allocator: std.mem.Allocator, io: std.Io, budget: http.Budget, url: []const u8, soap: ?http.Soap) ProbeError!http.Reply {
    const parts = try splitHttpUrl(url);
    return http.exchange(allocator, io, budget, parts.host, parts.port, parts.uri, soap, MAX_UPNP_BODY) catch |err| switch (err) {
        error.ReplyLost => return if (soap != null) error.ReplyLost else error.HttpFailed,
        error.AlreadyReleased => return error.AlreadyReleased,
        else => return error.HttpFailed,
    };
}

fn httpGetBody(allocator: std.mem.Allocator, io: std.Io, url: []const u8) ProbeError![]u8 {
    return getBefore(allocator, io, url, .{ .end_ms = nowMs(io) +| upnp_http_timeout_ms });
}

fn getBefore(allocator: std.mem.Allocator, io: std.Io, url: []const u8, budget: http.Budget) ProbeError![]u8 {
    const reply = try httpRequest(allocator, io, budget, url, null);
    if (reply.ok_status) return reply.body;
    allocator.free(reply.body);
    return error.HttpFailed;
}

const ControlUrls = struct {
    control: []const u8,
    scpd: []const u8,
};

/// First `<service>` whose serviceType is a WAN connection service; returns
/// its controlURL + SCPDURL (slices into `desc`).
fn parseControlUrls(desc: []const u8) ?ControlUrls {
    var pos: usize = 0;
    while (xmlFindElement(desc, pos, "service")) |svc| : (pos = svc.end) {
        const st = xmlElementText(svc.inner, "serviceType") orelse continue;
        var supported = false;
        for (wan_connection_services) |urn| {
            if (std.mem.eql(u8, st, urn)) {
                supported = true;
                break;
            }
        }
        if (!supported) continue;
        const control = xmlElementText(svc.inner, "controlURL") orelse continue;
        const scpd = xmlElementText(svc.inner, "SCPDURL") orelse continue;
        if (control.len == 0 or scpd.len == 0) continue;
        return .{ .control = control, .scpd = scpd };
    }
    return null;
}

const UpnpSchema = struct {
    add_port_mapping: []const []const u8,
    add_any_port_mapping: ?[]const []const u8,
    delete_port_mapping: ?[]const []const u8,
};

fn collectInArgs(aa: std.mem.Allocator, action_inner: []const u8) ![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    errdefer list.deinit(aa);
    var pos: usize = 0;
    while (xmlFindElement(action_inner, pos, "argument")) |arg| : (pos = arg.end) {
        const dir = xmlElementText(arg.inner, "direction") orelse continue;
        if (!std.mem.eql(u8, dir, "in")) continue;
        const name = xmlElementText(arg.inner, "name") orelse continue;
        try list.append(aa, try aa.dupe(u8, name));
    }
    return try list.toOwnedSlice(aa);
}

fn parseSchema(aa: std.mem.Allocator, scpd: []const u8) ProbeError!UpnpSchema {
    var schema = UpnpSchema{
        .add_port_mapping = &.{},
        .add_any_port_mapping = null,
        .delete_port_mapping = null,
    };
    var saw_add_port_mapping = false;
    var pos: usize = 0;
    while (xmlFindElement(scpd, pos, "action")) |act| : (pos = act.end) {
        const name = xmlElementText(act.inner, "name") orelse continue;
        const args = collectInArgs(aa, act.inner) catch return error.UpnpInvalidResponse;
        if (std.mem.eql(u8, name, "AddPortMapping")) {
            schema.add_port_mapping = args;
            saw_add_port_mapping = true;
        } else if (std.mem.eql(u8, name, "AddAnyPortMapping")) {
            schema.add_any_port_mapping = args;
        } else if (std.mem.eql(u8, name, "DeletePortMapping")) {
            schema.delete_port_mapping = args;
        }
    }
    if (!saw_add_port_mapping) return error.UpnpInvalidResponse;
    return schema;
}

/// A discovered UPnP IGD (WAN connection service): everything needed to map
/// and release without re-searching. All strings are arena-owned.
pub const UpnpGateway = struct {
    arena: std.heap.ArenaAllocator,
    responder: ?net.IpAddress = null,
    http_timeout_ms: u64 = upnp_http_timeout_ms,
    control_url: []const u8,
    add_port_mapping_args: []const []const u8,
    add_any_port_mapping_args: ?[]const []const u8,
    delete_port_mapping_args: ?[]const []const u8,

    pub fn deinit(self: *UpnpGateway) void {
        self.arena.deinit();
        self.* = undefined;
    }
};

fn joinUrl(aa: std.mem.Allocator, base: []const u8, path: []const u8) ![]const u8 {
    if (std.ascii.startsWithIgnoreCase(path, "http://") or std.ascii.startsWithIgnoreCase(path, "https://")) {
        return try aa.dupe(u8, path);
    }
    if (path.len > 0 and path[0] == '/') {
        return try std.fmt.allocPrint(aa, "{s}{s}", .{ base, path });
    }
    return try std.fmt.allocPrint(aa, "{s}/{s}", .{ base, path });
}

/// SSDP discovery + description + SCPD fetch (upstream upnp::probe_available
/// followed by igd's gateway resolution, fused).
pub fn upnpDiscoverGateway(
    allocator: std.mem.Allocator,
    io: std.Io,
    search_target: net.IpAddress,
    budget_ms: u64,
) ProbeError!UpnpGateway {
    return discover(allocator, io, search_target, budget_ms, null);
}

fn discover(allocator: std.mem.Allocator, io: std.Io, search_target: net.IpAddress, budget_ms: u64, stop: Stop) ProbeError!UpnpGateway {
    if (stop) |flag| if (flag.load(.acquire)) return error.AlreadyReleased;
    var bind: net.IpAddress = .{ .ip4 = .unspecified(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer socket.close(io);
    try socket.send(io, &search_target, ssdp_search_request);

    const start_ms = nowMs(io);
    var datagram_buf: [1500]u8 = undefined;

    while (true) {
        if (stop) |flag| if (flag.load(.acquire)) return error.AlreadyReleased;
        const elapsed_ms = nowMs(io) -| start_ms;
        if (elapsed_ms >= budget_ms) break;
        const remaining_ms = budget_ms - elapsed_ms;
        const chunk_ms = @max(@min(remaining_ms, 250), 1);
        const msg = socket.receiveTimeout(io, &datagram_buf, msTimeout(chunk_ms)) catch continue;

        const loc = ssdpLocationUrl(msg.data) orelse continue;
        const parts = splitHttpUrl(loc) catch continue;

        var arena = std.heap.ArenaAllocator.init(allocator);
        errdefer arena.deinit();
        const aa = arena.allocator();

        const base = std.fmt.allocPrint(aa, "http://{s}:{d}", .{ parts.host, parts.port }) catch {
            arena.deinit();
            continue;
        };
        // Retries and both GETs share the search deadline.
        const budget = http.Budget{
            .end_ms = @min(start_ms +| budget_ms, nowMs(io) +| upnp_http_timeout_ms),
            .stop = stop,
            .responder = msg.from,
        };
        const desc = getBefore(allocator, io, loc, budget) catch {
            arena.deinit();
            continue;
        };
        // Copy the control/SCPD paths into the arena BEFORE freeing `desc`:
        // parseControlUrls slices point into it.
        const u = parseControlUrls(desc) orelse {
            allocator.free(desc);
            arena.deinit();
            continue;
        };
        const scpd_path = aa.dupe(u8, u.scpd) catch {
            allocator.free(desc);
            arena.deinit();
            continue;
        };
        const control_path = aa.dupe(u8, u.control) catch {
            allocator.free(desc);
            arena.deinit();
            continue;
        };
        allocator.free(desc);
        const scpd_url = joinUrl(aa, base, scpd_path) catch {
            arena.deinit();
            continue;
        };
        const scpd = getBefore(allocator, io, scpd_url, budget) catch {
            arena.deinit();
            continue;
        };
        defer allocator.free(scpd);
        const schema = parseSchema(aa, scpd) catch {
            arena.deinit();
            continue;
        };
        const control_url = joinUrl(aa, base, control_path) catch {
            arena.deinit();
            continue;
        };
        return .{
            .arena = arena,
            .responder = msg.from,
            .http_timeout_ms = @min(budget_ms, upnp_http_timeout_ms),
            .control_url = control_url,
            .add_port_mapping_args = schema.add_port_mapping,
            .add_any_port_mapping_args = schema.add_any_port_mapping,
            .delete_port_mapping_args = schema.delete_port_mapping,
        };
    }
    return error.UpnpDiscoveryFailed;
}

fn soapActionHeaderValue(comptime action: []const u8) []const u8 {
    return "\"" ++ wan_service_namespace ++ "#" ++ action ++ "\"";
}

/// One SOAP request. Returns ok/fault-code plus the raw response body
/// (caller frees) for response-specific fields.
const SoapResult = struct {
    ok: bool,
    fault_code: ?u16,
    /// Caller-owned copy of the response body.
    body: []u8,
};

fn dupeBody(allocator: std.mem.Allocator, body: []const u8) ProbeError![]u8 {
    return allocator.dupe(u8, body) catch return error.HttpFailed;
}

const nowMs = http.nowMs;

fn soapEnvelopeAlloc(
    allocator: std.mem.Allocator,
    action: []const u8,
    args_xml: []const u8,
) ![]u8 {
    return std.fmt.allocPrint(allocator,
        \\<?xml version="1.0"?>
        \\<s:Envelope s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
        \\<s:Body>
        \\<u:{s} xmlns:u="{s}">
        \\{s}
        \\</u:{s}>
        \\</s:Body>
        \\</s:Envelope>
    , .{ action, wan_service_namespace, args_xml, action });
}

fn upnpSoapAction(
    allocator: std.mem.Allocator,
    io: std.Io,
    budget: http.Budget,
    control_url: []const u8,
    comptime action: []const u8,
    args_xml: []const u8,
    expect_response_tag: []const u8,
) ProbeError!SoapResult {
    const envelope = soapEnvelopeAlloc(allocator, action, args_xml) catch return error.HttpFailed;
    defer allocator.free(envelope);
    const reply = try httpRequest(allocator, io, budget, control_url, .{ .action = soapActionHeaderValue(action), .body = envelope });
    defer allocator.free(reply.body);

    // The reply body is owned by this function's defer; a caller-facing
    // result needs its own copy regardless of the outcome.
    if (xmlFindElement(reply.body, 0, expect_response_tag) != null) {
        return .{ .ok = true, .fault_code = null, .body = try dupeBody(allocator, reply.body) };
    }
    if (xmlFindElement(reply.body, 0, "Fault") != null) {
        var code: ?u16 = null;
        if (xmlElementText(reply.body, "errorCode")) |t| {
            code = std.fmt.parseInt(u16, t, 10) catch null;
        }
        return .{ .ok = false, .fault_code = code, .body = try dupeBody(allocator, reply.body) };
    }
    return error.UpnpInvalidResponse;
}

const UpnpArgValues = struct {
    external_port: u16,
    local_ip: [4]u8,
    local_port: u16,
    lease_seconds: u32,
    description: []const u8,
};

/// Append `<Name>value</Name>` for known UPnP mapping arguments (the igd
/// crate renders schema arguments in the device's declared order and skips
/// unknown ones); returns false for an unrecognized argument name.
fn appendUpnpArg(
    out: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    name: []const u8,
    v: UpnpArgValues,
) !bool {
    var tmp: [48]u8 = undefined;
    const text: []const u8 = if (std.mem.eql(u8, name, "NewEnabled"))
        "1"
    else if (std.mem.eql(u8, name, "NewExternalPort"))
        try std.fmt.bufPrint(&tmp, "{d}", .{v.external_port})
    else if (std.mem.eql(u8, name, "NewInternalClient"))
        try std.fmt.bufPrint(&tmp, "{d}.{d}.{d}.{d}", .{ v.local_ip[0], v.local_ip[1], v.local_ip[2], v.local_ip[3] })
    else if (std.mem.eql(u8, name, "NewInternalPort"))
        try std.fmt.bufPrint(&tmp, "{d}", .{v.local_port})
    else if (std.mem.eql(u8, name, "NewLeaseDuration"))
        try std.fmt.bufPrint(&tmp, "{d}", .{v.lease_seconds})
    else if (std.mem.eql(u8, name, "NewPortMappingDescription"))
        v.description
    else if (std.mem.eql(u8, name, "NewProtocol"))
        "UDP"
    else if (std.mem.eql(u8, name, "NewRemoteHost"))
        ""
    else
        return false;
    try out.print(allocator, "<{s}>{s}</{s}>", .{ name, text, name });
    return true;
}

fn buildArgsXml(
    allocator: std.mem.Allocator,
    schema: []const []const u8,
    v: UpnpArgValues,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (schema) |name| {
        _ = try appendUpnpArg(&out, allocator, name, v);
    }
    return try out.toOwnedSlice(allocator);
}

fn randomExternalPort(io: std.Io) u16 {
    var b: [2]u8 = undefined;
    io.random(&b);
    const raw = std.mem.readInt(u16, &b, .little);
    return 32768 + raw % (65535 - 32768);
}

fn upnpGetExternalIp(
    allocator: std.mem.Allocator,
    io: std.Io,
    gateway: *const UpnpGateway,
    budget: http.Budget,
) ProbeError![4]u8 {
    const r = try upnpSoapAction(allocator, io, budget, gateway.control_url, "GetExternalIPAddress", "", "GetExternalIPAddressResponse");
    defer allocator.free(r.body);
    if (!r.ok) return error.UpnpFault;
    const text = xmlElementText(r.body, "NewExternalIPAddress") orelse return error.UpnpInvalidResponse;
    const addr = ip_text.parse(text, 0) catch return error.UpnpInvalidResponse;
    switch (addr) {
        .ip4 => |a| return a.bytes,
        .ip6 => return error.NotIpv4,
    }
}

fn upnpDeleteArgsXml(
    allocator: std.mem.Allocator,
    schema: []const []const u8,
    external_port: u16,
) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (schema) |name| {
        var tmp: [16]u8 = undefined;
        const text: []const u8 = if (std.mem.eql(u8, name, "NewExternalPort"))
            try std.fmt.bufPrint(&tmp, "{d}", .{external_port})
        else if (std.mem.eql(u8, name, "NewProtocol"))
            "UDP"
        else if (std.mem.eql(u8, name, "NewRemoteHost"))
            ""
        else
            continue;
        try out.print(allocator, "<{s}>{s}</{s}>", .{ name, text, name });
    }
    return try out.toOwnedSlice(allocator);
}

pub const UpnpMapping = struct {
    /// Owned; released with the mapping (DeletePortMapping) at release time.
    gateway: UpnpGateway,
    external_ip: [4]u8,
    external_port: u16,
};

pub const UpnpMapOptions = struct {
    search_target: net.IpAddress,
    local_ip: [4]u8,
    local_port: u16,
    preferred_external_port: u16 = 0,
    budget_ms: u64 = upnp_search_timeout_ms,
    stop: Stop = null,
};

/// Create a UPnP IGD mapping (upstream upnp::Mapping::new): discover a
/// gateway (unless one is passed in — ownership transfers either way),
/// GetExternalIPAddress, then AddPortMapping with the preferred external
/// port when provided, else the AddAnyPortMapping / random-port retry
/// machinery from the igd crate.
pub fn upnpMap(
    allocator: std.mem.Allocator,
    io: std.Io,
    opts: UpnpMapOptions,
    discovered: ?UpnpGateway,
) ProbeError!UpnpMapping {
    var gw = discovered orelse try discover(allocator, io, opts.search_target, opts.budget_ms, opts.stop);
    errdefer if (discovered == null) gw.deinit();

    // All SOAP attempts share one budget, including conflict retries.
    gw.http_timeout_ms = @min(opts.budget_ms, upnp_http_timeout_ms);
    const mapping_ms = gw.http_timeout_ms * upnp_mapping_timeout_ms / upnp_search_timeout_ms;
    const budget = http.Budget{ .end_ms = nowMs(io) +| mapping_ms, .stop = opts.stop, .responder = gw.responder };
    const external_ip = try upnpGetExternalIp(allocator, io, &gw, budget);
    const values = UpnpArgValues{
        .external_port = undefined,
        .local_ip = opts.local_ip,
        .local_port = opts.local_port,
        .lease_seconds = upnp_lease_duration_seconds,
        .description = upnp_mapping_description,
    };

    if (opts.preferred_external_port != 0) {
        var v = values;
        v.external_port = opts.preferred_external_port;
        const args = buildArgsXml(allocator, gw.add_port_mapping_args, v) catch return error.HttpFailed;
        defer allocator.free(args);
        const r = try addPort(allocator, io, budget, &gw, opts.preferred_external_port, "AddPortMapping", args, v);
        defer allocator.free(r.body);
        if (r.ok) {
            return .{ .gateway = gw, .external_ip = external_ip, .external_port = opts.preferred_external_port };
        }
        // fall through to any-port, as igd does
    }

    if (gw.add_any_port_mapping_args) |schema| {
        var v = values;
        v.external_port = randomExternalPort(io);
        const args = buildArgsXml(allocator, schema, v) catch return error.HttpFailed;
        defer allocator.free(args);
        const r = try addPort(allocator, io, budget, &gw, opts.preferred_external_port, "AddAnyPortMapping", args, v);
        defer allocator.free(r.body);
        if (!r.ok) {
            if (r.fault_code != null and r.fault_code.? == 728) return error.UpnpNoPorts;
            return error.UpnpFault;
        }
        const port_text = xmlElementText(r.body, "NewReservedPort") orelse return error.UpnpInvalidResponse;
        const port = std.fmt.parseInt(u16, port_text, 10) catch return error.UpnpInvalidResponse;
        if (port == 0) return error.ZeroExternalPort;
        return .{ .gateway = gw, .external_ip = external_ip, .external_port = port };
    }

    // No AddAnyPortMapping on this device: AddPortMapping with random ports
    // (retry on 718 ConflictInMappingEntry; 724 → retry once with identical
    // internal/external ports), up to 20 attempts — the igd crate's fallback.
    var attempts: u8 = 0;
    while (attempts < 20) : (attempts += 1) {
        var v = values;
        v.external_port = randomExternalPort(io);
        const args = buildArgsXml(allocator, gw.add_port_mapping_args, v) catch return error.HttpFailed;
        defer allocator.free(args);
        const r = try addPort(allocator, io, budget, &gw, opts.preferred_external_port, "AddPortMapping", args, v);
        defer allocator.free(r.body);
        if (r.ok) {
            return .{ .gateway = gw, .external_ip = external_ip, .external_port = v.external_port };
        }
        if (r.fault_code) |code| {
            if (code == 718) continue; // conflict → new random port
            if (code == 724) {
                // SamePortValuesRequired → once with internal as external.
                var sv = values;
                sv.external_port = opts.local_port;
                const sargs = buildArgsXml(allocator, gw.add_port_mapping_args, sv) catch return error.HttpFailed;
                defer allocator.free(sargs);
                const sr = try addPort(allocator, io, budget, &gw, opts.preferred_external_port, "AddPortMapping", sargs, sv);
                defer allocator.free(sr.body);
                if (sr.ok) {
                    return .{ .gateway = gw, .external_ip = external_ip, .external_port = opts.local_port };
                }
                return error.UpnpFault;
            }
        }
        return error.UpnpFault;
    }
    return error.UpnpNoPorts;
}

fn addPort(
    allocator: std.mem.Allocator,
    io: std.Io,
    budget: http.Budget,
    gw: *const UpnpGateway,
    held_port: u16,
    comptime action: []const u8,
    args: []const u8,
    values: UpnpArgValues,
) ProbeError!SoapResult {
    return upnpSoapAction(allocator, io, budget, gw.control_url, action, args, action ++ "Response") catch |err| {
        // A preferred port remains owned by the lifecycle, including during
        // post-expiry retries. A lost renewal must not tear it down. Compare
        // the actual port: even a fallback can select the held port again.
        if (err == error.ReplyLost and values.external_port != held_port)
            cleanupLostGrant(allocator, io, gw, values);
        return err;
    };
}

// The missing reply might have been a conflict. Only compensate a confirmed
// grant to our internal address and port. AddAny may have used another port;
// never guess it. Lookup and delete share one release deadline.
fn cleanupLostGrant(allocator: std.mem.Allocator, io: std.Io, gw: *const UpnpGateway, values: UpnpArgValues) void {
    const budget = releaseBudget(io, gw);
    const args = upnpDeleteArgsXml(allocator, &.{ "NewRemoteHost", "NewExternalPort", "NewProtocol" }, values.external_port) catch return;
    defer allocator.free(args);
    const entry = upnpSoapAction(allocator, io, budget, gw.control_url, "GetSpecificPortMappingEntry", args, "GetSpecificPortMappingEntryResponse") catch return;
    defer allocator.free(entry.body);
    if (!entry.ok) return;
    const response = xmlFindElement(entry.body, 0, "GetSpecificPortMappingEntryResponse") orelse return;
    const host = xmlElementText(response.inner, "NewInternalClient") orelse return;
    const ip = net.Ip4Address.parse(host, 0) catch return;
    const port = std.fmt.parseInt(u16, xmlElementText(response.inner, "NewInternalPort") orelse return, 10) catch return;
    if (port != values.local_port or !std.mem.eql(u8, &ip.bytes, &values.local_ip)) return;
    deleteBefore(allocator, io, gw, values.external_port, budget);
}

fn releaseBudget(io: std.Io, gateway: *const UpnpGateway) http.Budget {
    return .{ .end_ms = nowMs(io) +| gateway.http_timeout_ms, .responder = gateway.responder };
}

/// DeletePortMapping — best-effort (release is a notification path).
pub fn upnpRelease(
    allocator: std.mem.Allocator,
    io: std.Io,
    gateway: *const UpnpGateway,
    external_port: u16,
) void {
    deleteBefore(allocator, io, gateway, external_port, releaseBudget(io, gateway));
}

fn deleteBefore(allocator: std.mem.Allocator, io: std.Io, gateway: *const UpnpGateway, external_port: u16, budget: http.Budget) void {
    const schema = gateway.delete_port_mapping_args orelse return;
    const args = upnpDeleteArgsXml(allocator, schema, external_port) catch return;
    defer allocator.free(args);
    const r = upnpSoapAction(allocator, io, budget, gateway.control_url, "DeletePortMapping", args, "DeletePortMappingResponse") catch return;
    allocator.free(r.body);
}

fn ssdpDefaultTargetAddress() net.IpAddress {
    return net.IpAddress.parse(ssdp_default_target[0..ssdp_default_target.len], 0) catch unreachable;
}

// ==========================================================================
// Client — the mapping lifecycle: probe ALL protocols, map with the best
// that answers, renew at half the granted lifetime, delete on release.
// ==========================================================================

pub const MappingProtocol = enum { nat_pmp, pcp, upnp };

pub const ProbeOutput = struct {
    upnp: bool = false,
    pcp: bool = false,
    nat_pmp: bool = false,
};

pub const ExternalAddr = struct {
    ip: [4]u8,
    port: u16,
};

pub const Client = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    /// NAT-PMP/PCP gateway (the established env/option seam).
    gateway: net.IpAddress,
    local_ip: [4]u8,
    local_port: u16,
    /// SSDP search target; null → the standard 239.255.255.250:1900
    /// multicast. An explicit target is the hermetic test seam.
    upnp_search_target: ?net.IpAddress = null,
    recv_timeout_ms: u64 = pcp_recv_timeout_ms,
    upnp_search_budget_ms: u64 = upnp_search_timeout_ms,
    renew_backoff_ms: u64 = renew_failure_backoff_ms,

    mu: std.Io.Mutex = .init,
    published: ?ExternalAddr = null,
    mapping: ?ActiveMapping = null,

    probe_result: ProbeOutput = .{},
    probe_upnp_gateway: ?UpnpGateway = null,

    // Serializes acquisition and group ownership, never taken by the worker.
    // release marks `released` under mu before waiting for an in-flight grant.
    lifecycle: std.Io.Mutex = .init,
    mapping_ready: std.Io.Event = .unset,
    group: std.Io.Group = .init,
    stop_requested: std.atomic.Value(bool) = .init(false),
    loop_running: bool = false,
    released: bool = false,

    /// Optional change notification: invoked when the PUBLISHED external
    /// address changes — initial procurement (acquire), a renewal whose
    /// granted external differs, and post-loss reacquisition. Upstream
    /// feeds a watch channel into magicsock; this is the Zig seam (the
    /// endpoint installs a hook that re-adds the external address to its
    /// advertised set). The hook is invoked OUTSIDE `mu`, in whichever
    /// task observed the change, and never after `release()` returns:
    /// `release()` joins the renewal group (`group.cancel` blocks until
    /// the loop is done), so a caller that released the client has the
    /// no-live-hook guarantee for free.
    on_external_change: ?*const fn (context: *anyopaque, external: ExternalAddr) void = null,
    external_change_ctx: ?*anyopaque = null,

    pub const ActiveMapping = struct {
        protocol: MappingProtocol,
        external_ip: [4]u8,
        external_port: u16,
        lifetime_seconds: u32,
        pcp_nonce: [12]u8 = .{0} ** 12,
        upnp_gateway: ?UpnpGateway = null,

        fn halfLifetimeMs(self: *const ActiveMapping) u64 {
            return @as(u64, self.lifetime_seconds) * 500;
        }
    };

    pub fn init(
        allocator: std.mem.Allocator,
        io: std.Io,
        gateway: net.IpAddress,
        local_ip: [4]u8,
        local_port: u16,
    ) Client {
        return .{
            .allocator = allocator,
            .io = io,
            .gateway = gateway,
            .local_ip = local_ip,
            .local_port = local_port,
        };
    }

    /// Probe all three protocols and map with the best that answers:
    /// available-first (PCP, then NAT-PMP, then UPnP — upstream priority),
    /// with the remaining protocols as fallback attempts (a mapping attempt
    /// that fails falls through to the next protocol rather than waiting
    /// for an outside re-procure).
    /// Idempotent while mapped: returns the live address without another
    /// request. During post-expiry reacquisition the existing worker owns
    /// procurement; return MappingUnavailable rather than race that worker.
    pub fn acquire(self: *Client) ProbeError!ExternalAddr {
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        {
            self.mu.lockUncancelable(self.io);
            defer self.mu.unlock(self.io);
            if (self.released) return error.AlreadyReleased;
            if (self.loop_running) return self.published orelse error.MappingUnavailable;
            // Reserve the worker before sending even a probe. It waits for
            // the first complete mapping, or is joined on every error path.
            self.mapping_ready.reset();
            try self.group.concurrent(self.io, runLoop, .{self});
            self.loop_running = true;
        }
        errdefer self.stopLoop();
        self.probeAll();
        defer self.clearProbeGateway();
        const order = self.candidateOrder();
        var last_err: ProbeError = error.AllProtocolsFailed;
        for (order.list[0..order.len]) |protocol| {
            if (self.stop_requested.load(.acquire)) return error.AlreadyReleased;
            const m = self.attempt(protocol, null, null) catch |err| {
                last_err = err;
                continue;
            };
            self.mu.lockUncancelable(self.io);
            if (self.released) {
                self.mu.unlock(self.io);
                // The gateway may have granted a lease after release began.
                self.releaseMapping(m);
                return error.AlreadyReleased;
            }
            self.setMappingLocked(m);
            self.mu.unlock(self.io);
            self.mapping_ready.set(self.io);
            return .{ .ip = m.external_ip, .port = m.external_port };
        }
        return if (self.stop_requested.load(.acquire)) error.AlreadyReleased else last_err;
    }

    /// The observed external address (lock-free-ish read under the client
    /// mutex); null when nothing is currently mapped/published.
    pub fn externalAddress(self: *Client) ?ExternalAddr {
        self.mu.lockUncancelable(self.io);
        defer self.mu.unlock(self.io);
        return self.published;
    }

    /// Stop the renewal loop, delete the mapping on the gateway (protocol-
    /// specific), and clear the published address. Idempotent.
    pub fn release(self: *Client) void {
        self.mu.lockUncancelable(self.io);
        self.released = true;
        self.stop_requested.store(true, .release);
        self.mu.unlock(self.io);

        // Never hold mu while waiting for acquisition, the worker, or I/O.
        // Join before taking the lease: a renewal already on the wire may
        // complete with a different grant, which is the one we must delete.
        self.lifecycle.lockUncancelable(self.io);
        defer self.lifecycle.unlock(self.io);
        self.stopLoop();
        self.mu.lockUncancelable(self.io);
        const mapping = self.mapping;
        self.mapping = null;
        self.published = null;
        self.mu.unlock(self.io);
        if (mapping) |m| self.releaseMapping(m);
    }

    // Only the lifecycle owner may join or reuse the group. A startup
    // failure cancels the wait without permanently releasing the client.
    fn stopLoop(self: *Client) void {
        if (!self.loop_running) return;
        self.group.cancel(self.io);
        self.loop_running = false;
    }

    fn clearProbeGateway(self: *Client) void {
        self.mu.lockUncancelable(self.io);
        var gateway = self.probe_upnp_gateway;
        self.probe_upnp_gateway = null;
        self.mu.unlock(self.io);
        if (gateway) |*g| g.deinit();
    }

    fn releaseMapping(self: *Client, mapping: ActiveMapping) void {
        var m = mapping;
        defer freeMappingResources(&m);
        switch (m.protocol) {
            .nat_pmp => releaseNatPmpUdpMapping(self.io, self.gateway, self.local_port),
            .pcp => releasePcpUdpMapping(self.io, self.gateway, self.local_ip, self.local_port, m.pcp_nonce),
            .upnp => if (m.upnp_gateway) |*g| upnpRelease(self.allocator, self.io, g, m.external_port),
        }
    }

    // ------- internals -------

    // Worst-case router waits for acquisition: two UDP probes, PCP MAP,
    // NAT-PMP MAP + address, two discoveries (probe and fallback), one
    // SOAP budget and one compensating delete. Release joins at most one
    // in-flight exchange, plus cleanup of uncertain and held leases.
    fn probeAll(self: *Client) void {
        const t = msTimeout(self.recv_timeout_ms);
        if (self.stop_requested.load(.acquire)) return;
        var result = ProbeOutput{};
        result.nat_pmp = blk: {
            _ = probeNatPmpExternalAddress(self.io, self.gateway, t) catch break :blk false;
            break :blk true;
        };
        if (self.stop_requested.load(.acquire)) return;
        result.pcp = blk: {
            probePcpAnnounce(self.io, self.gateway, self.local_ip, t) catch break :blk false;
            break :blk true;
        };

        const target = self.upnp_search_target orelse ssdpDefaultTargetAddress();
        const discovered = discover(self.allocator, self.io, target, self.upnp_search_budget_ms, &self.stop_requested) catch null;
        result.upnp = discovered != null;

        self.mu.lockUncancelable(self.io);
        if (self.probe_upnp_gateway) |*g| g.deinit();
        self.probe_upnp_gateway = discovered;
        self.probe_result = result;
        self.mu.unlock(self.io);
    }

    /// Availability-first order (upstream preference PCP > NAT-PMP > UPnP)
    /// with the remaining protocols appended as fallback attempts. With no
    /// probe signal at all: UPnP first (its discovery is gateway-less),
    /// then PCP, then NAT-PMP.
    fn candidateOrder(self: *Client) struct { list: [3]MappingProtocol, len: usize } {
        var list: [3]MappingProtocol = undefined;
        var n: usize = 0;
        const add = struct {
            fn f(l: *[3]MappingProtocol, count: *usize, p: MappingProtocol) void {
                for (l[0..count.*]) |existing| {
                    if (existing == p) return;
                }
                l[count.*] = p;
                count.* += 1;
            }
        }.f;

        self.mu.lockUncancelable(self.io);
        const probe = self.probe_result;
        self.mu.unlock(self.io);

        if (probe.pcp) add(&list, &n, .pcp);
        if (probe.nat_pmp) add(&list, &n, .nat_pmp);
        add(&list, &n, .upnp); // enable_upnp is default-true upstream: always eligible
        add(&list, &n, .pcp);
        add(&list, &n, .nat_pmp);
        return .{ .list = list, .len = n };
    }

    /// Attempt one mapping protocol. A PCP nonce is supplied only for a
    /// renewal; initial procurement and post-loss reacquisition pass null and
    /// mint a new mapping identity here at the lifecycle boundary.
    fn attempt(
        self: *Client,
        protocol: MappingProtocol,
        preferred: ?ExternalAddr,
        renewal_pcp_nonce: ?[12]u8,
    ) ProbeError!ActiveMapping {
        if (self.stop_requested.load(.acquire)) return error.AlreadyReleased;
        const t = msTimeout(self.recv_timeout_ms);
        switch (protocol) {
            .pcp => {
                var minted_nonce: [12]u8 = undefined;
                const nonce = renewal_pcp_nonce orelse blk: {
                    self.io.random(&minted_nonce);
                    break :blk minted_nonce;
                };
                const m = try pcpMapUdp(
                    self.io,
                    self.gateway,
                    self.local_ip,
                    self.local_port,
                    nonce,
                    if (preferred) |p| p.ip else null,
                    if (preferred) |p| p.port else 0,
                    t,
                );
                return .{
                    .protocol = .pcp,
                    .external_ip = m.external_ip,
                    .external_port = m.external_port,
                    .lifetime_seconds = m.lifetime_seconds,
                    // Preserve the active mapping identity on renewal rather
                    // than accepting a newly generated request nonce.
                    .pcp_nonce = nonce,
                };
            },
            .nat_pmp => {
                const suggested: u16 = if (preferred) |p| p.port else 0;
                const m = try probeNatPmpUdpMapping(
                    self.io,
                    self.gateway,
                    self.local_port,
                    suggested,
                    nat_pmp_requested_lifetime_seconds,
                    t,
                );
                if (m.internal_port != self.local_port) return error.PortMismatch;
                if (m.external_port == 0) return error.ZeroExternalPort;
                // Initial MAP has already succeeded. A failed public-IP
                // follow-up must not orphan the lease, including on release.
                errdefer if (preferred == null) releaseNatPmpUdpMapping(self.io, self.gateway, self.local_port);
                if (self.stop_requested.load(.acquire)) return error.AlreadyReleased;
                const ext = try probeNatPmpExternalAddress(self.io, self.gateway, t);
                return .{
                    .protocol = .nat_pmp,
                    .external_ip = ext.public_ip,
                    .external_port = m.external_port,
                    .lifetime_seconds = m.lifetime_seconds,
                };
            },
            .upnp => {
                self.mu.lockUncancelable(self.io);
                const cached = self.probe_upnp_gateway;
                self.probe_upnp_gateway = null;
                self.mu.unlock(self.io);

                const target = self.upnp_search_target orelse ssdpDefaultTargetAddress();
                const m = upnpMap(self.allocator, self.io, .{
                    .search_target = target,
                    .local_ip = self.local_ip,
                    .local_port = self.local_port,
                    .preferred_external_port = if (preferred) |p| p.port else 0,
                    .budget_ms = self.upnp_search_budget_ms,
                    .stop = &self.stop_requested,
                }, cached) catch |err| {
                    if (cached) |c| {
                        var owned = c;
                        owned.deinit();
                    }
                    return err;
                };
                return .{
                    .protocol = .upnp,
                    .external_ip = m.external_ip,
                    .external_port = m.external_port,
                    .lifetime_seconds = upnp_lease_duration_seconds,
                    .upnp_gateway = m.gateway,
                };
            },
        }
    }

    fn attemptAny(self: *Client, preferred: ?ExternalAddr) ?ActiveMapping {
        const order = self.candidateOrder();
        var i: usize = 0;
        while (i < order.len) : (i += 1) {
            const m = self.attempt(order.list[i], preferred, null) catch continue;
            return m;
        }
        return null;
    }

    /// Set `self.mapping` (caller holds `mu`), publishing the external
    /// address. Frees any replaced mapping's owned resources.
    fn setMappingLocked(self: *Client, m: ActiveMapping) void {
        if (self.mapping) |*old| freeMappingResources(old);
        self.mapping = m;
        self.published = .{ .ip = m.external_ip, .port = m.external_port };
    }

    fn freeMappingResources(m: *ActiveMapping) void {
        if (m.upnp_gateway) |*g| g.deinit();
        m.upnp_gateway = null;
    }

    /// Publish the change hook when the external address changed. Callers
    /// hold `mu`; the hook itself runs after the unlock (re-entrant into
    /// the owner's lock-free endpoint API; never into the client mutex).
    fn changeHookLocked(self: *const Client, prev: ?ExternalAddr, new: ExternalAddr) ?*const fn (*anyopaque, ExternalAddr) void {
        if (self.on_external_change == null) return null;
        if (prev) |p| if (std.meta.eql(p, new)) return null;
        return self.on_external_change;
    }

    fn fireChangeHook(self: *const Client, hook: *const fn (*anyopaque, ExternalAddr) void, external: ExternalAddr) void {
        hook(self.external_change_ctx.?, external);
    }

    fn sleepInterruptible(self: *Client, ms_value: u64) bool {
        msTimeout(ms_value).sleep(self.io) catch return false;
        return true;
    }

    /// Renewal loop (upstream CurrentMapping/Service semantics): renew at
    /// half the granted lifetime (suggesting the current external so the
    /// gateway keeps the port); a failed renewal holds until the full
    /// lifetime, then clears the published address and re-acquires (with a
    /// backoff retry until success — a hardening superset of upstream,
    /// which waits for an external procure).
    fn runLoop(self: *Client) void {
        self.mapping_ready.wait(self.io) catch return;
        while (!self.stop_requested.load(.acquire)) {
            var current: ActiveMapping = undefined;
            var half_ms: u64 = undefined;
            var current_ext: ExternalAddr = undefined;
            {
                self.mu.lockUncancelable(self.io);
                current = self.mapping orelse {
                    self.mu.unlock(self.io);
                    return;
                };
                half_ms = current.halfLifetimeMs();
                current_ext = .{ .ip = current.external_ip, .port = current.external_port };
                self.mu.unlock(self.io);
            }

            if (!self.sleepInterruptible(half_ms)) return;
            if (self.stop_requested.load(.acquire)) return;

            // Renewal stays on the active protocol and suggests the active
            // external address. PCP's stored MAP nonce is the mapping
            // identity, so it is passed verbatim instead of minting a nonce.
            // Network I/O runs cancel-blocked: canceling mid-request leaves
            // the socket in a state its close cannot clean up (observed
            // panic); the sleeps above are the loop's cancellation points.
            const prev_prot = self.io.swapCancelProtection(.blocked);
            const renewal = self.attempt(
                current.protocol,
                current_ext,
                if (current.protocol == .pcp) current.pcp_nonce else null,
            ) catch null;
            _ = self.io.swapCancelProtection(prev_prot);
            if (renewal) |new_m| {
                self.mu.lockUncancelable(self.io);
                if (self.released) {
                    self.setMappingLocked(new_m); // release takes this after joining
                    self.mu.unlock(self.io);
                    return;
                }
                const prev_ext = self.published;
                self.setMappingLocked(new_m);
                const new_ext = ExternalAddr{ .ip = new_m.external_ip, .port = new_m.external_port };
                const hook = self.changeHookLocked(prev_ext, new_ext);
                self.mu.unlock(self.io);
                // A renewal that CHANGED the granted external is otherwise
                // only visible via externalAddress()/portMapping(); the hook
                // re-publishes it so the owner's advertised set (and every
                // parked address watcher) learns the change.
                if (hook) |h| self.fireChangeHook(h, new_ext);
                continue;
            }
            // (renewal failed — expire path below)

            // Renewal failed: the mapping is still assumed valid until its
            // full lifetime (upstream Expired event).
            if (!self.sleepInterruptible(half_ms)) return;
            if (self.stop_requested.load(.acquire)) return;

            self.mu.lockUncancelable(self.io);
            self.published = null;
            self.mu.unlock(self.io);

            var reacquired = false;
            while (!self.stop_requested.load(.acquire) and !reacquired) {
                const prev_prot2 = self.io.swapCancelProtection(.blocked);
                const reattempt = self.attemptAny(current_ext);
                _ = self.io.swapCancelProtection(prev_prot2);
                if (reattempt) |new_m| {
                    self.mu.lockUncancelable(self.io);
                    if (self.released) {
                        self.setMappingLocked(new_m); // release takes this after joining
                        self.mu.unlock(self.io);
                        return;
                    }
                    const prev_ext = self.published; // null: the expiry path cleared it
                    self.setMappingLocked(new_m);
                    const new_ext = self.published.?;
                    const hook = self.changeHookLocked(prev_ext, new_ext);
                    self.mu.unlock(self.io);
                    // Re-publication after mapping loss rides the same seam.
                    if (hook) |h| self.fireChangeHook(h, new_ext);
                    reacquired = true;
                } else if (!self.sleepInterruptible(self.renew_backoff_ms)) {
                    return;
                }
            }
        }
    }
};

// ==========================================================================
// Tests
// ==========================================================================

test "NAT-PMP external address request is the real two-byte opcode" {
    try std.testing.expectEqualSlices(u8, &.{ 0, 0 }, &NatPmpExternalAddressRequest);
}

test "NAT-PMP external address response parser accepts success response" {
    const parsed = try parseNatPmpExternalAddressResponse(&.{
        0,   128,
        0,   0,
        0,   0,
        0,   7,
        203, 0,
        113, 9,
    });
    try std.testing.expectEqual(@as(u32, 7), parsed.epoch_seconds);
    try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 9 }, &parsed.public_ip);
}

test "NAT-PMP UDP mapping response parser accepts success response" {
    const parsed = try parseNatPmpUdpMappingResponse(&.{
        0, 129,
        0, 0,
        0, 0,
        0, 9,
        0x1F, 0x90, // internal 8080
        0x9C, 0x40, // external 40000
        0,    0,
        0,    60,
    });
    try std.testing.expectEqual(@as(u16, 8080), parsed.internal_port);
    try std.testing.expectEqual(@as(u16, 40000), parsed.external_port);
    try std.testing.expectEqual(@as(u32, 60), parsed.lifetime_seconds);
    try std.testing.expectError(
        error.UnsupportedOpcode,
        parseNatPmpUdpMappingResponse(&.{ 0, 128, 0, 0, 0, 0, 0, 9, 0x1F, 0x90, 0x9C, 0x40, 0, 0, 0, 60 }),
    );
}

// Real wire exercising over loopback UDP sockets: a responder speaking the
// real NAT-PMP wire format answers the external-address and UDP-mapping
// probes; the probes must parse what a real gateway would send. A probe that
// skipped the network or hardcoded the answer fails here.
test "NAT-PMP probes complete against a real loopback responder" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Responder = struct {
        io: std.Io,
        socket: net.Socket,
        stopped: std.atomic.Value(bool) = .init(false),
        saw_external_request: std.atomic.Value(bool) = .init(false),
        saw_mapping_request: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            defer self.socket.close(self.io);
            var buf: [64]u8 = undefined;
            while (!self.stopped.load(.acquire)) {
                const msg = self.socket.receiveTimeout(self.io, &buf, .{
                    .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
                }) catch continue;
                if (msg.data.len >= 2 and msg.data[0] == 0 and msg.data[1] == 0) {
                    _ = self.saw_external_request.swap(true, .acq_rel);
                    var resp: [12]u8 = .{ 0, 128, 0, 0, 0, 0, 0, 42, 203, 0, 113, 7 };
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                } else if (msg.data.len >= 12 and msg.data[0] == 0 and msg.data[1] == 1) {
                    _ = self.saw_mapping_request.swap(true, .acq_rel);
                    var resp: [16]u8 = undefined;
                    resp[0] = 0;
                    resp[1] = 129;
                    @memset(resp[2..4], 0);
                    std.mem.writeInt(u32, resp[4..8], 42, .big); // epoch
                    @memcpy(resp[8..10], msg.data[4..6]); // echo internal port
                    std.mem.writeInt(u16, resp[10..12], 40000, .big);
                    std.mem.writeInt(u32, resp[12..16], 60, .big);
                    self.socket.send(self.io, &msg.from, &resp) catch {};
                }
            }
        }
    };

    // The responder socket is bound by the MAIN thread on an ephemeral port
    // before the thread spawns: a fixed 5351 bind races other tests'
    // responders under the parallel runner, and a thread-side bind races the
    // first probe request (single shot, lost packet → timeout).
    var responder_bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const responder_socket = try responder_bind.bind(io, .{ .mode = .dgram, .protocol = .udp });

    var responder: Responder = .{ .io = io, .socket = responder_socket };
    const thread = try std.Thread.spawn(.{}, Responder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        thread.join();
    }

    const gateway = net.IpAddress{ .ip4 = .loopback(responder_socket.address.getPort()) };
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } };

    const ext = try probeNatPmpExternalAddress(io, gateway, timeout);
    try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 7 }, &ext.public_ip);
    try std.testing.expectEqual(@as(u32, 42), ext.epoch_seconds);

    const mapping = try probeNatPmpUdpMapping(io, gateway, 5361, 0, 60, timeout);
    try std.testing.expectEqual(@as(u16, 5361), mapping.internal_port);
    try std.testing.expectEqual(@as(u16, 40000), mapping.external_port);
    try std.testing.expectEqual(@as(u32, 60), mapping.lifetime_seconds);

    try std.testing.expect(responder.saw_external_request.load(.acquire));
    try std.testing.expect(responder.saw_mapping_request.load(.acquire));
}

test "NAT-PMP release encodes the RFC 6886 §3.4 delete request" {
    var req: [12]u8 = undefined;
    encodeNatPmpMappingRequest(&req, 8080, 0, 0);
    try std.testing.expectEqualSlices(u8, &.{
        0, 1, // version 0, UDP mapping opcode
        0, 0, // reserved
        0x1F, 0x90, // internal 8080
        0, 0, // suggested external MUST be 0 on delete
        0, 0,
        0, 0, // lifetime 0 = delete
    }, &req);
}

test "PCP ANNOUNCE request is the RFC 6887 header with IPv4-mapped client" {
    var req: [24]u8 = undefined;
    encodePcpAnnounceRequest(&req, .{ 192, 168, 1, 50 });
    var expected: [24]u8 = .{
        2, 0, // version 2, ANNOUNCE opcode
        0, 0, // reserved
        0, 0,
        0,    0, // lifetime 0
        0,    0,
        0,    0,
        0,    0,
        0,    0,
        0,    0,
        0xff, 0xff,
        192,  168,
        1,    50,
    };
    try std.testing.expectEqualSlices(u8, &expected, &req);
}

test "PCP MAP request is the RFC 6887 header + 36-byte MAP payload" {
    var req: [60]u8 = undefined;
    encodePcpMapRequest(&req, .{
        .nonce = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 },
        .protocol = .udp,
        .local_ip = .{ 192, 168, 1, 50 },
        .local_port = 5361,
        .preferred_external_port = 0,
        .lifetime_seconds = 3600,
    });
    try std.testing.expectEqual(@as(u8, 2), req[0]); // version
    try std.testing.expectEqual(@as(u8, 1), req[1]); // MAP opcode
    try std.testing.expectEqual(@as(u32, 3600), std.mem.readInt(u32, req[4..8], .big));
    // client ip is IPv4-mapped
    try std.testing.expectEqual(@as(u8, 0xff), req[18]);
    try std.testing.expectEqual(@as(u8, 0xff), req[19]);
    try std.testing.expectEqualSlices(u8, &.{ 192, 168, 1, 50 }, req[20..24]);
    // MAP payload
    try std.testing.expectEqualSlices(u8, &.{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }, req[24..36]);
    try std.testing.expectEqual(@as(u8, 17), req[36]); // UDP protocol number
    try std.testing.expectEqual(@as(u16, 5361), std.mem.readInt(u16, req[40..42], .big));
}

test "PCP response parser accepts ANNOUNCE and MAP, rejects errors" {
    // ANNOUNCE response (24 bytes): version 2, R|0, result 0.
    // 24-byte response header: [0]=ver [1]=R|ANNOUNCE [2]=reserved
    // [3]=result [4..8]=lifetime [8..12]=epoch [12..24]=reserved.
    var announce: [24]u8 = undefined;
    announce[0] = 2;
    announce[1] = 128; // R|ANNOUNCE
    announce[2] = 0;
    announce[3] = 0; // success
    std.mem.writeInt(u32, announce[4..8], 0, .big); // lifetime
    std.mem.writeInt(u32, announce[8..12], 7, .big); // epoch
    @memset(announce[12..24], 0);
    const parsed_announce = try parsePcpResponse(&announce);
    try std.testing.expectEqual(@as(u8, 0), parsed_announce.opcode);
    try std.testing.expect(parsed_announce.map == null);

    // MAP response: header + 36-byte MAP payload.
    var map_resp: [60]u8 = undefined;
    @memset(&map_resp, 0);
    map_resp[0] = 2;
    map_resp[1] = 129; // R|MAP
    map_resp[3] = 0; // success
    std.mem.writeInt(u32, map_resp[4..8], 3600, .big); // lifetime
    std.mem.writeInt(u32, map_resp[8..12], 7, .big); // epoch
    @memcpy(map_resp[24..36], &[12]u8{ 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9 }); // nonce
    map_resp[36] = 17; // UDP
    std.mem.writeInt(u16, map_resp[40..42], 5361, .big); // internal
    std.mem.writeInt(u16, map_resp[42..44], 40001, .big); // external
    map_resp[54] = 0xff;
    map_resp[55] = 0xff;
    @memcpy(map_resp[56..60], &[4]u8{ 198, 51, 100, 9 });
    const parsed_map = try parsePcpResponse(&map_resp);
    try std.testing.expectEqual(@as(u8, 1), parsed_map.opcode);
    const m = parsed_map.map.?;
    try std.testing.expectEqual(@as(u16, 5361), m.local_port);
    try std.testing.expectEqual(@as(u16, 40001), m.external_port);
    try std.testing.expectEqualSlices(u8, &.{ 198, 51, 100, 9 }, &m.external_ip);

    // Non-zero result code → refused.
    var refused = map_resp;
    refused[3] = 2;
    try std.testing.expectError(error.GatewayRefused, parsePcpResponse(&refused));
    // UNSUPP_VERSION (1) maps to UnsupportedVersion.
    refused[3] = 1;
    try std.testing.expectError(error.UnsupportedVersion, parsePcpResponse(&refused));
    // Missing response indicator → not a response.
    var notresp = map_resp;
    notresp[1] = 1;
    try std.testing.expectError(error.UnsupportedOpcode, parsePcpResponse(&notresp));
}

test "SSDP M-SEARCH request matches the igd discovery bytes" {
    try std.testing.expectEqualStrings(
        "M-SEARCH * HTTP/1.1\r\n" ++
            "Host:239.255.255.250:1900\r\n" ++
            "ST:urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" ++
            "Man:\"ssdp:discover\"\r\n" ++
            "MX:3\r\n" ++
            "\r\n",
        ssdp_search_request,
    );
}

test "XML element finder matches local names across namespace prefixes" {
    const doc =
        \\<?xml version="1.0"?>
        \\<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
        \\<s:Body>
        \\<u:AddPortMappingResponse xmlns:u="urn:foo">
        \\</u:AddPortMappingResponse>
        \\</s:Body>
        \\</s:Envelope>
    ;
    try std.testing.expect(xmlFindElement(doc, 0, "Envelope") != null);
    try std.testing.expect(xmlFindElement(doc, 0, "Body") != null);
    try std.testing.expect(xmlFindElement(doc, 0, "AddPortMappingResponse") != null);
    try std.testing.expect(xmlFindElement(doc, 0, "Missing") == null);
}

test "SSDP LOCATION parser extracts the device description URL" {
    const datagram = "HTTP/1.1 200 OK\r\n" ++
        "CACHE-CONTROL: max-age=1800\r\n" ++
        "EXT:\r\n" ++
        "LOCATION: http://192.0.2.1:49152/rootDesc.xml\r\n" ++
        "SERVER: Linux/3.4 UPnP/1.0\r\n" ++
        "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n" ++
        "\r\n";
    const loc = ssdpLocationUrl(datagram).?;
    try std.testing.expectEqualStrings("http://192.0.2.1:49152/rootDesc.xml", loc);
    const parts = try splitHttpUrl(loc);
    try std.testing.expectEqualStrings("192.168.1.1", parts.host);
    try std.testing.expectEqual(@as(u16, 49152), parts.port);
    try std.testing.expectEqualStrings("/rootDesc.xml", parts.path);
}

test "control URL parser finds the WAN connection service" {
    const desc =
        \\<root>
        \\<device>
        \\<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
        \\<serviceList>
        \\<service>
        \\<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
        \\<controlURL>/ctl/Common</controlURL>
        \\<SCPDURL>/scpd/Common.xml</SCPDURL>
        \\</service>
        \\<service>
        \\<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        \\<controlURL>/ctl/IPConn</controlURL>
        \\<SCPDURL>/scpd/IPConn.xml</SCPDURL>
        \\</service>
        \\</serviceList>
        \\</device>
        \\</root>
    ;
    const urls = parseControlUrls(desc).?;
    try std.testing.expectEqualStrings("/ctl/IPConn", urls.control);
    try std.testing.expectEqualStrings("/scpd/IPConn.xml", urls.scpd);
}

test "schema parser extracts in-arguments per action" {
    const scpd =
        \\<scpd xmlns="urn:schemas-upnp-org:service-1-0">
        \\<actionList>
        \\<action>
        \\<name>AddPortMapping</name>
        \\<argumentList>
        \\<argument><name>NewRemoteHost</name><direction>in</direction></argument>
        \\<argument><name>NewExternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewProtocol</name><direction>in</direction></argument>
        \\<argument><name>NewInternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewInternalClient</name><direction>in</direction></argument>
        \\<argument><name>NewEnabled</name><direction>in</direction></argument>
        \\<argument><name>NewPortMappingDescription</name><direction>in</direction></argument>
        \\<argument><name>NewLeaseDuration</name><direction>in</direction></argument>
        \\</argumentList>
        \\</action>
        \\<action>
        \\<name>DeletePortMapping</name>
        \\<argumentList>
        \\<argument><name>NewRemoteHost</name><direction>in</direction></argument>
        \\<argument><name>NewExternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewProtocol</name><direction>in</direction></argument>
        \\</argumentList>
        \\</action>
        \\</actionList>
        \\</scpd>
    ;
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const schema = try parseSchema(arena.allocator(), scpd);
    try std.testing.expectEqual(@as(usize, 8), schema.add_port_mapping.len);
    try std.testing.expectEqualStrings("NewRemoteHost", schema.add_port_mapping[0]);
    try std.testing.expectEqualStrings("NewLeaseDuration", schema.add_port_mapping[7]);
    try std.testing.expect(schema.add_any_port_mapping == null);
    try std.testing.expectEqual(@as(usize, 3), schema.delete_port_mapping.?.len);
}

test "SOAP fault errorCode is surfaced" {
    const fault_body =
        \\<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
        \\<s:Body>
        \\<s:Fault>
        \\<faultcode>s:Client</faultcode>
        \\<faultstring>UPnPError</faultstring>
        \\<detail>
        \\<UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
        \\<errorCode>718</errorCode>
        \\<errorDescription>ConflictInMappingEntry</errorDescription>
        \\</UPnPError>
        \\</detail>
        \\</s:Fault>
        \\</s:Body>
        \\</s:Envelope>
    ;
    try std.testing.expect(xmlFindElement(fault_body, 0, "Fault") != null);
    const code_text = xmlElementText(fault_body, "errorCode").?;
    try std.testing.expectEqual(@as(u16, 718), try std.fmt.parseInt(u16, code_text, 10));
}

// --- PCP loopback responder: speaks the real RFC 6887 wire. ---
const PcpResponder = struct {
    io: std.Io,
    socket: net.Socket,
    stopped: std.atomic.Value(bool) = .init(false),
    saw_announce: std.atomic.Value(bool) = .init(false),
    saw_delete: std.atomic.Value(bool) = .init(false),
    map_count: std.atomic.Value(u32) = .init(0),
    last_suggested_external: std.atomic.Value(u16) = .init(0),
    /// Captured from the first non-zero-lifetime MAP. The responder owns this
    /// field; tests read the atomically-published equality results below.
    initial_map_nonce: [12]u8 = undefined,
    renewal_nonce_matches_initial: std.atomic.Value(bool) = .init(false),
    release_nonce_matches_initial: std.atomic.Value(bool) = .init(false),
    /// When non-zero, MAP responses with `map_count >= switch_after_maps`
    /// grant `switched_external_ip` instead of `external_ip` (a gateway whose
    /// public address changes between renewals — e.g. CGNAT rotation).
    switch_after_maps: std.atomic.Value(u32) = .init(0),
    switched_external_ip: [4]u8 = .{ 0, 0, 0, 0 },
    /// The map count of the last granted MAP (test observability).
    last_map_count: std.atomic.Value(u32) = .init(0),
    grant_lifetime: u32,
    external_port: u16,
    external_ip: [4]u8,

    fn run(self: *@This()) void {
        defer self.socket.close(self.io);
        var buf: [1100]u8 = undefined;
        while (!self.stopped.load(.acquire)) {
            const msg = self.socket.receiveTimeout(self.io, &buf, .{
                .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
            }) catch continue;
            const d = msg.data;
            if (d.len < 24 or d[0] != 2) continue; // not PCP v2
            const opcode = d[1] & 0x7f;
            if (opcode == 0) {
                // ANNOUNCE probe → ANNOUNCE response.
                _ = self.saw_announce.swap(true, .acq_rel);
                var resp: [24]u8 = undefined;
                resp[0] = 2;
                resp[1] = 0x80; // R|ANNOUNCE
                resp[2] = 0;
                resp[3] = 0; // success
                std.mem.writeInt(u32, resp[4..8], 0, .big);
                std.mem.writeInt(u32, resp[8..12], 7, .big);
                @memset(resp[12..24], 0);
                self.socket.send(self.io, &msg.from, &resp) catch {};
            } else if (opcode == 1 and d.len >= 60) {
                const lifetime = std.mem.readInt(u32, d[4..8], .big);
                const nonce = d[24..36].*;
                if (lifetime == 0) {
                    _ = self.saw_delete.swap(true, .acq_rel);
                    _ = self.release_nonce_matches_initial.swap(
                        std.mem.eql(u8, &nonce, &self.initial_map_nonce),
                        .acq_rel,
                    );
                } else {
                    const count = self.map_count.fetchAdd(1, .acq_rel) + 1;
                    if (count == 1) {
                        self.initial_map_nonce = nonce;
                    } else {
                        _ = self.renewal_nonce_matches_initial.swap(
                            std.mem.eql(u8, &nonce, &self.initial_map_nonce),
                            .acq_rel,
                        );
                    }
                    self.last_map_count.store(count, .release);
                }
                const suggested = std.mem.readInt(u16, d[42..44], .big);
                self.last_suggested_external.store(suggested, .release);
                const granted_port = if (suggested != 0) suggested else self.external_port;
                var resp: [60]u8 = undefined;
                @memset(&resp, 0);
                resp[0] = 2;
                resp[1] = 0x81; // R|MAP
                resp[3] = 0; // success
                std.mem.writeInt(u32, resp[4..8], self.grant_lifetime, .big);
                std.mem.writeInt(u32, resp[8..12], 7, .big);
                @memcpy(resp[24..36], d[24..36]); // echo nonce
                resp[36] = d[36]; // echo protocol
                std.mem.writeInt(u16, resp[40..42], std.mem.readInt(u16, d[40..42], .big), .big); // internal
                std.mem.writeInt(u16, resp[42..44], granted_port, .big);
                resp[54] = 0xff;
                resp[55] = 0xff;
                const switch_at = self.switch_after_maps.load(.acquire);
                const ext_ip = if (switch_at != 0 and self.last_map_count.load(.acquire) >= switch_at)
                    self.switched_external_ip
                else
                    self.external_ip;
                @memcpy(resp[56..60], &ext_ip);
                self.socket.send(self.io, &msg.from, &resp) catch {};
            }
        }
    }
};

test "PCP probe, map and release complete against a real loopback responder" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var responder: PcpResponder = .{
        .io = io,
        .socket = socket,
        .grant_lifetime = 3600,
        .external_port = 40001,
        .external_ip = .{ 198, 51, 100, 9 },
    };
    const thread = try std.Thread.spawn(.{}, PcpResponder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        thread.join();
    }

    const gateway = net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) };
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(2), .clock = .awake } };
    const local_ip: [4]u8 = .{ 192, 168, 1, 50 };

    // ANNOUNCE probe proves availability on the real wire.
    try probePcpAnnounce(io, gateway, local_ip, timeout);
    try std.testing.expect(responder.saw_announce.load(.acquire));

    // MAP creates a mapping with a caller-owned nonce; response
    // nonce/protocol/port echo is validated by pcpMapUdp.
    const nonce: [12]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    const mapping = try pcpMapUdp(io, gateway, local_ip, 5361, nonce, null, 0, timeout);
    try std.testing.expectEqual(@as(u16, 40001), mapping.external_port);
    try std.testing.expectEqualSlices(u8, &.{ 198, 51, 100, 9 }, &mapping.external_ip);
    try std.testing.expectEqual(@as(u32, 3600), mapping.lifetime_seconds);
    try std.testing.expectEqual(@as(u32, 1), responder.map_count.load(.acquire));

    // Release sends a lifetime-0 MAP; fire-and-forget, so poll for arrival.
    releasePcpUdpMapping(io, gateway, local_ip, 5361, mapping.nonce);
    var waited: u64 = 0;
    while (!responder.saw_delete.load(.acquire) and waited < 2000) : (waited += 50) {
        io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(responder.saw_delete.load(.acquire));
}

// --- UPnP IGD loopback gateway: SSDP (UDP) + SOAP/XML control (HTTP). ---
/// Hermetic loopback UPnP IGD fixture shared by the portmapper and endpoint
/// tests: answers SSDP discovery, device description, SCPD, and SOAP control.
/// `fault_mapping` switches AddAnyPortMapping/AddPortMapping to an HTTP 500
/// SOAP Fault (501 ActionFailed) so failed-acquire ownership can be measured.
pub const TestIgd = if (@import("builtin").is_test) UpnpIgd else void;
const UpnpIgd = struct {
    pub const Stall = enum { none, device, service, external, add, delete, drip, connect };
    const Lost = enum { ours, other_host, other_internal_port, disconnected, any_requested, any_other, lookup_silent, lookup_fault, refused };
    const Renewal = enum { silent, disconnect, conflict };
    renewal: ?Renewal = null,
    renewal_port: std.atomic.Value(u16) = .init(0),
    stall: Stall = .none,
    lost: ?Lost = null,
    location_host: []const u8 = "127.0.0.1",
    location_port: ?u16 = null,
    lookups: std.atomic.Value(u32) = .init(0),
    deletes: std.atomic.Value(u32) = .init(0),
    mapped_ip: [4]u8 = undefined,
    mapped_port: u16 = 0,
    raw_response: ?[]const u8 = null,
    conflict_delay_ms: u32 = 0,
    add_calls: std.atomic.Value(u32) = .init(0),
    resume_after_stop: Stop = null,
    queued: ?net.Stream = null,
    stalled: std.atomic.Value(bool) = .init(false),
    added: std.atomic.Value(u16) = .init(0),
    deleted: std.atomic.Value(u16) = .init(0),

    io: std.Io,
    allocator: std.mem.Allocator,
    http_listener: net.Server,
    http_port: u16,
    ssdp_socket: net.Socket,
    stopped: std.atomic.Value(bool) = .init(false),
    saw_ssdp_search: std.atomic.Value(bool) = .init(false),
    saw_get_external_ip: std.atomic.Value(bool) = .init(false),
    saw_add_port: std.atomic.Value(bool) = .init(false),
    saw_add_any_port: std.atomic.Value(bool) = .init(false),
    saw_delete_port: std.atomic.Value(bool) = .init(false),
    fault_mapping: bool = false,
    external_ip_str: []const u8,
    any_port_grant: u16,
    http_thread: ?std.Thread = null,
    ssdp_thread: ?std.Thread = null,

    const soap_mapping_fault =
        \\<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
        \\<s:Body>
        \\<s:Fault>
        \\<faultcode>s:Client</faultcode>
        \\<faultstring>UPnPError</faultstring>
        \\<detail>
        \\<UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
        \\<errorCode>501</errorCode>
        \\<errorDescription>ActionFailed</errorDescription>
        \\</UPnPError>
        \\</detail>
        \\</s:Fault>
        \\</s:Body>
        \\</s:Envelope>
    ;

    pub fn init(io: std.Io) UpnpIgd {
        return .{
            .io = io,
            .allocator = std.testing.allocator,
            .http_listener = undefined,
            .http_port = 0,
            .ssdp_socket = undefined,
            .external_ip_str = "127.0.0.1",
            .any_port_grant = 40210,
        };
    }

    // A finite backstop makes the unbounded base fail without hanging.
    // Wake early on client EOF so the server can process a cleanup delete.
    fn pause(self: *@This(), stream: net.Stream, writer: *std.Io.Writer) !void {
        if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
        self.stalled.store(true, .release);
        const drip = self.stall == .drip;
        if (drip) try writer.writeAll("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n");
        var fds = [_]std.posix.pollfd{.{ .fd = stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 }};
        for (0..60) |_| {
            if (drip) {
                try writer.writeByte('x');
                try writer.flush();
            }
            if (try std.posix.poll(&fds, 25) != 0) return;
        }
    }

    const igd_desc =
        \\<root xmlns="urn:schemas-upnp-org:device-1-0">
        \\<specVersion><major>1</major><minor>0</minor></specVersion>
        \\<URLBase>http://127.0.0.1:1</URLBase>
        \\<device>
        \\<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
        \\<friendlyName>Test IGD</friendlyName>
        \\<manufacturer>zig-iroh</manufacturer>
        \\<modelName>loopback-igd</modelName>
        \\<UDN>uuid:loopback-igd-0001</UDN>
        \\<serviceList>
        \\<service>
        \\<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
        \\<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
        \\<SCPDURL>/scpd.xml</SCPDURL>
        \\<controlURL>/ctl</controlURL>
        \\<eventSubURL>/evt</eventSubURL>
        \\</service>
        \\</serviceList>
        \\</device>
        \\</root>
    ;

    const igd_scpd =
        \\<scpd xmlns="urn:schemas-upnp-org:service-1-0">
        \\<specVersion><major>1</major><minor>0</minor></specVersion>
        \\<actionList>
        \\<action>
        \\<name>GetExternalIPAddress</name>
        \\<argumentList>
        \\<argument><name>NewExternalIPAddress</name><direction>out</direction></argument>
        \\</argumentList>
        \\</action>
        \\<action>
        \\<name>AddPortMapping</name>
        \\<argumentList>
        \\<argument><name>NewRemoteHost</name><direction>in</direction></argument>
        \\<argument><name>NewExternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewProtocol</name><direction>in</direction></argument>
        \\<argument><name>NewInternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewInternalClient</name><direction>in</direction></argument>
        \\<argument><name>NewEnabled</name><direction>in</direction></argument>
        \\<argument><name>NewPortMappingDescription</name><direction>in</direction></argument>
        \\<argument><name>NewLeaseDuration</name><direction>in</direction></argument>
        \\</argumentList>
        \\</action>
        \\<action>
        \\<name>AddAnyPortMapping</name>
        \\<argumentList>
        \\<argument><name>NewRemoteHost</name><direction>in</direction></argument>
        \\<argument><name>NewExternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewProtocol</name><direction>in</direction></argument>
        \\<argument><name>NewInternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewInternalClient</name><direction>in</direction></argument>
        \\<argument><name>NewEnabled</name><direction>in</direction></argument>
        \\<argument><name>NewPortMappingDescription</name><direction>in</direction></argument>
        \\<argument><name>NewLeaseDuration</name><direction>in</direction></argument>
        \\<argument><name>NewReservedPort</name><direction>out</direction></argument>
        \\</argumentList>
        \\</action>
        \\<action>
        \\<name>DeletePortMapping</name>
        \\<argumentList>
        \\<argument><name>NewRemoteHost</name><direction>in</direction></argument>
        \\<argument><name>NewExternalPort</name><direction>in</direction></argument>
        \\<argument><name>NewProtocol</name><direction>in</direction></argument>
        \\</argumentList>
        \\</action>
        \\</actionList>
        \\</scpd>
    ;

    pub fn start(self: *@This()) !void {
        var http_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.http_listener = try http_addr.listen(self.io, .{ .kernel_backlog = if (self.stall == .connect) 0 else net.default_kernel_backlog });
        // Linux admits one pending connection even at backlog zero. Leave it
        // queued, so the next SYN cannot complete the handshake.
        if (self.stall == .connect) self.queued = try self.http_listener.socket.address.connect(self.io, .{ .mode = .stream });
        self.http_port = self.http_listener.socket.address.getPort();

        var ssdp_addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.ssdp_socket = try ssdp_addr.bind(self.io, .{ .mode = .dgram, .protocol = .udp });

        self.http_thread = try std.Thread.spawn(.{}, UpnpIgd.httpLoop, .{self});
        self.ssdp_thread = try std.Thread.spawn(.{}, UpnpIgd.ssdpLoop, .{self});
    }

    pub fn stopAndJoin(self: *@This()) void {
        self.stopped.store(true, .release);
        // shutdown (not mere close) is the documented way to wake a blocked
        // accept; close alone can leave the thread parked on Linux.
        const listener_stream = net.Stream{ .socket = self.http_listener.socket };
        listener_stream.shutdown(self.io, .both) catch {};
        if (self.http_thread) |t| t.join();
        if (self.queued) |q| q.close(self.io);
        self.http_listener.deinit(self.io);
        // The SSDP loop wakes within its 50ms receive chunk and observes
        // `stopped`; joining BEFORE the close avoids closing an fd a worker
        // is blocked on (a fatal BADF under the threaded Io backend).
        if (self.ssdp_thread) |t| t.join();
        self.ssdp_socket.close(self.io);
    }

    fn ssdpLoop(self: *@This()) void {
        var buf: [1500]u8 = undefined;
        var loc: [512]u8 = undefined;
        while (!self.stopped.load(.acquire)) {
            const msg = self.ssdp_socket.receiveTimeout(self.io, &buf, .{
                .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
            }) catch continue;
            if (!std.mem.startsWith(u8, msg.data, "M-SEARCH")) {
                // Deadline fixtures reject the other protocols immediately.
                if (self.stall != .none) self.ssdp_socket.send(self.io, &msg.from, "no") catch {};
                continue;
            }
            _ = self.saw_ssdp_search.swap(true, .acq_rel);
            const line = std.fmt.bufPrint(
                &loc,
                "HTTP/1.1 200 OK\r\nLOCATION: http://{s}:{d}/rootDesc.xml\r\nST: upnp:rootdevice\r\nUSN: uuid:loopback\r\n\r\n",
                .{ self.location_host, self.location_port orelse self.http_port },
            ) catch continue;
            self.ssdp_socket.send(self.io, &msg.from, line) catch {};
        }
    }

    fn httpLoop(self: *@This()) void {
        if (self.stall == .connect) {
            self.stalled.store(true, .release);
            for (0..150) |_| {
                if (self.stopped.load(.acquire)) return;
                self.io.sleep(.fromMilliseconds(10), .awake) catch return;
            }
            const listener_stream = net.Stream{ .socket = self.http_listener.socket };
            listener_stream.shutdown(self.io, .both) catch {};
            return;
        }
        while (!self.stopped.load(.acquire)) {
            var stream = self.http_listener.accept(self.io) catch return;
            self.handleConn(stream) catch {};
            stream.close(self.io);
        }
    }

    fn respondXml(request: *std.http.Server.Request, sw: *std.Io.Writer, body: []const u8) !void {
        try request.respond(body, .{
            .extra_headers = &.{.{ .name = "content-type", .value = "text/xml" }},
        });
        try sw.flush();
    }

    fn respondSoapFault(request: *std.http.Server.Request, sw: *std.Io.Writer) !void {
        try request.respond(soap_mapping_fault, .{
            .status = .internal_server_error,
            .extra_headers = &.{.{ .name = "content-type", .value = "text/xml" }},
        });
        try sw.flush();
    }

    fn rememberAdd(self: *@This(), soap: []const u8) !void {
        self.added.store(try std.fmt.parseInt(u16, xmlElementText(soap, "NewExternalPort") orelse return error.HttpFailed, 10), .release);
        self.mapped_ip = (try net.Ip4Address.parse(xmlElementText(soap, "NewInternalClient") orelse return error.HttpFailed, 0)).bytes;
        self.mapped_port = try std.fmt.parseInt(u16, xmlElementText(soap, "NewInternalPort") orelse return error.HttpFailed, 10);
    }

    fn handleConn(self: *@This(), stream: net.Stream) !void {
        var read_buf: [8192]u8 = undefined;
        var write_buf: [8192]u8 = undefined;
        var stream_reader = stream.reader(self.io, &read_buf);
        var stream_writer = stream.writer(self.io, &write_buf);
        var server = std.http.Server.init(&stream_reader.interface, &stream_writer.interface);
        var request = try server.receiveHead();
        const target = request.head.target;

        if (request.head.method == .GET and std.mem.startsWith(u8, target, "/rootDesc")) {
            if (self.raw_response) |bytes| {
                try stream_writer.interface.writeAll(bytes);
                return stream_writer.interface.flush();
            }
            if (self.stall == .device or self.stall == .drip) return self.pause(stream, &stream_writer.interface);
            try respondXml(&request, &stream_writer.interface, igd_desc);
            return;
        }
        if (request.head.method == .GET and std.mem.startsWith(u8, target, "/scpd")) {
            if (self.stall == .service) return self.pause(stream, &stream_writer.interface);
            if (self.stall == .add or self.conflict_delay_ms != 0) {
                // IGD v1 only: the requested port is known even if the reply is lost.
                var schema = igd_scpd.*;
                schema[std.mem.indexOf(u8, igd_scpd, "AddAnyPortMapping").?] = 'X';
                return respondXml(&request, &stream_writer.interface, &schema);
            }
            try respondXml(&request, &stream_writer.interface, igd_scpd);
            return;
        }
        if (request.head.method == .POST and std.mem.startsWith(u8, target, "/ctl")) {
            var body_buf: [4096]u8 = undefined;
            var body: std.Io.Writer = .fixed(&body_buf);
            const body_reader = request.readerExpectNone(&read_buf);
            _ = body_reader.streamRemaining(&body) catch return error.HttpFailed;
            const soap = body.buffered();
            if (self.conflict_delay_ms != 0) try self.io.sleep(.fromMilliseconds(self.conflict_delay_ms), .awake);

            if (std.mem.indexOf(u8, soap, "GetSpecificPortMappingEntry") != null) {
                const port = try std.fmt.parseInt(u16, xmlElementText(soap, "NewExternalPort") orelse return error.HttpFailed, 10);
                if (port != self.added.load(.acquire) or !std.mem.eql(u8, xmlElementText(soap, "NewProtocol") orelse "", "UDP")) return error.HttpFailed;
                _ = self.lookups.fetchAdd(1, .acq_rel);
                if (self.lost == .lookup_silent) return self.pause(stream, &stream_writer.interface);
                if (self.lost == .lookup_fault or self.lost == .any_other) return respondXml(&request, &stream_writer.interface, "<Fault><errorCode>714</errorCode></Fault>");
                const ip = if (self.lost == .other_host) [4]u8{ 127, 0, 0, 2 } else self.mapped_ip;
                const internal = if (self.lost == .other_internal_port) 5362 else self.mapped_port;
                var buf: [512]u8 = undefined;
                const entry = try std.fmt.bufPrint(&buf, "<GetSpecificPortMappingEntryResponse><NewInternalClient>{d}.{d}.{d}.{d}</NewInternalClient><NewInternalPort>{d}</NewInternalPort></GetSpecificPortMappingEntryResponse>", .{ ip[0], ip[1], ip[2], ip[3], internal });
                return respondXml(&request, &stream_writer.interface, entry);
            }
            if (std.mem.indexOf(u8, soap, "GetExternalIPAddress") != null) {
                const renewing = self.saw_get_external_ip.swap(true, .acq_rel);
                if (renewing) {
                    if (self.resume_after_stop) |stop| {
                        self.stalled.store(true, .release);
                        while (!stop.load(.acquire)) try self.io.sleep(.fromMilliseconds(2), .awake);
                    }
                }
                if (self.stall == .external) return self.pause(stream, &stream_writer.interface);
                var out: [1024]u8 = undefined;
                const resp = std.fmt.bufPrint(&out,
                    \\<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
                    \\<s:Body>
                    \\<u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
                    \\<NewExternalIPAddress>{s}</NewExternalIPAddress>
                    \\</u:GetExternalIPAddressResponse>
                    \\</s:Body>
                    \\</s:Envelope>
                , .{self.external_ip_str}) catch return error.HttpFailed;
                try respondXml(&request, &stream_writer.interface, resp);
                return;
            }
            if (std.mem.indexOf(u8, soap, "AddAnyPortMapping") != null) {
                _ = self.saw_add_any_port.swap(true, .acq_rel);
                if (self.fault_mapping) {
                    try respondSoapFault(&request, &stream_writer.interface);
                    return;
                }
                if (self.renewal == .conflict and self.saw_add_port.load(.acquire)) {
                    // The preferred Add was refused. Accept the new port but
                    // close without replying, leaving its cleanup observable.
                    try self.rememberAdd(soap);
                    return;
                }
                if (self.lost != null) {
                    try self.rememberAdd(soap);
                    if (self.lost == .any_other) return;
                    return self.pause(stream, &stream_writer.interface);
                }
                var out: [512]u8 = undefined;
                const resp = std.fmt.bufPrint(&out,
                    \\<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
                    \\<s:Body>
                    \\<u:AddAnyPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
                    \\<NewReservedPort>{d}</NewReservedPort>
                    \\</u:AddAnyPortMappingResponse>
                    \\</s:Body>
                    \\</s:Envelope>
                , .{self.any_port_grant}) catch return error.HttpFailed;
                try respondXml(&request, &stream_writer.interface, resp);
                return;
            }
            if (std.mem.indexOf(u8, soap, "AddPortMapping") != null) {
                _ = self.saw_add_port.swap(true, .acq_rel);
                if (self.fault_mapping) {
                    try respondSoapFault(&request, &stream_writer.interface);
                    return;
                }
                if (self.add_calls.fetchAdd(1, .acq_rel) == 0 and self.conflict_delay_ms != 0) {
                    return respondXml(&request, &stream_writer.interface, "<Fault><errorCode>718</errorCode></Fault>");
                }
                try self.rememberAdd(soap);
                if (self.renewal) |mode| {
                    self.renewal_port.store(self.added.load(.acquire), .release);
                    switch (mode) {
                        .silent => return self.pause(stream, &stream_writer.interface),
                        .disconnect => return,
                        .conflict => return respondXml(&request, &stream_writer.interface, "<Fault><errorCode>718</errorCode></Fault>"),
                    }
                }
                if (self.lost == .disconnected or self.lost == .other_internal_port or
                    self.lost == .lookup_silent or self.lost == .lookup_fault) return;
                if (self.lost == .refused) return respondXml(&request, &stream_writer.interface, "<Fault><errorCode>501</errorCode></Fault>");
                if (self.stall == .add) return self.pause(stream, &stream_writer.interface);
                const resp =
                    \\<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
                    \\<s:Body>
                    \\<u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
                    \\</u:AddPortMappingResponse>
                    \\</s:Body>
                    \\</s:Envelope>
                ;
                try respondXml(&request, &stream_writer.interface, resp);
                return;
            }
            if (std.mem.indexOf(u8, soap, "DeletePortMapping") != null) {
                _ = self.deletes.fetchAdd(1, .acq_rel);
                _ = self.saw_delete_port.swap(true, .acq_rel);
                self.deleted.store(try std.fmt.parseInt(u16, xmlElementText(soap, "NewExternalPort") orelse return error.HttpFailed, 10), .release);
                if (self.stall == .delete) return self.pause(stream, &stream_writer.interface);
                const resp =
                    \\<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
                    \\<s:Body>
                    \\<u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:1">
                    \\</u:DeletePortMappingResponse>
                    \\</s:Body>
                    \\</s:Envelope>
                ;
                try respondXml(&request, &stream_writer.interface, resp);
                return;
            }
        }
        // Unknown request: 404.
        try request.respond("not found", .{ .status = .not_found });
        try stream_writer.interface.flush();
    }
};

test "UPnP mapping is discovered, created and released against a real loopback IGD" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var igd: UpnpIgd = .{
        .io = io,
        .allocator = allocator,
        .http_listener = undefined,
        .http_port = 0,
        .ssdp_socket = undefined,
        .external_ip_str = "198.51.100.7",
        .any_port_grant = 40210,
    };
    try igd.start();
    defer igd.stopAndJoin();

    const search_target = net.IpAddress{ .ip4 = .loopback(igd.ssdp_socket.address.getPort()) };
    const mapping = try upnpMap(allocator, io, .{
        .search_target = search_target,
        .local_ip = .{ 192, 168, 1, 50 },
        .local_port = 5361,
        .budget_ms = 2000,
    }, null);
    defer {
        var g = mapping.gateway;
        g.deinit();
    }

    try std.testing.expect(igd.saw_ssdp_search.load(.acquire));
    try std.testing.expect(igd.saw_get_external_ip.load(.acquire));
    // preferred_external_port==0 → AddAnyPortMapping path, NewReservedPort.
    try std.testing.expect(igd.saw_add_any_port.load(.acquire));
    try std.testing.expectEqual(@as(u16, 40210), mapping.external_port);
    try std.testing.expectEqualSlices(u8, &.{ 198, 51, 100, 7 }, &mapping.external_ip);

    upnpRelease(allocator, io, &mapping.gateway, mapping.external_port);
    var waited: u64 = 0;
    while (!igd.saw_delete_port.load(.acquire) and waited < 2000) : (waited += 50) {
        io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(igd.saw_delete_port.load(.acquire));
}

test "UPnP preferred external port uses AddPortMapping" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var igd: UpnpIgd = .{
        .io = io,
        .allocator = allocator,
        .http_listener = undefined,
        .http_port = 0,
        .ssdp_socket = undefined,
        .external_ip_str = "198.51.100.7",
        .any_port_grant = 40210,
    };
    try igd.start();
    defer igd.stopAndJoin();

    const search_target = net.IpAddress{ .ip4 = .loopback(igd.ssdp_socket.address.getPort()) };
    const mapping = try upnpMap(allocator, io, .{
        .search_target = search_target,
        .local_ip = .{ 192, 168, 1, 50 },
        .local_port = 5361,
        .preferred_external_port = 40333,
        .budget_ms = 2000,
    }, null);
    defer {
        var g = mapping.gateway;
        g.deinit();
    }
    try std.testing.expect(igd.saw_add_port.load(.acquire));
    try std.testing.expectEqual(@as(u16, 40333), mapping.external_port);
}

// --- NAT-PMP loopback responder with lifecycle counters. ---
const NatPmpResponder = struct {
    io: std.Io,
    socket: net.Socket,
    stopped: std.atomic.Value(bool) = .init(false),
    grant_lifetime: u32,
    external_port: u16,
    public_ip: [4]u8,
    saw_external_request: std.atomic.Value(bool) = .init(false),
    saw_mapping_request: std.atomic.Value(bool) = .init(false),
    saw_delete: std.atomic.Value(bool) = .init(false),
    map_count: std.atomic.Value(u32) = .init(0),
    last_suggested_external: std.atomic.Value(u16) = .init(0),

    // Test-only rendezvous: hold the MAP reply until release has won.
    release_during_map: ?*Client = null,
    request_seen: std.Io.Event = .unset,

    fn run(self: *@This()) void {
        var buf: [64]u8 = undefined;
        while (!self.stopped.load(.acquire)) {
            const msg = self.socket.receiveTimeout(self.io, &buf, .{
                .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
            }) catch continue;
            const d = msg.data;
            if (d.len >= 2 and d[0] == 0 and d[1] == 0) {
                _ = self.saw_external_request.swap(true, .acq_rel);
                var resp: [12]u8 = undefined;
                resp[0] = 0;
                resp[1] = 128;
                @memset(resp[2..4], 0);
                std.mem.writeInt(u32, resp[4..8], 42, .big);
                @memcpy(resp[8..12], &self.public_ip);
                self.socket.send(self.io, &msg.from, &resp) catch {};
            } else if (d.len >= 12 and d[0] == 0 and d[1] == 1) {
                _ = self.saw_mapping_request.swap(true, .acq_rel);
                const lifetime = std.mem.readInt(u32, d[8..12], .big);
                const suggested = std.mem.readInt(u16, d[6..8], .big);
                self.last_suggested_external.store(suggested, .release);
                if (lifetime == 0) {
                    _ = self.saw_delete.swap(true, .acq_rel);
                } else {
                    _ = self.map_count.fetchAdd(1, .acq_rel);
                    if (self.release_during_map) |client| {
                        self.request_seen.set(self.io);
                        while (true) {
                            client.mu.lockUncancelable(self.io);
                            const released = client.released;
                            client.mu.unlock(self.io);
                            if (released) break;
                            std.Thread.yield() catch {};
                        }
                    }
                }
                var resp: [16]u8 = undefined;
                resp[0] = 0;
                resp[1] = 129;
                @memset(resp[2..4], 0);
                std.mem.writeInt(u32, resp[4..8], 42, .big);
                @memcpy(resp[8..10], d[4..6]); // echo internal port
                const granted = if (suggested != 0) suggested else self.external_port;
                std.mem.writeInt(u16, resp[10..12], granted, .big);
                std.mem.writeInt(u32, resp[12..16], self.grant_lifetime, .big);
                self.socket.send(self.io, &msg.from, &resp) catch {};
            }
        }
    }
};

// --- Combined NAT-PMP + PCP responder: real gateways share UDP 5351 and
// --- demultiplex on the version byte (RFC 6887 §19). Used to prove the
// --- client's protocol PRIORITY when several protocols answer. ---
const NatPmpPcpResponder = struct {
    io: std.Io,
    socket: net.Socket,
    stopped: std.atomic.Value(bool) = .init(false),
    pcp_map_count: std.atomic.Value(u32) = .init(0),
    pcp_saw_delete: std.atomic.Value(bool) = .init(false),
    pmp_saw_mapping: std.atomic.Value(bool) = .init(false),
    pmp_saw_external: std.atomic.Value(bool) = .init(false),

    fn run(self: *@This()) void {
        var buf: [1100]u8 = undefined;
        while (!self.stopped.load(.acquire)) {
            const msg = self.socket.receiveTimeout(self.io, &buf, .{
                .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake },
            }) catch continue;
            const d = msg.data;
            if (d.len >= 2 and d[0] == 0) {
                self.handleNatPmp(d, msg.from);
            } else if (d.len >= 24 and d[0] == 2 and d[1] & 0x80 == 0) {
                self.handlePcp(d, msg.from);
            }
        }
    }

    fn handleNatPmp(self: *@This(), d: []const u8, from: net.IpAddress) void {
        if (d.len >= 2 and d[1] == 0) {
            _ = self.pmp_saw_external.swap(true, .acq_rel);
            var resp: [12]u8 = undefined;
            resp[0] = 0;
            resp[1] = 128;
            @memset(resp[2..4], 0);
            std.mem.writeInt(u32, resp[4..8], 42, .big);
            @memcpy(resp[8..12], &[4]u8{ 203, 0, 113, 7 });
            self.socket.send(self.io, &from, &resp) catch {};
        } else if (d.len >= 12 and d[1] == 1) {
            _ = self.pmp_saw_mapping.swap(true, .acq_rel);
            var resp: [16]u8 = undefined;
            resp[0] = 0;
            resp[1] = 129;
            @memset(resp[2..4], 0);
            std.mem.writeInt(u32, resp[4..8], 42, .big);
            @memcpy(resp[8..10], d[4..6]);
            std.mem.writeInt(u16, resp[10..12], 40000, .big);
            std.mem.writeInt(u32, resp[12..16], 3600, .big);
            self.socket.send(self.io, &from, &resp) catch {};
        }
    }

    fn handlePcp(self: *@This(), d: []const u8, from: net.IpAddress) void {
        const opcode = d[1] & 0x7f;
        const lifetime = std.mem.readInt(u32, d[4..8], .big);
        if (opcode == 0) {
            var resp: [24]u8 = undefined;
            resp[0] = 2;
            resp[1] = 0x80;
            resp[2] = 0;
            resp[3] = 0;
            std.mem.writeInt(u32, resp[4..8], 0, .big);
            std.mem.writeInt(u32, resp[8..12], 7, .big);
            @memset(resp[12..24], 0);
            self.socket.send(self.io, &from, &resp) catch {};
        } else if (opcode == 1 and d.len >= 60) {
            if (lifetime == 0) {
                _ = self.pcp_saw_delete.swap(true, .acq_rel);
            } else {
                _ = self.pcp_map_count.fetchAdd(1, .acq_rel);
            }
            var resp: [60]u8 = undefined;
            @memset(&resp, 0);
            resp[0] = 2;
            resp[1] = 0x81;
            resp[3] = 0;
            std.mem.writeInt(u32, resp[4..8], 3600, .big);
            std.mem.writeInt(u32, resp[8..12], 7, .big);
            @memcpy(resp[24..36], d[24..36]);
            resp[36] = d[36];
            @memcpy(resp[40..42], d[40..42]);
            std.mem.writeInt(u16, resp[42..44], 40123, .big);
            resp[54] = 0xff;
            resp[55] = 0xff;
            @memcpy(resp[56..60], &[4]u8{ 198, 51, 100, 9 });
            self.socket.send(self.io, &from, &resp) catch {};
        }
    }
};

test "Client maps via NAT-PMP when only NAT-PMP answers; release deletes on the gateway" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var responder: NatPmpResponder = .{
        .io = io,
        .socket = socket,
        .grant_lifetime = 3600,
        .external_port = 40000,
        .public_ip = .{ 203, 0, 113, 7 },
    };
    const thread = try std.Thread.spawn(.{}, NatPmpResponder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        thread.join();
        socket.close(io);
    }

    var client: Client = Client.init(
        allocator,
        io,
        net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) },
        .{ 127, 0, 0, 1 },
        5361,
    );
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 300;
    // No IGD on this network: discovery runs against the NAT-PMP responder
    // port, which ignores M-SEARCH (hermetic — no real multicast traffic).
    client.upnp_search_target = net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) };
    defer client.release();

    const ext = try client.acquire();
    try std.testing.expectEqualSlices(u8, &.{ 203, 0, 113, 7 }, &ext.ip);
    try std.testing.expectEqual(@as(u16, 40000), ext.port);
    try std.testing.expect(responder.saw_external_request.load(.acquire));
    try std.testing.expect(responder.saw_mapping_request.load(.acquire));
    const live = client.externalAddress().?;
    try std.testing.expectEqual(@as(u16, 40000), live.port);

    client.release();
    var waited: u64 = 0;
    while (!responder.saw_delete.load(.acquire) and waited < 2000) : (waited += 50) {
        io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(responder.saw_delete.load(.acquire));
    try std.testing.expect(client.externalAddress() == null);
}

test "Client maps via UPnP when only an IGD answers" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var igd: UpnpIgd = .{
        .io = io,
        .allocator = allocator,
        .http_listener = undefined,
        .http_port = 0,
        .ssdp_socket = undefined,
        .external_ip_str = "198.51.100.7",
        .any_port_grant = 40210,
    };
    try igd.start();
    defer igd.stopAndJoin();

    const ssdp_target = net.IpAddress{ .ip4 = .loopback(igd.ssdp_socket.address.getPort()) };
    var client: Client = Client.init(allocator, io, ssdp_target, .{ 127, 0, 0, 1 }, 5361);
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 2000;
    client.upnp_search_target = ssdp_target;
    defer client.release();

    // NAT-PMP/PCP probes hit the IGD's SSDP socket, which only answers
    // M-SEARCH → both fail; UPnP discovery succeeds and is used.
    const ext = try client.acquire();
    try std.testing.expectEqualSlices(u8, &.{ 198, 51, 100, 7 }, &ext.ip);
    try std.testing.expectEqual(@as(u16, 40210), ext.port);
    try std.testing.expect(igd.saw_ssdp_search.load(.acquire));
    try std.testing.expect(igd.saw_add_any_port.load(.acquire));

    client.release();
    var waited: u64 = 0;
    while (!igd.saw_delete_port.load(.acquire) and waited < 2000) : (waited += 50) {
        io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(igd.saw_delete_port.load(.acquire));
}

test "Client prefers PCP when NAT-PMP + PCP + UPnP all answer (iroh priority)" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var combo: NatPmpPcpResponder = .{ .io = io, .socket = socket };
    const combo_thread = try std.Thread.spawn(.{}, NatPmpPcpResponder.run, .{&combo});
    defer {
        combo.stopped.store(true, .release);
        combo_thread.join();
        socket.close(io);
    }

    var igd: UpnpIgd = .{
        .io = io,
        .allocator = allocator,
        .http_listener = undefined,
        .http_port = 0,
        .ssdp_socket = undefined,
        .external_ip_str = "198.51.100.7",
        .any_port_grant = 40210,
    };
    try igd.start();
    defer igd.stopAndJoin();

    var client: Client = Client.init(
        allocator,
        io,
        net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) },
        .{ 127, 0, 0, 1 },
        5361,
    );
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 2000;
    client.upnp_search_target = net.IpAddress{ .ip4 = .loopback(igd.ssdp_socket.address.getPort()) };
    defer client.release();

    const ext = try client.acquire();
    // The PCP responder granted 198.51.100.9:40123 — proof the mapping came
    // from PCP even though NAT-PMP and UPnP also answered the probes.
    try std.testing.expectEqualSlices(u8, &.{ 198, 51, 100, 9 }, &ext.ip);
    try std.testing.expectEqual(@as(u16, 40123), ext.port);
    try std.testing.expectEqual(@as(u32, 1), combo.pcp_map_count.load(.acquire));
    try std.testing.expect(!combo.pmp_saw_mapping.load(.acquire)); // NAT-PMP NOT used for the map
    try std.testing.expect(igd.saw_ssdp_search.load(.acquire)); // UPnP WAS probed
    try std.testing.expect(!igd.saw_add_any_port.load(.acquire)); // but NOT used for the map

    client.release();
    var waited: u64 = 0;
    while (!combo.pcp_saw_delete.load(.acquire) and waited < 2000) : (waited += 50) {
        io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(combo.pcp_saw_delete.load(.acquire));
}

test "Client renews the mapping at half the granted lifetime" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var responder: PcpResponder = .{
        .io = io,
        .socket = socket,
        .grant_lifetime = 2, // half-life 1s → renewal observable in-test
        .external_port = 40001,
        .external_ip = .{ 198, 51, 100, 9 },
    };
    const thread = try std.Thread.spawn(.{}, PcpResponder.run, .{&responder});
    // PcpResponder.run owns the socket close.
    defer {
        responder.stopped.store(true, .release);
        thread.join();
    }

    var client: Client = Client.init(
        allocator,
        io,
        net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) },
        .{ 127, 0, 0, 1 },
        5361,
    );
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 300;
    client.upnp_search_target = net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) };
    client.renew_backoff_ms = 200;
    defer client.release();

    const ext = try client.acquire();
    try std.testing.expectEqual(@as(u16, 40001), ext.port);
    try std.testing.expectEqual(@as(u32, 1), responder.map_count.load(.acquire));

    // Poll for the renewal MAP (bounded budget, adaptive wait — no fixed
    // sleeps: the parallel runner slows thread wakeups).
    var waited: u64 = 0;
    while (responder.map_count.load(.acquire) < 2 and waited < 15000) : (waited += 100) {
        io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    }
    try std.testing.expect(responder.map_count.load(.acquire) >= 2);
    // The renewal suggested the CURRENT external so the gateway keeps the port.
    try std.testing.expectEqual(@as(u16, 40001), responder.last_suggested_external.load(.acquire));
}

// The change hook is the renewal seam: it fires exactly when the PUBLISHED
// external address changes. The PCP responder switches its granted external
// IP after the second MAP (a gateway whose public address changes between
// renewals), so the hook must fire exactly once — on the renew that changed
// the address — and not on same-address renews or on acquire (the owner
// publishes the acquire result itself). After release(), the renewal loop is
// joined and no further hook fires.
test "Client fires the change hook when a renewal changes the external address" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const HookCtx = struct {
        count: std.atomic.Value(u32) = .init(0),
        last: atomic_u64.AtomicU64 = .init(0),

        fn changed(context: *anyopaque, external: ExternalAddr) void {
            const self: *@This() = @ptrCast(@alignCast(context));
            _ = self.count.fetchAdd(1, .acq_rel);
            self.last.store(
                (@as(u64, external.port) << 32) |
                    (@as(u64, external.ip[0]) << 24) |
                    (@as(u64, external.ip[1]) << 16) |
                    (@as(u64, external.ip[2]) << 8) |
                    external.ip[3],
                .release,
            );
        }
    };

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var responder: PcpResponder = .{
        .io = io,
        .socket = socket,
        .grant_lifetime = 2, // half-life 1s → renewal observable in-test
        .external_port = 40001,
        .external_ip = .{ 198, 51, 100, 9 },
        .switch_after_maps = .init(2), // MAP #2+ (the renewal) changes the external
        .switched_external_ip = .{ 203, 0, 113, 77 },
    };
    const thread = try std.Thread.spawn(.{}, PcpResponder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        thread.join();
    }

    var hook_ctx: HookCtx = .{};
    var client: Client = Client.init(
        allocator,
        io,
        net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) },
        .{ 127, 0, 0, 1 },
        5361,
    );
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 300;
    client.upnp_search_target = net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) };
    client.renew_backoff_ms = 200;
    client.on_external_change = HookCtx.changed;
    client.external_change_ctx = &hook_ctx;

    const ext = try client.acquire();
    defer client.release();
    // Acquire publishes through the return value, not the hook.
    try std.testing.expectEqual(@as(u16, 40001), ext.port);
    try std.testing.expectEqual(@as(u32, 0), hook_ctx.count.load(.acquire));

    // The first renewal changes the granted external → exactly one hook fire
    // carrying the NEW address.
    var waited: u64 = 0;
    while (hook_ctx.count.load(.acquire) == 0 and waited < 15000) : (waited += 100) {
        io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u32, 1), hook_ctx.count.load(.acquire));
    try std.testing.expectEqual(
        (@as(u64, 40001) << 32) | (@as(u64, 203) << 24) | (@as(u64, 0) << 16) | (@as(u64, 113) << 8) | 77,
        hook_ctx.last.load(.acquire),
    );

    // Let more same-address renews run: no further fires (level-triggered).
    waited = 0;
    while (responder.map_count.load(.acquire) < 3 and waited < 15000) : (waited += 100) {
        io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    }
    try std.testing.expectEqual(@as(u32, 1), hook_ctx.count.load(.acquire));

    // Release joins the renewal loop (group.cancel); the hook cannot fire
    // afterwards. release() also sends the lifetime-0 delete; the responder
    // stops after this block's defer.
    client.release();
    try std.testing.expectEqual(@as(u32, 1), hook_ctx.count.load(.acquire));
}

// PCP MAP's nonce identifies the mapping. A renewal with a new nonce creates a
// second mapping, and a lifetime-zero MAP with that new nonce releases the
// wrong one. Capture the initial nonce on the loopback wire and require both
// later lifecycle requests to reproduce it exactly.
test "PCP lifecycle renewal and release retain the initial mapping nonce" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var responder: PcpResponder = .{
        .io = io,
        .socket = socket,
        .grant_lifetime = 2, // half-life 1s makes the renewal observable.
        .external_port = 40001,
        .external_ip = .{ 198, 51, 100, 9 },
    };
    const thread = try std.Thread.spawn(.{}, PcpResponder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        thread.join();
    }

    var client: Client = Client.init(
        allocator,
        io,
        net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) },
        .{ 127, 0, 0, 1 },
        5361,
    );
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 300;
    client.upnp_search_target = net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) };
    client.renew_backoff_ms = 200;
    defer client.release();

    _ = try client.acquire();
    var waited: u64 = 0;
    while (responder.map_count.load(.acquire) < 2 and waited < 15_000) : (waited += 100) {
        io.sleep(std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    }
    try std.testing.expect(responder.map_count.load(.acquire) >= 2);
    try std.testing.expect(responder.renewal_nonce_matches_initial.load(.acquire));
    try std.testing.expectEqual(@as(u16, 40001), responder.last_suggested_external.load(.acquire));

    client.release();
    waited = 0;
    while (!responder.saw_delete.load(.acquire) and waited < 2_000) : (waited += 50) {
        io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(responder.saw_delete.load(.acquire));
    try std.testing.expect(responder.release_nonce_matches_initial.load(.acquire));
}

// ---------------------------------------------------------------------------
// SR-PU-1: the UPnP 1 MiB body cap needs a live HTTP fixture to prove — a
// rogue gateway streams an oversize body, the fixed writer must reject it
// instead of growing the heap.
// ---------------------------------------------------------------------------

const OversizeHttpFixture = struct {
    listener: net.Server,
    port: u16,
    thread: std.Thread,

    fn start(self: *@This(), io: std.Io, body_len: usize) !void {
        const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        self.listener = try addr.listen(io, .{ .reuse_address = true });
        errdefer self.listener.deinit(io);
        self.port = self.listener.socket.address.getPort();
        self.thread = try std.Thread.spawn(.{}, serveOnce, .{ io, &self.listener, body_len });
    }

    fn stop(self: *@This(), io: std.Io) void {
        self.thread.join();
        self.listener.deinit(io);
    }

    fn serveOnce(io: std.Io, listener: *net.Server, body_len: usize) void {
        const stream = listener.accept(io) catch return;
        defer stream.close(io);
        var read_buf: [2048]u8 = undefined;
        var r = stream.reader(io, &read_buf);
        // Drain the request head (ends at the blank line).
        while (true) {
            const line = r.interface.takeDelimiter('\n') catch return;
            const l = line orelse return;
            if (l.len <= 1) break;
        }
        var write_buf: [1024]u8 = undefined;
        var w = stream.writer(io, &write_buf);
        const out = &w.interface;
        out.print("HTTP/1.1 200 OK\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{body_len}) catch return;
        const chunk = [_]u8{0} ** 1024;
        var remaining = body_len;
        while (remaining > 0) {
            const n = @min(remaining, chunk.len);
            // The client may reset mid-body once its fixed writer rejects;
            // either outcome proves the cap.
            out.writeAll(chunk[0..n]) catch return;
            remaining -= n;
        }
        out.flush() catch return;
    }
};

test "SR-PU-1: UPnP HTTP response bodies cap at 1 MiB (boundary + oversize reject)" {
    const alloc = std.testing.allocator;
    const io = std.testing.io;

    // Under the cap: the body comes through intact.
    {
        var fixture: OversizeHttpFixture = undefined;
        try fixture.start(io, 64 * 1024);
        defer fixture.stop(io);
        const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/desc.xml", .{fixture.port});
        defer alloc.free(url);
        const body = try httpGetBody(alloc, io, url);
        defer alloc.free(body);
        try std.testing.expectEqual(@as(usize, 64 * 1024), body.len);
    }

    // Exactly at the cap: still admitted.
    {
        var fixture: OversizeHttpFixture = undefined;
        try fixture.start(io, MAX_UPNP_BODY);
        defer fixture.stop(io);
        const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/desc.xml", .{fixture.port});
        defer alloc.free(url);
        const body = try httpGetBody(alloc, io, url);
        defer alloc.free(body);
        try std.testing.expectEqual(MAX_UPNP_BODY, body.len);
    }

    // One byte over the cap: rejected (fixed writer WriteFailed -> HttpFailed),
    // no heap growth proportional to the attacker body.
    {
        var fixture: OversizeHttpFixture = undefined;
        try fixture.start(io, MAX_UPNP_BODY + 1);
        defer fixture.stop(io);
        const url = try std.fmt.allocPrint(alloc, "http://127.0.0.1:{d}/desc.xml", .{fixture.port});
        defer alloc.free(url);
        try std.testing.expectError(error.HttpFailed, httpGetBody(alloc, io, url));
    }
}

test "online async-limit: portmapper Client.acquire with no worker returns ConcurrencyUnavailable and leaves no state" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{ .async_limit = .nothing, .concurrent_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, "portmapper.zig worker lifecycle");
    defer watchdog.stop();

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var responder: NatPmpResponder = .{
        .io = io,
        .socket = socket,
        .grant_lifetime = 3600,
        .external_port = 40000,
        .public_ip = .{ 203, 0, 113, 7 },
    };
    const thread = try std.Thread.spawn(.{}, NatPmpResponder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        thread.join();
        socket.close(io);
    }

    var client: Client = Client.init(
        allocator,
        io,
        net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) },
        .{ 127, 0, 0, 1 },
        5361,
    );
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 300;
    client.upnp_search_target = net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) };
    defer client.release();

    try std.testing.expectError(error.ConcurrencyUnavailable, client.acquire());
    try std.testing.expect(!responder.saw_mapping_request.load(.acquire));
    try std.testing.expect(!responder.saw_delete.load(.acquire));
    // Failed start leaves nothing behind: no loop flag, no group task/token,
    // no published/mapping state, and the mutex is not held.
    try std.testing.expect(!client.loop_running);
    try std.testing.expect(client.group.token.raw == null);
    try std.testing.expect(client.externalAddress() == null);
    try std.testing.expect(client.mapping == null);
    try std.testing.expect(client.published == null);
    client.mu.lockUncancelable(io);
    client.mu.unlock(io);
}

fn testAcquireLifecycle(racing_release: bool) !void {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{ .async_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, "portmapper.zig worker lifecycle");
    defer watchdog.stop();

    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    var responder: NatPmpResponder = .{
        .io = io,
        .socket = socket,
        .grant_lifetime = 3600,
        .external_port = 40000,
        .public_ip = .{ 203, 0, 113, 7 },
    };
    var client: Client = Client.init(
        allocator,
        io,
        net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) },
        .{ 127, 0, 0, 1 },
        5361,
    );
    client.recv_timeout_ms = 200;
    client.upnp_search_budget_ms = 300;
    client.upnp_search_target = net.IpAddress{ .ip4 = .loopback(socket.address.getPort()) };
    if (racing_release) responder.release_during_map = &client;
    const thread = try std.Thread.spawn(.{}, NatPmpResponder.run, .{&responder});
    defer {
        responder.stopped.store(true, .release);
        thread.join();
        socket.close(io);
    }

    defer client.release();
    if (racing_release) {
        client.recv_timeout_ms = 1500;
        const releaser = try std.Thread.spawn(.{}, struct {
            fn run(c: *Client, event: *std.Io.Event) void {
                event.waitUncancelable(c.io);
                c.release();
            }
        }.run, .{ &client, &responder.request_seen });
        defer releaser.join();
        try std.testing.expectError(error.AlreadyReleased, client.acquire());
    } else {
        const ext = try client.acquire();
        try std.testing.expectEqual(@as(u16, 40000), ext.port);
        try std.testing.expect(client.loop_running);
        try std.testing.expect(client.group.token.raw != null);

        try std.testing.expectEqualDeep(ext, try client.acquire());
        try std.testing.expectEqual(@as(u32, 1), responder.map_count.load(.acquire));
        client.release();
    }
    try std.testing.expectError(error.AlreadyReleased, client.acquire());
    try std.testing.expectEqual(@as(u32, 1), responder.map_count.load(.acquire));
    try std.testing.expect(!client.loop_running);
    try std.testing.expect(client.group.token.raw == null);
    var waited: u64 = 0;
    while (!responder.saw_delete.load(.acquire) and waited < 2000) : (waited += 50) {
        io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    }
    try std.testing.expect(responder.saw_delete.load(.acquire));
}

test "online async-limit: portmapper repeat acquire reuses lease, release joins and bars acquire" {
    try testAcquireLifecycle(false);
}

test "online async-limit: portmapper release during acquire deletes late grant" {
    try testAcquireLifecycle(true);
}

test "online async-limit: portmapper failed procurement joins reserved worker before returning" {
    if (@import("builtin").single_threaded) return error.SkipZigTest;
    var threaded: std.Io.Threaded = .init(std.testing.allocator, .{ .async_limit = .nothing });
    defer threaded.deinit();
    const io = threaded.io();
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, "portmapper failed procurement");
    defer watchdog.stop();
    var bind: net.IpAddress = .{ .ip4 = .loopback(0) };
    const silent = try bind.bind(io, .{ .mode = .dgram, .protocol = .udp });
    defer silent.close(io);
    var client = Client.init(std.testing.allocator, io, silent.address, .{ 127, 0, 0, 1 }, 5361);
    defer client.release();
    client.upnp_search_target = silent.address;
    client.recv_timeout_ms = 50;
    client.upnp_search_budget_ms = 50;
    for (0..2) |_| {
        if (client.acquire()) |_| return error.TestUnexpectedResult else |err| {
            try std.testing.expect(err != error.ConcurrencyUnavailable and err != error.AlreadyReleased);
        }
        try std.testing.expect(!client.loop_running and client.group.token.raw == null);
        try std.testing.expect(client.externalAddress() == null);
    }
}

test "UPnP deadline: Content-Length, chunked with trailers, EOF and malformed responses" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, "UPnP framing");
    defer watchdog.stop();
    const responses = [_][]const u8{
        "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n2\r\nbc\r\n0\r\nX-End: yes\r\n\r\n",
        "HTTP/1.0 200 OK\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nX-Long: " ++ "a" ** 17000 ++ "\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\nx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nfffffffffffffffe\r\nx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nffffffffffffffff\r\nx\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\nfffffffffffffffe\r\nx\r\n0\r\n\r\n",
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\n\r\n",
    };
    for (responses, 0..) |raw, i| {
        var igd = UpnpIgd.init(io);
        igd.raw_response = raw;
        try igd.start();
        defer igd.stopAndJoin();
        var buf: [80]u8 = undefined;
        const url = try std.fmt.bufPrint(&buf, "http://127.0.0.1:{d}/rootDesc.xml", .{igd.http_port});
        const result = httpGetBody(std.testing.allocator, io, url);
        if (i < 3) {
            const body = try result;
            defer std.testing.allocator.free(body);
            try std.testing.expectEqualStrings("abc", body);
        } else try std.testing.expectError(error.HttpFailed, result);
    }
}

test "UPnP deadline: release during renewal bars the next SOAP exchange" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, "UPnP renewal stop");
    defer watchdog.stop();
    var client: Client = undefined;
    var igd = UpnpIgd.init(io);
    igd.resume_after_stop = &client.stop_requested;
    try igd.start();
    defer igd.stopAndJoin();
    const target = igd.ssdp_socket.address;
    client = Client.init(std.testing.allocator, io, target, .{ 127, 0, 0, 1 }, 5361);
    client.upnp_search_target = target;
    client.upnp_search_budget_ms = 500;
    defer client.release();
    // Seed a real IGD grant at the renewal boundary, without the hour wait.
    var lease = try client.attempt(.upnp, null, null);
    lease.lifetime_seconds = 0;
    client.setMappingLocked(lease);
    try client.group.concurrent(io, Client.runLoop, .{&client});
    client.loop_running = true;
    client.mapping_ready.set(io);
    while (!igd.stalled.load(.acquire)) try io.sleep(.fromMilliseconds(2), .awake);
    const start = nowMs(io);
    client.release();
    try std.testing.expect(nowMs(io) - start < 1500);
    try std.testing.expect(!igd.saw_add_port.load(.acquire));
    try std.testing.expectEqual(lease.external_port, igd.deleted.load(.acquire));
}

test "UPnP deadline: slow IGD maps after a conflict within scaled mapping budget" {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var igd = UpnpIgd.init(io);
    const budget = 250;
    igd.conflict_delay_ms = budget * 400 / 1000;
    try igd.start();
    defer igd.stopAndJoin();
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, "UPnP conflict retry");
    defer watchdog.stop();
    const start = nowMs(io);
    var mapping = try upnpMap(std.testing.allocator, io, .{
        .search_target = igd.ssdp_socket.address,
        .local_ip = .{ 127, 0, 0, 1 },
        .local_port = 5361,
        .budget_ms = budget,
    }, null);
    defer mapping.gateway.deinit();
    try std.testing.expect(nowMs(io) - start >= 3 * igd.conflict_delay_ms);
    try std.testing.expectEqual(@as(u32, 2), igd.add_calls.load(.acquire));
    try std.testing.expectEqual(mapping.external_port, igd.added.load(.acquire));
    try std.testing.expect(!igd.saw_delete_port.load(.acquire));
    upnpRelease(std.testing.allocator, io, &mapping.gateway, mapping.external_port);
}

fn lostGrant(lost: UpnpIgd.Lost) !void {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, @tagName(lost));
    defer watchdog.stop();
    var igd = UpnpIgd.init(io);
    igd.lost = lost;
    const any = lost == .any_requested or lost == .any_other;
    if (!any) igd.stall = .add;
    try igd.start();
    defer igd.stopAndJoin();
    // Exercise the same cached gateway hand-off as Client.acquire. Do not
    // consume a short control-test timeout on thread startup and discovery.
    var gateway = try upnpDiscoverGateway(std.testing.allocator, io, igd.ssdp_socket.address, upnp_search_timeout_ms);
    defer gateway.deinit();
    const budget = 300;
    const start = nowMs(io);
    const result = upnpMap(std.testing.allocator, io, .{
        .search_target = igd.ssdp_socket.address,
        .local_ip = .{ 127, 0, 0, 1 },
        .local_port = 5361,
        .budget_ms = budget,
    }, gateway);
    if (lost == .refused) {
        try std.testing.expectError(error.UpnpFault, result);
    } else try std.testing.expectError(error.ReplyLost, result);
    try std.testing.expect(nowMs(io) - start < 4 * budget + 600);
    try std.testing.expectEqual(any, igd.saw_add_any_port.load(.acquire));
    try std.testing.expect(igd.added.load(.acquire) != 0);
    const expected = lost == .ours or lost == .disconnected or lost == .any_requested;
    std.debug.print("lost {s}: lookups {d} deletes {d}\n", .{ @tagName(lost), igd.lookups.load(.acquire), igd.deletes.load(.acquire) });
    try std.testing.expectEqual(@as(u32, @intFromBool(lost != .refused)), igd.lookups.load(.acquire));
    try std.testing.expectEqual(@as(u32, @intFromBool(expected)), igd.deletes.load(.acquire));
    if (expected) try std.testing.expectEqual(igd.added.load(.acquire), igd.deleted.load(.acquire));
}
test "UPnP deadline: lost grant ours" {
    try lostGrant(.ours);
}
test "UPnP deadline: lost grant other_host" {
    try lostGrant(.other_host);
}
test "UPnP deadline: lost grant other_internal_port" {
    try lostGrant(.other_internal_port);
}
test "UPnP deadline: lost grant disconnected" {
    try lostGrant(.disconnected);
}
test "UPnP deadline: lost grant any_requested" {
    try lostGrant(.any_requested);
}
test "UPnP deadline: lost grant any_other" {
    try lostGrant(.any_other);
}
test "UPnP deadline: lost grant lookup_silent" {
    try lostGrant(.lookup_silent);
}
test "UPnP deadline: lost grant lookup_fault" {
    try lostGrant(.lookup_fault);
}
test "UPnP deadline: lost grant refused" {
    try lostGrant(.refused);
}

fn lostRenewal(mode: UpnpIgd.Renewal) !void {
    if (@import("builtin").os.tag == .windows) return error.SkipZigTest;
    const io = std.testing.io;
    var watchdog: @import("online_test_watchdog.zig").Watchdog = .{};
    try watchdog.start(io, @tagName(mode));
    defer watchdog.stop();
    var igd = UpnpIgd.init(io);
    igd.renewal = mode;
    igd.any_port_grant = 23111; // Outside the random fallback range.
    try igd.start();
    defer igd.stopAndJoin();
    const target = igd.ssdp_socket.address;
    var client = Client.init(std.testing.allocator, io, target, .{ 127, 0, 0, 1 }, 5361);
    client.upnp_search_target = target;
    client.upnp_search_budget_ms = 300;
    defer client.release();

    // Seed a live IGD grant, shortening only its renewal interval. Join the
    // cancel-protected attempt before inspecting the router, without setting
    // stop_requested or releasing the published lease.
    var lease = try client.attempt(.upnp, null, null);
    lease.lifetime_seconds = 1;
    client.setMappingLocked(lease);
    const held = client.externalAddress().?;
    try client.group.concurrent(io, Client.runLoop, .{&client});
    client.loop_running = true;
    client.mapping_ready.set(io);
    while (igd.renewal_port.load(.acquire) == 0) try io.sleep(.fromMilliseconds(2), .awake);
    client.stopLoop();
    try std.testing.expectEqual(held.port, igd.renewal_port.load(.acquire));
    try std.testing.expectEqualDeep(held, client.externalAddress().?);
    const cleanup: u32 = @intFromBool(mode == .conflict);
    const before = igd.deletes.load(.acquire);
    std.debug.print("renewal {s}: held {d}, before release lookups {d}, deletes {d}, deleted port {d}\n", .{ @tagName(mode), held.port, igd.lookups.load(.acquire), before, igd.deleted.load(.acquire) });
    try std.testing.expectEqual(cleanup, before);
    try std.testing.expectEqual(cleanup, igd.lookups.load(.acquire));
    if (mode == .conflict) {
        const fresh = igd.added.load(.acquire);
        try std.testing.expect(fresh != held.port);
        try std.testing.expectEqual(fresh, igd.deleted.load(.acquire));
    }
    client.release();
    try std.testing.expectEqual(cleanup + 1, igd.deletes.load(.acquire));
    try std.testing.expectEqual(held.port, igd.deleted.load(.acquire));
    try std.testing.expect(client.externalAddress() == null);
}

test "UPnP deadline: lost renewal reply by silence retains the live port" {
    try lostRenewal(.silent);
}
test "UPnP deadline: lost renewal reply by disconnect retains the live port" {
    try lostRenewal(.disconnect);
}
test "UPnP deadline: lost renewal fallback cleans only the newly granted port" {
    try lostRenewal(.conflict);
}

test "net-faults: ip text UPnP LOCATION host over 255 bytes is an error, not a crash" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var igd: UpnpIgd = .{
        .io = io,
        .allocator = allocator,
        .http_listener = undefined,
        .http_port = 0,
        .ssdp_socket = undefined,
        .external_ip_str = "198.51.100.7",
        .any_port_grant = 40210,
        .location_host = "[::1%" ++ "a" ** 301 ++ "]",
        .location_port = 0,
    };
    try igd.start();
    defer igd.stopAndJoin();

    const search_target = net.IpAddress{ .ip4 = .loopback(igd.ssdp_socket.address.getPort()) };
    try std.testing.expectError(error.UpnpDiscoveryFailed, upnpDiscoverGateway(allocator, io, search_target, 500));
}

test "net-faults: ip text UPnP external address over 255 bytes is an error, not a crash" {
    const allocator = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var igd: UpnpIgd = .{
        .io = io,
        .allocator = allocator,
        .http_listener = undefined,
        .http_port = 0,
        .ssdp_socket = undefined,
        .external_ip_str = "::1%" ++ "a" ** 301,
        .any_port_grant = 40210,
    };
    try igd.start();
    defer igd.stopAndJoin();

    const search_target = net.IpAddress{ .ip4 = .loopback(igd.ssdp_socket.address.getPort()) };
    try std.testing.expectError(error.UpnpInvalidResponse, upnpMap(allocator, io, .{
        .search_target = search_target,
        .local_ip = .{ 192, 168, 1, 50 },
        .local_port = 5361,
        .budget_ms = 2000,
    }, null));
}
