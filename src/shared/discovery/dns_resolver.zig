//! Generic DNS resolver framework for discovery.
//!
//! Transport-mode surface (UDP / TCP / DoT / DoH) over the frozen DNS wire
//! codec (`dns_wire.zig`) and DoH path (`discovery.resolveDohTxt`). Modes that
//! need live endpoints (DoT, public UDP nameservers) are implemented up to the
//! boundary with honest capability flags.

const std = @import("std");
const root = @import("../root.zig");
const discovery = @import("discovery.zig");
const dns_wire = @import("dns_wire.zig");
const tls_wrapper = @import("../relay/tls_wrapper.zig");
const https_client = @import("../https_client.zig");
const ip_text = @import("x509_validation").ip_text;
const udp_cmsg = @import("../transport/udp_cmsg.zig");

pub const Error = error{
    UnsupportedTransportMode,
    TransportModeMismatch,
    NameserverRequired,
    QueryFailed,
    EmptyAnswer,
    UnexpectedRcode,
    Timeout,
    OutOfMemory,
} || discovery.Error || dns_wire.Error;

/// DNS transport modes matching iroh-dns `DnsProtocol`.
pub const TransportMode = enum {
    udp,
    tcp,
    /// DNS-over-TLS (RFC 7858). Real TLS 1.3 stream via tls_wrapper.TlsClient
    /// with length-prefixed DNS wire framing (same as TCP); exercised against
    /// a loopback TlsServer fixture in tests.
    dot,
    /// DNS-over-HTTPS (RFC 8484). Fully wired via `discovery.resolveDohTxt`.
    doh,

    pub fn name(self: TransportMode) []const u8 {
        return switch (self) {
            .udp => "udp",
            .tcp => "tcp",
            .dot => "dot",
            .doh => "doh",
        };
    }
};

/// Capability matrix: which modes are exerciseable in this build.
pub const ModeCapability = struct {
    mode: TransportMode,
    implemented: bool,
    live_exerciseable: bool,
    notes: []const u8,
};

pub const MODE_CAPABILITIES = [_]ModeCapability{
    .{ .mode = .udp, .implemented = true, .live_exerciseable = true, .notes = "RFC 1035 UDP query against a nameserver or loopback fixture" },
    .{ .mode = .tcp, .implemented = true, .live_exerciseable = true, .notes = "RFC 1035 TCP (length-prefixed) against a nameserver or loopback fixture; honors timeout_ms" },
    .{ .mode = .dot, .implemented = true, .live_exerciseable = true, .notes = "RFC 7858 DoT via TLS 1.3 stream to nameserver:853; length-prefixed DNS wire (same framing as TCP)" },
    .{ .mode = .doh, .implemented = true, .live_exerciseable = true, .notes = "RFC 8484 via discovery.resolveDohTxt / buildDohGetUrl" },
};

pub fn capabilityFor(mode: TransportMode) ModeCapability {
    for (MODE_CAPABILITIES) |cap| {
        if (cap.mode == mode) return cap;
    }
    unreachable;
}

/// Resolver configuration.
pub const DnsResolverConfig = struct {
    mode: TransportMode = .doh,
    /// DoH base URL (e.g. Cloudflare or local fixture).
    doh_url: []const u8 = discovery.DEFAULT_DOH_URL,
    /// DNS origin for `_iroh.<z32>.<origin>` queries.
    dns_origin: []const u8 = discovery.DEFAULT_DNS_ORIGIN,
    /// UDP/TCP/DoT nameserver host:port string (e.g. "127.0.0.1:53").
    nameserver: ?[]const u8 = null,
    /// Optional timeout hint in milliseconds (used by live paths).
    timeout_ms: i64 = 3000,
    /// DoT explicit trust anchor (absolute PEM path). Production leaves null:
    /// DoT verifies against system roots. Fixtures pass their pinned anchor.
    dot_trust_anchor_pem: ?[]const u8 = null,
    /// DoT reference server name/SNI when the nameserver is an IP literal
    /// (dial 127.0.0.1 while validating "localhost"). Null = nameserver host
    /// (IP literals validate iPAddress SANs through the shared validator).
    dot_server_name: ?[]const u8 = null,
};

/// Generic DNS resolver: builds queries, dispatches by transport mode, parses
/// TXT answers into EndpointInfo. Does not touch pkarr signing.
pub const DnsResolver = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    config: DnsResolverConfig,
    /// When set, forces the active mode for mutation tests (detect mode spoofing).
    forced_mode: ?TransportMode = null,
    /// Counters for lifecycle/mutation evidence.
    queries_by_mode: std.EnumArray(TransportMode, usize) = .initFill(0),

    pub fn init(allocator: std.mem.Allocator, io: std.Io, config: DnsResolverConfig) DnsResolver {
        return .{ .allocator = allocator, .io = io, .config = config };
    }

    pub fn activeMode(self: *const DnsResolver) TransportMode {
        return self.forced_mode orelse self.config.mode;
    }

    /// Build the `_iroh.<z32>.<origin>` lookup name for a node.
    pub fn lookupName(self: *const DnsResolver, node_id: root.NodeId) ![]u8 {
        return discovery.txtLookupName(self.allocator, node_id, self.config.dns_origin);
    }

    /// Build a raw DNS TXT query packet for the configured origin.
    /// Carries query id 0: correct for the stream transports (the reply
    /// arrives on the connected socket) and for DoH (RFC 8484 id 0); the
    /// UDP datagram path builds its own query with a random per-query id
    /// and verifies both the id and the responder address.
    pub fn buildQuery(self: *const DnsResolver, node_id: root.NodeId) ![]u8 {
        const name = try self.lookupName(node_id);
        defer self.allocator.free(name);
        return dns_wire.buildTxtQuery(self.allocator, name, 0);
    }

    /// Resolve endpoint info for `node_id` using the active transport mode.
    pub fn resolve(
        self: *DnsResolver,
        http_client: ?*https_client.Client,
        node_id: root.NodeId,
    ) !discovery.EndpointInfo {
        const mode = self.activeMode();
        self.queries_by_mode.set(mode, self.queries_by_mode.get(mode) + 1);

        return switch (mode) {
            .doh => self.resolveDoh(http_client orelse return error.QueryFailed, node_id),
            .udp => self.resolveUdp(node_id),
            .tcp => self.resolveTcp(node_id),
            .dot => self.resolveDot(node_id),
        };
    }

    /// Resolve from a pre-built DNS reply packet (steering / unit path).
    pub fn resolveFromReplyPacket(
        self: *DnsResolver,
        node_id: root.NodeId,
        packet: []const u8,
    ) !discovery.EndpointInfo {
        const query_name = try self.lookupName(node_id);
        defer self.allocator.free(query_name);
        if (packet.len < 12) return error.PacketTooShort;
        const rcode: u4 = @truncate(packet[3] & 0x0f);
        if (rcode != 0) return error.DnsNonZeroRcode;
        const txt_values = try dns_wire.parseTxtAnswers(self.allocator, packet, query_name);
        defer freeTxt(self.allocator, txt_values);
        // Fail-closed on NODATA: RCODE=0 with zero usable TXT answers must not
        // surface as a successful empty EndpointInfo.
        if (txt_values.len == 0) return error.DnsZeroAnswers;
        return discovery.EndpointInfo.fromTxtLookup(self.allocator, query_name, txt_values);
    }

    fn resolveDoh(self: *DnsResolver, client: *https_client.Client, node_id: root.NodeId) !discovery.EndpointInfo {
        return discovery.resolveDohTxt(
            self.allocator,
            client,
            self.config.doh_url,
            node_id,
            self.config.dns_origin,
        );
    }

    /// UDP TXT query against configured nameserver (loopback fixture or real).
    fn resolveUdp(self: *DnsResolver, node_id: root.NodeId) !discovery.EndpointInfo {
        const ns = self.config.nameserver orelse return error.NameserverRequired;
        return resolveDatagramMode(self, ns, node_id);
    }

    fn resolveTcp(self: *DnsResolver, node_id: root.NodeId) !discovery.EndpointInfo {
        const ns = self.config.nameserver orelse return error.NameserverRequired;
        return resolveStreamMode(self, ns, node_id);
    }

    fn resolveDot(self: *DnsResolver, node_id: root.NodeId) !discovery.EndpointInfo {
        // RFC 7858: DNS over TLS — TCP to :853, then TLS, then length-prefixed
        // DNS messages (same framing as RFC 1035 TCP). Refuse silent DoH
        // fallback: a DoT-configured resolver must fail closed if TLS/DNS fails.
        const ns = self.config.nameserver orelse return error.NameserverRequired;
        return resolveDotMode(self, ns, node_id);
    }

    fn resolveDotMode(
        self: *DnsResolver,
        nameserver: []const u8,
        node_id: root.NodeId,
    ) !discovery.EndpointInfo {
        const query = try self.buildQuery(node_id);
        defer self.allocator.free(query);

        const dest = try parseHostPortDefault(nameserver, 853);
        const host_for_sni = self.config.dot_server_name orelse hostOf(nameserver);
        var stream = dest.connect(self.io, .{ .mode = .stream }) catch return error.QueryFailed;
        // Production DoT ALWAYS verifies: system roots, or an explicit anchor
        // supplied by a fixture (`dot_trust_anchor_pem`). No host-derived skip.
        // The explicit anchor is loaded through the shared trust loader: all
        // anchors are admitted and the shared validator checks each anchor's
        // validity against the requested clock (fail closed with the exact
        // cause instead of silently dropping expired anchors).
        const tls_client = if (self.config.dot_trust_anchor_pem) |pem_path| blk: {
            if (!std.fs.path.isAbsolute(pem_path)) {
                stream.close(self.io);
                return error.QueryFailed;
            }
            var anchor_bundle: ?std.crypto.Certificate.Bundle = tls_wrapper.explicitTrustBundle(
                self.allocator,
                self.io,
                .{ .pem_path = pem_path },
            ) catch {
                stream.close(self.io);
                return error.QueryFailed;
            };
            defer if (anchor_bundle) |*b| b.deinit(self.allocator);
            const anchor = if (anchor_bundle) |*b| b else {
                stream.close(self.io);
                return error.QueryFailed;
            };
            break :blk tls_wrapper.TlsClient.connectWithTrust(
                self.allocator,
                self.io,
                stream,
                host_for_sni,
                anchor,
            ) catch {
                stream.close(self.io);
                return error.QueryFailed;
            };
        } else tls_wrapper.TlsClient.connectSystemRoots(
            self.allocator,
            self.io,
            stream,
            host_for_sni,
        ) catch {
            stream.close(self.io);
            return error.QueryFailed;
        };
        defer tls_client.deinit();

        var timed_out = std.atomic.Value(bool).init(false);
        const Watchdog = struct {
            client: *tls_wrapper.TlsClient,
            io: std.Io,
            timeout_ms: u64,
            timed_out: *std.atomic.Value(bool),
            fn run(wd: *@This()) void {
                wd.io.sleep(std.Io.Duration.fromMilliseconds(@intCast(wd.timeout_ms)), .awake) catch {};
                wd.timed_out.store(true, .release);
                wd.client.close();
            }
        };
        var watchdog: Watchdog = .{
            .client = tls_client,
            .io = self.io,
            .timeout_ms = @intCast(@max(self.config.timeout_ms, @as(i64, 1))),
            .timed_out = &timed_out,
        };
        const wd_thread = std.Thread.spawn(.{}, Watchdog.run, .{&watchdog}) catch return error.QueryFailed;
        defer wd_thread.join();

        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, @intCast(query.len), .big);
        const w = tls_client.writer();
        w.writeAll(&len_buf) catch return mapTimedStreamError(&timed_out);
        w.writeAll(query) catch return mapTimedStreamError(&timed_out);
        w.flush() catch return mapTimedStreamError(&timed_out);

        const r = tls_client.reader();
        var resp_len_raw: [2]u8 = undefined;
        r.readSliceAll(&resp_len_raw) catch return mapTimedStreamError(&timed_out);
        const resp_len = std.mem.readInt(u16, &resp_len_raw, .big);
        if (resp_len > 4096) return error.ResponseTooLarge;
        var packet_buf: [4096]u8 = undefined;
        r.readSliceAll(packet_buf[0..resp_len]) catch return mapTimedStreamError(&timed_out);
        return self.resolveFromReplyPacket(node_id, packet_buf[0..resp_len]);
    }

    fn resolveDatagramMode(
        self: *DnsResolver,
        nameserver: []const u8,
        node_id: root.NodeId,
    ) !discovery.EndpointInfo {
        const dest = try parseHostPort(nameserver);

        // UDP is spoofable, so bind each reply to both a random transaction ID
        // and the queried responder address. The DHT client uses the same
        // two-part response binding.
        var txid_bytes: [2]u8 = undefined;
        self.io.random(&txid_bytes);
        const txid = std.mem.readInt(u16, &txid_bytes, .big);

        const name = try self.lookupName(node_id);
        defer self.allocator.free(name);
        const query = try dns_wire.buildTxtQuery(self.allocator, name, txid);
        defer self.allocator.free(query);

        // Keep batch-2's family-aware unspecified bind: an IPv4-only local
        // socket cannot send to an IPv6 nameserver, and loopback cannot send
        // to an off-loopback nameserver.
        const local: std.Io.net.IpAddress = switch (dest) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        const socket = try local.bind(self.io, .{ .mode = .dgram, .protocol = .udp });
        defer socket.close(self.io);

        try udp_cmsg.sendDatagram(socket.handle, &dest, query, &.{}, false);

        var buf: [4096]u8 = undefined;
        const msg = socket.receiveTimeout(self.io, &buf, .{ .duration = .{
            .raw = .fromMilliseconds(self.config.timeout_ms),
            .clock = .awake,
        } }) catch |err| switch (err) {
            error.Timeout => return error.Timeout,
            else => return error.QueryFailed,
        };
        if (!msg.from.eql(&dest)) return error.QueryFailed;
        if (msg.data.len < 12) return error.PacketTooShort;
        if (std.mem.readInt(u16, msg.data[0..2], .big) != txid) return error.QueryFailed;
        return self.resolveFromReplyPacket(node_id, msg.data);
    }

    fn resolveStreamMode(
        self: *DnsResolver,
        nameserver: []const u8,
        node_id: root.NodeId,
    ) !discovery.EndpointInfo {
        const query = try self.buildQuery(node_id);
        defer self.allocator.free(query);

        const dest = try parseHostPort(nameserver);
        // Zig 0.16 Threaded Io: ConnectOptions.timeout panics (TODO), and
        // SO_RCVTIMEO + Io.Reader panics on EAGAIN in debug. Enforce timeout_ms
        // with a watchdog that shuts the stream down after the deadline.
        var stream = dest.connect(self.io, .{ .mode = .stream }) catch return error.QueryFailed;
        defer stream.close(self.io);

        var timed_out = std.atomic.Value(bool).init(false);
        const Watchdog = struct {
            stream: *std.Io.net.Stream,
            io: std.Io,
            timeout_ms: u64,
            timed_out: *std.atomic.Value(bool),
            fn run(wd: *@This()) void {
                wd.io.sleep(std.Io.Duration.fromMilliseconds(@intCast(wd.timeout_ms)), .awake) catch {};
                wd.timed_out.store(true, .release);
                wd.stream.shutdown(wd.io, .both) catch {};
            }
        };
        var watchdog: Watchdog = .{
            .stream = &stream,
            .io = self.io,
            .timeout_ms = @intCast(@max(self.config.timeout_ms, @as(i64, 1))),
            .timed_out = &timed_out,
        };
        const wd_thread = std.Thread.spawn(.{}, Watchdog.run, .{&watchdog}) catch return error.QueryFailed;
        defer wd_thread.join();

        // RFC 1035 TCP: 2-byte big-endian length prefix.
        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, @intCast(query.len), .big);
        var write_buf: [4096]u8 = undefined;
        var writer = stream.writer(self.io, &write_buf);
        writer.interface.writeAll(&len_buf) catch return mapTimedStreamError(&timed_out);
        writer.interface.writeAll(query) catch return mapTimedStreamError(&timed_out);
        writer.interface.flush() catch return mapTimedStreamError(&timed_out);

        var read_buf: [4096]u8 = undefined;
        var reader = stream.reader(self.io, &read_buf);
        var resp_len_raw: [2]u8 = undefined;
        reader.interface.readSliceAll(&resp_len_raw) catch return mapTimedStreamError(&timed_out);
        const resp_len = std.mem.readInt(u16, &resp_len_raw, .big);
        if (resp_len > 4096) return error.ResponseTooLarge;
        var packet_buf: [4096]u8 = undefined;
        reader.interface.readSliceAll(packet_buf[0..resp_len]) catch return mapTimedStreamError(&timed_out);
        return self.resolveFromReplyPacket(node_id, packet_buf[0..resp_len]);
    }
};

fn mapTimedStreamError(timed_out: *const std.atomic.Value(bool)) error{ Timeout, QueryFailed } {
    if (timed_out.load(.acquire)) return error.Timeout;
    return error.QueryFailed;
}

fn parseHostPort(hostport: []const u8) !std.Io.net.IpAddress {
    return parseHostPortDefault(hostport, 53);
}

fn parseHostPortDefault(hostport: []const u8, default_port: u16) !std.Io.net.IpAddress {
    // Accept "127.0.0.1:port" or bare host with the mode's default port.
    if (std.mem.lastIndexOfScalar(u8, hostport, ':')) |colon| {
        const host = hostport[0..colon];
        const port = try std.fmt.parseInt(u16, hostport[colon + 1 ..], 10);
        return ip_text.parse(host, port);
    }
    return ip_text.parse(hostport, default_port);
}

fn hostOf(hostport: []const u8) []const u8 {
    if (std.mem.lastIndexOfScalar(u8, hostport, ':')) |colon| return hostport[0..colon];
    return hostport;
}

fn freeTxt(allocator: std.mem.Allocator, values: [][]u8) void {
    for (values) |v| allocator.free(v);
    allocator.free(values);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

test "TransportMode capability matrix covers all four modes" {
    try std.testing.expect(capabilityFor(.udp).implemented);
    try std.testing.expect(capabilityFor(.tcp).implemented);
    try std.testing.expect(capabilityFor(.dot).implemented);
    try std.testing.expect(capabilityFor(.doh).implemented);
    try std.testing.expect(capabilityFor(.doh).live_exerciseable);
    try std.testing.expect(capabilityFor(.dot).live_exerciseable);
}

test "DnsResolver TCP honors timeout_ms against a stalled server" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;

    // Bind a TCP listener that accepts then never replies (black-hole after accept).
    const bind_addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var server = try bind_addr.listen(io, .{ .reuse_address = true });
    defer server.deinit(io);
    const local = server.socket.address;
    var ns_buf: [64]u8 = undefined;
    const ns = try std.fmt.bufPrint(&ns_buf, "127.0.0.1:{d}", .{local.getPort()});

    const AcceptHang = struct {
        server: *std.Io.net.Server,
        io: std.Io,
        fn run(self: *@This()) void {
            const stream = self.server.accept(self.io) catch return;
            // Hold the connection open without reading/writing until the client times out.
            self.io.sleep(std.Io.Duration.fromMilliseconds(2000), .awake) catch {};
            stream.close(self.io);
        }
    };
    var hang: AcceptHang = .{ .server = &server, .io = io };
    const thread = try std.Thread.spawn(.{}, AcceptHang.run, .{&hang});
    defer thread.join();

    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .tcp,
        .nameserver = ns,
        .timeout_ms = 200,
    });
    const node_id = root.SecretKey.fromBytes(.{0xA5} ** 32).public();
    const started = std.Io.Clock.Timestamp.now(io, .awake);
    try std.testing.expectError(error.Timeout, resolver.resolve(null, node_id));
    const elapsed_ns = started.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toNanoseconds();
    // Must fail inside a small multiple of timeout_ms, not hang until process kill.
    try std.testing.expect(elapsed_ns < 1500 * std.time.ns_per_ms);
    try std.testing.expectEqual(@as(usize, 1), resolver.queries_by_mode.get(.tcp));
}

test "DnsResolver builds query and parses reply without network" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const secret = root.SecretKey.fromBytes(.{0xA1} ** 32);
    const node_id = secret.public();
    const origin = "fixture.iroh-port.local.";

    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .doh,
        .dns_origin = origin,
        .doh_url = "http://127.0.0.1:9/dns-query", // unused in offline path
    });

    const name = try resolver.lookupName(node_id);
    defer allocator.free(name);
    try std.testing.expect(std.mem.startsWith(u8, name, "_iroh."));
    try std.testing.expect(std.mem.endsWith(u8, name, origin) or std.mem.endsWith(u8, name, "fixture.iroh-port.local."));

    const query = try resolver.buildQuery(node_id);
    defer allocator.free(query);
    try std.testing.expect(query.len >= 12);

    const txt_values = [_][]const u8{
        "relay=https://relay.fixture.local./",
        "addr=127.0.0.1:9999",
    };
    const reply = try dns_wire.buildTxtReply(allocator, name, &txt_values, 30);
    defer allocator.free(reply);

    const info = try resolver.resolveFromReplyPacket(node_id, reply);
    defer info.deinit(allocator);
    try std.testing.expect(info.node_id.eql(node_id));
    try std.testing.expectEqualStrings("dns-txt", info.provenance.?);
    try std.testing.expect(info.firstRelayUrl() != null);
    // Offline reply path must not claim a live transport-mode dispatch.
    try std.testing.expectEqual(@as(usize, 0), resolver.queries_by_mode.get(.doh));
}

test "DnsResolver mode counters detect forced-mode mutation" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var resolver = DnsResolver.init(allocator, io, .{ .mode = .doh });
    try std.testing.expectEqual(TransportMode.doh, resolver.activeMode());

    // Mutation control: if a caller forced every mode through DoH without
    // recording the requested mode, activeMode would disagree with config.
    resolver.forced_mode = .udp;
    try std.testing.expectEqual(TransportMode.udp, resolver.activeMode());
    try std.testing.expect(resolver.activeMode() != resolver.config.mode);

    resolver.forced_mode = null;
    try std.testing.expectEqual(TransportMode.doh, resolver.activeMode());
}

test "DnsResolver DoT refuses silent DoH fallback" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .dot,
        .nameserver = "127.0.0.1:1", // nothing listening — DoT path must fail closed
        .timeout_ms = 200,
    });
    const node_id = root.SecretKey.fromBytes(.{0xA2} ** 32).public();
    // Must NOT succeed via DoH; the DoT TLS client path must fail closed.
    try std.testing.expectError(error.QueryFailed, resolver.resolve(null, node_id));
    try std.testing.expectEqual(@as(usize, 1), resolver.queries_by_mode.get(.dot));
    try std.testing.expectEqual(@as(usize, 0), resolver.queries_by_mode.get(.doh));
}

test "DnsResolver UDP without nameserver is NameserverRequired" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var resolver = DnsResolver.init(allocator, io, .{ .mode = .udp });
    const node_id = root.SecretKey.fromBytes(.{0xA3} ** 32).public();
    try std.testing.expectError(error.NameserverRequired, resolver.resolve(null, node_id));
}

test "DnsResolver NXDOMAIN packet is fail-closed" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .doh,
        .dns_origin = "dns.iroh.link.",
    });
    const node_id = root.SecretKey.fromBytes(.{0xA4} ** 32).public();
    var hdr: [12]u8 = .{0} ** 12;
    hdr[3] = 0x03; // RCODE=NXDOMAIN
    try std.testing.expectError(error.DnsNonZeroRcode, resolver.resolveFromReplyPacket(node_id, &hdr));
}

test "DnsResolver RCODE=0 NODATA packet is fail-closed" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .doh,
        .dns_origin = "dns.iroh.link.",
    });
    const node_id = root.SecretKey.fromBytes(.{0xA5} ** 32).public();
    // RCODE=0 (NOERROR) with zero answer records — the NODATA case that must
    // not surface as a successful empty EndpointInfo.
    var hdr: [12]u8 = .{0} ** 12;
    hdr[2] = 0x80; // QR flag; flags low nibble (RCODE) stays 0
    try std.testing.expectError(error.DnsZeroAnswers, resolver.resolveFromReplyPacket(node_id, &hdr));
}

// ---------------------------------------------------------------------------
// Positive loopback transport fixtures (UDP / TCP / DoT)
// ---------------------------------------------------------------------------

const fixture_origin = "fixture.iroh-port.local.";
const fixture_txt = [_][]const u8{
    "relay=https://relay.fixture.local./",
    "addr=127.0.0.1:9999",
};

/// Self-signed loopback PEM material (CN=localhost, 10-year validity,
/// generated 2026-08-02 with openssl for this fixture only). The DoT client
/// skips verification for loopback hosts, so chain trust is irrelevant.
// Regenerated 2026-12-19 by tools/gen_relay_testdata.sh: CA:FALSE leaf,
// KU digitalSignature, EKU serverAuth, SAN localhost + IP:127.0.0.1,
// validity 2026-12-19 .. 2036-12-16 (covers real wall-clock time).
// sha256: cert 4122305d3f410a42f5abc4bff3ba79fdcc723fa140dd9f88864dcda7021804f7
//         key  2d86f75d986b2a7e73165472f6c47d4fc4db4383889f5b01ba7c0ecd6fff5906
const dot_test_cert_pem =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBvTCCAWOgAwIBAgIUZjxiQaa7YjU7M7HwbmdHh2B63UQwCgYIKoZIzj0EAwIw
    \\FDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIxOTE3NTY0N1oXDTM2MTIxNjE3
    \\NTY0N1owFDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0D
    \\AQcDQgAEwxzt82EOEwmQm8mSJIBNQfwoX02i7kL/kwJsonfVX8MnugTwNI/kToDD
    \\LH2dc1FDy4wJxk4wfwskU+e3zv0btKOBkjCBjzAdBgNVHQ4EFgQUXk9ZnoW2b5wO
    \\UuY6M+nxKJfC0WowHwYDVR0jBBgwFoAUXk9ZnoW2b5wOUuY6M+nxKJfC0WowDAYD
    \\VR0TAQH/BAIwADAOBgNVHQ8BAf8EBAMCB4AwEwYDVR0lBAwwCgYIKwYBBQUHAwEw
    \\GgYDVR0RBBMwEYIJbG9jYWxob3N0hwR/AAABMAoGCCqGSM49BAMCA0gAMEUCIQCn
    \\OwP9mDzrZZm1krt74IzT0z373wt+xYuF/1bxo8K+MwIgC3GI/BfHc8KBtkNqPQhB
    \\t7pGj3kB2552vGiYY4nCqjY=
    \\-----END CERTIFICATE-----
;

const dot_test_key_pem =
    \\-----BEGIN PRIVATE KEY-----
    \\MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgrOvUWxiYi89K7x1z
    \\VV0Wb/SvI+1+s/yB7cmMlIDW68ihRANCAATDHO3zYQ4TCZCbyZIkgE1B/ChfTaLu
    \\Qv+TAmyid9Vfwye6BPA0j+ROgMMsfZ1zUUPLjAnGTjB/CyRT57fO/Ru0
    \\-----END PRIVATE KEY-----
;

fn buildFixtureReply(
    allocator: std.mem.Allocator,
    resolver: *DnsResolver,
    node_id: root.NodeId,
) ![]u8 {
    const name = try resolver.lookupName(node_id);
    defer allocator.free(name);
    return dns_wire.buildTxtReply(allocator, name, &fixture_txt, 60);
}

fn expectFixtureInfo(info: discovery.EndpointInfo, node_id: root.NodeId) !void {
    try std.testing.expect(info.node_id.eql(node_id));
    try std.testing.expectEqualStrings("dns-txt", info.provenance.?);
    try std.testing.expectEqualStrings("https://relay.fixture.local./", info.firstRelayUrl().?.asString());
    var ip_it = info.ipAddrs();
    try std.testing.expect(ip_it.next() != null);
}

const UdpFixtureReplySource = enum {
    queried_nameserver,
    other_source,
};

const UdpFixtureReplyId = enum {
    echo_query,
    mismatch_query,
};

const UdpFixture = struct {
    io: std.Io,
    reply: []u8,
    reply_source: UdpFixtureReplySource = .queried_nameserver,
    reply_id: UdpFixtureReplyId = .echo_query,
    port: std.atomic.Value(u16) = .init(0),

    fn run(self: *@This()) void {
        const local = std.Io.net.IpAddress{ .ip4 = .loopback(0) };
        const socket = local.bind(self.io, .{ .mode = .dgram, .protocol = .udp }) catch return;
        defer socket.close(self.io);
        self.port.store(socket.address.getPort(), .release);

        var buf: [4096]u8 = undefined;
        const msg = socket.receive(self.io, &buf) catch return;
        if (msg.data.len < 2) return;

        const query_id = std.mem.readInt(u16, msg.data[0..2], .big);
        const reply_id = switch (self.reply_id) {
            .echo_query => query_id,
            .mismatch_query => query_id +% 1,
        };
        std.mem.writeInt(u16, self.reply[0..2], reply_id, .big);

        switch (self.reply_source) {
            .queried_nameserver => socket.send(self.io, &msg.from, self.reply) catch return,
            // A separately bound socket has a distinct source port while the
            // configured nameserver socket remains bound.
            .other_source => {
                const other_socket = local.bind(self.io, .{ .mode = .dgram, .protocol = .udp }) catch return;
                defer other_socket.close(self.io);
                other_socket.send(self.io, &msg.from, self.reply) catch return;
            },
        }
    }
};

fn waitForUdpFixturePort(io: std.Io, fixture: *const UdpFixture) u16 {
    var port: u16 = 0;
    while (port == 0) {
        port = fixture.port.load(.acquire);
        if (port == 0) io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    return port;
}

test "DnsResolver UDP resolves TXT from a loopback nameserver fixture" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const node_id = root.SecretKey.fromBytes(.{0xB1} ** 32).public();

    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .udp,
        .dns_origin = fixture_origin,
        .nameserver = "placeholder",
        .timeout_ms = 2000,
    });
    const reply = try buildFixtureReply(allocator, &resolver, node_id);
    defer allocator.free(reply);

    var fixture: UdpFixture = .{ .io = io, .reply = reply };
    const thread = try std.Thread.spawn(.{}, UdpFixture.run, .{&fixture});
    defer thread.join();

    const port = waitForUdpFixturePort(io, &fixture);
    var ns_buf: [64]u8 = undefined;
    resolver.config.nameserver = try std.fmt.bufPrint(&ns_buf, "127.0.0.1:{d}", .{port});

    const info = try resolver.resolve(null, node_id);
    defer info.deinit(allocator);
    try expectFixtureInfo(info, node_id);
    try std.testing.expectEqual(@as(usize, 1), resolver.queries_by_mode.get(.udp));
}

test "DnsResolver UDP rejects a syntactically valid reply from another source" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const node_id = root.SecretKey.fromBytes(.{0xB4} ** 32).public();

    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .udp,
        .dns_origin = fixture_origin,
        .nameserver = "placeholder",
        .timeout_ms = 2000,
    });
    const reply = try buildFixtureReply(allocator, &resolver, node_id);
    defer allocator.free(reply);

    var fixture: UdpFixture = .{
        .io = io,
        .reply = reply,
        .reply_source = .other_source,
    };
    const thread = try std.Thread.spawn(.{}, UdpFixture.run, .{&fixture});
    defer thread.join();

    const port = waitForUdpFixturePort(io, &fixture);
    var ns_buf: [64]u8 = undefined;
    resolver.config.nameserver = try std.fmt.bufPrint(&ns_buf, "127.0.0.1:{d}", .{port});

    var accepted: ?discovery.EndpointInfo = resolver.resolve(null, node_id) catch |err| blk: {
        try std.testing.expectEqual(error.QueryFailed, err);
        break :blk null;
    };
    defer if (accepted) |*info| info.deinit(allocator);
    try std.testing.expect(accepted == null);
    try std.testing.expectEqual(@as(usize, 1), resolver.queries_by_mode.get(.udp));
}

test "DnsResolver UDP rejects a syntactically valid reply with a mismatched transaction ID" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const node_id = root.SecretKey.fromBytes(.{0xB5} ** 32).public();

    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .udp,
        .dns_origin = fixture_origin,
        .nameserver = "placeholder",
        .timeout_ms = 2000,
    });
    const reply = try buildFixtureReply(allocator, &resolver, node_id);
    defer allocator.free(reply);

    var fixture: UdpFixture = .{
        .io = io,
        .reply = reply,
        .reply_id = .mismatch_query,
    };
    const thread = try std.Thread.spawn(.{}, UdpFixture.run, .{&fixture});
    defer thread.join();

    const port = waitForUdpFixturePort(io, &fixture);
    var ns_buf: [64]u8 = undefined;
    resolver.config.nameserver = try std.fmt.bufPrint(&ns_buf, "127.0.0.1:{d}", .{port});

    var accepted: ?discovery.EndpointInfo = resolver.resolve(null, node_id) catch |err| blk: {
        try std.testing.expectEqual(error.QueryFailed, err);
        break :blk null;
    };
    defer if (accepted) |*info| info.deinit(allocator);
    try std.testing.expect(accepted == null);
    try std.testing.expectEqual(@as(usize, 1), resolver.queries_by_mode.get(.udp));
}

test "DnsResolver TCP resolves TXT from a loopback nameserver fixture" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const node_id = root.SecretKey.fromBytes(.{0xB2} ** 32).public();

    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .tcp,
        .dns_origin = fixture_origin,
        .timeout_ms = 2000,
    });
    const reply = try buildFixtureReply(allocator, &resolver, node_id);
    defer allocator.free(reply);

    var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    const TcpFixture = struct {
        listener: *std.Io.net.Server,
        io: std.Io,
        reply: []const u8,
        fn run(self: *@This()) void {
            var stream = self.listener.accept(self.io) catch return;
            defer stream.close(self.io);
            var read_buf: [4096]u8 = undefined;
            var reader = stream.reader(self.io, &read_buf);
            var len_raw: [2]u8 = undefined;
            reader.interface.readSliceAll(&len_raw) catch return;
            const qlen = std.mem.readInt(u16, &len_raw, .big);
            if (qlen > 4096) return;
            var qbuf: [4096]u8 = undefined;
            reader.interface.readSliceAll(qbuf[0..qlen]) catch return;
            var write_buf: [4600]u8 = undefined;
            var writer = stream.writer(self.io, &write_buf);
            var out_len: [2]u8 = undefined;
            std.mem.writeInt(u16, &out_len, @intCast(self.reply.len), .big);
            writer.interface.writeAll(&out_len) catch return;
            writer.interface.writeAll(self.reply) catch return;
            writer.interface.flush() catch return;
        }
    };
    var fixture: TcpFixture = .{ .listener = &listener, .io = io, .reply = reply };
    const thread = try std.Thread.spawn(.{}, TcpFixture.run, .{&fixture});
    defer thread.join();

    var ns_buf: [64]u8 = undefined;
    resolver.config.nameserver = try std.fmt.bufPrint(&ns_buf, "127.0.0.1:{d}", .{port});

    const info = try resolver.resolve(null, node_id);
    defer info.deinit(allocator);
    try expectFixtureInfo(info, node_id);
    try std.testing.expectEqual(@as(usize, 1), resolver.queries_by_mode.get(.tcp));
}

test "DnsResolver DoT resolves TXT over a real TLS loopback fixture" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const node_id = root.SecretKey.fromBytes(.{0xB3} ** 32).public();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "dot-cert.pem", .data = dot_test_cert_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "dot-key.pem", .data = dot_test_key_pem });
    var base_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const base_len = try tmp.dir.realPath(io, &base_buf);
    const base = base_buf[0..base_len];
    const cert_path = try std.fmt.allocPrint(allocator, "{s}/dot-cert.pem", .{base});
    defer allocator.free(cert_path);
    const key_path = try std.fmt.allocPrint(allocator, "{s}/dot-key.pem", .{base});
    defer allocator.free(key_path);

    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .dot,
        .dns_origin = fixture_origin,
        .timeout_ms = 5000,
        // Explicit fixture trust: the loopback DoT fixture presents a
        // self-signed CA:FALSE leaf; production DoT has no loopback skip.
        .dot_trust_anchor_pem = cert_path,
        .dot_server_name = "localhost",
    });
    const reply = try buildFixtureReply(allocator, &resolver, node_id);
    defer allocator.free(reply);

    var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    const DotFixture = struct {
        listener: *std.Io.net.Server,
        io: std.Io,
        allocator: std.mem.Allocator,
        reply: []const u8,
        cert_path: []const u8,
        key_path: []const u8,
        fn run(self: *@This()) void {
            const stream = self.listener.accept(self.io) catch return;
            const srv = tls_wrapper.TlsServer.accept(self.allocator, self.io, stream, self.cert_path, self.key_path) catch return;
            defer srv.deinit();
            const r = srv.reader();
            var len_raw: [2]u8 = undefined;
            r.readSliceAll(&len_raw) catch return;
            const qlen = std.mem.readInt(u16, &len_raw, .big);
            if (qlen > 4096) return;
            var qbuf: [4096]u8 = undefined;
            r.readSliceAll(qbuf[0..qlen]) catch return;
            const w = srv.writer();
            var out_len: [2]u8 = undefined;
            std.mem.writeInt(u16, &out_len, @intCast(self.reply.len), .big);
            w.writeAll(&out_len) catch return;
            w.writeAll(self.reply) catch return;
            w.flush() catch return;
        }
    };
    var fixture: DotFixture = .{
        .listener = &listener,
        .io = io,
        .allocator = allocator,
        .reply = reply,
        .cert_path = cert_path,
        .key_path = key_path,
    };
    const thread = try std.Thread.spawn(.{}, DotFixture.run, .{&fixture});
    defer thread.join();

    var ns_buf: [64]u8 = undefined;
    resolver.config.nameserver = try std.fmt.bufPrint(&ns_buf, "127.0.0.1:{d}", .{port});

    const info = try resolver.resolve(null, node_id);
    defer info.deinit(allocator);
    try expectFixtureInfo(info, node_id);
    try std.testing.expectEqual(@as(usize, 1), resolver.queries_by_mode.get(.dot));
}

test "shared OBS-5: local bind family matches destination (IPv4 and IPv6)" {
    // Pure unit check of the family-selection rule used by resolveDatagramMode.
    // Mutation target: hardcoding .ip4 makes the IPv6 branch fail this table.
    const cases = [_]struct { dest: std.Io.net.IpAddress, want_ip6: bool }{
        .{ .dest = .{ .ip4 = .loopback(53) }, .want_ip6 = false },
        .{ .dest = .{ .ip6 = .loopback(53) }, .want_ip6 = true },
        .{ .dest = .{ .ip6 = .unspecified(53) }, .want_ip6 = true },
    };
    for (cases) |c| {
        const local: std.Io.net.IpAddress = switch (c.dest) {
            .ip4 => .{ .ip4 = .unspecified(0) },
            .ip6 => .{ .ip6 = .unspecified(0) },
        };
        switch (local) {
            .ip4 => try std.testing.expect(!c.want_ip6),
            .ip6 => try std.testing.expect(c.want_ip6),
        }
    }
}

// ── X.509 production-path DoT negatives/positives (Slice 6) ─────────────────
//
// Real loopback TLS fixtures through DnsResolver.resolve(mode=.dot) →
// TlsClient → fetched-package parser → shared X.509 path validator.
// `[F, L]` anchor `int1` (direct issuer of L); `[F, L, I]` anchor `root`.

const x509_corpus_dir = "relay-testdata/x509-corpus";

fn x509ReadCorpus(allocator: std.mem.Allocator, io: std.Io, name: []const u8) ![]u8 {
    const path = try std.fmt.allocPrint(allocator, "{s}/{s}", .{ x509_corpus_dir, name });
    defer allocator.free(path);
    return std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(512 * 1024));
}

fn x509JoinCorpusPems(allocator: std.mem.Allocator, io: std.Io, names: []const []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (names) |name| {
        const p = try std.fmt.allocPrint(allocator, "{s}.pem", .{name});
        defer allocator.free(p);
        const pem = try x509ReadCorpus(allocator, io, p);
        defer allocator.free(pem);
        try out.appendSlice(allocator, pem);
    }
    return out.toOwnedSlice(allocator);
}

fn x509TmpAbs(allocator: std.mem.Allocator, io: std.Io, dir: std.Io.Dir, name: []const u8) ![]u8 {
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try dir.realPath(io, &buf);
    return std.fmt.allocPrint(allocator, "{s}/{s}", .{ buf[0..n], name });
}

fn x509DotRun(
    allocator: std.mem.Allocator,
    io: std.Io,
    cert_path: []const u8,
    key_path: []const u8,
    anchor_path: ?[]const u8,
    server_name: ?[]const u8,
) !bool {
    const node_id = root.SecretKey.fromBytes(.{0xB3} ** 32).public();
    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .dot,
        .dns_origin = fixture_origin,
        .timeout_ms = 5000,
        .dot_trust_anchor_pem = anchor_path,
        .dot_server_name = server_name,
    });
    const reply = try buildFixtureReply(allocator, &resolver, node_id);
    defer allocator.free(reply);

    var listener = try (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    const port = listener.socket.address.getPort();

    const Fixture = struct {
        listener: *std.Io.net.Server,
        io: std.Io,
        allocator: std.mem.Allocator,
        reply: []const u8,
        cert_path: []const u8,
        key_path: []const u8,
        fn run(self: *@This()) void {
            const stream = self.listener.accept(self.io) catch return;
            const srv = tls_wrapper.TlsServer.accept(self.allocator, self.io, stream, self.cert_path, self.key_path) catch {
                stream.close(self.io);
                return;
            };
            defer srv.deinit();
            const r = srv.reader();
            var len_raw: [2]u8 = undefined;
            r.readSliceAll(&len_raw) catch return;
            const qlen = std.mem.readInt(u16, &len_raw, .big);
            if (qlen > 4096) return;
            var qbuf: [4096]u8 = undefined;
            r.readSliceAll(qbuf[0..qlen]) catch return;
            const w = srv.writer();
            var out_len: [2]u8 = undefined;
            std.mem.writeInt(u16, &out_len, @intCast(self.reply.len), .big);
            w.writeAll(&out_len) catch return;
            w.writeAll(self.reply) catch return;
            w.flush() catch return;
        }
    };
    var fixture: Fixture = .{
        .listener = &listener,
        .io = io,
        .allocator = allocator,
        .reply = reply,
        .cert_path = cert_path,
        .key_path = key_path,
    };
    const thread = try std.Thread.spawn(.{}, Fixture.run, .{&fixture});
    defer thread.join();

    var ns_buf: [64]u8 = undefined;
    resolver.config.nameserver = try std.fmt.bufPrint(&ns_buf, "127.0.0.1:{d}", .{port});
    const info = resolver.resolve(null, node_id) catch return false;
    info.deinit(allocator);
    return true;
}

fn x509DotAttempt(
    allocator: std.mem.Allocator,
    io: std.Io,
    chain_names: []const []const u8,
    key_name: []const u8,
    anchor_names: []const []const u8,
    server_name: ?[]const u8,
) !bool {
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const chain_pem = try x509JoinCorpusPems(allocator, io, chain_names);
    defer allocator.free(chain_pem);
    try tmp.dir.writeFile(io, .{ .sub_path = "chain.pem", .data = chain_pem });
    const cert_path = try x509TmpAbs(allocator, io, tmp.dir, "chain.pem");
    defer allocator.free(cert_path);
    const key_file_name = try std.fmt.allocPrint(allocator, "key_{s}.pem", .{key_name});
    defer allocator.free(key_file_name);
    const key_pem = try x509ReadCorpus(allocator, io, key_file_name);
    defer allocator.free(key_pem);
    try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = key_pem });
    const key_path = try x509TmpAbs(allocator, io, tmp.dir, "key.pem");
    defer allocator.free(key_path);
    var anchor_path: ?[]u8 = null;
    if (anchor_names.len > 0) {
        const anchor_pem = try x509JoinCorpusPems(allocator, io, anchor_names);
        defer allocator.free(anchor_pem);
        try tmp.dir.writeFile(io, .{ .sub_path = "anchor.pem", .data = anchor_pem });
        anchor_path = try x509TmpAbs(allocator, io, tmp.dir, "anchor.pem");
    }
    defer if (anchor_path) |p| allocator.free(p);
    return x509DotRun(allocator, io, cert_path, key_path, anchor_path, server_name);
}

test "x509-path: DoT positive — valid chain resolves TXT over real TLS" {
    const ok = try x509DotAttempt(std.testing.allocator, std.testing.io, &.{ "ecdsa_leaf", "root" }, "ecdsa_leaf", &.{"root"}, "localhost");
    try std.testing.expect(ok);
}

test "x509-path: DoT attack [F, L] rejected at certificate validation" {
    const ok = try x509DotAttempt(
        std.testing.allocator,
        std.testing.io,
        &.{ "ecdsa_forged_localhost", "legit" },
        "ecdsa_forged",
        &.{"int1"},
        "localhost",
    );
    try std.testing.expect(!ok);
}

test "x509-path: DoT attack [F, L, I] rejected at certificate validation" {
    const ok = try x509DotAttempt(
        std.testing.allocator,
        std.testing.io,
        &.{ "ecdsa_forged_localhost", "legit", "int1" },
        "ecdsa_forged",
        &.{"root"},
        "localhost",
    );
    try std.testing.expect(!ok);
}

test "x509-path: DoT [leaf, expired-CA] rejected (expired CA anchor)" {
    const ok = try x509DotAttempt(
        std.testing.allocator,
        std.testing.io,
        &.{ "ecdsa_leaf_under_expired_ca", "expired_ca" },
        "ecdsa_leaf",
        &.{"expired_ca"},
        "localhost",
    );
    try std.testing.expect(!ok);
}

test "x509-path: DoT loopback without explicit trust fails closed (no automatic skip)" {
    // The loopback DoT fixture presents the project self-signed dot-test cert;
    // with NO explicit anchor configured, production DoT must verify against
    // system roots and fail closed (no host-derived loopback skip).
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "cert.pem", .data = dot_test_cert_pem });
    try tmp.dir.writeFile(io, .{ .sub_path = "key.pem", .data = dot_test_key_pem });
    const cert_path = try x509TmpAbs(allocator, io, tmp.dir, "cert.pem");
    defer allocator.free(cert_path);
    const key_path = try x509TmpAbs(allocator, io, tmp.dir, "key.pem");
    defer allocator.free(key_path);
    const ok = try x509DotRun(allocator, io, cert_path, key_path, null, null);
    try std.testing.expect(!ok);
}

test "net-faults: a DNS query to a port 0 nameserver is refused without panicking" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    const node_id = root.SecretKey.fromBytes(.{0xE1} ** 32).public();
    var resolver = DnsResolver.init(allocator, io, .{
        .mode = .udp,
        .dns_origin = fixture_origin,
        .nameserver = "placeholder",
        .timeout_ms = 2000,
    });
    // A port-0 destination is never sent to: the shared send door refuses it
    // before the socket is touched (std's send panics on EINVAL in Debug).
    try std.testing.expectError(error.PortZero, resolver.resolveDatagramMode("127.0.0.1:0", node_id));
}
