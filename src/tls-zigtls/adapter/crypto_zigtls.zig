//! Experimental pure-Zig TLS 1.3 adapter. Picotls remains the shipping default.

const std = @import("std");
const builtin = @import("builtin");
const zigtls = @import("zigtls");
const shared = @import("shared");
const key = shared.key;
// S6: backend-agnostic types live in shared/tls_contract; this adapter is the
// zigtls backend and uses ConfigFor with the real zigtls type table.
const tls = shared.tls_contract;
const crypto = struct {
    pub const Role = tls.Role;
    pub const Direction = tls.Direction;
    pub const Epoch = tls.Epoch;
    pub const TrafficSecret = tls.TrafficSecret;
    pub const HandshakeOutput = tls.HandshakeOutput;
    pub const SigningKey = tls.SigningKey;
    pub const SignatureScheme = tls.SignatureScheme;
    pub const X509ServerIdentity = tls.X509ServerIdentity;
    pub const max_epoch = tls.max_epoch;
    pub const max_secret_len = tls.max_secret_len;
    pub const quic_transport_parameters_ext = tls.quic_transport_parameters_ext;
    pub const Error = tls.Error;
    pub const Backend = tls.Backend;
    pub const Config = tls.ConfigFor(Types);
};

comptime {
    if (!builtin.is_test) {
        if (@hasField(crypto.Config, "x509_bypass_chain_verify") or
            @hasField(crypto.Config, "x509_bypass_hostname_verify") or
            @hasField(crypto.Config, "x509_bypass_trust_anchor") or
            @hasField(crypto.Config, "x509_bypass_ocsp_check"))
        {
            @compileError("tls_contract.Config.x509_bypass_* must be absent outside builtin.is_test");
        }
    }
}

pub const session = zigtls.tls13.session;
const rpk = zigtls.tls13.rpk;
const max_server_name_len = 256;

/// The zigtls backend type table — the SINGLE definition. `tls-zigtls/root.zig`
/// aliases this instead of restating the literal, so the adapter seam glue and
/// the module surface cannot drift apart (S6 had the same six-entry table
/// written in both files).
pub const Types: tls.BackendTypes = .{
    .ResumptionTicket = zigtls.tls13.session.ResumptionTicket,
    .TicketKeyManager = zigtls.tls13.ticket_keys.Manager,
    .ReplayFilter = zigtls.tls13.early_data.ReplayFilter,
    .TrustStore = zigtls.tls13.trust_store.TrustStore,
    .OcspResponseView = zigtls.tls13.ocsp.ResponseView,
    .NewSessionTicketInfo = zigtls.tls13.session.NewSessionTicketInfo,
};

/// The ticket-encryption key record type — named so the engine can build one
/// without importing the zigtls module directly.
pub const TicketKey = zigtls.tls13.ticket_keys.TicketKey;

/// The ticket-fit vocabulary (`session.outboundTicketFit`) re-exported for
/// engine callers that decide whether to offer a saved ticket.
pub const TicketFit = session.OutboundTicketFit;

/// The dial's raw public key for the client certificate this adapter presents
/// (`ZigtlsSession.create`: a `certificate_der_override` verbatim, else the
/// SPKI of `certificate_public_key orelse secret_key.public()`). Mirrors the
/// engine's `localRawPublicKey()` view so the ticket-fit rule sees the same
/// key the server bound into the ticket.
fn advertisedLocalRawPublicKey(
    secret_key: key.SecretKey,
    certificate_public_key: ?key.PublicKey,
    certificate_der_override: ?[]const u8,
) ?[32]u8 {
    if (certificate_der_override) |der| return rpk.decodeEd25519SubjectPublicKeyInfo(der) catch null;
    const advertised = certificate_public_key orelse secret_key.public();
    return advertised.toBytes();
}

/// Build the dial's ticket binding for the single fit rule
/// (`session.outboundTicketFit`) from the same fields `ZigtlsSession.create`
/// turns into an engine config: client suite, server name, ALPN offer, suite,
/// peer key and local key. `client_alpns` must be the multi-offer list when
/// present; empty uses the singular `alpn_protocol`, exactly as the engine's
/// offered-ALPN selection does.
pub fn clientDialTicketBinding(
    secret_key: key.SecretKey,
    peer_public_key: ?key.PublicKey,
    certificate_public_key: ?key.PublicKey,
    certificate_der_override: ?[]const u8,
    server_name: ?[]const u8,
    alpn_protocol: ?[]const u8,
    client_alpns: ?[]const []const u8,
) session.OutboundTicketBinding {
    return .{
        .suite = session.client_cipher_suite,
        .server_name = server_name,
        .offered_alpns = client_alpns orelse &.{},
        .alpn_protocol = alpn_protocol,
        .expected_peer_raw_public_key = if (peer_public_key) |peer| peer.toBytes() else null,
        .local_raw_public_key = advertisedLocalRawPublicKey(secret_key, certificate_public_key, certificate_der_override),
        .max_ticket_len = session.default_max_ticket_len,
    };
}

pub const ZigtlsSession = struct {
    allocator: std.mem.Allocator,
    role: crypto.Role,
    secret_key: key.SecretKey,
    engine: session.Engine,
    certificate_der_storage: [rpk.ed25519_spki_length]u8,
    certificate_der_len: usize,
    certificate_chain: [1][]const u8,
    alpn_storage: [64]u8 = undefined,
    alpn_len: usize = 0,
    /// Server preference-ordered ALPNs (owned concatenated copies + slice table).
    /// When set, `negotiatedProtocol` returns the TLS-negotiated value and
    /// rejects a client offer that is not in this list.
    server_alpn_storage: []u8 = &.{},
    server_alpn_list: []const []const u8 = &.{},
    /// Client-only: full ClientHello ALPN offer list (owned concatenated copies).
    client_alpn_storage: []u8 = &.{},
    client_alpn_list: []const []const u8 = &.{},
    /// X.509 server identity (QAD): owned concatenated DER copies + slice
    /// table into them, the signing key, and its TLS 1.3 scheme. Empty when
    /// the session is a plain RPK session.
    x509_storage: []u8 = &.{},
    x509_chain: []const []const u8 = &.{},
    x509_key: ?crypto.SigningKey = null,
    x509_scheme: u16 = 0,
    server_name_storage: [max_server_name_len]u8 = undefined,
    server_name_len: usize = 0,
    /// rustls `enable_sni`: false for iroh RPK (name stays local), true for QAD.
    send_sni: bool = true,
    /// Owned copy of QUIC transport-params — Connection.create encodes into a
    /// stack scratch; picotls copies into session storage for the same reason.
    tp_storage: [1024]u8 = undefined,
    tp_len: usize = 0,
    /// B8: the TLS alert code classifying the last failed handshake ingest
    /// (zigtls `classifyErrorAlert`, tls13/session.zig:3364). Read after an
    /// error to build the CRYPTO_ERROR transport close code (noq
    /// crypto/rustls.rs:98-108).
    last_alert: ?u8 = null,
    pin: *ZigtlsSession = undefined,

    pub fn create(allocator: std.mem.Allocator, config: crypto.Config) !*ZigtlsSession {
        const self = try allocator.create(ZigtlsSession);
        errdefer allocator.destroy(self);

        self.* = undefined;
        self.allocator = allocator;
        self.role = config.role;
        self.last_alert = null;
        self.secret_key = config.secret_key;
        errdefer self.secret_key.zeroize();
        self.certificate_der_len = 0;
        if (config.certificate_der_override) |certificate_der| {
            if (certificate_der.len == 0 or certificate_der.len > self.certificate_der_storage.len) return error.PicotlsError;
            @memcpy(self.certificate_der_storage[0..certificate_der.len], certificate_der);
            self.certificate_der_len = certificate_der.len;
        } else {
            const advertised_key = config.certificate_public_key orelse config.secret_key.public();
            const spki = rpk.encodeEd25519SubjectPublicKeyInfo(advertised_key.toBytes());
            @memcpy(self.certificate_der_storage[0..spki.len], &spki);
            self.certificate_der_len = spki.len;
        }
        self.certificate_chain = .{self.certificate_der_storage[0..self.certificate_der_len]};
        self.alpn_len = 0;
        self.server_alpn_storage = &.{};
        self.server_alpn_list = &.{};
        self.client_alpn_storage = &.{};
        self.client_alpn_list = &.{};
        // TLS audit F-20: function-scope from here. The ALPN storage allocated
        // in the blocks below must be freed when any later check fails (an
        // oversized server_name, transport_params, x509_server, ...) or when
        // `Engine.initChecked` fails; the block-scoped errdefers that used to
        // live inside those blocks expired with their block, leaking both
        // tables. Registered before the first allocation so no path escapes it.
        errdefer {
            if (self.client_alpn_list.len > 0) allocator.free(self.client_alpn_list);
            if (self.client_alpn_storage.len > 0) allocator.free(self.client_alpn_storage);
            if (self.server_alpn_list.len > 0) allocator.free(self.server_alpn_list);
            if (self.server_alpn_storage.len > 0) allocator.free(self.server_alpn_storage);
        }
        if (config.server_alpns != null or (config.role == .server and config.alpn != null)) {
            if (config.role != .server) return error.InvalidConfiguration;
            // TLS audit F-09: a single-ALPN server (config.alpn, no
            // config.server_alpns) is enforced through the same list path as a
            // multi-ALPN server, so a wrong client ALPN is refused with alert
            // 120 instead of being echoed back.
            const singular: [1][]const u8 = if (config.alpn) |alpn| .{alpn} else .{""};
            const list: []const []const u8 = config.server_alpns orelse singular[0..1];
            if (list.len == 0) return error.PicotlsError;
            var total: usize = 0;
            for (list) |alpn| {
                if (alpn.len == 0 or alpn.len > self.alpn_storage.len) return error.PicotlsError;
                total += alpn.len;
            }
            self.server_alpn_storage = try allocator.alloc(u8, total);
            const slices = try allocator.alloc([]const u8, list.len);
            var off: usize = 0;
            for (list, 0..) |alpn, i| {
                @memcpy(self.server_alpn_storage[off..][0..alpn.len], alpn);
                slices[i] = self.server_alpn_storage[off..][0..alpn.len];
                off += alpn.len;
            }
            self.server_alpn_list = slices;
            // First preference remains the client-offer / fallback singular.
            @memcpy(self.alpn_storage[0..list[0].len], list[0]);
            self.alpn_len = list[0].len;
        } else if (config.alpn) |alpn| {
            if (alpn.len == 0 or alpn.len > self.alpn_storage.len) return error.PicotlsError;
            @memcpy(self.alpn_storage[0..alpn.len], alpn);
            self.alpn_len = alpn.len;
        }
        if (config.client_alpns) |list| {
            if (config.role != .client) return error.InvalidConfiguration;
            if (list.len == 0) return error.PicotlsError;
            var total: usize = 0;
            for (list) |alpn| {
                if (alpn.len == 0 or alpn.len > self.alpn_storage.len) return error.PicotlsError;
                total += alpn.len;
            }
            self.client_alpn_storage = try allocator.alloc(u8, total);
            const slices = try allocator.alloc([]const u8, list.len);
            var off: usize = 0;
            for (list, 0..) |alpn, i| {
                @memcpy(self.client_alpn_storage[off..][0..alpn.len], alpn);
                slices[i] = self.client_alpn_storage[off..][0..alpn.len];
                off += alpn.len;
            }
            self.client_alpn_list = slices;
            @memcpy(self.alpn_storage[0..list[0].len], list[0]);
            self.alpn_len = list[0].len;
        }
        self.server_name_len = 0;
        if (config.server_name) |server_name| {
            if (server_name.len == 0 or server_name.len > self.server_name_storage.len) return error.PicotlsError;
            @memcpy(self.server_name_storage[0..server_name.len], server_name);
            self.server_name_len = server_name.len;
        }
        self.send_sni = config.sendClientSni();
        self.tp_len = 0;
        if (config.transport_params) |tp| {
            if (tp.len > self.tp_storage.len) return error.PicotlsError;
            @memcpy(self.tp_storage[0..tp.len], tp);
            self.tp_len = tp.len;
        }

        self.x509_storage = &.{};
        self.x509_chain = &.{};
        self.x509_key = null;
        self.x509_scheme = 0;
        if (config.x509_server) |x509| {
            if (config.role != .server) return error.InvalidConfiguration;
            switch (x509.scheme) {
                .ed25519 => if (x509.key != .ed25519) return error.InvalidConfiguration,
                .ecdsa_secp256r1_sha256 => if (x509.key != .ecdsa_p256) return error.InvalidConfiguration,
            }
            if (x509.chain_der.len == 0 or x509.chain_der.len > 8) return error.InvalidConfiguration;
            var total: usize = 0;
            for (x509.chain_der) |der| {
                if (der.len == 0) return error.InvalidConfiguration;
                total += der.len;
            }
            // TLS audit FR1-3: the handshake caps the whole Certificate body,
            // which is 4 bytes of list framing plus 5 bytes per entry around
            // the DER (messages.zig encode). Count it at creation so a chain
            // that would fail every handshake is refused here instead.
            const framed = total + 4 + 5 * x509.chain_der.len;
            if (framed > zigtls.tls13.handshake.max_handshake_bytes) return error.InvalidConfiguration;
            self.x509_storage = try allocator.alloc(u8, total);
            errdefer allocator.free(self.x509_storage);
            const slices = try allocator.alloc([]const u8, x509.chain_der.len);
            errdefer allocator.free(slices);
            var off: usize = 0;
            for (x509.chain_der, 0..) |der, i| {
                @memcpy(self.x509_storage[off..][0..der.len], der);
                slices[i] = self.x509_storage[off..][0..der.len];
                off += der.len;
            }
            self.x509_chain = slices;
            self.x509_key = x509.key;
            self.x509_scheme = @intFromEnum(x509.scheme);
        }
        errdefer self.scrubX509Key();
        // Function-scope: the block-scoped frees above expire with the x509
        // block, so an `Engine.initChecked` failure below would otherwise leak
        // the (non-secret) public DER storage + pointer-table allocations.
        errdefer {
            if (self.x509_chain.len > 0) allocator.free(self.x509_chain);
            if (self.x509_storage.len > 0) allocator.free(self.x509_storage);
        }

        const peer_validation: session.PeerValidationConfig = if (config.role == .client) blk: {
            var pv: session.PeerValidationConfig = .{
                .require_peer_certificate = true,
                .expected_server_name = self.configuredServerName(),
                .expected_raw_public_key = if (config.peer_public_key) |peer| peer.toBytes() else null,
                // F13 QAD client: the X.509 chain-of-trust path (RPK pin
                // stays authoritative when both are somehow set — engine
                // policy checks the RPK pin first, see
                // `ensureClientPeerValidationPolicy`).
                .trust_store = config.x509_trust_store,
                .enforce_ocsp = config.x509_enforce_ocsp,
                .allow_soft_fail_ocsp = config.x509_allow_soft_fail_ocsp,
                .stapled_ocsp = config.x509_stapled_ocsp,
            };
            if (builtin.is_test) {
                // `enforce_certificate_verify` exists only under builtin.is_test
                // (X.509 FR1 / A-B2); production always verifies.
                pv.enforce_certificate_verify = true;
                pv.bypass_chain_verify = config.x509_bypass_chain_verify;
                pv.bypass_hostname_verify = config.x509_bypass_hostname_verify;
                pv.bypass_trust_anchor = config.x509_bypass_trust_anchor;
                pv.bypass_ocsp_check = config.x509_bypass_ocsp_check;
            }
            break :blk pv;
        } else if (config.require_client_authentication) .{
            .require_peer_certificate = true,
            .expected_raw_public_key = if (config.peer_public_key) |peer| peer.toBytes() else null,
        } else blk: {
            var pv: session.PeerValidationConfig = .{ .require_peer_certificate = false };
            if (builtin.is_test) pv.enforce_certificate_verify = false;
            break :blk pv;
        };

        const common = session.Config{
            .role = switch (config.role) {
                .client => .client,
                .server => .server,
            },
            .suite = session.client_cipher_suite,
            .quic_mode = true,
            .quic_transport_parameters = if (self.tp_len == 0) "" else self.tp_storage[0..self.tp_len],
            .server_alpn_preferences = self.server_alpn_list,
            .ticket_key_manager = config.ticket_key_manager,
            .resumption_ticket = config.resumption_ticket,
            .auto_issue_new_session_ticket = config.auto_issue_new_session_ticket,
            .certificate_request_signature_algorithms = config.certificate_request_signature_algorithms,
            .pending_handshake_max = config.pending_handshake_max orelse session.default_pending_handshake_max,
            .server_credentials = if (self.x509_key != null) .{
                // QAD server: present the operator X.509 chain (rustls/webpki
                // clients cannot negotiate RPK).
                .certificate_type = .x509,
                .cert_chain_der = self.x509_chain,
                .signature_scheme = self.x509_scheme,
                .sign_certificate_verify = signCertificateVerify,
                .signer_userdata = @intFromPtr(self),
            } else if (config.role == .client and config.x509_trust_store != null and config.peer_public_key == null)
                // QAD client: validate an X.509 server and present no client
                // certificate. Advertising RFC 7250 client_certificate_type=RPK
                // here makes rustls (X.509-only QAD) fail the ClientHello with
                // IncorrectCertificateTypeExtension. Omit local credentials so
                // the ClientHello stays default-X.509 (no cert-type extension).
                null
            else
                .{
                    .certificate_type = .raw_public_key,
                    .cert_chain_der = self.certificate_chain[0..],
                    .signature_scheme = 0x0807,
                    .sign_certificate_verify = signCertificateVerify,
                    .signer_userdata = @intFromPtr(self),
                },
            .peer_validation = peer_validation,
            .early_data = .{
                .enabled = config.enable_early_data,
                .replay_filter = config.replay_filter,
                .replay_node_id = config.replay_node_id,
                .replay_epoch = config.replay_epoch,
            },
            .test_omit_certificate = config.omit_server_certificate_for_test,
        };
        self.engine = try session.Engine.initChecked(allocator, common);
        self.pin = self;
        return self;
    }

    pub fn destroy(self: *ZigtlsSession) void {
        self.assertPinned();
        const allocator = self.allocator;
        self.engine.deinit();
        self.secret_key.zeroize();
        self.scrubX509Key();
        if (self.x509_chain.len > 0) allocator.free(self.x509_chain);
        if (self.x509_storage.len > 0) {
            std.crypto.secureZero(u8, self.x509_storage);
            allocator.free(self.x509_storage);
        }
        if (self.server_alpn_list.len > 0) allocator.free(self.server_alpn_list);
        if (self.server_alpn_storage.len > 0) {
            std.crypto.secureZero(u8, self.server_alpn_storage);
            allocator.free(self.server_alpn_storage);
        }
        if (self.client_alpn_list.len > 0) allocator.free(self.client_alpn_list);
        if (self.client_alpn_storage.len > 0) {
            std.crypto.secureZero(u8, self.client_alpn_storage);
            allocator.free(self.client_alpn_storage);
        }
        std.crypto.secureZero(u8, self.certificate_der_storage[0..self.certificate_der_len]);
        std.crypto.secureZero(u8, self.alpn_storage[0..self.alpn_len]);
        std.crypto.secureZero(u8, self.server_name_storage[0..self.server_name_len]);
        std.crypto.secureZero(u8, self.tp_storage[0..self.tp_len]);
        allocator.destroy(self);
    }

    fn scrubX509Key(self: *ZigtlsSession) void {
        if (self.x509_key) |*xkey| {
            switch (xkey.*) {
                .ed25519 => |*sk| sk.zeroize(),
                .ecdsa_p256 => |*scalar| std.crypto.secureZero(u8, scalar),
            }
        }
    }

    pub fn assertPinned(self: *const ZigtlsSession) void {
        std.debug.assert(self.pin == self);
    }

    pub fn start(self: *ZigtlsSession, allocator: std.mem.Allocator) !crypto.HandshakeOutput {
        self.assertPinned();
        if (self.role == .client) {
            try self.engine.beginQuicClientHandshake(.{
                .server_name = self.configuredServerName(),
                .alpn_protocol = if (self.alpn_len == 0) null else self.alpn_storage[0..self.alpn_len],
                .alpn_protocols = self.client_alpn_list,
                .enable_sni = self.send_sni,
            });
        }
        return self.collectOutput(allocator);
    }

    pub fn handleMessage(
        self: *ZigtlsSession,
        allocator: std.mem.Allocator,
        in_epoch: crypto.Epoch,
        input: []const u8,
    ) !crypto.HandshakeOutput {
        self.assertPinned();
        if (input.len != 0) {
            // Reject a Router ALPN miss before the zigtls engine queues its server
            // handshake flight. The late guard below is still kept as a belt-and-
            // suspenders check, but running this preflight first prevents a server
            // from sending EncryptedExtensions for an ALPN it will immediately
            // close, which made the client report a successful dial before seeing
            // the close and skipped public ConnectOptions fallback.
            try self.rejectDisallowedClientHelloAlpn(in_epoch, input);
            // Caller-provided action sink: the adapter owns the allocator and
            // discards the actions, so the sink releases them with this frame.
            var sink = session.ActionSink.init(self.allocator);
            defer sink.deinit();
            _ = self.engine.ingestQuicHandshakeInto(encryptionLevelForEpoch(in_epoch), input, &sink) catch |err| {
                // B8: zigtls classifies every engine failure to a TLS alert
                // (tls13/session.zig classifyErrorAlert); carry its wire code.
                self.last_alert = @intFromEnum(session.classifyErrorAlert(err).description);
                return err;
            };
            try self.rejectDisallowedServerAlpn();
        }
        if (self.role == .client and self.engine.machine.state == .connected) {
            // TLS audit F-19: a failure here is a handshake failure like any
            // other, so classify it into `last_alert` exactly as the ingest leg
            // above does; otherwise the caller falls back to PROTOCOL_VIOLATION
            // instead of CRYPTO_ERROR(0x0100 + alert).
            self.engine.queueQuicClientFinished() catch |err| {
                self.last_alert = @intFromEnum(session.classifyErrorAlert(err).description);
                return err;
            };
        }
        return self.collectOutput(allocator);
    }

    const tls_handshake_client_hello: u8 = 1;
    const tls_ext_alpn: u16 = 0x0010;

    fn readU16(bytes: []const u8) u16 {
        return std.mem.readInt(u16, bytes[0..2], .big);
    }

    fn readU24(bytes: []const u8) usize {
        return (@as(usize, bytes[0]) << 16) |
            (@as(usize, bytes[1]) << 8) |
            @as(usize, bytes[2]);
    }

    fn rejectNoApplicationProtocol(self: *ZigtlsSession) !void {
        self.last_alert = 120; // TLS no_application_protocol
        return error.InvalidAlpnExtension;
    }

    /// Preflight server-side ClientHello ALPN against the Router's advertised set
    /// before zigtls emits any server handshake bytes. Reject only on an empty
    /// intersection; the engine then selects by server preference among the match.
    fn rejectDisallowedClientHelloAlpn(self: *ZigtlsSession, in_epoch: crypto.Epoch, input: []const u8) !void {
        if (self.role != .server or self.server_alpn_list.len == 0 or in_epoch != .initial) return;

        var offset: usize = 0;
        while (offset + 4 <= input.len) {
            const typ = input[offset];
            const len = readU24(input[offset + 1 .. offset + 4]);
            const body_start = offset + 4;
            const body_end = body_start + len;
            if (body_end > input.len) return; // fragmented; let the engine buffer/classify it.
            if (typ == tls_handshake_client_hello) {
                if (!clientHelloAlpnIntersects(input[body_start..body_end], self.server_alpn_list)) {
                    return self.rejectNoApplicationProtocol();
                }
                return;
            }
            offset = body_end;
        }
    }

    fn firstClientHelloAlpn(body: []const u8) ?[]const u8 {
        const ext = clientHelloAlpnExtension(body) orelse return null;
        return firstClientAlpnProtocol(ext);
    }

    fn clientHelloAlpnIntersects(body: []const u8, allowed: []const []const u8) bool {
        const ext = clientHelloAlpnExtension(body) orelse return false;
        return alpnExtensionIntersects(ext, allowed);
    }

    fn clientHelloAlpnExtension(body: []const u8) ?[]const u8 {
        var i: usize = 2 + 32;
        if (i + 1 > body.len) return null;
        const session_id_len = body[i];
        i += 1;
        if (i + session_id_len + 2 > body.len) return null;
        i += session_id_len;
        const cipher_suites_len = readU16(body[i..][0..2]);
        i += 2;
        if (cipher_suites_len == 0 or cipher_suites_len % 2 != 0 or i + cipher_suites_len + 1 > body.len) return null;
        i += cipher_suites_len;
        const compression_methods_len = body[i];
        i += 1;
        if (compression_methods_len == 0 or i + compression_methods_len + 2 > body.len) return null;
        i += compression_methods_len;
        const extensions_len = readU16(body[i..][0..2]);
        i += 2;
        if (i + extensions_len != body.len) return null;
        const end = body.len;
        while (i + 4 <= end) {
            const ext_type = readU16(body[i..][0..2]);
            const ext_len = readU16(body[i + 2 ..][0..2]);
            i += 4;
            if (i + ext_len > end) return null;
            if (ext_type == tls_ext_alpn) return body[i .. i + ext_len];
            i += ext_len;
        }
        return null;
    }

    fn firstClientAlpnProtocol(extension_data: []const u8) ?[]const u8 {
        if (extension_data.len < 3) return null;
        const list_len = readU16(extension_data[0..2]);
        if (list_len == 0 or list_len + 2 != extension_data.len) return null;
        const proto_len = extension_data[2];
        if (proto_len == 0 or 3 + proto_len > extension_data.len) return null;
        return extension_data[3 .. 3 + proto_len];
    }

    fn alpnExtensionIntersects(extension_data: []const u8, allowed: []const []const u8) bool {
        if (extension_data.len < 3) return false;
        const list_len = readU16(extension_data[0..2]);
        if (list_len == 0 or list_len + 2 != extension_data.len) return false;
        var i: usize = 2;
        const end = 2 + list_len;
        while (i < end) {
            if (i >= extension_data.len) return false;
            const proto_len = extension_data[i];
            i += 1;
            if (proto_len == 0 or i + proto_len > extension_data.len) return false;
            const proto = extension_data[i .. i + proto_len];
            i += proto_len;
            for (allowed) |a| {
                if (std.mem.eql(u8, a, proto)) return true;
            }
        }
        return false;
    }

    /// The engine selects by server preference among the ClientHello offer; the
    /// adapter owns the Router ALPN set and fail-closes an empty intersection.
    fn rejectDisallowedServerAlpn(self: *ZigtlsSession) !void {
        if (self.role != .server or self.server_alpn_list.len == 0) return;
        // TLS audit F-09: a server that requires ALPN (a non-empty list) must
        // not accept a handshake that negotiated none (RFC 7301 §3.2 alert 120).
        // While the machine is still `.start` the ClientHello has not been
        // processed (a fragmented CRYPTO feed); the check runs once it has.
        if (self.engine.machine.state == .start) return;
        if (self.engine.negotiated_alpn_len == 0) return self.rejectNoApplicationProtocol();
        const negotiated = self.engine.negotiated_alpn[0..self.engine.negotiated_alpn_len];
        for (self.server_alpn_list) |allowed| {
            if (std.mem.eql(u8, allowed, negotiated)) return;
        }
        return self.rejectNoApplicationProtocol();
    }

    /// The TLS alert code classifying the last handshake ingest failure.
    pub fn lastAlertCode(self: *const ZigtlsSession) ?u8 {
        return self.last_alert;
    }

    pub fn handleOutput(
        self: *ZigtlsSession,
        allocator: std.mem.Allocator,
        input: crypto.HandshakeOutput,
    ) !crypto.HandshakeOutput {
        var result = try emptyOutput(allocator);
        errdefer result.deinit();
        for (0..4) |i| {
            const epoch: crypto.Epoch = @enumFromInt(i);
            const bytes = input.epochSlice(epoch);
            if (bytes.len == 0) continue;
            var next = try self.handleMessage(allocator, epoch, bytes);
            defer next.deinit();
            try appendOutput(allocator, &result, next);
        }
        result.ret = if (self.isComplete()) 0 else 1;
        return result;
    }

    pub fn isComplete(self: *const ZigtlsSession) bool {
        return self.engine.machine.state == .connected;
    }

    pub fn wasResumed(self: *const ZigtlsSession) bool {
        return self.engine.wasResumed();
    }

    /// 0-RTT accept verdict (RFC 8446 §4.2.10): client = the server accepted
    /// our offer via EncryptedExtensions; server = we accepted the client's
    /// offer at ClientHello time. False until that verdict exists.
    pub fn earlyDataAccepted(self: *const ZigtlsSession) bool {
        return self.engine.earlyDataAccepted();
    }

    /// Client: the ClientHello offered 0-RTT early data.
    pub fn earlyDataOffered(self: *const ZigtlsSession) bool {
        return self.engine.earlyDataOffered();
    }

    /// The remembered QUIC transport parameters carried by the resumption
    /// ticket (RFC 9001 §4.6), for the client's 0-RTT flight. Null when the
    /// ticket does not permit 0-RTT.
    pub fn resumptionTransportParams(self: *const ZigtlsSession) ?[]const u8 {
        return self.engine.resumptionQuicTransportParameters();
    }

    pub fn popNewSessionTicket(self: *ZigtlsSession) ?session.NewSessionTicketInfo {
        return self.engine.popNewSessionTicket();
    }

    fn configuredServerName(self: *const ZigtlsSession) ?[]const u8 {
        if (self.server_name_len == 0) return null;
        return self.server_name_storage[0..self.server_name_len];
    }

    pub fn exportSecret(self: *ZigtlsSession, label: [:0]const u8, context_value: []const u8, out: []u8) !void {
        try self.engine.exportSecret(label, context_value, out);
    }

    pub fn peerPublicKey(self: *ZigtlsSession) !key.PublicKey {
        return key.PublicKey.fromBytes(self.engine.peerRawPublicKey() orelse return error.MissingPeerPublicKey);
    }

    pub fn peerTransportParams(self: *const ZigtlsSession) ?[]const u8 {
        return self.engine.peerQuicTransportParameters();
    }

    pub fn negotiatedProtocol(self: *ZigtlsSession) ?[]const u8 {
        // No isComplete() gate: the ALPN is readable as soon as the engine
        // selects it — the server during ClientHello processing, the client
        // once it knows its offer — matching picotls's ptls_get_negotiated_-
        // protocol timing. noq's HandshakeDataReady (C22) fires mid-handshake
        // and requires the ALPN to already be readable at that point.
        // Prefer the TLS-negotiated ALPN (what the peer actually offered and
        // the engine selected). Returning the configured singular preference
        // here made Router multi-ALPN dispatch always see the first setAlpns
        // entry on noq-zigtls — client B speaking echo-b was mis-dispatched.
        // TLS audit F-09: return null when nothing was negotiated. The old
        // fallback returned the configured first ALPN before (and without) a
        // TLS selection, so a connection with no negotiated ALPN was reported
        // under the first configured name.
        if (self.engine.negotiated_alpn_len == 0) return null;
        const negotiated = self.engine.negotiated_alpn[0..self.engine.negotiated_alpn_len];
        if (self.server_alpn_list.len > 0) {
            for (self.server_alpn_list) |allowed| {
                if (std.mem.eql(u8, allowed, negotiated)) return negotiated;
            }
            return null;
        }
        return negotiated;
    }

    pub fn serverName(self: *ZigtlsSession) ?[]const u8 {
        return self.engine.peer_server_name;
    }

    pub fn trafficSecret(self: *const ZigtlsSession, direction: crypto.Direction, epoch: crypto.Epoch) !crypto.TrafficSecret {
        const snapshot = self.engine.snapshotQuicSecrets();
        const value = snapshotSecret(snapshot, direction, epoch) orelse return error.MissingTrafficSecret;
        var out: crypto.TrafficSecret = .{ .bytes = [_]u8{0} ** 64, .len = value.len };
        @memcpy(out.bytes[0..value.len], value.bytes[0..value.len]);
        return out;
    }

    fn signCertificateVerify(payload: []const u8, algorithm: u16, out: []u8, userdata: usize) anyerror!usize {
        const self: *ZigtlsSession = @ptrFromInt(userdata);
        if (self.x509_key) |*x509_key| {
            if (algorithm != self.x509_scheme) return error.InvalidCertificateVerifyMessage;
            // Pointer bindings into the STORED optional/union payload — no
            // secret-bearing copy of the identity leaves `self` (SEC-4).
            switch (x509_key.*) {
                .ed25519 => |*sk| {
                    if (out.len < 64) return error.InvalidCertificateVerifyMessage;
                    const signature = sk.sign(payload).toBytes();
                    @memcpy(out[0..64], &signature);
                    return 64;
                },
                .ecdsa_p256 => |*scalar| {
                    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
                    // Transient copies of the P-256 scalar live in `sk` and
                    // `kp.secret_key` — each scrub is installed IMMEDIATELY
                    // after the step that creates its copy, so a
                    // `KeyPair.fromSecretKey` failure still scrubs `sk` (the
                    // stored payload is never copied out; it is zeroized at
                    // destroy).
                    var sk = Ecdsa.SecretKey.fromBytes(scalar.*) catch return error.InvalidCertificateVerifyMessage;
                    defer std.crypto.secureZero(u8, &sk.bytes);
                    var kp = Ecdsa.KeyPair.fromSecretKey(sk) catch return error.InvalidCertificateVerifyMessage;
                    defer std.crypto.secureZero(u8, &kp.secret_key.bytes);
                    const signature = kp.sign(payload, null) catch return error.InvalidCertificateVerifyMessage;
                    // TLS 1.3 ECDSA CertificateVerify signatures are
                    // ASN.1 DER (RFC 8446 §4.3.2), NOT the raw r||s
                    // concatenation — the client side (zigtls
                    // `verifyEcdsaCertificateVerify`) parses with
                    // `Ecdsa.Signature.fromDer`, so a raw encoding here
                    // fails to decode on the peer with `decode_error`.
                    var der_buf: [Ecdsa.Signature.der_encoded_length_max]u8 = undefined;
                    const bytes = signature.toDer(&der_buf);
                    if (out.len < bytes.len) return error.InvalidCertificateVerifyMessage;
                    @memcpy(out[0..bytes.len], bytes);
                    return bytes.len;
                },
            }
        }
        if (algorithm != 0x0807 or out.len < 64) return error.InvalidCertificateVerifyMessage;
        const signature = self.secret_key.sign(payload).toBytes();
        @memcpy(out[0..64], &signature);
        return 64;
    }

    fn collectOutput(self: *ZigtlsSession, allocator: std.mem.Allocator) !crypto.HandshakeOutput {
        var per_epoch = [_]std.ArrayList(u8){ .empty, .empty, .empty, .empty };
        defer for (&per_epoch) |*bytes| bytes.deinit(allocator);
        while (self.engine.popOutboundQuicHandshake()) |raw_frame| {
            var frame = raw_frame;
            defer frame.deinit(self.allocator);
            const epoch: usize = @intFromEnum(epochForEncryptionLevel(frame.level));
            try per_epoch[epoch].appendSlice(allocator, frame.payload);
        }

        var total: usize = 0;
        var offsets = [_]usize{0} ** 5;
        for (per_epoch, 0..) |bytes, i| {
            offsets[i] = total;
            total += bytes.items.len;
        }
        offsets[4] = total;
        const combined = try allocator.alloc(u8, total);
        var cursor: usize = 0;
        for (per_epoch) |bytes| {
            @memcpy(combined[cursor .. cursor + bytes.items.len], bytes.items);
            cursor += bytes.items.len;
        }
        return .{ .allocator = allocator, .bytes = combined, .epoch_offsets = offsets, .ret = if (self.isComplete()) 0 else 1 };
    }
};

fn encryptionLevelForEpoch(epoch: crypto.Epoch) session.QuicEncryptionLevel {
    return switch (epoch) {
        .initial => .initial,
        .zero_rtt => .zero_rtt,
        .handshake => .handshake,
        .application => .application,
    };
}

fn epochForEncryptionLevel(level: session.QuicEncryptionLevel) crypto.Epoch {
    return switch (level) {
        .initial => .initial,
        .zero_rtt => .zero_rtt,
        .handshake => .handshake,
        .application => .application,
    };
}

fn snapshotSecret(
    snapshot: session.QuicSecretsSnapshot,
    direction: crypto.Direction,
    epoch: crypto.Epoch,
) ?session.QuicTrafficSecret {
    return switch (epoch) {
        .initial => null,
        .zero_rtt => switch (direction) {
            .read => snapshot.zero_rtt_read,
            .write => snapshot.zero_rtt_write,
        },
        .handshake => switch (direction) {
            .read => snapshot.handshake_read,
            .write => snapshot.handshake_write,
        },
        .application => switch (direction) {
            .read => snapshot.application_read,
            .write => snapshot.application_write,
        },
    };
}

fn emptyOutput(allocator: std.mem.Allocator) !crypto.HandshakeOutput {
    return .{ .allocator = allocator, .bytes = try allocator.alloc(u8, 0), .epoch_offsets = [_]usize{0} ** 5, .ret = 1 };
}

fn appendOutput(allocator: std.mem.Allocator, target: *crypto.HandshakeOutput, source: crypto.HandshakeOutput) !void {
    // Build the merged per-epoch bytes, offsets, and the replacement buffer
    // BEFORE touching `target`: on any allocation failure the temporaries are
    // freed and `target` is returned untouched (same bytes, same epoch
    // offsets, still deinitializable by the caller's error path).
    var per_epoch = [_]std.ArrayList(u8){ .empty, .empty, .empty, .empty };
    defer for (&per_epoch) |*bytes| bytes.deinit(allocator);
    inline for (0..4) |i| {
        const epoch: crypto.Epoch = @enumFromInt(i);
        try per_epoch[i].appendSlice(allocator, target.epochSlice(epoch));
        try per_epoch[i].appendSlice(allocator, source.epochSlice(epoch));
    }
    var new_offsets = [_]usize{0} ** 5;
    var total: usize = 0;
    for (per_epoch, 0..) |bytes, i| {
        new_offsets[i] = total;
        total += bytes.items.len;
    }
    new_offsets[4] = total;
    const new_bytes = try allocator.alloc(u8, total);
    var cursor: usize = 0;
    for (per_epoch) |bytes| {
        @memcpy(new_bytes[cursor .. cursor + bytes.items.len], bytes.items);
        cursor += bytes.items.len;
    }
    // Every allocation has succeeded: only now release the old secret-bearing
    // output and install the replacement buffer/offsets.
    std.crypto.secureZero(u8, target.bytes);
    allocator.free(target.bytes);
    target.bytes = new_bytes;
    target.epoch_offsets = new_offsets;
}

pub const EndpointHandshake = struct {
    pub fn complete(allocator: std.mem.Allocator, client: *ZigtlsSession, server: *ZigtlsSession) !void {
        var client_hello = try client.start(allocator);
        defer client_hello.deinit();
        var server_flight = try server.handleOutput(allocator, client_hello);
        defer server_flight.deinit();
        var client_finished = try client.handleOutput(allocator, server_flight);
        defer client_finished.deinit();
        var server_done = try server.handleOutput(allocator, client_finished);
        defer server_done.deinit();
        if (!client.isComplete() or !server.isComplete()) return error.IncompleteHandshake;
    }
};

test "tls-zig-native RPK client keeps server_name local and omits ClientHello SNI" {
    const allocator = std.testing.allocator;
    const tls_name = shared.tls_name;
    const client_key = key.SecretKey.fromBytes([_]u8{0x41} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x42} ** 32);
    const configured_name = tls_name.serverName(server_key.public());

    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .server_name = &configured_name,
        .transport_params = "client-tp",
    });
    defer client.destroy();

    var client_hello = try client.start(allocator);
    defer client_hello.deinit();
    const initial = client_hello.epochSlice(.initial);
    try std.testing.expectEqualStrings(&configured_name, client.configuredServerName().?);
    try std.testing.expect(std.mem.indexOf(u8, initial, &configured_name) == null);
    try std.testing.expect(std.mem.indexOf(u8, initial, ".iroh.invalid") == null);
    try std.testing.expect(std.mem.indexOf(u8, initial, "iroh-rpk") == null);
}

test "tls-zig-native maps zigtls zero-rtt level and traffic secrets" {
    try std.testing.expectEqual(session.QuicEncryptionLevel.zero_rtt, encryptionLevelForEpoch(.zero_rtt));
    try std.testing.expectEqual(crypto.Epoch.zero_rtt, epochForEncryptionLevel(.zero_rtt));

    var read_secret: session.QuicTrafficSecret = .{ .len = 4 };
    @memcpy(read_secret.bytes[0..4], "read");
    var write_secret: session.QuicTrafficSecret = .{ .len = 4 };
    @memcpy(write_secret.bytes[0..4], "writ");
    const snapshot: session.QuicSecretsSnapshot = .{
        .suite = .tls_aes_128_gcm_sha256,
        .zero_rtt_read = read_secret,
        .zero_rtt_write = write_secret,
    };

    const selected_read = snapshotSecret(snapshot, .read, .zero_rtt) orelse return error.MissingTrafficSecret;
    try std.testing.expectEqualSlices(u8, "read", selected_read.bytes[0..selected_read.len]);
    const selected_write = snapshotSecret(snapshot, .write, .zero_rtt) orelse return error.MissingTrafficSecret;
    try std.testing.expectEqualSlices(u8, "writ", selected_write.bytes[0..selected_write.len]);
    try std.testing.expect(snapshotSecret(snapshot, .read, .initial) == null);
}

test "tls-zig-native S2 session pair authenticates RPK and agrees on QUIC secrets" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x71} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x72} ** 32);
    const client_tp = "client-tp";
    const server_tp = "server-tp";

    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-interop-test",
        .server_name = "zigtls-s2.example",
        .transport_params = client_tp,
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-interop-test",
        .transport_params = server_tp,
    });
    defer server.destroy();

    try EndpointHandshake.complete(allocator, client, server);
    try std.testing.expectEqualSlices(u8, &server_key.public().toBytes(), &(try client.peerPublicKey()).toBytes());
    try std.testing.expectEqualSlices(u8, &client_key.public().toBytes(), &(try server.peerPublicKey()).toBytes());
    try std.testing.expectEqualSlices(u8, server_tp, client.peerTransportParams().?);
    try std.testing.expectEqualSlices(u8, client_tp, server.peerTransportParams().?);
    try std.testing.expect(server.serverName() == null);
    try std.testing.expect(client.serverName() == null);
    var client_exporter: [32]u8 = undefined;
    var server_exporter: [32]u8 = undefined;
    try client.exportSecret("EXPORTER-iroh-zigtls", "session-pair", &client_exporter);
    try server.exportSecret("EXPORTER-iroh-zigtls", "session-pair", &server_exporter);
    try std.testing.expectEqualSlices(u8, &client_exporter, &server_exporter);
    inline for (&.{ crypto.Epoch.handshake, crypto.Epoch.application }) |epoch| {
        const client_read = try client.trafficSecret(.read, epoch);
        const server_write = try server.trafficSecret(.write, epoch);
        try std.testing.expectEqualSlices(u8, client_read.slice(), server_write.slice());
        const client_write = try client.trafficSecret(.write, epoch);
        const server_read = try server.trafficSecret(.read, epoch);
        try std.testing.expectEqualSlices(u8, client_write.slice(), server_read.slice());
    }
}

test "tls-zig-native protected ticket resumes second session" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x91} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x92} ** 32);
    const server_name = "zigtls-resume.example";
    const client_tp = "client-tp-resume";
    const server_tp = "server-tp-resume";
    var manager = zigtls.tls13.ticket_keys.Manager.init();
    try manager.rotate(&.{
        .key_id = 0x51525354,
        .material = [_]u8{0x93} ** 32,
        .not_before_unix = 0,
        .not_after_unix = std.math.maxInt(i64),
    });

    var client1 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-interop-test",
        .server_name = server_name,
        .transport_params = client_tp,
    });
    defer client1.destroy();
    var server1 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-interop-test",
        .transport_params = server_tp,
        .ticket_key_manager = &manager,
        .auto_issue_new_session_ticket = true,
    });
    defer server1.destroy();

    var client_hello = try client1.start(allocator);
    defer client_hello.deinit();
    var server_flight = try server1.handleOutput(allocator, client_hello);
    defer server_flight.deinit();
    var client_finished = try client1.handleOutput(allocator, server_flight);
    defer client_finished.deinit();
    var server_ticket = try server1.handleOutput(allocator, client_finished);
    defer server_ticket.deinit();
    var client_ticket_ack = try client1.handleOutput(allocator, server_ticket);
    defer client_ticket_ack.deinit();
    try std.testing.expect(client1.isComplete());
    try std.testing.expect(server1.isComplete());

    var captured = client1.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer captured.deinit(allocator);
    const resumption_ticket = captured.asResumptionTicket() orelse return error.TestUnexpectedResult;

    var client2 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-interop-test",
        .server_name = server_name,
        .transport_params = client_tp,
        .resumption_ticket = resumption_ticket,
    });
    defer client2.destroy();
    var server2 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-interop-test",
        .transport_params = server_tp,
        .ticket_key_manager = &manager,
    });
    defer server2.destroy();

    try EndpointHandshake.complete(allocator, client2, server2);
    try std.testing.expect(client2.wasResumed());
    try std.testing.expect(server2.wasResumed());
    try std.testing.expectEqualSlices(u8, &server_key.public().toBytes(), &(try client2.peerPublicKey()).toBytes());
    try std.testing.expectEqualSlices(u8, &client_key.public().toBytes(), &(try server2.peerPublicKey()).toBytes());
}

fn replayFilterForTest(allocator: std.mem.Allocator) !zigtls.tls13.early_data.ReplayFilter {
    return try zigtls.tls13.early_data.ReplayFilter.init(allocator, 4096);
}

test "tls-zig-native 0-RTT offer/accept pair derives early keys on PSK resumption" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x91} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x92} ** 32);
    var manager = zigtls.tls13.ticket_keys.Manager.init();
    try manager.rotate(&.{
        .key_id = 0x51525354,
        .material = [_]u8{0x93} ** 32,
        .not_before_unix = 0,
        .not_after_unix = std.math.maxInt(i64),
    });
    var replay_server = try replayFilterForTest(allocator);
    defer replay_server.deinit();
    var replay_client = try replayFilterForTest(allocator);
    defer replay_client.deinit();

    var client1 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-0rtt-test",
        .server_name = "zigtls-0rtt.example",
        .transport_params = "c",
    });
    defer client1.destroy();
    var server1 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-0rtt-test",
        .transport_params = "s",
        .ticket_key_manager = &manager,
        .auto_issue_new_session_ticket = true,
        .enable_early_data = true,
        .replay_filter = &replay_server,
    });
    defer server1.destroy();
    var ch1 = try client1.start(allocator);
    defer ch1.deinit();
    var sf1 = try server1.handleOutput(allocator, ch1);
    defer sf1.deinit();
    var cf1 = try client1.handleOutput(allocator, sf1);
    defer cf1.deinit();
    var st1 = try server1.handleOutput(allocator, cf1);
    defer st1.deinit();
    var ca1 = try client1.handleOutput(allocator, st1);
    defer ca1.deinit();
    try std.testing.expect(client1.isComplete());
    try std.testing.expect(server1.isComplete());
    var captured = client1.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer captured.deinit(allocator);
    const ticket = captured.asResumptionTicket() orelse return error.TestUnexpectedResult;
    // The NST is 0-RTT-capable and carries the remembered transport params.
    try std.testing.expect(ticket.quic_0rtt_allowed);
    try std.testing.expectEqualSlices(u8, "s", ticket.quic_transport_parameters.?);

    var client2 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-0rtt-test",
        .server_name = "zigtls-0rtt.example",
        .transport_params = "c",
        .resumption_ticket = ticket,
        .enable_early_data = true,
        .replay_filter = &replay_client,
    });
    defer client2.destroy();

    var ch = try client2.start(allocator);
    defer ch.deinit();

    // The client OFFERED early data: its early WRITE secret is derived from the
    // ClientHello transcript, and the remembered TPs are exposed for the flight.
    try std.testing.expect(client2.earlyDataOffered());
    const snap = client2.engine.snapshotQuicSecrets();
    try std.testing.expect(snap.zero_rtt_write != null);
    try std.testing.expect(snap.zero_rtt_read == null);
    try std.testing.expectEqualSlices(u8, "s", client2.resumptionTransportParams().?);

    var server2 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-0rtt-test",
        .transport_params = "s",
        .ticket_key_manager = &manager,
        .enable_early_data = true,
        .replay_filter = &replay_server,
    });
    defer server2.destroy();
    var sf2 = try server2.handleOutput(allocator, ch);
    defer sf2.deinit();

    // The server ACCEPTED the offer at ClientHello time: the early READ secret
    // exists and matches the client's WRITE secret (same "c e traffic" label).
    try std.testing.expect(server2.earlyDataAccepted());
    const snap2 = server2.engine.snapshotQuicSecrets();
    try std.testing.expect(snap2.zero_rtt_read != null);
    try std.testing.expect(snap2.zero_rtt_write == null);
    const client_write = try client2.trafficSecret(.write, .zero_rtt);
    const server_read = try server2.trafficSecret(.read, .zero_rtt);
    try std.testing.expectEqualSlices(u8, client_write.slice(), server_read.slice());

    // Drive the resumption to completion: the client learns the acceptance
    // from EncryptedExtensions, not from local config.
    var cf2 = try client2.handleOutput(allocator, sf2);
    defer cf2.deinit();
    try std.testing.expect(client2.earlyDataAccepted());
    var st2 = try server2.handleOutput(allocator, cf2);
    defer st2.deinit();
    var ca2 = try client2.handleOutput(allocator, st2);
    defer ca2.deinit();
    try std.testing.expect(client2.isComplete());
    try std.testing.expect(server2.isComplete());
    try std.testing.expect(client2.wasResumed());
    try std.testing.expect(server2.wasResumed());
}

test "tls-zig-native 0-RTT replayed ticket flight is rejected by the replay filter" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x94} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x95} ** 32);
    var manager = zigtls.tls13.ticket_keys.Manager.init();
    try manager.rotate(&.{
        .key_id = 0x51525354,
        .material = [_]u8{0x96} ** 32,
        .not_before_unix = 0,
        .not_after_unix = std.math.maxInt(i64),
    });
    var replay_server = try replayFilterForTest(allocator);
    defer replay_server.deinit();
    var replay_client = try replayFilterForTest(allocator);
    defer replay_client.deinit();

    var client1 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-0rtt-replay",
        .server_name = "zigtls-0rtt-replay.example",
        .transport_params = "c",
    });
    defer client1.destroy();
    var server1 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-0rtt-replay",
        .transport_params = "s",
        .ticket_key_manager = &manager,
        .auto_issue_new_session_ticket = true,
        .enable_early_data = true,
        .replay_filter = &replay_server,
    });
    defer server1.destroy();
    var ch1 = try client1.start(allocator);
    defer ch1.deinit();
    var sf1 = try server1.handleOutput(allocator, ch1);
    defer sf1.deinit();
    var cf1 = try client1.handleOutput(allocator, sf1);
    defer cf1.deinit();
    var st1 = try server1.handleOutput(allocator, cf1);
    defer st1.deinit();
    var ca1 = try client1.handleOutput(allocator, st1);
    defer ca1.deinit();
    var captured = client1.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer captured.deinit(allocator);
    const ticket = captured.asResumptionTicket() orelse return error.TestUnexpectedResult;

    // First resumption with the ticket: accepted (strike register records it).
    var client2 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-0rtt-replay",
        .server_name = "zigtls-0rtt-replay.example",
        .transport_params = "c",
        .resumption_ticket = ticket,
        .enable_early_data = true,
        .replay_filter = &replay_client,
    });
    defer client2.destroy();
    var ch2 = try client2.start(allocator);
    defer ch2.deinit();
    var server2 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-0rtt-replay",
        .transport_params = "s",
        .ticket_key_manager = &manager,
        .enable_early_data = true,
        .replay_filter = &replay_server,
    });
    defer server2.destroy();
    var sf2 = try server2.handleOutput(allocator, ch2);
    defer sf2.deinit();
    try std.testing.expect(server2.earlyDataAccepted());

    // Second resumption with the SAME ticket (the replay): the strike register
    // refuses 0-RTT — no early read secret, no EE acceptance — but the PSK
    // handshake itself still completes (silent 0-RTT rejection, rustls-style).
    var client3 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-0rtt-replay",
        .server_name = "zigtls-0rtt-replay.example",
        .transport_params = "c",
        .resumption_ticket = ticket,
        .enable_early_data = true,
        .replay_filter = &replay_client,
    });
    defer client3.destroy();
    var ch3 = try client3.start(allocator);
    defer ch3.deinit();
    try std.testing.expect(client3.earlyDataOffered());
    var server3 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-0rtt-replay",
        .transport_params = "s",
        .ticket_key_manager = &manager,
        .enable_early_data = true,
        .replay_filter = &replay_server,
    });
    defer server3.destroy();
    var sf3 = try server3.handleOutput(allocator, ch3);
    defer sf3.deinit();
    try std.testing.expect(!server3.earlyDataAccepted());
    try std.testing.expect(server3.engine.snapshotQuicSecrets().zero_rtt_read == null);

    var cf3 = try client3.handleOutput(allocator, sf3);
    defer cf3.deinit();
    try std.testing.expect(!client3.earlyDataAccepted());
    var st3 = try server3.handleOutput(allocator, cf3);
    defer st3.deinit();
    var ca3 = try client3.handleOutput(allocator, st3);
    defer ca3.deinit();
    try std.testing.expect(client3.isComplete());
    try std.testing.expect(server3.isComplete());
    try std.testing.expect(client3.wasResumed());
}

test "tls-zig-native 0-RTT without a replay filter fails closed at session create" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x97} ** 32);
    const result = ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = client_key,
        .peer_public_key = null,
        .alpn = "iroh-0rtt-failclosed",
        .transport_params = "s",
        .enable_early_data = true,
        .replay_filter = null,
    });
    try std.testing.expectError(error.InvalidConfiguration, result);
}

test "tls-zig-native 0-RTT offer requires early data enabled (no keys without offer)" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x98} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x99} ** 32);
    var manager = zigtls.tls13.ticket_keys.Manager.init();
    try manager.rotate(&.{
        .key_id = 0x51525354,
        .material = [_]u8{0x9A} ** 32,
        .not_before_unix = 0,
        .not_after_unix = std.math.maxInt(i64),
    });
    var replay_server = try replayFilterForTest(allocator);
    defer replay_server.deinit();

    var client1 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-0rtt-nooffer",
        .server_name = "zigtls-0rtt-nooffer.example",
        .transport_params = "c",
    });
    defer client1.destroy();
    var server1 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-0rtt-nooffer",
        .transport_params = "s",
        .ticket_key_manager = &manager,
        .auto_issue_new_session_ticket = true,
        .enable_early_data = true,
        .replay_filter = &replay_server,
    });
    defer server1.destroy();
    var ch1 = try client1.start(allocator);
    defer ch1.deinit();
    var sf1 = try server1.handleOutput(allocator, ch1);
    defer sf1.deinit();
    var cf1 = try client1.handleOutput(allocator, sf1);
    defer cf1.deinit();
    var st1 = try server1.handleOutput(allocator, cf1);
    defer st1.deinit();
    var ca1 = try client1.handleOutput(allocator, st1);
    defer ca1.deinit();
    var captured = client1.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer captured.deinit(allocator);
    const ticket = captured.asResumptionTicket() orelse return error.TestUnexpectedResult;

    // Resuming with a 0-RTT-capable ticket but WITHOUT enabling early data:
    // the client never offers, and the server derives NO early read secret.
    var client2 = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-0rtt-nooffer",
        .server_name = "zigtls-0rtt-nooffer.example",
        .transport_params = "c",
        .resumption_ticket = ticket,
    });
    defer client2.destroy();
    var ch2 = try client2.start(allocator);
    defer ch2.deinit();
    try std.testing.expect(!client2.earlyDataOffered());
    try std.testing.expect(client2.engine.snapshotQuicSecrets().zero_rtt_write == null);

    var server2 = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-0rtt-nooffer",
        .transport_params = "s",
        .ticket_key_manager = &manager,
        .enable_early_data = true,
        .replay_filter = &replay_server,
    });
    defer server2.destroy();
    var sf2 = try server2.handleOutput(allocator, ch2);
    defer sf2.deinit();
    try std.testing.expect(!server2.earlyDataAccepted());
    try std.testing.expect(server2.engine.snapshotQuicSecrets().zero_rtt_read == null);
}

test "tls-zig-native S2 does not publish RPK before valid CertificateVerify" {
    const allocator = std.testing.allocator;
    const signing_key = key.SecretKey.fromBytes([_]u8{0x81} ** 32);
    const advertised_key = key.SecretKey.fromBytes([_]u8{0x82} ** 32);
    const client_key = key.SecretKey.fromBytes([_]u8{0x83} ** 32);
    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = advertised_key.public(),
        .server_name = "zigtls-bad-certverify.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = signing_key,
        .certificate_public_key = advertised_key.public(),
        .peer_public_key = null,
        .transport_params = "s",
    });
    defer server.destroy();
    try std.testing.expectError(error.InvalidCertificateVerifySignature, EndpointHandshake.complete(allocator, client, server));
    try std.testing.expectError(error.MissingPeerPublicKey, client.peerPublicKey());
}

test "server_alpns: negotiatedProtocol returns the client's offered ALPN" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA2} ** 32);
    const alpn_a = "iroh-example/echo/0";
    const alpn_b = "iroh-example/echo-b/0";

    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = alpn_b,
        .server_name = "zigtls-multi-alpn.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .server_alpns = &.{ alpn_a, alpn_b },
        .transport_params = "s",
    });
    defer server.destroy();

    try EndpointHandshake.complete(allocator, client, server);
    const negotiated = server.negotiatedProtocol() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, alpn_b, negotiated);
}

test "client_alpns: server preference wins over client offer order" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xA3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xA4} ** 32);
    const alpn_a = "iroh-example/echo/0";
    const alpn_b = "iroh-example/echo-b/0";

    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = alpn_b,
        .client_alpns = &.{ alpn_b, alpn_a },
        .server_name = "zigtls-multi-alpn-pref.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .server_alpns = &.{ alpn_a, alpn_b },
        .transport_params = "s",
    });
    defer server.destroy();

    try EndpointHandshake.complete(allocator, client, server);
    const server_neg = server.negotiatedProtocol() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, alpn_a, server_neg);
    const client_neg = client.negotiatedProtocol() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, alpn_a, client_neg);
}

test "malformed RPK SubjectPublicKeyInfo is rejected before peer key publication" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x84} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x85} ** 32);
    var malformed_spki = rpk.encodeEd25519SubjectPublicKeyInfo(client_key.public().toBytes());
    malformed_spki[0] = 0x31;

    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .certificate_der_override = malformed_spki[0..],
        .peer_public_key = server_key.public(),
        .server_name = "zigtls-malformed-spki.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .transport_params = "s",
    });
    defer server.destroy();

    try std.testing.expectError(error.InvalidCertificateMessage, EndpointHandshake.complete(allocator, client, server));
    try std.testing.expectError(error.MissingPeerPublicKey, server.peerPublicKey());
}

test "ZigtlsSession destroy zeroizes stored secret_key without touching caller copy" {
    const backing = try std.heap.page_allocator.alloc(u8, @sizeOf(ZigtlsSession) + (1 << 20));
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const seed = [_]u8{0x42} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const peer = key.SecretKey.fromBytes([_]u8{0x43} ** 32).public();
    const zsession = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = caller_secret,
        .peer_public_key = peer,
        .server_name = "zigtls-zeroize-destroy.example",
        .transport_params = "c",
    });
    try std.testing.expectEqual(seed, zsession.secret_key.toBytes());
    zsession.destroy();

    try std.testing.expectEqual([_]u8{0} ** 32, zsession.secret_key.toBytes());
    try std.testing.expectEqual(seed, caller_secret.toBytes());
}

test "ZigtlsSession create-failure zeroizes secret_key without touching caller copy" {
    const backing = try std.heap.page_allocator.alloc(u8, @sizeOf(ZigtlsSession) + 4096);
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const seed = [_]u8{0x77} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const long_name = [_]u8{'n'} ** (max_server_name_len + 1);
    const result = ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .server_name = &long_name,
    });
    try std.testing.expectError(error.PicotlsError, result);

    const zsession: *ZigtlsSession = @ptrCast(@alignCast(backing.ptr));
    try std.testing.expectEqual([_]u8{0} ** 32, zsession.secret_key.toBytes());
    try std.testing.expectEqual(seed, caller_secret.toBytes());
}

test "ZigtlsSession create-failure zeroizes populated x509 signing key without touching caller copy" {
    const backing = try std.heap.page_allocator.alloc(u8, @sizeOf(ZigtlsSession) + 4096);
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    const seed = [_]u8{0x78} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const x509_seed = [_]u8{0x99} ** 32;
    const x509_secret = key.SecretKey.fromBytes(x509_seed);
    const der = [_]u8{ 0x30, 0x82, 0x00, 0x01, 0x00 };
    const chain = [_][]const u8{&der};
    const result = ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .x509_server = .{
            .chain_der = &chain,
            .scheme = .ed25519,
            .key = .{ .ed25519 = x509_secret },
        },
        .certificate_request_signature_algorithms = &.{},
    });
    try std.testing.expectError(error.InvalidConfiguration, result);

    const zsession: *ZigtlsSession = @ptrCast(@alignCast(backing.ptr));
    try std.testing.expectEqual([_]u8{0} ** 32, zsession.x509_key.?.ed25519.toBytes());
    try std.testing.expectEqual([_]u8{0} ** 32, zsession.secret_key.toBytes());
    try std.testing.expectEqual(x509_seed, x509_secret.toBytes());
    try std.testing.expectEqual(seed, caller_secret.toBytes());
}

test "ZigtlsSession create-failure after x509 storage frees DER storage and chain slices" {
    // std.testing.allocator fails the test on leaked allocations. The config
    // below allocates x509_storage + the chain slice table, then fails inside
    // `Engine.initChecked` (empty signature algorithms) — after the
    // block-scoped errdefers have expired.
    const seed = [_]u8{0x78} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const x509_seed = [_]u8{0x99} ** 32;
    const x509_secret = key.SecretKey.fromBytes(x509_seed);
    const der = [_]u8{ 0x30, 0x82, 0x00, 0x01, 0x00 };
    const chain = [_][]const u8{&der};
    const result = ZigtlsSession.create(std.testing.allocator, .{
        .role = .server,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .x509_server = .{
            .chain_der = &chain,
            .scheme = .ed25519,
            .key = .{ .ed25519 = x509_secret },
        },
        .certificate_request_signature_algorithms = &.{},
    });
    try std.testing.expectError(error.InvalidConfiguration, result);
}

test "TLS-AUDIT: FR1-3 a certificate chain framed exactly at the handshake limit is accepted at creation; one byte more is refused" {
    const allocator = std.testing.allocator;
    const max_handshake_bytes = zigtls.tls13.handshake.max_handshake_bytes;
    const server_key = key.SecretKey.fromBytes([_]u8{0xE5} ** 32);
    const x509_secret = key.SecretKey.fromBytes([_]u8{0xE6} ** 32);
    // Certificate body = 4 + sum(5 + cert.len): 4 bytes of list framing plus
    // 5 bytes per entry. Check 1 and 2 certificates at the exact limit.
    const counts = [_]usize{ 1, 2 };
    for (counts) |count| {
        const der_total = max_handshake_bytes - 4 - 5 * count;
        const exact = try allocator.alloc(u8, der_total);
        defer allocator.free(exact);
        @memset(exact, 0x30);
        const exact_slices = try allocator.alloc([]const u8, count);
        defer allocator.free(exact_slices);
        const each = der_total / count;
        for (exact_slices, 0..) |*slice, i| {
            slice.* = if (i + 1 == count) exact[i * each ..] else exact[i * each .. (i + 1) * each];
        }
        const created = ZigtlsSession.create(allocator, .{
            .role = .server,
            .secret_key = server_key,
            .peer_public_key = null,
            .x509_server = .{
                .chain_der = exact_slices,
                .scheme = .ed25519,
                .key = .{ .ed25519 = x509_secret },
            },
            .transport_params = "s",
        });
        if (created) |sess| {
            sess.destroy();
        } else |err| return err;

        // One byte more DER pushes the framed body past the limit.
        const over = try allocator.alloc(u8, der_total + 1);
        defer allocator.free(over);
        @memset(over, 0x30);
        const over_slices = try allocator.alloc([]const u8, count);
        defer allocator.free(over_slices);
        for (over_slices, 0..) |*slice, i| {
            slice.* = if (i + 1 == count) over[i * each ..] else over[i * each .. (i + 1) * each];
        }
        try std.testing.expectError(error.InvalidConfiguration, ZigtlsSession.create(allocator, .{
            .role = .server,
            .secret_key = server_key,
            .peer_public_key = null,
            .x509_server = .{
                .chain_der = over_slices,
                .scheme = .ed25519,
                .key = .{ .ed25519 = x509_secret },
            },
            .transport_params = "s",
        }));
    }
}

// ── COV-5: P-256 CertificateVerify sign path — error-path + memory-state ─────

test "signCertificateVerify P-256: invalid scalar errors without touching the resident key; destroy scrubs it" {
    // FBA backing keeps the session bytes readable after destroy (FBA frees
    // don't poison), so the destroy scrub is directly observable.
    const backing = try std.heap.page_allocator.alloc(u8, @sizeOf(ZigtlsSession) + 4096);
    defer std.heap.page_allocator.free(backing);
    var fba = std.heap.FixedBufferAllocator.init(backing);
    const allocator = fba.allocator();

    // 0xff.. is >= the P-256 curve order: SecretKey parses, KeyPair.fromSecretKey
    // fails — the error path BETWEEN the two scrub defers (SEC-4).
    const bad_scalar = [_]u8{0xff} ** 32;
    const der = [_]u8{ 0x30, 0x82, 0x00, 0x01, 0x00 };
    const chain = [_][]const u8{&der};
    const zsession = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x55} ** 32),
        .peer_public_key = null,
        .x509_server = .{
            .chain_der = &chain,
            .scheme = .ecdsa_secp256r1_sha256,
            .key = .{ .ecdsa_p256 = bad_scalar },
        },
        .transport_params = "tp",
    });

    var out: [128]u8 = undefined;
    try std.testing.expectError(
        error.InvalidCertificateVerifyMessage,
        ZigtlsSession.signCertificateVerify("cv-payload", 0x0403, &out, @intFromPtr(zsession)),
    );
    // The failed sign neither copied out nor clobbered the resident scalar.
    try std.testing.expectEqual(bad_scalar, zsession.x509_key.?.ecdsa_p256);

    zsession.destroy();
    try std.testing.expectEqual([_]u8{0} ** 32, zsession.x509_key.?.ecdsa_p256);
}

test "signCertificateVerify P-256 signs a DER CertificateVerify that verifies" {
    const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
    const allocator = std.testing.allocator;

    const scalar = ([_]u8{0} ** 31) ++ [_]u8{1}; // scalar = 1 (valid)
    const der = [_]u8{ 0x30, 0x82, 0x00, 0x01, 0x00 };
    const chain = [_][]const u8{&der};
    const zsession = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x56} ** 32),
        .peer_public_key = null,
        .x509_server = .{
            .chain_der = &chain,
            .scheme = .ecdsa_secp256r1_sha256,
            .key = .{ .ecdsa_p256 = scalar },
        },
        .transport_params = "tp",
    });
    defer zsession.destroy();

    var out: [128]u8 = undefined;
    const n = try ZigtlsSession.signCertificateVerify("cv-payload", 0x0403, &out, @intFromPtr(zsession));

    const signature = try Ecdsa.Signature.fromDer(out[0..n]);
    const sk = try Ecdsa.SecretKey.fromBytes(scalar);
    const kp = try Ecdsa.KeyPair.fromSecretKey(sk);
    try signature.verify("cv-payload", kp.public_key);

    // The resident scalar is intact after a successful sign (pointer-binding
    // discipline: nothing copied it out, nothing scrubbed it early).
    try std.testing.expectEqual(scalar, zsession.x509_key.?.ecdsa_p256);
}

// ── ZCERT: noq-zigtls client fails closed on a certless server (F2) ─────────
// Drives the REAL client session glue (start/handleOutput — exactly what the
// noq transport calls) against a server that omits its Certificate +
// CertificateVerify (test-only server seam). The secure outcome is that the
// client aborts with MissingPeerCertificate instead of completing the
// handshake. On the BASE the client reaches `connected` (EndpointHandshake
// returns void) while publishing no peer key, so this expectError is RED.
test "ZCERT: noq-zigtls client rejects a server that sends no certificate" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE2} ** 32);

    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-interop-test",
        .server_name = "zigtls-zcert.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-interop-test",
        .transport_params = "s",
        .omit_server_certificate_for_test = true,
    });
    defer server.destroy();

    try std.testing.expectError(error.MissingPeerCertificate, EndpointHandshake.complete(allocator, client, server));
    try std.testing.expectError(error.MissingPeerPublicKey, client.peerPublicKey());
    try std.testing.expect(!client.isComplete());
    // B8: the abort classifies as certificate_required (116); the noq driver
    // closes with CRYPTO_ERROR 0x0100 + 116.
    try std.testing.expectEqual(@as(?u8, 116), client.last_alert);
}

// Stay-GREEN control: the honest RPK handshake still completes and both sides
// publish the peer's key (the fix must not break the normal certificate path).
test "ZCERT: noq-zigtls honest server handshake still authenticates the peer key" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xE3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xE4} ** 32);

    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-interop-test",
        .server_name = "zigtls-zcert-ok.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-interop-test",
        .transport_params = "s",
    });
    defer server.destroy();

    try EndpointHandshake.complete(allocator, client, server);
    try std.testing.expectEqualSlices(u8, &server_key.public().toBytes(), &(try client.peerPublicKey()).toBytes());
    try std.testing.expectEqualSlices(u8, &client_key.public().toBytes(), &(try server.peerPublicKey()).toBytes());
}

// ── L2 memory-safety tests (zigtls-memory-safety-fixes) ──────────────────────

const l2_handshake = zigtls.tls13.handshake;
const l2_state = zigtls.tls13.state;
const l2_record = zigtls.tls13.record;

/// Release an IngestResult's dynamically owned action storage (nothing to do
/// against the pre-fix fixed-array shape, so the same test compiles on base).
fn l2ReleaseIngestResult(result: *session.IngestResult) void {
    if (comptime @hasDecl(session.IngestResult, "deinit")) result.deinit();
}

fn l2HandshakeOutput(
    allocator: std.mem.Allocator,
    initial: []const u8,
    zero_rtt: []const u8,
    handshake_bytes: []const u8,
    application: []const u8,
) !crypto.HandshakeOutput {
    const total = initial.len + zero_rtt.len + handshake_bytes.len + application.len;
    const bytes = try allocator.alloc(u8, total);
    var offsets = [_]usize{0} ** 5;
    const slices = [_][]const u8{ initial, zero_rtt, handshake_bytes, application };
    var cursor: usize = 0;
    for (slices, 0..) |part, idx| {
        offsets[idx] = cursor;
        @memcpy(bytes[cursor..][0..part.len], part);
        cursor += part.len;
    }
    offsets[4] = cursor;
    return .{ .allocator = allocator, .bytes = bytes, .epoch_offsets = offsets, .ret = 1 };
}

/// One allocation-failure probe of `appendOutput`: fail the k-th allocation
/// from now and assert the failure leaves `target` byte-for-byte and
/// offset-for-offset unchanged (and still deinitializable via the defers).
fn l2AppendOutputProbe(fa: *std.testing.FailingAllocator, k: usize) !bool {
    const alloc = fa.allocator();
    fa.fail_index = std.math.maxInt(usize);
    var target = try l2HandshakeOutput(alloc, "AAAA", "BB", "CCC", "");
    defer target.deinit();
    var source = try l2HandshakeOutput(alloc, "xx", "", "yyy", "z");
    defer source.deinit();
    const orig_bytes = try std.testing.allocator.dupe(u8, target.bytes);
    defer std.testing.allocator.free(orig_bytes);
    const orig_offsets = target.epoch_offsets;

    fa.fail_index = fa.alloc_index + k;
    fa.has_induced_failure = false;
    appendOutput(alloc, &target, source) catch |err| {
        if (!fa.has_induced_failure) return error.ErrorWithoutInducedFailure;
        try std.testing.expectEqual(error.OutOfMemory, err);
        // Failure atomicity: original offsets and bytes are preserved, and the
        // deferred `target.deinit()` below must stay valid.
        try std.testing.expectEqualSlices(usize, &orig_offsets, &target.epoch_offsets);
        try std.testing.expectEqualSlices(u8, orig_bytes, target.bytes);
        return true;
    };
    if (fa.has_induced_failure) return error.SwallowedOutOfMemoryError;
    // Success path: bytes are the per-epoch concatenation, offsets recomputed.
    try std.testing.expectEqualSlices(u8, "AAAAxxBBCCCyyyz", target.bytes);
    try std.testing.expectEqualSlices(usize, &.{ 0, 6, 8, 14, 15 }, &target.epoch_offsets);
    return false;
}

test "appendOutput failure preserves target bytes/offsets and stays deinitializable" {
    var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    var failures: usize = 0;
    var k: usize = 0;
    while (true) : (k += 1) {
        const failed = try l2AppendOutputProbe(&fa, k);
        try std.testing.expectEqual(fa.allocated_bytes, fa.freed_bytes);
        if (!failed) break;
        failures += 1;
    }
    try std.testing.expect(failures >= 1);
}

fn l2TestSign(_: []const u8, _: u16, out: []u8, _: usize) anyerror!usize {
    if (out.len < 64) return error.OutOfMemory;
    @memset(out[0..64], 0x5a);
    return 64;
}

test "QUIC handshake retains no record-mode flight" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0x31} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0x32} ** 32);
    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "iroh-interop-test",
        .server_name = "zigtls-retention.example",
        .transport_params = "client-tp",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-interop-test",
        .transport_params = "server-tp",
    });
    defer server.destroy();

    var client_hello = try client.start(allocator);
    defer client_hello.deinit();
    try std.testing.expect(client_hello.epochSlice(.initial).len > 0);
    try std.testing.expectEqual(@as(usize, 0), client_hello.epochSlice(.handshake).len);
    try std.testing.expectEqual(@as(usize, 0), client_hello.epochSlice(.application).len);
    try std.testing.expectEqual(@as(usize, 0), client.engine.outbound_records.items.len);

    // Server flight: ServerHello in the initial epoch, the encrypted-flight
    // handshake messages in the handshake epoch, nothing in application.
    var server_flight = try server.handleOutput(allocator, client_hello);
    defer server_flight.deinit();
    try std.testing.expectEqual(@as(usize, 0), server.engine.outbound_records.items.len);
    const initial = server_flight.epochSlice(.initial);
    try std.testing.expect(initial.len > 0);
    const sh_hs = try l2_handshake.parseOne(initial);
    try std.testing.expectEqual(l2_state.HandshakeType.server_hello, sh_hs.header.handshake_type);
    try std.testing.expectEqual(@as(usize, 0), sh_hs.rest.len);
    const handshake_epoch = server_flight.epochSlice(.handshake);
    try std.testing.expect(handshake_epoch.len > 0);
    try std.testing.expectEqual(@as(usize, 0), server_flight.epochSlice(.application).len);
    var cursor = handshake_epoch;
    var seen_finished = false;
    while (cursor.len > 0) {
        const msg = try l2_handshake.parseOne(cursor);
        if (msg.header.handshake_type == .finished) seen_finished = true;
        cursor = msg.rest;
    }
    try std.testing.expect(seen_finished);

    // Client Finished travels in the handshake epoch (RFC 9001 §4.1.4); no
    // record copy is kept on either side.
    var client_finished = try client.handleOutput(allocator, server_flight);
    defer client_finished.deinit();
    try std.testing.expectEqual(@as(usize, 0), client.engine.outbound_records.items.len);
    try std.testing.expectEqual(@as(usize, 0), server.engine.outbound_records.items.len);
    try std.testing.expect(client_finished.epochSlice(.handshake).len > 0);
    try std.testing.expectEqual(@as(usize, 0), client_finished.epochSlice(.application).len);
    var server_done = try server.handleOutput(allocator, client_finished);
    defer server_done.deinit();
    try std.testing.expectEqual(@as(usize, 0), server.engine.outbound_records.items.len);
    try std.testing.expectEqual(@as(usize, 0), client.engine.outbound_records.items.len);
    try std.testing.expect(client.isComplete());
    try std.testing.expect(server.isComplete());

    // Record-mode twin: the same ClientHello with quic_mode = false still
    // produces the TLS-record flight its record consumer drains.
    const spki = rpk.encodeEd25519SubjectPublicKeyInfo(server_key.public().toBytes());
    const chain = [_][]const u8{spki[0..]};
    var record_server = session.Engine.init(allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = false,
        .server_credentials = .{
            .certificate_type = .raw_public_key,
            .cert_chain_der = chain[0..],
            .signature_scheme = 0x0807,
            .sign_certificate_verify = l2TestSign,
        },
    });
    defer record_server.deinit();
    const ch_payload = client_hello.epochSlice(.initial);
    const record_bytes = try allocator.alloc(u8, 5 + ch_payload.len);
    defer allocator.free(record_bytes);
    record_bytes[0] = @intFromEnum(l2_record.ContentType.handshake);
    record_bytes[1] = 0x03;
    record_bytes[2] = 0x03;
    std.mem.writeInt(u16, record_bytes[3..5], @as(u16, @intCast(ch_payload.len)), .big);
    @memcpy(record_bytes[5..], ch_payload);
    var record_result = try record_server.ingestRecord(record_bytes);
    defer l2ReleaseIngestResult(&record_result);
    try std.testing.expect(record_server.outbound_records.items.len > 0);
    const pop = record_server.popOutboundRecord() orelse return error.TestUnexpectedResult;
    defer allocator.free(pop);
    const parsed_record = try l2_record.parseRecord(pop);
    try std.testing.expectEqual(l2_record.ContentType.handshake, parsed_record.header.content_type);
    const pop_hs = try l2_handshake.parseOne(parsed_record.payload);
    try std.testing.expectEqual(l2_state.HandshakeType.server_hello, pop_hs.header.handshake_type);
}

test "TLS-AUDIT: F-09 a wrong ALPN on a single-ALPN server ends with alert 120" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xB1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xB2} ** 32);
    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "wrong-protocol/0",
        .server_name = "zigtls-alpn-single.example",
        .transport_params = "c",
    });
    defer client.destroy();
    // Single-ALPN server: config.alpn only, config.server_alpns is null.
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "good-protocol/0",
        .transport_params = "s",
    });
    defer server.destroy();

    // Before any negotiation, nothing is reported as negotiated.
    try std.testing.expect(client.negotiatedProtocol() == null);
    try std.testing.expect(server.negotiatedProtocol() == null);

    try std.testing.expectError(error.InvalidAlpnExtension, EndpointHandshake.complete(allocator, client, server));
    try std.testing.expectEqual(@as(?u8, 120), server.lastAlertCode());
    try std.testing.expect(!server.isComplete());
    try std.testing.expect(!client.isComplete());
}

test "TLS-AUDIT: F-09 a single-ALPN server still accepts the right name" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xB3} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xB4} ** 32);
    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "good-protocol/0",
        .server_name = "zigtls-alpn-single-ok.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "good-protocol/0",
        .transport_params = "s",
    });
    defer server.destroy();

    try EndpointHandshake.complete(allocator, client, server);
    try std.testing.expectEqualStrings("good-protocol/0", server.negotiatedProtocol() orelse return error.TestUnexpectedResult);
    try std.testing.expectEqualStrings("good-protocol/0", client.negotiatedProtocol() orelse return error.TestUnexpectedResult);
}

test "TLS-AUDIT: F-09 a two-piece ClientHello without ALPN is refused with alert 120" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xB5} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xB6} ** 32);
    // Client offers no ALPN at all.
    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .server_name = "zigtls-alpn-noext.example",
        .transport_params = "c",
    });
    defer client.destroy();
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .server_alpns = &.{ "proto-a", "proto-b" },
        .transport_params = "s",
    });
    defer server.destroy();

    var hello = try client.start(allocator);
    defer hello.deinit();
    const initial = hello.epochSlice(.initial);
    try std.testing.expect(initial.len > 8);
    const split = initial.len / 2;
    var first_out = try server.handleMessage(allocator, .initial, initial[0..split]);
    defer first_out.deinit();
    // The fragmented remainder completes the ClientHello, which carries no
    // ALPN extension: the library refuses it with no_application_protocol,
    // which the adapter carries as the TLS alert 120 checked below.
    try std.testing.expectError(error.NoApplicationProtocol, server.handleMessage(allocator, .initial, initial[split..]));
    try std.testing.expectEqual(@as(?u8, 120), server.lastAlertCode());
    try std.testing.expect(!server.isComplete());
    try std.testing.expect(server.negotiatedProtocol() == null);
}

test "QUIC handshake overflow past pending cap classifies as decode_error" {
    const allocator = std.testing.allocator;
    const server_key = key.SecretKey.fromBytes([_]u8{0x7a} ** 32);
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "iroh-interop-test",
        .transport_params = "server-tp",
        .pending_handshake_max = 512,
    });
    defer server.destroy();

    // One 600-byte incomplete first CRYPTO feed at the 512-byte cap: the QUIC
    // ingest leg must fail closed with HandshakeTooLarge and carry the same
    // fatal decode_error alert code the record path classifies.
    var feed: [600]u8 = undefined;
    feed[0] = @intFromEnum(l2_state.HandshakeType.certificate);
    const declared = l2_handshake.writeU24(@as(u24, 2000));
    @memcpy(feed[1..4], &declared);
    @memset(feed[4..], 0x5d);
    try std.testing.expectError(error.HandshakeTooLarge, server.handleMessage(allocator, .initial, &feed));
    try std.testing.expectEqual(
        @as(?u8, @intFromEnum(zigtls.tls13.alerts.AlertDescription.decode_error)),
        server.last_alert,
    );
    try std.testing.expectEqual(@as(usize, 0), server.engine.pending_handshake.items.len);
    try std.testing.expectEqual(@as(usize, 0), server.engine.pending_handshake.capacity);
}

// ── TLS audit F-20: ZigtlsSession.create frees its tables on every error path ─

test "TLS-AUDIT: F-20 ZigtlsSession.create frees ALPN storage when a later config check fails" {
    // std.testing.allocator fails the test on any leaked allocation. Each
    // config below allocates an ALPN table and then fails a later check, after
    // the block-scoped errdefers that used to cover the table had expired.
    const seed = [_]u8{0x81} ** 32;
    const caller_secret = key.SecretKey.fromBytes(seed);
    const long_name = [_]u8{'n'} ** (max_server_name_len + 1);

    // Server list, then an oversized server_name.
    try std.testing.expectError(error.PicotlsError, ZigtlsSession.create(std.testing.allocator, .{
        .role = .server,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .server_alpns = &.{ "proto-a", "proto-b" },
        .server_name = &long_name,
    }));
    // Client list, then an oversized server_name.
    try std.testing.expectError(error.PicotlsError, ZigtlsSession.create(std.testing.allocator, .{
        .role = .client,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .client_alpns = &.{ "proto-a", "proto-b" },
        .server_name = &long_name,
    }));
    // Server list, then an oversized transport_params.
    const long_tp = [_]u8{'t'} ** 1025;
    try std.testing.expectError(error.PicotlsError, ZigtlsSession.create(std.testing.allocator, .{
        .role = .server,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .server_alpns = &.{ "proto-a", "proto-b" },
        .transport_params = &long_tp,
    }));
    // Server list, then an x509_server whose key kind does not match its scheme.
    const der = [_]u8{ 0x30, 0x82, 0x00, 0x01, 0x00 };
    const chain = [_][]const u8{&der};
    try std.testing.expectError(error.InvalidConfiguration, ZigtlsSession.create(std.testing.allocator, .{
        .role = .server,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .server_alpns = &.{ "proto-a", "proto-b" },
        .x509_server = .{
            .chain_der = &chain,
            .scheme = .ecdsa_secp256r1_sha256,
            .key = .{ .ed25519 = key.SecretKey.fromBytes([_]u8{0x99} ** 32) },
        },
    }));
    // Server list, then a failure inside Engine.initChecked (empty signature
    // algorithm policy).
    try std.testing.expectError(error.InvalidConfiguration, ZigtlsSession.create(std.testing.allocator, .{
        .role = .server,
        .secret_key = caller_secret,
        .peer_public_key = null,
        .server_alpns = &.{ "proto-a", "proto-b" },
        .certificate_request_signature_algorithms = &.{},
    }));
}

fn tlsAuditF20CreateAllocFail(allocator: std.mem.Allocator) !void {
    const created = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = key.SecretKey.fromBytes([_]u8{0x82} ** 32),
        .peer_public_key = null,
        .server_alpns = &.{ "proto-a", "proto-b" },
        .transport_params = "s",
    });
    created.destroy();
}

test "TLS-AUDIT: F-20 ZigtlsSession.create leaks nothing on any allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, tlsAuditF20CreateAllocFail, .{});
}

test "TLS-AUDIT: F-19 adapter: a failed queueQuicClientFinished still records its alert" {
    const allocator = std.testing.allocator;
    const client_key = key.SecretKey.fromBytes([_]u8{0xC1} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{0xC2} ** 32);
    var client = try ZigtlsSession.create(allocator, .{
        .role = .client,
        .secret_key = client_key,
        .peer_public_key = server_key.public(),
        .alpn = "f19-alert/0",
        .server_name = "zigtls-f19-alert.example",
        .transport_params = "c",
    });
    defer client.destroy();
    // The server requests client authentication but offers only an ECDSA
    // scheme, while the RPK client can only sign with Ed25519 (0x0807): the
    // client reaches `connected` on the server flight and then its own
    // Finished flight cannot be built.
    var server = try ZigtlsSession.create(allocator, .{
        .role = .server,
        .secret_key = server_key,
        .peer_public_key = null,
        .require_client_authentication = true,
        .alpn = "f19-alert/0",
        .transport_params = "s",
        .certificate_request_signature_algorithms = &.{0x0403},
    });
    defer server.destroy();

    var client_hello = try client.start(allocator);
    defer client_hello.deinit();
    var server_flight = try server.handleOutput(allocator, client_hello);
    defer server_flight.deinit();

    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, client.handleOutput(allocator, server_flight));
    // classifyErrorAlert(UnsupportedSignatureAlgorithm) == illegal_parameter (47).
    try std.testing.expectEqual(@as(?u8, 47), client.lastAlertCode());
    try std.testing.expectEqual(
        @as(?u8, @intFromEnum(zigtls.tls13.alerts.AlertDescription.illegal_parameter)),
        client.last_alert,
    );
}
