const std = @import("std");
const builtin = @import("builtin");
const alerts = @import("alerts.zig");
const certificate_validation = @import("certificate_validation.zig");
const x509_path = @import("x509_validation");
const early_data = @import("early_data.zig");
const handshake = @import("handshake.zig");
const keyschedule = @import("keyschedule.zig");
const messages = @import("messages.zig");
const ocsp = @import("ocsp.zig");
const p256_ecdh = @import("p256_ecdh.zig");
const record = @import("record.zig");
const rpk = @import("rpk.zig");
const state = @import("state.zig");
const ticket_keys = @import("ticket_keys.zig");
const trust_store = @import("trust_store.zig");

pub const default_signature_algorithms = [_]u16{
    0x0403, // ecdsa_secp256r1_sha256
    0x0503, // ecdsa_secp384r1_sha384
    0x0804, // rsa_pss_rsae_sha256
    0x0805, // rsa_pss_rsae_sha384
    0x0806, // rsa_pss_rsae_sha512
    0x0807, // ed25519
};
const max_signature_algorithms_count = std.math.maxInt(u16) / 2;
const certificate_request_extensions_overhead = 6;
const max_certificate_request_signature_algorithms_count =
    (std.math.maxInt(u16) - certificate_request_extensions_overhead) / 2;

pub const named_group_x25519: u16 = 0x001d;
pub const named_group_secp256r1: u16 = 0x0017;
// Provisional X25519MLKEM768 NamedGroup codepoint integration path.
// Keep policy-gated because draft/final allocation can evolve.
pub const named_group_x25519_mlkem768: u16 = 0x11ec;
pub const default_named_groups = [_]u16{
    named_group_secp256r1,
    named_group_x25519,
};

pub const GroupPolicy = struct {
    allowed_named_groups: []const u16 = &default_named_groups,
    allow_hybrid_kex: bool = false,
    hybrid_named_groups: []const u16 = &.{named_group_x25519_mlkem768},
};

pub const KeyLogCallback = *const fn (label: []const u8, secret: []const u8, userdata: usize) void;
pub const NowUnixFn = *const fn () i64;

pub const SignCertificateVerifyFn = *const fn (
    transcript_hash: []const u8,
    signature_scheme: u16,
    out_signature: []u8,
    userdata: usize,
) anyerror!usize;

pub const ServerCredentials = struct {
    certificate_type: rpk.CertificateType = .x509,
    cert_chain_der: []const []const u8 = &.{},
    signature_scheme: u16 = 0x0807, // ed25519
    sign_certificate_verify: ?SignCertificateVerifyFn = null,
    signer_userdata: usize = 0,
};

/// Peer validation policy (production).
///
/// X.509 FR1 (A-B2): the production configuration cannot disable certificate
/// verification. CertificateVerify is always verified and, for a TLS client
/// (`server_auth`), the peer must be authenticated by either an RPK pin
/// (`expected_raw_public_key`) or a non-empty anchor set (`trust_store`):
/// `validateConfig` rejects a hostname-only / OCSP-only / no-policy
/// configuration with `MissingPeerValidationPolicy` at construction. The
/// `enforce_certificate_verify` switch exists only in the test variant below.
///
/// TLS server role (`client_auth`), narrowed in FR2 and closed in FR3: an
/// anchor (or RPK pin) is required when an X.509 client-auth policy is
/// configured (`trust_store != null` or `enforce_ocsp`), and also when the
/// server requests a client certificate (`require_peer_certificate`) while
/// NOT presenting raw-public-key credentials — X.509 server credentials, or
/// absent credentials (absent is not RPK). A server that requests client
/// certificates in raw-public-key (RFC 7250) mode is the normal production
/// iroh server (NodeId client auth): the peer proves possession of its key in
/// CertificateVerify and the identity is the key, so there is no anchor to
/// require. A server that does not request client certificates carries no
/// peer-certificate policy and is unaffected. Server-side client certificates
/// are validated by the shared path validator with role `client_auth` (no
/// hostname check).
const PeerValidationConfigBase = struct {
    require_peer_certificate: bool = false,
    expected_server_name: ?[]const u8 = null,
    trust_store: ?*const trust_store.TrustStore = null,
    now_unix: ?NowUnixFn = null,
    enforce_ocsp: bool = false,
    allow_soft_fail_ocsp: bool = false,
    stapled_ocsp: ?ocsp.ResponseView = null,
    expected_raw_public_key: ?[32]u8 = null,

    /// Whether this policy needs the peer to prove a certificate: a pinned raw
    /// public key, an explicit requirement, or any X.509 policy that only a
    /// certificate can satisfy.
    pub fn requiresPeerCertificate(self: @This()) bool {
        if (self.expected_raw_public_key != null) return true;
        if (self.require_peer_certificate) return true;
        if (self.trust_store != null) return true;
        if (self.enforce_ocsp) return true;
        return false;
    }
};

/// Test-only mutation hooks (cert-validation matrix). Each independently
/// neuters one defense so a negative gate can prove the defense was
/// load-bearing. ABSENT outside `builtin.is_test` (asserted below).
const PeerValidationConfigTest = struct {
    enforce_certificate_verify: bool = true,
    require_peer_certificate: bool = false,
    expected_server_name: ?[]const u8 = null,
    trust_store: ?*const trust_store.TrustStore = null,
    now_unix: ?NowUnixFn = null,
    enforce_ocsp: bool = false,
    allow_soft_fail_ocsp: bool = false,
    stapled_ocsp: ?ocsp.ResponseView = null,
    expected_raw_public_key: ?[32]u8 = null,
    bypass_chain_verify: bool = false,
    bypass_hostname_verify: bool = false,
    bypass_trust_anchor: bool = false,
    bypass_ocsp_check: bool = false,

    pub fn requiresPeerCertificate(self: @This()) bool {
        if (self.expected_raw_public_key != null) return true;
        if (self.require_peer_certificate) return true;
        if (self.trust_store != null) return true;
        if (self.enforce_ocsp) return true;
        return false;
    }
};

pub const PeerValidationConfig = if (builtin.is_test) PeerValidationConfigTest else PeerValidationConfigBase;

comptime {
    if (!builtin.is_test) {
        if (@hasField(PeerValidationConfig, "bypass_chain_verify") or
            @hasField(PeerValidationConfig, "bypass_hostname_verify") or
            @hasField(PeerValidationConfig, "bypass_trust_anchor") or
            @hasField(PeerValidationConfig, "bypass_ocsp_check"))
        {
            @compileError("PeerValidationConfig.bypass_* must be absent outside builtin.is_test");
        }
        if (@hasField(PeerValidationConfig, "enforce_certificate_verify")) {
            @compileError("PeerValidationConfig.enforce_certificate_verify must be absent outside builtin.is_test");
        }
    }
}

/// Default cap for the pre-authentication handshake reassembly buffer
/// (`Engine.pending_handshake`). Derived from the largest legal handshake
/// message the product accepts: `handshake.parseHeader` rejects any message
/// whose 24-bit length exceeds `handshake.max_handshake_bytes` (64 KiB), and
/// the adapter bounds an X.509 server chain at 64 KiB total DER, so the
/// largest conforming fragmented message is a 4-byte header plus a 64 KiB
/// body. A peer that makes reassembly need more than this fails closed with
/// `error.HandshakeTooLarge` before anything past the cap is appended.
pub const default_pending_handshake_max: usize = 4 + handshake.max_handshake_bytes;

pub const Config = struct {
    io: ?std.Io = null,
    role: state.Role,
    suite: keyschedule.CipherSuite,
    quic_mode: bool = false,
    quic_transport_parameters: ?[]const u8 = null,
    early_data: EarlyDataConfig = .{},
    ticket_key_manager: ?*ticket_keys.Manager = null,
    resumption_ticket: ?ResumptionTicket = null,
    resumption_ticket_age_tolerance_ms: u32 = 60 * 1000,
    auto_issue_new_session_ticket: bool = false,
    group_policy: GroupPolicy = .{},
    allowed_signature_algorithms: []const u16 = &default_signature_algorithms,
    certificate_request_signature_algorithms: ?[]const u16 = null,
    server_credentials: ?ServerCredentials = null,
    peer_validation: PeerValidationConfig = .{},
    /// Test-only adversarial input (server role): skip the server Certificate +
    /// CertificateVerify in the handshake flight so the client receives a
    /// Finished with no certificate. Used to prove the client fails closed (F2
    /// client-side certificate-required gap). Inert outside test binaries: the
    /// only reader is `omitsCertificateForTest`, which is comptime-false unless
    /// `builtin.is_test`, so a production server always sends its certificate
    /// whatever a caller puts here.
    test_omit_certificate: bool = false,
    /// Test-only fault injection (T3-4): add this many bytes to the
    /// EncryptedExtensions output-length computation without writing them,
    /// so the post-write self-check (`i != out.len`) fires. Inert outside test
    /// binaries: the only reader is `buildEncryptedExtensionsBody`, which gates
    /// it on `builtin.is_test`, so a production server always computes the
    /// exact output length whatever a caller puts here.
    test_encrypted_extensions_length_skew: usize = 0,
    /// Server-only: preference-ordered ALPN list. Empty means pick the client's
    /// first offered protocol (legacy). When set, the server selects the first
    /// preference that appears in the ClientHello offer; empty intersection is
    /// `error.NoApplicationProtocol` (TLS no_application_protocol).
    server_alpn_preferences: []const []const u8 = &.{},
    enable_debug_keylog: bool = false,
    keylog_callback: ?KeyLogCallback = null,
    keylog_userdata: usize = 0,
    /// Maximum bytes buffered in `Engine.pending_handshake` while awaiting
    /// the rest of an incomplete handshake message. Defaults to the largest
    /// legal fragmented message (`default_pending_handshake_max`). Exceeding
    /// it before authentication fails closed with `error.HandshakeTooLarge`
    /// (decoded as decode_error). Must be at least 4 (one handshake header).
    pending_handshake_max: usize = default_pending_handshake_max,
};

/// Default cap (in bytes) on a single resumption ticket, shared by the engine
/// config and the outbound ticket-fit rule.
pub const default_max_ticket_len: usize = 4096;

/// The cipher suite a zigtls client offers. The adapter's client Config and
/// the outbound ticket-fit rule read this one constant so they cannot drift.
pub const client_cipher_suite: keyschedule.CipherSuite = .tls_aes_128_gcm_sha256;

pub const EarlyDataConfig = struct {
    enabled: bool = false,
    /// Borrowed process-lifetime pointer — type is `?*early_data.ReplayFilter`
    /// (`ReplayFilterOf(.process)`). A `ReplayFilterOf(.connection)` cannot be
    /// stored here, so a per-connection filter cannot silently disable
    /// single-use enforcement. Must outlive every Engine that borrows it.
    replay_filter: ?*early_data.ReplayFilter = null,
    replay_node_id: u32 = 0,
    replay_epoch: u64 = 0,
    max_ticket_age_sec: u64 = 600,
    max_ticket_len: usize = default_max_ticket_len,
    max_new_session_tickets: usize = 256,
    max_new_session_ticket_bytes: usize = 256 * 1024,
};

pub const ResumptionTicket = struct {
    suite: keyschedule.CipherSuite,
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket_nonce: []const u8,
    ticket: []const u8,
    resumption_secret: TrafficSecret,
    received_at_unix: i64 = 0,
    server_name: ?[]const u8 = null,
    alpn_protocol: ?[]const u8 = null,
    peer_raw_public_key: ?[32]u8 = null,
    local_raw_public_key: ?[32]u8 = null,
    quic_transport_parameters: ?[]const u8 = null,
    quic_0rtt_allowed: bool = false,
};

/// Dial facts a client resumption ticket is bound to. THE single ticket-fit
/// rule (`outboundTicketFit`) decides whether a ticket may be offered on a
/// dial; it is shared by the engine's outbound PSK validation and by clients
/// that choose whether to pass a saved ticket at all.
pub const OutboundTicketBinding = struct {
    suite: keyschedule.CipherSuite,
    server_name: ?[]const u8,
    /// ClientHello ALPN offer (primary first). Nonempty = the multi-offer
    /// path; empty = only the singular `alpn_protocol` is offered.
    offered_alpns: []const []const u8 = &.{},
    /// Singular ALPN offer, used when `offered_alpns` is empty.
    alpn_protocol: ?[]const u8 = null,
    expected_peer_raw_public_key: ?[32]u8 = null,
    local_raw_public_key: ?[32]u8 = null,
    max_ticket_len: usize = default_max_ticket_len,
};

pub const OutboundTicketFit = enum {
    /// The ticket is bound to this dial and unexpired: offer it.
    fits,
    /// The ticket's lifetime is over: offer nothing and evict it.
    expired,
    /// Any other binding mismatch (suite, size, server name, ALPN, peer or
    /// local key): offer nothing, keep the ticket cached for later dials.
    mismatch,
};

/// THE dial-fit rule: not expired; ticket size, suite, bound server name, bound
/// ALPN (must be among the offered ones), peer key and local key all match the
/// dial. A ticket that does not fit is a reason to do a full handshake, never
/// to fail the dial.
pub fn outboundTicketFit(ticket: ResumptionTicket, now_unix: i64, binding: OutboundTicketBinding) OutboundTicketFit {
    if (ticket.suite != binding.suite) return .mismatch;
    if (ticket.ticket.len == 0 or ticket.ticket.len > binding.max_ticket_len) return .mismatch;
    if (ticketAgeExpired(ticket, now_unix)) return .expired;
    if (ticket.server_name) |bound_name| {
        const actual_name = binding.server_name orelse return .mismatch;
        if (!std.mem.eql(u8, bound_name, actual_name)) return .mismatch;
    }
    if (ticket.alpn_protocol) |bound_alpn| {
        if (binding.offered_alpns.len > 0) {
            var offered = false;
            for (binding.offered_alpns) |proto| {
                if (std.mem.eql(u8, proto, bound_alpn)) {
                    offered = true;
                    break;
                }
            }
            if (!offered) return .mismatch;
        } else {
            const actual_alpn = binding.alpn_protocol orelse return .mismatch;
            if (!std.mem.eql(u8, bound_alpn, actual_alpn)) return .mismatch;
        }
    }
    if (binding.expected_peer_raw_public_key) |expected_peer| {
        const bound_peer = ticket.peer_raw_public_key orelse return .mismatch;
        if (!std.crypto.timing_safe.eql([32]u8, expected_peer, bound_peer)) return .mismatch;
    }
    if (binding.local_raw_public_key) |actual_local| {
        const bound_local = ticket.local_raw_public_key orelse return .mismatch;
        if (!std.crypto.timing_safe.eql([32]u8, actual_local, bound_local)) return .mismatch;
    } else if (ticket.local_raw_public_key != null) {
        return .mismatch;
    }
    return .fits;
}

pub const InitError = error{
    InvalidConfiguration,
    /// X.509 FR1 (A-B2), narrowed in FR2, closed in FR3: a production
    /// peer-authentication policy requires an anchor or an RPK pin and has
    /// neither (a `server_auth` client with no pin/anchor; an X.509
    /// `client_auth` server policy — trust store or OCSP — with no non-empty
    /// anchor and no pin; an X.509-credential or credential-less server that
    /// requests a client certificate with no pin and no non-empty anchor).
    MissingPeerValidationPolicy,
};

fn serverCertificateRequestIsConfigured(config: Config) bool {
    if (config.role != .server) return false;
    if (config.peer_validation.expected_raw_public_key != null) return true;
    if (config.peer_validation.require_peer_certificate) return true;
    if (config.peer_validation.trust_store != null) return true;
    if (config.peer_validation.enforce_ocsp) return true;
    return false;
}

/// X.509 FR3: whether this server configuration presents RFC 7250 raw-public-
/// key credentials. Null-safe — absent credentials are NOT raw public key
/// (the dynamic/reloaded-credential path in `termination.zig` binds X.509
/// credentials after `validateConfig`, so an absent-credentials config is
/// treated as X.509 for the client-auth policy rule).
fn serverPresentsRawPublicKeyCredentials(config: Config) bool {
    const creds = config.server_credentials orelse return false;
    return creds.certificate_type == .raw_public_key;
}

fn certificateRequestAlgorithmPolicyIsEncodable(algorithms: []const u16) bool {
    return algorithms.len != 0 and algorithms.len <= max_certificate_request_signature_algorithms_count;
}

pub fn validateConfig(config: Config) InitError!void {
    if (config.allowed_signature_algorithms.len == 0 or
        config.allowed_signature_algorithms.len > max_signature_algorithms_count)
    {
        return error.InvalidConfiguration;
    }
    if (config.certificate_request_signature_algorithms) |algorithms| {
        if (!certificateRequestAlgorithmPolicyIsEncodable(algorithms)) return error.InvalidConfiguration;
    } else if (serverCertificateRequestIsConfigured(config) and
        !certificateRequestAlgorithmPolicyIsEncodable(config.allowed_signature_algorithms))
    {
        return error.InvalidConfiguration;
    }

    if (config.early_data.enabled) {
        const filter = config.early_data.replay_filter orelse return error.InvalidConfiguration;
        const min_ttl_ns = std.math.mul(
            u64,
            config.early_data.max_ticket_age_sec,
            std.time.ns_per_s,
        ) catch return error.InvalidConfiguration;
        if (filter.strike_ttl_ns < min_ttl_ns) return error.InvalidConfiguration;
    }
    if (config.early_data.max_new_session_tickets == 0) {
        return error.InvalidConfiguration;
    }
    if (config.early_data.max_new_session_ticket_bytes < config.early_data.max_ticket_len) {
        return error.InvalidConfiguration;
    }
    if (config.auto_issue_new_session_ticket and
        (config.role != .server or !config.quic_mode or config.ticket_key_manager == null))
    {
        return error.InvalidConfiguration;
    }
    // Always enforce encodable ticket age (not only when auto-issuing):
    // `queueQuicNewSessionTicket(@intCast(...))` panics in safe builds on
    // oversized values. Adapter paths use `initChecked`; bare `init` skips
    // this — callers that construct Engines by hand must call validateConfig
    // or initChecked (product exposure is nil; this is defensive hardening).
    if (config.early_data.max_ticket_age_sec > std.math.maxInt(u32)) {
        return error.InvalidConfiguration;
    }
    if (config.resumption_ticket) |ticket| {
        if (ticket.suite != config.suite) return error.InvalidConfiguration;
        if (ticket.ticket_lifetime == 0) return error.InvalidConfiguration;
        if (ticket.ticket.len == 0 or ticket.ticket.len > config.early_data.max_ticket_len) return error.InvalidConfiguration;
        if (ticket.ticket_nonce.len > std.math.maxInt(u8)) return error.InvalidConfiguration;
        if (ticket.server_name) |name| {
            if (name.len == 0) return error.InvalidConfiguration;
        }
        if (ticket.alpn_protocol) |alpn| {
            if (alpn.len == 0) return error.InvalidConfiguration;
        }
    }

    if (config.enable_debug_keylog and config.keylog_callback == null) {
        return error.InvalidConfiguration;
    }

    if (config.server_credentials) |creds| {
        if (creds.cert_chain_der.len == 0) return error.InvalidConfiguration;

        if (creds.sign_certificate_verify == null) return error.InvalidConfiguration;

        if (!containsU16(config.allowed_signature_algorithms, creds.signature_scheme)) {
            return error.InvalidConfiguration;
        }
    }

    if (config.peer_validation.expected_server_name) |name| {
        if (name.len == 0) return error.InvalidConfiguration;
    }

    if (config.role != .client and config.peer_validation.expected_server_name != null) {
        return error.InvalidConfiguration;
    }

    // A client whose policy makes the server prove a certificate (a pinned raw
    // key, an explicit requirement, a trust store, OCSP) while NOT verifying
    // CertificateVerify would accept any Certificate message: possession of
    // the key in it is never checked. That is a contradiction, not a policy.
    // (Only the test-only `enforce_certificate_verify` switch can express it.)
    if (builtin.is_test) {
        if (config.role == .client and
            config.peer_validation.requiresPeerCertificate() and
            !config.peer_validation.enforce_certificate_verify)
        {
            return error.InvalidConfiguration;
        }
    }

    // X.509 FR1 (A-B2), narrowed in FR2, closed in FR3: production peer
    // authentication must have an anchor or a pin. A `server_auth` client
    // (this engine in the TLS client role) ALWAYS requires either an RPK pin
    // (`expected_raw_public_key`) or a non-empty anchor set (`trust_store`);
    // hostname-only and OCSP-only configurations are rejected at construction.
    // A TLS server (client_auth) requires an anchor (or pin) when an X.509
    // client-auth policy is configured (`trust_store != null` or
    // `enforce_ocsp`), AND when it requests a client certificate
    // (`require_peer_certificate`) while NOT presenting raw-public-key
    // credentials — X.509 server credentials, or absent credentials (absent is
    // not RPK). Such a server has no way to authorize the peer certificate
    // other than an anchor or an RPK pin. `require_peer_certificate` WITH
    // raw-public-key server credentials (and no pin/trust store/OCSP) is the
    // RFC 7250 / NodeId client-auth request — the normal production iroh
    // server: the peer proves possession of its key in CertificateVerify and
    // the identity is the key, so there is no X.509 anchor to require. A
    // server that does not request client certificates carries no
    // peer-certificate policy and is unaffected. Tests exercise the bypass
    // matrix under `builtin.is_test` and are exempt from this rule.
    if (!builtin.is_test) {
        const pv = config.peer_validation;
        const has_pin = pv.expected_raw_public_key != null;
        const has_anchor = if (pv.trust_store) |store| store.bundle.bytes.items.len > 0 else false;
        const requires_peer_auth = switch (config.role) {
            .client => true,
            .server => pv.trust_store != null or pv.enforce_ocsp or
                (pv.require_peer_certificate and !serverPresentsRawPublicKeyCredentials(config)),
        };
        if (requires_peer_auth and !has_pin and !has_anchor) {
            return error.MissingPeerValidationPolicy;
        }
    }

    if (config.pending_handshake_max < 4) {
        return error.InvalidConfiguration;
    }
    if (config.quic_mode and config.quic_transport_parameters == null) {
        return error.InvalidConfiguration;
    }
    if (config.quic_transport_parameters) |tp| {
        if (tp.len > std.math.maxInt(u16)) return error.InvalidConfiguration;
    }
}

/// Test builds carry the three F-07 counters; a product build has no such
/// fields and no code that counts them.
pub const Metrics = if (builtin.is_test) struct {
    handshake_messages: u64 = 0,
    alerts_received: u64 = 0,
    keyupdate_messages: u64 = 0,
    connected_transitions: u64 = 0,
    truncation_events: u64 = 0,
    /// Server: PSK identities whose ticket and binder were inspected in one
    /// ClientHello (bounded by `max_psk_identities`).
    psk_identities_inspected: u64 = 0,
    /// Server: ticket decryptions attempted while inspecting PSK identities.
    psk_ticket_decryptions: u64 = 0,
    /// Server: steps spent walking PSK identity/binder lists (whole-list
    /// validation plus the inspected prefix).
    psk_identity_steps: u64 = 0,
} else struct {
    handshake_messages: u64 = 0,
    alerts_received: u64 = 0,
    keyupdate_messages: u64 = 0,
    connected_transitions: u64 = 0,
    truncation_events: u64 = 0,
};

pub const Action = union(enum) {
    handshake: state.HandshakeType,
    hello_retry_request: void,
    key_update: handshake.KeyUpdateRequest,
    send_key_update: handshake.KeyUpdateRequest,
    quic_key_ready: QuicKeyEpoch,
    send_handshake_flight: u8,
    received_alert: alerts.Alert,
    send_alert: alerts.Alert,
    state_changed: state.ConnectionState,
    /// Owned copy of decrypted application plaintext. The engine's
    /// `app_data_scratch` is a mutable buffer reused by the next decrypt, so
    /// the action never aliases it: the producing `ActionSink`/`IngestResult`
    /// owns this buffer and scrubs+frees it on deinit/unwind. Consumers that
    /// keep the bytes past the result's lifetime must copy them.
    application_data: []u8,
};

/// Release an action's owned payload: scrub the application plaintext, then
/// free the owned copy.
fn freeActionPayload(allocator: std.mem.Allocator, action: *Action) void {
    switch (action.*) {
        .application_data => |bytes| {
            if (bytes.len > 0) std.crypto.secureZero(u8, bytes);
            allocator.free(bytes);
        },
        else => {},
    }
}

/// Ordered action sink for one or more ingest calls. The caller supplies the
/// allocator (the adapter/engine already owns one) and owns the sink;
/// `deinit` releases the backing list. An ingest call that returns an error
/// unwinds the actions it pushed back to the sink length it started from.
/// There is no fixed action cap: storage grows with the messages parsed from
/// the input (bounded by the configured handshake budget / input size).
pub const ActionSink = struct {
    allocator: std.mem.Allocator,
    list: std.ArrayList(Action) = .empty,

    pub fn init(allocator: std.mem.Allocator) ActionSink {
        return .{ .allocator = allocator };
    }

    pub fn deinit(self: *ActionSink) void {
        self.unwindTo(0);
        self.list.deinit(self.allocator);
        self.* = .{ .allocator = self.allocator, .list = .empty };
    }

    pub fn items(self: *const ActionSink) []const Action {
        return self.list.items;
    }

    pub fn append(self: *ActionSink, action: Action) std.mem.Allocator.Error!void {
        try self.list.append(self.allocator, action);
    }

    fn unwindTo(self: *ActionSink, len: usize) void {
        var i = self.list.items.len;
        while (i > len) {
            i -= 1;
            freeActionPayload(self.allocator, &self.list.items[i]);
        }
        self.list.shrinkRetainingCapacity(len);
    }
};

/// By-value compatibility result owning its action storage. `actions` is a
/// view of the populated `action_count` prefix (the backing list lives in
/// `sink`). Callers must `deinit` it and must not copy it; `consumed` is the
/// input length accounted by the ingest call.
pub const IngestResult = struct {
    consumed: usize,
    actions: []Action = &.{},
    action_count: usize = 0,
    sink: ActionSink,

    pub fn init(allocator: std.mem.Allocator, consumed: usize) IngestResult {
        return .{
            .consumed = consumed,
            .sink = ActionSink.init(allocator),
        };
    }

    pub fn deinit(self: *IngestResult) void {
        self.sink.deinit();
        self.actions = &.{};
        self.action_count = 0;
    }

    pub fn push(self: *IngestResult, action: Action) std.mem.Allocator.Error!void {
        try self.sink.append(action);
        self.syncView();
    }

    fn syncView(self: *IngestResult) void {
        self.actions = self.sink.list.items;
        self.action_count = self.actions.len;
    }
};

pub const FatalFailure = struct {
    err: anyerror,
    alert: alerts.Alert,
};

pub const IngestWithAlertOutcome = union(enum) {
    ok: IngestResult,
    fatal: FatalFailure,
};

pub const EngineError = error{
    InvalidConfiguration,
    IncompleteHandshake,
    HandshakeTooLarge,
    UnsupportedRecordType,
    EarlyDataRejected,
    MissingReplayFilter,
    EarlyDataTicketExpired,
    EarlyDataTicketTooLarge,
    TruncationDetected,
    InvalidHelloMessage,
    InvalidSessionIdEcho,
    InvalidCertificateMessage,
    InvalidCertificateVerifyMessage,
    InvalidCertificateVerifySignature,
    InvalidFinishedMessage,
    InvalidEncryptedExtensionsMessage,
    MissingQuicTransportParameters,
    InvalidNewSessionTicketMessage,
    InvalidEarlyDataExtension,
    UnexpectedEarlyDataExtension,
    MissingRequiredClientHelloExtension,
    MissingSupportedVersionsExtension,
    MalformedSupportedVersionExtension,
    InvalidHrrSupportedVersion,
    InvalidServerNameExtension,
    InvalidAlpnExtension,
    NoApplicationProtocol,
    SelectedUnofferedAlpn,
    InvalidSupportedGroupsExtension,
    InvalidSignatureAlgorithmsExtension,
    MissingCertificateRequestSignatureAlgorithms,
    InvalidKeyShareExtension,
    InvalidKeyShareSelection,
    InvalidCookieExtension,
    InvalidPreSharedKeyExtension,
    SelectedInvalidPsk,
    SelectedUnofferedPsk,
    InvalidResumptionTicket,
    ResumptionTicketTooLarge,
    ResumptionTicketExpired,
    MissingRequiredServerHelloExtension,
    MissingRequiredHrrExtension,
    UnexpectedServerHelloExtension,
    UnexpectedHrrExtension,
    ConfiguredCipherSuiteMismatch,
    InvalidSupportedVersionExtension,
    InvalidCompressionMethod,
    MissingPskKeyExchangeModes,
    InvalidPskKeyExchangeModes,
    InvalidPreSharedKeyPlacement,
    InvalidPskBinder,
    InvalidPskBinderVector,
    InvalidPskBinderLength,
    PskBinderCountMismatch,
    DowngradeDetected,
    UnsupportedSignatureAlgorithm,
    NoCommonSignatureAlgorithm,
    LocalEncodingFailed,
    MissingServerCredentials,
    MissingKeyExchangeSecret,
    MissingPeerCertificate,
    PeerCertificateValidationFailed,
    CertificateEncodingInvalid,
    CertificateHostMismatch,
    CertificateExpired,
    CertificateUnknownIssuer,
    CertificateBadSignature,
    CertificateRevoked,
    CertificateStatusInvalid,
    MissingPeerValidationPolicy,
    InvalidQuicHandshakeLevel,
    UnexpectedQuicHandshakeMessage,
    /// RFC 9001 §4.1.3: a handshake message was split across encryption
    /// levels (the buffered part arrived at another level).
    HandshakeLevelMismatch,
    /// RFC 9001 §4.1.3: bytes at the same encryption level follow a
    /// key-changing handshake message (ClientHello, ServerHello, Finished).
    HandshakeTrailingBytes,
    ApplicationCipherNotReady,
    DecryptFailed,
    InvalidInnerContentType,
    SequenceOverflow,
} || record.ParseError || handshake.ParseError || handshake.KeyUpdateError || state.TransitionError || alerts.DecodeError || std.mem.Allocator.Error;

const ext_server_name: u16 = 0x0000;
const ext_supported_groups: u16 = 0x000a;
const ext_signature_algorithms: u16 = 0x000d;
const ext_alpn: u16 = 0x0010;
const ext_supported_versions: u16 = 0x002b;
const ext_cookie: u16 = 0x002c;
const ext_key_share: u16 = 0x0033;
const ext_early_data: u16 = 0x002a;
const ext_pre_shared_key: u16 = 0x0029;
const ext_psk_key_exchange_modes: u16 = 0x002d;
const ext_quic_transport_parameters: u16 = 0x0039;
const max_peer_chain_depth: usize = 8;
const resumption_ticket_payload_version: u8 = 1;
const resumption_ticket_protection_aad = "zigtls tls13 resumption ticket v1";

const Transcript = union(enum) {
    sha256: std.crypto.hash.sha2.Sha256,
    sha384: std.crypto.hash.sha2.Sha384,

    fn init(suite: keyschedule.CipherSuite) Transcript {
        return switch (suite) {
            .tls_aes_128_gcm_sha256, .tls_chacha20_poly1305_sha256 => .{ .sha256 = std.crypto.hash.sha2.Sha256.init(.{}) },
            .tls_aes_256_gcm_sha384 => .{ .sha384 = std.crypto.hash.sha2.Sha384.init(.{}) },
        };
    }

    fn update(self: *Transcript, bytes: []const u8) void {
        switch (self.*) {
            .sha256 => |*h| h.update(bytes),
            .sha384 => |*h| h.update(bytes),
        }
    }
};

pub const TrafficSecret = union(enum) {
    sha256: [32]u8,
    sha384: [48]u8,
};

fn zeroizeTrafficSecret(secret: *TrafficSecret) void {
    switch (secret.*) {
        inline else => |*bytes| std.crypto.secureZero(u8, bytes),
    }
}

pub const QuicTrafficSecret = struct {
    bytes: [48]u8 = [_]u8{0} ** 48,
    len: usize = 0,
};

pub const QuicSecretsSnapshot = struct {
    suite: keyschedule.CipherSuite,
    zero_rtt_read: ?QuicTrafficSecret = null,
    zero_rtt_write: ?QuicTrafficSecret = null,
    handshake_read: ?QuicTrafficSecret = null,
    handshake_write: ?QuicTrafficSecret = null,
    application_read: ?QuicTrafficSecret = null,
    application_write: ?QuicTrafficSecret = null,
};

pub const QuicEncryptionLevel = enum {
    initial,
    zero_rtt,
    handshake,
    application,
};

pub const QuicKeyEpoch = enum {
    handshake,
    application,
};

pub const OutboundQuicHandshake = struct {
    level: QuicEncryptionLevel,
    payload: []u8,

    pub fn deinit(self: *OutboundQuicHandshake, allocator: std.mem.Allocator) void {
        allocator.free(self.payload);
        self.* = undefined;
    }
};

pub const NewSessionTicketInfo = struct {
    suite: keyschedule.CipherSuite,
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket_nonce: []u8,
    ticket: []u8,
    resumption_secret: ?TrafficSecret = null,
    received_at_unix: i64 = 0,
    server_name: ?[]u8 = null,
    alpn_protocol: ?[]u8 = null,
    peer_raw_public_key: ?[32]u8 = null,
    local_raw_public_key: ?[32]u8 = null,
    quic_transport_parameters: ?[]u8 = null,
    quic_0rtt_allowed: bool = false,

    pub fn deinit(self: *NewSessionTicketInfo, allocator: std.mem.Allocator) void {
        // The resumption secret is a live PSK — scrub it before releasing the
        // ticket buffers (it otherwise survived Engine.deinit as heap residue).
        if (self.resumption_secret) |*secret| zeroizeTrafficSecret(secret);
        allocator.free(self.ticket_nonce);
        allocator.free(self.ticket);
        if (self.server_name) |name| allocator.free(name);
        if (self.alpn_protocol) |alpn| allocator.free(alpn);
        if (self.quic_transport_parameters) |tp| allocator.free(tp);
        self.* = undefined;
    }

    pub fn asResumptionTicket(self: *const NewSessionTicketInfo) ?ResumptionTicket {
        const secret = self.resumption_secret orelse return null;
        return .{
            .suite = self.suite,
            .ticket_lifetime = self.ticket_lifetime,
            .ticket_age_add = self.ticket_age_add,
            .ticket_nonce = self.ticket_nonce,
            .ticket = self.ticket,
            .resumption_secret = secret,
            .received_at_unix = self.received_at_unix,
            .server_name = self.server_name,
            .alpn_protocol = self.alpn_protocol,
            .peer_raw_public_key = self.peer_raw_public_key,
            .local_raw_public_key = self.local_raw_public_key,
            .quic_transport_parameters = if (self.quic_0rtt_allowed) self.quic_transport_parameters else null,
            .quic_0rtt_allowed = self.quic_0rtt_allowed,
        };
    }
};

pub const QuicClientHelloOptions = struct {
    server_name: ?[]const u8 = null,
    alpn_protocol: ?[]const u8 = null,
    /// Full ClientHello ALPN offer list (primary first). When nonempty, this
    /// is encoded instead of the singular `alpn_protocol`.
    alpn_protocols: []const []const u8 = &.{},
    /// When false, `server_name` is still the local pin/cache key but the
    /// ClientHello omits the SNI extension (iroh `enable_sni = false`).
    enable_sni: bool = true,
};

const ResolvedResumptionTicket = struct {
    ticket: ResumptionTicket,
    unprotected: ?ticket_keys.UnprotectedTicket = null,

    fn deinit(self: *ResolvedResumptionTicket, allocator: std.mem.Allocator) void {
        // The decoded ticket carries its own copy of the PSK — scrub it (the
        // unprotected buffer is already zeroized by UnprotectedTicket.deinit).
        zeroizeTrafficSecret(&self.ticket.resumption_secret);
        if (self.unprotected) |*unprotected| unprotected.deinit(allocator);
        self.* = undefined;
    }
};

pub const Engine = struct {
    allocator: std.mem.Allocator,
    config: Config,
    machine: state.Machine,
    transcript: Transcript,
    early_secret: ?TrafficSecret = null,
    handshake_read_secret: ?TrafficSecret = null,
    handshake_write_secret: ?TrafficSecret = null,
    key_exchange_secret: ?[32]u8 = null,
    client_x25519_secret_key: ?[32]u8 = null,
    client_p256_secret_key: ?[32]u8 = null,
    negotiated_alpn: [255]u8 = [_]u8{0} ** 255,
    negotiated_alpn_len: usize = 0,
    peer_leaf_certificate_der: ?[]u8 = null,
    peer_raw_public_key_candidate: ?[32]u8 = null,
    peer_raw_public_key: ?[32]u8 = null,
    negotiated_server_raw_public_key: bool = false,
    negotiated_client_raw_public_key: bool = false,
    saw_peer_certificate: bool = false,
    certificate_request_signature_algorithms_offer: ?[]u8 = null,
    master_secret: ?TrafficSecret = null,
    exporter_master_secret: ?TrafficSecret = null,
    latest_secret: ?TrafficSecret = null,
    early_data_idempotent: bool = false,
    early_data_within_window: bool = true,
    /// Seam-sec OBS-3: ticket body is not retained after beginEarlyData.
    /// Only the offer/idempotency flags matter for CH/EE policy; storing the
    /// raw ticket bytes was write-only dead state (SEC-7 leftover).
    early_data_ticket_armed: bool = false,
    /// Client: the (PSK-resumption) ClientHello carried the `early_data`
    /// extension (RFC 8446 §4.2.10). Reset per ClientHello build, so a
    /// HelloRetryRequest rebuild that must drop 0-RTT reads false.
    early_data_offered: bool = false,
    /// Client: the server's EncryptedExtensions accepted our early data.
    /// Server: the ClientHello offer was accepted at CH time (PSK selected,
    /// early data enabled, replay-filter-fresh ticket). Drives the EE
    /// extension and whether the QUIC layer installs early keys at all.
    early_data_accepted: bool = false,
    selected_resumption_psk: ?TrafficSecret = null,
    selected_resumption_identity: ?u16 = null,
    /// Server: whether the selected ticket was issued for 0-RTT.
    selected_resumption_0rtt_allowed: bool = false,
    /// Server: when the selected ticket was issued (the reference for the
    /// early-data age window).
    selected_resumption_received_at_unix: i64 = 0,
    offered_resumption: bool = false,
    resumed: bool = false,
    resumption_master_secret: ?TrafficSecret = null,
    early_read_secret: ?TrafficSecret = null,
    early_write_secret: ?TrafficSecret = null,
    client_hello_hash: [48]u8 = [_]u8{0} ** 48,
    client_hello_hash_len: usize = 0,
    new_session_ticket_bytes: usize = 0,
    auto_new_session_ticket_queued: bool = false,
    saw_close_notify: bool = false,
    metrics: Metrics = .{},
    outbound_records: std.ArrayList([]u8),
    outbound_quic_handshakes: std.ArrayList(OutboundQuicHandshake),
    new_session_tickets: std.ArrayList(NewSessionTicketInfo),
    /// RFC 9000 §7.5 / RFC 8446: CRYPTO frames may split a TLS handshake
    /// message across packets (and across feeds of this function). A trailing
    /// partial message is buffered here and prepended to the next feed instead
    /// of erroring, so the reassembled stream parses message-aligned.
    pending_handshake: std.ArrayList(u8),
    /// QUIC encryption level at which the bytes in `pending_handshake`
    /// arrived. A partial message may only be completed at the same level
    /// (RFC 9001 §4.1.3: a handshake message must not span levels).
    pending_handshake_level: ?QuicEncryptionLevel = null,
    peer_quic_transport_parameters: ?[]u8 = null,
    app_read_secret: ?TrafficSecret = null,
    app_write_secret: ?TrafficSecret = null,
    hs_read_key: [32]u8 = [_]u8{0} ** 32,
    hs_write_key: [32]u8 = [_]u8{0} ** 32,
    hs_read_iv: [12]u8 = [_]u8{0} ** 12,
    hs_write_iv: [12]u8 = [_]u8{0} ** 12,
    hs_key_len: usize = 0,
    hs_tag_len: usize = 16,
    hs_read_seq: u64 = 0,
    hs_write_seq: u64 = 0,
    app_read_key: [32]u8 = [_]u8{0} ** 32,
    app_write_key: [32]u8 = [_]u8{0} ** 32,
    app_read_iv: [12]u8 = [_]u8{0} ** 12,
    app_write_iv: [12]u8 = [_]u8{0} ** 12,
    app_key_len: usize = 0,
    app_tag_len: usize = 16,
    app_read_seq: u64 = 0,
    app_write_seq: u64 = 0,
    app_data_scratch: [record.max_plaintext]u8 = [_]u8{0} ** record.max_plaintext,
    pending_quic_handshake_key_ready: bool = false,
    pending_quic_application_key_ready: bool = false,
    observed_quic_handshake_key_ready: bool = false,
    observed_quic_application_key_ready: bool = false,
    pending_quic_hello_retry_request: bool = false,
    outbound_client_hello_count: u8 = 0,
    client_finished_queued: bool = false,
    expected_alpn: [255]u8 = [_]u8{0} ** 255,
    expected_alpn_len: usize = 0,
    /// Client: the ALPNs we offered in ClientHello. The server's EncryptedExtensions
    /// selection must be one of these. Unused on the server.
    offered_alpns: [8][255]u8 = undefined,
    offered_alpn_lens: [8]usize = .{0} ** 8,
    offered_alpn_count: usize = 0,
    runtime_expected_server_name: ?[]u8 = null,
    peer_server_name: ?[]u8 = null,

    /// Unchecked constructor — does NOT call `validateConfig`. Prefer
    /// `initChecked` for any production / product path (the adapter does).
    /// Oversized `max_ticket_age_sec` and other invalid configs will surface
    /// later as panics (`@intCast`) or soft failures; use `initChecked` to
    /// fail closed at construction.
    pub fn init(allocator: std.mem.Allocator, config: Config) Engine {
        var machine = state.Machine.init(config.role);
        // The machine refuses a certless server Finished on its own (see
        // `Machine.server_certificate_required`); the Finished validation in
        // `validateHandshakeBody` refuses it again from `saw_peer_certificate`.
        machine.server_certificate_required = config.role == .client and config.peer_validation.requiresPeerCertificate();
        return .{
            .allocator = allocator,
            .config = config,
            .machine = machine,
            .transcript = Transcript.init(config.suite),
            .outbound_records = .empty,
            .outbound_quic_handshakes = .empty,
            .new_session_tickets = .empty,
            .pending_handshake = .empty,
        };
    }

    pub fn initChecked(allocator: std.mem.Allocator, config: Config) InitError!Engine {
        try validateConfig(config);
        return init(allocator, config);
    }

    pub fn deinit(self: *Engine) void {
        self.zeroizeLatestSecret();
        self.zeroizeStagedSecrets();
        // The config is stored BY VALUE, so its resumption ticket's PSK is
        // Engine-owned residue — wipe it with the staged secrets (SEC-6).
        if (self.config.resumption_ticket) |*ticket| zeroizeTrafficSecret(&ticket.resumption_secret);
        self.zeroizeKeyExchangeSecret();
        self.zeroizeClientEphemeralState();
        self.clearPeerLeafCertificate();
        self.clearCertificateRequestSignatureAlgorithmsOffer();
        self.clearEarlyDataTicket();
        self.zeroizeHandshakeTrafficState();
        self.zeroizeApplicationTrafficState();
        // Decrypted application plaintext lives in the inline scratch; scrub
        // the whole buffer so no plaintext survives engine teardown.
        std.crypto.secureZero(u8, self.app_data_scratch[0..]);
        self.clearPeerQuicTransportParameters();
        self.clearRuntimeExpectedServerName();
        self.clearPeerServerName();
        self.clearNewSessionTickets();
        while (self.outbound_records.items.len > 0) {
            const rec = self.outbound_records.orderedRemove(0);
            self.allocator.free(rec);
        }
        self.outbound_records.deinit(self.allocator);
        while (self.outbound_quic_handshakes.items.len > 0) {
            var frame = self.outbound_quic_handshakes.orderedRemove(0);
            frame.deinit(self.allocator);
        }
        self.outbound_quic_handshakes.deinit(self.allocator);
        self.pending_handshake.deinit(self.allocator);
    }

    pub fn popOutboundRecord(self: *Engine) ?[]u8 {
        if (self.outbound_records.items.len == 0) return null;
        return self.outbound_records.orderedRemove(0);
    }

    pub fn popOutboundQuicHandshake(self: *Engine) ?OutboundQuicHandshake {
        if (self.outbound_quic_handshakes.items.len == 0) return null;
        return self.outbound_quic_handshakes.orderedRemove(0);
    }

    pub fn queueQuicNewSessionTicket(self: *Engine, ticket_lifetime: u32) EngineError!void {
        if (!self.config.quic_mode or self.config.role != .server or self.machine.state != .connected) return error.IllegalTransition;
        if (ticket_lifetime == 0) return error.InvalidResumptionTicket;
        const manager = self.config.ticket_key_manager orelse return error.InvalidResumptionTicket;
        const resumption_master = self.resumption_master_secret orelse return error.MissingKeyExchangeSecret;
        const now = self.nowUnix();
        if (now < 0) return error.InvalidResumptionTicket;

        var ticket_nonce: [8]u8 = undefined;
        self.io().random(&ticket_nonce);
        var age_add_bytes: [4]u8 = undefined;
        self.io().random(&age_add_bytes);
        const ticket_age_add = std.mem.readInt(u32, &age_add_bytes, .big);
        var resumption_secret = try deriveResumptionPsk(self.config.suite, resumption_master, &ticket_nonce);
        // Transient PSK copies (this local + the payload_ticket copy below)
        // are scrubbed on every path out of the function.
        defer zeroizeTrafficSecret(&resumption_secret);
        var payload_ticket = ResumptionTicket{
            .suite = self.config.suite,
            .ticket_lifetime = ticket_lifetime,
            .ticket_age_add = ticket_age_add,
            .ticket_nonce = &ticket_nonce,
            .ticket = "",
            .resumption_secret = resumption_secret,
            .received_at_unix = now,
            .server_name = self.peer_server_name,
            .alpn_protocol = self.expectedAlpnSlice(),
            .peer_raw_public_key = self.peer_raw_public_key,
            .quic_transport_parameters = if (self.config.early_data.enabled) self.peer_quic_transport_parameters else null,
            .quic_0rtt_allowed = self.config.early_data.enabled,
        };
        defer zeroizeTrafficSecret(&payload_ticket.resumption_secret);
        const payload = try encodeResumptionTicketPayload(self.allocator, payload_ticket);
        defer {
            std.crypto.secureZero(u8, payload);
            self.allocator.free(payload);
        }
        const protected_ticket = manager.protect(
            self.io(),
            self.allocator,
            now,
            payload,
            resumption_ticket_protection_aad,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidResumptionTicket,
        };
        defer {
            std.crypto.secureZero(u8, protected_ticket);
            self.allocator.free(protected_ticket);
        }

        const body = try encodeNewSessionTicketBody(
            self.allocator,
            ticket_lifetime,
            ticket_age_add,
            &ticket_nonce,
            protected_ticket,
            self.config.early_data.enabled,
        );
        defer self.allocator.free(body);
        try self.enqueueOutboundQuicHandshake(.new_session_ticket, body);
    }

    pub fn popNewSessionTicket(self: *Engine) ?NewSessionTicketInfo {
        if (self.new_session_tickets.items.len == 0) return null;
        const ticket = self.new_session_tickets.orderedRemove(0);
        self.new_session_ticket_bytes -|= storedNewSessionTicketBytes(ticket);
        return ticket;
    }

    pub fn queueQuicClientFinished(self: *Engine) EngineError!void {
        if (!self.config.quic_mode or self.config.role != .client or self.machine.state != .connected) return error.IllegalTransition;
        if (self.client_finished_queued) return;
        if (self.negotiated_client_raw_public_key) {
            const credentials = self.config.server_credentials orelse return error.MissingServerCredentials;
            const certificate = try self.buildCertificateBody(credentials);
            try self.enqueueEncryptedHandshakeRecordOwned(.certificate, certificate);
            const certificate_verify = try self.buildCertificateVerifyBody(credentials);
            try self.enqueueEncryptedHandshakeRecordOwned(.certificate_verify, certificate_verify);
        }
        const finished = try self.buildFinishedBody();
        try self.enqueueEncryptedHandshakeRecordOwned(.finished, finished);
        self.client_finished_queued = true;
        try self.deriveResumptionMasterSecret();
    }

    pub fn beginQuicClientHandshake(
        self: *Engine,
        options: QuicClientHelloOptions,
    ) EngineError!void {
        try self.assertClientQuicClientHelloEmissionAllowed();
        try self.prepareClientQuicBootstrapPolicy(options);
        try self.setOfferedAlpnsFromOptions(options);
        try self.setExpectedAlpn(self.firstOfferedAlpn() orelse options.alpn_protocol);

        const selected_group = if (groupAllowedByPolicy(self.config.group_policy, named_group_secp256r1))
            named_group_secp256r1
        else
            named_group_x25519;
        var public_storage: [p256_ecdh.public_key_length]u8 = undefined;
        const client_pub: []const u8 = if (selected_group == named_group_secp256r1) blk: {
            const kp = p256_ecdh.KeyPair.generate(self.io());
            self.zeroizeClientEphemeralState();
            self.client_p256_secret_key = kp.secret_key;
            public_storage = kp.public_key;
            break :blk public_storage[0..];
        } else blk: {
            const public = try self.ensureClientX25519PublicKey();
            @memcpy(public_storage[0..public.len], &public);
            break :blk public_storage[0..public.len];
        };
        const body = try self.buildClientHelloBody(options, selected_group, client_pub);
        defer self.allocator.free(body);

        const payload = blk: {
            const p = try buildHandshakePayload(self.allocator, .client_hello, body);
            errdefer self.allocator.free(p);
            self.outbound_quic_handshakes.append(self.allocator, .{
                .level = .initial,
                .payload = p,
            }) catch |err| return err;
            break :blk p;
        };
        errdefer {
            var queued = self.outbound_quic_handshakes.orderedRemove(self.outbound_quic_handshakes.items.len - 1);
            queued.deinit(self.allocator);
        }

        try self.noteOutboundQuicHandshake(payload);
        self.captureClientHelloHash();
        self.deriveEarlyTrafficSecret();
    }

    pub fn beginEarlyData(self: *Engine, ticket: []const u8, idempotent: bool) !void {
        if (ticket.len > self.config.early_data.max_ticket_len) return error.EarlyDataTicketTooLarge;
        // Ticket bytes are not retained: replay protection is owned by
        // ReplayFilter at CH accept time, not by a write-only Engine copy.
        self.clearEarlyDataTicket();
        self.early_data_ticket_armed = true;
        self.early_data_idempotent = idempotent;
        self.early_data_within_window = true;
    }

    pub fn beginEarlyDataWithTimes(
        self: *Engine,
        ticket: []const u8,
        idempotent: bool,
        issued_at_sec: i64,
        now_sec: i64,
    ) !void {
        if (issued_at_sec > now_sec) return error.EarlyDataTicketExpired;
        const age = @as(u64, @intCast(now_sec - issued_at_sec));
        if (age > self.config.early_data.max_ticket_age_sec) return error.EarlyDataTicketExpired;
        try self.beginEarlyData(ticket, idempotent);
    }

    pub fn onTransportEof(self: *Engine) EngineError!void {
        if (!self.saw_close_notify) {
            self.metrics.truncation_events += 1;
            return error.TruncationDetected;
        }
        self.machine.markClosed();
    }

    pub fn snapshotMetrics(self: Engine) Metrics {
        return self.metrics;
    }

    /// Whether this handshake is (or was) a resumption path.
    ///
    /// **Contract — mid-handshake polling is tentative.** `resumed` is set
    /// when the ClientHello/EE path installs a PSK (before the peer's Finished
    /// verifies). There is no unauthenticated application path today (the
    /// binder is verified before `resumed = true`), but a future consumer that
    /// gates a *security decision* on `wasResumed()` mid-handshake must wait
    /// until the handshake is complete. See also `shared/tls_contract.zig`.
    pub fn wasResumed(self: *const Engine) bool {
        return self.resumed;
    }

    /// Client: the last ClientHello carried the early_data extension.
    pub fn earlyDataOffered(self: *const Engine) bool {
        return self.early_data_offered;
    }

    /// Client: the server accepted our 0-RTT offer (EncryptedExtensions).
    /// Server: we accepted the client's offer at ClientHello time. False on
    /// both roles until that verdict exists, so a QUIC layer polling before the
    /// flight landed never installs early keys off a stale/absent secret.
    pub fn earlyDataAccepted(self: *const Engine) bool {
        return self.early_data_accepted;
    }

    /// The resumption ticket's remembered QUIC transport parameters, when the
    /// ticket permits 0-RTT (RFC 9001 §4.6: the client restores remembered TPs
    /// for its 0-RTT flight). Null for a non-0-RTT ticket or no ticket.
    pub fn resumptionQuicTransportParameters(self: *const Engine) ?[]const u8 {
        const ticket = self.config.resumption_ticket orelse return null;
        if (!ticket.quic_0rtt_allowed) return null;
        return ticket.quic_transport_parameters;
    }

    pub fn snapshotQuicSecrets(self: *const Engine) QuicSecretsSnapshot {
        return .{
            .suite = self.config.suite,
            .zero_rtt_read = snapshotQuicSecret(self.early_read_secret),
            .zero_rtt_write = snapshotQuicSecret(self.early_write_secret),
            .handshake_read = snapshotQuicSecret(self.handshake_read_secret),
            .handshake_write = snapshotQuicSecret(self.handshake_write_secret),
            .application_read = snapshotQuicSecret(self.app_read_secret),
            .application_write = snapshotQuicSecret(self.app_write_secret),
        };
    }

    pub fn exportSecret(self: *const Engine, label: []const u8, context_value: []const u8, out: []u8) EngineError!void {
        // RFC 5869 §2.3: HKDF-Expand output is at most 255 * HashLen.
        if (label.len + "tls13 ".len > 255 or out.len > 255 * keyschedule.digestLen(self.config.suite)) {
            return error.InvalidConfiguration;
        }
        const exporter_master = self.exporter_master_secret orelse return error.IncompleteHandshake;
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const master = switch (exporter_master) {
                    .sha256 => |value| value,
                    .sha384 => unreachable,
                };
                const derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, master, label, &emptyTranscriptHashSha256());
                var context_hash: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(context_value, &context_hash, .{});
                keyschedule.deriveLabelInto(.tls_aes_128_gcm_sha256, derived, "exporter", &context_hash, out);
            },
            .tls_chacha20_poly1305_sha256 => {
                const master = switch (exporter_master) {
                    .sha256 => |value| value,
                    .sha384 => unreachable,
                };
                const derived = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, master, label, &emptyTranscriptHashSha256());
                var context_hash: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash(context_value, &context_hash, .{});
                keyschedule.deriveLabelInto(.tls_chacha20_poly1305_sha256, derived, "exporter", &context_hash, out);
            },
            .tls_aes_256_gcm_sha384 => {
                const master = switch (exporter_master) {
                    .sha256 => unreachable,
                    .sha384 => |value| value,
                };
                const derived = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, master, label, &emptyTranscriptHashSha384());
                var context_hash: [48]u8 = undefined;
                std.crypto.hash.sha2.Sha384.hash(context_value, &context_hash, .{});
                keyschedule.deriveLabelInto(.tls_aes_256_gcm_sha384, derived, "exporter", &context_hash, out);
            },
        }
    }

    pub fn peerQuicTransportParameters(self: *const Engine) ?[]const u8 {
        return self.peer_quic_transport_parameters;
    }

    /// The peer's Ed25519 raw public key, once the handshake has a claim to
    /// one. On a full handshake that is after CertificateVerify succeeds.
    ///
    /// On a RESUMED handshake it is earlier, and weaker until the handshake
    /// completes. A client publishes the key carried by its own ticket as soon
    /// as the ServerHello selects the PSK (`requireServerHelloExtensions`),
    /// before the server's Finished has shown that the server holds that PSK;
    /// any responder can echo the selection. Until the machine is `connected`
    /// a client must treat the value as an echo of its own ticket, not as
    /// proof of who answered. A server publishes the ticket's key once it has
    /// verified the PSK binder in the ClientHello, which is what lets it read
    /// the key before its handshake completes (0-RTT accept).
    pub fn peerRawPublicKey(self: *const Engine) ?[32]u8 {
        return self.peer_raw_public_key;
    }

    pub fn noteOutboundQuicHandshake(self: *Engine, payload: []const u8) EngineError!void {
        try self.assertClientQuicClientHelloEmissionAllowed();
        try self.ensureClientPeerValidationPolicy(self.effectiveExpectedServerName());

        var cursor = payload;
        while (cursor.len > 0) {
            const frame = try handshake.parseOne(cursor);
            if (frame.header.handshake_type != .client_hello) return error.InvalidQuicHandshakeLevel;
            try self.syncExpectedAlpnFromClientHello(frame.body);
            const frame_len = 4 + @as(usize, @intCast(frame.header.length));
            self.transcript.update(cursor[0..frame_len]);
            self.metrics.handshake_messages += 1;
            cursor = frame.rest;
        }
        self.noteClientHelloEmission();
    }

    /// Caller-provided-sink form (preferred: the adapter owns the allocator).
    /// Returns the number of input bytes accounted. Actions pushed by a call
    /// that fails are unwound from `sink` before the error returns.
    pub fn ingestQuicHandshakeInto(
        self: *Engine,
        level: QuicEncryptionLevel,
        payload: []const u8,
        sink: *ActionSink,
    ) EngineError!usize {
        if (!self.config.quic_mode) return error.IllegalTransition;
        // RFC 9001 §4.1.3: 0-RTT is not a handshake-message level here; refuse
        // before anything is buffered.
        if (level == .zero_rtt) return error.InvalidQuicHandshakeLevel;
        const start_len = sink.list.items.len;
        errdefer sink.unwindTo(start_len);
        try self.ingestHandshakePayload(payload, sink, level);
        try self.appendPendingQuicKeyReadyActions(sink);
        return payload.len;
    }

    /// By-value compatibility wrapper: owns its action storage; caller must
    /// call `deinit`.
    pub fn ingestQuicHandshake(
        self: *Engine,
        level: QuicEncryptionLevel,
        payload: []const u8,
    ) EngineError!IngestResult {
        var result = IngestResult.init(self.allocator, payload.len);
        errdefer result.deinit();
        result.consumed = try self.ingestQuicHandshakeInto(level, payload, &result.sink);
        result.syncView();
        return result;
    }

    pub fn setClientX25519SecretKey(self: *Engine, secret_key: [32]u8) EngineError!void {
        if (self.config.role != .client) return error.IllegalTransition;
        self.zeroizeClientEphemeralState();
        self.client_x25519_secret_key = secret_key;
    }

    pub fn generateClientX25519KeyShare(self: *Engine) EngineError![32]u8 {
        if (self.config.role != .client) return error.IllegalTransition;
        self.zeroizeClientEphemeralState();
        const kp = std.crypto.dh.X25519.KeyPair.generate(self.io());
        self.client_x25519_secret_key = kp.secret_key;
        return kp.public_key;
    }

    /// Caller-provided-sink form (preferred). Returns the accounted record
    /// length (`5 + payload.len`); actions pushed by a failing call are
    /// unwound from `sink` before the error returns.
    pub fn ingestRecordInto(self: *Engine, record_bytes: []const u8, sink: *ActionSink) EngineError!usize {
        const start_len = sink.list.items.len;
        errdefer sink.unwindTo(start_len);
        const parsed = try record.parseRecord(record_bytes);

        switch (parsed.header.content_type) {
            .handshake => {
                try self.ingestHandshakePayload(parsed.payload, sink, null);
            },
            .change_cipher_spec => {
                if (!isIgnorableTls13ChangeCipherSpec(parsed.payload)) return error.UnsupportedRecordType;
            },
            .alert => {
                const alert = try alerts.Alert.decode(parsed.payload);
                self.metrics.alerts_received += 1;
                try sink.append(.{ .received_alert = alert });
                if (alert.description == .close_notify) {
                    self.saw_close_notify = true;
                    self.machine.markClosed();
                } else {
                    self.machine.markClosing();
                }
                try sink.append(.{ .state_changed = self.machine.state });
            },
            .application_data => {
                if (self.machine.state == .connected) {
                    try self.decryptConnectedApplicationData(parsed.header, parsed.payload, sink);
                } else {
                    if (self.hs_key_len != 0) {
                        try self.decryptHandshakeApplicationData(parsed.header, parsed.payload, sink);
                    } else {
                        if (self.config.role != .server) return error.EarlyDataRejected;
                        if (!self.config.early_data.enabled) return error.EarlyDataRejected;
                        if (!self.early_data_idempotent) return error.EarlyDataRejected;
                        if (!self.early_data_within_window) return error.EarlyDataTicketExpired;
                        // TCP-record-mode early data is NOT IMPLEMENTED. The only
                        // authenticated 0-RTT path this engine supports is QUIC's
                        // (the early traffic secret decrypts CRYPTO frames after
                        // a verified PSK binder — decideQuicEarlyDataAcceptance).
                        // A pre-handshake application_data record carries
                        // ciphertext that has been neither decrypted nor bound
                        // to any ClientHello — it must NEVER be delivered
                        // upstream as plaintext application data.
                        // RFC 8446 §4.2.10 rejection semantics: skip the record.
                        //
                        // SEC-7: the replay filter is deliberately NOT mutated
                        // on this path — nothing here was authenticated or
                        // delivered, so the ticket must stay admissible for a
                        // later GENUINE use. A strike recorded for dropped
                        // unauthenticated data would reject that valid use as a
                        // replay (availability poisoning). The only filter
                        // strike is the authenticated QUIC CH-time admission in
                        // decideQuicEarlyDataAcceptance.
                    }
                }
            },
            else => return error.InvalidContentType,
        }

        try self.appendPendingQuicKeyReadyActions(sink);
        return 5 + parsed.payload.len;
    }

    /// By-value compatibility wrapper: owns its action storage; caller must
    /// call `deinit`.
    pub fn ingestRecord(self: *Engine, record_bytes: []const u8) EngineError!IngestResult {
        var result = IngestResult.init(self.allocator, 0);
        errdefer result.deinit();
        result.consumed = try self.ingestRecordInto(record_bytes, &result.sink);
        result.syncView();
        return result;
    }

    pub fn ingestRecordWithAlertIntent(self: *Engine, record_bytes: []const u8) IngestWithAlertOutcome {
        const result = self.ingestRecord(record_bytes) catch |err| {
            self.machine.markClosing();
            return .{
                .fatal = .{
                    .err = err,
                    .alert = classifyErrorAlert(err),
                },
            };
        };
        return .{ .ok = result };
    }

    pub fn buildAlertRecord(alert: alerts.Alert) [7]u8 {
        const payload = alert.encode();
        const header = record.Header{
            .content_type = .alert,
            .legacy_version = record.tls_legacy_record_version,
            .length = payload.len,
        };

        var frame: [7]u8 = undefined;
        const encoded = header.encode();
        @memcpy(frame[0..5], &encoded);
        @memcpy(frame[5..7], &payload);
        return frame;
    }

    pub fn buildKeyUpdateRecord(request: handshake.KeyUpdateRequest) [10]u8 {
        var frame: [10]u8 = undefined;
        frame[0] = @intFromEnum(record.ContentType.handshake);
        frame[1] = 0x03;
        frame[2] = 0x03;
        std.mem.writeInt(u16, frame[3..5], 5, .big);
        frame[5] = @intFromEnum(state.HandshakeType.key_update);
        const len = handshake.writeU24(1);
        @memcpy(frame[6..9], &len);
        frame[9] = @intFromEnum(request);
        return frame;
    }

    pub fn buildProtectedKeyUpdateRecord(
        self: *Engine,
        allocator: std.mem.Allocator,
        request: handshake.KeyUpdateRequest,
    ) (EngineError || std.mem.Allocator.Error)![]u8 {
        try self.ensureApplicationTrafficReady();

        const hs_payload_len: usize = 5;
        const inner_len = hs_payload_len + 1;
        if (inner_len > record.max_plaintext) return error.RecordOverflow;
        const rec_len = 5 + inner_len + self.app_tag_len;

        var frame = try allocator.alloc(u8, rec_len);
        errdefer allocator.free(frame);

        frame[0] = @intFromEnum(record.ContentType.application_data);
        std.mem.writeInt(u16, frame[1..3], record.tls_legacy_record_version, .big);
        std.mem.writeInt(u16, frame[3..5], @as(u16, @intCast(inner_len + self.app_tag_len)), .big);

        var clear: [record.max_plaintext]u8 = undefined;
        clear[0] = @intFromEnum(state.HandshakeType.key_update);
        const len = handshake.writeU24(1);
        @memcpy(clear[1..4], &len);
        clear[4] = @intFromEnum(request);
        clear[5] = @intFromEnum(record.ContentType.handshake);

        const nonce = buildTls13Nonce(self.app_write_iv, self.app_write_seq);
        var tag: [16]u8 = undefined;
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const key = self.app_write_key[0..16].*;
                std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(frame[5 .. 5 + inner_len], &tag, clear[0..inner_len], frame[0..5], nonce, key);
            },
            .tls_aes_256_gcm_sha384 => {
                const key = self.app_write_key[0..32].*;
                std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(frame[5 .. 5 + inner_len], &tag, clear[0..inner_len], frame[0..5], nonce, key);
            },
            .tls_chacha20_poly1305_sha256 => {
                const key = self.app_write_key[0..32].*;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(frame[5 .. 5 + inner_len], &tag, clear[0..inner_len], frame[0..5], nonce, key);
            },
        }
        @memcpy(frame[5 + inner_len ..], &tag);
        self.app_write_seq = std.math.add(u64, self.app_write_seq, 1) catch return error.SequenceOverflow;
        return frame;
    }

    pub fn onKeyUpdateRecordQueued(self: *Engine) void {
        self.ratchetWriteTrafficSecret();
    }

    pub fn buildApplicationDataRecord(
        self: *Engine,
        allocator: std.mem.Allocator,
        plaintext: []const u8,
    ) (EngineError || std.mem.Allocator.Error)![]u8 {
        if (plaintext.len == 0) return allocator.alloc(u8, 0);
        if (plaintext.len + 1 > record.max_plaintext) return error.RecordOverflow;
        try self.ensureApplicationTrafficReady();

        const inner_len = plaintext.len + 1;
        const rec_len = 5 + inner_len + self.app_tag_len;
        var frame = try allocator.alloc(u8, rec_len);
        errdefer allocator.free(frame);

        frame[0] = @intFromEnum(record.ContentType.application_data);
        std.mem.writeInt(u16, frame[1..3], record.tls_legacy_record_version, .big);
        std.mem.writeInt(u16, frame[3..5], @as(u16, @intCast(inner_len + self.app_tag_len)), .big);

        var clear: [record.max_plaintext]u8 = undefined;
        @memcpy(clear[0..plaintext.len], plaintext);
        clear[plaintext.len] = @intFromEnum(record.ContentType.application_data);
        const nonce = buildTls13Nonce(self.app_write_iv, self.app_write_seq);
        var tag: [16]u8 = undefined;

        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const key = self.app_write_key[0..16].*;
                std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(frame[5 .. 5 + inner_len], &tag, clear[0..inner_len], frame[0..5], nonce, key);
            },
            .tls_aes_256_gcm_sha384 => {
                const key = self.app_write_key[0..32].*;
                std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(frame[5 .. 5 + inner_len], &tag, clear[0..inner_len], frame[0..5], nonce, key);
            },
            .tls_chacha20_poly1305_sha256 => {
                const key = self.app_write_key[0..32].*;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(frame[5 .. 5 + inner_len], &tag, clear[0..inner_len], frame[0..5], nonce, key);
            },
        }
        @memcpy(frame[5 + inner_len ..], &tag);
        self.app_write_seq = std.math.add(u64, self.app_write_seq, 1) catch return error.SequenceOverflow;
        return frame;
    }

    /// Append bytes to the trailing-partial-message buffer, refusing to grow
    /// it past the configured reassembly cap. On overflow the buffer is freed
    /// (not merely cleared) so an over-cap allocation is never retained.
    fn appendPendingBounded(self: *Engine, bytes: []const u8) EngineError!void {
        if (self.pending_handshake.items.len + bytes.len > self.config.pending_handshake_max) {
            self.pending_handshake.clearAndFree(self.allocator);
            return error.HandshakeTooLarge;
        }
        try self.pending_handshake.appendSlice(self.allocator, bytes);
    }

    /// Parse and process one complete handshake message (header + body).
    fn processHandshakeFrame(
        self: *Engine,
        frame_bytes: []const u8,
        header: handshake.Header,
        body: []const u8,
        sink: *ActionSink,
        quic_level: ?QuicEncryptionLevel,
    ) EngineError!void {
        if (quic_level) |level| {
            try validateQuicHandshakeTypeForEngine(self, level, header.handshake_type);
        }

        const prev_state = self.machine.state;
        const event = handshake.classifyEvent(.{ .header = header, .body = body, .rest = &.{} });
        var next_machine = self.machine;

        try next_machine.onEvent(event);

        try self.validateHandshakeBody(header.handshake_type, body);
        // ServerHello validation just decided whether our PSK was selected
        // (and, when a peer certificate is required, that its ticket
        // carried the authenticated key). The machine needs that verdict to
        // judge a Finished that arrives with no Certificate.
        if (self.config.role == .client and event == .server_hello) next_machine.psk_accepted = self.resumed;
        // A server that accepted the PSK must refuse a client Certificate or
        // CertificateVerify (RFC 8446 §2.2): the PSK already authenticated
        // the client, so the machine needs the same verdict.
        if (self.config.role == .server and event == .client_hello) next_machine.psk_accepted = self.resumed;
        self.machine = next_machine;
        self.transcript.update(frame_bytes);
        self.metrics.handshake_messages += 1;

        try sink.append(.{ .handshake = header.handshake_type });

        if (event == .hello_retry_request) {
            if (self.config.quic_mode and self.config.role == .client) {
                self.pending_quic_hello_retry_request = true;
                // RFC 8446 §4.2.10: a HelloRetryRequest means the server
                // will not process the first flight's early data — the
                // retry ClientHello MUST NOT offer 0-RTT and the already
                // derived early write secret is dead (the transcript
                // changed). Kill it so the QUIC layer can't encrypt with it.
                self.zeroizeSecretSlot(&self.early_write_secret);
                self.early_data_offered = false;
                self.early_data_accepted = false;
            }
            try sink.append(.{ .hello_retry_request = {} });
        }

        if (self.config.role == .client and
            event == .server_hello and
            self.machine.state == .wait_encrypted_extensions)
        {
            try self.derivePreApplicationKeyScheduleStages();
        }

        if (self.config.role == .server and header.handshake_type == .client_hello and prev_state == .start) {
            self.captureClientHelloHash();
            // The 0-RTT accept/reject decision must land BEFORE this flight
            // is built: the EncryptedExtensions in it announces it
            // (decideQuicEarlyDataAcceptance gates deriveEarlyTrafficSecret
            // below, so an unaccepted offer never yields early read keys).
            try self.decideQuicEarlyDataAcceptance(body);
            self.deriveEarlyTrafficSecret();
            const queued = try self.queueServerHandshakeFlight(body);

            if (queued > 0) {
                try sink.append(.{ .send_handshake_flight = queued });
            }
        }

        if (header.handshake_type == .key_update) {
            self.metrics.keyupdate_messages += 1;
            const req = try handshake.parseKeyUpdateRequest(body);
            self.ratchetReadTrafficSecret();
            self.ratchetLatestTrafficSecret();

            try sink.append(.{ .key_update = req });

            if (req == .update_requested) {
                try sink.append(.{ .send_key_update = .update_not_requested });
            }
        }
        try sink.append(.{ .state_changed = self.machine.state });

        if (prev_state != .connected and self.machine.state == .connected) {
            self.metrics.connected_transitions += 1;

            if (!(self.config.role == .server and self.app_key_len != 0)) {
                try self.deriveConnectedKeyScheduleStages();
            }
            if (self.config.role == .server) {
                try self.deriveResumptionMasterSecret();
                if (self.config.auto_issue_new_session_ticket and !self.auto_new_session_ticket_queued) {
                    try self.queueQuicNewSessionTicket(@intCast(self.config.early_data.max_ticket_age_sec));
                    self.auto_new_session_ticket_queued = true;
                }
            }
            self.emitDebugKeyLog(self.keylogInitialLabel());
        }
    }

    fn ingestHandshakePayload(
        self: *Engine,
        payload: []const u8,
        sink: *ActionSink,
        quic_level: ?QuicEncryptionLevel,
    ) EngineError!void {
        // RFC 9000 §7.5: CRYPTO frames may split a TLS handshake message (even
        // its 4-byte header) across packets, so a feed can end mid-message.
        // `pending_handshake` holds at most the trailing partial message and is
        // capped by `config.pending_handshake_max` BEFORE authentication: a
        // peer that makes reassembly need more fails closed with
        // `error.HandshakeTooLarge`. A validation/parse failure aborts the
        // handshake: release the buffered bytes and capacity so a rejected
        // message can't corrupt the next ingest or retain a grown buffer.
        errdefer {
            self.pending_handshake.clearAndFree(self.allocator);
            self.pending_handshake_level = null;
        }

        // RFC 9001 §4.1.3: a handshake message must not span encryption
        // levels. A pending partial message remembers the level it arrived at.
        if (self.pending_handshake.items.len > 0 and self.pending_handshake_level != quic_level) {
            self.pending_handshake.clearAndFree(self.allocator);
            self.pending_handshake_level = null;
            return error.HandshakeLevelMismatch;
        }

        var input = payload;

        // Step 1: finish a message left pending by an earlier feed first, so
        // the byte stream stays message-aligned. Only the bytes that message
        // still needs are copied into the pending buffer.
        if (self.pending_handshake.items.len > 0) {
            while (self.pending_handshake.items.len < 4) {
                if (input.len == 0) return;
                const take = @min(4 - self.pending_handshake.items.len, input.len);
                try self.appendPendingBounded(input[0..take]);
                input = input[take..];
            }
            const header = try handshake.parseHeader(self.pending_handshake.items[0..4]);
            const total: usize = 4 + @as(usize, @intCast(header.length));
            if (total > self.config.pending_handshake_max) {
                self.pending_handshake.clearAndFree(self.allocator);
                self.pending_handshake_level = null;
                return error.HandshakeTooLarge;
            }
            // The header is complete now: judge its type against the level
            // before any body byte is buffered.
            if (quic_level) |level| {
                try validateQuicHandshakeTypeForEngine(self, level, header.handshake_type);
            }
            if (self.pending_handshake.items.len < total) {
                const take = @min(total - self.pending_handshake.items.len, input.len);
                if (take > 0) {
                    try self.appendPendingBounded(input[0..take]);
                    input = input[take..];
                }
                if (self.pending_handshake.items.len < total) return;
            }
            try self.processHandshakeFrame(
                self.pending_handshake.items[0..total],
                header,
                self.pending_handshake.items[4..total],
                sink,
                quic_level,
            );
            self.pending_handshake.clearRetainingCapacity();
            self.pending_handshake_level = null;
            // RFC 9001 §4.1.3: no bytes at this level may follow a
            // key-changing message.
            if (quic_level != null and isKeyChangeHandshakeMessage(header.handshake_type) and input.len > 0) {
                return error.HandshakeTrailingBytes;
            }
        }

        // Step 2: parse complete messages directly out of `input` (no copy);
        // retain only a trailing partial message, capped.
        while (input.len > 0) {
            if (input.len < 4) {
                try self.appendPendingBounded(input);
                self.pending_handshake_level = quic_level;
                return;
            }
            const frame = handshake.parseOne(input) catch |err| switch (err) {
                // Trailing partial message — wait for the next feed. The
                // header is already here, so its type is checked against the
                // level BEFORE any byte is buffered.
                error.IncompleteBody => {
                    const pending_header = try handshake.parseHeader(input[0..4]);
                    // Size first: bytes that cannot fit in the pending buffer
                    // fail closed before the type is judged. (A declared body
                    // that exceeds the cap is caught in step 1 once its header
                    // is pending.)
                    if (input.len > self.config.pending_handshake_max) {
                        self.pending_handshake.clearAndFree(self.allocator);
                        self.pending_handshake_level = null;
                        return error.HandshakeTooLarge;
                    }
                    if (quic_level) |level| {
                        try validateQuicHandshakeTypeForEngine(self, level, pending_header.handshake_type);
                    }
                    try self.appendPendingBounded(input);
                    self.pending_handshake_level = quic_level;
                    return;
                },
                else => |e| return e,
            };
            const frame_len = 4 + @as(usize, @intCast(frame.header.length));
            try self.processHandshakeFrame(input[0..frame_len], frame.header, frame.body, sink, quic_level);
            input = input[frame_len..];
            // RFC 9001 §4.1.3: no bytes at this level may follow a
            // key-changing message.
            if (quic_level != null and isKeyChangeHandshakeMessage(frame.header.handshake_type) and input.len > 0) {
                return error.HandshakeTrailingBytes;
            }
        }
    }

    fn decryptConnectedApplicationData(
        self: *Engine,
        header: record.Header,
        payload: []const u8,
        sink: *ActionSink,
    ) EngineError!void {
        try self.ensureApplicationTrafficReady();

        if (payload.len < self.app_tag_len + 1) return error.DecryptFailed;
        const ciphertext_len = payload.len - self.app_tag_len;

        if (ciphertext_len > self.app_data_scratch.len) return error.RecordOverflow;
        const ciphertext = payload[0..ciphertext_len];
        var tag: [16]u8 = undefined;
        @memcpy(&tag, payload[ciphertext_len..]);
        const nonce = buildTls13Nonce(self.app_read_iv, self.app_read_seq);
        const ad = header.encode();

        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const key = self.app_read_key[0..16].*;
                std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(self.app_data_scratch[0..ciphertext_len], ciphertext, tag, &ad, nonce, key) catch return error.DecryptFailed;
            },
            .tls_aes_256_gcm_sha384 => {
                const key = self.app_read_key[0..32].*;
                std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(self.app_data_scratch[0..ciphertext_len], ciphertext, tag, &ad, nonce, key) catch return error.DecryptFailed;
            },
            .tls_chacha20_poly1305_sha256 => {
                const key = self.app_read_key[0..32].*;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(self.app_data_scratch[0..ciphertext_len], ciphertext, tag, &ad, nonce, key) catch return error.DecryptFailed;
            },
        }

        self.app_read_seq = std.math.add(u64, self.app_read_seq, 1) catch return error.SequenceOverflow;
        const inner = std.mem.trimEnd(u8, self.app_data_scratch[0..ciphertext_len], "\x00");

        if (inner.len == 0) return error.InvalidInnerContentType;
        const inner_type = std.enums.fromInt(record.ContentType, inner[inner.len - 1]) orelse return error.InvalidInnerContentType;
        const clear = inner[0 .. inner.len - 1];

        switch (inner_type) {
            .application_data => {
                // Owned copy: action holds plaintext independent of the
                // mutable scratch; the result owns and scrubs it.
                const owned = try self.allocator.dupe(u8, clear);
                sink.append(.{ .application_data = owned }) catch |err| {
                    // The sink never took the payload: release the owned copy
                    // through the same scrub-then-free path the sink uses.
                    var rejected: Action = .{ .application_data = owned };
                    freeActionPayload(self.allocator, &rejected);
                    return err;
                };
            },
            .alert => {
                const alert = try alerts.Alert.decode(clear);
                self.metrics.alerts_received += 1;

                try sink.append(.{ .received_alert = alert });

                if (alert.description == .close_notify) {
                    self.saw_close_notify = true;
                    self.machine.markClosed();
                } else {
                    self.machine.markClosing();
                }

                try sink.append(.{ .state_changed = self.machine.state });
            },
            .handshake => try self.ingestHandshakePayload(clear, sink, null),
            else => return error.InvalidInnerContentType,
        }
    }

    fn decryptHandshakeApplicationData(
        self: *Engine,
        header: record.Header,
        payload: []const u8,
        sink: *ActionSink,
    ) EngineError!void {
        if (payload.len < self.hs_tag_len + 1) return error.DecryptFailed;
        const ciphertext_len = payload.len - self.hs_tag_len;
        if (ciphertext_len > self.app_data_scratch.len) return error.RecordOverflow;
        const ciphertext = payload[0..ciphertext_len];
        var tag: [16]u8 = undefined;
        @memcpy(&tag, payload[ciphertext_len..]);
        const nonce = buildTls13Nonce(self.hs_read_iv, self.hs_read_seq);
        const ad = header.encode();

        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const key = self.hs_read_key[0..16].*;
                std.crypto.aead.aes_gcm.Aes128Gcm.decrypt(self.app_data_scratch[0..ciphertext_len], ciphertext, tag, &ad, nonce, key) catch return error.DecryptFailed;
            },
            .tls_aes_256_gcm_sha384 => {
                const key = self.hs_read_key[0..32].*;
                std.crypto.aead.aes_gcm.Aes256Gcm.decrypt(self.app_data_scratch[0..ciphertext_len], ciphertext, tag, &ad, nonce, key) catch return error.DecryptFailed;
            },
            .tls_chacha20_poly1305_sha256 => {
                const key = self.hs_read_key[0..32].*;
                std.crypto.aead.chacha_poly.ChaCha20Poly1305.decrypt(self.app_data_scratch[0..ciphertext_len], ciphertext, tag, &ad, nonce, key) catch return error.DecryptFailed;
            },
        }

        self.hs_read_seq = std.math.add(u64, self.hs_read_seq, 1) catch return error.SequenceOverflow;
        const inner = std.mem.trimEnd(u8, self.app_data_scratch[0..ciphertext_len], "\x00");
        if (inner.len == 0) return error.InvalidInnerContentType;
        const inner_type = std.enums.fromInt(record.ContentType, inner[inner.len - 1]) orelse return error.InvalidInnerContentType;
        const clear = inner[0 .. inner.len - 1];
        switch (inner_type) {
            .handshake => try self.ingestHandshakePayload(clear, sink, null),
            .alert => {
                const alert = try alerts.Alert.decode(clear);
                self.metrics.alerts_received += 1;
                try sink.append(.{ .received_alert = alert });
                if (alert.description == .close_notify) {
                    self.saw_close_notify = true;
                    self.machine.markClosed();
                } else {
                    self.machine.markClosing();
                }
                try sink.append(.{ .state_changed = self.machine.state });
            },
            else => return error.InvalidInnerContentType,
        }
    }

    fn queueServerHandshakeFlight(self: *Engine, client_hello_body: []const u8) EngineError!u8 {
        const resumed_with_psk = self.selected_resumption_psk != null;
        const creds = self.config.server_credentials;
        if (!resumed_with_psk) {
            const required_creds = creds orelse return error.MissingServerCredentials;
            _ = required_creds.sign_certificate_verify orelse return error.MissingServerCredentials;
        }

        var hello = messages.ClientHello.decode(self.allocator, client_hello_body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidHelloMessage, };
        defer hello.deinit(self.allocator);
        if (!resumed_with_psk) {
            const required_creds = creds.?;
            if (required_creds.certificate_type == .raw_public_key) {
                const offer = findExtensionData(hello.extensions, rpk.server_certificate_type_extension) orelse return error.MissingRequiredClientHelloExtension;
                if (!(rpk.offerContains(offer, .raw_public_key) catch return error.InvalidCertificateMessage)) return error.InvalidCertificateMessage;
                self.negotiated_server_raw_public_key = true;
            }
        }
        if (!resumed_with_psk and self.peerRawPublicKeyCertificateIsRequired()) {
            const offer = findExtensionData(hello.extensions, rpk.client_certificate_type_extension) orelse return error.MissingRequiredClientHelloExtension;
            if (!(rpk.offerContains(offer, .raw_public_key) catch return error.InvalidCertificateMessage)) return error.InvalidCertificateMessage;
            self.negotiated_client_raw_public_key = true;
        }
        const session_io = self.io();
        const selected_share = try selectClientHelloKeyShare(hello.extensions, self.config.group_policy);
        const selected_group = selected_share.group;
        var server_public_storage: [p256_ecdh.public_key_length]u8 = undefined;
        const server_public: []const u8 = if (selected_group == named_group_secp256r1) blk: {
            var server_kp = p256_ecdh.KeyPair.generate(session_io);
            defer scrubKeyPairSecret(p256_ecdh.KeyPair, &server_kp);
            self.key_exchange_secret = server_kp.sharedSecret(selected_share.public) catch return error.InvalidKeyShareSelection;
            server_public_storage = server_kp.public_key;
            break :blk server_public_storage[0..];
        } else blk: {
            var server_kp = std.crypto.dh.X25519.KeyPair.generate(session_io);
            defer scrubKeyPairSecret(std.crypto.dh.X25519.KeyPair, &server_kp);
            self.key_exchange_secret = std.crypto.dh.X25519.scalarmult(server_kp.secret_key, selected_share.public[0..32].*) catch return error.InvalidKeyShareSelection;
            @memcpy(server_public_storage[0..32], &server_kp.public_key);
            break :blk server_public_storage[0..32];
        };
        try self.captureClientHelloAlpnSelection(hello.extensions);

        var count: u8 = 0;
        const sh = try self.buildServerHelloBody(hello, selected_group, server_public);
        try self.enqueueHandshakeRecordOwned(.server_hello, sh);
        count += 1;
        try self.derivePreApplicationKeyScheduleStages();

        const ee = try self.buildEncryptedExtensionsBody();
        try self.enqueueEncryptedHandshakeRecordOwned(.encrypted_extensions, ee);
        count += 1;

        if (!resumed_with_psk and self.peerCertificateIsRequired()) {
            const certificate_request = try self.buildCertificateRequestBody();
            try self.enqueueEncryptedHandshakeRecordOwned(.certificate_request, certificate_request);
            count += 1;
        }

        if (!resumed_with_psk and !self.omitsCertificateForTest()) {
            const required_creds = creds.?;
            const cert = try self.buildCertificateBody(required_creds);
            try self.enqueueEncryptedHandshakeRecordOwned(.certificate, cert);
            count += 1;

            const cert_verify = try self.buildCertificateVerifyBody(required_creds);
            try self.enqueueEncryptedHandshakeRecordOwned(.certificate_verify, cert_verify);
            count += 1;
        }

        const fin = try self.buildFinishedBody();
        try self.enqueueEncryptedHandshakeRecordOwned(.finished, fin);
        count += 1;
        try self.deriveConnectedKeyScheduleStages();

        return count;
    }

    /// Whether the `Config.test_omit_certificate` seam applies. `builtin.is_test`
    /// is a comptime constant, so outside a test binary this is `false` for
    /// every config and the certless flight cannot be built at all.
    fn omitsCertificateForTest(self: *const Engine) bool {
        return builtin.is_test and self.config.test_omit_certificate;
    }

    fn buildServerHelloBody(self: *Engine, hello: messages.ClientHello, selected_group: u16, server_pub: []const u8) EngineError![]u8 {
        const include_psk = self.selected_resumption_identity != null;
        const ext_count: usize = if (include_psk) 3 else 2;

        // One owner per allocation: the block-scoped errdefers cover every
        // construction failure, and leaving the block transfers the complete
        // extension list + echoed session id to `messages.ServerHello`, whose
        // `deinit` is then the single owner of all of them.
        var sh = blk: {
            const ext_list = try self.allocator.alloc(messages.Extension, ext_count);
            errdefer self.allocator.free(ext_list);
            var owned_exts: usize = 0;
            errdefer for (ext_list[0..owned_exts]) |ext| self.allocator.free(ext.data);

            const ext_version = try self.allocator.dupe(u8, &.{ 0x03, 0x04 });
            ext_list[0] = .{ .extension_type = ext_supported_versions, .data = ext_version };
            owned_exts = 1;

            const ext_key_share_data = try self.allocator.alloc(u8, 2 + 2 + server_pub.len);
            ext_list[1] = .{ .extension_type = ext_key_share, .data = ext_key_share_data };
            owned_exts = 2;
            std.mem.writeInt(u16, ext_key_share_data[0..2], selected_group, .big);
            std.mem.writeInt(u16, ext_key_share_data[2..4], @as(u16, @intCast(server_pub.len)), .big);
            @memcpy(ext_key_share_data[4..], server_pub);

            if (include_psk) {
                const psk = try self.allocator.alloc(u8, 2);
                ext_list[2] = .{ .extension_type = ext_pre_shared_key, .data = psk };
                owned_exts = 3;
                std.mem.writeInt(u16, psk[0..2], self.selected_resumption_identity.?, .big);
            }

            var random: [32]u8 = undefined;
            self.io().random(&random);
            const session_id_echo = try self.allocator.dupe(u8, hello.session_id);
            errdefer self.allocator.free(session_id_echo);

            break :blk messages.ServerHello{
                .random = random,
                .session_id_echo = session_id_echo,
                .cipher_suite = configuredCipherSuiteCodepoint(self.config.suite),
                .compression_method = 0x00,
                .extensions = ext_list,
            };
        };
        defer sh.deinit(self.allocator);
        // Allocation failure stays OutOfMemory (EngineError carries the
        // allocator error); only a non-allocation encode fault is a peer-fault
        // InvalidHelloMessage.
        return sh.encode(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidHelloMessage,
        };
    }

    fn ensureClientX25519PublicKey(self: *Engine) EngineError![32]u8 {
        if (self.client_x25519_secret_key) |secret| {
            var basepoint = [_]u8{0} ** 32;
            basepoint[0] = 0x09;
            return std.crypto.dh.X25519.scalarmult(secret, basepoint) catch return error.LocalEncodingFailed;
        }
        return self.generateClientX25519KeyShare();
    }

    fn assertClientQuicClientHelloEmissionAllowed(self: *Engine) EngineError!void {
        if (!self.config.quic_mode) return error.IllegalTransition;
        if (self.config.role != .client) return error.IllegalTransition;
        if (self.machine.state != .wait_server_hello) return error.IllegalTransition;
        if (self.outbound_client_hello_count == 0) return;
        if (self.outbound_client_hello_count == 1 and self.pending_quic_hello_retry_request) return;
        return error.IllegalTransition;
    }

    fn noteClientHelloEmission(self: *Engine) void {
        if (self.outbound_client_hello_count < std.math.maxInt(u8)) {
            self.outbound_client_hello_count += 1;
        }
        self.pending_quic_hello_retry_request = false;
    }

    fn setExpectedAlpn(self: *Engine, protocol: ?[]const u8) EngineError!void {
        self.expected_alpn_len = 0;
        const proto = protocol orelse return;
        if (proto.len == 0 or proto.len > self.expected_alpn.len) return error.InvalidAlpnExtension;
        @memcpy(self.expected_alpn[0..proto.len], proto);
        self.expected_alpn_len = proto.len;
    }

    fn expectedAlpnSlice(self: *const Engine) ?[]const u8 {
        if (self.expected_alpn_len == 0) return null;
        return self.expected_alpn[0..self.expected_alpn_len];
    }

    fn setOfferedAlpnsFromOptions(self: *Engine, options: QuicClientHelloOptions) EngineError!void {
        self.offered_alpn_count = 0;
        if (options.alpn_protocols.len > 0) {
            if (options.alpn_protocols.len > self.offered_alpns.len) return error.InvalidAlpnExtension;
            for (options.alpn_protocols) |proto| {
                if (proto.len == 0 or proto.len > self.offered_alpns[0].len) return error.InvalidAlpnExtension;
                const i = self.offered_alpn_count;
                @memcpy(self.offered_alpns[i][0..proto.len], proto);
                self.offered_alpn_lens[i] = proto.len;
                self.offered_alpn_count += 1;
            }
            return;
        }
        if (options.alpn_protocol) |proto| {
            if (proto.len == 0 or proto.len > self.offered_alpns[0].len) return error.InvalidAlpnExtension;
            @memcpy(self.offered_alpns[0][0..proto.len], proto);
            self.offered_alpn_lens[0] = proto.len;
            self.offered_alpn_count = 1;
        }
    }

    fn firstOfferedAlpn(self: *const Engine) ?[]const u8 {
        if (self.offered_alpn_count == 0) return null;
        return self.offered_alpns[0][0..self.offered_alpn_lens[0]];
    }

    fn offeredContains(self: *const Engine, protocol: []const u8) bool {
        var i: usize = 0;
        while (i < self.offered_alpn_count) : (i += 1) {
            if (std.mem.eql(u8, self.offered_alpns[i][0..self.offered_alpn_lens[i]], protocol)) return true;
        }
        return false;
    }

    fn effectiveExpectedServerName(self: *const Engine) ?[]const u8 {
        if (self.runtime_expected_server_name) |name| return name;
        return self.config.peer_validation.expected_server_name;
    }

    fn prepareClientQuicBootstrapPolicy(self: *Engine, options: QuicClientHelloOptions) EngineError!void {
        if (options.server_name) |override_name| {
            if (self.config.peer_validation.expected_server_name) |configured| {
                if (!std.mem.eql(u8, configured, override_name)) return error.InvalidServerNameExtension;
            }
            self.clearRuntimeExpectedServerName();
            self.runtime_expected_server_name = try self.allocator.dupe(u8, override_name);
        } else if (self.outbound_client_hello_count == 0) {
            self.clearRuntimeExpectedServerName();
        }

        try self.ensureClientPeerValidationPolicy(self.effectiveExpectedServerName());
    }

    fn ensureClientPeerValidationPolicy(self: *Engine, expected_server_name: ?[]const u8) EngineError!void {
        if (builtin.is_test) {
            if (!self.config.peer_validation.enforce_certificate_verify) return;
        }
        if (self.config.peer_validation.expected_raw_public_key != null) return;
        const store = self.config.peer_validation.trust_store orelse return error.MissingPeerValidationPolicy;
        if (store.bundle.bytes.items.len == 0) return error.MissingPeerValidationPolicy;
        const name = expected_server_name orelse return error.MissingPeerValidationPolicy;
        if (name.len == 0) return error.MissingPeerValidationPolicy;
    }

    fn validateOutboundResumptionTicket(
        self: *Engine,
        ticket: ResumptionTicket,
        selected_server_name: ?[]const u8,
        selected_alpn: ?[]const u8,
    ) EngineError!void {
        var offered: [8][]const u8 = undefined;
        var i: usize = 0;
        while (i < self.offered_alpn_count) : (i += 1) {
            offered[i] = self.offered_alpns[i][0..self.offered_alpn_lens[i]];
        }
        const fit = outboundTicketFit(ticket, self.nowUnix(), .{
            .suite = self.config.suite,
            .server_name = selected_server_name,
            .offered_alpns = offered[0..self.offered_alpn_count],
            .alpn_protocol = selected_alpn orelse self.expectedAlpnSlice(),
            .expected_peer_raw_public_key = self.config.peer_validation.expected_raw_public_key,
            .local_raw_public_key = self.localRawPublicKey(),
            .max_ticket_len = self.config.early_data.max_ticket_len,
        });
        return switch (fit) {
            .fits => {},
            .expired => error.ResumptionTicketExpired,
            .mismatch => error.InvalidResumptionTicket,
        };
    }

    fn localRawPublicKey(self: *const Engine) ?[32]u8 {
        const credentials = self.config.server_credentials orelse return null;
        if (credentials.certificate_type != .raw_public_key or credentials.cert_chain_der.len == 0) return null;
        return rpk.decodeEd25519SubjectPublicKeyInfo(credentials.cert_chain_der[0]) catch null;
    }

    fn buildClientHelloBody(
        self: *Engine,
        options: QuicClientHelloOptions,
        selected_group: u16,
        client_pub: []const u8,
    ) EngineError![]u8 {
        // Per-ClientHello state: a retry rebuild must start from "no 0-RTT
        // offer" so an HRR-downgraded flight never re-offers early data.
        self.early_data_offered = false;

        var ext_list: std.ArrayList(messages.Extension) = .empty;
        errdefer {
            for (ext_list.items) |*ext| ext.deinit(self.allocator);
            ext_list.deinit(self.allocator);
        }

        const selected_server_name = options.server_name orelse self.effectiveExpectedServerName();
        if (options.enable_sni) {
            if (selected_server_name) |name| {
                const sni = try encodeServerNameExtension(self.allocator, name);
                ext_list.append(self.allocator, .{
                    .extension_type = ext_server_name,
                    .data = sni,
                }) catch |err| {
                    self.allocator.free(sni);
                    return err;
                };
            }
        }

        const versions = try self.allocator.dupe(u8, &.{ 0x02, 0x03, 0x04 });
        ext_list.append(self.allocator, .{
            .extension_type = ext_supported_versions,
            .data = versions,
        }) catch |err| {
            self.allocator.free(versions);
            return err;
        };

        const groups = try self.allocator.alloc(u8, 2 + 2 * self.config.group_policy.allowed_named_groups.len);
        std.mem.writeInt(u16, groups[0..2], @intCast(groups.len - 2), .big);
        for (self.config.group_policy.allowed_named_groups, 0..) |group, i| {
            std.mem.writeInt(u16, groups[2 + 2 * i ..][0..2], group, .big);
        }
        ext_list.append(self.allocator, .{
            .extension_type = ext_supported_groups,
            .data = groups,
        }) catch |err| {
            self.allocator.free(groups);
            return err;
        };

        const signature_algorithms = try encodeSignatureAlgorithmsExtension(
            self.allocator,
            self.config.allowed_signature_algorithms,
        );
        ext_list.append(self.allocator, .{
            .extension_type = ext_signature_algorithms,
            .data = signature_algorithms,
        }) catch |err| {
            self.allocator.free(signature_algorithms);
            return err;
        };

        var key_share = try self.allocator.alloc(u8, 2 + 2 + 2 + client_pub.len);
        std.mem.writeInt(u16, key_share[0..2], @as(u16, @intCast(2 + 2 + client_pub.len)), .big);
        std.mem.writeInt(u16, key_share[2..4], selected_group, .big);
        std.mem.writeInt(u16, key_share[4..6], @as(u16, @intCast(client_pub.len)), .big);
        @memcpy(key_share[6..], client_pub);
        ext_list.append(self.allocator, .{
            .extension_type = ext_key_share,
            .data = key_share,
        }) catch |err| {
            self.allocator.free(key_share);
            return err;
        };

        if (options.alpn_protocols.len > 0) {
            const alpn = try encodeAlpnExtension(self.allocator, options.alpn_protocols);
            ext_list.append(self.allocator, .{
                .extension_type = ext_alpn,
                .data = alpn,
            }) catch |err| {
                self.allocator.free(alpn);
                return err;
            };
        } else if (options.alpn_protocol) |proto| {
            const alpn = try encodeSingleAlpnExtension(self.allocator, proto);
            ext_list.append(self.allocator, .{
                .extension_type = ext_alpn,
                .data = alpn,
            }) catch |err| {
                self.allocator.free(alpn);
                return err;
            };
        }

        const quic_tp = self.config.quic_transport_parameters orelse return error.MissingQuicTransportParameters;
        const quic_tp_owned = try self.allocator.dupe(u8, quic_tp);
        ext_list.append(self.allocator, .{
            .extension_type = ext_quic_transport_parameters,
            .data = quic_tp_owned,
        }) catch |err| {
            self.allocator.free(quic_tp_owned);
            return err;
        };

        if (self.config.peer_validation.expected_raw_public_key != null) {
            const certificate_types = try self.allocator.dupe(u8, &.{ 0x01, @intFromEnum(rpk.CertificateType.raw_public_key) });
            ext_list.append(self.allocator, .{
                .extension_type = rpk.server_certificate_type_extension,
                .data = certificate_types,
            }) catch |err| {
                self.allocator.free(certificate_types);
                return err;
            };
        }
        if (self.config.server_credentials) |credentials| {
            if (credentials.certificate_type == .raw_public_key) {
                const certificate_types = try self.allocator.dupe(u8, &.{ 0x01, @intFromEnum(rpk.CertificateType.raw_public_key) });
                ext_list.append(self.allocator, .{
                    .extension_type = rpk.client_certificate_type_extension,
                    .data = certificate_types,
                }) catch |err| {
                    self.allocator.free(certificate_types);
                    return err;
                };
            }
        }

        // Advertise willingness to use future session tickets even on the first
        // connection. TLS 1.3 servers suppress NewSessionTicket when this mode
        // is absent from the ClientHello.
        const psk_modes = try self.allocator.dupe(u8, &.{ 0x01, 0x01 });
        ext_list.append(self.allocator, .{
            .extension_type = ext_psk_key_exchange_modes,
            .data = psk_modes,
        }) catch |err| {
            self.allocator.free(psk_modes);
            return err;
        };

        // Borrow the configured ticket (pointer into the Engine-owned config —
        // no PSK-bearing struct copy on this frame; the config copy itself is
        // wiped at deinit).
        if (self.config.resumption_ticket) |*ticket| {
            try self.validateOutboundResumptionTicket(ticket.*, selected_server_name, options.alpn_protocol);
            // RFC 8446 §4.2.10 / RFC 9001 §8: a client resuming with a
            // 0-RTT-capable ticket MAY offer early data by including an EMPTY
            // early_data extension in the ClientHello. Offer only when the
            // ticket advertises 0-RTT, this endpoint has early data enabled
            // (initChecked fail-closes `enabled` without a replay filter), and
            // this is not a HelloRetryRequest rebuild (early data is forbidden
            // after an HRR — the transcript changed). The early_data extension
            // MUST precede pre_shared_key, which RFC 8446 §4.2.11 pins as the
            // LAST ClientHello extension.
            if (ticket.quic_0rtt_allowed and
                self.config.early_data.enabled and
                !self.pending_quic_hello_retry_request)
            {
                const early = try self.allocator.alloc(u8, 0);
                ext_list.append(self.allocator, .{
                    .extension_type = ext_early_data,
                    .data = early,
                }) catch |err| {
                    self.allocator.free(early);
                    return err;
                };
                self.early_data_offered = true;
            }
            const psk = try encodeClientPreSharedKeyExtension(
                self.allocator,
                ticket.*,
                keyschedule.digestLen(self.config.suite),
                obfuscatedTicketAge(ticket.*, self.nowUnix()),
            );
            ext_list.append(self.allocator, .{
                .extension_type = ext_pre_shared_key,
                .data = psk,
            }) catch |err| {
                self.allocator.free(psk);
                return err;
            };
            self.offered_resumption = true;
        }

        var random: [32]u8 = undefined;
        self.io().random(&random);

        // RFC 8446 §4.1.3 / §4.1.4: the server echoes this legacy session
        // id in ServerHello. It is always empty; the client-side echo
        // check in `validateHandshakeBody` relies on that and refuses any
        // non-empty echo rather than comparing with a remembered value.
        // If a real session id is ever sent here, update that check too.
        var hello = blk: {
            const session_id = try self.allocator.dupe(u8, "");
            errdefer self.allocator.free(session_id);
            const cipher_suites = try self.allocator.dupe(u16, &.{configuredCipherSuiteCodepoint(self.config.suite)});
            errdefer self.allocator.free(cipher_suites);
            const compression_methods = try self.allocator.dupe(u8, &.{0x00});
            errdefer self.allocator.free(compression_methods);
            // Leaving the block transfers all four slices to the value;
            // block-scoped errdefers cannot fire after this point.
            break :blk messages.ClientHello{
                .random = random,
                .session_id = session_id,
                .cipher_suites = cipher_suites,
                .compression_methods = compression_methods,
                .extensions = try ext_list.toOwnedSlice(self.allocator),
            };
        };
        defer hello.deinit(self.allocator);
        const body = hello.encode(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidHelloMessage,
        };
        errdefer self.allocator.free(body);
        if (self.config.resumption_ticket) |*ticket| {
            const binder_info = try clientHelloFirstPskBinderInfo(body);
            const binder = try computePskBinder(self.config.suite, ticket.resumption_secret, body, binder_info.truncated_transcript_end);
            switch (binder) {
                .sha256 => |bytes| @memcpy(body[binder_info.binder_offset..][0..bytes.len], &bytes),
                .sha384 => |bytes| @memcpy(body[binder_info.binder_offset..][0..bytes.len], &bytes),
            }
        }
        return body;
    }

    /// Server-side 0-RTT acceptance, RFC 8446 §4.2.10 + RFC 9001 §9.2. Runs at
    /// ClientHello time because the EncryptedExtensions of the same flight must
    /// announce the verdict. Acceptance requires ALL of:
    ///   - a PSK was selected (full-handshake clients offer no early data),
    ///   - the SELECTED PSK identity is the FIRST offered one (wire index 0) —
    ///     RFC 8446 §4.2.10: "in order to accept early data, the server MUST
    ///     have accepted a PSK cipher suite and selected the first key offered
    ///     in the client's pre_shared_key extension". A later selected
    ///     identity still resumes the PSK but never accepts 0-RTT. rustls
    ///     0.23.40 omits this check (server/tls13.rs:610-666,
    ///     decide_if_early_data_allowed); zigtls takes the stricter superset,
    ///   - early data is enabled on this server (`initChecked` fail-closes an
    ///     enabled config that has no replay filter),
    ///   - the ClientHello carries an EMPTY early_data extension,
    ///   - the ticket identity is FRESH in the scoped replay filter — a
    ///     replayed ClientHello re-using an admitted ticket is rejected here,
    ///     which is the single-use-ticket strike register RFC 9001 §9.2
    ///     expects ("a server MAY accept 0-RTT on only one connection per
    ///     ticket").
    /// Rejection is SILENT: no alert, no failure — the handshake proceeds as a
    /// PSK resumption without 0-RTT and the QUIC layer simply never receives
    /// early read keys (rustls/quinn behave the same for the no-offer and
    /// replay cases).
    fn decideQuicEarlyDataAcceptance(self: *Engine, client_hello_body: []const u8) EngineError!void {
        self.early_data_accepted = false;
        if (self.selected_resumption_psk == null) return;
        if (!self.config.early_data.enabled) return;
        // RFC 8446 §4.2.10: 0-RTT is accepted only on a ticket issued for it.
        if (!self.selected_resumption_0rtt_allowed) return;
        // TLS audit FR1-6: early data needs a known receipt time, not ahead
        // of now by more than the clock-skew tolerance, and no older than the
        // configured early-data window (the replay filter's strike TTL is
        // sized to this window). A ticket without a time, or from the future
        // beyond the tolerance, still resumes as a PSK but never accepts
        // 0-RTT; the handshake goes on.
        if (self.selected_resumption_received_at_unix <= 0) return;
        {
            const now = self.nowUnix();
            const received_at = self.selected_resumption_received_at_unix;
            if (now + ticket_received_at_clock_skew_tolerance_sec < received_at) return;
            if (now > received_at) {
                const age_sec: u64 = @intCast(now - received_at);
                if (age_sec > self.config.early_data.max_ticket_age_sec) return;
            }
        }
        var hello = messages.ClientHello.decode(self.allocator, client_hello_body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidHelloMessage, };
        defer hello.deinit(self.allocator);
        const early = findExtensionData(hello.extensions, ext_early_data) orelse return;
        if (early.len != 0) return error.InvalidEarlyDataExtension;
        const replay_filter = self.config.early_data.replay_filter orelse return error.MissingReplayFilter;
        const offer = try parseClientHelloPskOffer(client_hello_body);
        const selected_index: usize = self.selected_resumption_identity orelse return;
        // RFC 8446 §4.2.10: 0-RTT is accepted only with the first offered
        // PSK. acceptClientPskOffer may select a later identity for PSK
        // resumption (rustls selects the first resumable identity); that
        // resumption stays selected, but early data is refused here before
        // any replay-filter strike or early-data state write.
        if (selected_index != 0) return;
        const selected_identity = clientHelloPskIdentityAt(client_hello_body, offer, selected_index) orelse
            return error.InvalidPreSharedKeyExtension;
        const scope: early_data.ReplayScopeKey = .{
            .node_id = self.config.early_data.replay_node_id,
            .epoch = self.config.early_data.replay_epoch,
        };
        // seenOrInsertScoped returns true when the identity was ALREADY struck:
        // that is a replayed ticket flight — refuse 0-RTT, keep the handshake.
        const now_ns: i128 = std.Io.Clock.real.now(self.io()).toNanoseconds();
        if (replay_filter.seenOrInsertScoped(now_ns, scope, selected_identity.identity)) return;
        self.early_data_accepted = true;
    }

    fn buildEncryptedExtensionsBody(self: *Engine) EngineError![]u8 {
        const include_alpn = self.negotiated_alpn_len != 0;
        const include_quic_tp = self.config.quic_mode;
        const quic_tp = if (include_quic_tp)
            (self.config.quic_transport_parameters orelse return error.MissingQuicTransportParameters)
        else
            "";

        var ext_total_len: usize = 0;
        if (include_alpn) {
            const protocol_len = self.negotiated_alpn_len;
            const list_len = 1 + protocol_len;
            const ext_data_len = 2 + list_len;
            ext_total_len += 4 + ext_data_len;
        }
        if (include_quic_tp) {
            ext_total_len += 4 + quic_tp.len;
        }
        if (self.negotiated_server_raw_public_key) ext_total_len += 5;
        if (self.negotiated_client_raw_public_key) ext_total_len += 5;
        // RFC 8446 §4.2.10: acceptance is announced by an EMPTY early_data
        // extension in EncryptedExtensions (header only, 4 bytes).
        const include_early_data = self.early_data_accepted;
        if (include_early_data) ext_total_len += 4;

        if (ext_total_len > std.math.maxInt(u16)) return error.InvalidEncryptedExtensionsMessage;

        // Test-only fault injection: a computed length that disagrees with the
        // writer forces the post-write self-check below. Inert in production.
        const length_skew: usize = if (builtin.is_test) self.config.test_encrypted_extensions_length_skew else 0;
        const out_len = 2 + ext_total_len + length_skew;
        var out = try self.allocator.alloc(u8, out_len);
        errdefer self.allocator.free(out);
        std.mem.writeInt(u16, out[0..2], @as(u16, @intCast(ext_total_len)), .big);

        var i: usize = 2;
        if (include_early_data) {
            std.mem.writeInt(u16, out[i..][0..2], ext_early_data, .big);
            std.mem.writeInt(u16, out[i + 2 ..][0..2], 0, .big);
            i += 4;
        }
        if (include_alpn) {
            const protocol_len = self.negotiated_alpn_len;
            const list_len = 1 + protocol_len;
            const ext_data_len = 2 + list_len;

            out[i] = @as(u8, @intCast((ext_alpn >> 8) & 0xff));
            out[i + 1] = @as(u8, @intCast(ext_alpn & 0xff));
            i += 2;
            const ext_data_len_u16: u16 = @intCast(ext_data_len);
            out[i] = @as(u8, @intCast((ext_data_len_u16 >> 8) & 0xff));
            out[i + 1] = @as(u8, @intCast(ext_data_len_u16 & 0xff));
            i += 2;
            const list_len_u16: u16 = @intCast(list_len);
            out[i] = @as(u8, @intCast((list_len_u16 >> 8) & 0xff));
            out[i + 1] = @as(u8, @intCast(list_len_u16 & 0xff));
            i += 2;
            out[i] = @as(u8, @intCast(protocol_len));
            i += 1;
            @memcpy(out[i .. i + protocol_len], self.negotiated_alpn[0..protocol_len]);
            i += protocol_len;
        }

        if (include_quic_tp) {
            out[i] = @as(u8, @intCast((ext_quic_transport_parameters >> 8) & 0xff));
            out[i + 1] = @as(u8, @intCast(ext_quic_transport_parameters & 0xff));
            i += 2;
            const quic_tp_len_u16: u16 = @intCast(quic_tp.len);
            out[i] = @as(u8, @intCast((quic_tp_len_u16 >> 8) & 0xff));
            out[i + 1] = @as(u8, @intCast(quic_tp_len_u16 & 0xff));
            i += 2;
            @memcpy(out[i .. i + quic_tp.len], quic_tp);
            i += quic_tp.len;
        }

        if (self.negotiated_server_raw_public_key) {
            std.mem.writeInt(u16, out[i..][0..2], rpk.server_certificate_type_extension, .big);
            std.mem.writeInt(u16, out[i + 2 ..][0..2], 1, .big);
            out[i + 4] = @intFromEnum(rpk.CertificateType.raw_public_key);
            i += 5;
        }
        if (self.negotiated_client_raw_public_key) {
            std.mem.writeInt(u16, out[i..][0..2], rpk.client_certificate_type_extension, .big);
            std.mem.writeInt(u16, out[i + 2 ..][0..2], 1, .big);
            out[i + 4] = @intFromEnum(rpk.CertificateType.raw_public_key);
            i += 5;
        }

        if (i != out.len) return error.InvalidEncryptedExtensionsMessage;
        return out;
    }

    fn captureClientHelloAlpnSelection(self: *Engine, extensions: []const messages.Extension) EngineError!void {
        self.negotiated_alpn_len = 0;
        const alpn = findExtensionData(extensions, ext_alpn) orelse {
            // RFC 7301 §3.2: a server configured with protocols rejects a
            // ClientHello that offers no ALPN extension.
            if (self.config.server_alpn_preferences.len > 0) return error.NoApplicationProtocol;
            return;
        };
        const selected = try selectAlpnFromClientHello(alpn, self.config.server_alpn_preferences);
        if (selected.len > self.negotiated_alpn.len) return error.InvalidAlpnExtension;
        @memcpy(self.negotiated_alpn[0..selected.len], selected);
        self.negotiated_alpn_len = selected.len;
        try self.setExpectedAlpn(selected);
    }

    fn validateExpectedServerAlpn(self: *Engine, extensions: []const messages.Extension) EngineError!void {
        if (self.offered_alpn_count == 0 and self.expectedAlpnSlice() == null) return;
        // Client QUIC with ALPN configured: no selected protocol is
        // no_application_protocol (client/hs.rs:609-616).
        const alpn = findExtensionData(extensions, ext_alpn) orelse return error.NoApplicationProtocol;
        const selected = try firstEncryptedExtensionsAlpnProtocol(alpn);
        if (self.offered_alpn_count > 0) {
            // Selected-offered check is IllegalParameter
            // (client/hs.rs:595-602).
            if (!self.offeredContains(selected)) return error.SelectedUnofferedAlpn;
        } else if (self.expectedAlpnSlice()) |expected| {
            if (!std.mem.eql(u8, selected, expected)) return error.SelectedUnofferedAlpn;
        }
        // RFC 8446 §4.2.10: 0-RTT data is bound to the ALPN of the original
        // connection. When the server accepts 0-RTT, the chosen protocol must
        // be the ticket's.
        if (self.early_data_offered and findExtensionData(extensions, ext_early_data) != null) {
            const ticket = self.config.resumption_ticket orelse return error.SelectedUnofferedAlpn;
            const bound = ticket.alpn_protocol orelse return error.SelectedUnofferedAlpn;
            if (!std.mem.eql(u8, selected, bound)) return error.SelectedUnofferedAlpn;
        }
        try self.setExpectedAlpn(selected);
        if (selected.len > self.negotiated_alpn.len) return error.InvalidAlpnExtension;
        @memcpy(self.negotiated_alpn[0..selected.len], selected);
        self.negotiated_alpn_len = selected.len;
    }

    fn syncExpectedAlpnFromClientHello(self: *Engine, body: []const u8) EngineError!void {
        var hello = messages.ClientHello.decode(self.allocator, body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidHelloMessage, };
        defer hello.deinit(self.allocator);

        const alpn = findExtensionData(hello.extensions, ext_alpn) orelse {
            self.expected_alpn_len = 0;
            return;
        };
        if (self.expectedAlpnSlice()) |expected| {
            if (!try clientHelloOffersProtocol(alpn, expected)) return error.NoApplicationProtocol;
            return;
        }
        const selected = try selectAlpnFromClientHello(alpn, self.config.server_alpn_preferences);
        try self.setExpectedAlpn(selected);
    }

    fn buildCertificateBody(self: *Engine, creds: ServerCredentials) EngineError![]u8 {
        var cert_list_len: usize = 0;
        for (creds.cert_chain_der) |cert_der| {
            cert_list_len += 3 + cert_der.len + 2;
        }
        const body_len = 1 + 3 + cert_list_len;
        var out = try self.allocator.alloc(u8, body_len);
        var i: usize = 0;
        out[i] = 0x00; // request context len
        i += 1;
        const list_u24 = handshake.writeU24(@as(u24, @intCast(cert_list_len)));
        @memcpy(out[i .. i + 3], &list_u24);
        i += 3;
        for (creds.cert_chain_der) |cert_der| {
            const cert_len_u24 = handshake.writeU24(@as(u24, @intCast(cert_der.len)));
            @memcpy(out[i .. i + 3], &cert_len_u24);
            i += 3;
            @memcpy(out[i .. i + cert_der.len], cert_der);
            i += cert_der.len;
            out[i] = 0x00;
            out[i + 1] = 0x00;
            i += 2;
        }
        return out;
    }

    fn buildCertificateVerifyBody(self: *Engine, creds: ServerCredentials) EngineError![]u8 {
        const signer = creds.sign_certificate_verify orelse return error.MissingServerCredentials;
        if (!self.isAllowedSignatureAlgorithm(creds.signature_scheme)) {
            // Local configuration sentinel: the credential scheme is outside
            // this endpoint's own allowed policy (never a peer input).
            return error.LocalEncodingFailed;
        }
        if (self.config.role == .client) {
            try self.requireCertificateRequestOfferedAlgorithm(creds.signature_scheme);
        }
        const verify_payload = try self.buildCertificateVerifyPayload(.local);
        defer self.allocator.free(verify_payload);
        var sig_tmp: [1024]u8 = undefined;
        const sig_len = signer(
            verify_payload,
            creds.signature_scheme,
            sig_tmp[0..],
            creds.signer_userdata,
        ) catch return error.MissingServerCredentials;
        if (sig_len == 0 or sig_len > sig_tmp.len or sig_len > std.math.maxInt(u16)) {
            return error.LocalEncodingFailed;
        }
        if (creds.signature_scheme == 0x0807 and sig_len != std.crypto.sign.Ed25519.Signature.encoded_length) {
            return error.LocalEncodingFailed;
        }

        const out = try self.allocator.alloc(u8, 4 + sig_len);
        std.mem.writeInt(u16, out[0..2], creds.signature_scheme, .big);
        std.mem.writeInt(u16, out[2..4], @as(u16, @intCast(sig_len)), .big);
        @memcpy(out[4..], sig_tmp[0..sig_len]);
        return out;
    }

    fn buildFinishedBody(self: *Engine) EngineError![]u8 {
        const secret_to_use: TrafficSecret = self.handshake_write_secret orelse return error.MissingKeyExchangeSecret;
        switch (secret_to_use) {
            .sha256 => |secret| {
                const transcript_hash = self.transcriptDigestSha256();
                const fin_key = keyschedule.finishedKey(.tls_aes_128_gcm_sha256, secret);
                const verify = keyschedule.finishedVerifyData(.tls_aes_128_gcm_sha256, fin_key, &transcript_hash);
                return try self.allocator.dupe(u8, &verify);
            },
            .sha384 => |secret| {
                const transcript_hash = self.transcriptDigestSha384();
                const fin_key = keyschedule.finishedKey(.tls_aes_256_gcm_sha384, secret);
                const verify = keyschedule.finishedVerifyData(.tls_aes_256_gcm_sha384, fin_key, &transcript_hash);
                return try self.allocator.dupe(u8, &verify);
            },
        }
    }

    fn verifyPeerFinished(self: *Engine, body: []const u8) EngineError!void {
        const hs_secret = self.handshake_read_secret orelse return error.MissingKeyExchangeSecret;
        const ok = switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => switch (hs_secret) {
                .sha256 => |secret| blk: {
                    const transcript_hash = self.transcriptDigestSha256();
                    const fin_key = keyschedule.finishedKey(.tls_aes_128_gcm_sha256, secret);
                    break :blk keyschedule.verifyFinished(.tls_aes_128_gcm_sha256, fin_key, &transcript_hash, body);
                },
                .sha384 => false,
            },
            .tls_chacha20_poly1305_sha256 => switch (hs_secret) {
                .sha256 => |secret| blk: {
                    const transcript_hash = self.transcriptDigestSha256();
                    const fin_key = keyschedule.finishedKey(.tls_chacha20_poly1305_sha256, secret);
                    break :blk keyschedule.verifyFinished(.tls_chacha20_poly1305_sha256, fin_key, &transcript_hash, body);
                },
                .sha384 => false,
            },
            .tls_aes_256_gcm_sha384 => switch (hs_secret) {
                .sha256 => false,
                .sha384 => |secret| blk: {
                    const transcript_hash = self.transcriptDigestSha384();
                    const fin_key = keyschedule.finishedKey(.tls_aes_256_gcm_sha384, secret);
                    break :blk keyschedule.verifyFinished(.tls_aes_256_gcm_sha384, fin_key, &transcript_hash, body);
                },
            },
        };

        if (!ok) return error.InvalidFinishedMessage;
    }

    /// Take ownership of a freshly built handshake body and enqueue its
    /// TLSPlaintext record (record/TCP mode) or its QUIC CRYPTO payload (quic
    /// mode). `body` is owned from the call on and freed exactly once on
    /// success and on every error path.
    fn enqueueHandshakeRecordOwned(self: *Engine, hs_type: state.HandshakeType, body: []u8) EngineError!void {
        defer self.allocator.free(body);
        const hs_len_u24 = handshake.writeU24(@as(u24, @intCast(body.len)));
        if (self.config.quic_mode) {
            // QUIC mode carries handshake messages in CRYPTO frames; the
            // record-mode TLSPlaintext copy has no reader (the adapter drains
            // only outbound_quic_handshakes) and must not be built or retained.
            const hs_header = [4]u8{ @intFromEnum(hs_type), hs_len_u24[0], hs_len_u24[1], hs_len_u24[2] };
            self.transcript.update(&hs_header);
            self.transcript.update(body);
            try self.enqueueOutboundQuicHandshake(hs_type, body);
            return;
        }
        const frame = blk: {
            const f = try self.allocator.alloc(u8, 5 + 4 + body.len);
            errdefer self.allocator.free(f);
            f[0] = @intFromEnum(record.ContentType.handshake);
            std.mem.writeInt(u16, f[1..3], record.tls_legacy_record_version, .big);
            std.mem.writeInt(u16, f[3..5], @as(u16, @intCast(4 + body.len)), .big);
            f[5] = @intFromEnum(hs_type);
            @memcpy(f[6..9], &hs_len_u24);
            @memcpy(f[9..], body);
            break :blk f;
        };
        self.transcript.update(frame[5..]);
        self.outbound_records.append(self.allocator, frame) catch |err| {
            self.allocator.free(frame);
            return err;
        };
    }

    /// Take ownership of a freshly built handshake body and enqueue its
    /// encrypted TLS record (record/TCP mode) or its QUIC CRYPTO payload (quic
    /// mode). `body` is owned from the call on and freed exactly once on
    /// success and on every error path.
    fn enqueueEncryptedHandshakeRecordOwned(self: *Engine, hs_type: state.HandshakeType, body: []u8) EngineError!void {
        defer self.allocator.free(body);
        if (self.hs_key_len == 0) return error.MissingKeyExchangeSecret;
        if (self.config.quic_mode) {
            // RFC 9001 §4.1.3: QUIC CRYPTO frames carry handshake messages
            // without TLS record fragmentation, so the 16 KiB record limit
            // does not apply; the handshake message limit does.
            if (body.len > handshake.max_handshake_bytes) return error.MessageTooLarge;
            const hs_len_u24 = handshake.writeU24(@as(u24, @intCast(body.len)));
            const hs_header = [4]u8{ @intFromEnum(hs_type), hs_len_u24[0], hs_len_u24[1], hs_len_u24[2] };
            self.transcript.update(&hs_header);
            self.transcript.update(body);
            try self.enqueueOutboundQuicHandshake(hs_type, body);
            return;
        }
        const hs_payload_len = 4 + body.len;
        const inner_len = hs_payload_len + 1;
        if (inner_len > record.max_plaintext) return error.RecordOverflow;

        var clear: [record.max_plaintext]u8 = undefined;
        clear[0] = @intFromEnum(hs_type);
        const hs_len_u24 = handshake.writeU24(@as(u24, @intCast(body.len)));
        @memcpy(clear[1..4], &hs_len_u24);
        @memcpy(clear[4 .. 4 + body.len], body);
        clear[hs_payload_len] = @intFromEnum(record.ContentType.handshake);

        const rec_len = 5 + inner_len + self.hs_tag_len;
        const nonce = buildTls13Nonce(self.hs_write_iv, self.hs_write_seq);
        var tag: [16]u8 = undefined;
        const frame = blk: {
            const f = try self.allocator.alloc(u8, rec_len);
            errdefer self.allocator.free(f);
            f[0] = @intFromEnum(record.ContentType.application_data);
            std.mem.writeInt(u16, f[1..3], record.tls_legacy_record_version, .big);
            std.mem.writeInt(u16, f[3..5], @as(u16, @intCast(inner_len + self.hs_tag_len)), .big);
            switch (self.config.suite) {
                .tls_aes_128_gcm_sha256 => {
                    const key = self.hs_write_key[0..16].*;
                    std.crypto.aead.aes_gcm.Aes128Gcm.encrypt(f[5 .. 5 + inner_len], &tag, clear[0..inner_len], f[0..5], nonce, key);
                },
                .tls_aes_256_gcm_sha384 => {
                    const key = self.hs_write_key[0..32].*;
                    std.crypto.aead.aes_gcm.Aes256Gcm.encrypt(f[5 .. 5 + inner_len], &tag, clear[0..inner_len], f[0..5], nonce, key);
                },
                .tls_chacha20_poly1305_sha256 => {
                    const key = self.hs_write_key[0..32].*;
                    std.crypto.aead.chacha_poly.ChaCha20Poly1305.encrypt(f[5 .. 5 + inner_len], &tag, clear[0..inner_len], f[0..5], nonce, key);
                },
            }
            @memcpy(f[5 + inner_len ..], &tag);
            break :blk f;
        };
        self.hs_write_seq = std.math.add(u64, self.hs_write_seq, 1) catch {
            self.allocator.free(frame);
            return error.SequenceOverflow;
        };

        self.transcript.update(clear[0..hs_payload_len]);
        self.outbound_records.append(self.allocator, frame) catch |err| {
            self.allocator.free(frame);
            return err;
        };
    }

    fn enqueueOutboundQuicHandshake(
        self: *Engine,
        hs_type: state.HandshakeType,
        body: []const u8,
    ) EngineError!void {
        const payload_len = 4 + body.len;
        var payload = try self.allocator.alloc(u8, payload_len);
        errdefer self.allocator.free(payload);
        payload[0] = @intFromEnum(hs_type);
        const hs_len_u24 = handshake.writeU24(@as(u24, @intCast(body.len)));
        @memcpy(payload[1..4], &hs_len_u24);
        @memcpy(payload[4..], body);
        try self.outbound_quic_handshakes.append(self.allocator, .{
            .level = quicLevelForHandshakeType(hs_type),
            .payload = payload,
        });
    }

    fn deriveConnectedKeyScheduleStages(self: *Engine) EngineError!void {
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const digest = self.transcriptDigestSha256();
                const empty_digest = emptyTranscriptHashSha256();
                const zeros = [_]u8{0} ** 32;
                const ikm = try self.keyExchangeIkm();
                const early = self.deriveEarlySecretSha256(.tls_aes_128_gcm_sha256);
                const derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, early, "derived", &empty_digest);
                const hs_base = keyschedule.extract(.tls_aes_128_gcm_sha256, &derived, ikm);
                const master_derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, hs_base, "derived", &empty_digest);
                const master = keyschedule.extract(.tls_aes_128_gcm_sha256, &master_derived, &zeros);
                const client_ap = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, master, "c ap traffic", &digest);
                const server_ap = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, master, "s ap traffic", &digest);
                self.early_secret = .{ .sha256 = early };
                self.master_secret = .{ .sha256 = master };
                self.exporter_master_secret = .{ .sha256 = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, master, "exp master", &digest) };
                self.installApplicationSecrets(
                    .{ .sha256 = client_ap },
                    .{ .sha256 = server_ap },
                );
            },
            .tls_chacha20_poly1305_sha256 => {
                const digest = self.transcriptDigestSha256();
                const empty_digest = emptyTranscriptHashSha256();
                const zeros = [_]u8{0} ** 32;
                const ikm = try self.keyExchangeIkm();
                const early = self.deriveEarlySecretSha256(.tls_chacha20_poly1305_sha256);
                const derived = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, early, "derived", &empty_digest);
                const hs_base = keyschedule.extract(.tls_chacha20_poly1305_sha256, &derived, ikm);
                const master_derived = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, hs_base, "derived", &empty_digest);
                const master = keyschedule.extract(.tls_chacha20_poly1305_sha256, &master_derived, &zeros);
                const client_ap = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, master, "c ap traffic", &digest);
                const server_ap = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, master, "s ap traffic", &digest);
                self.early_secret = .{ .sha256 = early };
                self.master_secret = .{ .sha256 = master };
                self.exporter_master_secret = .{ .sha256 = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, master, "exp master", &digest) };
                self.installApplicationSecrets(
                    .{ .sha256 = client_ap },
                    .{ .sha256 = server_ap },
                );
            },
            .tls_aes_256_gcm_sha384 => {
                const digest = self.transcriptDigestSha384();
                const empty_digest = emptyTranscriptHashSha384();
                const zeros = [_]u8{0} ** 48;
                const ikm = try self.keyExchangeIkm();
                const early = self.deriveEarlySecretSha384();
                const derived = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, early, "derived", &empty_digest);
                const hs_base = keyschedule.extract(.tls_aes_256_gcm_sha384, &derived, ikm);
                const master_derived = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, hs_base, "derived", &empty_digest);
                const master = keyschedule.extract(.tls_aes_256_gcm_sha384, &master_derived, &zeros);
                const client_ap = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, master, "c ap traffic", &digest);
                const server_ap = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, master, "s ap traffic", &digest);
                self.early_secret = .{ .sha384 = early };
                self.master_secret = .{ .sha384 = master };
                self.exporter_master_secret = .{ .sha384 = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, master, "exp master", &digest) };
                self.installApplicationSecrets(
                    .{ .sha384 = client_ap },
                    .{ .sha384 = server_ap },
                );
            },
        }
    }

    fn derivePreApplicationKeyScheduleStages(self: *Engine) EngineError!void {
        return switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => blk: {
                const digest = self.transcriptDigestSha256();
                const empty_digest = emptyTranscriptHashSha256();
                const ikm = try self.keyExchangeIkm();
                const early = self.deriveEarlySecretSha256(.tls_aes_128_gcm_sha256);
                const derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, early, "derived", &empty_digest);
                const hs_base = keyschedule.extract(.tls_aes_128_gcm_sha256, &derived, ikm);
                const client_hs_traffic = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, hs_base, "c hs traffic", &digest);
                const server_hs_traffic = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, hs_base, "s hs traffic", &digest);
                self.early_secret = .{ .sha256 = early };
                self.installHandshakeTrafficSecrets(
                    .{ .sha256 = client_hs_traffic },
                    .{ .sha256 = server_hs_traffic },
                );
                break :blk;
            },
            .tls_chacha20_poly1305_sha256 => blk: {
                const digest = self.transcriptDigestSha256();
                const empty_digest = emptyTranscriptHashSha256();
                const ikm = try self.keyExchangeIkm();
                const early = self.deriveEarlySecretSha256(.tls_chacha20_poly1305_sha256);
                const derived = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, early, "derived", &empty_digest);
                const hs_base = keyschedule.extract(.tls_chacha20_poly1305_sha256, &derived, ikm);
                const client_hs_traffic = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, hs_base, "c hs traffic", &digest);
                const server_hs_traffic = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, hs_base, "s hs traffic", &digest);
                self.early_secret = .{ .sha256 = early };
                self.installHandshakeTrafficSecrets(
                    .{ .sha256 = client_hs_traffic },
                    .{ .sha256 = server_hs_traffic },
                );
                break :blk;
            },
            .tls_aes_256_gcm_sha384 => blk: {
                const digest = self.transcriptDigestSha384();
                const empty_digest = emptyTranscriptHashSha384();
                const ikm = try self.keyExchangeIkm();
                const early = self.deriveEarlySecretSha384();
                const derived = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, early, "derived", &empty_digest);
                const hs_base = keyschedule.extract(.tls_aes_256_gcm_sha384, &derived, ikm);
                const client_hs_traffic = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, hs_base, "c hs traffic", &digest);
                const server_hs_traffic = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, hs_base, "s hs traffic", &digest);
                self.early_secret = .{ .sha384 = early };
                self.installHandshakeTrafficSecrets(
                    .{ .sha384 = client_hs_traffic },
                    .{ .sha384 = server_hs_traffic },
                );
                break :blk;
            },
        };
    }

    fn deriveEarlySecretSha256(
        self: *Engine,
        comptime suite: keyschedule.CipherSuite,
    ) keyschedule.SecretType(suite) {
        comptime std.debug.assert(suite == .tls_aes_128_gcm_sha256 or suite == .tls_chacha20_poly1305_sha256);
        const zeros = [_]u8{0} ** 32;
        if (self.selected_resumption_psk) |psk| {
            const psk_bytes = switch (psk) {
                .sha256 => |bytes| bytes,
                .sha384 => unreachable,
            };
            return keyschedule.extract(suite, &zeros, &psk_bytes);
        }
        return keyschedule.extract(suite, &zeros, &zeros);
    }

    fn deriveEarlySecretSha384(self: *Engine) keyschedule.SecretType(.tls_aes_256_gcm_sha384) {
        const zeros = [_]u8{0} ** 48;
        if (self.selected_resumption_psk) |psk| {
            const psk_bytes = switch (psk) {
                .sha256 => unreachable,
                .sha384 => |bytes| bytes,
            };
            return keyschedule.extract(.tls_aes_256_gcm_sha384, &zeros, &psk_bytes);
        }
        return keyschedule.extract(.tls_aes_256_gcm_sha384, &zeros, &zeros);
    }

    fn captureClientHelloHash(self: *Engine) void {
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256, .tls_chacha20_poly1305_sha256 => {
                const digest = self.transcriptDigestSha256();
                @memcpy(self.client_hello_hash[0..32], &digest);
                self.client_hello_hash_len = 32;
            },
            .tls_aes_256_gcm_sha384 => {
                const digest = self.transcriptDigestSha384();
                @memcpy(self.client_hello_hash[0..48], &digest);
                self.client_hello_hash_len = 48;
            },
        }
    }

    fn earlyPsk(self: *const Engine) ?TrafficSecret {
        if (self.selected_resumption_psk) |psk| return psk;
        if (self.config.resumption_ticket) |ticket| return ticket.resumption_secret;
        return null;
    }

    fn deriveEarlyTrafficSecret(self: *Engine) void {
        if (self.client_hello_hash_len == 0) return;
        // RFC 8446 §4.2.10: early traffic keys exist only for an OFFERED
        // (client) and ACCEPTED (server) 0-RTT exchange. Deriving them for a
        // plain PSK resumption without an early_data offer would hand the QUIC
        // layer keys no packet may legally use — and on the server side it
        // would decrypt 0-RTT flights the server never agreed to accept.
        if (self.config.role == .client and !self.early_data_offered) return;
        if (self.config.role == .server and !self.early_data_accepted) return;
        const psk = self.earlyPsk() orelse return;
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const zeros = [_]u8{0} ** 32;
                const psk_bytes = switch (psk) {
                    .sha256 => |b| b,
                    .sha384 => return,
                };
                const early = keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, &psk_bytes);
                var ch_hash: [32]u8 = undefined;
                @memcpy(&ch_hash, self.client_hello_hash[0..32]);
                const secret = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, early, "c e traffic", &ch_hash);
                if (self.config.role == .client) {
                    self.early_write_secret = .{ .sha256 = secret };
                } else {
                    self.early_read_secret = .{ .sha256 = secret };
                }
            },
            .tls_chacha20_poly1305_sha256 => {
                const zeros = [_]u8{0} ** 32;
                const psk_bytes = switch (psk) {
                    .sha256 => |b| b,
                    .sha384 => return,
                };
                const early = keyschedule.extract(.tls_chacha20_poly1305_sha256, &zeros, &psk_bytes);
                var ch_hash: [32]u8 = undefined;
                @memcpy(&ch_hash, self.client_hello_hash[0..32]);
                const secret = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, early, "c e traffic", &ch_hash);
                if (self.config.role == .client) {
                    self.early_write_secret = .{ .sha256 = secret };
                } else {
                    self.early_read_secret = .{ .sha256 = secret };
                }
            },
            .tls_aes_256_gcm_sha384 => {
                const zeros = [_]u8{0} ** 48;
                const psk_bytes = switch (psk) {
                    .sha256 => return,
                    .sha384 => |b| b,
                };
                const early = keyschedule.extract(.tls_aes_256_gcm_sha384, &zeros, &psk_bytes);
                var ch_hash: [48]u8 = undefined;
                @memcpy(&ch_hash, self.client_hello_hash[0..48]);
                const secret = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, early, "c e traffic", &ch_hash);
                if (self.config.role == .client) {
                    self.early_write_secret = .{ .sha384 = secret };
                } else {
                    self.early_read_secret = .{ .sha384 = secret };
                }
            },
        }
    }

    fn deriveResumptionMasterSecret(self: *Engine) EngineError!void {
        const master = self.master_secret orelse return;
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => switch (master) {
                .sha256 => |secret| {
                    const digest = self.transcriptDigestSha256();
                    self.resumption_master_secret = .{ .sha256 = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, secret, "res master", &digest) };
                },
                .sha384 => return error.MissingKeyExchangeSecret,
            },
            .tls_chacha20_poly1305_sha256 => switch (master) {
                .sha256 => |secret| {
                    const digest = self.transcriptDigestSha256();
                    self.resumption_master_secret = .{ .sha256 = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, secret, "res master", &digest) };
                },
                .sha384 => return error.MissingKeyExchangeSecret,
            },
            .tls_aes_256_gcm_sha384 => switch (master) {
                .sha256 => return error.MissingKeyExchangeSecret,
                .sha384 => |secret| {
                    const digest = self.transcriptDigestSha384();
                    self.resumption_master_secret = .{ .sha384 = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, secret, "res master", &digest) };
                },
            },
        }
    }

    fn installHandshakeTrafficSecrets(self: *Engine, client_secret: TrafficSecret, server_secret: TrafficSecret) void {
        if (self.config.role == .client) {
            self.handshake_write_secret = client_secret;
            self.handshake_read_secret = server_secret;
        } else {
            self.handshake_write_secret = server_secret;
            self.handshake_read_secret = client_secret;
        }

        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const write_secret = switch (self.handshake_write_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const read_secret = switch (self.handshake_read_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const w_key = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, write_secret, "key", "", 16);
                const r_key = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, read_secret, "key", "", 16);
                const w_iv = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, write_secret, "iv", "", 12);
                const r_iv = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, read_secret, "iv", "", 12);
                @memset(self.hs_write_key[0..], 0);
                @memset(self.hs_read_key[0..], 0);
                @memcpy(self.hs_write_key[0..16], &w_key);
                @memcpy(self.hs_read_key[0..16], &r_key);
                @memcpy(self.hs_write_iv[0..], &w_iv);
                @memcpy(self.hs_read_iv[0..], &r_iv);
                self.hs_key_len = 16;
            },
            .tls_aes_256_gcm_sha384 => {
                const write_secret = switch (self.handshake_write_secret.?) {
                    .sha256 => unreachable,
                    .sha384 => |s| s,
                };
                const read_secret = switch (self.handshake_read_secret.?) {
                    .sha256 => unreachable,
                    .sha384 => |s| s,
                };
                const w_key = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, write_secret, "key", "", 32);
                const r_key = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, read_secret, "key", "", 32);
                const w_iv = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, write_secret, "iv", "", 12);
                const r_iv = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, read_secret, "iv", "", 12);
                @memcpy(self.hs_write_key[0..32], &w_key);
                @memcpy(self.hs_read_key[0..32], &r_key);
                @memcpy(self.hs_write_iv[0..], &w_iv);
                @memcpy(self.hs_read_iv[0..], &r_iv);
                self.hs_key_len = 32;
            },
            .tls_chacha20_poly1305_sha256 => {
                const write_secret = switch (self.handshake_write_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const read_secret = switch (self.handshake_read_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const w_key = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, write_secret, "key", "", 32);
                const r_key = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, read_secret, "key", "", 32);
                const w_iv = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, write_secret, "iv", "", 12);
                const r_iv = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, read_secret, "iv", "", 12);
                @memcpy(self.hs_write_key[0..32], &w_key);
                @memcpy(self.hs_read_key[0..32], &r_key);
                @memcpy(self.hs_write_iv[0..], &w_iv);
                @memcpy(self.hs_read_iv[0..], &r_iv);
                self.hs_key_len = 32;
            },
        }
        self.hs_tag_len = 16;
        self.hs_write_seq = 0;
        self.hs_read_seq = 0;
        if (self.config.quic_mode and !self.observed_quic_handshake_key_ready) {
            self.observed_quic_handshake_key_ready = true;
            self.pending_quic_handshake_key_ready = true;
        }
    }

    fn keyExchangeIkm(self: *Engine) EngineError![]const u8 {
        if (self.key_exchange_secret) |*secret| return secret[0..];
        return error.MissingKeyExchangeSecret;
    }

    fn ensureApplicationTrafficReady(self: *Engine) EngineError!void {
        if (self.machine.state != .connected) return error.ApplicationCipherNotReady;
        if (self.app_key_len != 0) return;
        try self.deriveConnectedKeyScheduleStages();
        if (self.app_key_len == 0) return error.ApplicationCipherNotReady;
    }

    fn installApplicationSecrets(self: *Engine, client_secret: TrafficSecret, server_secret: TrafficSecret) void {
        if (self.config.role == .client) {
            self.app_write_secret = client_secret;
            self.app_read_secret = server_secret;
        } else {
            self.app_write_secret = server_secret;
            self.app_read_secret = client_secret;
        }

        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const write_secret = switch (self.app_write_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const read_secret = switch (self.app_read_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const w_key = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, write_secret, "key", "", 16);
                const r_key = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, read_secret, "key", "", 16);
                const w_iv = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, write_secret, "iv", "", 12);
                const r_iv = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, read_secret, "iv", "", 12);
                @memset(self.app_write_key[0..], 0);
                @memset(self.app_read_key[0..], 0);
                @memcpy(self.app_write_key[0..16], &w_key);
                @memcpy(self.app_read_key[0..16], &r_key);
                @memcpy(self.app_write_iv[0..], &w_iv);
                @memcpy(self.app_read_iv[0..], &r_iv);
                self.app_key_len = 16;
                self.latest_secret = self.app_write_secret;
            },
            .tls_aes_256_gcm_sha384 => {
                const write_secret = switch (self.app_write_secret.?) {
                    .sha256 => unreachable,
                    .sha384 => |s| s,
                };
                const read_secret = switch (self.app_read_secret.?) {
                    .sha256 => unreachable,
                    .sha384 => |s| s,
                };
                const w_key = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, write_secret, "key", "", 32);
                const r_key = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, read_secret, "key", "", 32);
                const w_iv = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, write_secret, "iv", "", 12);
                const r_iv = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, read_secret, "iv", "", 12);
                @memcpy(self.app_write_key[0..32], &w_key);
                @memcpy(self.app_read_key[0..32], &r_key);
                @memcpy(self.app_write_iv[0..], &w_iv);
                @memcpy(self.app_read_iv[0..], &r_iv);
                self.app_key_len = 32;
                self.latest_secret = self.app_write_secret;
            },
            .tls_chacha20_poly1305_sha256 => {
                const write_secret = switch (self.app_write_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const read_secret = switch (self.app_read_secret.?) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const w_key = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, write_secret, "key", "", 32);
                const r_key = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, read_secret, "key", "", 32);
                const w_iv = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, write_secret, "iv", "", 12);
                const r_iv = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, read_secret, "iv", "", 12);
                @memcpy(self.app_write_key[0..32], &w_key);
                @memcpy(self.app_read_key[0..32], &r_key);
                @memcpy(self.app_write_iv[0..], &w_iv);
                @memcpy(self.app_read_iv[0..], &r_iv);
                self.app_key_len = 32;
                self.latest_secret = self.app_write_secret;
            },
        }
        self.app_tag_len = 16;
        self.app_write_seq = 0;
        self.app_read_seq = 0;
        if (self.config.quic_mode and !self.observed_quic_application_key_ready) {
            self.observed_quic_application_key_ready = true;
            self.pending_quic_application_key_ready = true;
        }
    }

    fn ratchetReadTrafficSecret(self: *Engine) void {
        const cur = self.app_read_secret orelse return;
        self.app_read_secret = switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => switch (cur) {
                .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, secret, "traffic upd", "", 32) },
                .sha384 => unreachable,
            },
            .tls_chacha20_poly1305_sha256 => switch (cur) {
                .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, secret, "traffic upd", "", 32) },
                .sha384 => unreachable,
            },
            .tls_aes_256_gcm_sha384 => switch (cur) {
                .sha256 => unreachable,
                .sha384 => |secret| .{ .sha384 = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, secret, "traffic upd", "", 48) },
            },
        };
        const read = self.app_read_secret.?;
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const sec = switch (read) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const key = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, sec, "key", "", 16);
                const iv = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, sec, "iv", "", 12);
                @memcpy(self.app_read_key[0..16], &key);
                @memcpy(self.app_read_iv[0..], &iv);
            },
            .tls_aes_256_gcm_sha384 => {
                const sec = switch (read) {
                    .sha256 => unreachable,
                    .sha384 => |s| s,
                };
                const key = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, sec, "key", "", 32);
                const iv = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, sec, "iv", "", 12);
                @memcpy(self.app_read_key[0..32], &key);
                @memcpy(self.app_read_iv[0..], &iv);
            },
            .tls_chacha20_poly1305_sha256 => {
                const sec = switch (read) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const key = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, sec, "key", "", 32);
                const iv = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, sec, "iv", "", 12);
                @memcpy(self.app_read_key[0..32], &key);
                @memcpy(self.app_read_iv[0..], &iv);
            },
        }
        self.app_read_seq = 0;
    }

    fn ratchetWriteTrafficSecret(self: *Engine) void {
        const cur = self.app_write_secret orelse return;
        self.app_write_secret = switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => switch (cur) {
                .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, secret, "traffic upd", "", 32) },
                .sha384 => unreachable,
            },
            .tls_chacha20_poly1305_sha256 => switch (cur) {
                .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, secret, "traffic upd", "", 32) },
                .sha384 => unreachable,
            },
            .tls_aes_256_gcm_sha384 => switch (cur) {
                .sha256 => unreachable,
                .sha384 => |secret| .{ .sha384 = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, secret, "traffic upd", "", 48) },
            },
        };
        const write = self.app_write_secret.?;
        switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => {
                const sec = switch (write) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const key = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, sec, "key", "", 16);
                const iv = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, sec, "iv", "", 12);
                @memcpy(self.app_write_key[0..16], &key);
                @memcpy(self.app_write_iv[0..], &iv);
            },
            .tls_aes_256_gcm_sha384 => {
                const sec = switch (write) {
                    .sha256 => unreachable,
                    .sha384 => |s| s,
                };
                const key = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, sec, "key", "", 32);
                const iv = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, sec, "iv", "", 12);
                @memcpy(self.app_write_key[0..32], &key);
                @memcpy(self.app_write_iv[0..], &iv);
            },
            .tls_chacha20_poly1305_sha256 => {
                const sec = switch (write) {
                    .sha256 => |s| s,
                    .sha384 => unreachable,
                };
                const key = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, sec, "key", "", 32);
                const iv = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, sec, "iv", "", 12);
                @memcpy(self.app_write_key[0..32], &key);
                @memcpy(self.app_write_iv[0..], &iv);
            },
        }
        self.app_write_seq = 0;
        self.latest_secret = self.app_write_secret;
        self.emitDebugKeyLog(self.keylogNextLabel());
    }

    fn zeroizeApplicationTrafficState(self: *Engine) void {
        std.crypto.secureZero(u8, self.app_write_key[0..]);
        std.crypto.secureZero(u8, self.app_read_key[0..]);
        std.crypto.secureZero(u8, self.app_write_iv[0..]);
        std.crypto.secureZero(u8, self.app_read_iv[0..]);
        // Scrub before null: clearing the slot alone leaves the secret bytes
        // in Engine memory.
        self.zeroizeSecretSlot(&self.app_write_secret);
        self.zeroizeSecretSlot(&self.app_read_secret);
        self.app_key_len = 0;
        self.app_tag_len = 16;
        self.app_read_seq = 0;
        self.app_write_seq = 0;
        self.pending_quic_application_key_ready = false;
        self.observed_quic_application_key_ready = false;
    }

    fn zeroizeHandshakeTrafficState(self: *Engine) void {
        std.crypto.secureZero(u8, self.hs_write_key[0..]);
        std.crypto.secureZero(u8, self.hs_read_key[0..]);
        std.crypto.secureZero(u8, self.hs_write_iv[0..]);
        std.crypto.secureZero(u8, self.hs_read_iv[0..]);
        self.hs_key_len = 0;
        self.hs_tag_len = 16;
        self.hs_write_seq = 0;
        self.hs_read_seq = 0;
        self.pending_quic_handshake_key_ready = false;
        self.observed_quic_handshake_key_ready = false;
    }

    fn transcriptDigestSha256(self: *Engine) [32]u8 {
        const hasher = switch (self.transcript) {
            .sha256 => |h| h,
            .sha384 => unreachable,
        };
        var digest: [32]u8 = undefined;
        var h = hasher;
        h.final(&digest);
        return digest;
    }

    fn transcriptDigestSha384(self: *Engine) [48]u8 {
        const hasher = switch (self.transcript) {
            .sha256 => unreachable,
            .sha384 => |h| h,
        };
        var digest: [48]u8 = undefined;
        var h = hasher;
        h.final(&digest);
        return digest;
    }

    fn emptyTranscriptHashSha256() [32]u8 {
        var digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash("", &digest, .{});
        return digest;
    }

    fn emptyTranscriptHashSha384() [48]u8 {
        var digest: [48]u8 = undefined;
        std.crypto.hash.sha2.Sha384.hash("", &digest, .{});
        return digest;
    }

    fn ratchetLatestTrafficSecret(self: *Engine) void {
        const cur = self.latest_secret orelse return;
        self.latest_secret = switch (self.config.suite) {
            .tls_aes_128_gcm_sha256 => switch (cur) {
                .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, secret, "traffic upd", "", 32) },
                .sha384 => unreachable,
            },
            .tls_chacha20_poly1305_sha256 => switch (cur) {
                .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, secret, "traffic upd", "", 32) },
                .sha384 => unreachable,
            },
            .tls_aes_256_gcm_sha384 => switch (cur) {
                .sha256 => unreachable,
                .sha384 => |secret| .{ .sha384 = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, secret, "traffic upd", "", 48) },
            },
        };
        self.emitDebugKeyLog(self.keylogNextLabel());
    }

    fn keylogInitialLabel(self: Engine) []const u8 {
        return switch (self.config.role) {
            .client => "CLIENT_TRAFFIC_SECRET_0",
            .server => "SERVER_TRAFFIC_SECRET_0",
        };
    }

    fn keylogNextLabel(self: Engine) []const u8 {
        return switch (self.config.role) {
            .client => "CLIENT_TRAFFIC_SECRET_N",
            .server => "SERVER_TRAFFIC_SECRET_N",
        };
    }

    fn emitDebugKeyLog(self: *Engine, label: []const u8) void {
        if (builtin.mode != .Debug) return;
        if (!self.config.enable_debug_keylog) return;
        const cb = self.config.keylog_callback orelse return;
        const secret = self.latest_secret orelse return;
        switch (secret) {
            .sha256 => |s| cb(label, s[0..], self.config.keylog_userdata),
            .sha384 => |s| cb(label, s[0..], self.config.keylog_userdata),
        }
    }

    fn clearEarlyDataTicket(self: *Engine) void {
        self.early_data_ticket_armed = false;
        self.early_data_idempotent = false;
        self.early_data_within_window = true;
    }

    fn clearNewSessionTickets(self: *Engine) void {
        while (self.new_session_tickets.items.len > 0) {
            var ticket = self.new_session_tickets.orderedRemove(0);
            ticket.deinit(self.allocator);
        }
        self.new_session_tickets.deinit(self.allocator);
        self.new_session_ticket_bytes = 0;
    }

    fn captureNewSessionTicket(self: *Engine, nst: messages.NewSessionTicketMsg) EngineError!void {
        if (self.config.role != .client) return error.InvalidNewSessionTicketMessage;
        if (nst.ticket.len == 0) return error.InvalidNewSessionTicketMessage;
        if (nst.ticket.len > self.config.early_data.max_ticket_len) return error.ResumptionTicketTooLarge;
        // RFC 8446 §4.6.1: a ticket with lifetime 0 is discarded at once
        // (not an error); a lifetime above 604800 seconds counts as 604800.
        if (nst.ticket_lifetime == 0) return;
        const ticket_lifetime: u32 = @min(nst.ticket_lifetime, 604800);

        const quic_0rtt_allowed = try self.parseQuicNewSessionTicketEarlyData(nst.extensions);
        const resumption_secret = if (self.resumption_master_secret) |master|
            deriveResumptionPsk(self.config.suite, master, nst.ticket_nonce) catch return error.InvalidResumptionTicket
        else
            null;
        const ticket_nonce = try self.allocator.dupe(u8, nst.ticket_nonce);
        errdefer self.allocator.free(ticket_nonce);
        const ticket = try self.allocator.dupe(u8, nst.ticket);
        errdefer self.allocator.free(ticket);
        const server_name = if (self.effectiveExpectedServerName()) |name|
            try self.allocator.dupe(u8, name)
        else
            null;
        errdefer if (server_name) |name| self.allocator.free(name);
        const alpn_protocol = if (self.expectedAlpnSlice()) |alpn|
            try self.allocator.dupe(u8, alpn)
        else
            null;
        errdefer if (alpn_protocol) |alpn| self.allocator.free(alpn);
        const quic_transport_parameters = if (quic_0rtt_allowed) if (self.peer_quic_transport_parameters) |tp|
            try self.allocator.dupe(u8, tp)
        else
            null else null;
        errdefer if (quic_transport_parameters) |tp| self.allocator.free(tp);

        const info = NewSessionTicketInfo{
            .suite = self.config.suite,
            .ticket_lifetime = ticket_lifetime,
            .ticket_age_add = nst.ticket_age_add,
            .ticket_nonce = ticket_nonce,
            .ticket = ticket,
            .resumption_secret = resumption_secret,
            .received_at_unix = self.nowUnix(),
            .server_name = server_name,
            .alpn_protocol = alpn_protocol,
            .peer_raw_public_key = self.peer_raw_public_key,
            .local_raw_public_key = self.localRawPublicKey(),
            .quic_transport_parameters = quic_transport_parameters,
            .quic_0rtt_allowed = quic_0rtt_allowed,
        };

        const stored_bytes = storedNewSessionTicketBytes(info);
        if (stored_bytes > self.config.early_data.max_new_session_ticket_bytes) return error.ResumptionTicketTooLarge;
        while (self.new_session_tickets.items.len >= self.config.early_data.max_new_session_tickets or
            self.new_session_ticket_bytes + stored_bytes > self.config.early_data.max_new_session_ticket_bytes)
        {
            var evicted = self.new_session_tickets.orderedRemove(0);
            self.new_session_ticket_bytes -|= storedNewSessionTicketBytes(evicted);
            evicted.deinit(self.allocator);
        }
        self.new_session_tickets.append(self.allocator, info) catch |err| return err;
        self.new_session_ticket_bytes += stored_bytes;
    }

    fn parseQuicNewSessionTicketEarlyData(self: *const Engine, extensions: []const messages.Extension) EngineError!bool {
        const early_data_ext = findExtensionData(extensions, ext_early_data) orelse return false;
        if (!self.config.quic_mode) return true;
        if (early_data_ext.len != 4) return error.InvalidEarlyDataExtension;
        if (readU32(early_data_ext) != std.math.maxInt(u32)) return error.InvalidEarlyDataExtension;
        return true;
    }

    fn zeroizeLatestSecret(self: *Engine) void {
        if (self.latest_secret) |*secret| {
            switch (secret.*) {
                .sha256 => |*s| std.crypto.secureZero(u8, s[0..]),
                .sha384 => |*s| std.crypto.secureZero(u8, s[0..]),
            }
            self.latest_secret = null;
        }
    }

    fn zeroizeStagedSecrets(self: *Engine) void {
        self.zeroizeSecretSlot(&self.early_secret);
        self.zeroizeSecretSlot(&self.handshake_read_secret);
        self.zeroizeSecretSlot(&self.handshake_write_secret);
        self.zeroizeSecretSlot(&self.master_secret);
        self.zeroizeSecretSlot(&self.exporter_master_secret);
        self.zeroizeSecretSlot(&self.resumption_master_secret);
        self.zeroizeSecretSlot(&self.selected_resumption_psk);
        self.zeroizeSecretSlot(&self.early_read_secret);
        self.zeroizeSecretSlot(&self.early_write_secret);
        std.crypto.secureZero(u8, self.client_hello_hash[0..]);
        self.client_hello_hash_len = 0;
    }

    fn zeroizeKeyExchangeSecret(self: *Engine) void {
        if (self.key_exchange_secret) |*secret| {
            std.crypto.secureZero(u8, secret[0..]);
            self.key_exchange_secret = null;
        }
    }

    fn zeroizeClientEphemeralState(self: *Engine) void {
        if (self.client_x25519_secret_key) |*secret| {
            std.crypto.secureZero(u8, secret[0..]);
            self.client_x25519_secret_key = null;
        }
        if (self.client_p256_secret_key) |*secret| {
            std.crypto.secureZero(u8, secret[0..]);
            self.client_p256_secret_key = null;
        }
    }

    fn clearPeerLeafCertificate(self: *Engine) void {
        if (self.peer_leaf_certificate_der) |der| {
            std.crypto.secureZero(u8, der);
            self.allocator.free(der);
            self.peer_leaf_certificate_der = null;
        }
        self.peer_raw_public_key_candidate = null;
        self.peer_raw_public_key = null;
        self.saw_peer_certificate = false;
    }

    fn clearPeerQuicTransportParameters(self: *Engine) void {
        if (self.peer_quic_transport_parameters) |tp| {
            std.crypto.secureZero(u8, tp);
            self.allocator.free(tp);
            self.peer_quic_transport_parameters = null;
        }
    }

    fn setPeerQuicTransportParameters(self: *Engine, bytes: []const u8) std.mem.Allocator.Error!void {
        self.clearPeerQuicTransportParameters();
        self.peer_quic_transport_parameters = try self.allocator.dupe(u8, bytes);
    }

    fn clearRuntimeExpectedServerName(self: *Engine) void {
        if (self.runtime_expected_server_name) |name| {
            self.allocator.free(name);
            self.runtime_expected_server_name = null;
        }
    }

    fn clearPeerServerName(self: *Engine) void {
        if (self.peer_server_name) |name| {
            self.allocator.free(name);
            self.peer_server_name = null;
        }
    }

    fn setPeerServerName(self: *Engine, name: []const u8) EngineError!void {
        self.clearPeerServerName();
        self.peer_server_name = try self.allocator.dupe(u8, name);
    }

    /// Emit any key-ready events deferred since the last ingest. The pending
    /// flags are cleared only after every append succeeds: on an append
    /// failure the caller unwinds the sink back to its start length, and the
    /// still-set flags let a later ingest deliver the events.
    fn appendPendingQuicKeyReadyActions(self: *Engine, sink: *ActionSink) EngineError!void {
        const handshake_ready = self.pending_quic_handshake_key_ready;
        const application_ready = self.pending_quic_application_key_ready;
        if (handshake_ready) try sink.append(.{ .quic_key_ready = .handshake });
        if (application_ready) try sink.append(.{ .quic_key_ready = .application });
        self.pending_quic_handshake_key_ready = false;
        self.pending_quic_application_key_ready = false;
    }

    fn io(self: Engine) std.Io {
        return self.config.io orelse std.Io.Threaded.global_single_threaded.io();
    }

    fn nowUnix(self: Engine) i64 {
        if (self.config.peer_validation.now_unix) |f| return f();
        return std.Io.Clock.real.now(self.io()).toSeconds();
    }

    fn zeroizeSecretSlot(self: *Engine, slot: *?TrafficSecret) void {
        _ = self;
        if (slot.*) |*secret| {
            zeroizeTrafficSecret(secret);
            slot.* = null;
        }
    }

    fn snapshotQuicSecret(secret: ?TrafficSecret) ?QuicTrafficSecret {
        if (secret) |raw| {
            var out: QuicTrafficSecret = .{};
            switch (raw) {
                .sha256 => |bytes| {
                    @memcpy(out.bytes[0..bytes.len], bytes[0..]);
                    out.len = bytes.len;
                },
                .sha384 => |bytes| {
                    @memcpy(out.bytes[0..bytes.len], bytes[0..]);
                    out.len = bytes.len;
                },
            }
            return out;
        }
        return null;
    }

    fn capturePeerLeafCertificate(self: *Engine, cert: messages.CertificateMsg) EngineError!void {
        if (cert.entries.len == 0) return error.InvalidCertificateMessage;
        self.clearPeerLeafCertificate();
        self.peer_leaf_certificate_der = try self.allocator.dupe(u8, cert.entries[0].cert_data);
        if (self.peerUsesRawPublicKey()) {
            // RFC 7250 §3: a raw-public-key Certificate carries exactly one
            // entry (a certificate chain has no meaning for an RPK).
            if (cert.entries.len != 1) return error.InvalidCertificateMessage;
            self.peer_raw_public_key_candidate = rpk.decodeEd25519SubjectPublicKeyInfo(cert.entries[0].cert_data) catch return error.InvalidCertificateMessage;
        }
        self.saw_peer_certificate = true;
    }

    fn validateCertificateRequestContext(self: *const Engine, cert: messages.CertificateMsg) EngineError!void {
        _ = self;
        // This engine only implements in-handshake authentication. TLS 1.3
        // server certificates and client certificates sent in response to this
        // engine's empty CertificateRequest context must carry an empty
        // certificate_request_context. A non-empty context belongs to
        // post-handshake authentication and is not supported here.
        if (cert.request_context.len != 0) return error.InvalidCertificateMessage;
    }

    fn validatePeerCertificatePolicy(self: *Engine, cert_msg: messages.CertificateMsg) EngineError!void {
        if (self.peerUsesRawPublicKey()) return;
        // X.509 FR1 (A-B2) + FR3: production peer authentication always has
        // an anchor or a pin (`validateConfig` rejects the rest at
        // construction). Fail closed here as well for engines built by the
        // unchecked `init`:
        //   * a client-role engine with no trust store and no RPK pin never
        //     accepts a peer certificate, and an empty anchor bundle
        //     terminates no path;
        //   * a server-role engine that requires a peer certificate, did not
        //     negotiate RPK client certificates in raw-public-key mode, and
        //     has no pin and no non-empty anchor is running an X.509
        //     client-auth policy without an anchor — reject the presented
        //     client Certificate. Raw-public-key client auth is the only
        //     server client-auth mode that needs no anchor (the identity is
        //     the key), and it requires raw-public-key server credentials
        //     (`serverPresentsRawPublicKeyCredentials`) PLUS the RFC 7250
        //     client-certificate negotiation (`negotiated_client_raw_public_key`).
        if (!builtin.is_test) {
            if (self.config.role == .client) {
                const store = self.config.peer_validation.trust_store orelse return error.MissingPeerValidationPolicy;
                if (store.bundle.bytes.items.len == 0) return error.MissingPeerValidationPolicy;
            } else {
                const pv = self.config.peer_validation;
                const has_anchor = if (pv.trust_store) |store| store.bundle.bytes.items.len > 0 else false;
                const rpk_client_auth = serverPresentsRawPublicKeyCredentials(self.config) and
                    self.negotiated_client_raw_public_key;
                if (pv.require_peer_certificate and !rpk_client_auth and !has_anchor) {
                    return error.MissingPeerValidationPolicy;
                }
            }
        }
        const expected_server_name = self.effectiveExpectedServerName();
        const has_name_policy = self.config.role == .client and expected_server_name != null;
        const has_trust_policy = self.config.peer_validation.trust_store != null;
        const has_ocsp_policy = self.config.peer_validation.enforce_ocsp;
        if (!has_name_policy and !has_trust_policy and !has_ocsp_policy) return;

        if (cert_msg.entries.len == 0) return error.MissingPeerCertificate;
        if (cert_msg.entries.len > max_peer_chain_depth) return error.PeerCertificateValidationFailed;

        const now = self.nowUnix();
        const role: x509_path.Role = if (self.config.role == .client) .server_auth else .client_auth;
        var chain: [max_peer_chain_depth][]const u8 = undefined;
        for (cert_msg.entries, 0..) |entry, i| chain[i] = entry.cert_data;

        // Without a trust store there is no configured anchor to terminate at.
        // In test builds the bypass hooks neutralise one defense each; outside
        // `builtin.is_test` Options.bypass is a void field (x509_validation
        // B-4) and the shared validator runs with every check enabled.
        const anchors: x509_path.AnchorSet = if (self.config.peer_validation.trust_store) |store|
            x509_path.AnchorSet.fromBundle(&store.bundle)
        else
            .{ .list = &.{} };
        var x509_opts: x509_path.Options = .{
            .role = role,
            .server_name = if (role == .server_auth) expected_server_name else null,
            .now_sec = now,
            .anchors = anchors,
        };
        if (builtin.is_test) {
            x509_opts.bypass = .{
                .skip_chain = self.config.peer_validation.bypass_chain_verify,
                .skip_hostname = self.config.peer_validation.bypass_hostname_verify,
                .skip_trust = !has_trust_policy or self.config.peer_validation.bypass_trust_anchor,
            };
        }
        _ = x509_path.validate(chain[0..cert_msg.entries.len], x509_opts) catch |err| return mapCertificatePolicyError(err);

        const ocsp_bypassed = if (builtin.is_test) self.config.peer_validation.bypass_ocsp_check else false;
        if (!ocsp_bypassed and self.config.peer_validation.enforce_ocsp) {
            _ = certificate_validation.validateStapledOcsp(
                self.config.peer_validation.stapled_ocsp,
                now,
                .{
                    .allow_soft_fail_ocsp = self.config.peer_validation.allow_soft_fail_ocsp,
                },
            ) catch |err| switch (err) {
                error.Revoked => return error.CertificateRevoked,
                else => return error.CertificateStatusInvalid,
            };
        }
    }

    /// Map a shared-validator error to the TLS cause the alert lane's per-cause
    /// names expect (classifyErrorAlert is owned by that lane and not edited):
    /// Expired/NotYetValid/InvalidValidity -> certificate_expired;
    /// UnknownIssuer/AmbiguousPath/path-ordering -> unknown_ca;
    /// HostnameMismatch -> bad_certificate (bad_certificate);
    /// SignatureInvalid/algorithm -> decrypt_error;
    /// structural DER / extension encoding -> bad_certificate;
    /// policy violations (CA/keyCertSign/pathLen/name constraints/CA-as-leaf/
    /// EKU/KU) -> certificate_unknown (rustls maps webpki Other(...) there).
    fn mapCertificatePolicyError(err: x509_path.ValidationError) EngineError {
        return switch (err) {
            error.Expired, error.NotYetValid, error.InvalidValidity => error.CertificateExpired,
            error.UnknownIssuer, error.AmbiguousPath, error.MalformedAnchor, error.IssuerMismatch, error.DuplicateCertificate => error.CertificateUnknownIssuer,
            error.HostnameMismatch => error.CertificateHostMismatch,
            error.SignatureInvalid, error.SignatureAlgorithmUnsupported => error.CertificateBadSignature,
            error.TrailingData,
            error.MalformedDer,
            error.NonMinimalLength,
            error.Truncated,
            error.Overflow,
            error.DuplicateExtension,
            error.MalformedExtension,
            => error.CertificateEncodingInvalid,
            error.EmptyChain,
            error.ChainTooLong,
            error.UnsupportedCriticalExtension,
            error.NotACa,
            error.MissingKeyCertSign,
            error.PathLenExceeded,
            error.NameConstraintsViolation,
            error.LeafIsCa,
            error.LeafMissingDigitalSignature,
            error.LeafMissingEku,
            error.IssuerMissingEku,
            error.EmptyServerName,
            => error.PeerCertificateValidationFailed,
        };
    }

    fn peerCertificateIsRequired(self: Engine) bool {
        return self.config.peer_validation.requiresPeerCertificate();
    }

    /// RFC 7250: whether the PEER's certificate is a raw public key. A
    /// configured pin makes the peer's certificate raw; otherwise the
    /// certificate_type negotiation decides for the peer's side (the server
    /// certificate on a client, the client certificate on a server).
    fn peerUsesRawPublicKey(self: *const Engine) bool {
        if (self.config.peer_validation.expected_raw_public_key != null) return true;
        return switch (self.config.role) {
            .client => self.negotiated_server_raw_public_key,
            .server => self.negotiated_client_raw_public_key,
        };
    }

    fn peerRawPublicKeyCertificateIsRequired(self: Engine) bool {
        if (self.config.peer_validation.expected_raw_public_key != null) return true;
        return self.config.peer_validation.require_peer_certificate and
            self.config.peer_validation.trust_store == null and
            !self.config.peer_validation.enforce_ocsp;
    }

    fn certificateRequestOfferAlgorithms(self: *const Engine) []const u16 {
        if (self.config.certificate_request_signature_algorithms) |algorithms| return algorithms;
        return self.config.allowed_signature_algorithms;
    }

    fn clearCertificateRequestSignatureAlgorithmsOffer(self: *Engine) void {
        if (self.certificate_request_signature_algorithms_offer) |offer| {
            self.allocator.free(offer);
            self.certificate_request_signature_algorithms_offer = null;
        }
    }

    fn setCertificateRequestSignatureAlgorithmsOffer(self: *Engine, extension_data: []const u8) EngineError!void {
        try validateSignatureAlgorithmsExtension(extension_data);
        self.clearCertificateRequestSignatureAlgorithmsOffer();
        self.certificate_request_signature_algorithms_offer = try self.allocator.dupe(u8, extension_data);
    }

    fn requireCertificateRequestOfferedAlgorithm(self: *const Engine, algorithm: u16) EngineError!void {
        const offer = self.certificate_request_signature_algorithms_offer orelse return;
        if (!try signatureAlgorithmsContain(offer, algorithm)) return error.UnsupportedSignatureAlgorithm;
    }

    fn buildCertificateRequestBody(self: *Engine) EngineError![]u8 {
        const algorithms = self.certificateRequestOfferAlgorithms();
        if (!certificateRequestAlgorithmPolicyIsEncodable(algorithms)) return error.InvalidConfiguration;

        const sigalgs_data = try encodeSignatureAlgorithmsExtension(self.allocator, algorithms);
        defer self.allocator.free(sigalgs_data);

        const ext_payload_len = 4 + sigalgs_data.len;
        if (ext_payload_len > std.math.maxInt(u16)) return error.InvalidConfiguration;

        const body_len = 1 + 2 + ext_payload_len;
        var out = try self.allocator.alloc(u8, body_len);
        errdefer self.allocator.free(out);

        out[0] = 0x00;
        std.mem.writeInt(u16, out[1..3], @as(u16, @intCast(ext_payload_len)), .big);
        std.mem.writeInt(u16, out[3..5], ext_signature_algorithms, .big);
        std.mem.writeInt(u16, out[5..7], @as(u16, @intCast(sigalgs_data.len)), .big);
        @memcpy(out[7..], sigalgs_data);

        try self.setCertificateRequestSignatureAlgorithmsOffer(sigalgs_data);
        return out;
    }

    fn capturePeerCertificateRequestOffer(self: *Engine, body: []const u8) EngineError!void {
        if (body.len < 3) return error.InvalidCertificateMessage;
        const ctx_len: usize = body[0];
        if (ctx_len != 0) return error.InvalidCertificateMessage;
        if (1 + ctx_len + 2 > body.len) return error.InvalidCertificateMessage;

        const ext_len_offset = 1 + ctx_len;
        const ext_len = readU16(body[ext_len_offset..][0..2]);
        const ext_start = ext_len_offset + 2;
        if (ext_len < 2) return error.InvalidCertificateMessage;
        if (ext_start + ext_len != body.len) return error.InvalidCertificateMessage;

        var i = ext_start;
        const end = ext_start + ext_len;
        var found_sigalgs: ?[]const u8 = null;
        while (i + 4 <= end) {
            const ext_type = @as(u16, @intCast(readU16(body[i..][0..2])));
            const data_len = readU16(body[i + 2 ..][0..2]);
            i += 4;
            if (i + data_len > end) return error.InvalidCertificateMessage;
            const data = body[i .. i + data_len];
            i += data_len;
            if (ext_type == ext_signature_algorithms) {
                if (found_sigalgs != null) return error.InvalidCertificateMessage;
                found_sigalgs = data;
            }
        }
        if (i != end) return error.InvalidCertificateMessage;
        const sigalgs = found_sigalgs orelse return error.MissingCertificateRequestSignatureAlgorithms;
        try self.setCertificateRequestSignatureAlgorithmsOffer(sigalgs);
    }

    fn verifyPeerCertificateVerify(self: *Engine, algorithm: u16, signature: []const u8) EngineError!void {
        const leaf_der = self.peer_leaf_certificate_der orelse return error.MissingPeerCertificate;
        if (self.peer_raw_public_key_candidate) |peer_key_bytes| {
            if (algorithm != 0x0807 or signature.len != std.crypto.sign.Ed25519.Signature.encoded_length) return error.InvalidCertificateVerifyMessage;
            if (self.config.peer_validation.expected_raw_public_key) |expected| {
                // Pinned-key mismatch is a failed authentication, not a
                // decode error: decrypt_error (rustls error.rs:645-648).
                if (!std.crypto.timing_safe.eql([32]u8, expected, peer_key_bytes)) return error.InvalidCertificateVerifySignature;
            }
            const payload = try self.buildCertificateVerifyPayload(.peer);
            defer self.allocator.free(payload);
            const public_key = std.crypto.sign.Ed25519.PublicKey.fromBytes(peer_key_bytes) catch return error.InvalidCertificateVerifyMessage;
            const sig = std.crypto.sign.Ed25519.Signature.fromBytes(signature[0..64].*);
            sig.verify(payload, public_key) catch return error.InvalidCertificateVerifySignature;
            self.peer_raw_public_key = peer_key_bytes;
            return;
        }
        if (!isLikelyDerSequence(leaf_der)) return error.InvalidCertificateVerifyMessage;
        const cert: std.crypto.Certificate = .{ .buffer = leaf_der, .index = 0 };
        const parsed = cert.parse() catch return error.InvalidCertificateVerifyMessage;
        const payload = try self.buildCertificateVerifyPayload(.peer);
        defer self.allocator.free(payload);

        switch (algorithm) {
            0x0403, 0x0503 => try self.verifyEcdsaCertificateVerify(parsed, payload, signature, algorithm),
            0x0804, 0x0805, 0x0806 => try self.verifyRsaPssCertificateVerify(parsed, payload, signature, algorithm),
            0x0807 => try self.verifyEd25519CertificateVerify(parsed, payload, signature),
            // A scheme not TLS1.3-compatible / not supported by the verifier is
            // PeerMisbehaved -> illegal_parameter (webpki/verify.rs:195-197).
            else => return error.UnsupportedSignatureAlgorithm,
        }
    }

    const CertificateVerifyPerspective = enum {
        local,
        peer,
    };

    fn buildCertificateVerifyPayload(self: *Engine, perspective: CertificateVerifyPerspective) EngineError![]u8 {
        const local_context = switch (self.config.role) {
            .client => "TLS 1.3, client CertificateVerify",
            .server => "TLS 1.3, server CertificateVerify",
        };
        const peer_context = switch (self.config.role) {
            .client => "TLS 1.3, server CertificateVerify",
            .server => "TLS 1.3, client CertificateVerify",
        };
        const context = switch (perspective) {
            .local => local_context,
            .peer => peer_context,
        };

        var digest_256: [32]u8 = undefined;
        var digest_384: [48]u8 = undefined;
        const digest = switch (self.config.suite) {
            .tls_aes_128_gcm_sha256, .tls_chacha20_poly1305_sha256 => blk: {
                digest_256 = self.transcriptDigestSha256();
                break :blk digest_256[0..];
            },
            .tls_aes_256_gcm_sha384 => blk: {
                digest_384 = self.transcriptDigestSha384();
                break :blk digest_384[0..];
            },
        };

        const out_len = 64 + context.len + 1 + digest.len;
        var out = try self.allocator.alloc(u8, out_len);
        @memset(out[0..64], 0x20);
        @memcpy(out[64 .. 64 + context.len], context);
        out[64 + context.len] = 0x00;
        @memcpy(out[65 + context.len ..], digest);
        return out;
    }

    fn verifyEd25519CertificateVerify(
        self: *Engine,
        parsed: std.crypto.Certificate.Parsed,
        payload: []const u8,
        signature: []const u8,
    ) EngineError!void {
        _ = self;
        const Ed25519 = std.crypto.sign.Ed25519;
        // Certificate public key vs CertificateVerify scheme: rustls
        // UnsupportedSignatureAlgorithmForPublicKey -> decrypt_error
        // (webpki/mod.rs:98-109 -> error.rs:646-648).
        if (parsed.pub_key_algo != .curveEd25519) return error.InvalidCertificateVerifySignature;
        if (signature.len != Ed25519.Signature.encoded_length) return error.InvalidCertificateVerifyMessage;
        const sig = Ed25519.Signature.fromBytes(signature[0..Ed25519.Signature.encoded_length].*);
        const peer_pub = parsed.pubKey();
        if (peer_pub.len != Ed25519.PublicKey.encoded_length) return error.InvalidCertificateVerifyMessage;
        const pub_key = Ed25519.PublicKey.fromBytes(peer_pub[0..Ed25519.PublicKey.encoded_length].*) catch {
            return error.InvalidCertificateVerifyMessage;
        };
        sig.verify(payload, pub_key) catch return error.InvalidCertificateVerifySignature;
    }

    fn verifyEcdsaCertificateVerify(
        self: *Engine,
        parsed: std.crypto.Certificate.Parsed,
        payload: []const u8,
        signature: []const u8,
        algorithm: u16,
    ) EngineError!void {
        _ = self;
        const curve = switch (parsed.pub_key_algo) {
            .X9_62_id_ecPublicKey => |c| c,
            else => return error.InvalidCertificateVerifySignature,
        };
        const pub_key_bytes = parsed.pubKey();

        switch (algorithm) {
            0x0403 => {
                if (curve != .X9_62_prime256v1) return error.InvalidCertificateVerifySignature;
                const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P256, std.crypto.hash.sha2.Sha256);
                const sig = Ecdsa.Signature.fromDer(signature) catch return error.InvalidCertificateVerifyMessage;
                const pub_key = Ecdsa.PublicKey.fromSec1(pub_key_bytes) catch return error.InvalidCertificateVerifyMessage;
                var verifier = sig.verifier(pub_key) catch return error.InvalidCertificateVerifyMessage;
                verifier.update(payload);
                verifier.verify() catch return error.InvalidCertificateVerifySignature;
            },
            0x0503 => {
                if (curve != .secp384r1) return error.InvalidCertificateVerifySignature;
                const Ecdsa = std.crypto.sign.ecdsa.Ecdsa(std.crypto.ecc.P384, std.crypto.hash.sha2.Sha384);
                const sig = Ecdsa.Signature.fromDer(signature) catch return error.InvalidCertificateVerifyMessage;
                const pub_key = Ecdsa.PublicKey.fromSec1(pub_key_bytes) catch return error.InvalidCertificateVerifyMessage;
                var verifier = sig.verifier(pub_key) catch return error.InvalidCertificateVerifyMessage;
                verifier.update(payload);
                verifier.verify() catch return error.InvalidCertificateVerifySignature;
            },
            else => return error.InvalidCertificateVerifySignature,
        }
    }

    fn verifyRsaPssCertificateVerify(
        self: *Engine,
        parsed: std.crypto.Certificate.Parsed,
        payload: []const u8,
        signature: []const u8,
        algorithm: u16,
    ) EngineError!void {
        _ = self;
        switch (parsed.pub_key_algo) {
            .rsaEncryption, .rsassa_pss => {},
            else => return error.InvalidCertificateVerifySignature,
        }

        const Rsa = std.crypto.Certificate.rsa;
        const components = Rsa.PublicKey.parseDer(parsed.pubKey()) catch return error.InvalidCertificateVerifyMessage;
        const key = Rsa.PublicKey.fromBytes(components.exponent, components.modulus) catch return error.InvalidCertificateVerifyMessage;

        switch (components.modulus.len) {
            inline 128, 256, 384, 512 => |modulus_len| {
                if (signature.len != modulus_len) return error.InvalidCertificateVerifyMessage;
                const sig = Rsa.PSSSignature.fromBytes(modulus_len, signature);
                switch (algorithm) {
                    0x0804 => Rsa.PSSSignature.concatVerify(modulus_len, sig, &.{payload}, key, std.crypto.hash.sha2.Sha256) catch return error.InvalidCertificateVerifySignature,
                    0x0805 => Rsa.PSSSignature.concatVerify(modulus_len, sig, &.{payload}, key, std.crypto.hash.sha2.Sha384) catch return error.InvalidCertificateVerifySignature,
                    0x0806 => Rsa.PSSSignature.concatVerify(modulus_len, sig, &.{payload}, key, std.crypto.hash.sha2.Sha512) catch return error.InvalidCertificateVerifySignature,
                    else => return error.InvalidCertificateVerifySignature,
                }
            },
            else => return error.InvalidCertificateVerifyMessage,
        }
    }

    fn isLikelyDerSequence(der: []const u8) bool {
        if (der.len < 2) return false;
        if (der[0] != 0x30) return false;
        const len_octet = der[1];
        if ((len_octet & 0x80) == 0) {
            return der.len == 2 + @as(usize, len_octet);
        }
        const len_len = len_octet & 0x7f;
        if (len_len == 0 or len_len > 4) return false;
        const len_len_usize = @as(usize, len_len);
        if (der.len < 2 + len_len_usize) return false;
        var declared_len: usize = 0;
        var i: usize = 0;
        while (i < len_len_usize) : (i += 1) {
            declared_len = (declared_len << 8) | der[2 + i];
        }
        return der.len == 2 + len_len_usize + declared_len;
    }

    fn validateHandshakeBody(self: *Engine, handshake_type: state.HandshakeType, body: []const u8) EngineError!void {
        switch (handshake_type) {
            .server_hello => {
                // Validate Body
                var sh = messages.ServerHello.decode(self.allocator, body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidHelloMessage, };
                defer sh.deinit(self.allocator);

                // Detect Downgrade
                if (self.config.role == .client and hasDowngradeMarker(sh.random)) {
                    return error.DowngradeDetected;
                }

                if (self.config.role == .client) {
                    // RFC 8446 §4.1.3 / §4.1.4: the echoed legacy session id
                    // must be the one this client sent (always empty here).
                    if (sh.session_id_echo.len != 0) return error.InvalidSessionIdEcho;
                    if (sh.compression_method != 0x00) return error.InvalidCompressionMethod;

                    // Validate CipherSuite (Extension Structure)
                    if (sh.cipher_suite != configuredCipherSuiteCodepoint(self.config.suite)) {
                        return error.ConfiguredCipherSuiteMismatch;
                    }

                    if (messages.serverHelloHasHrrRandom(body)) {
                        try self.requireHrrExtensions(sh.extensions);
                    } else {
                        try self.requireServerHelloExtensions(sh.extensions);
                        try self.bindClientKeyExchangeSecret(sh.extensions);
                    }
                }
            },
            .client_hello => {
                var ch = messages.ClientHello.decode(self.allocator, body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidHelloMessage, };
                defer ch.deinit(self.allocator);

                if (self.config.role == .server) {
                    // Validate all the mandatory extension (SNI, key_share, supported_versions...etc)
                    if (!containsCipherSuite(ch.cipher_suites, configuredCipherSuiteCodepoint(self.config.suite))) {
                        return error.ConfiguredCipherSuiteMismatch;
                    }

                    try self.requireClientHelloExtensions(ch.compression_methods, ch.extensions);
                    try self.acceptClientPskOffer(ch, body);
                }
            },
            .certificate => {
                var cert = messages.CertificateMsg.decode(self.allocator, body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidCertificateMessage, };
                defer cert.deinit(self.allocator);

                try self.validateCertificateRequestContext(cert);
                // Policy BEFORE capture: a refused certificate must not leave
                // any trace (no leaf DER, no raw-key candidate, and
                // `saw_peer_certificate` stays false so a later Finished
                // cannot complete the handshake).
                errdefer self.clearPeerLeafCertificate();
                try self.validatePeerCertificatePolicy(cert);
                try self.capturePeerLeafCertificate(cert);
            },
            .certificate_verify => {
                var cert_verify = messages.CertificateVerifyMsg.decode(self.allocator, body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidCertificateVerifyMessage, };
                defer cert_verify.deinit(self.allocator);

                if (!self.isAllowedSignatureAlgorithm(cert_verify.algorithm)) {
                    return error.UnsupportedSignatureAlgorithm;
                }
                if (self.config.role == .server) {
                    try self.requireCertificateRequestOfferedAlgorithm(cert_verify.algorithm);
                }

                // Production always verifies CertificateVerify (X.509 FR1 /
                // A-B2: `enforce_certificate_verify` exists only under
                // `builtin.is_test`).
                const enforce_certificate_verify = if (builtin.is_test) self.config.peer_validation.enforce_certificate_verify else true;
                if (enforce_certificate_verify) {
                    try self.verifyPeerCertificateVerify(cert_verify.algorithm, cert_verify.signature);
                } else if (self.config.role == .client and self.peerCertificateIsRequired()) {
                    // `validateConfig` rejects this configuration, but the
                    // unchecked constructor can still build it. A client that
                    // requires the server's certificate never accepts a
                    // CertificateVerify it did not verify.
                    return error.InvalidConfiguration;
                }
            },
            .certificate_request => {
                if (self.config.role == .client) {
                    try self.capturePeerCertificateRequestOffer(body);
                }
            },
            .finished => {
                if (body.len != keyschedule.digestLen(self.config.suite)) {
                    return error.InvalidFinishedMessage;
                }

                // Either role: a peer whose certificate is required must have
                // presented one before its Finished counts. `saw_peer_certificate`
                // is set by a Certificate message, or by an accepted PSK whose
                // ticket carried the key authenticated in the original
                // handshake (the resumption exception). Without the client half
                // of this check a server that sends ServerHello,
                // EncryptedExtensions and Finished alone completes the
                // handshake on its own ECDHE share: the Finished MAC proves
                // nothing about the key the client dialed.
                if (self.peerCertificateIsRequired() and !self.saw_peer_certificate) {
                    return error.MissingPeerCertificate;
                }

                try self.verifyPeerFinished(body);
            },
            .encrypted_extensions => {
                var ee = messages.EncryptedExtensions.decode(self.allocator, body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidEncryptedExtensionsMessage, };
                defer ee.deinit(self.allocator);
                if (self.config.quic_mode and self.config.role == .client) {
                    try self.validateExpectedServerAlpn(ee.extensions);
                    const peer_tp = findExtensionData(ee.extensions, ext_quic_transport_parameters) orelse return error.MissingQuicTransportParameters;
                    try self.setPeerQuicTransportParameters(peer_tp);
                }
                if (self.config.role == .client) {
                    // RFC 8446 §4.2.10: an early_data extension here ACCEPTS our
                    // offer (its absence is a rejection — the handshake carries
                    // on without 0-RTT). An acceptance for an offer we never made
                    // is illegal and aborts; the QUIC layer must never install
                    // early keys off a forged verdict.
                    if (findExtensionData(ee.extensions, ext_early_data)) |early| {
                        if (early.len != 0) return error.InvalidEarlyDataExtension;
                        if (!self.early_data_offered) return error.UnexpectedEarlyDataExtension;
                        self.early_data_accepted = true;
                    }
                }
                if (self.config.role == .client and self.config.peer_validation.expected_raw_public_key != null and !self.resumed) {
                    const selection = findExtensionData(ee.extensions, rpk.server_certificate_type_extension) orelse return error.InvalidEncryptedExtensionsMessage;
                    if ((rpk.decodeSelection(selection) catch return error.InvalidEncryptedExtensionsMessage) != .raw_public_key) return error.InvalidEncryptedExtensionsMessage;
                    self.negotiated_server_raw_public_key = true;
                }
                if (self.config.role == .client and self.config.server_credentials != null and !self.resumed) {
                    if (findExtensionData(ee.extensions, rpk.client_certificate_type_extension)) |selection| {
                        if ((rpk.decodeSelection(selection) catch return error.InvalidEncryptedExtensionsMessage) != .raw_public_key) return error.InvalidEncryptedExtensionsMessage;
                        self.negotiated_client_raw_public_key = true;
                    }
                }
            },
            .new_session_ticket => {
                var nst = messages.NewSessionTicketMsg.decode(self.allocator, body) catch |err| switch (err) { error.OutOfMemory => return error.OutOfMemory, else => return error.InvalidNewSessionTicketMessage, };
                defer nst.deinit(self.allocator);
                try self.captureNewSessionTicket(nst);
            },
            else => {},
        }
    }

    fn isAllowedSignatureAlgorithm(self: Engine, algorithm: u16) bool {
        for (self.config.allowed_signature_algorithms) |allowed| {
            if (allowed == algorithm) return true;
        }
        return false;
    }

    fn acceptClientPskOffer(self: *Engine, hello: messages.ClientHello, body: []const u8) EngineError!void {
        _ = findExtensionData(hello.extensions, ext_pre_shared_key) orelse return;

        // Multi-identity offer: rustls iterates identities and selects the
        // first resumable one whose binder verifies (server/tls13.rs:287-316).
        const offer = try parseClientHelloPskOffer(body);
        if (offer.identity_count != offer.binder_count) return error.PskBinderCountMismatch;
        const psk_modes_data = findExtensionData(hello.extensions, ext_psk_key_exchange_modes) orelse
            return error.MissingPskKeyExchangeModes;
        const modes = try validatePskKeyExchangeModes(psk_modes_data);

        // RFC 8446 §4.2.11: the server may bound how many identities it
        // inspects. Walk identities and binders once, side by side, up to
        // `max_psk_identities`; the whole list was validated structurally above
        // and a longer offer simply falls back to a full handshake.
        // Test builds only: the structural walk visited every identity and
        // binder once (`identity_count + binder_count`).
        if (builtin.is_test) self.metrics.psk_identity_steps += offer.identity_count + offer.binder_count;
        var index: usize = 0;
        var identity_cursor: usize = offer.identities_start;
        var binder_cursor: usize = offer.binders_start;
        while (index < offer.identity_count and index < max_psk_identities) : (index += 1) {
            const identity = clientHelloPskIdentityAtCursor(body, offer, &identity_cursor) orelse return error.InvalidPreSharedKeyExtension;
            const binder_bytes = clientHelloPskBinderAtCursor(body, offer, &binder_cursor) orelse return error.InvalidPreSharedKeyExtension;
            if (builtin.is_test) {
                self.metrics.psk_identities_inspected += 1;
                self.metrics.psk_identity_steps += 1;
            }
            var resolved = self.resolveClientResumptionTicket(identity.identity) catch |err| switch (err) {
                error.InvalidResumptionTicket => continue,
                else => |e| return e,
            };
            defer resolved.deinit(self.allocator);
            const ticket = resolved.ticket;
            // RFC 8446 §4.2.11 / §4.6.1: a server that cannot use the offered
            // PSK MUST ignore the pre_shared_key extension and continue with a
            // full handshake; only a binder failure is fatal. Every
            // non-selection check below therefore declines (`continue`) before
            // any resumption state is written.
            if (ticket.suite != self.config.suite) continue;

            if (!std.mem.eql(u8, identity.identity, ticket.ticket)) continue;
            if (ticketAgeExpired(ticket, self.nowUnix())) continue;
            if (!ticketAgeWithinTolerance(
                ticket,
                identity.obfuscated_ticket_age,
                self.nowUnix(),
                self.config.resumption_ticket_age_tolerance_ms,
            )) continue;
            if (binder_bytes.len != keyschedule.digestLen(self.config.suite)) return error.InvalidPskBinderLength;

            if (ticket.server_name) |bound_name| {
                const sni = findExtensionData(hello.extensions, ext_server_name) orelse continue;
                const actual_name = try firstClientHelloServerName(sni);
                if (!std.mem.eql(u8, bound_name, actual_name)) continue;
            }
            if (ticket.alpn_protocol) |bound_alpn| {
                // RFC 8446 §4.2.11 / §4.6.1: a resumption PSK is bound to the
                // ALPN negotiated in the original connection. If this
                // ClientHello negotiates a different ALPN (or none), the
                // server MUST NOT resume with this PSK: it declines the offer
                // and continues with a full handshake instead of aborting.
                const alpn = findExtensionData(hello.extensions, ext_alpn) orelse continue;
                const selected = selectAlpnFromClientHello(alpn, self.config.server_alpn_preferences) catch continue;
                if (!std.mem.eql(u8, bound_alpn, selected)) continue;
            }
            if (self.config.quic_mode) {
                if (ticket.quic_transport_parameters != null) {
                    _ = findExtensionData(hello.extensions, ext_quic_transport_parameters) orelse return error.MissingQuicTransportParameters;
                }
            }
            const resumed_peer_key: ?[32]u8 = if (self.peerCertificateIsRequired()) blk: {
                const peer_key = ticket.peer_raw_public_key orelse continue;
                if (self.config.peer_validation.expected_raw_public_key) |expected_peer| {
                    if (!std.crypto.timing_safe.eql([32]u8, expected_peer, peer_key)) continue;
                }
                break :blk peer_key;
            } else null;

            const expected = try computePskBinder(self.config.suite, ticket.resumption_secret, body, offer.identities_end);
            const ok = switch (expected) {
                .sha256 => |bytes| timingSafeEql(bytes[0..], binder_bytes),
                .sha384 => |bytes| timingSafeEql(bytes[0..], binder_bytes),
            };
            if (!ok) return error.InvalidPskBinder;

            // rustls applies the psk_key_exchange_modes gate after the
            // per-identity ticket/binder check (server/tls13.rs:319-329): a
            // matched ticket with a bad binder still aborts decrypt_error,
            // while a matched ticket without psk_dhe_ke is declined (full
            // handshake, no resumption state).
            if (!modes.has_psk_dhe_ke) return;

            if (resumed_peer_key) |peer_key| {
                self.peer_raw_public_key = peer_key;
                self.saw_peer_certificate = true;
            }

            self.selected_resumption_0rtt_allowed = ticket.quic_0rtt_allowed;
            self.selected_resumption_received_at_unix = ticket.received_at_unix;
            self.selected_resumption_psk = ticket.resumption_secret;
            self.selected_resumption_identity = @intCast(index);
            self.resumed = true;
            return;
        }
    }

    fn resolveClientResumptionTicket(self: *Engine, identity: []const u8) EngineError!ResolvedResumptionTicket {
        if (self.config.resumption_ticket) |ticket| {
            if (!std.mem.eql(u8, identity, ticket.ticket)) return error.InvalidResumptionTicket;
            return .{ .ticket = ticket };
        }
        const manager = self.config.ticket_key_manager orelse return error.InvalidResumptionTicket;
        if (builtin.is_test) {
            if (identity.len >= ticket_keys.protected_ticket_overhead) self.metrics.psk_ticket_decryptions += 1;
        }
        var unprotected = manager.unprotect(
            self.allocator,
            self.nowUnix(),
            identity,
            resumption_ticket_protection_aad,
        ) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidResumptionTicket,
        };
        errdefer unprotected.deinit(self.allocator);
        const ticket = try decodeResumptionTicketPayload(unprotected.plaintext, identity);
        return .{
            .ticket = ticket,
            .unprotected = unprotected,
        };
    }

    fn requireClientHelloExtensions(self: *Engine, compression_methods: []const u8, extensions: []const messages.Extension) EngineError!void {
        // Missing supported_versions on a TLS1.3-only server: ProtocolVersion
        // (server/hs.rs:359-388).
        const supported_versions = findExtensionData(extensions, ext_supported_versions) orelse return error.MissingSupportedVersionsExtension;
        try validateClientHelloSupportedVersions(supported_versions);
        // SNI is optional: rustls/iroh treat a missing server_name as `None`.
        // A present extension is still validated and recorded for tickets.
        if (findExtensionData(extensions, ext_server_name)) |server_name| {
            try validateClientHelloServerNameExtension(server_name);
            try self.setPeerServerName(try firstClientHelloServerName(server_name));
        }
        // Missing key_share / supported_groups / signature_algorithms (or the
        // RPK certificate_type offer) are HandshakeFailure in rustls
        // (server/tls13.rs:153-161, server/hs.rs:548-588 -> :466-472,
        // server/hs.rs:742-753, server/hs.rs:298-300).
        const supported_groups = findExtensionData(extensions, ext_supported_groups) orelse return error.MissingRequiredClientHelloExtension;
        try validateClientHelloSupportedGroupsExtension(supported_groups, self.config.group_policy);
        const key_share = findExtensionData(extensions, ext_key_share) orelse return error.MissingRequiredClientHelloExtension;
        try validateClientHelloKeyShareExtension(key_share);
        try validateClientHelloKeyShareGroupsSubset(key_share, supported_groups, self.config.group_policy);
        if (findExtensionData(extensions, ext_alpn)) |alpn| {
            try validateClientHelloAlpnExtension(alpn);
        }
        if (self.config.quic_mode) {
            const peer_tp = findExtensionData(extensions, ext_quic_transport_parameters) orelse return error.MissingQuicTransportParameters;
            try self.setPeerQuicTransportParameters(peer_tp);
        }
        if (self.config.server_credentials) |credentials| {
            const signature_algorithms = findExtensionData(extensions, ext_signature_algorithms) orelse return error.MissingRequiredClientHelloExtension;
            try validateSignatureAlgorithmsExtension(signature_algorithms);
            if (!try signatureAlgorithmsContain(signature_algorithms, credentials.signature_scheme)) {
                // No signature scheme in common with the credential:
                // HandshakeFailure (server/tls13.rs:776-783).
                return error.NoCommonSignatureAlgorithm;
            }
        }
        if (!isStrictTls13LegacyCompressionVector(compression_methods)) return error.InvalidCompressionMethod;
        try validatePskOfferExtensions(extensions);
    }

    fn requireServerHelloExtensions(self: *Engine, extensions: []const messages.Extension) EngineError!void {
        try requireAllowedExtensions(extensions, &.{ ext_supported_versions, ext_key_share, ext_pre_shared_key }, error.UnexpectedServerHelloExtension);
        // ServerHello missing supported_versions: rustls falls back to the
        // legacy version and refuses TLS1.3-only configs with ProtocolVersion
        // (client/hs.rs:683-711).
        const supported_versions = findExtensionData(extensions, ext_supported_versions) orelse return error.MissingSupportedVersionsExtension;
        try validateServerHelloSupportedVersion(supported_versions);
        // ServerHello missing key_share: MissingExtension
        // (client/tls13.rs:88-96).
        const key_share = findExtensionData(extensions, ext_key_share) orelse return error.MissingRequiredServerHelloExtension;
        try validateServerHelloKeyShareExtension(key_share, self.config.group_policy);
        if (findExtensionData(extensions, ext_pre_shared_key)) |pre_shared_key| {
            try validateServerHelloPreSharedKeyExtension(pre_shared_key);
            const selected_identity = @as(u16, @intCast(readU16(pre_shared_key[0..2])));
            // An unoffered PSK selection is a bare PeerMisbehaved in rustls
            // (client/tls13.rs:157); a non-zero selected identity for a
            // single-identity client is SelectedInvalidPsk -> illegal_parameter
            // (client/tls13.rs:143-152). Both keep illegal_parameter,
            // deliberately for the bare case.
            if (!self.offered_resumption) return error.SelectedUnofferedPsk;
            if (selected_identity != 0) return error.SelectedInvalidPsk;
            const ticket = self.config.resumption_ticket orelse return error.SelectedUnofferedPsk;
            if (ticket.suite != self.config.suite) return error.InvalidResumptionTicket;
            if (ticketAgeExpired(ticket, self.nowUnix())) return error.ResumptionTicketExpired;
            const resumed_peer_key: ?[32]u8 = if (self.peerCertificateIsRequired()) blk: {
                const peer_key = ticket.peer_raw_public_key orelse return error.InvalidResumptionTicket;
                if (self.config.peer_validation.expected_raw_public_key) |expected_peer| {
                    if (!std.crypto.timing_safe.eql([32]u8, expected_peer, peer_key)) return error.InvalidResumptionTicket;
                }
                break :blk peer_key;
            } else null;
            if (resumed_peer_key) |peer_key| {
                self.peer_raw_public_key = peer_key;
                self.saw_peer_certificate = true;
            }
            self.selected_resumption_psk = ticket.resumption_secret;
            self.selected_resumption_identity = selected_identity;
            self.resumed = true;
        } else if (self.offered_resumption) {
            self.selected_resumption_psk = null;
            self.selected_resumption_identity = null;
            self.resumed = false;
        }
    }

    fn bindClientKeyExchangeSecret(self: *Engine, extensions: []const messages.Extension) EngineError!void {
        if (self.config.role != .client) return;
        const key_share = findExtensionData(extensions, ext_key_share) orelse return error.MissingRequiredServerHelloExtension;
        if (key_share.len < 4) return error.InvalidKeyShareSelection;
        const group = @as(u16, @intCast(readU16(key_share[0..2])));
        const key_len = readU16(key_share[2..4]);
        if (key_share.len != 4 + key_len) return error.InvalidKeyShareSelection;
        if (group == named_group_secp256r1) {
            if (key_len != p256_ecdh.public_key_length) return error.InvalidKeyShareSelection;
            const client_secret = self.client_p256_secret_key orelse return error.MissingKeyExchangeSecret;
            const kp = p256_ecdh.KeyPair.fromSecretKey(client_secret) catch return error.InvalidKeyShareSelection;
            self.key_exchange_secret = kp.sharedSecret(key_share[4..]) catch return error.InvalidKeyShareSelection;
        } else if (group == named_group_x25519) {
            if (key_len != 32) return error.InvalidKeyShareSelection;
            const client_secret = self.client_x25519_secret_key orelse return error.MissingKeyExchangeSecret;
            self.key_exchange_secret = std.crypto.dh.X25519.scalarmult(client_secret, key_share[4..36].*) catch return error.InvalidKeyShareSelection;
        } else return error.InvalidKeyShareSelection;
        self.zeroizeClientEphemeralState();
    }

    fn requireHrrExtensions(self: Engine, extensions: []const messages.Extension) EngineError!void {
        try requireAllowedExtensions(extensions, &.{ ext_supported_versions, ext_key_share, ext_cookie }, error.UnexpectedHrrExtension);
        // rustls treats a HelloRetryRequest whose supported_versions is absent
        // or not TLS1.3 as IllegalParameter
        // (client/hs.rs:925-934); a malformed encoding is a decode failure.
        const supported_versions = findExtensionData(extensions, ext_supported_versions) orelse return error.InvalidHrrSupportedVersion;
        if (supported_versions.len != 2) return error.MalformedSupportedVersionExtension;
        if (supported_versions[0] != 0x03 or supported_versions[1] != 0x04) return error.InvalidHrrSupportedVersion;
        // rustls allows a cookie-only HRR; with no cookie and no key_share it
        // aborts IllegalParameter (client/hs.rs:884-900). zigtls does not
        // implement a cookie-only retry rebuild, so it rejects a missing
        // key_share for both cases with IllegalParameter.
        const key_share = findExtensionData(extensions, ext_key_share) orelse return error.MissingRequiredHrrExtension;
        try validateHrrKeyShareExtension(key_share, self.config.group_policy);
        if (findExtensionData(extensions, ext_cookie)) |cookie| {
            try validateHrrCookieExtension(cookie);
        }
    }
};

fn buildTls13Nonce(base_iv: [12]u8, seq: u64) [12]u8 {
    var nonce = base_iv;
    var seq_bytes: [8]u8 = undefined;
    std.mem.writeInt(u64, &seq_bytes, seq, .big);
    var i: usize = 0;
    while (i < seq_bytes.len) : (i += 1) {
        nonce[nonce.len - seq_bytes.len + i] ^= seq_bytes[i];
    }
    return nonce;
}

fn storedNewSessionTicketBytes(info: NewSessionTicketInfo) usize {
    var total = info.ticket_nonce.len + info.ticket.len;
    if (info.server_name) |name| total += name.len;
    if (info.alpn_protocol) |alpn| total += alpn.len;
    if (info.quic_transport_parameters) |tp| total += tp.len;
    return total;
}

fn deriveResumptionPsk(
    suite: keyschedule.CipherSuite,
    master: TrafficSecret,
    ticket_nonce: []const u8,
) EngineError!TrafficSecret {
    return switch (suite) {
        .tls_aes_128_gcm_sha256 => switch (master) {
            .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_aes_128_gcm_sha256, secret, "resumption", ticket_nonce, 32) },
            .sha384 => error.InvalidResumptionTicket,
        },
        .tls_chacha20_poly1305_sha256 => switch (master) {
            .sha256 => |secret| .{ .sha256 = keyschedule.deriveLabel(.tls_chacha20_poly1305_sha256, secret, "resumption", ticket_nonce, 32) },
            .sha384 => error.InvalidResumptionTicket,
        },
        .tls_aes_256_gcm_sha384 => switch (master) {
            .sha256 => error.InvalidResumptionTicket,
            .sha384 => |secret| .{ .sha384 = keyschedule.deriveLabel(.tls_aes_256_gcm_sha384, secret, "resumption", ticket_nonce, 48) },
        },
    };
}

pub fn estimatedConnectionMemoryCeiling(config: Config) usize {
    const ticket_cap: usize = if (config.early_data.enabled) config.early_data.max_ticket_len else 0;
    return @sizeOf(Engine) + ticket_cap;
}

pub fn classifyErrorAlert(err: anyerror) alerts.Alert {
    const description: alerts.AlertDescription = switch (err) {
        error.IllegalTransition, error.UnsupportedRecordType, error.UnexpectedQuicHandshakeMessage => .unexpected_message,

        // RFC 9001 §4.1.3: handshake data that spans encryption levels, or
        // leftover data at a level after a key change, is a fatal
        // unexpected_message.
        error.HandshakeLevelMismatch,
        error.HandshakeTrailingBytes,
        => .unexpected_message,

        // Missing extensions split by class (rustls 0.23.40):
        //  - missing psk_key_exchange_modes on a PSK offer -> MissingExtension
        //    (RFC 8446 4.2.9; server/tls13.rs:261-269)
        //  - ServerHello missing key_share -> ClientIncompatible/MissingExtension
        //    (client/tls13.rs:88-96)
        //  - missing QUIC transport parameters -> MissingExtension
        //    (server/hs.rs:146-152; client/tls13.rs:547-552)
        error.MissingRequiredServerHelloExtension,
        error.MissingQuicTransportParameters,
        error.MissingPskKeyExchangeModes,
        => .missing_extension,

        error.MissingSupportedVersionsExtension,
        error.InvalidSupportedVersionExtension,
        error.InvalidLegacyVersion,
        => .protocol_version,

        error.RecordOverflow => .record_overflow,
        // RFC 8446 5.2 / rustls crypto/ring/tls13.rs:243-258 ->
        // conn.rs:1129-1135: AEAD decryption failure is bad_record_mac.
        error.DecryptFailed => .bad_record_mac,

        error.DowngradeDetected,
        error.InvalidSessionIdEcho,
        error.InvalidCompressionMethod,
        error.InvalidPreSharedKeyPlacement,
        error.PskBinderCountMismatch,
        error.InvalidResumptionTicket,
        error.ResumptionTicketTooLarge,
        // A CertificateVerify scheme that is not TLS1.3-compatible or not
        // provided by the verifier is PeerMisbehaved ->
        // IllegalParameter (webpki/verify.rs:195-197, common_state.rs:555).
        error.UnsupportedSignatureAlgorithm,
        error.InvalidInnerContentType,
        error.InvalidRequest,
        error.InvalidQuicHandshakeLevel,
        error.InvalidHrrSupportedVersion,
        error.MissingRequiredHrrExtension,
        error.InvalidKeyShareSelection,
        error.SelectedUnofferedAlpn,
        error.SelectedInvalidPsk,
        // rustls returns a bare PeerMisbehaved with no queued alert for an
        // early_data ack without an offer (client/tls13.rs:600-601) and for an
        // unoffered PSK selection (client/tls13.rs:157); zigtls keeps the
        // pre-existing illegal_parameter there (deliberate).
        error.UnexpectedEarlyDataExtension,
        error.SelectedUnofferedPsk,
        error.InvalidLevel,
        => .illegal_parameter,

        error.EarlyDataRejected,
        error.MissingReplayFilter,
        error.EarlyDataTicketExpired,
        error.EarlyDataTicketTooLarge,
        error.ResumptionTicketExpired,
        error.MissingServerCredentials,
        error.MissingKeyExchangeSecret,
        error.MissingPeerValidationPolicy,
        // No common cipher suite: HandshakeFailure
        // (server/hs.rs:466-472; client/hs.rs:758-767).
        error.ConfiguredCipherSuiteMismatch,
        // ClientHello missing key_share/supported_groups/signature_algorithms/
        // certificate_type offer: HandshakeFailure (server/tls13.rs:153-161,
        // server/hs.rs:466-472, server/hs.rs:742-753, server/hs.rs:298-300).
        error.MissingRequiredClientHelloExtension,
        // CertificateRequest with no signature_algorithms extension:
        // HandshakeFailure (client/tls13.rs:896-907).
        error.MissingCertificateRequestSignatureAlgorithms,
        // No signature scheme in common with the credential: HandshakeFailure
        // (server/tls13.rs:776-783).
        error.NoCommonSignatureAlgorithm,
        => .handshake_failure,

        error.MissingPeerCertificate => .certificate_required,

        // Peer certificate causes split as error.rs:622-654:
        // BadEncoding / NotValidForName -> BadCertificate.
        error.CertificateEncodingInvalid,
        error.CertificateHostMismatch,
        => .bad_certificate,
        error.CertificateExpired => .certificate_expired,
        error.CertificateUnknownIssuer => .unknown_ca,
        error.CertificateRevoked => .certificate_revoked,
        // Divergence from rustls 0.23.40 for the unknown/stale/missing
        // revocation class: rustls maps InvalidOcspResponse ->
        // BadCertificateStatusResponse but UnknownRevocationStatus /
        // ExpiredRevocationList* -> UnknownCA (error.rs:636-643). zigtls maps
        // every non-Revoked stapled-OCSP failure to
        // bad_certificate_status_response, which RFC 8446 §6.2 ("invalid or
        // unverifiable OCSP response") supports.
        error.CertificateStatusInvalid => .bad_certificate_status_response,
        error.PeerCertificateValidationFailed => .certificate_unknown,

        // RFC 8446 4.2.11: a PSK binder failure is fatal decrypt_error.
        // A failed CertificateVerify signature (BadSignature ->
        // error.rs:645-648) and a Finished MAC mismatch
        // (server/tls13.rs:1331-1338 / client/tls13.rs:1341-1349) are also
        // decrypt_error.
        error.InvalidPskBinder,
        error.InvalidPskBinderLength,
        error.InvalidCertificateVerifySignature,
        error.CertificateBadSignature,
        error.InvalidFinishedMessage,
        => .decrypt_error,

        // RFC 9001 / rustls: ALPN negotiation failure is
        // no_application_protocol (server/hs.rs:108-136; client/hs.rs:609-616).
        error.NoApplicationProtocol => .no_application_protocol,

        // Unsolicited ServerHello extension (client/hs.rs:725-732) and
        // unknown HelloRetryRequest extension
        // (error.rs:213-222) are unsupported_extension.
        error.UnexpectedServerHelloExtension,
        error.UnexpectedHrrExtension,
        => .unsupported_extension,

        // Deliberate divergence from rustls for an unknown alert description:
        // rustls decodes it as AlertDescription::Unknown(u8) (enums.rs:5-15;
        // msgs/macros.rs:22,36,72-78) and process_alert returns
        // Error::AlertReceived with NO alert queued for a fatal alert
        // (common_state.rs:513-545). zigtls sends decode_error, which
        // RFC 8446 §6.2 ("field out of range") supports for a peer that
        // already sent a fatal alert.
        error.InvalidDescription => .decode_error,

        // rustls parity: a handshake payload beyond the configured deframer
        // cap is HandshakePayloadTooLarge -> DecodeError
        // (deframer/handshake.rs:176-178 -> error.rs:213-222).
        error.HandshakeTooLarge => .decode_error,

        // RFC 8446 4.2.11: a structurally malformed binders vector is a decode
        // failure -- no PSK is selected and no binder is cryptographically
        // checked; pinned rustls answers it with decode_error
        // (MissingBinderInPskExtension). parsePskBinderVector rejects: empty
        // identities vector, empty binders vector, zero-length identity,
        // zero-length binder entry, truncated identities/binders, trailing
        // bytes.
        error.InvalidPskBinderVector,
        // Malformed extension encodings and handshake message bodies are a
        // message decode failure -> DecodeError (conn.rs:1175,
        // error.rs:213-222).
        error.MalformedSupportedVersionExtension,
        error.InvalidContentType,
        error.IncompleteHeader,
        error.IncompletePayload,
        error.InvalidHandshakeType,
        error.MessageTooLarge,
        error.IncompleteBody,
        error.InvalidLength,
        error.InvalidHelloMessage,
        error.InvalidCertificateMessage,
        error.InvalidCertificateVerifyMessage,
        error.InvalidEncryptedExtensionsMessage,
        error.InvalidNewSessionTicketMessage,
        error.InvalidServerNameExtension,
        error.InvalidAlpnExtension,
        error.InvalidSupportedGroupsExtension,
        error.InvalidSignatureAlgorithmsExtension,
        error.InvalidKeyShareExtension,
        error.InvalidCookieExtension,
        error.InvalidPreSharedKeyExtension,
        error.InvalidEarlyDataExtension,
        error.InvalidPskKeyExchangeModes,
        => .decode_error,

        // Local/internal conditions (including LocalEncodingFailed) have no
        // peer-observable alert equivalent.
        else => .internal_error,
    };

    return .{ .level = .fatal, .description = description };
}

fn hasExtension(extensions: []const messages.Extension, extension_type: u16) bool {
    for (extensions) |ext| {
        if (ext.extension_type == extension_type) return true;
    }
    return false;
}

fn requireAllowedExtensions(
    extensions: []const messages.Extension,
    comptime allowed: []const u16,
    comptime unexpected_err: anytype,
) EngineError!void {
    for (extensions) |ext| {
        if (!containsU16Comptime(allowed, ext.extension_type)) return unexpected_err;
    }
}

fn containsU16Comptime(comptime values: []const u16, wanted: u16) bool {
    inline for (values) |value| {
        if (value == wanted) return true;
    }
    return false;
}

fn containsU16(values: []const u16, wanted: u16) bool {
    for (values) |value| {
        if (value == wanted) return true;
    }
    return false;
}

fn configuredCipherSuiteCodepoint(suite: keyschedule.CipherSuite) u16 {
    return switch (suite) {
        .tls_aes_128_gcm_sha256 => 0x1301,
        .tls_aes_256_gcm_sha384 => 0x1302,
        .tls_chacha20_poly1305_sha256 => 0x1303,
    };
}

fn containsCipherSuite(cipher_suites: []const u16, wanted: u16) bool {
    for (cipher_suites) |suite| {
        if (suite == wanted) return true;
    }
    return false;
}

fn isStrictTls13LegacyCompressionVector(compression_methods: []const u8) bool {
    return compression_methods.len == 1 and compression_methods[0] == 0x00;
}

fn validateServerHelloSupportedVersion(data: []const u8) EngineError!void {
    if (data.len != 2) return error.MalformedSupportedVersionExtension;
    if (data[0] != 0x03 or data[1] != 0x04) return error.InvalidSupportedVersionExtension;
}

fn validateClientHelloSupportedVersions(data: []const u8) EngineError!void {
    if (data.len < 3) return error.MalformedSupportedVersionExtension;
    const list_len = data[0];
    if (list_len == 0 or list_len % 2 != 0) return error.MalformedSupportedVersionExtension;
    if (1 + list_len != data.len) return error.MalformedSupportedVersionExtension;

    var i: usize = 1;
    const end = 1 + @as(usize, list_len);
    while (i < end) : (i += 2) {
        if (data[i] == 0x03 and data[i + 1] == 0x04) return;
    }
    return error.InvalidSupportedVersionExtension;
}

fn hasDowngradeMarker(random: [32]u8) bool {
    const tls12_marker = [_]u8{ 0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01 }; // "DOWNGRD\x01"
    const tls11_marker = [_]u8{ 0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00 }; // "DOWNGRD\x00"
    const tail = random[24..32];
    return std.mem.eql(u8, tail, &tls12_marker) or std.mem.eql(u8, tail, &tls11_marker);
}

test "validateConfig rejects early-data without replay filter" {
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{ .enabled = true },
    }));
}

test "EarlyDataConfig.replay_filter is process-lifetime only" {
    try std.testing.expectEqual(
        ?*early_data.ReplayFilter,
        @TypeOf(@as(EarlyDataConfig, undefined).replay_filter),
    );
    try std.testing.expect(early_data.ReplayFilter != early_data.ConnectionReplayFilter);
    comptime {
        if (?*early_data.ReplayFilter == ?*early_data.ConnectionReplayFilter) {
            @compileError("connection-lifetime filter is assignable to EarlyDataConfig.replay_filter");
        }
    }
}

test "validateConfig rejects strike TTL shorter than max_ticket_age_sec" {
    var replay = try early_data.ReplayFilter.initWithTtl(
        std.testing.allocator,
        4096,
        30 * std.time.ns_per_s,
    );
    defer replay.deinit();
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .max_ticket_age_sec = 60,
        },
    }));
}

test "validateConfig accepts strike TTL covering max_ticket_age_sec" {
    var replay = try early_data.ReplayFilter.initWithTtl(
        std.testing.allocator,
        4096,
        60 * std.time.ns_per_s,
    );
    defer replay.deinit();
    try validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .max_ticket_age_sec = 60,
        },
    });
}

test "validateConfig rejects debug keylog without callback" {
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .enable_debug_keylog = true,
    }));
}

test "validateConfig rejects empty signature algorithm policy" {
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .allowed_signature_algorithms = &.{},
    }));
}

test "validateConfig rejects unencodable CertificateRequest signature algorithm policies" {
    const first_invalid = [_]u16{0x0807} ** (max_certificate_request_signature_algorithms_count + 1);

    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .require_peer_certificate = true },
        .allowed_signature_algorithms = &first_invalid,
    }));

    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .require_peer_certificate = true },
        .certificate_request_signature_algorithms = &first_invalid,
    }));
}

test "signature_algorithms extension rejects malformed vectors" {
    try std.testing.expectError(
        error.InvalidSignatureAlgorithmsExtension,
        validateSignatureAlgorithmsExtension(&.{ 0x00, 0x00 }),
    );
    try std.testing.expectError(
        error.InvalidSignatureAlgorithmsExtension,
        validateSignatureAlgorithmsExtension(&.{ 0x00, 0x03, 0x08, 0x07, 0x04 }),
    );
    try std.testing.expectError(
        error.InvalidSignatureAlgorithmsExtension,
        validateSignatureAlgorithmsExtension(&.{ 0x00, 0x02, 0x08, 0x07, 0x04 }),
    );
}

test "validateConfig rejects server credential signature scheme outside allowed policy" {
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .allowed_signature_algorithms = &.{0x0807},
        .server_credentials = .{
            .cert_chain_der = &test_server_cert_chain,
            .signature_scheme = 0x0804,
            .sign_certificate_verify = testSignCertificateVerify,
        },
    }));
}

test "initChecked returns explicit invalid configuration error" {
    try std.testing.expectError(error.InvalidConfiguration, Engine.initChecked(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{ .enabled = true },
    }));
}

test "zeroize latest secret clears secret bytes and resets option" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const secret = [_]u8{0xaa} ** 32;
    engine.latest_secret = .{ .sha256 = secret };
    engine.zeroizeLatestSecret();

    try std.testing.expect(engine.latest_secret == null);
}

// SEC-6: Engine.init stores Config by value, so a resumption_ticket's PSK is
// Engine-owned residue. Engine.deinit must zero it — without the wipe, the
// secret survives wherever the Engine lived. Mirrors ticket_keys Manager.deinit
// (capture the material pointer BEFORE deinit, assert exact zeros AFTER).
// Mutation proof: comment out the zeroizeTrafficSecret line in Engine.deinit → RED.
test "SEC-6: Engine.deinit zeroes config.resumption_ticket resumption_secret" {
    const known = [_]u8{0xC3} ** 32;
    const ticket_bytes = [_]u8{ 0x11, 0x22, 0x33, 0x44 };
    const nonce_bytes = [_]u8{ 0x55, 0x66, 0x77, 0x88 };
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .resumption_ticket = .{
            .suite = .tls_aes_128_gcm_sha256,
            .ticket_lifetime = 3600,
            .ticket_age_add = 1,
            .ticket_nonce = &nonce_bytes,
            .ticket = &ticket_bytes,
            .resumption_secret = .{ .sha256 = known },
        },
    });

    // Inline value storage: a pointer into the Engine-owned ticket still
    // addresses the same bytes after deinit — that is the residue surface.
    const secret_bytes = switch (engine.config.resumption_ticket.?.resumption_secret) {
        .sha256 => |*s| s,
        .sha384 => |*s| s[0..32],
    };
    try std.testing.expect(!std.mem.allEqual(u8, secret_bytes, 0));
    try std.testing.expectEqual(known, secret_bytes.*);

    engine.deinit();

    // Exact-zero assertion: removing the SEC-6 wipe in Engine.deinit leaves the
    // known non-zero secret and turns this red.
    try std.testing.expectEqual([_]u8{0} ** 32, secret_bytes.*);
}

test "zeroize staged secrets clears stage slots" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const secret = [_]u8{0xaa} ** 32;
    engine.early_secret = .{ .sha256 = secret };
    engine.handshake_read_secret = .{ .sha256 = secret };
    engine.handshake_write_secret = .{ .sha256 = secret };
    engine.master_secret = .{ .sha256 = secret };
    engine.zeroizeStagedSecrets();

    try std.testing.expect(engine.early_secret == null);
    try std.testing.expect(engine.handshake_read_secret == null);
    try std.testing.expect(engine.handshake_write_secret == null);
    try std.testing.expect(engine.master_secret == null);
}

test "clear early data ticket disarms offer without retaining ticket body" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try engine.beginEarlyData("ticket-z", true);
    try std.testing.expect(engine.early_data_ticket_armed);
    try std.testing.expect(engine.early_data_idempotent);
    engine.clearEarlyDataTicket();
    try std.testing.expect(!engine.early_data_ticket_armed);
    try std.testing.expect(!engine.early_data_idempotent);
}

test "seam-sec OBS-3: beginEarlyData does not allocate ticket storage" {
    // GPA leak-check: if beginEarlyData still owned a ticket copy, deinit without
    // clear would fail the testing allocator (and a body store would reintroduce
    // the write-only dead state).
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try engine.beginEarlyData("ticket-no-store", false);
    try std.testing.expect(engine.early_data_ticket_armed);
}

test "debug keylog callback fires when enabled in debug mode" {
    const Tracker = struct {
        called: bool = false,
        label_ok: bool = false,
        len: usize = 0,
    };
    const Hooks = struct {
        fn onKeyLog(label: []const u8, secret: []const u8, userdata: usize) void {
            const tracker: *Tracker = @as(*Tracker, @ptrFromInt(userdata));
            tracker.called = true;
            tracker.label_ok = std.mem.eql(u8, label, "CLIENT_TRAFFIC_SECRET_0");
            tracker.len = secret.len;
        }
    };

    var tracker = Tracker{};
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .enable_debug_keylog = true,
        .keylog_callback = Hooks.onKeyLog,
        .keylog_userdata = @intFromPtr(&tracker),
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    if (builtin.mode == .Debug) {
        try std.testing.expect(tracker.called);
        try std.testing.expect(tracker.label_ok);
        try std.testing.expectEqual(@as(usize, 32), tracker.len);
    } else {
        try std.testing.expect(!tracker.called);
    }
}

test "debug keylog callback is suppressed when disabled" {
    const Tracker = struct {
        called: bool = false,
    };
    const Hooks = struct {
        fn onKeyLog(_: []const u8, _: []const u8, userdata: usize) void {
            const tracker: *Tracker = @as(*Tracker, @ptrFromInt(userdata));
            tracker.called = true;
        }
    };

    var tracker = Tracker{};
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .enable_debug_keylog = false,
        .keylog_callback = Hooks.onKeyLog,
        .keylog_userdata = @intFromPtr(&tracker),
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    try std.testing.expect(!tracker.called);
}

test "debug keylog callback uses server label in server role" {
    const Tracker = struct {
        called: bool = false,
        label_ok: bool = false,
    };
    const Hooks = struct {
        fn onKeyLog(label: []const u8, _: []const u8, userdata: usize) void {
            const tracker: *Tracker = @as(*Tracker, @ptrFromInt(userdata));
            tracker.called = true;
            tracker.label_ok = std.mem.eql(u8, label, "SERVER_TRAFFIC_SECRET_0");
        }
    };

    var tracker = Tracker{};
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .enable_debug_keylog = true,
        .keylog_callback = Hooks.onKeyLog,
        .keylog_userdata = @intFromPtr(&tracker),
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    const fin = try validFinishedRecordForServer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(&engine, fin);

    if (builtin.mode == .Debug) {
        try std.testing.expect(tracker.called);
        try std.testing.expect(tracker.label_ok);
    } else {
        try std.testing.expect(!tracker.called);
    }
}

fn validatePskOfferExtensions(extensions: []const messages.Extension) EngineError!void {
    const psk_index = indexOfExtension(extensions, ext_pre_shared_key) orelse return;
    if (psk_index + 1 != extensions.len) return error.InvalidPreSharedKeyPlacement;
    const psk = extensions[psk_index].data;
    // RFC 8446 §4.2.9: a PSK offer without psk_key_exchange_modes is fatal
    // missing_extension (rustls server/tls13.rs:261-269).
    const psk_modes = findExtensionData(extensions, ext_psk_key_exchange_modes) orelse return error.MissingPskKeyExchangeModes;
    // Malformed modes encoding is a decode failure; unknown mode values are
    // tolerated (rustls msgs/handshake.rs:652-677). The psk_dhe_ke requirement
    // is checked only after the per-identity ticket/binder check in
    // acceptClientPskOffer (server/tls13.rs:319-329).
    _ = try validatePskKeyExchangeModes(psk_modes);
    const counts = parsePskBinderVector(psk) catch return error.InvalidPskBinderVector;
    if (counts.identity_count != counts.binder_count) return error.PskBinderCountMismatch;
}

const PskModes = struct {
    has_psk_dhe_ke: bool,
};

fn validatePskKeyExchangeModes(data: []const u8) EngineError!PskModes {
    if (data.len < 2) return error.InvalidPskKeyExchangeModes;
    const list_len = data[0];
    if (list_len == 0) return error.InvalidPskKeyExchangeModes;
    if (@as(usize, list_len) + 1 != data.len) return error.InvalidPskKeyExchangeModes;

    var has_psk_dhe_ke = false;
    var i: usize = 1;
    while (i < data.len) : (i += 1) {
        // Unknown mode values decode as PskKeyExchangeMode::Unknown and are
        // skipped (rustls msgs/handshake.rs:669-672); psk_dhe_ke (1) and
        // psk_ke (0) are the defined values.
        if (data[i] == 1) has_psk_dhe_ke = true;
    }
    return .{ .has_psk_dhe_ke = has_psk_dhe_ke };
}

fn findExtensionData(extensions: []const messages.Extension, extension_type: u16) ?[]const u8 {
    for (extensions) |ext| {
        if (ext.extension_type == extension_type) return ext.data;
    }
    return null;
}

fn indexOfExtension(extensions: []const messages.Extension, extension_type: u16) ?usize {
    for (extensions, 0..) |ext, i| {
        if (ext.extension_type == extension_type) return i;
    }
    return null;
}

fn quicLevelForHandshakeType(handshake_type: state.HandshakeType) QuicEncryptionLevel {
    return switch (handshake_type) {
        .client_hello, .server_hello => .initial,
        .new_session_ticket, .key_update => .application,
        else => .handshake,
    };
}

/// A handshake message after which the sender moves to another encryption
/// level (RFC 9001 §4.1.3); bytes at the same level may not follow it.
fn isKeyChangeHandshakeMessage(handshake_type: state.HandshakeType) bool {
    return switch (handshake_type) {
        .client_hello, .server_hello, .finished => true,
        else => false,
    };
}

/// QUIC-mode handshake type check that also covers messages forbidden by
/// RFC 9001 at every level (EndOfEarlyData, §8.3) or after the handshake
/// (KeyUpdate, §6).
fn validateQuicHandshakeTypeForEngine(
    engine: *const Engine,
    level: QuicEncryptionLevel,
    handshake_type: state.HandshakeType,
) EngineError!void {
    if (handshake_type == .end_of_early_data) return error.UnexpectedQuicHandshakeMessage;
    if (handshake_type == .key_update and engine.machine.state == .connected) {
        return error.UnexpectedQuicHandshakeMessage;
    }
    return validateQuicHandshakeTypeForLevel(level, handshake_type);
}

fn validateQuicHandshakeTypeForLevel(level: QuicEncryptionLevel, handshake_type: state.HandshakeType) EngineError!void {
    switch (level) {
        .zero_rtt => return error.InvalidQuicHandshakeLevel,
        .initial => {
            if (handshake_type != .client_hello and handshake_type != .server_hello) {
                return error.InvalidQuicHandshakeLevel;
            }
        },
        .handshake => switch (handshake_type) {
            .client_hello, .server_hello, .new_session_ticket, .key_update => return error.InvalidQuicHandshakeLevel,
            else => {},
        },
        .application => switch (handshake_type) {
            .new_session_ticket => {},
            else => return error.InvalidQuicHandshakeLevel,
        },
    }
}

fn isIgnorableTls13ChangeCipherSpec(payload: []const u8) bool {
    return payload.len == 1 and payload[0] == 0x01;
}

fn extractClientHelloX25519Public(extensions: []const messages.Extension) ![32]u8 {
    const key_share = findExtensionData(extensions, ext_key_share) orelse return error.MissingRequiredClientHelloExtension;
    if (key_share.len < 2) return error.InvalidKeyShareExtension;
    const vec_len = readU16(key_share[0..2]);
    if (vec_len + 2 != key_share.len) return error.InvalidKeyShareExtension;

    var i: usize = 2;
    const end = key_share.len;
    while (i < end) {
        if (i + 4 > end) return error.InvalidKeyShareExtension;
        const group = @as(u16, @intCast(readU16(key_share[i .. i + 2])));
        const key_len = readU16(key_share[i + 2 .. i + 4]);
        i += 4;
        if (i + key_len > end) return error.InvalidKeyShareExtension;
        if (group == named_group_x25519) {
            if (key_len != 32) return error.InvalidKeyShareExtension;
            var out: [32]u8 = undefined;
            @memcpy(&out, key_share[i .. i + key_len]);
            return out;
        }
        i += key_len;
    }
    return error.InvalidKeyShareExtension;
}

fn extractClientHelloKeyShare(extensions: []const messages.Extension, wanted_group: u16) ?[]const u8 {
    const key_share = findExtensionData(extensions, ext_key_share) orelse return null;
    if (key_share.len < 2 or readU16(key_share[0..2]) + 2 != key_share.len) return null;
    var i: usize = 2;
    while (i + 4 <= key_share.len) {
        const group = readU16(key_share[i .. i + 2]);
        const key_len = readU16(key_share[i + 2 .. i + 4]);
        i += 4;
        if (i + key_len > key_share.len) return null;
        if (group == wanted_group) return key_share[i .. i + key_len];
        i += key_len;
    }
    return null;
}

fn buildHandshakePayload(
    allocator: std.mem.Allocator,
    handshake_type: state.HandshakeType,
    body: []const u8,
) EngineError![]u8 {
    if (body.len > std.math.maxInt(u24)) return error.InvalidHelloMessage;

    var out = try allocator.alloc(u8, 4 + body.len);
    out[0] = @intFromEnum(handshake_type);
    const len_u24 = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[1..4], &len_u24);
    @memcpy(out[4..], body);
    return out;
}

fn encodeServerNameExtension(allocator: std.mem.Allocator, server_name: []const u8) EngineError![]u8 {
    if (server_name.len == 0) return error.InvalidServerNameExtension;
    if (server_name.len > std.math.maxInt(u16)) return error.InvalidServerNameExtension;

    const list_len = 1 + 2 + server_name.len;
    if (list_len > std.math.maxInt(u16)) return error.InvalidServerNameExtension;

    var out = try allocator.alloc(u8, 2 + list_len);
    std.mem.writeInt(u16, out[0..2], @as(u16, @intCast(list_len)), .big);
    out[2] = 0x00; // host_name
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(server_name.len)), .big);
    @memcpy(out[5..], server_name);
    try validateClientHelloServerNameExtension(out);
    return out;
}

fn encodeAlpnExtension(allocator: std.mem.Allocator, protocols: []const []const u8) EngineError![]u8 {
    if (protocols.len == 0) return error.InvalidAlpnExtension;
    var list_len: usize = 0;
    for (protocols) |protocol| {
        if (protocol.len == 0) return error.InvalidAlpnExtension;
        if (protocol.len > std.math.maxInt(u8)) return error.InvalidAlpnExtension;
        list_len += 1 + protocol.len;
    }
    if (list_len > std.math.maxInt(u16)) return error.InvalidAlpnExtension;

    var out = try allocator.alloc(u8, 2 + list_len);
    std.mem.writeInt(u16, out[0..2], @as(u16, @intCast(list_len)), .big);
    var i: usize = 2;
    for (protocols) |protocol| {
        out[i] = @as(u8, @intCast(protocol.len));
        i += 1;
        @memcpy(out[i..][0..protocol.len], protocol);
        i += protocol.len;
    }
    try validateClientHelloAlpnExtension(out);
    return out;
}

fn encodeSingleAlpnExtension(allocator: std.mem.Allocator, protocol: []const u8) EngineError![]u8 {
    const protocols = [_][]const u8{protocol};
    return encodeAlpnExtension(allocator, &protocols);
}

fn encodeClientPreSharedKeyExtension(
    allocator: std.mem.Allocator,
    ticket: ResumptionTicket,
    binder_len: usize,
    obfuscated_ticket_age: u32,
) EngineError![]u8 {
    if (ticket.ticket.len == 0 or ticket.ticket.len > std.math.maxInt(u16)) return error.InvalidResumptionTicket;
    if (binder_len == 0 or binder_len > std.math.maxInt(u8)) return error.InvalidPskBinderLength;

    const identity_len = 2 + ticket.ticket.len + 4;
    if (identity_len > std.math.maxInt(u16)) return error.LocalEncodingFailed;
    const binders_len = 1 + binder_len;
    if (binders_len > std.math.maxInt(u16)) return error.LocalEncodingFailed;
    const total_len = 2 + identity_len + 2 + binders_len;
    if (total_len > std.math.maxInt(u16)) return error.LocalEncodingFailed;

    var out = try allocator.alloc(u8, total_len);
    var i: usize = 0;
    std.mem.writeInt(u16, out[i..][0..2], @as(u16, @intCast(identity_len)), .big);
    i += 2;
    std.mem.writeInt(u16, out[i..][0..2], @as(u16, @intCast(ticket.ticket.len)), .big);
    i += 2;
    @memcpy(out[i .. i + ticket.ticket.len], ticket.ticket);
    i += ticket.ticket.len;
    std.mem.writeInt(u32, out[i..][0..4], obfuscated_ticket_age, .big);
    i += 4;
    std.mem.writeInt(u16, out[i..][0..2], @as(u16, @intCast(binders_len)), .big);
    i += 2;
    out[i] = @as(u8, @intCast(binder_len));
    i += 1;
    @memset(out[i .. i + binder_len], 0);
    i += binder_len;
    std.debug.assert(i == out.len);
    return out;
}

fn encodeNewSessionTicketBody(
    allocator: std.mem.Allocator,
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket_nonce: []const u8,
    protected_ticket: []const u8,
    include_quic_early_data: bool,
) EngineError![]u8 {
    if (ticket_nonce.len > std.math.maxInt(u8)) return error.InvalidResumptionTicket;
    if (protected_ticket.len == 0 or protected_ticket.len > std.math.maxInt(u16)) return error.InvalidResumptionTicket;
    const ext_len: usize = if (include_quic_early_data) 8 else 0;
    const len = 4 + 4 + 1 + ticket_nonce.len + 2 + protected_ticket.len + 2 + ext_len;
    var out = try allocator.alloc(u8, len);
    var i: usize = 0;
    std.mem.writeInt(u32, out[i..][0..4], ticket_lifetime, .big);
    i += 4;
    std.mem.writeInt(u32, out[i..][0..4], ticket_age_add, .big);
    i += 4;
    out[i] = @as(u8, @intCast(ticket_nonce.len));
    i += 1;
    @memcpy(out[i .. i + ticket_nonce.len], ticket_nonce);
    i += ticket_nonce.len;
    std.mem.writeInt(u16, out[i..][0..2], @as(u16, @intCast(protected_ticket.len)), .big);
    i += 2;
    @memcpy(out[i .. i + protected_ticket.len], protected_ticket);
    i += protected_ticket.len;
    std.mem.writeInt(u16, out[i..][0..2], @as(u16, @intCast(ext_len)), .big);
    i += 2;
    if (include_quic_early_data) {
        std.mem.writeInt(u16, out[i..][0..2], ext_early_data, .big);
        i += 2;
        std.mem.writeInt(u16, out[i..][0..2], 4, .big);
        i += 2;
        std.mem.writeInt(u32, out[i..][0..4], std.math.maxInt(u32), .big);
        i += 4;
    }
    std.debug.assert(i == out.len);
    return out;
}

fn optionalLen(bytes: ?[]const u8) usize {
    return if (bytes) |b| b.len else 0;
}

fn writeOptionalU16(out: []u8, cursor: *usize, bytes: ?[]const u8) EngineError!void {
    const value = bytes orelse "";
    if (value.len > std.math.maxInt(u16)) return error.InvalidResumptionTicket;
    std.mem.writeInt(u16, out[cursor.*..][0..2], @as(u16, @intCast(value.len)), .big);
    cursor.* += 2;
    @memcpy(out[cursor.* .. cursor.* + value.len], value);
    cursor.* += value.len;
}

fn encodeResumptionTicketPayload(allocator: std.mem.Allocator, ticket: ResumptionTicket) EngineError![]u8 {
    const secret_len = keyschedule.digestLen(ticket.suite);
    const len = 1 + 2 + 4 + 4 + 8 + 1 + secret_len + 1 +
        2 + optionalLen(ticket.server_name) +
        2 + optionalLen(ticket.alpn_protocol) +
        2 + optionalLen(ticket.quic_transport_parameters) +
        1 + 32;
    var out = try allocator.alloc(u8, len);
    var i: usize = 0;
    out[i] = resumption_ticket_payload_version;
    i += 1;
    std.mem.writeInt(u16, out[i..][0..2], configuredCipherSuiteCodepoint(ticket.suite), .big);
    i += 2;
    std.mem.writeInt(u32, out[i..][0..4], ticket.ticket_lifetime, .big);
    i += 4;
    std.mem.writeInt(u32, out[i..][0..4], ticket.ticket_age_add, .big);
    i += 4;
    std.mem.writeInt(u64, out[i..][0..8], @intCast(ticket.received_at_unix), .big);
    i += 8;
    out[i] = @as(u8, @intCast(secret_len));
    i += 1;
    switch (ticket.resumption_secret) {
        .sha256 => |secret| {
            if (secret_len != secret.len) return error.InvalidResumptionTicket;
            @memcpy(out[i .. i + secret.len], &secret);
            i += secret.len;
        },
        .sha384 => |secret| {
            if (secret_len != secret.len) return error.InvalidResumptionTicket;
            @memcpy(out[i .. i + secret.len], &secret);
            i += secret.len;
        },
    }
    out[i] = if (ticket.quic_0rtt_allowed) 1 else 0;
    i += 1;
    try writeOptionalU16(out, &i, ticket.server_name);
    try writeOptionalU16(out, &i, ticket.alpn_protocol);
    try writeOptionalU16(out, &i, ticket.quic_transport_parameters);
    if (ticket.peer_raw_public_key) |peer| {
        out[i] = 1;
        i += 1;
        @memcpy(out[i .. i + peer.len], &peer);
        i += peer.len;
    } else {
        out[i] = 0;
        i += 1;
        @memset(out[i .. i + 32], 0);
        i += 32;
    }
    std.debug.assert(i == out.len);
    return out;
}

fn readOptionalU16(bytes: []const u8, cursor: *usize) EngineError!?[]const u8 {
    if (cursor.* + 2 > bytes.len) return error.InvalidResumptionTicket;
    const len = readU16(bytes[cursor.*..][0..2]);
    cursor.* += 2;
    if (cursor.* + len > bytes.len) return error.InvalidResumptionTicket;
    defer cursor.* += len;
    if (len == 0) return null;
    return bytes[cursor.* .. cursor.* + len];
}

fn decodeResumptionTicketPayload(plaintext: []const u8, identity: []const u8) EngineError!ResumptionTicket {
    var i: usize = 0;
    if (plaintext.len < 1 + 2 + 4 + 4 + 8 + 1 + 1 + 2 + 2 + 2 + 1 + 32) return error.InvalidResumptionTicket;
    if (plaintext[i] != resumption_ticket_payload_version) return error.InvalidResumptionTicket;
    i += 1;
    const suite_code = @as(u16, @intCast(readU16(plaintext[i..][0..2])));
    i += 2;
    const suite: keyschedule.CipherSuite = switch (suite_code) {
        0x1301 => .tls_aes_128_gcm_sha256,
        0x1302 => .tls_aes_256_gcm_sha384,
        0x1303 => .tls_chacha20_poly1305_sha256,
        else => return error.InvalidResumptionTicket,
    };
    const ticket_lifetime = readU32(plaintext[i..][0..4]);
    i += 4;
    const ticket_age_add = readU32(plaintext[i..][0..4]);
    i += 4;
    const received_at_u64 = std.mem.readInt(u64, plaintext[i..][0..8], .big);
    i += 8;
    if (received_at_u64 > std.math.maxInt(i64)) return error.InvalidResumptionTicket;
    const received_at_unix: i64 = @intCast(received_at_u64);
    const secret_len = plaintext[i];
    i += 1;
    if (secret_len != keyschedule.digestLen(suite)) return error.InvalidResumptionTicket;
    if (i + secret_len > plaintext.len) return error.InvalidResumptionTicket;
    const secret = switch (suite) {
        .tls_aes_128_gcm_sha256, .tls_chacha20_poly1305_sha256 => blk: {
            var out: [32]u8 = undefined;
            @memcpy(&out, plaintext[i..][0..32]);
            break :blk TrafficSecret{ .sha256 = out };
        },
        .tls_aes_256_gcm_sha384 => blk: {
            var out: [48]u8 = undefined;
            @memcpy(&out, plaintext[i..][0..48]);
            break :blk TrafficSecret{ .sha384 = out };
        },
    };
    i += secret_len;
    if (i >= plaintext.len) return error.InvalidResumptionTicket;
    const quic_0rtt_allowed = switch (plaintext[i]) {
        0 => false,
        1 => true,
        else => return error.InvalidResumptionTicket,
    };
    i += 1;
    const server_name = try readOptionalU16(plaintext, &i);
    const alpn = try readOptionalU16(plaintext, &i);
    const tp = try readOptionalU16(plaintext, &i);
    if (i + 1 + 32 != plaintext.len) return error.InvalidResumptionTicket;
    const has_peer = plaintext[i];
    i += 1;
    const peer_raw_public_key: ?[32]u8 = switch (has_peer) {
        0 => null,
        1 => plaintext[i..][0..32].*,
        else => return error.InvalidResumptionTicket,
    };
    i += 32;
    if (i != plaintext.len) return error.InvalidResumptionTicket;
    return .{
        .suite = suite,
        .ticket_lifetime = ticket_lifetime,
        .ticket_age_add = ticket_age_add,
        .ticket_nonce = "",
        .ticket = identity,
        .resumption_secret = secret,
        .received_at_unix = received_at_unix,
        .server_name = server_name,
        .alpn_protocol = alpn,
        .peer_raw_public_key = peer_raw_public_key,
        .quic_transport_parameters = tp,
        .quic_0rtt_allowed = quic_0rtt_allowed,
    };
}

const ClientHelloPskBinderInfo = struct {
    identity: []const u8,
    obfuscated_ticket_age: u32,
    truncated_transcript_end: usize,
    binder_offset: usize,
    binder_len: usize,
};

const ClientHelloPskIdentity = struct {
    identity: []const u8,
    obfuscated_ticket_age: u32,
};

const ClientHelloPskOffer = struct {
    identities_start: usize,
    /// Offset of the binders vector length field (the truncated transcript
    /// end for the PSK binder hash).
    identities_end: usize,
    binders_start: usize,
    binders_end: usize,
    identity_count: usize,
    binder_count: usize,
};

/// RFC 8446 §4.2.11 permits a server to bound how many offered PSK identities
/// it inspects. The server looks at no more than this many, then continues
/// with a full handshake.
const max_psk_identities: usize = 8;

/// Parse the structural shape of a ClientHello pre_shared_key offer without
/// allocating, supporting multiple identities/binders (rustls
/// server/tls13.rs:287-316 iterates identities). Structural failures map to
/// decode_error.
fn parseClientHelloPskOffer(body: []const u8) EngineError!ClientHelloPskOffer {
    var i: usize = 0;
    if (body.len < 2 + 32 + 1 + 2 + 1 + 2) return error.InvalidHelloMessage;
    i += 2 + 32;
    const session_id_len = @as(usize, body[i]);
    i += 1;
    if (i + session_id_len + 2 > body.len) return error.InvalidHelloMessage;
    i += session_id_len;
    const cipher_suites_len = readU16(body[i..][0..2]);
    i += 2;
    if (cipher_suites_len == 0 or cipher_suites_len % 2 != 0) return error.InvalidHelloMessage;
    if (i + cipher_suites_len + 1 > body.len) return error.InvalidHelloMessage;
    i += cipher_suites_len;
    const compression_methods_len = @as(usize, body[i]);
    i += 1;
    if (i + compression_methods_len + 2 > body.len) return error.InvalidHelloMessage;
    i += compression_methods_len;
    const extensions_len = readU16(body[i..][0..2]);
    i += 2;
    if (i + extensions_len != body.len) return error.InvalidHelloMessage;

    const extensions_end = body.len;
    var psk_data_start: ?usize = null;
    var psk_data_end: ?usize = null;
    while (i < extensions_end) {
        if (i + 4 > extensions_end) return error.InvalidHelloMessage;
        const ext_type = readU16(body[i..][0..2]);
        const ext_len = readU16(body[i + 2 ..][0..2]);
        i += 4;
        if (i + ext_len > extensions_end) return error.InvalidHelloMessage;
        if (ext_type == ext_pre_shared_key) {
            psk_data_start = i;
            psk_data_end = i + ext_len;
        }
        i += ext_len;
    }
    const start = psk_data_start orelse return error.InvalidPreSharedKeyExtension;
    const end = psk_data_end orelse return error.InvalidPreSharedKeyExtension;

    var j = start;
    if (j + 2 > end) return error.InvalidPreSharedKeyExtension;
    const identities_len = readU16(body[j..][0..2]);
    j += 2;
    if (identities_len == 0 or j + identities_len + 2 > end) return error.InvalidPreSharedKeyExtension;
    const identities_start = j;
    const identities_end = j + identities_len;
    var k = identities_start;
    var identity_count: usize = 0;
    while (k < identities_end) {
        if (k + 2 > identities_end) return error.InvalidPreSharedKeyExtension;
        const id_len = readU16(body[k..][0..2]);
        k += 2;
        if (id_len == 0 or k + id_len + 4 > identities_end) return error.InvalidPreSharedKeyExtension;
        k += id_len + 4;
        identity_count += 1;
    }
    if (k != identities_end) return error.InvalidPreSharedKeyExtension;

    var b = identities_end;
    if (b + 2 > end) return error.InvalidPreSharedKeyExtension;
    const binders_len = readU16(body[b..][0..2]);
    b += 2;
    if (binders_len == 0 or b + binders_len != end) return error.InvalidPreSharedKeyExtension;
    const binders_start = b;
    var binder_count: usize = 0;
    while (b < end) {
        const binder_len = @as(usize, body[b]);
        b += 1;
        if (binder_len == 0 or b + binder_len > end) return error.InvalidPreSharedKeyExtension;
        b += binder_len;
        binder_count += 1;
    }
    if (b != end) return error.InvalidPreSharedKeyExtension;
    return .{
        .identities_start = identities_start,
        .identities_end = identities_end,
        .binders_start = binders_start,
        .binders_end = end,
        .identity_count = identity_count,
        .binder_count = binder_count,
    };
}

/// Read the next identity from a forward cursor that advances once per entry.
fn clientHelloPskIdentityAtCursor(body: []const u8, offer: ClientHelloPskOffer, cursor: *usize) ?ClientHelloPskIdentity {
    var k = cursor.*;
    if (k + 2 > offer.identities_end) return null;
    const id_len = readU16(body[k..][0..2]);
    k += 2;
    if (k + id_len + 4 > offer.identities_end) return null;
    const identity = body[k .. k + id_len];
    k += id_len;
    const age = readU32(body[k..][0..4]);
    k += 4;
    cursor.* = k;
    return .{ .identity = identity, .obfuscated_ticket_age = age };
}

/// Read the next binder from a forward cursor that advances once per entry.
fn clientHelloPskBinderAtCursor(body: []const u8, offer: ClientHelloPskOffer, cursor: *usize) ?[]const u8 {
    var b = cursor.*;
    if (b >= offer.binders_end) return null;
    const len = @as(usize, body[b]);
    b += 1;
    if (b + len > offer.binders_end) return null;
    const binder = body[b .. b + len];
    b += len;
    cursor.* = b;
    return binder;
}

fn clientHelloPskIdentityAt(body: []const u8, offer: ClientHelloPskOffer, index: usize) ?ClientHelloPskIdentity {
    if (index >= offer.identity_count) return null;
    var k = offer.identities_start;
    var n: usize = 0;
    while (n < index) : (n += 1) {
        if (k + 2 > offer.identities_end) return null;
        const id_len = readU16(body[k..][0..2]);
        k += 2 + id_len + 4;
    }
    if (k + 2 > offer.identities_end) return null;
    const id_len = readU16(body[k..][0..2]);
    k += 2;
    if (k + id_len + 4 > offer.identities_end) return null;
    const identity = body[k .. k + id_len];
    k += id_len;
    const age = readU32(body[k..][0..4]);
    return .{ .identity = identity, .obfuscated_ticket_age = age };
}

fn clientHelloPskBinderAt(body: []const u8, offer: ClientHelloPskOffer, index: usize) ?[]const u8 {
    if (index >= offer.binder_count) return null;
    var b = offer.binders_start;
    var n: usize = 0;
    while (n < index) : (n += 1) {
        if (b >= offer.binders_end) return null;
        const len = @as(usize, body[b]);
        b += 1 + len;
    }
    if (b >= offer.binders_end) return null;
    const len = @as(usize, body[b]);
    if (b + 1 + len > offer.binders_end) return null;
    return body[b + 1 .. b + 1 + len];
}

/// First-identity view of the offer (client side offers one identity; the
/// server side iterates identities via parseClientHelloPskOffer).
fn clientHelloFirstPskBinderInfo(body: []const u8) EngineError!ClientHelloPskBinderInfo {
    const offer = try parseClientHelloPskOffer(body);
    const first = clientHelloPskIdentityAt(body, offer, 0) orelse return error.InvalidPreSharedKeyExtension;
    const binder = clientHelloPskBinderAt(body, offer, 0) orelse return error.InvalidPreSharedKeyExtension;
    const binder_offset = @intFromPtr(binder.ptr) - @intFromPtr(body.ptr);
    return .{
        .identity = first.identity,
        .obfuscated_ticket_age = first.obfuscated_ticket_age,
        .truncated_transcript_end = offer.identities_end,
        .binder_offset = binder_offset,
        .binder_len = binder.len,
    };
}

fn obfuscatedTicketAge(ticket: ResumptionTicket, now_unix: i64) u32 {
    const age_ms_u64: u64 = if (ticket.received_at_unix > 0 and now_unix > ticket.received_at_unix)
        @as(u64, @intCast(now_unix - ticket.received_at_unix)) * 1000
    else
        0;
    const age_ms: u32 = @truncate(age_ms_u64);
    return age_ms +% ticket.ticket_age_add;
}

/// Clock-skew tolerance for `received_at_unix` vs `now` when deciding ticket
/// expiry. Small forward jumps (NTP step) treat age as 0; a large rollback
/// (now + tolerance < received_at) fail-closes as expired so a clock set
/// backwards cannot make stored tickets non-expiring forever.
const ticket_received_at_clock_skew_tolerance_sec: i64 = 60;

fn ticketAgeExpired(ticket: ResumptionTicket, now_unix: i64) bool {
    if (ticket.received_at_unix <= 0) return false;
    // Large clock rollback → treat as expired (fail-closed).
    if (now_unix + ticket_received_at_clock_skew_tolerance_sec < ticket.received_at_unix) return true;
    // Small skew / equal → age 0, not expired.
    if (now_unix <= ticket.received_at_unix) return false;
    const age_sec: u64 = @intCast(now_unix - ticket.received_at_unix);
    return age_sec > ticket.ticket_lifetime;
}

fn ticketAgeWithinTolerance(ticket: ResumptionTicket, offered_obfuscated_age: u32, now_unix: i64, tolerance_ms: u32) bool {
    const client_age_ms = offered_obfuscated_age -% ticket.ticket_age_add;
    const server_age_ms = obfuscatedTicketAge(ticket, now_unix) -% ticket.ticket_age_add;
    const difference = if (client_age_ms >= server_age_ms)
        client_age_ms - server_age_ms
    else
        server_age_ms - client_age_ms;
    return difference <= tolerance_ms;
}

test "ticketAgeExpired: small clock rollback within tolerance is not expired" {
    const ticket = ResumptionTicket{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0,
        .ticket_nonce = &.{},
        .ticket = "t",
        // TrafficSecret is a suite-tagged union post-SEC scrub (not bytes/len).
        .resumption_secret = .{ .sha256 = .{0} ** 32 },
        .received_at_unix = 1_700_000_060,
    };
    // now is 30s before received_at — within 60s skew tolerance → not expired
    try std.testing.expect(!ticketAgeExpired(ticket, 1_700_000_030));
    // equal → not expired
    try std.testing.expect(!ticketAgeExpired(ticket, 1_700_000_060));
    // within lifetime → not expired
    try std.testing.expect(!ticketAgeExpired(ticket, 1_700_000_060 + 100));
    // past lifetime → expired
    try std.testing.expect(ticketAgeExpired(ticket, 1_700_000_060 + 601));
}

test "ticketAgeExpired: large clock rollback fail-closes as expired" {
    const ticket = ResumptionTicket{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0,
        .ticket_nonce = &.{},
        .ticket = "t",
        .resumption_secret = .{ .sha256 = .{0} ** 32 },
        .received_at_unix = 1_700_000_060,
    };
    // now is 120s before received_at — beyond 60s tolerance → expired (not immortal)
    try std.testing.expect(ticketAgeExpired(ticket, 1_700_000_060 - 120));
}

test "validateConfig rejects oversized max_ticket_age_sec even without auto-issue" {
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{ .max_ticket_age_sec = @as(u64, std.math.maxInt(u32)) + 1 },
    }));
}

fn clientHelloPartialTranscriptHashSha256(body: []const u8, body_prefix_len: usize) EngineError![32]u8 {
    if (body.len > std.math.maxInt(u24) or body_prefix_len > body.len) return error.InvalidHelloMessage;
    var header: [4]u8 = undefined;
    header[0] = @intFromEnum(state.HandshakeType.client_hello);
    const len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(header[1..4], &len);
    var hash = std.crypto.hash.sha2.Sha256.init(.{});
    hash.update(&header);
    hash.update(body[0..body_prefix_len]);
    var digest: [32]u8 = undefined;
    hash.final(&digest);
    return digest;
}

fn clientHelloPartialTranscriptHashSha384(body: []const u8, body_prefix_len: usize) EngineError![48]u8 {
    if (body.len > std.math.maxInt(u24) or body_prefix_len > body.len) return error.InvalidHelloMessage;
    var header: [4]u8 = undefined;
    header[0] = @intFromEnum(state.HandshakeType.client_hello);
    const len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(header[1..4], &len);
    var hash = std.crypto.hash.sha2.Sha384.init(.{});
    hash.update(&header);
    hash.update(body[0..body_prefix_len]);
    var digest: [48]u8 = undefined;
    hash.final(&digest);
    return digest;
}

fn computePskBinder(
    suite: keyschedule.CipherSuite,
    psk: TrafficSecret,
    client_hello_body: []const u8,
    truncated_transcript_end: usize,
) EngineError!TrafficSecret {
    return switch (suite) {
        .tls_aes_128_gcm_sha256 => switch (psk) {
            .sha256 => |secret| blk: {
                const zeros = [_]u8{0} ** 32;
                var empty_hash: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash("", &empty_hash, .{});
                const early = keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, &secret);
                const binder_key = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, early, "res binder", &empty_hash);
                const finished_key = keyschedule.finishedKey(.tls_aes_128_gcm_sha256, binder_key);
                const transcript_hash = try clientHelloPartialTranscriptHashSha256(client_hello_body, truncated_transcript_end);
                break :blk .{ .sha256 = keyschedule.finishedVerifyData(.tls_aes_128_gcm_sha256, finished_key, &transcript_hash) };
            },
            .sha384 => error.InvalidResumptionTicket,
        },
        .tls_chacha20_poly1305_sha256 => switch (psk) {
            .sha256 => |secret| blk: {
                const zeros = [_]u8{0} ** 32;
                var empty_hash: [32]u8 = undefined;
                std.crypto.hash.sha2.Sha256.hash("", &empty_hash, .{});
                const early = keyschedule.extract(.tls_chacha20_poly1305_sha256, &zeros, &secret);
                const binder_key = keyschedule.deriveSecret(.tls_chacha20_poly1305_sha256, early, "res binder", &empty_hash);
                const finished_key = keyschedule.finishedKey(.tls_chacha20_poly1305_sha256, binder_key);
                const transcript_hash = try clientHelloPartialTranscriptHashSha256(client_hello_body, truncated_transcript_end);
                break :blk .{ .sha256 = keyschedule.finishedVerifyData(.tls_chacha20_poly1305_sha256, finished_key, &transcript_hash) };
            },
            .sha384 => error.InvalidResumptionTicket,
        },
        .tls_aes_256_gcm_sha384 => switch (psk) {
            .sha256 => error.InvalidResumptionTicket,
            .sha384 => |secret| blk: {
                const zeros = [_]u8{0} ** 48;
                var empty_hash: [48]u8 = undefined;
                std.crypto.hash.sha2.Sha384.hash("", &empty_hash, .{});
                const early = keyschedule.extract(.tls_aes_256_gcm_sha384, &zeros, &secret);
                const binder_key = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, early, "res binder", &empty_hash);
                const finished_key = keyschedule.finishedKey(.tls_aes_256_gcm_sha384, binder_key);
                const transcript_hash = try clientHelloPartialTranscriptHashSha384(client_hello_body, truncated_transcript_end);
                break :blk .{ .sha384 = keyschedule.finishedVerifyData(.tls_aes_256_gcm_sha384, finished_key, &transcript_hash) };
            },
        },
    };
}

fn encodeSignatureAlgorithmsExtension(
    allocator: std.mem.Allocator,
    algorithms: []const u16,
) EngineError![]u8 {
    if (algorithms.len == 0 or algorithms.len > std.math.maxInt(u16) / 2) {
        return error.InvalidSignatureAlgorithmsExtension;
    }

    const vector_len = 2 * algorithms.len;
    var out = try allocator.alloc(u8, 2 + vector_len);
    errdefer allocator.free(out);
    std.mem.writeInt(u16, out[0..2], @as(u16, @intCast(vector_len)), .big);
    for (algorithms, 0..) |algorithm, i| {
        std.mem.writeInt(u16, out[2 + 2 * i ..][0..2], algorithm, .big);
    }
    try validateSignatureAlgorithmsExtension(out);
    return out;
}

fn validateClientHelloServerNameExtension(data: []const u8) EngineError!void {
    if (data.len < 5) return error.InvalidServerNameExtension;
    const list_len = readU16(data[0..2]);
    if (list_len == 0) return error.InvalidServerNameExtension;
    if (list_len + 2 != data.len) return error.InvalidServerNameExtension;
    if (data[2] != 0x00) return error.InvalidServerNameExtension; // host_name

    const host_len = readU16(data[3..5]);
    if (host_len == 0) return error.InvalidServerNameExtension;
    if (5 + host_len != data.len) return error.InvalidServerNameExtension;
}

fn firstClientHelloServerName(data: []const u8) EngineError![]const u8 {
    try validateClientHelloServerNameExtension(data);
    const host_len = readU16(data[3..5]);
    return data[5 .. 5 + host_len];
}

fn timingSafeEql(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var diff: u8 = 0;
    for (a, b) |x, y| diff |= x ^ y;
    return diff == 0;
}

fn validateClientHelloAlpnExtension(data: []const u8) EngineError!void {
    if (data.len < 3) return error.InvalidAlpnExtension;
    const list_len = readU16(data[0..2]);
    if (list_len == 0) return error.InvalidAlpnExtension;
    if (list_len + 2 != data.len) return error.InvalidAlpnExtension;

    var i: usize = 2;
    const end = data.len;
    while (i < end) {
        if (i + 1 > end) return error.InvalidAlpnExtension;
        const name_len = data[i];
        i += 1;
        if (name_len == 0) return error.InvalidAlpnExtension;
        if (i + name_len > end) return error.InvalidAlpnExtension;
        i += name_len;
    }
    if (i != end) return error.InvalidAlpnExtension;
}

fn firstClientHelloAlpnProtocol(data: []const u8) EngineError![]const u8 {
    try validateClientHelloAlpnExtension(data);
    const first_len = data[2];
    if (first_len == 0) return error.InvalidAlpnExtension;
    if (3 + first_len > data.len) return error.InvalidAlpnExtension;
    return data[3 .. 3 + first_len];
}

fn clientHelloOffersProtocol(data: []const u8, protocol: []const u8) EngineError!bool {
    try validateClientHelloAlpnExtension(data);
    var i: usize = 2;
    while (i < data.len) {
        const name_len = data[i];
        i += 1;
        const proto = data[i .. i + name_len];
        i += name_len;
        if (std.mem.eql(u8, proto, protocol)) return true;
    }
    return false;
}

/// RFC 7301 server selection: first server preference that the client offered.
/// Empty `preferences` keeps the legacy first-offer rule.
fn selectAlpnFromClientHello(data: []const u8, preferences: []const []const u8) EngineError![]const u8 {
    try validateClientHelloAlpnExtension(data);
    if (preferences.len == 0) return firstClientHelloAlpnProtocol(data);
    for (preferences) |pref| {
        if (try clientHelloOffersProtocol(data, pref)) return pref;
    }
    return error.NoApplicationProtocol;
}

fn firstEncryptedExtensionsAlpnProtocol(data: []const u8) EngineError![]const u8 {
    const first = try firstClientHelloAlpnProtocol(data);
    if (3 + first.len != data.len) return error.InvalidAlpnExtension;
    return first;
}

fn validateClientHelloSupportedGroupsExtension(data: []const u8, policy: GroupPolicy) EngineError!void {
    _ = policy;
    if (data.len < 2) return error.InvalidSupportedGroupsExtension;
    const list_len = readU16(data[0..2]);
    if (list_len == 0) return error.InvalidSupportedGroupsExtension;
    if (list_len % 2 != 0) return error.InvalidSupportedGroupsExtension;
    if (list_len + 2 != data.len) return error.InvalidSupportedGroupsExtension;
}

fn validateSignatureAlgorithmsExtension(data: []const u8) EngineError!void {
    if (data.len < 4) return error.InvalidSignatureAlgorithmsExtension;
    const list_len = readU16(data[0..2]);
    if (list_len < 2) return error.InvalidSignatureAlgorithmsExtension;
    if (list_len % 2 != 0) return error.InvalidSignatureAlgorithmsExtension;
    if (list_len + 2 != data.len) return error.InvalidSignatureAlgorithmsExtension;
}

fn signatureAlgorithmsContain(data: []const u8, wanted: u16) EngineError!bool {
    try validateSignatureAlgorithmsExtension(data);
    var i: usize = 2;
    while (i < data.len) : (i += 2) {
        if (readU16(data[i .. i + 2]) == wanted) return true;
    }
    return false;
}

fn validateClientHelloKeyShareExtension(data: []const u8) EngineError!void {
    if (data.len < 2) return error.InvalidKeyShareExtension;
    const vec_len = readU16(data[0..2]);
    if (vec_len == 0) return error.InvalidKeyShareExtension;
    if (vec_len + 2 != data.len) return error.InvalidKeyShareExtension;

    var i: usize = 2;
    const end = data.len;
    var group_seen: messages.U16SeenSet(messages.max_extensions_per_message) = .{};
    while (i < end) {
        if (i + 4 > end) return error.InvalidKeyShareExtension;
        const group = readU16(data[i .. i + 2]);
        // RFC 8446 §4.2.8: a client MUST NOT offer more than one KeyShareEntry
        // for the same group (illegal_parameter).
        if (group_seen.insertOrDuplicate(@intCast(group))) return error.InvalidKeyShareSelection;
        const key_len = readU16(data[i + 2 .. i + 4]);
        if (key_len == 0) return error.InvalidKeyShareExtension;
        i += 4;
        if (i + key_len > end) return error.InvalidKeyShareExtension;
        i += key_len;
    }
    if (i != end) return error.InvalidKeyShareExtension;
}

fn validateServerHelloKeyShareExtension(data: []const u8, policy: GroupPolicy) EngineError!void {
    // Structural shape is a decode failure; a well-formed but unknown /
    // unoffered / disallowed group is IllegalParameter
    // (client/tls13.rs:111-117,168-174). `NamedGroup` 0 decodes as
    // Unknown(0) (msgs/enums.rs:236-258), so it is a semantic reject.
    if (data.len < 4) return error.InvalidKeyShareExtension;
    const group = @as(u16, @intCast(readU16(data[0..2])));
    const key_len = readU16(data[2..4]);
    if (key_len + 4 != data.len) return error.InvalidKeyShareExtension;
    if (group == 0) return error.InvalidKeyShareSelection;
    if (!groupAllowedByPolicy(policy, group)) return error.InvalidKeyShareSelection;
}

fn validateServerHelloPreSharedKeyExtension(data: []const u8) EngineError!void {
    if (data.len != 2) return error.InvalidPreSharedKeyExtension;
}

fn validateHrrKeyShareExtension(data: []const u8, policy: GroupPolicy) EngineError!void {
    if (data.len != 2) return error.InvalidKeyShareExtension;
    const selected_group = @as(u16, @intCast(readU16(data[0..2])));
    // NamedGroup 0 decodes as Unknown(0): semantic reject -> IllegalParameter.
    if (selected_group == 0) return error.InvalidKeyShareSelection;
    if (!groupAllowedByPolicy(policy, selected_group)) return error.InvalidKeyShareSelection;
}

fn validateHrrCookieExtension(data: []const u8) EngineError!void {
    if (data.len < 3) return error.InvalidCookieExtension;
    const cookie_len = readU16(data[0..2]);
    if (cookie_len == 0) return error.InvalidCookieExtension;
    if (cookie_len + 2 != data.len) return error.InvalidCookieExtension;
}

/// RFC 8446 §4.2.8: every offered key_share group must be in supported_groups;
/// groups that are unknown, disallowed by policy or not implemented here are
/// skipped when the server selects the share (see `selectClientHelloKeyShare`).
fn validateClientHelloKeyShareGroupsSubset(
    key_share_data: []const u8,
    supported_groups_data: []const u8,
    policy: GroupPolicy,
) EngineError!void {
    var i: usize = 2;
    const end = key_share_data.len;
    var has_usable_share = false;
    while (i < end) {
        const group = @as(u16, @intCast(readU16(key_share_data[i .. i + 2])));
        // NamedGroup 0 decodes as Unknown(0): semantic reject -> IllegalParameter,
        // matching the ServerHello and HelloRetryRequest validators above.
        if (group == 0) return error.InvalidKeyShareSelection;
        if (!supportedGroupsContain(supported_groups_data, group)) return error.InvalidKeyShareSelection;
        if (groupAllowedByPolicy(policy, group) and keyShareGroupIsImplemented(group)) has_usable_share = true;
        const key_len = readU16(key_share_data[i + 2 .. i + 4]);
        i += 4 + key_len;
    }
    // RFC 8446 §4.2.8: at least one offered share must be usable (allowed and
    // implemented); unknown/disallowed/unimplemented groups alongside a usable
    // one are skipped when the server selects the share.
    if (!has_usable_share) return error.InvalidKeyShareSelection;
}

fn keyShareGroupIsImplemented(group: u16) bool {
    return group == named_group_secp256r1 or group == named_group_x25519;
}

const SelectedClientKeyShare = struct {
    group: u16,
    public: []const u8,
};

/// RFC 8446 §4.2.8: pick the first client key_share entry whose group is
/// allowed by policy and implemented here. Unknown / disallowed / unimplemented
/// groups are skipped (they do not fail the handshake); no usable entry is
/// illegal_parameter.
fn selectClientHelloKeyShare(
    extensions: []const messages.Extension,
    policy: GroupPolicy,
) EngineError!SelectedClientKeyShare {
    const key_share = findExtensionData(extensions, ext_key_share) orelse return error.InvalidKeyShareSelection;
    if (key_share.len < 2) return error.InvalidKeyShareExtension;
    if (readU16(key_share[0..2]) + 2 != key_share.len) return error.InvalidKeyShareExtension;
    var i: usize = 2;
    while (i < key_share.len) {
        if (i + 4 > key_share.len) return error.InvalidKeyShareExtension;
        const group = @as(u16, @intCast(readU16(key_share[i .. i + 2])));
        const key_len = readU16(key_share[i + 2 .. i + 4]);
        i += 4;
        if (i + key_len > key_share.len) return error.InvalidKeyShareExtension;
        const public = key_share[i .. i + key_len];
        i += key_len;
        if (!keyShareGroupIsImplemented(group)) continue;
        if (!groupAllowedByPolicy(policy, group)) continue;
        if (group == named_group_secp256r1) {
            if (public.len != p256_ecdh.public_key_length) return error.InvalidKeyShareSelection;
            return .{ .group = group, .public = public };
        }
        if (public.len != 32) return error.InvalidKeyShareSelection;
        return .{ .group = group, .public = public };
    }
    return error.InvalidKeyShareSelection;
}

fn groupAllowedByPolicy(policy: GroupPolicy, group: u16) bool {
    if (!containsNamedGroup(policy.allowed_named_groups, group)) return false;
    if (containsNamedGroup(policy.hybrid_named_groups, group) and !policy.allow_hybrid_kex) return false;
    return true;
}

fn containsNamedGroup(groups: []const u16, wanted: u16) bool {
    for (groups) |group| {
        if (group == wanted) return true;
    }
    return false;
}

fn supportedGroupsContain(data: []const u8, wanted: u16) bool {
    var i: usize = 2;
    while (i < data.len) : (i += 2) {
        if (@as(u16, @intCast(readU16(data[i .. i + 2]))) == wanted) return true;
    }
    return false;
}

const PskCounts = struct {
    identity_count: usize,
    binder_count: usize,
};

fn parsePskBinderVector(bytes: []const u8) !PskCounts {
    // pre_shared_key (CH): identities<7..2^16-1> + binders<33..2^16-1>
    var i: usize = 0;
    if (bytes.len < 2 + 2) return error.Truncated;

    const identities_len = readU16(bytes[i .. i + 2]);
    i += 2;
    if (identities_len == 0) return error.InvalidLength;
    if (i + identities_len + 2 > bytes.len) return error.Truncated;
    const identities_end = i + identities_len;
    var identity_count: usize = 0;
    while (i < identities_end) {
        if (i + 2 > identities_end) return error.Truncated;
        const id_len = readU16(bytes[i .. i + 2]);
        i += 2;
        if (id_len == 0) return error.InvalidLength;
        if (i + id_len + 4 > identities_end) return error.Truncated;
        i += id_len + 4; // identity + obfuscated_ticket_age
        identity_count += 1;
    }
    if (i != identities_end) return error.Truncated;

    const binders_len = readU16(bytes[i .. i + 2]);
    i += 2;
    if (binders_len == 0) return error.InvalidLength;
    if (i + binders_len != bytes.len) return error.Truncated;
    const binders_end = i + binders_len;
    var binder_count: usize = 0;
    while (i < binders_end) {
        if (i + 1 > binders_end) return error.Truncated;
        const binder_len = bytes[i];
        i += 1;
        if (binder_len == 0) return error.InvalidLength;
        if (i + binder_len > binders_end) return error.Truncated;
        i += binder_len;
        binder_count += 1;
    }
    if (identity_count == 0 or binder_count == 0 or i != binders_end) return error.InvalidLength;
    return .{
        .identity_count = identity_count,
        .binder_count = binder_count,
    };
}

fn readU16(bytes: []const u8) usize {
    return (@as(usize, bytes[0]) << 8) | @as(usize, bytes[1]);
}

fn readU32(bytes: []const u8) u32 {
    return (@as(u32, bytes[0]) << 24) |
        (@as(u32, bytes[1]) << 16) |
        (@as(u32, bytes[2]) << 8) |
        @as(u32, bytes[3]);
}

fn handshakeRecord(comptime ty: state.HandshakeType) [9]u8 {
    var frame: [9]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    frame[3] = 0x00;
    frame[4] = 0x04;
    frame[5] = @intFromEnum(ty);
    frame[6] = 0x00;
    frame[7] = 0x00;
    frame[8] = 0x00;
    return frame;
}

fn serverHelloRecord() [63]u8 {
    var frame: [63]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 54 + 4, .big);
    frame[5] = @intFromEnum(state.HandshakeType.server_hello);
    const hs_len = handshake.writeU24(54);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x03;
    frame[10] = 0x03;
    @memset(frame[11..43], 0x11);
    frame[43] = 0x00; // session id len
    frame[44] = 0x13;
    frame[45] = 0x01; // cipher suite low byte (0x1301)
    frame[46] = 0x00; // compression method
    frame[47] = 0x00; // exts len hi
    frame[48] = 0x0e; // exts len lo (14)
    // supported_versions: type=0x002b len=2 val=0x0304
    frame[49] = 0x00;
    frame[50] = 0x2b;
    frame[51] = 0x00;
    frame[52] = 0x02;
    frame[53] = 0x03;
    frame[54] = 0x04;
    // key_share: type=0x0033 len=4 group=x25519 key_exchange_len=0
    frame[55] = 0x00;
    frame[56] = 0x33;
    frame[57] = 0x00;
    frame[58] = 0x04;
    frame[59] = 0x00;
    frame[60] = 0x1d;
    frame[61] = 0x00;
    frame[62] = 0x00;
    return frame;
}

fn serverHelloRecordWithX25519Public(allocator: std.mem.Allocator, suite: u16, public: [32]u8) ![]u8 {
    var exts = try allocator.alloc(messages.Extension, 2);
    errdefer allocator.free(exts);

    const versions = try allocator.dupe(u8, &.{ 0x03, 0x04 });
    var key_share = try allocator.alloc(u8, 2 + 2 + public.len);
    std.mem.writeInt(u16, key_share[0..2], named_group_x25519, .big);
    std.mem.writeInt(u16, key_share[2..4], @as(u16, @intCast(public.len)), .big);
    @memcpy(key_share[4..], &public);

    exts[0] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[1] = .{ .extension_type = ext_key_share, .data = key_share };

    var hello = messages.ServerHello{
        .random = [_]u8{0x11} ** 32,
        .session_id_echo = try allocator.dupe(u8, ""),
        .cipher_suite = suite,
        .compression_method = 0x00,
        .extensions = exts,
    };
    defer hello.deinit(allocator);

    const body = try hello.encode(allocator);
    defer allocator.free(body);

    var out = try allocator.alloc(u8, 5 + 4 + body.len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.server_hello);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

fn clientHelloRecord() [101]u8 {
    // ClientHello body length:
    // base(43) + extensions(49) = 92
    var frame: [101]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 4 + 92, .big);
    frame[5] = @intFromEnum(state.HandshakeType.client_hello);
    const hs_len = handshake.writeU24(92);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x03;
    frame[10] = 0x03;
    @memset(frame[11..43], 0x22);
    frame[43] = 0x00; // sid len
    frame[44] = 0x00;
    frame[45] = 0x02; // suites len
    frame[46] = 0x13;
    frame[47] = 0x01; // TLS_AES_128_GCM_SHA256
    frame[48] = 0x01; // comp len
    frame[49] = 0x00; // null compression
    frame[50] = 0x00;
    frame[51] = 0x31; // exts len (49)
    // server_name: type=0x0000 len=10 list_len=8 name_type=0 host_len=5 "a.com"
    frame[52] = 0x00;
    frame[53] = 0x00;
    frame[54] = 0x00;
    frame[55] = 0x0a;
    frame[56] = 0x00;
    frame[57] = 0x08;
    frame[58] = 0x00;
    frame[59] = 0x00;
    frame[60] = 0x05;
    frame[61] = 'a';
    frame[62] = '.';
    frame[63] = 'c';
    frame[64] = 'o';
    frame[65] = 'm';
    // supported_versions: type=0x002b len=3 list_len=2 v=0x0304
    frame[66] = 0x00;
    frame[67] = 0x2b;
    frame[68] = 0x00;
    frame[69] = 0x03;
    frame[70] = 0x02;
    frame[71] = 0x03;
    frame[72] = 0x04;
    // supported_groups: type=0x000a len=4 list_len=2 group=x25519
    frame[73] = 0x00;
    frame[74] = 0x0a;
    frame[75] = 0x00;
    frame[76] = 0x04;
    frame[77] = 0x00;
    frame[78] = 0x02;
    frame[79] = 0x00;
    frame[80] = 0x1d;
    // key_share: type=0x0033 len=7 vec_len=5 group=x25519 key_len=1 key=0xaa
    frame[81] = 0x00;
    frame[82] = 0x33;
    frame[83] = 0x00;
    frame[84] = 0x07;
    frame[85] = 0x00;
    frame[86] = 0x05;
    frame[87] = 0x00;
    frame[88] = 0x1d;
    frame[89] = 0x00;
    frame[90] = 0x01;
    frame[91] = 0xaa;
    // alpn: type=0x0010 len=5 protocol_name_list_len=3 name_len=2 "h2"
    frame[92] = 0x00;
    frame[93] = 0x10;
    frame[94] = 0x00;
    frame[95] = 0x05;
    frame[96] = 0x00;
    frame[97] = 0x03;
    frame[98] = 0x02;
    frame[99] = 'h';
    frame[100] = '2';
    return frame;
}

fn clientHelloRecordWithX25519Public(allocator: std.mem.Allocator, public: [32]u8) ![]u8 {
    return clientHelloRecordWithX25519PublicAndSignatureAlgorithms(
        allocator,
        public,
        &default_signature_algorithms,
    );
}

fn clientHelloRecordWithX25519PublicAndSignatureAlgorithms(
    allocator: std.mem.Allocator,
    public: [32]u8,
    signature_algorithm_policy: []const u16,
) ![]u8 {
    var exts = try allocator.alloc(messages.Extension, 6);
    errdefer allocator.free(exts);

    const sni = try allocator.dupe(u8, &.{
        0x00, 0x08, 0x00, 0x00, 0x05, 'a', '.', 'c', 'o', 'm',
    });
    const versions = try allocator.dupe(u8, &.{ 0x02, 0x03, 0x04 });
    const groups = try allocator.dupe(u8, &.{ 0x00, 0x02, 0x00, 0x1d });
    const signature_algorithms = try encodeSignatureAlgorithmsExtension(allocator, signature_algorithm_policy);
    var key_share = try allocator.alloc(u8, 2 + 2 + 2 + public.len);
    std.mem.writeInt(u16, key_share[0..2], @as(u16, @intCast(2 + 2 + public.len)), .big);
    std.mem.writeInt(u16, key_share[2..4], named_group_x25519, .big);
    std.mem.writeInt(u16, key_share[4..6], @as(u16, @intCast(public.len)), .big);
    @memcpy(key_share[6..], &public);
    const alpn = try allocator.dupe(u8, &.{ 0x00, 0x03, 0x02, 'h', '2' });

    exts[0] = .{ .extension_type = ext_server_name, .data = sni };
    exts[1] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[2] = .{ .extension_type = ext_supported_groups, .data = groups };
    exts[3] = .{ .extension_type = ext_signature_algorithms, .data = signature_algorithms };
    exts[4] = .{ .extension_type = ext_key_share, .data = key_share };
    exts[5] = .{ .extension_type = ext_alpn, .data = alpn };

    var hello = messages.ClientHello{
        .random = [_]u8{0x22} ** 32,
        .session_id = try allocator.dupe(u8, ""),
        .cipher_suites = try allocator.dupe(u16, &.{0x1301}),
        .compression_methods = try allocator.dupe(u8, &.{0x00}),
        .extensions = exts,
    };
    defer hello.deinit(allocator);

    const body = try hello.encode(allocator);
    defer allocator.free(body);

    var out = try allocator.alloc(u8, 5 + 4 + body.len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.client_hello);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

fn clientHelloRecordWithX25519PublicAndQuicTransportParameters(
    allocator: std.mem.Allocator,
    public: [32]u8,
    quic_tp: []const u8,
) ![]u8 {
    var exts = try allocator.alloc(messages.Extension, 7);
    errdefer allocator.free(exts);

    const sni = try allocator.dupe(u8, &.{
        0x00, 0x08, 0x00, 0x00, 0x05, 'a', '.', 'c', 'o', 'm',
    });
    const versions = try allocator.dupe(u8, &.{ 0x02, 0x03, 0x04 });
    const groups = try allocator.dupe(u8, &.{ 0x00, 0x02, 0x00, 0x1d });
    const signature_algorithms = try encodeSignatureAlgorithmsExtension(allocator, &default_signature_algorithms);
    var key_share = try allocator.alloc(u8, 2 + 2 + 2 + public.len);
    std.mem.writeInt(u16, key_share[0..2], @as(u16, @intCast(2 + 2 + public.len)), .big);
    std.mem.writeInt(u16, key_share[2..4], named_group_x25519, .big);
    std.mem.writeInt(u16, key_share[4..6], @as(u16, @intCast(public.len)), .big);
    @memcpy(key_share[6..], &public);
    const alpn = try allocator.dupe(u8, &.{ 0x00, 0x03, 0x02, 'h', '2' });
    const tp = try allocator.dupe(u8, quic_tp);

    exts[0] = .{ .extension_type = ext_server_name, .data = sni };
    exts[1] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[2] = .{ .extension_type = ext_supported_groups, .data = groups };
    exts[3] = .{ .extension_type = ext_signature_algorithms, .data = signature_algorithms };
    exts[4] = .{ .extension_type = ext_key_share, .data = key_share };
    exts[5] = .{ .extension_type = ext_alpn, .data = alpn };
    exts[6] = .{ .extension_type = ext_quic_transport_parameters, .data = tp };

    var hello = messages.ClientHello{
        .random = [_]u8{0x22} ** 32,
        .session_id = try allocator.dupe(u8, ""),
        .cipher_suites = try allocator.dupe(u16, &.{0x1301}),
        .compression_methods = try allocator.dupe(u8, &.{0x00}),
        .extensions = exts,
    };
    defer hello.deinit(allocator);

    const body = try hello.encode(allocator);
    defer allocator.free(body);

    var out = try allocator.alloc(u8, 5 + 4 + body.len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.client_hello);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

fn clientHelloRecordWithCertificateTypeOffers(
    allocator: std.mem.Allocator,
    public: [32]u8,
    server_certificate_types: []const u8,
    client_certificate_types: []const u8,
) ![]u8 {
    var exts = try allocator.alloc(messages.Extension, 8);
    errdefer allocator.free(exts);

    const sni = try allocator.dupe(u8, &.{
        0x00, 0x08, 0x00, 0x00, 0x05, 'a', '.', 'c', 'o', 'm',
    });
    const versions = try allocator.dupe(u8, &.{ 0x02, 0x03, 0x04 });
    const groups = try allocator.dupe(u8, &.{ 0x00, 0x02, 0x00, 0x1d });
    const signature_algorithms = try encodeSignatureAlgorithmsExtension(allocator, &default_signature_algorithms);
    var key_share = try allocator.alloc(u8, 2 + 2 + 2 + public.len);
    std.mem.writeInt(u16, key_share[0..2], @as(u16, @intCast(2 + 2 + public.len)), .big);
    std.mem.writeInt(u16, key_share[2..4], named_group_x25519, .big);
    std.mem.writeInt(u16, key_share[4..6], @as(u16, @intCast(public.len)), .big);
    @memcpy(key_share[6..], &public);
    const alpn = try allocator.dupe(u8, &.{ 0x00, 0x03, 0x02, 'h', '2' });
    const server_types = try allocator.dupe(u8, server_certificate_types);
    const client_types = try allocator.dupe(u8, client_certificate_types);

    exts[0] = .{ .extension_type = ext_server_name, .data = sni };
    exts[1] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[2] = .{ .extension_type = ext_supported_groups, .data = groups };
    exts[3] = .{ .extension_type = ext_signature_algorithms, .data = signature_algorithms };
    exts[4] = .{ .extension_type = ext_key_share, .data = key_share };
    exts[5] = .{ .extension_type = ext_alpn, .data = alpn };
    exts[6] = .{ .extension_type = rpk.server_certificate_type_extension, .data = server_types };
    exts[7] = .{ .extension_type = rpk.client_certificate_type_extension, .data = client_types };

    var hello = messages.ClientHello{
        .random = [_]u8{0x22} ** 32,
        .session_id = try allocator.dupe(u8, ""),
        .cipher_suites = try allocator.dupe(u16, &.{0x1301}),
        .compression_methods = try allocator.dupe(u8, &.{0x00}),
        .extensions = exts,
    };
    defer hello.deinit(allocator);

    const body = try hello.encode(allocator);
    defer allocator.free(body);

    var out = try allocator.alloc(u8, 5 + 4 + body.len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.client_hello);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

fn finishedRecordFromBody(allocator: std.mem.Allocator, body: []const u8) ![]u8 {
    var out = try allocator.alloc(u8, 5 + 4 + body.len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.finished);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

fn serverHelloRecordWithoutKeyShare() [63]u8 {
    var frame = serverHelloRecord();
    frame[55] = 0x00;
    frame[56] = 0x29;
    return frame;
}

fn serverHelloRecordWithBadSupportedVersion() [63]u8 {
    var frame = serverHelloRecord();
    frame[53] = 0x03;
    frame[54] = 0x03;
    return frame;
}

fn serverHelloRecordWithNonZeroCompression() [63]u8 {
    var frame = serverHelloRecord();
    frame[46] = 0x01;
    return frame;
}

fn serverHelloRecordWithCipherSuite(suite: u16) [63]u8 {
    var frame = serverHelloRecord();
    frame[44] = @intCast((suite >> 8) & 0xff);
    frame[45] = @intCast(suite & 0xff);
    return frame;
}

fn serverHelloRecordWithUnexpectedExtension() [67]u8 {
    var frame: [67]u8 = undefined;
    const base = serverHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 62, .big);
    const hs_len = handshake.writeU24(58);
    @memcpy(frame[6..9], &hs_len);
    frame[47] = 0x00;
    frame[48] = 0x12; // extension bytes: 18
    frame[63] = 0x00;
    frame[64] = 0x10; // ALPN not legal in ServerHello
    frame[65] = 0x00;
    frame[66] = 0x00;
    return frame;
}

/// Structurally valid ServerHello key_share carrying `NamedGroup` 0. Rustls
/// decodes group 0 as `NamedGroup::Unknown(0)` (msgs/enums.rs:236-258): it is
/// a semantic reject (IllegalParameter), not a decode failure.
fn serverHelloRecordWithZeroGroupKeyShare() [63]u8 {
    var frame = serverHelloRecord();
    frame[59] = 0x00;
    frame[60] = 0x00; // group = 0x0000 (unknown group)
    return frame;
}

fn serverHelloRecordWithHybridKeyShare() [63]u8 {
    var frame = serverHelloRecord();
    frame[59] = @as(u8, @intCast((named_group_x25519_mlkem768 >> 8) & 0xff));
    frame[60] = @as(u8, @intCast(named_group_x25519_mlkem768 & 0xff));
    return frame;
}

fn serverHelloRecordWithInvalidPreSharedKeyPayload() [68]u8 {
    var frame: [68]u8 = undefined;
    const base = serverHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 63, .big);
    const hs_len = handshake.writeU24(59);
    @memcpy(frame[6..9], &hs_len);
    frame[47] = 0x00;
    frame[48] = 0x13; // extension bytes: 14 + pre_shared_key(5)
    // pre_shared_key: type=0x0029 len=1 selected_identity(one-byte, invalid)
    frame[63] = 0x00;
    frame[64] = 0x29;
    frame[65] = 0x00;
    frame[66] = 0x01;
    frame[67] = 0x00;
    return frame;
}

fn serverHelloRecordWithDowngradeMarker() [63]u8 {
    var frame = serverHelloRecord();
    // ServerHello.random tail sentinel "DOWNGRD\x01"
    frame[35] = 0x44;
    frame[36] = 0x4f;
    frame[37] = 0x57;
    frame[38] = 0x4e;
    frame[39] = 0x47;
    frame[40] = 0x52;
    frame[41] = 0x44;
    frame[42] = 0x01;
    return frame;
}

fn serverHelloRecordWithLegacyDowngradeMarker() [63]u8 {
    var frame = serverHelloRecord();
    // ServerHello.random tail sentinel "DOWNGRD\x00"
    frame[35] = 0x44;
    frame[36] = 0x4f;
    frame[37] = 0x57;
    frame[38] = 0x4e;
    frame[39] = 0x47;
    frame[40] = 0x52;
    frame[41] = 0x44;
    frame[42] = 0x00;
    return frame;
}

fn clientHelloRecordWithoutAlpn(allocator: std.mem.Allocator, public: [32]u8) ![]u8 {
    var exts = try allocator.alloc(messages.Extension, 5);
    errdefer allocator.free(exts);

    const sni = try allocator.dupe(u8, &.{
        0x00, 0x08, 0x00, 0x00, 0x05, 'a', '.', 'c', 'o', 'm',
    });
    const versions = try allocator.dupe(u8, &.{ 0x02, 0x03, 0x04 });
    const groups = try allocator.dupe(u8, &.{ 0x00, 0x02, 0x00, 0x1d });
    const signature_algorithms = try encodeSignatureAlgorithmsExtension(allocator, &default_signature_algorithms);
    var key_share = try allocator.alloc(u8, 2 + 2 + 2 + public.len);
    std.mem.writeInt(u16, key_share[0..2], @as(u16, @intCast(2 + 2 + public.len)), .big);
    std.mem.writeInt(u16, key_share[2..4], named_group_x25519, .big);
    std.mem.writeInt(u16, key_share[4..6], @as(u16, @intCast(public.len)), .big);
    @memcpy(key_share[6..], &public);

    exts[0] = .{ .extension_type = ext_server_name, .data = sni };
    exts[1] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[2] = .{ .extension_type = ext_supported_groups, .data = groups };
    exts[3] = .{ .extension_type = ext_signature_algorithms, .data = signature_algorithms };
    exts[4] = .{ .extension_type = ext_key_share, .data = key_share };

    var hello = messages.ClientHello{
        .random = [_]u8{0x22} ** 32,
        .session_id = try allocator.dupe(u8, ""),
        .cipher_suites = try allocator.dupe(u16, &.{0x1301}),
        .compression_methods = try allocator.dupe(u8, &.{0x00}),
        .extensions = exts,
    };
    defer hello.deinit(allocator);

    const body = try hello.encode(allocator);
    defer allocator.free(body);

    var out = try allocator.alloc(u8, 5 + 4 + body.len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.client_hello);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

fn clientHelloRecordWithInvalidAlpnPayload() [101]u8 {
    var frame = clientHelloRecord();
    frame[98] = 0x00; // protocol name length (invalid empty ALPN id)
    return frame;
}

fn clientHelloRecordWithInvalidSupportedGroupsPayload() [101]u8 {
    var frame = clientHelloRecord();
    frame[78] = 0x01; // groups list len low byte (odd length)
    return frame;
}

fn clientHelloRecordWithInvalidKeySharePayload() [101]u8 {
    var frame = clientHelloRecord();
    frame[90] = 0x00; // key_exchange_len low byte (invalid zero length)
    return frame;
}

fn clientHelloRecordWithKeyShareGroupOutsideSupportedGroups() [101]u8 {
    var frame = clientHelloRecord();
    frame[88] = 0x17; // key_share group low byte = secp256r1 (supported_groups only has x25519)
    return frame;
}

fn clientHelloRecordWithZeroGroupKeyShare() [101]u8 {
    var frame = clientHelloRecord();
    frame[87] = 0x00; // key_share group high byte
    frame[88] = 0x00; // key_share group low byte = NamedGroup 0
    return frame;
}

fn clientHelloRecordWithHybridGroup() [101]u8 {
    var frame = clientHelloRecord();
    frame[79] = @as(u8, @intCast((named_group_x25519_mlkem768 >> 8) & 0xff));
    frame[80] = @as(u8, @intCast(named_group_x25519_mlkem768 & 0xff));
    frame[87] = @as(u8, @intCast((named_group_x25519_mlkem768 >> 8) & 0xff));
    frame[88] = @as(u8, @intCast(named_group_x25519_mlkem768 & 0xff));
    return frame;
}

fn clientHelloRecordWithEmptyServerName() [101]u8 {
    var frame = clientHelloRecord();
    frame[60] = 0x00; // host_len low byte (was 0x05)
    return frame;
}

fn clientHelloRecordWithoutNullCompression() [101]u8 {
    var frame = clientHelloRecord();
    frame[49] = 0x01;
    return frame;
}

fn clientHelloRecordWithExtraCompressionMethod() [102]u8 {
    var frame: [102]u8 = undefined;
    const base = clientHelloRecord();
    @memcpy(frame[0..50], base[0..50]);
    @memcpy(frame[51..], base[50..]);
    std.mem.writeInt(u16, frame[3..5], 97, .big);
    const hs_len = handshake.writeU24(93);
    @memcpy(frame[6..9], &hs_len);
    frame[48] = 0x02; // comp len
    frame[49] = 0x00; // null compression
    frame[50] = 0x01; // illegal extra method in TLS1.3
    return frame;
}

fn clientHelloRecordWithoutTls13SupportedVersion() [101]u8 {
    var frame = clientHelloRecord();
    frame[72] = 0x03;
    return frame;
}

fn clientHelloRecordWithPskWithoutModes() [109]u8 {
    var frame: [109]u8 = undefined;
    const base = clientHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 104, .big);
    const hs_len = handshake.writeU24(100);
    @memcpy(frame[6..9], &hs_len);
    frame[50] = 0x00;
    frame[51] = 0x39; // 49 + 8
    // pre_shared_key with malformed minimal payload; absence of modes must fail first.
    frame[101] = 0x00;
    frame[102] = 0x29;
    frame[103] = 0x00;
    frame[104] = 0x04;
    frame[105] = 0x00;
    frame[106] = 0x00;
    frame[107] = 0x00;
    frame[108] = 0x00;
    return frame;
}

fn clientHelloRecordWithMalformedPskBinder() [115]u8 {
    var frame: [115]u8 = undefined;
    const base = clientHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 110, .big);
    const hs_len = handshake.writeU24(106);
    @memcpy(frame[6..9], &hs_len);
    frame[50] = 0x00;
    frame[51] = 0x3f; // 49 + 6 + 8
    // psk_key_exchange_modes extension (valid shape)
    frame[101] = 0x00;
    frame[102] = 0x2d;
    frame[103] = 0x00;
    frame[104] = 0x02;
    frame[105] = 0x01;
    frame[106] = 0x01;
    // pre_shared_key with invalid identities/binders layout
    frame[107] = 0x00;
    frame[108] = 0x29;
    frame[109] = 0x00;
    frame[110] = 0x04;
    frame[111] = 0x00;
    frame[112] = 0x00;
    frame[113] = 0x00;
    frame[114] = 0x00;
    return frame;
}

fn clientHelloRecordWithInvalidPskModesLength() [115]u8 {
    var frame = clientHelloRecordWithMalformedPskBinder();
    // psk_key_exchange_modes extension: declared list length=2 but only one mode byte.
    frame[105] = 0x02;
    return frame;
}

fn clientHelloRecordWithUnknownPskMode() [115]u8 {
    var frame = clientHelloRecordWithMalformedPskBinder();
    // psk_key_exchange_modes extension: one mode byte with unknown value.
    frame[106] = 0x07;
    return frame;
}

fn clientHelloRecordWithPskKeOnlyMode() [126]u8 {
    var frame = clientHelloRecordWithPskBinderCountMismatch();
    // psk_key_exchange_modes extension: one mode byte set to psk_ke(0) only.
    frame[106] = 0x00;
    return frame;
}

fn clientHelloRecordWithPskBinderCountMismatch() [126]u8 {
    var frame: [126]u8 = undefined;
    const base = clientHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 121, .big);
    const hs_len = handshake.writeU24(117);
    @memcpy(frame[6..9], &hs_len);
    frame[50] = 0x00;
    frame[51] = 0x4a; // exts: 49 + psk_modes(6) + psk(19)
    // psk_key_exchange_modes extension
    frame[101] = 0x00;
    frame[102] = 0x2d;
    frame[103] = 0x00;
    frame[104] = 0x02;
    frame[105] = 0x01;
    frame[106] = 0x01;
    // pre_shared_key extension:
    // identities_len=7, one identity(len=1,data=0xaa,age=0)
    // binders_len=4, two binders of len=1 each -> count mismatch (1 identity, 2 binders)
    frame[107] = 0x00;
    frame[108] = 0x29;
    frame[109] = 0x00;
    frame[110] = 0x0f;
    frame[111] = 0x00;
    frame[112] = 0x07;
    frame[113] = 0x00;
    frame[114] = 0x01;
    frame[115] = 0xaa;
    frame[116] = 0x00;
    frame[117] = 0x00;
    frame[118] = 0x00;
    frame[119] = 0x00;
    frame[120] = 0x00;
    frame[121] = 0x04;
    frame[122] = 0x01;
    frame[123] = 0x01;
    frame[124] = 0x01;
    frame[125] = 0x02;
    return frame;
}

fn clientHelloRecordWithPskInvalidBinderLength() [124]u8 {
    var frame: [124]u8 = undefined;
    const base = clientHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 119, .big);
    const hs_len = handshake.writeU24(115);
    @memcpy(frame[6..9], &hs_len);
    frame[50] = 0x00;
    frame[51] = 0x48; // exts: 49 + psk_modes(6) + psk(17)
    // psk_key_exchange_modes extension
    frame[101] = 0x00;
    frame[102] = 0x2d;
    frame[103] = 0x00;
    frame[104] = 0x02;
    frame[105] = 0x01;
    frame[106] = 0x01;
    // pre_shared_key extension with binder len=1 (invalid for SHA256 suites)
    frame[107] = 0x00;
    frame[108] = 0x29;
    frame[109] = 0x00;
    frame[110] = 0x0d;
    frame[111] = 0x00;
    frame[112] = 0x07;
    frame[113] = 0x00;
    frame[114] = 0x01;
    frame[115] = 0xaa;
    frame[116] = 0x00;
    frame[117] = 0x00;
    frame[118] = 0x00;
    frame[119] = 0x00;
    frame[120] = 0x00;
    frame[121] = 0x02;
    frame[122] = 0x01;
    frame[123] = 0x01;
    return frame;
}

fn clientHelloRecordWithPskNotLastExtension() [126]u8 {
    var frame = clientHelloRecordWithPskBinderCountMismatch();

    var psk_ext: [19]u8 = undefined;
    @memcpy(psk_ext[0..], frame[107..126]);
    var psk_modes_ext: [6]u8 = undefined;
    @memcpy(psk_modes_ext[0..], frame[101..107]);

    @memcpy(frame[101..120], psk_ext[0..]);
    @memcpy(frame[120..126], psk_modes_ext[0..]);
    return frame;
}

fn hrrServerHelloRecord() [61]u8 {
    var frame: [61]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 56, .big);
    frame[5] = @intFromEnum(state.HandshakeType.server_hello);
    const len = handshake.writeU24(52);
    @memcpy(frame[6..9], &len);
    frame[9] = 0x03;
    frame[10] = 0x03;
    @memcpy(frame[11..43], &handshake.hello_retry_request_random);
    frame[43] = 0x00; // session id len
    frame[44] = 0x13;
    frame[45] = 0x01; // cipher suite
    frame[46] = 0x00; // compression
    frame[47] = 0x00;
    frame[48] = 0x0c; // extensions len
    // supported_versions: type=0x002b len=2 val=0x0304
    frame[49] = 0x00;
    frame[50] = 0x2b;
    frame[51] = 0x00;
    frame[52] = 0x02;
    frame[53] = 0x03;
    frame[54] = 0x04;
    // key_share (selected_group): type=0x0033 len=2 group=x25519
    frame[55] = 0x00;
    frame[56] = 0x33;
    frame[57] = 0x00;
    frame[58] = 0x02;
    frame[59] = 0x00;
    frame[60] = 0x1d;
    return frame;
}

fn hrrServerHelloRecordWithoutKeyShare() [61]u8 {
    var frame = hrrServerHelloRecord();
    frame[55] = 0x00;
    frame[56] = 0x2c;
    return frame;
}

fn hrrServerHelloRecordWithBadSupportedVersion() [61]u8 {
    var frame = hrrServerHelloRecord();
    frame[53] = 0x03;
    frame[54] = 0x03;
    return frame;
}

fn hrrServerHelloRecordWithUnexpectedExtension() [65]u8 {
    var frame: [65]u8 = undefined;
    const base = hrrServerHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 60, .big);
    const hs_len = handshake.writeU24(56);
    @memcpy(frame[6..9], &hs_len);
    frame[47] = 0x00;
    frame[48] = 0x10; // extension bytes: 16
    frame[61] = 0x00;
    frame[62] = 0x10; // ALPN not legal in HRR
    frame[63] = 0x00;
    frame[64] = 0x00;
    return frame;
}

/// HRR key_share carrying `NamedGroup` 0 (unknown group, semantic reject).
fn hrrServerHelloRecordWithZeroGroupKeyShare() [61]u8 {
    var frame = hrrServerHelloRecord();
    frame[59] = 0x00;
    frame[60] = 0x00; // selected_group = 0x0000 (unknown group)
    return frame;
}

fn hrrServerHelloRecordWithCookie() [68]u8 {
    var frame: [68]u8 = undefined;
    const base = hrrServerHelloRecord();
    @memcpy(frame[0..base.len], base[0..]);
    std.mem.writeInt(u16, frame[3..5], 63, .big);
    const hs_len = handshake.writeU24(59);
    @memcpy(frame[6..9], &hs_len);
    frame[47] = 0x00;
    frame[48] = 0x13; // extension bytes: 12 + cookie(7)
    // cookie: type=0x002c len=3 cookie_len=1 cookie=0xaa
    frame[61] = 0x00;
    frame[62] = 0x2c;
    frame[63] = 0x00;
    frame[64] = 0x03;
    frame[65] = 0x00;
    frame[66] = 0x01;
    frame[67] = 0xaa;
    return frame;
}

fn hrrServerHelloRecordWithInvalidCookiePayload() [68]u8 {
    var frame = hrrServerHelloRecordWithCookie();
    frame[66] = 0x00; // cookie vector len becomes zero (invalid)
    return frame;
}

fn keyUpdateRecord(request: handshake.KeyUpdateRequest) [10]u8 {
    return Engine.buildKeyUpdateRecord(request);
}

fn keyUpdateRecordWithRawRequest(raw: u8) [10]u8 {
    var frame = keyUpdateRecord(.update_not_requested);
    frame[9] = raw;
    return frame;
}

fn keyUpdateRecordWithBodyLenTwo() [11]u8 {
    var frame: [11]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 6, .big);
    frame[5] = @intFromEnum(state.HandshakeType.key_update);
    const hs_len = handshake.writeU24(2);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x00;
    frame[10] = 0x00;
    return frame;
}

fn encryptedExtensionsRecord() [11]u8 {
    // EncryptedExtensions body: extensions_len(2)=0
    var frame: [11]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 6, .big);
    frame[5] = @intFromEnum(state.HandshakeType.encrypted_extensions);
    const hs_len = handshake.writeU24(2);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x00;
    frame[10] = 0x00;
    return frame;
}

fn encryptedExtensionsRecordWithQuicTransportParameters(
    allocator: std.mem.Allocator,
    quic_tp: []const u8,
) ![]u8 {
    const ext_len = 4 + quic_tp.len;
    if (ext_len > std.math.maxInt(u16)) return error.LengthOverflow;
    const body_len = 2 + ext_len;
    if (body_len > std.math.maxInt(u24)) return error.LengthOverflow;
    if (body_len > std.math.maxInt(u16)) return error.LengthOverflow;

    var out = try allocator.alloc(u8, 5 + 4 + body_len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    out[1] = 0x03;
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body_len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.encrypted_extensions);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body_len)));
    @memcpy(out[6..9], &hs_len);
    std.mem.writeInt(u16, out[9..11], @as(u16, @intCast(ext_len)), .big);
    std.mem.writeInt(u16, out[11..13], ext_quic_transport_parameters, .big);
    std.mem.writeInt(u16, out[13..15], @as(u16, @intCast(quic_tp.len)), .big);
    @memcpy(out[15 .. 15 + quic_tp.len], quic_tp);
    return out;
}

fn encryptedExtensionsRecordWithAlpnAndQuicTransportParameters(
    allocator: std.mem.Allocator,
    alpn: []const u8,
    quic_tp: []const u8,
) ![]u8 {
    if (alpn.len == 0 or alpn.len > std.math.maxInt(u8)) return error.LengthOverflow;

    const alpn_list_len = 1 + alpn.len;
    const alpn_data_len = 2 + alpn_list_len;
    const alpn_ext_len = 4 + alpn_data_len;
    const quic_tp_ext_len = 4 + quic_tp.len;
    const ext_len = alpn_ext_len + quic_tp_ext_len;
    if (ext_len > std.math.maxInt(u16)) return error.LengthOverflow;

    const body_len = 2 + ext_len;
    if (body_len > std.math.maxInt(u24)) return error.LengthOverflow;
    if (body_len > std.math.maxInt(u16)) return error.LengthOverflow;

    var out = try allocator.alloc(u8, 5 + 4 + body_len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    out[1] = 0x03;
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body_len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.encrypted_extensions);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body_len)));
    @memcpy(out[6..9], &hs_len);
    std.mem.writeInt(u16, out[9..11], @as(u16, @intCast(ext_len)), .big);

    var i: usize = 11;
    out[i] = @as(u8, @intCast((ext_alpn >> 8) & 0xff));
    out[i + 1] = @as(u8, @intCast(ext_alpn & 0xff));
    i += 2;
    const alpn_data_len_u16: u16 = @intCast(alpn_data_len);
    out[i] = @as(u8, @intCast((alpn_data_len_u16 >> 8) & 0xff));
    out[i + 1] = @as(u8, @intCast(alpn_data_len_u16 & 0xff));
    i += 2;
    const alpn_list_len_u16: u16 = @intCast(alpn_list_len);
    out[i] = @as(u8, @intCast((alpn_list_len_u16 >> 8) & 0xff));
    out[i + 1] = @as(u8, @intCast(alpn_list_len_u16 & 0xff));
    i += 2;
    out[i] = @as(u8, @intCast(alpn.len));
    i += 1;
    @memcpy(out[i .. i + alpn.len], alpn);
    i += alpn.len;

    out[i] = @as(u8, @intCast((ext_quic_transport_parameters >> 8) & 0xff));
    out[i + 1] = @as(u8, @intCast(ext_quic_transport_parameters & 0xff));
    i += 2;
    const quic_tp_len_u16: u16 = @intCast(quic_tp.len);
    out[i] = @as(u8, @intCast((quic_tp_len_u16 >> 8) & 0xff));
    out[i + 1] = @as(u8, @intCast(quic_tp_len_u16 & 0xff));
    i += 2;
    @memcpy(out[i .. i + quic_tp.len], quic_tp);

    return out;
}

fn encryptedExtensionsRecordWithCertificateTypeSelections(
    allocator: std.mem.Allocator,
    server_selection: []const u8,
    client_selection: ?[]const u8,
) ![]u8 {
    const client_ext_len: usize = if (client_selection) |selection| 4 + selection.len else 0;
    const ext_len = 4 + server_selection.len + client_ext_len;
    if (ext_len > std.math.maxInt(u16)) return error.LengthOverflow;

    const body_len = 2 + ext_len;
    if (body_len > std.math.maxInt(u24)) return error.LengthOverflow;
    if (body_len > std.math.maxInt(u16)) return error.LengthOverflow;

    var out = try allocator.alloc(u8, 5 + 4 + body_len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    out[1] = 0x03;
    out[2] = 0x03;
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body_len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.encrypted_extensions);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body_len)));
    @memcpy(out[6..9], &hs_len);
    std.mem.writeInt(u16, out[9..11], @as(u16, @intCast(ext_len)), .big);

    var i: usize = 11;
    std.mem.writeInt(u16, out[i..][0..2], rpk.server_certificate_type_extension, .big);
    std.mem.writeInt(u16, out[i + 2 ..][0..2], @as(u16, @intCast(server_selection.len)), .big);
    i += 4;
    @memcpy(out[i .. i + server_selection.len], server_selection);
    i += server_selection.len;

    if (client_selection) |selection| {
        std.mem.writeInt(u16, out[i..][0..2], rpk.client_certificate_type_extension, .big);
        std.mem.writeInt(u16, out[i + 2 ..][0..2], @as(u16, @intCast(selection.len)), .big);
        i += 4;
        @memcpy(out[i .. i + selection.len], selection);
        i += selection.len;
    }

    if (i != out.len) return error.InvalidEncryptedExtensionsMessage;
    return out;
}

fn newSessionTicketRecord() [25]u8 {
    // lifetime(4), age_add(4), nonce_len(1)=1, nonce(1), ticket_len(2)=2, ticket(2), ext_len(2)=0
    var frame: [25]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 20, .big);
    frame[5] = @intFromEnum(state.HandshakeType.new_session_ticket);
    const hs_len = handshake.writeU24(16);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x00;
    frame[10] = 0x00;
    frame[11] = 0x0e;
    frame[12] = 0x10;
    frame[13] = 0x11;
    frame[14] = 0x22;
    frame[15] = 0x33;
    frame[16] = 0x44;
    frame[17] = 0x01;
    frame[18] = 0xaa;
    frame[19] = 0x00;
    frame[20] = 0x02;
    frame[21] = 0xbe;
    frame[22] = 0xef;
    frame[23] = 0x00;
    frame[24] = 0x00;
    return frame;
}

fn newSessionTicketRecordWithEarlyData(max_early_data_size: u32) [33]u8 {
    // Baseline NewSessionTicket plus early_data extension (type=0x002a, len=4).
    var frame: [33]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 28, .big);
    frame[5] = @intFromEnum(state.HandshakeType.new_session_ticket);
    const hs_len = handshake.writeU24(24);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x00;
    frame[10] = 0x00;
    frame[11] = 0x0e;
    frame[12] = 0x10;
    frame[13] = 0x11;
    frame[14] = 0x22;
    frame[15] = 0x33;
    frame[16] = 0x44;
    frame[17] = 0x01;
    frame[18] = 0xaa;
    frame[19] = 0x00;
    frame[20] = 0x02;
    frame[21] = 0xbe;
    frame[22] = 0xef;
    frame[23] = 0x00;
    frame[24] = 0x08;
    std.mem.writeInt(u16, frame[25..27], ext_early_data, .big);
    std.mem.writeInt(u16, frame[27..29], 4, .big);
    std.mem.writeInt(u32, frame[29..33], max_early_data_size, .big);
    return frame;
}

fn appDataRecord(comptime data: []const u8) [5 + data.len]u8 {
    var frame: [5 + data.len]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.application_data);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], data.len, .big);
    @memcpy(frame[5..], data);
    return frame;
}

fn certificateRecord() [19]u8 {
    // Certificate body: context_len(1)=0, list_len(3)=6, cert_len(3)=1, cert_data(1), ext_len(2)=0
    var frame: [19]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 14, .big);
    frame[5] = @intFromEnum(state.HandshakeType.certificate);
    const hs_len = handshake.writeU24(10);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x00;
    frame[10] = 0x00;
    frame[11] = 0x00;
    frame[12] = 0x06;
    frame[13] = 0x00;
    frame[14] = 0x00;
    frame[15] = 0x01;
    frame[16] = 0xaa;
    frame[17] = 0x00;
    frame[18] = 0x00;
    return frame;
}

fn certificateRecordWithRequestContext(comptime context: []const u8) [5 + 4 + 1 + context.len + 3 + 6]u8 {
    comptime {
        if (context.len > std.math.maxInt(u8)) @compileError("test certificate context too large");
    }
    const body_len: usize = 1 + context.len + 3 + 6;
    const record_len: usize = 4 + body_len;

    var frame: [5 + record_len]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], @as(u16, @intCast(record_len)), .big);
    frame[5] = @intFromEnum(state.HandshakeType.certificate);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body_len)));
    @memcpy(frame[6..9], &hs_len);
    frame[9] = @as(u8, @intCast(context.len));
    @memcpy(frame[10 .. 10 + context.len], context);
    const cert_list_start = 10 + context.len;
    const cert_list_len = handshake.writeU24(6);
    @memcpy(frame[cert_list_start .. cert_list_start + 3], &cert_list_len);
    const cert_len = handshake.writeU24(1);
    @memcpy(frame[cert_list_start + 3 .. cert_list_start + 6], &cert_len);
    frame[cert_list_start + 6] = 0xaa;
    std.mem.writeInt(u16, frame[cert_list_start + 7 .. cert_list_start + 9], 0, .big);
    return frame;
}

fn certificateRecordFromDer(allocator: std.mem.Allocator, der: []const u8) ![]u8 {
    const cert_entry_len = 3 + der.len + 2;
    const body_len = 1 + 3 + cert_entry_len;
    if (cert_entry_len > std.math.maxInt(u24) or body_len > std.math.maxInt(u24)) return error.LengthOverflow;
    if (4 + body_len > std.math.maxInt(u16)) return error.LengthOverflow;

    var out = try allocator.alloc(u8, 5 + 4 + body_len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body_len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.certificate);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body_len)));
    @memcpy(out[6..9], &hs_len);
    out[9] = 0x00;
    const cert_list_len = handshake.writeU24(@as(u24, @intCast(cert_entry_len)));
    @memcpy(out[10..13], &cert_list_len);
    const cert_len = handshake.writeU24(@as(u24, @intCast(der.len)));
    @memcpy(out[13..16], &cert_len);
    @memcpy(out[16 .. 16 + der.len], der);
    std.mem.writeInt(u16, out[16 + der.len ..][0..2], 0, .big);
    return out;
}

fn certificateVerifyRecord() [14]u8 {
    // algorithm=0x0403, sig_len=1, sig=0x5a
    var frame: [14]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 9, .big);
    frame[5] = @intFromEnum(state.HandshakeType.certificate_verify);
    const hs_len = handshake.writeU24(5);
    @memcpy(frame[6..9], &hs_len);
    frame[9] = 0x04;
    frame[10] = 0x03;
    frame[11] = 0x00;
    frame[12] = 0x01;
    frame[13] = 0x5a;
    return frame;
}

fn certificateVerifyRecordWithAlgorithm(algorithm: u16) [14]u8 {
    var frame = certificateVerifyRecord();
    frame[9] = @intCast((algorithm >> 8) & 0xff);
    frame[10] = @intCast(algorithm & 0xff);
    return frame;
}

fn certificateVerifyRecordFromSignature(
    allocator: std.mem.Allocator,
    algorithm: u16,
    signature: []const u8,
) ![]u8 {
    if (signature.len == 0 or signature.len > std.math.maxInt(u16)) return error.LengthOverflow;
    const body_len = 4 + signature.len;
    if (body_len > std.math.maxInt(u24) or 4 + body_len > std.math.maxInt(u16)) return error.LengthOverflow;

    var out = try allocator.alloc(u8, 5 + 4 + body_len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body_len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.certificate_verify);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body_len)));
    @memcpy(out[6..9], &hs_len);
    std.mem.writeInt(u16, out[9..11], algorithm, .big);
    std.mem.writeInt(u16, out[11..13], @as(u16, @intCast(signature.len)), .big);
    @memcpy(out[13..], signature);
    return out;
}

fn signedCertificateVerifyRecordForPeer(
    allocator: std.mem.Allocator,
    engine: *Engine,
    signer: std.crypto.sign.Ed25519.KeyPair,
) ![]u8 {
    const payload = try engine.buildCertificateVerifyPayload(.peer);
    defer allocator.free(payload);
    const signature = try signer.sign(payload, null);
    const signature_bytes = signature.toBytes();
    return certificateVerifyRecordFromSignature(allocator, 0x0807, &signature_bytes);
}

fn finishedRecord() [41]u8 {
    var frame: [41]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 36, .big);
    frame[5] = @intFromEnum(state.HandshakeType.finished);
    const hs_len = handshake.writeU24(32);
    @memcpy(frame[6..9], &hs_len);
    @memset(frame[9..41], 0x5c);
    return frame;
}

fn finishedRecordSha384() [57]u8 {
    var frame: [57]u8 = undefined;
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], 52, .big);
    frame[5] = @intFromEnum(state.HandshakeType.finished);
    const hs_len = handshake.writeU24(48);
    @memcpy(frame[6..9], &hs_len);
    @memset(frame[9..57], 0x6d);
    return frame;
}

const test_server_cert_der = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x01 };
const test_server_cert_chain = [_][]const u8{test_server_cert_der[0..]};

fn testSignCertificateVerify(_: []const u8, _: u16, out: []u8, _: usize) anyerror!usize {
    const ed25519_len = std.crypto.sign.Ed25519.Signature.encoded_length;
    if (out.len < ed25519_len) return error.OutOfMemory;
    @memset(out[0..ed25519_len], 0x5a);
    return ed25519_len;
}

fn testServerCredentials() ServerCredentials {
    return .{
        .cert_chain_der = &test_server_cert_chain,
        .signature_scheme = 0x0807,
        .sign_certificate_verify = testSignCertificateVerify,
    };
}

fn testEd25519KeyPair(comptime seed_byte: u8) !std.crypto.sign.Ed25519.KeyPair {
    return std.crypto.sign.Ed25519.KeyPair.generateDeterministic([_]u8{seed_byte} ** 32);
}

fn validFinishedRecordForPeer(engine: *Engine, allocator: std.mem.Allocator) ![]u8 {
    const hs = engine.handshake_read_secret orelse return error.TestUnexpectedResult;
    switch (hs) {
        .sha256 => |secret| {
            const digest = engine.transcriptDigestSha256();
            const fin_key = keyschedule.finishedKey(.tls_aes_128_gcm_sha256, secret);
            const verify = keyschedule.finishedVerifyData(.tls_aes_128_gcm_sha256, fin_key, &digest);
            return finishedRecordFromBody(allocator, verify[0..]);
        },
        .sha384 => |secret| {
            const digest = engine.transcriptDigestSha384();
            const fin_key = keyschedule.finishedKey(.tls_aes_256_gcm_sha384, secret);
            const verify = keyschedule.finishedVerifyData(.tls_aes_256_gcm_sha384, fin_key, &digest);
            return finishedRecordFromBody(allocator, verify[0..]);
        },
    }
}

fn validFinishedRecordForServer(engine: *Engine, allocator: std.mem.Allocator) ![]u8 {
    return validFinishedRecordForPeer(engine, allocator);
}

fn ingestValidFinishedForPeer(engine: *Engine) !void {
    const fin = try validFinishedRecordForPeer(engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(engine, fin);
}

fn ingestValidClientHelloForServer(engine: *Engine) !void {
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const raw_offer = [_]u8{ 0x01, @intFromEnum(rpk.CertificateType.raw_public_key) };
    const ch = if (engine.peerRawPublicKeyCertificateIsRequired())
        try clientHelloRecordWithCertificateTypeOffers(std.testing.allocator, client_kp.public_key, &raw_offer, &raw_offer)
    else
        try clientHelloRecordWithX25519Public(std.testing.allocator, client_kp.public_key);
    defer std.testing.allocator.free(ch);
    try ingestRecordForTest(engine, ch);
}

fn ingestValidServerHelloForClient(engine: *Engine) !void {
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    try engine.setClientX25519SecretKey(client_kp.secret_key);
    const server_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const suite = configuredCipherSuiteCodepoint(engine.config.suite);
    const sh = try serverHelloRecordWithX25519Public(std.testing.allocator, suite, server_kp.public_key);
    defer std.testing.allocator.free(sh);
    try ingestRecordForTest(engine, sh);
}

test "client rejects server hello when x25519 secret is not primed" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const server_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const sh = try serverHelloRecordWithX25519Public(std.testing.allocator, 0x1301, server_kp.public_key);
    defer std.testing.allocator.free(sh);

    try std.testing.expectError(error.MissingKeyExchangeSecret, engine.ingestRecord(sh));
}

test "setClientX25519SecretKey rejects non-client role" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try std.testing.expectError(error.IllegalTransition, engine.setClientX25519SecretKey([_]u8{0xaa} ** 32));
}

test "generateClientX25519KeyShare arms client secret state" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const public = try engine.generateClientX25519KeyShare();
    try std.testing.expect(public.len == 32);
    try std.testing.expect(engine.client_x25519_secret_key != null);
}

test "client rejects tampered server finished mac" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try std.testing.expectError(error.InvalidFinishedMessage, engine.ingestRecord(&finishedRecord()));
}

test "client side handshake flow reaches connected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    try std.testing.expect(engine.latest_secret != null);
}

test "client side handshake flow reaches connected for chacha20 suite" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_chacha20_poly1305_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    switch (engine.latest_secret orelse return error.TestUnexpectedResult) {
        .sha256 => {},
        .sha384 => return error.TestUnexpectedResult,
    }
}

test "client side handshake flow reaches connected for aes256 suite" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_256_gcm_sha384,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    switch (engine.latest_secret orelse return error.TestUnexpectedResult) {
        .sha256 => return error.TestUnexpectedResult,
        .sha384 => {},
    }
}

test "key schedule stages are populated across client handshake milestones" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try std.testing.expect(engine.early_secret != null);
    try std.testing.expect(engine.handshake_read_secret != null);
    try std.testing.expect(engine.handshake_write_secret != null);
    try std.testing.expect(engine.master_secret == null);
    try std.testing.expect(engine.latest_secret == null);

    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    try std.testing.expect(engine.master_secret != null);
    try std.testing.expect(engine.latest_secret != null);
}

test "quic secret snapshot starts empty before key schedule is installed" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const snap = engine.snapshotQuicSecrets();
    try std.testing.expectEqual(keyschedule.CipherSuite.tls_aes_128_gcm_sha256, snap.suite);
    try std.testing.expect(snap.handshake_read == null);
    try std.testing.expect(snap.handshake_write == null);
    try std.testing.expect(snap.application_read == null);
    try std.testing.expect(snap.application_write == null);
}

test "quic secret snapshot exposes handshake then application secrets" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);

    const hs = engine.snapshotQuicSecrets();
    try std.testing.expect(hs.handshake_read != null);
    try std.testing.expect(hs.handshake_write != null);
    try std.testing.expect(hs.application_read == null);
    try std.testing.expect(hs.application_write == null);

    const hs_read = hs.handshake_read orelse return error.TestUnexpectedResult;
    const hs_write = hs.handshake_write orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 32), hs_read.len);
    try std.testing.expectEqual(@as(usize, 32), hs_write.len);

    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    const app = engine.snapshotQuicSecrets();
    try std.testing.expect(app.handshake_read != null);
    try std.testing.expect(app.handshake_write != null);
    try std.testing.expect(app.application_read != null);
    try std.testing.expect(app.application_write != null);

    const app_read = app.application_read orelse return error.TestUnexpectedResult;
    const app_write = app.application_write orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 32), app_read.len);
    try std.testing.expectEqual(@as(usize, 32), app_write.len);
}

test "key schedule stages follow suite digest width" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_256_gcm_sha384,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    switch (engine.early_secret orelse return error.TestUnexpectedResult) {
        .sha384 => |secret| try std.testing.expectEqual(@as(usize, 48), secret.len),
        .sha256 => return error.TestUnexpectedResult,
    }
    switch (engine.handshake_read_secret orelse return error.TestUnexpectedResult) {
        .sha384 => |secret| try std.testing.expectEqual(@as(usize, 48), secret.len),
        .sha256 => return error.TestUnexpectedResult,
    }
    switch (engine.handshake_write_secret orelse return error.TestUnexpectedResult) {
        .sha384 => |secret| try std.testing.expectEqual(@as(usize, 48), secret.len),
        .sha256 => return error.TestUnexpectedResult,
    }

    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    switch (engine.master_secret orelse return error.TestUnexpectedResult) {
        .sha384 => |secret| try std.testing.expectEqual(@as(usize, 48), secret.len),
        .sha256 => return error.TestUnexpectedResult,
    }
    switch (engine.latest_secret orelse return error.TestUnexpectedResult) {
        .sha384 => |secret| try std.testing.expectEqual(@as(usize, 48), secret.len),
        .sha256 => return error.TestUnexpectedResult,
    }
}

test "no-psk key schedule uses hash-length zero ikm for early and master extract" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);

    const shared = engine.key_exchange_secret orelse return error.TestUnexpectedResult;
    const zeros = [_]u8{0} ** 32;
    const empty_digest = Engine.emptyTranscriptHashSha256();

    const expected_early = keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, &zeros);
    const wrong_early = keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, "");
    switch (engine.early_secret orelse return error.TestUnexpectedResult) {
        .sha256 => |secret| {
            try std.testing.expectEqualSlices(u8, &expected_early, &secret);
            try std.testing.expect(!std.mem.eql(u8, &wrong_early, &secret));
        },
        .sha384 => return error.TestUnexpectedResult,
    }

    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    const derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, expected_early, "derived", &empty_digest);
    const hs_base = keyschedule.extract(.tls_aes_128_gcm_sha256, &derived, shared[0..]);
    const master_derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, hs_base, "derived", &empty_digest);
    const expected_master = keyschedule.extract(.tls_aes_128_gcm_sha256, &master_derived, &zeros);
    const wrong_master = keyschedule.extract(.tls_aes_128_gcm_sha256, &master_derived, "");

    switch (engine.master_secret orelse return error.TestUnexpectedResult) {
        .sha256 => |secret| {
            try std.testing.expectEqualSlices(u8, &expected_master, &secret);
            try std.testing.expect(!std.mem.eql(u8, &wrong_master, &secret));
        },
        .sha384 => return error.TestUnexpectedResult,
    }
}

test "unexpected handshake fails with illegal transition" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try std.testing.expectError(error.IllegalTransition, engine.ingestRecord(&finishedRecord()));
}

test "invalid finished body length is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try std.testing.expectError(error.InvalidFinishedMessage, engine.ingestRecord(&handshakeRecord(.finished)));
}

test "close_notify transitions to closed" {
    var frame = Engine.buildAlertRecord(.{ .level = .warning, .description = .close_notify });

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_chacha20_poly1305_sha256,
    });
    defer engine.deinit();

    try ingestRecordForTest(&engine, &frame);
    try std.testing.expectEqual(state.ConnectionState.closed, engine.machine.state);
}

test "ignorable tls13 change_cipher_spec is accepted as no-op" {
    const ccs = [_]u8{
        @intFromEnum(record.ContentType.change_cipher_spec),
        0x03,
        0x03,
        0x00,
        0x01,
        0x01,
    };

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    var res = try engine.ingestRecord(&ccs);
    defer releaseIngestResult(&res);
    try std.testing.expectEqual(@as(usize, 0), res.action_count);
    try std.testing.expectEqual(state.ConnectionState.start, engine.machine.state);
}

test "non-ignorable change_cipher_spec is rejected" {
    const invalid_ccs = [_]u8{
        @intFromEnum(record.ContentType.change_cipher_spec),
        0x03,
        0x03,
        0x00,
        0x01,
        0x02,
    };

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try std.testing.expectError(error.UnsupportedRecordType, engine.ingestRecord(&invalid_ccs));
}

test "client accepts hrr then server hello" {
    const hrr = hrrServerHelloRecord();

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    var res_hrr = try engine.ingestRecord(&hrr);
    defer releaseIngestResult(&res_hrr);
    try std.testing.expectEqual(state.ConnectionState.wait_server_hello, engine.machine.state);
    try std.testing.expectEqual(@as(usize, 3), res_hrr.action_count);
    switch (res_hrr.actions[1]) {
        .hello_retry_request => {},
        else => return error.TestUnexpectedResult,
    }

    try ingestValidServerHelloForClient(&engine);
    try std.testing.expectEqual(state.ConnectionState.wait_encrypted_extensions, engine.machine.state);
}

test "client rejects hrr missing required extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const hrr = hrrServerHelloRecordWithoutKeyShare();
    try std.testing.expectError(error.MissingRequiredHrrExtension, engine.ingestRecord(&hrr));
}

test "client rejects hrr with invalid supported version extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const hrr = hrrServerHelloRecordWithBadSupportedVersion();
    try std.testing.expectError(error.InvalidHrrSupportedVersion, engine.ingestRecord(&hrr));
}

test "client rejects hrr with unexpected extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const hrr = hrrServerHelloRecordWithUnexpectedExtension();
    try std.testing.expectError(error.UnexpectedHrrExtension, engine.ingestRecord(&hrr));
}

test "client rejects hrr with zero key_share group" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const hrr = hrrServerHelloRecordWithZeroGroupKeyShare();
    try std.testing.expectError(error.InvalidKeyShareSelection, engine.ingestRecord(&hrr));
}

test "client accepts hrr with valid cookie extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const hrr = hrrServerHelloRecordWithCookie();
    try ingestRecordForTest(&engine, &hrr);
    try std.testing.expectEqual(state.ConnectionState.wait_server_hello, engine.machine.state);
}

test "client rejects hrr with invalid cookie payload" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const hrr = hrrServerHelloRecordWithInvalidCookiePayload();
    try std.testing.expectError(error.InvalidCookieExtension, engine.ingestRecord(&hrr));
}

test "keyupdate request is surfaced in action" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    const before = engine.latest_secret orelse return error.TestUnexpectedResult;

    const ku = keyUpdateRecord(.update_requested);
    var res = try engine.ingestRecord(&ku);
    defer releaseIngestResult(&res);

    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    try std.testing.expectEqual(@as(usize, 4), res.action_count);
    switch (res.actions[1]) {
        .key_update => |req| try std.testing.expectEqual(handshake.KeyUpdateRequest.update_requested, req),
        else => return error.TestUnexpectedResult,
    }
    switch (res.actions[2]) {
        .send_key_update => |req| try std.testing.expectEqual(handshake.KeyUpdateRequest.update_not_requested, req),
        else => return error.TestUnexpectedResult,
    }

    const after = engine.latest_secret orelse return error.TestUnexpectedResult;
    switch (before) {
        .sha256 => |b| switch (after) {
            .sha256 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
        .sha384 => |b| switch (after) {
            .sha384 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
    }
}

test "keyupdate update_not_requested does not trigger reciprocal send action" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    const before = engine.latest_secret orelse return error.TestUnexpectedResult;

    const ku = keyUpdateRecord(.update_not_requested);
    var res = try engine.ingestRecord(&ku);
    defer releaseIngestResult(&res);

    try std.testing.expectEqual(@as(usize, 3), res.action_count);
    switch (res.actions[1]) {
        .key_update => |req| try std.testing.expectEqual(handshake.KeyUpdateRequest.update_not_requested, req),
        else => return error.TestUnexpectedResult,
    }

    const after = engine.latest_secret orelse return error.TestUnexpectedResult;
    switch (before) {
        .sha256 => |b| switch (after) {
            .sha256 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
        .sha384 => |b| switch (after) {
            .sha384 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
    }
}

test "server role keyupdate request is surfaced and reciprocated" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();
    try ingestValidClientHelloForServer(&engine);
    const fin = try validFinishedRecordForServer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(&engine, fin);
    const before = engine.latest_secret orelse return error.TestUnexpectedResult;

    const ku = keyUpdateRecord(.update_requested);
    var res = try engine.ingestRecord(&ku);
    defer releaseIngestResult(&res);

    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    try std.testing.expectEqual(@as(usize, 4), res.action_count);
    switch (res.actions[1]) {
        .key_update => |req| try std.testing.expectEqual(handshake.KeyUpdateRequest.update_requested, req),
        else => return error.TestUnexpectedResult,
    }
    switch (res.actions[2]) {
        .send_key_update => |req| try std.testing.expectEqual(handshake.KeyUpdateRequest.update_not_requested, req),
        else => return error.TestUnexpectedResult,
    }

    const after = engine.latest_secret orelse return error.TestUnexpectedResult;
    switch (before) {
        .sha256 => |b| switch (after) {
            .sha256 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
        .sha384 => |b| switch (after) {
            .sha384 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
    }
}

test "server role keyupdate update_not_requested does not trigger reciprocal send action" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();
    try ingestValidClientHelloForServer(&engine);
    const fin = try validFinishedRecordForServer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(&engine, fin);
    const before = engine.latest_secret orelse return error.TestUnexpectedResult;

    const ku = keyUpdateRecord(.update_not_requested);
    var res = try engine.ingestRecord(&ku);
    defer releaseIngestResult(&res);

    try std.testing.expectEqual(@as(usize, 3), res.action_count);
    switch (res.actions[1]) {
        .key_update => |req| try std.testing.expectEqual(handshake.KeyUpdateRequest.update_not_requested, req),
        else => return error.TestUnexpectedResult,
    }

    const after = engine.latest_secret orelse return error.TestUnexpectedResult;
    switch (before) {
        .sha256 => |b| switch (after) {
            .sha256 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
        .sha384 => |b| switch (after) {
            .sha384 => |a| try std.testing.expect(!std.mem.eql(u8, &b, &a)),
            else => return error.TestUnexpectedResult,
        },
    }
}

test "invalid keyupdate request byte is rejected as invalid request" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    const ku = keyUpdateRecordWithRawRequest(2);
    try std.testing.expectError(error.InvalidRequest, engine.ingestRecord(&ku));
}

test "invalid keyupdate body length is rejected as invalid length" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    const ku = keyUpdateRecordWithBodyLenTwo();
    try std.testing.expectError(error.InvalidLength, engine.ingestRecord(&ku));
}

test "invalid keyupdate request maps to illegal_parameter alert intent" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    const out = engine.ingestRecordWithAlertIntent(&keyUpdateRecordWithRawRequest(2));
    switch (out) {
        .ok => return error.TestUnexpectedResult,
        .fatal => |fatal| {
            try std.testing.expectEqual(error.InvalidRequest, fatal.err);
            try std.testing.expectEqual(alerts.AlertDescription.illegal_parameter, fatal.alert.description);
        },
    }
}

test "invalid keyupdate body length maps to decode_error alert intent" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);

    const out = engine.ingestRecordWithAlertIntent(&keyUpdateRecordWithBodyLenTwo());
    switch (out) {
        .ok => return error.TestUnexpectedResult,
        .fatal => |failure| {
            try std.testing.expectEqual(error.InvalidLength, failure.err);
            try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
            try std.testing.expectEqual(alerts.AlertDescription.decode_error, failure.alert.description);
        },
    }
}

test "early data is rejected by default" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = appDataRecord("hello");
    try std.testing.expectError(error.EarlyDataRejected, engine.ingestRecord(&rec));
}

test "client role rejects pre-connected early data even when enabled" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
        },
    });
    defer engine.deinit();

    try engine.beginEarlyData("ticket-c", true);
    const rec = appDataRecord("hello");
    try std.testing.expectError(error.EarlyDataRejected, engine.ingestRecord(&rec));
}

test "early data ticket length limit is enforced" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .max_ticket_len = 8,
        },
    });
    defer engine.deinit();

    try std.testing.expectError(error.EarlyDataTicketTooLarge, engine.beginEarlyData("ticket-too-long", true));
}

test "estimated connection memory ceiling includes early data ticket cap when enabled" {
    const disabled = estimatedConnectionMemoryCeiling(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    const enabled = estimatedConnectionMemoryCeiling(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .max_ticket_len = 2048,
        },
    });
    try std.testing.expectEqual(@as(usize, @sizeOf(Engine)), disabled);
    try std.testing.expectEqual(@as(usize, @sizeOf(Engine) + 2048), enabled);
}

/// COV-6 helper: a dropped record-mode early-data record must surface NO
/// application_data event. Takes ownership of the result (releasing its
/// dynamic action storage) and iterates only the populated prefix.
fn expectNoApplicationData(result_arg: IngestResult) !void {
    var result = result_arg;
    defer releaseIngestResult(&result);
    for (result.actions[0..result.action_count]) |action| {
        if (std.meta.activeTag(action) == .application_data) return error.TestUnexpectedResult;
    }
}

test "record-mode early data: policy-gated, then skipped without replay-filter mutation" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{ .enabled = true, .replay_filter = &replay },
    });
    defer engine.deinit();

    const rec = appDataRecord("hello");

    // Policy gates still reject: no beginEarlyData → no idempotent ticket offer.
    try std.testing.expectError(error.EarlyDataRejected, engine.ingestRecord(&rec));

    try engine.beginEarlyData("ticket-1", true);
    // COV-6(1): skipped records surface NO application_data event...
    try expectNoApplicationData(try engine.ingestRecord(&rec));
    try expectNoApplicationData(try engine.ingestRecord(&rec));
    // COV-6(2): ...and the replay filter was never struck for the dropped,
    // unauthenticated record data (SEC-7 — a strike here would poison the
    // ticket's later genuine use). The probe insert returning false proves
    // the ticket was absent.
    try std.testing.expect(!replay.seenOrInsertScoped(0, .{ .node_id = 0, .epoch = 0 }, "ticket-1"));
}

test "record-mode early data skip strikes no filter entry in any replay scope" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    const rec = appDataRecord("hello");

    var node_a = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .replay_node_id = 1,
            .replay_epoch = 10,
        },
    });
    defer node_a.deinit();

    var node_b = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .replay_node_id = 2,
            .replay_epoch = 11,
        },
    });
    defer node_b.deinit();

    try node_a.beginEarlyData("ticket-shared", true);
    try expectNoApplicationData(try node_a.ingestRecord(&rec));

    try node_b.beginEarlyData("ticket-shared", true);
    try expectNoApplicationData(try node_b.ingestRecord(&rec));

    // Neither scope recorded a strike for the skipped records.
    try std.testing.expect(!replay.seenOrInsertScoped(0, .{ .node_id = 1, .epoch = 10 }, "ticket-shared"));
    try std.testing.expect(!replay.seenOrInsertScoped(0, .{ .node_id = 2, .epoch = 11 }, "ticket-shared"));
}

test "record-mode early data: duplicate ticket across sessions is NOT poisoned as a replay (SEC-7)" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    const rec = appDataRecord("hello");

    var first = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .replay_node_id = 7,
            .replay_epoch = 42,
        },
    });
    defer first.deinit();

    var second = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .replay_node_id = 7,
            .replay_epoch = 42,
        },
    });
    defer second.deinit();

    try first.beginEarlyData("ticket-dup", true);
    try expectNoApplicationData(try first.ingestRecord(&rec));

    // The second session's use of the same ticket must NOT be rejected as a
    // replay: the first session's dropped unauthenticated record never earned
    // a filter strike (the pre-SEC-7 behavior poisoned the ticket, turning a
    // later genuine use into a false replay — an availability hole).
    try second.beginEarlyData("ticket-dup", true);
    try expectNoApplicationData(try second.ingestRecord(&rec));

    try std.testing.expect(!replay.seenOrInsertScoped(0, .{ .node_id = 7, .epoch = 42 }, "ticket-dup"));
}

test "early data ticket freshness window rejects stale ticket" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .max_ticket_age_sec = 60,
        },
    });
    defer engine.deinit();

    try std.testing.expectError(error.EarlyDataTicketExpired, engine.beginEarlyDataWithTimes("ticket-2", true, 1_700_000_000, 1_700_000_061));
}

test "early data ticket freshness window accepts boundary age" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .max_ticket_age_sec = 60,
        },
    });
    defer engine.deinit();

    try engine.beginEarlyDataWithTimes("ticket-3", true, 1_700_000_000, 1_700_000_060);
    const rec = appDataRecord("hello");
    try ingestRecordForTest(&engine, &rec);
}

test "early data ticket freshness window rejects future-issued ticket" {
    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .early_data = .{
            .enabled = true,
            .replay_filter = &replay,
            .max_ticket_age_sec = 60,
        },
    });
    defer engine.deinit();

    try std.testing.expectError(error.EarlyDataTicketExpired, engine.beginEarlyDataWithTimes("ticket-future", true, 1_700_000_100, 1_700_000_000));
}

test "transport eof without close_notify is truncation" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try std.testing.expectError(error.TruncationDetected, engine.onTransportEof());
}

test "transport eof after close_notify is clean close" {
    var frame = Engine.buildAlertRecord(.{ .level = .warning, .description = .close_notify });
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestRecordForTest(&engine, &frame);
    try engine.onTransportEof();
    try std.testing.expectEqual(state.ConnectionState.closed, engine.machine.state);
}

test "invalid server hello body is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try std.testing.expectError(error.InvalidHelloMessage, engine.ingestRecord(&handshakeRecord(.server_hello)));
}

test "invalid client hello body is rejected for server role" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try std.testing.expectError(error.InvalidHelloMessage, engine.ingestRecord(&handshakeRecord(.client_hello)));
}

test "client rejects server hello without required extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithoutKeyShare();
    try std.testing.expectError(error.MissingRequiredServerHelloExtension, engine.ingestRecord(&rec));
}

test "client rejects server hello with invalid supported version extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithBadSupportedVersion();
    try std.testing.expectError(error.InvalidSupportedVersionExtension, engine.ingestRecord(&rec));
}

test "client rejects server hello with unexpected extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithUnexpectedExtension();
    try std.testing.expectError(error.UnexpectedServerHelloExtension, engine.ingestRecord(&rec));
}

test "client rejects server hello with zero key_share group" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithZeroGroupKeyShare();
    try std.testing.expectError(error.InvalidKeyShareSelection, engine.ingestRecord(&rec));
}

test "client rejects server hello hybrid key_share when hybrid kex is disabled" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithHybridKeyShare();
    try std.testing.expectError(error.InvalidKeyShareSelection, engine.ingestRecord(&rec));
}

test "client rejects hybrid key_share even when hybrid policy is enabled without runtime hybrid secret wiring" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .group_policy = .{
            .allowed_named_groups = &.{named_group_x25519_mlkem768},
            .allow_hybrid_kex = true,
            .hybrid_named_groups = &.{named_group_x25519_mlkem768},
        },
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithHybridKeyShare();
    try std.testing.expectError(error.InvalidKeyShareSelection, engine.ingestRecord(&rec));
}

test "client rejects server hello with invalid pre_shared_key payload" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithInvalidPreSharedKeyPayload();
    try std.testing.expectError(error.InvalidPreSharedKeyExtension, engine.ingestRecord(&rec));
}

test "client rejects server hello with configured cipher suite mismatch" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_chacha20_poly1305_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithCipherSuite(0x1301);
    try std.testing.expectError(error.ConfiguredCipherSuiteMismatch, engine.ingestRecord(&rec));
}

test "client rejects server hello with non-zero compression method" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithNonZeroCompression();
    try std.testing.expectError(error.InvalidCompressionMethod, engine.ingestRecord(&rec));
}

test "client rejects server hello with downgrade marker" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithDowngradeMarker();
    try std.testing.expectError(error.DowngradeDetected, engine.ingestRecord(&rec));
}

test "client rejects server hello with legacy downgrade marker" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = serverHelloRecordWithLegacyDowngradeMarker();
    try std.testing.expectError(error.DowngradeDetected, engine.ingestRecord(&rec));
}

test "client accepts server hello when downgrade-like bytes are not in tail position" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    try engine.setClientX25519SecretKey(client_kp.secret_key);
    const server_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    var rec = try serverHelloRecordWithX25519Public(std.testing.allocator, 0x1301, server_kp.public_key);
    defer std.testing.allocator.free(rec);
    rec[34] = 0x44;
    rec[35] = 0x4f;
    rec[36] = 0x57;
    rec[37] = 0x4e;
    rec[38] = 0x47;
    rec[39] = 0x52;
    rec[40] = 0x44;
    rec[41] = 0x01;

    try ingestRecordForTest(&engine, rec);
    try std.testing.expectEqual(state.ConnectionState.wait_encrypted_extensions, engine.machine.state);
}

test "client accepts server hello when downgrade tail is near-match only" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    try engine.setClientX25519SecretKey(client_kp.secret_key);
    const server_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    var rec = try serverHelloRecordWithX25519Public(std.testing.allocator, 0x1301, server_kp.public_key);
    defer std.testing.allocator.free(rec);
    rec[35] = 0x44;
    rec[36] = 0x4f;
    rec[37] = 0x57;
    rec[38] = 0x4e;
    rec[39] = 0x47;
    rec[40] = 0x52;
    rec[41] = 0x44;
    rec[42] = 0x02;

    try ingestRecordForTest(&engine, rec);
    try std.testing.expectEqual(state.ConnectionState.wait_encrypted_extensions, engine.machine.state);
}

test "server accepts client hello without ALPN extension by default" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const rec = try clientHelloRecordWithoutAlpn(std.testing.allocator, client_kp.public_key);
    defer std.testing.allocator.free(rec);
    try ingestRecordForTest(&engine, rec);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, engine.machine.state);
}

test "server rejects client hello with invalid server_name payload" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithEmptyServerName();
    try std.testing.expectError(error.InvalidServerNameExtension, engine.ingestRecord(&rec));
}

test "server rejects client hello with invalid alpn payload" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithInvalidAlpnPayload();
    try std.testing.expectError(error.InvalidAlpnExtension, engine.ingestRecord(&rec));
}

test "server rejects client hello with invalid supported_groups payload" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithInvalidSupportedGroupsPayload();
    try std.testing.expectError(error.InvalidSupportedGroupsExtension, engine.ingestRecord(&rec));
}

test "server rejects client hello hybrid group when hybrid kex is disabled" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithHybridGroup();
    try std.testing.expectError(error.InvalidKeyShareSelection, engine.ingestRecord(&rec));
}

test "server rejects hybrid-only key_share when hybrid kex is enabled but not wired" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .group_policy = .{
            .allowed_named_groups = &.{named_group_x25519_mlkem768},
            .allow_hybrid_kex = true,
            .hybrid_named_groups = &.{named_group_x25519_mlkem768},
        },
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithHybridGroup();
    try std.testing.expectError(error.InvalidKeyShareSelection, engine.ingestRecord(&rec));
}

test "server rejects client hello with invalid key_share payload" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithInvalidKeySharePayload();
    try std.testing.expectError(error.InvalidKeyShareExtension, engine.ingestRecord(&rec));
}

test "server rejects client hello when key_share group is outside supported_groups" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithKeyShareGroupOutsideSupportedGroups();
    try std.testing.expectError(error.InvalidKeyShareSelection, engine.ingestRecord(&rec));
}

test "server rejects client hello without tls13 supported version" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithoutTls13SupportedVersion();
    try std.testing.expectError(error.InvalidSupportedVersionExtension, engine.ingestRecord(&rec));
}

test "server rejects client hello without null compression method" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithoutNullCompression();
    try std.testing.expectError(error.InvalidCompressionMethod, engine.ingestRecord(&rec));
}

test "server rejects client hello with extra compression methods" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithExtraCompressionMethod();
    try std.testing.expectError(error.InvalidCompressionMethod, engine.ingestRecord(&rec));
}

test "server rejects psk offer without psk key exchange modes" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithPskWithoutModes();
    try std.testing.expectError(error.MissingPskKeyExchangeModes, engine.ingestRecord(&rec));
}

test "server rejects malformed psk binder vector" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithMalformedPskBinder();
    try std.testing.expectError(error.InvalidPskBinderVector, engine.ingestRecord(&rec));
}

test "server rejects malformed psk key exchange modes length" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithInvalidPskModesLength();
    try std.testing.expectError(error.InvalidPskKeyExchangeModes, engine.ingestRecord(&rec));
}

test "server accepts unknown psk key exchange mode value" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    const single = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(single);
    const body = try amRewrittenPskClientHelloBody(alloc, single, ticket, ext_psk_key_exchange_modes, &.{ 0x02, 0x01, 0x07 });
    defer alloc.free(body);
    const rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(rec);

    var engine = amPskResumeServer(ticket, pskDeclineServerNow);
    defer engine.deinit();
    try ingestRecordForTest(&engine, rec);
    try amExpectPskResumed(&engine, 0);
}

test "server declines psk offer without psk_dhe_ke mode" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    const single = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(single);
    const body = try amRewrittenPskClientHelloBody(alloc, single, ticket, ext_psk_key_exchange_modes, &.{ 0x01, 0x00 });
    defer alloc.free(body);
    const rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(rec);

    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, null);
    defer server.deinit();
    try ingestRecordForTest(&server, rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
}

test "server rejects psk offer when pre_shared_key is not last extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithPskNotLastExtension();
    try std.testing.expectError(error.InvalidPreSharedKeyPlacement, engine.ingestRecord(&rec));
}

test "server rejects psk identity and binder count mismatch" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithPskBinderCountMismatch();
    try std.testing.expectError(error.PskBinderCountMismatch, engine.ingestRecord(&rec));
}

test "server rejects psk binder length mismatch for configured suite" {
    // The binder-length check applies to a matched resumable identity
    // (rustls check_binder ct_eq rejects a wrong-length binder -> decrypt_error).
    const ticket = ResumptionTicket{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0,
        .ticket_nonce = "nonce-binder-len",
        .ticket = "\xaa",
        .resumption_secret = .{ .sha256 = [_]u8{0x2a} ** 32 },
        .received_at_unix = 0,
    };
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .resumption_ticket = ticket,
    });
    defer engine.deinit();

    const rec = clientHelloRecordWithPskInvalidBinderLength();
    try std.testing.expectError(error.InvalidPskBinderLength, engine.ingestRecord(&rec));
}

test "valid client hello body is accepted for server role" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, engine.machine.state);
}

test "server signature_algorithms offer is positive-controlled and fail-closed" {
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);

    var good = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer good.deinit();
    const good_ch = try clientHelloRecordWithX25519PublicAndSignatureAlgorithms(
        std.testing.allocator,
        client_kp.public_key,
        &.{0x0807},
    );
    defer std.testing.allocator.free(good_ch);
    try ingestRecordForTest(&good, good_ch);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, good.machine.state);

    var mismatched = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer mismatched.deinit();
    const mismatched_ch = try clientHelloRecordWithX25519PublicAndSignatureAlgorithms(
        std.testing.allocator,
        client_kp.public_key,
        &.{0x0403},
    );
    defer std.testing.allocator.free(mismatched_ch);
    try std.testing.expectError(error.NoCommonSignatureAlgorithm, mismatched.ingestRecord(mismatched_ch));
}

test "CertificateRequest offers signature_algorithms and constrains client CertificateVerify" {
    var good = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .require_peer_certificate = true,
        },
        .allowed_signature_algorithms = &.{0x0807},
    });
    defer good.deinit();
    const good_body = try good.buildCertificateRequestBody();
    defer std.testing.allocator.free(good_body);

    try std.testing.expectEqual(@as(u8, 0), good_body[0]);
    try std.testing.expectEqual(good_body.len - 3, readU16(good_body[1..3]));
    try std.testing.expectEqual(ext_signature_algorithms, readU16(good_body[3..5]));
    try std.testing.expectEqual(good_body.len - 7, readU16(good_body[5..7]));
    try std.testing.expect(try signatureAlgorithmsContain(good_body[7..], 0x0807));
    try good.requireCertificateRequestOfferedAlgorithm(0x0807);
    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, good.requireCertificateRequestOfferedAlgorithm(0x0403));

    var mismatch = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .require_peer_certificate = true },
        .allowed_signature_algorithms = &.{ 0x0807, 0x0403 },
        .certificate_request_signature_algorithms = &.{0x0403},
    });
    defer mismatch.deinit();
    const mismatch_body = try mismatch.buildCertificateRequestBody();
    defer std.testing.allocator.free(mismatch_body);

    try std.testing.expect(try signatureAlgorithmsContain(mismatch_body[7..], 0x0403));
    try std.testing.expect(!(try signatureAlgorithmsContain(mismatch_body[7..], 0x0807)));
    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, mismatch.requireCertificateRequestOfferedAlgorithm(0x0807));
}

test "CertificateRequest boundary accepts largest u16 extension vector and rejects first overflow" {
    const largest = [_]u16{0x0807} ** max_certificate_request_signature_algorithms_count;
    var largest_engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .require_peer_certificate = true },
        .certificate_request_signature_algorithms = &largest,
    });
    defer largest_engine.deinit();
    const largest_body = try largest_engine.buildCertificateRequestBody();
    defer std.testing.allocator.free(largest_body);
    try std.testing.expectEqual(@as(usize, 1 + 2 + std.math.maxInt(u16) - 1), largest_body.len);
    try std.testing.expectEqual(@as(usize, std.math.maxInt(u16) - 1), readU16(largest_body[1..3]));

    const first_invalid = [_]u16{0x0807} ** (max_certificate_request_signature_algorithms_count + 1);
    var invalid_engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .require_peer_certificate = true },
        .certificate_request_signature_algorithms = &first_invalid,
    });
    defer invalid_engine.deinit();
    try std.testing.expectError(error.InvalidConfiguration, invalid_engine.buildCertificateRequestBody());
}

test "client signs only with a CertificateRequest-offered signature algorithm" {
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .allowed_signature_algorithms = &.{0x0807},
    });
    defer client.deinit();

    const offer_data = try encodeSignatureAlgorithmsExtension(std.testing.allocator, &.{0x0403});
    defer std.testing.allocator.free(offer_data);
    const ext_payload_len = 4 + offer_data.len;
    var certreq = try std.testing.allocator.alloc(u8, 1 + 2 + ext_payload_len);
    defer std.testing.allocator.free(certreq);
    certreq[0] = 0x00;
    std.mem.writeInt(u16, certreq[1..3], @as(u16, @intCast(ext_payload_len)), .big);
    std.mem.writeInt(u16, certreq[3..5], ext_signature_algorithms, .big);
    std.mem.writeInt(u16, certreq[5..7], @as(u16, @intCast(offer_data.len)), .big);
    @memcpy(certreq[7..], offer_data);

    try client.capturePeerCertificateRequestOffer(certreq);
    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, client.buildCertificateVerifyBody(testServerCredentials()));
    try std.testing.expectError(error.InvalidCertificateMessage, client.capturePeerCertificateRequestOffer(&.{ 0x00, 0x00, 0x00 }));
}

test "validate config rejects quic mode without transport parameters" {
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
    }));
}

test "server requires client hello quic transport parameters in quic mode" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    const rec = clientHelloRecord();
    try std.testing.expectError(error.MissingQuicTransportParameters, engine.ingestRecord(&rec));
}

test "encrypted extensions include quic transport parameters when quic mode is enabled" {
    const tp = "\x00\x08abcdefgh";
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = tp,
    });
    defer engine.deinit();

    const ee_body = try engine.buildEncryptedExtensionsBody();
    defer std.testing.allocator.free(ee_body);

    var ee = try messages.EncryptedExtensions.decode(std.testing.allocator, ee_body);
    defer ee.deinit(std.testing.allocator);
    const got = findExtensionData(ee.extensions, ext_quic_transport_parameters) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(tp, got);
}

test "client RPK certificate_type selection is positive-controlled and fail-closed" {
    var good = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_raw_public_key = [_]u8{0x61} ** 32,
        },
    });
    defer good.deinit();
    try ingestValidServerHelloForClient(&good);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};
    const good_ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &raw_selection, null);
    defer std.testing.allocator.free(good_ee);
    try ingestRecordForTest(&good, good_ee);
    try std.testing.expect(good.negotiated_server_raw_public_key);

    var x509 = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_raw_public_key = [_]u8{0x61} ** 32,
        },
    });
    defer x509.deinit();
    try ingestValidServerHelloForClient(&x509);
    const x509_selection = [_]u8{@intFromEnum(rpk.CertificateType.x509)};
    const x509_ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &x509_selection, null);
    defer std.testing.allocator.free(x509_ee);
    try std.testing.expectError(error.InvalidEncryptedExtensionsMessage, x509.ingestRecord(x509_ee));
    try std.testing.expect(!x509.negotiated_server_raw_public_key);

    var malformed = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_raw_public_key = [_]u8{0x61} ** 32,
        },
    });
    defer malformed.deinit();
    try ingestValidServerHelloForClient(&malformed);
    const malformed_selection = [_]u8{ @intFromEnum(rpk.CertificateType.raw_public_key), 0x00 };
    const malformed_ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &malformed_selection, null);
    defer std.testing.allocator.free(malformed_ee);
    try std.testing.expectError(error.InvalidEncryptedExtensionsMessage, malformed.ingestRecord(malformed_ee));
    try std.testing.expect(!malformed.negotiated_server_raw_public_key);
}

test "server client_certificate_type offer is positive-controlled and fail-closed" {
    const server_public = [_]u8{0x62} ** 32;
    const server_spki = rpk.encodeEd25519SubjectPublicKeyInfo(server_public);
    const server_chain = [_][]const u8{server_spki[0..]};
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const raw_offer = [_]u8{ 0x01, @intFromEnum(rpk.CertificateType.raw_public_key) };
    const x509_offer = [_]u8{ 0x01, @intFromEnum(rpk.CertificateType.x509) };
    const malformed_offer = [_]u8{ 0x02, @intFromEnum(rpk.CertificateType.raw_public_key) };

    var good = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .certificate_type = .raw_public_key,
            .cert_chain_der = &server_chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = testSignCertificateVerify,
        },
        .peer_validation = .{ .require_peer_certificate = true },
    });
    defer good.deinit();
    const good_ch = try clientHelloRecordWithCertificateTypeOffers(std.testing.allocator, client_kp.public_key, &raw_offer, &raw_offer);
    defer std.testing.allocator.free(good_ch);
    try ingestRecordForTest(&good, good_ch);
    try std.testing.expect(good.negotiated_server_raw_public_key);
    try std.testing.expect(good.negotiated_client_raw_public_key);

    var x509 = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .certificate_type = .raw_public_key,
            .cert_chain_der = &server_chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = testSignCertificateVerify,
        },
        .peer_validation = .{ .require_peer_certificate = true },
    });
    defer x509.deinit();
    const x509_ch = try clientHelloRecordWithCertificateTypeOffers(std.testing.allocator, client_kp.public_key, &raw_offer, &x509_offer);
    defer std.testing.allocator.free(x509_ch);
    try std.testing.expectError(error.InvalidCertificateMessage, x509.ingestRecord(x509_ch));
    try std.testing.expect(x509.negotiated_server_raw_public_key);
    try std.testing.expect(!x509.negotiated_client_raw_public_key);

    var malformed = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .certificate_type = .raw_public_key,
            .cert_chain_der = &server_chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = testSignCertificateVerify,
        },
        .peer_validation = .{ .require_peer_certificate = true },
    });
    defer malformed.deinit();
    const malformed_ch = try clientHelloRecordWithCertificateTypeOffers(std.testing.allocator, client_kp.public_key, &raw_offer, &malformed_offer);
    defer std.testing.allocator.free(malformed_ch);
    try std.testing.expectError(error.InvalidCertificateMessage, malformed.ingestRecord(malformed_ch));
    try std.testing.expect(malformed.negotiated_server_raw_public_key);
    try std.testing.expect(!malformed.negotiated_client_raw_public_key);
}

test "ingestQuicHandshake rejects handshake types on wrong encryption level" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
    });
    defer engine.deinit();

    const fin = handshakeRecord(.finished);
    try std.testing.expectError(error.InvalidQuicHandshakeLevel, engine.ingestQuicHandshake(.initial, fin[5..]));
}

test "ingestQuicHandshake rejects key_update on application level" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
    });
    defer engine.deinit();

    const ku = keyUpdateRecord(.update_not_requested);
    try std.testing.expectError(error.InvalidQuicHandshakeLevel, engine.ingestQuicHandshake(.application, ku[5..]));
}

test "quic server captures peer transport parameters and emits key-ready actions" {
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08peerquic";

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519PublicAndQuicTransportParameters(
        std.testing.allocator,
        client_kp.public_key,
        peer_tp,
    );
    defer std.testing.allocator.free(ch);

    const parsed = try record.parseRecord(ch);
    var res = try engine.ingestQuicHandshake(.initial, parsed.payload);
    defer releaseIngestResult(&res);

    const captured = engine.peerQuicTransportParameters() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(peer_tp, captured);

    var saw_hs_ready = false;
    var saw_app_ready = false;
    var i: usize = 0;
    while (i < res.action_count) : (i += 1) {
        switch (res.actions[i]) {
            .quic_key_ready => |epoch| switch (epoch) {
                .handshake => saw_hs_ready = true,
                .application => saw_app_ready = true,
            },
            else => {},
        }
    }

    try std.testing.expect(saw_hs_ready);
    try std.testing.expect(saw_app_ready);
}

test "quic server exposes outbound handshake flight via popOutboundQuicHandshake" {
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08peerquic";

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519PublicAndQuicTransportParameters(
        std.testing.allocator,
        client_kp.public_key,
        peer_tp,
    );
    defer std.testing.allocator.free(ch);

    const parsed = try record.parseRecord(ch);
    try ingestQuicForTest(&engine, .initial, parsed.payload);

    var idx: usize = 0;
    while (idx < 5) : (idx += 1) {
        var outbound = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
        defer outbound.deinit(std.testing.allocator);
        const hs = try handshake.parseOne(outbound.payload);

        if (idx == 0) {
            try std.testing.expectEqual(QuicEncryptionLevel.initial, outbound.level);
            try std.testing.expectEqual(state.HandshakeType.server_hello, hs.header.handshake_type);
        } else {
            try std.testing.expectEqual(QuicEncryptionLevel.handshake, outbound.level);
        }
    }

    try std.testing.expect(engine.popOutboundQuicHandshake() == null);
}

test "quic client captures peer transport parameters from encrypted extensions ingress" {
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08srvquic!";

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);

    const ee = try encryptedExtensionsRecordWithQuicTransportParameters(std.testing.allocator, peer_tp);
    defer std.testing.allocator.free(ee);
    const parsed = try record.parseRecord(ee);
    try ingestQuicForTest(&engine, .handshake, parsed.payload);

    const captured = engine.peerQuicTransportParameters() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(peer_tp, captured);
}

test "quic client rejects encrypted extensions ALPN mismatch when begin sets expected alpn" {
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08srvquic!";

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    try engine.beginQuicClientHandshake(.{
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
    });
    var queued = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    queued.deinit(std.testing.allocator);

    try ingestValidServerHelloForClient(&engine);

    const ee = try encryptedExtensionsRecordWithAlpnAndQuicTransportParameters(std.testing.allocator, "h2", peer_tp);
    defer std.testing.allocator.free(ee);
    const parsed = try record.parseRecord(ee);
    try std.testing.expectError(error.SelectedUnofferedAlpn, engine.ingestQuicHandshake(.handshake, parsed.payload));
}

test "beginQuicClientHandshake queues initial ClientHello with QUIC extensions" {
    const local_tp = "\x01\x00";
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    try engine.beginQuicClientHandshake(.{
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
    });

    var outbound = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer outbound.deinit(std.testing.allocator);

    try std.testing.expectEqual(QuicEncryptionLevel.initial, outbound.level);
    const hs = try handshake.parseOne(outbound.payload);
    try std.testing.expectEqual(state.HandshakeType.client_hello, hs.header.handshake_type);
    try std.testing.expectEqual(@as(usize, 0), hs.rest.len);

    var hello = try messages.ClientHello.decode(std.testing.allocator, hs.body);
    defer hello.deinit(std.testing.allocator);

    const sni = findExtensionData(hello.extensions, ext_server_name) orelse return error.TestUnexpectedResult;
    try validateClientHelloServerNameExtension(sni);
    try std.testing.expectEqualStrings("api.example.com", sni[5..]);

    const alpn = findExtensionData(hello.extensions, ext_alpn) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("h3", try firstClientHelloAlpnProtocol(alpn));
    try std.testing.expectEqual(@as(usize, 3 + 2), alpn.len);

    const signature_algorithms = findExtensionData(hello.extensions, ext_signature_algorithms) orelse return error.TestUnexpectedResult;
    try validateSignatureAlgorithmsExtension(signature_algorithms);
    for (engine.config.allowed_signature_algorithms) |algorithm| {
        try std.testing.expect(try signatureAlgorithmsContain(signature_algorithms, algorithm));
    }

    const quic_tp = findExtensionData(hello.extensions, ext_quic_transport_parameters) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(local_tp, quic_tp);
    const psk_modes = findExtensionData(hello.extensions, ext_psk_key_exchange_modes) orelse return error.TestUnexpectedResult;
    try std.testing.expect((try validatePskKeyExchangeModes(psk_modes)).has_psk_dhe_ke);
    try std.testing.expect(findExtensionData(hello.extensions, ext_pre_shared_key) == null);
    try std.testing.expectEqual(@as(u64, 1), engine.snapshotMetrics().handshake_messages);
}

test "beginQuicClientHandshake encodes a multi-ALPN ClientHello list" {
    const local_tp = "\x01\x00";
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    try engine.beginQuicClientHandshake(.{
        .server_name = "api.example.com",
        .alpn_protocols = &.{ "n0/iroh/primary", "n0/iroh/echo" },
    });

    var outbound = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer outbound.deinit(std.testing.allocator);
    const hs = try handshake.parseOne(outbound.payload);
    var hello = try messages.ClientHello.decode(std.testing.allocator, hs.body);
    defer hello.deinit(std.testing.allocator);
    const alpn = findExtensionData(hello.extensions, ext_alpn) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("n0/iroh/primary", try firstClientHelloAlpnProtocol(alpn));
    try std.testing.expect(try clientHelloOffersProtocol(alpn, "n0/iroh/echo"));
    const selected = try selectAlpnFromClientHello(alpn, &.{ "n0/iroh/echo", "n0/iroh/primary" });
    try std.testing.expectEqualStrings("n0/iroh/echo", selected);
    try std.testing.expectError(error.NoApplicationProtocol, selectAlpnFromClientHello(alpn, &.{"other"}));
}

test "beginQuicClientHandshake uses expected_server_name fallback when option is omitted" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .expected_server_name = "fallback.example",
        },
    });
    defer engine.deinit();

    try engine.beginQuicClientHandshake(.{});
    var outbound = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer outbound.deinit(std.testing.allocator);

    const hs = try handshake.parseOne(outbound.payload);
    var hello = try messages.ClientHello.decode(std.testing.allocator, hs.body);
    defer hello.deinit(std.testing.allocator);

    const sni = findExtensionData(hello.extensions, ext_server_name) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("fallback.example", sni[5..]);
}

test "beginQuicClientHandshake enable_sni=false keeps local name off the wire" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .expected_server_name = "kept-local.iroh.invalid",
        },
    });
    defer engine.deinit();

    try engine.beginQuicClientHandshake(.{
        .server_name = "kept-local.iroh.invalid",
        .enable_sni = false,
    });
    var outbound = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer outbound.deinit(std.testing.allocator);

    const hs = try handshake.parseOne(outbound.payload);
    var hello = try messages.ClientHello.decode(std.testing.allocator, hs.body);
    defer hello.deinit(std.testing.allocator);

    try std.testing.expect(findExtensionData(hello.extensions, ext_server_name) == null);
    try std.testing.expectEqualStrings("kept-local.iroh.invalid", engine.effectiveExpectedServerName().?);
}

test "beginQuicClientHandshake validates SNI and ALPN option encoding" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    try std.testing.expectError(error.InvalidServerNameExtension, engine.beginQuicClientHandshake(.{
        .server_name = "",
    }));
    try std.testing.expectError(error.InvalidAlpnExtension, engine.beginQuicClientHandshake(.{
        .server_name = "ok.example",
        .alpn_protocol = "",
    }));
}

test "beginQuicClientHandshake rejects insecure default verification policy" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
    });
    defer engine.deinit();

    try std.testing.expectError(error.MissingPeerValidationPolicy, engine.beginQuicClientHandshake(.{
        .server_name = "api.example.com",
    }));
}

test "beginQuicClientHandshake rejects repeated calls without hello retry request" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    try engine.beginQuicClientHandshake(.{ .server_name = "api.example.com" });
    try std.testing.expectError(error.IllegalTransition, engine.beginQuicClientHandshake(.{
        .server_name = "api.example.com",
    }));
}

test "beginQuicClientHandshake allows one retry after hello retry request" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    try engine.beginQuicClientHandshake(.{ .server_name = "api.example.com" });
    var first = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    first.deinit(std.testing.allocator);

    const hrr = hrrServerHelloRecord();
    const parsed = try record.parseRecord(&hrr);
    try ingestQuicForTest(&engine, .initial, parsed.payload);

    try engine.beginQuicClientHandshake(.{ .server_name = "api.example.com" });
    var second = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    second.deinit(std.testing.allocator);

    try std.testing.expectError(error.IllegalTransition, engine.beginQuicClientHandshake(.{
        .server_name = "api.example.com",
    }));
}

test "noteOutboundQuicHandshake only accepts client_hello at start in quic mode" {
    const local_tp = "\x01\x00";
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519PublicAndQuicTransportParameters(
        std.testing.allocator,
        client_kp.public_key,
        local_tp,
    );
    defer std.testing.allocator.free(ch);
    try engine.noteOutboundQuicHandshake(ch[5..]);

    const fin = handshakeRecord(.finished);
    try std.testing.expectError(error.IllegalTransition, engine.noteOutboundQuicHandshake(fin[5..]));
}

test "noteOutboundQuicHandshake pins expected ALPN and rejects encrypted extensions mismatch" {
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08srvquic!";

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .peer_validation = .{
            .enforce_certificate_verify = false,
        },
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519PublicAndQuicTransportParameters(
        std.testing.allocator,
        client_kp.public_key,
        local_tp,
    );
    defer std.testing.allocator.free(ch);
    try engine.noteOutboundQuicHandshake(ch[5..]);

    try ingestValidServerHelloForClient(&engine);

    const ee = try encryptedExtensionsRecordWithAlpnAndQuicTransportParameters(std.testing.allocator, "h3", peer_tp);
    defer std.testing.allocator.free(ee);
    const parsed = try record.parseRecord(ee);
    try std.testing.expectError(error.SelectedUnofferedAlpn, engine.ingestQuicHandshake(.handshake, parsed.payload));
}

test "client resumption ClientHello emits PSK last with a valid binder" {
    const Hooks = struct {
        fn now() i64 {
            return 1_700_000_010;
        }
    };
    const local_tp = "\x01\x00";
    const secret = [_]u8{0x42} ** 32;
    const ticket = ResumptionTicket{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0x01020304,
        .ticket_nonce = "nonce-1",
        .ticket = "ticket-one",
        .resumption_secret = .{ .sha256 = secret },
        .received_at_unix = 1_700_000_000,
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
        .quic_transport_parameters = local_tp,
    };
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .resumption_ticket = ticket,
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = Hooks.now,
        },
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const body = try engine.buildClientHelloBody(
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        named_group_x25519,
        &client_kp.public_key,
    );
    defer std.testing.allocator.free(body);

    var hello = try messages.ClientHello.decode(std.testing.allocator, body);
    defer hello.deinit(std.testing.allocator);
    try std.testing.expectEqual(ext_pre_shared_key, hello.extensions[hello.extensions.len - 1].extension_type);
    try std.testing.expect(findExtensionData(hello.extensions, ext_psk_key_exchange_modes) != null);

    const binder = try clientHelloFirstPskBinderInfo(body);
    try std.testing.expectEqualSlices(u8, ticket.ticket, binder.identity);
    try std.testing.expectEqual(binder.truncated_transcript_end + 3, binder.binder_offset);
    const expected = try computePskBinder(.tls_aes_128_gcm_sha256, ticket.resumption_secret, body, binder.truncated_transcript_end);
    const old_symmetric_mutant = try computePskBinder(.tls_aes_128_gcm_sha256, ticket.resumption_secret, body, binder.binder_offset);
    const actual = body[binder.binder_offset..][0..binder.binder_len];
    switch (expected) {
        .sha256 => |bytes| try std.testing.expect(timingSafeEql(bytes[0..], actual)),
        .sha384 => unreachable,
    }
    switch (old_symmetric_mutant) {
        .sha256 => |bytes| try std.testing.expect(!timingSafeEql(bytes[0..], actual)),
        .sha384 => unreachable,
    }
}

test "server selects PSK only after binder verification" {
    const ClientClock = struct {
        fn now() i64 {
            return 1_700_000_010;
        }
    };
    const ServerClock = struct {
        fn now() i64 {
            return 1_700_000_020;
        }
    };
    const ExcessiveSkewClock = struct {
        fn now() i64 {
            return 1_700_000_080;
        }
    };
    const local_tp = "\x01\x00";
    const secret = [_]u8{0x24} ** 32;
    const client_identity = [_]u8{0x77} ** 32;
    const ticket = ResumptionTicket{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0x01020304,
        .ticket_nonce = "nonce-2",
        .ticket = "ticket-two",
        .resumption_secret = .{ .sha256 = secret },
        .received_at_unix = 1_700_000_000,
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
        .peer_raw_public_key = client_identity,
        .quic_transport_parameters = local_tp,
    };
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .resumption_ticket = ticket,
        // Offer the RFC 7250 client_certificate_type RPK extension so a server
        // that declines the PSK can build its full certificate-requesting
        // flight (the skewed case below).
        .server_credentials = ServerCredentials{ .certificate_type = .raw_public_key },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = ClientClock.now,
        },
    });
    defer client.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const body = try client.buildClientHelloBody(
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        named_group_x25519,
        &client_kp.public_key,
    );
    defer std.testing.allocator.free(body);

    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .require_peer_certificate = true,
            .expected_raw_public_key = client_identity,
            .now_unix = ServerClock.now,
        },
    });
    defer server.deinit();

    try server.validateHandshakeBody(.client_hello, body);
    try std.testing.expect(server.resumed);
    try std.testing.expectEqual(@as(?u16, 0), server.selected_resumption_identity);
    try std.testing.expectEqual(client_identity, server.peerRawPublicKey().?);

    var skewed_server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .require_peer_certificate = true,
            .expected_raw_public_key = client_identity,
            .now_unix = ExcessiveSkewClock.now,
        },
    });
    defer skewed_server.deinit();
    // RFC 8446 §4.2.11: the skewed (out-of-tolerance) ticket is declined, not
    // fatal — the server continues a full handshake with no resumption state
    // and installs no peer key from the declined ticket.
    const skewed_ch = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(skewed_ch);
    try ingestRecordForTest(&skewed_server, skewed_ch);
    try expectDeclinedPskFullHandshake(&skewed_server, "h3", true);

    var tampered = try std.testing.allocator.dupe(u8, body);
    defer std.testing.allocator.free(tampered);
    const binder = try clientHelloFirstPskBinderInfo(tampered);
    tampered[binder.binder_offset] ^= 0x80;
    var rejecting_server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .require_peer_certificate = true,
            .expected_raw_public_key = client_identity,
            .now_unix = ServerClock.now,
        },
    });
    defer rejecting_server.deinit();
    try std.testing.expectError(error.InvalidPskBinder, rejecting_server.validateHandshakeBody(.client_hello, tampered));
    try std.testing.expect(!rejecting_server.resumed);
    try std.testing.expect(rejecting_server.peerRawPublicKey() == null);

    // RFC 8446 §4.2.11: a PSK binder failure is a fatal decrypt_error alert.
    // Drive the same tampered ClientHello through the record path that emits
    // the wire alert and assert the alert description, not just the error
    // name (the base mapping was illegal_parameter).
    var alert_server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .require_peer_certificate = true,
            .expected_raw_public_key = client_identity,
            .now_unix = ServerClock.now,
        },
    });
    defer alert_server.deinit();
    const tampered_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, tampered);
    defer std.testing.allocator.free(tampered_rec);
    switch (alert_server.ingestRecordWithAlertIntent(tampered_rec)) {
        .ok => return error.TestUnexpectedResult,
        .fatal => |failure| {
            try std.testing.expectEqual(error.InvalidPskBinder, failure.err);
            try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
            try std.testing.expectEqual(alerts.AlertDescription.decrypt_error, failure.alert.description);
        },
    }
    try std.testing.expect(!alert_server.resumed);
    try std.testing.expect(alert_server.selected_resumption_psk == null);
}

test "server ignores an ALPN-mismatched resumption PSK and continues a full handshake" {
    const ClientClock = struct {
        fn now() i64 {
            return 1_700_000_010;
        }
    };
    const ServerClock = struct {
        fn now() i64 {
            return 1_700_000_020;
        }
    };
    const local_tp = "\x01\x00";
    const secret = [_]u8{0x25} ** 32;
    const client_identity = [_]u8{0x79} ** 32;
    const ticket = ResumptionTicket{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0x01020304,
        .ticket_nonce = "nonce-alpn",
        .ticket = "ticket-alpn",
        .resumption_secret = .{ .sha256 = secret },
        .received_at_unix = 1_700_000_000,
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
        .peer_raw_public_key = client_identity,
        .quic_transport_parameters = local_tp,
    };
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .resumption_ticket = ticket,
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = ClientClock.now,
        },
    });
    defer client.deinit();
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const body_orig = try client.buildClientHelloBody(
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        named_group_x25519,
        &client_kp.public_key,
    );
    defer std.testing.allocator.free(body_orig);
    // Rewrite the offered ALPN from "h3" to "h4": the ticket is bound to "h3"
    // while this ClientHello offers only "h4" (what a real rustls client does
    // when resuming a ticket from connection 1 into a different-ALPN
    // connection 2).
    const body = try std.testing.allocator.dupe(u8, body_orig);
    defer std.testing.allocator.free(body);
    const needle = [_]u8{ 0x02, 'h', '3' };
    const pos = std.mem.indexOf(u8, body, &needle) orelse return error.TestUnexpectedResult;
    body[pos + 2] = '4';

    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        // Real server credentials so the declined PSK really continues into a
        // full handshake: the server must build ServerHello + EncryptedExtensions
        // + Certificate + CertificateVerify + Finished (no MissingServerCredentials).
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = ServerClock.now,
        },
    });
    defer server.deinit();
    // RFC 8446 §4.2.11 / §4.6.1: a PSK is bound to its ALPN. When the
    // ClientHello cannot negotiate that ALPN the server MUST NOT resume it —
    // it ignores the PSK and proceeds with a full handshake instead of
    // failing the handshake with a fatal alert.
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try std.testing.expect(!server.resumed);
    try std.testing.expect(server.selected_resumption_psk == null);

    // The QUIC handshake-level messages the server enqueued for this flight:
    // [0] ServerHello, [1] EncryptedExtensions, then Certificate,
    // CertificateVerify and Finished (a full handshake). The ServerHello must
    // NOT select the PSK: no pre_shared_key extension. The EncryptedExtensions
    // must carry the server-selected ALPN — here "h4" (the offered/mismatched
    // one), not the ticket-bound "h3".
    var sh_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer sh_q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(QuicEncryptionLevel, .initial), sh_q.level);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.server_hello)), sh_q.payload[0]);
    {
        var sh = try messages.ServerHello.decode(std.testing.allocator, sh_q.payload[4..]);
        defer sh.deinit(std.testing.allocator);
        try std.testing.expect(findExtensionData(sh.extensions, ext_pre_shared_key) == null);
    }
    var ee_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ee_q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(QuicEncryptionLevel, .handshake), ee_q.level);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.encrypted_extensions)), ee_q.payload[0]);
    var ee = try messages.EncryptedExtensions.decode(std.testing.allocator, ee_q.payload[4..]);
    defer ee.deinit(std.testing.allocator);
    const alpn_ext = findExtensionData(ee.extensions, ext_alpn) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("h4", try firstEncryptedExtensionsAlpnProtocol(alpn_ext));
    // The next message is the server Certificate (not a resumed flight).
    var cert_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer cert_q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.certificate)), cert_q.payload[0]);
}

const psk_decline_ticket_received_at: i64 = 1_700_000_000;

fn pskDeclineClientNow() i64 {
    return 1_700_000_010;
}

fn pskDeclineServerNow() i64 {
    return 1_700_000_020;
}

fn pskDeclineExpiredServerNow() i64 {
    return psk_decline_ticket_received_at + 601;
}

fn pskDeclineTestTicket() ResumptionTicket {
    return .{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0x01020304,
        .ticket_nonce = "nonce-decline",
        .ticket = "ticket-decline",
        .resumption_secret = .{ .sha256 = [_]u8{0x2a} ** 32 },
        .received_at_unix = psk_decline_ticket_received_at,
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
        .peer_raw_public_key = [_]u8{0x7a} ** 32,
        .quic_transport_parameters = "\x01\x00",
        .quic_0rtt_allowed = true,
    };
}

/// Build a QUIC ClientHello offering `ticket` with the 0-RTT early_data
/// extension. `offer_client_rpk` adds the RFC 7250 client_certificate_type
/// RPK offer so a server that requires peer authentication can still build a
/// full certificate-requesting flight after declining the PSK.
fn buildPskDeclineClientHello(
    ticket: ResumptionTicket,
    now_unix: NowUnixFn,
    options: QuicClientHelloOptions,
    offer_client_rpk: bool,
) ![]u8 {
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .resumption_ticket = ticket,
        .server_credentials = if (offer_client_rpk) ServerCredentials{ .certificate_type = .raw_public_key } else null,
        .early_data = .{ .enabled = true },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = now_unix,
        },
    });
    defer client.deinit();
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const body = try client.buildClientHelloBody(options, named_group_x25519, &client_kp.public_key);
    errdefer std.testing.allocator.free(body);

    // The offer must really be a 0-RTT PSK offer, so the decline assertions
    // below prove a refused offer rather than an absent one.
    var hello = try messages.ClientHello.decode(std.testing.allocator, body);
    defer hello.deinit(std.testing.allocator);
    try std.testing.expect(findExtensionData(hello.extensions, ext_pre_shared_key) != null);
    try std.testing.expect(findExtensionData(hello.extensions, ext_early_data) != null);
    return body;
}

/// RFC 8446 §4.2.11 / §4.6.1: when the server cannot use the offered PSK it
/// declines it and continues with a full handshake. Assert no resumption
/// state was written, no early data was accepted, and the server queued a
/// full non-resumed flight: ServerHello without pre_shared_key,
/// EncryptedExtensions carrying the server-selected ALPN (and no early_data),
/// then Certificate/CertificateVerify/Finished (plus CertificateRequest when
/// the server requires peer authentication).
fn expectDeclinedPskFullHandshake(
    server: *Engine,
    expected_alpn: []const u8,
    expect_certificate_request: bool,
) !void {
    try std.testing.expect(!server.resumed);
    try std.testing.expect(server.selected_resumption_psk == null);
    try std.testing.expect(server.selected_resumption_identity == null);
    try std.testing.expect(!server.saw_peer_certificate);
    try std.testing.expect(server.peerRawPublicKey() == null);
    try std.testing.expect(!server.earlyDataAccepted());

    // QUIC handshake-level messages: [0] ServerHello (must not select the
    // PSK), [1] EncryptedExtensions.
    var sh_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer sh_q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(QuicEncryptionLevel, .initial), sh_q.level);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.server_hello)), sh_q.payload[0]);
    {
        var sh = try messages.ServerHello.decode(std.testing.allocator, sh_q.payload[4..]);
        defer sh.deinit(std.testing.allocator);
        try std.testing.expect(findExtensionData(sh.extensions, ext_pre_shared_key) == null);
    }
    var ee_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ee_q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(QuicEncryptionLevel, .handshake), ee_q.level);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.encrypted_extensions)), ee_q.payload[0]);
    var ee = try messages.EncryptedExtensions.decode(std.testing.allocator, ee_q.payload[4..]);
    defer ee.deinit(std.testing.allocator);
    const alpn_ext = findExtensionData(ee.extensions, ext_alpn) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings(expected_alpn, try firstEncryptedExtensionsAlpnProtocol(alpn_ext));
    try std.testing.expect(findExtensionData(ee.extensions, ext_early_data) == null);

    // Remaining server flight is the full non-resumed handshake.
    var seen_certificate_request = false;
    var seen_certificate = false;
    var seen_certificate_verify = false;
    var seen_finished = false;
    while (server.popOutboundQuicHandshake()) |popped| {
        var msg = popped;
        defer msg.deinit(std.testing.allocator);
        try std.testing.expect(msg.payload.len >= 1);
        const hs_type = std.enums.fromInt(state.HandshakeType, msg.payload[0]) orelse return error.TestUnexpectedResult;
        switch (hs_type) {
            .certificate_request => seen_certificate_request = true,
            .certificate => seen_certificate = true,
            .certificate_verify => seen_certificate_verify = true,
            .finished => seen_finished = true,
            else => return error.TestUnexpectedResult,
        }
    }
    try std.testing.expectEqual(expect_certificate_request, seen_certificate_request);
    try std.testing.expect(seen_certificate);
    try std.testing.expect(seen_certificate_verify);
    try std.testing.expect(seen_finished);
}

fn expectDeclinePskServer(
    ticket: ResumptionTicket,
    peer_validation: PeerValidationConfig,
    replay: ?*early_data.ReplayFilter,
) Engine {
    return Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .server_credentials = testServerCredentials(),
        .early_data = .{ .enabled = replay != null, .replay_filter = replay },
        .peer_validation = peer_validation,
    });
}

/// The declined ticket must not have been struck in the early-data replay
/// filter: decideQuicEarlyDataAcceptance returns before the filter when no
/// PSK was selected, so a later genuine use of the ticket is not poisoned.
fn expectDeclineDidNotStrikeReplayFilter(
    replay: *early_data.ReplayFilter,
    ticket: ResumptionTicket,
) !void {
    try std.testing.expect(!replay.seenOrInsertScoped(0, .{ .node_id = 0, .epoch = 0 }, ticket.ticket));
}

test "server declines a resumption PSK for a mismatched SNI and completes a full handshake" {
    const ticket = pskDeclineTestTicket();
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body);
    // Rewrite the offered SNI in place ("api" -> "apj"): the ticket is bound
    // to "api.example.com", this ClientHello names a different host.
    const sni_pos = std.mem.indexOf(u8, body, "api.example.com") orelse return error.TestUnexpectedResult;
    body[sni_pos + 2] = 'j';

    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();
    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, &replay);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

test "server declines a resumption PSK when the bound ticket has no SNI in the ClientHello" {
    const ticket = pskDeclineTestTicket();
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .enable_sni = false, .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body);

    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();
    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, &replay);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

test "server declines a resumption PSK for a ticket cipher-suite mismatch and completes a full handshake" {
    const ticket = pskDeclineTestTicket();
    // The server's configured ticket copy names a different cipher suite than
    // the server's configured session suite.
    var server_ticket = ticket;
    server_ticket.suite = .tls_aes_256_gcm_sha384;
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body);

    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();
    var server = expectDeclinePskServer(server_ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, &replay);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

test "server declines a resumption PSK when the bound peer key is absent from the ticket" {
    var ticket = pskDeclineTestTicket();
    ticket.peer_raw_public_key = null;
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        true,
    );
    defer std.testing.allocator.free(body);

    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();
    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .require_peer_certificate = true,
        .now_unix = pskDeclineServerNow,
    }, &replay);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", true);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

test "server declines a resumption PSK when the bound peer key differs from the expected key" {
    const ticket = pskDeclineTestTicket();
    const expected_peer = [_]u8{0x7b} ** 32;
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        true,
    );
    defer std.testing.allocator.free(body);

    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();
    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .require_peer_certificate = true,
        .expected_raw_public_key = expected_peer,
        .now_unix = pskDeclineServerNow,
    }, &replay);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", true);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

test "server declines an expired resumption PSK and completes a full handshake" {
    const ticket = pskDeclineTestTicket();
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body);

    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();
    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineExpiredServerNow,
    }, &replay);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

test "server declines a resumption PSK whose obfuscated ticket age is outside tolerance" {
    const ticket = pskDeclineTestTicket();
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body);
    // Server clock is within the ticket lifetime; rewrite the offered
    // obfuscated age 150 s past the server's computed age (tolerance 60 s).
    const binder_info = try clientHelloFirstPskBinderInfo(body);
    const age_offset = binder_info.truncated_transcript_end - 4;
    const rewritten_age: u32 = binder_info.obfuscated_ticket_age +% 150_000;
    std.mem.writeInt(u32, body[age_offset..][0..4], rewritten_age, .big);

    var replay = try early_data.ReplayFilter.init(std.testing.allocator, 4096);
    defer replay.deinit();
    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, &replay);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

test "malformed pre_shared_key extension stays fatal with a resumption ticket configured" {
    const ticket = pskDeclineTestTicket();
    const body_orig = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body_orig);
    const body = try std.testing.allocator.dupe(u8, body_orig);
    defer std.testing.allocator.free(body);
    const binder_info = try clientHelloFirstPskBinderInfo(body);
    // Zero the PSK binders vector length: a structurally malformed
    // pre_shared_key extension must abort the handshake (not be declined
    // like a non-selection), even with a resumption ticket configured.
    std.mem.writeInt(u16, body[binder_info.binder_offset - 3 ..][0..2], 0, .big);

    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, null);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    // A structurally malformed binders vector (empty list, truncated vector,
    // zero-length entry) is a decode failure, not a binder mismatch: no PSK is
    // selected and no binder is cryptographically checked. Pinned rustls
    // answers it with decode_error (server/tls13.rs:271-275) for the empty
    // binders list, so the emitted alert must be decode_error, not
    // decrypt_error (the binder-mismatch alert).
    switch (server.ingestRecordWithAlertIntent(ch_rec)) {
        .ok => return error.TestUnexpectedResult,
        .fatal => |failure| {
            try std.testing.expectEqual(error.InvalidPskBinderVector, failure.err);
            try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
            try std.testing.expectEqual(alerts.AlertDescription.decode_error, failure.alert.description);
        },
    }
    try std.testing.expect(!server.resumed);
    try std.testing.expect(server.selected_resumption_psk == null);
    try std.testing.expectEqual(@as(usize, 0), server.outbound_records.items.len);
    try std.testing.expectEqual(@as(usize, 0), server.outbound_quic_handshakes.items.len);
}

fn pskDeclinePeerKeyServer(ticket: ResumptionTicket, expected_peer: [32]u8) Engine {
    return Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = true,
            .require_peer_certificate = true,
            .expected_raw_public_key = expected_peer,
            .now_unix = pskDeclineServerNow,
        },
    });
}

test "declined peer-key-mismatch PSK enforces client certificate verification end to end" {
    const expected_key = try testEd25519KeyPair(0x91);
    const wrong_key = try testEd25519KeyPair(0x92);
    const expected_peer = expected_key.public_key.toBytes();
    // pskDeclineTestTicket binds peer key 0x7a**, which differs from the
    // server's expected key, so the offer is declined and the server runs a
    // full certificate-verifying handshake instead.
    const ticket = pskDeclineTestTicket();
    try std.testing.expect(!std.mem.eql(u8, &expected_peer, &ticket.peer_raw_public_key.?));
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        true,
    );
    defer std.testing.allocator.free(body);
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);

    // Wrong client key: the server must reject the handshake (fatal alert, no
    // connection, no published peer key).
    {
        var server = pskDeclinePeerKeyServer(ticket, expected_peer);
        defer server.deinit();
        try ingestRecordForTest(&server, ch_rec);
        try expectDeclinedPskFullHandshake(&server, "h3", true);
        // The declined ticket's bound key must not have been installed.
        try std.testing.expect(!server.saw_peer_certificate);
        try std.testing.expect(server.peerRawPublicKey() == null);

        const wrong_spki = rpk.encodeEd25519SubjectPublicKeyInfo(wrong_key.public_key.toBytes());
        const wrong_cert = try certificateRecordFromDer(std.testing.allocator, &wrong_spki);
        defer std.testing.allocator.free(wrong_cert);
        try ingestRecordForTest(&server, wrong_cert);
        const wrong_cv = try signedCertificateVerifyRecordForPeer(std.testing.allocator, &server, wrong_key);
        defer std.testing.allocator.free(wrong_cv);
        switch (server.ingestRecordWithAlertIntent(wrong_cv)) {
            .ok => return error.TestUnexpectedResult,
            .fatal => |failure| {
                try std.testing.expectEqual(error.InvalidCertificateVerifySignature, failure.err);
                try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
                try std.testing.expectEqual(alerts.AlertDescription.decrypt_error, failure.alert.description);
            },
        }
        try std.testing.expect(server.machine.state != .connected);
        try std.testing.expect(server.peerRawPublicKey() == null);
    }

    // Expected client key: the handshake completes and the published peer key
    // is the key presented in the Certificate, never the declined ticket's.
    {
        var server = pskDeclinePeerKeyServer(ticket, expected_peer);
        defer server.deinit();
        try ingestRecordForTest(&server, ch_rec);
        try expectDeclinedPskFullHandshake(&server, "h3", true);

        const good_spki = rpk.encodeEd25519SubjectPublicKeyInfo(expected_peer);
        const good_cert = try certificateRecordFromDer(std.testing.allocator, &good_spki);
        defer std.testing.allocator.free(good_cert);
        try ingestRecordForTest(&server, good_cert);
        const good_cv = try signedCertificateVerifyRecordForPeer(std.testing.allocator, &server, expected_key);
        defer std.testing.allocator.free(good_cv);
        try ingestRecordForTest(&server, good_cv);
        const published = server.peerRawPublicKey() orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualSlices(u8, &expected_peer, &published);
        try std.testing.expect(!std.mem.eql(u8, &published, &ticket.peer_raw_public_key.?));

        const fin = try validFinishedRecordForPeer(&server, std.testing.allocator);
        defer std.testing.allocator.free(fin);
        try ingestRecordForTest(&server, fin);
        try std.testing.expectEqual(state.ConnectionState.connected, server.machine.state);
        const final_key = server.peerRawPublicKey() orelse return error.TestUnexpectedResult;
        try std.testing.expectEqualSlices(u8, &expected_peer, &final_key);
        try std.testing.expect(!std.mem.eql(u8, &final_key, &ticket.peer_raw_public_key.?));
    }
}

test "declined PSK handshake derives the zero-PSK full-handshake early and traffic secrets" {
    // A no-PSK full handshake over the same inputs differs only in the PSK
    // input to the key schedule. The server generates its ephemeral X25519 key
    // pair inside queueServerHandshakeFlight with no injection hook, so two
    // independently configured engines cannot share the same ECDHE secret or
    // ServerHello bytes. Instead we assert the declined handshake's actual
    // early secret is the RFC 8446 zero-PSK early secret and re-derive the
    // handshake traffic secrets from the zero-PSK schedule over the exact
    // ClientHello/ServerHello transcript and the actual ECDHE secret.
    const ticket = pskDeclineTestTicket();
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .enable_sni = false, .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body);

    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, null);
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);

    // Snapshot the QUIC ServerHello handshake message before the shared helper
    // pops and frees the outbound queue: the transcript through ServerHello is
    // the ClientHello handshake frame followed by the ServerHello handshake
    // frame.
    if (server.outbound_quic_handshakes.items.len == 0) return error.TestUnexpectedResult;
    const sh_rec = try std.testing.allocator.dupe(u8, server.outbound_quic_handshakes.items[0].payload);
    defer std.testing.allocator.free(sh_rec);

    try expectDeclinedPskFullHandshake(&server, "h3", false);
    try std.testing.expect(server.selected_resumption_psk == null);

    const zeros = [_]u8{0} ** 32;
    const zero_psk_early = keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, &zeros);
    const offered_psk = switch (ticket.resumption_secret) {
        .sha256 => |bytes| bytes,
        .sha384 => unreachable,
    };
    const offered_psk_early = keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, &offered_psk);
    try std.testing.expect(!std.mem.eql(u8, &zero_psk_early, &offered_psk_early));

    switch (server.early_secret orelse return error.TestUnexpectedResult) {
        .sha256 => |secret| {
            try std.testing.expectEqualSlices(u8, &zero_psk_early, &secret);
            try std.testing.expect(!std.mem.eql(u8, &offered_psk_early, &secret));
        },
        .sha384 => return error.TestUnexpectedResult,
    }

    var transcript = Transcript.init(.tls_aes_128_gcm_sha256);
    transcript.update(ch_rec[5..]);
    transcript.update(sh_rec);
    var digest: [32]u8 = undefined;
    switch (transcript) {
        .sha256 => |hasher| {
            var h = hasher;
            h.final(&digest);
        },
        .sha384 => unreachable,
    }
    const empty_digest = Engine.emptyTranscriptHashSha256();
    const derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, zero_psk_early, "derived", &empty_digest);
    const ikm = server.key_exchange_secret orelse return error.TestUnexpectedResult;
    const hs_base = keyschedule.extract(.tls_aes_128_gcm_sha256, &derived, &ikm);
    const client_hs = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, hs_base, "c hs traffic", &digest);
    const server_hs = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, hs_base, "s hs traffic", &digest);
    switch (server.handshake_read_secret orelse return error.TestUnexpectedResult) {
        .sha256 => |secret| try std.testing.expectEqualSlices(u8, &client_hs, &secret),
        .sha384 => return error.TestUnexpectedResult,
    }
    switch (server.handshake_write_secret orelse return error.TestUnexpectedResult) {
        .sha256 => |secret| try std.testing.expectEqualSlices(u8, &server_hs, &secret),
        .sha384 => return error.TestUnexpectedResult,
    }
}

test "server declines a ticket_key_manager pre_shared_key offer it cannot decrypt and completes a full handshake" {
    const server_now = pskDeclineServerNow();
    var manager = ticket_keys.Manager.init();
    defer manager.deinit();
    try manager.rotate(&.{
        .key_id = 7,
        .material = [_]u8{0x77} ** 32,
        .not_before_unix = 0,
        .not_after_unix = 2_000_000_000,
    });

    // A protected-ticket envelope carrying the manager's key id but sealed
    // under a different key: manager.unprotect fails AuthenticationFailed, which
    // resolveClientResumptionTicket maps to InvalidResumptionTicket -> decline.
    var foreign = ticket_keys.Manager.init();
    defer foreign.deinit();
    try foreign.rotate(&.{
        .key_id = 7,
        .material = [_]u8{0x78} ** 32,
        .not_before_unix = 0,
        .not_after_unix = 2_000_000_000,
    });
    const protected_blob = try foreign.protectWithNonce(
        std.testing.allocator,
        server_now,
        [_]u8{0x5a} ** ticket_keys.protected_ticket_nonce_len,
        "opaque manager ticket payload",
        resumption_ticket_protection_aad,
    );
    defer std.testing.allocator.free(protected_blob);

    var ticket = pskDeclineTestTicket();
    ticket.ticket = protected_blob;
    const body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        false,
    );
    defer std.testing.allocator.free(body);

    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .ticket_key_manager = &manager,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();
    const ch_rec = try handshakeRecordFromBody(std.testing.allocator, .client_hello, body);
    defer std.testing.allocator.free(ch_rec);
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
}

fn handshakeRecordFromBody(
    allocator: std.mem.Allocator,
    hs_type: state.HandshakeType,
    body: []const u8,
) ![]u8 {
    const out = try allocator.alloc(u8, 5 + 4 + body.len);
    errdefer allocator.free(out);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(hs_type);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

test "resumption ticket stays bound to local and peer raw public key identities" {
    const Hooks = struct {
        fn sign(_: []const u8, _: u16, _: []u8, _: usize) anyerror!usize {
            return 0;
        }
    };
    const local_a = [_]u8{0x31} ** 32;
    const local_b = [_]u8{0x32} ** 32;
    const peer_a = [_]u8{0x41} ** 32;
    const peer_b = [_]u8{0x42} ** 32;
    const local_spki = rpk.encodeEd25519SubjectPublicKeyInfo(local_a);
    const chain = [_][]const u8{local_spki[0..]};
    const ticket = ResumptionTicket{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0,
        .ticket_nonce = "identity-bound",
        .ticket = "identity-bound-ticket",
        .resumption_secret = .{ .sha256 = [_]u8{0x51} ** 32 },
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
        .peer_raw_public_key = peer_a,
        .local_raw_public_key = local_a,
    };
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .certificate_type = .raw_public_key,
            .cert_chain_der = &chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = Hooks.sign,
        },
        .peer_validation = .{
            .enforce_certificate_verify = true,
            .expected_raw_public_key = peer_a,
        },
    });
    defer engine.deinit();

    try engine.validateOutboundResumptionTicket(ticket, "api.example.com", "h3");

    var wrong_local = ticket;
    wrong_local.local_raw_public_key = local_b;
    try std.testing.expectError(error.InvalidResumptionTicket, engine.validateOutboundResumptionTicket(wrong_local, "api.example.com", "h3"));

    var wrong_peer = ticket;
    wrong_peer.peer_raw_public_key = peer_b;
    try std.testing.expectError(error.InvalidResumptionTicket, engine.validateOutboundResumptionTicket(wrong_peer, "api.example.com", "h3"));

    var stripped_peer = ticket;
    stripped_peer.peer_raw_public_key = null;
    try std.testing.expectError(error.InvalidResumptionTicket, engine.validateOutboundResumptionTicket(stripped_peer, "api.example.com", "h3"));
}

test "server emits outbound handshake flight when credentials are configured" {
    const Hooks = struct {
        fn sign(_: []const u8, _: u16, out: []u8, _: usize) anyerror!usize {
            const ed25519_len = std.crypto.sign.Ed25519.Signature.encoded_length;
            if (out.len < ed25519_len) return error.OutOfMemory;
            @memset(out[0..ed25519_len], 0x2a);
            return ed25519_len;
        }
    };

    const cert = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x01 };
    const chain = [_][]const u8{cert[0..]};

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .cert_chain_der = &chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = Hooks.sign,
        },
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519Public(std.testing.allocator, client_kp.public_key);
    defer std.testing.allocator.free(ch);
    var res = try engine.ingestRecord(ch);
    defer releaseIngestResult(&res);
    try std.testing.expectEqual(@as(usize, 3), res.action_count);
    try std.testing.expectEqual(@as(state.HandshakeType, .client_hello), res.actions[0].handshake);
    switch (res.actions[1]) {
        .send_handshake_flight => |count| try std.testing.expectEqual(@as(u8, 5), count),
        else => return error.TestUnexpectedResult,
    }

    var idx: usize = 0;
    while (idx < 5) : (idx += 1) {
        const rec = engine.popOutboundRecord() orelse return error.TestUnexpectedResult;
        defer std.testing.allocator.free(rec);
        const parsed = try record.parseRecord(rec);
        if (idx == 0) {
            try std.testing.expectEqual(record.ContentType.handshake, parsed.header.content_type);
            const hs = try handshake.parseOne(parsed.payload);
            try std.testing.expectEqual(state.HandshakeType.server_hello, hs.header.handshake_type);
            var sh = try messages.ServerHello.decode(std.testing.allocator, hs.body);
            defer sh.deinit(std.testing.allocator);
            const ext = findExtensionData(sh.extensions, ext_key_share) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqual(@as(usize, 36), ext.len);
            const key_len = readU16(ext[2..4]);
            try std.testing.expectEqual(@as(usize, 32), key_len);
            try std.testing.expect(!std.mem.eql(u8, sh.random[0..], &([_]u8{0x33} ** 32)));
        } else {
            try std.testing.expectEqual(record.ContentType.application_data, parsed.header.content_type);
            try std.testing.expect(parsed.payload.len > 17);
        }
    }
    try std.testing.expect(engine.key_exchange_secret != null);
}

test "server verifies finished when credentials are configured" {
    const Hooks = struct {
        fn sign(_: []const u8, _: u16, out: []u8, _: usize) anyerror!usize {
            const ed25519_len = std.crypto.sign.Ed25519.Signature.encoded_length;
            if (out.len < ed25519_len) return error.OutOfMemory;
            @memset(out[0..ed25519_len], 0x2b);
            return ed25519_len;
        }
    };

    const cert = [_]u8{ 0x30, 0x03, 0x02, 0x01, 0x01 };
    const chain = [_][]const u8{cert[0..]};
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .cert_chain_der = &chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = Hooks.sign,
        },
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519Public(std.testing.allocator, client_kp.public_key);
    defer std.testing.allocator.free(ch);
    try ingestRecordForTest(&engine, ch);

    // Invalid Finished must fail under credential-bound server verification path.
    try std.testing.expectError(error.InvalidFinishedMessage, engine.ingestRecord(&finishedRecord()));

    // Build a valid Finished from current transcript+handshake secret.
    const hs = engine.handshake_read_secret orelse return error.TestUnexpectedResult;
    const verify = switch (hs) {
        .sha256 => |secret| blk: {
            const digest = engine.transcriptDigestSha256();
            const fin_key = keyschedule.finishedKey(.tls_aes_128_gcm_sha256, secret);
            break :blk keyschedule.finishedVerifyData(.tls_aes_128_gcm_sha256, fin_key, &digest);
        },
        .sha384 => return error.TestUnexpectedResult,
    };
    const fin_rec = try finishedRecordFromBody(std.testing.allocator, verify[0..]);
    defer std.testing.allocator.free(fin_rec);
    try ingestRecordForTest(&engine, fin_rec);
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
}

test "server requires peer certificate before accepting finished when policy demands it" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .require_peer_certificate = true },
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    const fin = try validFinishedRecordForServer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try std.testing.expectError(error.MissingPeerCertificate, engine.ingestRecord(fin));
}

test "server infers peer certificate requirement from trust store policy" {
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(std.testing.allocator);

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .trust_store = &store },
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    const fin = try validFinishedRecordForServer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try std.testing.expectError(error.MissingPeerCertificate, engine.ingestRecord(fin));
}

// ── ZCERT: client-side certificate-required gap (F2) ────────────────────────
// A zigtls CLIENT that requires the peer's raw public key (the noq-zigtls
// client config: require_peer_certificate = true + expected_raw_public_key)
// must NOT authenticate a server that sends ServerHello + EncryptedExtensions +
// Finished with no Certificate and no CertificateVerify. The secure outcome is
// a certificate_required abort (error.MissingPeerCertificate). On the BASE the
// state machine (state.zig onClientHandshake: .wait_server_certificate +
// .finished -> .connected) and the Finished check (session.zig gates
// MissingPeerCertificate only for role == .server) let the client reach
// .connected with no peer key published -> the repro is RED on base.
test "ZCERT: client with required peer cert rejects a certless server Finished" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_raw_public_key = [_]u8{0x61} ** 32 },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};
    const ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &raw_selection, null);
    defer std.testing.allocator.free(ee);
    try ingestRecordForTest(&engine, ee);
    try std.testing.expect(engine.negotiated_server_raw_public_key);

    const fin = try validFinishedRecordForPeer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);

    // GREEN after fix: a certless Finished fails closed and no key is published.
    // BASE: ingestRecord returns a successful IngestResult and reaches
    // .connected (the repro RED). The outcome is matched by hand, not with
    // expectError: its failure path formats the payload with `{any}`, and an
    // IngestResult carries undefined action slots, so the formatter panics and
    // takes the whole test binary down instead of failing this one test.
    if (engine.ingestRecord(fin)) |ingested| {
        var ingested_owned = ingested;
        releaseIngestResult(&ingested_owned);
        std.debug.print("ZCERT engine repro: certless Finished ACCEPTED; state={t} peer_key_published={}\n", .{
            engine.machine.state,
            engine.peerRawPublicKey() != null,
        });
        return error.TestExpectedError;
    } else |err| try std.testing.expectEqual(error.MissingPeerCertificate, err);
    try std.testing.expect(engine.peerRawPublicKey() == null);
    try std.testing.expect(engine.machine.state != .connected);
}

// The Finished validation refuses a certless server on its own, without the
// state machine: it is called directly here, so `Machine` never sees the event.
// (The machine's own refusal is pinned by the `ZCERT:` tests in state.zig.)
test "ZCERT: client Finished validation alone rejects a missing server certificate" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_raw_public_key = [_]u8{0x62} ** 32 },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    const verify_data = [_]u8{0} ** 32;
    try std.testing.expectError(error.MissingPeerCertificate, engine.validateHandshakeBody(.finished, &verify_data));
}

// The same gap through the X.509 policy (the QAD client shape: a trust store
// and no pinned raw key): a certless server Finished must fail closed too.
test "ZCERT: client with a trust store rejects a certless server Finished" {
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(std.testing.allocator);

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .trust_store = &store, .expected_server_name = "relay.example" },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());

    const fin = try validFinishedRecordForPeer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    if (engine.ingestRecord(fin)) |ingested| {
        var ingested_owned = ingested;
        releaseIngestResult(&ingested_owned);
        std.debug.print("ZCERT trust-store repro: certless Finished ACCEPTED; state={t}\n", .{engine.machine.state});
        return error.TestExpectedError;
    } else |err| try std.testing.expectEqual(error.MissingPeerCertificate, err);
    try std.testing.expect(engine.machine.state != .connected);
}

// A client that asked for no server authentication at all (no pinned key, no
// trust store, no explicit requirement) keeps the certless path: the fix is
// scoped to clients whose policy requires a certificate.
test "ZCERT: client without a peer-certificate requirement still accepts a certless Finished" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const fin = try validFinishedRecordForPeer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(&engine, fin);
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    try std.testing.expect(engine.peerRawPublicKey() == null);
}

// Stay-GREEN control: the honest certificate flight still authenticates and
// publishes the peer key. The fix must only reject the certless case, never
// this one (saw_peer_certificate is true here).
test "ZCERT: client with required peer cert still connects on a full certificate flight" {
    const advertised_key = try testEd25519KeyPair(0x71);
    const expected_raw_public_key = advertised_key.public_key.toBytes();
    const advertised_spki = rpk.encodeEd25519SubjectPublicKeyInfo(expected_raw_public_key);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_raw_public_key = expected_raw_public_key },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    const ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &raw_selection, null);
    defer std.testing.allocator.free(ee);
    try ingestRecordForTest(&engine, ee);
    const cert = try certificateRecordFromDer(std.testing.allocator, &advertised_spki);
    defer std.testing.allocator.free(cert);
    try ingestRecordForTest(&engine, cert);
    const cv = try signedCertificateVerifyRecordForPeer(std.testing.allocator, &engine, advertised_key);
    defer std.testing.allocator.free(cv);
    try ingestRecordForTest(&engine, cv);
    const fin = try validFinishedRecordForPeer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(&engine, fin);

    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    const published = engine.peerRawPublicKey() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &expected_raw_public_key, &published);
}

// Stay-GREEN control: a server presenting a DIFFERENT raw public key (the
// advertised SPKI pins the expected key, but the CertificateVerify is signed by
// a substituted key) is rejected and no key is published.
test "ZCERT: client with required peer cert rejects a server presenting a different key" {
    const advertised_key = try testEd25519KeyPair(0x72);
    const substituted_key = try testEd25519KeyPair(0x73);
    const expected_raw_public_key = advertised_key.public_key.toBytes();
    const advertised_spki = rpk.encodeEd25519SubjectPublicKeyInfo(expected_raw_public_key);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_raw_public_key = expected_raw_public_key },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    const ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &raw_selection, null);
    defer std.testing.allocator.free(ee);
    try ingestRecordForTest(&engine, ee);
    const cert = try certificateRecordFromDer(std.testing.allocator, &advertised_spki);
    defer std.testing.allocator.free(cert);
    try ingestRecordForTest(&engine, cert);
    const cv = try signedCertificateVerifyRecordForPeer(std.testing.allocator, &engine, substituted_key);
    defer std.testing.allocator.free(cv);
    try std.testing.expectError(error.InvalidCertificateVerifySignature, engine.ingestRecord(cv));
    try std.testing.expect(engine.peerRawPublicKey() == null);
}

// ── ZCERT fix round: a selected PSK authenticates only through Finished ─────
// A resuming client publishes its ticket's peer key, and counts the PSK as
// accepted, the moment the ServerHello carries `pre_shared_key`. Any responder
// can send that extension. What it cannot do without the PSK is key the rest
// of its flight: the PSK is the input of the early secret every later secret
// derives from, so its Finished does not verify. These tests feed a client a
// PSK-selecting ServerHello and then a Finished from a key schedule with and
// without the PSK.

fn zcertTicketClock() i64 {
    return 1_700_000_010;
}

fn zcertResumptionTicket(psk: [32]u8, peer_key: [32]u8) ResumptionTicket {
    return .{
        .suite = .tls_aes_128_gcm_sha256,
        .ticket_lifetime = 600,
        .ticket_age_add = 0,
        .ticket_nonce = "zcert-nonce",
        .ticket = "zcert-ticket",
        .resumption_secret = .{ .sha256 = psk },
        .received_at_unix = 1_700_000_000,
        .peer_raw_public_key = peer_key,
    };
}

fn serverHelloRecordWithX25519PublicAndSelectedPsk(allocator: std.mem.Allocator, suite: u16, public: [32]u8) ![]u8 {
    var exts = try allocator.alloc(messages.Extension, 3);
    errdefer allocator.free(exts);

    const versions = try allocator.dupe(u8, &.{ 0x03, 0x04 });
    var key_share = try allocator.alloc(u8, 2 + 2 + public.len);
    std.mem.writeInt(u16, key_share[0..2], named_group_x25519, .big);
    std.mem.writeInt(u16, key_share[2..4], @as(u16, @intCast(public.len)), .big);
    @memcpy(key_share[4..], &public);
    // pre_shared_key in a ServerHello is the selected identity index: 0.
    const selected_identity = try allocator.dupe(u8, &.{ 0x00, 0x00 });

    exts[0] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[1] = .{ .extension_type = ext_key_share, .data = key_share };
    exts[2] = .{ .extension_type = ext_pre_shared_key, .data = selected_identity };

    var hello = messages.ServerHello{
        .random = [_]u8{0x11} ** 32,
        .session_id_echo = try allocator.dupe(u8, ""),
        .cipher_suite = suite,
        .compression_method = 0x00,
        .extensions = exts,
    };
    defer hello.deinit(allocator);

    const body = try hello.encode(allocator);
    defer allocator.free(body);

    var out = try allocator.alloc(u8, 5 + 4 + body.len);
    out[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, out[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, out[3..5], @as(u16, @intCast(4 + body.len)), .big);
    out[5] = @intFromEnum(state.HandshakeType.server_hello);
    const hs_len = handshake.writeU24(@as(u24, @intCast(body.len)));
    @memcpy(out[6..9], &hs_len);
    @memcpy(out[9..], body);
    return out;
}

/// Take a resuming client through a ServerHello that SELECTS its PSK and an
/// EncryptedExtensions. Returns the transcript hash at ServerHello, the hash
/// the handshake traffic secrets are derived over.
fn zcertIngestPskSelectingServerHello(engine: *Engine) ![32]u8 {
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    try engine.setClientX25519SecretKey(client_kp.secret_key);
    // These record-level tests do not build the ClientHello; this is the one
    // fact ServerHello validation takes from it.
    engine.offered_resumption = true;
    const server_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const sh = try serverHelloRecordWithX25519PublicAndSelectedPsk(
        std.testing.allocator,
        configuredCipherSuiteCodepoint(engine.config.suite),
        server_kp.public_key,
    );
    defer std.testing.allocator.free(sh);
    try ingestRecordForTest(engine, sh);
    const digest_at_server_hello = engine.transcriptDigestSha256();
    try ingestRecordForTest(engine, &encryptedExtensionsRecord());
    return digest_at_server_hello;
}

/// The Finished a server would send from a key schedule seeded with `psk`.
/// `null` is a responder that echoed the PSK selection without holding the
/// secret: its early secret is the no-PSK one. Mirrors
/// `derivePreApplicationKeyScheduleStages` for TLS_AES_128_GCM_SHA256.
fn zcertServerFinishedRecord(engine: *Engine, digest_at_server_hello: [32]u8, psk: ?[32]u8) ![]u8 {
    const zeros = [_]u8{0} ** 32;
    const early = if (psk) |secret|
        keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, &secret)
    else
        keyschedule.extract(.tls_aes_128_gcm_sha256, &zeros, &zeros);
    const empty_digest = Engine.emptyTranscriptHashSha256();
    const derived = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, early, "derived", &empty_digest);
    const ikm = try engine.keyExchangeIkm();
    const hs_base = keyschedule.extract(.tls_aes_128_gcm_sha256, &derived, ikm);
    const server_hs_traffic = keyschedule.deriveSecret(.tls_aes_128_gcm_sha256, hs_base, "s hs traffic", &digest_at_server_hello);
    const fin_key = keyschedule.finishedKey(.tls_aes_128_gcm_sha256, server_hs_traffic);
    const digest = engine.transcriptDigestSha256();
    const verify = keyschedule.finishedVerifyData(.tls_aes_128_gcm_sha256, fin_key, &digest);
    return finishedRecordFromBody(std.testing.allocator, verify[0..]);
}

test "ZCERT: client rejects a PSK-selecting server whose Finished is keyed without the PSK" {
    const pinned = [_]u8{0x64} ** 32;
    const psk = [_]u8{0x65} ** 32;
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .resumption_ticket = zcertResumptionTicket(psk, pinned),
        .peer_validation = .{ .expected_raw_public_key = pinned, .now_unix = zcertTicketClock },
    });
    defer engine.deinit();

    const digest_at_server_hello = try zcertIngestPskSelectingServerHello(&engine);

    // The selection alone already counts as an accepted PSK and publishes the
    // ticket's key. Nothing has been authenticated yet: this is the state a
    // caller must not read as proof (see `peerRawPublicKey`).
    try std.testing.expect(engine.resumed);
    try std.testing.expect(engine.machine.psk_accepted);
    const echoed = engine.peerRawPublicKey() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &pinned, &echoed);
    try std.testing.expect(engine.machine.state != .connected);

    const fin = try zcertServerFinishedRecord(&engine, digest_at_server_hello, null);
    defer std.testing.allocator.free(fin);
    // Matched by hand, not with expectError: see the note in the first ZCERT
    // test (an IngestResult cannot be formatted).
    if (engine.ingestRecord(fin)) |ingested| {
        var ingested_owned = ingested;
        releaseIngestResult(&ingested_owned);
        std.debug.print("ZCERT PSK-echo engine repro: a Finished keyed WITHOUT the selected PSK was ACCEPTED; state={t}\n", .{engine.machine.state});
        return error.TestExpectedError;
    } else |err| try std.testing.expectEqual(error.InvalidFinishedMessage, err);
    try std.testing.expect(engine.machine.state != .connected);
}

// Control for the test above: the same flight keyed WITH the PSK completes.
// It also checks the hand-built key schedule against the engine's own, so the
// negative above cannot be failing on a wrong formula.
test "ZCERT: client completes a PSK-selecting handshake whose Finished is keyed with the PSK" {
    const pinned = [_]u8{0x66} ** 32;
    const psk = [_]u8{0x67} ** 32;
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .resumption_ticket = zcertResumptionTicket(psk, pinned),
        .peer_validation = .{ .expected_raw_public_key = pinned, .now_unix = zcertTicketClock },
    });
    defer engine.deinit();

    const digest_at_server_hello = try zcertIngestPskSelectingServerHello(&engine);
    const fin = try zcertServerFinishedRecord(&engine, digest_at_server_hello, psk);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(&engine, fin);

    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    const published = engine.peerRawPublicKey() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &pinned, &published);
}

// ── ZCERT fix round: an identity policy without CertificateVerify is no policy ──
// `saw_peer_certificate` is set by the Certificate message. If CertificateVerify
// is not enforced, a client that pins a key or holds a trust store would count
// any Certificate naming the right key as proof, without the signature that
// shows the sender holds it. No product path builds that client (the adapter
// always enforces); the engine refuses it at configuration time, and refuses
// the unverified CertificateVerify itself when the unchecked constructor was
// used.
test "ZCERT: validateConfig rejects a client identity policy with CertificateVerify enforcement off" {
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(std.testing.allocator);
    const pinned = [_]u8{0x68} ** 32;

    // Each way a client can require the server's certificate.
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false, .expected_raw_public_key = pinned },
    }));
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false, .require_peer_certificate = true },
    }));
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false, .trust_store = &store, .expected_server_name = "relay.example" },
    }));
    try std.testing.expectError(error.InvalidConfiguration, validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false, .enforce_ocsp = true },
    }));

    // Controls. The same policies with enforcement on are valid.
    try validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_raw_public_key = pinned },
    });
    try validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .trust_store = &store, .expected_server_name = "relay.example" },
    });
    // A client with no identity policy has nothing for CertificateVerify to
    // prove, so turning enforcement off contradicts nothing (many engine
    // tests are built this way).
    try validateConfig(.{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
}

test "ZCERT: initChecked refuses a client that pins a key with CertificateVerify enforcement off" {
    try std.testing.expectError(error.InvalidConfiguration, Engine.initChecked(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false, .expected_raw_public_key = [_]u8{0x69} ** 32 },
    }));
}

// `Engine.init` does not validate its configuration. The same client built
// that way is stopped at the message the contradiction is about: the server's
// Certificate names the pinned key, its CertificateVerify is signed by a
// DIFFERENT key, and with enforcement off nothing would notice.
test "ZCERT: an unchecked client with an identity policy refuses a CertificateVerify it would not verify" {
    const advertised_key = try testEd25519KeyPair(0x74);
    const substituted_key = try testEd25519KeyPair(0x75);
    const expected_raw_public_key = advertised_key.public_key.toBytes();
    const advertised_spki = rpk.encodeEd25519SubjectPublicKeyInfo(expected_raw_public_key);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};

    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false, .expected_raw_public_key = expected_raw_public_key },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    const ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &raw_selection, null);
    defer std.testing.allocator.free(ee);
    try ingestRecordForTest(&engine, ee);
    const cert = try certificateRecordFromDer(std.testing.allocator, &advertised_spki);
    defer std.testing.allocator.free(cert);
    try ingestRecordForTest(&engine, cert);
    const cv = try signedCertificateVerifyRecordForPeer(std.testing.allocator, &engine, substituted_key);
    defer std.testing.allocator.free(cv);
    // Matched by hand, not with expectError: an IngestResult cannot be formatted.
    if (engine.ingestRecord(cv)) |ingested| {
        var ingested_owned = ingested;
        releaseIngestResult(&ingested_owned);
        std.debug.print("ZCERT unverified-CV repro: a client that pins a key ACCEPTED a CertificateVerify signed by another key; state={t}\n", .{engine.machine.state});
        return error.TestExpectedError;
    } else |err| try std.testing.expectEqual(error.InvalidConfiguration, err);
    try std.testing.expect(engine.peerRawPublicKey() == null);
    try std.testing.expect(engine.machine.state != .connected);
}

test "server rejects outbound flight when ed25519 signer returns invalid length" {
    const Hooks = struct {
        fn sign(_: []const u8, _: u16, out: []u8, _: usize) anyerror!usize {
            if (out.len < 4) return error.OutOfMemory;
            @memset(out[0..4], 0xaa);
            return 4;
        }
    };

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .cert_chain_der = &test_server_cert_chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = Hooks.sign,
        },
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519Public(std.testing.allocator, client_kp.public_key);
    defer std.testing.allocator.free(ch);
    try std.testing.expectError(error.LocalEncodingFailed, engine.ingestRecord(ch));
}

test "connected plaintext application_data record is rejected without AEAD" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);

    const rec = appDataRecord("hello");
    try std.testing.expectError(error.DecryptFailed, engine.ingestRecord(&rec));
}

test "application data AEAD roundtrip works across client and server engines" {
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer client.deinit();
    client.machine.state = .connected;

    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer server.deinit();
    server.machine.state = .connected;
    const client_ap = [_]u8{0x11} ** 32;
    const server_ap = [_]u8{0x22} ** 32;
    client.installApplicationSecrets(.{ .sha256 = client_ap }, .{ .sha256 = server_ap });
    server.installApplicationSecrets(.{ .sha256 = client_ap }, .{ .sha256 = server_ap });

    const rec = try client.buildApplicationDataRecord(std.testing.allocator, "ping");
    defer std.testing.allocator.free(rec);
    var res = try server.ingestRecord(rec);
    defer releaseIngestResult(&res);
    try std.testing.expectEqual(@as(usize, 1), res.action_count);
    switch (res.actions[0]) {
        .application_data => |data| try std.testing.expectEqualStrings("ping", data),
        else => return error.TestUnexpectedResult,
    }
}

test "server rejects client hello without configured cipher suite offer" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_chacha20_poly1305_sha256,
    });
    defer engine.deinit();

    const rec = clientHelloRecord();
    try std.testing.expectError(error.ConfiguredCipherSuiteMismatch, engine.ingestRecord(&rec));
}

test "metrics counters reflect handshake and alert activity" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    try ingestRecordForTest(&engine, &keyUpdateRecord(.update_not_requested));
    try ingestRecordForTest(&engine, &Engine.buildAlertRecord(.{ .level = .warning, .description = .close_notify }));

    const m = engine.snapshotMetrics();
    try std.testing.expectEqual(@as(u64, 4), m.handshake_messages);
    try std.testing.expectEqual(@as(u64, 1), m.keyupdate_messages);
    try std.testing.expectEqual(@as(u64, 1), m.connected_transitions);
    try std.testing.expectEqual(@as(u64, 1), m.alerts_received);
}

test "metrics counts truncation events" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try std.testing.expectError(error.TruncationDetected, engine.onTransportEof());
    const m = engine.snapshotMetrics();
    try std.testing.expectEqual(@as(u64, 1), m.truncation_events);
}

fn amExpectClassify(description: alerts.AlertDescription, err: anyerror) !void {
    try std.testing.expectEqual(alerts.Alert{ .level = .fatal, .description = description }, classifyErrorAlert(err));
}

test "classify error alert maps every protocol error arm" {
    // unexpected_message
    try amExpectClassify(.unexpected_message, error.IllegalTransition);
    try amExpectClassify(.unexpected_message, error.UnsupportedRecordType);

    // missing_extension
    try amExpectClassify(.missing_extension, error.MissingRequiredServerHelloExtension);
    try amExpectClassify(.missing_extension, error.MissingQuicTransportParameters);
    try amExpectClassify(.missing_extension, error.MissingPskKeyExchangeModes);

    // protocol_version
    try amExpectClassify(.protocol_version, error.MissingSupportedVersionsExtension);
    try amExpectClassify(.protocol_version, error.InvalidSupportedVersionExtension);
    try amExpectClassify(.protocol_version, error.InvalidLegacyVersion);

    // record_overflow / bad_record_mac
    try amExpectClassify(.record_overflow, error.RecordOverflow);
    try amExpectClassify(.bad_record_mac, error.DecryptFailed);

    // illegal_parameter
    try amExpectClassify(.illegal_parameter, error.DowngradeDetected);
    try amExpectClassify(.illegal_parameter, error.InvalidCompressionMethod);
    try amExpectClassify(.illegal_parameter, error.InvalidPreSharedKeyPlacement);
    try amExpectClassify(.illegal_parameter, error.PskBinderCountMismatch);
    try amExpectClassify(.illegal_parameter, error.InvalidResumptionTicket);
    try amExpectClassify(.illegal_parameter, error.ResumptionTicketTooLarge);
    try amExpectClassify(.illegal_parameter, error.UnsupportedSignatureAlgorithm);
    try amExpectClassify(.illegal_parameter, error.InvalidInnerContentType);
    try amExpectClassify(.illegal_parameter, error.InvalidRequest);
    try amExpectClassify(.illegal_parameter, error.InvalidQuicHandshakeLevel);
    try amExpectClassify(.illegal_parameter, error.InvalidHrrSupportedVersion);
    try amExpectClassify(.illegal_parameter, error.MissingRequiredHrrExtension);
    try amExpectClassify(.illegal_parameter, error.InvalidKeyShareSelection);
    try amExpectClassify(.illegal_parameter, error.SelectedUnofferedAlpn);
    try amExpectClassify(.illegal_parameter, error.SelectedInvalidPsk);
    try amExpectClassify(.illegal_parameter, error.UnexpectedEarlyDataExtension);
    try amExpectClassify(.illegal_parameter, error.SelectedUnofferedPsk);
    try amExpectClassify(.illegal_parameter, error.InvalidLevel);

    // handshake_failure
    try amExpectClassify(.handshake_failure, error.EarlyDataRejected);
    try amExpectClassify(.handshake_failure, error.MissingReplayFilter);
    try amExpectClassify(.handshake_failure, error.EarlyDataTicketExpired);
    try amExpectClassify(.handshake_failure, error.EarlyDataTicketTooLarge);
    try amExpectClassify(.handshake_failure, error.ResumptionTicketExpired);
    try amExpectClassify(.handshake_failure, error.MissingServerCredentials);
    try amExpectClassify(.handshake_failure, error.MissingKeyExchangeSecret);
    try amExpectClassify(.handshake_failure, error.MissingPeerValidationPolicy);
    try amExpectClassify(.handshake_failure, error.ConfiguredCipherSuiteMismatch);
    try amExpectClassify(.handshake_failure, error.MissingRequiredClientHelloExtension);
    try amExpectClassify(.handshake_failure, error.MissingCertificateRequestSignatureAlgorithms);
    try amExpectClassify(.handshake_failure, error.NoCommonSignatureAlgorithm);
    try amExpectClassify(.internal_error, error.LocalEncodingFailed);

    // certificate_required / certificate causes
    try amExpectClassify(.certificate_required, error.MissingPeerCertificate);
    try amExpectClassify(.bad_certificate, error.CertificateEncodingInvalid);
    try amExpectClassify(.bad_certificate, error.CertificateHostMismatch);
    try amExpectClassify(.certificate_expired, error.CertificateExpired);
    try amExpectClassify(.unknown_ca, error.CertificateUnknownIssuer);
    try amExpectClassify(.certificate_revoked, error.CertificateRevoked);
    try amExpectClassify(.bad_certificate_status_response, error.CertificateStatusInvalid);
    try amExpectClassify(.certificate_unknown, error.PeerCertificateValidationFailed);

    // decrypt_error
    try amExpectClassify(.decrypt_error, error.InvalidPskBinder);
    try amExpectClassify(.decrypt_error, error.InvalidPskBinderLength);
    try amExpectClassify(.decrypt_error, error.InvalidCertificateVerifySignature);
    try amExpectClassify(.decrypt_error, error.CertificateBadSignature);
    try amExpectClassify(.decrypt_error, error.InvalidFinishedMessage);

    // no_application_protocol
    try amExpectClassify(.no_application_protocol, error.NoApplicationProtocol);

    // unsupported_extension
    try amExpectClassify(.unsupported_extension, error.UnexpectedServerHelloExtension);
    try amExpectClassify(.unsupported_extension, error.UnexpectedHrrExtension);

    // decode_error
    try amExpectClassify(.decode_error, error.InvalidPskBinderVector);
    try amExpectClassify(.decode_error, error.MalformedSupportedVersionExtension);
    try amExpectClassify(.decode_error, error.InvalidDescription);
    try amExpectClassify(.decode_error, error.InvalidContentType);
    try amExpectClassify(.decode_error, error.IncompleteHeader);
    try amExpectClassify(.decode_error, error.IncompletePayload);
    try amExpectClassify(.decode_error, error.InvalidHandshakeType);
    try amExpectClassify(.decode_error, error.MessageTooLarge);
    try amExpectClassify(.decode_error, error.IncompleteBody);
    try amExpectClassify(.decode_error, error.InvalidLength);
    try amExpectClassify(.decode_error, error.InvalidHelloMessage);
    try amExpectClassify(.decode_error, error.InvalidCertificateMessage);
    try amExpectClassify(.decode_error, error.InvalidCertificateVerifyMessage);
    try amExpectClassify(.decode_error, error.InvalidEncryptedExtensionsMessage);
    try amExpectClassify(.decode_error, error.InvalidNewSessionTicketMessage);
    try amExpectClassify(.decode_error, error.InvalidServerNameExtension);
    try amExpectClassify(.decode_error, error.InvalidAlpnExtension);
    try amExpectClassify(.decode_error, error.InvalidSupportedGroupsExtension);
    try amExpectClassify(.decode_error, error.InvalidSignatureAlgorithmsExtension);
    try amExpectClassify(.decode_error, error.InvalidKeyShareExtension);
    try amExpectClassify(.decode_error, error.InvalidCookieExtension);
    try amExpectClassify(.decode_error, error.InvalidPreSharedKeyExtension);
    try amExpectClassify(.decode_error, error.InvalidEarlyDataExtension);
    try amExpectClassify(.decode_error, error.InvalidPskKeyExchangeModes);
}

test "classify error alert falls back to internal_error for unknown errors" {
    try std.testing.expectEqual(
        alerts.Alert{ .level = .fatal, .description = .internal_error },
        classifyErrorAlert(error.OutOfMemory),
    );
}

test "ingest wrapper returns ok outcome on success" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    try engine.setClientX25519SecretKey(client_kp.secret_key);
    const server_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const sh = try serverHelloRecordWithX25519Public(std.testing.allocator, 0x1301, server_kp.public_key);
    defer std.testing.allocator.free(sh);

    const out = engine.ingestRecordWithAlertIntent(sh);
    switch (out) {
        .ok => |res| {
            var res_owned = res;
            defer releaseIngestResult(&res_owned);
            try std.testing.expectEqual(@as(usize, 2), res_owned.action_count);
            try std.testing.expectEqual(state.ConnectionState.wait_encrypted_extensions, engine.machine.state);
        },
        .fatal => return error.TestUnexpectedResult,
    }
}

test "ingest wrapper returns fatal alert intent on decode failure" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    const out = engine.ingestRecordWithAlertIntent(&handshakeRecord(.server_hello));
    switch (out) {
        .ok => return error.TestUnexpectedResult,
        .fatal => |failure| {
            try std.testing.expectEqual(error.InvalidHelloMessage, failure.err);
            try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
            try std.testing.expectEqual(alerts.AlertDescription.decode_error, failure.alert.description);
            try std.testing.expectEqual(state.ConnectionState.closing, engine.machine.state);
        },
    }
}

test "build keyupdate record is parseable" {
    const frame = Engine.buildKeyUpdateRecord(.update_requested);
    const parsed = try record.parseRecord(&frame);
    try std.testing.expectEqual(record.ContentType.handshake, parsed.header.content_type);

    const hs = try handshake.parseOne(parsed.payload);
    try std.testing.expectEqual(state.HandshakeType.key_update, hs.header.handshake_type);
    const req = try handshake.parseKeyUpdateRequest(hs.body);
    try std.testing.expectEqual(handshake.KeyUpdateRequest.update_requested, req);
}

test "invalid certificate body is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try std.testing.expectError(error.InvalidCertificateMessage, engine.ingestRecord(&handshakeRecord(.certificate)));
}

test "certificate path valid bodies progress state" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestRecordForTest(&engine, &certificateRecord());
    try ingestRecordForTest(&engine, &certificateVerifyRecord());
    try ingestValidFinishedForPeer(&engine);
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
}

test "certificate_verify crypto enforcement rejects invalid peer certificate" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestRecordForTest(&engine, &certificateRecord());
    try std.testing.expectError(error.InvalidCertificateVerifyMessage, engine.ingestRecord(&certificateVerifyRecord()));
}

test "client RPK CertificateVerify rejects substituted signing identity" {
    const advertised_key = try testEd25519KeyPair(0x91);
    const substituted_key = try testEd25519KeyPair(0x92);
    const expected_raw_public_key = advertised_key.public_key.toBytes();
    const advertised_spki = rpk.encodeEd25519SubjectPublicKeyInfo(expected_raw_public_key);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};

    var good = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_raw_public_key = expected_raw_public_key,
        },
    });
    defer good.deinit();
    try ingestValidServerHelloForClient(&good);
    const good_ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &raw_selection, null);
    defer std.testing.allocator.free(good_ee);
    try ingestRecordForTest(&good, good_ee);
    const good_cert = try certificateRecordFromDer(std.testing.allocator, &advertised_spki);
    defer std.testing.allocator.free(good_cert);
    try ingestRecordForTest(&good, good_cert);
    const good_cv = try signedCertificateVerifyRecordForPeer(std.testing.allocator, &good, advertised_key);
    defer std.testing.allocator.free(good_cv);
    try ingestRecordForTest(&good, good_cv);
    const published = good.peerRawPublicKey() orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &expected_raw_public_key, &published);

    var spoof = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_raw_public_key = expected_raw_public_key,
        },
    });
    defer spoof.deinit();
    try ingestValidServerHelloForClient(&spoof);
    const spoof_ee = try encryptedExtensionsRecordWithCertificateTypeSelections(std.testing.allocator, &raw_selection, null);
    defer std.testing.allocator.free(spoof_ee);
    try ingestRecordForTest(&spoof, spoof_ee);
    const spoof_cert = try certificateRecordFromDer(std.testing.allocator, &advertised_spki);
    defer std.testing.allocator.free(spoof_cert);
    try ingestRecordForTest(&spoof, spoof_cert);
    const spoof_cv = try signedCertificateVerifyRecordForPeer(std.testing.allocator, &spoof, substituted_key);
    defer std.testing.allocator.free(spoof_cv);
    try std.testing.expectError(error.InvalidCertificateVerifySignature, spoof.ingestRecord(spoof_cv));
    try std.testing.expect(spoof.peerRawPublicKey() == null);
}

test "certificate_verify payload context uses local role string for signing" {
    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer server.deinit();
    const server_payload = try server.buildCertificateVerifyPayload(.local);
    defer std.testing.allocator.free(server_payload);
    try std.testing.expectEqualStrings(
        "TLS 1.3, server CertificateVerify",
        server_payload[64 .. 64 + "TLS 1.3, server CertificateVerify".len],
    );

    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer client.deinit();
    const client_payload = try client.buildCertificateVerifyPayload(.local);
    defer std.testing.allocator.free(client_payload);
    try std.testing.expectEqualStrings(
        "TLS 1.3, client CertificateVerify",
        client_payload[64 .. 64 + "TLS 1.3, client CertificateVerify".len],
    );
}

test "certificate_verify payload context uses peer role string for verification" {
    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer server.deinit();
    const server_payload = try server.buildCertificateVerifyPayload(.peer);
    defer std.testing.allocator.free(server_payload);
    try std.testing.expectEqualStrings(
        "TLS 1.3, client CertificateVerify",
        server_payload[64 .. 64 + "TLS 1.3, client CertificateVerify".len],
    );

    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer client.deinit();
    const client_payload = try client.buildCertificateVerifyPayload(.peer);
    defer std.testing.allocator.free(client_payload);
    try std.testing.expectEqualStrings(
        "TLS 1.3, server CertificateVerify",
        client_payload[64 .. 64 + "TLS 1.3, server CertificateVerify".len],
    );
}

test "client peer validation policy rejects malformed leaf certificate" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "example.com",
        },
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try std.testing.expectError(error.CertificateEncodingInvalid, engine.ingestRecord(&certificateRecord()));
}

test "invalid certificate_verify body is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestRecordForTest(&engine, &certificateRecord());
    try std.testing.expectError(error.InvalidCertificateVerifyMessage, engine.ingestRecord(&handshakeRecord(.certificate_verify)));
}

test "unsupported certificate_verify algorithm is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestRecordForTest(&engine, &certificateRecord());
    try std.testing.expectError(error.UnsupportedSignatureAlgorithm, engine.ingestRecord(&certificateVerifyRecordWithAlgorithm(0xeeee)));
}

test "server role certificate path valid bodies progress state" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    try ingestRecordForTest(&engine, &certificateRecord());
    try ingestRecordForTest(&engine, &certificateVerifyRecord());
    const fin = try validFinishedRecordForServer(&engine, std.testing.allocator);
    defer std.testing.allocator.free(fin);
    try ingestRecordForTest(&engine, fin);
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
}

test "server role invalid certificate body is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    try std.testing.expectError(error.InvalidCertificateMessage, engine.ingestRecord(&handshakeRecord(.certificate)));
}

test "server role invalid certificate_verify body is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    try ingestRecordForTest(&engine, &certificateRecord());
    try std.testing.expectError(error.InvalidCertificateVerifyMessage, engine.ingestRecord(&handshakeRecord(.certificate_verify)));
}

test "client rejects certificate with non-empty request_context" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try std.testing.expectError(error.InvalidCertificateMessage, engine.ingestRecord(&certificateRecordWithRequestContext("x")));
}

test "server rejects client certificate with non-empty request_context" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    try ingestValidClientHelloForServer(&engine);
    try std.testing.expectError(error.InvalidCertificateMessage, engine.ingestRecord(&certificateRecordWithRequestContext("x")));
}

test "invalid encrypted_extensions body is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try std.testing.expectError(error.InvalidEncryptedExtensionsMessage, engine.ingestRecord(&handshakeRecord(.encrypted_extensions)));
}

test "new_session_ticket body is validated in connected state" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    try ingestRecordForTest(&engine, &newSessionTicketRecord());
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
}

test "quic client surfaces new_session_ticket from application level" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = &.{0},
    });
    defer engine.deinit();
    engine.machine.state = .connected;

    const rec = newSessionTicketRecordWithEarlyData(std.math.maxInt(u32));
    try ingestQuicForTest(&engine, .application, rec[5..]);

    var ticket = engine.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer ticket.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 0x00000e10), ticket.ticket_lifetime);
    try std.testing.expectEqual(@as(u32, 0x11223344), ticket.ticket_age_add);
    try std.testing.expectEqualSlices(u8, &.{0xaa}, ticket.ticket_nonce);
    try std.testing.expectEqualSlices(u8, &.{ 0xbe, 0xef }, ticket.ticket);
    try std.testing.expect(ticket.quic_0rtt_allowed);
    try std.testing.expect(engine.popNewSessionTicket() == null);
}

test "quic server queues protected new_session_ticket and client captures resumption secret" {
    const Hooks = struct {
        fn now() i64 {
            return 20;
        }
    };
    var manager = ticket_keys.Manager.init();
    try manager.rotate(&.{
        .key_id = 7,
        .material = [_]u8{0x7a} ** 32,
        .not_before_unix = 0,
        .not_after_unix = 100,
    });
    const master = [_]u8{0x44} ** 32;

    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "server-tp",
        .ticket_key_manager = &manager,
        .early_data = .{ .enabled = true },
        .peer_validation = .{ .now_unix = Hooks.now },
    });
    defer server.deinit();
    server.machine.state = .connected;
    server.resumption_master_secret = .{ .sha256 = master };
    try server.setPeerServerName("api.example.com");
    try server.setExpectedAlpn("h3");
    try server.setPeerQuicTransportParameters("client-tp");
    server.peer_raw_public_key = [_]u8{0x5a} ** 32;

    try server.queueQuicNewSessionTicket(600);
    var outbound = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer outbound.deinit(std.testing.allocator);
    try std.testing.expectEqual(QuicEncryptionLevel.application, outbound.level);
    try std.testing.expectEqual(@intFromEnum(state.HandshakeType.new_session_ticket), outbound.payload[0]);

    const frame = try handshake.parseOne(outbound.payload);
    var msg = try messages.NewSessionTicketMsg.decode(std.testing.allocator, frame.body);
    defer msg.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u32, 600), msg.ticket_lifetime);
    try std.testing.expect(findExtensionData(msg.extensions, ext_early_data) != null);

    var opened = try manager.unprotect(std.testing.allocator, Hooks.now(), msg.ticket, resumption_ticket_protection_aad);
    defer opened.deinit(std.testing.allocator);
    const decoded = try decodeResumptionTicketPayload(opened.plaintext, msg.ticket);
    try std.testing.expectEqual(keyschedule.CipherSuite.tls_aes_128_gcm_sha256, decoded.suite);
    try std.testing.expectEqual(@as(u32, 600), decoded.ticket_lifetime);
    try std.testing.expectEqualSlices(u8, "api.example.com", decoded.server_name.?);
    try std.testing.expectEqualSlices(u8, "h3", decoded.alpn_protocol.?);
    try std.testing.expectEqualSlices(u8, "client-tp", decoded.quic_transport_parameters.?);
    try std.testing.expect(decoded.peer_raw_public_key != null);
    try std.testing.expect(decoded.quic_0rtt_allowed);

    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "client-tp",
        .peer_validation = .{
            .expected_server_name = "api.example.com",
            .now_unix = Hooks.now,
        },
    });
    defer client.deinit();
    client.machine.state = .connected;
    client.resumption_master_secret = .{ .sha256 = master };
    try client.setExpectedAlpn("h3");
    try client.setPeerQuicTransportParameters("server-tp");

    try ingestQuicForTest(&client, .application, outbound.payload);
    var captured = client.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer captured.deinit(std.testing.allocator);
    const expected_psk = try deriveResumptionPsk(.tls_aes_128_gcm_sha256, .{ .sha256 = master }, captured.ticket_nonce);
    switch (captured.resumption_secret orelse return error.TestUnexpectedResult) {
        .sha256 => |actual| switch (expected_psk) {
            .sha256 => |expected| try std.testing.expectEqualSlices(u8, &expected, &actual),
            .sha384 => unreachable,
        },
        .sha384 => unreachable,
    }
    try std.testing.expect(captured.asResumptionTicket() != null);
}

test "quic server new_session_ticket omits early_data extension when disabled" {
    const Hooks = struct {
        fn now() i64 {
            return 30;
        }
    };
    var manager = ticket_keys.Manager.init();
    try manager.rotate(&.{
        .key_id = 8,
        .material = [_]u8{0x8b} ** 32,
        .not_before_unix = 0,
        .not_after_unix = 100,
    });
    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "server-tp",
        .ticket_key_manager = &manager,
        .peer_validation = .{ .now_unix = Hooks.now },
    });
    defer server.deinit();
    server.machine.state = .connected;
    server.resumption_master_secret = .{ .sha256 = [_]u8{0x55} ** 32 };
    try server.setPeerQuicTransportParameters("client-tp-that-must-not-bind-1rtt-resumption");
    try server.queueQuicNewSessionTicket(600);

    var outbound = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer outbound.deinit(std.testing.allocator);
    const frame = try handshake.parseOne(outbound.payload);
    var msg = try messages.NewSessionTicketMsg.decode(std.testing.allocator, frame.body);
    defer msg.deinit(std.testing.allocator);
    try std.testing.expect(findExtensionData(msg.extensions, ext_early_data) == null);

    var opened = try manager.unprotect(std.testing.allocator, Hooks.now(), msg.ticket, resumption_ticket_protection_aad);
    defer opened.deinit(std.testing.allocator);
    const decoded = try decodeResumptionTicketPayload(opened.plaintext, msg.ticket);
    try std.testing.expect(decoded.quic_transport_parameters == null);
    try std.testing.expect(!decoded.quic_0rtt_allowed);
}

test "quic server new_session_ticket rejects wrong role state and missing key manager" {
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "client-tp",
    });
    defer client.deinit();
    try std.testing.expectError(error.IllegalTransition, client.queueQuicNewSessionTicket(600));

    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "server-tp",
    });
    defer server.deinit();
    try std.testing.expectError(error.IllegalTransition, server.queueQuicNewSessionTicket(600));
    server.machine.state = .connected;
    server.resumption_master_secret = .{ .sha256 = [_]u8{0x11} ** 32 };
    try std.testing.expectError(error.InvalidResumptionTicket, server.queueQuicNewSessionTicket(600));
}

test "quic client rejects new_session_ticket before connected without retaining ticket" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = &.{0},
    });
    defer engine.deinit();

    const rec = newSessionTicketRecordWithEarlyData(std.math.maxInt(u32));
    try std.testing.expectError(error.IllegalTransition, engine.ingestQuicHandshake(.application, rec[5..]));
    try std.testing.expect(engine.popNewSessionTicket() == null);
}

test "quic client rejects new_session_ticket early_data value other than u32 max" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = &.{0},
    });
    defer engine.deinit();
    engine.machine.state = .connected;

    const rec = newSessionTicketRecordWithEarlyData(1024);
    try std.testing.expectError(error.InvalidEarlyDataExtension, engine.ingestQuicHandshake(.application, rec[5..]));
    try std.testing.expect(engine.popNewSessionTicket() == null);
}

test "quic server rejects peer new_session_ticket on application level" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = &.{0},
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();
    engine.machine.state = .connected;

    const rec = newSessionTicketRecord();
    try std.testing.expectError(error.IllegalTransition, engine.ingestQuicHandshake(.application, rec[5..]));
    try std.testing.expect(engine.popNewSessionTicket() == null);
}

test "invalid new_session_ticket body is rejected" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    try std.testing.expectError(error.InvalidNewSessionTicketMessage, engine.ingestRecord(&handshakeRecord(.new_session_ticket)));
}

// ── zigtls alert-mapping cleanup test helpers ───────────────────────────────

fn amClockFixed(comptime value: i64) NowUnixFn {
    const Clock = struct {
        fn now() i64 {
            return value;
        }
    };
    return Clock.now;
}

/// Drive a record through the real ingest wrapper and assert the fatal alert
/// description code. Comparing the numeric code keeps a test compilable on a
/// base that does not yet define an alert enum member (e.g. unknown_ca = 48).
fn amExpectFatalAlertCode(engine: *Engine, record_bytes: []const u8, expected_code: u8) !void {
    switch (engine.ingestRecordWithAlertIntent(record_bytes)) {
        .ok => return error.TestExpectedError,
        .fatal => |failure| {
            try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
            try std.testing.expectEqual(expected_code, @intFromEnum(failure.alert.description));
        },
    }
}

fn amExpectFatalAlert(engine: *Engine, record_bytes: []const u8, expected: alerts.AlertDescription) !void {
    try amExpectFatalAlertCode(engine, record_bytes, @intFromEnum(expected));
}

fn amExpectQuicFatalAlert(
    engine: *Engine,
    level: QuicEncryptionLevel,
    payload: []const u8,
    expected: alerts.AlertDescription,
) !void {
    const outcome = engine.ingestQuicHandshake(level, payload);
    if (outcome) |ingested| {
        var ingested_owned = ingested;
        releaseIngestResult(&ingested_owned);
        return error.TestExpectedError;
    } else |err| {
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(expected, alert.description);
    }
}

/// Replace one extension's data in an encoded ClientHello body, returning the
/// re-encoded body (no binder recomputation).
fn amEditClientHelloBodyExt(
    allocator: std.mem.Allocator,
    body: []const u8,
    ext_type: u16,
    new_data: []const u8,
) ![]u8 {
    var hello = try messages.ClientHello.decode(allocator, body);
    defer hello.deinit(allocator);
    var found = false;
    for (hello.extensions) |*ext| {
        if (ext.extension_type == ext_type) {
            const replacement = try allocator.dupe(u8, new_data);
            allocator.free(ext.data);
            ext.data = replacement;
            found = true;
            break;
        }
    }
    if (!found) return error.TestUnexpectedResult;
    return try hello.encode(allocator);
}

fn amClientHelloBodyWithoutExt(
    allocator: std.mem.Allocator,
    body: []const u8,
    ext_type: u16,
) ![]u8 {
    var hello = try messages.ClientHello.decode(allocator, body);
    defer hello.deinit(allocator);
    var kept: std.ArrayList(messages.Extension) = .empty;
    defer kept.deinit(allocator);
    var found = false;
    for (hello.extensions) |ext| {
        if (ext.extension_type == ext_type) {
            found = true;
            continue;
        }
        try kept.append(allocator, ext);
    }
    if (!found) return error.TestUnexpectedResult;
    // `kept` borrows extension data owned by `hello`; encode only, do not deinit.
    const borrowed = messages.ClientHello{
        .random = hello.random,
        .session_id = hello.session_id,
        .cipher_suites = hello.cipher_suites,
        .compression_methods = hello.compression_methods,
        .extensions = kept.items,
    };
    return try borrowed.encode(allocator);
}

fn amWrapHandshakeRecord(
    allocator: std.mem.Allocator,
    hs_type: state.HandshakeType,
    body: []const u8,
) ![]u8 {
    return handshakeRecordFromBody(allocator, hs_type, body);
}

fn amClientHelloRecordReplaceExt(
    allocator: std.mem.Allocator,
    record_bytes: []const u8,
    ext_type: u16,
    new_data: []const u8,
) ![]u8 {
    const body = try amEditClientHelloBodyExt(allocator, record_bytes[9..], ext_type, new_data);
    defer allocator.free(body);
    return amWrapHandshakeRecord(allocator, .client_hello, body);
}

fn amClientHelloRecordWithoutExt(
    allocator: std.mem.Allocator,
    record_bytes: []const u8,
    ext_type: u16,
) ![]u8 {
    const body = try amClientHelloBodyWithoutExt(allocator, record_bytes[9..], ext_type);
    defer allocator.free(body);
    return amWrapHandshakeRecord(allocator, .client_hello, body);
}

fn amEditServerHelloRecordExt(
    allocator: std.mem.Allocator,
    record_bytes: []const u8,
    ext_type: u16,
    new_data: []const u8,
) ![]u8 {
    var hello = try messages.ServerHello.decode(allocator, record_bytes[9..]);
    defer hello.deinit(allocator);
    var found = false;
    for (hello.extensions) |*ext| {
        if (ext.extension_type == ext_type) {
            const replacement = try allocator.dupe(u8, new_data);
            allocator.free(ext.data);
            ext.data = replacement;
            found = true;
            break;
        }
    }
    if (!found) return error.TestUnexpectedResult;
    const body = try hello.encode(allocator);
    defer allocator.free(body);
    return amWrapHandshakeRecord(allocator, .server_hello, body);
}

fn amServerHelloRecordWithoutExt(
    allocator: std.mem.Allocator,
    record_bytes: []const u8,
    ext_type: u16,
) ![]u8 {
    var hello = try messages.ServerHello.decode(allocator, record_bytes[9..]);
    defer hello.deinit(allocator);
    var kept: std.ArrayList(messages.Extension) = .empty;
    defer kept.deinit(allocator);
    var found = false;
    for (hello.extensions) |ext| {
        if (ext.extension_type == ext_type) {
            found = true;
            continue;
        }
        try kept.append(allocator, ext);
    }
    if (!found) return error.TestUnexpectedResult;
    const borrowed = messages.ServerHello{
        .random = hello.random,
        .session_id_echo = hello.session_id_echo,
        .cipher_suite = hello.cipher_suite,
        .compression_method = hello.compression_method,
        .extensions = kept.items,
    };
    const body = try borrowed.encode(allocator);
    defer allocator.free(body);
    return amWrapHandshakeRecord(allocator, .server_hello, body);
}

fn amServerHelloRecordWithSelectedPsk(
    allocator: std.mem.Allocator,
    suite: u16,
    selected_identity: u16,
) ![]u8 {
    var exts = try allocator.alloc(messages.Extension, 3);
    errdefer allocator.free(exts);

    const versions = try allocator.dupe(u8, &.{ 0x03, 0x04 });
    const key_share = try allocator.dupe(u8, &.{ 0x00, 0x1d, 0x00, 0x00 });
    var psk = try allocator.alloc(u8, 2);
    std.mem.writeInt(u16, psk[0..2], selected_identity, .big);

    exts[0] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[1] = .{ .extension_type = ext_key_share, .data = key_share };
    exts[2] = .{ .extension_type = ext_pre_shared_key, .data = psk };

    var hello = messages.ServerHello{
        .random = [_]u8{0x11} ** 32,
        .session_id_echo = try allocator.dupe(u8, ""),
        .cipher_suite = suite,
        .compression_method = 0x00,
        .extensions = exts,
    };
    defer hello.deinit(allocator);
    const body = try hello.encode(allocator);
    defer allocator.free(body);
    return amWrapHandshakeRecord(allocator, .server_hello, body);
}

fn amEncryptedExtensionsRecordWithExt(
    allocator: std.mem.Allocator,
    ext_type: u16,
    ext_data: []const u8,
) ![]u8 {
    const ext_len = 4 + ext_data.len;
    if (ext_len > std.math.maxInt(u16)) return error.LengthOverflow;
    const body = try allocator.alloc(u8, 2 + ext_len);
    defer allocator.free(body);
    std.mem.writeInt(u16, body[0..2], @intCast(ext_len), .big);
    std.mem.writeInt(u16, body[2..4], ext_type, .big);
    std.mem.writeInt(u16, body[4..6], @intCast(ext_data.len), .big);
    @memcpy(body[6..], ext_data);
    return amWrapHandshakeRecord(allocator, .encrypted_extensions, body);
}

fn amCertificateRecordFromDers(allocator: std.mem.Allocator, ders: []const []const u8) ![]u8 {
    var entries_len: usize = 0;
    for (ders) |der| entries_len += 3 + der.len + 2;
    const body_len = 1 + 3 + entries_len;
    const body = try allocator.alloc(u8, body_len);
    defer allocator.free(body);
    var i: usize = 0;
    body[i] = 0x00;
    i += 1;
    const list_len = handshake.writeU24(@intCast(entries_len));
    @memcpy(body[i..][0..3], &list_len);
    i += 3;
    for (ders) |der| {
        const cert_len = handshake.writeU24(@intCast(der.len));
        @memcpy(body[i..][0..3], &cert_len);
        i += 3;
        @memcpy(body[i..][0..der.len], der);
        i += der.len;
        body[i] = 0x00;
        body[i + 1] = 0x00;
        i += 2;
    }
    return amWrapHandshakeRecord(allocator, .certificate, body);
}

const AmPemChain = struct {
    ders: [][]u8,

    fn deinit(self: *AmPemChain, allocator: std.mem.Allocator) void {
        for (self.ders) |der| allocator.free(der);
        allocator.free(self.ders);
        self.* = undefined;
    }
};

fn amLoadPemCertChain(allocator: std.mem.Allocator, path: []const u8) !AmPemChain {
    const pem = try std.Io.Dir.cwd().readFileAlloc(std.testing.io, path, allocator, .limited(64 * 1024));
    defer allocator.free(pem);
    var out: std.ArrayList([]u8) = .empty;
    errdefer {
        for (out.items) |der| allocator.free(der);
        out.deinit(allocator);
    }
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, pem, cursor, begin_marker)) |begin_pos| {
        const body_start = begin_pos + begin_marker.len;
        const end_pos = std.mem.indexOfPos(u8, pem, body_start, end_marker) orelse return error.TestUnexpectedResult;
        const decoder = std.base64.standard.decoderWithIgnore(" \r\n\t");
        const upper = decoder.calcSizeUpperBound(end_pos - body_start);
        var tmp = try allocator.alloc(u8, upper);
        defer allocator.free(tmp);
        const n = decoder.decode(tmp, pem[body_start..end_pos]) catch return error.TestUnexpectedResult;
        const der = try allocator.dupe(u8, tmp[0..n]);
        errdefer allocator.free(der);
        try out.append(allocator, der);
        cursor = end_pos + end_marker.len;
    }
    if (out.items.len == 0) return error.TestUnexpectedResult;
    return .{ .ders = try out.toOwnedSlice(allocator) };
}

/// Rewrite one extension of a ClientHello that carries a resumption
/// pre_shared_key offer, then recompute its binder with `ticket`.
fn amRewrittenPskClientHelloBody(
    allocator: std.mem.Allocator,
    body: []const u8,
    ticket: ResumptionTicket,
    ext_type: u16,
    new_data: []const u8,
) ![]u8 {
    const edited = try amEditClientHelloBodyExt(allocator, body, ext_type, new_data);
    defer allocator.free(edited);
    const out = try allocator.dupe(u8, edited);
    errdefer allocator.free(out);
    const info = try clientHelloFirstPskBinderInfo(out);
    const binder = try computePskBinder(.tls_aes_128_gcm_sha256, ticket.resumption_secret, out, info.truncated_transcript_end);
    switch (binder) {
        .sha256 => |bytes| @memcpy(out[info.binder_offset..][0..bytes.len], &bytes),
        .sha384 => unreachable,
    }
    return out;
}

const AmPskExtRange = struct {
    start: usize,
    end: usize,
};

fn amClientHelloPskExtRange(body: []const u8) !AmPskExtRange {
    var i: usize = 2 + 32;
    if (i >= body.len) return error.TestUnexpectedResult;
    const sid_len = @as(usize, body[i]);
    i += 1;
    if (i + sid_len + 2 > body.len) return error.TestUnexpectedResult;
    i += sid_len;
    const suites_len = readU16(body[i..][0..2]);
    i += 2;
    if (i + suites_len + 1 > body.len) return error.TestUnexpectedResult;
    i += suites_len;
    const comp_len = @as(usize, body[i]);
    i += 1;
    if (i + comp_len + 2 > body.len) return error.TestUnexpectedResult;
    i += comp_len;
    const exts_len = readU16(body[i..][0..2]);
    i += 2;
    const exts_end = i + exts_len;
    if (exts_end > body.len) return error.TestUnexpectedResult;
    while (i + 4 <= exts_end) {
        const ext_type = readU16(body[i..][0..2]);
        const ext_len = readU16(body[i + 2 ..][0..2]);
        i += 4;
        if (i + ext_len > exts_end) return error.TestUnexpectedResult;
        if (ext_type == ext_pre_shared_key) return .{ .start = i, .end = i + ext_len };
        i += ext_len;
    }
    return error.TestUnexpectedResult;
}

/// Build a ClientHello body whose pre_shared_key offer carries two identities:
/// the server's ticket and an unknown identity. `ticket_first` places the
/// valid ticket at identity 0 (unknown second); otherwise the unknown identity
/// is first and the ticket second. The ticket's binder is computed correctly
/// over the two-identity transcript; the other binder stays zeroed.
fn amTwoIdentityPskBody(
    allocator: std.mem.Allocator,
    ticket: ResumptionTicket,
    now_unix: NowUnixFn,
    options: QuicClientHelloOptions,
    ticket_first: bool,
) ![]u8 {
    const single_body = try buildPskDeclineClientHello(ticket, now_unix, options, false);
    defer allocator.free(single_body);
    const info = try clientHelloFirstPskBinderInfo(single_body);
    const digest_len = keyschedule.digestLen(.tls_aes_128_gcm_sha256);
    const unknown_id = "unknown-ticket-0";
    const identities_len = (2 + unknown_id.len + 4) + (2 + ticket.ticket.len + 4);
    const binders_len = 2 * (1 + digest_len);
    const psk = try allocator.alloc(u8, 2 + identities_len + 2 + binders_len);
    defer allocator.free(psk);

    var i: usize = 0;
    std.mem.writeInt(u16, psk[i..][0..2], @intCast(identities_len), .big);
    i += 2;
    const valid_slot: usize = if (ticket_first) 0 else 1;
    var slot: usize = 0;
    while (slot < 2) : (slot += 1) {
        if (slot == valid_slot) {
            std.mem.writeInt(u16, psk[i..][0..2], @intCast(ticket.ticket.len), .big);
            i += 2;
            @memcpy(psk[i..][0..ticket.ticket.len], ticket.ticket);
            i += ticket.ticket.len;
            std.mem.writeInt(u32, psk[i..][0..4], info.obfuscated_ticket_age, .big);
            i += 4;
        } else {
            std.mem.writeInt(u16, psk[i..][0..2], @intCast(unknown_id.len), .big);
            i += 2;
            @memcpy(psk[i..][0..unknown_id.len], unknown_id);
            i += unknown_id.len;
            std.mem.writeInt(u32, psk[i..][0..4], 0, .big);
            i += 4;
        }
    }
    std.mem.writeInt(u16, psk[i..][0..2], @intCast(binders_len), .big);
    i += 2;
    var valid_binder_in_psk: usize = 0;
    slot = 0;
    while (slot < 2) : (slot += 1) {
        psk[i] = @intCast(digest_len);
        i += 1;
        if (slot == valid_slot) valid_binder_in_psk = i;
        @memset(psk[i..][0..digest_len], 0);
        i += digest_len;
    }
    std.debug.assert(i == psk.len);

    const body = try amEditClientHelloBodyExt(allocator, single_body, ext_pre_shared_key, psk);
    errdefer allocator.free(body);
    const range = try amClientHelloPskExtRange(body);
    const identities_end = range.start + 2 + identities_len;
    const binder_offset = range.start + valid_binder_in_psk;
    const binder = try computePskBinder(.tls_aes_128_gcm_sha256, ticket.resumption_secret, body, identities_end);
    switch (binder) {
        .sha256 => |bytes| @memcpy(body[binder_offset..][0..bytes.len], &bytes),
        .sha384 => unreachable,
    }
    return body;
}

/// Build a ClientHello body whose pre_shared_key offer carries two identities:
/// an unknown first identity and the server's ticket second, with the second
/// identity's binder computed correctly over the two-identity transcript.
fn amMultiIdentityPskBody(
    allocator: std.mem.Allocator,
    ticket: ResumptionTicket,
    now_unix: NowUnixFn,
    options: QuicClientHelloOptions,
) ![]u8 {
    return amTwoIdentityPskBody(allocator, ticket, now_unix, options, false);
}

fn amExpectPskResumed(server: *Engine, expected_identity: u16) !void {
    try std.testing.expect(server.resumed);
    try std.testing.expect(server.selected_resumption_psk != null);
    try std.testing.expectEqual(@as(?u16, expected_identity), server.selected_resumption_identity);
    var sh_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer sh_q.deinit(std.testing.allocator);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.server_hello)), sh_q.payload[0]);
    const frame = try handshake.parseOne(sh_q.payload);
    var sh = try messages.ServerHello.decode(std.testing.allocator, frame.body);
    defer sh.deinit(std.testing.allocator);
    const psk = findExtensionData(sh.extensions, ext_pre_shared_key) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 2), psk.len);
    const selected = readU16(psk[0..2]);
    try std.testing.expectEqual(@as(usize, expected_identity), selected);
}

fn amPskResumeServer(ticket: ResumptionTicket, now_unix: NowUnixFn) Engine {
    return Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = now_unix,
        },
    });
}

// ── Alert-mapping cleanup (D1-D17): wire-alert and behavior pins ───────────

test "alert-map D1: psk offer without psk_key_exchange_modes sends missing_extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithPskWithoutModes();
    try amExpectFatalAlert(&engine, &rec, .missing_extension);
}

test "alert-map D2: psk_ke-only PSK offer declines and completes a full handshake" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    const single = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(single);
    const body = try amRewrittenPskClientHelloBody(alloc, single, ticket, ext_psk_key_exchange_modes, &.{ 0x01, 0x00 });
    defer alloc.free(body);
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, null);
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
}

test "alert-map D2: bad binder aborts decrypt_error even without psk_dhe_ke" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    const single = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(single);
    const body = try amRewrittenPskClientHelloBody(alloc, single, ticket, ext_psk_key_exchange_modes, &.{ 0x01, 0x00 });
    defer alloc.free(body);
    const info = try clientHelloFirstPskBinderInfo(body);
    body[info.binder_offset] ^= 0x80;
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var server = expectDeclinePskServer(ticket, .{
        .enforce_certificate_verify = false,
        .now_unix = pskDeclineServerNow,
    }, null);
    defer server.deinit();
    try amExpectFatalAlert(&server, ch_rec, .decrypt_error);
    try std.testing.expect(!server.resumed);
    try std.testing.expect(server.selected_resumption_psk == null);
}

test "alert-map D3: corrupted protected application_data sends bad_record_mac" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestValidFinishedForPeer(&engine);
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);

    const rec = appDataRecord("hello");
    try amExpectFatalAlert(&engine, &rec, .bad_record_mac);
}

test "alert-map D4: wrong-length Finished sends decrypt_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());

    const rec = handshakeRecord(.finished);
    try amExpectFatalAlert(&engine, &rec, .decrypt_error);
}

test "alert-map D4: Finished MAC mismatch sends decrypt_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();
    try ingestValidClientHelloForServer(&engine);

    const rec = finishedRecord();
    try amExpectFatalAlert(&engine, &rec, .decrypt_error);
}

test "alert-map D5: malformed CertificateVerify stays decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestRecordForTest(&engine, &certificateRecord());

    const rec = handshakeRecord(.certificate_verify);
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D5: CertificateVerify signature failure sends decrypt_error" {
    const alloc = std.testing.allocator;
    const expected_key = try testEd25519KeyPair(0x81);
    const wrong_key = try testEd25519KeyPair(0x82);
    const expected_pub = expected_key.public_key.toBytes();
    const expected_spki = rpk.encodeEd25519SubjectPublicKeyInfo(expected_pub);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};

    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_raw_public_key = expected_pub },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    const ee = try encryptedExtensionsRecordWithCertificateTypeSelections(alloc, &raw_selection, null);
    defer alloc.free(ee);
    try ingestRecordForTest(&engine, ee);
    const cert = try certificateRecordFromDer(alloc, &expected_spki);
    defer alloc.free(cert);
    try ingestRecordForTest(&engine, cert);
    const cv = try signedCertificateVerifyRecordForPeer(alloc, &engine, wrong_key);
    defer alloc.free(cv);
    try amExpectFatalAlert(&engine, cv, .decrypt_error);
}

test "alert-map D6: no common signature scheme sends handshake_failure" {
    const alloc = std.testing.allocator;
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();
    const ch = try clientHelloRecordWithX25519PublicAndSignatureAlgorithms(alloc, client_kp.public_key, &.{0x0403});
    defer alloc.free(ch);
    try amExpectFatalAlert(&engine, ch, .handshake_failure);
}

test "alert-map D6: certificate key vs CertificateVerify scheme mismatch sends decrypt_error" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/leaf-ok.pem");
    defer chain.deinit(alloc);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const cert = try amCertificateRecordFromDers(alloc, chain.ders[0..1]);
    defer alloc.free(cert);
    try ingestRecordForTest(&engine, cert);
    const sig = [_]u8{0x00} ** 64;
    const cv = try certificateVerifyRecordFromSignature(alloc, 0x0807, &sig);
    defer alloc.free(cv);
    try amExpectFatalAlert(&engine, cv, .decrypt_error);
}

test "alert-map D6: unsupported CertificateVerify scheme stays illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    try ingestRecordForTest(&engine, &certificateRecord());

    const rec = certificateVerifyRecordWithAlgorithm(0xeeee);
    try amExpectFatalAlert(&engine, &rec, .illegal_parameter);
}

test "alert-map D7: malformed psk_key_exchange_modes sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithInvalidPskModesLength();
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D7: unknown psk_key_exchange_mode value is tolerated and the PSK resumes" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    const single = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(single);
    const body = try amRewrittenPskClientHelloBody(alloc, single, ticket, ext_psk_key_exchange_modes, &.{ 0x02, 0x01, 0x07 });
    defer alloc.free(body);
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var server = amPskResumeServer(ticket, pskDeclineServerNow);
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);
    try amExpectPskResumed(&server, 0);
}

test "alert-map D8: client ServerHello cipher suite mismatch sends handshake_failure" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_chacha20_poly1305_sha256,
    });
    defer engine.deinit();
    const rec = serverHelloRecordWithCipherSuite(0x1301);
    try amExpectFatalAlert(&engine, &rec, .handshake_failure);
}

test "alert-map D8: server ClientHello without configured suite sends handshake_failure" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_chacha20_poly1305_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecord();
    try amExpectFatalAlert(&engine, &rec, .handshake_failure);
}

test "alert-map D9: ServerHello unsupported supported_version sends protocol_version" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = serverHelloRecordWithBadSupportedVersion();
    try amExpectFatalAlert(&engine, &rec, .protocol_version);
}

test "alert-map D9: malformed ServerHello supported_versions encoding sends decode_error" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = serverHelloRecord();
    const rec = try amEditServerHelloRecordExt(alloc, &base, ext_supported_versions, &.{0x03});
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .decode_error);
}

test "alert-map D9: malformed ClientHello supported_versions encoding sends decode_error" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = clientHelloRecord();
    const rec = try amClientHelloRecordReplaceExt(alloc, &base, ext_supported_versions, &.{ 0x01, 0x03 });
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .decode_error);
}

test "alert-map D9: ClientHello without TLS1.3 supported version sends protocol_version" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithoutTls13SupportedVersion();
    try amExpectFatalAlert(&engine, &rec, .protocol_version);
}

test "alert-map D9: HelloRetryRequest bad supported version stays illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = hrrServerHelloRecordWithBadSupportedVersion();
    try amExpectFatalAlert(&engine, &rec, .illegal_parameter);
}

test "alert-map D9: malformed HelloRetryRequest supported_versions encoding sends decode_error" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = hrrServerHelloRecord();
    const rec = try amEditServerHelloRecordExt(alloc, &base, ext_supported_versions, &.{0x03});
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .decode_error);
}

test "alert-map D9: HelloRetryRequest missing supported_versions sends illegal_parameter" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = hrrServerHelloRecord();
    const rec = try amServerHelloRecordWithoutExt(alloc, &base, ext_supported_versions);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .illegal_parameter);
}

test "alert-map D10: ServerHello unexpected extension sends unsupported_extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = serverHelloRecordWithUnexpectedExtension();
    try amExpectFatalAlert(&engine, &rec, .unsupported_extension);
}

test "alert-map D11: HelloRetryRequest unexpected extension sends unsupported_extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = hrrServerHelloRecordWithUnexpectedExtension();
    try amExpectFatalAlert(&engine, &rec, .unsupported_extension);
}

test "alert-map D12: ClientHello missing supported_versions sends protocol_version" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = clientHelloRecord();
    const rec = try amClientHelloRecordWithoutExt(alloc, &base, ext_supported_versions);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .protocol_version);
}

test "alert-map D12: ClientHello missing key_share sends handshake_failure" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = clientHelloRecord();
    const rec = try amClientHelloRecordWithoutExt(alloc, &base, ext_key_share);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .handshake_failure);
}

test "alert-map D12: ClientHello missing supported_groups sends handshake_failure" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = clientHelloRecord();
    const rec = try amClientHelloRecordWithoutExt(alloc, &base, ext_supported_groups);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .handshake_failure);
}

test "alert-map D12: ClientHello missing signature_algorithms sends handshake_failure" {
    const alloc = std.testing.allocator;
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();
    const base = try clientHelloRecordWithX25519Public(alloc, client_kp.public_key);
    defer alloc.free(base);
    const rec = try amClientHelloRecordWithoutExt(alloc, base, ext_signature_algorithms);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .handshake_failure);
}

test "alert-map D12: ClientHello missing certificate_type offer for RPK server sends handshake_failure" {
    const alloc = std.testing.allocator;
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const rpk_creds = ServerCredentials{
        .certificate_type = .raw_public_key,
        .cert_chain_der = &test_server_cert_chain,
        .signature_scheme = 0x0807,
        .sign_certificate_verify = testSignCertificateVerify,
    };
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = rpk_creds,
    });
    defer engine.deinit();
    const rec = try clientHelloRecordWithX25519Public(alloc, client_kp.public_key);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .handshake_failure);
}

test "alert-map D12: ServerHello missing key_share stays missing_extension" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = serverHelloRecordWithoutKeyShare();
    try amExpectFatalAlert(&engine, &rec, .missing_extension);
}

test "alert-map D12: ServerHello missing supported_versions sends protocol_version" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    var base = serverHelloRecord();
    const rec = try amServerHelloRecordWithoutExt(alloc, &base, ext_supported_versions);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .protocol_version);
}

test "alert-map D12: HelloRetryRequest missing key_share sends illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = hrrServerHelloRecordWithoutKeyShare();
    try amExpectFatalAlert(&engine, &rec, .illegal_parameter);
}

test "alert-map D13: malformed ClientHello ALPN payload sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithInvalidAlpnPayload();
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D13: server ALPN selection with no common protocol sends no_application_protocol" {
    const alloc = std.testing.allocator;
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .server_alpn_preferences = &.{"h3"},
    });
    defer engine.deinit();
    const rec = try clientHelloRecordWithX25519Public(alloc, client_kp.public_key);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .no_application_protocol);
}

test "alert-map D13: QUIC client EncryptedExtensions without ALPN sends no_application_protocol" {
    const alloc = std.testing.allocator;
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08srvquic!";
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer engine.deinit();
    try engine.beginQuicClientHandshake(.{ .server_name = "api.example.com", .alpn_protocol = "h3" });
    var queued = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    queued.deinit(alloc);
    try ingestValidServerHelloForClient(&engine);
    const ee = try encryptedExtensionsRecordWithQuicTransportParameters(alloc, peer_tp);
    defer alloc.free(ee);
    const parsed = try record.parseRecord(ee);
    try amExpectQuicFatalAlert(&engine, .handshake, parsed.payload, .no_application_protocol);
}

test "alert-map D13: client EncryptedExtensions selected unoffered ALPN stays illegal_parameter" {
    const alloc = std.testing.allocator;
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08srvquic!";
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer engine.deinit();
    try engine.beginQuicClientHandshake(.{ .server_name = "api.example.com", .alpn_protocol = "h3" });
    var queued = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    queued.deinit(alloc);
    try ingestValidServerHelloForClient(&engine);
    const ee = try encryptedExtensionsRecordWithAlpnAndQuicTransportParameters(alloc, "h2", peer_tp);
    defer alloc.free(ee);
    const parsed = try record.parseRecord(ee);
    try amExpectQuicFatalAlert(&engine, .handshake, parsed.payload, .illegal_parameter);
}

test "alert-map D13: malformed ClientHello server_name payload sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithEmptyServerName();
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D13: malformed HelloRetryRequest cookie payload sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = hrrServerHelloRecordWithInvalidCookiePayload();
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D13: malformed supported_groups payload sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithInvalidSupportedGroupsPayload();
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D13: malformed signature_algorithms payload sends decode_error" {
    const alloc = std.testing.allocator;
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();
    const base = try clientHelloRecordWithX25519Public(alloc, client_kp.public_key);
    defer alloc.free(base);
    const rec = try amClientHelloRecordReplaceExt(alloc, base, ext_signature_algorithms, &.{ 0x00, 0x01, 0x08 });
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .decode_error);
}

test "alert-map D13: CertificateRequest missing signature_algorithms sends handshake_failure" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    // Empty request_context, one unrelated extension (0x002b, len 0).
    const cr_body = [_]u8{ 0x00, 0x00, 0x04, 0x00, 0x2b, 0x00, 0x00 };
    const rec = try handshakeRecordFromBody(alloc, .certificate_request, &cr_body);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .handshake_failure);
}

test "alert-map D13: malformed key_share payload sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithInvalidKeySharePayload();
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D13: key_share group outside supported_groups stays illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithKeyShareGroupOutsideSupportedGroups();
    try amExpectFatalAlert(&engine, &rec, .illegal_parameter);
}

test "alert-map D13: ClientHello key_share group 0 sends illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = clientHelloRecordWithZeroGroupKeyShare();
    try amExpectFatalAlert(&engine, &rec, .illegal_parameter);
}

test "alert-map D13: ServerHello key_share group 0 sends illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = serverHelloRecordWithZeroGroupKeyShare();
    try amExpectFatalAlert(&engine, &rec, .illegal_parameter);
}

test "alert-map D13: HelloRetryRequest key_share group 0 sends illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const hrr = hrrServerHelloRecordWithZeroGroupKeyShare();
    try amExpectFatalAlert(&engine, &hrr, .illegal_parameter);
}

test "alert-map D13: malformed EncryptedExtensions early_data sends decode_error" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    const rec = try amEncryptedExtensionsRecordWithExt(alloc, ext_early_data, &.{0x01});
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .decode_error);
}

test "alert-map D13: EncryptedExtensions early_data ack without offer stays illegal_parameter" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    const rec = try amEncryptedExtensionsRecordWithExt(alloc, ext_early_data, &.{});
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .illegal_parameter);
}

test "alert-map D13: malformed ServerHello pre_shared_key payload sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = serverHelloRecordWithInvalidPreSharedKeyPayload();
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D13: ServerHello selected_identity != 0 stays illegal_parameter" {
    const alloc = std.testing.allocator;
    const ticket = zcertResumptionTicket([_]u8{0x3a} ** 32, [_]u8{0x3b} ** 32);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .resumption_ticket = ticket,
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer engine.deinit();
    engine.offered_resumption = true;
    const rec = try amServerHelloRecordWithSelectedPsk(alloc, 0x1301, 1);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .illegal_parameter);
}

test "alert-map D13: ServerHello unoffered PSK selection stays illegal_parameter" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer engine.deinit();
    engine.offered_resumption = false;
    const rec = try amServerHelloRecordWithSelectedPsk(alloc, 0x1301, 0);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .illegal_parameter);
}

test "alert-map D14: multi-identity PSK offer selects the second identity and resumes" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    const body = try amMultiIdentityPskBody(alloc, ticket, pskDeclineClientNow, opts);
    defer alloc.free(body);
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var server = amPskResumeServer(ticket, pskDeclineServerNow);
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);
    try amExpectPskResumed(&server, 1);
}

test "alert-map D15: malformed leaf certificate sends bad_certificate" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_server_name = "example.com" },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = certificateRecord();
    try amExpectFatalAlert(&engine, &rec, .bad_certificate);
}

test "alert-map D15: hostname mismatch sends bad_certificate" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/leaf-ok.pem");
    defer chain.deinit(alloc);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "wrong.example",
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, chain.ders[0..1]);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .bad_certificate);
}

test "alert-map D15: expired chain leaf sends certificate_expired" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/chain-expired.pem");
    defer chain.deinit(alloc);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .now_unix = amClockFixed(1578000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, chain.ders);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .certificate_expired);
}

test "alert-map D15: not-yet-valid chain leaf sends certificate_expired" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/chain-ok.pem");
    defer chain.deinit(alloc);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .now_unix = amClockFixed(1780000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, chain.ders);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .certificate_expired);
}

test "alert-map D15: chain issuer mismatch sends unknown_ca" {
    const alloc = std.testing.allocator;
    // chain-broken-sig.pem is an UNKNOWN-ISSUER fixture, despite its name: its
    // leaf is issued by CN=iroh-matrix-other-ca while the presented CA is
    // CN=iroh-matrix-ca (openssl verification against other-ca.pem succeeds).
    // The invalid-signature case is the next test's last-byte mutation of
    // chain-ok.pem.
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/chain-broken-sig.pem");
    defer chain.deinit(alloc);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, chain.ders);
    defer alloc.free(rec);
    // unknown_ca = 48 (numeric on a base without the enum member).
    try amExpectFatalAlertCode(&engine, rec, 48);
}

test "alert-map D15: chain signature invalid sends decrypt_error" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/chain-ok.pem");
    defer chain.deinit(alloc);
    var leaf = try alloc.dupe(u8, chain.ders[0]);
    defer alloc.free(leaf);
    leaf[leaf.len - 1] ^= 0x01;
    const ders = [_][]const u8{ leaf, chain.ders[1] };
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, &ders);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .decrypt_error);
}

test "alert-map D15: chain not anchored in trust store sends unknown_ca" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/leaf-ok.pem");
    defer chain.deinit(alloc);
    const trust_abs = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, "relay-testdata/x509-matrix/other-ca.pem", alloc);
    defer alloc.free(trust_abs);
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(alloc);
    try store.loadPemFileAbsolute(alloc, trust_abs);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .trust_store = &store,
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, chain.ders[0..1]);
    defer alloc.free(rec);
    try amExpectFatalAlertCode(&engine, rec, 48);
}

test "alert-map D15: stapled OCSP revoked sends certificate_revoked" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/leaf-ok.pem");
    defer chain.deinit(alloc);
    // X.509 FR1 (A-B2/B-5): an OCSP-only policy with no anchor and no server
    // name was a production bypass. Anchor the chain at the matrix CA and name
    // the peer so the OCSP alert mapping is what is exercised here.
    const trust_abs = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, "relay-testdata/x509-matrix/ca.pem", alloc);
    defer alloc.free(trust_abs);
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(alloc);
    try store.loadPemFileAbsolute(alloc, trust_abs);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .trust_store = &store,
            .enforce_ocsp = true,
            .stapled_ocsp = .{
                .status = .revoked,
                .produced_at = 1789999900,
                .this_update = 1789999900,
                .next_update = 1790003600,
            },
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, chain.ders[0..1]);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .certificate_revoked);
}

test "alert-map D15: required OCSP response missing sends bad_certificate_status_response" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/leaf-ok.pem");
    defer chain.deinit(alloc);
    // X.509 FR1 (A-B2/B-5): an OCSP-only policy with no anchor and no server
    // name was a production bypass. Anchor the chain at the matrix CA and name
    // the peer so the OCSP alert mapping is what is exercised here.
    const trust_abs = try std.Io.Dir.cwd().realPathFileAlloc(std.testing.io, "relay-testdata/x509-matrix/ca.pem", alloc);
    defer alloc.free(trust_abs);
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(alloc);
    try store.loadPemFileAbsolute(alloc, trust_abs);
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .trust_store = &store,
            .enforce_ocsp = true,
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, chain.ders[0..1]);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .bad_certificate_status_response);
}

test "alert-map D15: unclassified peer certificate failure sends certificate_unknown" {
    const alloc = std.testing.allocator;
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/leaf-ok.pem");
    defer chain.deinit(alloc);
    var entries: [max_peer_chain_depth + 1][]const u8 = undefined;
    for (&entries) |*entry| entry.* = chain.ders[0];
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{
            .expected_server_name = "localhost",
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    try ingestRecordForTest(&engine, &encryptedExtensionsRecord());
    const rec = try amCertificateRecordFromDers(alloc, &entries);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .certificate_unknown);
}

test "alert-map D16: alert record with unknown level sends illegal_parameter" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = [_]u8{ @intFromEnum(record.ContentType.alert), 0x03, 0x03, 0x00, 0x02, 0x07, @intFromEnum(alerts.AlertDescription.close_notify) };
    try amExpectFatalAlert(&engine, &rec, .illegal_parameter);
}

test "alert-map D17: record content type 0 sends decode_error" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = [_]u8{ 0x00, 0x03, 0x03, 0x00, 0x00 };
    try amExpectFatalAlert(&engine, &rec, .decode_error);
}

test "alert-map D17: non-ignorable change_cipher_spec stays unexpected_message" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const rec = [_]u8{ @intFromEnum(record.ContentType.change_cipher_spec), 0x03, 0x03, 0x00, 0x01, 0x02 };
    try amExpectFatalAlert(&engine, &rec, .unexpected_message);
}

test "alert-map PSK: zero-length identity in pre_shared_key sends decode_error" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    const single = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(single);
    // identities_len=6: one identity with id_len=0 + 4-byte age; binders_len=2:
    // one non-empty 1-byte binder.
    const psk_payload = [_]u8{
        0x00, 0x06,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x00,
        0x00, 0x02,
        0x01, 0xaa,
    };
    const body = try amEditClientHelloBodyExt(alloc, single, ext_pre_shared_key, &psk_payload);
    defer alloc.free(body);
    const rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(rec);
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    try amExpectFatalAlert(&engine, rec, .decode_error);
}

test "declined SHA-384 PSK handshake derives the zero-PSK full-handshake early and traffic secrets" {
    const alloc = std.testing.allocator;
    const ticket = ResumptionTicket{
        .suite = .tls_aes_256_gcm_sha384,
        .ticket_lifetime = 600,
        .ticket_age_add = 0x01020304,
        .ticket_nonce = "nonce-decline-384",
        .ticket = "ticket-decline-384",
        .resumption_secret = .{ .sha384 = [_]u8{0x2c} ** 48 },
        .received_at_unix = psk_decline_ticket_received_at,
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
        .peer_raw_public_key = [_]u8{0x7a} ** 32,
        .quic_transport_parameters = "\x01\x00",
        .quic_0rtt_allowed = true,
    };
    // Build a ClientHello with a psk_ke-only PSK offer so the server
    // declines the PSK and runs a full SHA-384 handshake.
    var client_engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_256_gcm_sha384,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .resumption_ticket = ticket,
        .early_data = .{ .enabled = true },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineClientNow,
        },
    });
    defer client_engine.deinit();
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const body_orig = try client_engine.buildClientHelloBody(.{
        .server_name = "api.example.com",
        .alpn_protocol = "h3",
    }, named_group_x25519, &client_kp.public_key);
    defer alloc.free(body_orig);
    const body = try amEditClientHelloBodyExt(alloc, body_orig, ext_psk_key_exchange_modes, &.{ 0x01, 0x00 });
    defer alloc.free(body);
    // Recompute the SHA-384 binder over the edited ClientHello.
    const info = try clientHelloFirstPskBinderInfo(body);
    const binder = try computePskBinder(.tls_aes_256_gcm_sha384, ticket.resumption_secret, body, info.truncated_transcript_end);
    switch (binder) {
        .sha256 => return error.TestUnexpectedResult,
        .sha384 => |bytes| @memcpy(body[info.binder_offset..][0..bytes.len], &bytes),
    }
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_256_gcm_sha384,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);
    if (server.outbound_quic_handshakes.items.len == 0) return error.TestUnexpectedResult;
    const sh_rec = try alloc.dupe(u8, server.outbound_quic_handshakes.items[0].payload);
    defer alloc.free(sh_rec);
    try expectDeclinedPskFullHandshake(&server, "h3", false);
    try std.testing.expect(server.selected_resumption_psk == null);

    const zeros = [_]u8{0} ** 48;
    const zero_psk_early = keyschedule.extract(.tls_aes_256_gcm_sha384, &zeros, &zeros);
    const offered_psk = switch (ticket.resumption_secret) {
        .sha256 => unreachable,
        .sha384 => |bytes| bytes,
    };
    const offered_psk_early = keyschedule.extract(.tls_aes_256_gcm_sha384, &zeros, &offered_psk);
    try std.testing.expect(!std.mem.eql(u8, &zero_psk_early, &offered_psk_early));

    switch (server.early_secret orelse return error.TestUnexpectedResult) {
        .sha256 => return error.TestUnexpectedResult,
        .sha384 => |secret| {
            try std.testing.expectEqualSlices(u8, &zero_psk_early, &secret);
            try std.testing.expect(!std.mem.eql(u8, &offered_psk_early, &secret));
        },
    }

    var transcript = Transcript.init(.tls_aes_256_gcm_sha384);
    transcript.update(ch_rec[5..]);
    transcript.update(sh_rec);
    var digest: [48]u8 = undefined;
    switch (transcript) {
        .sha256 => unreachable,
        .sha384 => |hasher| {
            var h = hasher;
            h.final(&digest);
        },
    }
    const empty_digest = Engine.emptyTranscriptHashSha384();
    const derived = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, zero_psk_early, "derived", &empty_digest);
    const ikm = server.key_exchange_secret orelse return error.TestUnexpectedResult;
    const hs_base = keyschedule.extract(.tls_aes_256_gcm_sha384, &derived, &ikm);
    const client_hs = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, hs_base, "c hs traffic", &digest);
    const server_hs = keyschedule.deriveSecret(.tls_aes_256_gcm_sha384, hs_base, "s hs traffic", &digest);
    switch (server.handshake_read_secret orelse return error.TestUnexpectedResult) {
        .sha256 => return error.TestUnexpectedResult,
        .sha384 => |secret| try std.testing.expectEqualSlices(u8, &client_hs, &secret),
    }
    switch (server.handshake_write_secret orelse return error.TestUnexpectedResult) {
        .sha256 => return error.TestUnexpectedResult,
        .sha384 => |secret| try std.testing.expectEqualSlices(u8, &server_hs, &secret),
    }
}

test "alert-map FR1: non-first PSK identity resumes without accepting 0-RTT" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    // Two-identity offer: unknown identity 0, valid server ticket identity 1.
    const body = try amTwoIdentityPskBody(alloc, ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(body);
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var replay = try early_data.ReplayFilter.init(alloc, 4096);
    defer replay.deinit();
    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .early_data = .{ .enabled = true, .replay_filter = &replay },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);

    // The verified PSK resumption stays selected at identity 1...
    try amExpectPskResumed(&server, 1);
    // ...but RFC 8446 §4.2.10 permits 0-RTT only with the FIRST offered PSK
    // identity: a later selected index must not accept early data, strike the
    // replay filter for its ticket, derive an early read secret, or send an
    // early_data acknowledgement in EncryptedExtensions.
    try std.testing.expect(!server.earlyDataAccepted());
    try std.testing.expect(server.snapshotQuicSecrets().zero_rtt_read == null);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
    var ee_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ee_q.deinit(alloc);
    try std.testing.expectEqual(@as(QuicEncryptionLevel, .handshake), ee_q.level);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.encrypted_extensions)), ee_q.payload[0]);
    var ee = try messages.EncryptedExtensions.decode(alloc, ee_q.payload[4..]);
    defer ee.deinit(alloc);
    try std.testing.expect(findExtensionData(ee.extensions, ext_early_data) == null);
}

test "alert-map FR1: first-identity PSK offer still accepts 0-RTT" {
    const alloc = std.testing.allocator;
    const ticket = pskDeclineTestTicket();
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    // Two-identity offer: valid server ticket identity 0, unknown identity 1.
    const body = try amTwoIdentityPskBody(alloc, ticket, pskDeclineClientNow, opts, true);
    defer alloc.free(body);
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var replay = try early_data.ReplayFilter.init(alloc, 4096);
    defer replay.deinit();
    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        .early_data = .{ .enabled = true, .replay_filter = &replay },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);

    // Selected identity 0 (the first offered PSK): 0-RTT is accepted as before.
    try amExpectPskResumed(&server, 0);
    try std.testing.expect(server.earlyDataAccepted());
    try std.testing.expect(server.snapshotQuicSecrets().zero_rtt_read != null);
    try std.testing.expect(replay.seenOrInsertScoped(0, .{ .node_id = 0, .epoch = 0 }, ticket.ticket));
    var ee_q = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ee_q.deinit(alloc);
    try std.testing.expectEqual(@as(QuicEncryptionLevel, .handshake), ee_q.level);
    try std.testing.expectEqual(@as(u8, @intFromEnum(state.HandshakeType.encrypted_extensions)), ee_q.payload[0]);
    var ee = try messages.EncryptedExtensions.decode(alloc, ee_q.payload[4..]);
    defer ee.deinit(alloc);
    const early = findExtensionData(ee.extensions, ext_early_data) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(usize, 0), early.len);
}

// ── AM-TESTS-MARKER ──

// ── L2 memory-safety tests (zigtls-memory-safety-fixes) ──────────────────────

/// Release an IngestResult's dynamically owned action storage. The pre-fix
/// base holds a fixed inline `[16]Action` array and owns nothing; the comptime
/// guard lets the same behavioral test run against both storage shapes.
fn releaseIngestResult(result: *IngestResult) void {
    if (comptime @hasDecl(IngestResult, "deinit")) result.deinit();
}

fn ingestRecordForTest(engine: *Engine, bytes: []const u8) !void {
    var result = try engine.ingestRecord(bytes);
    releaseIngestResult(&result);
}

fn ingestQuicForTest(engine: *Engine, level: QuicEncryptionLevel, payload: []const u8) !void {
    var result = try engine.ingestQuicHandshake(level, payload);
    releaseIngestResult(&result);
}

/// Test-only bridge over the pre-fix API shape: the fix renames the enqueue
/// functions to `*Owned` and takes `[]u8`; the base functions take `[]const u8`
/// and free the body at the end of the success path.
fn enqueueHandshakeOwnedForTest(engine: *Engine, hs_type: state.HandshakeType, body: []u8) !void {
    if (comptime @hasDecl(Engine, "enqueueHandshakeRecordOwned")) {
        return engine.enqueueHandshakeRecordOwned(hs_type, body);
    } else {
        return engine.enqueueHandshakeRecord(hs_type, body);
    }
}

fn enqueueEncryptedHandshakeOwnedForTest(engine: *Engine, hs_type: state.HandshakeType, body: []u8) !void {
    if (comptime @hasDecl(Engine, "enqueueEncryptedHandshakeRecordOwned")) {
        return engine.enqueueEncryptedHandshakeRecordOwned(hs_type, body);
    } else {
        return engine.enqueueEncryptedHandshakeRecord(hs_type, body);
    }
}

fn expectOwnedSliceBodyParam(comptime f: anytype) void {
    const fn_info = @typeInfo(@TypeOf(f)).@"fn";
    if (fn_info.params.len < 3) @compileError("enqueue function must take (self, hs_type, body)");
    const body_ty = fn_info.params[2].type orelse @compileError("enqueue body parameter must be a concrete []u8");
    switch (@typeInfo(body_ty)) {
        .pointer => |pointer| {
            if (pointer.size != .slice or pointer.is_const) {
                @compileError("enqueue body must be an owned mutable slice ([]u8), not []const u8");
            }
        },
        else => @compileError("enqueue body must be an owned mutable slice ([]u8), not []const u8"),
    }
}

fn enqueueHandshakeOwnedImpl(allocator: std.mem.Allocator, quic_mode: bool, encrypted: bool) !void {
    var engine = Engine.init(allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = quic_mode,
        .quic_transport_parameters = if (quic_mode) "tp" else null,
    });
    defer engine.deinit();
    if (encrypted) {
        engine.installHandshakeTrafficSecrets(
            .{ .sha256 = [_]u8{0x11} ** 32 },
            .{ .sha256 = [_]u8{0x22} ** 32 },
        );
    }
    const hs_type: state.HandshakeType = if (encrypted) .encrypted_extensions else .server_hello;
    const body_bytes = "l2-owned-enqueue-body";
    const body = try allocator.dupe(u8, body_bytes);
    // The enqueue function owns `body` from the call on: no errdefer here.
    // checkAllAllocationFailures proves every error path frees it exactly once.
    if (encrypted) {
        try enqueueEncryptedHandshakeOwnedForTest(&engine, hs_type, body);
    } else {
        try enqueueHandshakeOwnedForTest(&engine, hs_type, body);
    }
    if (quic_mode) {
        var frame = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
        defer frame.deinit(allocator);
        try std.testing.expectEqual(@intFromEnum(hs_type), frame.payload[0]);
        try std.testing.expectEqualStrings(body_bytes, frame.payload[4..]);
        try std.testing.expect(engine.popOutboundQuicHandshake() == null);
    } else {
        const rec = engine.popOutboundRecord() orelse return error.TestUnexpectedResult;
        defer allocator.free(rec);
        const parsed = try record.parseRecord(rec);
        if (encrypted) {
            try std.testing.expectEqual(record.ContentType.application_data, parsed.header.content_type);
        } else {
            try std.testing.expectEqual(record.ContentType.handshake, parsed.header.content_type);
            const hs = try handshake.parseOne(parsed.payload);
            try std.testing.expectEqual(hs_type, hs.header.handshake_type);
            try std.testing.expectEqualStrings(body_bytes, hs.body);
            try std.testing.expectEqual(@as(usize, 0), hs.rest.len);
        }
        try std.testing.expect(engine.popOutboundRecord() == null);
    }
    var expected = std.crypto.hash.sha2.Sha256.init(.{});
    var header: [4]u8 = undefined;
    header[0] = @intFromEnum(hs_type);
    const len_u24 = handshake.writeU24(@as(u24, @intCast(body_bytes.len)));
    @memcpy(header[1..4], &len_u24);
    expected.update(&header);
    expected.update(body_bytes);
    var digest: [32]u8 = undefined;
    expected.final(&digest);
    try std.testing.expectEqualSlices(u8, &digest, &engine.transcriptDigestSha256());
}

test "enqueue handshake record consumes an owned body exactly once" {
    if (comptime @hasDecl(Engine, "enqueueHandshakeRecordOwned")) {
        comptime expectOwnedSliceBodyParam(Engine.enqueueHandshakeRecordOwned);
        comptime expectOwnedSliceBodyParam(Engine.enqueueEncryptedHandshakeRecordOwned);
    }
    for ([_]bool{ false, true }) |quic_mode| {
        for ([_]bool{ false, true }) |encrypted| {
            try std.testing.checkAllAllocationFailures(std.testing.allocator, enqueueHandshakeOwnedImpl, .{ quic_mode, encrypted });
        }
    }
}

fn serverHelloOomImpl(allocator: std.mem.Allocator, include_psk: bool) !void {
    var engine = Engine.init(allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    if (include_psk) engine.selected_resumption_identity = 3;

    var session_id = [_]u8{ 0x0a, 0x0b, 0x0c, 0x0d };
    var empty_u16: [0]u16 = .{};
    var empty_u8: [0]u8 = .{};
    var empty_ext: [0]messages.Extension = .{};
    const hello = messages.ClientHello{
        .random = [_]u8{0x11} ** 32,
        .session_id = session_id[0..],
        .cipher_suites = empty_u16[0..],
        .compression_methods = empty_u8[0..],
        .extensions = empty_ext[0..],
    };
    const server_pub = [_]u8{0x33} ** 32;
    const body = try engine.buildServerHelloBody(hello, named_group_x25519, &server_pub);
    defer allocator.free(body);
    try std.testing.expect(body.len > 32);
}

test "ServerHello encode allocation failures leave no double free and preserve OutOfMemory" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, serverHelloOomImpl, .{false});
    try std.testing.checkAllAllocationFailures(std.testing.allocator, serverHelloOomImpl, .{true});
}

test "application_data action lifetime is explicit and scratch is scrubbed at deinit" {
    const client_ap = [_]u8{0x11} ** 32;
    const server_ap = [_]u8{0x22} ** 32;
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer client.deinit();
    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    client.machine.state = .connected;
    server.machine.state = .connected;
    client.installApplicationSecrets(.{ .sha256 = client_ap }, .{ .sha256 = server_ap });
    server.installApplicationSecrets(.{ .sha256 = client_ap }, .{ .sha256 = server_ap });

    const rec1 = try client.buildApplicationDataRecord(std.testing.allocator, "first");
    defer std.testing.allocator.free(rec1);
    const rec2 = try client.buildApplicationDataRecord(std.testing.allocator, "second");
    defer std.testing.allocator.free(rec2);

    var result1 = try server.ingestRecord(rec1);
    defer releaseIngestResult(&result1);
    try std.testing.expectEqual(@as(usize, 1), result1.action_count);
    const data1 = switch (result1.actions[0]) {
        .application_data => |bytes| bytes,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("first", data1);

    var result2 = try server.ingestRecord(rec2);
    defer releaseIngestResult(&result2);
    try std.testing.expectEqual(@as(usize, 1), result2.action_count);
    const data2 = switch (result2.actions[0]) {
        .application_data => |bytes| bytes,
        else => return error.TestUnexpectedResult,
    };
    try std.testing.expectEqualStrings("second", data2);
    // Action 1 is an owned copy: the second decrypt overwrote the engine
    // scratch and must not change the bytes action 1 carries.
    try std.testing.expectEqualStrings("first", data1);
    // And that copy is not the engine scratch storage.
    const scratch_lo = @intFromPtr(&server.app_data_scratch[0]);
    const scratch_hi = scratch_lo + @sizeOf(@TypeOf(server.app_data_scratch));
    try std.testing.expect(@intFromPtr(data1.ptr) < scratch_lo or @intFromPtr(data1.ptr) >= scratch_hi);

    // Fill the scratch with a known nonzero pattern; engine teardown must zero
    // the entire scratch, not only the decrypted prefix.
    @memset(&server.app_data_scratch, 0xA5);
    server.deinit();
    for (server.app_data_scratch) |byte| try std.testing.expectEqual(@as(u8, 0), byte);
}

test "application_data append OOM releases the owned plaintext copy without leaking" {
    const client_ap = [_]u8{0x41} ** 32;
    const server_ap = [_]u8{0x42} ** 32;
    var client = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer client.deinit();
    var server = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer server.deinit();
    client.machine.state = .connected;
    server.machine.state = .connected;
    client.installApplicationSecrets(.{ .sha256 = client_ap }, .{ .sha256 = server_ap });
    server.installApplicationSecrets(.{ .sha256 = client_ap }, .{ .sha256 = server_ap });

    const rec = try client.buildApplicationDataRecord(std.testing.allocator, "l2-secret");
    defer std.testing.allocator.free(rec);

    // The sink's allocator fails every allocation, so the decrypted plaintext
    // action cannot be appended: the ingest must fail with OutOfMemory leaving
    // the sink empty, and the rejected owned copy must be released through
    // `freeActionPayload` (scrub-then-free) or the testing allocator reports a
    // leak when the test ends.
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var sink = ActionSink.init(failing.allocator());
    defer sink.deinit();
    try std.testing.expectError(error.OutOfMemory, server.ingestRecordInto(rec, &sink));
    try std.testing.expectEqual(@as(usize, 0), sink.items().len);
}

const L2ActionSig = struct {
    tag: @typeInfo(Action).@"union".tag_type.?,
    handshake: ?state.HandshakeType = null,
    state_value: ?state.ConnectionState = null,

    fn from(action: Action) L2ActionSig {
        return switch (action) {
            .handshake => |hs| .{ .tag = .handshake, .handshake = hs },
            .state_changed => |st| .{ .tag = .state_changed, .state_value = st },
            else => .{ .tag = std.meta.activeTag(action) },
        };
    }
};

fn expectSameActionSig(expected: L2ActionSig, actual: L2ActionSig) !void {
    try std.testing.expectEqual(expected.tag, actual.tag);
    try std.testing.expectEqual(expected.handshake, actual.handshake);
    try std.testing.expectEqual(expected.state_value, actual.state_value);
}

test "coalesced legal flight with more than sixteen actions completes in order" {
    const nst_count = 9;
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(std.testing.allocator);
    var i: usize = 0;
    while (i < nst_count) : (i += 1) {
        var nonce = [_]u8{@intCast(0x40 + i)};
        var ticket: [12]u8 = undefined;
        @memset(&ticket, @intCast(0x30 + i));
        const body = try encodeNewSessionTicketBody(std.testing.allocator, 600, @intCast(0x1000 + i), &nonce, &ticket, false);
        defer std.testing.allocator.free(body);
        var header: [4]u8 = undefined;
        header[0] = @intFromEnum(state.HandshakeType.new_session_ticket);
        const len_u24 = handshake.writeU24(@as(u24, @intCast(body.len)));
        @memcpy(header[1..4], &len_u24);
        try stream.appendSlice(std.testing.allocator, &header);
        try stream.appendSlice(std.testing.allocator, body);
    }

    // Single coalesced application-level CRYPTO payload: 9 NSTs = 18 actions.
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "c",
    });
    defer engine.deinit();
    engine.machine.state = .connected;

    var coalesced = try engine.ingestQuicHandshake(.application, stream.items);
    defer releaseIngestResult(&coalesced);
    try std.testing.expectEqual(@as(usize, 2 * nst_count), coalesced.action_count);
    var coalesced_sigs: [2 * nst_count]L2ActionSig = undefined;
    var j: usize = 0;
    while (j < nst_count) : (j += 1) {
        const handshake_action = coalesced.actions[2 * j];
        switch (handshake_action) {
            .handshake => |hs_type| try std.testing.expectEqual(state.HandshakeType.new_session_ticket, hs_type),
            else => return error.TestUnexpectedResult,
        }
        const state_action = coalesced.actions[2 * j + 1];
        switch (state_action) {
            .state_changed => |st| try std.testing.expectEqual(state.ConnectionState.connected, st),
            else => return error.TestUnexpectedResult,
        }
        coalesced_sigs[2 * j] = L2ActionSig.from(handshake_action);
        coalesced_sigs[2 * j + 1] = L2ActionSig.from(state_action);
    }
    try std.testing.expectEqual(state.ConnectionState.connected, engine.machine.state);
    var single_tickets: usize = 0;
    while (engine.popNewSessionTicket()) |ticket| {
        var owned = ticket;
        owned.deinit(std.testing.allocator);
        single_tickets += 1;
    }
    try std.testing.expectEqual(@as(usize, nst_count), single_tickets);

    // Split-fragment equivalence: the same stream cut mid-header and mid-body
    // yields the same ordered actions and the same captured tickets.
    var split_engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "c",
    });
    defer split_engine.deinit();
    split_engine.machine.state = .connected;
    var split_sigs: std.ArrayList(L2ActionSig) = .empty;
    defer split_sigs.deinit(std.testing.allocator);
    const cuts = [_]usize{ 7, 157, stream.items.len };
    var start: usize = 0;
    for (cuts) |end| {
        var chunk_result = try split_engine.ingestQuicHandshake(.application, stream.items[start..end]);
        defer releaseIngestResult(&chunk_result);
        for (chunk_result.actions[0..chunk_result.action_count]) |action| {
            try split_sigs.append(std.testing.allocator, L2ActionSig.from(action));
        }
        start = end;
    }
    try std.testing.expectEqual(@as(usize, 2 * nst_count), split_sigs.items.len);
    for (coalesced_sigs, split_sigs.items) |expected_sig, actual_sig| {
        try expectSameActionSig(expected_sig, actual_sig);
    }
    var split_tickets: usize = 0;
    while (split_engine.popNewSessionTicket()) |ticket| {
        var owned = ticket;
        owned.deinit(std.testing.allocator);
        split_tickets += 1;
    }
    try std.testing.expectEqual(@as(usize, nst_count), split_tickets);
}

test "failed key-ready action append preserves pending event" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "c",
    });
    defer engine.deinit();
    engine.pending_quic_handshake_key_ready = true;

    // A sink whose allocator fails every allocation cannot take the pending
    // key-ready action. The ingest must return OutOfMemory, leave the sink
    // empty, and keep the pending flag set so the event is not lost.
    var failing = std.testing.FailingAllocator.init(std.testing.allocator, .{ .fail_index = 0 });
    var failing_sink = ActionSink.init(failing.allocator());
    defer failing_sink.deinit();
    try std.testing.expectError(error.OutOfMemory, engine.ingestQuicHandshakeInto(.handshake, "", &failing_sink));
    try std.testing.expectEqual(@as(usize, 0), failing_sink.items().len);
    try std.testing.expect(engine.pending_quic_handshake_key_ready);

    // Retry with a working allocator: exactly one quic_key_ready(.handshake).
    var sink = ActionSink.init(std.testing.allocator);
    defer sink.deinit();
    _ = try engine.ingestQuicHandshakeInto(.handshake, "", &sink);
    try std.testing.expectEqual(@as(usize, 1), sink.items().len);
    switch (sink.items()[0]) {
        .quic_key_ready => |epoch| try std.testing.expectEqual(QuicKeyEpoch.handshake, epoch),
        else => return error.TestUnexpectedResult,
    }
    try std.testing.expect(!engine.pending_quic_handshake_key_ready);
}

fn l2HandshakeRecord(allocator: std.mem.Allocator, payload: []const u8) ![]u8 {
    const frame = try allocator.alloc(u8, 5 + payload.len);
    frame[0] = @intFromEnum(record.ContentType.handshake);
    frame[1] = 0x03;
    frame[2] = 0x03;
    std.mem.writeInt(u16, frame[3..5], @as(u16, @intCast(payload.len)), .big);
    @memcpy(frame[5..], payload);
    return frame;
}

test "pending handshake exceeds configured cap before authentication and fails closed" {
    // Part A: a pre-authentication peer drips an incomplete message whose
    // declared body would push reassembly past the configured cap. The engine
    // must fail closed with HandshakeTooLarge (decode_error) and release the
    // reassembly buffer instead of retaining an attacker-sized allocation.
    const declared_body_len: usize = 2000;
    var client_cfg = Config{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    };
    if (comptime @hasField(Config, "pending_handshake_max")) client_cfg.pending_handshake_max = 512;
    var engine = Engine.init(std.testing.allocator, client_cfg);
    defer engine.deinit();

    var first_msg: [12]u8 = undefined;
    first_msg[0] = @intFromEnum(state.HandshakeType.certificate);
    const declared_u24 = handshake.writeU24(@as(u24, @intCast(declared_body_len)));
    @memcpy(first_msg[1..4], &declared_u24);
    @memset(first_msg[4..], 0x5a);
    const rec1 = try l2HandshakeRecord(std.testing.allocator, &first_msg);
    defer std.testing.allocator.free(rec1);
    const outcome1 = engine.ingestRecordWithAlertIntent(rec1);
    switch (outcome1) {
        .ok => |res| {
            var ok = res;
            releaseIngestResult(&ok);
        },
        .fatal => return error.TestUnexpectedResult,
    }
    var second_chunk: [500]u8 = undefined;
    @memset(&second_chunk, 0x5b);
    const rec2 = try l2HandshakeRecord(std.testing.allocator, &second_chunk);
    defer std.testing.allocator.free(rec2);
    const outcome2 = engine.ingestRecordWithAlertIntent(rec2);
    switch (outcome2) {
        .ok => |res| {
            var ok = res;
            releaseIngestResult(&ok);
            return error.TestUnexpectedResult;
        },
        .fatal => |failure| {
            try std.testing.expectEqual(error.HandshakeTooLarge, failure.err);
            try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
            try std.testing.expectEqual(alerts.AlertDescription.decode_error, failure.alert.description);
        },
    }
    try std.testing.expectEqual(state.ConnectionState.closing, engine.machine.state);
    try std.testing.expectEqual(@as(usize, 0), engine.pending_handshake.items.len);
    try std.testing.expectEqual(@as(usize, 0), engine.pending_handshake.capacity);

    // Part C: a SINGLE over-cap incomplete first feed (no prior pending bytes)
    // never reaches the step-1 declared-total check, so the helper's own cap
    // bound in step 2 is load-bearing on its own.
    var single_cfg = Config{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    };
    if (comptime @hasField(Config, "pending_handshake_max")) single_cfg.pending_handshake_max = 512;
    var single_engine = Engine.init(std.testing.allocator, single_cfg);
    defer single_engine.deinit();
    var single_feed: [600]u8 = undefined;
    single_feed[0] = @intFromEnum(state.HandshakeType.certificate);
    const single_u24 = handshake.writeU24(@as(u24, @intCast(declared_body_len)));
    @memcpy(single_feed[1..4], &single_u24);
    @memset(single_feed[4..], 0x5c);
    const rec_single = try l2HandshakeRecord(std.testing.allocator, &single_feed);
    defer std.testing.allocator.free(rec_single);
    const single_outcome = single_engine.ingestRecordWithAlertIntent(rec_single);
    switch (single_outcome) {
        .ok => |res| {
            var ok = res;
            releaseIngestResult(&ok);
            return error.TestUnexpectedResult;
        },
        .fatal => |failure| {
            try std.testing.expectEqual(error.HandshakeTooLarge, failure.err);
            try std.testing.expectEqual(alerts.AlertLevel.fatal, failure.alert.level);
            try std.testing.expectEqual(alerts.AlertDescription.decode_error, failure.alert.description);
        },
    }
    try std.testing.expectEqual(state.ConnectionState.closing, single_engine.machine.state);
    try std.testing.expectEqual(@as(usize, 0), single_engine.pending_handshake.items.len);
    try std.testing.expectEqual(@as(usize, 0), single_engine.pending_handshake.capacity);

    // Part B: a legal fragmented post-handshake NewSessionTicket just below the
    // cap still reassembles and completes (partial header split included).
    var ticket_bytes = [_]u8{0xab} ** 4096;
    const nst_body = try encodeNewSessionTicketBody(std.testing.allocator, 600, 7, "n1", &ticket_bytes, false);
    defer std.testing.allocator.free(nst_body);
    const message_len = 4 + nst_body.len;
    const message = try std.testing.allocator.alloc(u8, message_len);
    defer std.testing.allocator.free(message);
    message[0] = @intFromEnum(state.HandshakeType.new_session_ticket);
    const nst_len_u24 = handshake.writeU24(@as(u24, @intCast(nst_body.len)));
    @memcpy(message[1..4], &nst_len_u24);
    @memcpy(message[4..], nst_body);

    var large_cfg = Config{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "c",
    };
    if (comptime @hasField(Config, "pending_handshake_max")) large_cfg.pending_handshake_max = message_len + 8;
    var quic_client = Engine.init(std.testing.allocator, large_cfg);
    defer quic_client.deinit();
    quic_client.machine.state = .connected;

    const cuts = [_]usize{ 2, 4, 40, message_len / 2, message_len };
    var start: usize = 0;
    var final_actions: usize = 0;
    for (cuts) |end| {
        var chunk_result = try quic_client.ingestQuicHandshake(.application, message[start..end]);
        defer releaseIngestResult(&chunk_result);
        final_actions = chunk_result.action_count;
        start = end;
    }
    try std.testing.expectEqual(@as(usize, 2), final_actions);
    try std.testing.expectEqual(@as(usize, 0), quic_client.pending_handshake.items.len);
    var captured = quic_client.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer captured.deinit(std.testing.allocator);
    try std.testing.expectEqualSlices(u8, &ticket_bytes, captured.ticket);
}

fn l2EncryptedExtensionsSelfCheckImpl(allocator: std.mem.Allocator) !void {
    var engine = Engine.init(allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "tp",
        .test_encrypted_extensions_length_skew = 1,
    });
    defer engine.deinit();
    try std.testing.expectError(error.InvalidEncryptedExtensionsMessage, engine.buildEncryptedExtensionsBody());
}

test "EncryptedExtensions self-check failure frees its output" {
    var fa = std.testing.FailingAllocator.init(std.testing.allocator, .{});
    try l2EncryptedExtensionsSelfCheckImpl(fa.allocator());
    try std.testing.expectEqual(@as(usize, 1), fa.allocations);
    try std.testing.expectEqual(@as(usize, 1), fa.deallocations);
    try std.testing.expectEqual(fa.allocated_bytes, fa.freed_bytes);
}

test "TLS-AUDIT: F-05 a server that took a ClientHello refuses a Certificate whose context leaves no room for the list length with decode_error" {
    const local_tp = "\x01\x00";
    const peer_tp = "\x00\x08peerquic";

    var engine = Engine.init(std.testing.allocator, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = local_tp,
        .server_credentials = testServerCredentials(),
    });
    defer engine.deinit();

    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const ch = try clientHelloRecordWithX25519PublicAndQuicTransportParameters(
        std.testing.allocator,
        client_kp.public_key,
        peer_tp,
    );
    defer std.testing.allocator.free(ch);

    const parsed = try record.parseRecord(ch);
    try ingestQuicForTest(&engine, .initial, parsed.payload);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, engine.machine.state);

    // certificate (0x0b), length 4, body = ctx_len 1 + 3 bytes: only two bytes remain for the 3-byte list length.
    const bad_certificate = [_]u8{ 0x0b, 0x00, 0x00, 0x04, 0x01, 0xaa, 0xbb, 0xcc };
    if (engine.ingestQuicHandshake(.handshake, &bad_certificate)) |res| {
        var owned = res;
        releaseIngestResult(&owned);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidCertificateMessage, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.decode_error, alert.description);
    }
}

fn auditPskIdentityClientHelloBody(
    allocator: std.mem.Allocator,
    ticket: ResumptionTicket,
    identity: []const u8,
    identity_count: usize,
    binder_len: usize,
) ![]u8 {
    const single_body = try buildPskDeclineClientHello(
        ticket,
        pskDeclineClientNow,
        .{ .server_name = "api.example.com", .alpn_protocol = "h3" },
        false,
    );
    defer allocator.free(single_body);
    const info = try clientHelloFirstPskBinderInfo(single_body);
    const identities_len = identity_count * (2 + identity.len + 4);
    const binders_len = identity_count * (1 + binder_len);
    const psk = try allocator.alloc(u8, 2 + identities_len + 2 + binders_len);
    defer allocator.free(psk);
    var i: usize = 0;
    std.mem.writeInt(u16, psk[i..][0..2], @intCast(identities_len), .big);
    i += 2;
    var slot: usize = 0;
    while (slot < identity_count) : (slot += 1) {
        std.mem.writeInt(u16, psk[i..][0..2], @intCast(identity.len), .big);
        i += 2;
        @memcpy(psk[i..][0..identity.len], identity);
        i += identity.len;
        std.mem.writeInt(u32, psk[i..][0..4], info.obfuscated_ticket_age, .big);
        i += 4;
    }
    std.mem.writeInt(u16, psk[i..][0..2], @intCast(binders_len), .big);
    i += 2;
    slot = 0;
    while (slot < identity_count) : (slot += 1) {
        psk[i] = @intCast(binder_len);
        i += 1;
        @memset(psk[i..][0..binder_len], 0);
        i += binder_len;
    }
    std.debug.assert(i == psk.len);
    return amEditClientHelloBodyExt(allocator, single_body, ext_pre_shared_key, psk);
}

test "TLS-AUDIT: F-07 server inspects and decrypts at most eight PSK identities, then finishes a full handshake" {
    const alloc = std.testing.allocator;
    var manager = ticket_keys.Manager.init();
    defer manager.deinit();
    try manager.rotate(&.{
        .key_id = 7,
        .material = [_]u8{0x77} ** 32,
        .not_before_unix = 0,
        .not_after_unix = 2_000_000_000,
    });
    const blob = try manager.protectWithNonce(
        alloc,
        pskDeclineServerNow(),
        [_]u8{0x5a} ** ticket_keys.protected_ticket_nonce_len,
        "opaque manager ticket payload",
        resumption_ticket_protection_aad,
    );
    defer alloc.free(blob);

    const ticket = pskDeclineTestTicket();
    const identity_count: usize = 12;
    const body = try auditPskIdentityClientHelloBody(alloc, ticket, blob, identity_count, 1);
    defer alloc.free(body);
    const frame = try buildHandshakePayload(alloc, .client_hello, body);
    defer alloc.free(frame);

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .ticket_key_manager = &manager,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();

    var result = try server.ingestQuicHandshake(.initial, frame);
    defer releaseIngestResult(&result);

    // The offer is declined, the whole list was well formed, and the handshake
    // goes on as a full handshake.
    try std.testing.expect(!server.resumed);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, server.machine.state);
    const metrics = server.snapshotMetrics();
    try std.testing.expectEqual(@as(u64, 8), metrics.psk_identities_inspected);
    try std.testing.expectEqual(@as(u64, 8), metrics.psk_ticket_decryptions);
}

test "TLS-AUDIT: F-07 a ClientHello with 7,000 PSK identities costs linear steps" {
    const alloc = std.testing.allocator;
    var manager = ticket_keys.Manager.init();
    defer manager.deinit();
    try manager.rotate(&.{
        .key_id = 7,
        .material = [_]u8{0x77} ** 32,
        .not_before_unix = 0,
        .not_after_unix = 2_000_000_000,
    });

    const ticket = pskDeclineTestTicket();
    const identity_count: usize = 7000;
    const body = try auditPskIdentityClientHelloBody(alloc, ticket, "x", identity_count, 1);
    defer alloc.free(body);
    const frame = try buildHandshakePayload(alloc, .client_hello, body);
    defer alloc.free(frame);

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .ticket_key_manager = &manager,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();

    var result = try server.ingestQuicHandshake(.initial, frame);
    defer releaseIngestResult(&result);

    try std.testing.expect(!server.resumed);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, server.machine.state);
    const metrics = server.snapshotMetrics();
    // Whole-list validation walks each list once (2 * N steps) and the server
    // inspects at most 8 identities: linear in N, never quadratic.
    try std.testing.expect(metrics.psk_identity_steps <= 2 * @as(u64, identity_count) + 64);
    try std.testing.expectEqual(@as(u64, 8), metrics.psk_identities_inspected);
}

fn auditEncryptedExtensionsPayload(
    allocator: std.mem.Allocator,
    alpn: []const u8,
    quic_tp: []const u8,
    with_early_data: bool,
) ![]u8 {
    const alpn_data_len = 2 + 1 + alpn.len;
    const early_ext_len: usize = if (with_early_data) 4 else 0;
    const ext_len = 4 + alpn_data_len + early_ext_len + 4 + quic_tp.len;
    const body = try allocator.alloc(u8, 2 + ext_len);
    defer allocator.free(body);
    std.mem.writeInt(u16, body[0..2], @intCast(ext_len), .big);
    var i: usize = 2;
    std.mem.writeInt(u16, body[i..][0..2], ext_alpn, .big);
    std.mem.writeInt(u16, body[i + 2 ..][0..2], @intCast(alpn_data_len), .big);
    i += 4;
    std.mem.writeInt(u16, body[i..][0..2], @intCast(1 + alpn.len), .big);
    i += 2;
    body[i] = @intCast(alpn.len);
    i += 1;
    @memcpy(body[i .. i + alpn.len], alpn);
    i += alpn.len;
    if (with_early_data) {
        std.mem.writeInt(u16, body[i..][0..2], ext_early_data, .big);
        std.mem.writeInt(u16, body[i + 2 ..][0..2], 0, .big);
        i += 4;
    }
    std.mem.writeInt(u16, body[i..][0..2], ext_quic_transport_parameters, .big);
    std.mem.writeInt(u16, body[i + 2 ..][0..2], @intCast(quic_tp.len), .big);
    i += 4;
    @memcpy(body[i .. i + quic_tp.len], quic_tp);
    i += quic_tp.len;
    std.debug.assert(i == body.len);
    return buildHandshakePayload(allocator, .encrypted_extensions, body);
}

test "TLS-AUDIT: F-08 0-RTT is declined when the ticket forbids it, the PSK still resumes" {
    const alloc = std.testing.allocator;
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    var offer_ticket = pskDeclineTestTicket();
    offer_ticket.quic_transport_parameters = "\x02\x00";
    const body = try buildPskDeclineClientHello(offer_ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(body);
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var server_ticket = offer_ticket;
    server_ticket.quic_0rtt_allowed = false;
    var replay = try early_data.ReplayFilter.init(alloc, 4096);
    defer replay.deinit();
    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = server_ticket,
        .early_data = .{ .enabled = true, .replay_filter = &replay },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);

    try amExpectPskResumed(&server, 0);
    try std.testing.expect(!server.earlyDataAccepted());
    try std.testing.expect(server.snapshotQuicSecrets().zero_rtt_read == null);
    try expectDeclineDidNotStrikeReplayFilter(&replay, offer_ticket);
}

test "TLS-AUDIT: F-08 0-RTT is declined when the ticket is older than early_data.max_ticket_age_sec, the PSK still resumes" {
    const alloc = std.testing.allocator;
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };
    var ticket = pskDeclineTestTicket();
    ticket.quic_transport_parameters = "\x02\x00";
    const body = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
    defer alloc.free(body);
    const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
    defer alloc.free(ch_rec);

    var replay = try early_data.ReplayFilter.init(alloc, 4096);
    defer replay.deinit();
    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .resumption_ticket = ticket,
        // The ticket is 20 s old at pskDeclineServerNow; the window is 10 s.
        .early_data = .{ .enabled = true, .replay_filter = &replay, .max_ticket_age_sec = 10 },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();
    try ingestRecordForTest(&server, ch_rec);

    try amExpectPskResumed(&server, 0);
    try std.testing.expect(!server.earlyDataAccepted());
    try std.testing.expect(server.snapshotQuicSecrets().zero_rtt_read == null);
    try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
}

fn fr1AheadClientNow() i64 {
    return pskDeclineServerNow() + 61;
}

test "TLS-AUDIT: FR1-6 0-RTT needs a known ticket receipt time within the skew tolerance; the PSK still resumes or declines as before" {
    const alloc = std.testing.allocator;
    const opts: QuicClientHelloOptions = .{ .server_name = "api.example.com", .alpn_protocol = "h3" };

    // 1. A ticket without a receipt time (received_at_unix = 0): the PSK still
    //    resumes, but early data is not accepted.
    {
        var ticket = pskDeclineTestTicket();
        ticket.quic_transport_parameters = "\x02\x00";
        ticket.received_at_unix = 0;
        const body = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
        defer alloc.free(body);
        const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
        defer alloc.free(ch_rec);
        var replay = try early_data.ReplayFilter.init(alloc, 4096);
        defer replay.deinit();
        var server = Engine.init(alloc, .{
            .role = .server,
            .suite = .tls_aes_128_gcm_sha256,
            .quic_mode = true,
            .quic_transport_parameters = "\x02\x00",
            .resumption_ticket = ticket,
            .early_data = .{ .enabled = true, .replay_filter = &replay },
            .peer_validation = .{
                .enforce_certificate_verify = false,
                .now_unix = pskDeclineServerNow,
            },
        });
        defer server.deinit();
        try ingestRecordForTest(&server, ch_rec);
        try amExpectPskResumed(&server, 0);
        try std.testing.expect(!server.earlyDataAccepted());
        try std.testing.expect(server.snapshotQuicSecrets().zero_rtt_read == null);
        try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
    }

    // 2. A ticket 61 s ahead of the server clock is beyond the 60 s skew
    //    tolerance: as today the PSK is declined (full handshake), and early
    //    data is not accepted.
    {
        var ticket = pskDeclineTestTicket();
        ticket.quic_transport_parameters = "\x02\x00";
        ticket.received_at_unix = pskDeclineServerNow() + 61;
        // The client's own dial-fit check would refuse to offer a ticket this
        // far in its future, so it offers at the ticket's own time; the server
        // clock is 61 s behind it.
        const body = try buildPskDeclineClientHello(ticket, fr1AheadClientNow, opts, false);
        defer alloc.free(body);
        const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
        defer alloc.free(ch_rec);
        var replay = try early_data.ReplayFilter.init(alloc, 4096);
        defer replay.deinit();
        var server = Engine.init(alloc, .{
            .role = .server,
            .suite = .tls_aes_128_gcm_sha256,
            .quic_mode = true,
            .quic_transport_parameters = "\x02\x00",
            .resumption_ticket = ticket,
            .server_credentials = testServerCredentials(),
            .early_data = .{ .enabled = true, .replay_filter = &replay },
            .peer_validation = .{
                .enforce_certificate_verify = false,
                .now_unix = pskDeclineServerNow,
            },
        });
        defer server.deinit();
        try ingestRecordForTest(&server, ch_rec);
        try expectDeclinedPskFullHandshake(&server, "h3", false);
        try expectDeclineDidNotStrikeReplayFilter(&replay, ticket);
    }

    // 3. Control: a ticket 30 s ahead (within tolerance) still resumes and
    //    accepts early data.
    {
        var ticket = pskDeclineTestTicket();
        ticket.quic_transport_parameters = "\x02\x00";
        ticket.received_at_unix = pskDeclineServerNow() + 30;
        const body = try buildPskDeclineClientHello(ticket, pskDeclineClientNow, opts, false);
        defer alloc.free(body);
        const ch_rec = try handshakeRecordFromBody(alloc, .client_hello, body);
        defer alloc.free(ch_rec);
        var replay = try early_data.ReplayFilter.init(alloc, 4096);
        defer replay.deinit();
        var server = Engine.init(alloc, .{
            .role = .server,
            .suite = .tls_aes_128_gcm_sha256,
            .quic_mode = true,
            .quic_transport_parameters = "\x02\x00",
            .resumption_ticket = ticket,
            .early_data = .{ .enabled = true, .replay_filter = &replay },
            .peer_validation = .{
                .enforce_certificate_verify = false,
                .now_unix = pskDeclineServerNow,
            },
        });
        defer server.deinit();
        try ingestRecordForTest(&server, ch_rec);
        try amExpectPskResumed(&server, 0);
        try std.testing.expect(server.earlyDataAccepted());
        try std.testing.expect(server.snapshotQuicSecrets().zero_rtt_read != null);
    }
}

test "TLS-AUDIT: F-08 with 0-RTT accepted the selected ALPN must be the ticket's" {
    const alloc = std.testing.allocator;
    var ticket = pskDeclineTestTicket();
    ticket.quic_transport_parameters = "\x02\x00";
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .resumption_ticket = ticket,
        .early_data = .{ .enabled = true },
        .peer_validation = .{
            .enforce_certificate_verify = false,
            .now_unix = pskDeclineClientNow,
        },
    });
    defer engine.deinit();
    try engine.beginQuicClientHandshake(.{
        .server_name = "api.example.com",
        .alpn_protocols = &.{ "h3", "h2" },
    });
    var queued = engine.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    queued.deinit(alloc);
    try std.testing.expect(engine.earlyDataOffered());

    try ingestValidServerHelloForClient(&engine);
    const ee = try auditEncryptedExtensionsPayload(alloc, "h2", "\x00\x08srvquic!", true);
    defer alloc.free(ee);
    try std.testing.expectError(error.SelectedUnofferedAlpn, engine.ingestQuicHandshake(.handshake, ee));
}

test "TLS-AUDIT: F-09 a server with a protocol list refuses a ClientHello without an ALPN extension" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .server_alpn_preferences = &.{ "proto-a", "proto-b" },
    });
    defer engine.deinit();
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const rec = try clientHelloRecordWithoutAlpn(alloc, client_kp.public_key);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .no_application_protocol);
}

test "TLS-AUDIT: F-09 a server with one configured protocol refuses a ClientHello without an ALPN extension" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .server_alpn_preferences = &.{"proto-a"},
    });
    defer engine.deinit();
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const rec = try clientHelloRecordWithoutAlpn(alloc, client_kp.public_key);
    defer alloc.free(rec);
    try amExpectFatalAlert(&engine, rec, .no_application_protocol);
}

fn auditQuicServerHelloAndEe(
    alloc: std.mem.Allocator,
    server: *Engine,
    client: *Engine,
    sh_out: *[]u8,
    ee_out: *[]u8,
) !void {
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);
    var s_res = try server.ingestQuicHandshake(.initial, ch.payload);
    defer releaseIngestResult(&s_res);
    var sh = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer sh.deinit(alloc);
    var ee = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ee.deinit(alloc);
    sh_out.* = try alloc.dupe(u8, sh.payload);
    errdefer alloc.free(sh_out.*);
    ee_out.* = try alloc.dupe(u8, ee.payload);
}

fn auditQuicClientEngine(alloc: std.mem.Allocator) Engine {
    return Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x02\x00",
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
}

fn auditQuicServerEngine(alloc: std.mem.Allocator) Engine {
    return Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .server_credentials = testServerCredentials(),
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
}

test "TLS-AUDIT: F-06 a handshake message split across Handshake and Application levels is refused with unexpected_message" {
    const alloc = std.testing.allocator;
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    var sh: []u8 = undefined;
    var ee: []u8 = undefined;
    try auditQuicServerHelloAndEe(alloc, &server, &client, &sh, &ee);
    defer alloc.free(sh);
    defer alloc.free(ee);

    var sh_res = try client.ingestQuicHandshake(.initial, sh);
    defer releaseIngestResult(&sh_res);

    // First two bytes of the EncryptedExtensions header at Handshake level:
    // the partial message is buffered at Handshake.
    var first = try client.ingestQuicHandshake(.handshake, ee[0..2]);
    defer releaseIngestResult(&first);
    try std.testing.expectEqual(@as(usize, 2), client.pending_handshake.items.len);
    try std.testing.expectEqual(@as(?QuicEncryptionLevel, .handshake), client.pending_handshake_level);

    // The rest of the same message arrives at Application level.
    if (client.ingestQuicHandshake(.application, ee[2..])) |ok| {
        var r = ok;
        releaseIngestResult(&r);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.HandshakeLevelMismatch, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.unexpected_message, alert.description);
    }
}

test "TLS-AUDIT: F-06 a partial handshake message at the wrong level is refused before it is buffered" {
    const alloc = std.testing.allocator;
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    var sh: []u8 = undefined;
    var ee: []u8 = undefined;
    try auditQuicServerHelloAndEe(alloc, &server, &client, &sh, &ee);
    defer alloc.free(sh);
    defer alloc.free(ee);

    // All but the last byte of EncryptedExtensions at Initial: the header says
    // encrypted_extensions, which is not an Initial message.
    try std.testing.expectError(error.InvalidQuicHandshakeLevel, client.ingestQuicHandshake(.initial, ee[0 .. ee.len - 1]));
    try std.testing.expectEqual(@as(usize, 0), client.pending_handshake.items.len);
}

test "TLS-AUDIT: F-06 zero_rtt handshake input is refused before anything is buffered" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
    });
    defer engine.deinit();
    try std.testing.expectError(error.InvalidQuicHandshakeLevel, engine.ingestQuicHandshake(.zero_rtt, &.{ 0x14, 0x00 }));
    try std.testing.expectEqual(@as(usize, 0), engine.pending_handshake.items.len);
}

test "TLS-AUDIT: F-06 bytes after a ServerHello at the same level are refused" {
    const alloc = std.testing.allocator;
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    var sh: []u8 = undefined;
    var ee: []u8 = undefined;
    try auditQuicServerHelloAndEe(alloc, &server, &client, &sh, &ee);
    defer alloc.free(sh);
    defer alloc.free(ee);

    const with_trailer = try alloc.alloc(u8, sh.len + 1);
    defer alloc.free(with_trailer);
    @memcpy(with_trailer[0..sh.len], sh);
    with_trailer[sh.len] = 0x00;
    if (client.ingestQuicHandshake(.initial, with_trailer)) |ok| {
        var r = ok;
        releaseIngestResult(&r);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.HandshakeTrailingBytes, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.unexpected_message, alert.description);
    }
}

test "TLS-AUDIT: F-06 bytes after a ClientHello at the same level are refused" {
    const alloc = std.testing.allocator;
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);

    const with_trailer = try alloc.alloc(u8, ch.payload.len + 1);
    defer alloc.free(with_trailer);
    @memcpy(with_trailer[0..ch.payload.len], ch.payload);
    with_trailer[ch.payload.len] = 0x00;
    if (server.ingestQuicHandshake(.initial, with_trailer)) |ok| {
        var r = ok;
        releaseIngestResult(&r);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.HandshakeTrailingBytes, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.unexpected_message, alert.description);
    }
}

test "TLS-AUDIT: F-06 bytes after a Finished at the same level are refused" {
    const alloc = std.testing.allocator;
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);
    var s_res = try server.ingestQuicHandshake(.initial, ch.payload);
    defer releaseIngestResult(&s_res);

    var sh = server.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer sh.deinit(alloc);
    var sh_res = try client.ingestQuicHandshake(.initial, sh.payload);
    defer releaseIngestResult(&sh_res);

    // The server's handshake-level flight (EncryptedExtensions, Certificate,
    // CertificateVerify, Finished), then one byte after Finished.
    var flight: std.ArrayList(u8) = .empty;
    defer flight.deinit(alloc);
    var finished_len: usize = 0;
    while (server.popOutboundQuicHandshake()) |popped| {
        var msg = popped;
        defer msg.deinit(alloc);
        if (msg.payload.len > 0 and msg.payload[0] == @intFromEnum(state.HandshakeType.finished)) finished_len = msg.payload.len;
        try flight.appendSlice(alloc, msg.payload);
    }
    try std.testing.expect(finished_len > 0);
    try flight.append(alloc, 0x00);

    if (client.ingestQuicHandshake(.handshake, flight.items)) |ok| {
        var r = ok;
        releaseIngestResult(&r);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.HandshakeTrailingBytes, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.unexpected_message, alert.description);
    }
}

const AuditKeyShare = struct { group: u16, key: []const u8 };

fn auditClientHelloWithKeyShares(
    alloc: std.mem.Allocator,
    groups: []const u16,
    shares: []const AuditKeyShare,
) ![]u8 {
    var exts: std.ArrayList(messages.Extension) = .empty;
    defer {
        for (exts.items) |*e| e.deinit(alloc);
        exts.deinit(alloc);
    }
    const sni = try alloc.dupe(u8, &.{ 0x00, 0x08, 0x00, 0x00, 0x05, 'a', '.', 'c', 'o', 'm' });
    try exts.append(alloc, .{ .extension_type = ext_server_name, .data = sni });
    const versions = try alloc.dupe(u8, &.{ 0x02, 0x03, 0x04 });
    try exts.append(alloc, .{ .extension_type = ext_supported_versions, .data = versions });
    const groups_data = try alloc.alloc(u8, 2 + 2 * groups.len);
    std.mem.writeInt(u16, groups_data[0..2], @intCast(2 * groups.len), .big);
    for (groups, 0..) |g, idx| std.mem.writeInt(u16, groups_data[2 + 2 * idx ..][0..2], g, .big);
    try exts.append(alloc, .{ .extension_type = ext_supported_groups, .data = groups_data });
    const sigalgs = try encodeSignatureAlgorithmsExtension(alloc, &default_signature_algorithms);
    try exts.append(alloc, .{ .extension_type = ext_signature_algorithms, .data = sigalgs });
    var ks_len: usize = 0;
    for (shares) |s| ks_len += 4 + s.key.len;
    const ks = try alloc.alloc(u8, 2 + ks_len);
    std.mem.writeInt(u16, ks[0..2], @intCast(ks_len), .big);
    var ki: usize = 2;
    for (shares) |s| {
        std.mem.writeInt(u16, ks[ki..][0..2], s.group, .big);
        std.mem.writeInt(u16, ks[ki + 2 ..][0..2], @intCast(s.key.len), .big);
        ki += 4;
        @memcpy(ks[ki..][0..s.key.len], s.key);
        ki += s.key.len;
    }
    try exts.append(alloc, .{ .extension_type = ext_key_share, .data = ks });
    const alpn = try alloc.dupe(u8, &.{ 0x00, 0x03, 0x02, 'h', '3' });
    try exts.append(alloc, .{ .extension_type = ext_alpn, .data = alpn });

    var hello = messages.ClientHello{
        .random = [_]u8{0x22} ** 32,
        .session_id = try alloc.dupe(u8, ""),
        .cipher_suites = try alloc.dupe(u16, &.{0x1301}),
        .compression_methods = try alloc.dupe(u8, &.{0x00}),
        .extensions = try exts.toOwnedSlice(alloc),
    };
    defer hello.deinit(alloc);
    const body = try hello.encode(alloc);
    defer alloc.free(body);
    return handshakeRecordFromBody(alloc, .client_hello, body);
}

test "TLS-AUDIT: F-12 a multi-key_share ClientHello with an unknown group and x25519 selects x25519" {
    const alloc = std.testing.allocator;
    const unknown_key = [_]u8{0xab} ** 40;
    const x25519_key = [_]u8{0x11} ** 32;
    const rec = try auditClientHelloWithKeyShares(
        alloc,
        &.{ named_group_x25519_mlkem768, named_group_x25519 },
        &.{
            .{ .group = named_group_x25519_mlkem768, .key = &unknown_key },
            .{ .group = named_group_x25519, .key = &x25519_key },
        },
    );
    defer alloc.free(rec);

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer server.deinit();
    try ingestRecordForTest(&server, rec);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, server.machine.state);

    const sh_rec = try alloc.dupe(u8, server.outbound_records.items[0]);
    defer alloc.free(sh_rec);
    const frame = try handshake.parseOne(sh_rec[5..]);
    var sh = try messages.ServerHello.decode(alloc, frame.body);
    defer sh.deinit(alloc);
    const ks = findExtensionData(sh.extensions, ext_key_share) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, named_group_x25519), @as(u16, @intCast(readU16(ks[0..2]))));
}

test "TLS-AUDIT: F-12 a disallowed first share is skipped and a later allowed share is selected" {
    const alloc = std.testing.allocator;
    const p256_key = [_]u8{0x22} ** p256_ecdh.public_key_length;
    const x25519_key = [_]u8{0x11} ** 32;
    const rec = try auditClientHelloWithKeyShares(
        alloc,
        &.{ named_group_secp256r1, named_group_x25519 },
        &.{
            .{ .group = named_group_secp256r1, .key = &p256_key },
            .{ .group = named_group_x25519, .key = &x25519_key },
        },
    );
    defer alloc.free(rec);

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .group_policy = .{ .allowed_named_groups = &.{named_group_x25519} },
    });
    defer server.deinit();
    try ingestRecordForTest(&server, rec);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, server.machine.state);

    const sh_rec = try alloc.dupe(u8, server.outbound_records.items[0]);
    defer alloc.free(sh_rec);
    const frame = try handshake.parseOne(sh_rec[5..]);
    var sh = try messages.ServerHello.decode(alloc, frame.body);
    defer sh.deinit(alloc);
    const ks = findExtensionData(sh.extensions, ext_key_share) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u16, named_group_x25519), @as(u16, @intCast(readU16(ks[0..2]))));
}

test "TLS-AUDIT: F-12 the same group twice in key_share is illegal_parameter" {
    const alloc = std.testing.allocator;
    const key_a = [_]u8{0x11} ** 32;
    const key_b = [_]u8{0x33} ** 32;
    const rec = try auditClientHelloWithKeyShares(
        alloc,
        &.{named_group_x25519},
        &.{
            .{ .group = named_group_x25519, .key = &key_a },
            .{ .group = named_group_x25519, .key = &key_b },
        },
    );
    defer alloc.free(rec);
    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
    });
    defer server.deinit();
    try amExpectFatalAlert(&server, rec, .illegal_parameter);
}

test "TLS-AUDIT: F-02 an RPK server with X.509 client auth checks the peer certificate type, not the server's" {
    const alloc = std.testing.allocator;
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(alloc);
    const server_public = [_]u8{0x61} ** 32;
    const server_spki = rpk.encodeEd25519SubjectPublicKeyInfo(server_public);
    const server_chain = [_][]const u8{server_spki[0..]};
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    const raw_offer = [_]u8{ 0x01, @intFromEnum(rpk.CertificateType.raw_public_key) };
    const x509_offer = [_]u8{ 0x01, @intFromEnum(rpk.CertificateType.x509) };

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = .{
            .certificate_type = .raw_public_key,
            .cert_chain_der = &server_chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = testSignCertificateVerify,
        },
        .peer_validation = .{
            .require_peer_certificate = true,
            .trust_store = &store,
            .now_unix = pskDeclineServerNow,
        },
    });
    defer server.deinit();

    const ch = try clientHelloRecordWithCertificateTypeOffers(alloc, client_kp.public_key, &raw_offer, &x509_offer);
    defer alloc.free(ch);
    try ingestRecordForTest(&server, ch);
    try std.testing.expect(server.negotiated_server_raw_public_key);
    try std.testing.expect(!server.negotiated_client_raw_public_key);

    // The client is expected to present an X.509 certificate chained to the
    // trust store; a self-made raw public key is not one.
    const attacker_spki = rpk.encodeEd25519SubjectPublicKeyInfo([_]u8{0x22} ** 32);
    const cert_rec = try amCertificateRecordFromDers(alloc, &[_][]const u8{attacker_spki[0..]});
    defer alloc.free(cert_rec);
    if (server.ingestRecord(cert_rec)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.CertificateEncodingInvalid, err);
    }
    try std.testing.expect(server.peer_raw_public_key_candidate == null);
    try std.testing.expect(!server.saw_peer_certificate);
}

test "TLS-AUDIT: F-03 a rejected client Certificate leaves no trace and a later Finished cannot complete the handshake" {
    const alloc = std.testing.allocator;
    var store = trust_store.TrustStore.initEmpty();
    defer store.deinit(alloc);
    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .server_credentials = testServerCredentials(),
        .peer_validation = .{
            .require_peer_certificate = true,
            .trust_store = &store,
            .now_unix = amClockFixed(1790000000),
        },
    });
    defer server.deinit();
    try ingestValidClientHelloForServer(&server);
    try std.testing.expectEqual(state.ConnectionState.wait_client_certificate_or_finished, server.machine.state);

    // An untrusted client certificate is refused.
    var chain = try amLoadPemCertChain(alloc, "relay-testdata/x509-matrix/leaf-ok.pem");
    defer chain.deinit(alloc);
    const cert_rec = try amCertificateRecordFromDers(alloc, chain.ders[0..1]);
    defer alloc.free(cert_rec);
    try std.testing.expectError(error.PeerCertificateValidationFailed, server.ingestRecord(cert_rec));
    try std.testing.expect(!server.saw_peer_certificate);
    try std.testing.expect(server.peer_leaf_certificate_der == null);
    try std.testing.expect(server.peer_raw_public_key_candidate == null);

    // A Finished with no accepted Certificate cannot complete the handshake.
    const fin = try validFinishedRecordForServer(&server, alloc);
    defer alloc.free(fin);
    try std.testing.expectError(error.MissingPeerCertificate, server.ingestRecord(fin));
    try std.testing.expect(server.machine.state != .connected);
}

test "TLS-AUDIT: F-13 a QUIC server sends a 20 KiB Certificate chain without RecordOverflow" {
    const alloc = std.testing.allocator;
    const big_cert = try alloc.alloc(u8, 20 * 1024);
    defer alloc.free(big_cert);
    @memset(big_cert, 0x30);
    const chain = [_][]const u8{big_cert[0..]};

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .server_credentials = .{
            .cert_chain_der = &chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = testSignCertificateVerify,
        },
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer server.deinit();

    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);
    var res = try server.ingestQuicHandshake(.initial, ch.payload);
    defer releaseIngestResult(&res);

    var saw_certificate = false;
    while (server.popOutboundQuicHandshake()) |popped| {
        var msg = popped;
        defer msg.deinit(alloc);
        if (msg.payload.len > 0 and msg.payload[0] == @intFromEnum(state.HandshakeType.certificate)) {
            try std.testing.expectEqual(QuicEncryptionLevel.handshake, msg.level);
            try std.testing.expect(msg.payload.len > 20 * 1024);
            saw_certificate = true;
        }
    }
    try std.testing.expect(saw_certificate);
}

test "TLS-AUDIT: FR1-3 a certificate chain framed exactly at the handshake limit is sent" {
    const alloc = std.testing.allocator;
    // Certificate body = 4 + (5 + cert.len); pick the DER so the framed body
    // is exactly the handshake message limit.
    const exact_cert_len = handshake.max_handshake_bytes - 4 - 5;
    const exact_cert = try alloc.alloc(u8, exact_cert_len);
    defer alloc.free(exact_cert);
    @memset(exact_cert, 0x30);
    const chain = [_][]const u8{exact_cert[0..]};

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .server_credentials = .{
            .certificate_type = .x509,
            .cert_chain_der = &chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = testSignCertificateVerify,
        },
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer server.deinit();

    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);
    var res = try server.ingestQuicHandshake(.initial, ch.payload);
    defer releaseIngestResult(&res);

    var saw_certificate = false;
    while (server.popOutboundQuicHandshake()) |popped| {
        var msg = popped;
        defer msg.deinit(alloc);
        if (msg.payload.len > 0 and msg.payload[0] == @intFromEnum(state.HandshakeType.certificate)) {
            // The QUIC handshake message is the 4-byte header plus the body.
            try std.testing.expectEqual(handshake.max_handshake_bytes + 4, msg.payload.len);
            saw_certificate = true;
        }
    }
    try std.testing.expect(saw_certificate);
}

test "TLS-AUDIT: F-13 a QUIC handshake message over the handshake message limit is refused" {
    const alloc = std.testing.allocator;
    const big_cert = try alloc.alloc(u8, handshake.max_handshake_bytes + 1);
    defer alloc.free(big_cert);
    @memset(big_cert, 0x30);
    const chain = [_][]const u8{big_cert[0..]};

    var server = Engine.init(alloc, .{
        .role = .server,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
        .server_credentials = .{
            .cert_chain_der = &chain,
            .signature_scheme = 0x0807,
            .sign_certificate_verify = testSignCertificateVerify,
        },
        .peer_validation = .{ .enforce_certificate_verify = false },
    });
    defer server.deinit();

    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);
    try std.testing.expectError(error.MessageTooLarge, server.ingestQuicHandshake(.initial, ch.payload));
}

test "TLS-AUDIT: F-10 a second HelloRetryRequest is unexpected_message" {
    const hrr = hrrServerHelloRecord();
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();

    var first = try engine.ingestRecord(&hrr);
    defer releaseIngestResult(&first);
    try std.testing.expectEqual(state.ConnectionState.wait_server_hello, engine.machine.state);

    // RFC 8446 §4.1.4: at most one HelloRetryRequest; a second is
    // unexpected_message.
    if (engine.ingestRecord(&hrr)) |ok| {
        var r = ok;
        releaseIngestResult(&r);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.IllegalTransition, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.unexpected_message, alert.description);
    }
}

test "TLS-AUDIT: F-11 the echoed legacy session id must match the client's" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const client_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    try engine.setClientX25519SecretKey(client_kp.secret_key);
    const server_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);

    // A ServerHello echoing a legacy session id this client never sent.
    var exts = try alloc.alloc(messages.Extension, 2);
    errdefer alloc.free(exts);
    const versions = try alloc.dupe(u8, &.{ 0x03, 0x04 });
    var key_share = try alloc.alloc(u8, 2 + 2 + 32);
    std.mem.writeInt(u16, key_share[0..2], named_group_x25519, .big);
    std.mem.writeInt(u16, key_share[2..4], 32, .big);
    @memcpy(key_share[4..], &server_kp.public_key);
    exts[0] = .{ .extension_type = ext_supported_versions, .data = versions };
    exts[1] = .{ .extension_type = ext_key_share, .data = key_share };
    var hello = messages.ServerHello{
        .random = [_]u8{0x11} ** 32,
        .session_id_echo = try alloc.dupe(u8, "\xaa\xbb"),
        .cipher_suite = 0x1301,
        .compression_method = 0x00,
        .extensions = exts,
    };
    defer hello.deinit(alloc);
    const body = try hello.encode(alloc);
    defer alloc.free(body);
    var rec = try alloc.alloc(u8, 5 + 4 + body.len);
    defer alloc.free(rec);
    rec[0] = @intFromEnum(record.ContentType.handshake);
    std.mem.writeInt(u16, rec[1..3], record.tls_legacy_record_version, .big);
    std.mem.writeInt(u16, rec[3..5], @intCast(4 + body.len), .big);
    rec[5] = @intFromEnum(state.HandshakeType.server_hello);
    const hs_len = handshake.writeU24(@intCast(body.len));
    @memcpy(rec[6..9], &hs_len);
    @memcpy(rec[9..], body);

    if (engine.ingestRecord(rec)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidSessionIdEcho, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.illegal_parameter, alert.description);
    }
}

test "TLS-AUDIT: F-11 a raw-public-key Certificate must have exactly one entry" {
    const alloc = std.testing.allocator;
    const advertised_key = try testEd25519KeyPair(0x81);
    const expected_raw_public_key = advertised_key.public_key.toBytes();
    const advertised_spki = rpk.encodeEd25519SubjectPublicKeyInfo(expected_raw_public_key);
    const raw_selection = [_]u8{@intFromEnum(rpk.CertificateType.raw_public_key)};

    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .peer_validation = .{ .expected_raw_public_key = expected_raw_public_key },
    });
    defer engine.deinit();
    try ingestValidServerHelloForClient(&engine);
    const ee = try encryptedExtensionsRecordWithCertificateTypeSelections(alloc, &raw_selection, null);
    defer alloc.free(ee);
    try ingestRecordForTest(&engine, ee);

    const cert = try amCertificateRecordFromDers(alloc, &[_][]const u8{ advertised_spki[0..], advertised_spki[0..] });
    defer alloc.free(cert);
    if (engine.ingestRecord(cert)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidCertificateMessage, err);
    }
    try std.testing.expect(engine.peer_raw_public_key_candidate == null);
    try std.testing.expect(!engine.saw_peer_certificate);
}

test "TLS-AUDIT: F-11 a NewSessionTicket with lifetime 0 is dropped and a lifetime above 604800 is capped" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = &.{0},
    });
    defer engine.deinit();
    engine.machine.state = .connected;

    var zero_rec = newSessionTicketRecord();
    std.mem.writeInt(u32, zero_rec[9..13], 0, .big);
    try ingestQuicForTest(&engine, .application, zero_rec[5..]);
    try std.testing.expect(engine.popNewSessionTicket() == null);

    var huge_rec = newSessionTicketRecord();
    std.mem.writeInt(u32, huge_rec[9..13], 0xFFFFFFFF, .big);
    try ingestQuicForTest(&engine, .application, huge_rec[5..]);
    var ticket = engine.popNewSessionTicket() orelse return error.TestUnexpectedResult;
    defer ticket.deinit(alloc);
    try std.testing.expectEqual(@as(u32, 604800), ticket.ticket_lifetime);
    try std.testing.expect(engine.popNewSessionTicket() == null);
}

test "TLS-AUDIT: F-06 a handshake header split across feeds is refused for the wrong level before its body is buffered" {
    const alloc = std.testing.allocator;
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    var sh: []u8 = undefined;
    var ee: []u8 = undefined;
    try auditQuicServerHelloAndEe(alloc, &server, &client, &sh, &ee);
    defer alloc.free(sh);
    defer alloc.free(ee);
    var sh_res = try client.ingestQuicHandshake(.initial, sh);
    defer releaseIngestResult(&sh_res);

    // First two bytes of the EncryptedExtensions header at Initial level.
    var first = try client.ingestQuicHandshake(.initial, ee[0..2]);
    defer releaseIngestResult(&first);
    try std.testing.expectEqual(@as(usize, 2), client.pending_handshake.items.len);

    // The last two header bytes at the same level: the type is not allowed
    // at Initial, so the feed is refused as soon as the header is complete,
    // before any body byte is buffered.
    if (client.ingestQuicHandshake(.initial, ee[2..4])) |ok| {
        var r = ok;
        releaseIngestResult(&r);
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.InvalidQuicHandshakeLevel, err);
    }
    try std.testing.expectEqual(@as(usize, 0), client.pending_handshake.items.len);
}

test "TLS-AUDIT: F-18 exportSecret rejects out.len above 255 * HashLen with InvalidConfiguration" {
    const alloc = std.testing.allocator;
    var engine = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    engine.exporter_master_secret = .{ .sha256 = [_]u8{0x11} ** 32 };

    const max_out = 255 * 32;
    const ok_buf = try alloc.alloc(u8, max_out);
    defer alloc.free(ok_buf);
    try engine.exportSecret("EXPORTER-test", "ctx", ok_buf);

    const too_big = try alloc.alloc(u8, max_out + 1);
    defer alloc.free(too_big);
    try std.testing.expectError(error.InvalidConfiguration, engine.exportSecret("EXPORTER-test", "ctx", too_big));

    var engine384 = Engine.init(alloc, .{
        .role = .client,
        .suite = .tls_aes_256_gcm_sha384,
    });
    defer engine384.deinit();
    engine384.exporter_master_secret = .{ .sha384 = [_]u8{0x22} ** 48 };
    const too_big384 = try alloc.alloc(u8, 255 * 48 + 1);
    defer alloc.free(too_big384);
    try std.testing.expectError(error.InvalidConfiguration, engine384.exportSecret("EXPORTER-test", "ctx", too_big384));
}

/// RFC 8446 §7 / RFC 9001 §4.9: erase an ephemeral key pair's private scalar
/// once its shared secret has been derived.
fn scrubKeyPairSecret(comptime KeyPair: type, kp: *KeyPair) void {
    std.crypto.secureZero(u8, &kp.secret_key);
}

test "TLS-AUDIT: F-15 zeroizeApplicationTrafficState scrubs the application secrets before clearing the slots" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
    });
    defer engine.deinit();
    const write_secret = [_]u8{0xa5} ** 32;
    const read_secret = [_]u8{0x5a} ** 32;
    engine.app_write_secret = .{ .sha256 = write_secret };
    engine.app_read_secret = .{ .sha256 = read_secret };
    // The slot is inline value storage; inspect its raw bytes before and
    // after the scrub.
    try std.testing.expect(std.mem.indexOfScalar(u8, std.mem.asBytes(&engine.app_write_secret), 0xa5) != null);
    try std.testing.expect(std.mem.indexOfScalar(u8, std.mem.asBytes(&engine.app_read_secret), 0x5a) != null);

    engine.zeroizeApplicationTrafficState();

    try std.testing.expect(engine.app_write_secret == null);
    try std.testing.expect(engine.app_read_secret == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, std.mem.asBytes(&engine.app_write_secret), 0xa5) == null);
    try std.testing.expect(std.mem.indexOfScalar(u8, std.mem.asBytes(&engine.app_read_secret), 0x5a) == null);
}

test "TLS-AUDIT: F-15 the ephemeral key-pair scrub erases the private key" {
    var x25519_kp = std.crypto.dh.X25519.KeyPair.generate(std.testing.io);
    try std.testing.expect(!std.mem.allEqual(u8, &x25519_kp.secret_key, 0));
    scrubKeyPairSecret(std.crypto.dh.X25519.KeyPair, &x25519_kp);
    try std.testing.expectEqual([_]u8{0} ** 32, x25519_kp.secret_key);

    var p256_kp = p256_ecdh.KeyPair.generate(std.testing.io);
    try std.testing.expect(!std.mem.allEqual(u8, &p256_kp.secret_key, 0));
    scrubKeyPairSecret(p256_ecdh.KeyPair, &p256_kp);
    try std.testing.expectEqual([_]u8{0} ** 32, p256_kp.secret_key);
}

test "TLS-AUDIT: F-19 a QUIC KeyUpdate after the handshake is unexpected_message" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
    });
    defer engine.deinit();
    engine.machine.state = .connected;
    const ku = keyUpdateRecord(.update_not_requested);
    if (engine.ingestQuicHandshake(.application, ku[5..])) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.UnexpectedQuicHandshakeMessage, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.unexpected_message, alert.description);
    }
}

test "TLS-AUDIT: F-19 EndOfEarlyData in QUIC mode is unexpected_message" {
    var engine = Engine.init(std.testing.allocator, .{
        .role = .client,
        .suite = .tls_aes_128_gcm_sha256,
        .quic_mode = true,
        .quic_transport_parameters = "\x01\x00",
    });
    defer engine.deinit();
    // Handshake type 5 (EndOfEarlyData), empty body.
    const eoed = [_]u8{ 0x05, 0x00, 0x00, 0x00 };
    if (engine.ingestQuicHandshake(.application, &eoed)) |_| {
        return error.TestUnexpectedResult;
    } else |err| {
        try std.testing.expectEqual(error.UnexpectedQuicHandshakeMessage, err);
        const alert = classifyErrorAlert(err);
        try std.testing.expectEqual(alerts.AlertLevel.fatal, alert.level);
        try std.testing.expectEqual(alerts.AlertDescription.unexpected_message, alert.description);
    }
}

fn oomDrainOutbound(engine: *Engine, alloc: std.mem.Allocator) void {
    while (engine.popOutboundQuicHandshake()) |frame| {
        var f = frame;
        f.deinit(alloc);
    }
    while (engine.popOutboundRecord()) |rec| alloc.free(rec);
}

fn oomClientBeginImpl(alloc: std.mem.Allocator) !void {
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    ch.deinit(alloc);
    try std.testing.expect(client.popOutboundQuicHandshake() == null);
}

fn oomServerFlightImpl(alloc: std.mem.Allocator) !void {
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);
    var res = try server.ingestQuicHandshake(.initial, ch.payload);
    releaseIngestResult(&res);
    oomDrainOutbound(&server, alloc);
}

fn oomFullHandshakeImpl(alloc: std.mem.Allocator) !void {
    var client = auditQuicClientEngine(alloc);
    defer client.deinit();
    var server = auditQuicServerEngine(alloc);
    defer server.deinit();
    try client.beginQuicClientHandshake(.{ .alpn_protocol = "h3" });
    var ch = client.popOutboundQuicHandshake() orelse return error.TestUnexpectedResult;
    defer ch.deinit(alloc);
    var sres = try server.ingestQuicHandshake(.initial, ch.payload);
    releaseIngestResult(&sres);
    var first = true;
    while (server.popOutboundQuicHandshake()) |frame| {
        var f = frame;
        defer f.deinit(alloc);
        const level: QuicEncryptionLevel = if (first) .initial else .handshake;
        first = false;
        var r = try client.ingestQuicHandshake(level, f.payload);
        releaseIngestResult(&r);
    }
    try client.queueQuicClientFinished();
    while (client.popOutboundQuicHandshake()) |frame| {
        var f = frame;
        defer f.deinit(alloc);
        var r = try server.ingestQuicHandshake(.handshake, f.payload);
        releaseIngestResult(&r);
    }
    try std.testing.expectEqual(state.ConnectionState.connected, client.machine.state);
    try std.testing.expectEqual(state.ConnectionState.connected, server.machine.state);
    oomDrainOutbound(&client, alloc);
    oomDrainOutbound(&server, alloc);
}

test "zigtls-oom: client handshake start survives every single allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, oomClientBeginImpl, .{});
}

test "zigtls-oom: server flight survives every single allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, oomServerFlightImpl, .{});
}

test "zigtls-oom: full QUIC handshake survives every single allocation failure" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, oomFullHandshakeImpl, .{});
}
