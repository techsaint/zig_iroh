//! tls-picotls — the picotls TLS backend module (`tls_backend` role).
//!
//! Fork-isolation S6: presents the uniform Session surface over the relocated
//! picotls adapter. Capability methods that zigtls alone implements derive
//! from `caps` — the declared capability set is the single source of truth
//! (see the adapter's comptime coherence pin) — zero crypto-semantic change.

const shared = @import("shared");
const tls = shared.tls_contract;

pub const backend_id: tls.Backend = .picotls;

/// The declared capability set lives in the adapter (its Session shims return
/// it); re-exported here so `engine-noq/crypto.zig` reads one place.
pub const caps = picotls_adapter.caps;

/// Zero-size stand-ins — exactly today's `else struct {}` collapse for a
/// picotls product, relocated into the backend module.
pub const Types: tls.BackendTypes = .{
    .ResumptionTicket = tls.EmptyType,
    .TicketKeyManager = tls.EmptyType,
    .ReplayFilter = tls.EmptyType,
    .TrustStore = tls.EmptyType,
    .OcspResponseView = tls.EmptyType,
    .NewSessionTicketInfo = tls.EmptyType,
};

pub const Config = tls.ConfigFor(Types);

const picotls_adapter = @import("crypto_picotls.zig");

/// Uniform Session surface = the existing PicotlsSession (capability shims
/// derive from `caps`; values match the pre-S6 TlsSession picotls arm).
pub const Session = picotls_adapter.PicotlsSession;
pub const PicotlsSession = picotls_adapter.PicotlsSession;
pub const EndpointHandshake = picotls_adapter.EndpointHandshake;

// Re-export contract types so engine-noq/crypto.zig can alias one place.
pub const Error = tls.Error;
pub const Role = tls.Role;
pub const Backend = tls.Backend;
pub const Direction = tls.Direction;
pub const Epoch = tls.Epoch;
pub const max_epoch = tls.max_epoch;
pub const max_secret_len = tls.max_secret_len;
pub const TrafficSecret = tls.TrafficSecret;
pub const quic_transport_parameters_ext = tls.quic_transport_parameters_ext;
pub const SignatureScheme = tls.SignatureScheme;
pub const SigningKey = tls.SigningKey;
pub const X509ServerIdentity = tls.X509ServerIdentity;
pub const HandshakeOutput = tls.HandshakeOutput;
pub const Caps = tls.Caps;
pub const BackendTypes = tls.BackendTypes;

// Historical type names (collapse to zero-size on picotls).
pub const ZigtlsResumptionTicket = Types.ResumptionTicket;
pub const ZigtlsTicketKeyManager = Types.TicketKeyManager;
pub const ZigtlsTicketKey = tls.EmptyType;
pub const ZigtlsReplayFilter = Types.ReplayFilter;
pub const ZigtlsTrustStore = Types.TrustStore;
pub const ZigtlsOcspResponseView = Types.OcspResponseView;

comptime {
    tls.verifyBackend(@This());
}

test {
    _ = picotls_adapter;
    _ = Session;
}
