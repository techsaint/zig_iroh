pub const alerts = @import("tls13/alerts.zig");
pub const certificate_validation = @import("tls13/certificate_validation.zig");
pub const early_data = @import("tls13/early_data.zig");
pub const fuzz = @import("tls13/fuzz.zig");
pub const handshake = @import("tls13/handshake.zig");
pub const keyschedule = @import("tls13/keyschedule.zig");
pub const messages = @import("tls13/messages.zig");
pub const ocsp = @import("tls13/ocsp.zig");
pub const p256_ecdh = @import("tls13/p256_ecdh.zig");
pub const record = @import("tls13/record.zig");
pub const rpk = @import("tls13/rpk.zig");
pub const session = @import("tls13/session.zig");
pub const state = @import("tls13/state.zig");
pub const ticket_keys = @import("tls13/ticket_keys.zig");
pub const trust_store = @import("tls13/trust_store.zig");

test {
    // P5 collection: nested unit tests only run when the decls are referenced
    // from a test block. session + ticket_keys hold the SEC-6 / COV-5
    // zeroization memory-state proofs; without these refs a product suite can
    // green while the wipe tests never execute.
    _ = p256_ecdh;
    _ = rpk;
    _ = session;
    _ = ticket_keys;
    // A filtered step does not analyze session's own tests and so never reaches the files session imports: name
    // them here, or their tests are silently left out.
    _ = alerts;
    _ = handshake;
    _ = messages;
    _ = state;
}
