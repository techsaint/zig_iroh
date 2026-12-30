//! crypto_wire_tests — test-only aggregation root for the 6 crypto-wire files.
//!
//! The tier-0 crypto-wire flip gate needs a test binary that collects ONLY the
//! crypto-wire surface's own unit tests — the 6 files
//! `src/shared/{hash,key,addr,ticket,base_postcard,uts46}.zig` (plus their
//! transitive std-only closure `iroh_base_fixtures.zig` + `uts46_tables.zig`) —
//! WITHOUT importing the shared module's transport/TLS/engine closure.
//!
//! This is the precise-scope mechanism (option b, not a name filter): the 6
//! test declarations are plain unqualified strings (e.g. `"hash of empty input
//! matches iroh Hash::EMPTY"`, `"CustomAddr display and binary forms…"`), so a
//! `--test-filter` on the shared module could accidentally catch a transport
//! test whose name contains "addr"/"key" as a substring. Importing the 6 files
//! DIRECTLY (never `shared/root.zig`) collects exactly their tests by
//! construction: endpoint/relay/magicsock/protocol/blobs/discovery/gossip/
//! portmapper are structurally absent, so a transport/TLS failure (e.g. the
//! `[server] TLS handshake failed: error.TlsHandshakeFailed` endpoint test) can
//! never block the crypto-wire flip.
//!
//! Because this file imports the 6 files directly (not `shared/root.zig`), it
//! does NOT reach the `transport` door → engine → picoquic/picotls C closure.
//! The 6 files themselves import only `std` + each other (verified: their full
//! `@import` set is `std`, `iroh_base_fixtures.zig`, `key.zig`, `addr.zig`,
//! `uts46.zig`, `uts46_tables.zig` — no `build_options`, no `product_flags`).
//!
//! Do NOT add any `@import` of a file outside the 6-file closure to this root:
//! that would silently re-scope the gate. The build.zig `test-cryptowire` step
//! is the only consumer.

test {
    _ = @import("hash.zig");
    _ = @import("key.zig");
    _ = @import("addr.zig");
    _ = @import("ticket.zig");
    _ = @import("base_postcard.zig");
    _ = @import("uts46.zig");
}
