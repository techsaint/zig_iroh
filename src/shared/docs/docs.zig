//! iroh-docs data model + signed records (S1) + in-memory replica store (S2)
//! + range-based set reconciliation (S3 ranger) + `/iroh-sync/1` postcard
//! wire (S4).
//!
//! Types and dual Ed25519 over the canonical Entry encoding, a memory store
//! with insert/get/query and latest-wins, in-memory ranger over that store,
//! and Init/Sync/Abort postcard + 4-byte BE length prefix. No Doc/DocsApi,
//! no live QUIC handler, no fs/redb backend.

const std = @import("std");

pub const keys = @import("keys.zig");
pub const record = @import("record.zig");
pub const store = @import("store.zig");
pub const ranger = @import("ranger.zig");
pub const sync_wire = @import("sync_wire.zig");

pub const Author = keys.Author;
pub const AuthorId = keys.AuthorId;
pub const NamespaceSecret = keys.NamespaceSecret;
pub const NamespaceId = keys.NamespaceId;
pub const Record = record.Record;
pub const Entry = record.Entry;
pub const SignedEntry = record.SignedEntry;
pub const MemoryStore = store.MemoryStore;
pub const Query = store.Query;
pub const InsertOutcome = store.InsertOutcome;
pub const Fingerprint = ranger.Fingerprint;
pub const ALPN = sync_wire.ALPN;
pub const AbortReason = sync_wire.AbortReason;

test {
    _ = keys;
    _ = record;
    _ = store;
    _ = ranger;
    _ = sync_wire;
    _ = @import("fixtures.zig");
    _ = @import("store_fixtures.zig");
    _ = @import("ranger_fixtures.zig");
    _ = @import("wire_fixtures.zig");
}
