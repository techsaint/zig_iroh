//! iroh-docs data model + signed records (S1) + in-memory replica store (S2)
//! + range-based set reconciliation (S3 ranger) + `/iroh-sync/1` postcard
//! wire (S4) + live QUIC ProtocolHandler (S6) + DocsApi/Doc (S7).

const std = @import("std");

pub const keys = @import("keys.zig");
pub const record = @import("record.zig");
pub const store = @import("store.zig");
pub const ranger = @import("ranger.zig");
pub const sync_wire = @import("sync_wire.zig");
pub const net = @import("net.zig");
pub const api = @import("api.zig");
pub const query = @import("query.zig");
pub const fs = @import("fs.zig");
pub const ticket = @import("ticket.zig");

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
pub const Handler = net.Handler;
pub const AcceptOutcome = net.AcceptOutcome;
pub const SyncStats = net.SyncStats;
pub const DocsApi = api.DocsApi;
pub const Doc = api.Doc;
pub const Capability = api.Capability;
pub const DocTicket = api.DocTicket;

test {
    _ = keys;
    _ = record;
    _ = store;
    _ = ranger;
    _ = sync_wire;
    _ = net;
    _ = api;
    _ = query;
    _ = fs;
    _ = ticket;
    _ = @import("fixtures.zig");
    _ = @import("store_fixtures.zig");
    _ = @import("ranger_fixtures.zig");
    _ = @import("wire_fixtures.zig");
}
