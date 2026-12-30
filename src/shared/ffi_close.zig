//! FR3 §3.6: FFI box-owned close-read record.
//!
//! One heap-allocated record per boxed FFI connection. While the connection is
//! live the engine wrapper slot owns an intrusive doubly linked list of these
//! records; every terminal capture copies the final record into each linked
//! box and unlinks it in the same engine critical section. Lock order is
//! engine lock -> box mutex; poll releases the box mutex before any engine
//! call. The immutable NodeId/ALPN/IO snapshots stay valid after wrapper reuse,
//! so a boxed handle never reads a newer occupant's state.

const std = @import("std");
const key = @import("key.zig");
const limits = @import("limits.zig");

/// Maximum retained close-reason bytes (matches the authenticated peer close
/// ceiling `shared.limits.max_datagram`, 8192).
pub const max_reason_len: usize = limits.max_datagram;

pub const AcquireOutcome = enum { open, terminal, stale };

pub const ReadResult = struct {
    closed: bool,
    code: u64,
    needed: usize,
    copied: bool,
};

pub const CloseRead = struct {
    /// Box-private mutex. Always acquired AFTER the engine lock and never held
    /// across an engine call.
    mutex: std.Io.Mutex = .init,
    /// Immutable endpoint IO snapshot (the endpoint's own io instance).
    io: std.Io = undefined,
    closed: bool = false,
    code: u64 = 0,
    reason_len: usize = 0,
    reason: [max_reason_len]u8 = undefined,
    /// Immutable boxing-time metadata snapshots.
    node_id: key.NodeId = std.mem.zeroes(key.NodeId),
    alpn_storage: [64]u8 = undefined,
    alpn_len: usize = 0,
    /// Intrusive list links owned by the engine wrapper slot (engine lock).
    prev: ?*CloseRead = null,
    next: ?*CloseRead = null,
    /// True while linked into the wrapper slot's intrusive list. FR3c A-N3:
    /// atomic so a reap/unlink caller thread may read it without the engine
    /// lock; writers hold the engine lock (noq) or run on the loop (pico).
    linked: std.atomic.Value(bool) = .init(false),
};
