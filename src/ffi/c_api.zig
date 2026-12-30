//! Additive C projection over the real Zig `Endpoint` facade.
//!
//! The stable `create` / `node_id` / `close` symbols remain unchanged. The
//! extended surface is intentionally explicit about ownership: endpoints,
//! connections, and streams are individually reaped by their matching C API.
//! It exists so Rust can exercise iroh's public behavioral tests against the
//! product, not to emulate a Rust runtime inside Zig.

const std = @import("std");
const builtin = @import("builtin");
const zig_iroh = @import("zig_iroh");
const build_options = @import("build_options");
const Endpoint = zig_iroh.Endpoint;
const EndpointConnection = zig_iroh.EndpointConnection;
const EndpointAddr = zig_iroh.EndpointAddr;
const NodeId = zig_iroh.NodeId;
const GossipApi = zig_iroh.gossip.GossipApi;
const GossipTopic = zig_iroh.gossip.api.GossipTopic;
const GossipEvent = zig_iroh.gossip.api.Event;
const transport_factory = zig_iroh.transport_factory;
const BlobStore = zig_iroh.blobs.MemStore;
const blob_get = zig_iroh.blobs.get;
const blob_bao = zig_iroh.blobs.bao;
const range_spec = zig_iroh.blobs.range_spec;
const Hash = zig_iroh.Hash;
const AtomicU64 = @import("shared").atomic_u64.AtomicU64;
const net = std.Io.net;
const ip_text = @import("shared").ip_text;

const version_string: [:0]const u8 = build_options.version ++ "\x00";

const IROH_OK: c_int = 0;
const IROH_ERR_INVALID: c_int = -1;
const IROH_ERR_BUFFER_TOO_SMALL: c_int = -2;
const IROH_ERR_INIT: c_int = -3;
const IROH_ERR_NOMEM: c_int = -4;
const IROH_ERR_IO: c_int = -5;
const IROH_ERR_PARSE: c_int = -6;
/// A wait limit set by `iroh_*_set_timeout_ms` / `iroh_connection_set_accept_timeout_ms`
/// ran out. The stream/connection is not broken: a later call continues.
const IROH_ERR_TIMEOUT: c_int = -7;

/// One process-wide runtime is mandatory for concurrent endpoint use. A second
/// `Io.Threaded` installs a competing process signal/pool state and has caused
/// a concurrent accept/connect SEGV. It intentionally lives for process life.
var global_threaded: std.Io.Threaded = undefined;
var global_io_ready: std.atomic.Value(bool) = .init(false);
var global_io_lock: std.atomic.Value(u8) = .init(0);

/// FR3 §9.0 / §9.3 test counters. Compiled only under `builtin.is_test` and
/// atomic: production threads (serve loop, filter bridge, finalizers) update
/// them concurrently, so plain globals would race. Production `ffi` builds
/// contain none of them. The record counters count ONLY the close-read
/// record (boxConnection/finalizeConnectionBox); the incoming-filter record
/// is a different allocation with its own lifecycle and is not counted here.
var fr3_box_alloc_count: std.atomic.Value(usize) = .init(0);
var fr3_box_free_count: std.atomic.Value(usize) = .init(0);
var fr3_record_alloc_count: std.atomic.Value(usize) = .init(0);
var fr3_record_free_count: std.atomic.Value(usize) = .init(0);
// FR3 nit: the production `fr3_endpoint_finalize_count` is gone; the
// test-only `fr3_test_endpoint_finalize_count` below does the same job and
// is compiled out of release products. (One reader adjusted to it.)

fn fr3CountBoxAlloc() void {
    if (comptime builtin.is_test) _ = fr3_box_alloc_count.fetchAdd(1, .acq_rel);
}
fn fr3CountBoxAllocUndo() void {
    if (comptime builtin.is_test) _ = fr3_box_alloc_count.fetchSub(1, .acq_rel);
}
fn fr3CountBoxFree() void {
    if (comptime builtin.is_test) _ = fr3_box_free_count.fetchAdd(1, .acq_rel);
}
fn fr3CountRecordAlloc() void {
    if (comptime builtin.is_test) _ = fr3_record_alloc_count.fetchAdd(1, .acq_rel);
}
fn fr3CountRecordAllocUndo() void {
    if (comptime builtin.is_test) _ = fr3_record_alloc_count.fetchSub(1, .acq_rel);
}
fn fr3CountRecordFree() void {
    if (comptime builtin.is_test) _ = fr3_record_free_count.fetchAdd(1, .acq_rel);
}

/// FR3 R1 test observability (incremented only under `builtin.is_test`): the
/// test proves finalization is deferred until an entered call returns without
/// ever dereferencing memory that a broken implementation may already have freed.
var fr3_test_recv_stream_finalize_count: std.atomic.Value(usize) = .init(0);
var fr3_test_blob_store_finalize_count: std.atomic.Value(usize) = .init(0);
var fr3_test_gossip_finalize_count: std.atomic.Value(usize) = .init(0);
var fr3_test_endpoint_finalize_count: std.atomic.Value(usize) = .init(0);
var fr3_test_connection_finalize_count: std.atomic.Value(usize) = .init(0);
var fr3_test_detached_finalize_count: std.atomic.Value(usize) = .init(0);

/// One reusable test-only one-shot gate. `armPark` makes the first `hit` park
/// until `release`; `armSignal` only records entry. Distinct instantiations are
/// independent, so parallel tests do not share the one shot. The tag must be
/// used inside the returned struct: it becomes a field type, so distinct tags
/// yield distinct types with distinct statics (an unused tag collapses every
/// instantiation to one type with shared state).
fn Fr3TestGate(comptime Tag: type) type {
    return if (builtin.is_test) struct {
        tag: Tag = .{},
        const Mode = enum { park, signal };
        var spin: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
        var mode: ?Mode = null;
        var entered_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
        var released_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

        fn lock() void {
            while (spin.cmpxchgWeak(0, 1, .acq_rel, .acquire) != null) std.atomic.spinLoopHint();
        }
        fn unlock() void {
            spin.store(0, .release);
        }
        pub fn reset() void {
            lock();
            mode = null;
            entered_flag.store(false, .release);
            released_flag.store(false, .release);
            unlock();
        }
        fn arm(m: Mode) void {
            lock();
            mode = m;
            entered_flag.store(false, .release);
            released_flag.store(false, .release);
            unlock();
        }
        pub fn armPark() void {
            arm(.park);
        }
        pub fn armSignal() void {
            arm(.signal);
        }
        pub fn entered() bool {
            return entered_flag.load(.acquire);
        }
        /// FR3E: true while a one-shot is armed (mode set, not yet hit).
        pub fn armed() bool {
            lock();
            defer unlock();
            return mode != null;
        }
        pub fn release() void {
            released_flag.store(true, .release);
        }
        fn hit() void {
            lock();
            const m = mode orelse {
                unlock();
                return;
            };
            mode = null;
            unlock();
            entered_flag.store(true, .release);
            if (m == .park) {
                var spins: usize = 0;
                while (!released_flag.load(.acquire)) {
                    spins += 1;
                    if ((spins & 0xff) == 0) std.Thread.yield() catch {};
                    std.atomic.spinLoopHint();
                }
            }
        }
    } else struct {};
}

const FfiRecvReadGate = Fr3TestGate(struct { recv_read: u8 = 0 });
const FfiBlobServeGate = Fr3TestGate(struct { blob_serve: u8 = 0 });
const FfiGossipPumpGate = Fr3TestGate(struct { gossip_pump: u8 = 0 });
const FfiServeBoxGate = Fr3TestGate(struct { serve_box: u8 = 0 });
/// FR3E fault-A proof hook (test-only; compiled out of the library): when
/// armed, the next boxConnection fails at the boxed allocation, after the
/// checked acquire and outside the serve callback. Compiled out unless
/// builtin.is_test, like every Fr3TestGate.
const FfiServeBoxFailGate = Fr3TestGate(struct { serve_box_fail: u8 = 0 });

/// FR3 §9.3 F4: test-only pre-close gate in the FFI close worker. The worker
/// parks BEFORE `conn.close`, outside the engine lock (no pump_mu / no pico
/// loop), so a second thread can poll and reap the box concurrently.
const Fr3PreCloseGate = struct {
    entered: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
};
var fr3_pre_close_gate: ?*Fr3PreCloseGate = null;

/// Test-only (builtin.is_test; compiled out of production): deterministic seam
/// for the L6 FR2 required-2 proof. `getBlobToBuffer`'s blocking worker calls
/// `hit` after it captured its endpoint reference and before it touches engine
/// memory. `armPark` parks the first caller until `release()`; `armSignal`
/// records entry and continues. After a park the worker checks the shared
/// endpoint-destroyed marker (`ConnectionPinPause.wasDestroyedDuring`) so a
/// pin-less mutant fails closed instead of dereferencing freed memory.
const FfiBlockingReadGate = if (builtin.is_test) struct {
    const Mode = enum { park, signal };
    var spin: std.atomic.Value(u32) = std.atomic.Value(u32).init(0);
    var mode: ?Mode = null;
    var entered_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);
    var released_flag: std.atomic.Value(bool) = std.atomic.Value(bool).init(false);

    fn lock() void {
        while (spin.cmpxchgWeak(0, 1, .acq_rel, .acquire) != null) std.atomic.spinLoopHint();
    }
    fn unlock() void {
        spin.store(0, .release);
    }
    pub fn reset() void {
        lock();
        mode = null;
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        unlock();
    }
    fn arm(m: Mode) void {
        lock();
        mode = m;
        entered_flag.store(false, .release);
        released_flag.store(false, .release);
        unlock();
    }
    pub fn armPark() void {
        arm(.park);
    }
    pub fn armSignal() void {
        arm(.signal);
    }
    pub fn entered() bool {
        return entered_flag.load(.acquire);
    }
    pub fn release() void {
        released_flag.store(true, .release);
    }
    /// Returns true for the first caller after `arm` (in park mode, after
    /// `release()`).
    fn hit() bool {
        lock();
        const m = mode orelse {
            unlock();
            return false;
        };
        mode = null;
        unlock();
        entered_flag.store(true, .release);
        if (m == .park) {
            var spins: usize = 0;
            while (!released_flag.load(.acquire)) {
                spins += 1;
                if ((spins & 0xff) == 0) std.Thread.yield() catch {};
                std.atomic.spinLoopHint();
            }
        }
        return true;
    }
} else struct {};

fn ffiIo() std.Io {
    if (global_io_ready.load(.acquire)) return global_threaded.io();
    while (global_io_lock.cmpxchgStrong(0, 1, .acq_rel, .acquire) != null) {
        std.atomic.spinLoopHint();
    }
    defer global_io_lock.store(0, .release);
    if (!global_io_ready.load(.acquire)) {
        global_threaded = std.Io.Threaded.init(std.heap.c_allocator, .{});
        global_io_ready.store(true, .release);
    }
    return global_threaded.io();
}

pub const CEndpointOptions = extern struct {
    bind_ip_port: ?[*:0]const u8,
    alpns: ?[*]const ?[*:0]const u8,
    alpns_len: usize,
    /// Optional custom relay URL. When present the endpoint owns a real relay
    /// client and `iroh_endpoint_online` waits for it to attach.
    relay_url: ?[*:0]const u8,
};

/// L6 T1-4 versioned endpoint options (v2): `struct_size` MUST equal
/// `@sizeOf(CEndpointOptionsV2)`; an old `iroh_endpoint_options_t` (v1) can
/// never be reinterpreted as v2. Adds the explicit peer policy field
/// `refuse_unknown_peers` (FR3 R10; the constructor has not shipped, so the
/// field replaces `accept_unknown_peer`): 0 = accept any authenticated peer
/// (default; a zeroed struct gives the default), 1 = refuse unpinned peers.
const CEndpointOptionsV2 = extern struct {
    struct_size: usize,
    bind_ip_port: ?[*:0]const u8,
    alpns: ?[*]const ?[*:0]const u8,
    alpns_len: usize,
    relay_url: ?[*:0]const u8,
    refuse_unknown_peers: c_int,
};

comptime {
    // ABI: the v1 `iroh_endpoint_options_t` layout is the shipped header's
    // four pointer-sized fields, unchanged (compile-time gate vs the header).
    if (@sizeOf(CEndpointOptions) != 4 * @sizeOf(usize)) @compileError("iroh_endpoint_options_t ABI drift");
    if (@offsetOf(CEndpointOptions, "bind_ip_port") != 0) @compileError("iroh_endpoint_options_t ABI drift");
    if (@offsetOf(CEndpointOptions, "alpns") != @sizeOf(usize)) @compileError("iroh_endpoint_options_t ABI drift");
    if (@offsetOf(CEndpointOptions, "alpns_len") != 2 * @sizeOf(usize)) @compileError("iroh_endpoint_options_t ABI drift");
    if (@offsetOf(CEndpointOptions, "relay_url") != 3 * @sizeOf(usize)) @compileError("iroh_endpoint_options_t ABI drift");
    // v2: the size/version prefix is the first field and the struct grows.
    if (@offsetOf(CEndpointOptionsV2, "struct_size") != 0) @compileError("iroh_endpoint_options_v2_t ABI drift");
    if (@sizeOf(CEndpointOptionsV2) <= @sizeOf(CEndpointOptions)) @compileError("iroh_endpoint_options_v2_t must be larger than v1");
}

const AcceptCallback = *const fn (?*anyopaque, ?*anyopaque) callconv(.c) c_int;
/// Pre-handshake filter callback: 0 accept, 1 retry, 2 reject, 3 ignore.
const IncomingFilterCallback = *const fn (?*anyopaque, c_int) callconv(.c) c_int;

const FfiCallbackKind = enum { incoming_filter, serve };
threadlocal var ffi_callback_kind: ?FfiCallbackKind = null;
/// Coordinator fault A: the whole serve LOOP thread (not only the serve
/// callback) must never run endpoint finalization, which joins it. Set at
/// `serveLoop` entry, cleared at exit. The callback kind above stays for
/// what it decides (which calls the callback may make).
threadlocal var ffi_on_serve_thread: bool = false;
threadlocal var ffi_filter_close_requested: bool = false;

const HandleKind = enum { endpoint, connection, send_stream, recv_stream, blob_store, gossip, gossip_topic };
const HandleAccess = enum { local, engine, lifecycle, stop_serve };

const lifetime_stop_bit: u64 = @as(u64, 1) << 63;
const lifetime_owner_bit: u64 = @as(u64, 1) << 62;
const lifetime_count_mask: u64 = lifetime_owner_bit - 1;

/// One refcounted lifetime word for every C handle box. The low bits are the
/// count; bit 63 rejects new normal calls (`stop`), bit 62 is the dropped
/// owner reference. Keeping both transitions in this one word makes entry and
/// close indivisible: an entry either increments before close is published or
/// fails afterwards. `AtomicU64` is the project wrapper, so 32-bit products use
/// its mutex-backed implementation rather than a non-native u64 atomic.
const Lifetime = struct {
    state: AtomicU64,
    kind: HandleKind,
    finalizer: *const fn (*Lifetime) void,
    parent: ?*Lifetime,
};

fn initLifetime(lt: *Lifetime, kind: HandleKind, finalizer: *const fn (*Lifetime) void, parent: ?*Lifetime) void {
    lt.* = .{
        .state = AtomicU64.init(1),
        .kind = kind,
        .finalizer = finalizer,
        .parent = parent,
    };
    if (parent) |p| retainLifetime(p);
}

fn retainLifetime(lt: *Lifetime) void {
    const prior = lt.state.fetchAdd(1, .acq_rel);
    std.debug.assert((prior & lifetime_count_mask) != lifetime_count_mask);
}

fn acquireLifetime(lt: *Lifetime, access: HandleAccess) bool {
    const allow_stopped = access == .lifecycle or access == .stop_serve;
    var current = lt.state.load(.acquire);
    while (true) {
        if ((current & lifetime_owner_bit) != 0) return false;
        if (!allow_stopped and (current & lifetime_stop_bit) != 0) return false;
        if ((current & lifetime_count_mask) == lifetime_count_mask) return false;
        if (lt.state.cmpxchgWeak(current, current + 1, .acq_rel, .acquire)) |failed| {
            current = failed;
        } else return true;
    }
}

fn markLifetimeStopped(lt: *Lifetime) void {
    var current = lt.state.load(.acquire);
    while ((current & lifetime_stop_bit) == 0) {
        if (lt.state.cmpxchgWeak(current, current | lifetime_stop_bit, .acq_rel, .acquire)) |failed| {
            current = failed;
        } else return;
    }
}

fn lifetimeStopped(lt: *const Lifetime) bool {
    return (lt.state.load(.acquire) & lifetime_stop_bit) != 0;
}

/// Publish stop+owner-closed in one atomic step. Does NOT decrement: the
/// caller that wins this publication releases the owner count (directly, or
/// through `closeLifetimeOwnerAndRelease`), so the count reaches zero
/// exactly when the last entered call also returns. False means an earlier
/// close/reap already published the bits; that caller must not release
/// again (the bits are published, but no count belongs to it).
fn closeLifetimeOwner(lt: *Lifetime) bool {
    var current = lt.state.load(.acquire);
    while (true) {
        if ((current & lifetime_owner_bit) != 0) return false;
        std.debug.assert((current & lifetime_count_mask) != 0);
        const next = current | lifetime_stop_bit | lifetime_owner_bit;
        if (lt.state.cmpxchgWeak(current, next, .acq_rel, .acquire)) |failed| {
            current = failed;
        } else return true;
    }
}

fn releaseLifetime(lt: *Lifetime) void {
    var current = lt.state.load(.acquire);
    while (true) {
        const count = current & lifetime_count_mask;
        // Releasing at count zero is a bug in this file (a double release or
        // a release without a matching acquire/retain): the count can only
        // reach zero through the unique zero transition below, after which
        // no holder remains to release. Assert instead of tolerating, so
        // the next bug of this kind cannot hide behind a silent no-op.
        std.debug.assert(count != 0);
        if (lt.state.cmpxchgWeak(current, current - 1, .acq_rel, .acquire)) |failed| {
            current = failed;
            continue;
        }
        if (count == 1) finalizeLifetime(lt);
        return;
    }
}

/// Drop the owner reference exactly once. Only the caller that wins the
/// owner-closed publication releases its count; a second close/reap finds
/// the bits already set and does nothing (it must not consume a running
/// call's or a child's count and free the box under them). Returns whether
/// this caller was the one that published the bits.
fn closeLifetimeOwnerAndRelease(lt: *Lifetime) bool {
    if (!closeLifetimeOwner(lt)) return false;
    releaseLifetime(lt);
    return true;
}

fn finishLifetime(lt: *Lifetime) void {
    const parent = lt.parent;
    lt.finalizer(lt);
    if (parent) |p| releaseLifetime(p);
}

fn finalizeLifetimeDetached(lt: *Lifetime) void {
    if (comptime builtin.is_test) _ = fr3_test_detached_finalize_count.fetchAdd(1, .acq_rel);
    finishLifetime(lt);
}

fn finalizeLifetime(lt: *Lifetime) void {
    // Only the ENDPOINT final teardown must leave a thread it joins or an
    // engine lock it waits for: the serve-loop thread (fault A — the last
    // count can drop in `boxConnection`'s defer OUTSIDE the callback, where
    // the callback kind is null) and the incoming-filter thread.
    // joins the serve thread (the serve callback runs on it) and waits for
    // the engine (the incoming filter runs inside it). Connection/stream
    // finalizers reached from the serve callback run inline there — their
    // reset/stop is prompt, as before R1. Inside the filter every finalizer
    // still defers: noq holds its engine lock (pump_mu) while the filter
    // runs and picoquic invokes the filter on its loop, so an engine-touching
    // finalizer would deadlock or stall the loop.
    const defer_to_library_thread = ffi_callback_kind == .incoming_filter or
        (ffi_on_serve_thread and lt.kind == .endpoint) or
        (ffi_callback_kind == .serve and lt.kind == .endpoint);
    if (defer_to_library_thread) {
        if (std.Thread.spawn(.{}, finalizeLifetimeDetached, .{lt})) |thread| {
            thread.detach();
            return;
        } else |_| {
            // Never join the current thread and never free memory under it. This
            // resource-exhaustion path deliberately leaks the box; its stop bits
            // are already published, so no new work can enter it.
            std.log.scoped(.iroh_ffi).err("callback finalizer thread spawn failed; leaking stopped handle", .{});
            return;
        }
    }
    finishLifetime(lt);
}

const IncomingFilterRecord = struct {
    callback: IncomingFilterCallback,
    context: ?*anyopaque,
};

const FfiEndpoint = struct {
    lifetime: Lifetime,
    ep: *Endpoint,
    serve_stop: std.atomic.Value(bool) = .init(false),
    serve_mu: std.Io.Mutex = .init,
    serve_thread: ?std.Thread = null,
    incoming_filter_record: std.atomic.Value(?*IncomingFilterRecord) = .init(null),
};

const FfiConnection = struct {
    lifetime: Lifetime,
    conn: EndpointConnection,
    endpoint: *FfiEndpoint,
    /// FR3 §3.6: heap-owned box-private close-read record (inline reason copy,
    /// immutable NodeId/ALPN/IO snapshots, intrusive list links, mutex).
    close_read: ?*transport_factory.FfiCloseRecord = null,
};

const ffi_stream_buffer_len: usize = 16 * 1024;

const FfiSendStream = struct {
    lifetime: Lifetime,
    stream: zig_iroh.transport.SendStream,
    endpoint: *FfiEndpoint,
    /// A2 H5/N6.6: the FFI box owns its caller-owned adapter value AND its
    /// separate staging buffer allocation. The box is heap-allocated and never
    /// moves, and the adapter's buffer slice points at the heap allocation,
    /// never into the box, so no self-referential slice crosses a move.
    adapter: zig_iroh.transport.SendWriter,
    buffer: []u8,
    /// True after a successful terminal send action (`finish` or `reset`), so
    /// reap-as-drop does not emit a redundant RESET_STREAM (design §8.3).
    /// Atomic: a reap (allowed while a call runs) reads it while a finish in
    /// another thread writes it (B5).
    send_terminal: std.atomic.Value(bool) = .init(false),
};

const FfiRecvStream = struct {
    lifetime: Lifetime,
    stream: zig_iroh.transport.RecvStream,
    endpoint: *FfiEndpoint,
    /// A2 H5/N6.6: persistent caller-owned reader + heap staging buffer so a
    /// read's staged bytes survive between FFI calls.
    adapter: zig_iroh.transport.RecvReader,
    buffer: []u8,
    /// True once a read DELIVERED the end (a 0-byte IROH_OK) or delivered a
    /// reset error (IROH_ERR_IO with a reset code), so reap-as-drop does not
    /// emit a redundant STOP_SENDING (design §8.3). Atomic: a reap (allowed
    /// while a call runs) reads it while a read in another thread writes it
    /// (B5).
    recv_terminal: std.atomic.Value(bool) = .init(false),
};

/// A projection-owned memory store. The behavioral harness uses this only as
/// the backing store for real `/iroh-bytes/4` requests over FfiConnection; it
/// never synthesizes transfer bytes on the Rust side.
const FfiBlobStore = struct {
    lifetime: Lifetime,
    store: BlobStore,
};

/// The gossip projection owns its real QUIC-backed GossipApi. Topic handles
/// retain their parent so callers may reap a node before its topic handles;
/// product teardown then waits for the final topic reaper, matching endpoint
/// connection/stream ownership above.
const FfiGossip = struct {
    lifetime: Lifetime,
    api: *GossipApi,
    /// A custom C-string ALPN cannot borrow Rust caller storage after create.
    /// The native GossipApi retains its ALPN slice, so retain an owned sentinel
    /// copy until after `api.deinit` releases the product endpoint.
    custom_alpn: ?[:0]u8 = null,
};

const FfiGossipTopic = struct {
    lifetime: Lifetime,
    topic: GossipTopic,
    gossip: *FfiGossip,
};
threadlocal var last_error_buf: [256:0]u8 = [_:0]u8{0} ** 256;

fn setLastError(comptime fmt: []const u8, args: anytype) void {
    _ = std.fmt.bufPrintZ(&last_error_buf, fmt, args) catch {};
}

fn HandleGuard(comptime T: type) type {
    return struct {
        handle: *T,

        pub fn leave(self: @This()) void {
            releaseLifetime(&self.handle.lifetime);
        }
    };
}

fn kindForHandle(comptime T: type) HandleKind {
    if (T == FfiEndpoint) return .endpoint;
    if (T == FfiConnection) return .connection;
    if (T == FfiSendStream) return .send_stream;
    if (T == FfiRecvStream) return .recv_stream;
    if (T == FfiBlobStore) return .blob_store;
    if (T == FfiGossip) return .gossip;
    if (T == FfiGossipTopic) return .gossip_topic;
    @compileError("no FFI handle kind for " ++ @typeName(T));
}

/// The one entry point for every exported handle-taking call. It validates the
/// opaque handle's kind, applies the callback-callable rules, and takes one
/// in-flight count for the whole body. `local` calls touch only box/facade
/// state that cannot wait on the engine; `engine` calls may lock or wait on an
/// engine; `lifecycle` is close/reap/shutdown; `stop_serve` is lifecycle plus
/// its two self-join prohibitions.
fn enterHandle(comptime T: type, raw: ?*anyopaque, what: []const u8, access: HandleAccess) ?HandleGuard(T) {
    const handle: *T = @ptrCast(@alignCast(raw orelse {
        setLastError("{s}: null {s} handle", .{ what, @tagName(kindForHandle(T)) });
        return null;
    }));
    const expected = kindForHandle(T);
    if (handle.lifetime.kind != expected) {
        setLastError("{s}: handle kind mismatch", .{what});
        return null;
    }
    if (ffi_callback_kind) |callback| {
        switch (callback) {
            .incoming_filter => switch (access) {
                .local, .lifecycle => {},
                .engine, .stop_serve => {
                    setLastError("{s}: called from incoming filter; only local data calls, shutdown, close, or reap are allowed", .{what});
                    return null;
                },
            },
            .serve => if (access == .stop_serve) {
                setLastError("{s}: called from serve callback; stop_serve would join the calling thread", .{what});
                return null;
            },
        }
    }
    if (!acquireLifetime(&handle.lifetime, access)) {
        setLastError("{s}: {s} is closed", .{ what, @tagName(expected) });
        return null;
    }
    return .{ .handle = handle };
}

fn readBlobHash(raw: ?[*]const u8, what: []const u8) ?Hash {
    const bytes = raw orelse {
        setLastError("{s}: null hash", .{what});
        return null;
    };
    var value: [32]u8 = undefined;
    @memcpy(&value, bytes[0..32]);
    return Hash.fromBytes(value);
}

fn writeBlobHash(out: ?[*]u8, hash: Hash, what: []const u8) c_int {
    const bytes = out orelse {
        setLastError("{s}: null hash output", .{what});
        return IROH_ERR_INVALID;
    };
    @memcpy(bytes[0..32], &hash.bytes);
    return IROH_OK;
}

fn writeBlobBytes(out: ?[*]u8, out_cap: usize, out_len: ?*usize, bytes: []const u8, what: []const u8) c_int {
    const len = out_len orelse {
        setLastError("{s}: null length output", .{what});
        return IROH_ERR_INVALID;
    };
    len.* = bytes.len;
    if (bytes.len > out_cap) {
        setLastError("{s}: need {d} bytes, got {d}", .{ what, bytes.len, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    if (bytes.len == 0) return IROH_OK;
    const dst = out orelse {
        setLastError("{s}: null byte output", .{what});
        return IROH_ERR_INVALID;
    };
    @memcpy(dst[0..bytes.len], bytes);
    return IROH_OK;
}

fn takeServeThread(handle: *FfiEndpoint) ?std.Thread {
    const io = ffiIo();
    handle.serve_mu.lockUncancelable(io);
    const thread = handle.serve_thread;
    handle.serve_thread = null;
    handle.serve_mu.unlock(io);
    return thread;
}

fn joinServeThread(handle: *FfiEndpoint) void {
    handle.serve_stop.store(true, .release);
    if (takeServeThread(handle)) |thread| thread.join();
}

fn finalizeEndpointNow(handle: *FfiEndpoint) void {
    if (comptime builtin.is_test) _ = fr3_test_endpoint_finalize_count.fetchAdd(1, .acq_rel);
    joinServeThread(handle);
    // `Endpoint.deinit` runs the shared close sequence, stops the owning actor
    // (engine quiescence), and only then releases relays and facade storage.
    handle.ep.deinit();
    if (handle.incoming_filter_record.swap(null, .acq_rel)) |record| {
        std.heap.c_allocator.destroy(record);
    }
    std.heap.c_allocator.destroy(handle);
}

fn finalizeEndpointBox(lt: *Lifetime) void {
    const handle: *FfiEndpoint = @fieldParentPtr("lifetime", lt);
    finalizeEndpointNow(handle);
}

fn finalizeConnectionBox(lt: *Lifetime) void {
    const conn: *FfiConnection = @fieldParentPtr("lifetime", lt);
    // FR3 §3.6: unlink under the engine lock before freeing the box bytes.
    if (conn.close_read) |record| {
        transport_factory.fr3FfiUnlinkCloseRead(conn.conn.inner, record);
        std.heap.c_allocator.destroy(record);
        fr3CountRecordFree();
        conn.close_read = null;
    }
    std.heap.c_allocator.destroy(conn);
    fr3CountBoxFree();
    if (comptime builtin.is_test) _ = fr3_test_connection_finalize_count.fetchAdd(1, .acq_rel);
}

fn finalizeSendStreamBox(lt: *Lifetime) void {
    const stream: *FfiSendStream = @fieldParentPtr("lifetime", lt);
    // B5: the reap already reset an unfinished half while the owner's
    // reference still pinned the box; the finalizer only frees.
    std.heap.c_allocator.free(stream.buffer);
    std.heap.c_allocator.destroy(stream);
}

fn finalizeRecvStreamBox(lt: *Lifetime) void {
    const stream: *FfiRecvStream = @fieldParentPtr("lifetime", lt);
    // B5: the reap already stopped an unfinished half while the owner's
    // reference still pinned the box; the finalizer only frees.
    std.heap.c_allocator.free(stream.buffer);
    std.heap.c_allocator.destroy(stream);
    if (comptime builtin.is_test) _ = fr3_test_recv_stream_finalize_count.fetchAdd(1, .acq_rel);
}

fn finalizeBlobStoreBox(lt: *Lifetime) void {
    const store: *FfiBlobStore = @fieldParentPtr("lifetime", lt);
    store.store.deinit();
    std.heap.c_allocator.destroy(store);
    if (comptime builtin.is_test) _ = fr3_test_blob_store_finalize_count.fetchAdd(1, .acq_rel);
}

fn finalizeGossipBox(lt: *Lifetime) void {
    const gossip: *FfiGossip = @fieldParentPtr("lifetime", lt);
    gossip.api.deinit();
    if (gossip.custom_alpn) |alpn| std.heap.c_allocator.free(alpn);
    std.heap.c_allocator.destroy(gossip.api);
    std.heap.c_allocator.destroy(gossip);
    if (comptime builtin.is_test) _ = fr3_test_gossip_finalize_count.fetchAdd(1, .acq_rel);
}

fn finalizeGossipTopicBox(lt: *Lifetime) void {
    const topic: *FfiGossipTopic = @fieldParentPtr("lifetime", lt);
    topic.topic.close() catch {};
    std.heap.c_allocator.destroy(topic);
}

fn endpointCloseWorker(handle: *FfiEndpoint) void {
    defer releaseLifetime(&handle.lifetime);
    handle.ep.close();
}

/// Rule 2: the reap's reset/stop inside the incoming filter runs on a library
/// thread (as the finalizers do). The worker's lifetime count keeps the box
/// alive until the engine has answered; the filter returns without waiting.
fn sendReapResetWorker(stream: *FfiSendStream) void {
    defer releaseLifetime(&stream.lifetime);
    stream.stream.reset();
}

fn recvReapStopWorker(stream: *FfiRecvStream) void {
    defer releaseLifetime(&stream.lifetime);
    stream.stream.stop() catch {};
}

/// Run facade close now, or move it out of the incoming filter. The worker's
/// count is taken before spawn, so the box cannot be finalized while the worker
/// is waiting for the engine lock the filter's caller holds.
fn requestEndpointFacadeClose(handle: *FfiEndpoint) void {
    if (ffi_callback_kind == .incoming_filter) {
        retainLifetime(&handle.lifetime);
        if (std.Thread.spawn(.{}, endpointCloseWorker, .{handle})) |thread| {
            thread.detach();
        } else |_| {
            releaseLifetime(&handle.lifetime);
            std.log.scoped(.iroh_ffi).err("endpoint close worker spawn failed from incoming filter; stop bits are set but facade close did not start", .{});
        }
        return;
    }
    handle.ep.close();
}

fn noteLifecycleCallInFilter() void {
    if (ffi_callback_kind == .incoming_filter) ffi_filter_close_requested = true;
}

fn boxGossipTopic(gossip: *FfiGossip, topic: GossipTopic, out: *?*anyopaque) c_int {
    const boxed = std.heap.c_allocator.create(FfiGossipTopic) catch {
        setLastError("out of memory boxing gossip topic", .{});
        return IROH_ERR_NOMEM;
    };
    boxed.* = .{ .lifetime = undefined, .topic = topic, .gossip = gossip };
    initLifetime(&boxed.lifetime, .gossip_topic, finalizeGossipTopicBox, &gossip.lifetime);
    out.* = boxed;
    return IROH_OK;
}

fn writeGossipNodeId(node: NodeId, out_buf: ?[*]u8, out_cap: usize, what: []const u8) c_int {
    const out = out_buf orelse {
        setLastError("{s}: null node id output", .{what});
        return IROH_ERR_INVALID;
    };
    const z32 = node.toZ32();
    if (out_cap < z32.len + 1) {
        setLastError("{s}: need {d} bytes, got {d}", .{ what, z32.len + 1, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    @memcpy(out[0..z32.len], &z32);
    out[z32.len] = 0;
    return IROH_OK;
}

fn boxConnection(endpoint: *FfiEndpoint, conn: EndpointConnection, out: *?*anyopaque) c_int {
    out.* = null;
    // Checked acquire, not check-then-retain: a count may only be added by
    // someone who already holds one, or by this checked entry. The serve
    // thread holds no endpoint count while it polls, so it must take one
    // here atomically with the stop/owner check — otherwise close() could
    // drop the last count between the check and the retain, finalize under
    // the serve thread, and the endpoint would be finalized twice.
    if (!acquireLifetime(&endpoint.lifetime, .engine)) {
        conn.closeDefault();
        setLastError("iroh connection boxing failed: endpoint is closing or closed", .{});
        return IROH_ERR_IO;
    }
    defer releaseLifetime(&endpoint.lifetime);
    if (comptime builtin.is_test) FfiServeBoxGate.hit();
    if (comptime builtin.is_test) {
        // FR3E fault-A proof hook: fail the boxing after the checked acquire.
        // No box is created, so no callback runs and the deferred release
        // above is the last endpoint count on the serve thread. Production
        // objects never take this path (compiled out).
        if (FfiServeBoxFailGate.armed()) {
            FfiServeBoxFailGate.hit();
            conn.closeDefault();
            setLastError("iroh connection boxing failed: forced test failure", .{});
            return IROH_ERR_NOMEM;
        }
    }
    const boxed = std.heap.c_allocator.create(FfiConnection) catch {
        conn.closeDefault();
        setLastError("out of memory boxing connection", .{});
        return IROH_ERR_NOMEM;
    };
    const record = std.heap.c_allocator.create(transport_factory.FfiCloseRecord) catch {
        std.heap.c_allocator.destroy(boxed);
        conn.closeDefault();
        setLastError("out of memory boxing connection", .{});
        return IROH_ERR_NOMEM;
    };
    fr3CountBoxAlloc();
    fr3CountRecordAlloc();
    record.* = .{};
    switch (transport_factory.fr3FfiAcquireCloseRead(conn.inner, record)) {
        .open, .terminal => {},
        .stale => {
            // FR3 §3.6: generation-stale / zero / poisoned / native-exhausted
            // handle: fail closed as stale, close defensively, emit no handle.
            std.heap.c_allocator.destroy(record);
            std.heap.c_allocator.destroy(boxed);
            fr3CountBoxAllocUndo();
            fr3CountRecordAllocUndo();
            conn.closeDefault();
            setLastError("iroh connection boxing failed: ConnectionLost (stale connection handle)", .{});
            return IROH_ERR_IO;
        },
    }
    boxed.* = .{ .lifetime = undefined, .conn = conn, .endpoint = endpoint, .close_read = record };
    initLifetime(&boxed.lifetime, .connection, finalizeConnectionBox, &endpoint.lifetime);
    out.* = boxed;
    return IROH_OK;
}

fn boxSend(endpoint: *FfiEndpoint, stream: zig_iroh.transport.SendStream, out: *?*anyopaque) c_int {
    const boxed = std.heap.c_allocator.create(FfiSendStream) catch {
        setLastError("out of memory boxing send stream", .{});
        return IROH_ERR_NOMEM;
    };
    const buffer = std.heap.c_allocator.alloc(u8, ffi_stream_buffer_len) catch {
        std.heap.c_allocator.destroy(boxed);
        setLastError("out of memory boxing send stream buffer", .{});
        return IROH_ERR_NOMEM;
    };
    boxed.* = .{ .lifetime = undefined, .stream = stream, .endpoint = endpoint, .adapter = stream.writer(buffer), .buffer = buffer };
    initLifetime(&boxed.lifetime, .send_stream, finalizeSendStreamBox, &endpoint.lifetime);
    out.* = boxed;
    return IROH_OK;
}

fn boxRecv(endpoint: *FfiEndpoint, stream: zig_iroh.transport.RecvStream, out: *?*anyopaque) c_int {
    const boxed = std.heap.c_allocator.create(FfiRecvStream) catch {
        setLastError("out of memory boxing recv stream", .{});
        return IROH_ERR_NOMEM;
    };
    const buffer = std.heap.c_allocator.alloc(u8, ffi_stream_buffer_len) catch {
        std.heap.c_allocator.destroy(boxed);
        setLastError("out of memory boxing recv stream buffer", .{});
        return IROH_ERR_NOMEM;
    };
    boxed.* = .{ .lifetime = undefined, .stream = stream, .endpoint = endpoint, .adapter = stream.reader(buffer), .buffer = buffer };
    initLifetime(&boxed.lifetime, .recv_stream, finalizeRecvStreamBox, &endpoint.lifetime);
    out.* = boxed;
    return IROH_OK;
}

fn boxBi(endpoint: *FfiEndpoint, bi: zig_iroh.transport.BiStream, out_send: *?*anyopaque, out_recv: *?*anyopaque) c_int {
    const send = std.heap.c_allocator.create(FfiSendStream) catch {
        setLastError("out of memory boxing send stream", .{});
        return IROH_ERR_NOMEM;
    };
    const recv = std.heap.c_allocator.create(FfiRecvStream) catch {
        std.heap.c_allocator.destroy(send);
        setLastError("out of memory boxing recv stream", .{});
        return IROH_ERR_NOMEM;
    };
    const send_buffer = std.heap.c_allocator.alloc(u8, ffi_stream_buffer_len) catch {
        std.heap.c_allocator.destroy(send);
        std.heap.c_allocator.destroy(recv);
        setLastError("out of memory boxing send stream buffer", .{});
        return IROH_ERR_NOMEM;
    };
    const recv_buffer = std.heap.c_allocator.alloc(u8, ffi_stream_buffer_len) catch {
        std.heap.c_allocator.free(send_buffer);
        std.heap.c_allocator.destroy(send);
        std.heap.c_allocator.destroy(recv);
        setLastError("out of memory boxing recv stream buffer", .{});
        return IROH_ERR_NOMEM;
    };
    send.* = .{ .lifetime = undefined, .stream = bi.send, .endpoint = endpoint, .adapter = bi.send.writer(send_buffer), .buffer = send_buffer };
    recv.* = .{ .lifetime = undefined, .stream = bi.recv, .endpoint = endpoint, .adapter = bi.recv.reader(recv_buffer), .buffer = recv_buffer };
    initLifetime(&send.lifetime, .send_stream, finalizeSendStreamBox, &endpoint.lifetime);
    initLifetime(&recv.lifetime, .recv_stream, finalizeRecvStreamBox, &endpoint.lifetime);
    out_send.* = send;
    out_recv.* = recv;
    return IROH_OK;
}

fn makeEndpoint(
    out: *?*anyopaque,
    bind_ip_port: ?[*:0]const u8,
    alpns: []const []const u8,
    accept_unknown_peer: bool,
    relay_url: ?[*:0]const u8,
    ca_tls_config: ?zig_iroh.endpoint.CaTlsConfig,
) c_int {
    const allocator = std.heap.c_allocator;
    const handle = allocator.create(FfiEndpoint) catch {
        setLastError("endpoint creation: out of memory", .{});
        return IROH_ERR_NOMEM;
    };
    handle.* = .{ .lifetime = undefined, .ep = undefined };
    initLifetime(&handle.lifetime, .endpoint, finalizeEndpointBox, null);

    const bind_address = if (bind_ip_port) |raw|
        ip_text.parseLiteral(std.mem.span(raw)) catch |err| {
            setLastError("endpoint creation: invalid bind address: {s}", .{@errorName(err)});
            allocator.destroy(handle);
            return IROH_ERR_PARSE;
        }
    else
        net.IpAddress.parseLiteral("127.0.0.1:0") catch unreachable;

    const relay_text = if (relay_url) |raw| std.mem.span(raw) else null;
    handle.ep = Endpoint.init(allocator, ffiIo(), .{
        .bind_address = bind_address,
        .alpns = alpns,
        .accept_unknown_peer = accept_unknown_peer,
        .relay_mode = if (relay_text == null) .disabled else .custom,
        .home_relay_url = relay_text,
        // The projection exercises the public opt-in 0-RTT connect path. A
        // normal connect remains unchanged unless its additive C entrypoint is
        // used, and a missing ticket still falls back to a full handshake.
        .zero_rtt = true,
        // No custom-relay TLS bypass: a custom relay is verified against the
        // system trust store by default (the shared X.509 path validator).
        // Local-development projections that need a fixture anchor use the
        // separately named explicit local-dev constructor
        // (`iroh_endpoint_create_custom_relay_with_ca`), which still verifies
        // against the caller-supplied PEM anchor and has no skip-verify bit.
        // X.509 FR4: the ONLY skip surface is compiled into a `-Dtest_utils=true`
        // build (default off; the test-projection's own FFI library) — a
        // per-endpoint `iroh_endpoint_set_insecure_skip_relay_cert_verify`
        // export mirroring upstream iroh's `test-utils`-gated
        // `CaTlsConfig::insecure_skip_verify()`. Default and release `ffi`
        // libraries contain neither the export nor the skip path.
        .ca_tls_config = ca_tls_config,
    }) catch |err| {
        setLastError("endpoint creation: endpoint init failed: {s}", .{@errorName(err)});
        allocator.destroy(handle);
        return IROH_ERR_INIT;
    };
    out.* = handle;
    setLastError("", .{});
    return IROH_OK;
}

pub export fn iroh_ffi_version() [*:0]const u8 {
    return version_string.ptr;
}

pub export fn iroh_ffi_last_error() [*:0]const u8 {
    return &last_error_buf;
}

/// Stable constructor: preserve default product options and signature.
pub export fn iroh_endpoint_create(out_endpoint: ?*?*anyopaque) c_int {
    const out = out_endpoint orelse {
        setLastError("iroh_endpoint_create: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    return makeEndpoint(out, null, &.{"iroh-interop-test"}, true, null, null);
}

pub export fn iroh_endpoint_node_id(endpoint: ?*anyopaque, out_buf: ?[*]u8, out_cap: usize) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_node_id", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const buf = out_buf orelse {
        setLastError("iroh_endpoint_node_id: null out-buffer", .{});
        return IROH_ERR_INVALID;
    };
    const z32 = handle.ep.id().toZ32();
    if (out_cap < z32.len + 1) {
        setLastError("iroh_endpoint_node_id: need {d} bytes, got {d}", .{ z32.len + 1, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    @memcpy(buf[0..z32.len], &z32);
    buf[z32.len] = 0;
    return IROH_OK;
}

/// FR3 R10: the peer's public node id as a z32 string (requires 53 bytes).
/// Shaped like `iroh_endpoint_node_id`; lets the application decide whom to
/// serve now that any authenticated peer is accepted by default.
pub export fn iroh_connection_remote_node_id(connection: ?*anyopaque, out_buf: ?[*]u8, out_cap: usize) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_remote_node_id", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const buf = out_buf orelse {
        setLastError("iroh_connection_remote_node_id: null out-buffer", .{});
        return IROH_ERR_INVALID;
    };
    const z32 = handle.conn.remoteNodeId().toZ32();
    if (out_cap < z32.len + 1) {
        setLastError("iroh_connection_remote_node_id: need {d} bytes, got {d}", .{ z32.len + 1, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    @memcpy(buf[0..z32.len], &z32);
    buf[z32.len] = 0;
    return IROH_OK;
}

fn copyEndpointAlpns(
    raw_alpns_opt: ?[*]const ?[*:0]const u8,
    alpns_len: usize,
    out_buf: *[zig_iroh.endpoint.max_alpns][]const u8,
    what: []const u8,
) union(enum) { ok: []const []const u8, err: c_int } {
    if (alpns_len == 0 or alpns_len > zig_iroh.endpoint.max_alpns) {
        setLastError("{s}: invalid ALPN count {d}", .{ what, alpns_len });
        return .{ .err = IROH_ERR_PARSE };
    }
    const raw_alpns = raw_alpns_opt orelse {
        setLastError("{s}: null ALPN array", .{what});
        return .{ .err = IROH_ERR_INVALID };
    };
    for (raw_alpns[0..alpns_len], 0..) |raw, i| {
        const alpn_c = raw orelse {
            setLastError("{s}: null ALPN at {d}", .{ what, i });
            return .{ .err = IROH_ERR_INVALID };
        };
        const alpn = std.mem.span(alpn_c);
        if (alpn.len == 0 or alpn.len > zig_iroh.endpoint.max_alpn_len) {
            setLastError("{s}: invalid ALPN length {d}", .{ what, alpn.len });
            return .{ .err = IROH_ERR_PARSE };
        }
        out_buf[i] = alpn;
    }
    return .{ .ok = out_buf[0..alpns_len] };
}

pub export fn iroh_endpoint_create_with_opts(options: ?*const CEndpointOptions, out_endpoint: ?*?*anyopaque) c_int {
    const out = out_endpoint orelse {
        setLastError("iroh_endpoint_create_with_opts: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const opts = options orelse {
        setLastError("iroh_endpoint_create_with_opts: null options", .{});
        return IROH_ERR_INVALID;
    };
    var alpns: [zig_iroh.endpoint.max_alpns][]const u8 = undefined;
    const alpn_slice = switch (copyEndpointAlpns(opts.alpns, opts.alpns_len, &alpns, "iroh_endpoint_create_with_opts")) {
        .ok => |slice| slice,
        .err => |code| return code,
    };
    // FR3 R10: v1 accepts any authenticated peer by default (like upstream),
    // consistent with iroh_endpoint_create. Refusal is the v2 opt-in below.
    return makeEndpoint(out, opts.bind_ip_port, alpn_slice, true, opts.relay_url, null);
}

/// L6 T1-4 versioned constructor: `struct_size` must match the v2 layout and
/// `refuse_unknown_peers` (0/1) is explicit (FR3 R10). An old v1 struct is
/// never reinterpreted as v2.
pub export fn iroh_endpoint_create_with_options_v2(options: ?*const CEndpointOptionsV2, out_endpoint: ?*?*anyopaque) c_int {
    const out = out_endpoint orelse {
        setLastError("iroh_endpoint_create_with_options_v2: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const opts = options orelse {
        setLastError("iroh_endpoint_create_with_options_v2: null options", .{});
        return IROH_ERR_INVALID;
    };
    if (opts.struct_size != @sizeOf(CEndpointOptionsV2)) {
        setLastError("iroh_endpoint_create_with_options_v2: struct_size {d} != {d}", .{ opts.struct_size, @sizeOf(CEndpointOptionsV2) });
        return IROH_ERR_INVALID;
    }
    if (opts.refuse_unknown_peers != 0 and opts.refuse_unknown_peers != 1) {
        setLastError("iroh_endpoint_create_with_options_v2: refuse_unknown_peers must be 0 or 1", .{});
        return IROH_ERR_INVALID;
    }
    var alpns: [zig_iroh.endpoint.max_alpns][]const u8 = undefined;
    const alpn_slice = switch (copyEndpointAlpns(opts.alpns, opts.alpns_len, &alpns, "iroh_endpoint_create_with_options_v2")) {
        .ok => |slice| slice,
        .err => |code| return code,
    };
    return makeEndpoint(out, opts.bind_ip_port, alpn_slice, opts.refuse_unknown_peers == 0, opts.relay_url, null);
}

/// Additive LOCAL-DEV constructor: a custom-relay endpoint whose relay TLS
/// chain is verified against the explicit PEM trust anchor `ca_pem_path`
/// (copied during construction) instead of the system roots. It still
/// verifies: a relay certificate that does not chain to the supplied anchor
/// is rejected. There is no insecure/skip-verify bit here or on the stable
/// `iroh_endpoint_create_with_opts` struct (which keeps system roots).
///
/// X.509 FR4 exception: a build with the explicit `-Dtest_utils=true` option
/// (default off; upstream iroh `test-utils` parity) additionally exports the
/// per-endpoint setter `iroh_endpoint_set_insecure_skip_relay_cert_verify`
/// for the Rust behavioral projection's endpoints that dial upstream
/// `iroh::test_utils::run_relay_server()`'s self-signed relay. Default and
/// release builds have no such symbol and no skip path.
pub export fn iroh_endpoint_create_custom_relay_with_ca(
    relay_url: ?[*:0]const u8,
    ca_pem_path: ?[*:0]const u8,
    out_endpoint: ?*?*anyopaque,
) c_int {
    const out = out_endpoint orelse {
        setLastError("iroh_endpoint_create_custom_relay_with_ca: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const relay_c = relay_url orelse {
        setLastError("iroh_endpoint_create_custom_relay_with_ca: null relay URL", .{});
        return IROH_ERR_INVALID;
    };
    const ca_c = ca_pem_path orelse {
        setLastError("iroh_endpoint_create_custom_relay_with_ca: null CA PEM path", .{});
        return IROH_ERR_INVALID;
    };
    const relay_text = std.mem.span(relay_c);
    const ca_text = std.mem.span(ca_c);
    if (relay_text.len == 0 or ca_text.len == 0) {
        setLastError("iroh_endpoint_create_custom_relay_with_ca: empty relay URL or CA path", .{});
        return IROH_ERR_PARSE;
    }
    return makeEndpoint(out, null, &.{"iroh-interop-test"}, true, relay_c, .{ .pem_path = ca_text });
}

/// TEST-UTILS ONLY implementation/export of
/// `iroh_endpoint_set_insecure_skip_relay_cert_verify` (exported below only
/// when `build_options.test_utils` is true). `enabled` must be 0 or 1.
pub fn iroh_endpoint_set_insecure_skip_relay_cert_verify(
    endpoint: ?*anyopaque,
    enabled: c_int,
) callconv(.c) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_set_insecure_skip_relay_cert_verify", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    if (enabled != 0 and enabled != 1) {
        setLastError("iroh_endpoint_set_insecure_skip_relay_cert_verify: enabled must be 0 or 1", .{});
        return IROH_ERR_INVALID;
    }
    handle.ep.setInsecureSkipRelayCertVerify(enabled == 1) catch {
        setLastError("iroh_endpoint_set_insecure_skip_relay_cert_verify: endpoint is closed", .{});
        return IROH_ERR_INVALID;
    };
    setLastError("", .{});
    return IROH_OK;
}

// X.509 FR4 (RULING-4 Required 1-2): the per-endpoint relay-certificate skip
// export exists ONLY in an explicit `-Dtest_utils=true` build (default off;
// `test-projection` builds its own FFI library with it on). It composes with
// every endpoint constructor (the endpoint's `config.ca_tls_config` is mutated
// before the first relay handshake, which starts in `online()`). Default and
// release `ffi` libraries export no such symbol and compile no skip path; the
// `check-ffi-test-utils-absent` step proves the absence in the library.
comptime {
    if (build_options.test_utils) {
        @export(&iroh_endpoint_set_insecure_skip_relay_cert_verify, .{
            .name = "iroh_endpoint_set_insecure_skip_relay_cert_verify",
            .linkage = .strong,
        });
    }
}

/// Test-only helper: the process-wide Io instance the FFI endpoints use, so
/// FFI regression fixtures run on the SAME runtime (a second Io.Threaded in
/// one process races the shared signal/pool state).
pub fn ffiTestingIo() std.Io {
    return ffiIo();
}

pub export fn iroh_endpoint_local_addr(endpoint: ?*anyopaque, out_buf: ?[*]u8, out_cap: usize) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_local_addr", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const buf = out_buf orelse {
        setLastError("iroh_endpoint_local_addr: null out-buffer", .{});
        return IROH_ERR_INVALID;
    };
    if (out_cap == 0) {
        setLastError("iroh_endpoint_local_addr: zero-capacity buffer", .{});
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    const written = std.fmt.bufPrint(buf[0..out_cap], "{f}", .{handle.ep.localAddress()}) catch {
        setLastError("iroh_endpoint_local_addr: buffer too small", .{});
        return IROH_ERR_BUFFER_TOO_SMALL;
    };
    if (written.len + 1 > out_cap) {
        setLastError("iroh_endpoint_local_addr: need {d} bytes, got {d}", .{ written.len + 1, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    buf[written.len] = 0;
    return IROH_OK;
}

fn parseFfiAddress(raw: ?[*:0]const u8, what: []const u8) ?net.IpAddress {
    const text = raw orelse {
        setLastError("{s}: null address", .{what});
        return null;
    };
    return ip_text.parseLiteral(std.mem.span(text)) catch |err| {
        setLastError("{s}: invalid ip:port: {s}", .{ what, @errorName(err) });
        return null;
    };
}

fn changedOut(out_changed: ?*c_int, changed: bool, what: []const u8) c_int {
    const out = out_changed orelse {
        setLastError("{s}: null changed output", .{what});
        return IROH_ERR_INVALID;
    };
    out.* = @intFromBool(changed);
    return IROH_OK;
}

/// Mutate the actual public external-address set; callers can distinguish a
/// novel add/remove from an idempotent duplicate/absence without peeking at
/// the endpoint's internal vector.
pub export fn iroh_endpoint_add_external_addr(endpoint: ?*anyopaque, ip_port: ?[*:0]const u8, out_changed: ?*c_int) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_add_external_addr", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const address = parseFfiAddress(ip_port, "iroh_endpoint_add_external_addr") orelse return IROH_ERR_PARSE;
    const changed = handle.ep.addExternalAddr(.{ .ip = address }) catch |err| {
        setLastError("iroh_endpoint_add_external_addr: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return changedOut(out_changed, changed, "iroh_endpoint_add_external_addr");
}

pub export fn iroh_endpoint_remove_external_addr(endpoint: ?*anyopaque, ip_port: ?[*:0]const u8, out_changed: ?*c_int) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_remove_external_addr", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const address = parseFfiAddress(ip_port, "iroh_endpoint_remove_external_addr") orelse return IROH_ERR_PARSE;
    const changed = handle.ep.removeExternalAddr(.{ .ip = address }) catch |err| {
        setLastError("iroh_endpoint_remove_external_addr: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return changedOut(out_changed, changed, "iroh_endpoint_remove_external_addr");
}

pub export fn iroh_endpoint_add_relay(endpoint: ?*anyopaque, relay_url: ?[*:0]const u8, out_changed: ?*c_int) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_add_relay", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const url = relay_url orelse {
        setLastError("iroh_endpoint_add_relay: null relay URL", .{});
        return IROH_ERR_INVALID;
    };
    const changed = handle.ep.addRelay(std.mem.span(url)) catch |err| {
        setLastError("iroh_endpoint_add_relay: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    return changedOut(out_changed, changed, "iroh_endpoint_add_relay");
}

pub export fn iroh_endpoint_remove_relay(endpoint: ?*anyopaque, relay_url: ?[*:0]const u8, out_changed: ?*c_int) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_remove_relay", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const url = relay_url orelse {
        setLastError("iroh_endpoint_remove_relay: null relay URL", .{});
        return IROH_ERR_INVALID;
    };
    const changed = handle.ep.removeRelay(std.mem.span(url)) catch |err| {
        setLastError("iroh_endpoint_remove_relay: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    return changedOut(out_changed, changed, "iroh_endpoint_remove_relay");
}

pub export fn iroh_endpoint_relay_count(endpoint: ?*anyopaque, out_count: ?*usize) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_relay_count", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_count orelse {
        setLastError("iroh_endpoint_relay_count: null count output", .{});
        return IROH_ERR_INVALID;
    };
    const urls = handle.ep.relayMap(std.heap.c_allocator) catch |err| {
        setLastError("iroh_endpoint_relay_count: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    defer {
        for (urls) |url| std.heap.c_allocator.free(url);
        std.heap.c_allocator.free(urls);
    }
    out.* = urls.len;
    return IROH_OK;
}

/// Wait for the endpoint's configured real relay client to attach.  The relay
/// work itself remains on a native Zig thread, never on a Tokio worker thread.
pub export fn iroh_endpoint_online(endpoint: ?*anyopaque) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_online", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const Run = struct {
        ep: *Endpoint,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.ep.online() catch |err| {
                self.err = err;
            };
        }
    };
    var ctx: Run = .{ .ep = handle.ep };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_endpoint_online: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        setLastError("iroh_endpoint_online: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return IROH_OK;
}

pub export fn iroh_endpoint_connect(
    endpoint: ?*anyopaque,
    peer_z32: ?[*:0]const u8,
    ip_port: ?[*:0]const u8,
    alpn_ptrs: ?[*]const ?[*:0]const u8,
    alpns_len: usize,
    out_connection: ?*?*anyopaque,
) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_connect", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_connection orelse {
        setLastError("iroh_endpoint_connect: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const z32 = peer_z32 orelse {
        setLastError("iroh_endpoint_connect: null peer id", .{});
        return IROH_ERR_INVALID;
    };
    const ip = ip_port orelse {
        setLastError("iroh_endpoint_connect: null peer address", .{});
        return IROH_ERR_INVALID;
    };
    if (alpns_len == 0 or alpns_len > zig_iroh.endpoint.max_alpns) {
        setLastError("iroh_endpoint_connect: invalid ALPN count {d}", .{alpns_len});
        return IROH_ERR_PARSE;
    }
    const raw_alpns = alpn_ptrs orelse {
        setLastError("iroh_endpoint_connect: null ALPN array", .{});
        return IROH_ERR_INVALID;
    };
    var alpns: [zig_iroh.endpoint.max_alpns][]const u8 = undefined;
    for (raw_alpns[0..alpns_len], 0..) |raw, i| {
        const alpn_c = raw orelse {
            setLastError("iroh_endpoint_connect: null ALPN at {d}", .{i});
            return IROH_ERR_INVALID;
        };
        const alpn = std.mem.span(alpn_c);
        if (alpn.len == 0 or alpn.len > zig_iroh.endpoint.max_alpn_len) {
            setLastError("iroh_endpoint_connect: invalid ALPN length {d}", .{alpn.len});
            return IROH_ERR_PARSE;
        }
        alpns[i] = alpn;
    }
    const node_id = NodeId.fromZ32(std.mem.span(z32)) catch |err| {
        setLastError("iroh_endpoint_connect: bad peer z32: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    const peer_ip = ip_text.parseLiteral(std.mem.span(ip)) catch |err| {
        setLastError("iroh_endpoint_connect: bad ip:port: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    var peer = EndpointAddr.fromParts(std.heap.c_allocator, node_id, &.{.{ .ip = peer_ip }}) catch |err| {
        setLastError("iroh_endpoint_connect: address allocation: {s}", .{@errorName(err)});
        return IROH_ERR_NOMEM;
    };
    defer peer.deinit(std.heap.c_allocator);

    const Run = struct {
        ep: *Endpoint,
        peer: EndpointAddr,
        alpns: []const []const u8,
        conn: ?EndpointConnection = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.conn = self.ep.connectWithOpts(self.peer, self.alpns[0], .{
                .alpn_fallback = self.alpns[1..],
            }) catch |err| {
                self.err = err;
                return;
            };
        }
    };
    var ctx: Run = .{ .ep = handle.ep, .peer = peer, .alpns = alpns[0..alpns_len] };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_endpoint_connect: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        setLastError("iroh_endpoint_connect: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return boxConnection(handle, ctx.conn.?, out);
}

/// The additive 0-RTT entrypoint drives the same public endpoint facade with
/// its explicit `enable_0rtt` option. The product itself decides whether a
/// cached ticket permits early data and otherwise performs the normal fallback.
pub export fn iroh_endpoint_connect_0rtt(
    endpoint: ?*anyopaque,
    peer_z32: ?[*:0]const u8,
    ip_port: ?[*:0]const u8,
    alpn_ptrs: ?[*]const ?[*:0]const u8,
    alpns_len: usize,
    out_connection: ?*?*anyopaque,
) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_connect_0rtt", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_connection orelse {
        setLastError("iroh_endpoint_connect_0rtt: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const z32 = peer_z32 orelse {
        setLastError("iroh_endpoint_connect_0rtt: null peer id", .{});
        return IROH_ERR_INVALID;
    };
    const ip = ip_port orelse {
        setLastError("iroh_endpoint_connect_0rtt: null peer address", .{});
        return IROH_ERR_INVALID;
    };
    if (alpns_len == 0 or alpns_len > zig_iroh.endpoint.max_alpns) {
        setLastError("iroh_endpoint_connect_0rtt: invalid ALPN count {d}", .{alpns_len});
        return IROH_ERR_PARSE;
    }
    const raw_alpns = alpn_ptrs orelse {
        setLastError("iroh_endpoint_connect_0rtt: null ALPN array", .{});
        return IROH_ERR_INVALID;
    };
    var alpns: [zig_iroh.endpoint.max_alpns][]const u8 = undefined;
    for (raw_alpns[0..alpns_len], 0..) |raw, i| {
        const alpn_c = raw orelse {
            setLastError("iroh_endpoint_connect_0rtt: null ALPN at {d}", .{i});
            return IROH_ERR_INVALID;
        };
        const alpn = std.mem.span(alpn_c);
        if (alpn.len == 0 or alpn.len > zig_iroh.endpoint.max_alpn_len) {
            setLastError("iroh_endpoint_connect_0rtt: invalid ALPN length {d}", .{alpn.len});
            return IROH_ERR_PARSE;
        }
        alpns[i] = alpn;
    }
    const node_id = NodeId.fromZ32(std.mem.span(z32)) catch |err| {
        setLastError("iroh_endpoint_connect_0rtt: bad peer z32: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    const peer_ip = ip_text.parseLiteral(std.mem.span(ip)) catch |err| {
        setLastError("iroh_endpoint_connect_0rtt: bad ip:port: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    var peer = EndpointAddr.fromParts(std.heap.c_allocator, node_id, &.{.{ .ip = peer_ip }}) catch |err| {
        setLastError("iroh_endpoint_connect_0rtt: address allocation: {s}", .{@errorName(err)});
        return IROH_ERR_NOMEM;
    };
    defer peer.deinit(std.heap.c_allocator);

    const Run = struct {
        ep: *Endpoint,
        peer: EndpointAddr,
        alpns: []const []const u8,
        conn: ?EndpointConnection = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.conn = self.ep.connectWithOpts(self.peer, self.alpns[0], .{
                .alpn_fallback = self.alpns[1..],
                .enable_0rtt = true,
            }) catch |err| {
                self.err = err;
                return;
            };
        }
    };
    var ctx: Run = .{ .ep = handle.ep, .peer = peer, .alpns = alpns[0..alpns_len] };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_endpoint_connect_0rtt: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        setLastError("iroh_endpoint_connect_0rtt: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return boxConnection(handle, ctx.conn.?, out);
}

/// Connect through a caller-supplied relay URL.  Both peers still use the
/// product's native relay transport; the Rust test harness only supplies the
/// real `iroh::test_utils` relay server and observes the endpoint outcome.
pub export fn iroh_endpoint_connect_relay(
    endpoint: ?*anyopaque,
    peer_z32: ?[*:0]const u8,
    relay_url: ?[*:0]const u8,
    alpn_ptrs: ?[*]const ?[*:0]const u8,
    alpns_len: usize,
    out_connection: ?*?*anyopaque,
) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_connect_relay", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_connection orelse {
        setLastError("iroh_endpoint_connect_relay: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const z32 = peer_z32 orelse {
        setLastError("iroh_endpoint_connect_relay: null peer id", .{});
        return IROH_ERR_INVALID;
    };
    const relay_c = relay_url orelse {
        setLastError("iroh_endpoint_connect_relay: null relay URL", .{});
        return IROH_ERR_INVALID;
    };
    if (alpns_len == 0 or alpns_len > zig_iroh.endpoint.max_alpns) {
        setLastError("iroh_endpoint_connect_relay: invalid ALPN count {d}", .{alpns_len});
        return IROH_ERR_PARSE;
    }
    const raw_alpns = alpn_ptrs orelse {
        setLastError("iroh_endpoint_connect_relay: null ALPN array", .{});
        return IROH_ERR_INVALID;
    };
    var alpns: [zig_iroh.endpoint.max_alpns][]const u8 = undefined;
    for (raw_alpns[0..alpns_len], 0..) |raw, i| {
        const alpn_c = raw orelse {
            setLastError("iroh_endpoint_connect_relay: null ALPN at {d}", .{i});
            return IROH_ERR_INVALID;
        };
        alpns[i] = std.mem.span(alpn_c);
    }
    const node_id = NodeId.fromZ32(std.mem.span(z32)) catch |err| {
        setLastError("iroh_endpoint_connect_relay: bad peer z32: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    var relay = zig_iroh.RelayUrl.parse(std.heap.c_allocator, std.mem.span(relay_c)) catch |err| {
        setLastError("iroh_endpoint_connect_relay: bad relay URL: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    defer relay.deinit(std.heap.c_allocator);
    var peer = EndpointAddr.fromParts(std.heap.c_allocator, node_id, &.{.{ .relay = relay }}) catch |err| {
        setLastError("iroh_endpoint_connect_relay: address allocation: {s}", .{@errorName(err)});
        return IROH_ERR_NOMEM;
    };
    defer peer.deinit(std.heap.c_allocator);

    const Run = struct {
        ep: *Endpoint,
        peer: EndpointAddr,
        alpns: []const []const u8,
        conn: ?EndpointConnection = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.conn = self.ep.connectWithOpts(self.peer, self.alpns[0], .{
                .alpn_fallback = self.alpns[1..],
            }) catch |err| {
                self.err = err;
                return;
            };
        }
    };
    var ctx: Run = .{ .ep = handle.ep, .peer = peer, .alpns = alpns[0..alpns_len] };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_endpoint_connect_relay: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        setLastError("iroh_endpoint_connect_relay: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return boxConnection(handle, ctx.conn.?, out);
}

/// Non-blocking polling follows the production Router loop, never calling the
/// foreign-thread-blocking `Endpoint.accept` path.
pub export fn iroh_endpoint_poll_accept(endpoint: ?*anyopaque, out_connection: ?*?*anyopaque) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_poll_accept", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_connection orelse {
        setLastError("iroh_endpoint_poll_accept: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const ready = handle.ep.tryAcceptReady() catch |err| {
        setLastError("iroh_endpoint_poll_accept: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    if (ready) |conn| return boxConnection(handle, conn, out);
    return IROH_OK;
}

/// Register a pre-handshake admission callback through the same product factory
/// seam used by `RouterBuilder.incomingFilterCb`. When this returns, the
/// callback it replaced is not running and is not called again.
pub export fn iroh_endpoint_set_incoming_filter(
    endpoint: ?*anyopaque,
    callback: ?IncomingFilterCallback,
    context: ?*anyopaque,
) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_set_incoming_filter", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const cb = callback orelse {
        setLastError("iroh_endpoint_set_incoming_filter: null callback", .{});
        return IROH_ERR_INVALID;
    };
    const record = std.heap.c_allocator.create(IncomingFilterRecord) catch {
        setLastError("iroh_endpoint_set_incoming_filter: out of memory", .{});
        return IROH_ERR_NOMEM;
    };
    record.* = .{ .callback = cb, .context = context };
    const old = handle.incoming_filter_record.swap(record, .acq_rel);
    // Needed on every call, not only the first: the engine runs the filter
    // under its lock (noq) or on its own thread (picoquic), and installing
    // takes the same way. So a call of `old` that is still running ends
    // before this returns, and later ones read the new record.
    transport_factory.setNoqIncomingFilter(handle.ep.inner, .{
        .context = handle,
        .callback = incomingFilterBridge,
    });
    if (old) |stale| {
        std.heap.c_allocator.destroy(stale);
    }
    return IROH_OK;
}

/// Translate the C projection's integer outcome into the product router's
/// four pre-handshake admission outcomes. The product owns where this hook is
/// evaluated: noq in `route()` demux, picoquic in the C Initial-screening
/// wrapper before `create_cnx`.
fn incomingFilterBridge(context: *anyopaque, info: *const transport_factory.IncomingInfo) transport_factory.IncomingFilterOutcome {
    const handle: *FfiEndpoint = @ptrCast(@alignCast(context));
    // After shutdown or close the caller may free the callback's context.
    if (lifetimeStopped(&handle.lifetime)) return .reject;
    const record = handle.incoming_filter_record.load(.acquire) orelse return .accept;
    const previous_kind = ffi_callback_kind;
    const previous_close_requested = ffi_filter_close_requested;
    ffi_callback_kind = .incoming_filter;
    ffi_filter_close_requested = false;
    const answer = record.callback(record.context, @intFromBool(info.remote_addr_validated));
    const close_requested = ffi_filter_close_requested;
    ffi_callback_kind = previous_kind;
    ffi_filter_close_requested = previous_close_requested;
    if (close_requested or lifetimeStopped(&handle.lifetime)) return .reject;
    return switch (answer) {
        0 => .accept,
        1 => .retry,
        2 => .reject,
        3 => .ignore,
        else => .reject,
    };
}

fn serveLoop(handle: *FfiEndpoint, callback: AcceptCallback, context: ?*anyopaque) void {
    ffi_on_serve_thread = true;
    defer ffi_on_serve_thread = false;
    const io = ffiIo();
    while (!handle.serve_stop.load(.acquire) and !handle.ep.closed()) {
        const ready = handle.ep.tryAcceptReady() catch break;
        if (ready) |conn| {
            var boxed: ?*anyopaque = null;
            if (boxConnection(handle, conn, &boxed) == IROH_OK) {
                const previous_kind = ffi_callback_kind;
                ffi_callback_kind = .serve;
                _ = callback(context, boxed);
                ffi_callback_kind = previous_kind;
            }
            continue;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
}

pub export fn iroh_endpoint_serve(endpoint: ?*anyopaque, callback: ?AcceptCallback, context: ?*anyopaque) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_serve", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const cb = callback orelse {
        setLastError("iroh_endpoint_serve: null callback", .{});
        return IROH_ERR_INVALID;
    };
    const io = ffiIo();
    handle.serve_mu.lockUncancelable(io);
    if (handle.serve_thread != null) {
        handle.serve_mu.unlock(io);
        setLastError("iroh_endpoint_serve: already serving", .{});
        return IROH_ERR_INVALID;
    }
    handle.serve_stop.store(false, .release);
    handle.serve_thread = std.Thread.spawn(.{}, serveLoop, .{ handle, cb, context }) catch {
        handle.serve_mu.unlock(io);
        setLastError("iroh_endpoint_serve: thread spawn failed", .{});
        return IROH_ERR_IO;
    };
    handle.serve_mu.unlock(io);
    return IROH_OK;
}

/// Stop and join the projection accept-dispatch thread while the endpoint is
/// still valid. Router shutdown invokes handlers first, then calls this join so
/// its Rust callback context cannot outlive the owning Router state.
pub export fn iroh_endpoint_stop_serve(endpoint: ?*anyopaque) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_stop_serve", .stop_serve) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    joinServeThread(handle);
    return IROH_OK;
}

fn openBi(connection: *FfiConnection, out_send: *?*anyopaque, out_recv: *?*anyopaque, accepting: bool) c_int {
    out_send.* = null;
    out_recv.* = null;
    const Run = struct {
        conn: EndpointConnection,
        accepting: bool,
        bi: ?zig_iroh.transport.BiStream = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.bi = (if (self.accepting) self.conn.acceptBi() else self.conn.openBi()) catch |err| {
                self.err = err;
                return;
            };
        }
    };
    var ctx: Run = .{ .conn = connection.conn, .accepting = accepting };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("connection bi stream: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        if (err == error.Timeout) {
            // The accept wait limit set by `iroh_connection_set_accept_timeout_ms`
            // ran out; the connection is not broken and a later accept continues.
            setLastError("connection bi stream: Timeout", .{});
            return IROH_ERR_TIMEOUT;
        }
        setLastError("connection bi stream: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return boxBi(connection.endpoint, ctx.bi.?, out_send, out_recv);
}

pub export fn iroh_connection_open_bi(connection: ?*anyopaque, out_send: ?*?*anyopaque, out_recv: ?*?*anyopaque) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_open_bi", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const send = out_send orelse {
        setLastError("iroh_connection_open_bi: null send out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    const recv = out_recv orelse {
        setLastError("iroh_connection_open_bi: null recv out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    return openBi(conn, send, recv, false);
}

pub export fn iroh_connection_accept_bi(connection: ?*anyopaque, out_send: ?*?*anyopaque, out_recv: ?*?*anyopaque) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_accept_bi", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const send = out_send orelse {
        setLastError("iroh_connection_accept_bi: null send out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    const recv = out_recv orelse {
        setLastError("iroh_connection_accept_bi: null recv out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    return openBi(conn, send, recv, true);
}

pub export fn iroh_connection_open_uni(connection: ?*anyopaque, out_send: ?*?*anyopaque) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_open_uni", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const out = out_send orelse {
        setLastError("iroh_connection_open_uni: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const Run = struct {
        conn: EndpointConnection,
        stream: ?zig_iroh.transport.SendStream = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.stream = self.conn.openUni() catch |err| {
                self.err = err;
                return;
            };
        }
    };
    var ctx: Run = .{ .conn = conn.conn };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_connection_open_uni: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        setLastError("iroh_connection_open_uni: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return boxSend(conn.endpoint, ctx.stream.?, out);
}

pub export fn iroh_connection_accept_uni(connection: ?*anyopaque, out_recv: ?*?*anyopaque) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_accept_uni", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const out = out_recv orelse {
        setLastError("iroh_connection_accept_uni: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const Run = struct {
        conn: EndpointConnection,
        stream: ?zig_iroh.transport.RecvStream = null,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            self.stream = self.conn.acceptUni() catch |err| {
                self.err = err;
                return;
            };
        }
    };
    var ctx: Run = .{ .conn = conn.conn };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_connection_accept_uni: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        if (err == error.Timeout) {
            // The accept wait limit set by `iroh_connection_set_accept_timeout_ms`
            // ran out; the connection is not broken and a later accept continues.
            setLastError("iroh_connection_accept_uni: Timeout", .{});
            return IROH_ERR_TIMEOUT;
        }
        setLastError("iroh_connection_accept_uni: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return boxRecv(conn.endpoint, ctx.stream.?, out);
}

pub export fn iroh_connection_alpn(connection: ?*anyopaque, out_buf: ?[*]u8, out_cap: usize, out_len: ?*usize) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_alpn", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const buf = out_buf orelse {
        setLastError("iroh_connection_alpn: null output buffer", .{});
        return IROH_ERR_INVALID;
    };
    const len_out = out_len orelse {
        setLastError("iroh_connection_alpn: null output length", .{});
        return IROH_ERR_INVALID;
    };
    // FR3 §3.6 / F5: read the immutable boxing-time ALPN snapshot from the
    // box record, never a reused wrapper's storage.
    const record = conn.close_read orelse {
        setLastError("iroh_connection_alpn: connection has no close record", .{});
        return IROH_ERR_INVALID;
    };
    record.mutex.lockUncancelable(record.io);
    defer record.mutex.unlock(record.io);
    if (record.alpn_len == 0) {
        setLastError("iroh_connection_alpn: no negotiated ALPN", .{});
        return IROH_ERR_IO;
    }
    const alpn = record.alpn_storage[0..record.alpn_len];
    if (out_cap < alpn.len + 1) {
        setLastError("iroh_connection_alpn: need {d} bytes, got {d}", .{ alpn.len + 1, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    @memcpy(buf[0..alpn.len], alpn);
    buf[alpn.len] = 0;
    len_out.* = alpn.len;
    return IROH_OK;
}

/// Copy the remote socket address observed by the accepted product connection.
/// This is a live transport fact used to compare the acceptance-side view with
/// the peer's real bound address; it is not inferred from test input.
pub export fn iroh_connection_remote_addr(connection: ?*anyopaque, out_buf: ?[*]u8, out_cap: usize) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_remote_addr", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const buf = out_buf orelse {
        setLastError("iroh_connection_remote_addr: null output buffer", .{});
        return IROH_ERR_INVALID;
    };
    const remote = conn.conn.remoteAddress() orelse {
        setLastError("iroh_connection_remote_addr: remote address unavailable", .{});
        return IROH_ERR_IO;
    };
    const written = std.fmt.bufPrint(buf[0..out_cap], "{f}", .{remote}) catch {
        setLastError("iroh_connection_remote_addr: buffer too small", .{});
        return IROH_ERR_BUFFER_TOO_SMALL;
    };
    if (written.len + 1 > out_cap) {
        setLastError("iroh_connection_remote_addr: need {d} bytes, got {d}", .{ written.len + 1, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    buf[written.len] = 0;
    return IROH_OK;
}

/// Expose the product's selected path snapshot for behavioral projection. This
/// reports a real chosen transport route, never a test-side guess from the
/// supplied endpoint address.
pub export fn iroh_connection_selected_path(connection: ?*anyopaque, out_kind: ?*c_int) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_selected_path", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const out = out_kind orelse {
        setLastError("iroh_connection_selected_path: null path-kind output", .{});
        return IROH_ERR_INVALID;
    };
    const selected = conn.conn.selectedPath() orelse {
        out.* = 0;
        return IROH_OK;
    };
    out.* = switch (selected.kind) {
        .relay => 1,
        .direct_ipv4 => 2,
        .direct_ipv6 => 3,
    };
    return IROH_OK;
}

/// Request an application close with the caller-provided code and reason.
/// `reason` is borrowed until this synchronous FFI call returns.
pub export fn iroh_connection_close(connection: ?*anyopaque, code: u64, reason: ?[*]const u8, reason_len: usize) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_close", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    if (reason_len != 0 and reason == null) {
        setLastError("iroh_connection_close: null reason", .{});
        return IROH_ERR_INVALID;
    }
    const reason_bytes: []const u8 = if (reason) |ptr| ptr[0..reason_len] else "";
    const Run = struct {
        conn: EndpointConnection,
        code: u64,
        reason: []const u8,
        fn run(self: *@This()) void {
            if (builtin.is_test) {
                if (fr3_pre_close_gate) |gate| {
                    gate.entered.store(true, .release);
                    while (!gate.release.load(.acquire)) {
                        self.conn.io().sleep(.fromMilliseconds(1), .awake) catch {};
                    }
                }
            }
            self.conn.close(self.code, self.reason);
        }
    };
    var ctx: Run = .{ .conn = conn.conn, .code = code, .reason = reason_bytes };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_connection_close: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    return IROH_OK;
}

/// Copy a terminal box record into the caller's outputs. Caller holds the box
/// mutex. Buffer-too-small still reports the required length and the code and
/// leaves the cached record intact.
fn writePollClosedResultLocked(
    record: *transport_factory.FfiCloseRecord,
    out_closed: *c_int,
    out_code: *u64,
    out_reason: ?[*]u8,
    out_reason_cap: usize,
    out_reason_len: *usize,
) c_int {
    out_closed.* = 1;
    out_code.* = record.code;
    out_reason_len.* = record.reason_len;
    if (record.reason_len > out_reason_cap) {
        setLastError("iroh_connection_poll_closed: reason needs {d} bytes, got {d}", .{ record.reason_len, out_reason_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    if (record.reason_len != 0) {
        if (out_reason) |out| @memcpy(out[0..record.reason_len], record.reason[0..record.reason_len]);
    }
    return IROH_OK;
}

pub export fn iroh_connection_poll_closed(
    connection: ?*anyopaque,
    out_closed: ?*c_int,
    out_code: ?*u64,
    out_reason: ?[*]u8,
    out_reason_cap: usize,
    out_reason_len: ?*usize,
) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_poll_closed", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn = guard.handle;
    const closed_out = out_closed orelse {
        setLastError("iroh_connection_poll_closed: null closed output", .{});
        return IROH_ERR_INVALID;
    };
    const code_out = out_code orelse {
        setLastError("iroh_connection_poll_closed: null code output", .{});
        return IROH_ERR_INVALID;
    };
    const reason_len_out = out_reason_len orelse {
        setLastError("iroh_connection_poll_closed: null reason length", .{});
        return IROH_ERR_INVALID;
    };
    if (out_reason_cap != 0 and out_reason == null) {
        setLastError("iroh_connection_poll_closed: null reason buffer", .{});
        return IROH_ERR_INVALID;
    }
    // FR3 §3.6: the box owns the terminal copy. Poll first reads under the box
    // mutex and never makes an engine call when the copy is terminal.
    const record = conn.close_read orelse {
        setLastError("iroh_connection_poll_closed: connection has no close record", .{});
        return IROH_ERR_INVALID;
    };
    const io = record.io;
    record.mutex.lockUncancelable(io);
    if (record.closed) {
        const rc = writePollClosedResultLocked(record, closed_out, code_out, out_reason, out_reason_cap, reason_len_out);
        record.mutex.unlock(io);
        return rc;
    }
    record.mutex.unlock(io);

    // The copy is open: release the box mutex BEFORE the engine call (lock
    // order engine lock -> box mutex). No allocation: the engine copies into
    // a stack buffer bounded by the inline reason ceiling.
    var engine_reason: [transport_factory.FfiCloseReasonMax]u8 = undefined;
    const readback = transport_factory.fr3FfiReadClose(conn.conn.inner, engine_reason[0..]);

    record.mutex.lockUncancelable(io);
    if (!record.closed) {
        if (readback.closed) {
            record.closed = true;
            record.code = readback.code;
            record.reason_len = @min(readback.needed, transport_factory.FfiCloseReasonMax);
            if (record.reason_len != 0 and readback.copied) {
                @memcpy(record.reason[0..record.reason_len], engine_reason[0..record.reason_len]);
            }
        } else {
            record.mutex.unlock(io);
            closed_out.* = 0;
            code_out.* = 0;
            reason_len_out.* = 0;
            return IROH_OK;
        }
    }
    const rc = writePollClosedResultLocked(record, closed_out, code_out, out_reason, out_reason_cap, reason_len_out);
    record.mutex.unlock(io);
    return rc;
}

pub export fn iroh_connection_reap(connection: ?*anyopaque) void {
    const raw = connection orelse return;
    const conn: *FfiConnection = @ptrCast(@alignCast(raw));
    if (conn.lifetime.kind != .connection) return;
    _ = closeLifetimeOwnerAndRelease(&conn.lifetime);
}

/// Status for a failed send-stream wait: `IROH_ERR_TIMEOUT` when the wait
/// limit set by `iroh_send_stream_set_timeout_ms` ran out (the stream stays
/// usable and a later write continues), otherwise `IROH_ERR_IO`.
fn sendWaitStatus(stream: *FfiSendStream, what: []const u8, err: anyerror) c_int {
    if (err == error.Timeout) {
        setLastError("{s}: Timeout", .{what});
        return IROH_ERR_TIMEOUT;
    }
    if (stream.stream.pendingFailure()) |reason| {
        if (reason == error.Timeout) {
            setLastError("{s}: Timeout", .{what});
            return IROH_ERR_TIMEOUT;
        }
    }
    setLastError("{s}: {s}", .{ what, @errorName(err) });
    return IROH_ERR_IO;
}

/// Limit the waits on this send stream (a write that waits for buffer room,
/// and finish). `timeout_ms == 0` clears the limit; a negative value is
/// refused. A stale/finished stream is a no-op.
pub export fn iroh_send_stream_set_timeout_ms(send: ?*anyopaque, timeout_ms: i64) c_int {
    const guard = enterHandle(FfiSendStream, send, "iroh_send_stream_set_timeout_ms", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    if (timeout_ms < 0) {
        setLastError("iroh_send_stream_set_timeout_ms: negative timeout_ms", .{});
        return IROH_ERR_INVALID;
    }
    const stream = guard.handle;
    stream.stream.setTimeout(if (timeout_ms == 0) null else timeout_ms *| std.time.ns_per_ms);
    return IROH_OK;
}

/// Write at least one byte from `buf` (or wait). On IROH_OK `*out_written`
/// bytes were taken by the stream: they belong to the stream for good, even
/// when some are still in the box's own buffer (a later write or finish
/// drains them). IROH_ERR_TIMEOUT only when no byte was taken
/// (`*out_written == 0`); the caller then calls again with the same buffer.
pub export fn iroh_send_stream_write(
    send: ?*anyopaque,
    buf: ?[*]const u8,
    len: usize,
    out_written: ?*usize,
) c_int {
    const guard = enterHandle(FfiSendStream, send, "iroh_send_stream_write", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const stream = guard.handle;
    const out = out_written orelse {
        setLastError("iroh_send_stream_write: null out_written", .{});
        return IROH_ERR_INVALID;
    };
    out.* = 0;
    const bytes = (buf orelse {
        setLastError("iroh_send_stream_write: null bytes", .{});
        return IROH_ERR_INVALID;
    })[0..len];
    if (bytes.len == 0) return IROH_OK;
    // B4: ask for a known failure before taking bytes. A small write fits the
    // box buffer without an engine drain, so a terminal stream would otherwise
    // report bytes "taken" that can never go out: a stream the peer stopped,
    // one that was reset or lost, or one whose end we already finished.
    if (stream.send_terminal.load(.acquire)) {
        return sendWaitStatus(stream, "iroh_send_stream_write", error.StreamClosed);
    }
    if (stream.stream.pendingFailure()) |failure| {
        if (failure != error.Timeout) return sendWaitStatus(stream, "iroh_send_stream_write", failure);
    }
    // `std.Io.Writer.write` copies into the box buffer at once when it fits,
    // otherwise drains: a drain that times out after real progress returns
    // that count (A4) and only a wait that took nothing fails. It returns 0
    // without error only when bytes already buffered were partly drained and
    // none of `bytes` were taken; go on until at least one byte is taken or
    // the wait fails.
    while (true) {
        const taken = stream.adapter.writer().write(bytes) catch |err| {
            return sendWaitStatus(stream, "iroh_send_stream_write", err);
        };
        if (taken > 0) {
            out.* = taken;
            return IROH_OK;
        }
    }
}

/// The Rust shim invokes these synchronously from `spawn_blocking`, so they
/// already run on native caller threads. Keep the boxed handle there: its
/// writer and finish commands are mutable submissions to the endpoint loop and
/// must not be copied through fresh per-operation threads.
pub export fn iroh_send_stream_write_all(send: ?*anyopaque, buf: ?[*]const u8, len: usize) c_int {
    const guard = enterHandle(FfiSendStream, send, "iroh_send_stream_write_all", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const stream = guard.handle;
    const bytes = (buf orelse {
        setLastError("iroh_send_stream_write_all: null bytes", .{});
        return IROH_ERR_INVALID;
    })[0..len];
    stream.adapter.writer().writeAll(bytes) catch |err| {
        return sendWaitStatus(stream, "iroh_send_stream_write_all", err);
    };
    stream.adapter.flush() catch |err| {
        return sendWaitStatus(stream, "iroh_send_stream_write_all", err);
    };
    return IROH_OK;
}

pub export fn iroh_send_stream_finish(send: ?*anyopaque) c_int {
    const guard = enterHandle(FfiSendStream, send, "iroh_send_stream_finish", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const stream = guard.handle;
    stream.stream.finish(&stream.adapter) catch |err| {
        return sendWaitStatus(stream, "iroh_send_stream_finish", err);
    };
    stream.send_terminal.store(true, .release);
    return IROH_OK;
}

/// Wait until the peer acknowledged every byte and the end of this send
/// stream (`*out_stopped_by_peer = 0`), or the peer stopped it
/// (`*out_stopped_by_peer = 1`, `*out_code` = the peer's STOP_SENDING
/// application code). See the header contract for the full rules.
pub export fn iroh_send_stream_stopped(
    send: ?*anyopaque,
    out_stopped_by_peer: ?*c_int,
    out_code: ?*u64,
) c_int {
    const guard = enterHandle(FfiSendStream, send, "iroh_send_stream_stopped", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const by_peer_out = out_stopped_by_peer orelse {
        setLastError("iroh_send_stream_stopped: null stopped_by_peer output", .{});
        return IROH_ERR_INVALID;
    };
    const code_out = out_code orelse {
        setLastError("iroh_send_stream_stopped: null code output", .{});
        return IROH_ERR_INVALID;
    };
    const stream = guard.handle;
    const info = stream.stream.stopped() catch |err| {
        return sendWaitStatus(stream, "iroh_send_stream_stopped", err);
    };
    by_peer_out.* = if (info.stopped_by_peer) 1 else 0;
    code_out.* = info.code;
    return IROH_OK;
}

pub export fn iroh_send_stream_reap(send: ?*anyopaque) void {
    const raw = send orelse return;
    const stream: *FfiSendStream = @ptrCast(@alignCast(raw));
    if (stream.lifetime.kind != .send_stream) return;
    // B5: an unfinished send half is reset at the reap itself, while the
    // owner's reference still pins the box, so a call waiting on the stream
    // in another thread (`stopped()`, a parked write or finish) ends at once.
    // The finalizer only frees. The flag makes it once only; `reset()` is
    // also idempotent, and the owner-drop helper below stays the one
    // publication point.
    if (!stream.send_terminal.load(.acquire)) {
        stream.send_terminal.store(true, .release);
        // Rule 2: reap never waits for the engine on a thread the engine is
        // waiting for. Inside the incoming filter (noq holds its engine lock
        // there, picoquic runs the filter on its loop) the reset goes to a
        // library thread, as the finalizers do; its count keeps the box alive.
        if (ffi_callback_kind == .incoming_filter) {
            retainLifetime(&stream.lifetime);
            if (std.Thread.spawn(.{}, sendReapResetWorker, .{stream})) |thread| {
                thread.detach();
            } else |_| {
                releaseLifetime(&stream.lifetime);
                std.log.scoped(.iroh_ffi).err("send reap reset thread spawn failed from incoming filter; reset skipped", .{});
            }
        } else {
            stream.stream.reset();
        }
    }
    _ = closeLifetimeOwnerAndRelease(&stream.lifetime);
}

pub export fn iroh_recv_stream_read(recv: ?*anyopaque, buf: ?[*]u8, cap: usize, out_len: ?*usize) c_int {
    const guard = enterHandle(FfiRecvStream, recv, "iroh_recv_stream_read", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const stream = guard.handle;
    if (comptime builtin.is_test) FfiRecvReadGate.hit();
    const bytes = (buf orelse {
        setLastError("iroh_recv_stream_read: null bytes", .{});
        return IROH_ERR_INVALID;
    })[0..cap];
    const len_out = out_len orelse {
        setLastError("iroh_recv_stream_read: null output length", .{});
        return IROH_ERR_INVALID;
    };
    if (bytes.len == 0) {
        // A zero-capacity read observes nothing and waits for nothing.
        len_out.* = 0;
        return IROH_OK;
    }
    const reader = stream.adapter.reader();
    while (true) {
        // Bytes already staged in the box-owned adapter buffer belong to the
        // caller now: return up to cap of them without waiting for more.
        const staged = reader.buffered();
        if (staged.len > 0) {
            const take = @min(bytes.len, staged.len);
            @memcpy(bytes[0..take], staged[0..take]);
            reader.toss(take);
            len_out.* = take;
            return IROH_OK;
        }
        // Nothing staged: one fill, which waits for the first byte, the end,
        // or an error, and returns as soon as bytes have arrived. A fill that
        // adds 0 bytes without the end is not an answer (0 means only the end),
        // so it loops for the next fill instead of reaching the caller.
        reader.fillMore() catch |err| switch (err) {
            error.EndOfStream => {
                // IROH_OK with 0 bytes is the end, delivered once here.
                len_out.* = 0;
                stream.recv_terminal.store(true, .release);
                return IROH_OK;
            },
            error.ReadFailed => {
                // The wait limit set by `iroh_recv_stream_set_timeout_ms`
                // running out is NOT a broken stream: report it separately and
                // keep the receive half open so the next read continues where
                // this one stopped.
                if (stream.stream.pendingFailure()) |reason| {
                    if (reason == error.Timeout) {
                        setLastError("iroh_recv_stream_read: Timeout", .{});
                        return IROH_ERR_TIMEOUT;
                    }
                }
                // A ReadFailed on a reset stream is the reset observation;
                // querying resetCode() consumes the unchanged cached code and
                // releases the receive slot, marking the receive half terminal.
                if (stream.stream.resetCode() != null) stream.recv_terminal.store(true, .release);
                setLastError("iroh_recv_stream_read: {s}", .{@errorName(err)});
                return IROH_ERR_IO;
            },
        };
    }
}

/// Limit the waits on this receive stream (a read that waits for the peer's
/// next bytes). `timeout_ms == 0` clears the limit; a negative value is
/// refused. A stale stream is a no-op.
pub export fn iroh_recv_stream_set_timeout_ms(recv: ?*anyopaque, timeout_ms: i64) c_int {
    const guard = enterHandle(FfiRecvStream, recv, "iroh_recv_stream_set_timeout_ms", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    if (timeout_ms < 0) {
        setLastError("iroh_recv_stream_set_timeout_ms: negative timeout_ms", .{});
        return IROH_ERR_INVALID;
    }
    const stream = guard.handle;
    stream.stream.setTimeout(if (timeout_ms == 0) null else timeout_ms *| std.time.ns_per_ms);
    return IROH_OK;
}

/// Limit the waits on this connection's stream accepts (`iroh_connection_accept_bi`
/// and `iroh_connection_accept_uni`). `timeout_ms == 0` clears the limit; a
/// negative value is refused.
pub export fn iroh_connection_set_accept_timeout_ms(connection: ?*anyopaque, timeout_ms: i64) c_int {
    const guard = enterHandle(FfiConnection, connection, "iroh_connection_set_accept_timeout_ms", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    if (timeout_ms < 0) {
        setLastError("iroh_connection_set_accept_timeout_ms: negative timeout_ms", .{});
        return IROH_ERR_INVALID;
    }
    const conn = guard.handle;
    conn.conn.setAcceptTimeout(if (timeout_ms == 0) null else timeout_ms *| std.time.ns_per_ms);
    return IROH_OK;
}

pub export fn iroh_recv_stream_reap(recv: ?*anyopaque) void {
    const raw = recv orelse return;
    const stream: *FfiRecvStream = @ptrCast(@alignCast(raw));
    if (stream.lifetime.kind != .recv_stream) return;
    // B5: an unfinished receive half is stopped at the reap itself, while the
    // owner's reference still pins the box, so a read parked in another
    // thread ends at once. The finalizer only frees. The flag makes it once
    // only; `stop()` is also idempotent, and the owner-drop helper below
    // stays the one publication point.
    if (!stream.recv_terminal.load(.acquire)) {
        stream.recv_terminal.store(true, .release);
        // Rule 2: inside the incoming filter the stop goes to a library
        // thread, as the finalizers do; the filter returns without waiting.
        if (ffi_callback_kind == .incoming_filter) {
            retainLifetime(&stream.lifetime);
            if (std.Thread.spawn(.{}, recvReapStopWorker, .{stream})) |thread| {
                thread.detach();
            } else |_| {
                releaseLifetime(&stream.lifetime);
                std.log.scoped(.iroh_ffi).err("recv reap stop thread spawn failed from incoming filter; stop skipped", .{});
            }
        } else {
            stream.stream.stop() catch {};
        }
    }
    _ = closeLifetimeOwnerAndRelease(&stream.lifetime);
}

// ── Blobs behavioral-projection extension (additive) ───────────────────────
//
// The store calls below expose the public MemStore / Tags behavior. The
// transfer calls deliberately route through `blobs.get` with an actual
// EndpointConnection, so every returned byte went through `/iroh-bytes/4` and
// BAO verification rather than a local test-side copy.

pub export fn iroh_blob_store_create(out_store: ?*?*anyopaque) c_int {
    const out = out_store orelse {
        setLastError("iroh_blob_store_create: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const store = std.heap.c_allocator.create(FfiBlobStore) catch {
        setLastError("iroh_blob_store_create: out of memory", .{});
        return IROH_ERR_NOMEM;
    };
    store.* = .{ .lifetime = undefined, .store = BlobStore.init(std.heap.c_allocator) };
    initLifetime(&store.lifetime, .blob_store, finalizeBlobStoreBox, null);
    out.* = store;
    return IROH_OK;
}

pub export fn iroh_blob_store_reap(raw_store: ?*anyopaque) void {
    const raw = raw_store orelse return;
    const store: *FfiBlobStore = @ptrCast(@alignCast(raw));
    if (store.lifetime.kind != .blob_store) return;
    _ = closeLifetimeOwnerAndRelease(&store.lifetime);
}

pub export fn iroh_blob_store_add_bytes(raw_store: ?*anyopaque, data: ?[*]const u8, data_len: usize, out_hash: ?[*]u8) c_int {
    const guard = enterHandle(FfiBlobStore, raw_store, "iroh_blob_store_add_bytes", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const store = guard.handle;
    const bytes: []const u8 = if (data) |ptr|
        ptr[0..data_len]
    else if (data_len == 0)
        ""
    else {
        setLastError("iroh_blob_store_add_bytes: null data", .{});
        return IROH_ERR_INVALID;
    };
    const hash = store.store.addBytes(bytes) catch |err| {
        setLastError("iroh_blob_store_add_bytes: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return writeBlobHash(out_hash, hash, "iroh_blob_store_add_bytes");
}

pub export fn iroh_blob_store_get_bytes(raw_store: ?*anyopaque, raw_hash: ?[*]const u8, out: ?[*]u8, out_cap: usize, out_len: ?*usize) c_int {
    const guard = enterHandle(FfiBlobStore, raw_store, "iroh_blob_store_get_bytes", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const store = guard.handle;
    const hash = readBlobHash(raw_hash, "iroh_blob_store_get_bytes") orelse return IROH_ERR_INVALID;
    const bytes = store.store.getBytes(std.heap.c_allocator, hash) catch |err| {
        setLastError("iroh_blob_store_get_bytes: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    defer std.heap.c_allocator.free(bytes);
    return writeBlobBytes(out, out_cap, out_len, bytes, "iroh_blob_store_get_bytes");
}

pub export fn iroh_blob_store_tag_set(raw_store: ?*anyopaque, name: ?[*:0]const u8, raw_hash: ?[*]const u8) c_int {
    const guard = enterHandle(FfiBlobStore, raw_store, "iroh_blob_store_tag_set", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const store = guard.handle;
    const tag = name orelse {
        setLastError("iroh_blob_store_tag_set: null tag name", .{});
        return IROH_ERR_INVALID;
    };
    const hash = readBlobHash(raw_hash, "iroh_blob_store_tag_set") orelse return IROH_ERR_INVALID;
    store.store.tags().setRaw(std.mem.span(tag), hash) catch |err| {
        setLastError("iroh_blob_store_tag_set: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return IROH_OK;
}

pub export fn iroh_blob_store_tag_present(raw_store: ?*anyopaque, name: ?[*:0]const u8, out_present: ?*c_int) c_int {
    const guard = enterHandle(FfiBlobStore, raw_store, "iroh_blob_store_tag_present", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const store = guard.handle;
    const tag = name orelse {
        setLastError("iroh_blob_store_tag_present: null tag name", .{});
        return IROH_ERR_INVALID;
    };
    const out = out_present orelse {
        setLastError("iroh_blob_store_tag_present: null presence output", .{});
        return IROH_ERR_INVALID;
    };
    out.* = @intFromBool(store.store.tags().get(std.mem.span(tag)) != null);
    return IROH_OK;
}

pub export fn iroh_blob_store_tag_delete(raw_store: ?*anyopaque, name: ?[*:0]const u8, out_deleted: ?*c_int) c_int {
    const guard = enterHandle(FfiBlobStore, raw_store, "iroh_blob_store_tag_delete", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const store = guard.handle;
    const tag = name orelse {
        setLastError("iroh_blob_store_tag_delete: null tag name", .{});
        return IROH_ERR_INVALID;
    };
    const out = out_deleted orelse {
        setLastError("iroh_blob_store_tag_delete: null delete output", .{});
        return IROH_ERR_INVALID;
    };
    out.* = @intFromBool(store.store.tags().delete(std.mem.span(tag)));
    return IROH_OK;
}

/// NOT filter-callable: the store guard below is `.local` only for the
/// store half; the connection half immediately below is `.engine`, so the
/// incoming filter refuses this export (`IROH_ERR_INVALID`). A reader must
/// not treat the first guard as permission to call it from the filter.
pub export fn iroh_blob_store_serve_blob(raw_store: ?*anyopaque, raw_connection: ?*anyopaque, raw_hash: ?[*]const u8) c_int {
    const guard = enterHandle(FfiBlobStore, raw_store, "iroh_blob_store_serve_blob", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const conn_guard = enterHandle(FfiConnection, raw_connection, "iroh_blob_store_serve_blob", .engine) orelse return IROH_ERR_INVALID;
    defer conn_guard.leave();
    const store = guard.handle;
    const connection = conn_guard.handle;
    const hash = readBlobHash(raw_hash, "iroh_blob_store_serve_blob") orelse return IROH_ERR_INVALID;
    const Run = struct {
        store: *FfiBlobStore,
        connection: EndpointConnection,
        hash: Hash,
        err: ?anyerror = null,
        fn run(self: *@This()) void {
            if (comptime builtin.is_test) FfiBlobServeGate.hit();
            const data = self.store.store.getBytes(std.heap.c_allocator, self.hash) catch |err| {
                self.err = err;
                return;
            };
            defer std.heap.c_allocator.free(data);
            blob_get.serveBlob(std.heap.c_allocator, self.connection, self.hash, data) catch |err| {
                self.err = err;
            };
        }
    };
    var ctx: Run = .{ .store = store, .connection = connection.conn, .hash = hash };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("iroh_blob_store_serve_blob: native worker spawn failed", .{});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.err) |err| {
        setLastError("iroh_blob_store_serve_blob: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    }
    return IROH_OK;
}

const BlobBufferResult = struct {
    code: c_int,
    msg_buf: [256]u8 = undefined,
    msg_len: usize = 0,

    fn ok() BlobBufferResult {
        return .{ .code = IROH_OK };
    }

    fn fail(code: c_int, comptime fmt: []const u8, args: anytype) BlobBufferResult {
        var out: BlobBufferResult = .{ .code = code };
        const written = std.fmt.bufPrint(&out.msg_buf, fmt, args) catch &[_]u8{};
        out.msg_len = written.len;
        return out;
    }

    fn message(self: *const BlobBufferResult) []const u8 {
        return self.msg_buf[0..self.msg_len];
    }
};

/// Destination that reads the declared slot size from the response header of
/// the single Get request, computes the selected output length, refuses a
/// too-small or null caller buffer before any body byte is decoded, and copies
/// verified chunk bytes directly into the caller's buffer (no whole-blob
/// temporary; bounded memory independent of output capacity).
const FixedBufferDest = struct {
    allocator: std.mem.Allocator,
    out: ?[*]u8,
    out_cap: usize,
    slice: []u8 = &.{},
    needed: usize = 0,
    written: usize = 0,
    size_known: bool = false,
    too_small: bool = false,
    invalid_out: bool = false,
    size_overflow: bool = false,

    fn dest(self: *FixedBufferDest) blob_get.BlobDest {
        return .{ .ptr = self, .vtable = &.{
            .begin = beginFn,
            .chunk = chunkFn,
            .end = endFn,
            .abort = abortFn,
        } };
    }

    fn beginFn(ptr: *anyopaque, _: usize, _: Hash, size: u64, ranges: blob_bao.ChunkRanges) blob_get.Error!void {
        const self: *FixedBufferDest = @ptrCast(@alignCast(ptr));
        if (self.size_known) return error.InvalidState;
        const n64 = try blob_bao.selectedByteLength(self.allocator, size, ranges);
        const needed = std.math.cast(usize, n64) orelse {
            self.size_known = true;
            self.size_overflow = true;
            return error.BlobTooLarge;
        };
        self.size_known = true;
        self.needed = needed;
        // The size header alone decides refusal; the body is never decoded.
        if (needed > self.out_cap) {
            self.too_small = true;
            return error.InvalidState;
        }
        self.slice = if (self.out) |ptr_out| ptr_out[0..needed] else blk: {
            if (needed != 0) {
                self.invalid_out = true;
                return error.InvalidState;
            }
            break :blk &.{};
        };
        self.written = 0;
    }

    fn chunkFn(ptr: *anyopaque, _: usize, _: u64, bytes: []const u8) blob_get.Error!void {
        const self: *FixedBufferDest = @ptrCast(@alignCast(ptr));
        if (bytes.len > self.slice.len - self.written) return error.InvalidState;
        @memcpy(self.slice[self.written..][0..bytes.len], bytes);
        self.written += bytes.len;
    }

    fn endFn(ptr: *anyopaque, _: usize) blob_get.Error!void {
        const self: *FixedBufferDest = @ptrCast(@alignCast(ptr));
        if (!self.size_known or self.written != self.slice.len) return error.InvalidState;
    }

    fn abortFn(_: *anyopaque, _: usize) void {}
};

fn getBlobToBufferWith(
    comptime Conn: type,
    allocator: std.mem.Allocator,
    conn: Conn,
    hash: Hash,
    ranges: range_spec.RangeSpec,
    out: ?[*]u8,
    out_cap: usize,
    out_len: ?*usize,
    what: []const u8,
) BlobBufferResult {
    const len_out = out_len orelse {
        return .fail(IROH_ERR_INVALID, "{s}: null length output", .{what});
    };
    // Empty range selection: the provider emits NO frame at all, so there is
    // no wire request and nothing to verify or drain.
    const chunk_ranges = ranges.toChunkRanges(allocator) catch |err| {
        return .fail(IROH_ERR_IO, "{s}: {s}", .{ what, @errorName(err) });
    };
    defer allocator.free(chunk_ranges);
    if (chunk_ranges.len == 0) {
        len_out.* = 0;
        return .ok();
    }
    // ONE Get request carries the 8-byte declared size header and the body.
    // The size is checked inside the destination's begin callback as soon as
    // the header arrives; a too-small or null buffer aborts the frame (which
    // stops/resets the stream cleanly) without decoding any body byte. A
    // declared size-zero response for a nonempty request enters the verified
    // decoder and fails against the requested hash (no silent empty success).
    // On a verification failure the buffer may hold a verified prefix but the
    // return is IROH_ERR_IO and the call is not reported successful.
    var dest: FixedBufferDest = .{ .allocator = allocator, .out = out, .out_cap = out_cap };
    blob_get.getBlobRangesToDest(allocator, conn, hash, hash, ranges, dest.dest(), null) catch |err| {
        if (dest.size_known) len_out.* = dest.needed;
        if (dest.too_small) {
            return .fail(IROH_ERR_BUFFER_TOO_SMALL, "{s}: need {d} bytes, got {d}", .{ what, dest.needed, out_cap });
        }
        if (dest.size_overflow) return .fail(IROH_ERR_IO, "{s}: output size exceeds address space", .{what});
        if (dest.invalid_out) return .fail(IROH_ERR_INVALID, "{s}: null byte output", .{what});
        return .fail(IROH_ERR_IO, "{s}: {s}", .{ what, @errorName(err) });
    };
    if (!dest.size_known) return .fail(IROH_ERR_IO, "{s}: missing size header", .{what});
    len_out.* = dest.needed;
    if (dest.written != dest.needed) return .fail(IROH_ERR_IO, "{s}: short verified output", .{what});
    return .ok();
}

fn getBlobToBuffer(connection: *FfiConnection, hash: Hash, ranges: range_spec.RangeSpec, out: ?[*]u8, out_cap: usize, out_len: ?*usize, what: []const u8) c_int {
    const Run = struct {
        connection: EndpointConnection,
        ep: *Endpoint,
        hash: Hash,
        ranges: range_spec.RangeSpec,
        out: ?[*]u8,
        out_cap: usize,
        out_len: ?*usize,
        what: []const u8,
        result: BlobBufferResult = .{ .code = IROH_ERR_IO },

        fn run(self: *@This()) void {
            if (comptime builtin.is_test) {
                if (FfiBlockingReadGate.hit() and zig_iroh.endpoint.ConnectionPinPause.wasDestroyedDuring(@intFromPtr(self.ep))) {
                    self.result = .fail(IROH_ERR_IO, "{s}: endpoint destroyed while the read was in flight", .{self.what});
                    return;
                }
            }
            self.result = getBlobToBufferWith(
                EndpointConnection,
                std.heap.c_allocator,
                self.connection,
                self.hash,
                self.ranges,
                self.out,
                self.out_cap,
                self.out_len,
                self.what,
            );
        }
    };
    var ctx: Run = .{
        .connection = connection.conn,
        .ep = connection.endpoint.ep,
        .hash = hash,
        .ranges = ranges,
        .out = out,
        .out_cap = out_cap,
        .out_len = out_len,
        .what = what,
    };
    const thread = std.Thread.spawn(.{}, Run.run, .{&ctx}) catch {
        setLastError("{s}: native worker spawn failed", .{what});
        return IROH_ERR_IO;
    };
    thread.join();
    if (ctx.result.code != IROH_OK) {
        if (ctx.result.msg_len > 0) setLastError("{s}", .{ctx.result.message()});
    }
    return ctx.result.code;
}
pub export fn iroh_blob_store_get_blob(raw_connection: ?*anyopaque, raw_hash: ?[*]const u8, out: ?[*]u8, out_cap: usize, out_len: ?*usize) c_int {
    const guard = enterHandle(FfiConnection, raw_connection, "iroh_blob_store_get_blob", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const connection = guard.handle;
    const hash = readBlobHash(raw_hash, "iroh_blob_store_get_blob") orelse return IROH_ERR_INVALID;
    return getBlobToBuffer(connection, hash, range_spec.RangeSpec.all(), out, out_cap, out_len, "iroh_blob_store_get_blob");
}

pub export fn iroh_blob_store_get_blob_ranges(raw_connection: ?*anyopaque, raw_hash: ?[*]const u8, widths: ?[*]const u64, widths_len: usize, out: ?[*]u8, out_cap: usize, out_len: ?*usize) c_int {
    const guard = enterHandle(FfiConnection, raw_connection, "iroh_blob_store_get_blob_ranges", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const connection = guard.handle;
    const hash = readBlobHash(raw_hash, "iroh_blob_store_get_blob_ranges") orelse return IROH_ERR_INVALID;
    const range_widths: []const u64 = if (widths) |ptr|
        ptr[0..widths_len]
    else if (widths_len == 0)
        &.{}
    else {
        setLastError("iroh_blob_store_get_blob_ranges: null range widths", .{});
        return IROH_ERR_INVALID;
    };
    return getBlobToBuffer(connection, hash, .{ .widths = range_widths }, out, out_cap, out_len, "iroh_blob_store_get_blob_ranges");
}

/// Mark this FFI endpoint closed to new projection calls. Sets the stop bit
/// (so no new normal call enters, while lifecycle calls still can), stops the
/// serve loop, and closes live connections now so blocked reads end promptly.
/// Native teardown waits until the owner reference and every child are gone.
pub export fn iroh_endpoint_shutdown(endpoint: ?*anyopaque) c_int {
    const guard = enterHandle(FfiEndpoint, endpoint, "iroh_endpoint_shutdown", .lifecycle) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    noteLifecycleCallInFilter();
    markLifetimeStopped(&handle.lifetime);
    handle.serve_stop.store(true, .release);
    requestEndpointFacadeClose(handle);
    return IROH_OK;
}

/// Final endpoint reaper. Closes live connections immediately (so blocked
/// reads end with an error promptly); destruction occurs now when no child FFI
/// boxes remain, otherwise the final child reaper performs it after releasing
/// its endpoint reference. Callers must not use the endpoint handle after this
/// call.
pub export fn iroh_endpoint_close(endpoint: ?*anyopaque) void {
    const raw = endpoint orelse return;
    const handle: *FfiEndpoint = @ptrCast(@alignCast(raw));
    if (handle.lifetime.kind != .endpoint) return;
    noteLifecycleCallInFilter();
    if (closeLifetimeOwner(&handle.lifetime)) {
        requestEndpointFacadeClose(handle);
        releaseLifetime(&handle.lifetime);
    }
}

// ── Gossip behavioral projection (additive; stable endpoint ABI above unchanged) ──

fn makeGossip(out: *?*anyopaque, custom_alpn: ?[*:0]const u8, what: []const u8) c_int {
    out.* = null;
    const allocator = std.heap.c_allocator;
    const gossip = allocator.create(FfiGossip) catch {
        setLastError("{s}: out of memory", .{what});
        return IROH_ERR_NOMEM;
    };
    errdefer allocator.destroy(gossip);
    const api = allocator.create(GossipApi) catch {
        setLastError("{s}: out of memory", .{what});
        return IROH_ERR_NOMEM;
    };
    errdefer allocator.destroy(api);
    const owned_alpn: ?[:0]u8 = if (custom_alpn) |raw| allocator.dupeZ(u8, std.mem.span(raw)) catch {
        setLastError("{s}: out of memory copying ALPN", .{what});
        return IROH_ERR_NOMEM;
    } else null;
    errdefer if (owned_alpn) |alpn| allocator.free(alpn);
    const alpn: [:0]const u8 = if (owned_alpn) |value| value else zig_iroh.gossip.api.GOSSIP_ALPN;
    var secret_bytes: [32]u8 = undefined;
    ffiIo().random(&secret_bytes);
    api.* = GossipApi.builder(allocator, ffiIo(), zig_iroh.key.SecretKey.fromBytes(secret_bytes)).withAlpn(alpn).build() catch |err| {
        setLastError("{s}: api initialization failed: {s}", .{ what, @errorName(err) });
        return IROH_ERR_INIT;
    };
    gossip.* = .{ .lifetime = undefined, .api = api, .custom_alpn = owned_alpn };
    initLifetime(&gossip.lifetime, .gossip, finalizeGossipBox, null);
    out.* = gossip;
    return IROH_OK;
}

/// Construct a real QUIC-backed GossipApi. Unlike a synthetic simulator, every
/// topic command that crosses nodes is encoded and transferred through the
/// selected product transport.
pub export fn iroh_gossip_create(out_gossip: ?*?*anyopaque) c_int {
    const out = out_gossip orelse {
        setLastError("iroh_gossip_create: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    return makeGossip(out, null, "iroh_gossip_create");
}

/// Same real product node with a caller-chosen gossip ALPN; it remains the
/// same transport implementation and enables the public `Gossip::builder()
/// .alpn(...)` behavioral test without a Rust-side substitute.
pub export fn iroh_gossip_create_with_alpn(alpn: ?[*:0]const u8, out_gossip: ?*?*anyopaque) c_int {
    const out = out_gossip orelse {
        setLastError("iroh_gossip_create_with_alpn: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    const value = alpn orelse {
        setLastError("iroh_gossip_create_with_alpn: null ALPN", .{});
        return IROH_ERR_INVALID;
    };
    if (std.mem.span(value).len == 0 or std.mem.span(value).len > 64) {
        setLastError("iroh_gossip_create_with_alpn: invalid ALPN length", .{});
        return IROH_ERR_PARSE;
    }
    return makeGossip(out, value, "iroh_gossip_create_with_alpn");
}

pub export fn iroh_gossip_node_id(gossip: ?*anyopaque, out_buf: ?[*]u8, out_cap: usize) c_int {
    const guard = enterHandle(FfiGossip, gossip, "iroh_gossip_node_id", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    return writeGossipNodeId(handle.api.localId(), out_buf, out_cap, "iroh_gossip_node_id");
}

pub export fn iroh_gossip_local_addr(gossip: ?*anyopaque, out_buf: ?[*]u8, out_cap: usize) c_int {
    const guard = enterHandle(FfiGossip, gossip, "iroh_gossip_local_addr", .local) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_buf orelse {
        setLastError("iroh_gossip_local_addr: null output buffer", .{});
        return IROH_ERR_INVALID;
    };
    const written = std.fmt.bufPrint(out[0..out_cap], "{f}", .{handle.api.localAddress()}) catch {
        setLastError("iroh_gossip_local_addr: buffer too small", .{});
        return IROH_ERR_BUFFER_TOO_SMALL;
    };
    if (written.len + 1 > out_cap) {
        setLastError("iroh_gossip_local_addr: need {d} bytes, got {d}", .{ written.len + 1, out_cap });
        return IROH_ERR_BUFFER_TOO_SMALL;
    }
    out[written.len] = 0;
    return IROH_OK;
}

/// Register a direct endpoint address for a bootstrap peer. The public GossipApi
/// owns the copied address and later opens the real QUIC connection on join.
pub export fn iroh_gossip_register_peer(gossip: ?*anyopaque, peer_z32: ?[*:0]const u8, ip_port: ?[*:0]const u8) c_int {
    const guard = enterHandle(FfiGossip, gossip, "iroh_gossip_register_peer", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const raw_peer = peer_z32 orelse {
        setLastError("iroh_gossip_register_peer: null peer id", .{});
        return IROH_ERR_INVALID;
    };
    const raw_addr = ip_port orelse {
        setLastError("iroh_gossip_register_peer: null address", .{});
        return IROH_ERR_INVALID;
    };
    const peer = NodeId.fromZ32(std.mem.span(raw_peer)) catch |err| {
        setLastError("iroh_gossip_register_peer: bad peer z32: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    const address = ip_text.parseLiteral(std.mem.span(raw_addr)) catch |err| {
        setLastError("iroh_gossip_register_peer: bad ip:port: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    var node_addr = zig_iroh.NodeAddr.fromParts(std.heap.c_allocator, peer, &.{.{ .ip = address }}) catch |err| {
        setLastError("iroh_gossip_register_peer: address allocation: {s}", .{@errorName(err)});
        return IROH_ERR_NOMEM;
    };
    defer node_addr.deinit(std.heap.c_allocator);
    handle.api.registerPeer(peer, node_addr) catch |err| {
        setLastError("iroh_gossip_register_peer: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return IROH_OK;
}

/// Subscribe to a 32-byte topic. `bootstrap_peer_z32` is nullable for the
/// first node in a mesh; callers register a non-null peer before joining it.
pub export fn iroh_gossip_subscribe(
    gossip: ?*anyopaque,
    topic_bytes: ?[*]const u8,
    topic_len: usize,
    bootstrap_peer_z32: ?[*:0]const u8,
    out_topic: ?*?*anyopaque,
) c_int {
    const guard = enterHandle(FfiGossip, gossip, "iroh_gossip_subscribe", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_topic orelse {
        setLastError("iroh_gossip_subscribe: null out-pointer", .{});
        return IROH_ERR_INVALID;
    };
    out.* = null;
    const raw_topic = topic_bytes orelse {
        setLastError("iroh_gossip_subscribe: null topic", .{});
        return IROH_ERR_INVALID;
    };
    if (topic_len != 32) {
        setLastError("iroh_gossip_subscribe: topic must be 32 bytes, got {d}", .{topic_len});
        return IROH_ERR_PARSE;
    }
    var topic: [32]u8 = undefined;
    @memcpy(&topic, raw_topic[0..32]);
    var bootstrap: [1]NodeId = undefined;
    const peers: []const NodeId = if (bootstrap_peer_z32) |raw_peer| blk: {
        bootstrap[0] = NodeId.fromZ32(std.mem.span(raw_peer)) catch |err| {
            setLastError("iroh_gossip_subscribe: bad bootstrap z32: {s}", .{@errorName(err)});
            return IROH_ERR_PARSE;
        };
        break :blk bootstrap[0..];
    } else &.{};
    const topic_handle = handle.api.subscribe(topic, peers) catch |err| {
        setLastError("iroh_gossip_subscribe: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return boxGossipTopic(handle, topic_handle, out);
}

/// Add one bootstrap peer after subscription, matching GossipSender::join_peers
/// without exposing the actor's private address table.
pub export fn iroh_gossip_topic_join_peer(topic: ?*anyopaque, peer_z32: ?[*:0]const u8) c_int {
    const guard = enterHandle(FfiGossipTopic, topic, "iroh_gossip_topic_join_peer", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const raw_peer = peer_z32 orelse {
        setLastError("iroh_gossip_topic_join_peer: null peer id", .{});
        return IROH_ERR_INVALID;
    };
    const peer = NodeId.fromZ32(std.mem.span(raw_peer)) catch |err| {
        setLastError("iroh_gossip_topic_join_peer: bad peer z32: {s}", .{@errorName(err)});
        return IROH_ERR_PARSE;
    };
    handle.topic.joinPeers(&.{peer}) catch |err| {
        setLastError("iroh_gossip_topic_join_peer: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return IROH_OK;
}

/// Advance exactly one cooperative GossipApi pump turn. A Rust async caller
/// alternates real nodes until it observes the requested neighbor/message event.
pub export fn iroh_gossip_pump(gossip: ?*anyopaque) c_int {
    const guard = enterHandle(FfiGossip, gossip, "iroh_gossip_pump", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    if (comptime builtin.is_test) FfiGossipPumpGate.hit();
    handle.api.pump() catch |err| {
        setLastError("iroh_gossip_pump: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return IROH_OK;
}

pub export fn iroh_gossip_topic_broadcast(topic: ?*anyopaque, content: ?[*]const u8, content_len: usize, neighbors_only: c_int) c_int {
    const guard = enterHandle(FfiGossipTopic, topic, "iroh_gossip_topic_broadcast", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const bytes: []const u8 = if (content_len == 0) "" else (content orelse {
        setLastError("iroh_gossip_topic_broadcast: null content", .{});
        return IROH_ERR_INVALID;
    })[0..content_len];
    const sender = handle.topic.sender();
    (if (neighbors_only == 0) sender.broadcast(bytes) else sender.broadcastNeighbors(bytes)) catch |err| {
        setLastError("iroh_gossip_topic_broadcast: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return IROH_OK;
}

/// Pop one user-visible topic event. `out_kind` is 0 none, 1 NeighborUp,
/// 2 NeighborDown, 3 Received, or 4 Lagged. Content is raw bytes; node IDs are
/// z32 C strings. Event storage is owned by the Zig topic and released here.
pub export fn iroh_gossip_topic_next(
    topic: ?*anyopaque,
    out_kind: ?*c_int,
    out_peer_z32: ?[*]u8,
    out_peer_cap: usize,
    out_content: ?[*]u8,
    out_content_cap: usize,
    out_content_len: ?*usize,
) c_int {
    const guard = enterHandle(FfiGossipTopic, topic, "iroh_gossip_topic_next", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const kind = out_kind orelse {
        setLastError("iroh_gossip_topic_next: null event kind", .{});
        return IROH_ERR_INVALID;
    };
    const content_len = out_content_len orelse {
        setLastError("iroh_gossip_topic_next: null content length", .{});
        return IROH_ERR_INVALID;
    };
    kind.* = 0;
    content_len.* = 0;
    const event = handle.topic.receiver().next() catch |err| {
        setLastError("iroh_gossip_topic_next: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    } orelse return IROH_OK;
    defer event.deinit(handle.gossip.api.allocator);
    switch (event) {
        .neighbor_up => |peer| {
            kind.* = 1;
            return writeGossipNodeId(peer, out_peer_z32, out_peer_cap, "iroh_gossip_topic_next");
        },
        .neighbor_down => |peer| {
            kind.* = 2;
            return writeGossipNodeId(peer, out_peer_z32, out_peer_cap, "iroh_gossip_topic_next");
        },
        .received => |received| {
            kind.* = 3;
            const id_status = writeGossipNodeId(received.delivered_from, out_peer_z32, out_peer_cap, "iroh_gossip_topic_next");
            if (id_status != IROH_OK) return id_status;
            const content_out = if (received.content.len == 0) null else out_content orelse {
                setLastError("iroh_gossip_topic_next: null content output", .{});
                return IROH_ERR_INVALID;
            };
            content_len.* = received.content.len;
            if (received.content.len > out_content_cap) {
                setLastError("iroh_gossip_topic_next: need {d} content bytes, got {d}", .{ received.content.len, out_content_cap });
                return IROH_ERR_BUFFER_TOO_SMALL;
            }
            if (content_out) |out| @memcpy(out[0..received.content.len], received.content);
            return IROH_OK;
        },
        .lagged => {
            kind.* = 4;
            return IROH_OK;
        },
    }
}

pub export fn iroh_gossip_topic_neighbor_count(topic: ?*anyopaque, out_count: ?*usize) c_int {
    const guard = enterHandle(FfiGossipTopic, topic, "iroh_gossip_topic_neighbor_count", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    const out = out_count orelse {
        setLastError("iroh_gossip_topic_neighbor_count: null count output", .{});
        return IROH_ERR_INVALID;
    };
    const neighbors = handle.topic.neighbors(handle.gossip.api.allocator) catch |err| {
        setLastError("iroh_gossip_topic_neighbor_count: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    defer handle.gossip.api.allocator.free(neighbors);
    out.* = neighbors.len;
    return IROH_OK;
}

/// Preserve the source GossipTopic split-lifetime contract: a receiver remains
/// viable after only its sender half is released.
pub export fn iroh_gossip_topic_drop_sender(topic: ?*anyopaque) c_int {
    const guard = enterHandle(FfiGossipTopic, topic, "iroh_gossip_topic_drop_sender", .engine) orelse return IROH_ERR_INVALID;
    defer guard.leave();
    const handle = guard.handle;
    handle.topic.dropSender() catch |err| {
        setLastError("iroh_gossip_topic_drop_sender: {s}", .{@errorName(err)});
        return IROH_ERR_IO;
    };
    return IROH_OK;
}

pub export fn iroh_gossip_topic_reap(topic: ?*anyopaque) void {
    const raw = topic orelse return;
    const handle: *FfiGossipTopic = @ptrCast(@alignCast(raw));
    if (handle.lifetime.kind != .gossip_topic) return;
    _ = closeLifetimeOwnerAndRelease(&handle.lifetime);
}

/// Final gossip reaper. Like endpoint final reaping, native teardown waits for
/// all topic handles so no user-visible receive handle can retain freed state.
pub export fn iroh_gossip_close(gossip: ?*anyopaque) void {
    const raw = gossip orelse return;
    const handle: *FfiGossip = @ptrCast(@alignCast(raw));
    if (handle.lifetime.kind != .gossip) return;
    _ = closeLifetimeOwnerAndRelease(&handle.lifetime);
}

// ── Blob-buffer streaming regressions (test-blobs-ffi) ─────────────────────

const FakeFfiSendWriter = struct {
    interface: std.Io.Writer,

    pub fn writer(self: *FakeFfiSendWriter) *std.Io.Writer {
        return &self.interface;
    }

    pub fn flush(self: *FakeFfiSendWriter) !void {
        self.interface.flush() catch return error.WriteFailed;
    }
};

const FakeFfiSend = struct {
    pub fn init() FakeFfiSend {
        return .{};
    }

    pub fn writer(_: FakeFfiSend, buffer: []u8) FakeFfiSendWriter {
        return .{ .interface = .{
            .vtable = &.{ .drain = drainFn },
            .buffer = buffer,
        } };
    }

    fn drainFn(_: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const slices = data[0 .. data.len - 1];
        const pattern = data[slices.len];
        var written: usize = pattern.len * splat;
        for (slices) |bytes| written += bytes.len;
        return written;
    }

    pub fn finish(_: FakeFfiSend, _: *FakeFfiSendWriter) !void {}
    pub fn reset(_: FakeFfiSend) void {}
    /// The fake never waits, so a wait limit is a no-op.
    pub fn setTimeout(_: FakeFfiSend, _: ?i64) void {}
};

const FakeFfiRecvReader = struct {
    interface: std.Io.Reader,

    pub fn reader(self: *FakeFfiRecvReader) *std.Io.Reader {
        return &self.interface;
    }
};

const FakeFfiRecv = struct {
    wire: []const u8 = &.{},

    pub fn reader(self: FakeFfiRecv, _: []u8) FakeFfiRecvReader {
        return .{ .interface = std.Io.Reader.fixed(self.wire) };
    }

    pub fn stop(_: FakeFfiRecv) !void {}
    /// The fake never waits, so a wait limit is a no-op.
    pub fn setTimeout(_: FakeFfiRecv, _: ?i64) void {}
};

const FakeFfiBi = struct {
    send: FakeFfiSend,
    recv: FakeFfiRecv,
};

const FakeFfiConn = struct {
    wire: []const u8,

    pub fn openBi(self: FakeFfiConn) !FakeFfiBi {
        return .{
            .send = FakeFfiSend.init(),
            .recv = .{ .wire = self.wire },
        };
    }
};

/// Connection double that counts opened Get streams and stopped receives, so a
/// test can assert the one-request wire contract of a buffer-filling get.
const CountingFfiRecv = struct {
    wire: []const u8 = &.{},
    stops: *std.atomic.Value(usize),

    pub fn reader(self: CountingFfiRecv, _: []u8) FakeFfiRecvReader {
        return .{ .interface = std.Io.Reader.fixed(self.wire) };
    }

    pub fn stop(self: CountingFfiRecv) !void {
        _ = self.stops.fetchAdd(1, .acq_rel);
    }
    /// The fake never waits, so a wait limit is a no-op.
    pub fn setTimeout(_: CountingFfiRecv, _: ?i64) void {}
};

const CountingFfiBi = struct {
    send: FakeFfiSend,
    recv: CountingFfiRecv,
};

const CountingFfiConn = struct {
    wire: []const u8,
    requests: *std.atomic.Value(usize),
    stops: *std.atomic.Value(usize),

    pub fn openBi(self: CountingFfiConn) !CountingFfiBi {
        _ = self.requests.fetchAdd(1, .acq_rel);
        return .{
            .send = FakeFfiSend.init(),
            .recv = .{ .wire = self.wire, .stops = self.stops },
        };
    }
};

fn buildFfiWireAll(allocator: std.mem.Allocator, data: []const u8, corrupt_index: ?usize) ![]u8 {
    const created = try blob_bao.createOutboard(allocator, data);
    defer if (created.outboard.len > 0) allocator.free(created.outboard);
    var out: std.Io.Writer.Allocating = .init(allocator);
    errdefer out.deinit();
    var size_buf: [8]u8 = undefined;
    std.mem.writeInt(u64, &size_buf, data.len, .little);
    try out.writer.writeAll(&size_buf);
    try blob_bao.encodeAllToWriter(allocator, &out.writer, data, created.outboard);
    if (corrupt_index) |idx| {
        const bytes = out.written();
        if (idx >= bytes.len) return error.TestUnexpectedResult;
        bytes[idx] ^= 0x01;
    }
    return out.toOwnedSlice();
}

fn buildFfiWireRanges(allocator: std.mem.Allocator, data: []const u8, boundaries: []const u64) ![]u8 {
    const body = try blob_bao.encodeRanges(allocator, data, .{ .boundaries = boundaries });
    defer allocator.free(body);
    const out = try allocator.alloc(u8, 8 + body.len);
    std.mem.writeInt(u64, out[0..8], data.len, .little);
    @memcpy(out[8..], body);
    return out;
}

test "ffi blobs-buffer core: length/undersized/exact/ranges/null contracts and bounded memory" {
    const alloc = std.testing.allocator;
    const FailingAllocator = std.testing.FailingAllocator;
    const fixtures = zig_iroh.blobs.fixtures;
    const data = try fixtures.makeTestData(alloc, 65_537);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const wire_all = try buildFfiWireAll(alloc, data, null);
    defer alloc.free(wire_all);
    const conn = FakeFfiConn{ .wire = wire_all };

    // Null length pointer is rejected.
    {
        const res = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), null, 0, null, "t");
        try std.testing.expectEqual(IROH_ERR_INVALID, res.code);
        try std.testing.expect(!std.mem.eql(u8, "t", res.message()));
    }

    // Null out = length query: buffer-too-small with exact needed length.
    var needed: usize = 0;
    {
        const res = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), null, 0, &needed, "t");
        try std.testing.expectEqual(IROH_ERR_BUFFER_TOO_SMALL, res.code);
        try std.testing.expectEqual(data.len, needed);
    }

    // Undersized buffer: refused with exact needed length, buffer untouched.
    {
        var small: [64]u8 = [_]u8{0x5A} ** 64;
        var len: usize = 0;
        const res = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), &small, small.len, &len, "t");
        try std.testing.expectEqual(IROH_ERR_BUFFER_TOO_SMALL, res.code);
        try std.testing.expectEqual(data.len, len);
        try std.testing.expectEqual(@as(u8, 0x5A), small[0]);
    }

    // Null out with sufficient capacity is invalid.
    {
        var len: usize = 0;
        const res = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), null, data.len, &len, "t");
        try std.testing.expectEqual(IROH_ERR_INVALID, res.code);
    }

    // Exact-capacity buffer: OK, exact bytes.
    {
        const out = try alloc.alloc(u8, data.len);
        defer alloc.free(out);
        @memset(out, 0);
        var len: usize = 0;
        const res = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), out.ptr, out.len, &len, "t");
        try std.testing.expectEqual(IROH_OK, res.code);
        try std.testing.expectEqual(data.len, len);
        try std.testing.expectEqualSlices(u8, data, out);
    }

    // Oversized-capacity buffer: only the exact byte count is written.
    {
        const out = try alloc.alloc(u8, data.len + 32);
        defer alloc.free(out);
        @memset(out, 0xAB);
        var len: usize = 0;
        const res = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), out.ptr, out.len, &len, "t");
        try std.testing.expectEqual(IROH_OK, res.code);
        try std.testing.expectEqual(data.len, len);
        try std.testing.expectEqualSlices(u8, data, out[0..data.len]);
        for (out[data.len..]) |b| try std.testing.expectEqual(@as(u8, 0xAB), b);
    }

    // Empty range selection: zero length, no wire request needed.
    {
        var len: usize = 99;
        const empty_conn = FakeFfiConn{ .wire = &.{} };
        const res = getBlobToBufferWith(FakeFfiConn, alloc, empty_conn, hash, range_spec.RangeSpec.empty, null, 0, &len, "t");
        try std.testing.expectEqual(IROH_OK, res.code);
        try std.testing.expectEqual(@as(usize, 0), len);
    }

    // Ranges: widths {0, 2} selects chunks [0, 2) = first 2048 bytes.
    {
        const wire_ranges = try buildFfiWireRanges(alloc, data, &.{ 0, 2 });
        defer alloc.free(wire_ranges);
        const rconn = FakeFfiConn{ .wire = wire_ranges };
        const spec = range_spec.RangeSpec{ .widths = &.{ 0, 2 } };
        var out: [2048]u8 = undefined;
        var len: usize = 0;
        const res = getBlobToBufferWith(FakeFfiConn, alloc, rconn, hash, spec, &out, out.len, &len, "t");
        try std.testing.expectEqual(IROH_OK, res.code);
        try std.testing.expectEqual(@as(usize, 2048), len);
        try std.testing.expectEqualSlices(u8, data[0..2048], &out);
    }

    // Verification failure after partial verified writes: IROH_ERR_IO, length
    // reported, buffer contents unspecified/partial (never claimed success).
    {
        const corrupt_wire = try buildFfiWireAll(alloc, data, wire_all.len - 5);
        defer alloc.free(corrupt_wire);
        const cconn = FakeFfiConn{ .wire = corrupt_wire };
        const out = try alloc.alloc(u8, data.len);
        defer alloc.free(out);
        @memset(out, 0xCD);
        var len: usize = 0;
        const res = getBlobToBufferWith(FakeFfiConn, alloc, cconn, hash, range_spec.RangeSpec.all(), out.ptr, out.len, &len, "t");
        try std.testing.expectEqual(IROH_ERR_IO, res.code);
        try std.testing.expectEqual(data.len, len);
        // Verified prefix was streamed directly: the first byte is real data.
        try std.testing.expectEqual(data[0], out[0]);
    }

    // Root pair corruption: rejected before any unverified byte is emitted.
    {
        const root_bad = try buildFfiWireAll(alloc, data, 0);
        defer alloc.free(root_bad);
        const cconn = FakeFfiConn{ .wire = root_bad };
        const out = try alloc.alloc(u8, data.len);
        defer alloc.free(out);
        @memset(out, 0xCD);
        var len: usize = 0;
        const res = getBlobToBufferWith(FakeFfiConn, alloc, cconn, hash, range_spec.RangeSpec.all(), out.ptr, out.len, &len, "t");
        try std.testing.expectEqual(IROH_ERR_IO, res.code);
        for (out) |b| try std.testing.expectEqual(@as(u8, 0xCD), b);
    }

    // >64 MiB provider response: bounded Zig allocations independent of size.
    {
        const big_size: usize = 64 * 1024 * 1024 + 12_345;
        const big_data = try fixtures.makeTestData(alloc, big_size);
        defer alloc.free(big_data);
        const big_hash = Hash.of(big_data);
        const big_wire = try buildFfiWireAll(alloc, big_data, null);
        defer alloc.free(big_wire);
        const out = try alloc.alloc(u8, big_size);
        defer alloc.free(out);
        var counter = FailingAllocator.init(alloc, .{});
        var len: usize = 0;
        const res = getBlobToBufferWith(
            FakeFfiConn,
            counter.allocator(),
            FakeFfiConn{ .wire = big_wire },
            big_hash,
            range_spec.RangeSpec.all(),
            out.ptr,
            out.len,
            &len,
            "big",
        );
        try std.testing.expectEqual(IROH_OK, res.code);
        try std.testing.expectEqual(big_size, len);
        try std.testing.expectEqualSlices(u8, big_data, out);
        try std.testing.expect(counter.allocated_bytes < 64 * 1024);
        try std.testing.expect(!counter.has_induced_failure);
    }
}

test "ffi blobs-buffer core: one Get request per call; too-small buffer stops the stream" {
    const alloc = std.testing.allocator;
    const fixtures = zig_iroh.blobs.fixtures;
    const data = try fixtures.makeTestData(alloc, 16 * 1024 + 17);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const wire = try buildFfiWireAll(alloc, data, null);
    defer alloc.free(wire);

    var requests = std.atomic.Value(usize).init(0);
    var stops = std.atomic.Value(usize).init(0);
    const conn = CountingFfiConn{ .wire = wire, .requests = &requests, .stops = &stops };

    // A successful buffer fill is ONE Get request: the size header and the
    // verified body share it. Providers that answer one request per call (the
    // C `serve_blob` projection) never receive a second, unanswered request.
    const out = try alloc.alloc(u8, data.len);
    defer alloc.free(out);
    var len: usize = 0;
    const res = getBlobToBufferWith(CountingFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), out.ptr, out.len, &len, "t");
    try std.testing.expectEqual(IROH_OK, res.code);
    try std.testing.expectEqual(data.len, len);
    try std.testing.expectEqualSlices(u8, data, out);
    try std.testing.expectEqual(@as(usize, 1), requests.load(.acquire));

    // A too-small buffer is refused as soon as the size header arrives, on
    // that same single request, and the stream is stopped rather than left
    // dangling; the caller buffer stays untouched.
    requests.store(0, .release);
    stops.store(0, .release);
    var small: [64]u8 = [_]u8{0x5A} ** 64;
    var small_len: usize = 0;
    const small_res = getBlobToBufferWith(CountingFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), &small, small.len, &small_len, "t");
    try std.testing.expectEqual(IROH_ERR_BUFFER_TOO_SMALL, small_res.code);
    try std.testing.expectEqual(data.len, small_len);
    try std.testing.expectEqual(@as(usize, 1), requests.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), stops.load(.acquire));
    try std.testing.expectEqual(@as(u8, 0x5A), small[0]);
}

test "ffi blobs-buffer core: concurrent calls are independent" {
    const alloc = std.testing.allocator;
    const fixtures = zig_iroh.blobs.fixtures;
    const data = try fixtures.makeTestData(alloc, 65_537);
    defer alloc.free(data);
    const hash = Hash.of(data);
    const wire = try buildFfiWireAll(alloc, data, null);
    defer alloc.free(wire);

    const Worker = struct {
        fn run(wire_bytes: []const u8, h: Hash, expected: []const u8, out: []u8, code: *c_int, ok_bytes: *std.atomic.Value(bool)) void {
            var len: usize = 0;
            const res = getBlobToBufferWith(
                FakeFfiConn,
                std.heap.c_allocator,
                FakeFfiConn{ .wire = wire_bytes },
                h,
                range_spec.RangeSpec.all(),
                out.ptr,
                out.len,
                &len,
                "conc",
            );
            code.* = res.code;
            if (res.code == IROH_OK and len == expected.len and std.mem.eql(u8, out, expected)) {
                ok_bytes.store(true, .release);
            }
        }
    };
    const out_a = try alloc.alloc(u8, data.len);
    defer alloc.free(out_a);
    const out_b = try alloc.alloc(u8, data.len);
    defer alloc.free(out_b);
    var code_a: c_int = -99;
    var code_b: c_int = -99;
    var ok_a = std.atomic.Value(bool).init(false);
    var ok_b = std.atomic.Value(bool).init(false);
    const ta = try std.Thread.spawn(.{}, Worker.run, .{ wire, hash, data, out_a, &code_a, &ok_a });
    const tb = try std.Thread.spawn(.{}, Worker.run, .{ wire, hash, data, out_b, &code_b, &ok_b });
    ta.join();
    tb.join();
    try std.testing.expectEqual(IROH_OK, code_a);
    try std.testing.expectEqual(IROH_OK, code_b);
    try std.testing.expect(ok_a.load(.acquire));
    try std.testing.expect(ok_b.load(.acquire));
}

test "ffi blobs-buffer C entrypoints: real endpoint length/exact/undersized/ranges" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const fixtures = zig_iroh.blobs.fixtures;
    const alpn = "/iroh-bytes/4";
    const data = try fixtures.makeTestData(alloc, 65_537);
    const hash = Hash.of(data);
    const client_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x71} ** 32);
    const server_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x72} ** 32);
    const client_ep = try Endpoint.init(alloc, io, .{
        .secret_key = client_key,
        .alpns = &.{alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    const server_ep = try Endpoint.init(alloc, io, .{
        .secret_key = server_key,
        .alpns = &.{alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    defer {
        client_ep.deinit();
        server_ep.deinit();
        alloc.free(data);
    }
    var remote_addr = try EndpointAddr.fromParts(alloc, server_ep.id(), &.{.{ .ip = server_ep.localAddress() }});
    defer remote_addr.deinit(alloc);

    const AcceptTask = struct {
        fn run(ep: *Endpoint) !EndpointConnection {
            return ep.accept();
        }
    };
    var accept_future = io.async(AcceptTask.run, .{server_ep});
    errdefer _ = accept_future.cancel(io) catch {};
    const client_conn = try client_ep.connect(remote_addr, alpn);
    defer client_conn.closeDefault();
    const server_conn = try accept_future.await(io);
    defer server_conn.closeDefault();

    const ServeTask = struct {
        fn run(conn: EndpointConnection, h: Hash, d: []const u8, n: usize) !void {
            var i: usize = 0;
            while (i < n) : (i += 1) {
                blob_get.serveBlob(std.heap.c_allocator, conn, h, d) catch {};
            }
        }
    };
    // 4 request streams, one per call: len-query, exact, undersized, range.
    var serve_future = io.async(ServeTask.run, .{ server_conn, hash, data, 4 });
    errdefer _ = serve_future.cancel(io) catch {};

    const fake_ep_holder = try c_allocator_forTestPair(client_ep);
    defer c_allocator_destroyFfiEndpoint(fake_ep_holder);
    const fake_ep = fake_ep_holder;
    var ffi_conn: FfiConnection = .{ .lifetime = undefined, .conn = client_conn, .endpoint = fake_ep };
    initLifetime(&ffi_conn.lifetime, .connection, noopBoxFinalizer, &fake_ep.lifetime);
    const raw_conn: ?*anyopaque = @ptrCast(&ffi_conn);

    var len: usize = 0;
    const c1 = iroh_blob_store_get_blob(raw_conn, &hash.bytes, null, 0, &len);
    try std.testing.expectEqual(IROH_ERR_BUFFER_TOO_SMALL, c1);
    try std.testing.expectEqual(data.len, len);

    const out = try alloc.alloc(u8, data.len);
    defer alloc.free(out);
    const c2 = iroh_blob_store_get_blob(raw_conn, &hash.bytes, out.ptr, out.len, &len);
    try std.testing.expectEqual(IROH_OK, c2);
    try std.testing.expectEqual(data.len, len);
    try std.testing.expectEqualSlices(u8, data, out);

    var small: [16]u8 = undefined;
    var len2: usize = 0;
    const c3 = iroh_blob_store_get_blob(raw_conn, &hash.bytes, &small, small.len, &len2);
    try std.testing.expectEqual(IROH_ERR_BUFFER_TOO_SMALL, c3);
    try std.testing.expectEqual(data.len, len2);

    const widths = [_]u64{ 0, 2 };
    var rbuf: [2048]u8 = undefined;
    var len3: usize = 0;
    const c4 = iroh_blob_store_get_blob_ranges(raw_conn, &hash.bytes, &widths, widths.len, &rbuf, rbuf.len, &len3);
    try std.testing.expectEqual(IROH_OK, c4);
    try std.testing.expectEqual(@as(usize, 2048), len3);
    try std.testing.expectEqualSlices(u8, data[0..2048], &rbuf);

    try serve_future.await(io);
}

// ── FFI reap-as-drop proofs (design §8.3, §11 step 10) ──────────────────────

const FfiAcceptSlot = struct {
    conn: ?EndpointConnection = null,
    err: ?anyerror = null,
};

fn ffiAcceptThread(ep: *Endpoint, slot: *FfiAcceptSlot) void {
    var waited: usize = 0;
    while (waited < 10_000) : (waited += 1) {
        if (ep.tryAcceptReady()) |maybe| {
            if (maybe) |c| {
                slot.conn = c;
                return;
            }
        } else |err| {
            slot.err = err;
            return;
        }
        std.Io.sleep(ep.io_inst, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    slot.err = error.Timeout;
}

/// Heap `FfiEndpoint` test fixture with a REAL lifetime (one helper for every
/// fake-endpoint test). The finalizer is a no-op for the lifetime word itself:
/// the test owns `ep` and deinits it directly, so the box must only ever be
/// freed by destroying the allocation, never by a finalizer running
/// `Endpoint.deinit`. Count starts at 1 (no owner close is ever published by
/// these fixtures; children retain/release around it normally).
fn noopBoxFinalizer(_: *Lifetime) void {}
fn c_allocator_forTestPair(ep: *Endpoint) !*FfiEndpoint {
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, noopBoxFinalizer, null);
    return ffi_ep;
}
fn c_allocator_destroyFfiEndpoint(ffi_ep: *FfiEndpoint) void {
    std.heap.c_allocator.destroy(ffi_ep);
}

const FfiTestPair = struct {
    io: std.Io,
    server_ep: *Endpoint,
    client_ep: *Endpoint,
    client_conn: EndpointConnection,
    server_conn: EndpointConnection,
    server_ffi: *FfiEndpoint,
    client_ffi: *FfiEndpoint,

    fn init(allocator: std.mem.Allocator, io: std.Io, server_seed: u8, client_seed: u8) !FfiTestPair {
        const server_key = zig_iroh.key.SecretKey.fromBytes([_]u8{server_seed} ** 32);
        const client_key = zig_iroh.key.SecretKey.fromBytes([_]u8{client_seed} ** 32);
        const server_ep = try Endpoint.init(allocator, io, .{
            .secret_key = server_key,
            .accept_unknown_peer = true,
            .alpns = &.{"iroh-interop-test"},
            .relay_mode = .disabled,
            .background_pump = false,
        });
        errdefer server_ep.deinit();
        const client_ep = try Endpoint.init(allocator, io, .{
            .secret_key = client_key,
            .alpns = &.{"iroh-interop-test"},
            .relay_mode = .disabled,
            .background_pump = false,
        });
        errdefer client_ep.deinit();
        var slot: FfiAcceptSlot = .{};
        const accept_thread = try std.Thread.spawn(.{}, ffiAcceptThread, .{ server_ep, &slot });
        var peer = try EndpointAddr.fromParts(allocator, server_key.public(), &.{.{ .ip = server_ep.localAddress() }});
        defer peer.deinit(allocator);
        const client_conn = client_ep.connectWithOpts(peer, "iroh-interop-test", .{}) catch |err| {
            accept_thread.join();
            return err;
        };
        accept_thread.join();
        if (slot.err) |err| return err;
        const server_conn = slot.conn orelse return error.NoServerConnection;
        const server_ffi = try c_allocator_forTestPair(server_ep);
        errdefer c_allocator_destroyFfiEndpoint(server_ffi);
        const client_ffi = try c_allocator_forTestPair(client_ep);
        errdefer c_allocator_destroyFfiEndpoint(client_ffi);
        return .{
            .io = io,
            .server_ep = server_ep,
            .client_ep = client_ep,
            .client_conn = client_conn,
            .server_conn = server_conn,
            .server_ffi = server_ffi,
            .client_ffi = client_ffi,
        };
    }

    fn deinit(self: *FfiTestPair) void {
        self.client_conn.closeDefault();
        self.server_conn.closeDefault();
        self.client_ep.deinit();
        self.server_ep.deinit();
        c_allocator_destroyFfiEndpoint(self.server_ffi);
        c_allocator_destroyFfiEndpoint(self.client_ffi);
    }

    fn pumpBoth(self: *FfiTestPair) !void {
        if (comptime transport_factory.productEngine() == .noq) {
            try self.client_ep.inner.noqPtr().pumpForTest();
            try self.server_ep.inner.noqPtr().pumpForTest();
        } else {
            // FR3 §9.0/amendment 3: engine-neutral pair pump (pico yields).
            transport_factory.fr3PumpForTest(self.client_ep.inner, self.server_ep.inner);
        }
    }
};

fn ffiOpenUniRetry(pair: *FfiTestPair) !zig_iroh.transport.SendStream {
    const start_ns = std.Io.Clock.now(.awake, pair.io).nanoseconds;
    while (true) {
        if (pair.client_conn.openUni()) |stream| return stream else |err| switch (err) {
            error.StreamLimit => {},
            else => return err,
        }
        try pair.pumpBoth();
        const now_ns = std.Io.Clock.now(.awake, pair.io).nanoseconds;
        if (now_ns - start_ns > 10 * std.time.ns_per_s) return error.StreamLimitTimeout;
        std.Io.sleep(pair.io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
}

fn countNoqControlFrames(endpoint: *Endpoint, comptime which: enum { stop_sending, reset_stream }) usize {
    const noq = endpoint.inner.noqPtr();
    var n: usize = 0;
    for (noq.conns) |*e| {
        if (!e.used) continue;
        for (e.driver.sent.items) |sp| {
            var ci: usize = 0;
            while (ci < sp.content_len) : (ci += 1) {
                const hit = switch (sp.content[ci]) {
                    .stop_sending => which == .stop_sending,
                    .reset_stream => which == .reset_stream,
                    else => false,
                };
                if (hit) n += 1;
            }
        }
    }
    return n;
}

test "FFI reap-as-drop: unfinished receive stream reap renews peer credit" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xD1, 0xD2);
    defer pair.deinit();

    // 17 sequential peer uni streams: the 17th needs the 16-credit limit
    // renewed by the server's reap-as-drop of each unfinished receive stream.
    var i: usize = 0;
    while (i < 17) : (i += 1) {
        const send = try ffiOpenUniRetry(&pair);
        var sw_buf: [64]u8 = undefined;
        var sw = send.writer(sw_buf[0..]);
        try sw.writer().writeAll("x");
        try send.finish(&sw);
        const recv = try pair.server_conn.acceptUni();
        var raw: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw));
        iroh_recv_stream_reap(raw);
    }
}

test "FFI reap-as-drop: unfinished send stream reap emits RESET_STREAM" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xD3, 0xD4);
    defer pair.deinit();

    const send = try pair.client_conn.openUni();
    var raw_send: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxSend(pair.client_ffi, send, &raw_send));
    iroh_send_stream_reap(raw_send);

    const recv = try pair.server_conn.acceptUni();
    var srbuf: [64]u8 = undefined;
    var sr = recv.reader(srbuf[0..]);
    var buf: [4]u8 = undefined;
    try std.testing.expectError(error.ReadFailed, sr.reader().readSliceShort(&buf));
    try std.testing.expectEqual(@as(?u64, 0), recv.resetCode());
}

test "FFI reap-as-drop: terminal completion skips redundant stop/reset" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xD5, 0xD6);
    defer pair.deinit();

    // Finished send stream: reap must not issue a redundant RESET_STREAM.
    {
        const send = try pair.client_conn.openUni();
        var raw_send: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxSend(pair.client_ffi, send, &raw_send));
        const payload = "ok";
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(raw_send, payload.ptr, payload.len));
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_finish(raw_send));
        const resets_before = countNoqControlFrames(pair.client_ep, .reset_stream);
        iroh_send_stream_reap(raw_send);
        try pair.pumpBoth();
        try std.testing.expectEqual(resets_before, countNoqControlFrames(pair.client_ep, .reset_stream));
    }

    // Receive stream read through EOF: reap must not issue a redundant STOP_SENDING.
    {
        const recv = try pair.server_conn.acceptUni();
        var raw_recv: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw_recv));
        var rbuf: [8]u8 = undefined;
        var len: usize = 0;
        try ffiReadExactC(raw_recv, rbuf[0..2], pair.server_ep);
        try std.testing.expectEqualStrings("ok", rbuf[0..2]);
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(raw_recv, &rbuf, rbuf.len, &len));
        try std.testing.expectEqual(@as(usize, 0), len);
        const stops_before = countNoqControlFrames(pair.server_ep, .stop_sending);
        iroh_recv_stream_reap(raw_recv);
        try pair.pumpBoth();
        try std.testing.expectEqual(stops_before, countNoqControlFrames(pair.server_ep, .stop_sending));
    }

    // Null-handle reaps are safe at the C boundary (the Rust Drop path nulls
    // its handle after the single intended reap).
    iroh_send_stream_reap(null);
    iroh_recv_stream_reap(null);
}

// ── stream-r3 S0 H1 RED tests (A2 v2.1) ────────────────────────────────────

fn pollClosedForTest(
    raw: ?*anyopaque,
    closed: *c_int,
    code: *u64,
    reason_buf: []u8,
    reason_len: *usize,
) !void {
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_poll_closed(
        raw,
        closed,
        code,
        reason_buf.ptr,
        reason_buf.len,
        reason_len,
    ));
}

fn waitClosedForTest(
    pair: *FfiTestPair,
    raw: ?*anyopaque,
    closed: *c_int,
    code: *u64,
    reason_buf: []u8,
    reason_len: *usize,
) !void {
    var tries: usize = 0;
    while (tries < 2000) : (tries += 1) {
        closed.* = 0;
        code.* = 0;
        reason_len.* = 0;
        try pollClosedForTest(raw, closed, code, reason_buf, reason_len);
        if (closed.* == 1) return;
        try pair.pumpBoth();
        std.Io.sleep(pair.io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.ClosedTimeout;
}

const FfiSecondForTest = struct {
    client: EndpointConnection,
    server: EndpointConnection,
};

fn connectSecondForTest(pair: *FfiTestPair, server_seed: u8) !FfiSecondForTest {
    const server_key = zig_iroh.key.SecretKey.fromBytes([_]u8{server_seed} ** 32);
    var addr = try EndpointAddr.fromParts(std.testing.allocator, server_key.public(), &.{.{ .ip = pair.server_ep.localAddress() }});
    defer addr.deinit(std.testing.allocator);
    var slot: FfiAcceptSlot = .{};
    const accept_thread = try std.Thread.spawn(.{}, ffiAcceptThread, .{ pair.server_ep, &slot });
    const client = pair.client_ep.connectWithOpts(addr, "iroh-interop-test", .{}) catch |err| {
        accept_thread.join();
        return err;
    };
    accept_thread.join();
    if (slot.err) |err| return err;
    const server = slot.conn orelse return error.NoServerConnection;
    return .{ .client = client, .server = server };
}

test "stream-r3: H1 FFI poll_closed decoy driver sentinel is never reported" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xE7, 0xE8);
    defer pair.deinit();

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    defer iroh_connection_reap(raw_a);

    const impl = pair.client_conn.inner.impl;
    const entry = impl.entry.?;
    // Locally close A; the entry slot is reclaimed/moved and driver reset.
    pair.client_conn.closeDefault();

    // Deterministic detector for the undefined-read half: point the free
    // entry's `driver` at a decoy whose peer close holds a sentinel code.
    // Base reports the sentinel; the fixed snapshot reports 0/empty.
    const DriverPtr = @TypeOf(entry.driver);
    const Driver = @typeInfo(DriverPtr).pointer.child;
    const decoy = try std.testing.allocator.create(Driver);
    decoy.* = undefined;
    decoy.peer_close_frame = .{ .error_code = 0xBEEF, .frame_type = 0, .reason = "", .is_app = false };
    entry.driver = decoy;
    defer {
        entry.driver = undefined;
        std.testing.allocator.destroy(decoy);
    }

    var closed: c_int = -1;
    var code: u64 = 99;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 99;
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 0), code);
    try std.testing.expectEqual(@as(usize, 0), reason_len);
}

test "stream-r3: H1 FFI poll_closed reports own close and never the reused slot's new connection" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xE5, 0xE6);
    defer pair.deinit();

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    defer iroh_connection_reap(raw_a);

    // Locally close A; poll A: closed with its own 0/empty result.
    pair.client_conn.closeDefault();
    var closed: c_int = -1;
    var code: u64 = 99;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 99;
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 0), code);
    try std.testing.expectEqual(@as(usize, 0), reason_len);

    // Create B on the same client endpoint; it reuses A's pooled ConnEntry slot.
    const b = try connectSecondForTest(&pair, 0xE5);
    defer {
        b.client.closeDefault();
        b.server.closeDefault();
    }
    var raw_b: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, b.client, &raw_b));
    defer iroh_connection_reap(raw_b);

    // B's peer sends CONNECTION_CLOSE(77, "second-conn").
    b.server.close(77, "second-conn");
    var b_closed: c_int = 0;
    var b_code: u64 = 0;
    var b_reason_len: usize = 0;
    try waitClosedForTest(&pair, raw_b, &b_closed, &b_code, &reason_buf, &b_reason_len);
    try std.testing.expectEqual(@as(c_int, 1), b_closed);

    // Poll the OLD A handle: still its own closed 0/empty result, never B's.
    closed = -1;
    code = 99;
    reason_len = 99;
    @memset(reason_buf[0..], 0);
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 0), code);
    try std.testing.expectEqual(@as(usize, 0), reason_len);

    // Live peer close on B reports B's own code/reason via B's poll_closed.
    closed = -1;
    code = 99;
    reason_len = 99;
    try pollClosedForTest(raw_b, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 77), code);
    try std.testing.expectEqualStrings("second-conn", reason_buf[0..reason_len]);
}

test "stream-r3: H1 FFI poll_closed snapshot persists across slot reuse" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xE9, 0xEA);
    defer pair.deinit();

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    defer iroh_connection_reap(raw_a);

    // Peer closes A with (77, "first").
    pair.server_conn.close(77, "first");
    var closed: c_int = 0;
    var code: u64 = 0;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 0;
    try waitClosedForTest(&pair, raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 77), code);
    try std.testing.expectEqualStrings("first", reason_buf[0..reason_len]);

    // Reclaim A's slot locally, then reuse it with B peer-closed (88, "second").
    pair.client_conn.closeDefault();
    const b = try connectSecondForTest(&pair, 0xE9);
    defer {
        b.client.closeDefault();
        b.server.closeDefault();
    }
    var raw_b: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, b.client, &raw_b));
    defer iroh_connection_reap(raw_b);
    b.server.close(88, "second");
    var b_closed: c_int = 0;
    var b_code: u64 = 0;
    var b_reason_len: usize = 0;
    try waitClosedForTest(&pair, raw_b, &b_closed, &b_code, &reason_buf, &b_reason_len);
    try std.testing.expectEqual(@as(c_int, 1), b_closed);
    try std.testing.expectEqual(@as(u64, 88), b_code);

    // A still reports its own peer close (77, "first"), never B's.
    closed = -1;
    code = 99;
    reason_len = 99;
    @memset(reason_buf[0..], 0);
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 77), code);
    try std.testing.expectEqualStrings("first", reason_buf[0..reason_len]);
}

test "stream-r3: H1 FFI poll_closed stale non-retired handle after closeAllConnections" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xEB, 0xEC);
    defer pair.deinit();

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    defer iroh_connection_reap(raw_a);
    const impl = pair.client_conn.inner.impl;
    const old_wrapper_gen = pair.client_conn.inner.generation;
    try std.testing.expect(!impl.retired);

    // FR3 §3.5 / §6.3: closeAllConnections reclaims the native entry and
    // releases its bound wrapper without an application close.
    pair.client_ep.inner.closeAllConnections();
    try std.testing.expect(impl.retired);
    try std.testing.expect(!impl.in_use);
    try std.testing.expect(impl.entry == null);

    const b = try connectSecondForTest(&pair, 0xEB);
    defer {
        b.client.closeDefault();
        b.server.closeDefault();
    }
    var raw_b: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, b.client, &raw_b));
    defer iroh_connection_reap(raw_b);
    b.server.close(88, "second");
    var b_closed: c_int = 0;
    var b_code: u64 = 0;
    var b_reason_len: usize = 0;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    try waitClosedForTest(&pair, raw_b, &b_closed, &b_code, &reason_buf, &b_reason_len);
    try std.testing.expectEqual(@as(c_int, 1), b_closed);

    // A's stale handle (old wrapper generation, slot now B's) still reports
    // its own retained local-close record 0/empty, never B's.
    try std.testing.expect(b.client.inner.generation != old_wrapper_gen);
    var closed: c_int = -1;
    var code: u64 = 99;
    var reason_len: usize = 99;
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 0), code);
    try std.testing.expectEqual(@as(usize, 0), reason_len);
}

test "stream-r3: H1 FFI poll_closed live peer close is snapshotted before reclaim" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xED, 0xEE);
    defer pair.deinit();

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    defer iroh_connection_reap(raw_a);
    const impl = pair.client_conn.inner.impl;
    const entry = impl.entry.?;

    // Peer closes A with (55, "live"); drain the peer connection_lost while
    // A's impl and pooled entry are still live (not reclaimed).
    pair.server_conn.close(55, "live");
    var closed: c_int = 0;
    var code: u64 = 0;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 0;
    try waitClosedForTest(&pair, raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expect(entry.used);
    try std.testing.expect(!impl.retired);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 55), code);
    try std.testing.expectEqualStrings("live", reason_buf[0..reason_len]);

    // A later poll still reads the owned snapshot code/reason, never the
    // driver.
    closed = -1;
    code = 99;
    reason_len = 99;
    @memset(reason_buf[0..], 0);
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 55), code);
    try std.testing.expectEqualStrings("live", reason_buf[0..reason_len]);
}

test "stream-r3: S3a FFI box adapter persists across calls (move-and-use)" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xD7, 0xD8);
    defer pair.deinit();
    // Short timeouts so a lost staged byte fails fast instead of stalling.
    pair.client_ep.inner.noqPtr().setTestStreamTimeout(500 * std.time.ns_per_ms);
    pair.server_ep.inner.noqPtr().setTestStreamTimeout(500 * std.time.ns_per_ms);

    const send_handle = try pair.client_conn.openUni();
    var raw_send: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxSend(pair.client_ffi, send_handle, &raw_send));
    const payload = "abcdef";
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(raw_send, payload.ptr, payload.len));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_finish(raw_send));

    const recv_handle = try pair.server_conn.acceptUni();
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv_handle, &raw_recv));

    // Small-cap reads: the first fill stages the remaining bytes in the
    // box-owned adapter buffer; later C calls must see them. A per-call or
    // moved self-referential adapter could not return "cd"/"ef". Each two-byte
    // read loops over short reads (a read returns what has arrived), so the
    // staged bytes are still checked two at a time.
    var rbuf: [8]u8 = undefined;
    var len: usize = 0;
    try ffiReadExactC(raw_recv, rbuf[0..2], pair.server_ep);
    try std.testing.expectEqualStrings("ab", rbuf[0..2]);
    try ffiReadExactC(raw_recv, rbuf[0..2], pair.server_ep);
    try std.testing.expectEqualStrings("cd", rbuf[0..2]);
    try ffiReadExactC(raw_recv, rbuf[0..2], pair.server_ep);
    try std.testing.expectEqualStrings("ef", rbuf[0..2]);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(raw_recv, &rbuf, rbuf.len, &len));
    try std.testing.expectEqual(@as(usize, 0), len);

    iroh_send_stream_reap(raw_send);
    iroh_recv_stream_reap(raw_recv);
}

// ── ffi-read: the C read returns what has arrived ───────────────────────────

/// Far below the 60 s after which a read gives up by itself, far above what a
/// busy host needs to deliver bytes that are already there.
const ffi_read_watchdog_ns = 20 * std.time.ns_per_s;

/// Run one `iroh_recv_stream_read` on a helper thread and wait for it. A call
/// still parked after `ffi_read_watchdog_ns` is unblocked by closing `reader_ep`
/// (the endpoint of the receive half), so the test fails and does not wait on;
/// returns whether the call returned on its own.
fn ffiReadBounded(
    raw: ?*anyopaque,
    buf: []u8,
    out_len: *usize,
    out_rc: *c_int,
    reader_ep: *Endpoint,
) bool {
    const ReadRun = struct {
        raw: ?*anyopaque,
        buf: []u8,
        out_len: *usize,
        out_rc: *c_int,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.out_rc.* = iroh_recv_stream_read(self.raw, self.buf.ptr, self.buf.len, self.out_len);
            self.done.store(true, .release);
        }
    };
    var read: ReadRun = .{ .raw = raw, .buf = buf, .out_len = out_len, .out_rc = out_rc };
    const thread = std.Thread.spawn(.{}, ReadRun.run, .{&read}) catch return false;
    const io = std.testing.io;
    const start_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    while (!read.done.load(.acquire) and std.Io.Clock.now(.awake, io).nanoseconds - start_ns < ffi_read_watchdog_ns) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const finished = read.done.load(.acquire);
    if (!finished) reader_ep.close();
    thread.join();
    return finished;
}

/// Read exactly `out.len` bytes through the C read call, looping over short
/// reads (the call returns as soon as any bytes have arrived). Fails on an
/// error, an early end, or a call that does not return in time.
fn ffiReadExactC(raw: ?*anyopaque, out: []u8, reader_ep: *Endpoint) !void {
    var got: usize = 0;
    while (got < out.len) {
        var n: usize = 0;
        var rc: c_int = IROH_ERR_IO;
        const finished = ffiReadBounded(raw, out[got..], &n, &rc, reader_ep);
        try std.testing.expect(finished);
        try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
        if (n == 0) return error.UnexpectedEndOfStream;
        got += n;
    }
}

test "stream-r3: ffi-read a: a read with room for 4096 returns the 5 bytes that arrived" {
    FfiRecvReadGate.reset();
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x4A, 0x4B);
    defer pair.deinit();

    // The peer sends 5 bytes and leaves the stream open.
    const send = try pair.client_conn.openUni();
    var wbuf: [64]u8 = undefined;
    var w = send.writer(wbuf[0..]);
    try w.writer().writeAll("hello");
    try w.flush();
    const recv = try pair.server_conn.acceptUni();
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw_recv));
    defer iroh_recv_stream_reap(raw_recv);
    try pair.pumpBoth();

    var rbuf: [4096]u8 = undefined;
    var len: usize = 0;
    var rc: c_int = IROH_ERR_IO;
    const start_ns = std.Io.Clock.now(.awake, pair.io).nanoseconds;
    const finished = ffiReadBounded(raw_recv, &rbuf, &len, &rc, pair.server_ep);
    const elapsed_ms = @divTrunc(std.Io.Clock.now(.awake, pair.io).nanoseconds - start_ns, std.time.ns_per_ms);
    std.debug.print("ffi-read a engine={s} finished={} rc={d} len={d} elapsed_ms={d}\n", .{
        @tagName(zig_iroh.transport_factory.productEngine()), finished, rc, len, elapsed_ms,
    });
    try std.testing.expect(finished);
    try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
    try std.testing.expectEqual(@as(usize, 5), len);
    try std.testing.expectEqualStrings("hello", rbuf[0..len]);

    // Still open and not the end: the next bytes come back on the next call.
    var w2buf: [16]u8 = undefined;
    var w2 = send.writer(w2buf[0..]);
    try w2.writer().writeAll("xy");
    try w2.flush();
    try pair.pumpBoth();
    var len2: usize = 0;
    var rc2: c_int = IROH_ERR_IO;
    const fin2 = ffiReadBounded(raw_recv, &rbuf, &len2, &rc2, pair.server_ep);
    try std.testing.expect(fin2);
    try std.testing.expectEqual(@as(c_int, IROH_OK), rc2);
    try std.testing.expectEqual(@as(usize, 2), len2);
    try std.testing.expectEqualStrings("xy", rbuf[0..len2]);
}

test "stream-r3: ffi-read b1: 5 bytes then a peer reset, both before the read" {
    FfiRecvReadGate.reset();
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x4C, 0x4D);
    defer pair.deinit();

    const send = try pair.client_conn.openUni();
    var wbuf: [64]u8 = undefined;
    var w = send.writer(wbuf[0..]);
    try w.writer().writeAll("hello");
    try w.flush();
    const recv = try pair.server_conn.acceptUni();
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw_recv));
    defer iroh_recv_stream_reap(raw_recv);
    try pair.pumpBoth();

    // Deliver the reset too before any read: both are there.
    send.resetWithCode(0x2A);
    try pair.pumpBoth();
    var settle: usize = 0;
    while (settle < 20) : (settle += 1) {
        io.sleep(.fromMilliseconds(2), .awake) catch {};
        try pair.pumpBoth();
    }

    var rbuf: [4096]u8 = @splat(0xEE);
    var len: usize = 99;
    var rc: c_int = IROH_ERR_IO;
    const finished = ffiReadBounded(raw_recv, &rbuf, &len, &rc, pair.server_ep);
    std.debug.print("ffi-read b1 engine={s} finished={} rc={d} len={d}\n", .{
        @tagName(zig_iroh.transport_factory.productEngine()), finished, rc, len,
    });
    try std.testing.expect(finished);
    if (rc == IROH_OK) {
        // Bytes first: exactly the 5 sent, then the reset answers the next call.
        try std.testing.expectEqual(@as(usize, 5), len);
        try std.testing.expectEqualStrings("hello", rbuf[0..len]);
        var len2: usize = 0;
        var rc2: c_int = IROH_OK;
        const fin2 = ffiReadBounded(raw_recv, &rbuf, &len2, &rc2, pair.server_ep);
        try std.testing.expect(fin2);
        try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc2);
    } else {
        // Reset first: a reset may drop bytes that were not read yet; the
        // answer is the error, never a false 0-byte clean end.
        // Nothing was copied, and `out_len` was left alone.
        try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc);
        try std.testing.expectEqual(@as(usize, 99), len);
        try std.testing.expect(std.mem.allEqual(u8, &rbuf, 0xEE));
    }
}

test "stream-r3: ffi-read b2: 5 bytes delivered, then the reset is the next call" {
    FfiRecvReadGate.reset();
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x4E, 0x4F);
    defer pair.deinit();

    const send = try pair.client_conn.openUni();
    var wbuf: [64]u8 = undefined;
    var w = send.writer(wbuf[0..]);
    try w.writer().writeAll("hello");
    try w.flush();
    const recv = try pair.server_conn.acceptUni();
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw_recv));
    defer iroh_recv_stream_reap(raw_recv);
    try pair.pumpBoth();

    var rbuf: [4096]u8 = undefined;
    var len: usize = 0;
    var rc: c_int = IROH_ERR_IO;
    const finished = ffiReadBounded(raw_recv, &rbuf, &len, &rc, pair.server_ep);
    try std.testing.expect(finished);
    try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
    try std.testing.expectEqual(@as(usize, 5), len);
    try std.testing.expectEqualStrings("hello", rbuf[0..len]);

    const code: u64 = 0x2A;
    send.resetWithCode(code);
    try pair.pumpBoth();
    var settle: usize = 0;
    while (settle < 20) : (settle += 1) {
        io.sleep(.fromMilliseconds(2), .awake) catch {};
        try pair.pumpBoth();
    }

    var len2: usize = 0;
    var rc2: c_int = IROH_OK;
    const fin2 = ffiReadBounded(raw_recv, &rbuf, &len2, &rc2, pair.server_ep);
    try std.testing.expect(fin2);
    try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc2);
    // The read's reset observation consumed and cached the code; it is still
    // had from the stream the box holds.
    try std.testing.expectEqual(@as(?u64, code), recv.resetCode());
}

test "stream-r3: ffi-read c: 5 bytes and the end: 5, then 0, then 0" {
    FfiRecvReadGate.reset();
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x50, 0x51);
    defer pair.deinit();

    const send = try pair.client_conn.openUni();
    var wbuf: [64]u8 = undefined;
    var w = send.writer(wbuf[0..]);
    try w.writer().writeAll("hello");
    try send.finish(&w);
    const recv = try pair.server_conn.acceptUni();
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw_recv));
    defer iroh_recv_stream_reap(raw_recv);
    try pair.pumpBoth();

    var rbuf: [4096]u8 = undefined;
    var len: usize = 0;
    var rc: c_int = IROH_ERR_IO;
    var finished = ffiReadBounded(raw_recv, &rbuf, &len, &rc, pair.server_ep);
    try std.testing.expect(finished);
    try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
    try std.testing.expectEqual(@as(usize, 5), len);
    try std.testing.expectEqualStrings("hello", rbuf[0..len]);

    len = 99;
    rc = IROH_ERR_IO;
    finished = ffiReadBounded(raw_recv, &rbuf, &len, &rc, pair.server_ep);
    try std.testing.expect(finished);
    try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
    try std.testing.expectEqual(@as(usize, 0), len);

    len = 99;
    rc = IROH_ERR_IO;
    finished = ffiReadBounded(raw_recv, &rbuf, &len, &rc, pair.server_ep);
    try std.testing.expect(finished);
    try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
    try std.testing.expectEqual(@as(usize, 0), len);
}

test "stream-r3: ffi-read d: small steps, then a large room, in order and once" {
    FfiRecvReadGate.reset();
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x52, 0x53);
    defer pair.deinit();

    const send = try pair.client_conn.openUni();
    var wbuf: [64]u8 = undefined;
    var w = send.writer(wbuf[0..]);
    try w.writer().writeAll("0123456789");
    try w.flush();
    const recv = try pair.server_conn.acceptUni();
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw_recv));
    defer iroh_recv_stream_reap(raw_recv);
    try pair.pumpBoth();

    var rbuf: [4096]u8 = undefined;
    var got: usize = 0;
    var step: usize = 0;
    while (step < 3) : (step += 1) {
        try ffiReadExactC(raw_recv, rbuf[0..3], pair.server_ep);
        try std.testing.expectEqualSlices(u8, "0123456789"[got .. got + 3], rbuf[0..3]);
        got += 3;
    }
    var len: usize = 0;
    var rc: c_int = IROH_ERR_IO;
    const finished = ffiReadBounded(raw_recv, &rbuf, &len, &rc, pair.server_ep);
    try std.testing.expect(finished);
    try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
    try std.testing.expectEqual(@as(usize, 1), len);
    try std.testing.expectEqualStrings("9", rbuf[0..len]);
}

test "stream-r3: ffi-read e: 1 MiB through 4096-byte reads" {
    FfiRecvReadGate.reset();
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x54, 0x55);
    defer pair.deinit();
    const total: usize = 1 << 20;
    const payload = try std.testing.allocator.alloc(u8, total);
    defer std.testing.allocator.free(payload);
    var prng = std.Random.DefaultPrng.init(0x5455);
    prng.random().bytes(payload);

    const send = try pair.client_conn.openUni();
    var raw_send: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxSend(pair.client_ffi, send, &raw_send));
    defer iroh_send_stream_reap(raw_send);

    // The writer keeps the client endpoint pumped until the reader is done so
    // ACK-driven window updates flow on the inline-pump noq pair.
    const SendRun = struct {
        raw_send: ?*anyopaque,
        payload: []const u8,
        client_ep: *Endpoint,
        stop: *std.atomic.Value(bool),
        rc_write: c_int = -99,
        rc_finish: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.rc_write = iroh_send_stream_write_all(self.raw_send, self.payload.ptr, self.payload.len);
            self.rc_finish = iroh_send_stream_finish(self.raw_send);
            while (!self.stop.load(.acquire)) {
                if (comptime zig_iroh.transport_factory.productEngine() == .noq) {
                    self.client_ep.inner.noqPtr().pumpForTest() catch {};
                } else {
                    zig_iroh.transport_factory.fr3PumpForTest(self.client_ep.inner, self.client_ep.inner);
                }
                std.Io.sleep(std.testing.io, .fromMilliseconds(1), .awake) catch {};
            }
            self.done.store(true, .release);
        }
    };
    var stop = std.atomic.Value(bool).init(false);
    var sender: SendRun = .{ .raw_send = raw_send, .payload = payload, .client_ep = pair.client_ep, .stop = &stop };
    const sender_thread = try std.Thread.spawn(.{}, SendRun.run, .{&sender});
    var sender_joined = false;
    defer if (!sender_joined) {
        // An early return: the sender uses the payload, its box and the endpoint.
        stop.store(true, .release);
        pair.client_ep.close();
        sender_thread.join();
    };

    const recv = try pair.server_conn.acceptUni();
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxRecv(pair.server_ffi, recv, &raw_recv));
    defer iroh_recv_stream_reap(raw_recv);

    var rbuf: [4096]u8 = undefined;
    var got: usize = 0;
    var calls: usize = 0;
    var read_failed = false;
    while (got < total) {
        var n: usize = 0;
        var rc: c_int = IROH_ERR_IO;
        const finished = ffiReadBounded(raw_recv, &rbuf, &n, &rc, pair.server_ep);
        calls += 1;
        if (!finished or rc != IROH_OK or n == 0 or n > total - got) {
            read_failed = true;
            break;
        }
        try std.testing.expectEqualSlices(u8, payload[got .. got + n], rbuf[0..n]);
        got += n;
    }
    var eof_len: usize = 0;
    var eof_rc: c_int = IROH_ERR_IO;
    var eof_finished = false;
    if (!read_failed) {
        eof_finished = ffiReadBounded(raw_recv, &rbuf, &eof_len, &eof_rc, pair.server_ep);
        calls += 1;
    }

    stop.store(true, .release);
    var waited: usize = 0;
    while (!sender.done.load(.acquire) and waited < 10_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const sender_done = sender.done.load(.acquire);
    if (!sender_done) pair.client_ep.close();
    sender_thread.join();
    sender_joined = true;
    std.debug.print(
        "ffi-read e engine={s} bytes={d} calls={d} read_failed={} eof_finished={} eof_rc={d} eof_len={d} sender_done={} rc_write={d} rc_finish={d}\n",
        .{
            @tagName(zig_iroh.transport_factory.productEngine()), got, calls, read_failed,
            eof_finished, eof_rc, eof_len, sender_done, sender.rc_write, sender.rc_finish,
        },
    );
    try std.testing.expect(!read_failed);
    try std.testing.expectEqual(total, got);
    try std.testing.expect(eof_finished);
    try std.testing.expectEqual(@as(c_int, IROH_OK), eof_rc);
    try std.testing.expectEqual(@as(usize, 0), eof_len);
    try std.testing.expect(sender_done);
    try std.testing.expectEqual(@as(c_int, IROH_OK), sender.rc_write);
    try std.testing.expectEqual(@as(c_int, IROH_OK), sender.rc_finish);
    try std.testing.expect(calls <= 4 * ((total + 4095) / 4096) + 16);
}

// ── FR3 slice 2 tests: FFI box-owned close copy + intrusive terminal push ───

fn ffiFr3PumpPair(pair: *FfiTestPair) void {
    transport_factory.fr3PumpForTest(pair.client_ep.inner, pair.server_ep.inner);
}

fn ffiFr3WaitClosedBox(
    pair: *FfiTestPair,
    raw: ?*anyopaque,
    closed: *c_int,
    code: *u64,
    reason_buf: []u8,
    reason_len: *usize,
) !void {
    var tries: usize = 0;
    while (tries < 2000) : (tries += 1) {
        closed.* = 0;
        code.* = 0;
        reason_len.* = 0;
        try pollClosedForTest(raw, closed, code, reason_buf, reason_len);
        if (closed.* == 1) return;
        ffiFr3PumpPair(pair);
        std.Io.sleep(pair.io, .fromMilliseconds(1), .awake) catch {};
    }
    return error.ClosedTimeout;
}

test "stream-r3: FR3 B1 FFI close readback survives wrapper reuse and reap" {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x81, 0x82);
    defer pair.deinit();
    const box_alloc0 = fr3_box_alloc_count.load(.acquire);
    const box_free0 = fr3_box_free_count.load(.acquire);
    const rec_alloc0 = fr3_record_alloc_count.load(.acquire);
    const rec_free0 = fr3_record_free_count.load(.acquire);

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    // A live box is linked into the wrapper slot's intrusive list.
    try std.testing.expectEqual(@as(usize, 1), transport_factory.fr3FfiLinkedBoxCount(pair.client_conn.inner));

    // Peer closes A with code 77 and a large distinct reason. Wait for the
    // terminal capture and reclaim A WITHOUT polling the box first: the
    // terminal push must have populated the box copy.
    var big_reason: [2048]u8 = undefined;
    @memset(big_reason[0..], 'R');
    pair.server_conn.close(77, big_reason[0..]);
    var cap_wait: usize = 0;
    while (cap_wait < 4000 and !pair.client_ep.inner.connectionIsClosed(pair.client_conn.inner)) : (cap_wait += 1) {
        ffiFr3PumpPair(&pair);
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(pair.client_ep.inner.connectionIsClosed(pair.client_conn.inner));

    // Exact authenticated received reason (from the engine's authenticated
    // close frame before reclaim; the client-side received length).
    var expected: [2048]u8 = undefined;
    var expected_len: usize = 0;
    var expected_code: u64 = 0;
    if (comptime transport_factory.productEngine() == .noq) {
        const impl = pair.client_conn.inner.impl;
        const drv = impl.entry.?.driver;
        const cc = drv.peerCloseFrameForTest() orelse return error.NoPeerCloseFrame;
        expected_code = cc.error_code;
        expected_len = @min(cc.reason.len, expected.len);
        @memcpy(expected[0..expected_len], cc.reason[0..expected_len]);
    } else {
        // pico (G2 engine): the received close record is read through the
        // engine-neutral box terminal copy below; assert the sent prefix.
        expected_code = 77;
        expected_len = big_reason.len;
        @memcpy(expected[0..], big_reason[0..]);
    }
    try std.testing.expectEqual(@as(u64, 77), expected_code);
    try std.testing.expect(expected_len > 0);

    pair.client_conn.closeDefault();
    pair.server_conn.closeDefault();
    ffiFr3PumpPair(&pair);
    io.sleep(.fromMilliseconds(1), .awake) catch {};
    try std.testing.expect(transport_factory.fr3ReleasedWrapper(pair.client_conn.inner));

    // Establish B in the same fixed slot and prove reuse.
    const b = try connectSecondForTest(&pair, 0x81);
    defer {
        b.client.closeDefault();
        b.server.closeDefault();
    }
    try std.testing.expect(transport_factory.fr3ProveSlotReuse(pair.client_conn.inner, b.client.inner));
    const b_generation = b.client.inner.generation;

    // FIRST poll of A after reuse: only the box-owned copy can answer; a
    // lazy engine read would see B's cleared/stale slot.
    var closed: c_int = 0;
    var code: u64 = 0;
    var reason_buf: [4096]u8 = [_]u8{0} ** 4096;
    var reason_len: usize = 0;
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(expected_code, code);
    if (comptime transport_factory.productEngine() == .noq) {
        try std.testing.expectEqual(expected_len, reason_len);
        try std.testing.expectEqualSlices(u8, expected[0..expected_len], reason_buf[0..reason_len]);
    } else {
        try std.testing.expect(reason_len > 0 and reason_len <= big_reason.len);
        try std.testing.expectEqualSlices(u8, big_reason[0..reason_len], reason_buf[0..reason_len]);
    }
    const received_len = reason_len;
    var saved_reason: [2048]u8 = undefined;
    @memcpy(saved_reason[0..received_len], reason_buf[0..received_len]);

    // Short buffer via direct iroh_connection_poll_closed: needed/code set,
    // cache is not corrupted.
    var short_buf: [16]u8 = undefined;
    var c2: c_int = 0;
    var code2: u64 = 0;
    var len2: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_BUFFER_TOO_SMALL), iroh_connection_poll_closed(raw_a, &c2, &code2, &short_buf, short_buf.len, &len2));
    try std.testing.expectEqual(@as(c_int, 1), c2);
    try std.testing.expectEqual(expected_code, code2);
    try std.testing.expectEqual(received_len, len2);

    // Zero-capacity buffer uses the direct call and the same needed/code
    // contract (pollClosedForTest asserts IROH_OK and cannot express it).
    var c3: c_int = 0;
    var code3: u64 = 0;
    var len3: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_BUFFER_TOO_SMALL), iroh_connection_poll_closed(raw_a, &c3, &code3, null, 0, &len3));
    try std.testing.expectEqual(@as(c_int, 1), c3);
    try std.testing.expectEqual(expected_code, code3);
    try std.testing.expectEqual(received_len, len3);

    // Cache intact after the short/zero attempts.
    closed = 0;
    code = 0;
    reason_len = 0;
    @memset(reason_buf[0..], 0);
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(expected_code, code);
    try std.testing.expectEqual(received_len, reason_len);
    try std.testing.expectEqualSlices(u8, saved_reason[0..received_len], reason_buf[0..reason_len]);

    // Never B's state: B is untouched and usable.
    try std.testing.expectEqual(b_generation, b.client.inner.generation);
    _ = try b.client.openBi();

    // Reap A: its record left the wrapper list on terminal capture.
    try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3FfiLinkedBoxCount(b.client.inner));
    try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3FfiLinkedBoxCount(pair.client_conn.inner));
    iroh_connection_reap(raw_a);
    raw_a = null;
    try std.testing.expectEqual(box_alloc0 + 1, fr3_box_alloc_count.load(.acquire));
    try std.testing.expectEqual(box_free0 + 1, fr3_box_free_count.load(.acquire));
    try std.testing.expectEqual(rec_alloc0 + 1, fr3_record_alloc_count.load(.acquire));
    try std.testing.expectEqual(rec_free0 + 1, fr3_record_free_count.load(.acquire));

    // Local-close repeat: code 0 / empty reason.
    var raw_l: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, b.client, &raw_l));
    b.client.closeDefault();
    var lc: c_int = 0;
    var lcode: u64 = 99;
    var llen: usize = 99;
    @memset(reason_buf[0..], 0);
    try ffiFr3WaitClosedBox(&pair, raw_l, &lc, &lcode, &reason_buf, &llen);
    try std.testing.expectEqual(@as(c_int, 1), lc);
    try std.testing.expectEqual(@as(u64, 0), lcode);
    try std.testing.expectEqual(@as(usize, 0), llen);
    iroh_connection_reap(raw_l);
    raw_l = null;
}

test "stream-r3: FR3 B1 unreaped FFI handles do not pin slots or refuse connections" {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x83, 0x84);
    defer pair.deinit();
    const box_alloc0 = fr3_box_alloc_count.load(.acquire);
    const box_free0 = fr3_box_free_count.load(.acquire);
    const rec_alloc0 = fr3_record_alloc_count.load(.acquire);
    const rec_free0 = fr3_record_free_count.load(.acquire);

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    pair.server_conn.close(66, "f2-reason");
    var closed: c_int = 0;
    var code: u64 = 0;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 0;
    try ffiFr3WaitClosedBox(&pair, raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 66), code);
    const saved_len = reason_len;
    var saved_reason: [64]u8 = undefined;
    @memcpy(saved_reason[0..saved_len], reason_buf[0..saved_len]);
    pair.client_conn.closeDefault();
    pair.server_conn.closeDefault();
    ffiFr3PumpPair(&pair);
    try std.testing.expect(transport_factory.fr3ReleasedWrapper(pair.client_conn.inner));
    // raw_a is deliberately left UNREAPED for the whole churn.

    var i: usize = 0;
    while (i < 140) : (i += 1) {
        const b = try connectSecondForTest(&pair, 0x83);
        // Active records track only the live connection, never historical A.
        try std.testing.expectEqual(@as(usize, 1), transport_factory.fr3ActiveRecordCount(pair.client_ep.inner));
        b.client.closeDefault();
        b.server.closeDefault();
        ffiFr3PumpPair(&pair);
        try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3ActiveRecordCount(pair.client_ep.inner));
    }

    // A's readback is still exact after churn beyond 128 handoffs.
    closed = 0;
    code = 0;
    reason_len = 0;
    @memset(reason_buf[0..], 0);
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 66), code);
    try std.testing.expectEqual(saved_len, reason_len);
    try std.testing.expectEqualSlices(u8, saved_reason[0..saved_len], reason_buf[0..saved_len]);

    // Reap frees the box and record bytes.
    iroh_connection_reap(raw_a);
    raw_a = null;
    try std.testing.expectEqual(box_alloc0 + 1, fr3_box_alloc_count.load(.acquire));
    try std.testing.expectEqual(box_free0 + 1, fr3_box_free_count.load(.acquire));
    try std.testing.expectEqual(rec_alloc0 + 1, fr3_record_alloc_count.load(.acquire));
    try std.testing.expectEqual(rec_free0 + 1, fr3_record_free_count.load(.acquire));
}

test "stream-r3: FR3 B1 FFI late boxing and stale boxing are defined" {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x85, 0x86);
    defer pair.deinit();

    // Terminal capture + reclaim A WITHOUT boxing it first.
    pair.server_conn.close(55, "late-terminal");
    var cap_wait: usize = 0;
    while (cap_wait < 4000 and !pair.client_ep.inner.connectionIsClosed(pair.client_conn.inner)) : (cap_wait += 1) {
        ffiFr3PumpPair(&pair);
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(pair.client_ep.inner.connectionIsClosed(pair.client_conn.inner));
    pair.client_conn.closeDefault();
    pair.server_conn.closeDefault();
    ffiFr3PumpPair(&pair);
    io.sleep(.fromMilliseconds(1), .awake) catch {};
    try std.testing.expect(transport_factory.fr3ReleasedWrapper(pair.client_conn.inner));

    // Decoy driver sentinel: the freed slot's driver points at a decoy whose
    // peer close holds 0xBEEF; the late box must read the retained slot.
    var decoy_installed = false;
    if (comptime transport_factory.productEngine() == .noq) {
        const noq_ep = pair.client_ep.inner.noqPtr();
        const slot_index: usize = pair.client_conn.inner.slot_index;
        const entry = &noq_ep.conns[slot_index];
        const DriverPtr = @TypeOf(entry.driver);
        const Driver = @typeInfo(DriverPtr).pointer.child;
        const decoy = try std.testing.allocator.create(Driver);
        decoy.* = undefined;
        decoy.peer_close_frame = .{ .error_code = 0xBEEF, .frame_type = 0, .reason = "", .is_app = false };
        entry.driver = decoy;
        decoy_installed = true;
    }
    defer if (comptime transport_factory.productEngine() == .noq) {
        if (decoy_installed) {
            const noq_ep = pair.client_ep.inner.noqPtr();
            const entry = &noq_ep.conns[pair.client_conn.inner.slot_index];
            const DriverPtr = @TypeOf(entry.driver);
            const Driver = @typeInfo(DriverPtr).pointer.child;
            const ptr: *Driver = @ptrCast(entry.driver);
            entry.driver = undefined;
            std.testing.allocator.destroy(ptr);
        }
    };

    // (a) Late boxing: same-generation terminal handle boxes from the intact
    // slot record, without a driver.
    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    try std.testing.expect(raw_a != null);
    var closed: c_int = 0;
    var code: u64 = 0;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 0;
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 55), code);
    try std.testing.expectEqualStrings("late-terminal", reason_buf[0..reason_len]);
    // Late terminal box is unlinked (copy made at acquire).
    try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3FfiLinkedBoxCount(pair.client_conn.inner));
    iroh_connection_reap(raw_a);
    raw_a = null;
    if (comptime transport_factory.productEngine() == .noq) {
        if (decoy_installed) {
            const noq_ep = pair.client_ep.inner.noqPtr();
            const entry = &noq_ep.conns[pair.client_conn.inner.slot_index];
            const DriverPtr = @TypeOf(entry.driver);
            const Driver = @typeInfo(DriverPtr).pointer.child;
            const ptr: *Driver = @ptrCast(entry.driver);
            entry.driver = undefined;
            std.testing.allocator.destroy(ptr);
            decoy_installed = false;
        }
    }

    // (b) Reuse the slot as B, then box stale A: IROH_ERR_IO, ConnectionLost.
    const b = try connectSecondForTest(&pair, 0x85);
    defer {
        b.client.closeDefault();
        b.server.closeDefault();
    }
    try std.testing.expect(transport_factory.fr3ProveSlotReuse(pair.client_conn.inner, b.client.inner));
    const b_generation = b.client.inner.generation;
    var raw_stale: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), boxConnection(pair.client_ffi, pair.client_conn, &raw_stale));
    try std.testing.expect(raw_stale == null);
    try std.testing.expect(std.mem.indexOf(u8, std.mem.span(iroh_ffi_last_error()), "ConnectionLost") != null);
    try std.testing.expectEqual(b_generation, b.client.inner.generation);
    try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3FfiLinkedBoxCount(b.client.inner));
    _ = try b.client.openBi();

    // (c) Zero-generation handle: stale as well, no handle emitted.
    var zero_conn = b.client;
    zero_conn.inner.generation = 0;
    zero_conn.inner.slot_index = 0;
    var raw_zero: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), boxConnection(pair.client_ffi, zero_conn, &raw_zero));
    try std.testing.expect(raw_zero == null);
    try std.testing.expect(std.mem.indexOf(u8, std.mem.span(iroh_ffi_last_error()), "ConnectionLost") != null);
    try std.testing.expectEqual(b_generation, b.client.inner.generation);
    try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3FfiLinkedBoxCount(b.client.inner));
}

test "stream-r3: FR3 B1 FFI reap during close worker and endpoint shutdown" {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x87, 0x88);
    defer pair.deinit();
    const box_alloc0 = fr3_box_alloc_count.load(.acquire);
    const box_free0 = fr3_box_free_count.load(.acquire);
    const rec_alloc0 = fr3_record_alloc_count.load(.acquire);
    const rec_free0 = fr3_record_free_count.load(.acquire);

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    try std.testing.expectEqual(@as(usize, 1), transport_factory.fr3FfiLinkedBoxCount(pair.client_conn.inner));

    var gate: Fr3PreCloseGate = .{};
    fr3_pre_close_gate = &gate;
    const CloseThreadCtx = struct {
        raw: ?*anyopaque,
        rc: c_int = -99,
        fn run(self: *@This()) void {
            self.rc = iroh_connection_close(self.raw, 0, null, 0);
        }
    };
    var cctx: CloseThreadCtx = .{ .raw = raw_a };
    const close_thread = try std.Thread.spawn(.{}, CloseThreadCtx.run, .{&cctx});
    var close_joined = false;
    defer if (!close_joined) {
        gate.release.store(true, .release);
        close_thread.join();
        fr3_pre_close_gate = null;
    };

    var waited: usize = 0;
    while (!gate.entered.load(.acquire) and waited < 100_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(gate.entered.load(.acquire));

    // Second thread (here: the test thread) polls and reaps the box while the
    // close worker is parked BEFORE conn.close, outside the engine lock.
    var closed: c_int = -1;
    var code: u64 = 0;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 0;
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 0), closed); // still open
    iroh_connection_reap(raw_a);
    raw_a = null;
    // R1 deferral: the parked close worker still holds the box count, so the
    // finalizer (and its engine unlink) runs on the worker's leave, after the
    // gate release — not synchronously inside this reap.
    try std.testing.expectEqual(@as(usize, 1), transport_factory.fr3FfiLinkedBoxCount(pair.client_conn.inner));

    gate.release.store(true, .release);
    close_thread.join();
    close_joined = true;
    fr3_pre_close_gate = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), cctx.rc);
    // The worker's close ran after the reap: the terminal capture found no
    // linked box to push to; no crash, wrapper released.
    try std.testing.expect(transport_factory.fr3ReleasedWrapper(pair.client_conn.inner));
    try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3FfiLinkedBoxCount(pair.client_conn.inner));

    // Null reap is a no-op.
    iroh_connection_reap(null);
    try std.testing.expectEqual(box_alloc0 + 1, fr3_box_alloc_count.load(.acquire));
    try std.testing.expectEqual(box_free0 + 1, fr3_box_free_count.load(.acquire));
    try std.testing.expectEqual(rec_alloc0 + 1, fr3_record_alloc_count.load(.acquire));
    try std.testing.expectEqual(rec_free0 + 1, fr3_record_free_count.load(.acquire));

    // Endpoint storage/finalize happens only after the final child reap.
    const fin0 = fr3_test_endpoint_finalize_count.load(.acquire);
    const fake_ep_shared = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x89} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    const fake_ffi = try std.heap.c_allocator.create(FfiEndpoint);
    fake_ffi.* = .{ .lifetime = undefined, .ep = fake_ep_shared };
    initLifetime(&fake_ffi.lifetime, .endpoint, finalizeEndpointBox, null);
    var raw_child: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(fake_ffi, pair.client_conn, &raw_child));
    iroh_endpoint_close(@ptrCast(fake_ffi));
    try std.testing.expectEqual(fin0, fr3_test_endpoint_finalize_count.load(.acquire));
    iroh_connection_reap(raw_child);
    raw_child = null;
    try std.testing.expectEqual(fin0 + 1, fr3_test_endpoint_finalize_count.load(.acquire));
}

fn ffiFr3ConnectAlpn(
    allocator: std.mem.Allocator,
    client_ep: *Endpoint,
    server_ep: *Endpoint,
    server_pub: NodeId,
    alpn: []const u8,
) !struct { client: EndpointConnection, server: EndpointConnection } {
    var slot: FfiAcceptSlot = .{};
    const accept_thread = try std.Thread.spawn(.{}, ffiAcceptThread, .{ server_ep, &slot });
    var addr = try EndpointAddr.fromParts(allocator, server_pub, &.{.{ .ip = server_ep.localAddress() }});
    defer addr.deinit(allocator);
    const client = client_ep.connectWithOpts(addr, alpn, .{}) catch |err| {
        accept_thread.join();
        return err;
    };
    accept_thread.join();
    if (slot.err) |err| {
        client.closeDefault();
        return err;
    }
    const server = slot.conn orelse {
        client.closeDefault();
        return error.NoServerConnection;
    };
    return .{ .client = client, .server = server };
}

test "stream-r3: FR3 B1 FFI ALPN and IO remain own handle data after reuse" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    const client_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x91} ** 32);
    const server_a_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x92} ** 32);
    const server_b_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x93} ** 32);
    const client_ep = try Endpoint.init(allocator, io, .{
        .secret_key = client_key,
        .alpns = &.{ "fr3-alpn-a", "fr3-alpn-b" },
        .relay_mode = .disabled,
        .background_pump = false,
    });
    defer client_ep.deinit();
    const server_a = try Endpoint.init(allocator, io, .{
        .secret_key = server_a_key,
        .alpns = &.{"fr3-alpn-a"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    defer server_a.deinit();
    const server_b = try Endpoint.init(allocator, io, .{
        .secret_key = server_b_key,
        .alpns = &.{"fr3-alpn-b"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    defer server_b.deinit();
    const client_ffi_holder = try c_allocator_forTestPair(client_ep);
    defer c_allocator_destroyFfiEndpoint(client_ffi_holder);
    const client_ffi = client_ffi_holder;

    var conn_a = try ffiFr3ConnectAlpn(allocator, client_ep, server_a, server_a_key.public(), "fr3-alpn-a");
    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(client_ffi, conn_a.client, &raw_a));
    const a_box: *FfiConnection = @ptrCast(@alignCast(raw_a.?));
    const a_record = a_box.close_read.?;
    try std.testing.expectEqualStrings("fr3-alpn-a", a_record.alpn_storage[0..a_record.alpn_len]);
    try std.testing.expect(a_record.io.userdata == client_ep.io_inst.userdata);
    try std.testing.expect(a_record.io.vtable == client_ep.io_inst.vtable);

    var alpn_buf: [32]u8 = undefined;
    var alpn_len: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_alpn(raw_a, &alpn_buf, alpn_buf.len, &alpn_len));
    try std.testing.expectEqualStrings("fr3-alpn-a", alpn_buf[0..alpn_len]);
    // Short buffer behavior unchanged.
    var tiny: [4]u8 = undefined;
    var tiny_len: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_BUFFER_TOO_SMALL), iroh_connection_alpn(raw_a, &tiny, tiny.len, &tiny_len));

    // Reclaim A and reuse the slot for B with a different ALPN.
    conn_a.client.closeDefault();
    conn_a.server.closeDefault();
    transport_factory.fr3PumpForTest(client_ep.inner, server_a.inner);
    io.sleep(.fromMilliseconds(1), .awake) catch {};
    try std.testing.expect(transport_factory.fr3ReleasedWrapper(conn_a.client.inner));
    var conn_b = try ffiFr3ConnectAlpn(allocator, client_ep, server_b, server_b_key.public(), "fr3-alpn-b");
    defer {
        conn_b.client.closeDefault();
        conn_b.server.closeDefault();
    }
    try std.testing.expect(transport_factory.fr3ProveSlotReuse(conn_a.client.inner, conn_b.client.inner));

    // A's boxing-time ALPN and IO remain its own; B's ALPN fills B's box.
    var b_raw: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(client_ffi, conn_b.client, &b_raw));
    defer iroh_connection_reap(b_raw);
    const b_box: *FfiConnection = @ptrCast(@alignCast(b_raw.?));
    const b_record = b_box.close_read.?;
    try std.testing.expectEqualStrings("fr3-alpn-b", b_record.alpn_storage[0..b_record.alpn_len]);
    alpn_len = 0;
    @memset(alpn_buf[0..], 0);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_alpn(raw_a, &alpn_buf, alpn_buf.len, &alpn_len));
    try std.testing.expectEqualStrings("fr3-alpn-a", alpn_buf[0..alpn_len]);
    try std.testing.expect(a_record.io.userdata == client_ep.io_inst.userdata);
    try std.testing.expect(a_record.io.vtable == client_ep.io_inst.vtable);
    iroh_connection_reap(raw_a);
    raw_a = null;
}

test "stream-r3: FR3 B1 pico FFI close copy survives active-record cleanup" {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x95, 0x96);
    defer pair.deinit();
    const box_alloc0 = fr3_box_alloc_count.load(.acquire);
    const box_free0 = fr3_box_free_count.load(.acquire);
    const rec_alloc0 = fr3_record_alloc_count.load(.acquire);
    const rec_free0 = fr3_record_free_count.load(.acquire);

    var raw_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(pair.client_ffi, pair.client_conn, &raw_a));
    try std.testing.expectEqual(@as(usize, 1), transport_factory.fr3FfiLinkedBoxCount(pair.client_conn.inner));

    pair.server_conn.close(99, "f6-close-reason");
    var cap_wait: usize = 0;
    while (cap_wait < 4000 and !pair.client_ep.inner.connectionIsClosed(pair.client_conn.inner)) : (cap_wait += 1) {
        ffiFr3PumpPair(&pair);
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(pair.client_ep.inner.connectionIsClosed(pair.client_conn.inner));

    var expected: [2048]u8 = undefined;
    var expected_len: usize = 0;
    if (comptime transport_factory.productEngine() == .noq) {
        const impl = pair.client_conn.inner.impl;
        const drv = impl.entry.?.driver;
        const cc = drv.peerCloseFrameForTest() orelse return error.NoPeerCloseFrame;
        expected_len = @min(cc.reason.len, expected.len);
        @memcpy(expected[0..expected_len], cc.reason[0..expected_len]);
    } else {
        expected_len = "f6-close-reason".len;
        @memcpy(expected[0..expected_len], "f6-close-reason");
    }
    try std.testing.expect(expected_len > 0);

    // Release A and bounded-wait for the inactive/released record.
    pair.client_conn.closeDefault();
    pair.server_conn.closeDefault();
    ffiFr3PumpPair(&pair);
    var tries: usize = 0;
    while (tries < 2000 and !transport_factory.fr3ReleasedWrapper(pair.client_conn.inner)) : (tries += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
        ffiFr3PumpPair(&pair);
    }
    try std.testing.expect(transport_factory.fr3ReleasedWrapper(pair.client_conn.inner));

    // Establish B (same slot); the FIRST poll of A after reuse must come from
    // the box copy pushed at terminal capture (no native cnx dereference).
    const b = try connectSecondForTest(&pair, 0x95);
    defer {
        b.client.closeDefault();
        b.server.closeDefault();
    }
    try std.testing.expect(transport_factory.fr3ProveSlotReuse(pair.client_conn.inner, b.client.inner));
    var closed: c_int = 0;
    var code: u64 = 0;
    var reason_buf: [64]u8 = [_]u8{0} ** 64;
    var reason_len: usize = 0;
    try pollClosedForTest(raw_a, &closed, &code, &reason_buf, &reason_len);
    try std.testing.expectEqual(@as(c_int, 1), closed);
    try std.testing.expectEqual(@as(u64, 99), code);
    if (comptime transport_factory.productEngine() == .noq) {
        try std.testing.expectEqual(expected_len, reason_len);
        try std.testing.expectEqualSlices(u8, expected[0..expected_len], reason_buf[0..reason_len]);
    } else {
        try std.testing.expectEqualStrings("f6-close-reason", reason_buf[0..reason_len]);
    }
    // B unaffected.
    try std.testing.expectEqual(@as(usize, 0), transport_factory.fr3FfiLinkedBoxCount(b.client.inner));
    _ = try b.client.openBi();

    iroh_connection_reap(raw_a);
    raw_a = null;
    try std.testing.expectEqual(box_alloc0 + 1, fr3_box_alloc_count.load(.acquire));
    try std.testing.expectEqual(box_free0 + 1, fr3_box_free_count.load(.acquire));
    try std.testing.expectEqual(rec_alloc0 + 1, fr3_record_alloc_count.load(.acquire));
    try std.testing.expectEqual(rec_free0 + 1, fr3_record_free_count.load(.acquire));
}

test "ffi blobs-buffer core: size-zero header for a nonempty hash is an integrity error" {
    const alloc = std.testing.allocator;
    const zero_header = [_]u8{0} ** 8;
    const conn = FakeFfiConn{ .wire = &zero_header };
    const hash = Hash.of("ffi-nonempty-content");

    var len: usize = 12345;
    const res = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.all(), null, 0, &len, "t");
    try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), res.code);

    // Positive control: the genuine empty hash with a size-zero header.
    const empty_hash = Hash.of("");
    var empty_len: usize = 999;
    const ok_empty = getBlobToBufferWith(FakeFfiConn, alloc, conn, empty_hash, range_spec.RangeSpec.all(), null, 0, &empty_len, "t");
    try std.testing.expectEqual(@as(c_int, IROH_OK), ok_empty.code);
    try std.testing.expectEqual(@as(usize, 0), empty_len);

    // Positive control: an empty range selection (no wire frame) for a
    // nonempty hash stays successful.
    const ok_sel = getBlobToBufferWith(FakeFfiConn, alloc, conn, hash, range_spec.RangeSpec.empty, null, 0, &len, "t");
    try std.testing.expectEqual(@as(c_int, IROH_OK), ok_sel.code);
}

const ffi_api = @This();

// L6 T1-4 / FR3 R10: both FFI endpoint constructors default to ACCEPTING any
// authenticated peer (like upstream); refusal is the explicit v2 opt-in
// (`refuse_unknown_peers = 1`) in a VERSIONED options struct so an old
// `iroh_endpoint_options_t` (v1) is never reinterpreted as the new layout.
// The behavioral leg proves a default-opts endpoint ACCEPTS an unknown peer
// and the server reads its id via `iroh_connection_remote_node_id`.
test "FFI endpoint constructors accept every authenticated peer by default" {
    const alpn_z: [:0]const u8 = "iroh-ffi-peer-policy/0";
    var alpn_list = [_]?[*:0]const u8{alpn_z.ptr};
    const opts = CEndpointOptions{
        .bind_ip_port = "127.0.0.1:0",
        .alpns = &alpn_list,
        .alpns_len = 1,
        .relay_url = null,
    };

    var raw_with_opts: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_create_with_opts(&opts, &raw_with_opts));
    defer if (raw_with_opts != null) iroh_endpoint_close(raw_with_opts);
    var raw_plain: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_create(&raw_plain));
    defer if (raw_plain != null) iroh_endpoint_close(raw_plain);

    // Behavioral leg (FR3 R10): with either older constructor an unknown
    // peer's handshake is ACCEPTED on every engine, and the server reads the
    // peer's id via `iroh_connection_remote_node_id`.
    const Server = struct { raw: ?*anyopaque, alpn: [*:0]const u8 };
    for ([_]Server{ .{ .raw = raw_with_opts, .alpn = alpn_z.ptr }, .{ .raw = raw_plain, .alpn = "iroh-interop-test" } }) |server| {
        var dial_alpns = [_]?[*:0]const u8{server.alpn};
        var id_buf: [64]u8 = undefined;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_node_id(server.raw, &id_buf, id_buf.len));
        var addr_buf: [64]u8 = undefined;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_local_addr(server.raw, &addr_buf, addr_buf.len));
        var raw_client: ?*anyopaque = null;
        var client_opts = opts;
        client_opts.alpns = &dial_alpns;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_create_with_opts(&client_opts, &raw_client));
        defer if (raw_client != null) iroh_endpoint_close(raw_client);
        var conn_raw: ?*anyopaque = null;
        const rc = iroh_endpoint_connect(
            raw_client,
            @ptrCast(&id_buf),
            @ptrCast(&addr_buf),
            &dial_alpns,
            1,
            &conn_raw,
        );
        try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
        try std.testing.expect(conn_raw != null);
        defer if (conn_raw) |c| iroh_connection_reap(c);
        // Server reads the peer id (bounded poll for the accept).
        var client_id_buf: [64]u8 = undefined;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_node_id(raw_client, &client_id_buf, client_id_buf.len));
        const io2 = std.testing.io;
        var accepted: ?*anyopaque = null;
        var waited2: usize = 0;
        while (accepted == null and waited2 < 10_000) : (waited2 += 1) {
            try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_poll_accept(server.raw, &accepted));
            if (accepted == null) io2.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        const server_conn = accepted orelse return error.TestExpectedAcceptedByDefault;
        defer iroh_connection_reap(server_conn);
        var remote_buf: [64]u8 = undefined;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_remote_node_id(server_conn, &remote_buf, remote_buf.len));
        try std.testing.expectEqualStrings(std.mem.span(@as([*:0]const u8, @ptrCast(&client_id_buf))), std.mem.span(@as([*:0]const u8, @ptrCast(&remote_buf))));
    }

    if (comptime !@hasField(Endpoint, "accept_unknown_peer")) {
        // Base tree: the constructed policy was not recorded at all.
        return error.TestExpectedExplicitPeerPolicy;
    }
    if (comptime @hasField(Endpoint, "accept_unknown_peer")) {
        const with_opts_handle: *FfiEndpoint = @ptrCast(@alignCast(raw_with_opts.?));
        const plain_handle: *FfiEndpoint = @ptrCast(@alignCast(raw_plain.?));
        try std.testing.expect(with_opts_handle.ep.accept_unknown_peer);
        try std.testing.expect(with_opts_handle.ep.expected_peer == null);
        try std.testing.expect(plain_handle.ep.accept_unknown_peer);

        // Versioned constructor (absent on the pre-fix tree): explicit opt-in.
        if (comptime @hasDecl(ffi_api, "iroh_endpoint_create_with_options_v2")) {
            const v2_opts = ffi_api.CEndpointOptionsV2{
                .struct_size = @sizeOf(ffi_api.CEndpointOptionsV2),
                .bind_ip_port = "127.0.0.1:0",
                .alpns = &alpn_list,
                .alpns_len = 1,
                .relay_url = null,
                .refuse_unknown_peers = 1,
            };
            var raw_v2: ?*anyopaque = null;
            try std.testing.expectEqual(@as(c_int, IROH_OK), ffi_api.iroh_endpoint_create_with_options_v2(&v2_opts, &raw_v2));
            defer if (raw_v2 != null) iroh_endpoint_close(raw_v2);
            const v2_handle: *FfiEndpoint = @ptrCast(@alignCast(raw_v2.?));
            try std.testing.expect(!v2_handle.ep.accept_unknown_peer);

            // A short/old struct size is refused (no silent reinterpretation).
            var bad_v2 = v2_opts;
            bad_v2.struct_size = @sizeOf(CEndpointOptions);
            var raw_bad: ?*anyopaque = null;
            try std.testing.expect(ffi_api.iroh_endpoint_create_with_options_v2(&bad_v2, &raw_bad) != IROH_OK);
            try std.testing.expect(raw_bad == null);
        }
    }
}

fn fr3BodyStartsWithEnter(source: []const u8, decl_index: usize) bool {
    const open = std.mem.findScalarPos(u8, source, decl_index, '{') orelse return false;
    var cursor = open + 1;
    while (cursor < source.len) {
        while (cursor < source.len and std.ascii.isWhitespace(source[cursor])) cursor += 1;
        if (std.mem.startsWith(u8, source[cursor..], "//")) {
            cursor = std.mem.findScalarPos(u8, source, cursor, '\n') orelse source.len;
            continue;
        }
        break;
    }
    return std.mem.startsWith(u8, source[cursor..], "const guard = enterHandle(");
}

test "FR3 R1 every exported handle call enters the lifetime helper" {
    const source = @embedFile("c_api.zig");
    const exceptions = [_][]const u8{
        // No input handle: constructors and process/thread-local reads.
        "iroh_ffi_version",
        "iroh_ffi_last_error",
        "iroh_endpoint_create",
        "iroh_endpoint_create_with_opts",
        "iroh_endpoint_create_with_options_v2",
        "iroh_endpoint_create_custom_relay_with_ca",
        "iroh_blob_store_create",
        "iroh_gossip_create",
        "iroh_gossip_create_with_alpn",
        // Reapers/closers ARE the lifetime entry: each validates the kind
        // and drops the owner reference through the one
        // closeLifetimeOwnerAndRelease helper (iroh_endpoint_close inlines
        // the same publication because it must also run facade close between
        // the publication and its release). Entering through enterHandle
        // would add a count the reap itself must then release first,
        // finalizing under the caller. The scan below also demands the
        // helper in every reaper body, so no reaper may reimplement the
        // drop (or release unconditionally on a second reap).
        "iroh_connection_reap",
        "iroh_send_stream_reap",
        "iroh_recv_stream_reap",
        "iroh_blob_store_reap",
        "iroh_endpoint_close",
        "iroh_gossip_topic_reap",
        "iroh_gossip_close",
    };
    var pos: usize = 0;
    var missing: ?[]const u8 = null;
    var export_count: usize = 0;
    // The needle is split so this test's own source does not match itself.
    const needle = "pub export fn " ++ "iroh_";
    while (std.mem.findPos(u8, source, pos, needle)) |decl| {
        const name_start = decl + "pub export fn ".len;
        const name_end = std.mem.findScalarPos(u8, source, name_start, '(') orelse return error.TestUnexpectedResult;
        const name = source[name_start..name_end];
        pos = name_end;
        var exempt = false;
        for (exceptions) |exception| {
            if (std.mem.eql(u8, name, exception)) {
                exempt = true;
                break;
            }
        }
        if (exempt) continue;
        export_count += 1;
        if (!fr3BodyStartsWithEnter(source, decl)) {
            missing = name;
            break;
        }
    }
    if (missing == null) {
        // The test-utils relay-setter is exported indirectly with @export, so
        // it does not appear in the pub-export scan above. It still takes an
        // endpoint handle and is not exempt.
        if (std.mem.find(u8, source, "pub fn iroh_endpoint_set_insecure_skip_relay_cert_verify")) |decl| {
            if (!fr3BodyStartsWithEnter(source, decl)) missing = "iroh_endpoint_set_insecure_skip_relay_cert_verify";
        }
    }
    if (missing) |name| {
        std.debug.print("FR3-R1-SCAN missing enterHandle in {s} after checking {d} non-constructor exports\n", .{ name, export_count });
        return error.TestExpectedLifetimeEntryHelper;
    }
    try std.testing.expect(export_count > 40);
    // Every reaper/closer must drop the owner reference through the one
    // helper (or, for iroh_endpoint_close, the same publication inline):
    // a body that releases unconditionally would free the box under a
    // running call on a second reap. Split needles so this test's own
    // source does not match itself.
    const reapers = [_][]const u8{
        "iroh_connection_reap",
        "iroh_send_stream_reap",
        "iroh_recv_stream_reap",
        "iroh_blob_store_reap",
        "iroh_gossip_topic_reap",
        "iroh_gossip_close",
    };
    const drop_needle = "closeLifetimeOwner" ++ "AndRelease(";
    for (reapers) |reaper| {
        const decl_needle = try std.fmt.allocPrint(std.testing.allocator, "pub export fn {s}", .{reaper});
        defer std.testing.allocator.free(decl_needle);
        const decl = std.mem.find(u8, source, decl_needle) orelse return error.TestUnexpectedResult;
        const body_end = std.mem.findPos(u8, source, decl, "\npub export fn ") orelse source.len;
        if (std.mem.find(u8, source[decl..body_end], drop_needle) == null) {
            std.debug.print("FR3-R1-SCAN reaper {s} does not use the owner-drop helper\n", .{reaper});
            return error.TestExpectedLifetimeEntryHelper;
        }
    }
    {
        const decl = std.mem.find(u8, source, "pub export fn " ++ "iroh_endpoint_close") orelse return error.TestUnexpectedResult;
        const body_end = std.mem.findPos(u8, source, decl, "\npub export fn ") orelse source.len;
        const body = source[decl..body_end];
        if (std.mem.find(u8, body, "closeLifetimeOwner(") == null or std.mem.find(u8, body, "releaseLifetime(") == null) {
            std.debug.print("FR3-R1-SCAN iroh_endpoint_close does not publish-then-release\n", .{});
            return error.TestExpectedLifetimeEntryHelper;
        }
    }
}

/// L6 FR2 required-2: a blocking FFI blob read on one thread while another
/// thread closes the endpoint must end with an error, the close must return,
/// and endpoint teardown must wait for the in-flight read (the endpoint pin)
/// instead of freeing engine storage underneath it. On main this sequence is
/// the `node_smoke_mem` use-after-free (`readStreamInto` on freed storage).
const FfiFr2Pair = struct {
    server: ?*anyopaque = null,
    client: ?*anyopaque = null,
    client_conn: ?*anyopaque = null,
    server_conn: ?*anyopaque = null,

    fn init() !FfiFr2Pair {
        const alpn: [:0]const u8 = "/iroh-bytes/4";
        var alpn_list = [_]?[*:0]const u8{alpn.ptr};
        var self: FfiFr2Pair = .{};
        errdefer self.closeAll();

        const server_opts = CEndpointOptionsV2{
            .struct_size = @sizeOf(CEndpointOptionsV2),
            .bind_ip_port = null,
            .alpns = &alpn_list,
            .alpns_len = 1,
            .relay_url = null,
            .refuse_unknown_peers = 0,
        };
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_create_with_options_v2(&server_opts, &self.server));
        const client_opts = CEndpointOptionsV2{
            .struct_size = @sizeOf(CEndpointOptionsV2),
            .bind_ip_port = null,
            .alpns = &alpn_list,
            .alpns_len = 1,
            .relay_url = null,
            .refuse_unknown_peers = 0,
        };
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_create_with_options_v2(&client_opts, &self.client));

        var id_buf: [80]u8 = [_]u8{0} ** 80;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_node_id(self.server, &id_buf, id_buf.len));
        var addr_buf: [64]u8 = [_]u8{0} ** 64;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_local_addr(self.server, &addr_buf, addr_buf.len));

        var conn: ?*anyopaque = null;
        try std.testing.expectEqual(
            @as(c_int, IROH_OK),
            iroh_endpoint_connect(self.client, @ptrCast(&id_buf), @ptrCast(&addr_buf), &alpn_list, 1, &conn),
        );
        self.client_conn = conn;

        const io = std.testing.io;
        var waited: usize = 0;
        while (waited < 10_000) : (waited += 1) {
            var accepted: ?*anyopaque = null;
            try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_poll_accept(self.server, &accepted));
            if (accepted) |c| {
                self.server_conn = c;
                return self;
            }
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        return error.ServerAcceptTimeout;
    }

    fn closeAll(self: *FfiFr2Pair) void {
        if (self.client_conn) |c| {
            iroh_connection_reap(c);
            self.client_conn = null;
        }
        if (self.client) |e| {
            iroh_endpoint_close(e);
            self.client = null;
        }
        if (self.server_conn) |c| {
            iroh_connection_reap(c);
            self.server_conn = null;
        }
        if (self.server) |e| {
            iroh_endpoint_close(e);
            self.server = null;
        }
    }
};

/// Bounded join for a worker thread whose `done` flag the worker sets on
/// return: wait up to `timeout_ms`, then FAIL the test (never hang the suite).
/// The worker thread object is still joined by the caller afterwards; on the
/// success path the flag is already set so the join returns at once. This is
/// test-only code (the helpers live in the test section of this file).
fn joinBounded(thread: std.Thread, done: *const std.atomic.Value(bool), timeout_ms: usize) void {
    const io = std.testing.io;
    var waited: usize = 0;
    while (!done.load(.acquire) and waited < timeout_ms) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    if (!done.load(.acquire)) {
        _ = thread;
        std.debug.print("FR3-R1-WATCHDOG worker did not finish within {d} ms\n", .{timeout_ms});
        std.testing.expect(false) catch unreachable;
    }
}

/// Close an endpoint on a helper thread and wait (bounded) for it: a close
/// that wedges must fail the test, not hang the suite. Test-only.
fn closeEndpointBounded(endpoint: ?*anyopaque) void {
    const CloseRun = struct {
        endpoint: ?*anyopaque,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            iroh_endpoint_close(self.endpoint);
            self.done.store(true, .release);
        }
    };
    var ctx: CloseRun = .{ .endpoint = endpoint };
    const thread = std.Thread.spawn(.{}, CloseRun.run, .{&ctx}) catch return;
    joinBounded(thread, &ctx.done, 5_000);
    thread.join();
    if (!ctx.done.load(.acquire)) std.testing.expect(false) catch unreachable;
}

test "FR3 R1 recv stream reap during a running read defers box finalization" {
    FfiRecvReadGate.reset();
    fr3_test_recv_stream_finalize_count.store(0, .release);
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();

    var send_raw: ?*anyopaque = null;
    var recv_raw: ?*anyopaque = null;
    try std.testing.expectEqual(
        @as(c_int, IROH_OK),
        iroh_connection_open_bi(pair.client_conn, &send_raw, &recv_raw),
    );
    defer if (send_raw != null) iroh_send_stream_reap(send_raw);

    const ReadRun = struct {
        recv: ?*anyopaque,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var buf: [16]u8 = undefined;
            var n: usize = 999;
            self.rc = iroh_recv_stream_read(self.recv, &buf, buf.len, &n);
            self.done.store(true, .release);
        }
    };
    FfiRecvReadGate.armPark();
    var read: ReadRun = .{ .recv = recv_raw };
    const read_thread = try std.Thread.spawn(.{}, ReadRun.run, .{&read});

    var waited: usize = 0;
    while (!FfiRecvReadGate.entered() and waited < 2_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(FfiRecvReadGate.entered());

    // The owner reference is dropped while the read is inside the exported
    // call. The bytes of the stream box must still belong to that call.
    iroh_recv_stream_reap(recv_raw);
    io.sleep(.fromMilliseconds(50), .awake) catch {};
    const finalized_before_read_returned = fr3_test_recv_stream_finalize_count.load(.acquire) != 0;

    FfiRecvReadGate.release();
    // The read parks again on the silent stream after the gate; closing the
    // endpoint ends it promptly (R2). The close runs on a helper thread so a
    // regression here fails the bounded wait below instead of hanging.
    closeEndpointBounded(pair.client);
    pair.client = null;
    joinBounded(read_thread, &read.done, 5_000);
    read_thread.join();
    const finalized_after_read_returned = fr3_test_recv_stream_finalize_count.load(.acquire) != 0;

    std.debug.print(
        "FR3-R1-RECV-REAP early_finalize={} after_finalize={} read_done={} read_rc={d}\n",
        .{ finalized_before_read_returned, finalized_after_read_returned, read.done.load(.acquire), read.rc },
    );
    try std.testing.expect(!finalized_before_read_returned);
    try std.testing.expect(read.done.load(.acquire));
    try std.testing.expect(finalized_after_read_returned);
}

test "FR3 R1 blob store reap during serve_blob defers store finalization" {
    FfiBlobServeGate.reset();
    fr3_test_blob_store_finalize_count.store(0, .release);
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();

    var store: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_blob_store_create(&store));
    const payload = "blob lifetime";
    var hash: [32]u8 = undefined;
    try std.testing.expectEqual(
        @as(c_int, IROH_OK),
        iroh_blob_store_add_bytes(store, payload.ptr, payload.len, &hash),
    );

    const ServeRun = struct {
        store: ?*anyopaque,
        conn: ?*anyopaque,
        hash: *const [32]u8,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.rc = iroh_blob_store_serve_blob(self.store, self.conn, self.hash);
            self.done.store(true, .release);
        }
    };
    FfiBlobServeGate.armPark();
    var serve: ServeRun = .{ .store = store, .conn = pair.server_conn, .hash = &hash };
    const serve_thread = try std.Thread.spawn(.{}, ServeRun.run, .{&serve});

    var waited: usize = 0;
    while (!FfiBlobServeGate.entered() and waited < 2_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(FfiBlobServeGate.entered());

    iroh_blob_store_reap(store);
    store = null;
    io.sleep(.fromMilliseconds(50), .awake) catch {};
    const finalized_before_serve_returned = fr3_test_blob_store_finalize_count.load(.acquire) != 0;

    FfiBlobServeGate.release();
    if (pair.server_conn != null) _ = iroh_connection_close(pair.server_conn, 0, null, 0);
    joinBounded(serve_thread, &serve.done, 5_000);
    serve_thread.join();
    const finalized_after_serve_returned = fr3_test_blob_store_finalize_count.load(.acquire) != 0;

    std.debug.print(
        "FR3-R1-BLOB-REAP early_finalize={} after_finalize={} serve_done={} serve_rc={d}\n",
        .{ finalized_before_serve_returned, finalized_after_serve_returned, serve.done.load(.acquire), serve.rc },
    );
    try std.testing.expect(!finalized_before_serve_returned);
    try std.testing.expect(serve.done.load(.acquire));
    try std.testing.expect(finalized_after_serve_returned);
}

test "FR3 R1 gossip close during pump defers node finalization" {
    FfiGossipPumpGate.reset();
    fr3_test_gossip_finalize_count.store(0, .release);
    const io = std.testing.io;
    var gossip: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_create(&gossip));

    const PumpRun = struct {
        gossip: ?*anyopaque,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.rc = iroh_gossip_pump(self.gossip);
            self.done.store(true, .release);
        }
    };
    FfiGossipPumpGate.armPark();
    var pump: PumpRun = .{ .gossip = gossip };
    const pump_thread = try std.Thread.spawn(.{}, PumpRun.run, .{&pump});

    var waited: usize = 0;
    while (!FfiGossipPumpGate.entered() and waited < 2_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(FfiGossipPumpGate.entered());

    iroh_gossip_close(gossip);
    gossip = null;
    io.sleep(.fromMilliseconds(50), .awake) catch {};
    const finalized_before_pump_returned = fr3_test_gossip_finalize_count.load(.acquire) != 0;

    FfiGossipPumpGate.release();
    joinBounded(pump_thread, &pump.done, 5_000);
    pump_thread.join();
    const finalized_after_pump_returned = fr3_test_gossip_finalize_count.load(.acquire) != 0;

    std.debug.print(
        "FR3-R1-GOSSIP-CLOSE early_finalize={} after_finalize={} pump_done={} pump_rc={d}\n",
        .{ finalized_before_pump_returned, finalized_after_pump_returned, pump.done.load(.acquire), pump.rc },
    );
    try std.testing.expect(!finalized_before_pump_returned);
    try std.testing.expect(pump.done.load(.acquire));
    try std.testing.expect(finalized_after_pump_returned);
}

test "FFI blocking blob read is pinned across endpoint close and ends promptly" {
    zig_iroh.endpoint.ConnectionPinPause.reset();
    FfiBlockingReadGate.reset();
    const io = std.testing.io;
    const hash: [32]u8 = [_]u8{0x42} ** 32;

    const ReadRun = struct {
        conn: ?*anyopaque,
        hash: *const [32]u8,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var out: [64]u8 = undefined;
            var len: usize = 0;
            self.rc = iroh_blob_store_get_blob(self.conn, self.hash, &out, out.len, &len);
            self.done.store(true, .release);
        }
    };

    // --- Leg A (fault a rewrite): the endpoint box finalizer must not run
    // while the blocking read is parked. The gate parks the read worker after
    // it captured the endpoint; the test closes the endpoint and reaps the
    // connection on a helper thread, then asserts on the FINALIZER count
    // (0 while parked, exactly 1 after the read returns) — not on the reap
    // thread returning, which under R1 is correct and proves nothing.
    fr3_test_endpoint_finalize_count.store(0, .release);
    var pair_a = try FfiFr2Pair.init();
    defer pair_a.closeAll();
    FfiBlockingReadGate.armPark();
    var read_a: ReadRun = .{ .conn = pair_a.client_conn, .hash = &hash };
    const thread_a = try std.Thread.spawn(.{}, ReadRun.run, .{&read_a});

    var waited: usize = 0;
    while (!FfiBlockingReadGate.entered() and waited < 10_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const entered_a = FfiBlockingReadGate.entered();

    iroh_endpoint_close(pair_a.client);
    pair_a.client = null;
    const ReapRun = struct {
        conn: ?*anyopaque,
        finished: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            iroh_connection_reap(self.conn);
            self.finished.store(true, .release);
        }
    };
    var reap_a: ReapRun = .{ .conn = pair_a.client_conn };
    pair_a.client_conn = null;
    const thread_b = try std.Thread.spawn(.{}, ReapRun.run, .{&reap_a});

    io.sleep(.fromMilliseconds(250), .awake) catch {};
    // Fault a: the property is the endpoint finalizer, not the reap return.
    const finalize_while_parked = fr3_test_endpoint_finalize_count.load(.acquire);

    FfiBlockingReadGate.release();
    thread_a.join();
    thread_b.join();
    // Bounded wait for the deferred finalization on the read's leave.
    var fin_waited: usize = 0;
    while (fr3_test_endpoint_finalize_count.load(.acquire) == 0 and fin_waited < 5_000) : (fin_waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const finalize_after_return = fr3_test_endpoint_finalize_count.load(.acquire);

    // --- Leg B: a genuinely blocked read (no gate pause; the peer sends no
    // response) must end with an error promptly when another thread closes the
    // endpoint, not after the engine's stream timeout (noq 60 s / pico 30 s).
    FfiBlockingReadGate.reset();
    var pair_b = try FfiFr2Pair.init();
    defer pair_b.closeAll();
    FfiBlockingReadGate.armSignal();
    var read_b: ReadRun = .{ .conn = pair_b.client_conn, .hash = &hash };
    const thread_c = try std.Thread.spawn(.{}, ReadRun.run, .{&read_b});
    waited = 0;
    while (!FfiBlockingReadGate.entered() and waited < 10_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};

    const close_t0 = std.Io.Clock.now(.awake, io).nanoseconds;
    iroh_endpoint_close(pair_b.client);
    pair_b.client = null;
    const close_ns = std.Io.Clock.now(.awake, io).nanoseconds - close_t0;

    var read_wait_ms: usize = 0;
    while (!read_b.done.load(.acquire) and read_wait_ms < 5_000) : (read_wait_ms += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const read_b_prompt = read_b.done.load(.acquire);
    if (!read_b_prompt) {
        // No prompt close (FR1 tip): let the peer close the connection so the
        // blocked read returns and cleanup completes without the 60 s/30 s wait.
        if (pair_b.server_conn) |sc| _ = iroh_connection_close(sc, 0, null, 0);
        var unblock_ms: usize = 0;
        while (!read_b.done.load(.acquire) and unblock_ms < 10_000) : (unblock_ms += 1) {
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
    }
    thread_c.join();

    std.debug.print(
        "FR2-READ-PIN legA: entered={} finalize_while_parked={d} finalize_after_return={d} read_done={} read_rc={d} reap_finished={} | legB: close_us={d} read_prompt={} read_wait_ms={d} read_rc={d}\n",
        .{
            entered_a,
            finalize_while_parked,
            finalize_after_return,
            read_a.done.load(.acquire),
            read_a.rc,
            reap_a.finished.load(.acquire),
            @divTrunc(close_ns, 1000),
            read_b_prompt,
            read_wait_ms,
            read_b.rc,
        },
    );

    try std.testing.expect(entered_a);
    try std.testing.expectEqual(@as(usize, 0), finalize_while_parked);
    try std.testing.expectEqual(@as(usize, 1), finalize_after_return);
    try std.testing.expect(read_a.done.load(.acquire));
    try std.testing.expect(read_a.rc != IROH_OK);
    try std.testing.expect(read_b_prompt);
    try std.testing.expect(read_b.rc != IROH_OK);
}

fn gossipNextEvent(topic: ?*anyopaque, kind: *c_int, peer: []u8, content: []u8, content_len: *usize) c_int {
    kind.* = 0;
    content_len.* = 0;
    return iroh_gossip_topic_next(topic, kind, peer.ptr, peer.len, content.ptr, content.len, content_len);
}

test "ffi gossip: bootstrap subscribe joins over real QUIC and delivers a broadcast" {
    var g1: ?*anyopaque = null;
    var g2: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_create(&g1));
    defer iroh_gossip_close(g1);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_create(&g2));
    defer iroh_gossip_close(g2);
    var id1: [64]u8 = undefined;
    var id2: [64]u8 = undefined;
    var addr1: [96]u8 = undefined;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_node_id(g1, &id1, id1.len));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_node_id(g2, &id2, id2.len));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_local_addr(g1, &addr1, addr1.len));
    const id1_text = std.mem.sliceTo(&id1, 0);
    const id2_text = std.mem.sliceTo(&id2, 0);
    const id1z: [*:0]const u8 = @ptrCast(&id1);
    const addr1z: [*:0]const u8 = @ptrCast(&addr1);

    // Only node two knows node one's address; it joins node one through the
    // bootstrap peer on subscribe, before either node pumps (the projection's
    // subscribe -> pump -> NeighborUp sequence).
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_register_peer(g2, id1z, addr1z));

    const topic_bytes = [_]u8{0x47} ** 32;
    var t1: ?*anyopaque = null;
    var t2: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_subscribe(g1, &topic_bytes, 32, null, &t1));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_subscribe(g2, &topic_bytes, 32, id1z, &t2));
    defer iroh_gossip_topic_reap(t2);
    defer iroh_gossip_topic_reap(t1);

    const payload = "hello gossip";
    var t1_saw_up = false;
    var t2_saw_up = false;
    var t1_saw_payload = false;
    var broadcast_sent = false;
    const start_ns = std.Io.Clock.now(.awake, ffiIo()).nanoseconds;
    while (true) {
        const now_ns = std.Io.Clock.now(.awake, ffiIo()).nanoseconds;
        if (now_ns - start_ns > 10 * std.time.ns_per_s) break;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_pump(g1));
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_pump(g2));
        var kind: c_int = 0;
        var peer: [64]u8 = undefined;
        var content: [256]u8 = undefined;
        var content_len: usize = 0;
        try std.testing.expectEqual(@as(c_int, IROH_OK), gossipNextEvent(t1, &kind, &peer, &content, &content_len));
        switch (kind) {
            1 => {
                try std.testing.expectEqualStrings(id2_text, std.mem.sliceTo(&peer, 0));
                t1_saw_up = true;
            },
            3 => {
                if (content_len == payload.len and std.mem.eql(u8, content[0..content_len], payload)) t1_saw_payload = true;
            },
            else => {},
        }
        try std.testing.expectEqual(@as(c_int, IROH_OK), gossipNextEvent(t2, &kind, &peer, &content, &content_len));
        if (kind == 1) {
            try std.testing.expectEqualStrings(id1_text, std.mem.sliceTo(&peer, 0));
            t2_saw_up = true;
        }
        if (t1_saw_up and t2_saw_up and !broadcast_sent) {
            try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_gossip_topic_broadcast(t2, payload.ptr, payload.len, 0));
            broadcast_sent = true;
        }
        if (t1_saw_up and t2_saw_up and t1_saw_payload) break;
        ffiIo().sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(t1_saw_up);
    try std.testing.expect(t2_saw_up);
    try std.testing.expect(t1_saw_payload);
}

test "direct connections report a selected IP path without NAT probes" {
    var pair = try FfiTestPair.init(std.testing.allocator, std.testing.io, 0xB5, 0xB6);
    defer pair.deinit();
    for ([_]EndpointConnection{ pair.client_conn, pair.server_conn }) |conn| {
        const selected = conn.selectedPath() orelse return error.MissingDirectPath;
        try std.testing.expect(selected.isIp());
        try std.testing.expect(selected.address != null);
    }
}

test "noq direct path snapshot survives peer close on a still-owned connection" {
    if (comptime transport_factory.productEngine() != .noq) return error.SkipZigTest;
    var pair = try FfiTestPair.init(std.testing.allocator, std.testing.io, 0xB7, 0xB8);
    defer pair.deinit();
    var raw: ?*anyopaque = null;
    try std.testing.expectEqual(IROH_OK, boxConnection(pair.client_ffi, pair.client_conn, &raw));
    defer iroh_connection_reap(raw);
    pair.server_conn.close(9, "done");
    var closed: c_int = 0;
    var code: u64 = 0;
    var reason: [16]u8 = undefined;
    var len: usize = 0;
    try waitClosedForTest(&pair, raw, &closed, &code, &reason, &len);
    try std.testing.expectEqual(9, code);
    var kind: c_int = 0;
    try std.testing.expectEqual(IROH_OK, iroh_connection_selected_path(raw, &kind));
    try std.testing.expect(kind == 2 or kind == 3);
}

// ── FR3 step-1 tests (part 3): double reap, serve-box race, gate isolation ──

test "FR3 S1 recv stream reaped twice while a read runs finalizes once, after the read" {
    FfiRecvReadGate.reset();
    fr3_test_recv_stream_finalize_count.store(0, .release);
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();

    var send_raw: ?*anyopaque = null;
    var recv_raw: ?*anyopaque = null;
    try std.testing.expectEqual(
        @as(c_int, IROH_OK),
        iroh_connection_open_bi(pair.client_conn, &send_raw, &recv_raw),
    );
    defer if (send_raw != null) iroh_send_stream_reap(send_raw);

    const ReadRun = struct {
        recv: ?*anyopaque,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var buf: [16]u8 = undefined;
            var n: usize = 999;
            self.rc = iroh_recv_stream_read(self.recv, &buf, buf.len, &n);
            self.done.store(true, .release);
        }
    };
    FfiRecvReadGate.armPark();
    var read: ReadRun = .{ .recv = recv_raw };
    const read_thread = try std.Thread.spawn(.{}, ReadRun.run, .{&read});

    var waited: usize = 0;
    while (!FfiRecvReadGate.entered() and waited < 2_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(FfiRecvReadGate.entered());

    // First reap drops the owner reference; the second must be a no-op that
    // does NOT consume the running read's count (releasing it would free the
    // box under the parked read, and the read's own leave would then release
    // a second time).
    iroh_recv_stream_reap(recv_raw);
    iroh_recv_stream_reap(recv_raw);
    io.sleep(.fromMilliseconds(50), .awake) catch {};
    const finalized_before_read_returned = fr3_test_recv_stream_finalize_count.load(.acquire);

    FfiRecvReadGate.release();
    closeEndpointBounded(pair.client);
    pair.client = null;
    joinBounded(read_thread, &read.done, 5_000);
    read_thread.join();
    const finalized_after_read_returned = fr3_test_recv_stream_finalize_count.load(.acquire);

    std.debug.print(
        "FR3-S1-DOUBLE-REAP recv before={d} after={d} read_done={} read_rc={d}\n",
        .{ finalized_before_read_returned, finalized_after_read_returned, read.done.load(.acquire), read.rc },
    );
    try std.testing.expectEqual(@as(usize, 0), finalized_before_read_returned);
    try std.testing.expect(read.done.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), finalized_after_read_returned);
}

test "FR3 S1 endpoint closed twice while a connection box lives finalizes once" {
    fr3_test_endpoint_finalize_count.store(0, .release);
    const io = std.testing.io;
    const ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x8D} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, finalizeEndpointBox, null);
    const raw_ep: ?*anyopaque = @ptrCast(ffi_ep);

    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x8E, 0x8F);
    defer pair.deinit();
    var raw_child: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(ffi_ep, pair.client_conn, &raw_child));

    // First close drops the owner reference; the child box still retains the
    // endpoint, so nothing finalizes yet. The second close must be a no-op:
    // releasing again would consume the child's count and free the endpoint
    // under the live box.
    iroh_endpoint_close(raw_ep);
    iroh_endpoint_close(raw_ep);
    io.sleep(.fromMilliseconds(50), .awake) catch {};
    const finalized_while_child_alive = fr3_test_endpoint_finalize_count.load(.acquire);

    iroh_connection_reap(raw_child);
    raw_child = null;
    const finalized_after_child_reap = fr3_test_endpoint_finalize_count.load(.acquire);

    std.debug.print(
        "FR3-S1-EP-DOUBLE-CLOSE while_child={d} after_child={d}\n",
        .{ finalized_while_child_alive, finalized_after_child_reap },
    );
    try std.testing.expectEqual(@as(usize, 0), finalized_while_child_alive);
    try std.testing.expectEqual(@as(usize, 1), finalized_after_child_reap);
}

test "FR3 S1 serve loop boxing racing close cannot resurrect a dead endpoint" {
    FfiServeBoxGate.reset();
    fr3_test_endpoint_finalize_count.store(0, .release);
    fr3_test_detached_finalize_count.store(0, .release);
    fr3_test_connection_finalize_count.store(0, .release);
    const io = std.testing.io;
    const ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x90} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, finalizeEndpointBox, null);
    const raw_ep: ?*anyopaque = @ptrCast(ffi_ep);

    const ServeCtx = struct {
        calls: std.atomic.Value(usize) = .init(0),
        conn_final_immediate: std.atomic.Value(bool) = .init(false),
        fn onConn(ctx: ?*anyopaque, conn: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .acq_rel);
            const before = fr3_test_connection_finalize_count.load(.acquire);
            iroh_connection_reap(conn);
            // Point 5: in the serve callback only the ENDPOINT finalization
            // leaves the thread; a connection reaped here finalizes inline,
            // synchronously, before reap returns (no detached thread, no
            // delayed reset/stop).
            self.conn_final_immediate.store(
                fr3_test_connection_finalize_count.load(.acquire) == before + 1,
                .release,
            );
            return 0;
        }
    };
    var sctx: ServeCtx = .{};
    // Park the serve thread inside boxConnection, after its stop check: the
    // first hit blocks until release. close() then runs on this thread.
    FfiServeBoxGate.armPark();
    defer FfiServeBoxGate.release();
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_serve(raw_ep, ServeCtx.onConn, &sctx));

    // A real client connects so the serve loop picks the connection up.
    const client_ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x91} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .relay_mode = .disabled,
        .background_pump = false,
    });
    defer client_ep.deinit();
    var peer = try EndpointAddr.fromParts(std.testing.allocator, ep.id(), &.{.{ .ip = ep.localAddress() }});
    defer peer.deinit(std.testing.allocator);
    const client_conn = client_ep.connectWithOpts(peer, "iroh-interop-test", .{}) catch |err| {
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_stop_serve(raw_ep));
        iroh_endpoint_close(raw_ep);
        return err;
    };
    defer client_conn.closeDefault();

    var waited: usize = 0;
    while (!FfiServeBoxGate.entered() and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const parked = FfiServeBoxGate.entered();
    try std.testing.expect(parked);

    // Close from this thread while the serve thread is parked between the
    // stop check and the box retain. With the checked acquire the serve
    // thread cannot resurrect the endpoint: its acquire fails and the
    // connection is closed unboxed. Without it, retain-after-free brings
    // the dead endpoint back and finalizes it twice.
    iroh_endpoint_close(raw_ep);
    FfiServeBoxGate.release();
    // The detached library thread (if the serve thread's own release was
    // the last one) or this close must finalize exactly once.
    waited = 0;
    while (fr3_test_endpoint_finalize_count.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    const finalize_total = fr3_test_endpoint_finalize_count.load(.acquire);
    const finalize_detached = fr3_test_detached_finalize_count.load(.acquire);
    std.debug.print(
        "FR3-S1-SERVE-BOX finalize_total={d} finalize_detached={d} serve_calls={d}\n",
        .{ finalize_total, finalize_detached, sctx.calls.load(.acquire) },
    );
    try std.testing.expectEqual(@as(usize, 1), finalize_total);
    // The connection the serve callback reaped finalized inline (point 5).
    // If the serve thread never boxed (its acquire refused the closed
    // endpoint), no callback ran and there is nothing to assert.
    if (sctx.calls.load(.acquire) > 0) {
        try std.testing.expect(sctx.conn_final_immediate.load(.acquire));
    }
}

test "FR3 S1 test gates with distinct tags have independent state" {
    // Distinct tags must give distinct types: arming one gate must not arm
    // the other. (With an unused tag all three collapse to one type.)
    FfiRecvReadGate.reset();
    FfiBlobServeGate.reset();
    FfiGossipPumpGate.reset();
    FfiBlobServeGate.armSignal();
    // The recv gate was only reset: a hit passes straight through.
    FfiRecvReadGate.hit();
    try std.testing.expect(!FfiRecvReadGate.entered());
    FfiBlobServeGate.hit();
    try std.testing.expect(FfiBlobServeGate.entered());
}

test "FR3 S1 fault A boxing failure releases last endpoint count off the serve thread" {
    // Fault-A proof (narrow mutation): force boxConnection to fail AFTER its
    // checked acquire, outside the serve callback (callback kind null, no
    // callback runs). The deferred release in boxConnection is then the last
    // endpoint count dropped ON the serve thread. With ffi_on_serve_thread
    // honoured, finalization detaches (detached==1); with only the callback
    // kind honoured (the narrow mutation) it runs inline and self-joins.
    FfiServeBoxGate.reset();
    FfiServeBoxFailGate.reset();
    fr3_test_endpoint_finalize_count.store(0, .release);
    fr3_test_detached_finalize_count.store(0, .release);
    const io = std.testing.io;
    const ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x94} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, finalizeEndpointBox, null);
    const raw_ep: ?*anyopaque = @ptrCast(ffi_ep);

    const ServeCtx = struct {
        calls: std.atomic.Value(usize) = .init(0),
        fn onConn(ctx: ?*anyopaque, conn: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .acq_rel);
            iroh_connection_reap(conn);
            return 0;
        }
    };
    var sctx: ServeCtx = .{};
    FfiServeBoxGate.armPark();
    defer FfiServeBoxGate.release();
    FfiServeBoxFailGate.armSignal();
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_serve(raw_ep, ServeCtx.onConn, &sctx));

    const client_ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x95} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .relay_mode = .disabled,
        .background_pump = false,
    });
    defer client_ep.deinit();
    var peer = try EndpointAddr.fromParts(std.testing.allocator, ep.id(), &.{.{ .ip = ep.localAddress() }});
    defer peer.deinit(std.testing.allocator);
    const client_conn = client_ep.connectWithOpts(peer, "iroh-interop-test", .{}) catch |err| {
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_stop_serve(raw_ep));
        iroh_endpoint_close(raw_ep);
        return err;
    };
    defer client_conn.closeDefault();

    // The serve thread parks inside its first boxing, checked acquire
    // already taken. Close here drops only the owner count; releasing the
    // park lets the boxing fail, and its deferred release is the last
    // endpoint count, dropped on the serve thread outside the callback.
    var waited0: usize = 0;
    while (!FfiServeBoxGate.entered() and waited0 < 5_000) : (waited0 += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(FfiServeBoxGate.entered());
    iroh_endpoint_close(raw_ep);
    FfiServeBoxGate.release();

    var waited: usize = 0;
    while (fr3_test_endpoint_finalize_count.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    const finalize_total = fr3_test_endpoint_finalize_count.load(.acquire);
    const finalize_detached = fr3_test_detached_finalize_count.load(.acquire);
    std.debug.print("FR3E-A-BOXFAIL finalize_total={d} finalize_detached={d} serve_calls={d}\n", .{ finalize_total, finalize_detached, sctx.calls.load(.acquire) });
    try std.testing.expectEqual(@as(usize, 1), finalize_total);
    try std.testing.expectEqual(@as(usize, 1), finalize_detached);
    try std.testing.expectEqual(@as(usize, 0), sctx.calls.load(.acquire));
}

test "FR3 S1 fault A serve thread last release finalizes endpoint off the serve thread" {
    // Coordinator fault A: the serve thread is parked inside boxConnection
    // (outside the serve callback, so the callback kind is null). Close on
    // another thread drops the owner count and closes connections, so the
    // boxing goes stale and boxConnection's deferred release is the last
    // endpoint count. That release must NOT run the endpoint finalizer on
    // the serve thread (it joins it — self-join deadlocks). It must detach
    // to a library thread: exactly one finalization, detached==1, bounded.
    FfiServeBoxGate.reset();
    fr3_test_endpoint_finalize_count.store(0, .release);
    fr3_test_detached_finalize_count.store(0, .release);
    const io = std.testing.io;
    const ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x92} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, finalizeEndpointBox, null);
    const raw_ep: ?*anyopaque = @ptrCast(ffi_ep);

    const ServeCtx = struct {
        calls: std.atomic.Value(usize) = .init(0),
        fn onConn(ctx: ?*anyopaque, conn: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .acq_rel);
            iroh_connection_reap(conn);
            return 0;
        }
    };
    var sctx: ServeCtx = .{};
    FfiServeBoxGate.armPark();
    defer FfiServeBoxGate.release();
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_serve(raw_ep, ServeCtx.onConn, &sctx));

    const client_ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x93} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .relay_mode = .disabled,
        .background_pump = false,
    });
    defer client_ep.deinit();
    var peer = try EndpointAddr.fromParts(std.testing.allocator, ep.id(), &.{.{ .ip = ep.localAddress() }});
    defer peer.deinit(std.testing.allocator);
    const client_conn = client_ep.connectWithOpts(peer, "iroh-interop-test", .{}) catch |err| {
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_stop_serve(raw_ep));
        iroh_endpoint_close(raw_ep);
        return err;
    };
    defer client_conn.closeDefault();

    var waited: usize = 0;
    while (!FfiServeBoxGate.entered() and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(FfiServeBoxGate.entered());

    // Close on this thread while the serve thread is parked in boxing:
    // owner count drops, facade close runs beginClose+closeAllConnections,
    // so the parked boxing's close-read acquire goes stale on release.
    iroh_endpoint_close(raw_ep);
    FfiServeBoxGate.release();

    // Bounded wait for the detached finalization. Without fault A's fix
    // the serve thread self-joins and this never reaches 1 (watchdog).
    waited = 0;
    while (fr3_test_endpoint_finalize_count.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    const finalize_total = fr3_test_endpoint_finalize_count.load(.acquire);
    const finalize_detached = fr3_test_detached_finalize_count.load(.acquire);
    std.debug.print("FR3-A-SERVE-THREAD finalize_total={d} finalize_detached={d} serve_calls={d}\n", .{ finalize_total, finalize_detached, sctx.calls.load(.acquire) });
    try std.testing.expectEqual(@as(usize, 1), finalize_total);
    try std.testing.expectEqual(@as(usize, 1), finalize_detached);
}

// ── FR3 R345 proofs (part 4): R3 teardown thread, R4 callbacks, R5 serving ──

/// Set by the filter test's endpoint box when its last count is released.
var fr3_test_filter_box_done: std.atomic.Value(bool) = .init(false);

fn fr3FilterBoxFinalizer(_: *Lifetime) void {
    fr3_test_filter_box_done.store(true, .release);
}

const Fr3FilterCtx = struct {
    all_counts_released: bool = false,
    ep: ?*anyopaque = null,
    conn: ?*anyopaque = null,
    store: ?*anyopaque = null,
    gossip: ?*anyopaque = null,
    calls: std.atomic.Value(usize) = .init(0),
    results: [24]c_int = [_]c_int{0} ** 24,
    fn record(self: *Fr3FilterCtx, idx: usize, rc: c_int) void {
        self.results[idx] = rc;
    }
    fn callback(context: ?*anyopaque, validated: c_int) callconv(.c) c_int {
        _ = validated;
        const self: *Fr3FilterCtx = @ptrCast(@alignCast(context));
        _ = self.calls.fetchAdd(1, .acq_rel);
        var id_buf: [80]u8 = undefined;
        var addr_buf: [96]u8 = undefined;
        var count: usize = 0;
        var hash_buf: [32]u8 = [_]u8{0xA5} ** 32;
        var out_len: usize = 0;
        var out_buf: [64]u8 = undefined;
        var present: c_int = -1;
        var deleted: c_int = -1;
        var alpn_buf: [64]u8 = undefined;
        var alpn_len: usize = 0;
        const urlz: [*:0]const u8 = "https://relay.invalid/fr3";
        const ipz: [*:0]const u8 = "127.0.0.1:40001";
        // .local exports (must complete promptly inside the filter):
        self.record(0, iroh_endpoint_node_id(self.ep, &id_buf, id_buf.len));
        self.record(1, iroh_endpoint_local_addr(self.ep, &addr_buf, addr_buf.len));
        var changed: c_int = 0;
        self.record(2, iroh_endpoint_add_external_addr(self.ep, ipz, &changed));
        self.record(3, iroh_endpoint_remove_external_addr(self.ep, ipz, &changed));
        self.record(4, iroh_endpoint_add_relay(self.ep, urlz, &changed));
        self.record(5, iroh_endpoint_relay_count(self.ep, &count));
        self.record(6, iroh_endpoint_remove_relay(self.ep, urlz, &changed));
        self.record(7, iroh_blob_store_add_bytes(self.store, "fr3-filter", 10, &hash_buf));
        self.record(8, iroh_blob_store_get_bytes(self.store, &hash_buf, &out_buf, out_buf.len, &out_len));
        self.record(9, iroh_blob_store_tag_set(self.store, "fr3tag", &hash_buf));
        self.record(10, iroh_blob_store_tag_present(self.store, "fr3tag", &present));
        self.record(11, iroh_blob_store_tag_delete(self.store, "fr3tag", &deleted));
        if (self.conn) |c| {
            self.record(12, iroh_connection_alpn(c, &alpn_buf, alpn_buf.len, &alpn_len));
        } else {
            self.record(12, 999);
        }
        if (self.gossip) |g| {
            self.record(13, iroh_gossip_node_id(g, &id_buf, id_buf.len));
            self.record(14, iroh_gossip_local_addr(g, &addr_buf, addr_buf.len));
        } else {
            self.record(13, 999);
            self.record(14, 999);
        }
        // serve_blob is NOT filter-callable (engine second guard):
        self.record(15, iroh_blob_store_serve_blob(self.store, self.conn, &hash_buf));
        // .engine exports (must refuse promptly, never hang):
        var accepted: ?*anyopaque = null;
        self.record(16, iroh_endpoint_poll_accept(self.ep, &accepted));
        if (self.conn) |c| {
            self.record(17, iroh_connection_close(c, 0, null, 0));
        } else {
            self.record(17, 999);
        }
        // Lifecycle from the filter: return at once, work deferred.
        self.record(18, iroh_endpoint_shutdown(self.ep));
        iroh_endpoint_close(self.ep);
        self.record(19, IROH_OK);
        // stop_serve from the filter is refused (.stop_serve class):
        self.record(20, iroh_endpoint_stop_serve(self.ep));
        return 0;
    }
};

fn fr3R345DialWithFilter(ctx: *Fr3FilterCtx) !void {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0xA1, 0xA2);
    defer pair.deinit();
    // Heap FfiEndpoint boxes with real lifetimes for filter registration.
    const server_ffi = try c_allocator_forTestPair(pair.server_ep);
    fr3_test_filter_box_done.store(false, .release);
    server_ffi.lifetime.finalizer = fr3FilterBoxFinalizer;
    // The filter's shutdown and close run on library threads that hold a count
    // on this box. Free the box, and then the pair, only when all are done.
    defer {
        var spent_ms: usize = 0;
        while (ctx.calls.load(.acquire) != 0 and !fr3_test_filter_box_done.load(.acquire) and spent_ms < 5_000) : (spent_ms += 1) {
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        ctx.all_counts_released = fr3_test_filter_box_done.load(.acquire);
        c_allocator_destroyFfiEndpoint(server_ffi);
    }
    const raw_server: ?*anyopaque = @ptrCast(server_ffi);
    ctx.ep = raw_server;
    var raw_conn: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxConnection(server_ffi, pair.server_conn, &raw_conn));
    defer iroh_connection_reap(raw_conn);
    ctx.conn = raw_conn;
    var store_raw: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_blob_store_create(&store_raw));
    defer iroh_blob_store_reap(store_raw);
    ctx.store = store_raw;
    var gossip_raw: ?*anyopaque = null;
    const gossip_rc = iroh_gossip_create(&gossip_raw);
    if (gossip_rc == IROH_OK) ctx.gossip = gossip_raw;
    defer if (gossip_raw) |g| iroh_gossip_close(g);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_set_incoming_filter(raw_server, Fr3FilterCtx.callback, ctx));
    // A fresh dial drives the filter on the server endpoint. Its packet is
    // refused after the callback requests close (R4), so the dial itself
    // fails — that is expected; the callback results are the proof.
    _ = connectSecondForTest(&pair, 0xA3) catch {};
    // Bounded wait for the callback to have run.
    var waited: usize = 0;
    while (ctx.calls.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
        try pair.pumpBoth();
    }
    std.debug.print("FR3-R345-FILTER calls={d} results={any}\n", .{ ctx.calls.load(.acquire), ctx.results[0..21] });
}

test "FR3 R345 blocked recv read ends promptly on endpoint close" {
    // R4 test 3 (step 4): a recv read parked on a silent stream must end with
    // an error promptly when the endpoint closes (beginClose + closeAll),
    // not wait out the stream timeout. Bounded join: a wedge fails, no hang.
    FfiRecvReadGate.reset();
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();
    var send_raw: ?*anyopaque = null;
    var recv_raw: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_open_bi(pair.client_conn, &send_raw, &recv_raw));
    defer if (send_raw != null) iroh_send_stream_reap(send_raw);
    defer if (recv_raw != null) iroh_recv_stream_reap(recv_raw);

    const ReadRun = struct {
        recv: ?*anyopaque,
        rc: c_int = -99,
        n: usize = 999,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var buf: [16]u8 = undefined;
            self.rc = iroh_recv_stream_read(self.recv, &buf, buf.len, &self.n);
            self.done.store(true, .release);
        }
    };
    FfiRecvReadGate.armSignal();
    var read: ReadRun = .{ .recv = recv_raw };
    const read_thread = try std.Thread.spawn(.{}, ReadRun.run, .{&read});
    var waited: usize = 0;
    while (!FfiRecvReadGate.entered() and waited < 2_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(FfiRecvReadGate.entered());
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    iroh_endpoint_close(pair.client);
    pair.client = null;
    joinBounded(read_thread, &read.done, 5_000);
    read_thread.join();
    std.debug.print("FR3-R345-RECV read_done={} read_rc={d} read_n={d}\n", .{ read.done.load(.acquire), read.rc, read.n });
    try std.testing.expect(read.done.load(.acquire));
    // Prompt terminal end on both engines: a read cut off by our own close
    // fails (ReadFailed -> IROH_ERR_IO), never a clean 0-byte FIN.
    try std.testing.expect(read.rc != IROH_OK);
}

test "FR3 R345 blocked acceptBi and acceptUni end promptly on endpoint close" {
    // R4 test 3 (step 4): acceptBi/acceptUni parked on a connection with no
    // incoming streams must end with an error promptly on endpoint close.
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();

    const AcceptBiRun = struct {
        conn: ?*anyopaque,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var s: ?*anyopaque = null;
            var r: ?*anyopaque = null;
            self.rc = iroh_connection_accept_bi(self.conn, &s, &r);
            if (s) |x| iroh_send_stream_reap(x);
            if (r) |x| iroh_recv_stream_reap(x);
            self.done.store(true, .release);
        }
    };
    const AcceptUniRun = struct {
        conn: ?*anyopaque,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var r: ?*anyopaque = null;
            self.rc = iroh_connection_accept_uni(self.conn, &r);
            if (r) |x| iroh_recv_stream_reap(x);
            self.done.store(true, .release);
        }
    };
    var bi: AcceptBiRun = .{ .conn = pair.client_conn };
    var uni: AcceptUniRun = .{ .conn = pair.client_conn };
    const bi_thread = try std.Thread.spawn(.{}, AcceptBiRun.run, .{&bi});
    const uni_thread = try std.Thread.spawn(.{}, AcceptUniRun.run, .{&uni});
    io.sleep(.fromMilliseconds(200), .awake) catch {};
    iroh_endpoint_close(pair.client);
    pair.client = null;
    joinBounded(bi_thread, &bi.done, 5_000);
    bi_thread.join();
    joinBounded(uni_thread, &uni.done, 5_000);
    uni_thread.join();
    std.debug.print("FR3-R345-ACCEPTBI done={} rc={d} uni_done={} uni_rc={d}\n", .{ bi.done.load(.acquire), bi.rc, uni.done.load(.acquire), uni.rc });
    try std.testing.expect(bi.done.load(.acquire));
    try std.testing.expect(bi.rc != IROH_OK);
    try std.testing.expect(uni.done.load(.acquire));
    try std.testing.expect(uni.rc != IROH_OK);
}

test "FR3 R345 blocked readDatagram ends promptly on endpoint close" {
    // R4 test 3 (step 4), noq only (pico returns DatagramUnsupported at once):
    // a datagram read parked with a long timeout must end promptly when the
    // endpoint closes. Facade-level (no C datagram export exists): the parked
    // call runs on a thread; close() is the facade close.
    if (comptime transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();
    // Recover the facade Connection for the boxed client connection.
    const boxed: *FfiConnection = @ptrCast(@alignCast(pair.client_conn.?));
    const facade_conn = boxed.conn;

    const ReadRun = struct {
        conn: EndpointConnection,
        result: ?[]u8 = null,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var buf: [64]u8 = undefined;
            self.result = self.conn.readDatagram(&buf, 30 * std.time.ns_per_s) catch |e| {
                self.err = e;
                self.done.store(true, .release);
                return;
            };
            self.done.store(true, .release);
        }
    };
    var read: ReadRun = .{ .conn = facade_conn };
    const read_thread = try std.Thread.spawn(.{}, ReadRun.run, .{&read});
    io.sleep(.fromMilliseconds(200), .awake) catch {};
    iroh_endpoint_close(pair.client);
    pair.client = null;
    joinBounded(read_thread, &read.done, 8_000);
    read_thread.join();
    const ended_err = if (read.err) |e| @errorName(e) else "null-result";
    std.debug.print("FR3-R345-DATAGRAM done={} err={s} result_null={}\n", .{ read.done.load(.acquire), ended_err, read.result == null });
    try std.testing.expect(read.done.load(.acquire));
    // Prompt end: either an error or an immediate null return, never the
    // 30 s timeout. The bounded join (8 s) already proves promptness.
}

test "FR3 R345 filter locals complete and engine calls refuse without a live connection" {
    var ctx: Fr3FilterCtx = .{};
    try fr3R345DialWithFilter(&ctx);
    try std.testing.expect(ctx.calls.load(.acquire) >= 1);
    // Every count that the filter's calls took was given back.
    try std.testing.expect(ctx.all_counts_released);
    // Locals 0..11 OK (0 == IROH_OK).
    for (ctx.results[0..12]) |rc| try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
    // alpn with a live boxed connection OK; gossip locals OK if created.
    try std.testing.expectEqual(@as(c_int, IROH_OK), ctx.results[12]);
    if (ctx.results[13] != 999) {
        try std.testing.expectEqual(@as(c_int, IROH_OK), ctx.results[13]);
        try std.testing.expectEqual(@as(c_int, IROH_OK), ctx.results[14]);
    }
    // serve_blob refused, poll_accept refused, connection_close refused.
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), ctx.results[15]);
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), ctx.results[16]);
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), ctx.results[17]);
    // shutdown/close from filter return OK at once (deferred work).
    try std.testing.expectEqual(@as(c_int, IROH_OK), ctx.results[18]);
    try std.testing.expectEqual(@as(c_int, IROH_OK), ctx.results[19]);
    // stop_serve from filter refused.
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), ctx.results[20]);
}

test "FR3 R345 serve callback close defers endpoint finalization off serve thread" {
    fr3_test_endpoint_finalize_count.store(0, .release);
    fr3_test_detached_finalize_count.store(0, .release);
    const io = std.testing.io;
    const ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x94} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, finalizeEndpointBox, null);
    const raw_ep: ?*anyopaque = @ptrCast(ffi_ep);
    const ServeCtx = struct {
        ep: ?*anyopaque,
        calls: std.atomic.Value(usize) = .init(0),
        close_rc: c_int = -99,
        stop_rc: c_int = -99,
        fn onConn(ctx: ?*anyopaque, conn: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .acq_rel);
            // R4 serve: stop_serve refused; close allowed (deferred teardown).
            self.stop_rc = iroh_endpoint_stop_serve(self.ep);
            iroh_endpoint_close(self.ep);
            self.close_rc = IROH_OK;
            iroh_connection_reap(conn);
            return 0;
        }
    };
    var sctx: ServeCtx = .{ .ep = raw_ep };
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_serve(raw_ep, ServeCtx.onConn, &sctx));
    const client_ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x95} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .relay_mode = .disabled,
        .background_pump = false,
    });
    defer client_ep.deinit();
    var peer = try EndpointAddr.fromParts(std.testing.allocator, ep.id(), &.{.{ .ip = ep.localAddress() }});
    defer peer.deinit(std.testing.allocator);
    const client_conn = client_ep.connectWithOpts(peer, "iroh-interop-test", .{}) catch |err| {
        _ = iroh_endpoint_stop_serve(raw_ep);
        iroh_endpoint_close(raw_ep);
        return err;
    };
    defer client_conn.closeDefault();
    var waited: usize = 0;
    while (sctx.calls.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(sctx.calls.load(.acquire) >= 1);
    waited = 0;
    while (fr3_test_endpoint_finalize_count.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    std.debug.print("FR3-R345-SERVE-CLOSE total={d} detached={d} stop_rc={d} calls={d}\n", .{ fr3_test_endpoint_finalize_count.load(.acquire), fr3_test_detached_finalize_count.load(.acquire), sctx.stop_rc, sctx.calls.load(.acquire) });
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), sctx.stop_rc);
    try std.testing.expectEqual(@as(usize, 1), fr3_test_endpoint_finalize_count.load(.acquire));
    try std.testing.expectEqual(@as(usize, 1), fr3_test_detached_finalize_count.load(.acquire));
}

test "FR3 R345 stop_serve after shutdown and concurrently with close" {
    fr3_test_endpoint_finalize_count.store(0, .release);
    const io = std.testing.io;
    const ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x96} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .accept_unknown_peer = true,
        .relay_mode = .disabled,
        .background_pump = false,
    });
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, finalizeEndpointBox, null);
    const raw_ep: ?*anyopaque = @ptrCast(ffi_ep);
    const ServeCtx = struct {
        calls: std.atomic.Value(usize) = .init(0),
        fn onConn(ctx: ?*anyopaque, conn: ?*anyopaque) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(ctx));
            _ = self.calls.fetchAdd(1, .acq_rel);
            iroh_connection_reap(conn);
            return 0;
        }
    };
    var sctx: ServeCtx = .{};
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_serve(raw_ep, ServeCtx.onConn, &sctx));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_shutdown(raw_ep));
    // R5: stop_serve works after shutdown (serve thread may already be gone).
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_stop_serve(raw_ep));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_stop_serve(raw_ep));
    // Concurrent stop_serve + close: exactly one join, exactly one finalize.
    const StopRun = struct {
        ep: ?*anyopaque,
        rc: c_int = -99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.rc = iroh_endpoint_stop_serve(self.ep);
            self.done.store(true, .release);
        }
    };
    var stop_ctx: StopRun = .{ .ep = raw_ep };
    const t = try std.Thread.spawn(.{}, StopRun.run, .{&stop_ctx});
    iroh_endpoint_close(raw_ep);
    joinBounded(t, &stop_ctx.done, 5_000);
    t.join();
    var waited: usize = 0;
    while (fr3_test_endpoint_finalize_count.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    std.debug.print("FR3-R345-STOP-SERVE total={d} stop_rc={d}\n", .{ fr3_test_endpoint_finalize_count.load(.acquire), stop_ctx.rc });
    try std.testing.expectEqual(@as(usize, 1), fr3_test_endpoint_finalize_count.load(.acquire));
    try std.testing.expect(stop_ctx.rc == IROH_OK or stop_ctx.rc == IROH_ERR_INVALID);
}

test "FR3 R345 close during a running shutdown waits for it and finalizes once" {
    fr3_test_endpoint_finalize_count.store(0, .release);
    const io = std.testing.io;
    const ep = try Endpoint.init(std.heap.c_allocator, io, .{
        .secret_key = zig_iroh.key.SecretKey.fromBytes([_]u8{0x97} ** 32),
        .alpns = &.{"iroh-interop-test"},
        .relay_mode = .disabled,
        .background_pump = false,
    });
    var gate: zig_iroh.endpoint.Fr3CloseGate = .{};
    ep.fr3_close_gate = &gate;
    const ffi_ep = try std.heap.c_allocator.create(FfiEndpoint);
    ffi_ep.* = .{ .lifetime = undefined, .ep = ep };
    initLifetime(&ffi_ep.lifetime, .endpoint, finalizeEndpointBox, null);
    const raw_ep: ?*anyopaque = @ptrCast(ffi_ep);
    const Call = struct {
        ep: ?*anyopaque,
        reap: bool,
        rc: c_int = IROH_OK,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            if (self.reap) iroh_endpoint_close(self.ep) else self.rc = iroh_endpoint_shutdown(self.ep);
            self.done.store(true, .release);
        }
    };
    var shutdown_call: Call = .{ .ep = raw_ep, .reap = false };
    var close_call: Call = .{ .ep = raw_ep, .reap = true };
    const t1 = try std.Thread.spawn(.{}, Call.run, .{&shutdown_call});
    var waited: usize = 0;
    while (!gate.entered.load(.acquire) and waited < 3_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const parked = gate.entered.load(.acquire);
    const t2 = try std.Thread.spawn(.{}, Call.run, .{&close_call});
    io.sleep(.fromMilliseconds(200), .awake) catch {};
    const close_early = close_call.done.load(.acquire);
    const finalized_early = fr3_test_endpoint_finalize_count.load(.acquire);
    gate.release.store(true, .release);
    joinBounded(t1, &shutdown_call.done, 5_000);
    joinBounded(t2, &close_call.done, 5_000);
    t1.join();
    t2.join();
    waited = 0;
    while (fr3_test_endpoint_finalize_count.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    const total = fr3_test_endpoint_finalize_count.load(.acquire);
    std.debug.print("FR3-R345-SHUTDOWN-CLOSE parked={} close_early={} finalized_early={d} total={d}\n", .{ parked, close_early, finalized_early, total });
    try std.testing.expect(parked);
    try std.testing.expect(!close_early);
    try std.testing.expectEqual(@as(usize, 0), finalized_early);
    try std.testing.expectEqual(@as(usize, 1), total);
    try std.testing.expectEqual(@as(c_int, IROH_OK), shutdown_call.rc);
}

const Fr3SwapCtx = struct {
    which: u8,
    calls: std.atomic.Value(usize) = .init(0),
    fn cbA(context: ?*anyopaque, v: c_int) callconv(.c) c_int {
        _ = v;
        const self: *Fr3SwapCtx = @ptrCast(@alignCast(context));
        _ = self.which;
        _ = self.calls.fetchAdd(1, .acq_rel);
        return 0;
    }
    fn cbB(context: ?*anyopaque, v: c_int) callconv(.c) c_int {
        _ = v;
        const self: *Fr3SwapCtx = @ptrCast(@alignCast(context));
        _ = self.which;
        _ = self.calls.fetchAdd(1, .acq_rel);
        return 0;
    }
};

test "FR3 R345 set_incoming_filter waits for a running old callback" {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x9A, 0x9B);
    defer pair.deinit();
    const server_ffi = try c_allocator_forTestPair(pair.server_ep);
    defer c_allocator_destroyFfiEndpoint(server_ffi);
    defer transport_factory.setNoqIncomingFilter(pair.server_ep.inner, null);
    const raw_server: ?*anyopaque = @ptrCast(server_ffi);

    const Parked = struct {
        entered: std.atomic.Value(bool) = .init(false),
        release: std.atomic.Value(bool) = .init(false),
        running: std.atomic.Value(bool) = .init(false),
        fn cb(context: ?*anyopaque, _: c_int) callconv(.c) c_int {
            const self: *@This() = @ptrCast(@alignCast(context));
            self.running.store(true, .release);
            defer self.running.store(false, .release);
            self.entered.store(true, .release);
            var waited: usize = 0;
            while (!self.release.load(.acquire) and waited < 5_000) : (waited += 1) {
                std.testing.io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
            return 0;
        }
    };
    const Dial = struct {
        pair: *FfiTestPair,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            _ = connectSecondForTest(self.pair, 0x9A) catch {};
            self.done.store(true, .release);
        }
    };
    const Swap = struct {
        raw: ?*anyopaque,
        old: *Parked,
        new: *Fr3SwapCtx,
        rc: c_int = -99,
        old_running: bool = true,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.rc = iroh_endpoint_set_incoming_filter(self.raw, Fr3SwapCtx.cbB, self.new);
            self.old_running = self.old.running.load(.acquire);
            self.done.store(true, .release);
        }
    };
    var old: Parked = .{};
    var new: Fr3SwapCtx = .{ .which = "B"[0] };
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_set_incoming_filter(raw_server, Parked.cb, &old));
    var dial: Dial = .{ .pair = &pair };
    const dial_thread = try std.Thread.spawn(.{}, Dial.run, .{&dial});
    var waited: usize = 0;
    while (!old.entered.load(.acquire) and waited < 5_000) : (waited += 1) io.sleep(.fromMilliseconds(1), .awake) catch {};
    const entered = old.entered.load(.acquire);

    var swap: Swap = .{ .raw = raw_server, .old = &old, .new = &new };
    const swap_thread = try std.Thread.spawn(.{}, Swap.run, .{&swap});
    io.sleep(.fromMilliseconds(150), .awake) catch {};
    const returned_early = swap.done.load(.acquire);
    old.release.store(true, .release);
    joinBounded(swap_thread, &swap.done, 5_000);
    swap_thread.join();
    joinBounded(dial_thread, &dial.done, 15_000);
    dial_thread.join();
    std.debug.print("FR3-R345-SWAP-PARKED entered={} returned_early={} old_running={}\n", .{ entered, returned_early, swap.old_running });
    try std.testing.expect(entered);
    try std.testing.expect(!returned_early);
    try std.testing.expectEqual(@as(c_int, IROH_OK), swap.rc);
    try std.testing.expect(!swap.old_running);
}

test "FR3 R345 set_incoming_filter swap silences old callback" {
    const io = std.testing.io;
    var pair = try FfiTestPair.init(std.testing.allocator, io, 0x97, 0x98);
    defer pair.deinit();
    const server_ffi = try c_allocator_forTestPair(pair.server_ep);
    defer c_allocator_destroyFfiEndpoint(server_ffi);
    const raw_server: ?*anyopaque = @ptrCast(server_ffi);
    var ctx_a: Fr3SwapCtx = .{ .which = "A"[0] };
    var ctx_b: Fr3SwapCtx = .{ .which = "B"[0] };
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_set_incoming_filter(raw_server, Fr3SwapCtx.cbA, &ctx_a));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_endpoint_set_incoming_filter(raw_server, Fr3SwapCtx.cbB, &ctx_b));
    // Drive a dial: only B may run now.
    _ = connectSecondForTest(&pair, 0x99) catch {};
    var waited: usize = 0;
    while (ctx_b.calls.load(.acquire) == 0 and waited < 5_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
        try pair.pumpBoth();
    }
    io.sleep(.fromMilliseconds(100), .awake) catch {};
    std.debug.print("FR3-R345-SWAP a={d} b={d}\n", .{ ctx_a.calls.load(.acquire), ctx_b.calls.load(.acquire) });
    try std.testing.expectEqual(@as(usize, 0), ctx_a.calls.load(.acquire));
    try std.testing.expect(ctx_b.calls.load(.acquire) >= 1);
}

// ── quiet streams (part 1): C API wait limits ────────────────────────────────
// The three new setters and the IROH_ERR_TIMEOUT a waiting call returns when
// its limit runs out. A limit timeout is not a broken stream: the stream stays
// usable and the next call goes on.

test "quiet streams C API: iroh_recv_stream_set_timeout_ms bounds a read with IROH_ERR_TIMEOUT and the stream lives on" {
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();
    var c_send: ?*anyopaque = null;
    var c_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_open_bi(pair.client_conn, &c_send, &c_recv));
    defer if (c_send != null) iroh_send_stream_reap(c_send);
    defer if (c_recv != null) iroh_recv_stream_reap(c_recv);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(c_send, "one".ptr, 3));
    var s_send: ?*anyopaque = null;
    var s_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_accept_bi(pair.server_conn, &s_send, &s_recv));
    defer if (s_send != null) iroh_send_stream_reap(s_send);
    defer if (s_recv != null) iroh_recv_stream_reap(s_recv);
    var buf: [16]u8 = undefined;
    var n: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(s_recv, &buf, buf.len, &n));
    try std.testing.expectEqualStrings("one", buf[0..n]);

    // Negative refused, null handle refused, a set limit accepted.
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_recv_stream_set_timeout_ms(s_recv, -1));
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_recv_stream_set_timeout_ms(null, 10));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_set_timeout_ms(s_recv, 150));

    // The waiting read runs out as IROH_ERR_TIMEOUT, not as a broken stream.
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_TIMEOUT), iroh_recv_stream_read(s_recv, &buf, buf.len, &n));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("QUIET-C recv-timeout took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 100);
    try std.testing.expect(took_ms < 1_500);

    // The stream lives on: the next read returns the bytes that come later.
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(c_send, "two".ptr, 3));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(s_recv, &buf, buf.len, &n));
    try std.testing.expectEqualStrings("two", buf[0..n]);
    // 0 clears the limit.
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_set_timeout_ms(s_recv, 0));
}

test "quiet streams C API: iroh_connection_set_accept_timeout_ms bounds accept_bi and accept_uni with IROH_ERR_TIMEOUT" {
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_connection_set_accept_timeout_ms(pair.server_conn, -1));
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_connection_set_accept_timeout_ms(null, 10));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_set_accept_timeout_ms(pair.server_conn, 150));

    var s: ?*anyopaque = null;
    var r: ?*anyopaque = null;
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_TIMEOUT), iroh_connection_accept_bi(pair.server_conn, &s, &r));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("QUIET-C accept-bi-timeout took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 100);
    try std.testing.expect(took_ms < 1_500);
    try std.testing.expect(s == null and r == null);

    var r_uni: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_TIMEOUT), iroh_connection_accept_uni(pair.server_conn, &r_uni));
    try std.testing.expect(r_uni == null);

    // The connection lives: a stream opened later is accepted, and 0 clears
    // the limit.
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_set_accept_timeout_ms(pair.server_conn, 0));
    var c_send: ?*anyopaque = null;
    var c_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_open_bi(pair.client_conn, &c_send, &c_recv));
    defer if (c_send != null) iroh_send_stream_reap(c_send);
    defer if (c_recv != null) iroh_recv_stream_reap(c_recv);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(c_send, "ok".ptr, 2));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_accept_bi(pair.server_conn, &s, &r));
    defer if (s != null) iroh_send_stream_reap(s);
    defer if (r != null) iroh_recv_stream_reap(r);
    var buf: [8]u8 = undefined;
    var n: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(r, &buf, buf.len, &n));
    try std.testing.expectEqualStrings("ok", buf[0..n]);
}

test "quiet streams C API: iroh_send_stream_set_timeout_ms bounds a waiting finish with IROH_ERR_TIMEOUT" {
    // picoquic writes/finish do not wait (picoquic buffers), so only the noq
    // engine can show a send-stream wait limit running out.
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const io = std.testing.io;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();
    var c_send: ?*anyopaque = null;
    var c_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_open_bi(pair.client_conn, &c_send, &c_recv));
    defer if (c_send != null) iroh_send_stream_reap(c_send);
    defer if (c_recv != null) iroh_recv_stream_reap(c_recv);

    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_set_timeout_ms(c_send, -1));
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_set_timeout_ms(null, 10));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_set_timeout_ms(c_send, 200));

    // A payload that fits the stream's send room (the peer's 1.25 MB window
    // plus the 64 KiB blocked suffix kept beyond credit), while the server
    // never reads the stream: write_all takes every byte, but the tail beyond
    // the peer's window cannot reach the wire, so the end is held back and
    // finish waits until the limit runs out as IROH_ERR_TIMEOUT.
    const payload = try std.testing.allocator.alloc(u8, 1_300_000);
    defer std.testing.allocator.free(payload);
    @memset(payload, 'f');
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(c_send, payload.ptr, payload.len));
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_TIMEOUT), iroh_send_stream_finish(c_send));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("QUIET-C send-finish-timeout took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 150);
    try std.testing.expect(took_ms < 1_500);
}

test "quiet streams C API: the largest timeout_ms on the three setters does not overflow a deadline" {
    // picoquic writes/finish do not wait (picoquic buffers), so only the noq
    // engine builds these deadlines.
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    var pair = try FfiFr2Pair.init();
    defer pair.closeAll();
    const max_ms: i64 = std.math.maxInt(i64);

    // The three setters take the largest value; each operation below is
    // immediately satisfiable, so it must return rather than trap.
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_set_accept_timeout_ms(pair.server_conn, max_ms));
    var c_send: ?*anyopaque = null;
    var c_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_open_bi(pair.client_conn, &c_send, &c_recv));
    defer if (c_send != null) iroh_send_stream_reap(c_send);
    defer if (c_recv != null) iroh_recv_stream_reap(c_recv);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_set_timeout_ms(c_send, max_ms));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(c_send, "big".ptr, 3));

    var s_send: ?*anyopaque = null;
    var s_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_connection_accept_bi(pair.server_conn, &s_send, &s_recv));
    defer if (s_send != null) iroh_send_stream_reap(s_send);
    defer if (s_recv != null) iroh_recv_stream_reap(s_recv);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_set_timeout_ms(s_recv, max_ms));
    var buf: [8]u8 = undefined;
    var n: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(s_recv, &buf, buf.len, &n));
    try std.testing.expectEqualStrings("big", buf[0..n]);

    // finish, then the peer reads to the end (its pump carries the ACK back),
    // then stopped returns the acknowledgement.
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_finish(c_send));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(s_recv, &buf, buf.len, &n));
    try std.testing.expectEqual(@as(usize, 0), n);
    var by_peer: c_int = -1;
    var code: u64 = 0;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_stopped(c_send, &by_peer, &code));
    try std.testing.expectEqual(@as(c_int, 0), by_peer);
    try std.testing.expectEqual(@as(u64, 0), code);
}

test "quiet streams C API: iroh_send_stream_write reports what it took across a timeout, and the peer sees every byte once" {
    // Only the noq engine waits for stream buffer room (picoquic buffers).
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(allocator, io, 0xE1, 0xE2);
    defer pair.deinit();

    const cbi = try pair.client_conn.openBi();
    var raw_send: ?*anyopaque = null;
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi, &raw_send, &raw_recv));
    defer iroh_send_stream_reap(raw_send);
    defer iroh_recv_stream_reap(raw_recv);

    // Null arguments are refused before any state is read; len == 0 takes nothing.
    var written: usize = 99;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_write(null, "x".ptr, 1, &written));
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_write(raw_send, null, 1, &written));
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_write(raw_send, "x".ptr, 1, null));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write(raw_send, "x".ptr, 0, &written));
    try std.testing.expectEqual(@as(usize, 0), written);

    // A payload larger than the stream's send room (the peer's 1.25 MB window
    // plus the 64 KiB blocked suffix). The server endpoint keeps pumping (it
    // ACKs) but its app never reads, so the room fills and the write waits.
    const payload = try allocator.alloc(u8, 1_400_000);
    defer allocator.free(payload);
    for (payload, 0..) |*b, i| b.* = @intCast((i % 251) + 1);

    const ServerPump = struct {
        endpoint: *Endpoint,
        stop: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            while (!self.stop.load(.acquire)) {
                self.endpoint.inner.noqPtr().pumpForTest() catch return;
                std.testing.io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
        }
    };
    var server_pump: ServerPump = .{ .endpoint = pair.server_ep };
    const pump_thread = try std.Thread.spawn(.{}, ServerPump.run, .{&server_pump});
    var pump_stopped = false;
    defer if (!pump_stopped) {
        server_pump.stop.store(true, .release);
        pump_thread.join();
    };

    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_set_timeout_ms(raw_send, 200));
    var got: usize = 0;
    var timed_out = false;
    while (got < payload.len) {
        var n: usize = 0;
        const rc = iroh_send_stream_write(raw_send, payload.ptr + got, payload.len - got, &n);
        if (rc == IROH_ERR_TIMEOUT) {
            // IROH_ERR_TIMEOUT only when no byte was taken.
            try std.testing.expectEqual(@as(usize, 0), n);
            timed_out = true;
            break;
        }
        try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
        try std.testing.expect(n > 0);
        got += n;
    }
    try std.testing.expect(timed_out);
    try std.testing.expect(got > 0);
    try std.testing.expect(got < payload.len);

    // The server accepts the stream; a reader thread compares every byte and
    // checks the single end.
    const sbi = try pair.server_conn.acceptBi();
    var s_send: ?*anyopaque = null;
    var s_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.server_ffi, sbi, &s_send, &s_recv));
    defer iroh_send_stream_reap(s_send);
    defer iroh_recv_stream_reap(s_recv);
    server_pump.stop.store(true, .release);
    pump_thread.join();
    pump_stopped = true;

    const ReaderCtx = struct {
        recv: ?*anyopaque,
        expected: []const u8,
        got: usize = 0,
        eof: bool = false,
        rc: c_int = IROH_OK,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            var buf: [8192]u8 = undefined;
            while (self.got < self.expected.len) {
                var n: usize = 0;
                const rc = iroh_recv_stream_read(self.recv, &buf, buf.len, &n);
                if (rc != IROH_OK) {
                    self.rc = rc;
                    self.done.store(true, .release);
                    return;
                }
                if (n == 0) {
                    self.err = error.UnexpectedEof;
                    self.done.store(true, .release);
                    return;
                }
                if (!std.mem.eql(u8, buf[0..n], self.expected[self.got .. self.got + n])) {
                    self.err = error.ByteMismatch;
                    self.done.store(true, .release);
                    return;
                }
                self.got += n;
            }
            var tail: [1]u8 = undefined;
            var n_tail: usize = 0;
            const rc_tail = iroh_recv_stream_read(self.recv, &tail, tail.len, &n_tail);
            if (rc_tail != IROH_OK) {
                self.rc = rc_tail;
                self.done.store(true, .release);
                return;
            }
            if (n_tail != 0) {
                self.err = error.ExtraByte;
                self.done.store(true, .release);
                return;
            }
            self.eof = true;
            self.done.store(true, .release);
        }
    };
    var ctx: ReaderCtx = .{ .recv = s_recv, .expected = payload };
    const reader_thread = try std.Thread.spawn(.{}, ReaderCtx.run, .{&ctx});

    // Clear the wait limit: the rest is written as the peer reads and makes
    // room. Every returned count is committed and must not be sent again.
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_set_timeout_ms(raw_send, 0));
    while (got < payload.len) {
        var n: usize = 0;
        const rc = iroh_send_stream_write(raw_send, payload.ptr + got, payload.len - got, &n);
        try std.testing.expectEqual(@as(c_int, IROH_OK), rc);
        try std.testing.expect(n > 0);
        got += n;
    }
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_finish(raw_send));

    var waited: usize = 0;
    while (!ctx.done.load(.acquire) and waited < 8_000) : (waited += 1) {
        // Neither endpoint has a pump thread: drive both so a lost datagram
        // is retransmitted while the reader waits for the end.
        pair.pumpBoth() catch {};
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    if (!ctx.done.load(.acquire)) {
        // The reader did not see the end: close both sides so it returns and
        // the test fails here instead of hanging.
        pair.client_conn.closeDefault();
        pair.server_conn.closeDefault();
        var w: usize = 0;
        while (!ctx.done.load(.acquire) and w < 1_000) : (w += 1) {
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
    }
    if (ctx.done.load(.acquire)) reader_thread.join();
    try std.testing.expect(ctx.done.load(.acquire));
    try std.testing.expectEqual(@as(c_int, IROH_OK), ctx.rc);
    try std.testing.expectEqual(@as(?anyerror, null), ctx.err);
    try std.testing.expect(ctx.eof);
    try std.testing.expectEqual(payload.len, ctx.got);
}

test "quiet streams C API: reaping a send stream ends a waiting stopped at once on a silent connection" {
    // Only the noq engine exposes the parked-waiter count used as the barrier.
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(allocator, io, 0xF1, 0xF2);
    defer pair.deinit();

    const cbi = try pair.client_conn.openBi();
    var raw_send: ?*anyopaque = null;
    var raw_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi, &raw_send, &raw_recv));
    defer if (raw_send != null) iroh_send_stream_reap(raw_send);
    defer if (raw_recv != null) iroh_recv_stream_reap(raw_recv);

    const WaitCtx = struct {
        send: ?*anyopaque,
        by_peer: c_int = -1,
        code: u64 = 0,
        rc: c_int = IROH_OK,
        err_is_reset: bool = false,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            self.rc = iroh_send_stream_stopped(self.send, &self.by_peer, &self.code);
            // The last error is per-thread: read it here, in the caller's thread.
            self.err_is_reset = std.mem.find(u8, std.mem.span(iroh_ffi_last_error()), "StreamReset") != null;
            self.done.store(true, .release);
        }
    };
    var ctx: WaitCtx = .{ .send = raw_send };
    const wait_thread = try std.Thread.spawn(.{}, WaitCtx.run, .{&ctx});

    // Barrier: the call is parked inside stopped() with no limit set.
    const send_box: *FfiSendStream = @ptrCast(@alignCast(raw_send.?));
    const send_impl = send_box.stream.impl;
    var waited: usize = 0;
    while (send_impl.stoppedWaiterCountForTest() == 0 and waited < 4_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(send_impl.stoppedWaiterCountForTest() >= 1);
    try std.testing.expect(!ctx.done.load(.acquire));

    // Reap the stream on a connection that stays open and silent: the waiting
    // call ends at once, because the reap itself resets the send half.
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    iroh_send_stream_reap(raw_send);
    raw_send = null;
    var tries: usize = 0;
    while (!ctx.done.load(.acquire) and tries < 1_000) : (tries += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const ended = ctx.done.load(.acquire);
    if (!ended) {
        // A waiter that did not end on the reap: close the connection so the
        // thread returns and the test fails here instead of hanging.
        pair.client_conn.closeDefault();
        var w: usize = 0;
        while (!ctx.done.load(.acquire) and w < 1_000) : (w += 1) {
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
    }
    if (ctx.done.load(.acquire)) wait_thread.join();
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("QUIET-C send-reap-wait took_ms={d}\n", .{took_ms});
    try std.testing.expect(ended);
    try std.testing.expect(took_ms < 1_000);
    // Our own reset: IROH_ERR_IO, last error names StreamReset.
    try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), ctx.rc);
    try std.testing.expect(ctx.err_is_reset);

    iroh_recv_stream_reap(raw_recv);
    raw_recv = null;
}

test "quiet streams C API: reaping a receive stream ends a waiting read at once on a silent connection" {
    if (comptime zig_iroh.transport_factory.productEngine() != .noq) return error.SkipZigTest;
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(allocator, io, 0xF3, 0xF4);
    defer pair.deinit();

    // A live bidirectional stream: one byte from the client so the server can
    // accept it, read that byte, then wait for more on a silent connection.
    const cbi = try pair.client_conn.openBi();
    var c_send: ?*anyopaque = null;
    var c_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi, &c_send, &c_recv));
    defer iroh_send_stream_reap(c_send);
    defer iroh_recv_stream_reap(c_recv);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(c_send, "a".ptr, 1));

    const sbi = try pair.server_conn.acceptBi();
    var s_send: ?*anyopaque = null;
    var s_recv: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.server_ffi, sbi, &s_send, &s_recv));
    defer iroh_send_stream_reap(s_send);
    defer if (s_recv != null) iroh_recv_stream_reap(s_recv);
    var buf: [8]u8 = undefined;
    var n: usize = 0;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(s_recv, &buf, buf.len, &n));
    try std.testing.expectEqualStrings("a", buf[0..n]);

    const ReadCtx = struct {
        recv: ?*anyopaque,
        rc: c_int = -99,
        n: usize = 99,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            var rbuf: [8]u8 = undefined;
            self.rc = iroh_recv_stream_read(self.recv, &rbuf, rbuf.len, &self.n);
            self.done.store(true, .release);
        }
    };
    var ctx: ReadCtx = .{ .recv = s_recv };
    const read_thread = try std.Thread.spawn(.{}, ReadCtx.run, .{&ctx});

    // Barrier: the read is parked inside the engine.
    var waited: usize = 0;
    while (pair.server_ep.inner.noqPtr().waitingReadsForTest() == 0 and waited < 4_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(pair.server_ep.inner.noqPtr().waitingReadsForTest() >= 1);
    try std.testing.expect(!ctx.done.load(.acquire));

    // Reap the receive half on the silent connection: the parked read ends at
    // once, as the end (the peer is told to stop sending).
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    iroh_recv_stream_reap(s_recv);
    s_recv = null;
    var tries: usize = 0;
    while (!ctx.done.load(.acquire) and tries < 1_000) : (tries += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    const ended = ctx.done.load(.acquire);
    if (!ended) {
        // A read that did not end on the reap: close the connection so the
        // thread returns and the test fails here instead of hanging.
        pair.server_conn.closeDefault();
        var w: usize = 0;
        while (!ctx.done.load(.acquire) and w < 1_000) : (w += 1) {
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
    }
    if (ctx.done.load(.acquire)) read_thread.join();
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("QUIET-C recv-reap-wait took_ms={d}\n", .{took_ms});
    try std.testing.expect(ended);
    try std.testing.expect(took_ms < 1_000);
    try std.testing.expectEqual(@as(c_int, IROH_OK), ctx.rc);
    try std.testing.expectEqual(@as(usize, 0), ctx.n);
}


test "quiet streams C API: iroh_send_stream_stopped reports acknowledged, the peer stop code, a limit that runs out and rejects a null pointer" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var pair = try FfiTestPair.init(allocator, io, 0xC1, 0xC2);
    defer pair.deinit();

    var by_peer: c_int = -1;
    var code: u64 = 0;
    // (1) a null handle is refused before any state is read
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_stopped(null, &by_peer, &code));

    // Client bidi stream A: its send half is driven through the C API.
    const cbi_a = try pair.client_conn.openBi();
    var raw_send_a: ?*anyopaque = null;
    var raw_recv_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi_a, &raw_send_a, &raw_recv_a));
    defer iroh_send_stream_reap(raw_send_a);
    defer iroh_recv_stream_reap(raw_recv_a);
    // null out pointers are refused too
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_stopped(raw_send_a, null, &code));
    try std.testing.expectEqual(@as(c_int, IROH_ERR_INVALID), iroh_send_stream_stopped(raw_send_a, &by_peer, null));

    // (2) a wait limit that runs out while the stream is open (no FIN yet)
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_set_timeout_ms(raw_send_a, 150));
    const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
    try std.testing.expectEqual(@as(c_int, IROH_ERR_TIMEOUT), iroh_send_stream_stopped(raw_send_a, &by_peer, &code));
    const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
    std.debug.print("QUIET-C send-stopped-timeout took_ms={d}\n", .{took_ms});
    try std.testing.expect(took_ms >= 100);
    try std.testing.expect(took_ms < 1_500);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_set_timeout_ms(raw_send_a, 0));

    // (3) acknowledged: write, finish, the peer reads to the end
    const payload_a = "capi-acked";
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(raw_send_a, payload_a.ptr, payload_a.len));
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_finish(raw_send_a));
    const sbi_a = try pair.server_conn.acceptBi();
    var s_send_a: ?*anyopaque = null;
    var s_recv_a: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.server_ffi, sbi_a, &s_send_a, &s_recv_a));
    defer iroh_send_stream_reap(s_send_a);
    defer iroh_recv_stream_reap(s_recv_a);
    var rbuf: [32]u8 = undefined;
    var rn: usize = 0;
    var total: usize = 0;
    while (true) {
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(s_recv_a, &rbuf, rbuf.len, &rn));
        if (rn == 0) break;
        total += rn;
    }
    try std.testing.expectEqual(payload_a.len, total);
    by_peer = -1;
    code = 99;
    // The endpoints of this pair have no pump thread, so nobody sends the
    // server's acknowledgement while it is idle; a program's endpoint does.
    const ServerPump = struct {
        endpoint: *Endpoint,
        stop: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            if (comptime zig_iroh.transport_factory.productEngine() != .noq) return;
            while (!self.stop.load(.acquire)) {
                self.endpoint.inner.noqPtr().pumpForTest() catch return;
                std.testing.io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
        }
    };
    var server_pump: ServerPump = .{ .endpoint = pair.server_ep };
    const pump_thread = try std.Thread.spawn(.{}, ServerPump.run, .{&server_pump});
    const acked_rc = iroh_send_stream_stopped(raw_send_a, &by_peer, &code);
    server_pump.stop.store(true, .release);
    pump_thread.join();
    try std.testing.expectEqual(@as(c_int, IROH_OK), acked_rc);
    try std.testing.expectEqual(@as(c_int, 0), by_peer);
    try std.testing.expectEqual(@as(u64, 0), code);

    // (4) stopped by the peer: the peer's STOP_SENDING application code
    const cbi_b = try pair.client_conn.openBi();
    var raw_send_b: ?*anyopaque = null;
    var raw_recv_b: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi_b, &raw_send_b, &raw_recv_b));
    defer iroh_send_stream_reap(raw_send_b);
    defer iroh_recv_stream_reap(raw_recv_b);
    const payload_b = "capi-stop";
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write_all(raw_send_b, payload_b.ptr, payload_b.len));
    const sbi_b = try pair.server_conn.acceptBi();
    var s_send_b: ?*anyopaque = null;
    var s_recv_b: ?*anyopaque = null;
    try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.server_ffi, sbi_b, &s_send_b, &s_recv_b));
    defer iroh_send_stream_reap(s_send_b);
    defer iroh_recv_stream_reap(s_recv_b);
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_recv_stream_read(s_recv_b, &rbuf, rbuf.len, &rn));
    try std.testing.expectEqualStrings(payload_b, rbuf[0..rn]);

    // The peer (server side) stops our sending half with code 777.
    const recv_box: *FfiRecvStream = @ptrCast(@alignCast(s_recv_b.?));
    if (comptime zig_iroh.transport_factory.productEngine() == .noq) {
        const recv_impl = recv_box.stream.impl;
        const entry = recv_impl.entry orelse return error.TestUnexpectedResult;
        entry.driver.stopStream(recv_impl.stream_id, 777) catch return error.TestUnexpectedResult;
        pair.server_ep.inner.noqPtr().pumpForTest() catch {};
    } else {
        try pair.server_ep.inner.picoquicPtr().testStopSendingWithCode(recv_box.stream.impl, 777);
    }
    by_peer = -1;
    code = 0;
    try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_stopped(raw_send_b, &by_peer, &code));
    try std.testing.expectEqual(@as(c_int, 1), by_peer);
    try std.testing.expectEqual(@as(u64, 777), code);
}

test "quiet streams C API: reap inside the incoming filter returns, resets the stream and ends its waiters" {
    const io = std.testing.io;

    const FilterCtx = struct {
        send: ?*anyopaque = null,
        recv: ?*anyopaque = null,
        entered: std.atomic.Value(bool) = .init(false),
        returned: std.atomic.Value(bool) = .init(false),
        fn callback(context: ?*anyopaque, validated: c_int) callconv(.c) c_int {
            _ = validated;
            const self: *@This() = @ptrCast(@alignCast(context.?));
            self.entered.store(true, .release);
            // The filter reaps an unfinished stream of another connection,
            // sending and receiving, while the engine is waiting for the
            // filter to return.
            iroh_send_stream_reap(self.send);
            iroh_recv_stream_reap(self.recv);
            self.returned.store(true, .release);
            return 0;
        }
    };

    const StopRun = struct {
        send: ?*anyopaque,
        done: *std.atomic.Value(bool),
        rc: *c_int,
        is_reset: *bool,
        fn run(self: *@This()) void {
            var by_peer: c_int = -1;
            var code: u64 = 0;
            self.rc.* = iroh_send_stream_stopped(self.send, &by_peer, &code);
            // The last error is per-thread: read it here, in this thread.
            self.is_reset.* = std.mem.find(u8, std.mem.span(iroh_ffi_last_error()), "StreamReset") != null;
            self.done.store(true, .release);
        }
    };
    const ReadRun = struct {
        recv: ?*anyopaque,
        done: *std.atomic.Value(bool),
        rc: *c_int,
        n: *usize,
        fn run(self: *@This()) void {
            var buf: [16]u8 = undefined;
            var got: usize = 0;
            self.rc.* = iroh_recv_stream_read(self.recv, &buf, buf.len, &got);
            self.n.* = got;
            self.done.store(true, .release);
        }
    };
    const DialRun = struct {
        client_ep: *Endpoint,
        addr: EndpointAddr,
        done: std.atomic.Value(bool) = .init(false),
        fn run(self: *@This()) void {
            _ = self.client_ep.connectWithOpts(self.addr, "iroh-interop-test", .{}) catch {};
            self.done.store(true, .release);
        }
    };

    const Scenario = struct {
        done: std.atomic.Value(bool) = .init(false),
        filter_returned: std.atomic.Value(bool) = .init(false),
        stop_done: std.atomic.Value(bool) = .init(false),
        read_done: std.atomic.Value(bool) = .init(false),
        stop_rc: c_int = -99,
        stop_is_reset: bool = false,
        read_rc: c_int = -99,
        read_n: usize = 999,
        init_err: ?anyerror = null,
        timed_out: bool = false,

        fn run(self: *@This()) void {
            defer self.done.store(true, .release);
            var pair = FfiTestPair.init(std.heap.c_allocator, io, 0xF5, 0xF6) catch |err| {
                self.init_err = err;
                return;
            };
            defer pair.deinit();

            // Connection A: a bidi stream whose server send half is unfinished
            // (a parked stopped()) and whose server receive half has no more
            // data (a parked read).
            const cbi = pair.client_conn.openBi() catch |err| {
                self.init_err = err;
                return;
            };
            var wbuf: [8]u8 = undefined;
            var cw = cbi.send.writer(wbuf[0..]);
            cw.writer().writeAll("a") catch |err| {
                self.init_err = err;
                return;
            };
            cw.flush() catch |err| {
                self.init_err = err;
                return;
            };
            const sbi = pair.server_conn.acceptBi() catch |err| {
                self.init_err = err;
                return;
            };
            var raw_send: ?*anyopaque = null;
            var raw_recv: ?*anyopaque = null;
            if (boxBi(pair.server_ffi, sbi, &raw_send, &raw_recv) != IROH_OK) {
                self.init_err = error.BoxFailed;
                return;
            }
            // Read the one byte so the next read parks.
            var one: [8]u8 = undefined;
            var n: usize = 0;
            if (iroh_recv_stream_read(raw_recv, &one, one.len, &n) != IROH_OK) {
                self.init_err = error.ReadFailed;
                return;
            }
            var stop_run: StopRun = .{
                .send = raw_send,
                .done = &self.stop_done,
                .rc = &self.stop_rc,
                .is_reset = &self.stop_is_reset,
            };
            var read_run: ReadRun = .{
                .recv = raw_recv,
                .done = &self.read_done,
                .rc = &self.read_rc,
                .n = &self.read_n,
            };
            const stop_thread = std.Thread.spawn(.{}, StopRun.run, .{&stop_run}) catch |err| {
                self.init_err = err;
                return;
            };
            const read_thread = std.Thread.spawn(.{}, ReadRun.run, .{&read_run}) catch |err| {
                self.init_err = err;
                return;
            };
            // Both waiters are parked: neither ends while the stream is open
            // and silent.
            io.sleep(.fromMilliseconds(150), .awake) catch {};
            if (self.stop_done.load(.acquire) or self.read_done.load(.acquire)) {
                self.init_err = error.WaiterNotParked;
                return;
            }
            // Another connection arrives: the filter reaps connection A's
            // stream while the filter runs inside the engine.
            var filter_ctx: FilterCtx = .{ .send = raw_send, .recv = raw_recv };
            if (iroh_endpoint_set_incoming_filter(@ptrCast(pair.server_ffi), FilterCtx.callback, &filter_ctx) != IROH_OK) {
                self.init_err = error.FilterInstall;
                return;
            }
            const server_pub = zig_iroh.key.SecretKey.fromBytes([_]u8{0xF5} ** 32).public();
            var addr = EndpointAddr.fromParts(std.heap.c_allocator, server_pub, &.{.{ .ip = pair.server_ep.localAddress() }}) catch |err| {
                self.init_err = err;
                return;
            };
            defer addr.deinit(std.heap.c_allocator);
            var dial_run: DialRun = .{ .client_ep = pair.client_ep, .addr = addr };
            const dial_thread = std.Thread.spawn(.{}, DialRun.run, .{&dial_run}) catch |err| {
                self.init_err = err;
                return;
            };
            // Drive both engines until the filter has run and returned and the
            // waiters have ended, with a bound of its own.
            const start_ns = std.Io.Clock.now(.awake, io).nanoseconds;
            while (true) {
                pair.pumpBoth() catch {};
                if (filter_ctx.entered.load(.acquire) and filter_ctx.returned.load(.acquire) and
                    self.stop_done.load(.acquire) and self.read_done.load(.acquire)) break;
                if (std.Io.Clock.now(.awake, io).nanoseconds - start_ns > 15 * std.time.ns_per_s) {
                    self.timed_out = true;
                    break;
                }
                io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
            self.filter_returned.store(filter_ctx.returned.load(.acquire), .release);
            // Join what finished; the outer limit below fails the test if the
            // scenario itself cannot finish.
            var w: usize = 0;
            while (!dial_run.done.load(.acquire) and w < 5_000) : (w += 1) {
                io.sleep(.fromMilliseconds(1), .awake) catch {};
            }
            if (dial_run.done.load(.acquire)) dial_thread.join();
            if (self.stop_done.load(.acquire)) stop_thread.join();
            if (self.read_done.load(.acquire)) read_thread.join();
        }
    };

    const scenario = try std.heap.c_allocator.create(Scenario);
    scenario.* = .{};
    const driver = try std.Thread.spawn(.{}, Scenario.run, .{scenario});
    // Outer limit: without the repair the reap waits for the engine inside
    // the filter and the scenario never finishes. Fail by name.
    var waited: usize = 0;
    while (!scenario.done.load(.acquire) and waited < 30_000) : (waited += 1) {
        io.sleep(.fromMilliseconds(1), .awake) catch {};
    }
    if (!scenario.done.load(.acquire)) {
        std.debug.print("QUIET-C filter-reap: scenario did not finish within 30000 ms\n", .{});
        try std.testing.expect(false);
        return;
    }
    driver.join();
    try std.testing.expectEqual(@as(?anyerror, null), scenario.init_err);
    std.debug.print("QUIET-C filter-reap: filter_returned={} timed_out={} stop_done={} stop_rc={d} reset={} read_done={} read_rc={d} read_n={d}\n", .{
        scenario.filter_returned.load(.acquire), scenario.timed_out,
        scenario.stop_done.load(.acquire), scenario.stop_rc, scenario.stop_is_reset,
        scenario.read_done.load(.acquire), scenario.read_rc, scenario.read_n,
    });
    try std.testing.expect(scenario.filter_returned.load(.acquire));
    try std.testing.expect(!scenario.timed_out);
    try std.testing.expect(scenario.stop_done.load(.acquire));
    try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), scenario.stop_rc);
    try std.testing.expect(scenario.stop_is_reset);
    try std.testing.expect(scenario.read_done.load(.acquire));
    try std.testing.expectEqual(@as(c_int, IROH_OK), scenario.read_rc);
    try std.testing.expectEqual(@as(usize, 0), scenario.read_n);
}

test "quiet streams C API: iroh_send_stream_write refuses a known-failed stream before taking a byte" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    // (1) after our own finish(): the send side is closed, a one-byte write
    // must not report bytes taken. Each part gets its own connection pair so
    // the server accepts the stream this part opened (not an earlier part's).
    {
        var pair = try FfiTestPair.init(allocator, io, 0xD3, 0xD4);
        defer pair.deinit();
        const cbi = try pair.client_conn.openBi();
        var raw_send: ?*anyopaque = null;
        var raw_recv: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi, &raw_send, &raw_recv));
        defer iroh_send_stream_reap(raw_send);
        defer iroh_recv_stream_reap(raw_recv);
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_finish(raw_send));
        var n: usize = 99;
        const rc = iroh_send_stream_write(raw_send, "x", 1, &n);
        try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc);
        try std.testing.expectEqual(@as(usize, 0), n);
        try std.testing.expect(std.mem.find(u8, std.mem.span(iroh_ffi_last_error()), "StreamClosed") != null);
    }

    // (2) our own reset: the stream was reset by us, a one-byte write fails.
    {
        var pair = try FfiTestPair.init(allocator, io, 0xD3, 0xD4);
        defer pair.deinit();
        const cbi = try pair.client_conn.openBi();
        var raw_send: ?*anyopaque = null;
        var raw_recv: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi, &raw_send, &raw_recv));
        defer iroh_send_stream_reap(raw_send);
        defer iroh_recv_stream_reap(raw_recv);
        const send_box: *FfiSendStream = @ptrCast(@alignCast(raw_send.?));
        send_box.stream.reset();
        var n: usize = 99;
        const rc = iroh_send_stream_write(raw_send, "x", 1, &n);
        try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc);
        try std.testing.expectEqual(@as(usize, 0), n);
        try std.testing.expect(std.mem.find(u8, std.mem.span(iroh_ffi_last_error()), "StreamReset") != null);
    }

    // (3) the peer stopped our sending half.
    {
        var pair = try FfiTestPair.init(allocator, io, 0xD3, 0xD4);
        defer pair.deinit();
        const cbi = try pair.client_conn.openBi();
        var raw_send: ?*anyopaque = null;
        var raw_recv: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi, &raw_send, &raw_recv));
        defer iroh_send_stream_reap(raw_send);
        defer iroh_recv_stream_reap(raw_recv);
        var n: usize = 0;
        try std.testing.expectEqual(@as(c_int, IROH_OK), iroh_send_stream_write(raw_send, "p", 1, &n));
        try std.testing.expectEqual(@as(usize, 1), n);
        // The byte sits in the box's own buffer until the adapter drains it;
        // flush it so the stream reaches the server's accept queue before the
        // peer stops it.
        const send_box: *FfiSendStream = @ptrCast(@alignCast(raw_send.?));
        try send_box.adapter.flush();
        const sbi = try pair.server_conn.acceptBi();
        var s_send: ?*anyopaque = null;
        var s_recv: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.server_ffi, sbi, &s_send, &s_recv));
        defer iroh_send_stream_reap(s_send);
        defer iroh_recv_stream_reap(s_recv);
        const recv_box: *FfiRecvStream = @ptrCast(@alignCast(s_recv.?));
        if (comptime zig_iroh.transport_factory.productEngine() == .noq) {
            const recv_impl = recv_box.stream.impl;
            const entry = recv_impl.entry orelse return error.TestUnexpectedResult;
            entry.driver.stopStream(recv_impl.stream_id, 42) catch return error.TestUnexpectedResult;
            pair.server_ep.inner.noqPtr().pumpForTest() catch {};
        } else {
            try pair.server_ep.inner.picoquicPtr().testStopSendingWithCode(recv_box.stream.impl, 42);
        }
        var waited: usize = 0;
        while (waited < 3_000) : (waited += 1) {
            pair.pumpBoth() catch {};
            if (send_box.stream.pendingFailure() != null) break;
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(send_box.stream.pendingFailure() != null);
        var n2: usize = 99;
        const rc = iroh_send_stream_write(raw_send, "x", 1, &n2);
        try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc);
        try std.testing.expectEqual(@as(usize, 0), n2);
        try std.testing.expect(std.mem.find(u8, std.mem.span(iroh_ffi_last_error()), "StreamReset") != null);

        // Closing the connection does not take the reason away.
        pair.client_conn.closeDefault();
        n2 = 99;
        const rc_closed = iroh_send_stream_write(raw_send, "x", 1, &n2);
        try std.testing.expectEqual(@as(usize, 0), n2);
        try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc_closed);
        try std.testing.expect(std.mem.find(u8, std.mem.span(iroh_ffi_last_error()), "StreamReset") != null);
    }

    // (4) a lost connection (local close): a one-byte write fails.
    {
        var pair = try FfiTestPair.init(allocator, io, 0xD3, 0xD4);
        defer pair.deinit();
        const cbi = try pair.client_conn.openBi();
        var raw_send: ?*anyopaque = null;
        var raw_recv: ?*anyopaque = null;
        try std.testing.expectEqual(@as(c_int, IROH_OK), boxBi(pair.client_ffi, cbi, &raw_send, &raw_recv));
        defer iroh_send_stream_reap(raw_send);
        defer iroh_recv_stream_reap(raw_recv);
        pair.client_conn.closeDefault();
        const send_box: *FfiSendStream = @ptrCast(@alignCast(raw_send.?));
        var waited: usize = 0;
        while (waited < 3_000) : (waited += 1) {
            if (send_box.stream.pendingFailure() != null) break;
            io.sleep(.fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(send_box.stream.pendingFailure() != null);
        var n: usize = 99;
        const rc = iroh_send_stream_write(raw_send, "x", 1, &n);
        try std.testing.expectEqual(@as(c_int, IROH_ERR_IO), rc);
        try std.testing.expectEqual(@as(usize, 0), n);
        try std.testing.expect(std.mem.find(u8, std.mem.span(iroh_ffi_last_error()), "ConnectionLost") != null);
    }
}
