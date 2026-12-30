//! Engine-blind transport contract and product-monomorphized seam.
//!
//! `Seam(engine.bundle)` is the only product-specific transport surface shared
//! code may use. It resolves directly to the selected engine at comptime: no
//! runtime union, tag, vtable, or legacy module survives the S7 cutover.

const std = @import("std");
const build_options = @import("build_options");
const key = @import("key.zig");
const addr = @import("addr.zig");
const tls = @import("tls_contract.zig");
const path_observability = @import("path_observability.zig");

pub const Error = error{
    ConnectionLost,
    StreamReset,
    Timeout,
    NotConnected,
    OutOfMemory,
    /// L6 T1-3: the endpoint's configured `expected_peer` pin does not match
    /// the dialed peer; peer policy is enforced, never silently dropped.
    ExpectedPeerMismatch,
    /// No stream credit or endpoint handle capacity is available for an open,
    /// or the local engine budget is exhausted. A recoverable condition: the
    /// connection stays healthy. Poll/pump (`pollOnce`) to let pending
    /// MAX_STREAMS/ACK work advance before retrying.
    StreamLimit,
    /// The stream is live in the engine no longer (finished/retired same
    /// generation): a write, finish or stop on a closed stream is misuse of a
    /// healthy connection, distinct from a stale reused handle (`NotConnected`).
    StreamClosed,
    /// L6 FR1 R4: an explicit per-dial ALPN offer was empty/over the bounded
    /// capacity or carried an empty/oversize protocol — rejected loudly at the
    /// shared seam, never silently truncated by an engine.
    InvalidAlpn,
};

/// Answer of `SendStream.stopped()`: the peer acknowledged every byte and
/// the end of the stream (`stopped_by_peer == false`), or the peer stopped
/// the stream with its application error `code` (`stopped_by_peer == true`;
/// 0 is a legal code).
pub const StoppedInfo = struct {
    stopped_by_peer: bool,
    code: u64,
};

pub const CongestionController = enum { unknown, new_reno, cubic, bbr3 };

pub const ConnectionStats = struct {
    smoothed_rtt_ns: ?i64 = null,
    latest_rtt_ns: ?i64 = null,
    path_mtu: ?u16 = null,
    congestion_window: ?u64 = null,
    bytes_in_flight: ?u64 = null,
    congestion_controller: CongestionController = .unknown,
    app_limited_acks: u64 = 0,
    spurious_congestion_events: u64 = 0,
    abandoned_recv_bytes: u64 = 0,
    pto_events: u64 = 0,
    retransmits: u64 = 0,
    cc_limited: u64 = 0,
    handshake_confirmed: bool = false,
    pacing_rate: ?u64 = null,
};

/// RFC 7301 bounds a negotiated ALPN at 255 bytes; both engines retain the
/// negotiated value in a 64-byte wrapper field and reject configured ALPNs
/// longer than 64, so 64 is the complete bounded result size.
pub const max_alpn_len: usize = 64;
/// FR1 R4: bounded per-dial ALPN offer capacity shared by every engine
/// (shared/endpoint.zig `max_alpns`, both TLS backends and the picoquic
/// ClientHello scratch). Offers beyond it are rejected, never truncated.
pub const max_alpn_count: usize = 8;

/// True when `offer` is a complete, valid explicit ALPN offer.
fn validAlpnOffer(offer: []const []const u8) bool {
    if (offer.len == 0 or offer.len > max_alpn_count) return false;
    for (offer) |a| {
        if (a.len == 0 or a.len > max_alpn_len) return false;
    }
    return true;
}

/// FR3c: owned, bounded negotiated-ALPN snapshot returned BY VALUE from
/// `Connection.alpn()`. The accessor copies the engine's retained ALPN under
/// its lock (noq) or on its event loop (pico) before returning, so the value
/// never aliases reusable connection-slot storage and stays valid for as long
/// as the caller keeps it (across close, slot reclaim/reuse, and handle
/// copies). A same-generation closed tombstone returns its own snapshot;
/// stale/zero/poisoned/stopped-loop handles return null.
pub const Alpn = struct {
    storage: [max_alpn_len]u8 = undefined,
    len: usize = 0,

    /// Copy up to `max_alpn_len` bytes into an owned by-value snapshot.
    pub fn fromSlice(bytes: []const u8) Alpn {
        var out: Alpn = .{};
        const n = @min(bytes.len, max_alpn_len);
        if (n != 0) @memcpy(out.storage[0..n], bytes[0..n]);
        out.len = n;
        return out;
    }

    /// The owned negotiated ALPN bytes.
    pub fn slice(self: *const Alpn) []const u8 {
        return self.storage[0..self.len];
    }
};

// Internal spellings avoid a declaration-name ambiguity inside the generated
// public seam, whose historic surface itself exports `Error` and
// `ConnectionStats`.
const contract_error = Error;
const contract_stopped_info = StoppedInfo;
const contract_alpn = Alpn;
const contract_congestion_controller = CongestionController;
const contract_connection_stats = ConnectionStats;
const contract_congestion_kind = CongestionKind;
const contract_inbound_uni_event = InboundUniEvent;

/// Engine-axis identity. Kept engine-blind so the product door can expose the
/// historic factory selection API without an engine path import from shared.
pub const EngineId = enum { picoquic, noq };

/// Selection enum for the noq congestion controller. Picoquic accepts it in
/// the stable factory Options shape and preserves its historic no-op behavior.
pub const CongestionKind = enum { new_reno, cubic, bbr3 };

pub const InboundUniChunk = struct {
    stream_id: u64,
    bytes: []const u8,
    fin: bool,
};

pub const InboundUniEvent = union(enum) {
    chunk: InboundUniChunk,
    /// Known API limitation (design §6.3): a reset event carries only the
    /// stream id, not the application reset error code. Use the receive-handle
    /// API (`RecvStream.resetCode()`) when the code is required.
    reset: u64,
};

/// Engine-neutral relay datagram contract. The concrete DERP adapters remain
/// in `shared/transport/relay_fallback.zig`; engines and the door share this
/// exact declaration without introducing a shared-root import cycle.
pub const RelayDatagram = struct {
    src: key.NodeId,
    data: []u8,
};

pub const RelayClient = struct {
    context: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        send: *const fn (*anyopaque, key.NodeId, []const u8) contract_error!void,
        recv: *const fn (*anyopaque, []u8) contract_error!?RelayDatagram,
    };

    pub fn send(self: RelayClient, dst: key.NodeId, data: []const u8) contract_error!void {
        return self.vtable.send(self.context, dst, data);
    }

    pub fn recv(self: RelayClient, buffer: []u8) contract_error!?RelayDatagram {
        return self.vtable.recv(self.context, buffer);
    }
};

/// Per-engine product composition bundle. Each engine root materializes one;
/// `Seam` is instantiated by the product door with that selected bundle.
pub const EngineBundle = struct {
    ConnImpl: type,
    SendImpl: type,
    RecvImpl: type,
    Endpoint: type,
    /// Engine-owned static helpers for the stable factory namespace.
    Factory: type,
    /// Per-engine caller-owned stream IO adapter helper (usually
    /// `StreamAdaptersOf(E.SendImpl, E.RecvImpl)`). Supplies the public
    /// `SendWriter`/`RecvReader` value types and the engine's drain/fill hooks.
    StreamAdapters: type,
    engine: EngineId,
    relay_datagram_capacity: usize,
};

/// True when the engine's stream adapter carries a separate generation cookie
/// alongside its handle token. Noq does (generation checked under pump_mu).
/// Picoquic encodes stream identity in the opaque handle token's process-wide
/// slot generation, so it has no separate handle generation field: this is
/// false and `live()` folds to `true` — SendStream/RecvStream stay
/// pointer-sized.
fn streamHandleHasGeneration(comptime Impl: type) bool {
    return @hasDecl(Impl, "has_stream_generation") and Impl.has_stream_generation;
}

fn StreamGeneration(comptime Impl: type) type {
    return if (streamHandleHasGeneration(Impl)) u64 else void;
}

fn streamGenerationDefault(comptime Impl: type) StreamGeneration(Impl) {
    return if (streamHandleHasGeneration(Impl)) 0 else {};
}

/// True when the engine's connection wrapper carries a `generation: u64` and
/// `slot_index: u16` handle identity copied by value at `bind` (FR3 §3.3).
/// Both engines opt in; the capability check keeps `Connection.bind` valid
/// for any Seam bundle that never binds.
fn connHandleHasIdentity(comptime Impl: type) bool {
    return @hasDecl(Impl, "has_conn_identity") and Impl.has_conn_identity;
}

/// Caller-owned stream IO adapters (A2 v2.1 H5 / N6).
///
/// `SendWriter` and `RecvReader` are the ONE public adapter type per direction
/// in the Seam. The caller owns the adapter value AND its backing buffer: the
/// adapter stores no pointer into itself, so returning/copying it before use is
/// safe, and the buffer must stay alive while the interface is used. Copying an
/// adapter AFTER buffered writes is a caller error: both copies track the same
/// `buffer[0..end]` and each may drain it (duplicate bytes) or strand the
/// other's tail; keep one adapter per stream operation.
///
/// The adapters' vtables contain only static functions; they recover the
/// adapter with `@fieldParentPtr("interface", ...)` and call the engine hooks
/// `SendImpl.pubAdapterDrain` / `pubAdapterFlush` / `pubAdapterFinish` and
/// `RecvImpl.pubAdapterFill`, which validate the captured generation under the
/// engine's lock before touching engine state and fail closed on a stale copy.
/// A zero-length buffer installs an explicit failing vtable (std treats a
/// zero-length writer buffer as unbuffered, `std/Io/Writer.zig:15`).
pub fn StreamAdaptersOf(comptime SendImpl: type, comptime RecvImpl: type) type {
    return struct {
        const Self = @This();
        const SGen = StreamGeneration(SendImpl);
        const RGen = StreamGeneration(RecvImpl);

        pub const SendWriter = struct {
            interface: std.Io.Writer,
            send: *SendImpl,
            generation: SGen,

            /// The caller-owned `std.Io.Writer` over the caller buffer. Small
            /// writes stay in the buffer without acquiring engine locks; only
            /// drain/flush/finish reach the engine.
            ///
            /// Writes after a wait limit runs out: the engine's drain reports
            /// how many bytes it took, and this adapter keeps the untaken
            /// rest buffered (a partial slice counts in the returned count).
            /// `flush()` and `write()` can therefore be repeated after a
            /// timeout without loss or doubling. `writeAll()` of more bytes
            /// than the adapter buffer cannot: `std.Io.Writer.writeAll` does
            /// not say how far it came before `error.WriteFailed` — use
            /// `write()` in a loop that advances by the returned count, or
            /// keep each write within the buffer and repeat the flush.
            /// After a failed write of several pieces the number of bytes
            /// taken is not known; a caller who needs the count writes piece
            /// by piece.
            pub fn writer(self: *SendWriter) *std.Io.Writer {
                return &self.interface;
            }

            /// Flush this adapter's buffered bytes and pump once. Validates the
            /// captured generation and terminal reset; the caller-owned
            /// interface is flushed OUTSIDE the engine lock (the lock is
            /// non-recursive). Repeatable after a timeout without loss or
            /// doubling (see `writer`).
            pub fn flush(self: *SendWriter) contract_error!void {
                return SendImpl.pubAdapterFlush(self.send, self.generation, &self.interface);
            }
        };

        pub const RecvReader = struct {
            interface: std.Io.Reader,
            recv: *RecvImpl,
            generation: RGen,

            /// The caller-owned `std.Io.Reader` over the caller buffer. Keep
            /// the adapter and its buffer alive for the whole read sequence:
            /// a fill may stage more bytes into the buffer than one call asks
            /// for.
            ///
            /// Reads after a wait limit runs out: a timed-out fill can be
            /// repeated without loss, but `readSliceShort` / `readVec` over
            /// several fills loses its count when a later fill times out
            /// (`std.Io.Reader` returns `error.ReadFailed` without saying how
            /// many bytes it already took). To resume after a timeout, fill
            /// once (`fillMore()`) and take what is buffered (`buffered()`),
            /// or read only up to the bytes already buffered.
            ///
            /// How a read ends:
            ///  - `error.EndOfStream` (a 0-byte `readSliceShort` result): the
            ///    peer's FIN was read to the end. This is the ONE clean end.
            ///    It includes the read that drains the final bytes of a
            ///    FIN-bearing stream (the end is settled with those bytes) and
            ///    a successful local `stop()` (EndOfStream unless a peer reset
            ///    was observed before the stop). Later reads through the same
            ///    reader stay EndOfStream even after the slot is reused.
            ///  - `error.ReadFailed`: every other end — our own connection
            ///    close, peer close or loss without FIN, peer reset, a
            ///    dead/abandoned endpoint, a stale handle whose slot was reused,
            ///    or a wait limit set with `RecvStream.setTimeout` running
            ///    out. Ask `RecvStream.pendingFailure()` for the reason. The
            ///    answer is stable on re-reads, except after a read timeout:
            ///    the stream lives on, and the next read continues where the
            ///    last one stopped (on both engines).
            /// Bytes already staged in the reader's own buffer before the end
            /// stay readable.
            pub fn reader(self: *RecvReader) *std.Io.Reader {
                return &self.interface;
            }
        };

        /// Construct a caller-owned send adapter over `buffer`.
        pub fn writer(send: *SendImpl, generation: SGen, buffer: []u8) SendWriter {
            if (buffer.len == 0) {
                return .{
                    .interface = .{
                        .vtable = &failing_writer_vtable,
                        .buffer = buffer[0..0],
                        .end = 0,
                    },
                    .send = send,
                    .generation = generation,
                };
            }
            return .{
                .interface = .{
                    .vtable = &send_writer_vtable,
                    .buffer = buffer,
                    .end = 0,
                },
                .send = send,
                .generation = generation,
            };
        }

        /// Construct a caller-owned receive adapter over `buffer`.
        pub fn reader(recv: *RecvImpl, generation: RGen, buffer: []u8) RecvReader {
            if (buffer.len == 0) {
                return .{
                    .interface = .{
                        .vtable = &failing_reader_vtable,
                        .buffer = buffer[0..0],
                        .seek = 0,
                        .end = 0,
                    },
                    .recv = recv,
                    .generation = generation,
                };
            }
            return .{
                .interface = .{
                    .vtable = &recv_reader_vtable,
                    .buffer = buffer,
                    .seek = 0,
                    .end = 0,
                },
                .recv = recv,
                .generation = generation,
            };
        }

        /// Engine drain hook: push bytes into the engine for this generation.
        /// Returns bytes consumed (`bytes.len`) or `error.WriteFailed` on a
        /// stale/failed identity.
        pub fn drain(send: *SendImpl, generation: SGen, bytes: []const u8) std.Io.Writer.Error!usize {
            return SendImpl.pubAdapterDrain(send, generation, bytes);
        }

        /// Engine fill hook: read into `dest` for this generation. Returns the
        /// byte count, `error.EndOfStream` at EOF, or `error.ReadFailed` on a
        /// stale/failed identity.
        pub fn fill(recv: *RecvImpl, generation: RGen, dest: []u8) std.Io.Reader.StreamError!usize {
            return RecvImpl.pubAdapterFill(recv, generation, dest);
        }

        /// Validate and finish through the EXACT caller-owned adapter:
        /// `out.send == send` (N6.1) and the generations match. Bytes buffered
        /// in any other adapter are not flushed or treated as finished.
        pub fn finish(send: *SendImpl, generation: SGen, out: *SendWriter) contract_error!void {
            if (@intFromPtr(out.send) != @intFromPtr(send)) return error.NotConnected;
            if (comptime streamHandleHasGeneration(SendImpl)) {
                if (out.generation != generation) return error.NotConnected;
            }
            return SendImpl.pubAdapterFinish(send, generation, out.send, out.generation, &out.interface);
        }

        fn sendWriterDrain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
            const adapter: *SendWriter = @alignCast(@fieldParentPtr("interface", w));
            // N6.2: copying an adapter after buffered writes is a caller error;
            // these cheap invariants catch a moved/overrun buffer cheaply.
            std.debug.assert(w.buffer.len != 0);
            std.debug.assert(w.end <= w.buffer.len);
            // A short drain is legal (`std.Io.Writer` allows drain to return
            // fewer bytes than offered; `write` then returns that count and
            // `writeAll` calls again): the engine took exactly the returned
            // bytes, so only those leave the buffer / the offered slices.
            if (w.end > 0) {
                const taken = try Self.drain(adapter.send, adapter.generation, w.buffer[0..w.end]);
                if (taken < w.end) {
                    // Buffered bytes that were not taken stay in the buffer,
                    // moved to its front for the next drain.
                    const rest = w.end - taken;
                    std.mem.copyForwards(u8, w.buffer[0..rest], w.buffer[taken..w.end]);
                    w.end = rest;
                    return 0;
                }
                w.end = 0;
            }
            var consumed: usize = 0;
            for (data[0 .. data.len - 1]) |bytes| {
                if (bytes.len == 0) continue;
                const taken = try Self.drain(adapter.send, adapter.generation, bytes);
                consumed += taken;
                if (taken < bytes.len) return consumed;
            }
            const pattern = data[data.len - 1];
            if (pattern.len != 0) {
                var repeat: usize = 0;
                while (repeat < splat) : (repeat += 1) {
                    const taken = try Self.drain(adapter.send, adapter.generation, pattern);
                    consumed += taken;
                    if (taken < pattern.len) return consumed;
                }
            }
            return consumed;
        }

        fn sendWriterRebase(w: *std.Io.Writer, preserve: usize, minimum_len: usize) std.Io.Writer.Error!void {
            if (minimum_len > w.buffer.len -| preserve) return error.WriteFailed;
            return std.Io.Writer.defaultRebase(w, preserve, minimum_len);
        }

        const send_writer_vtable: std.Io.Writer.VTable = .{
            .drain = sendWriterDrain,
            .rebase = sendWriterRebase,
        };

        fn failingWriterDrain(_: *std.Io.Writer, _: []const []const u8, _: usize) std.Io.Writer.Error!usize {
            return error.WriteFailed;
        }

        fn failingWriterRebase(_: *std.Io.Writer, _: usize, _: usize) std.Io.Writer.Error!void {
            return error.WriteFailed;
        }

        fn failingWriterFlush(_: *std.Io.Writer) std.Io.Writer.Error!void {
            return error.WriteFailed;
        }

        const failing_writer_vtable: std.Io.Writer.VTable = .{
            .drain = failingWriterDrain,
            .rebase = failingWriterRebase,
            .flush = failingWriterFlush,
        };

        fn recvReaderStream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
            const adapter: *RecvReader = @alignCast(@fieldParentPtr("interface", r));
            std.debug.assert(r.buffer.len != 0);
            // writableSliceGreedy flushes the destination to guarantee
            // capacity; take it before the engine lock so no writer callback
            // runs under a non-recursive engine mutex.
            const dest = limit.slice(try w.writableSliceGreedy(1));
            // An engine that releases the slot with the final data can
            // switch this reader to EOF before another stream reuses it.
            const n = if (comptime @hasDecl(RecvImpl, "fillForReader"))
                try adapter.recv.fillForReader(adapter.generation, dest, r)
            else
                try Self.fill(adapter.recv, adapter.generation, dest);
            w.advance(n);
            return n;
        }

        fn failingReaderStream(_: *std.Io.Reader, _: *std.Io.Writer, _: std.Io.Limit) std.Io.Reader.StreamError!usize {
            return error.ReadFailed;
        }

        fn failingReaderDiscard(_: *std.Io.Reader, _: std.Io.Limit) std.Io.Reader.Error!usize {
            return error.ReadFailed;
        }

        const failing_reader_vtable: std.Io.Reader.VTable = .{
            .stream = failingReaderStream,
            .discard = failingReaderDiscard,
        };

        const recv_reader_vtable: std.Io.Reader.VTable = .{
            .stream = recvReaderStream,
        };
    };
}

/// Bind the frozen public transport/factory surface to one selected engine.
/// `E.engine` is comptime-known, so every conditional below collapses to the
/// same straight-line calls the old mono factory selected, with no runtime
/// dispatch residue.
pub fn Seam(comptime E: EngineBundle) type {
    return struct {
        const Self = @This();

        pub const NodeId = key.NodeId;
        pub const EndpointAddr = addr.EndpointAddr;
        pub const NodeAddr = addr.NodeAddr;
        pub const TransportAddr = addr.TransportAddr;
        pub const RelayUrl = addr.RelayUrl;
        pub const CustomAddr = addr.CustomAddr;
        pub const Error = contract_error;
        pub const Stopped = contract_stopped_info;
        pub const CongestionController = contract_congestion_controller;
        pub const ConnectionStats = contract_connection_stats;
        /// Caller-owned stream IO adapters (A2 v2.1 H5 / N6.4: one public type
        /// per direction in the Seam, supplied by the selected engine).
        pub const SendWriter = E.StreamAdapters.SendWriter;
        pub const RecvReader = E.StreamAdapters.RecvReader;

        pub const SendStream = struct {
            impl: *E.SendImpl,
            /// Occupant cookie copied at `bind`. Matches
            /// `router_mod.ConnectionHandle.gen`: bump on free/reuse, never
            /// zero the slot cookie, 0 is unissuable. `void` on engines with
            /// no slot reuse so the handle stays one pointer.
            generation: StreamGeneration(E.SendImpl) = streamGenerationDefault(E.SendImpl),

            pub fn bind(impl: *E.SendImpl) SendStream {
                if (comptime streamHandleHasGeneration(E.SendImpl)) {
                    return .{ .impl = impl, .generation = impl.generation };
                }
                return .{ .impl = impl };
            }

            /// Construct a caller-owned writer adapter over `buffer` for THIS
            /// handle's generation. The caller owns the adapter and buffer; a
            /// zero-length buffer yields an explicit failing adapter.
            pub fn writer(self: SendStream, buffer: []u8) SendWriter {
                return E.StreamAdapters.writer(self.impl, self.generation, buffer);
            }
            pub fn pendingFailure(self: SendStream) ?contract_error {
                if (comptime streamHandleHasGeneration(E.SendImpl)) {
                    return self.impl.pubPendingFailure(self.generation);
                }
                return self.impl.pubPendingFailure();
            }
            pub fn resetCode(self: SendStream) ?u64 {
                if (comptime streamHandleHasGeneration(E.SendImpl)) {
                    return self.impl.pubResetCode(self.generation);
                }
                return self.impl.pubResetCode();
            }
            /// Flush the EXACT caller-owned adapter and queue this stream's FIN.
            /// Validates `out.send == impl` and the generation (N6.1); bytes
            /// buffered in a different caller-owned adapter are not flushed.
            /// Repeatable after a wait limit ran out: a later call resumes the
            /// wait for the FIN this generation already queued, and once the end
            /// went out it succeeds if this adapter holds no buffered bytes.
            /// Bytes buffered in the adapter are never sent after the end: that
            /// call fails with `StreamClosed`, as does any call after a
            /// successful finish. Two callers that both wait for the same
            /// queued end both succeed when it goes out.
            pub fn finish(self: SendStream, out: *SendWriter) contract_error!void {
                return E.StreamAdapters.finish(self.impl, self.generation, out);
            }
            /// Wait until the peer has acknowledged every byte and the end of
            /// this stream (returns `stopped_by_peer = false`), or the peer
            /// stopped the stream (returns `stopped_by_peer = true` with the
            /// peer's code, also when that happened before this call). Fails
            /// with `ConnectionLost` when the connection is lost or closed
            /// first: an end the peer acknowledged (even in the same packet
            /// or batch as its close) counts as acknowledged, a stream still
            /// unacknowledged when the connection went is lost.
            /// `StreamReset` when the stream was reset by ourselves
            /// (Rust iroh reports "not stopped" there; this contract reports
            /// the reset stream's error instead), `Timeout` when the wait
            /// limit set by `setTimeout` ran out (the call may be repeated),
            /// and `NotConnected` for a stale handle: a reused or retired slot
            /// that is not this stream, and an ended handle whose slot has
            /// already kept the answers of the next two streams (only the
            /// last two answers stay in a place; a call already waiting for
            /// its answer is handed it directly and keeps it). May be
            /// called before `finish()` (then it waits until one of the above
            /// happens), after `finish()`, more than once, and from another
            /// thread than the writer's. A waiting `stopped()` call does not
            /// keep the send place from a new stream: the place is reused
            /// once the stream is settled. No call may be inside `stopped()`
            /// when the endpoint is freed: as for `finish()` and reads, close
            /// the endpoint and join every thread using it before `deinit`
            /// (it does not wake a parked caller).
            pub fn stopped(self: SendStream) contract_error!StoppedInfo {
                if (comptime streamHandleHasGeneration(E.SendImpl)) {
                    return self.impl.pubStopped(self.generation);
                }
                return self.impl.pubStopped();
            }
            pub fn reset(self: SendStream) void {
                if (comptime streamHandleHasGeneration(E.SendImpl)) {
                    self.impl.pubReset(self.generation);
                    return;
                }
                self.impl.pubReset();
            }
            pub fn resetWithCode(self: SendStream, code: u64) void {
                if (comptime streamHandleHasGeneration(E.SendImpl)) {
                    self.impl.pubResetWithCode(self.generation, code);
                    return;
                }
                self.impl.pubResetWithCode(code);
            }
            /// Limit the waits on this send handle: a write that waits for
            /// stream-buffer room, `finish`, and `stopped`. `null` clears the
            /// limit, so a wait ends only when it can progress, the peer
            /// resets/stops the stream, the connection is lost or closed, or
            /// the endpoint closes. When a limit runs out the wait returns
            /// `Timeout` (the writer adapter reports `WriteFailed` and
            /// `pendingFailure()` reports `error.Timeout`); the stream is not
            /// broken and later writes continue where this one stopped.
            pub fn setTimeout(self: SendStream, timeout_ns: ?i64) void {
                if (comptime streamHandleHasGeneration(E.SendImpl)) {
                    self.impl.pubSetTimeout(self.generation, timeout_ns);
                    return;
                }
                self.impl.pubSetTimeout(timeout_ns);
            }
        };

        pub const RecvStream = struct {
            impl: *E.RecvImpl,
            generation: StreamGeneration(E.RecvImpl) = streamGenerationDefault(E.RecvImpl),

            /// **Receive-stream terminal-consumption obligation (design §8.1):**
            /// A receive stream must be read through terminal delivery (EOF or
            /// reset observed) or explicitly stopped (`stop()`). Dropping the
            /// handle without either action does not release engine stream
            /// credit, and the peer's slot/credit stays pinned until one of
            /// those happens. For bidi streams the send half must also settle
            /// before the engine slot is reusable.
            pub fn bind(impl: *E.RecvImpl) RecvStream {
                if (comptime streamHandleHasGeneration(E.RecvImpl)) {
                    return .{ .impl = impl, .generation = impl.generation };
                }
                return .{ .impl = impl };
            }

            /// Construct a caller-owned reader adapter over `buffer` for THIS
            /// handle's generation. Keep the adapter and its buffer alive for
            /// the whole read sequence; a zero-length buffer yields an explicit
            /// failing adapter.
            pub fn reader(self: RecvStream, buffer: []u8) RecvReader {
                return E.StreamAdapters.reader(self.impl, self.generation, buffer);
            }
            pub fn stop(self: RecvStream) contract_error!void {
                if (comptime streamHandleHasGeneration(E.RecvImpl)) {
                    return self.impl.pubStop(self.generation);
                }
                return self.impl.pubStop();
            }
            /// The peer's reset code. A read that fails because of the reset gives
            /// the stream's place back to the connection. On noq a new stream
            /// takes it over when no place without a code is free, and the code
            /// is gone then (null): ask right after the failed read.
            pub fn resetCode(self: RecvStream) ?u64 {
                if (comptime streamHandleHasGeneration(E.RecvImpl)) {
                    return self.impl.pubResetCode(self.generation);
                }
                return self.impl.pubResetCode();
            }
            /// Limit the waits on this receive handle: a read that waits for
            /// the peer's next bytes. `null` clears the limit, so a read ends
            /// only when bytes or the end arrive, `stop()` is called, the
            /// connection is lost or closed, or the endpoint closes. When a
            /// limit runs out the reader reports `ReadFailed` and this call
            /// reports `error.Timeout`; the stream is not broken and the next
            /// read continues where the last one stopped.
            pub fn setTimeout(self: RecvStream, timeout_ns: ?i64) void {
                if (comptime streamHandleHasGeneration(E.RecvImpl)) {
                    self.impl.pubSetTimeout(self.generation, timeout_ns);
                    return;
                }
                self.impl.pubSetTimeout(timeout_ns);
            }
            /// Why the last read failed (the `std.Io.Reader` interface can only
            /// say `ReadFailed`): `error.Timeout` when a limit set by
            /// `setTimeout` ran out, `error.StreamReset` when the peer reset
            /// the stream, `error.ConnectionLost` when the connection was lost
            /// or closed, `error.NotConnected` for a stale handle. Null when no
            /// read failed (including a clean end and a local `stop()`).
            pub fn pendingFailure(self: RecvStream) ?contract_error {
                if (comptime streamHandleHasGeneration(E.RecvImpl)) {
                    return self.impl.pubPendingFailure(self.generation);
                }
                return self.impl.pubPendingFailure();
            }
        };

        pub const BiStream = struct {
            send: SendStream,
            recv: RecvStream,
        };

        pub const Connection = struct {
            impl: *E.ConnImpl,
            /// Occupant cookie copied at `bind`: the engine connection-wrapper
            /// generation, 0 = never issued. Every operation forwards THIS
            /// cookie; it must never be replaced by a freshly read
            /// `impl.generation`.
            generation: u64 = 0,
            /// Stable wrapper slot index copied at `bind` so caller threads
            /// can submit (slot, generation) commands without reading mutable
            /// wrapper state.
            slot_index: u16 = 0,
            /// FR3c: owned by-value negotiated-ALPN snapshot type returned by
            /// `alpn()`. Reachable as `Connection.Alpn` through the door.
            pub const Alpn = contract_alpn;

            pub fn bind(impl: *E.ConnImpl) Connection {
                if (comptime connHandleHasIdentity(E.ConnImpl)) {
                    return .{ .impl = impl, .generation = impl.generation, .slot_index = impl.slot_index };
                }
                return .{ .impl = impl };
            }

            pub fn openBi(self: Connection) contract_error!BiStream {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubOpenBi(self.generation, self.slot_index);
                return self.impl.pubOpenBi();
            }
            pub fn acceptBi(self: Connection) contract_error!BiStream {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubAcceptBi(self.generation, self.slot_index);
                return self.impl.pubAcceptBi();
            }
            pub fn openUni(self: Connection) contract_error!SendStream {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubOpenUni(self.generation, self.slot_index);
                return self.impl.pubOpenUni();
            }
            pub fn acceptUni(self: Connection) contract_error!RecvStream {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubAcceptUni(self.generation, self.slot_index);
                return self.impl.pubAcceptUni();
            }
            /// Limit the waits on this connection's stream accepts (`acceptBi`
            /// and `acceptUni`). `null` clears the limit, so an accept waits
            /// until a stream arrives, the connection is lost or closed, or
            /// the endpoint closes. When the limit runs out the accept returns
            /// `error.Timeout`; nothing is lost and a later accept continues.
            pub fn setAcceptTimeout(self: Connection, timeout_ns: ?i64) void {
                if (comptime connHandleHasIdentity(E.ConnImpl)) {
                    self.impl.pubSetAcceptTimeout(self.generation, self.slot_index, timeout_ns);
                    return;
                }
                self.impl.pubSetAcceptTimeout(timeout_ns);
            }
            pub fn remoteNodeId(self: Connection) NodeId {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubRemoteNodeId(self.generation, self.slot_index);
                return self.impl.pubRemoteNodeId();
            }
            /// FR3c: owned by-value negotiated-ALPN snapshot (never a slice
            /// into reusable wrapper-slot storage). Same-generation closed
            /// tombstone returns its own retained ALPN; stale/zero/poisoned
            /// handles return null.
            pub fn alpn(self: Connection) ?contract_alpn {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubAlpn(self.generation, self.slot_index);
                return self.impl.pubAlpn();
            }
            pub fn remoteAddress(self: Connection) ?std.Io.net.IpAddress {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubRemoteAddress(self.generation, self.slot_index);
                return self.impl.pubRemoteAddress();
            }
            /// Close with the historical default application code and reason.
            pub fn close(self: Connection) void {
                if (comptime connHandleHasIdentity(E.ConnImpl)) {
                    self.impl.pubClose(self.generation, self.slot_index);
                    return;
                }
                self.impl.pubClose();
            }
            /// Close with a peer-visible QUIC application error code and reason.
            pub fn closeWith(self: Connection, error_code: u64, reason: []const u8) void {
                if (comptime connHandleHasIdentity(E.ConnImpl)) {
                    self.impl.pubCloseWith(self.generation, self.slot_index, error_code, reason);
                    return;
                }
                self.impl.pubCloseWith(error_code, reason);
            }
            pub fn io(self: Connection) std.Io {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubIo(self.generation, self.slot_index);
                return self.impl.pubIo();
            }
            pub fn stats(self: Connection) contract_connection_stats {
                if (comptime connHandleHasIdentity(E.ConnImpl)) return self.impl.pubStats(self.generation, self.slot_index);
                return self.impl.pubStats();
            }
        };

        /// Per-connection connect options carried through the comptime seam.
        pub const ConnectOptions = struct {
            /// L6 T2-9 per-dial ALPN candidate offer (primary first). Empty =
            /// the endpoint's configured ALPN set. The engine copies what it
            /// needs before returning; the slice is borrowed for the call only.
            alpn_offer: []const []const u8 = &.{},
        };

        pub const Transport = struct {
            impl: *E.Endpoint,

            pub fn connect(self: Transport, peer: NodeAddr) contract_error!Connection {
                return self.impl.pubConnect(peer);
            }
            /// L6 T2-9: dial with a per-connection ALPN offer carried through
            /// the seam (never mutating endpoint-global ALPN storage). FR1 R4:
            /// an over-limit or invalid explicit offer is rejected with
            /// `error.InvalidAlpn` here, never silently truncated.
            pub fn connectWithOptions(self: Transport, peer: NodeAddr, options: ConnectOptions) contract_error!Connection {
                if (options.alpn_offer.len == 0) return self.impl.pubConnect(peer);
                if (!validAlpnOffer(options.alpn_offer)) return error.InvalidAlpn;
                return self.impl.pubConnectWithAlpn(peer, options.alpn_offer);
            }
            pub fn accept(self: Transport) contract_error!Connection {
                return self.impl.pubAccept();
            }
            pub fn localNodeId(self: Transport) NodeId {
                return self.impl.pubLocalNodeId();
            }
            pub fn io(self: Transport) std.Io {
                return self.impl.pubIo();
            }
        };

        /// The historic `transport.factory` namespace, now a direct product
        /// composition over `E` rather than a legacy ladder or union.
        pub const factory = struct {
            pub const SelectedPath = path_observability.SelectedPath;
            pub const Engine = EngineId;
            pub const TlsBackend = tls.Backend;
            pub const CongestionKind = contract_congestion_kind;
            pub const InboundUniEvent = contract_inbound_uni_event;
            pub const DatagramError = contract_error || error{
                DatagramTooLarge,
                DatagramUnsupported,
            };

            pub const Options = struct {
                bind_address: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) },
                expected_peer: ?key.NodeId = null,
                accept_unknown_peer: bool = true,
                certificate_public_key_override: ?key.NodeId = null,
                certificate_der_override: ?[]const u8 = null,
                retry: bool = false,
                tls_backend: TlsBackend = .picotls,
                congestion_kind: contract_congestion_kind = .cubic,
                certificate_request_signature_algorithms: ?[]const u16 = null,
                zero_rtt: bool = false,
                /// Drive the endpoint driver on a background thread so handshakes
                /// and stream progress do not depend on the caller pumping.
                /// NOTE: `gossip/quic_net.zig` `Node.initOptions` forces this to
                /// `true` regardless of the caller's value — a gossip Node's
                /// synchronous bootstrap dial cannot wait on the remote caller
                /// advancing its own pump (L8 FR2 item 5: say so here).
                background_pump: bool = false,
                /// S2b: multipath runtime opt-in (noq only; default OFF).
                /// The `-Dnoq_multipath` build flag is a hard ceiling over it.
                /// The picoquic branch ignores it; picoquic behavior is
                /// unchanged.
                enable_multipath: bool = false,
            };

            pub const AnyEndpoint = struct {
                const AnySelf = @This();

                inner: *E.Endpoint,

                pub fn engine(_: AnySelf) Engine {
                    return productEngine();
                }
                pub fn transport(self: AnySelf) Transport {
                    return self.inner.transport();
                }
                pub fn localAddress(self: AnySelf) std.Io.net.IpAddress {
                    return self.inner.localAddress();
                }
                /// True once the endpoint is closed, closing, or its transport
                /// is dead. Both engines carry the sticky `closing` flag; the
                /// picoquic endpoint additionally goes `broken` when its pump
                /// fails on a dead socket (`doPollAccept` then answers
                /// `error.ConnectionLost` forever, and the router's accept
                /// loop must end for that real end instead of spinning on it).
                /// The router's accept loop ends for this (or its own
                /// shutdown), never for a transient error.
                pub fn isClosedOrClosing(self: AnySelf) bool {
                    // Called from the router's accept-loop thread without the
                    // endpoint's lock: acquire pairs with the release stores
                    // that publish `closing` (both engines) and picoquic's
                    // `broken`.
                    if (comptime E.engine == .picoquic) {
                        return @atomicLoad(bool, &self.inner.closing, .acquire) or
                            @atomicLoad(bool, &self.inner.broken, .acquire);
                    }
                    return @atomicLoad(bool, &self.inner.closing, .acquire);
                }
                pub fn tlsBackend(self: AnySelf) TlsBackend {
                    if (comptime E.engine == .picoquic) return .picotls;
                    return self.inner.tlsBackend();
                }
                pub fn tryAcceptReady(self: AnySelf) contract_error!?Connection {
                    if (comptime E.engine == .picoquic) return E.Factory.tryAcceptReady(self.inner);
                    return self.inner.tryAcceptReady();
                }
                pub fn tryAcceptReadyZeroRtt(self: AnySelf) contract_error!?Connection {
                    if (comptime E.engine == .picoquic) return null;
                    return self.inner.tryAcceptReadyZeroRtt();
                }
                pub fn canOfferZeroRtt(self: AnySelf, peer: key.NodeId) bool {
                    if (comptime E.engine == .picoquic) return false;
                    return self.inner.canOfferZeroRtt(peer);
                }
                pub fn connectZeroRtt(self: AnySelf, peer: key.NodeId, ip: std.Io.net.IpAddress) contract_error!?Connection {
                    if (comptime E.engine == .picoquic) return null;
                    return self.inner.connectZeroRtt(peer, ip);
                }
                /// L6 T2-9: 0-RTT dial with a per-dial ALPN offer (noq only).
                /// FR1 R4: over-limit/invalid offers are rejected loudly.
                pub fn connectZeroRttWithAlpn(self: AnySelf, peer: key.NodeId, ip: std.Io.net.IpAddress, alpn_offer: []const []const u8) contract_error!?Connection {
                    if (comptime E.engine == .picoquic) return null;
                    if (alpn_offer.len == 0) return self.inner.connectZeroRtt(peer, ip);
                    if (!validAlpnOffer(alpn_offer)) return error.InvalidAlpn;
                    return self.inner.connectZeroRttWithAlpn(peer, ip, alpn_offer);
                }

                pub const SetAlpnsError = error{
                    InvalidAlpn,
                    OutOfMemory,
                    EndpointClosed,
                    PicoquicDisabled,
                    NoqDisabled,
                };

                pub fn setAlpns(self: AnySelf, alpns: []const []const u8) SetAlpnsError!void {
                    if (comptime E.engine == .picoquic) return E.Factory.setAlpns(self.inner, alpns);
                    return self.inner.setAlpns(alpns);
                }
                pub fn pollOnce(self: AnySelf) contract_error!void {
                    return self.inner.pollOnce();
                }
                pub fn connectionIsClosed(_: AnySelf, conn: Connection) bool {
                    return E.Factory.connectionIsClosed(conn);
                }
                pub fn connectionTryAcceptBi(_: AnySelf, conn: Connection) contract_error!?BiStream {
                    if (comptime E.engine == .picoquic) return null;
                    return E.Factory.connectionTryAcceptBi(conn);
                }
                pub fn sendQueueFinish(_: AnySelf, send: SendStream, out: *SendWriter) contract_error!void {
                    if (comptime E.engine == .picoquic) {
                        // N9: validate the adapter belongs to this stream BEFORE
                        // flushing it (parity with the noq factory, which
                        // rejects a foreign adapter before any engine call).
                        if (@intFromPtr(out.send) != @intFromPtr(send.impl)) return error.NotConnected;
                        try out.flush();
                        return send.finish(out);
                    }
                    return E.Factory.sendQueueFinish(send, out);
                }
                pub fn sendPollFinishComplete(_: AnySelf, send: SendStream) contract_error!bool {
                    if (comptime E.engine == .picoquic) return true;
                    return E.Factory.sendPollFinishComplete(send);
                }
                /// Non-waiting bounded hand-off (gossip slow-reader): takes as
                /// many of `bytes` as fit while the engine holds at most
                /// `max_held` bytes of this stream that are still waiting;
                /// returns how many it took (0 is a normal answer). Never
                /// waits for the peer. A stream that was reset, finished or
                /// whose connection is gone is an error, as for a write.
                pub fn sendSome(_: AnySelf, send: SendStream, bytes: []const u8, max_held: usize) contract_error!usize {
                    return E.Factory.sendSome(send, bytes, max_held);
                }
                pub fn nextInboundUniEvent(_: AnySelf, conn: Connection, buffer: []u8) contract_error!?contract_inbound_uni_event {
                    return E.Factory.connectionNextInboundUniEvent(conn, buffer);
                }
                pub fn closeAllConnections(self: AnySelf) void {
                    if (comptime E.engine == .picoquic) return E.Factory.closeAllConnections(self.inner);
                    return self.inner.closeAllConnections();
                }
                /// FR3 R2 (revised): sticky final-close publication.
                /// Separate from `closeAllConnections` (live-endpoint
                /// primitive). The facade's `close()` calls this first.
                pub fn beginClose(self: AnySelf) void {
                    if (comptime E.engine == .picoquic) return E.Factory.beginClose(self.inner);
                    return self.inner.beginClose();
                }
                /// Test-only loop-round counter (pico; noq: park slices).
                pub fn loopRoundsForTest(self: AnySelf) usize {
                    if (comptime E.engine == .picoquic) return E.Factory.loopRoundsForTest(self.inner);
                    return self.inner.loopRoundsForTest();
                }
                /// Free the endpoint and its storage. Single-owner teardown:
                /// nobody may be inside a call (write, `finish`, read, `stop`,
                /// accept, `stopped`, ...) when the endpoint is freed. Teardown
                /// stops the engine but does not wake a caller parked in a
                /// blocking call, so close the endpoint and join every thread
                /// that uses it before `deinit`.
                pub fn deinit(self: AnySelf) void {
                    return self.inner.deinit();
                }
                pub fn noqPtr(self: AnySelf) *E.Endpoint {
                    if (comptime E.engine != .noq) @compileError("noqPtr() unavailable: product has no noq engine");
                    return self.inner;
                }
                pub fn picoquicPtr(self: AnySelf) *E.Endpoint {
                    if (comptime E.engine != .picoquic) @compileError("picoquicPtr() unavailable: product has no picoquic engine");
                    return self.inner;
                }
            };

            pub fn setNoqRelay(endpoint: AnyEndpoint, relay: RelayClient) error{RelayUnsupported}!void {
                if (comptime E.engine == .noq) {
                    endpoint.inner.setRelay(relay);
                    return;
                }
                return error.RelayUnsupported;
            }

            pub const IncomingFilterOutcome = E.Factory.IncomingFilterOutcome;
            pub const IncomingInfo = E.Factory.IncomingInfo;
            pub const IncomingFilter = E.Factory.IncomingFilter;

            pub fn setNoqIncomingFilter(endpoint: AnyEndpoint, filter: ?IncomingFilter) void {
                if (comptime E.engine == .picoquic) {
                    E.Factory.setIncomingFilter(endpoint.inner, filter);
                } else if (comptime E.engine == .noq) {
                    endpoint.inner.setIncomingFilter(filter);
                }
            }

            pub const supports_accept_early: bool = E.engine == .noq;

            pub fn waitEstablished(conn: Connection) contract_error!void {
                if (comptime E.engine == .noq) return E.Endpoint.waitEstablished(conn);
            }

            pub const RelayAttachError = contract_error || error{RelayUnsupported};

            pub fn setPicoquicRelay(endpoint: AnyEndpoint, relay: RelayClient) RelayAttachError!void {
                if (comptime E.engine == .picoquic) {
                    try E.Factory.setRelay(endpoint.inner, relay);
                    return;
                }
                return error.RelayUnsupported;
            }

            pub fn productEngine() Engine {
                return E.engine;
            }

            pub fn productTlsBackend() TlsBackend {
                return if (build_options.zigtls) .zigtls else .picotls;
            }

            /// FR3 §3.6: box-owned FFI close-read record (engine-neutral type).
            pub const FfiCloseRecord = @import("ffi_close.zig").CloseRead;
            pub const FfiReadResult = @import("ffi_close.zig").ReadResult;
            pub const FfiAcquireOutcome = @import("ffi_close.zig").AcquireOutcome;
            pub const FfiCloseReasonMax = @import("ffi_close.zig").max_reason_len;

            /// Private engine FFI-close hooks, comptime-dispatched to the
            /// selected engine (no runtime transport vtable).
            pub fn fr3FfiAcquireCloseRead(conn: Connection, record: *FfiCloseRecord) FfiAcquireOutcome {
                return E.Factory.fr3FfiAcquireCloseRead(conn, record);
            }
            pub fn fr3FfiReadClose(conn: Connection, reason_buf: []u8) FfiReadResult {
                return E.Factory.fr3FfiReadClose(conn, reason_buf);
            }
            pub fn fr3FfiUnlinkCloseRead(conn: Connection, record: *FfiCloseRecord) void {
                E.Factory.fr3FfiUnlinkCloseRead(conn, record);
            }
            pub fn fr3FfiLinkedBoxCount(conn: Connection) usize {
                return E.Factory.fr3FfiLinkedBoxCount(conn);
            }

            /// FR3 §9.0 engine-neutral test-hook interface, one
            /// comptime-dispatched surface with per-engine implementations.
            pub fn fr3ProveSlotReuse(old_conn: Connection, new_conn: Connection) bool {
                return E.Factory.fr3ProveSlotReuse(old_conn, new_conn);
            }
            pub fn fr3ReleasedWrapper(conn: Connection) bool {
                return E.Factory.fr3ReleasedWrapper(conn);
            }
            pub fn fr3ActiveRecordCount(endpoint: AnyEndpoint) usize {
                return E.Factory.fr3ActiveRecordCount(endpoint.inner);
            }
            pub fn fr3OutstandingReasonBytes(endpoint: AnyEndpoint) usize {
                return E.Factory.fr3OutstandingReasonBytes(endpoint.inner);
            }
            pub fn fr3PumpForTest(client: AnyEndpoint, server: AnyEndpoint) void {
                E.Factory.fr3PumpForTest(client.inner, server.inner);
            }

            pub fn createForProduct(
                allocator: std.mem.Allocator,
                io: std.Io,
                secret: key.SecretKey,
                alpn: [:0]const u8,
                options: Options,
            ) !AnyEndpoint {
                var resolved = options;
                resolved.tls_backend = productTlsBackend();
                return create(productEngine(), allocator, io, secret, alpn, resolved);
            }

            pub fn create(
                engine_kind: Engine,
                allocator: std.mem.Allocator,
                io: std.Io,
                secret: key.SecretKey,
                alpn: [:0]const u8,
                options: Options,
            ) !AnyEndpoint {
                if (engine_kind == .noq and options.tls_backend == .zigtls and !build_options.zigtls) {
                    return error.ZigtlsDisabled;
                }
                if (comptime E.engine == .picoquic) {
                    if (engine_kind != .picoquic) return error.PicoquicDisabled;
                    // L6 T1-3: thread the peer policy through the picoquic
                    // factory (base dropped both fields -> silent TOFU).
                    return .{ .inner = try E.Endpoint.initOptions(allocator, io, secret, alpn, .{
                        .bind_address = options.bind_address,
                        .expected_peer = options.expected_peer,
                        .accept_unknown_peer = options.accept_unknown_peer,
                    }) };
                }
                if (engine_kind != .noq) return error.NoqDisabled;
                return .{ .inner = try E.Endpoint.initOptions(allocator, io, secret, alpn, .{
                    .bind_address = options.bind_address,
                    .expected_peer = options.expected_peer,
                    .accept_unknown_peer = options.accept_unknown_peer,
                    .certificate_public_key_override = options.certificate_public_key_override,
                    .certificate_der_override = options.certificate_der_override,
                    .tls_backend = options.tls_backend,
                    .congestion_kind = options.congestion_kind,
                    .certificate_request_signature_algorithms = options.certificate_request_signature_algorithms,
                    .retry = options.retry,
                    .zero_rtt = options.zero_rtt,
                    .background_pump = options.background_pump,
                    .enable_multipath = options.enable_multipath,
                }) };
            }

            pub fn connectionSendDatagram(_: AnyEndpoint, conn: Connection, bytes: []const u8) DatagramError!void {
                if (comptime E.engine == .picoquic) return error.DatagramUnsupported;
                // NoQ datagram helpers live on the engine Factory module (transport_noq),
                // not on Endpoint — same pattern as connectionSelectedPath.
                return E.Factory.connectionSendDatagram(conn, bytes);
            }
            pub fn connectionReadDatagram(_: AnyEndpoint, conn: Connection, buffer: []u8, timeout_ns: i64) DatagramError!?[]u8 {
                if (comptime E.engine == .picoquic) return error.DatagramUnsupported;
                return E.Factory.connectionReadDatagram(conn, buffer, timeout_ns);
            }
            pub fn connectionMaxDatagramSize(_: AnyEndpoint, conn: Connection) ?usize {
                if (comptime E.engine == .picoquic) return null;
                return E.Factory.connectionMaxDatagramSize(conn);
            }
            pub fn connectionSelectedPath(_: AnyEndpoint, conn: Connection) ?SelectedPath {
                return E.Factory.connectionSelectedPath(conn);
            }
        };
    };
}

test {
    _ = Error;
    _ = RelayClient;
}
