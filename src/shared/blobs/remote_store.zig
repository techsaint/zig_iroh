//! Remote blobs store control plane (RPC over an existing bi-stream transport).
//!
//! Idiomatic Zig request/response protocol so a client can drive Store/Tags
//! (and a partial-BAO op) against a store hosted on another node. This is NOT
//! an irpc port and does NOT touch the blobs DATA wire (Get/Push/Observe
//! framing in `protocol.zig`). Control framing is a free Zig design; outcomes
//! must match the in-process facade for the same inputs.
//!
//! Product boundary: this module imports the shared Endpoint facade
//! (`shared/endpoint.zig`), which reaches the selected engine only through
//! the per-product `transport` door. It must NOT import a concrete engine
//! endpoint (picoquic.h must stay out of noq products).
//!
//! Contract:
//! - one request / one response per bidirectional stream
//! - length-prefixed frames, bounded decode (reject before large alloc)
//! - typed errors for transport / serialization / store failures (never silent)
//! - server is generic over any store that exposes the MemStore/FsStore surface

const std = @import("std");
const Hash = @import("../hash.zig").Hash;
const key = @import("../key.zig");
const addr_mod = @import("../addr.zig");
const endpoint_mod = @import("../endpoint.zig");
const store_mod = @import("store.zig");
const types = @import("types.zig");
const protocol = @import("protocol.zig");
const bao = @import("bao.zig");
const m6 = @import("../m6_delayed_fin_support.zig");
const get = @import("get.zig");
const mock = @import("../transport/mock.zig");
const product_flags = @import("../product_flags.zig");
const limits = @import("../limits.zig");

pub const BlobStatus = types.BlobStatus;
pub const BlobFormat = types.BlobFormat;
pub const HashAndFormat = types.HashAndFormat;
pub const TagInfo = types.TagInfo;
pub const MemStore = store_mod.MemStore;

/// Cap for a single control-plane frame (header + body). Same budget family
/// as the data-wire MAX_MESSAGE_SIZE — reject oversized before allocating.
pub const MAX_CONTROL_MESSAGE_SIZE: usize = protocol.MAX_MESSAGE_SIZE;

pub const PROTOCOL_VERSION: u8 = 1;

/// Bounded chunk frame for the streaming control operations. Never raised to
/// a whole-blob size; both directions stream fixed-size frames.
pub const STREAM_CHUNK_SIZE: usize = 64 * 1024;
/// Values at or below this use the original single-frame op bytes unchanged.
pub const STREAM_THRESHOLD: usize = 64 * 1024;
/// Largest payload the original single-frame `add` op can carry: the old
/// request body is a 2-byte header + 4-byte length prefix + payload inside one
/// MAX_CONTROL_MESSAGE_SIZE frame. Fallback never builds an oversized request.
const MAX_OLD_ADD_PAYLOAD: usize = MAX_CONTROL_MESSAGE_SIZE - 2 - 4;

pub const Op = enum(u8) {
    add = 1,
    get = 2,
    list = 3,
    status = 4,
    remove = 5,
    tag_set = 6,
    tag_list = 7,
    tag_delete = 8,
    partial_create = 9,
    partial_export = 10,
    partial_import = 11,
    partial_complete = 12,
    add_stream = 13,
    get_stream = 14,
    capabilities = 15,
    _,
};

pub const StatusCode = enum(u8) {
    ok = 0,
    not_found = 1,
    out_of_memory = 2,
    io = 3,
    closed = 4,
    invalid = 5,
    message_too_large = 6,
    unknown_op = 7,
    protocol = 8,
    hash_mismatch = 9,
    incomplete = 10,
    _,
};

pub const Error = error{
    NotFound,
    OutOfMemory,
    Io,
    Closed,
    InvalidState,
    MessageTooLarge,
    UnknownOp,
    Protocol,
    HashMismatch,
    Incomplete,
    EndOfStream,
    WriteFailed,
    ReadFailed,
    UnexpectedVersion,
    TrailingFrameData,
    RenameMissing,
    BlobTooLarge,
    CorruptStore,
};

/// Client handle: mirrors the in-process facade shapes over a live connection.
/// Partial ops return values (not server-side entry pointers) — the remote
/// store owns the entry.
pub fn RemoteStore(comptime Conn: type) type {
    return struct {
        allocator: std.mem.Allocator,
        conn: Conn,

        const Self = @This();

        /// Small values keep the original single-frame `add` op bytes; large
        /// values stream bounded chunk frames. Streaming support is negotiated
        /// with a single-frame capability probe FIRST, so a base server (which
        /// rejects trailing frames before dispatching an unknown op) is never
        /// sent a multi-frame request; the receipt hash is verified against
        /// the added content.
        pub fn addBytes(self: Self, data: []const u8) Error!Hash {
            if (data.len <= STREAM_THRESHOLD) return self.addBytesVerifiedOld(data);
            if (!try self.serverSupportsStreaming()) return self.addBytesLegacyFallback(data);
            const hash = self.addBytesStream(data) catch |err| switch (err) {
                error.UnknownOp => return self.addBytesLegacyFallback(data),
                else => return err,
            };
            if (!hash.eql(Hash.of(data))) return error.HashMismatch;
            return hash;
        }

        fn serverSupportsStreaming(self: Self) Error!bool {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .capabilities);
            const resp = try self.roundTrip(req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            expectOk(&r) catch |err| switch (err) {
                error.UnknownOp => return false,
                else => return err,
            };
            if (r.bufferedLen() != 0) return error.TrailingFrameData;
            return true;
        }

        fn addBytesLegacyFallback(self: Self, data: []const u8) Error!Hash {
            if (data.len > MAX_OLD_ADD_PAYLOAD) return error.MessageTooLarge;
            return self.addBytesVerifiedOld(data);
        }

        fn addBytesVerifiedOld(self: Self, data: []const u8) Error!Hash {
            const hash = try self.addBytesOld(data);
            if (!hash.eql(Hash.of(data))) return error.HashMismatch;
            return hash;
        }

        fn addBytesOld(self: Self, data: []const u8) Error!Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .add);
            try writeBytes(&req, self.allocator, data);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readHash(&r);
        }

        fn addBytesStream(self: Self, data: []const u8) Error!Hash {
            const bi = self.conn.openBi() catch return error.Io;
            get.boundServiceStreams(bi);
            errdefer bi.recv.stop() catch {};
            errdefer bi.send.reset();
            var header: [2 + 8]u8 = undefined;
            header[0] = PROTOCOL_VERSION;
            header[1] = @intFromEnum(Op.add_stream);
            std.mem.writeInt(u64, header[2..10], @intCast(data.len), .little);
            var wbuf: [4096]u8 = undefined;
            var sw = bi.send.writer(wbuf[0..]);
            writeFrame(sw.writer(), &header) catch return error.WriteFailed;
            var off: usize = 0;
            while (off < data.len) {
                const n = @min(STREAM_CHUNK_SIZE, data.len - off);
                writeFrame(sw.writer(), data[off .. off + n]) catch return error.WriteFailed;
                off += n;
            }
            writeFrame(sw.writer(), &[_]u8{}) catch return error.WriteFailed;
            bi.send.finish(&sw) catch return error.WriteFailed;
            var rbuf: [4096]u8 = undefined;
            var sr = bi.recv.reader(rbuf[0..]);
            const resp = readFrame(self.allocator, sr.reader()) catch |err| switch (err) {
                error.MessageTooLarge => return error.MessageTooLarge,
                error.OutOfMemory => return error.OutOfMemory,
                error.EndOfStream => return error.EndOfStream,
                else => return error.ReadFailed,
            };
            defer self.allocator.free(resp);
            try expectStoreEnd(sr.reader());
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readHash(&r);
        }

        /// Streaming get: the server sends a bounded header frame followed by
        /// bounded chunk frames; the client verifies the returned content
        /// against `hash` and never allocates a peer-declared total before
        /// payload arrives. Falls back to the original `get` op against older
        /// servers (also content-verified).
        pub fn getBytes(self: Self, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
            return self.getBytesStream(allocator, hash) catch |err| switch (err) {
                error.UnknownOp => return self.getBytesVerifiedOld(allocator, hash),
                else => return err,
            };
        }

        fn getBytesVerifiedOld(self: Self, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
            const out = try self.getBytesOld(allocator, hash);
            if (!Hash.of(out).eql(hash)) {
                allocator.free(out);
                return error.HashMismatch;
            }
            return out;
        }

        fn getBytesOld(self: Self, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .get);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readOwnedBytes(&r, allocator);
        }

        fn getBytesStream(self: Self, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
            const bi = self.conn.openBi() catch return error.Io;
            get.boundServiceStreams(bi);
            errdefer bi.recv.stop() catch {};
            errdefer bi.send.reset();
            var header: [2 + 32]u8 = undefined;
            header[0] = PROTOCOL_VERSION;
            header[1] = @intFromEnum(Op.get_stream);
            @memcpy(header[2..34], &hash.bytes);
            var wbuf: [4096]u8 = undefined;
            var sw = bi.send.writer(wbuf[0..]);
            writeFrame(sw.writer(), &header) catch return error.WriteFailed;
            bi.send.finish(&sw) catch return error.WriteFailed;

            var rbuf: [4096]u8 = undefined;
            var sr = bi.recv.reader(rbuf[0..]);
            const reader = sr.reader();
            const resp_header = readFrame(self.allocator, reader) catch |err| switch (err) {
                error.MessageTooLarge => return error.MessageTooLarge,
                error.OutOfMemory => return error.OutOfMemory,
                error.EndOfStream => return error.EndOfStream,
                else => return error.ReadFailed,
            };
            defer self.allocator.free(resp_header);
            var hr: std.Io.Reader = .fixed(resp_header);
            expectOk(&hr) catch |err| {
                // A non-ok status is a complete one-frame response that the
                // server finishes (FIN) right after writing it. Drain that
                // response to EOF before surfacing the status — the same
                // one-request/one-response contract as `addBytesStream` and
                // `roundTrip`. Abandoning the receive half with STOP_SENDING
                // here races the server's FIN; the refused FIN (noq
                // StreamReset / picoquic ConnectionLost) then makes a base
                // server's `serveOne` return WriteFailed and stop serving the
                // connection, so the fallback never gets answered.
                try expectStoreEnd(reader);
                return err;
            };
            const size = try readU64(&hr);
            if (hr.bufferedLen() != 0) return error.TrailingFrameData;
            const size_usize = std.math.cast(usize, size) orelse return error.MessageTooLarge;
            // Size policy: grow the output only with bytes actually received,
            // never with the peer-declared total. The declared total is an
            // upper bound on accepted payload (checked per frame) and an
            // exact-length check after the stream ends; a header declaring a
            // huge total followed by a length prefix does not size any
            // allocation.
            var out: std.ArrayList(u8) = .empty;
            errdefer out.deinit(allocator);
            var filled: usize = 0;
            while (true) {
                var len_buf: [4]u8 = undefined;
                const n = reader.readSliceShort(&len_buf) catch return error.ReadFailed;
                if (n != 4) return error.EndOfStream;
                const len_u32 = std.mem.readInt(u32, &len_buf, .little);
                if (len_u32 > STREAM_CHUNK_SIZE) return error.MessageTooLarge;
                const len: usize = @intCast(len_u32);
                if (len == 0) break;
                if (len > size_usize - filled) return error.Protocol;
                if (out.capacity < filled + len) {
                    // Grow with received payload only, capped at the declared
                    // total (an upper bound once payload is arriving).
                    const grown = std.ArrayList(u8).growCapacity(filled + len);
                    out.ensureTotalCapacityPrecise(allocator, @min(grown, size_usize)) catch return error.OutOfMemory;
                }
                const dst = out.unusedCapacitySlice();
                var got_total: usize = 0;
                while (got_total < len) {
                    const got = reader.readSliceShort(dst[got_total..len]) catch return error.ReadFailed;
                    if (got == 0) return error.EndOfStream;
                    got_total += got;
                }
                out.items.len += len;
                filled += len;
            }
            try expectStoreEnd(reader);
            if (filled != size_usize) return error.Protocol;
            if (!Hash.of(out.items).eql(hash)) return error.HashMismatch;
            if (out.items.len == 0) {
                const empty: []u8 = &.{};
                return empty;
            }
            return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
        }

        pub fn listHashes(self: Self, allocator: std.mem.Allocator) Error![]Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .list);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            const n = try readU32(&r);
            if (n > MAX_CONTROL_MESSAGE_SIZE / 32) return error.MessageTooLarge;
            const out = allocator.alloc(Hash, n) catch return error.OutOfMemory;
            errdefer allocator.free(out);
            var i: usize = 0;
            while (i < n) : (i += 1) out[i] = try readHash(&r);
            if (r.bufferedLen() != 0) return error.TrailingFrameData;
            return out;
        }

        pub fn status(self: Self, hash: Hash) Error!BlobStatus {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .status);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readBlobStatus(&r);
        }

        pub fn remove(self: Self, hash: Hash) Error!bool {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .remove);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            const flag = try r.takeByte();
            return flag != 0;
        }

        pub fn tagSet(self: Self, name: []const u8, value: HashAndFormat) Error!void {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .tag_set);
            try writeBytes(&req, self.allocator, name);
            try writeHash(&req, self.allocator, value.hash);
            try appendByte(&req, self.allocator, formatToByte(value.format));
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
        }

        pub fn tagList(self: Self, allocator: std.mem.Allocator) Error![]TagInfo {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .tag_list);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readTagList(&r, allocator);
        }

        pub fn tagDelete(self: Self, name: []const u8) Error!bool {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .tag_delete);
            try writeBytes(&req, self.allocator, name);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            const flag = try r.takeByte();
            return flag != 0;
        }

        pub fn partialCreate(self: Self, hash: Hash, size: u64, outboard: []const u8) Error!void {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_create);
            try writeHash(&req, self.allocator, hash);
            try writeU64(&req, self.allocator, size);
            try writeBytes(&req, self.allocator, outboard);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
        }

        pub fn partialExport(self: Self, allocator: std.mem.Allocator, hash: Hash) Error![]u8 {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_export);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readOwnedBytes(&r, allocator);
        }

        pub fn partialImport(self: Self, state: []const u8) Error!Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_import);
            try writeBytes(&req, self.allocator, state);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readHash(&r);
        }

        pub fn partialComplete(self: Self, hash: Hash) Error!Hash {
            var req: std.ArrayList(u8) = .empty;
            defer req.deinit(self.allocator);
            try writeHeader(&req, self.allocator, .partial_complete);
            try writeHash(&req, self.allocator, hash);
            const resp = try roundTrip(self, req.items);
            defer self.allocator.free(resp);
            var r: std.Io.Reader = .fixed(resp);
            try expectOk(&r);
            return try readHash(&r);
        }

        fn roundTrip(self: Self, req_body: []const u8) Error![]u8 {
            const bi = self.conn.openBi() catch return error.Io;
            get.boundServiceStreams(bi);
            // A2 M6: success drains the response stream to EOF (one request /
            // one response contract); stop is error-only. Basis: EOF
            // termination is an inference and a project control-protocol
            // choice (this control framing is a free Zig design, not iroh's
            // irpc port), with no direct upstream counterpart.
            errdefer bi.recv.stop() catch {};
            errdefer bi.send.reset();
            var wbuf: [4096]u8 = undefined;
            var sw = bi.send.writer(wbuf[0..]);
            writeFrame(sw.writer(), req_body) catch return error.WriteFailed;
            bi.send.finish(&sw) catch return error.WriteFailed;
            var rbuf: [4096]u8 = undefined;
            var sr = bi.recv.reader(rbuf[0..]);
            const body = readFrame(self.allocator, sr.reader()) catch |err| switch (err) {
                error.MessageTooLarge => return error.MessageTooLarge,
                error.OutOfMemory => return error.OutOfMemory,
                error.EndOfStream => return error.EndOfStream,
                else => return error.ReadFailed,
            };
            errdefer self.allocator.free(body);
            try expectStoreEnd(sr.reader());
            return body;
        }
    };
}

/// Serve one control request on the next accepted bi-stream.
/// Application-level failures (NotFound, UnknownOp, …) become typed status
/// responses and do NOT fail the serve call — only transport write failures do.
/// `store` is anytype: MemStore and FsStore both satisfy the surface.
pub fn serveOne(allocator: std.mem.Allocator, conn: anytype, store: anytype) Error!void {
    get.boundServiceAccept(conn);
    const bi = conn.acceptBi() catch return error.Io;
    get.boundServiceStreams(bi);
    // A2 M6: success drains the request stream to EOF; stop/reset are
    // error-only (malformed request or transport error).
    errdefer bi.recv.stop() catch {};
    errdefer bi.send.reset();
    var rbuf: [4096]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    const req = readFrame(allocator, sr.reader()) catch |err| {
        const code: StatusCode = switch (err) {
            error.MessageTooLarge => .message_too_large,
            else => .protocol,
        };
        var wbuf: [256]u8 = undefined;
        var sw = bi.send.writer(wbuf[0..]);
        try writeErrorResponse(sw.writer(), code);
        bi.send.finish(&sw) catch return error.WriteFailed;
        // Malformed-request abandonment path keeps an explicit stop.
        bi.recv.stop() catch {};
        return;
    };
    defer allocator.free(req);

    if (req.len >= 2 and req[0] == PROTOCOL_VERSION) {
        const op_byte = req[1];
        if (op_byte == @intFromEnum(Op.add_stream) or op_byte == @intFromEnum(Op.get_stream)) {
            handleStreamRequest(allocator, store, bi, req, sr.reader()) catch {
                // A response may already have been framed (get_stream header);
                // fail closed by resetting the send direction instead of
                // emitting a second status frame.
                bi.send.reset();
                bi.recv.stop() catch {};
                return;
            };
            return;
        }
    }
    // A2 M6: single-frame ops drain the request stream to EOF; streaming ops
    // drain their chunk-frame tail (and then EOF) inside handleStreamRequest.
    try expectStoreEnd(sr.reader());

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(allocator);
    var wbuf: [4096]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    handleRequest(allocator, store, req, &resp) catch |err| {
        try writeErrorResponse(sw.writer(), statusFromError(err));
        bi.send.finish(&sw) catch return error.WriteFailed;
        return;
    };
    writeFrame(sw.writer(), resp.items) catch return error.WriteFailed;
    bi.send.finish(&sw) catch return error.WriteFailed;
}

fn storeReaderRead(rd: anytype, buf: []u8) anyerror!usize {
    return rd.read(buf);
}

fn statusFromStoreError(err: types.Error) StatusCode {
    return statusFromError(mapStoreErr(err));
}

/// Streamed add/get control operations. Header frame was already read; chunk
/// frames follow on the same bidirectional stream, each bounded by
/// `STREAM_CHUNK_SIZE`, terminated by a zero-length frame. Application errors
/// before the body answer with a normal status frame; a failed transfer never
/// publishes a complete blob. `reader` is the request-side caller-owned
/// adapter of the stream that delivered `header`; it stays the ONE adapter for
/// this operation so bytes staged past the header are not lost.
fn handleStreamRequest(
    allocator: std.mem.Allocator,
    store: anytype,
    bi: anytype,
    header: []const u8,
    reader: *std.Io.Reader,
) Error!void {
    var r: std.Io.Reader = .fixed(header);
    const version = try r.takeByte();
    if (version != PROTOCOL_VERSION) return error.UnexpectedVersion;
    const op: Op = @enumFromInt(try r.takeByte());

    var wbuf: [4096]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);

    switch (op) {
        .add_stream => {
            const total_size = readU64(&r) catch {
                try writeErrorResponse(sw.writer(), .protocol);
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            };
            if (r.bufferedLen() != 0) {
                try writeErrorResponse(sw.writer(), .protocol);
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            }
            var writer = beginStreamForRemote(@TypeOf(store.*), store, total_size) catch |err| {
                try writeErrorResponse(sw.writer(), statusFromStoreError(err));
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            };
            var writer_active = true;
            defer if (writer_active) writer.abort();

            var received: u64 = 0;
            var chunk: [STREAM_CHUNK_SIZE]u8 = undefined;
            while (true) {
                var len_buf: [4]u8 = undefined;
                const n = reader.readSliceShort(&len_buf) catch {
                    writer.abort();
                    writer_active = false;
                    try writeErrorResponse(sw.writer(), .protocol);
                    bi.send.finish(&sw) catch return error.WriteFailed;
                    return;
                };
                if (n != 4) {
                    writer.abort();
                    writer_active = false;
                    try writeErrorResponse(sw.writer(), .protocol);
                    bi.send.finish(&sw) catch return error.WriteFailed;
                    return;
                }
                const len_u32 = std.mem.readInt(u32, &len_buf, .little);
                if (len_u32 > STREAM_CHUNK_SIZE) {
                    writer.abort();
                    writer_active = false;
                    try writeErrorResponse(sw.writer(), .message_too_large);
                    bi.send.finish(&sw) catch return error.WriteFailed;
                    return;
                }
                const len: usize = @intCast(len_u32);
                if (len == 0) break;
                if (@as(u64, len) > total_size -| received) {
                    writer.abort();
                    writer_active = false;
                    try writeErrorResponse(sw.writer(), .protocol);
                    bi.send.finish(&sw) catch return error.WriteFailed;
                    return;
                }
                var filled: usize = 0;
                while (filled < len) {
                    const got = reader.readSliceShort(chunk[filled..len]) catch {
                        writer.abort();
                        writer_active = false;
                        try writeErrorResponse(sw.writer(), .protocol);
                        bi.send.finish(&sw) catch return error.WriteFailed;
                        return;
                    };
                    if (got == 0) {
                        writer.abort();
                        writer_active = false;
                        try writeErrorResponse(sw.writer(), .protocol);
                        bi.send.finish(&sw) catch return error.WriteFailed;
                        return;
                    }
                    filled += got;
                }
                writer.write(chunk[0..len]) catch |err| {
                    writer.abort();
                    writer_active = false;
                    try writeErrorResponse(sw.writer(), statusFromStoreError(err));
                    bi.send.finish(&sw) catch return error.WriteFailed;
                    return;
                };
                received += len;
            }
            if (received != total_size) {
                writer.abort();
                writer_active = false;
                try writeErrorResponse(sw.writer(), .protocol);
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            }
            // A2 M6: drain the request stream to EOF (the terminator frame is
            // followed by FIN) before publishing the blob.
            try expectStoreEnd(reader);
            const hash = writer.commit() catch |err| {
                writer_active = false;
                try writeErrorResponse(sw.writer(), statusFromStoreError(err));
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            };
            writer_active = false;
            var ok_resp: [2 + 32]u8 = undefined;
            ok_resp[0] = PROTOCOL_VERSION;
            ok_resp[1] = @intFromEnum(StatusCode.ok);
            @memcpy(ok_resp[2..34], &hash.bytes);
            writeFrame(sw.writer(), &ok_resp) catch return error.WriteFailed;
            bi.send.finish(&sw) catch return error.WriteFailed;
        },
        .get_stream => {
            const hash = readHash(&r) catch {
                try writeErrorResponse(sw.writer(), .protocol);
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            };
            if (r.bufferedLen() != 0) {
                try writeErrorResponse(sw.writer(), .protocol);
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            }
            // A2 M6: the get_stream client sends only the header then FIN;
            // drain the request stream to EOF before streaming the response.
            try expectStoreEnd(reader);
            var blob_reader = store.openReader(allocator, hash) catch |err| {
                const status: StatusCode = switch (err) {
                    error.NotFound => .not_found,
                    error.OutOfMemory => .out_of_memory,
                    error.BlobTooLarge => .message_too_large,
                    else => .io,
                };
                try writeErrorResponse(sw.writer(), status);
                bi.send.finish(&sw) catch return error.WriteFailed;
                return;
            };
            defer blob_reader.close();
            const size = blob_reader.size();
            var size_hdr: [2 + 8]u8 = undefined;
            size_hdr[0] = PROTOCOL_VERSION;
            size_hdr[1] = @intFromEnum(StatusCode.ok);
            std.mem.writeInt(u64, size_hdr[2..10], size, .little);
            writeFrame(sw.writer(), &size_hdr) catch return error.WriteFailed;

            var chunk: [STREAM_CHUNK_SIZE]u8 = undefined;
            var remaining = size;
            while (remaining > 0) {
                const want: usize = @intCast(@min(remaining, @as(u64, STREAM_CHUNK_SIZE)));
                const n = storeReaderRead(&blob_reader, chunk[0..want]) catch {
                    bi.send.reset();
                    bi.recv.stop() catch {};
                    return;
                };
                if (n == 0) {
                    bi.send.reset();
                    bi.recv.stop() catch {};
                    return;
                }
                writeFrame(sw.writer(), chunk[0..n]) catch return error.WriteFailed;
                remaining -= n;
            }
            writeFrame(sw.writer(), &[_]u8{}) catch return error.WriteFailed;
            bi.send.finish(&sw) catch return error.WriteFailed;
        },
        else => return error.UnknownOp,
    }
}

fn beginStreamForRemote(comptime Store: type, store: *Store, total_size: u64) types.Error!Store.StreamWriter {
    if (comptime @hasDecl(Store, "beginStreamUnreserved")) {
        return store.beginStreamUnreserved(null, total_size);
    }
    return store.beginStream(null, total_size);
}

/// Serve exactly `n` control requests (test/driver helper).
pub fn serveN(allocator: std.mem.Allocator, conn: anytype, store: anytype, n: usize) Error!void {
    var i: usize = 0;
    while (i < n) : (i += 1) {
        try serveOne(allocator, conn, store);
    }
}

fn handleRequest(
    allocator: std.mem.Allocator,
    store: anytype,
    req: []const u8,
    resp: *std.ArrayList(u8),
) Error!void {
    var r: std.Io.Reader = .fixed(req);
    const version = try r.takeByte();
    if (version != PROTOCOL_VERSION) return error.UnexpectedVersion;
    const op_byte = try r.takeByte();
    const op: Op = @enumFromInt(op_byte);

    try appendByte(resp, allocator, PROTOCOL_VERSION);
    try appendByte(resp, allocator, @intFromEnum(StatusCode.ok));

    switch (op) {
        .add => {
            const data = try readBytesRef(&r);
            const hash = store.addBytes(data) catch |err| return mapStoreErr(err);
            try writeHash(resp, allocator, hash);
        },
        .get => {
            const hash = try readHash(&r);
            const data = store.getBytes(allocator, hash) catch |err| return mapStoreErr(err);
            defer allocator.free(data);
            try writeBytes(resp, allocator, data);
        },
        .list => {
            const hashes = store.listHashes(allocator) catch |err| return mapStoreErr(err);
            defer allocator.free(hashes);
            try writeU32(resp, allocator, @intCast(hashes.len));
            for (hashes) |h| try writeHash(resp, allocator, h);
        },
        .status => {
            const hash = try readHash(&r);
            const st = store.status(hash) catch |err| return mapStoreErr(err);
            try writeBlobStatus(resp, allocator, st);
        },
        .remove => {
            const hash = try readHash(&r);
            const removed = store.remove(hash) catch |err| return mapStoreErr(err);
            try appendByte(resp, allocator, if (removed) 1 else 0);
        },
        .tag_set => {
            const name = try readBytesRef(&r);
            const hash = try readHash(&r);
            const format = try readFormat(&r);
            store.tags().set(name, .{ .hash = hash, .format = format }) catch |err| return mapStoreErr(err);
        },
        .tag_list => {
            const tags = store.tags().list(allocator) catch |err| return mapStoreErr(err);
            defer {
                for (tags) |t| t.deinit(allocator);
                allocator.free(tags);
            }
            try writeU32(resp, allocator, @intCast(tags.len));
            for (tags) |t| {
                try writeBytes(resp, allocator, t.name);
                try writeHash(resp, allocator, t.hash);
                try appendByte(resp, allocator, formatToByte(t.format));
            }
        },
        .tag_delete => {
            const name = try readBytesRef(&r);
            const deleted = store.tags().delete(name);
            try appendByte(resp, allocator, if (deleted) 1 else 0);
        },
        .partial_create => {
            const hash = try readHash(&r);
            const size = try readU64(&r);
            const outboard = try readBytesRef(&r);
            _ = store.partialCreate(hash, size, outboard) catch |err| return mapStoreErr(err);
        },
        .partial_export => {
            const hash = try readHash(&r);
            const state = store.partialExport(allocator, hash) catch |err| return mapStoreErr(err);
            defer allocator.free(state);
            try writeBytes(resp, allocator, state);
        },
        .partial_import => {
            const state = try readBytesRef(&r);
            const entry = store.partialImport(state) catch |err| return mapStoreErr(err);
            try writeHash(resp, allocator, entry.hash);
        },
        .partial_complete => {
            const hash = try readHash(&r);
            const complete = store.partialComplete(hash) catch |err| return mapStoreErr(err);
            try writeHash(resp, allocator, complete);
        },
        // Streaming clients probe capabilities with one single-frame request;
        // a base server answers unknown_op and the client falls back.
        .capabilities => {},
        .add_stream, .get_stream => return error.UnknownOp,
        _ => return error.UnknownOp,
    }
    if (r.bufferedLen() != 0) return error.TrailingFrameData;
}

fn mapStoreErr(err: types.Error) Error {
    return switch (err) {
        error.NotFound => error.NotFound,
        error.OutOfMemory => error.OutOfMemory,
        error.Io => error.Io,
        error.Closed => error.Closed,
        error.HashMismatch => error.HashMismatch,
        error.Incomplete => error.Incomplete,
        error.InvalidState => error.InvalidState,
        error.BlobTooLarge => error.BlobTooLarge,
        error.CorruptStore => error.CorruptStore,
        error.RenameMissing => error.RenameMissing,
        error.Stale => error.InvalidState,
    };
}

fn statusFromError(err: Error) StatusCode {
    return switch (err) {
        error.NotFound => .not_found,
        error.OutOfMemory => .out_of_memory,
        error.Io => .io,
        error.Closed => .closed,
        error.InvalidState, error.TrailingFrameData, error.UnexpectedVersion, error.Protocol => .protocol,
        error.MessageTooLarge, error.BlobTooLarge => .message_too_large,
        error.UnknownOp => .unknown_op,
        error.HashMismatch => .hash_mismatch,
        error.Incomplete => .incomplete,
        else => .protocol,
    };
}

fn writeErrorResponse(w: *std.Io.Writer, code: StatusCode) Error!void {
    var body: [2]u8 = .{ PROTOCOL_VERSION, @intFromEnum(code) };
    try writeFrame(w, &body);
}

fn writeHeader(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, op: Op) Error!void {
    try appendByte(buf, allocator, PROTOCOL_VERSION);
    try appendByte(buf, allocator, @intFromEnum(op));
}

fn expectOk(r: *std.Io.Reader) Error!void {
    const version = try r.takeByte();
    if (version != PROTOCOL_VERSION) return error.UnexpectedVersion;
    const code: StatusCode = @enumFromInt(try r.takeByte());
    if (code == .ok) return;
    return switch (code) {
        .not_found => error.NotFound,
        .out_of_memory => error.OutOfMemory,
        .io => error.Io,
        .closed => error.Closed,
        .invalid => error.InvalidState,
        .message_too_large => error.MessageTooLarge,
        .unknown_op => error.UnknownOp,
        .protocol => error.Protocol,
        .hash_mismatch => error.HashMismatch,
        .incomplete => error.Incomplete,
        else => error.Protocol,
    };
}

fn writeFrame(w: *std.Io.Writer, body: []const u8) Error!void {
    if (body.len > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(body.len), .little);
    w.writeAll(&len_buf) catch return error.WriteFailed;
    w.writeAll(body) catch return error.WriteFailed;
    w.flush() catch return error.WriteFailed;
}

fn readFrame(allocator: std.mem.Allocator, r: *std.Io.Reader) Error![]u8 {
    var len_buf: [4]u8 = undefined;
    const n = r.readSliceShort(&len_buf) catch return error.ReadFailed;
    if (n != 4) return error.EndOfStream;
    const len_u32 = std.mem.readInt(u32, &len_buf, .little);
    if (len_u32 > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    const len: usize = @intCast(len_u32);
    const buf = allocator.alloc(u8, len) catch return error.OutOfMemory;
    errdefer allocator.free(buf);
    var filled: usize = 0;
    while (filled < len) {
        const got = r.readSliceShort(buf[filled..]) catch return error.ReadFailed;
        if (got == 0) return error.EndOfStream;
        filled += got;
    }
    return buf;
}

/// Read through EOF: the request/response stream contract ends at FIN.
fn expectStoreEnd(reader: *std.Io.Reader) Error!void {
    var one: [1]u8 = undefined;
    const n = reader.readSliceShort(&one) catch return error.ReadFailed;
    if (n != 0) return error.TrailingFrameData;
}

fn appendByte(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, b: u8) Error!void {
    buf.append(allocator, b) catch return error.OutOfMemory;
}

fn writeU32(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, v: u32) Error!void {
    var tmp: [4]u8 = undefined;
    std.mem.writeInt(u32, &tmp, v, .little);
    buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
}

fn readU32(r: *std.Io.Reader) Error!u32 {
    var tmp: [4]u8 = undefined;
    const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
    if (n != 4) return error.EndOfStream;
    return std.mem.readInt(u32, &tmp, .little);
}

fn writeU64(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, v: u64) Error!void {
    var tmp: [8]u8 = undefined;
    std.mem.writeInt(u64, &tmp, v, .little);
    buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
}

fn readU64(r: *std.Io.Reader) Error!u64 {
    var tmp: [8]u8 = undefined;
    const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
    if (n != 8) return error.EndOfStream;
    return std.mem.readInt(u64, &tmp, .little);
}

fn writeBytes(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, data: []const u8) Error!void {
    if (data.len > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    try writeU32(buf, allocator, @intCast(data.len));
    buf.appendSlice(allocator, data) catch return error.OutOfMemory;
}

fn readBytesRef(r: *std.Io.Reader) Error![]const u8 {
    const len = try readU32(r);
    if (len > MAX_CONTROL_MESSAGE_SIZE) return error.MessageTooLarge;
    const available = r.bufferedLen();
    if (available < len) return error.EndOfStream;
    return r.take(len) catch return error.EndOfStream;
}

fn readOwnedBytes(r: *std.Io.Reader, allocator: std.mem.Allocator) Error![]u8 {
    const ref = try readBytesRef(r);
    return allocator.dupe(u8, ref) catch return error.OutOfMemory;
}

fn writeHash(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, hash: Hash) Error!void {
    buf.appendSlice(allocator, &hash.bytes) catch return error.OutOfMemory;
}

fn readHash(r: *std.Io.Reader) Error!Hash {
    var bytes: [32]u8 = undefined;
    const n = r.readSliceShort(&bytes) catch return error.ReadFailed;
    if (n != 32) return error.EndOfStream;
    return Hash.fromBytes(bytes);
}

fn formatToByte(fmt: BlobFormat) u8 {
    return switch (fmt) {
        .raw => 0,
        .hash_seq => 1,
    };
}

fn readFormat(r: *std.Io.Reader) Error!BlobFormat {
    const b = try r.takeByte();
    return switch (b) {
        0 => .raw,
        1 => .hash_seq,
        else => error.InvalidState,
    };
}

fn writeBlobStatus(buf: *std.ArrayList(u8), allocator: std.mem.Allocator, st: BlobStatus) Error!void {
    switch (st) {
        .not_found => try appendByte(buf, allocator, 0),
        .partial => |maybe| {
            try appendByte(buf, allocator, 1);
            if (maybe) |n| {
                try appendByte(buf, allocator, 1);
                var tmp: [8]u8 = undefined;
                std.mem.writeInt(u64, &tmp, n, .little);
                buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
            } else {
                try appendByte(buf, allocator, 0);
            }
        },
        .complete => |n| {
            try appendByte(buf, allocator, 2);
            var tmp: [8]u8 = undefined;
            std.mem.writeInt(u64, &tmp, n, .little);
            buf.appendSlice(allocator, &tmp) catch return error.OutOfMemory;
        },
    }
}

fn readBlobStatus(r: *std.Io.Reader) Error!BlobStatus {
    const tag = try r.takeByte();
    return switch (tag) {
        0 => .not_found,
        1 => {
            const has = try r.takeByte();
            if (has == 0) return .{ .partial = null };
            var tmp: [8]u8 = undefined;
            const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
            if (n != 8) return error.EndOfStream;
            return .{ .partial = std.mem.readInt(u64, &tmp, .little) };
        },
        2 => {
            var tmp: [8]u8 = undefined;
            const n = r.readSliceShort(&tmp) catch return error.ReadFailed;
            if (n != 8) return error.EndOfStream;
            return .{ .complete = std.mem.readInt(u64, &tmp, .little) };
        },
        else => error.InvalidState,
    };
}

fn readTagList(r: *std.Io.Reader, allocator: std.mem.Allocator) Error![]TagInfo {
    const n = try readU32(r);
    if (n > MAX_CONTROL_MESSAGE_SIZE / 8) return error.MessageTooLarge;
    var out: std.ArrayList(TagInfo) = .empty;
    errdefer {
        for (out.items) |t| t.deinit(allocator);
        out.deinit(allocator);
    }
    var i: usize = 0;
    while (i < n) : (i += 1) {
        const name_ref = try readBytesRef(r);
        const name = allocator.dupe(u8, name_ref) catch return error.OutOfMemory;
        errdefer allocator.free(name);
        const hash = try readHash(r);
        const format = try readFormat(r);
        out.append(allocator, .{ .name = name, .hash = hash, .format = format }) catch {
            allocator.free(name);
            return error.OutOfMemory;
        };
    }
    if (r.bufferedLen() != 0) return error.TrailingFrameData;
    return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
}

fn expectHashSetsEqual(a: []const Hash, b: []const Hash) !void {
    for (a) |ha| {
        var found = false;
        for (b) |hb| {
            if (ha.eql(hb)) {
                found = true;
                break;
            }
        }
        if (!found) return error.TestUnexpectedResult;
    }
}

fn expectStatusEqual(a: BlobStatus, b: BlobStatus) !void {
    switch (a) {
        .not_found => if (b != .not_found) return error.TestUnexpectedResult,
        .partial => |ap| switch (b) {
            .partial => |bp| try std.testing.expectEqual(ap, bp),
            else => return error.TestUnexpectedResult,
        },
        .complete => |ac| switch (b) {
            .complete => |bc| try std.testing.expectEqual(ac, bc),
            else => return error.TestUnexpectedResult,
        },
    }
}

// ---------------------------------------------------------------------------
// Framing + per-op handleRequest gates (no transport)
// ---------------------------------------------------------------------------

test "remote-store: control frame rejects oversized length before alloc" {
    const alloc = std.testing.allocator;
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @as(u32, @intCast(MAX_CONTROL_MESSAGE_SIZE + 1)), .little);
    var r: std.Io.Reader = .fixed(&len_buf);
    try std.testing.expectError(error.MessageTooLarge, readFrame(alloc, &r));
}

test "remote-store: handleRequest add" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();

    const payload = "remote-add-bytes";
    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .add);
    try writeBytes(&req, alloc, payload);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);

    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    const hash = try readHash(&r);
    try std.testing.expect(hash.eql(Hash.of(payload)));
    const got = try store.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(payload, got);
}

test "remote-store: handleRequest get" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const payload = "get-me";
    const hash = try store.addBytes(payload);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .get);
    try writeHash(&req, alloc, hash);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    const got = try readOwnedBytes(&r, alloc);
    defer alloc.free(got);
    try std.testing.expectEqualStrings(payload, got);
}

test "remote-store: handleRequest list" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const ha = try store.addBytes("list-a");
    const hb = try store.addBytes("list-b");

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .list);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    const n = try readU32(&r);
    try std.testing.expectEqual(@as(u32, 2), n);
    var hashes: [2]Hash = undefined;
    hashes[0] = try readHash(&r);
    hashes[1] = try readHash(&r);
    try expectHashSetsEqual(&hashes, &.{ ha, hb });
}

test "remote-store: handleRequest status" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const payload = "status-me";
    const hash = try store.addBytes(payload);

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .status);
    try writeHash(&req, alloc, hash);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    try expectStatusEqual(try readBlobStatus(&r), .{ .complete = payload.len });
}

test "remote-store: handleRequest remove" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const hash = try store.addBytes("remove-me");

    var req: std.ArrayList(u8) = .empty;
    defer req.deinit(alloc);
    try writeHeader(&req, alloc, .remove);
    try writeHash(&req, alloc, hash);

    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    try handleRequest(alloc, &store, req.items, &resp);
    var r: std.Io.Reader = .fixed(resp.items);
    try expectOk(&r);
    try std.testing.expectEqual(@as(u8, 1), try r.takeByte());
    try std.testing.expectError(error.NotFound, store.getBytes(alloc, hash));
}

test "remote-store: handleRequest tag set/list/delete" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    const hash = try store.addBytes("tagged");

    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .tag_set);
        try writeBytes(&req, alloc, "alpha");
        try writeHash(&req, alloc, hash);
        try appendByte(&req, alloc, formatToByte(.raw));
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
    }
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .tag_list);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        const tags = try readTagList(&r, alloc);
        defer {
            for (tags) |t| t.deinit(alloc);
            alloc.free(tags);
        }
        try std.testing.expectEqual(@as(usize, 1), tags.len);
        try std.testing.expectEqualStrings("alpha", tags[0].name);
        try std.testing.expect(tags[0].hash.eql(hash));
    }
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .tag_delete);
        try writeBytes(&req, alloc, "alpha");
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        try std.testing.expectEqual(@as(u8, 1), try r.takeByte());
        try std.testing.expect(store.tags().get("alpha") == null);
    }
}

test "remote-store: handleRequest unknown op" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    const req = [_]u8{ PROTOCOL_VERSION, 0xFF };
    try std.testing.expectError(error.UnknownOp, handleRequest(alloc, &store, &req, &resp));
}

test "remote-store: handleRequest truncated request is EndOfStream" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();
    var resp: std.ArrayList(u8) = .empty;
    defer resp.deinit(alloc);
    const req = [_]u8{PROTOCOL_VERSION};
    try std.testing.expectError(error.EndOfStream, handleRequest(alloc, &store, &req, &resp));
}

test "remote-store: handleRequest partial create/export/import + status" {
    const alloc = std.testing.allocator;
    var store = MemStore.init(alloc);
    defer store.deinit();

    const data = "partial-rpc-bytes";
    const outboarded = try bao.createOutboard(alloc, data);
    defer if (outboarded.outboard.len != 0) alloc.free(outboarded.outboard);

    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .partial_create);
        try writeHash(&req, alloc, outboarded.root);
        try writeU64(&req, alloc, data.len);
        try writeBytes(&req, alloc, outboarded.outboard);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
    }
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .status);
        try writeHash(&req, alloc, outboarded.root);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        const st = try readBlobStatus(&r);
        try expectStatusEqual(st, try store.status(outboarded.root));
        switch (st) {
            .partial => {},
            else => return error.TestUnexpectedResult,
        }
    }

    const exported = blk: {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .partial_export);
        try writeHash(&req, alloc, outboarded.root);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        break :blk try readOwnedBytes(&r, alloc);
    };
    defer alloc.free(exported);

    var other = MemStore.init(alloc);
    defer other.deinit();
    {
        var req: std.ArrayList(u8) = .empty;
        defer req.deinit(alloc);
        try writeHeader(&req, alloc, .partial_import);
        try writeBytes(&req, alloc, exported);
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &other, req.items, &resp);
        var r: std.Io.Reader = .fixed(resp.items);
        try expectOk(&r);
        const imported = try readHash(&r);
        try std.testing.expect(imported.eql(outboarded.root));
    }
    try expectStatusEqual(try other.status(outboarded.root), try store.status(outboarded.root));
}

// ---------------------------------------------------------------------------
// Real local two-endpoint gates (hard floor)
// ---------------------------------------------------------------------------

const rpc_alpn: [:0]const u8 = "iroh-blobs-store-rpc/1";

const Pair = struct {
    client_ep: *endpoint_mod.Endpoint,
    server_ep: *endpoint_mod.Endpoint,
    client_conn: endpoint_mod.Connection,
    server_conn: endpoint_mod.Connection,

    fn close(self: Pair) void {
        self.client_conn.closeDefault();
        self.server_conn.closeDefault();
        self.client_ep.deinit();
        self.server_ep.deinit();
    }
};

fn acceptConn(ep: *endpoint_mod.Endpoint) !endpoint_mod.Connection {
    return ep.accept();
}

fn serveNMem(allocator: std.mem.Allocator, conn: endpoint_mod.Connection, store: *MemStore, n: usize) Error!void {
    try serveN(allocator, conn, store, n);
}

fn connectLocal(alloc: std.mem.Allocator, client_ep: *endpoint_mod.Endpoint, server_ep: *endpoint_mod.Endpoint) !endpoint_mod.Connection {
    var remote_addr = try addr_mod.EndpointAddr.fromParts(
        alloc,
        server_ep.id(),
        &.{.{ .ip = server_ep.localAddress() }},
    );
    defer remote_addr.deinit(alloc);
    return client_ep.connect(remote_addr, rpc_alpn);
}

fn openPair(alloc: std.mem.Allocator, io: std.Io, client_seed: u8, server_seed: u8) !Pair {
    const client_key = key.SecretKey.fromBytes([_]u8{client_seed} ** 32);
    const server_key = key.SecretKey.fromBytes([_]u8{server_seed} ** 32);
    const client_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = client_key,
        .alpns = &.{rpc_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    errdefer client_ep.deinit();
    const server_ep = try endpoint_mod.Endpoint.init(alloc, io, .{
        .secret_key = server_key,
        .alpns = &.{rpc_alpn},
        .accept_unknown_peer = true,
        .bind_address = .{ .ip4 = .loopback(0) },
    });
    errdefer server_ep.deinit();

    var accept_future = try io.concurrent(acceptConn, .{server_ep});
    errdefer _ = accept_future.cancel(io) catch {};
    const client_conn = try connectLocal(alloc, client_ep, server_ep);
    errdefer client_conn.closeDefault();
    const server_conn = try accept_future.await(io);
    return .{
        .client_ep = client_ep,
        .server_ep = server_ep,
        .client_conn = client_conn,
        .server_conn = server_conn,
    };
}

test "remote-store: real endpoints add/get/list/status/remove + tags equal in-process facade" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var local = MemStore.init(alloc);
    defer local.deinit();
    const local_blobs = local.blobs();

    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const pair = try openPair(alloc, io, 0xB1, 0xB2);
    defer pair.close();

    const op_count: usize = 12;
    var serve_future = try io.concurrent(serveNMem, .{ alloc, pair.server_conn, &remote_backend, op_count });
    errdefer _ = serve_future.cancel(io) catch {};

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };

    const data_a = "rpc-diff-a";
    const data_b = "rpc-diff-b-longer";

    const local_ha = try local_blobs.addBytes(data_a);
    const remote_ha = try remote.addBytes(data_a);
    try std.testing.expect(local_ha.eql(remote_ha));
    const local_hb = try local_blobs.addBytes(data_b);
    const remote_hb = try remote.addBytes(data_b);
    try std.testing.expect(local_hb.eql(remote_hb));

    const local_ga = try local_blobs.getBytes(alloc, local_ha);
    defer alloc.free(local_ga);
    const remote_ga = try remote.getBytes(alloc, remote_ha);
    defer alloc.free(remote_ga);
    try std.testing.expectEqualStrings(local_ga, remote_ga);

    const local_list = try local_blobs.listHashes(alloc);
    defer alloc.free(local_list);
    const remote_list = try remote.listHashes(alloc);
    defer alloc.free(remote_list);
    try std.testing.expectEqual(local_list.len, remote_list.len);
    try expectHashSetsEqual(local_list, remote_list);

    const local_st = try local_blobs.status(local_ha);
    const remote_st = try remote.status(remote_ha);
    try expectStatusEqual(local_st, remote_st);
    const absent = Hash.of("never-present");
    const local_miss = try local_blobs.status(absent);
    const remote_miss = try remote.status(absent);
    try expectStatusEqual(local_miss, remote_miss);

    try local.tags().set("alpha", HashAndFormat.raw(local_ha));
    try remote.tagSet("alpha", HashAndFormat.raw(remote_ha));
    try local.tags().set("beta", HashAndFormat.raw(local_hb));
    try remote.tagSet("beta", HashAndFormat.raw(remote_hb));

    const local_tags = try local.tags().list(alloc);
    defer {
        for (local_tags) |t| t.deinit(alloc);
        alloc.free(local_tags);
    }
    const remote_tags = try remote.tagList(alloc);
    defer {
        for (remote_tags) |t| t.deinit(alloc);
        alloc.free(remote_tags);
    }
    try std.testing.expectEqual(local_tags.len, remote_tags.len);
    try std.testing.expectEqualStrings(local_tags[0].name, remote_tags[0].name);
    try std.testing.expect(local_tags[0].hash.eql(remote_tags[0].hash));

    const local_del = local.tags().delete("beta");
    const remote_del = try remote.tagDelete("beta");
    try std.testing.expect(local_del);
    try std.testing.expect(remote_del);

    const local_rm = try local_blobs.remove(local_hb);
    const remote_rm = try remote.remove(remote_hb);
    try std.testing.expect(local_rm);
    try std.testing.expect(remote_rm);
    try std.testing.expectError(error.NotFound, local_blobs.getBytes(alloc, local_hb));
    try std.testing.expectError(error.NotFound, remote.getBytes(alloc, remote_hb));

    try serve_future.await(io);
}

test "remote-store: real endpoints get NotFound surfaces typed error" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const pair = try openPair(alloc, io, 0xC1, 0xC2);
    defer pair.close();

    var serve_future = try io.concurrent(serveNMem, .{ alloc, pair.server_conn, &remote_backend, 1 });
    errdefer _ = serve_future.cancel(io) catch {};

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    try std.testing.expectError(error.NotFound, remote.getBytes(alloc, Hash.of("missing")));
    try serve_future.await(io);
}

/// Ordering of the client's send-half finish relative to the server's
/// rejection of an oversized control frame.
const OversizedFinishOrder = enum { finish_first, stop_first };

/// Accept the legal outcomes of the client's send-half finish on an oversized
/// control frame.
///
/// Round-3 stream lifecycle (A2 H4) on noq: once the peer's STOP_SENDING is
/// observed the send half is in the `.reset` terminal and write/flush/finish
/// return `StreamReset`. If the client's FIN wins the race first, finish
/// succeeds. On the picoquic engine, `picoquic_add_to_stream_with_ctx` returns
/// -1 once `stop_sending_received` is set, and the Zig wrapper surfaces that
/// FIN refusal as `ConnectionLost`.
///
/// `allow_success` is false only for the ordered stop-first phase, where the
/// client has already observed the peer stop and a successful finish would be
/// a contract regression.
fn acceptFinishOutcome(result: anytype, allow_success: bool) !void {
    result catch |err| {
        if (err == error.StreamReset) return;
        if (err == error.ConnectionLost and product_flags.has_picoquic) return;
        return err;
    };
    if (!allow_success) return error.TestUnexpectedResult;
}

/// Open a real client/server endpoint pair, send an oversized control-frame
/// length prefix, and assert the server rejects it with `message_too_large`
/// and stores nothing (complete entries, partials, named tags, temp tags).
fn expectOversizedControlFrameRejected(
    alloc: std.mem.Allocator,
    io: std.Io,
    client_seed: u8,
    server_seed: u8,
    order: OversizedFinishOrder,
) !void {
    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const pair = try openPair(alloc, io, client_seed, server_seed);
    defer pair.close();

    const bi = pair.client_conn.openBi() catch return error.TestUnexpectedResult;
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @as(u32, @intCast(MAX_CONTROL_MESSAGE_SIZE + 1)), .little);
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    sw.writer().writeAll(&len_buf) catch return error.TestUnexpectedResult;
    // The server application future starts only AFTER this prefix flush has
    // returned. The endpoints' transport pumps can still receive and queue
    // the request, but no server application can read the prefix, reject the
    // frame and emit STOP_SENDING while the flush is in flight — so the flush
    // cannot observe a peer stop under any scheduling. Both finish orderings
    // below start from this same flushed state.
    sw.flush() catch return error.TestUnexpectedResult;

    var serve_future = try io.concurrent(serveNMem, .{ alloc, pair.server_conn, &remote_backend, 1 });
    var serve_awaited = false;
    errdefer {
        if (!serve_awaited) _ = serve_future.cancel(io) catch {};
    }

    if (order == .stop_first) {
        // Deterministic stop-first ordering: let the server complete its
        // rejection (error response, FIN, and the recv stop that emits
        // STOP_SENDING because the client FIN has not been sent), then wait
        // (bounded) until the client has observed the peer's stop/reset.
        serve_awaited = true;
        try serve_future.await(io);
        var rounds: usize = 0;
        while (rounds < 2000 and bi.send.resetCode() == null) : (rounds += 1) {
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expect(bi.send.resetCode() != null);
        try acceptFinishOutcome(bi.send.finish(&sw), false);
    } else {
        // Unordered/historical phase: the client FIN races the server's
        // rejection; either finish outcome is legal.
        try acceptFinishOutcome(bi.send.finish(&sw), true);
    }

    var rbuf: [256]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    const resp = try readFrame(alloc, sr.reader());
    defer alloc.free(resp);

    // Await the server's full rejection before inspecting the store so the
    // oracle cannot observe a still-running reject path in the unordered
    // phase; the stop-first phase already awaited it above.
    if (!serve_awaited) {
        serve_awaited = true;
        try serve_future.await(io);
    }

    var r: std.Io.Reader = .fixed(resp);
    try std.testing.expectEqual(PROTOCOL_VERSION, try r.takeByte());
    try std.testing.expectEqual(@intFromEnum(StatusCode.message_too_large), try r.takeByte());

    // The oversized frame was rejected before any op ran: nothing stored —
    // complete entries, partial entries, named tags and temp tags.
    const hashes = try remote_backend.listHashes(alloc);
    defer alloc.free(hashes);
    try std.testing.expectEqual(@as(usize, 0), hashes.len);
    try std.testing.expectEqual(@as(usize, 0), remote_backend.partials.count());
    try std.testing.expectEqual(@as(usize, 0), remote_backend.tempTagCount());
    const tags = try remote_backend.tags().list(alloc);
    defer {
        for (tags) |t| t.deinit(alloc);
        alloc.free(tags);
    }
    try std.testing.expectEqual(@as(usize, 0), tags.len);
}

test "remote-store: real endpoints oversized control frame is rejected" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Finish-first: the historical shape, where the client queues its FIN
    // before waiting for the server's rejection.
    try expectOversizedControlFrameRejected(alloc, io, 0xD1, 0xD2, .finish_first);
    // Stop-first: the server's rejection (including STOP_SENDING) lands
    // before the client finishes — deterministic on the noq engine.
    try expectOversizedControlFrameRejected(alloc, io, 0xD3, 0xD4, .stop_first);
}

test "remote-store: real endpoints partial create status equals in-process facade" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var local = MemStore.init(alloc);
    defer local.deinit();
    var remote_backend = MemStore.init(alloc);
    defer remote_backend.deinit();

    const data = "partial-over-rpc";
    const outboarded = try bao.createOutboard(alloc, data);
    defer if (outboarded.outboard.len != 0) alloc.free(outboarded.outboard);

    const pair = try openPair(alloc, io, 0xE1, 0xE2);
    defer pair.close();

    var serve_future = try io.concurrent(serveNMem, .{ alloc, pair.server_conn, &remote_backend, 2 });
    errdefer _ = serve_future.cancel(io) catch {};

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    _ = try local.partialCreate(outboarded.root, data.len, outboarded.outboard);
    try remote.partialCreate(outboarded.root, data.len, outboarded.outboard);
    try expectStatusEqual(try local.status(outboarded.root), try remote.status(outboarded.root));

    try serve_future.await(io);
}

fn serveNFs(allocator: std.mem.Allocator, conn: endpoint_mod.Connection, store: *@import("fs_store.zig").FsStore, n: usize) Error!void {
    return serveN(allocator, conn, store, n);
}

test "remote-store: large add/get streams bounded frames with bounded server and client payload memory" {
    const alloc = std.testing.allocator;
    const FailingAllocator = std.testing.FailingAllocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const fs_store_mod = @import("fs_store.zig");
    var nonce: u32 = undefined;
    io.random(std.mem.asBytes(&nonce));
    const root = try std.fmt.allocPrint(alloc, "zig-cache/tmp/blobs-remote-stream-{d}", .{nonce});
    defer alloc.free(root);
    defer std.Io.Dir.cwd().deleteTree(io, root) catch {};

    // Durable server store: content/outboard land on disk, so the server's
    // heap must stay far below the 2 MiB payload.
    var server_counter = FailingAllocator.init(alloc, .{});
    var fs_store = try fs_store_mod.FsStore.open(server_counter.allocator(), io, root);
    defer fs_store.deinit();

    const pair = try openPair(alloc, io, 0x91, 0x92);
    defer pair.close();
    // Handler allocations share the measured server allocator so full-response buffering is caught.
    var serve_future = try io.concurrent(serveNFs, .{ server_counter.allocator(), pair.server_conn, &fs_store, 3 });
    errdefer _ = serve_future.cancel(io) catch {};

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    const data = try @import("fixtures.zig").makeTestData(alloc, 2 * 1024 * 1024);
    defer alloc.free(data);

    // Client add: no full-request intermediate (sends the caller slice in
    // bounded chunk frames). Client get: the output grows with received
    // payload only; peak live memory (not cumulative realloc traffic) stays
    // within the streamed size plus chunk framing.
    const added = try remote.addBytes(data);
    try std.testing.expect(added.eql(Hash.of(data)));
    {
        var get_peak = PeakAllocator.init(alloc);
        const got = try remote.getBytes(get_peak.allocator(), added);
        try std.testing.expectEqualSlices(u8, data, got);
        try std.testing.expect(get_peak.peak <= data.len + 64 * 1024);
        get_peak.allocator().free(got);
        try std.testing.expectEqual(@as(usize, 0), get_peak.live);
    }
    try std.testing.expect(server_counter.allocated_bytes < 256 * 1024);
    try serve_future.await(io);
}

test "remote-store: MemStore server streams add/get through the new ops" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var backend = MemStore.init(alloc);
    defer backend.deinit();
    const pair = try openPair(alloc, io, 0x93, 0x94);
    defer pair.close();
    var serve_future = try io.concurrent(serveNMem, .{ alloc, pair.server_conn, &backend, 3 });
    errdefer _ = serve_future.cancel(io) catch {};
    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    const data = try @import("fixtures.zig").makeTestData(alloc, 128 * 1024);
    defer alloc.free(data);
    const hash = try remote.addBytes(data);
    try std.testing.expect(hash.eql(Hash.of(data)));
    const got = try remote.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);
    try serve_future.await(io);
}

/// One request outcome recorded by the legacy test server, retained so the
/// fallback test can assert the exact base-protocol exchange and so a failure
/// reports which operations the server actually served.
const LegacyOutcome = struct {
    /// Requested op byte (0 when the request frame could not be read).
    op: u8 = 0,
    /// Status the server answered with (`.ok` for a single-frame ok body).
    status: StatusCode = .ok,
    /// True when the op was rejected as newer-than-base (`unknown_op`).
    unknown_op: bool = false,
};

/// Deadline used by the legacy fallback test's bounded server wait.
const legacy_server_deadline: std.Io.Duration = .fromSeconds(20);

/// Exactly the base 10153d37 `serveOne` behavior: read ONE request frame,
/// require the request stream to end there (`expectStoreEnd` rejects any
/// trailing chunk frame), then dispatch through the legacy `handleRequest`
/// (no streaming enum cases). A streaming client that writes chunk frames
/// without negotiating support fails here instead of being cooperatively
/// drained.
///
/// The harness retains per-request outcomes and signals completion through a
/// `std.Io.Event` so the test can wait with a real deadline
/// (`Event.waitTimeout`) and cancel the server instead of an unbounded
/// `await`.
const LegacyServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    conn: endpoint_mod.Connection,
    store: *MemStore,
    n: usize,
    outcomes: [16]LegacyOutcome = [_]LegacyOutcome{.{}} ** 16,
    served: usize = 0,
    err: ?Error = null,
    done: std.Io.Event = .unset,

    fn run(self: *LegacyServer) void {
        defer self.done.set(self.io);
        self.serve() catch |err| {
            self.err = err;
            std.debug.print("legacy server: serve ended with error after {d}/{d} requests: {s}\n", .{ self.served, self.n, @errorName(err) });
        };
    }

    fn serve(self: *LegacyServer) Error!void {
        while (self.served < self.n) {
            get.boundServiceAccept(self.conn);
            const bi = self.conn.acceptBi() catch |err| {
                std.debug.print("legacy server: acceptBi for request {d} failed: {s}\n", .{ self.served, @errorName(err) });
                return error.Io;
            };
            get.boundServiceStreams(bi);
            errdefer bi.recv.stop() catch {};
            errdefer bi.send.reset();
            const index = self.served;
            var rbuf: [4096]u8 = undefined;
            var sr = bi.recv.reader(rbuf[0..]);
            const req = readFrame(self.allocator, sr.reader()) catch |err| {
                const code: StatusCode = switch (err) {
                    error.MessageTooLarge => .message_too_large,
                    else => .protocol,
                };
                self.outcomes[index] = .{ .status = code };
                self.served += 1;
                var wbuf: [256]u8 = undefined;
                var sw = bi.send.writer(wbuf[0..]);
                try writeErrorResponse(sw.writer(), code);
                bi.send.finish(&sw) catch return error.WriteFailed;
                bi.recv.stop() catch {};
                continue;
            };
            defer self.allocator.free(req);
            const op: u8 = if (req.len >= 2 and req[0] == PROTOCOL_VERSION) req[1] else 0;
            std.debug.print("legacy server: request {d} accepted (op={d})\n", .{ index, op });
            expectStoreEnd(sr.reader()) catch |err| {
                std.debug.print("legacy server: request {d} (op={d}) request stream trailing check failed: {s}\n", .{ index, op, @errorName(err) });
                return err;
            };
            var resp: std.ArrayList(u8) = .empty;
            defer resp.deinit(self.allocator);
            var wbuf: [4096]u8 = undefined;
            var sw = bi.send.writer(wbuf[0..]);
            // Base 10153d37 knows only ops <= partial_complete (12); every
            // later op (streaming ops and the capability probe) answers
            // unknown_op, not ok.
            if (req.len >= 2 and req[0] == PROTOCOL_VERSION and req[1] > @intFromEnum(Op.partial_complete)) {
                self.outcomes[index] = .{ .op = op, .status = .unknown_op, .unknown_op = true };
                self.served += 1;
                try writeErrorResponse(sw.writer(), .unknown_op);
                bi.send.finish(&sw) catch return error.WriteFailed;
                continue;
            }
            handleRequest(self.allocator, self.store, req, &resp) catch |err| {
                const status = statusFromError(err);
                self.outcomes[index] = .{ .op = op, .status = status };
                self.served += 1;
                try writeErrorResponse(sw.writer(), status);
                bi.send.finish(&sw) catch return error.WriteFailed;
                continue;
            };
            self.outcomes[index] = .{ .op = op, .status = .ok };
            self.served += 1;
            writeFrame(sw.writer(), resp.items) catch {
                std.debug.print("legacy server: request {d} (op={d}) response write failed ({d} bytes)\n", .{ index, op, resp.items.len });
                return error.WriteFailed;
            };
            bi.send.finish(&sw) catch {
                std.debug.print("legacy server: request {d} (op={d}) response finish failed\n", .{ index, op });
                return error.WriteFailed;
            };
        }
    }

    fn reportPartial(self: *const LegacyServer) void {
        std.debug.print("legacy server: {d}/{d} request(s) served\n", .{ self.served, self.n });
        for (self.outcomes[0..self.served], 0..) |outcome, i| {
            std.debug.print("  req {d}: op={d} status={s} unknown_op={}\n", .{
                i,
                outcome.op,
                @tagName(outcome.status),
                outcome.unknown_op,
            });
        }
    }
};

const LegacyServerError = Error || error{Timeout};

/// Wait for the legacy test server with a real deadline. On timeout: report
/// the retained per-request outcomes, close the client connection to unblock
/// the server's accept, cancel the server task, and fail with `error.Timeout`.
fn waitLegacyServer(
    server: *LegacyServer,
    client_conn: endpoint_mod.Connection,
    future: *std.Io.Future(void),
    io: std.Io,
    deadline: std.Io.Duration,
) LegacyServerError!void {
    const timeout: std.Io.Timeout = .{ .duration = .{ .raw = deadline, .clock = .awake } };
    server.done.waitTimeout(io, timeout) catch |err| switch (err) {
        error.Timeout, error.Canceled => {
            std.debug.print("legacy server wait timed out after {d} ms\n", .{deadline.toMilliseconds()});
            server.reportPartial();
            client_conn.closeDefault();
            future.cancel(io);
            return error.Timeout;
        },
    };
    future.await(io);
    if (server.err) |err| return err;
}

/// Test-only diagnostic for the legacy fallback test: report WHICH client step
/// failed, the client's error, and the legacy server's retained per-request
/// outcomes / own error so the next failure is self-explaining. The server
/// wait is short and bounded; the client's original error is always returned.
fn reportLegacyClientStepFailure(
    server: *LegacyServer,
    client_conn: endpoint_mod.Connection,
    future: *std.Io.Future(void),
    io: std.Io,
    step: []const u8,
    client_err: Error,
) Error {
    std.debug.print("legacy fallback client step '{s}' failed: {s}\n", .{ step, @errorName(client_err) });
    const server_result = waitLegacyServer(server, client_conn, future, io, .fromMilliseconds(2_000));
    if (server_result) |_| {
        if (server.err) |server_err| {
            std.debug.print("legacy server ended with: {s}\n", .{@errorName(server_err)});
        } else {
            std.debug.print("legacy server finished without error\n", .{});
        }
        server.reportPartial();
    } else |server_err| {
        std.debug.print("legacy server wait ended with: {s} (outcomes reported above)\n", .{@errorName(server_err)});
    }
    return client_err;
}

test "remote-store: new client falls back to old op against legacy server and old ops stay byte-compatible" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var backend = MemStore.init(alloc);
    defer backend.deinit();

    const small = "legacy-small-value";
    const big = try @import("fixtures.zig").makeTestData(alloc, 128 * 1024);
    defer alloc.free(big);
    const huge = try @import("fixtures.zig").makeTestData(alloc, 3 * 512 * 1024);
    defer alloc.free(huge);
    const huge_hash = try backend.addBytes(huge);

    const pair = try openPair(alloc, io, 0x95, 0x96);
    defer pair.close();
    var legacy = LegacyServer{ .allocator = alloc, .io = io, .conn = pair.server_conn, .store = &backend, .n = 9 };
    var serve_future = try io.concurrent(LegacyServer.run, .{&legacy});
    errdefer {
        pair.client_conn.closeDefault();
        serve_future.cancel(io);
    }
    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };

    const small_hash = remote.addBytes(small) catch |err| {
        return reportLegacyClientStepFailure(&legacy, pair.client_conn, &serve_future, io, "small add", err);
    };
    try std.testing.expect(small_hash.eql(Hash.of(small)));
    const small_got = remote.getBytes(alloc, small_hash) catch |err| {
        return reportLegacyClientStepFailure(&legacy, pair.client_conn, &serve_future, io, "small get", err);
    };
    defer alloc.free(small_got);
    try std.testing.expectEqualStrings(small, small_got);

    if (remote.addBytes(big)) |big_hash| {
        const big_got = remote.getBytes(alloc, big_hash) catch |err| {
            return reportLegacyClientStepFailure(&legacy, pair.client_conn, &serve_future, io, "large get", err);
        };
        defer alloc.free(big_got);
        try std.testing.expectEqualSlices(u8, big, big_got);

        // Legacy server cannot return a >1 MiB response over the old op: the
        // client surfaces the same MessageTooLarge the old API returned.
        if (remote.getBytes(alloc, huge_hash)) |huge_got| {
            alloc.free(huge_got);
            return reportLegacyClientStepFailure(&legacy, pair.client_conn, &serve_future, io, "huge get (expected MessageTooLarge)", error.InvalidState);
        } else |huge_err| {
            if (huge_err != error.MessageTooLarge) {
                return reportLegacyClientStepFailure(&legacy, pair.client_conn, &serve_future, io, "huge get (expected MessageTooLarge)", huge_err);
            }
        }
        // Bounded wait for all nine legacy requests with a real deadline.
        try waitLegacyServer(&legacy, pair.client_conn, &serve_future, io, legacy_server_deadline);
        try std.testing.expect(legacy.err == null);

        // Exact legacy exchange: every request op and the server's per-request
        // outcome, including the unknown_op rejections that drive fallback.
        const expected = [_]LegacyOutcome{
            .{ .op = @intFromEnum(Op.add), .status = .ok }, // small add
            .{ .op = @intFromEnum(Op.get_stream), .status = .unknown_op, .unknown_op = true }, // small get attempt
            .{ .op = @intFromEnum(Op.get), .status = .ok }, // small get fallback
            .{ .op = @intFromEnum(Op.capabilities), .status = .unknown_op, .unknown_op = true }, // large add probe
            .{ .op = @intFromEnum(Op.add), .status = .ok }, // large add fallback
            .{ .op = @intFromEnum(Op.get_stream), .status = .unknown_op, .unknown_op = true }, // large get attempt
            .{ .op = @intFromEnum(Op.get), .status = .ok }, // large get fallback
            .{ .op = @intFromEnum(Op.get_stream), .status = .unknown_op, .unknown_op = true }, // huge get attempt
            .{ .op = @intFromEnum(Op.get), .status = .message_too_large }, // huge legacy response refused
        };
        try std.testing.expectEqual(expected.len, legacy.served);
        for (expected, 0..) |want, i| {
            try std.testing.expectEqual(want.op, legacy.outcomes[i].op);
            try std.testing.expectEqual(want.status, legacy.outcomes[i].status);
            try std.testing.expectEqual(want.unknown_op, legacy.outcomes[i].unknown_op);
        }
    } else |add_err| {
        // Report the client's original error. Wait boundedly for the server
        // only to unblock the connection and retain its diagnostics; never
        // mask `add_err` with a server-side outcome.
        const server_result = waitLegacyServer(&legacy, pair.client_conn, &serve_future, io, legacy_server_deadline);
        std.debug.print("legacy fallback client add failed: {s}\n", .{@errorName(add_err)});
        if (server_result) |_| {} else |server_err| {
            std.debug.print("legacy server ended with: {s}\n", .{@errorName(server_err)});
        }
        legacy.reportPartial();
        return add_err;
    }
}

test "remote-store: legacy fallback server wait has a real deadline and reports partial outcomes" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var backend = MemStore.init(alloc);
    defer backend.deinit();

    const pair = try openPair(alloc, io, 0x99, 0x9A);
    defer pair.close();
    // One request more than the client will issue: the server's accept blocks
    // forever without a deadline.
    var legacy = LegacyServer{ .allocator = alloc, .io = io, .conn = pair.server_conn, .store = &backend, .n = 4 };
    var serve_future = try io.concurrent(LegacyServer.run, .{&legacy});
    errdefer {
        pair.client_conn.closeDefault();
        serve_future.cancel(io);
    }
    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };

    const small_hash = try remote.addBytes("legacy-deadline-value");
    const small_got = try remote.getBytes(alloc, small_hash);
    defer alloc.free(small_got);

    try std.testing.expectError(
        error.Timeout,
        waitLegacyServer(&legacy, pair.client_conn, &serve_future, io, .fromMilliseconds(250)),
    );
    try std.testing.expectEqual(@as(usize, 3), legacy.served);
    try std.testing.expectEqual(@as(u8, @intFromEnum(Op.add)), legacy.outcomes[0].op);
    try std.testing.expectEqual(@as(u8, @intFromEnum(Op.get_stream)), legacy.outcomes[1].op);
    try std.testing.expectEqual(@as(u8, @intFromEnum(Op.get)), legacy.outcomes[2].op);
    try std.testing.expect(legacy.outcomes[1].unknown_op);
}

/// FR3 item 3 test-only probe server: answer the streaming `get_stream` probe
/// with a complete `unknown_op` status frame, then deliberately hold the FIN
/// until the client has had a bounded chance to react. A client that abandons
/// the receive half with STOP_SENDING (instead of draining the error response
/// to EOF) triggers the peer-stop state on this server's send half, and the
/// server's subsequent `finish` is refused; a client that drains sees the FIN
/// after the bounded wait and never sends STOP_SENDING.
const LegacyProbeServer = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    conn: endpoint_mod.Connection,
    store: *MemStore,
    stop_observed: bool = false,
    finish_err: ?anyerror = null,
    err: ?Error = null,
    done: std.Io.Event = .unset,

    fn run(self: *LegacyProbeServer) void {
        defer self.done.set(self.io);
        self.serve() catch |err| {
            self.err = err;
        };
    }

    fn serve(self: *LegacyProbeServer) Error!void {
        // Request 1: streaming get probe. Answer unknown_op (the base
        // server's answer); the response frame is written and flushed, the
        // FIN is held.
        get.boundServiceAccept(self.conn);
        const bi = self.conn.acceptBi() catch return error.Io;
        get.boundServiceStreams(bi);
        errdefer bi.recv.stop() catch {};
        errdefer bi.send.reset();
        var rbuf: [4096]u8 = undefined;
        var sr = bi.recv.reader(rbuf[0..]);
        const req = try readFrame(self.allocator, sr.reader());
        defer self.allocator.free(req);
        try expectStoreEnd(sr.reader());
        const op: u8 = if (req.len >= 2 and req[0] == PROTOCOL_VERSION) req[1] else 0;
        if (op != @intFromEnum(Op.get_stream)) return error.InvalidState;
        var wbuf: [4096]u8 = undefined;
        var sw = bi.send.writer(wbuf[0..]);
        try writeErrorResponse(sw.writer(), .unknown_op);
        var spins: usize = 0;
        while (spins < 200 and bi.send.pendingFailure() == null) : (spins += 1) {
            std.Io.sleep(self.io, .fromMilliseconds(1), .awake) catch {};
        }
        self.stop_observed = bi.send.pendingFailure() != null;
        bi.send.finish(&sw) catch |err| {
            self.finish_err = err;
        };
        // Request 2: the client's old-op fallback (`get`).
        get.boundServiceAccept(self.conn);
        const bi2 = self.conn.acceptBi() catch return error.Io;
        get.boundServiceStreams(bi2);
        errdefer bi2.recv.stop() catch {};
        errdefer bi2.send.reset();
        var rbuf2: [4096]u8 = undefined;
        var sr2 = bi2.recv.reader(rbuf2[0..]);
        const req2 = try readFrame(self.allocator, sr2.reader());
        defer self.allocator.free(req2);
        try expectStoreEnd(sr2.reader());
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(self.allocator);
        var wbuf2: [4096]u8 = undefined;
        var sw2 = bi2.send.writer(wbuf2[0..]);
        handleRequest(self.allocator, self.store, req2, &resp) catch |err| {
            try writeErrorResponse(sw2.writer(), statusFromError(err));
            bi2.send.finish(&sw2) catch return error.WriteFailed;
            return;
        };
        writeFrame(sw2.writer(), resp.items) catch return error.WriteFailed;
        bi2.send.finish(&sw2) catch return error.WriteFailed;
    }
};

test "remote-store: get_stream error status is drained to EOF and never aborts the stream the server is finishing" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var backend = MemStore.init(alloc);
    defer backend.deinit();

    const data = try @import("fixtures.zig").makeTestData(alloc, 32 * 1024);
    defer alloc.free(data);
    const hash = try backend.addBytes(data);

    const pair = try openPair(alloc, io, 0xD5, 0xD6);
    defer pair.close();
    var server = LegacyProbeServer{ .allocator = alloc, .io = io, .conn = pair.server_conn, .store = &backend };
    var serve_future = try io.concurrent(LegacyProbeServer.run, .{&server});
    errdefer {
        pair.client_conn.closeDefault();
        serve_future.cancel(io);
    }
    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };

    const got = try remote.getBytes(alloc, hash);
    defer alloc.free(got);
    try std.testing.expectEqualSlices(u8, data, got);

    serve_future.await(io);
    try std.testing.expect(server.err == null);
    if (server.finish_err) |err| {
        std.debug.print("probe server FIN after the unknown_op status was refused: {s}\n", .{@errorName(err)});
    }
    if (server.stop_observed) std.debug.print("client sent STOP_SENDING for the error-status stream\n", .{});
    try std.testing.expect(!server.stop_observed);
    try std.testing.expect(server.finish_err == null);
}

test "remote-store: malformed streaming add never publishes a blob" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var backend = MemStore.init(alloc);
    defer backend.deinit();
    const pair = try openPair(alloc, io, 0x97, 0x98);
    defer pair.close();
    var serve_future = try io.concurrent(serveNMem, .{ alloc, pair.server_conn, &backend, 1 });
    errdefer _ = serve_future.cancel(io) catch {};

    const bi = pair.client_conn.openBi() catch return error.TestUnexpectedResult;
    var header: [2 + 8]u8 = undefined;
    header[0] = PROTOCOL_VERSION;
    header[1] = @intFromEnum(Op.add_stream);
    std.mem.writeInt(u64, header[2..10], 100, .little); // declared 100 bytes
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    try writeFrame(sw.writer(), &header);
    try writeFrame(sw.writer(), "0123456789"); // only 10 bytes
    try writeFrame(sw.writer(), &[_]u8{}); // terminator
    try bi.send.finish(&sw);

    var rbuf: [256]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    const resp = try readFrame(alloc, sr.reader());
    defer alloc.free(resp);
    var r: std.Io.Reader = .fixed(resp);
    try std.testing.expectEqual(PROTOCOL_VERSION, try r.takeByte());
    try std.testing.expectEqual(@intFromEnum(StatusCode.protocol), try r.takeByte());
    try serve_future.await(io);
    const hashes = try backend.listHashes(alloc);
    defer alloc.free(hashes);
    try std.testing.expectEqual(@as(usize, 0), hashes.len);
}

// ---------------------------------------------------------------------------
// stream-r3 S0 M6 RED test (A2 v2.1): product-neutral consumer drain
// ---------------------------------------------------------------------------

const ClientGetForTest = struct {
    alloc: std.mem.Allocator,
    conn: endpoint_mod.Connection,
    hash: Hash,
    bytes: ?[]u8 = null,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *ClientGetForTest) void {
        const remote = RemoteStore(endpoint_mod.Connection){ .allocator = self.alloc, .conn = self.conn };
        self.bytes = remote.getBytes(self.alloc, self.hash) catch |err| blk: {
            self.err = err;
            break :blk null;
        };
        self.done.store(true, .release);
    }
};

// Shared helper: `m6.clientObservedPeerResetForTest`.

test "stream-r3: M6 delayed FIN emits no STOP_SENDING and consumer drains to EOF" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var store = MemStore.init(alloc);
    defer store.deinit();
    const payload = "delayed-fin-consumer-payload";
    const hash = try store.addBytes(payload);

    const pair = try openPair(alloc, io, 0xE3, 0xE4);
    defer pair.close();

    var worker = ClientGetForTest{ .alloc = alloc, .conn = pair.client_conn, .hash = hash };
    defer if (worker.bytes) |b| alloc.free(b);
    var fut = try io.concurrent(ClientGetForTest.run, .{&worker});
    errdefer _ = fut.cancel(io);

    // Server peer: accept the client's bi stream, read the request frame, send
    // the exact response, and HOLD the FIN. The merged client uses the
    // streaming get op by default (falling back to `get` only on unknown_op),
    // so the hand-written peer answers get_stream with the streaming response
    // frames; legacy ops keep the single-frame handleRequest path.
    const bi = try pair.server_conn.acceptBi();
    var rbuf: [256]u8 = undefined;
    var sr = bi.recv.reader(rbuf[0..]);
    const req = try readFrame(alloc, sr.reader());
    defer alloc.free(req);
    var wbuf: [256]u8 = undefined;
    var sw = bi.send.writer(wbuf[0..]);
    if (req.len >= 2 and req[0] == PROTOCOL_VERSION and req[1] == @intFromEnum(Op.get_stream)) {
        var size_hdr: [2 + 8]u8 = undefined;
        size_hdr[0] = PROTOCOL_VERSION;
        size_hdr[1] = @intFromEnum(StatusCode.ok);
        std.mem.writeInt(u64, size_hdr[2..10], payload.len, .little);
        try writeFrame(sw.writer(), &size_hdr);
        try writeFrame(sw.writer(), payload);
        try writeFrame(sw.writer(), &[_]u8{});
    } else {
        var resp: std.ArrayList(u8) = .empty;
        defer resp.deinit(alloc);
        try handleRequest(alloc, &store, req, &resp);
        try writeFrame(sw.writer(), resp.items);
    }

    // Pump/inspect peer state while FIN is held: no STOP_SENDING may arrive and
    // the consumer must still be waiting for EOF. Primary observation is the
    // peer-side reset code on the held send half; the client-side helper is the
    // second wire-state check.
    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
        if (bi.send.resetCode() != null and m6.clientObservedPeerResetForTest(pair.client_conn)) break;
    }
    // Client-side observation FIRST: on the pre-fix consumer this helper sees
    // the peer RESET_STREAM independently of the server-side resetCode check
    // (which previously masked it on picoquic).
    try std.testing.expectEqual(false, m6.clientObservedPeerResetForTest(pair.client_conn));
    try std.testing.expectEqual(@as(?u64, null), bi.send.resetCode());
    try std.testing.expectEqual(false, worker.done.load(.acquire));

    // Release FIN; the consumer completes successfully after EOF.
    try bi.send.finish(&sw);
    fut.await(io);
    try std.testing.expect(worker.err == null);
    try std.testing.expect(worker.bytes != null);
    try std.testing.expectEqualStrings(payload, worker.bytes.?);
}

test "stream-r3: M6 peer-reset observation survives recv-slot reclamation" {
    // A2 M6 / S4 mutation control for the picoquic reset helper: the peer
    // sends RESET_STREAM on this connection and the pico actor's reclaim
    // sweep (which runs after pumps/checkWaiters, not inside drainInbox)
    // releases the terminal recv slot. The observation must still be visible
    // through m6.clientObservedPeerResetForTest (pico's loop-published
    // per-connection latch; no unlocked recvs scan).
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const pair = try m6.openPairForTest(alloc, io, 0xE5, 0xE6);
    defer pair.close();

    const cbi = try pair.client_conn.openBi();
    var cwbuf: [64]u8 = undefined;
    var cw = cbi.send.writer(cwbuf[0..]);
    try cw.writer().writeAll("x");
    try cbi.send.finish(&cw);

    const sbi = try pair.server_conn.acceptBi();
    sbi.send.resetWithCode(0x2A);

    var attempt: usize = 0;
    var observed: ?u64 = null;
    while (attempt < 400) : (attempt += 1) {
        observed = cbi.recv.resetCode();
        if (observed != null) break;
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expectEqual(@as(?u64, 0x2A), observed);

    // Prove reclamation, then the observation: bounded-wait until the
    // terminal recv slot has left the live table (pico `loopRecvSlot ==
    // null`; no-op predicate on noq, which does not reclaim per stream), and
    // only then assert the latch helper.
    try std.testing.expect(m6.waitRecvSlotReclaimedForTest(io, pair.client_conn, cbi.recv, 2_000));
    try std.testing.expect(m6.clientObservedPeerResetForTest(pair.client_conn));
}

const ServeOneMockCtxForTest = struct {
    alloc: std.mem.Allocator,
    conn: mock.Connection,
    store: *MemStore,
    err: ?anyerror = null,
    done: std.atomic.Value(bool) = .init(false),

    fn run(self: *ServeOneMockCtxForTest) void {
        serveOne(self.alloc, self.conn, self.store) catch |err| {
            self.err = err;
        };
        self.done.store(true, .release);
    }
};

test "stream-r3: M6 delayed FIN remote_store server drains request to EOF" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var store = MemStore.init(alloc);
    defer store.deinit();
    const payload = "delayed-fin-remote-store-payload";
    const hash = try store.addBytes(payload);

    const pair = mock.Pair.init(
        alloc,
        io,
        key.SecretKey.fromBytes([_]u8{70} ** 32).public(),
        key.SecretKey.fromBytes([_]u8{71} ** 32).public(),
    );
    defer pair.deinit(alloc);

    var req_body: std.ArrayList(u8) = .empty;
    defer req_body.deinit(alloc);
    try writeHeader(&req_body, alloc, .list);

    pair.holdSendFin(true);
    const cbi = try pair.client().openBi();
    var cwbuf: [128]u8 = undefined;
    var cw = cbi.send.writer(cwbuf[0..]);
    try writeFrame(cw.writer(), req_body.items);
    try cbi.send.finish(&cw);

    var ctx = ServeOneMockCtxForTest{ .alloc = alloc, .conn = pair.server(), .store = &store };
    var fut = try io.concurrent(ServeOneMockCtxForTest.run, .{&ctx});
    errdefer _ = fut.cancel(io);

    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        if (pair.sendFinWaitStarted(true) or ctx.done.load(.acquire)) break;
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try std.testing.expect(!ctx.done.load(.acquire));
    try std.testing.expect(pair.sendFinWaitStarted(true));
    try std.testing.expect(!pair.lifecycle().server_recv_stopped);

    pair.releaseSendFin(true);
    fut.await(io);
    try std.testing.expect(ctx.err == null);
    try std.testing.expect(!pair.lifecycle().server_recv_stopped);

    var rbuf: [512]u8 = undefined;
    var cr = cbi.recv.reader(rbuf[0..]);
    const resp = try readFrame(alloc, cr.reader());
    defer alloc.free(resp);
    var r: std.Io.Reader = .fixed(resp);
    try expectOk(&r);
    const n = try readU32(&r);
    try std.testing.expectEqual(@as(u32, 1), n);
    const got_hash = try readHash(&r);
    try std.testing.expect(got_hash.eql(hash));
}


// ---------------------------------------------------------------------------
// FR1 cycle C: remote-store client integrity/size and base-fallback tests.
// ---------------------------------------------------------------------------

/// Allocator recording peak live bytes handed out to a child allocator, so
/// bounded-growth claims are measured as peak live memory rather than
/// cumulative allocation traffic (a growing buffer's realloc traffic is not
/// its live footprint).
const PeakAllocator = struct {
    child: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,

    fn init(child: std.mem.Allocator) PeakAllocator {
        return .{ .child = child };
    }

    fn allocator(self: *PeakAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = allocFn,
            .resize = resizeFn,
            .remap = remapFn,
            .free = freeFn,
        } };
    }

    fn noteAdd(self: *PeakAllocator, n: usize) void {
        self.live += n;
        if (self.live > self.peak) self.peak = self.live;
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawAlloc(len, alignment, ret_addr) orelse return null;
        self.noteAdd(len);
        return ptr;
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        if (!self.child.rawResize(memory, alignment, new_len, ret_addr)) return false;
        if (new_len >= memory.len) self.noteAdd(new_len - memory.len) else self.live -= memory.len - new_len;
        return true;
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.child.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        if (new_len >= memory.len) self.noteAdd(new_len - memory.len) else self.live -= memory.len - new_len;
        return ptr;
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *PeakAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
        self.live -= memory.len;
    }
};

/// Allocator that records and refuses any single allocation above `limit`
/// (so a peer-declared huge total is observable without attempting it).
const CapAllocator = struct {
    child: std.mem.Allocator,
    limit: usize,
    max_request: usize = 0,
    refused: usize = 0,

    fn init(child: std.mem.Allocator, limit: usize) CapAllocator {
        return .{ .child = child, .limit = limit };
    }

    fn allocator(self: *CapAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{
            .alloc = allocFn,
            .resize = resizeFn,
            .remap = remapFn,
            .free = freeFn,
        } };
    }

    fn allocFn(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CapAllocator = @ptrCast(@alignCast(ctx));
        if (len > self.max_request) self.max_request = len;
        if (len > self.limit) {
            self.refused += 1;
            return null;
        }
        return self.child.rawAlloc(len, alignment, ret_addr);
    }

    fn resizeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) bool {
        const self: *CapAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > self.limit) {
            self.refused += 1;
            return false;
        }
        return self.child.rawResize(memory, alignment, new_len, ret_addr);
    }

    fn remapFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ret_addr: usize) ?[*]u8 {
        const self: *CapAllocator = @ptrCast(@alignCast(ctx));
        if (new_len > self.limit) {
            self.refused += 1;
            return null;
        }
        return self.child.rawRemap(memory, alignment, new_len, ret_addr);
    }

    fn freeFn(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CapAllocator = @ptrCast(@alignCast(ctx));
        self.child.rawFree(memory, alignment, ret_addr);
    }
};

/// Scripted peer returning a syntactically valid get_stream response of the
/// exact declared size, terminator and EOF, but with changed payload bytes.
const ScriptedGetWrongContent = struct {
    alloc: std.mem.Allocator,
    conn: endpoint_mod.Connection,
    payload_len: usize,
    err: ?anyerror = null,

    fn run(self: *@This()) void {
        self.runInner() catch |err| {
            self.err = err;
        };
    }

    fn runInner(self: *@This()) !void {
        get.boundServiceAccept(self.conn);
        const bi = self.conn.acceptBi() catch return error.Io;
        get.boundServiceStreams(bi);
        var rbuf: [4096]u8 = undefined;
        var sr = bi.recv.reader(rbuf[0..]);
        const req = try readFrame(self.alloc, sr.reader());
        defer self.alloc.free(req);
        if (req.len < 2 or req[0] != PROTOCOL_VERSION or req[1] != @intFromEnum(Op.get_stream)) return error.TestUnexpectedResult;
        try expectStoreEnd(sr.reader());
        var wbuf: [4096]u8 = undefined;
        var sw = bi.send.writer(wbuf[0..]);
        var hdr: [2 + 8]u8 = undefined;
        hdr[0] = PROTOCOL_VERSION;
        hdr[1] = @intFromEnum(StatusCode.ok);
        std.mem.writeInt(u64, hdr[2..10], self.payload_len, .little);
        try writeFrame(sw.writer(), &hdr);
        const wrong = try self.alloc.alloc(u8, self.payload_len);
        defer self.alloc.free(wrong);
        @memset(wrong, 0x5A);
        var off: usize = 0;
        while (off < wrong.len) {
            const n = @min(STREAM_CHUNK_SIZE, wrong.len - off);
            try writeFrame(sw.writer(), wrong[off .. off + n]);
            off += n;
        }
        try writeFrame(sw.writer(), &[_]u8{});
        try bi.send.finish(&sw);
    }
};

/// Scripted peer: answers the streaming-capability probe, accepts an
/// add_stream chunk sequence and returns an ok status with a WRONG hash.
const ScriptedAddWrongReceipt = struct {
    alloc: std.mem.Allocator,
    conn: endpoint_mod.Connection,
    err: ?anyerror = null,

    fn run(self: *@This()) void {
        self.runInner() catch |err| {
            self.err = err;
        };
    }

    fn runInner(self: *@This()) !void {
        while (true) {
            get.boundServiceAccept(self.conn);
            const bi = self.conn.acceptBi() catch return error.Io;
            get.boundServiceStreams(bi);
            var rbuf: [4096]u8 = undefined;
            var sr = bi.recv.reader(rbuf[0..]);
            const req = try readFrame(self.alloc, sr.reader());
            defer self.alloc.free(req);
            if (req.len < 2 or req[0] != PROTOCOL_VERSION) return error.TestUnexpectedResult;
            const op: Op = @enumFromInt(req[1]);
            var wbuf: [4096]u8 = undefined;
            var sw = bi.send.writer(wbuf[0..]);
            if (req[1] == 15) {
                // Streaming capability probe (op byte 15).
                try expectStoreEnd(sr.reader());
                var ok_body: [2]u8 = .{ PROTOCOL_VERSION, @intFromEnum(StatusCode.ok) };
                try writeFrame(sw.writer(), &ok_body);
                try bi.send.finish(&sw);
                continue;
            }
            switch (op) {
                .add_stream => {
                    // Drain chunk frames (len-prefixed frames) until terminator.
                    while (true) {
                        const chunk = try readFrame(self.alloc, sr.reader());
                        self.alloc.free(chunk);
                        if (chunk.len == 0) break;
                    }
                    try expectStoreEnd(sr.reader());
                    var resp: [2 + 32]u8 = undefined;
                    resp[0] = PROTOCOL_VERSION;
                    resp[1] = @intFromEnum(StatusCode.ok);
                    @memcpy(resp[2..34], &Hash.of("not-the-added-content").bytes);
                    try writeFrame(sw.writer(), &resp);
                    try bi.send.finish(&sw);
                    return;
                },
                else => {
                    try writeErrorResponse(sw.writer(), .unknown_op);
                    try bi.send.finish(&sw);
                    return;
                },
            }
        }
    }
};

/// Scripted peer: sends an ok get_stream header declaring a huge total and
/// then one of the malformed tail shapes below.
const ScriptedHugeDeclaredTotal = struct {
    alloc: std.mem.Allocator,
    conn: endpoint_mod.Connection,
    declared_total: u64,
    body: Body = .immediate_terminator,
    err: ?anyerror = null,

    const Body = union(enum) {
        /// A zero-length terminator frame, then FIN.
        immediate_terminator,
        /// A valid u32 length prefix of 1 byte, then FIN with no payload.
        prefix_one_then_fin,
        /// One valid one-byte payload frame, then the zero-length terminator,
        /// then FIN.
        one_byte_frame_then_terminator,
    };

    fn run(self: *@This()) void {
        self.runInner() catch |err| {
            self.err = err;
        };
    }

    fn runInner(self: *@This()) !void {
        get.boundServiceAccept(self.conn);
        const bi = self.conn.acceptBi() catch return error.Io;
        get.boundServiceStreams(bi);
        var rbuf: [4096]u8 = undefined;
        var sr = bi.recv.reader(rbuf[0..]);
        const req = try readFrame(self.alloc, sr.reader());
        defer self.alloc.free(req);
        if (req.len < 2 or req[0] != PROTOCOL_VERSION or req[1] != @intFromEnum(Op.get_stream)) return error.TestUnexpectedResult;
        try expectStoreEnd(sr.reader());
        var wbuf: [4096]u8 = undefined;
        var sw = bi.send.writer(wbuf[0..]);
        var hdr: [2 + 8]u8 = undefined;
        hdr[0] = PROTOCOL_VERSION;
        hdr[1] = @intFromEnum(StatusCode.ok);
        std.mem.writeInt(u64, hdr[2..10], self.declared_total, .little);
        try writeFrame(sw.writer(), &hdr);
        switch (self.body) {
            .immediate_terminator => try writeFrame(sw.writer(), &[_]u8{}),
            .prefix_one_then_fin => {
                var len_buf: [4]u8 = undefined;
                std.mem.writeInt(u32, &len_buf, 1, .little);
                try sw.writer().writeAll(&len_buf);
            },
            .one_byte_frame_then_terminator => {
                try writeFrame(sw.writer(), &.{0x5A});
                try writeFrame(sw.writer(), &[_]u8{});
            },
        }
        try bi.send.finish(&sw);
    }
};

test "remote-store: get_stream response content must hash to the requested hash" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const data = try @import("fixtures.zig").makeTestData(alloc, 20_000);
    defer alloc.free(data);
    const hash = Hash.of(data);

    const pair = try openPair(alloc, io, 0xC1, 0xC2);
    defer pair.close();
    var server = ScriptedGetWrongContent{ .alloc = alloc, .conn = pair.server_conn, .payload_len = data.len };
    var fut = try io.concurrent(ScriptedGetWrongContent.run, .{&server});
    errdefer _ = fut.cancel(io);

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    try std.testing.expectError(error.HashMismatch, remote.getBytes(alloc, hash));
    fut.await(io);
    try std.testing.expect(server.err == null);
}

test "remote-store: add_stream receipt hash must match the added content" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const data = try @import("fixtures.zig").makeTestData(alloc, 128 * 1024);
    defer alloc.free(data);

    const pair = try openPair(alloc, io, 0xC3, 0xC4);
    defer pair.close();
    var server = ScriptedAddWrongReceipt{ .alloc = alloc, .conn = pair.server_conn };
    var fut = try io.concurrent(ScriptedAddWrongReceipt.run, .{&server});
    errdefer _ = fut.cancel(io);

    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    const result = remote.addBytes(data);
    try std.testing.expectError(error.HashMismatch, result);
    fut.await(io);
    try std.testing.expect(server.err == null);
}

test "remote-store: huge declared get_stream total with immediate terminator never allocates the declared size" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hash = Hash.of("absent-huge-declared");

    const pair = try openPair(alloc, io, 0xC5, 0xC6);
    defer pair.close();
    const declared: u64 = 1 << 40;
    var server = ScriptedHugeDeclaredTotal{ .alloc = alloc, .conn = pair.server_conn, .declared_total = declared };
    var fut = try io.concurrent(ScriptedHugeDeclaredTotal.run, .{&server});
    errdefer _ = fut.cancel(io);

    var cap = CapAllocator.init(alloc, 64 * 1024);
    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    try std.testing.expectError(error.Protocol, remote.getBytes(cap.allocator(), hash));
    try std.testing.expectEqual(@as(usize, 0), cap.refused);
    try std.testing.expect(cap.max_request <= 64 * 1024);
    fut.await(io);
    try std.testing.expect(server.err == null);
}

test "remote-store: huge declared get_stream total with a one-byte length prefix and FIN allocates only received payload" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hash = Hash.of("absent-huge-declared-prefix-only");

    const pair = try openPair(alloc, io, 0xC7, 0xC8);
    defer pair.close();
    const declared: u64 = 1 << 40;
    var server = ScriptedHugeDeclaredTotal{
        .alloc = alloc,
        .conn = pair.server_conn,
        .declared_total = declared,
        .body = .prefix_one_then_fin,
    };
    var fut = try io.concurrent(ScriptedHugeDeclaredTotal.run, .{&server});
    errdefer _ = fut.cancel(io);

    var cap = CapAllocator.init(alloc, 64 * 1024);
    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    try std.testing.expectError(error.EndOfStream, remote.getBytes(cap.allocator(), hash));
    try std.testing.expectEqual(@as(usize, 0), cap.refused);
    try std.testing.expect(cap.max_request <= 64 * 1024);
    fut.await(io);
    try std.testing.expect(server.err == null);
}

test "remote-store: huge declared get_stream total with one one-byte frame then terminator allocates only received payload" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const hash = Hash.of("absent-huge-declared-one-byte");

    const pair = try openPair(alloc, io, 0xC9, 0xCA);
    defer pair.close();
    const declared: u64 = 1 << 40;
    var server = ScriptedHugeDeclaredTotal{
        .alloc = alloc,
        .conn = pair.server_conn,
        .declared_total = declared,
        .body = .one_byte_frame_then_terminator,
    };
    var fut = try io.concurrent(ScriptedHugeDeclaredTotal.run, .{&server});
    errdefer _ = fut.cancel(io);

    var cap = CapAllocator.init(alloc, 64 * 1024);
    const remote = RemoteStore(endpoint_mod.Connection){ .allocator = alloc, .conn = pair.client_conn };
    try std.testing.expectError(error.Protocol, remote.getBytes(cap.allocator(), hash));
    try std.testing.expectEqual(@as(usize, 0), cap.refused);
    try std.testing.expect(cap.max_request <= 64 * 1024);
    fut.await(io);
    try std.testing.expect(server.err == null);
}


// ── quiet streams (part 1): the blobs service wait limit ─────────────────────
// A blobs server must not be held for ever by a peer that opens a stream and
// is silent. `serveOne` bounds its accept and its stream waits with the
// service limit; the test-only override shortens it so the test waits a short
// limit, not a minute.

fn quietBlobsWaitDone(io: std.Io, done: *const std.atomic.Value(bool), timeout_ms: usize) bool {
    var waited: usize = 0;
    while (!done.load(.acquire) and waited < timeout_ms) : (waited += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    return done.load(.acquire);
}

test "quiet streams: a blobs service releases a silent client within the service wait limit" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    limits.setServiceStreamWaitNsForTest(200 * std.time.ns_per_ms);
    defer limits.setServiceStreamWaitNsForTest(0);

    var backend = MemStore.init(alloc);
    defer backend.deinit();

    const ServeRun = struct {
        alloc: std.mem.Allocator,
        conn: endpoint_mod.Connection,
        store: *MemStore,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),

        fn run(self: *@This()) void {
            serveOne(self.alloc, self.conn, self.store) catch |err| {
                self.err = err;
            };
            self.done.store(true, .release);
        }
    };

    // (a) the client opens a bi stream and sends nothing: the server must not
    // be held in acceptBi.
    {
        const pair = try openPair(alloc, io, 0xC3, 0xC4);
        var pair_closed = false;
        defer if (!pair_closed) pair.close();
        var serve: ServeRun = .{ .alloc = alloc, .conn = pair.server_conn, .store = &backend };
        const t = try std.Thread.spawn(.{}, ServeRun.run, .{&serve});
        var joined = false;
        defer if (!joined) {
            if (!pair_closed) {
                pair.close();
                pair_closed = true;
            }
            t.join();
        };
        const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
        const bi = try pair.client_conn.openBi();
        _ = bi;
        const done = quietBlobsWaitDone(io, &serve.done, 3_000);
        if (done) {
            t.join();
            joined = true;
        }
        const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
        std.debug.print("QUIET-BLOBS silent accept ended={} err={?s} took_ms={d}\n", .{
            done, if (serve.err) |e| @errorName(e) else null, took_ms,
        });
        try std.testing.expect(done);
        try std.testing.expect(took_ms >= 100);
        try std.testing.expect(took_ms < 2_000);
    }

    // (b) the client opens a bi stream and sends only a partial request, then
    // is silent: the server must not be held in the request read.
    {
        const pair = try openPair(alloc, io, 0xC5, 0xC6);
        var pair_closed = false;
        defer if (!pair_closed) pair.close();
        var serve: ServeRun = .{ .alloc = alloc, .conn = pair.server_conn, .store = &backend };
        const t = try std.Thread.spawn(.{}, ServeRun.run, .{&serve});
        var joined = false;
        defer if (!joined) {
            if (!pair_closed) {
                pair.close();
                pair_closed = true;
            }
            t.join();
        };
        const bi = try pair.client_conn.openBi();
        var wbuf: [16]u8 = undefined;
        var w = bi.send.writer(wbuf[0..]);
        try w.writer().writeAll("\x00\x01"); // not a whole frame
        try w.flush();
        const started_ns = std.Io.Clock.now(.awake, io).nanoseconds;
        const done = quietBlobsWaitDone(io, &serve.done, 3_000);
        if (done) {
            t.join();
            joined = true;
        }
        const took_ms = @divTrunc(std.Io.Clock.now(.awake, io).nanoseconds - started_ns, std.time.ns_per_ms);
        std.debug.print("QUIET-BLOBS partial request ended={} err={?s} took_ms={d}\n", .{
            done, if (serve.err) |e| @errorName(e) else null, took_ms,
        });
        try std.testing.expect(done);
        try std.testing.expect(took_ms < 2_000);
    }
}
