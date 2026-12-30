//! Bounded HTTP/1.1 body reading for messages from a hostile peer.
//!
//! The stdlib body reader is not used on untrusted messages: it asserts on
//! an unsettled `Expect` header and adds 2 to the peer-named chunk size
//! without a bounds check, so either can crash a safety-checked build.
//! Heads still come from `std.http.Server.receiveHead` (or the in-tree
//! hand-rolled parsers); this module owns framing from there on.
//!
//! Contract: `Expect: 100-continue` is answered with `100 Continue` and
//! reading continues; any other expectation gets `417`
//! (`error.ExpectationFailed`). Each chunk size is compared with the
//! caller's remaining budget before any arithmetic on it. Bodies are
//! capped at `max_body`; an over-cap `Content-Length` fails before a byte
//! is read. Chunk extensions survive only as discarded bytes; trailers are
//! discarded under `max_trailer_bytes`. A chunk not followed by CRLF is an
//! error. A request with a non-identity `Content-Encoding` is rejected; the
//! HTTPS client does the same when it parses a response head.

const std = @import("std");

pub const Error = error{
    ReadFailed,
    WriteFailed,
    BodyTooLarge,
    ProtocolError,
    ExpectationFailed,
    UnsupportedContentEncoding,
};

/// Bound on trailer lines (plus the final empty line) consumed for one
/// body; contents are discarded. Framing lines are bounded separately in
/// `readChunked` — see `max_framing_slack_bytes`.
pub const max_trailer_bytes: usize = 16 * 1024;

/// Slack on top of the per-body framing bound. `readChunked` allows
/// `6 * max_body` framing bytes (a 1-byte chunk costs 5: 3 for the size
/// line incl. CRLF, 2 for the trailing CRLF) plus this slack, which
/// absorbs the final chunk and short extensions.
pub const max_framing_slack_bytes: usize = 64 * 1024;

/// Chunk-size hex digits accepted. 16 digits can name up to 2^64-1, which is
/// then rejected by the budget check before any arithmetic.
const max_chunk_size_digits: usize = 16;

/// Outcome of settling a request `Expect` header.
pub const ExpectOutcome = enum {
    /// No `Expect` header was present.
    none,
    /// `Expect: 100-continue` was present and answered; body may be read.
    continue_answered,
    /// Any other expectation: a 417 has been sent; do not read the body.
    failed,
};

/// Settle `request`'s `Expect` header before any body read.
///
/// * `100-continue` → writes `HTTP/1.1 100 Continue\r\n\r\n`, flushes, clears
///   the header, returns `.continue_answered`.
/// * anything else → writes a `417 Expectation Failed` head
///   (`connection: close`, `content-length: 0`), flushes, returns `.failed`.
///   The caller must NOT then call `request.respond` (a second response on
///   the same connection would corrupt the stream) — just return.
/// * no header → `.none`.
///
/// This is the ONLY place that touches `request.head.expect`. It never
/// asserts: the header value is compared, not assumed.
pub fn settleExpect(request: *std.http.Server.Request) Error!ExpectOutcome {
    const expect = request.head.expect orelse return .none;
    if (std.ascii.eqlIgnoreCase(std.mem.trim(u8, expect, " \t"), "100-continue")) {
        // Exact write the standard library performs in
        // `writeExpectContinue`, version line included: `std.http` writes
        // "HTTP/1.1" unconditionally here.
        request.server.out.writeAll("HTTP/1.1 100 Continue\r\n\r\n") catch return error.WriteFailed;
        request.server.out.flush() catch return error.WriteFailed;
        request.head.expect = null;
        return .continue_answered;
    }
    writeExpectationFailed(request) catch return error.WriteFailed;
    return .failed;
}

fn writeExpectationFailed(request: *std.http.Server.Request) Error!void {
    // Route through `respond` so the status phrase and header order stay the
    // standard library's. `respond` calls `writeExpectContinue` first, which
    // would error `HttpExpectationFailed` on the (non-100) expectation — clear
    // the header first, since our own 417 line replaces it. `respond` also
    // calls `discardBody`, which with `keep_alive=false` never touches the
    // chunked reader, so the overflow fault cannot fire here.
    request.head.expect = null;
    request.respond("", .{
        .status = .expectation_failed,
        .keep_alive = false,
    }) catch |err| switch (err) {
        error.WriteFailed => return error.WriteFailed,
        // Unreachable now that the header is cleared; mapped, not asserted.
        error.HttpExpectationFailed => return error.WriteFailed,
    };
}

/// Read one request body from `request` into `out`, capped at `max_body`.
///
/// Preconditions (all checked, never asserted):
///   * the expectation must already be settled (see `settleExpect`), or this
///     returns `error.ExpectationFailed` without reading. The check is a
///     plain comparison, so an unsettled header is an error, not an assert —
///     which is exactly the fault this module replaces.
///   * the request method should be one that carries a body (POST/PUT/PATCH).
///     For other methods there is no body by definition; returns success
///     with zero bytes written, matching `readerExpectNone` (which returns
///     the `.ending` reader for bodiless methods).
///
/// Framing comes from `request.head`:
///   * `transfer_encoding == .chunked` → chunked decoding with the budget
///     check on every chunk size before any addition;
///   * `content_length != null` → exactly that many bytes;
///   * neither → zero bytes. (A bodied method such as POST with no framing
///     is defined as an empty body here, where `std.http` would have read
///     to EOF; no caller sends that shape, and reading to EOF on a
///     keep-alive-free connection is how a slow peer would stall the loop.)
///
/// Chunk extensions and trailers are consumed (bounded). `Content-Encoding`
/// other than `identity` is rejected before reading.
pub fn readRequestBody(
    request: *std.http.Server.Request,
    out: *std.Io.Writer,
    max_body: usize,
    scratch: []u8,
) Error!void {
    if (request.head.expect != null) return error.ExpectationFailed;
    if (request.head.transfer_compression != .identity) return error.UnsupportedContentEncoding;
    const in = request.server.reader.in;
    // `respond` with keep-alive would read the body itself when it still
    // finds `.received_head`. Every caller closes the connection as well.
    defer request.server.reader.state = .ready;
    if (!request.head.method.requestHasBody()) return;
    switch (request.head.transfer_encoding) {
        .chunked => try readChunked(in, out, max_body, scratch),
        .none => {
            const len = request.head.content_length orelse return;
            if (len > max_body) return error.BodyTooLarge;
            try copyExact(in, out, @intCast(len), scratch);
        },
    }
}

/// Response-side counterpart for the in-tree clients that parse their own
/// response head: read a chunked, content-length, or read-to-EOF body from
/// `reader` into `out`, capped at `max_body`.
///
/// If both `chunked` and `content_length` are set the caller must have
/// rejected it first (both in-tree clients do); chunked wins here.
pub fn readResponseBody(
    reader: *std.Io.Reader,
    out: ?*std.Io.Writer,
    max_body: usize,
    framing: struct {
        content_length: ?u64,
        chunked: bool,
    },
    scratch: []u8,
) Error!void {
    if (framing.chunked) {
        try readChunked(reader, out, max_body, scratch);
        return;
    }
    if (framing.content_length) |len| {
        if (len > max_body) return error.BodyTooLarge;
        try copyExact(reader, out, @intCast(len), scratch);
        return;
    }
    try readToEof(reader, out, max_body, scratch);
}

/// Chunked decoding with the size budget checked before any arithmetic on
/// the chunk size. `out == null` discards (still bounded).
///
/// Two bounds: size lines are charged against `6 * max_body + slack` (an
/// honest sender with 1-byte chunks spends 5 framing bytes per data byte),
/// while trailer lines are charged against `max_trailer_bytes`. The
/// per-chunk data budget (`max_body`) applies on top.
fn readChunked(
    reader: *std.Io.Reader,
    out_nullable: ?*std.Io.Writer,
    max_body: usize,
    scratch: []u8,
) Error!void {
    var total: usize = 0;
    var framing_bytes: usize = 0;
    const framing_limit = (6 *| max_body) +| max_framing_slack_bytes;
    while (true) {
        const line = try takeBodyLine(reader, &framing_bytes, framing_limit);
        var size_txt = line;
        if (std.mem.indexOfScalar(u8, size_txt, ';')) |semi| size_txt = size_txt[0..semi];
        size_txt = std.mem.trim(u8, size_txt, " \t");
        if (size_txt.len == 0 or size_txt.len > max_chunk_size_digits) return error.ProtocolError;
        for (size_txt) |c| {
            if (!std.ascii.isHex(c)) return error.ProtocolError;
        }
        const size = std.fmt.parseInt(u64, size_txt, 16) catch return error.ProtocolError;
        if (size == 0) break;
        // Check before any arithmetic on `size`; `total <= max_body` holds
        // by induction.
        if (size > max_body - total) return error.BodyTooLarge;
        const size_usize: usize = @intCast(size);
        try copyExact(reader, out_nullable, size_usize, scratch);
        total += size_usize;
        const crlf = try takeBodyLine(reader, &framing_bytes, framing_limit);
        if (crlf.len != 0) return error.ProtocolError;
    }
    var trailer_bytes: usize = 0;
    while (true) {
        const line = try takeBodyLine(reader, &trailer_bytes, max_trailer_bytes);
        if (line.len == 0) return;
    }
}

/// One line (without CRLF), charged to `counter` against `limit`.
fn takeBodyLine(reader: *std.Io.Reader, counter: *usize, limit: usize) Error![]const u8 {
    const maybe = reader.takeDelimiter('\n') catch |err| switch (err) {
        error.StreamTooLong => return error.ProtocolError,
        error.ReadFailed => return error.ReadFailed,
    };
    const raw = maybe orelse return error.ProtocolError;
    counter.* += raw.len + 1;
    if (counter.* > limit) return error.ProtocolError;
    return std.mem.trimEnd(u8, raw, "\r");
}

fn copyExact(
    reader: *std.Io.Reader,
    out_nullable: ?*std.Io.Writer,
    n: usize,
    scratch: []u8,
) Error!void {
    var remaining = n;
    while (remaining > 0) {
        const take = @min(remaining, scratch.len);
        reader.readSliceAll(scratch[0..take]) catch return error.ReadFailed;
        if (out_nullable) |out| {
            out.writeAll(scratch[0..take]) catch return error.WriteFailed;
        }
        remaining -= take;
    }
}

fn readToEof(
    reader: *std.Io.Reader,
    out_nullable: ?*std.Io.Writer,
    max_body: usize,
    scratch: []u8,
) Error!void {
    var total: usize = 0;
    while (true) {
        const n = reader.readSliceShort(scratch) catch return error.ReadFailed;
        if (n == 0) return;
        total += n;
        if (total > max_body) return error.BodyTooLarge;
        if (out_nullable) |out| {
            out.writeAll(scratch[0..n]) catch return error.WriteFailed;
        }
    }
}

// ---------------------------------------------------------------------------
// Unit tests for the framing core (in-memory readers; the wire-level tests
// against the real server loops live in the callers' test blocks).
// ---------------------------------------------------------------------------

const testing = std.testing;

fn chunkedFrom(text: []const u8, out: *std.Io.Writer, max_body: usize) Error!void {
    var r: std.Io.Reader = .fixed(text);
    var scratch: [16]u8 = undefined;
    try readChunked(&r, out, max_body, &scratch);
}

test "httpcrash: http_body chunk sizes fffffffffffffffe and ffffffffffffffff as first chunk are errors, not crashes" {
    var sink_buf: [64]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try testing.expectError(error.BodyTooLarge, chunkedFrom("fffffffffffffffe\r\nAB", &sink, 1024));
    try testing.expectError(error.BodyTooLarge, chunkedFrom("ffffffffffffffff\r\nAB", &sink, 1024));
    try testing.expectError(error.BodyTooLarge, chunkedFrom("7fffffffffffffff\r\nAB", &sink, 1024));
}

test "httpcrash: http_body overflow chunk size as a later chunk is an error, not a crash" {
    var sink_buf: [64]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    // First chunk is in-budget; the second names 2^64-1.
    try testing.expectError(error.BodyTooLarge, chunkedFrom("2\r\nAB\r\nffffffffffffffff\r\nAB", &sink, 1024));
    try testing.expectError(error.BodyTooLarge, chunkedFrom("2\r\nAB\r\nfffffffffffffffe\r\nAB", &sink, 1024));
}

test "httpcrash: http_body honest chunked body with extensions and trailers decodes" {
    var sink_buf: [128]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try chunkedFrom("4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Trailer: v\r\n\r\n", &sink, 1024);
    try testing.expectEqualStrings("Wikipedia", sink.buffered());
}

test "httpcrash: http_body cut-off chunked body is an error" {
    var sink_buf: [64]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    try testing.expectError(error.ReadFailed, chunkedFrom("4\r\nWi", &sink, 1024));
    try testing.expectError(error.ProtocolError, chunkedFrom("4\r\nWikiXX0\r\n\r\n", &sink, 1024));
}

test "httpcrash: http_body 1-byte chunks at the body cap decode (framing scales with body)" {
    const a = testing.allocator;
    const body_len: usize = 256 * 1024;
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(a);
    try wire.ensureTotalCapacity(a, body_len * 4 + 4);
    for (0..body_len) |_| try wire.appendSlice(a, "1\r\nA\r\n");
    try wire.appendSlice(a, "0\r\n\r\n");
    // Framing alone is ~1 MiB for a 256 KiB body; the old fixed 16 KiB
    // budget rejected this honest shape. The data budget still caps the
    // decoded bytes at exactly body_len.
    var sink: std.Io.Writer.Allocating = .init(a);
    defer sink.deinit();
    try chunkedFrom(wire.items, &sink.writer, body_len);
    try testing.expectEqual(body_len, sink.writer.buffered().len);
}

test "httpcrash: http_body framing lines past the framing bound are rejected" {
    // Chunks padded with long extensions: data (20000 bytes) fits a
    // 256 KiB cap, but framing (~106 bytes/chunk) exceeds 6*cap+slack,
    // so the framing bound — not the data bound — must fire.
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try wire.ensureTotalCapacity(testing.allocator, 20_000 * 108 + 3);
    for (0..20_000) |_| {
        try wire.appendSlice(testing.allocator, "1;");
        for (0..100) |_| try wire.append(testing.allocator, 'a');
        try wire.appendSlice(testing.allocator, "\r\nA\r\n");
    }
    try wire.appendSlice(testing.allocator, "0\r\n\r\n");
    var sink: std.Io.Writer.Allocating = .init(testing.allocator);
    defer sink.deinit();
    try testing.expectError(error.ProtocolError, chunkedFrom(wire.items, &sink.writer, 256 * 1024));
}

test "httpcrash: http_body trailers past the trailer budget are rejected" {
    var sink_buf: [64]u8 = undefined;
    var sink: std.Io.Writer = .fixed(&sink_buf);
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(testing.allocator);
    try wire.appendSlice(testing.allocator, "2\r\nAB\r\n0\r\n");
    const line = "X-T: " ++ ("v" ** 64) ++ "\r\n";
    for (0..400) |_| try wire.appendSlice(testing.allocator, line);
    try wire.appendSlice(testing.allocator, "\r\n");
    try testing.expectError(error.ProtocolError, chunkedFrom(wire.items, &sink, 1024));
}
