//! Partial BAO entries: verified-range ingestion, chunk bitfields,
//! partial-to-complete transition, and export/import of partial state.
//!
//! A partial entry holds the root hash, the blob size, the BAO outboard,
//! a presence bitfield over the 1 KiB chunks, and a sparse data buffer.
//! Inserted ranges are verified against the root hash before they are
//! placed (bao.decodeVerifiedRanges); when every chunk is present the entry
//! transitions to a complete blob after a final full-content hash check.
//!
//! Trust boundary for import: imported state is structurally validated and
//! its outboard is bound to the root hash (the root parent pair must
//! recombine to the root); a fully-present import is additionally
//! full-hash-checked at import. Imported chunk bytes that are not yet
//! complete are held as unverified sparse data — they can NEVER become a
//! corrupt complete blob, because the partial-to-complete transition
//! re-checks the full content hash, and every later range insertion is
//! wire-verified against the root. A forged import is therefore at worst
//! garbage that fails completion, matching the store's read-time integrity
//! model (fs_store getBytes/openReader verify content against the hash).

const std = @import("std");
const Hash = @import("../hash.zig").Hash;
const bao = @import("bao.zig");
const hazmat = @import("blake3_hazmat.zig");
const types = @import("types.zig");
const Blake3 = std.crypto.hash.Blake3;

pub const CHUNK_LEN: usize = bao.CHUNK_LEN;
pub const Error = types.Error;

const export_magic = "ZBPS1";

pub const Bitfield = struct {
    words: []u64,
    chunk_count: u64,

    pub fn init(allocator: std.mem.Allocator, chunk_count: u64) Error!Bitfield {
        const word_count = (chunk_count + 63) / 64;
        const n: usize = @intCast(word_count);
        const words = allocator.alloc(u64, n) catch return error.OutOfMemory;
        @memset(words, 0);
        return .{ .words = words, .chunk_count = chunk_count };
    }

    pub fn deinit(self: *Bitfield, allocator: std.mem.Allocator) void {
        allocator.free(self.words);
        self.* = undefined;
    }

    pub fn set(self: *Bitfield, chunk: u64) void {
        if (chunk >= self.chunk_count) return;
        const word: usize = @intCast(chunk / 64);
        self.words[word] |= @as(u64, 1) << @intCast(chunk % 64);
    }

    pub fn clear(self: *Bitfield, chunk: u64) void {
        if (chunk >= self.chunk_count) return;
        const word: usize = @intCast(chunk / 64);
        self.words[word] &= ~(@as(u64, 1) << @intCast(chunk % 64));
    }

    pub fn isSet(self: *const Bitfield, chunk: u64) bool {
        if (chunk >= self.chunk_count) return false;
        const word: usize = @intCast(chunk / 64);
        return (self.words[word] & (@as(u64, 1) << @intCast(chunk % 64))) != 0;
    }

    pub fn allSet(self: *const Bitfield) bool {
        // Only real chunk bits count — padding bits beyond chunk_count must
        // never forge completion (a forged import can set padding and clear a
        // real chunk while keeping a whole-word popcount equal to chunk_count).
        var chunk: u64 = 0;
        while (chunk < self.chunk_count) : (chunk += 1) {
            if (!self.isSet(chunk)) return false;
        }
        return true;
    }

    pub fn countSet(self: *const Bitfield) u64 {
        var count: u64 = 0;
        var chunk: u64 = 0;
        while (chunk < self.chunk_count) : (chunk += 1) {
            if (self.isSet(chunk)) count += 1;
        }
        return count;
    }

    /// True when any bit past `chunk_count` is set in the word backing store.
    fn hasPaddingBits(self: *const Bitfield) bool {
        if (self.chunk_count == 0) {
            for (self.words) |word| if (word != 0) return true;
            return false;
        }
        const last_chunk = self.chunk_count - 1;
        const last_word: usize = @intCast(last_chunk / 64);
        const used_in_last: u32 = @intCast((last_chunk % 64) + 1); // 1..=64
        // Mask of valid bits in the final word; anything above is padding.
        // When used_in_last == 64 the whole word is real chunks (no padding).
        if (used_in_last < 64) {
            const valid_mask: u64 = (@as(u64, 1) << @intCast(used_in_last)) - 1;
            if ((self.words[last_word] & ~valid_mask) != 0) return true;
        }
        var w: usize = last_word + 1;
        while (w < self.words.len) : (w += 1) {
            if (self.words[w] != 0) return true;
        }
        return false;
    }

    /// Serialize little-endian words (persistence + export).
    pub fn toBytes(self: *const Bitfield, allocator: std.mem.Allocator) Error![]u8 {
        const out = allocator.alloc(u8, self.words.len * 8) catch return error.OutOfMemory;
        for (self.words, 0..) |word, i| {
            std.mem.writeInt(u64, out[i * 8 ..][0..8], word, .little);
        }
        return out;
    }

    pub fn fromBytes(allocator: std.mem.Allocator, bytes: []const u8, chunk_count: u64) Error!Bitfield {
        const word_count = (chunk_count + 63) / 64;
        if (bytes.len != word_count * 8) return error.InvalidState;
        var self = try init(allocator, chunk_count);
        errdefer self.deinit(allocator);
        for (self.words, 0..) |_, i| {
            self.words[i] = std.mem.readInt(u64, bytes[i * 8 ..][0..8], .little);
        }
        // Reject ANY padding bit: they are never produced by `set`, and a
        // popcount-only check misses the forge where padding is set and a real
        // chunk bit is clear while countSet still equals chunk_count.
        if (self.hasPaddingBits()) return error.InvalidState;
        return self;
    }

    /// Boundaries of the present ranges, as [start, end) chunk pairs.
    pub fn presentBoundaries(self: *const Bitfield, allocator: std.mem.Allocator) Error![]u64 {
        return self.rangeBoundaries(allocator, true);
    }

    /// Boundaries of the missing ranges, as [start, end) chunk pairs.
    pub fn missingBoundaries(self: *const Bitfield, allocator: std.mem.Allocator) Error![]u64 {
        return self.rangeBoundaries(allocator, false);
    }

    fn rangeBoundaries(self: *const Bitfield, allocator: std.mem.Allocator, want_set: bool) Error![]u64 {
        var out: std.ArrayList(u64) = .empty;
        errdefer out.deinit(allocator);
        var i: u64 = 0;
        while (i < self.chunk_count) {
            if (self.isSet(i) == want_set) {
                const start = i;
                while (i < self.chunk_count and self.isSet(i) == want_set) i += 1;
                out.append(allocator, start) catch return error.OutOfMemory;
                out.append(allocator, i) catch return error.OutOfMemory;
            } else {
                i += 1;
            }
        }
        return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }
};

/// In-memory sparse-buffer policy: entries up to this declared size keep the
/// original contiguous sparse buffer. Larger entries switch to a per-present-
/// chunk map so storage grows with chunks actually received, not declared size.
pub const MAX_SPARSE_INLINE_BYTES: u64 = 1024 * 1024;

pub const PartialEntry = struct {
    allocator: std.mem.Allocator,
    hash: Hash,
    size: u64,
    outboard: []u8,
    data: []u8,
    sparse_inline: bool,
    chunks: std.AutoHashMapUnmanaged(u64, []u8) = .empty,
    bitfield: Bitfield,

    /// Create an empty partial entry. `outboard` is copied; the caller
    /// keeps ownership of the passed slice. There is no wire/decoder size
    /// ceiling: large entries use the chunk-map representation whose metadata
    /// follows the outboard/bitfield, not the declared blob bytes.
    pub fn create(allocator: std.mem.Allocator, hash: Hash, size: u64, outboard: []const u8) Error!PartialEntry {
        if (size == 0) return error.InvalidState; // empty blobs are complete by construction
        const outboard_owned = allocator.dupe(u8, outboard) catch return error.OutOfMemory;
        errdefer allocator.free(outboard_owned);
        const sparse_inline = size <= MAX_SPARSE_INLINE_BYTES;
        var data: []u8 = &.{};
        if (sparse_inline) {
            const size_usize = std.math.cast(usize, size) orelse return error.InvalidState;
            data = allocator.alloc(u8, size_usize) catch return error.OutOfMemory;
            errdefer allocator.free(data);
            @memset(data, 0);
        }
        var bitfield = try Bitfield.init(allocator, chunkCount(size));
        errdefer bitfield.deinit(allocator);
        return .{
            .allocator = allocator,
            .hash = hash,
            .size = size,
            .outboard = outboard_owned,
            .data = data,
            .sparse_inline = sparse_inline,
            .chunks = .empty,
            .bitfield = bitfield,
        };
    }

    pub fn deinit(self: *PartialEntry) void {
        self.bitfield.deinit(self.allocator);
        if (self.sparse_inline) {
            self.allocator.free(self.data);
        } else {
            var it = self.chunks.iterator();
            while (it.next()) |e| self.allocator.free(e.value_ptr.*);
            self.chunks.deinit(self.allocator);
        }
        self.allocator.free(self.outboard);
        self.* = undefined;
    }

    pub fn chunkCount(size: u64) u64 {
        return size / CHUNK_LEN + @as(u64, if (size % CHUNK_LEN != 0) 1 else 0);
    }

    fn chunkLen(self: *const PartialEntry, chunk: u64) usize {
        const offset = chunk * CHUNK_LEN;
        if (offset >= self.size) return 0;
        const calc = std.math.cast(usize, self.size - offset) orelse return CHUNK_LEN;
        return @min(CHUNK_LEN, calc);
    }

    pub fn isComplete(self: *const PartialEntry) bool {
        return self.bitfield.allSet();
    }

    /// Bytes present so far (for BlobStatus.partial reporting).
    pub fn presentBytes(self: *const PartialEntry) u64 {
        const full_chunks = self.bitfield.countSet();
        const last = chunkCount(self.size) - 1;
        var bytes = full_chunks * CHUNK_LEN;
        if (self.bitfield.isSet(last)) {
            const last_len = self.size - last * CHUNK_LEN;
            bytes -= CHUNK_LEN - last_len;
        }
        return bytes;
    }

    fn chunkSlice(self: *const PartialEntry, chunk: u64) Error![]const u8 {
        const len = self.chunkLen(chunk);
        if (self.sparse_inline) {
            const off = std.math.cast(usize, chunk * CHUNK_LEN) orelse return error.InvalidState;
            return self.data[off..][0..len];
        }
        const stored = self.chunks.get(chunk) orelse return error.InvalidState;
        if (stored.len != len) return error.InvalidState;
        return stored;
    }

    /// Place verified chunk bytes into the entry's representation.
    fn placeRawChunk(self: *PartialEntry, chunk: u64, bytes: []const u8) Error!void {
        const len = self.chunkLen(chunk);
        if (chunk >= chunkCount(self.size) or bytes.len != len) return error.InvalidState;
        if (self.sparse_inline) {
            const off = std.math.cast(usize, chunk * CHUNK_LEN) orelse return error.InvalidState;
            @memcpy(self.data[off..][0..len], bytes);
            return;
        }
        const copy = self.allocator.alloc(u8, len) catch return error.OutOfMemory;
        @memcpy(copy, bytes);
        const gop = self.chunks.getOrPut(self.allocator, chunk) catch {
            self.allocator.free(copy);
            return error.OutOfMemory;
        };
        if (gop.found_existing) {
            self.allocator.free(gop.value_ptr.*);
        }
        gop.value_ptr.* = copy;
    }

    const InsertJournalEntry = struct {
        chunk: u64,
        was_set: bool,
        prev_map: ?[]u8 = null,
        prev_inline: ?[]u8 = null,
    };

    const InsertCtx = struct {
        entry: *PartialEntry,
        journal: std.ArrayList(InsertJournalEntry) = .empty,

        fn sink(self: *InsertCtx) bao.ChunkSink {
            return .{ .ptr = self, .vtable = &.{ .chunk = chunkFn } };
        }

        fn chunkFn(ctx: *anyopaque, chunk: u64, bytes: []const u8) bao.Error!void {
            const self: *InsertCtx = @ptrCast(@alignCast(ctx));
            const entry = self.entry;
            const len = entry.chunkLen(chunk);
            if (chunk >= chunkCount(entry.size) or bytes.len != len) return error.InvalidState;
            const was_set = entry.bitfield.isSet(chunk);
            if (entry.sparse_inline) {
                var je: InsertJournalEntry = .{ .chunk = chunk, .was_set = was_set };
                if (was_set) {
                    const prev = entry.allocator.alloc(u8, len) catch return error.OutOfMemory;
                    @memcpy(prev, try entry.chunkSlice(chunk));
                    je.prev_inline = prev;
                }
                self.journal.append(entry.allocator, je) catch {
                    if (je.prev_inline) |prev| entry.allocator.free(prev);
                    return error.OutOfMemory;
                };
                const off = std.math.cast(usize, chunk * CHUNK_LEN) orelse return error.InvalidState;
                @memcpy(entry.data[off..][0..len], bytes);
                entry.bitfield.set(chunk);
                return;
            }
            var new_buf: ?[]u8 = null;
            if (!was_set) {
                const copy = entry.allocator.alloc(u8, len) catch return error.OutOfMemory;
                @memcpy(copy, bytes);
                new_buf = copy;
            } else {
                const copy = entry.allocator.alloc(u8, len) catch return error.OutOfMemory;
                @memcpy(copy, bytes);
                new_buf = copy;
            }
            const je: InsertJournalEntry = .{
                .chunk = chunk,
                .was_set = was_set,
                .prev_map = if (was_set) entry.chunks.get(chunk) else null,
            };
            const gop = entry.chunks.getOrPut(entry.allocator, chunk) catch {
                entry.allocator.free(new_buf.?);
                return error.OutOfMemory;
            };
            gop.value_ptr.* = new_buf.?;
            self.journal.append(entry.allocator, je) catch {
                _ = entry.chunks.remove(chunk);
                if (je.prev_map) |prev| {
                    entry.chunks.put(entry.allocator, chunk, prev) catch {};
                }
                entry.allocator.free(new_buf.?);
                return error.OutOfMemory;
            };
            entry.bitfield.set(chunk);
        }

        fn rollback(self: *InsertCtx) void {
            const entry = self.entry;
            var i = self.journal.items.len;
            while (i > 0) {
                i -= 1;
                const je = self.journal.items[i];
                if (entry.sparse_inline) {
                    const off = std.math.cast(usize, je.chunk * CHUNK_LEN) orelse continue;
                    const len = entry.chunkLen(je.chunk);
                    if (je.prev_inline) |prev| {
                        @memcpy(entry.data[off..][0..len], prev);
                        entry.allocator.free(prev);
                    } else {
                        @memset(entry.data[off..][0..len], 0);
                        entry.bitfield.clear(je.chunk);
                    }
                } else {
                    if (je.was_set) {
                        if (entry.chunks.getPtr(je.chunk)) |cur| {
                            entry.allocator.free(cur.*);
                            if (je.prev_map) |prev| {
                                cur.* = prev;
                            } else {
                                _ = entry.chunks.remove(je.chunk);
                            }
                        }
                    } else {
                        if (entry.chunks.fetchRemove(je.chunk)) |kv| entry.allocator.free(kv.value);
                        entry.bitfield.clear(je.chunk);
                    }
                }
            }
            self.journal.clearRetainingCapacity();
        }

        fn commitJournal(self: *InsertCtx) void {
            const entry = self.entry;
            for (self.journal.items) |je| {
                if (entry.sparse_inline) {
                    if (je.prev_inline) |prev| entry.allocator.free(prev);
                } else {
                    if (je.was_set) {
                        if (je.prev_map) |prev| if (entry.chunks.get(je.chunk) != null) entry.allocator.free(prev);
                    }
                }
            }
            self.journal.clearRetainingCapacity();
        }
    };

    /// Verify an encoded range (wire bytes as produced by bao.encodeRanges /
    /// encodeRangesFromReaderToWriter) against the root hash and place its
    /// verified chunks directly into the entry through the chunk sink — no
    /// full decoded temporary. A failed decode/placement rolls back every
    /// chunk this call touched (no trace on failure).
    pub fn insertEncoded(self: *PartialEntry, encoded: []const u8, ranges: bao.ChunkRanges) Error!void {
        var ctx: InsertCtx = .{ .entry = self };
        defer ctx.journal.deinit(self.allocator);
        {
            var r: std.Io.Reader = .fixed(encoded);
            bao.decodeVerifiedToChunkSink(self.allocator, self.hash, self.size, &r, ranges, ctx.sink()) catch |err| {
                ctx.rollback();
                return switch (err) {
                    error.OutOfMemory => error.OutOfMemory,
                    error.InvalidState => error.InvalidState,
                    else => error.HashMismatch,
                };
            };
        }
        ctx.commitJournal();
    }

    /// Place already-verified chunk bytes (e.g. from a trusted local source)
    /// and mark the chunks present. The caller asserts verification.
    pub fn placeDecoded(self: *PartialEntry, decoded: []const u8, ranges: bao.ChunkRanges) Error!void {
        var off: usize = 0;
        var i: usize = 0;
        if (ranges.boundaries.len % 2 != 0) return error.InvalidState;
        while (i + 1 < ranges.boundaries.len) : (i += 2) {
            const start = ranges.boundaries[i];
            const end = @min(ranges.boundaries[i + 1], chunkCount(self.size));
            var chunk = start;
            while (chunk < end) : (chunk += 1) {
                const len = self.chunkLen(chunk);
                if (off + len > decoded.len) return error.InvalidState;
                try self.placeRawChunk(chunk, decoded[off..][0..len]);
                self.bitfield.set(chunk);
                off += len;
            }
        }
    }

    fn verifyFullHashAssumedComplete(self: *const PartialEntry) Error!void {
        var hasher = Blake3.init(.{});
        var chunk: u64 = 0;
        while (chunk < self.bitfield.chunk_count) : (chunk += 1) {
            const bytes = try self.chunkSlice(chunk);
            hasher.update(bytes);
        }
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        if (!Hash.fromBytes(digest).eql(self.hash)) return error.HashMismatch;
    }

    /// Full-content verification (requires every chunk present).
    pub fn verifyFullHash(self: *const PartialEntry) Error!void {
        if (!self.isComplete()) return error.Incomplete;
        return self.verifyFullHashAssumedComplete();
    }

    /// Transition to complete: requires every chunk present, then re-checks
    /// the full content against the root hash. Returns one owned copy of the
    /// complete blob bytes (the caller may hand it to a store without a second
    /// copy via addOwned; prefer `finishStream` when the destination can
    /// consume chunks directly).
    pub fn finish(self: *const PartialEntry, allocator: std.mem.Allocator) Error![]u8 {
        if (!self.isComplete()) return error.Incomplete;
        try self.verifyFullHashAssumedComplete();
        const size_usize = std.math.cast(usize, self.size) orelse return error.InvalidState;
        const out = allocator.alloc(u8, size_usize) catch return error.OutOfMemory;
        errdefer allocator.free(out);
        if (self.sparse_inline) {
            @memcpy(out, self.data);
            return out;
        }
        var off: usize = 0;
        var chunk: u64 = 0;
        while (chunk < self.bitfield.chunk_count) : (chunk += 1) {
            const bytes = try self.chunkSlice(chunk);
            @memcpy(out[off..][0..bytes.len], bytes);
            off += bytes.len;
        }
        return out;
    }

    /// Stream the complete entry's bytes to an arbitrary destination while
    /// verifying the full-content hash; no full duplicate is allocated. The
    /// caller decides publication (e.g. atomic temp file commit) and must not
    /// publish when this returns an error.
    pub fn finishStream(
        self: *const PartialEntry,
        ctx: anytype,
        comptime writeFn: fn (@TypeOf(ctx), []const u8) Error!void,
    ) Error!void {
        if (!self.isComplete()) return error.Incomplete;
        var hasher = Blake3.init(.{});
        var chunk: u64 = 0;
        while (chunk < self.bitfield.chunk_count) : (chunk += 1) {
            const bytes = try self.chunkSlice(chunk);
            try writeFn(ctx, bytes);
            hasher.update(bytes);
        }
        var digest: [32]u8 = undefined;
        hasher.final(&digest);
        if (!Hash.fromBytes(digest).eql(self.hash)) return error.HashMismatch;
    }

    pub fn finishToWriter(self: *const PartialEntry, writer: *std.Io.Writer) Error!void {
        const Ctx = struct {
            writer: *std.Io.Writer,
            fn write(ctx: *@This(), bytes: []const u8) Error!void {
                ctx.writer.writeAll(bytes) catch return error.Io;
            }
        };
        var ctx: Ctx = .{ .writer = writer };
        return self.finishStream(&ctx, Ctx.write);
    }

    /// Serialize this partial state for transfer/resume:
    /// magic | hash | size | outboard | chunk_count | bitfield | present data.
    pub fn exportState(self: *const PartialEntry, allocator: std.mem.Allocator) Error![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(allocator);
        out.appendSlice(allocator, export_magic) catch return error.OutOfMemory;
        out.appendSlice(allocator, &self.hash.bytes) catch return error.OutOfMemory;
        var num: [8]u8 = undefined;
        std.mem.writeInt(u64, &num, self.size, .little);
        out.appendSlice(allocator, &num) catch return error.OutOfMemory;
        std.mem.writeInt(u64, &num, self.outboard.len, .little);
        out.appendSlice(allocator, &num) catch return error.OutOfMemory;
        out.appendSlice(allocator, self.outboard) catch return error.OutOfMemory;
        std.mem.writeInt(u64, &num, self.bitfield.chunk_count, .little);
        out.appendSlice(allocator, &num) catch return error.OutOfMemory;
        const bits = try self.bitfield.toBytes(allocator);
        defer allocator.free(bits);
        out.appendSlice(allocator, bits) catch return error.OutOfMemory;
        var chunk: u64 = 0;
        while (chunk < self.bitfield.chunk_count) : (chunk += 1) {
            if (!self.bitfield.isSet(chunk)) continue;
            const bytes = try self.chunkSlice(chunk);
            out.appendSlice(allocator, bytes) catch return error.OutOfMemory;
        }
        return out.toOwnedSlice(allocator) catch return error.OutOfMemory;
    }

    const StateReader = struct {
        reader: *std.Io.Reader,
        consumed: u64 = 0,
        total_len: u64,

        fn remaining(self: *const StateReader) u64 {
            return self.total_len -| self.consumed;
        }

        fn readExact(self: *StateReader, buf: []u8) Error!void {
            if (buf.len > self.remaining()) return error.InvalidState;
            var filled: usize = 0;
            while (filled < buf.len) {
                const n = self.reader.readSliceShort(buf[filled..]) catch return error.InvalidState;
                if (n == 0) return error.InvalidState;
                filled += n;
            }
            self.consumed += buf.len;
        }

        fn readU64(self: *StateReader) Error!u64 {
            var tmp: [8]u8 = undefined;
            try self.readExact(&tmp);
            return std.mem.readInt(u64, &tmp, .little);
        }
    };

    /// Parse + verify exported partial state from a slice. Same validation and
    /// trust boundary as `importStateFromReader`; the slice is the total length
    /// bound for declared metadata checks.
    pub fn importState(allocator: std.mem.Allocator, bytes: []const u8) Error!PartialEntry {
        var r: std.Io.Reader = .fixed(bytes);
        return importStateFromReader(allocator, &r, bytes.len);
    }

    /// Parse + verify exported partial state from a bounded reader with
    /// `total_len` bytes remaining. Large partials load into the chunk-map
    /// representation, so memory follows present chunks (plus the outboard /
    /// bitfield metadata) rather than the declared blob size or state file
    /// size. Every declared length is checked against `total_len` before
    /// allocation so crafted headers fail closed without a large allocation.
    pub fn importStateFromReader(
        allocator: std.mem.Allocator,
        reader: *std.Io.Reader,
        total_len: u64,
    ) Error!PartialEntry {
        var sr: StateReader = .{ .reader = reader, .total_len = total_len };
        if (total_len < export_magic.len + 32 + 8 + 8 + 8) return error.InvalidState;
        var magic: [export_magic.len]u8 = undefined;
        try sr.readExact(&magic);
        if (!std.mem.eql(u8, &magic, export_magic)) return error.InvalidState;

        var hash_bytes: [32]u8 = undefined;
        try sr.readExact(&hash_bytes);
        const size = try sr.readU64();
        if (size == 0) return error.InvalidState;
        const outboard_len_u64 = try sr.readU64();
        const expected_outboard_u64 = (bao.blockCount(size) -| 1) * 64;
        if (outboard_len_u64 != expected_outboard_u64) return error.InvalidState;
        if (outboard_len_u64 > sr.remaining()) return error.InvalidState;
        const outboard_len = std.math.cast(usize, outboard_len_u64) orelse return error.InvalidState;
        const outboard = allocator.alloc(u8, outboard_len) catch return error.OutOfMemory;
        errdefer allocator.free(outboard);
        try sr.readExact(outboard);

        const blocks = bao.blockCount(size);
        if (blocks > 1) {
            const root_pair = outboard[outboard.len - 64 ..];
            var left: [32]u8 = undefined;
            var right: [32]u8 = undefined;
            @memcpy(&left, root_pair[0..32]);
            @memcpy(&right, root_pair[32..64]);
            const recomputed = hazmat.parentCv(left, right, true);
            if (!std.mem.eql(u8, &recomputed, &hash_bytes)) return error.HashMismatch;
        }

        const chunk_count = try sr.readU64();
        if (chunk_count != chunkCount(size)) return error.InvalidState;

        const bitfield_len_u64 = ((chunk_count + 63) / 64) * 8;
        if (bitfield_len_u64 > sr.remaining()) return error.InvalidState;
        const bitfield_len = std.math.cast(usize, bitfield_len_u64) orelse return error.InvalidState;
        const bitfield_bytes = allocator.alloc(u8, bitfield_len) catch return error.OutOfMemory;
        defer allocator.free(bitfield_bytes);
        try sr.readExact(bitfield_bytes);
        var bitfield = try Bitfield.fromBytes(allocator, bitfield_bytes, chunk_count);
        errdefer bitfield.deinit(allocator);

        const sparse_inline = size <= MAX_SPARSE_INLINE_BYTES;
        var data: []u8 = &.{};
        var chunks: std.AutoHashMapUnmanaged(u64, []u8) = .empty;
        errdefer {
            if (sparse_inline) {
                if (data.len > 0) allocator.free(data);
            } else {
                var it = chunks.iterator();
                while (it.next()) |e| allocator.free(e.value_ptr.*);
                chunks.deinit(allocator);
            }
        }
        if (sparse_inline) {
            const size_usize = std.math.cast(usize, size) orelse return error.InvalidState;
            data = allocator.alloc(u8, size_usize) catch return error.OutOfMemory;
            @memset(data, 0);
        }

        var chunk: u64 = 0;
        while (chunk < chunk_count) : (chunk += 1) {
            if (!bitfield.isSet(chunk)) continue;
            const offset = chunk * CHUNK_LEN;
            const len_u64 = @min(@as(u64, CHUNK_LEN), size - offset);
            if (len_u64 > sr.remaining()) return error.InvalidState;
            const len: usize = @intCast(len_u64);
            if (sparse_inline) {
                const off: usize = @intCast(offset);
                try sr.readExact(data[off..][0..len]);
            } else {
                const buf = allocator.alloc(u8, len) catch return error.OutOfMemory;
                sr.readExact(buf) catch |err| {
                    allocator.free(buf);
                    return err;
                };
                chunks.put(allocator, chunk, buf) catch {
                    allocator.free(buf);
                    return error.OutOfMemory;
                };
            }
        }
        if (sr.consumed != total_len) return error.InvalidState;

        var entry: PartialEntry = .{
            .allocator = allocator,
            .hash = Hash.fromBytes(hash_bytes),
            .size = size,
            .outboard = outboard,
            .data = data,
            .sparse_inline = sparse_inline,
            .chunks = chunks,
            .bitfield = bitfield,
        };
        if (entry.isComplete()) try entry.verifyFullHashAssumedComplete();
        return entry;
    }
};

/// Frozen partial handle contract (L9 implements; L8 adopts): a caller never
/// holds a pointer into the store's partial map. `{ store, hash, generation }`
/// is revalidated under the store lock on every method; any replacement,
/// removal, GC, completion or shutdown bumps the slot generation or removes the
/// slot, so stale handles fail with `error.Stale` / `error.NotFound` (never a
/// dangling pointer use-after-free).
pub fn PartialHandle(comptime Store: type) type {
    return struct {
        const Self = @This();

        store: *Store,
        hash: Hash,
        generation: u64,

        /// Verify an encoded range against the root and place its verified
        /// chunks through the sink (atomic on failure).
        pub fn insertEncoded(self: Self, encoded: []const u8, ranges: bao.ChunkRanges) Error!void {
            return self.store.partialHandleInsertEncoded(self.hash, self.generation, encoded, ranges);
        }

        /// Return one owned copy of the complete, full-content-verified blob.
        pub fn finish(self: Self, allocator: std.mem.Allocator) Error![]u8 {
            return self.store.partialHandleFinish(self.hash, self.generation, allocator);
        }

        /// Serialize the partial state (transfer/resume). Named `export` per
        /// the frozen contract; Zig keywords are escaped as `@"export"`.
        pub fn @"export"(self: Self, allocator: std.mem.Allocator) Error![]u8 {
            return self.store.partialHandleExportState(self.hash, self.generation, allocator);
        }

        /// Bytes present so far (BlobStatus.partial accounting).
        pub fn bytes(self: Self) Error!u64 {
            return self.store.partialHandleBytes(self.hash, self.generation);
        }

        /// Number of chunks present so far (introspection/tests).
        pub fn presentChunks(self: Self) Error!u64 {
            return self.store.partialHandlePresentChunks(self.hash, self.generation);
        }

        pub fn isComplete(self: Self) Error!bool {
            return self.store.partialHandleIsComplete(self.hash, self.generation);
        }

        /// Explicit contract amendment (FR1): handles own no resources, so
        /// release/deinit are void no-ops (they do not revalidate).
        pub fn release(self: Self) void {
            _ = self;
        }

        pub fn deinit(self: Self) void {
            _ = self;
        }
    };
}

test "bitfield set/count/ranges round-trip" {
    const alloc = std.testing.allocator;
    var bf = try Bitfield.init(alloc, 130);
    defer bf.deinit(alloc);
    try std.testing.expectEqual(@as(u64, 0), bf.countSet());
    bf.set(0);
    bf.set(1);
    bf.set(64);
    bf.set(129);
    try std.testing.expectEqual(@as(u64, 4), bf.countSet());
    try std.testing.expect(!bf.allSet());

    const present = try bf.presentBoundaries(alloc);
    defer alloc.free(present);
    try std.testing.expectEqualSlices(u64, &.{ 0, 2, 64, 65, 129, 130 }, present);

    const missing = try bf.missingBoundaries(alloc);
    defer alloc.free(missing);
    try std.testing.expectEqualSlices(u64, &.{ 2, 64, 65, 129 }, missing);

    const bytes = try bf.toBytes(alloc);
    defer alloc.free(bytes);
    var restored = try Bitfield.fromBytes(alloc, bytes, 130);
    defer restored.deinit(alloc);
    try std.testing.expectEqual(@as(u64, 4), restored.countSet());
    try std.testing.expect(restored.isSet(129));
    try std.testing.expect(!restored.isSet(128));
}

test "partial entry verifies ranges, tracks presence, and transitions" {
    const alloc = std.testing.allocator;
    const fixtures = @import("fixtures.zig");

    const n: usize = 65_537; // two 16 KiB block groups + a tail chunk
    const data = try fixtures.makeTestData(alloc, n);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    var entry = try PartialEntry.create(alloc, created.root, n, created.outboard);
    defer entry.deinit();
    try std.testing.expectEqual(@as(u64, 65), PartialEntry.chunkCount(n));
    try std.testing.expect(!entry.isComplete());
    try std.testing.expectEqual(@as(u64, 0), entry.presentBytes());

    // Insert chunks [1,3) — verified against the root via the wire encoding.
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 1, 3 } });
        defer alloc.free(wire);
        try entry.insertEncoded(wire, .{ .boundaries = &.{ 1, 3 } });
    }
    try std.testing.expectEqual(@as(u64, 2), entry.bitfield.countSet());
    try std.testing.expectEqual(@as(u64, 2 * CHUNK_LEN), entry.presentBytes());

    // A corrupted range is rejected and leaves no trace.
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 5, 6 } });
        defer alloc.free(wire);
        wire[wire.len - 1] ^= 0xFF;
        try std.testing.expectError(
            error.HashMismatch,
            entry.insertEncoded(wire, .{ .boundaries = &.{ 5, 6 } }),
        );
    }
    try std.testing.expectEqual(@as(u64, 2), entry.bitfield.countSet());

    // Finish before complete is an error.
    try std.testing.expectError(error.Incomplete, entry.finish(alloc));

    // Insert everything else; the entry completes and the bytes match.
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 0, 1, 3, 65 } });
        defer alloc.free(wire);
        try entry.insertEncoded(wire, .{ .boundaries = &.{ 0, 1, 3, 65 } });
    }
    try std.testing.expect(entry.isComplete());
    const finished = try entry.finish(alloc);
    defer alloc.free(finished);
    try std.testing.expectEqualSlices(u8, data, finished);
}

test "partial state export/import re-verifies and resumes" {
    const alloc = std.testing.allocator;
    const fixtures = @import("fixtures.zig");

    const n: usize = 65_537;
    const data = try fixtures.makeTestData(alloc, n);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    var entry = try PartialEntry.create(alloc, created.root, n, created.outboard);
    defer entry.deinit();
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 1, 3 } });
        defer alloc.free(wire);
        try entry.insertEncoded(wire, .{ .boundaries = &.{ 1, 3 } });
    }

    const state = try entry.exportState(alloc);
    defer alloc.free(state);

    var imported = try PartialEntry.importState(alloc, state);
    defer imported.deinit();
    try std.testing.expect(imported.hash.eql(created.root));
    try std.testing.expectEqual(n, imported.size);
    try std.testing.expectEqual(@as(u64, 2), imported.bitfield.countSet());
    try std.testing.expectEqualSlices(u8, entry.data, imported.data);

    // Resume: complete the imported entry from the remaining ranges.
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 0, 1, 3, 65 } });
        defer alloc.free(wire);
        try imported.insertEncoded(wire, .{ .boundaries = &.{ 0, 1, 3, 65 } });
    }
    const finished = try imported.finish(alloc);
    defer alloc.free(finished);
    try std.testing.expectEqualSlices(u8, data, finished);

    // A forged outboard breaks the outboard-to-root binding at import.
    // (state layout: magic 5 | hash 32 | size 8 | outboard_len 8 | outboard…)
    var forged_outboard = try alloc.dupe(u8, state);
    defer alloc.free(forged_outboard);
    forged_outboard[5 + 32 + 8 + 8 + 255] ^= 0xFF; // last byte of the root pair
    try std.testing.expectError(error.HashMismatch, PartialEntry.importState(alloc, forged_outboard));

    // Forged present-data in a PARTIAL import cannot poison completion: the
    // entry imports (structurally valid) but the transition rejects it.
    var forged_data = try alloc.dupe(u8, state);
    defer alloc.free(forged_data);
    forged_data[forged_data.len - 1] ^= 0xFF; // last present chunk byte
    var poisoned = try PartialEntry.importState(alloc, forged_data);
    defer poisoned.deinit();
    {
        // Fill everything EXCEPT the forged chunks (already marked present);
        // the inserts never overwrite them, so completion must fail.
        const wire_a = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 0, 1 } });
        defer alloc.free(wire_a);
        try poisoned.insertEncoded(wire_a, .{ .boundaries = &.{ 0, 1 } });
        const wire_b = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 3, 65 } });
        defer alloc.free(wire_b);
        try poisoned.insertEncoded(wire_b, .{ .boundaries = &.{ 3, 65 } });
    }
    try std.testing.expect(poisoned.isComplete());
    try std.testing.expectError(error.HashMismatch, poisoned.finish(alloc));
}

test "F01 bitfield padding bits cannot forge allSet or fromBytes" {
    const alloc = std.testing.allocator;
    // 65 chunks → 2 words; bits 65..127 in word 1 are padding.
    var bf = try Bitfield.init(alloc, 65);
    defer bf.deinit(alloc);

    // Set every real chunk bit.
    var c: u64 = 0;
    while (c < 65) : (c += 1) bf.set(c);
    try std.testing.expect(bf.allSet());
    try std.testing.expectEqual(@as(u64, 65), bf.countSet());

    // Forge: clear one real chunk bit and set a padding bit so a whole-word
    // popcount would still equal chunk_count.
    bf.words[0] &= ~@as(u64, 1); // clear chunk 0
    bf.words[1] |= @as(u64, 1) << 1; // set padding bit 65 (chunk index 65)
    try std.testing.expect(!bf.isSet(0));
    try std.testing.expect(!bf.allSet());
    try std.testing.expectEqual(@as(u64, 64), bf.countSet());

    const forged_bytes = try bf.toBytes(alloc);
    defer alloc.free(forged_bytes);
    try std.testing.expectError(error.InvalidState, Bitfield.fromBytes(alloc, forged_bytes, 65));

    // finish() full-content re-hash remains the second integrity backstop:
    // even a fully-present bitfield still re-hashes data before publishing.
    const data = try @import("fixtures.zig").makeTestData(alloc, 65 * CHUNK_LEN);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);
    var entry = try PartialEntry.create(alloc, created.root, data.len, created.outboard);
    defer entry.deinit();
    // Mark complete via legitimate inserts, then confirm finish re-hash path.
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 0, 65 } });
        defer alloc.free(wire);
        try entry.insertEncoded(wire, .{ .boundaries = &.{ 0, 65 } });
    }
    try std.testing.expect(entry.isComplete());
    const finished = try entry.finish(alloc);
    defer alloc.free(finished);
    try std.testing.expectEqualSlices(u8, data, finished);
}

test "F22 importState OOM on final outboard dupe frees data and bitfield" {
    const alloc = std.testing.allocator;
    const fixtures = @import("fixtures.zig");
    const FailingAllocator = std.testing.FailingAllocator;

    // Large enough that data + bitfield are real heap allocs (not empty).
    const n: usize = 65_537;
    const data = try fixtures.makeTestData(alloc, n);
    defer alloc.free(data);
    const created = try bao.createOutboard(alloc, data);
    defer alloc.free(created.outboard);

    var seed = try PartialEntry.create(alloc, created.root, n, created.outboard);
    defer seed.deinit();
    {
        const wire = try bao.encodeRanges(alloc, data, .{ .boundaries = &.{ 1, 3 } });
        defer alloc.free(wire);
        try seed.insertEncoded(wire, .{ .boundaries = &.{ 1, 3 } });
    }
    const state = try seed.exportState(alloc);
    defer alloc.free(state);

    // Count allocations on the successful import path; the final alloc is the
    // outboard dupe (after bitfield words + sparse data).
    var counter = FailingAllocator.init(alloc, .{});
    var probe = try PartialEntry.importState(counter.allocator(), state);
    const k = counter.alloc_index;
    probe.deinit();
    try std.testing.expect(k >= 3); // bitfield + data + outboard

    // Fail exactly the final dupe. testing.allocator leak detection is the
    // F22 gate: data + bitfield must not survive the OOM return.
    var fail_state = FailingAllocator.init(alloc, .{ .fail_index = k - 1 });
    try std.testing.expectError(
        error.OutOfMemory,
        PartialEntry.importState(fail_state.allocator(), state),
    );
    try std.testing.expect(fail_state.has_induced_failure);
    try std.testing.expectEqual(k - 1, fail_state.alloc_index);
}

test "F28 oversized declared state fails before allocation; create accepts large declared sizes with metadata-only alloc" {
    const alloc = std.testing.allocator;
    const FailingAllocator = std.testing.FailingAllocator;

    // Craft a minimal header with an oversized size and a mismatched outboard
    // length. Rejection must happen before bitfield/data allocation (no
    // multi-GB alloc attempt).
    var header: [5 + 32 + 8 + 8 + 8]u8 = undefined;
    @memcpy(header[0..5], "ZBPS1");
    @memset(header[5 .. 5 + 32], 0xab);
    std.mem.writeInt(u64, header[5 + 32 ..][0..8], bao.MAX_DECODED_BLOB_BYTES + 1, .little);
    std.mem.writeInt(u64, header[5 + 32 + 8 ..][0..8], 0, .little); // outboard_len
    std.mem.writeInt(u64, header[5 + 32 + 8 + 8 ..][0..8], 0, .little); // chunk_count

    var counter = FailingAllocator.init(alloc, .{});
    try std.testing.expectError(
        error.InvalidState,
        PartialEntry.importState(counter.allocator(), &header),
    );
    try std.testing.expectEqual(@as(usize, 0), counter.allocated_bytes);

    // The old 64 MiB value is an explicit collecting policy, not a partial
    // ceiling: create accepts a larger declared size and allocates only
    // metadata (outboard copy + bitfield), never declared-size bytes.
    var create_counter = FailingAllocator.init(alloc, .{});
    var big = try PartialEntry.create(
        create_counter.allocator(),
        Hash.fromBytes([_]u8{0} ** 32),
        bao.MAX_DECODED_BLOB_BYTES + 1,
        &.{},
    );
    defer big.deinit();
    try std.testing.expect(!big.sparse_inline);
    try std.testing.expect(create_counter.allocated_bytes < 64 * 1024);
}

test "importState rejects crafted outboard_len and truncated bitfield without panic" {
    const alloc = std.testing.allocator;

    // State layout: magic 5 | hash 32 | size 8 | outboard_len 8 | outboard |
    // chunk_count 8 | bitfield | present-chunk data.
    // size=1000 -> chunk_count=1, blockCount=1, outboard_len=0.

    // A crafted outboard_len near usize-max used to wrap `off + outboard_len`,
    // slip past the length check, and build an inverted slice (panic in safe
    // builds; memory-unsafe in ReleaseFast/Small). It must fail closed.
    // The fixture is exactly the 61-byte structural minimum: any shorter and
    // it exits at the minimum-length guard without ever reaching the checked
    // `outboard_end` addition this leg exists to cover (the 2026-08-11
    // re-review caught the 53-byte form proving nothing).
    var wrap_header: [5 + 32 + 8 + 8 + 8]u8 = undefined;
    @memcpy(wrap_header[0..5], "ZBPS1");
    @memset(wrap_header[5 .. 5 + 32], 0xab);
    std.mem.writeInt(u64, wrap_header[5 + 32 ..][0..8], 1000, .little); // size
    std.mem.writeInt(u64, wrap_header[5 + 32 + 8 ..][0..8], std.math.maxInt(usize), .little);
    std.mem.writeInt(u64, wrap_header[5 + 32 + 8 + 8 ..][0..8], 1, .little); // chunk_count (never reached)
    try std.testing.expectError(
        error.InvalidState,
        PartialEntry.importState(alloc, &wrap_header),
    );

    // One byte below the structural minimum exits at the minimum-length guard.
    try std.testing.expectError(
        error.InvalidState,
        PartialEntry.importState(alloc, wrap_header[0 .. wrap_header.len - 1]),
    );

    // A state truncated right after chunk_count used to slice the bitfield
    // past EOF (index out of bounds panic).
    var truncated: [5 + 32 + 8 + 8 + 8]u8 = undefined;
    @memcpy(truncated[0..5], "ZBPS1");
    @memset(truncated[5 .. 5 + 32], 0xab);
    std.mem.writeInt(u64, truncated[5 + 32 ..][0..8], 1000, .little); // size
    std.mem.writeInt(u64, truncated[5 + 32 + 8 ..][0..8], 0, .little); // outboard_len
    std.mem.writeInt(u64, truncated[5 + 32 + 8 + 8 ..][0..8], 1, .little); // chunk_count
    try std.testing.expectError(
        error.InvalidState,
        PartialEntry.importState(alloc, &truncated),
    );

    // Same for a PARTIAL bitfield payload (3 of the required 8 bytes).
    var short_bitfield: [truncated.len + 3]u8 = undefined;
    @memcpy(short_bitfield[0..truncated.len], &truncated);
    @memset(short_bitfield[truncated.len..], 0x00);
    try std.testing.expectError(
        error.InvalidState,
        PartialEntry.importState(alloc, &short_bitfield),
    );
}
