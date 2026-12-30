//! Corrupt/truncated wire-file controls shared by the large interop gate and
//! its focused unit gate.
//!
//! A control is only evidence of fail-closed verification when the exact
//! expected decode error is observed AND the control's allocator peak stays
//! within a ceiling; an unrelated setup / placement failure (for example
//! OutOfMemory) must never be accepted as verification evidence.

const std = @import("std");
const Hash = @import("../hash.zig").Hash;
const bao = @import("bao.zig");
const get = @import("get.zig");
const fs_store_mod = @import("fs_store.zig");

/// Allocator wrapper tracking live and peak bytes handed out by a child
/// allocator (bounded-memory claims are measured, not asserted).
pub const PeakAllocator = struct {
    child: std.mem.Allocator,
    live: usize = 0,
    peak: usize = 0,

    pub fn init(child: std.mem.Allocator) PeakAllocator {
        return .{ .child = child };
    }

    pub fn allocator(self: *PeakAllocator) std.mem.Allocator {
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

/// Copy a wire file into a corrupt/truncated control variant. `flip_at` XORs
/// one byte at that file offset; `limit_bytes` stops the copy after that many
/// bytes. Shared by the large interop gate and the local control tests so the
/// controls are produced by exactly the same code.
pub fn copyWire(
    io: std.Io,
    src_path: []const u8,
    dst_path: []const u8,
    limit_bytes: ?u64,
    flip_at: ?u64,
) !void {
    const src = try std.Io.Dir.cwd().openFile(io, src_path, .{});
    defer src.close(io);
    const dst = try std.Io.Dir.cwd().createFile(io, dst_path, .{});
    defer dst.close(io);
    var rbuf: [64 * 1024]u8 = undefined;
    // The reader owns this internal buffer; `rbuf` is the copy destination.
    // Reading into the reader's own buffer aliases `@memcpy` in
    // `readSliceShort` (`@memcpy arguments alias`).
    var io_buf: [64 * 1024]u8 = undefined;
    var wbuf: [64 * 1024]u8 = undefined;
    var fr = src.reader(io, &io_buf);
    var fw = dst.writer(io, &wbuf);
    var copied: u64 = 0;
    while (true) {
        const got = try fr.interface.readSliceShort(&rbuf);
        if (got == 0) break;
        var n = got;
        if (limit_bytes) |limit| {
            if (copied >= limit) break;
            if (copied + n > limit) n = @intCast(limit - copied);
        }
        var chunk = rbuf[0..n];
        if (flip_at) |pos| {
            if (pos >= copied and pos < copied + n) {
                const idx: usize = @intCast(pos - copied);
                chunk = rbuf[0..n];
                chunk[idx] ^= 0x01;
            }
        }
        try fw.interface.writeAll(chunk);
        copied += n;
        if (limit_bytes) |limit| {
            if (copied >= limit) break;
        }
    }
    try fw.interface.flush();
}

pub const ControlError = error{
    ControlDidNotFail,
    ControlWrongError,
    ControlPublishedBlob,
    ControlMemoryExceeded,
};

/// Run one corrupt/truncated wire-file control through the production
/// Frame->StoreDest(FsStore) path and return the allocator peak delta.
/// The control is verification evidence ONLY when (1) the decoder fails with
/// exactly `expected_error` (never an unrelated failure such as OutOfMemory),
/// (2) nothing was published, and (3) the allocator peak delta is within
/// `peak_limit`.
pub fn runWireControl(
    allocator: std.mem.Allocator,
    io: std.Io,
    store_root: []const u8,
    wire_path: []const u8,
    hash: Hash,
    expected_error: bao.Error,
    peak_limit: usize,
) !u64 {
    var peak = PeakAllocator.init(allocator);
    var store = try fs_store_mod.FsStore.open(peak.allocator(), io, store_root);
    defer store.deinit();
    const baseline = peak.live;
    peak.peak = baseline;

    {
        const file = try std.Io.Dir.cwd().openFile(io, wire_path, .{});
        defer file.close(io);
        var rbuf: [64 * 1024]u8 = undefined;
        var fr = file.reader(io, &rbuf);
        const Dest = get.StoreDest(fs_store_mod.FsStore);
        var sd = Dest.init(&store);
        defer sd.deinit();
        if (get.readVerifiedBlobFrameToDest(peak.allocator(), &fr.interface, hash, bao.ChunkRanges.all(), sd.dest(), 0, null)) |_| {
            return error.ControlDidNotFail;
        } else |err| {
            if (err != expected_error) return error.ControlWrongError;
        }
    }
    const entry_status = try store.status(hash);
    switch (entry_status) {
        .not_found => {},
        else => return error.ControlPublishedBlob,
    }
    const hashes = try store.listHashes(allocator);
    defer allocator.free(hashes);
    if (hashes.len != 0) return error.ControlPublishedBlob;
    const peak_delta = peak.peak - baseline;
    if (peak_delta > peak_limit) return error.ControlMemoryExceeded;
    return peak_delta;
}
