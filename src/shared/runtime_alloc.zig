//! Process-arena vs reclaiming-general-purpose-allocator split for the shipped
//! server binaries (`relay`, `iroh-dns-server`).
//!
//! Argv, TOML config strings and other process-lifetime input live in the
//! process arena (`startup`). Every long-lived runtime object (server state,
//! ACL, QAD identity/server, ACME manager, DNS zone store) is allocated from
//! the reclaiming general-purpose allocator (`runtime`) so closed connections
//! and served requests release their memory.
//!
//! `select` is the single decision point; the binaries call it from `main` and
//! the unit tests call it with a synthetic `std.process.Init` carrying a
//! counting allocator, so the binaries' own choice is directly testable.

const std = @import("std");

pub const Split = struct {
    /// Reclaiming allocator for runtime state. Allocations made here must be
    /// released through the same allocator before teardown completes.
    runtime: std.mem.Allocator,
    /// Process-lifetime storage for argv/config/startup-borrowed strings.
    startup: std.mem.Allocator,
};

pub fn select(init: *const std.process.Init) Split {
    return .{
        .runtime = init.gpa,
        .startup = init.arena.allocator(),
    };
}

/// Thin thread-safe wrapper over another allocator that tracks live bytes and
/// live allocation count. Used by the executable test roots and the allocator
/// cycle tests to prove freed runtime state is actually reclaimed (an arena's
/// no-op free leaves live bytes > 0).
pub const CountingAllocator = struct {
    parent: std.mem.Allocator,
    live_bytes: std.atomic.Value(isize) = .init(0),
    live_allocs: std.atomic.Value(usize) = .init(0),
    total_bytes: std.atomic.Value(usize) = .init(0),
    freed_bytes: std.atomic.Value(usize) = .init(0),

    pub fn init(parent: std.mem.Allocator) CountingAllocator {
        return .{ .parent = parent };
    }

    pub fn allocator(self: *CountingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &vtable };
    }

    pub fn liveBytes(self: *const CountingAllocator) isize {
        return self.live_bytes.load(.acquire);
    }

    pub fn liveAllocs(self: *const CountingAllocator) usize {
        return self.live_allocs.load(.acquire);
    }

    const vtable: std.mem.Allocator.VTable = .{
        .alloc = alloc,
        .resize = resize,
        .remap = remap,
        .free = free,
    };

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ret_addr: usize) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.parent.rawAlloc(len, alignment, ret_addr) orelse return null;
        _ = self.live_bytes.fetchAdd(@intCast(len), .acq_rel);
        _ = self.live_allocs.fetchAdd(1, .acq_rel);
        _ = self.total_bytes.fetchAdd(len, .monotonic);
        return ptr;
    }

    fn resize(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) bool {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.parent.rawResize(memory, alignment, new_len, ret_addr)) return false;
        adjust(self, memory.len, new_len);
        return true;
    }

    fn remap(
        ctx: *anyopaque,
        memory: []u8,
        alignment: std.mem.Alignment,
        new_len: usize,
        ret_addr: usize,
    ) ?[*]u8 {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        const ptr = self.parent.rawRemap(memory, alignment, new_len, ret_addr) orelse return null;
        adjust(self, memory.len, new_len);
        return ptr;
    }

    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ret_addr: usize) void {
        const self: *CountingAllocator = @ptrCast(@alignCast(ctx));
        self.parent.rawFree(memory, alignment, ret_addr);
        if (memory.len <= std.math.maxInt(isize)) {
            _ = self.live_bytes.fetchSub(@intCast(memory.len), .acq_rel);
        }
        _ = self.live_allocs.fetchSub(1, .acq_rel);
        _ = self.freed_bytes.fetchAdd(memory.len, .monotonic);
    }

    fn adjust(self: *CountingAllocator, old_len: usize, new_len: usize) void {
        if (new_len >= old_len) {
            _ = self.live_bytes.fetchAdd(@intCast(new_len - old_len), .acq_rel);
            _ = self.total_bytes.fetchAdd(new_len - old_len, .monotonic);
        } else {
            _ = self.live_bytes.fetchSub(@intCast(old_len - new_len), .acq_rel);
            _ = self.freed_bytes.fetchAdd(old_len - new_len, .monotonic);
        }
    }
};

test "CountingAllocator tracks alloc/free/resize/remap and arena no-op free" {
    const testing = std.testing;
    var counting = CountingAllocator.init(testing.allocator);
    const a = counting.allocator();

    const buf = try a.alloc(u8, 128);
    try testing.expectEqual(@as(isize, 128), counting.liveBytes());
    try testing.expectEqual(@as(usize, 1), counting.liveAllocs());
    if (a.remap(buf, 256)) |grown| {
        try testing.expectEqual(@as(isize, 256), counting.liveBytes());
        if (a.resize(grown, 64)) {
            try testing.expectEqual(@as(isize, 64), counting.liveBytes());
            const shrunk: []u8 = grown[0..64];
            a.free(shrunk);
        } else {
            a.free(grown);
        }
    } else {
        a.free(buf);
    }
    try testing.expectEqual(@as(isize, 0), counting.liveBytes());
    try testing.expectEqual(@as(usize, 0), counting.liveAllocs());

    // Arena free is a no-op: the counting allocator still sees the bytes.
    var arena_state = std.heap.ArenaAllocator.init(counting.allocator());
    defer arena_state.deinit();
    const arena_alloc = arena_state.allocator();
    const dead = try arena_alloc.alloc(u8, 64);
    arena_alloc.free(dead);
    try testing.expect(counting.liveBytes() > 0);
}

test "select splits startup arena from reclaiming runtime gpa" {
    const testing = std.testing;
    var arena_state = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena_state.deinit();
    var counting = CountingAllocator.init(testing.allocator);
    var init: std.process.Init = undefined;
    init.arena = &arena_state;
    init.gpa = counting.allocator();

    const allocs = select(&init);
    const startup = try allocs.startup.alloc(u8, 32);
    try testing.expectEqual(@as(isize, 0), counting.liveBytes());
    const runtime = try allocs.runtime.alloc(u8, 32);
    try testing.expectEqual(@as(isize, 32), counting.liveBytes());
    allocs.runtime.free(runtime);
    try testing.expectEqual(@as(isize, 0), counting.liveBytes());
    allocs.startup.free(startup);
}
