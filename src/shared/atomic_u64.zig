//! Portable 64-bit atomic value.
//!
//! Zig's `@atomicLoad`/`@atomicStore`/`@atomicRmw` reject integer types wider
//! than the target pointer width (std/atomic.zig: "expected 32-bit integer type
//! or smaller; found 64-bit integer type" on x86-linux-musl). Metrics counters,
//! connection tickets, and timestamps still need a full `u64` range on every
//! product, so this wrapper is the single owning-layer fix:
//!
//! - **64-bit targets** (`@sizeOf(usize) >= 8`): thin veneer over
//!   `std.atomic.Value(u64)` — same codegen, same lock-free semantics.
//! - **32-bit targets**: `std.atomic.Mutex` spinlock-backed `u64`. Correct under
//!   concurrent readers and writers; not lock-free. Load takes `*const Self`
//!   via `@constCast` on the mutex only (value reads stay under the lock).
//!
//! API mirrors the subset of `std.atomic.Value(u64)` this tree actually uses
//! (init / load / store / fetchAdd / fetchSub / swap / cmpxchgStrong).

const std = @import("std");
const builtin = @import("builtin");
const AtomicOrder = std.builtin.AtomicOrder;

const native_u64_atomics = @sizeOf(usize) >= 8;

pub const AtomicU64 = if (native_u64_atomics) Native else Locked;

const Native = struct {
    raw: std.atomic.Value(u64),

    pub fn init(value: u64) AtomicU64 {
        return .{ .raw = .init(value) };
    }

    pub inline fn load(self: *const AtomicU64, comptime order: AtomicOrder) u64 {
        return self.raw.load(order);
    }

    pub inline fn store(self: *AtomicU64, value: u64, comptime order: AtomicOrder) void {
        self.raw.store(value, order);
    }

    pub inline fn swap(self: *AtomicU64, operand: u64, comptime order: AtomicOrder) u64 {
        return self.raw.swap(operand, order);
    }

    pub inline fn fetchAdd(self: *AtomicU64, operand: u64, comptime order: AtomicOrder) u64 {
        return self.raw.fetchAdd(operand, order);
    }

    pub inline fn fetchSub(self: *AtomicU64, operand: u64, comptime order: AtomicOrder) u64 {
        return self.raw.fetchSub(operand, order);
    }

    pub inline fn cmpxchgStrong(
        self: *AtomicU64,
        expected_value: u64,
        new_value: u64,
        comptime success_order: AtomicOrder,
        comptime fail_order: AtomicOrder,
    ) ?u64 {
        return self.raw.cmpxchgStrong(expected_value, new_value, success_order, fail_order);
    }

    pub inline fn cmpxchgWeak(
        self: *AtomicU64,
        expected_value: u64,
        new_value: u64,
        comptime success_order: AtomicOrder,
        comptime fail_order: AtomicOrder,
    ) ?u64 {
        return self.raw.cmpxchgWeak(expected_value, new_value, success_order, fail_order);
    }
};

/// Spin-wait on `std.atomic.Mutex` (Zig 0.16: no `std.Thread.Mutex`;
/// `std.Io.Mutex` needs an Io instance). Critical sections here are a single
/// u64 load/store/add — spinning is appropriate.
fn lockSpin(m: *std.atomic.Mutex) void {
    while (!m.tryLock()) {
        std.atomic.spinLoopHint();
    }
}

const Locked = struct {
    mutex: std.atomic.Mutex = .unlocked,
    value: u64 = 0,

    pub fn init(value: u64) AtomicU64 {
        return .{ .value = value };
    }

    pub fn load(self: *const AtomicU64, comptime order: AtomicOrder) u64 {
        _ = order;
        // Mutex is interior mutability for the locked fallback; the value
        // itself is only read under the lock.
        const m = @constCast(self);
        lockSpin(&m.mutex);
        defer m.mutex.unlock();
        return m.value;
    }

    pub fn store(self: *AtomicU64, value: u64, comptime order: AtomicOrder) void {
        _ = order;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        self.value = value;
    }

    pub fn swap(self: *AtomicU64, operand: u64, comptime order: AtomicOrder) u64 {
        _ = order;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const prev = self.value;
        self.value = operand;
        return prev;
    }

    pub fn fetchAdd(self: *AtomicU64, operand: u64, comptime order: AtomicOrder) u64 {
        _ = order;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const prev = self.value;
        self.value +%= operand;
        return prev;
    }

    pub fn fetchSub(self: *AtomicU64, operand: u64, comptime order: AtomicOrder) u64 {
        _ = order;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        const prev = self.value;
        self.value -%= operand;
        return prev;
    }

    pub fn cmpxchgStrong(
        self: *AtomicU64,
        expected_value: u64,
        new_value: u64,
        comptime success_order: AtomicOrder,
        comptime fail_order: AtomicOrder,
    ) ?u64 {
        _ = success_order;
        _ = fail_order;
        lockSpin(&self.mutex);
        defer self.mutex.unlock();
        if (self.value != expected_value) return self.value;
        self.value = new_value;
        return null;
    }

    pub fn cmpxchgWeak(
        self: *AtomicU64,
        expected_value: u64,
        new_value: u64,
        comptime success_order: AtomicOrder,
        comptime fail_order: AtomicOrder,
    ) ?u64 {
        return self.cmpxchgStrong(expected_value, new_value, success_order, fail_order);
    }
};

test "AtomicU64 basic ops" {
    var c = AtomicU64.init(0);
    try std.testing.expectEqual(@as(u64, 0), c.load(.monotonic));
    c.store(7, .monotonic);
    try std.testing.expectEqual(@as(u64, 7), c.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 7), c.fetchAdd(3, .monotonic));
    try std.testing.expectEqual(@as(u64, 10), c.load(.monotonic));
    try std.testing.expectEqual(@as(u64, 10), c.fetchSub(2, .monotonic));
    try std.testing.expectEqual(@as(u64, 8), c.swap(1, .monotonic));
    try std.testing.expectEqual(@as(u64, 1), c.load(.monotonic));
    try std.testing.expectEqual(@as(?u64, null), c.cmpxchgStrong(1, 2, .seq_cst, .seq_cst));
    try std.testing.expectEqual(@as(u64, 2), c.load(.monotonic));
    try std.testing.expectEqual(@as(?u64, 2), c.cmpxchgStrong(99, 0, .seq_cst, .seq_cst));
}

test "AtomicU64 uses native atomics iff pointer width is 64-bit" {
    if (@sizeOf(usize) >= 8) {
        try std.testing.expect(!@hasField(AtomicU64, "mutex"));
        try std.testing.expect(@hasField(AtomicU64, "raw"));
    } else {
        try std.testing.expect(@hasField(AtomicU64, "mutex"));
        try std.testing.expect(@hasField(AtomicU64, "value"));
    }
}
