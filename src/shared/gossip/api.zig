//! Public GossipApi — Zig-idiomatic join/topic/control surface over quic_net.Node.
//!
//! Behavioral targets (feature discovery from iroh-gossip api.rs, not a Rust-shape copy):
//! subscribe with options (immediate return or wait-for-join), per-topic sender/receiver
//! handles with split-lifetime semantics, NeighborUp/Down/Received/Lagged events, bounded
//! subscriber capacity, multi-subscriber fanout + neighbor replay, cooperative actor pump,
//! membership/broadcast/ALPN builder knobs, and a local control-plane.
const std = @import("std");
const AtomicU64 = @import("../atomic_u64.zig").AtomicU64;
const builtin = @import("builtin");
const key = @import("../key.zig");
const protocol = @import("../protocol.zig");
// Fork-isolation S3: `protocol.zig` moved into shared/, so this file (held
// back in S2 as the last legacy-backed gossip remnant) joins its siblings.
// Only `Connection`/`NodeAddr` are used from the transport surface — they
// arrive through the per-product DOOR module (`transport`), same declarations
// the legacy `transport.zig` re-exports (type identity preserved).
const transport = @import("transport");
const shared_gossip = @import("gossip.zig");
const quic_net = shared_gossip.quic_net;
const metrics_mod = shared_gossip.metrics;
const types = shared_gossip.types;
const hyparview = shared_gossip.hyparview;
const plumtree = shared_gossip.plumtree;
const state_mod = shared_gossip.state;

pub const TopicId = quic_net.TopicId;
pub const NodeId = quic_net.NodeId;
pub const Scope = quic_net.Scope;
pub const Metrics = metrics_mod.Metrics;
pub const GOSSIP_ALPN: [:0]const u8 = "/iroh-gossip/1";
pub const MembershipConfig = hyparview.Config;
pub const BroadcastConfig = plumtree.Config;
pub const ProtocolConfig = state_mod.Config;

pub const Error = error{
    TopicNotJoined,
    TopicAlreadyJoined,
    ActorStopped,
    UnknownTopic,
    InvalidArgument,
    ControlRejected,
    Closed,
    CommandChannelFull,
    /// Control-plane accept/read/write deadline elapsed (F11).
    Timeout,
    /// A control-plane token was empty or over-long (F12).
    InvalidConfiguration,
    /// The pump-owner thread could not be spawned (F15).
    PumpThreadSpawnFailed,
} || quic_net.Error;

pub const JoinOptions = struct {
    bootstrap: []const NodeId = &.{},
    /// Per-subscriber event capacity. When full, oldest events are dropped
    /// and a Lagged signal is delivered (iroh-gossip JoinOptions.subscription_capacity).
    subscription_capacity: usize = 64,
    /// When true, subscribe blocks (via pump) until at least one neighbor is up.
    wait_for_join: bool = false,

    pub fn withBootstrap(bootstrap: []const NodeId) JoinOptions {
        return .{ .bootstrap = bootstrap };
    }
};

pub const Event = union(enum) {
    neighbor_up: NodeId,
    neighbor_down: NodeId,
    received: struct {
        content: []const u8,
        delivered_from: NodeId,
        scope: types.DeliveryScope,
    },
    lagged,

    pub fn deinit(self: Event, allocator: std.mem.Allocator) void {
        switch (self) {
            .received => |r| allocator.free(r.content),
            else => {},
        }
    }
};

const Subscriber = struct {
    id: u64,
    capacity: usize,
    events: std.ArrayList(Event) = .empty,
    /// Head index into events: pops advance the head instead of shifting the
    /// tail (regression lane-05 H1 — orderedRemove(0) made each pop O(n)).
    /// Invariant: head <= items.len; a fully-drained queue resets to 0.
    head: usize = 0,
    alive: bool = true,

    fn pendingCount(self: *const Subscriber) usize {
        return self.events.items.len - self.head;
    }

    fn deinit(self: *Subscriber, allocator: std.mem.Allocator) void {
        for (self.events.items[self.head..]) |e| e.deinit(allocator);
        self.events.deinit(allocator);
    }

    /// Returns true when this push produced a Lagged signal (capacity exceeded).
    fn push(self: *Subscriber, allocator: std.mem.Allocator, event: Event) !bool {
        if (!self.alive) {
            event.deinit(allocator);
            return false;
        }
        if (self.pendingCount() < self.capacity) {
            try self.events.append(allocator, event);
            return false;
        }
        // Over capacity: drop the incoming event and ensure a single Lagged marker.
        event.deinit(allocator);
        if (self.pendingCount() > 0) {
            switch (self.events.items[self.events.items.len - 1]) {
                .lagged => return true,
                else => {},
            }
            const dropped = self.events.items[self.head];
            self.head += 1;
            dropped.deinit(allocator);
        }
        try self.events.append(allocator, .lagged);
        return true;
    }
};

const TopicState = struct {
    topic: TopicId,
    subscribers: std.ArrayList(Subscriber) = .empty,
    /// Shared topic still joined in the protocol while any local half needs it.
    sender_refs: u32 = 0,
    receiver_refs: u32 = 0,
    closed: bool = false,

    fn deinit(self: *TopicState, allocator: std.mem.Allocator) void {
        for (self.subscribers.items) |*sub| sub.deinit(allocator);
        self.subscribers.deinit(allocator);
    }

    fn liveSubscriberCount(self: *const TopicState) usize {
        var n: usize = 0;
        for (self.subscribers.items) |sub| {
            if (sub.alive) n += 1;
        }
        return n;
    }

    fn unused(self: *const TopicState) bool {
        return self.sender_refs == 0 and self.receiver_refs == 0 and self.liveSubscriberCount() == 0;
    }

    fn findSub(self: *TopicState, id: u64) ?*Subscriber {
        for (self.subscribers.items) |*sub| {
            if (sub.id == id) return sub;
        }
        return null;
    }
};

/// Posture for the external TCP control plane (`serveControlOnce`, T1-7).
///
/// - Loopback listeners (`127.0.0.0/8`, `::1`) are the default posture and may
///   serve unauthenticated commands to the local operator.
/// - A non-loopback (wildcard/public) listener is REFUSED before accepting any
///   client unless the caller explicitly opted in (`allow_non_loopback`) AND
///   configured a `token`. With a token configured (loopback or not) every
///   command line must carry `AUTH <token> <COMMAND>`; the comparison is
///   constant-time and the secret is never logged.
/// - A caller-supplied wildcard listener alone can therefore never create an
///   unauthenticated public control plane by accident.
pub const ControlPosture = struct {
    /// Owned shared-secret capability. Null = no token configured.
    token: ?[]u8 = null,
    /// Explicit opt-in for serving a non-loopback listener (token still
    /// required).
    allow_non_loopback: bool = false,
};

fn addressIsLoopback(addr: std.Io.net.IpAddress) bool {
    return switch (addr) {
        .ip4 => |a| a.bytes[0] == 127,
        .ip6 => |a| blk: {
            const b = a.bytes;
            // ::1
            var is_v6_loopback = true;
            for (b[0..15]) |x| is_v6_loopback = is_v6_loopback and x == 0;
            if (is_v6_loopback and b[15] == 1) break :blk true;
            // ::ffff:127.0.0.0/104 (IPv4-mapped loopback)
            var mapped = true;
            for (b[0..10]) |x| mapped = mapped and x == 0;
            if (mapped and b[10] == 0xff and b[11] == 0xff and b[12] == 127) break :blk true;
            break :blk false;
        },
    };
}

/// Constant-time token compare over fixed 64-byte zero-padded buffers (no
/// secret-dependent branch, no length leak beyond the >64 rejection).
fn constantTimeTokenEqual(presented: []const u8, token: []const u8) bool {
    if (presented.len > 64 or token.len > 64) return false;
    var pa: [64]u8 = .{0} ** 64;
    var pb: [64]u8 = .{0} ** 64;
    @memcpy(pa[0..presented.len], presented);
    @memcpy(pb[0..token.len], token);
    var diff: u8 = 0;
    for (pa, pb) |x, y| diff |= x ^ y;
    const len_diff = @min(@as(usize, 1), presented.len -| token.len) +
        @min(@as(usize, 1), token.len -| presented.len);
    diff |= @intCast(len_diff);
    return diff == 0;
}

/// Strip and verify an `AUTH <token> ` prefix; returns the command remainder.
fn stripAuthPrefix(line: []const u8, token: []const u8) ?[]const u8 {
    const prefix = "AUTH ";
    if (line.len <= prefix.len or !std.mem.eql(u8, line[0..prefix.len], prefix)) return null;
    const rest = line[prefix.len..];
    const sep = std.mem.indexOfScalar(u8, rest, ' ') orelse return null;
    if (!constantTimeTokenEqual(rest[0..sep], token)) return null;
    return rest[sep + 1 ..];
}

/// State owned by ONE `GossipApi` handle. Heap-allocated so the single pump
/// owner thread has a stable address independent of handle copies, and so
/// `GossipTopic` handles reference the core rather than a caller's stack copy.
/// Concurrent transport dials one GossipApi runs at a time. Reason: the
/// default HyParView active view is 5 peers plus a few bootstrap peers; 8
/// covers them without letting dials multiply threads or connection state
/// beyond a fixed budget. Peers over the limit wait their turn in the node's
/// dial queue (named peers first, see quic_net.zig).
const max_concurrent_dials: usize = 8;

/// One dial running in its own task. The task touches only its own slot
/// (writes conn, then done); the owner allocates and frees the slot and
/// applies the result with node.finishDial under the actor lock.
const DialSlot = struct {
    peer: NodeId,
    addr: transport.NodeAddr,
    epoch_watermark: u64,
    done: std.atomic.Value(bool) = .init(false),
    conn: ?transport.Connection = null,
};

const Core = struct {
    allocator: std.mem.Allocator,
    node: quic_net.Node,
    mutex: std.Io.Mutex = .init,
    topics: std.ArrayList(TopicState) = .empty,
    metrics: Metrics = .{},
    stopped: bool = false,
    next_sub_id: u64 = 1,
    command_channel_capacity: usize,
    /// Set by pump: the last pump observed real work (node activity or user
    /// events drained). The pump owner sleeps only when this is false.
    last_pump_active: bool = false,
    control_posture: ControlPosture = .{},
    /// Control-plane accept/read/write deadline in ms (F11/B13). Bounded so
    /// one idle TCP connection cannot pin the control thread forever.
    control_deadline_ms: u64 = 5_000,
    /// Last terminal pump error (F15 observability).
    last_pump_error: ?Error = null,
    /// Test-only (builtin.is_test): force the pump-owner spawn to fail (F15).
    test_fail_pump_spawn: if (builtin.is_test) bool else void = if (builtin.is_test) false else {},
    /// Dedicated pump owner (T3-10): one OS thread per GossipApi.
    pump_thread: ?std.Thread = null,
    pump_stop: std.atomic.Value(bool) = .init(false),
    pump_owner_enabled: bool = true,
    pump_lifecycle: std.Io.Mutex = .init,
    /// Dials wanted by the node run in their own tasks, never under the actor
    /// lock: at most `max_concurrent_dials` at once, the rest wait in the
    /// node's dial queue. The owner (pump) reaps finished ones and starts new
    /// ones; shutdown waits for the group without holding the lock.
    dial_group: std.Io.Group = .init,
    dial_slots: std.ArrayListUnmanaged(*DialSlot) = .empty,
    /// Set under the lock by shutdownCore: the owner starts no new dials.
    dials_closing: bool = false,
    /// Test-only (builtin.is_test): thread-id / call-count accounting proving
    /// ONE pump owner rather than one thread per accepted connection.
    pump_owner_tid: if (builtin.is_test) std.atomic.Value(usize) else void = if (builtin.is_test) std.atomic.Value(usize).init(0) else {},
    pump_calls_owner: if (builtin.is_test) std.atomic.Value(u32) else void = if (builtin.is_test) std.atomic.Value(u32).init(0) else {},
    pump_calls_other: if (builtin.is_test) std.atomic.Value(u32) else void = if (builtin.is_test) std.atomic.Value(u32).init(0) else {},
    /// Test-only (builtin.is_test): fault injection that makes every pump step
    /// fail (L8 FR1 F15: persistent pump errors must surface, not retry
    /// silently).
    test_pump_fail: if (builtin.is_test) std.atomic.Value(bool) else void = if (builtin.is_test) std.atomic.Value(bool).init(false) else {},

    fn lockState(core: *Core) void {
        core.mutex.lockUncancelable(core.node.io);
    }

    fn unlockState(core: *Core) void {
        core.mutex.unlock(core.node.io);
    }

    fn notePumpThreadLocked(core: *Core) void {
        if (!builtin.is_test) return;
        const tid: usize = @intCast(std.Thread.getCurrentId());
        const owner = core.pump_owner_tid.load(.acquire);
        if (owner != 0 and tid == owner) {
            _ = core.pump_calls_owner.fetchAdd(1, .acq_rel);
        } else {
            _ = core.pump_calls_other.fetchAdd(1, .acq_rel);
        }
    }

    /// Terminal pump failure (F15): record the error and move the actor to a
    /// terminal stopped state instead of silently retrying forever. Caller
    /// holds the state mutex.
    fn failCoreLocked(core: *Core, err: Error) void {
        core.last_pump_error = err;
        if (core.stopped) return;
        // Ends the core while dial tasks may still be running: the tasks touch
        // only their own slot (no actor lock, no Node map), so shutdownLocked
        // under the lock is safe; shutdownCore awaits the group and drains the
        // slots before the node is freed.
        core.dials_closing = true;
        core.shutdownLocked() catch {
            core.stopped = true;
        };
    }

    /// Start the single pump owner (idempotent). Called with `mutex` held.
    /// Fails with `error.PumpThreadSpawnFailed` when the thread cannot be
    /// spawned (F15: the failure surfaces, never a silent `catch null`).
    fn ensurePumpOwnerLocked(core: *Core) Error!void {
        if (!core.pump_owner_enabled) return;
        if (core.pump_thread != null) return;
        if (core.stopped or core.pump_stop.load(.acquire)) return;
        if (builtin.is_test) {
            if (core.test_fail_pump_spawn) return error.PumpThreadSpawnFailed;
        }
        core.pump_stop.store(false, .release);
        core.pump_thread = std.Thread.spawn(.{}, pumpOwnerMain, .{core}) catch {
            return error.PumpThreadSpawnFailed;
        };
    }

    fn pumpOwnerMain(core: *Core) void {
        if (builtin.is_test) core.pump_owner_tid.store(@intCast(std.Thread.getCurrentId()), .release);
        const io = core.node.io;
        var idle_streak: u32 = 0;
        while (!core.pump_stop.load(.acquire)) {
            const active = core.pumpStep() catch |err| switch (err) {
                error.ActorStopped => break,
                else => {
                    // F15: a persistent pump error is terminal, not silent no-progress.
                    core.lockState();
                    core.failCoreLocked(err);
                    core.unlockState();
                    break;
                },
            };
            if (active) {
                idle_streak = 0;
                continue;
            }
            idle_streak +|= 1;
            io.sleep(std.Io.Duration.fromMilliseconds(@intCast(GossipApi.idleBackoffMs(idle_streak))), .awake) catch {};
        }
    }

    fn pumpStep(core: *Core) Error!bool {
        core.lockState();
        defer core.unlockState();
        core.notePumpThreadLocked();
        return core.pumpLocked();
    }

    fn pumpLocked(core: *Core) Error!bool {
        if (core.stopped or core.dials_closing) return error.ActorStopped;
        if (builtin.is_test) {
            if (core.test_pump_fail.load(.acquire)) return error.PumpLimit;
        }
        try core.node.pump();
        core.metrics.pumps += 1;
        var active = core.node.last_pump_active;
        while (core.node.popUserEvent()) |event| {
            active = true;
            switch (event) {
                .neighbor_up => |nu| {
                    if (core.findTopicPtr(nu.topic)) |ts| {
                        try core.fanout(ts, .{ .neighbor_up = nu.peer });
                    }
                },
                .neighbor_down => |nd| {
                    if (core.findTopicPtr(nd.topic)) |ts| {
                        try core.fanout(ts, .{ .neighbor_down = nd.peer });
                    }
                },
                .received => |r| {
                    defer r.deinit(core.allocator);
                    if (core.findTopicPtr(r.topic)) |ts| {
                        // Fan a private content copy per live subscriber.
                        for (ts.subscribers.items) |*sub| {
                            if (!sub.alive) continue;
                            const owned = try core.allocator.dupe(u8, r.content);
                            errdefer core.allocator.free(owned);
                            if (try sub.push(core.allocator, .{ .received = .{
                                .content = owned,
                                .delivered_from = r.delivered_from,
                                .scope = r.scope,
                            } })) {
                                core.metrics.lagged += 1;
                            } else {
                                core.metrics.messages_received += 1;
                            }
                        }
                    }
                },
            }
        }
        // Reap finished dials and start wanted ones (short, under the lock).
        if (try core.serviceDialsLocked()) active = true;
        core.last_pump_active = active;
        return active;
    }

    /// Task body for one dial: touches only its own slot. No actor lock, no
    /// Node map, no Core allocator, no Core mutex. The owner frees the slot
    /// after observing `done`.
    fn dialTaskMain(core: *Core, slot: *DialSlot) void {
        slot.conn = core.node.dialAddr(slot.addr) catch null;
        slot.done.store(true, .release);
    }

    /// Apply finished dials and start wanted ones. Caller holds the actor
    /// lock. Returns true when it did work (the owner must not sleep). A dial
    /// result is applied by `node.finishDial`: success installs the connection
    /// and flushes the queue in order; failure drops the queue and tells the
    /// protocol once (unless a live connection came up meanwhile). When no
    /// task can be had (`io.concurrent` refuses, or OOM for the slot), the
    /// dial counts as failed: the queue is dropped and the protocol is told,
    /// never a dial under the lock and never a silent loss.
    fn serviceDialsLocked(core: *Core) Error!bool {
        var did_work = false;
        var i: usize = 0;
        while (i < core.dial_slots.items.len) {
            const slot = core.dial_slots.items[i];
            if (!slot.done.load(.acquire)) {
                i += 1;
                continue;
            }
            _ = core.dial_slots.swapRemove(i);
            const peer = slot.peer;
            const conn = slot.conn;
            const watermark = slot.epoch_watermark;
            slot.addr.deinit(core.allocator);
            core.allocator.destroy(slot);
            did_work = true;
            try core.node.finishDial(peer, conn, watermark);
        }
        while (!core.dials_closing and core.dial_slots.items.len < max_concurrent_dials) {
            const req = (try core.node.beginNextDial()) orelse break;
            did_work = true;
            const slot = core.allocator.create(DialSlot) catch {
                var addr = req.addr;
                addr.deinit(core.allocator);
                try core.node.finishDial(req.peer, null, req.epoch_watermark);
                return did_work;
            };
            slot.* = .{ .peer = req.peer, .addr = req.addr, .epoch_watermark = req.epoch_watermark };
            core.dial_slots.append(core.allocator, slot) catch {
                slot.addr.deinit(core.allocator);
                core.allocator.destroy(slot);
                try core.node.finishDial(req.peer, null, req.epoch_watermark);
                return did_work;
            };
            core.dial_group.concurrent(core.node.io, dialTaskMain, .{ core, slot }) catch {
                // No worker for the task: defined answer is a failed dial.
                core.dial_slots.items.len -= 1;
                slot.addr.deinit(core.allocator);
                core.allocator.destroy(slot);
                try core.node.finishDial(req.peer, null, req.epoch_watermark);
            };
        }
        return did_work;
    }

    /// Release dial slots after the group is drained: close any connection a
    /// dial finished with during shutdown, free its address clone and slot.
    fn drainDialSlotsLocked(core: *Core) void {
        for (core.dial_slots.items) |slot| {
            if (slot.conn) |conn| conn.close();
            slot.addr.deinit(core.allocator);
            core.allocator.destroy(slot);
        }
        core.dial_slots.clearRetainingCapacity();
    }

    fn shutdownCore(core: *Core) Error!void {
        core.pump_lifecycle.lockUncancelable(core.node.io);
        defer core.pump_lifecycle.unlock(core.node.io);
        // Stop new dials and the pump owner (under the lock, briefly).
        core.lockState();
        core.dials_closing = true;
        core.pump_stop.store(true, .release);
        core.unlockState();
        if (core.pump_thread) |t| {
            t.join();
            core.pump_thread = null;
        }
        // Wait for running dials OUTSIDE the actor lock: the tasks never take
        // it. They all run concurrently, so the wait is at most one handshake
        // timeout (10 s noq / 15 s picoquic), not one per peer.
        core.dial_group.await(core.node.io) catch {};
        core.lockState();
        defer core.unlockState();
        core.drainDialSlotsLocked();
        try core.shutdownLocked();
    }

    fn shutdownLocked(core: *Core) Error!void {
        if (core.stopped) return;
        try core.node.shutdown();
        core.stopped = true;
        core.metrics.shutdowns += 1;
        for (core.topics.items) |*ts| {
            ts.closed = true;
            ts.sender_refs = 0;
            ts.receiver_refs = 0;
            for (ts.subscribers.items) |*sub| sub.alive = false;
        }
    }

    fn addConnection(core: *Core, conn: transport.Connection) Error!void {
        core.lockState();
        defer core.unlockState();
        try core.ensurePumpOwnerLocked();
        try core.node.addConnection(conn);
    }

    fn subscribeWithOptions(core: *Core, topic: TopicId, opts: JoinOptions) Error!GossipTopic {
        const handle = blk: {
            core.lockState();
            errdefer core.unlockState();
            const handle = try core.subscribeWithOptionsLocked(topic, opts);
            core.unlockState();
            break :blk handle;
        };
        if (opts.wait_for_join) {
            try core.waitAndConsumeJoined(topic, handle.sub_id);
        }
        return handle;
    }

    fn subscribeWithOptionsLocked(core: *Core, topic: TopicId, opts: JoinOptions) Error!GossipTopic {
        if (core.stopped) return error.ActorStopped;
        try core.ensurePumpOwnerLocked();
        const capacity = if (opts.subscription_capacity == 0) 1 else opts.subscription_capacity;

        if (core.findTopicPtr(topic)) |ts| {
            if (ts.closed) return error.Closed;
            // Additional local subscriber on an already-joined topic.
            const sub_id = core.next_sub_id;
            core.next_sub_id += 1;
            try ts.subscribers.append(core.allocator, .{
                .id = sub_id,
                .capacity = capacity,
            });
            ts.sender_refs += 1;
            ts.receiver_refs += 1;
            // Replay current neighbors as NeighborUp for the new subscriber.
            try core.replayNeighborsToLocked(ts, sub_id);
            return .{ .core = core, .topic = topic, .sub_id = sub_id };
        }

        // Bootstrap peers are named for a dial by join; the owner runs the
        // dial in a task, never under the actor lock.
        try core.node.join(topic, opts.bootstrap);
        core.metrics.joins += 1;
        const sub_id = core.next_sub_id;
        core.next_sub_id += 1;
        try core.topics.append(core.allocator, .{
            .topic = topic,
            .sender_refs = 1,
            .receiver_refs = 1,
        });
        const ts = core.findTopicPtr(topic).?;
        try ts.subscribers.append(core.allocator, .{
            .id = sub_id,
            .capacity = capacity,
        });
        return .{ .core = core, .topic = topic, .sub_id = sub_id };
    }

    fn fanout(core: *Core, ts: *TopicState, event: Event) !void {
        // Clone non-owned events for each subscriber (received is handled separately).
        var first = true;
        for (ts.subscribers.items) |*sub| {
            if (!sub.alive) continue;
            const ev: Event = if (first) event else switch (event) {
                .neighbor_up => |p| .{ .neighbor_up = p },
                .neighbor_down => |p| .{ .neighbor_down = p },
                .lagged => .lagged,
                .received => unreachable, // handled in pump
            };
            first = false;
            if (try sub.push(core.allocator, ev)) {
                core.metrics.lagged += 1;
            } else {
                switch (event) {
                    .neighbor_up => core.metrics.neighbor_ups += 1,
                    .neighbor_down => core.metrics.neighbor_downs += 1,
                    else => {},
                }
            }
        }
        if (first) {
            // No live subscribers — drop.
            event.deinit(core.allocator);
        }
    }

    fn replayNeighborsToLocked(core: *Core, ts: *TopicState, sub_id: u64) !void {
        const sub = ts.findSub(sub_id) orelse return;
        const peers = try core.node.listNeighbors(core.allocator, ts.topic);
        defer core.allocator.free(peers);
        for (peers) |peer| {
            if (try sub.push(core.allocator, .{ .neighbor_up = peer })) {
                core.metrics.lagged += 1;
            } else {
                core.metrics.neighbor_ups += 1;
            }
        }
    }

    /// Wait until a neighbor exists and consume the first NeighborUp from the
    /// subscriber stream. With a pump owner (default) the OWNER makes progress
    /// and publishes NeighborUp on the subscriber queue: the caller never
    /// pumps and never spins on the actor mutex (F14/B1) — it observes under
    /// the lock and yields briefly between observations (Zig 0.16 `std.Io`
    /// has no timed condition wait). In explicit-pump mode there is no owner
    /// thread, so the caller is the single pump (cooperative contract).
    fn waitAndConsumeJoined(core: *Core, topic: TopicId, sub_id: u64) Error!void {
        const io = core.node.io;
        const hang_ns: i96 = 30 * std.time.ns_per_s;
        const start: i96 = std.Io.Clock.now(.awake, io).nanoseconds;
        while (true) {
            const now: i96 = std.Io.Clock.now(.awake, io).nanoseconds;
            if (now - start > hang_ns) return error.HangWatchdog;

            core.lockState();
            if (core.stopped) {
                core.unlockState();
                return error.ActorStopped;
            }
            if (!core.pump_owner_enabled) {
                core.notePumpThreadLocked();
                _ = core.pumpLocked() catch |err| {
                    core.unlockState();
                    return err;
                };
            }
            var found = false;
            var missing = false;
            var closed = false;
            if (core.findTopicPtr(topic)) |ts| {
                if (ts.findSub(sub_id)) |sub| {
                    if (!sub.alive) {
                        closed = true;
                    } else {
                        // Scan for NeighborUp without dropping other events permanently.
                        var i: usize = sub.head;
                        while (i < sub.events.items.len) : (i += 1) {
                            switch (sub.events.items[i]) {
                                .neighbor_up => {
                                    const ev = sub.events.orderedRemove(i);
                                    ev.deinit(core.allocator);
                                    found = true;
                                    break;
                                },
                                else => {},
                            }
                        }
                    }
                } else missing = true;
            } else missing = true;
            core.unlockState();
            if (found) return;
            if (closed) return error.Closed;
            if (missing) return error.UnknownTopic;
            io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn leaveTopicLocked(core: *Core, topic: TopicId) Error!void {
        const idx = core.findTopicIndex(topic) orelse return error.UnknownTopic;
        try core.node.leave(topic);
        core.metrics.leaves += 1;
        var slot = core.topics.swapRemove(idx);
        slot.closed = true;
        slot.deinit(core.allocator);
    }

    /// Auto-quit protocol topic state when no local sender/receiver still needs it.
    fn maybeAutoQuitLocked(core: *Core, topic: TopicId) Error!void {
        const idx = core.findTopicIndex(topic) orelse return;
        if (!core.topics.items[idx].unused()) return;
        try core.leaveTopicLocked(topic);
    }

    fn broadcastTopicLocked(core: *Core, topic: TopicId, content: []const u8, scope: Scope) Error!void {
        const ts = core.findTopicPtr(topic) orelse return error.TopicNotJoined;
        if (ts.closed) return error.Closed;
        if (ts.sender_refs == 0) return error.Closed;
        try core.node.broadcastScope(topic, content, scope);
        switch (scope) {
            .swarm => core.metrics.broadcasts += 1,
            .neighbors => core.metrics.neighbor_only_broadcasts += 1,
        }
    }

    fn popSubEventLocked(core: *Core, topic: TopicId, sub_id: u64) Error!?Event {
        const ts = core.findTopicPtr(topic) orelse return error.UnknownTopic;
        if (ts.closed) return error.Closed;
        const sub = ts.findSub(sub_id) orelse return error.UnknownTopic;
        if (!sub.alive) return error.Closed;
        if (sub.head >= sub.events.items.len) return null;
        const ev = sub.events.items[sub.head];
        sub.head += 1;
        if (sub.head == sub.events.items.len) {
            // Drained: reset so pushes reuse the capacity.
            sub.events.clearRetainingCapacity();
            sub.head = 0;
        }
        return ev;
    }

    fn joinedTopicHandle(core: *Core, handle: *GossipTopic) Error!void {
        const topic = blk: {
            core.lockState();
            defer core.unlockState();
            if (!handle.receiver_open) return error.Closed;
            const ts = core.findTopicPtr(handle.topic) orelse return error.Closed;
            if (ts.closed) return error.Closed;
            break :blk handle.topic;
        };
        try core.waitAndConsumeJoined(topic, handle.sub_id);
    }

    fn isJoinedTopicHandle(core: *Core, handle: *const GossipTopic) bool {
        core.lockState();
        defer core.unlockState();
        if (core.stopped) return false;
        const ts = core.findTopicPtr(handle.topic) orelse return false;
        if (ts.closed) return false;
        return core.node.isJoined(handle.topic);
    }

    fn neighborsTopicHandle(core: *Core, handle: *const GossipTopic, allocator: std.mem.Allocator) Error![]NodeId {
        core.lockState();
        defer core.unlockState();
        const ts = core.findTopicPtr(handle.topic) orelse return error.Closed;
        if (ts.closed) return error.Closed;
        return core.node.listNeighbors(allocator, handle.topic);
    }

    fn joinPeersTopicHandle(core: *Core, handle: *GossipTopic, peers: []const NodeId) Error!void {
        core.lockState();
        defer core.unlockState();
        const ts = core.findTopicPtr(handle.topic) orelse return error.Closed;
        if (ts.closed) return error.Closed;
        try core.node.joinPeers(handle.topic, peers);
    }

    fn dropSenderHandle(core: *Core, handle: *GossipTopic) Error!void {
        core.lockState();
        defer core.unlockState();
        if (!handle.sender_open) return;
        handle.sender_open = false;
        if (core.findTopicPtr(handle.topic)) |ts| {
            if (ts.sender_refs > 0) ts.sender_refs -= 1;
            try core.maybeAutoQuitLocked(handle.topic);
        }
    }

    fn dropReceiverHandle(core: *Core, handle: *GossipTopic) Error!void {
        core.lockState();
        defer core.unlockState();
        if (!handle.receiver_open) return;
        handle.receiver_open = false;
        if (core.findTopicPtr(handle.topic)) |ts| {
            if (ts.findSub(handle.sub_id)) |sub| sub.alive = false;
            if (ts.receiver_refs > 0) ts.receiver_refs -= 1;
            try core.maybeAutoQuitLocked(handle.topic);
        }
    }

    fn closeTopicHandle(core: *Core, handle: *GossipTopic) Error!void {
        core.lockState();
        defer core.unlockState();

        if (handle.sender_open) {
            handle.sender_open = false;
            if (core.findTopicPtr(handle.topic)) |ts| {
                if (ts.sender_refs > 0) ts.sender_refs -= 1;
            }
        }

        if (handle.receiver_open) {
            handle.receiver_open = false;
            if (core.findTopicPtr(handle.topic)) |ts| {
                if (ts.findSub(handle.sub_id)) |sub| sub.alive = false;
                if (ts.receiver_refs > 0) ts.receiver_refs -= 1;
            }
        }

        try core.maybeAutoQuitLocked(handle.topic);
    }

    /// D: before a broadcast hands the message to the protocol, wait OUTSIDE
    /// the actor lock while a neighbour of `topic` has more than
    /// `outbound_slow_bytes` waiting, at most `outbound_wait_ns` for this
    /// call; then the neighbours still over it are dropped (as in C) and the
    /// broadcast goes on. Shutdown ends the wait at once with
    /// `ActorStopped`. While waiting everything else works: the pump owner
    /// keeps pumping; without one the waiting call pumps itself.
    fn waitOutboundRoomOutsideLock(core: *Core, topic: TopicId) Error!void {
        const io = core.node.io;
        const wait_ns = core.node.outbound_wait_ns;
        var start: i96 = 0;
        while (true) {
            core.lockState();
            if (core.stopped or core.dials_closing) {
                core.unlockState();
                return error.ActorStopped;
            }
            if (!core.node.topicNeighbourOverSlow(topic)) {
                core.unlockState();
                return;
            }
            const now: i96 = std.Io.Clock.now(.awake, io).nanoseconds;
            if (start == 0) start = now;
            if (now - start >= @as(i96, @intCast(wait_ns))) {
                core.node.dropSlowNeighbours(topic) catch |err| {
                    core.unlockState();
                    return err;
                };
                core.unlockState();
                return;
            }
            if (!core.pump_owner_enabled) {
                core.notePumpThreadLocked();
                _ = core.pumpLocked() catch |err| {
                    core.unlockState();
                    return err;
                };
            }
            core.unlockState();
            io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    fn broadcastHandle(core: *Core, handle: *GossipTopic, content: []const u8, scope: Scope) Error!void {
        {
            // No waiting for a handle that cannot send.
            core.lockState();
            defer core.unlockState();
            if (!handle.sender_open) return error.Closed;
        }
        try core.waitOutboundRoomOutsideLock(handle.topic);
        core.lockState();
        defer core.unlockState();
        if (!handle.sender_open) return error.Closed;
        try core.broadcastTopicLocked(handle.topic, content, scope);
    }

    fn popHandleEvent(core: *Core, handle: *GossipTopic) Error!?Event {
        core.lockState();
        defer core.unlockState();
        if (!handle.receiver_open) return error.Closed;
        return core.popSubEventLocked(handle.topic, handle.sub_id);
    }

    fn recordControlError(core: *Core) void {
        core.lockState();
        defer core.unlockState();
        core.metrics.control_errors += 1;
    }

    fn findTopic(core: *const Core, topic: TopicId) ?*const TopicState {
        for (core.topics.items) |*slot| {
            if (std.mem.eql(u8, &slot.topic, &topic)) return slot;
        }
        return null;
    }

    fn findTopicPtr(core: *Core, topic: TopicId) ?*TopicState {
        for (core.topics.items) |*slot| {
            if (std.mem.eql(u8, &slot.topic, &topic)) return slot;
        }
        return null;
    }

    fn findTopicIndex(core: *const Core, topic: TopicId) ?usize {
        for (core.topics.items, 0..) |slot, i| {
            if (std.mem.eql(u8, &slot.topic, &topic)) return i;
        }
        return null;
    }

    fn control(core: *Core, op: ControlOp) Error!ControlResult {
        core.lockState();
        defer core.unlockState();
        if (core.stopped) {
            core.metrics.control_errors += 1;
            return error.ActorStopped;
        }
        core.metrics.control_ops += 1;
        switch (op) {
            .join => |j| {
                _ = try core.subscribeWithOptionsLocked(j.topic, .{ .bootstrap = j.bootstrap });
                return .{ .ok = {} };
            },
            .leave => |topic| {
                try core.leaveTopicLocked(topic);
                return .{ .ok = {} };
            },
            .broadcast => |b| {
                try core.broadcastTopicLocked(b.topic, b.content, .swarm);
                return .{ .ok = {} };
            },
            .broadcast_neighbors => |b| {
                try core.broadcastTopicLocked(b.topic, b.content, .neighbors);
                return .{ .ok = {} };
            },
            .status => {
                var topics = try core.allocator.alloc(TopicId, core.topics.items.len);
                for (core.topics.items, 0..) |slot, i| topics[i] = slot.topic;
                return .{ .status = .{
                    .local_id = core.node.id,
                    .joined_topics = topics,
                    .max_message_size = core.node.maxMessageSize(),
                    .stopped = core.stopped,
                    .alpn = core.node.gossipAlpn(),
                    .membership_active = core.node.protocolConfig().membership.active_view_capacity,
                    .membership_passive = core.node.protocolConfig().membership.passive_view_capacity,
                    .command_channel_capacity = core.command_channel_capacity,
                } };
            },
            .list_topics => {
                var topics = try core.allocator.alloc(TopicId, core.topics.items.len);
                for (core.topics.items, 0..) |slot, i| topics[i] = slot.topic;
                return .{ .topics = topics };
            },
        }
    }

    /// Minimal external control-plane listener (Zig stand-in for iroh-gossip's
    /// irpc-over-noq RPC). Speaks one-shot text commands over TCP:
    ///   STATUS\n → OK max=<n> topics=<k>\n
    ///   LEAVE <64-hex-topic>\n → OK\n / ERR ...\n
    ///   BROADCAST <64-hex-topic> <msg>\n → OK\n / ERR ...\n
    /// Not wire-compatible with Rust irpc (documented design deviation).
    ///
    /// Posture (T1-7): loopback-bound listeners are served as-is unless a
    /// token is configured (then every command needs `AUTH <token> <CMD>`).
    /// Non-loopback listeners are refused before accept unless the builder
    /// opted in with `controlAllowNonLoopback(true)` AND a token is set; then
    /// unauthenticated commands are refused before any state mutation.
    /// F11: wait until `fd` reports one of the requested events, bounded by an
    /// absolute nanosecond deadline. Returns false on timeout (or poll error).
    fn controlFdReady(fd: std.posix.fd_t, events: i16, deadline_ns: i96, io: std.Io) bool {
        if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return true;
        const now: i96 = std.Io.Clock.now(.awake, io).nanoseconds;
        if (now >= deadline_ns) return false;
        const rem_ns = deadline_ns - now;
        const rem_ms: i64 = @intCast(@divTrunc(rem_ns + std.time.ns_per_ms - 1, std.time.ns_per_ms));
        const wait_ms: i32 = @intCast(@min(@as(i64, std.math.maxInt(i32)), rem_ms));
        var fds = [_]std.posix.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
        const rc = std.posix.poll(&fds, wait_ms) catch return false;
        if (rc <= 0) return false;
        return (fds[0].revents & (std.posix.POLL.IN | std.posix.POLL.OUT | std.posix.POLL.ERR | std.posix.POLL.HUP)) != 0;
    }

    fn serveControlOnce(core: *Core, listener: *std.Io.net.Server) !void {
        const bound: std.Io.net.IpAddress = listener.socket.address;
        const loopback = addressIsLoopback(bound);
        if (!loopback) {
            if (!core.control_posture.allow_non_loopback or core.control_posture.token == null) return error.ControlRejected;
        }
        const io = core.node.io;
        const deadline_ms: u64 = if (core.control_deadline_ms == 0) 5_000 else core.control_deadline_ms;
        // F11/B13: accept, read and write are all bounded by one deadline.
        const deadline_ns: i96 = std.Io.Clock.now(.awake, io).nanoseconds +
            @as(i96, @intCast(deadline_ms)) * std.time.ns_per_ms;
        if (!controlFdReady(listener.socket.handle, std.posix.POLL.IN, deadline_ns, io)) return error.Timeout;
        const stream = try listener.accept(io);
        defer stream.close(io);
        // Read one '\n'-terminated line under the same deadline, byte-chunk by
        // byte-chunk (a peer that stalls mid-line cannot pin the thread).
        var line_buf: [512]u8 = undefined;
        var no_stage_buf: [0]u8 = .{};
        var reader = stream.reader(io, &no_stage_buf);
        var raw_len: usize = 0;
        while (raw_len < line_buf.len) {
            if (!controlFdReady(stream.socket.handle, std.posix.POLL.IN, deadline_ns, io)) return error.Timeout;
            var data = [1][]u8{line_buf[raw_len..]};
            const n = reader.interface.readVec(&data) catch |err| switch (err) {
                error.EndOfStream => return error.ControlRejected,
                error.ReadFailed => return error.ControlRejected,
            };
            if (n == 0) continue;
            if (std.mem.indexOfScalar(u8, line_buf[raw_len .. raw_len + n], '\n')) |pos| {
                raw_len += pos;
                break;
            }
            raw_len += n;
        }
        // Input bound: a command line must fit the fixed 512-byte buffer.
        if (raw_len >= line_buf.len) return error.ControlRejected;
        var line = std.mem.trimEnd(u8, line_buf[0..raw_len], "\r");
        var wbuf: [256]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        const out = &writer.interface;

        const token_required = !loopback or core.control_posture.token != null;
        if (token_required) {
            const configured = core.control_posture.token orelse return error.ControlRejected;
            line = stripAuthPrefix(line, configured) orelse {
                core.recordControlError();
                try out.writeAll("ERR auth\n");
                if (!controlFdReady(stream.socket.handle, std.posix.POLL.OUT, deadline_ns, io)) return error.Timeout;
                try out.flush();
                return error.ControlRejected;
            };
        }

        if (std.mem.eql(u8, line, "STATUS")) {
            const result = try core.control(.status);
            defer result.deinit(core.allocator);
            switch (result) {
                .status => |st| try out.print("OK max={d} topics={d}\n", .{ st.max_message_size, st.joined_topics.len }),
                else => try out.writeAll("ERR bad\n"),
            }
        } else if (std.mem.startsWith(u8, line, "LEAVE ")) {
            const hex = line["LEAVE ".len..];
            var topic: TopicId = undefined;
            _ = try std.fmt.hexToBytes(&topic, hex);
            _ = try core.control(.{ .leave = topic });
            try out.writeAll("OK\n");
        } else if (std.mem.startsWith(u8, line, "BROADCAST ")) {
            const rest = line["BROADCAST ".len..];
            if (rest.len < 65) return error.InvalidArgument;
            // N7/B: verify the separator byte between topic and message.
            if (rest[64] != ' ') return error.InvalidArgument;
            var topic: TopicId = undefined;
            _ = try std.fmt.hexToBytes(&topic, rest[0..64]);
            const msg = rest[65..];
            _ = try core.control(.{ .broadcast = .{ .topic = topic, .content = msg } });
            try out.writeAll("OK\n");
        } else {
            core.recordControlError();
            try out.writeAll("ERR unknown\n");
        }
        if (!controlFdReady(stream.socket.handle, std.posix.POLL.OUT, deadline_ns, io)) return error.Timeout;
        try out.flush();
    }

    fn handlerAccept(ctx: *anyopaque, connection: transport.Connection) anyerror!protocol.AcceptDisposition {
        const core: *Core = @ptrCast(@alignCast(ctx));
        try core.addConnection(connection);
        return .retained;
    }

    fn handlerShutdown(ctx: *anyopaque) void {
        const core: *Core = @ptrCast(@alignCast(ctx));
        core.shutdownCore() catch {};
    }

    const handler_vtable: protocol.ProtocolHandler.VTable = .{
        .accept = handlerAccept,
        .shutdown = handlerShutdown,
    };
};

/// Public GossipApi handle. It fronts a heap-owned `Core` so copies of the
/// handle stay valid and the single pump-owner thread never points at a
/// caller's stack frame.
pub const GossipApi = struct {
    /// Kept as a public field for existing callers (e.g. the FFI layer reads
    /// `api.allocator`); mirrors `core.allocator` and is immutable.
    allocator: std.mem.Allocator,
    core: *Core,

    pub const Builder = struct {
        allocator: std.mem.Allocator,
        io: std.Io,
        secret: key.SecretKey,
        alpn: [:0]const u8 = GOSSIP_ALPN,
        options: quic_net.Options = .{},
        /// Default true: one dedicated pump-owner thread per GossipApi.
        /// `pumpOwner(false)` selects the explicitly pump-driven contract
        /// (the caller drives `pump()`; no background thread is created).
        pump_owner: bool = true,
        control_token: ?[]const u8 = null,
        control_allow_non_loopback: bool = false,
        /// Control-plane accept/read/write deadline in ms (F11). 0 selects the
        /// 5 s default.
        control_deadline_ms: u64 = 5_000,
        /// Test-only (builtin.is_test): force the pump-owner spawn step to
        /// fail (L8 FR1 F15: the spawn failure must surface from `build`).
        test_fail_pump_spawn: if (builtin.is_test) bool else void = if (builtin.is_test) false else {},

        pub fn maxMessageSize(self: Builder, size: usize) Builder {
            var next = self;
            next.options.protocol.max_message_size = size;
            return next;
        }

        pub fn withAlpn(self: Builder, value: [:0]const u8) Builder {
            var next = self;
            next.alpn = value;
            return next;
        }

        pub fn membershipConfig(self: Builder, config: MembershipConfig) Builder {
            var next = self;
            next.options.protocol.membership = config;
            return next;
        }

        pub fn broadcastConfig(self: Builder, config: BroadcastConfig) Builder {
            var next = self;
            next.options.protocol.broadcast = config;
            return next;
        }

        pub fn commandChannelCapacity(self: Builder, capacity: usize) Builder {
            var next = self;
            next.options.command_channel_capacity = capacity;
            return next;
        }

        /// Node-wide inbound retained-byte budget (L8 FR2 item 3). Checked at
        /// build: a budget below one maximum-size frame is refused with
        /// `error.InvalidConfiguration` (a legal frame could never complete).
        pub fn maxInboundStreamBytes(self: Builder, bytes: usize) Builder {
            var next = self;
            next.options.max_inbound_stream_bytes = bytes;
            return next;
        }

        /// Per-peer share of the inbound retained-byte budget (L8 FR2 item
        /// 3): one peer cannot use up the byte budget other peers need.
        /// Checked at build like the node-wide budget.
        pub fn maxInboundPeerStreamBytes(self: Builder, bytes: usize) Builder {
            var next = self;
            next.options.max_inbound_peer_stream_bytes = bytes;
            return next;
        }

        /// Bound on remembered rejected inbound streams (L8 FR2 item 4).
        /// Checked at build: zero is refused with `error.InvalidConfiguration`.
        pub fn maxRejectedInboundStreams(self: Builder, count: usize) Builder {
            var next = self;
            next.options.max_rejected_inbound_streams = count;
            return next;
        }

        pub fn pumpOwner(self: Builder, enabled: bool) Builder {
            var next = self;
            next.pump_owner = enabled;
            return next;
        }

        /// C: per-connection outbound waiting-byte limit (checked at build).
        pub fn maxOutboundPeerBytes(self: Builder, bytes: usize) Builder {
            var next = self;
            next.options.max_outbound_peer_bytes = bytes;
            return next;
        }

        /// C: node-wide outbound waiting-byte limit (checked at build).
        pub fn maxOutboundNodeBytes(self: Builder, bytes: usize) Builder {
            var next = self;
            next.options.max_outbound_node_bytes = bytes;
            return next;
        }

        /// C: no-progress limit for waiting outbound bytes (checked at build).
        pub fn outboundStallNs(self: Builder, ns: u64) Builder {
            var next = self;
            next.options.outbound_stall_ns = ns;
            return next;
        }

        /// D: a neighbour over this many waiting bytes slows a broadcast.
        pub fn outboundSlowBytes(self: Builder, bytes: usize) Builder {
            var next = self;
            next.options.outbound_slow_bytes = bytes;
            return next;
        }

        /// D: at most this long for one broadcast's wait (checked at build).
        pub fn outboundWaitNs(self: Builder, ns: u64) Builder {
            var next = self;
            next.options.outbound_wait_ns = ns;
            return next;
        }

        /// Configure a shared-secret capability for the external control
        /// plane. With a token set, every `serveControlOnce` command must be
        /// prefixed `AUTH <token> `; a non-loopback listener additionally
        /// requires `controlAllowNonLoopback(true)`.
        pub fn controlToken(self: Builder, token: ?[]const u8) Builder {
            var next = self;
            next.control_token = token;
            return next;
        }

        pub fn controlAllowNonLoopback(self: Builder, allow: bool) Builder {
            var next = self;
            next.control_allow_non_loopback = allow;
            return next;
        }

        pub fn build(self: Builder) !GossipApi {
            // The GossipApi owns the node: it runs wanted dials in Core's
            // tasks (never under the actor lock), so the node itself never
            // dials on any API call.
            var node_options = self.options;
            node_options.async_dial = true;
            const built_node = try quic_net.Node.initOptions(self.allocator, self.io, self.secret, self.alpn, node_options);
            errdefer {
                var n = built_node;
                n.deinit();
            }
            var token_copy: ?[]u8 = null;
            if (self.control_token) |t| {
                // F12/B14: an empty token is not a credential, and the
                // constant-time compare fail-closes above 64 bytes: reject both
                // at build time so a misconfiguration cannot yield an
                // unauthenticated public control plane.
                if (t.len == 0 or t.len > 64) return error.InvalidConfiguration;
                token_copy = try self.allocator.dupe(u8, t);
            }
            errdefer if (token_copy) |t| self.allocator.free(t);
            const core = try self.allocator.create(Core);
            core.* = .{
                .allocator = self.allocator,
                .node = built_node,
                .topics = .empty,
                .command_channel_capacity = if (self.options.command_channel_capacity == 0)
                    1
                else
                    self.options.command_channel_capacity,
                .control_posture = .{
                    .token = token_copy,
                    .allow_non_loopback = self.control_allow_non_loopback,
                },
                .control_deadline_ms = if (self.control_deadline_ms == 0) 5_000 else self.control_deadline_ms,
                .test_fail_pump_spawn = self.test_fail_pump_spawn,
                .pump_owner_enabled = self.pump_owner,
            };
            // C: neighbours dropped by the outbound rules are counted.
            core.node.metrics_sink = &core.metrics;
            // F15/B2: spawn the pump owner eagerly here and surface a spawn
            // failure from `build` instead of a silent `catch null` later.
            if (self.pump_owner) {
                core.lockState();
                core.ensurePumpOwnerLocked() catch |err| {
                    core.unlockState();
                    core.allocator.destroy(core);
                    return err;
                };
                core.unlockState();
            }
            return .{ .allocator = self.allocator, .core = @ptrCast(core) };
        }
    };

    pub fn builder(allocator: std.mem.Allocator, io: std.Io, secret: key.SecretKey) Builder {
        return .{ .allocator = allocator, .io = io, .secret = secret };
    }

    /// Default external control-plane listener: IPv4 loopback, ephemeral port
    /// (T1-7 loopback-only default).
    pub fn listenControlLoopback(io: std.Io) !std.Io.net.Server {
        const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
        return addr.listen(io, .{ .reuse_address = true });
    }

    /// The underlying transport node (stable for the lifetime of the handle).
    pub fn node(self: *GossipApi) *quic_net.Node {
        return &self.core.node;
    }

    pub fn isStopped(self: *const GossipApi) bool {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.stopped;
    }

    /// The terminal pump error that stopped the actor, if any (L8 FR2 item 5:
    /// F15 observability — a persistent pump failure is readable, not only
    /// visible as a stopped actor).
    pub fn lastPumpError(self: *const GossipApi) ?Error {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.last_pump_error;
    }

    pub fn deinit(self: *GossipApi) void {
        const core = self.core;
        core.shutdownCore() catch {};
        if (core.control_posture.token) |t| core.allocator.free(t);
        core.control_posture.token = null;
        core.dial_slots.deinit(core.allocator);
        core.lockState();
        for (core.topics.items) |*slot| slot.deinit(core.allocator);
        core.topics.deinit(core.allocator);
        core.unlockState();
        core.node.deinit();
        core.allocator.destroy(core);
        self.core = undefined;
    }

    pub fn maxMessageSize(self: *GossipApi) usize {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.node.maxMessageSize();
    }

    pub fn localId(self: *GossipApi) NodeId {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.node.id;
    }

    pub fn localAddress(self: *GossipApi) std.Io.net.IpAddress {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.node.localAddress();
    }

    pub fn alpn(self: *GossipApi) [:0]const u8 {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.node.gossipAlpn();
    }

    pub fn membershipConfig(self: *GossipApi) MembershipConfig {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.node.protocolConfig().membership;
    }

    pub fn broadcastConfig(self: *GossipApi) BroadcastConfig {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.node.protocolConfig().broadcast;
    }

    pub fn commandChannelCapacity(self: *GossipApi) usize {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.command_channel_capacity;
    }

    pub fn registerPeer(self: *GossipApi, peer: NodeId, addr: transport.NodeAddr) Error!void {
        self.core.lockState();
        defer self.core.unlockState();
        try self.core.node.registerPeer(peer, addr);
    }

    pub fn addConnection(self: *GossipApi, conn: transport.Connection) Error!void {
        try self.core.addConnection(conn);
    }

    /// Join without waiting for a neighbor (subscribe_with_opts semantics).
    /// Multiple local subscribers to the same topic share protocol state and receive fanout.
    pub fn subscribeWithOptions(self: *GossipApi, topic: TopicId, opts: JoinOptions) Error!GossipTopic {
        return self.core.subscribeWithOptions(topic, opts);
    }

    pub fn subscribe(self: *GossipApi, topic: TopicId, bootstrap: []const NodeId) Error!GossipTopic {
        return self.core.subscribeWithOptions(topic, .{ .bootstrap = bootstrap });
    }

    pub fn subscribeAndJoin(self: *GossipApi, topic: TopicId, bootstrap: []const NodeId) Error!GossipTopic {
        return self.core.subscribeWithOptions(topic, .{ .bootstrap = bootstrap, .wait_for_join = true });
    }

    /// Cooperative pump entry: serializes with the pump owner through the
    /// state mutex (never a second concurrent pump). Safe to call at any time
    /// for explicitly pump-driven callers/tests.
    pub fn pump(self: *GossipApi) Error!void {
        self.core.lockState();
        defer self.core.unlockState();
        self.core.notePumpThreadLocked();
        _ = try self.core.pumpLocked();
    }

    pub fn shutdown(self: *GossipApi) Error!void {
        try self.core.shutdownCore();
    }

    pub fn metricsSnapshot(self: *GossipApi) Metrics {
        self.core.lockState();
        defer self.core.unlockState();
        return self.core.metrics;
    }

    /// Local control-plane ops (Zig stand-in for iroh-gossip RPC/noq surface).
    pub fn control(self: *GossipApi, op: ControlOp) Error!ControlResult {
        // A control JOIN names its bootstrap peers for dials in join; the
        // owner runs them in tasks, never under the actor lock.
        return self.core.control(op);
    }

    /// ProtocolHandler that registers accepted Router connections with this
    /// actor. The accept returns `.retained` immediately: the single pump
    /// owner drives the connection; the Router must not close it on return.
    pub fn protocolHandler(self: *GossipApi) protocol.ProtocolHandler {
        self.core.lockState();
        self.core.ensurePumpOwnerLocked() catch |err| self.core.failCoreLocked(err);
        self.core.unlockState();
        return .{
            .context = @ptrCast(self.core),
            .vtable = &Core.handler_vtable,
        };
    }

    /// Exponential idle backoff for the pump owner loop: 1 ms initially
    /// (matching the old flat sleep), doubling to a 32 ms cap.
    fn idleBackoffMs(idle_streak: u32) u64 {
        if (idle_streak == 0) return 1;
        const shift: u6 = @intCast(@min(idle_streak - 1, 5));
        return @as(u64, 1) << shift;
    }

    /// External control-plane listener (see `ControlPosture` for the
    /// loopback-only default and authenticated non-loopback opt-in).
    pub fn serveControlOnce(self: *GossipApi, listener: *std.Io.net.Server) !void {
        return self.core.serveControlOnce(listener);
    }
};

pub const GossipTopic = struct {
    core: *Core,
    topic: TopicId,
    sub_id: u64,
    sender_open: bool = true,
    receiver_open: bool = true,

    pub fn sender(self: *GossipTopic) GossipSender {
        return .{ .topic = self };
    }

    pub fn receiver(self: *GossipTopic) GossipReceiver {
        return .{ .topic = self };
    }

    /// Wait until ≥1 neighbor is connected and consume the first NeighborUp from the stream.
    pub fn joined(self: *GossipTopic) Error!void {
        try self.core.joinedTopicHandle(self);
    }

    /// Whether this topic currently has ≥1 direct neighbor.
    pub fn isJoined(self: *const GossipTopic) bool {
        return self.core.isJoinedTopicHandle(self);
    }

    /// Snapshot of current direct neighbors (caller frees).
    pub fn neighbors(self: *const GossipTopic, allocator: std.mem.Allocator) Error![]NodeId {
        return self.core.neighborsTopicHandle(self, allocator);
    }

    /// After subscribe, join additional bootstrap peers.
    pub fn joinPeers(self: *GossipTopic, peers: []const NodeId) Error!void {
        try self.core.joinPeersTopicHandle(self, peers);
    }

    /// Drop the sender half without closing the topic if a receiver remains.
    pub fn dropSender(self: *GossipTopic) Error!void {
        try self.core.dropSenderHandle(self);
    }

    /// Drop the receiver half without closing the topic if a sender remains.
    pub fn dropReceiver(self: *GossipTopic) Error!void {
        try self.core.dropReceiverHandle(self);
    }

    pub fn close(self: *GossipTopic) Error!void {
        try self.core.closeTopicHandle(self);
    }
};

pub const GossipSender = struct {
    topic: *GossipTopic,

    pub fn broadcast(self: GossipSender, content: []const u8) Error!void {
        try self.topic.core.broadcastHandle(self.topic, content, .swarm);
    }

    pub fn broadcastNeighbors(self: GossipSender, content: []const u8) Error!void {
        try self.topic.core.broadcastHandle(self.topic, content, .neighbors);
    }

    pub fn drop(self: GossipSender) Error!void {
        try self.topic.dropSender();
    }
};

pub const GossipReceiver = struct {
    topic: *GossipTopic,

    pub fn next(self: GossipReceiver) Error!?Event {
        return self.topic.core.popHandleEvent(self.topic);
    }

    pub fn drop(self: GossipReceiver) Error!void {
        try self.topic.dropReceiver();
    }
};

pub const ControlOp = union(enum) {
    join: struct { topic: TopicId, bootstrap: []const NodeId },
    leave: TopicId,
    broadcast: struct { topic: TopicId, content: []const u8 },
    broadcast_neighbors: struct { topic: TopicId, content: []const u8 },
    status,
    list_topics,
};

pub const ControlStatus = struct {
    local_id: NodeId,
    joined_topics: []TopicId,
    max_message_size: usize,
    stopped: bool,
    alpn: [:0]const u8 = GOSSIP_ALPN,
    membership_active: usize = 5,
    membership_passive: usize = 30,
    command_channel_capacity: usize = 128,

    pub fn deinit(self: ControlStatus, allocator: std.mem.Allocator) void {
        allocator.free(self.joined_topics);
    }
};

pub const ControlResult = union(enum) {
    ok,
    status: ControlStatus,
    topics: []TopicId,

    pub fn deinit(self: ControlResult, allocator: std.mem.Allocator) void {
        switch (self) {
            .status => |s| s.deinit(allocator),
            .topics => |t| allocator.free(t),
            .ok => {},
        }
    }
};

test "JoinOptions withBootstrap defaults" {
    const peers = [_]NodeId{key.SecretKey.fromBytes(.{0x11} ** 32).public()};
    const opts = JoinOptions.withBootstrap(&peers);
    try std.testing.expectEqual(@as(usize, 1), opts.bootstrap.len);
    try std.testing.expectEqual(@as(usize, 64), opts.subscription_capacity);
    try std.testing.expect(!opts.wait_for_join);
}

test "Builder configures max message size, alpn, membership, broadcast, command capacity" {
    const secret = key.SecretKey.fromBytes(.{0x61} ** 32);
    const custom_alpn: [:0]const u8 = "/iroh-gossip/test";
    var api = try GossipApi.builder(std.testing.allocator, std.testing.io, secret)
        .maxMessageSize(types.DEFAULT_MAX_MESSAGE_SIZE)
        .withAlpn(custom_alpn)
        .membershipConfig(.{ .active_view_capacity = 3, .passive_view_capacity = 9 })
        .broadcastConfig(.{ .optimization_threshold = .{ .value = 4 } })
        .commandChannelCapacity(7)
        .build();
    defer api.deinit();
    try std.testing.expectEqual(types.DEFAULT_MAX_MESSAGE_SIZE, api.maxMessageSize());
    try std.testing.expectEqualStrings(custom_alpn, api.alpn());
    try std.testing.expectEqual(@as(usize, 3), api.membershipConfig().active_view_capacity);
    try std.testing.expectEqual(@as(usize, 9), api.membershipConfig().passive_view_capacity);
    try std.testing.expectEqual(@as(u16, 4), api.broadcastConfig().optimization_threshold.value);
    try std.testing.expectEqual(@as(usize, 7), api.commandChannelCapacity());
}

test "hyparview default view capacities are active=5 passive=30" {
    const cfg = MembershipConfig{};
    try std.testing.expectEqual(@as(usize, 5), cfg.active_view_capacity);
    try std.testing.expectEqual(@as(usize, 30), cfg.passive_view_capacity);
}

test "ioless protocol state machine is constructible without IO" {
    const alloc = std.testing.allocator;
    const rng = std.Random.DefaultPrng.init(0);
    const me: u32 = 1;
    const me_data: types.PeerData = "";
    var st = state_mod.State(u32, std.Random.DefaultPrng).init(me, me_data, .{}, rng);
    defer st.deinit(alloc);
    const out = try st.handle(alloc, .{ .command = .{ .topic = .{0} ** 32, .command = .{ .join = &.{} } } }, 0);
    defer alloc.free(out);
    try std.testing.expect(st.state(.{0} ** 32) != null);
}

test "Subscriber queue preserves FIFO order and lagged semantics with head-index pops" {
    // Regression lane-05 H1: pops advance a head index instead of orderedRemove(0).
    // Order, capacity, and the single-Lagged-marker behavior must be unchanged.
    const alloc = std.testing.allocator;
    const test_peer = key.SecretKey.fromBytes([_]u8{9} ** 32).public();
    var sub: Subscriber = .{ .id = 1, .capacity = 3 };
    defer sub.deinit(alloc);

    // Pushes take ownership; give each event its own dupe.
    _ = try sub.push(alloc, .{ .received = .{ .content = try alloc.dupe(u8, "a"), .delivered_from = test_peer, .scope = .{ .swarm = .{ .value = 1 } } } });
    _ = try sub.push(alloc, .{ .received = .{ .content = try alloc.dupe(u8, "b"), .delivered_from = test_peer, .scope = .{ .swarm = .{ .value = 1 } } } });
    _ = try sub.push(alloc, .{ .received = .{ .content = try alloc.dupe(u8, "c"), .delivered_from = test_peer, .scope = .{ .swarm = .{ .value = 1 } } } });
    try std.testing.expectEqual(@as(usize, 3), sub.pendingCount());

    // Fourth push exceeds capacity: oldest ("a") dropped, single lagged marker.
    const lagged = try sub.push(alloc, .{ .received = .{ .content = try alloc.dupe(u8, "d"), .delivered_from = test_peer, .scope = .{ .swarm = .{ .value = 1 } } } });
    try std.testing.expect(lagged);
    try std.testing.expectEqual(@as(usize, 3), sub.pendingCount());
    // Fifth push: last event is already .lagged — no second marker.
    const lagged2 = try sub.push(alloc, .{ .received = .{ .content = try alloc.dupe(u8, "e"), .delivered_from = test_peer, .scope = .{ .swarm = .{ .value = 1 } } } });
    try std.testing.expect(lagged2);
    try std.testing.expectEqual(@as(usize, 3), sub.pendingCount());

    // FIFO order across the head-index pops: b, c, lagged.
    const first = sub.events.items[sub.head];
    try std.testing.expectEqualStrings("b", first.received.content);
    const second = sub.events.items[sub.head + 1];
    try std.testing.expectEqualStrings("c", second.received.content);
    const third = sub.events.items[sub.head + 2];
    try std.testing.expect(third == .lagged);
}

test "idleBackoffMs starts at 1 ms and caps at 32 ms" {
    try std.testing.expectEqual(@as(u64, 1), GossipApi.idleBackoffMs(0));
    try std.testing.expectEqual(@as(u64, 1), GossipApi.idleBackoffMs(1));
    try std.testing.expectEqual(@as(u64, 2), GossipApi.idleBackoffMs(2));
    try std.testing.expectEqual(@as(u64, 4), GossipApi.idleBackoffMs(3));
    try std.testing.expectEqual(@as(u64, 32), GossipApi.idleBackoffMs(6));
    try std.testing.expectEqual(@as(u64, 32), GossipApi.idleBackoffMs(1000));
}

const testing = std.testing;

const AuditControlCtx = struct {
    api: *GossipApi,
    listener: *std.Io.net.Server,
    done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
    err: ?anyerror = null,

    fn run(c: *@This()) void {
        c.api.serveControlOnce(c.listener) catch |e| {
            c.err = e;
        };
        c.done.store(true, .release);
    }
};

const AuditControlOutcome = struct { err: ?anyerror, reply_len: usize };

fn auditRunControl(
    api: *GossipApi,
    listener: *std.Io.net.Server,
    io: std.Io,
    addr: std.Io.net.IpAddress,
    line: []const u8,
    out_buf: []u8,
) !AuditControlOutcome {
    var ctx = AuditControlCtx{ .api = api, .listener = listener };
    const thr = try std.Thread.spawn(.{}, AuditControlCtx.run, .{&ctx});
    const stream = addr.connect(io, .{ .mode = .stream }) catch |e| {
        thr.join();
        return e;
    };
    defer stream.close(io);
    var wbuf: [512]u8 = undefined;
    var writer = stream.writer(io, &wbuf);
    writer.interface.writeAll(line) catch {};
    writer.interface.flush() catch {};
    var rbuf: [256]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    var reply_len: usize = 0;
    if (reader.interface.takeDelimiter('\n') catch null) |resp| {
        reply_len = @min(resp.len, out_buf.len);
        @memcpy(out_buf[0..reply_len], resp[0..reply_len]);
    }
    thr.join();
    return .{ .err = ctx.err, .reply_len = reply_len };
}

fn auditTopicListed(api: *GossipApi, topic: TopicId) !bool {
    const res = try api.control(.list_topics);
    defer res.deinit(api.allocator);
    switch (res) {
        .topics => |topics| {
            for (topics) |tid| {
                if (std.mem.eql(u8, &tid, &topic)) return true;
            }
            return false;
        },
        else => return false,
    }
}

test "audit: gossip control listener is loopback-only by default and requires auth off-loopback" {
    const alloc = testing.allocator;
    const io = std.testing.io;
    var api = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xB5} ** 32)).build();
    defer api.deinit();
    const topic: TopicId = .{0xC9} ** 32;
    var t = try api.subscribe(topic, &.{});
    defer t.close() catch {};

    // Default listener helper binds loopback.
    {
        var listener = try GossipApi.listenControlLoopback(io);
        defer listener.deinit(io);
        const addr = listener.socket.address;
        const is_loopback = switch (addr) {
            .ip4 => |a| a.bytes[0] == 127,
            else => false,
        };
        try testing.expect(is_loopback);
        // Loopback, no token: the local operator's STATUS works unauthenticated.
        var out_buf: [256]u8 = undefined;
        const sock_addr = try std.Io.net.IpAddress.parse("127.0.0.1", addr.getPort());
        const res = try auditRunControl(&api, &listener, io, sock_addr, "STATUS\n", &out_buf);
        try testing.expect(res.err == null);
        try testing.expect(std.mem.startsWith(u8, out_buf[0..res.reply_len], "OK max="));
    }

    // Wildcard listener: refused BEFORE accept under the default posture.
    {
        const wildcard_addr: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
        var wild = try wildcard_addr.listen(io, .{ .reuse_address = true });
        defer wild.deinit(io);
        var ctx = AuditControlCtx{ .api = &api, .listener = &wild };
        const thr = try std.Thread.spawn(.{}, AuditControlCtx.run, .{&ctx});
        var waited: usize = 0;
        while (!ctx.done.load(.acquire) and waited < 2_000) : (waited += 5) {
            std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
        }
        const refused_early = ctx.done.load(.acquire);
        const early_err = ctx.err;
        if (!refused_early) {
            // Regression path (a wildcard accept): unblock the accept with an
            // unauthenticated LEAVE so the thread can finish and join; the
            // assertions below then fail on that regression.
            const sock_addr = try std.Io.net.IpAddress.parse("127.0.0.1", wild.socket.address.getPort());
            const stream = sock_addr.connect(io, .{ .mode = .stream }) catch null;
            if (stream) |st| {
                defer st.close(io);
                var wbuf: [512]u8 = undefined;
                var writer = st.writer(io, &wbuf);
                var lbuf: [128]u8 = undefined;
                const line = try std.fmt.bufPrint(&lbuf, "LEAVE {s}\n", .{std.fmt.bytesToHex(topic, .lower)});
                writer.interface.writeAll(line) catch {};
                writer.interface.flush() catch {};
                var rbuf: [128]u8 = undefined;
                var reader = st.reader(io, &rbuf);
                _ = reader.interface.takeDelimiter('\n') catch null;
            }
        }
        thr.join();
        try testing.expect(refused_early);
        try testing.expectEqual(@as(?anyerror, error.ControlRejected), early_err);
        // The refused listener never mutated state.
        try testing.expect(try auditTopicListed(&api, topic));
    }

    // Opt-in non-loopback mode with a token, bound to a WILDCARD listener (the
    // real off-loopback path): unauthenticated and wrong-token LEAVE/BROADCAST
    // fail before mutating; the right token is accepted.
    {
        var secured = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xB6} ** 32))
            .controlToken("s3cret")
            .controlAllowNonLoopback(true)
            .build();
        defer secured.deinit();
        const topic2: TopicId = .{0xCA} ** 32;
        var t2 = try secured.subscribe(topic2, &.{});
        defer t2.close() catch {};
        const wildcard_addr: std.Io.net.IpAddress = .{ .ip4 = .unspecified(0) };
        var listener = try wildcard_addr.listen(io, .{ .reuse_address = true });
        defer listener.deinit(io);
        // The secured test really binds a non-loopback listener.
        try testing.expect(!addressIsLoopback(listener.socket.address));
        const sock_addr = try std.Io.net.IpAddress.parse("127.0.0.1", listener.socket.address.getPort());
        var out_buf: [256]u8 = undefined;
        var line_buf: [512]u8 = undefined;
        const topic_hex = std.fmt.bytesToHex(topic2, .lower);

        const unauth = try std.fmt.bufPrint(&line_buf, "LEAVE {s}\n", .{topic_hex});
        const r1 = try auditRunControl(&secured, &listener, io, sock_addr, unauth, &out_buf);
        try testing.expect(r1.err != null);
        try testing.expect(try auditTopicListed(&secured, topic2));

        const broadcasts_before = secured.metricsSnapshot().broadcasts;
        const unauth_bc = try std.fmt.bufPrint(&line_buf, "BROADCAST {s} hello\n", .{topic_hex});
        const r1b = try auditRunControl(&secured, &listener, io, sock_addr, unauth_bc, &out_buf);
        try testing.expect(r1b.err != null);
        try testing.expectEqual(broadcasts_before, secured.metricsSnapshot().broadcasts);

        const wrong = try std.fmt.bufPrint(&line_buf, "AUTH wrong LEAVE {s}\n", .{topic_hex});
        const r2 = try auditRunControl(&secured, &listener, io, sock_addr, wrong, &out_buf);
        try testing.expect(r2.err != null);
        try testing.expect(try auditTopicListed(&secured, topic2));

        const wrong_bc = try std.fmt.bufPrint(&line_buf, "AUTH wrong BROADCAST {s} hello\n", .{topic_hex});
        const r2b = try auditRunControl(&secured, &listener, io, sock_addr, wrong_bc, &out_buf);
        try testing.expect(r2b.err != null);
        try testing.expectEqual(broadcasts_before, secured.metricsSnapshot().broadcasts);

        const right_bc = try std.fmt.bufPrint(&line_buf, "AUTH s3cret BROADCAST {s} hello\n", .{topic_hex});
        const r3b = try auditRunControl(&secured, &listener, io, sock_addr, right_bc, &out_buf);
        try testing.expect(r3b.err == null);
        try testing.expectEqualStrings("OK", out_buf[0..r3b.reply_len]);
        try testing.expectEqual(broadcasts_before + 1, secured.metricsSnapshot().broadcasts);

        const right = try std.fmt.bufPrint(&line_buf, "AUTH s3cret LEAVE {s}\n", .{topic_hex});
        const r3 = try auditRunControl(&secured, &listener, io, sock_addr, right, &out_buf);
        try testing.expect(r3.err == null);
        try testing.expectEqualStrings("OK", out_buf[0..r3.reply_len]);
        try testing.expect(!(try auditTopicListed(&secured, topic2)));
    }
}

fn auditThreadCount(allocator: std.mem.Allocator) !usize {
    _ = allocator;
    const io = std.testing.io;
    const file = try std.Io.Dir.cwd().openFile(io, "/proc/self/status", .{});
    defer file.close(io);
    var rbuf: [2048]u8 = undefined;
    var fr = file.reader(io, &rbuf);
    var content: [8192]u8 = undefined;
    var total: usize = 0;
    while (total < content.len) {
        const n = fr.interface.readSliceShort(content[total..]) catch break;
        if (n == 0) break;
        total += n;
    }
    var it = std.mem.tokenizeScalar(u8, content[0..total], '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "Threads:")) {
            const rest = std.mem.trim(u8, line["Threads:".len..], " \t\r");
            return std.fmt.parseInt(usize, rest, 10) catch error.BadThreadCount;
        }
    }
    return error.NoThreadsLine;
}

test "audit: gossip pump owner drives progress without explicit pumps" {
    const alloc = testing.allocator;
    const io = std.testing.io;
    var server = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xD5} ** 32)).build();
    defer server.deinit();
    var client = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xD6} ** 32)).build();
    defer client.deinit();

    const topic: TopicId = .{0xD7} ** 32;
    var st = try server.subscribe(topic, &.{});
    defer st.close() catch {};
    try client.registerPeer(server.localId(), .{ .id = server.localId(), .addrs = &.{.{ .ip = server.localAddress() }} });
    var ct = try client.subscribe(topic, &.{server.localId()});
    defer ct.close() catch {};
    var rx = ct.receiver();

    // NO explicit pump() calls anywhere: the per-GossipApi pump owner threads
    // drive the handshake, the JOIN exchange and the broadcast.
    const deadline_ns = std.Io.Clock.now(.awake, io).nanoseconds + 15 * std.time.ns_per_s;
    var got_up = false;
    var got_msg = false;
    var sent = false;
    while (std.Io.Clock.now(.awake, io).nanoseconds < deadline_ns and !got_msg) {
        if (try rx.next()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_up => got_up = true,
                .received => |r| {
                    if (std.mem.eql(u8, r.content, "pump-owner-msg")) got_msg = true;
                },
                else => {},
            }
        }
        if (got_up and !sent) {
            try st.sender().broadcast("pump-owner-msg");
            sent = true;
        }
        std.Io.sleep(io, .fromMilliseconds(2), .awake) catch {};
    }
    try testing.expect(got_up);
    try testing.expect(got_msg);

    // One owner, not N competing owners: the pump work came from the single
    // dedicated thread (owner thread id set; only that thread pumped).
    try testing.expect(server.core.pump_owner_tid.load(.acquire) != 0);
    try testing.expect(client.core.pump_owner_tid.load(.acquire) != 0);
    try testing.expect(server.core.pump_calls_owner.load(.acquire) > 0);
    try testing.expect(server.core.pump_calls_other.load(.acquire) == 0);
    try testing.expect(client.core.pump_calls_owner.load(.acquire) > 0);
    try testing.expect(client.core.pump_calls_other.load(.acquire) == 0);
}

test "audit: gossip held-open and churn thread counts stay at baseline plus one owner" {
    const alloc = testing.allocator;
    const io = std.testing.io;
    const factory = transport.factory;

    var gossip = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xE5} ** 32)).build();
    defer gossip.deinit();
    const server_secret = key.SecretKey.fromBytes(.{0xE6} ** 32);
    const server_ep = try factory.createForProduct(alloc, io, server_secret, GOSSIP_ALPN, .{ .accept_unknown_peer = true });
    const server_addr = server_ep.localAddress();
    var builder = protocol.Router.builder(server_ep, alloc);
    defer builder.deinit();
    _ = try builder.accept(GOSSIP_ALPN, gossip.protocolHandler());
    const router = try builder.spawn(alloc);
    var router_live = true;
    errdefer if (router_live) router.shutdown();

    // Distinct client endpoints per connection: the gossip Node keeps ONE
    // connection per peer id, so simultaneous connections from one node id
    // would be deduplicated (and the new dial closed) by design.
    const N = 16;
    var hold_eps: [N]transport.factory.AnyEndpoint = undefined;
    var hold_eps_init: usize = 0;
    defer for (hold_eps[0..hold_eps_init]) |*e| e.deinit();
    for (0..N) |i| {
        var sb: [32]u8 = .{0x21} ** 32;
        sb[1] = @intCast(i + 1);
        hold_eps[i] = try factory.createForProduct(alloc, io, key.SecretKey.fromBytes(sb), GOSSIP_ALPN, .{ .accept_unknown_peer = true });
        hold_eps_init += 1;
    }

    // Baseline AFTER endpoint/router/pump-owner threads exist, BEFORE accepts.
    const baseline = try auditThreadCount(alloc);

    // Hold N=16 router-accepted gossip connections open: the returning
    // handlerAccept retains them; the Router must not close them.
    var held: [N]transport.Connection = undefined;
    var opened: usize = 0;
    errdefer for (held[0..opened]) |c| c.close();
    for (&held, 0..) |*slot, i| {
        slot.* = try hold_eps[i].transport().connect(.{
            .id = server_secret.public(),
            .addrs = &.{.{ .ip = server_addr }},
        });
        opened += 1;
    }
    // Wait until the Router accepted and handed off all N connections: the
    // returning handlerAccept threads finish, so the Router reaps N handlers.
    // (Base's per-accept pump loop never returns, so reaped stays 0 and the
    // held handler threads stay alive.)
    var waited_ms: usize = 0;
    while (router.reaped_handlers.load(.acquire) < N and waited_ms < 10_000) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
    }
    try testing.expect(router.reaped_handlers.load(.acquire) >= N);
    // All N retained connections are registered and OPEN in the gossip node
    // (the Router did not close a .retained connection on return).
    gossip.core.lockState();
    const registered_after_hold = gossip.core.node.connections.count();
    var live_checks: usize = 0;
    {
        var it = gossip.core.node.connections.valueIterator();
        while (it.next()) |pc| {
            if (!gossip.core.node.endpoint.connectionIsClosed(pc.connection)) live_checks += 1;
        }
    }
    gossip.core.unlockState();
    try testing.expect(registered_after_hold >= N);
    try testing.expect(live_checks >= N);

    // Churn 64 sequential connections, each from its own short-lived client
    // endpoint (connect + close + endpoint deinit).
    var churned: usize = 0;
    while (churned < 64) : (churned += 1) {
        var sb: [32]u8 = .{0x41} ** 32;
        sb[1] = @intCast(churned);
        var ep = try factory.createForProduct(alloc, io, key.SecretKey.fromBytes(sb), GOSSIP_ALPN, .{ .accept_unknown_peer = true });
        const c = ep.transport().connect(.{
            .id = server_secret.public(),
            .addrs = &.{.{ .ip = server_addr }},
        }) catch |err| return err;
        c.close();
        ep.deinit();
    }
    // Let the Router reap finished handler threads and the pump owner tick.
    std.Io.sleep(io, .fromMilliseconds(250), .awake) catch {};

    const held_count = try auditThreadCount(alloc);
    // Fixed: at most one pump-owner thread on top of baseline (handler threads
    // returned and were reaped). Base kept one handler thread per held
    // connection (+N) and per churned connection alive in its pump loop.
    try testing.expect(held_count <= baseline + 1);

    // The owner is actively pumping after the churn.
    const pumps_before = gossip.core.pump_calls_owner.load(.acquire);
    std.Io.sleep(io, .fromMilliseconds(50), .awake) catch {};
    try testing.expect(gossip.core.pump_calls_owner.load(.acquire) > pumps_before);
    try testing.expect(gossip.core.pump_calls_other.load(.acquire) == 0);

    for (held[0..opened]) |c| c.close();
    router.shutdown();
    router_live = false;
    const after_shutdown = try auditThreadCount(alloc);
    try testing.expect(after_shutdown <= baseline);
}

/// Test-only compile-compat helper (L8 FR1): sets a struct field by name when
/// the type declares it. On the pre-fix tree the field is absent, the branch is
/// not analyzed, and the same assertions run against the unfixed behavior.
fn auditSetFieldIfPresent(comptime T: type, ptr: *T, comptime name: []const u8, value: anytype) bool {
    var set = false;
    inline for (comptime std.meta.fields(T)) |f| {
        if (comptime std.mem.eql(u8, f.name, name)) {
            @field(ptr.*, name) = value;
            set = true;
        }
    }
    return set;
}

fn auditDrainReplyLine(io: std.Io, stream: std.Io.net.Stream) void {
    var rbuf: [256]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    _ = reader.interface.takeDelimiter('\n') catch null;
}

test "audit: gossip control plane bounds accept and read time" {
    const alloc = testing.allocator;
    const io = testing.io;
    var b = GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xF1} ** 32));
    _ = auditSetFieldIfPresent(GossipApi.Builder, &b, "control_deadline_ms", @as(u64, 300));
    var api = try b.build();
    defer api.deinit();

    const ServeWorker = struct {
        api: *GossipApi,
        listener: *std.Io.net.Server,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(w: *@This()) void {
            w.api.serveControlOnce(w.listener) catch |e| {
                w.err = e;
            };
            w.done.store(true, .release);
        }
    };

    // ---- accept deadline: no client ever connects.
    {
        var listener = try GossipApi.listenControlLoopback(io);
        defer listener.deinit(io);
        const addr = listener.socket.address;
        var w = ServeWorker{ .api = &api, .listener = &listener };
        const thr = try std.Thread.spawn(.{}, ServeWorker.run, .{&w});
        var waited_ms: usize = 0;
        while (!w.done.load(.acquire) and waited_ms < 1_500) : (waited_ms += 5) {
            io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
        }
        const accept_bounded = w.done.load(.acquire);
        const accept_err = w.err;
        if (!accept_bounded) {
            // Base path: unblock the blocking accept + read for clean teardown.
            const sock_addr = std.Io.net.IpAddress.parse("127.0.0.1", addr.getPort()) catch unreachable;
            if (sock_addr.connect(io, .{ .mode = .stream })) |stream| {
                defer stream.close(io);
                var wbuf: [64]u8 = undefined;
                var writer = stream.writer(io, &wbuf);
                writer.interface.writeAll("STATUS\n") catch {};
                writer.interface.flush() catch {};
                auditDrainReplyLine(io, stream);
            } else |_| {}
        }
        thr.join();
        try testing.expect(accept_bounded);
        try testing.expectEqual(@as(?anyerror, error.Timeout), accept_err);
    }

    // ---- read deadline: a connected client never completes its line.
    {
        var listener = try GossipApi.listenControlLoopback(io);
        defer listener.deinit(io);
        const addr = listener.socket.address;
        var w = ServeWorker{ .api = &api, .listener = &listener };
        const thr = try std.Thread.spawn(.{}, ServeWorker.run, .{&w});
        const sock_addr = try std.Io.net.IpAddress.parse("127.0.0.1", addr.getPort());
        const stream = try sock_addr.connect(io, .{ .mode = .stream });
        defer stream.close(io);
        var wbuf: [64]u8 = undefined;
        var writer = stream.writer(io, &wbuf);
        writer.interface.writeAll("STATUS") catch {};
        writer.interface.flush() catch {};
        var waited_ms: usize = 0;
        while (!w.done.load(.acquire) and waited_ms < 1_500) : (waited_ms += 5) {
            io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
        }
        const read_bounded = w.done.load(.acquire);
        const read_err = w.err;
        if (!read_bounded) {
            // Base path: complete the line so the blocked read returns.
            writer.interface.writeAll("\n") catch {};
            writer.interface.flush() catch {};
        }
        thr.join();
        try testing.expect(read_bounded);
        try testing.expectEqual(@as(?anyerror, error.Timeout), read_err);
    }
}

test "audit: gossip control token rejects empty and over-long secrets at build" {
    const alloc = testing.allocator;
    const io = testing.io;
    // An empty token is not a credential.
    try testing.expectError(
        error.InvalidConfiguration,
        GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xF2} ** 32)).controlToken("").build(),
    );
    // Over-long (>64) tokens are refused at build time (the compare is fail-closed).
    const long68: [68]u8 = [_]u8{'k'} ** 68;
    try testing.expectError(
        error.InvalidConfiguration,
        GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xF3} ** 32)).controlToken(&long68).build(),
    );
    // Boundary: a 64-byte token and the null (unconfigured) posture build.
    const max64: [64]u8 = [_]u8{'q'} ** 64;
    var ok = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xF4} ** 32)).controlToken(&max64).build();
    ok.deinit();
    var none = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xF5} ** 32)).build();
    none.deinit();
}

test "audit: gossip join wait is owner-signalled without caller pumping" {
    const alloc = testing.allocator;
    const io = testing.io;
    var server = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xDD} ** 32)).build();
    defer server.deinit();
    var client = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xDE} ** 32)).build();
    defer client.deinit();
    const topic: TopicId = .{0xDF} ** 32;
    var st = try server.subscribe(topic, &.{});
    defer st.close() catch {};
    try client.registerPeer(server.localId(), .{ .id = server.localId(), .addrs = &.{.{ .ip = server.localAddress() }} });

    // subscribeAndJoin drives the wait path on the CALLER thread: the pump
    // owner, not the caller, must make progress (no second pumper, no
    // busy-spin).
    var ct = try client.subscribeAndJoin(topic, &.{server.localId()});
    defer ct.close() catch {};
    try testing.expect(client.core.pump_calls_owner.load(.acquire) > 0);
    try testing.expectEqual(@as(u32, 0), client.core.pump_calls_other.load(.acquire));
    // joined() consumes the first NeighborUp on both sides, again without the
    // caller thread pumping.
    try st.joined();
    try testing.expectEqual(@as(u32, 0), client.core.pump_calls_other.load(.acquire));
    try testing.expectEqual(@as(u32, 0), server.core.pump_calls_other.load(.acquire));
}

test "audit: gossip subscribe dials bootstrap peers outside the actor lock" {
    const alloc = testing.allocator;
    const io = testing.io;
    var server = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xF6} ** 32)).build();
    defer server.deinit();
    var client = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xF7} ** 32)).build();
    defer client.deinit();
    try client.registerPeer(server.localId(), .{ .id = server.localId(), .addrs = &.{.{ .ip = server.localAddress() }} });
    var gate: quic_net.DialGate = .{};
    client.core.node.test_dial_gate = &gate;

    const topic: TopicId = .{0xF8} ** 32;
    const SubWorker = struct {
        api: *GossipApi,
        topic: TopicId,
        server_id: NodeId,
        err: ?anyerror = null,
        fn run(w: *@This()) void {
            var t = w.api.subscribe(w.topic, &.{w.server_id}) catch |e| {
                w.err = e;
                return;
            };
            t.close() catch {};
        }
    };
    var w = SubWorker{ .api = &client, .topic = topic, .server_id = server.localId() };
    const thr = try std.Thread.spawn(.{}, SubWorker.run, .{&w});
    var joined = false;
    defer {
        gate.release.store(true, .release);
        if (!joined) thr.join();
        client.core.node.test_dial_gate = null;
    }
    var waited_ms: usize = 0;
    while (!gate.reached.load(.acquire) and waited_ms < 1_500) : (waited_ms += 5) {
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try testing.expect(gate.reached.load(.acquire));

    // While the blocking dial is paused, the actor mutex is free: another API
    // call completes without waiting for the dial.
    const Observer = struct {
        api: *GossipApi,
        ok: std.atomic.Value(bool) = .init(false),
        fn run(o: *@This()) void {
            _ = o.api.metricsSnapshot();
            o.ok.store(true, .release);
        }
    };
    var obs = Observer{ .api = &client };
    const obs_thr = try std.Thread.spawn(.{}, Observer.run, .{&obs});
    defer obs_thr.join();
    var obs_ms: usize = 0;
    while (!obs.ok.load(.acquire) and obs_ms < 1_500) : (obs_ms += 5) {
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    const api_call_free = obs.ok.load(.acquire);
    gate.release.store(true, .release);
    thr.join();
    joined = true;
    try testing.expect(api_call_free);
    try testing.expect(w.err == null);
    try testing.expectEqual(@as(u32, 0), client.core.pump_calls_other.load(.acquire));
}

test "audit: gossip pump owner spawn failure surfaces from build" {
    const alloc = testing.allocator;
    const io = testing.io;
    var b = GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xE8} ** 32));
    if (builtin.is_test) b.test_fail_pump_spawn = true;
    try testing.expectError(error.PumpThreadSpawnFailed, b.build());
}

test "audit: gossip persistent pump errors surface as a terminal state" {
    const alloc = testing.allocator;
    const io = testing.io;
    var api = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xE9} ** 32)).build();
    defer api.deinit();
    if (builtin.is_test) api.core.test_pump_fail.store(true, .release);
    var waited_ms: usize = 0;
    while (!api.isStopped() and waited_ms < 2_000) : (waited_ms += 5) {
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    try testing.expect(api.isStopped());
    // L8 FR2 item 5: the stored pump error is readable through a public getter.
    if (comptime @hasDecl(GossipApi, "lastPumpError")) {
        try testing.expectEqual(@as(?Error, error.PumpLimit), api.lastPumpError());
    } else {
        return error.MissingLastPumpErrorAccessor;
    }
}

test "audit: gossip builder exposes inbound stream limits checked at build" {
    const alloc = testing.allocator;
    const io = testing.io;
    const secret = key.SecretKey.fromBytes(.{0xD8} ** 32);
    const has = comptime @hasDecl(quic_net, "inbound_stream_entry_overhead") and
        @hasField(quic_net.Options, "max_inbound_stream_bytes") and
        @hasField(quic_net.Options, "max_rejected_inbound_streams") and
        @hasDecl(GossipApi.Builder, "maxInboundStreamBytes") and
        @hasDecl(GossipApi.Builder, "maxRejectedInboundStreams");
    if (comptime has) {
        const overhead = quic_net.inbound_stream_entry_overhead;
        // A byte budget that cannot hold one minimal entry is refused at build.
        try testing.expectError(error.InvalidConfiguration, GossipApi.builder(alloc, io, secret).maxInboundStreamBytes(overhead).build());
        // A zero rejection-memory bound is refused at build.
        try testing.expectError(error.InvalidConfiguration, GossipApi.builder(alloc, io, secret).maxRejectedInboundStreams(0).build());
        // Valid custom limits are applied to the node. The smallest legal
        // custom budget holds exactly one maximum-size frame (coordinator FR2:
        // below that a legal frame can never complete).
        const min_legal = quic_net.inbound_stream_entry_overhead + 4 + types.DEFAULT_MAX_MESSAGE_SIZE;
        var api = try GossipApi.builder(alloc, io, secret)
            .maxInboundStreamBytes(min_legal)
            .maxRejectedInboundStreams(7)
            .build();
        defer api.deinit();
        try testing.expectEqual(min_legal, api.node().max_inbound_stream_bytes);
        try testing.expectEqual(@as(usize, 7), api.node().max_rejected_inbound_streams);
    } else {
        return error.MissingInboundLimitOptions;
    }
}

test "audit: gossip control BROADCAST verifies the separator byte" {
    const alloc = testing.allocator;
    const io = testing.io;
    var api = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(.{0xD9} ** 32)).build();
    defer api.deinit();
    const topic: TopicId = .{0xDA} ** 32;
    var t = try api.subscribe(topic, &.{});
    defer t.close() catch {};
    var listener = try GossipApi.listenControlLoopback(io);
    defer listener.deinit(io);
    const sock_addr = try std.Io.net.IpAddress.parse("127.0.0.1", listener.socket.address.getPort());
    var out_buf: [256]u8 = undefined;
    var line_buf: [512]u8 = undefined;
    const topic_hex = std.fmt.bytesToHex(topic, .lower);

    // Positive control: a well-formed BROADCAST (space separator) executes.
    const good = try std.fmt.bufPrint(&line_buf, "BROADCAST {s} hello\n", .{topic_hex});
    const rg = try auditRunControl(&api, &listener, io, sock_addr, good, &out_buf);
    try testing.expect(rg.err == null);
    try testing.expectEqualStrings("OK", out_buf[0..rg.reply_len]);
    try testing.expectEqual(@as(u64, 1), api.metricsSnapshot().broadcasts);

    // Non-space byte at offset 64: rejected as InvalidArgument; nothing executes.
    const bad = try std.fmt.bufPrint(&line_buf, "BROADCAST {s}!hello\n", .{topic_hex});
    const rb = try auditRunControl(&api, &listener, io, sock_addr, bad, &out_buf);
    try testing.expectEqual(@as(?anyerror, error.InvalidArgument), rb.err);
    try testing.expectEqual(@as(u64, 1), api.metricsSnapshot().broadcasts);
}

// ---------------------------------------------------------------------------
// Gossip dials and last messages (focused "gossipdial:" tests).
// ---------------------------------------------------------------------------

fn gossipdialNowNs(io: std.Io) i96 {
    return std.Io.Clock.now(.awake, io).nanoseconds;
}

fn gossipdialElapsedMs(io: std.Io, start_ns: i96) u64 {
    const d = std.Io.Clock.now(.awake, io).nanoseconds - start_ns;
    if (d <= 0) return 0;
    return @intCast(@divTrunc(d, std.time.ns_per_ms));
}

const GossipDialPair = struct {
    a: GossipApi,
    b: GossipApi,
    ta: GossipTopic,
    tb: GossipTopic,

    fn deinit(self: *GossipDialPair) void {
        self.ta.close() catch {};
        self.tb.close() catch {};
        self.a.deinit();
        self.b.deinit();
    }
};

fn gossipdialMakePair(alloc: std.mem.Allocator, io: std.Io, secret_a: [32]u8, secret_b: [32]u8, topic: TopicId) !GossipDialPair {
    var a = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(secret_a)).build();
    errdefer a.deinit();
    var b = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(secret_b)).build();
    errdefer b.deinit();
    try a.registerPeer(b.localId(), .{ .id = b.localId(), .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a.localId(), .{ .id = a.localId(), .addrs = &.{.{ .ip = a.localAddress() }} });
    var ta = try a.subscribe(topic, &.{b.localId()});
    errdefer ta.close() catch {};
    var tb = try b.subscribe(topic, &.{a.localId()});
    errdefer tb.close() catch {};
    var a_up = false;
    var b_up = false;
    const start = gossipdialNowNs(io);
    while (!a_up or !b_up) {
        if (gossipdialNowNs(io) - start > 10 * std.time.ns_per_s) return error.HangWatchdog;
        while (try ta.receiver().next()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_up => a_up = true,
                else => {},
            }
        }
        while (try tb.receiver().next()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_up => b_up = true,
                else => {},
            }
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    return .{ .a = a, .b = b, .ta = ta, .tb = tb };
}

const GossipDialOpKind = enum { receive, broadcast, subscribe };

const GossipDialTimedOp = struct {
    kind: GossipDialOpKind,
    pair: *GossipDialPair,
    topic: TopicId = undefined,
    content: []const u8 = "",
    elapsed_ms: AtomicU64 = .init(0),
    done: std.atomic.Value(bool) = .init(false),
    err: ?anyerror = null,

    fn run(w: *@This()) void {
        const io = w.pair.a.core.node.io;
        const start = gossipdialNowNs(io);
        switch (w.kind) {
            .receive => {
                w.pair.tb.sender().broadcast(w.content) catch |e| {
                    w.err = e;
                    w.done.store(true, .release);
                    return;
                };
                while (true) {
                    const maybe = w.pair.ta.receiver().next() catch |e| {
                        w.err = e;
                        break;
                    };
                    if (maybe) |ev| {
                        defer ev.deinit(w.pair.a.allocator);
                        switch (ev) {
                            .received => |r| {
                                if (std.mem.eql(u8, r.content, w.content)) break;
                            },
                            else => {},
                        }
                    }
                    io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
                }
            },
            .broadcast => {
                w.pair.ta.sender().broadcast(w.content) catch |e| {
                    w.err = e;
                    w.done.store(true, .release);
                    return;
                };
                while (true) {
                    const maybe = w.pair.tb.receiver().next() catch |e| {
                        w.err = e;
                        break;
                    };
                    if (maybe) |ev| {
                        defer ev.deinit(w.pair.b.allocator);
                        switch (ev) {
                            .received => |r| {
                                if (std.mem.eql(u8, r.content, w.content)) break;
                            },
                            else => {},
                        }
                    }
                    io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
                }
            },
            .subscribe => {
                var h = w.pair.a.subscribe(w.topic, &.{}) catch |e| {
                    w.err = e;
                    w.done.store(true, .release);
                    return;
                };
                h.close() catch {};
            },
        }
        w.elapsed_ms.store(gossipdialElapsedMs(io, start), .release);
        w.done.store(true, .release);
    }
};

fn gossipdialTrySilentNode(alloc: std.mem.Allocator, io: std.Io, secret: key.SecretKey, addr: std.Io.net.IpAddress) ?quic_net.Node {
    return quic_net.Node.initOptions(alloc, io, secret, GOSSIP_ALPN, .{
        .endpoint = .{ .bind_address = addr },
    }) catch return null;
}

fn gossipdialStartTimedOp(op: *GossipDialTimedOp, io: std.Io, wait_ms: u64) !std.Thread {
    const thr = try std.Thread.spawn(.{}, GossipDialTimedOp.run, .{op});
    const start = gossipdialNowNs(io);
    while (!op.done.load(.acquire) and gossipdialElapsedMs(io, start) < wait_ms) {
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    return thr;
}

const GossipDialSubWorker = struct {
    api: *GossipApi,
    topic: TopicId,
    peers: []const NodeId,
    handle: ?GossipTopic = null,
    err: ?anyerror = null,
    elapsed_ms: AtomicU64 = .init(0),
    done: std.atomic.Value(bool) = .init(false),

    fn run(w: *@This()) void {
        const io = w.api.core.node.io;
        const start = gossipdialNowNs(io);
        w.handle = w.api.subscribe(w.topic, w.peers) catch |e| {
            w.err = e;
            w.done.store(true, .release);
            return;
        };
        w.elapsed_ms.store(gossipdialElapsedMs(io, start), .release);
        w.done.store(true, .release);
    }
};

const GossipDialShutdownWorker = struct {
    api: *GossipApi,
    done: std.atomic.Value(bool) = .init(false),

    fn run(w: *@This()) void {
        w.api.shutdown() catch {};
        w.done.store(true, .release);
    }
};

test "gossipdial: live traffic continues while a dial to a silent address runs" {
    const alloc = testing.allocator;
    const io = testing.io;
    var pair = try gossipdialMakePair(alloc, io, [_]u8{0x31} ** 32, [_]u8{0x32} ** 32, .{0x41} ** 32);
    defer pair.deinit();
    const extra_topic: TopicId = .{0x42} ** 32;

    // A silent peer: a bound UDP socket that never answers.
    const silent_secret = key.SecretKey.fromBytes([_]u8{0x33} ** 32);
    const silent_id = silent_secret.public();
    const bind_addr: std.Io.net.IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 0 } };
    var silent_sock = try bind_addr.bind(io, .{ .mode = .dgram });
    var silent_sock_open = true;
    defer if (silent_sock_open) silent_sock.close(io);
    const silent_ip = silent_sock.address;
    try pair.a.registerPeer(silent_id, .{ .id = silent_id, .addrs = &.{.{ .ip = silent_ip }} });

    // Trigger the dial in a worker: on main the dial runs inline under the
    // actor lock, so this worker would hold the lock.
    const DialWorker = struct {
        topic: *GossipTopic,
        peers: []const NodeId,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = .init(false),
        fn run(w: *@This()) void {
            w.topic.joinPeers(w.peers) catch |e| {
                w.err = e;
            };
            w.done.store(true, .release);
        }
    };
    const silent_peers = [_]NodeId{silent_id};
    var dw = DialWorker{ .topic = &pair.ta, .peers = &silent_peers };
    const dthr = try std.Thread.spawn(.{}, DialWorker.run, .{&dw});
    var dthr_joined = false;
    defer if (!dthr_joined) dthr.join();

    // The dial is running once the silent socket has seen its first datagram.
    var pkt: [2048]u8 = undefined;
    var saw_packet = false;
    const wp = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - wp < 3 * std.time.ns_per_s) {
        _ = silent_sock.receiveTimeout(io, &pkt, .{ .duration = .{ .raw = .fromMilliseconds(10), .clock = .awake } }) catch continue;
        saw_packet = true;
        break;
    }
    try testing.expect(saw_packet);

    // While the dial runs: B->A delivery, A->B broadcast, and subscribe to a
    // second topic must each complete within 500 ms.
    var ops = [_]GossipDialTimedOp{
        .{ .kind = .receive, .pair = &pair, .content = "while-dialing-ping" },
        .{ .kind = .broadcast, .pair = &pair, .content = "while-dialing-pong" },
        .{ .kind = .subscribe, .pair = &pair, .topic = extra_topic },
    };
    var op_ms: [3]u64 = .{ 0, 0, 0 };
    var op_timed_out: [3]bool = .{ false, false, false };
    var swapped = false;
    var silent_node: ?quic_net.Node = null;
    defer if (silent_node) |*n| n.deinit();

    for (&ops, 0..) |*op, idx| {
        const thr = try gossipdialStartTimedOp(op, io, 500);
        if (!op.done.load(.acquire)) {
            op_timed_out[idx] = true;
            if (!swapped) {
                swapped = true;
                // End the silent phase fast: close the dummy socket and bind a
                // real Node with the silent peer's identity on the same port;
                // the dial's retransmission completes the handshake.
                silent_sock.close(io);
                silent_sock_open = false;
                silent_node = gossipdialTrySilentNode(alloc, io, silent_secret, silent_ip);
            }
        }
        thr.join();
        op_ms[idx] = op.elapsed_ms.load(.acquire);
    }
    if (!swapped) {
        silent_sock.close(io);
        silent_sock_open = false;
        silent_node = gossipdialTrySilentNode(alloc, io, silent_secret, silent_ip);
    }

    // Wait for the dial to finish so teardown does not wait on it.
    var dial_finished = false;
    const wd = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - wd < 5 * std.time.ns_per_s) {
        if (pair.a.core.node.connections.contains(silent_id)) {
            dial_finished = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }

    dthr.join();
    dthr_joined = true;
    std.debug.print(
        "gossipdial: test1 receive_ms={d} broadcast_ms={d} subscribe_ms={d} timed_out={any} dial_finished={}\n",
        .{ op_ms[0], op_ms[1], op_ms[2], op_timed_out, dial_finished },
    );
    try testing.expect(dial_finished);
    try testing.expect(dw.err == null);
    for (op_ms, 0..) |ms, idx| {
        try testing.expect(!op_timed_out[idx]);
        try testing.expect(ms < 500);
    }
    try testing.expect(ops[0].err == null and ops[1].err == null and ops[2].err == null);
}

test "gossipdial: failed dial drops the queue and tells the protocol once" {
    const alloc = testing.allocator;
    const io = testing.io;
    var api = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0x34} ** 32)).build();
    defer api.deinit();
    const dead_secret = key.SecretKey.fromBytes([_]u8{0x35} ** 32);
    const dead_id = dead_secret.public();
    // A known peer with no usable address: the transport dial fails at once
    // (NotConnected on both engines), a real failed dial without a 10s wait.
    try api.registerPeer(dead_id, .{ .id = dead_id });
    const topic: TopicId = .{0x43} ** 32;
    var t = try api.subscribe(topic, &.{dead_id});
    defer t.close() catch {};

    // Wait for the failure to be applied (queue gone).
    const start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - start < 500 * std.time.ns_per_ms) {
        if (api.core.node.pending_dial.count() == 0) break;
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    // Base: sendWire swallowed the failed dial and left the queued Join
    // message behind, so this fails before any new-field check.
    try testing.expectEqual(@as(usize, 0), api.core.node.pending_dial.count());
    if (comptime @hasField(quic_net.Node, "pending_dial_total_messages")) {
        try testing.expectEqual(@as(usize, 0), api.core.node.pending_dial_total_messages);
    } else return error.MissingPendingDialTotal;
    if (comptime @hasField(quic_net.Node, "test_peer_disconnected_reports")) {
        io.sleep(std.Io.Duration.fromMilliseconds(30), .awake) catch {};
        try testing.expectEqual(@as(usize, 1), api.core.node.test_peer_disconnected_reports);
        // The next message starts the next dial, which fails and tells the
        // protocol once more (one report per failed attempt).
        try t.joinPeers(&.{dead_id});
        const s2 = gossipdialNowNs(io);
        while (gossipdialNowNs(io) - s2 < 500 * std.time.ns_per_ms) {
            if (api.core.node.pending_dial.count() == 0 and api.core.node.test_peer_disconnected_reports >= 2) break;
            io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
        try testing.expectEqual(@as(usize, 2), api.core.node.test_peer_disconnected_reports);
        try testing.expectEqual(@as(usize, 0), api.core.node.pending_dial.count());
    } else return error.MissingDialFailureCounter;
}

test "gossipdial: queued messages arrive in order once, also with simultaneous dials" {
    const alloc = testing.allocator;
    const io = testing.io;
    // Explicit pump: we control when the dials run and what the protocol saw.
    var a = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0x36} ** 32)).pumpOwner(false).build();
    defer a.deinit();
    var b = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0x37} ** 32)).pumpOwner(false).build();
    defer b.deinit();
    const a_id = a.localId();
    const b_id = b.localId();
    try a.registerPeer(b_id, .{ .id = b_id, .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a_id, .{ .id = a_id, .addrs = &.{.{ .ip = a.localAddress() }} });
    const topic: TopicId = .{0x44} ** 32;
    var ta = try a.subscribe(topic, &.{b_id});
    defer ta.close() catch {};
    var tb = try b.subscribe(topic, &.{a_id});
    defer tb.close() catch {};

    var start = gossipdialNowNs(io);
    while (!(ta.isJoined() and tb.isJoined())) {
        if (gossipdialNowNs(io) - start > 10 * std.time.ns_per_s) return error.HangWatchdog;
        try a.pump();
        try b.pump();
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }

    // --- Phase 1: one side comes back, queued messages in order, once. ---
    if (a.core.node.connections.get(b_id)) |pc| pc.connection.close();
    try ta.sender().broadcast("a1");
    try ta.sender().broadcast("a2");
    try ta.sender().broadcast("a3");
    var seq_b: [8]u8 = undefined;
    var len_b: usize = 0;
    start = gossipdialNowNs(io);
    while (len_b < 3 and gossipdialNowNs(io) - start < 3 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (try tb.receiver().next()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .received => |r| if (r.content.len == 2 and r.content[0] == 'a' and len_b < seq_b.len) {
                    seq_b[len_b] = r.content[1];
                    len_b += 1;
                },
                else => {},
            }
        }
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try testing.expectEqual(@as(usize, 3), len_b);
    try testing.expectEqualSlices(u8, "123", seq_b[0..3]);

    // --- Phase 2: both sides dial at the same time. ---
    // The connection loss in phase 1 made the protocol drop the peer from its
    // view, so the broadcasts below would have nobody to send to. Re-join to
    // get a neighbor again first: the broadcasts then queue messages for a
    // peer whose connection is gone, and both sides dial at the same time.
    while (try ta.receiver().next()) |ev| ev.deinit(alloc);
    while (try tb.receiver().next()) |ev| ev.deinit(alloc);
    try ta.joinPeers(&.{b_id});
    try tb.joinPeers(&.{a_id});
    // Phase 1 closed a's sending connection, so a lost b from its view. The
    // other side may still hold a as a neighbour, so `isJoined` alone can be
    // true at once: wait until a has seen `neighbor_up` again and b is joined.
    start = gossipdialNowNs(io);
    var a_saw_neighbor_up = false;
    while (!(a_saw_neighbor_up and tb.isJoined())) {
        if (gossipdialNowNs(io) - start > 10 * std.time.ns_per_s) return error.HangWatchdog;
        try a.pump();
        try b.pump();
        while (try ta.receiver().next()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_up => a_saw_neighbor_up = true,
                else => {},
            }
        }
        while (try tb.receiver().next()) |ev| ev.deinit(alloc);
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    if (a.core.node.connections.get(b_id)) |pc| pc.connection.close();
    if (b.core.node.connections.get(a_id)) |pc| pc.connection.close();
    // Fresh content: a message id is derived from the content, so phase 1's
    // "a1".."a3" would be deduplicated as already received.
    try ta.sender().broadcast("a4");
    try ta.sender().broadcast("a5");
    try ta.sender().broadcast("a6");
    try tb.sender().broadcast("b4");
    try tb.sender().broadcast("b5");
    try tb.sender().broadcast("b6");
    var seq_a: [8]u8 = undefined;
    var len_a: usize = 0;
    len_b = 0;
    start = gossipdialNowNs(io);
    while ((len_a < 3 or len_b < 3) and gossipdialNowNs(io) - start < 3 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (try ta.receiver().next()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .received => |r| if (r.content.len == 2 and r.content[0] == 'b' and len_a < seq_a.len) {
                    seq_a[len_a] = r.content[1];
                    len_a += 1;
                },
                else => {},
            }
        }
        while (try tb.receiver().next()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .received => |r| if (r.content.len == 2 and r.content[0] == 'a' and len_b < seq_b.len) {
                    seq_b[len_b] = r.content[1];
                    len_b += 1;
                },
                else => {},
            }
        }
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("gossipdial: test3 simultaneous a_received={d} b_received={d}\n", .{ len_a, len_b });
    try testing.expectEqual(@as(usize, 3), len_a);
    try testing.expectEqual(@as(usize, 3), len_b);
    try testing.expectEqualSlices(u8, "456", seq_a[0..3]);
    try testing.expectEqualSlices(u8, "456", seq_b[0..3]);
}

test "gossipdial: dial limit serves a live peer once a place frees" {
    const alloc = testing.allocator;
    const io = testing.io;
    var client = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0x38} ** 32)).build();
    defer client.deinit();
    var server = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0x39} ** 32)).build();
    defer server.deinit();
    const live_id = server.localId();
    try client.registerPeer(live_id, .{ .id = live_id, .addrs = &.{.{ .ip = server.localAddress() }} });

    // As many silent peers as the dial-peer bound allows (256): more than the
    // eight concurrent dial places, and the most one user command can queue.
    // One of them advertises sixteen addresses; it is still one peer and one
    // place. Bound under test: a peer the user names (here a join bootstrap)
    // starts its dial as soon as a place frees, within one handshake timeout
    // (10 s noq / 15 s picoquic) of the naming, however many silent peers are
    // queued; it is not served after the queued silent ones (FIFO would put
    // ~248 of them ahead: ~248/8 * 300 ms below).
    const silent_count = 256;
    var silent_ids: [silent_count]NodeId = undefined;
    for (0..silent_count) |i| {
        var sb: [32]u8 = .{0x50} ** 32;
        sb[1] = @intCast(i);
        const sid = key.SecretKey.fromBytes(sb).public();
        silent_ids[i] = sid;
        if (i == 0) {
            var addrs: [16]transport.TransportAddr = undefined;
            for (&addrs, 0..) |*ad, k| {
                ad.* = .{ .ip = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = @intCast(20000 + k) } } };
            }
            try client.registerPeer(sid, .{ .id = sid, .addrs = &addrs });
        } else {
            try client.registerPeer(sid, .{ .id = sid, .addrs = &.{.{ .ip = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 1 } } }} });
        }
    }

    var gate: quic_net.DialGate = .{};
    gate.skip_peer = live_id;
    client.core.node.test_dial_gate = &gate;
    defer client.core.node.test_dial_gate = null;

    const silent_topic: TopicId = .{0x45} ** 32;
    const live_topic: TopicId = .{0x46} ** 32;
    var sw = GossipDialSubWorker{ .api = &client, .topic = silent_topic, .peers = &silent_ids };
    const sth = try std.Thread.spawn(.{}, GossipDialSubWorker.run, .{&sw});
    var sth_joined = false;
    defer if (!sth_joined) {
        gate.fail.store(true, .release);
        gate.release.store(true, .release);
        sth.join();
    };

    // Wait for the dial places to fill (eight concurrent silent dials).
    var paused: u32 = 0;
    const w0 = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - w0 < 500 * std.time.ns_per_ms) {
        paused = gate.reached_count.load(.acquire);
        if (paused >= 8) break;
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }

    // A live new peer the user names asks for a dial while all places are busy
    // and the silent peers are still queued.
    var lw = GossipDialSubWorker{ .api = &client, .topic = live_topic, .peers = &.{live_id} };
    const lth = try std.Thread.spawn(.{}, GossipDialSubWorker.run, .{&lw});
    var lth_joined = false;
    defer if (!lth_joined) {
        gate.fail.store(true, .release);
        gate.release.store(true, .release);
        lth.join();
    };
    io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    const live_connected_while_full = client.core.node.connections.contains(live_id);

    // Free the places: each released silent dial fails after 300 ms, then the
    // live peer is dialed next (a user-named peer goes before queued silent
    // ones). With FIFO ~248 silent peers would be ahead of it, ~248/8 * 300 ms
    // plus one cycle, well past the 2 s bound below.
    gate.hold_after_release_ms = 300;
    const release_ns = gossipdialNowNs(io);
    gate.fail.store(true, .release);
    gate.release.store(true, .release);
    var live_connected = false;
    const w1 = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - w1 < 2 * std.time.ns_per_s) {
        if (client.core.node.connections.contains(live_id)) {
            live_connected = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    const live_ms = gossipdialElapsedMs(io, release_ns);
    lth.join();
    lth_joined = true;
    sth.join();
    sth_joined = true;

    std.debug.print(
        "gossipdial: test4 silent_peers={d} dial_places_paused={d} live_connected_while_full={} live_dial_after_release_ms={d}\n",
        .{ silent_count, paused, live_connected_while_full, live_ms },
    );
    try testing.expectEqual(@as(u32, 8), paused);
    try testing.expect(!live_connected_while_full);
    try testing.expect(live_connected);
    try testing.expect(live_ms < 2_000);
    try testing.expect(sw.err == null and lw.err == null);
}

fn gossipdialCloseOnce(alloc: std.mem.Allocator, io: std.Io, seed: u8) !u64 {
    var seed_b: [32]u8 = undefined;
    @memset(&seed_b, seed);
    var seed_c: [32]u8 = undefined;
    @memset(&seed_c, seed +% 1);
    var client = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(seed_b)).build();
    defer client.deinit();
    var server = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes(seed_c)).build();
    defer server.deinit();
    const srv_id = server.localId();
    try client.registerPeer(srv_id, .{ .id = srv_id, .addrs = &.{.{ .ip = server.localAddress() }} });
    var gate: quic_net.DialGate = .{};
    client.core.node.test_dial_gate = &gate;
    defer client.core.node.test_dial_gate = null;
    defer gate.release.store(true, .release);

    const topic: TopicId = .{0x47} ** 32;
    var sw = GossipDialSubWorker{ .api = &client, .topic = topic, .peers = &.{srv_id} };
    const sth = try std.Thread.spawn(.{}, GossipDialSubWorker.run, .{&sw});
    var sth_joined = false;
    defer if (!sth_joined) {
        gate.release.store(true, .release);
        sth.join();
    };

    var reached = false;
    const w0 = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - w0 < 2 * std.time.ns_per_s) {
        if (gate.reached.load(.acquire)) {
            reached = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try testing.expect(reached);

    var cw = GossipDialShutdownWorker{ .api = &client };
    const cth = try std.Thread.spawn(.{}, GossipDialShutdownWorker.run, .{&cw});
    var cth_joined = false;
    defer if (!cth_joined) {
        gate.release.store(true, .release);
        cth.join();
    };
    io.sleep(std.Io.Duration.fromMilliseconds(20), .awake) catch {};
    const closed_early = cw.done.load(.acquire);
    const rel_ns = gossipdialNowNs(io);
    gate.release.store(true, .release);
    cth.join();
    cth_joined = true;
    const close_ms = gossipdialElapsedMs(io, rel_ns);
    sth.join();
    sth_joined = true;
    if (sw.handle) |*h| h.close() catch {};
    try testing.expect(!closed_early);
    if (sw.err) |e| return e;
    return close_ms;
}

test "gossipdial: close during a dial is bounded, clean and leak-free (50x)" {
    const alloc = testing.allocator;
    const io = testing.io;
    var max_close_ms: u64 = 0;
    var i: usize = 0;
    while (i < 50) : (i += 1) {
        const close_ms = try gossipdialCloseOnce(alloc, io, 0x60);
        if (close_ms > max_close_ms) max_close_ms = close_ms;
    }
    std.debug.print("gossipdial: test5 iterations=50 max_close_after_release_ms={d}\n", .{max_close_ms});
    // Close waits for the dial in progress, and a dial ends at the engine's handshake limit at the latest (10 s on noq, 15 s on picoquic).
    // Nearly all of the measured time is the handshake: over a second in a Debug build on a busy machine.
    try testing.expect(max_close_ms < 16_000);
}

test "gossipdial: bootstrap with three silent addresses and one live returns without waiting" {
    const alloc = testing.allocator;
    const io = testing.io;
    // `gate` is declared before `client` and stays valid until the function
    // returns: its pointer stays installed through `client.deinit()`.
    var gate: quic_net.DialGate = .{};
    var client = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0x3C} ** 32)).build();
    defer {
        // On every exit path (a failed check included) dials paused at the
        // gate are released before shutdown waits for them, and the gate
        // pointer stays valid until shutdown has drained the dials.
        gate.fail.store(true, .release);
        gate.release.store(true, .release);
        client.deinit();
    }
    var live_server = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0x3D} ** 32)).build();
    defer live_server.deinit();
    const live_id = live_server.localId();
    try client.registerPeer(live_id, .{ .id = live_id, .addrs = &.{.{ .ip = live_server.localAddress() }} });

    var bootstrap: [4]NodeId = undefined;
    for (0..3) |i| {
        var sb: [32]u8 = .{0x6A} ** 32;
        sb[0] = @intCast(i + 1);
        const sid = key.SecretKey.fromBytes(sb).public();
        bootstrap[i] = sid;
        try client.registerPeer(sid, .{ .id = sid, .addrs = &.{.{ .ip = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = @intCast(30000 + i) } } }} });
    }
    bootstrap[3] = live_id;

    gate.skip_peer = live_id;
    client.core.node.test_dial_gate = &gate;

    const topic: TopicId = .{0x48} ** 32;
    var sw = GossipDialSubWorker{ .api = &client, .topic = topic, .peers = &bootstrap };
    const sth = try std.Thread.spawn(.{}, GossipDialSubWorker.run, .{&sw});
    var sth_joined = false;
    defer if (!sth_joined) {
        gate.release.store(true, .release);
        sth.join();
    };

    const w0 = gossipdialNowNs(io);
    while (!sw.done.load(.acquire) and gossipdialElapsedMs(io, w0) < 500) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    const subscribe_returned_fast = sw.done.load(.acquire);
    if (!subscribe_returned_fast) {
        // Unblock a serial-dial base so the test can report its measurement.
        gate.fail.store(true, .release);
        gate.release.store(true, .release);
    }
    sth.join();
    sth_joined = true;
    const subscribe_ms = sw.elapsed_ms.load(.acquire);
    std.debug.print("gossipdial: test6 subscribe_ms={d} returned_fast={} (3 silent + 1 live)\n", .{ subscribe_ms, subscribe_returned_fast });
    try testing.expect(subscribe_returned_fast);
    try testing.expect(sw.err == null);
    try testing.expect(subscribe_ms < 500);

    // The live peer is dialed and connects while the silent dials run.
    var live_up = false;
    const w1 = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - w1 < 3 * std.time.ns_per_s) {
        if (client.core.node.connections.contains(live_id)) {
            live_up = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try testing.expect(live_up);

    // Close while the three silent dials are paused: shutdown waits for them
    // (bounded) and concurrently. Each released dial holds 300 ms; a serial
    // wait would take ~900 ms.
    gate.hold_after_release_ms = 300;
    gate.fail.store(true, .release);
    var cw = GossipDialShutdownWorker{ .api = &client };
    const cth = try std.Thread.spawn(.{}, GossipDialShutdownWorker.run, .{&cw});
    var cth_joined = false;
    defer if (!cth_joined) {
        gate.release.store(true, .release);
        cth.join();
    };
    io.sleep(std.Io.Duration.fromMilliseconds(50), .awake) catch {};
    const close_waited_for_dials = !cw.done.load(.acquire);
    const rel_ns = gossipdialNowNs(io);
    gate.release.store(true, .release);
    cth.join();
    cth_joined = true;
    const close_ms = gossipdialElapsedMs(io, rel_ns);
    std.debug.print("gossipdial: test6 close_after_release_ms={d} (3 concurrent 300ms dials)\n", .{close_ms});
    try testing.expect(close_waited_for_dials);
    try testing.expect(close_ms < 700);
    if (sw.handle) |*h| h.close() catch {};
}


// ---------------------------------------------------------------------------
// Slow gossip neighbours (focused "slow-reader:" tests).
// ---------------------------------------------------------------------------

/// Holds a GossipApi node's picoquic endpoint loop pumps (test-only) so the
/// node takes nothing, as a stalled peer does. On picoquic the endpoint loop
/// always reads and picoquic auto-opens the stream flow-control window as the
/// wrapper's data callback consumes into the endpoint's own receive queue
/// (deps/picoquic/picoquic/frames.c:1522), so a peer whose app never reads
/// still ACKs and accepts data without limit; noq needs no switch (a Node with
/// `pumpOwner(false)` still runs its transport pump, and its stream window
/// stops the sender).
fn slowHoldNodeReading(api: *GossipApi, hold: bool) void {
    if (comptime transport.factory.productEngine() == .picoquic) api.node().endpoint.inner.testSetFailClosePump(hold);
}

/// A picoquic dial can end without a connection (pre-existing on the base when
/// one endpoint dials and accepts at the same time; see the probe in the
/// report). If `api` has no connection, no neighbour on `topic` and no dial
/// wanted or in flight, ask the topic to join `peer` again, as a program
/// would. Returns true when it asked.
fn rejoinIfIdle(api: *GossipApi, topic_handle: *GossipTopic, topic: TopicId, peer: NodeId) bool {
    api.core.lockState();
    const idle = api.node().neighborCount(topic) == 0 and
        api.node().connections.count() == 0 and
        api.node().dial_state.count() == 0 and
        api.core.dial_slots.items.len == 0;
    api.core.unlockState();
    if (!idle) return false;
    topic_handle.joinPeers(&.{peer}) catch return false;
    return true;
}

test "slow-reader: a neighbour that never reads does not hold up the node; 8 MiB through the protocol" {
    const alloc = testing.allocator;
    const io = testing.io;
    const topic: TopicId = .{0xE4} ** 32;
    const topic2: TopicId = .{0xE5} ** 32;
    var a = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0xE1} ** 32))
        .maxMessageSize(64 * 1024)
        .commandChannelCapacity(4096)
        .outboundSlowBytes(64 * 1024 * 1024)
        .outboundWaitNs(300 * std.time.ns_per_ms)
        .build();
    defer a.deinit();
    var slow = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0xE2} ** 32))
        .maxMessageSize(64 * 1024)
        .pumpOwner(false)
        .build();
    defer slow.deinit();
    var fast = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0xE3} ** 32))
        .maxMessageSize(64 * 1024)
        .build();
    defer fast.deinit();
    try a.registerPeer(slow.localId(), .{ .id = slow.localId(), .addrs = &.{.{ .ip = slow.localAddress() }} });
    try slow.registerPeer(a.localId(), .{ .id = a.localId(), .addrs = &.{.{ .ip = a.localAddress() }} });
    try a.registerPeer(fast.localId(), .{ .id = fast.localId(), .addrs = &.{.{ .ip = fast.localAddress() }} });
    try fast.registerPeer(a.localId(), .{ .id = a.localId(), .addrs = &.{.{ .ip = a.localAddress() }} });
    var ta = try a.subscribeWithOptions(topic, .{ .bootstrap = &.{slow.localId()}, .subscription_capacity = 4096 });
    defer ta.close() catch {};
    var ts = try slow.subscribeWithOptions(topic, .{ .bootstrap = &.{a.localId()}, .subscription_capacity = 4096 });
    defer ts.close() catch {};
    var tf = try fast.subscribeWithOptions(topic, .{ .bootstrap = &.{a.localId()}, .subscription_capacity = 4096 });
    defer tf.close() catch {};
    // Pump slow until both sides are neighbours; then slow never pumps again
    // (it accepts the connection and never reads).
    const js = gossipdialNowNs(io);
    var rejoins: usize = 0;
    while (true) {
        const a_has_both = if (a.node().neighbors.get(topic)) |set|
            set.contains(slow.localId()) and set.contains(fast.localId())
        else
            false;
        if (a_has_both and slow.node().neighborCount(topic) >= 1 and fast.node().neighborCount(topic) >= 1) break;
        slow.pump() catch {};
        // A picoquic dial can end without a connection (pre-existing on the
        // base when one endpoint dials and accepts at the same time; see the
        // probe). A program would join again: do the same instead of waiting
        // for the join timeout.
        if (rejoinIfIdle(&fast, &tf, topic, a.localId())) rejoins += 1;
        if (rejoinIfIdle(&slow, &ts, topic, a.localId())) rejoins += 1;
        if (gossipdialNowNs(io) - js > 20 * std.time.ns_per_s) {
            std.debug.print("slow-reader: test1 join timeout a_n={d} slow_n={d} fast_n={d} a_conn={d} slow_conn={d} fast_conn={d} fast_dial_state={d} fast_dial_queue={d} fast_pending={d} fast_dial_slots={d} a_stopped={} a_err={?s} slow_stopped={} slow_err={?s} fast_stopped={} fast_err={?s} rejoins={d}\n", .{
                a.node().neighborCount(topic),
                slow.node().neighborCount(topic),
                fast.node().neighborCount(topic),
                a.node().connections.count(),
                slow.node().connections.count(),
                fast.node().connections.count(),
                fast.node().dial_state.count(),
                fast.node().dial_queue.items.len,
                fast.node().pending_dial.count(),
                fast.core.dial_slots.items.len,
                a.core.stopped,
                if (a.core.last_pump_error) |e| @errorName(e) else null,
                slow.core.stopped,
                if (slow.core.last_pump_error) |e| @errorName(e) else null,
                fast.core.stopped,
                if (fast.core.last_pump_error) |e| @errorName(e) else null,
                rejoins,
            });
            return error.JoinTimeout;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    while (try ts.receiver().next()) |ev| ev.deinit(alloc);
    // The slow peer takes nothing from here on.
    slowHoldNodeReading(&slow, true);
    defer slowHoldNodeReading(&slow, false);

    const total_messages: usize = 256; // 256 * 32 KiB = 8 MiB
    const Broadcaster = struct {
        topic: *GossipTopic,
        api: *GossipApi,
        io: std.Io,
        fast_id: NodeId,
        count: usize,
        err: ?anyerror = null,
        fast_wait_ms: u64 = 0,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(w: *@This()) void {
            for (0..w.count) |i| {
                // A busy host slows delivery to the FAST neighbour too. Wait
                // (by the clock, at most 30 s each) while it has more than
                // 2 MiB waiting, so this test measures the slow neighbour's
                // limit and not the host's pace. The slow neighbour never
                // reads, so it still runs into the 4 MiB per-peer limit.
                const wt0 = gossipdialNowNs(w.io);
                while (true) {
                    w.api.core.lockState();
                    const fast_waiting = w.api.node().outbound_peer_bytes.get(w.fast_id) orelse 0;
                    w.api.core.unlockState();
                    if (fast_waiting <= 2 * 1024 * 1024) break;
                    if (gossipdialNowNs(w.io) - wt0 > 30 * std.time.ns_per_s) break;
                    w.io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
                }
                w.fast_wait_ms += gossipdialElapsedMs(w.io, wt0);
                var buf: [32 * 1024]u8 = undefined;
                std.mem.writeInt(u32, buf[0..4], @intCast(i), .big);
                @memset(buf[4..], 'm');
                w.topic.sender().broadcast(buf[0..]) catch |e| {
                    w.err = e;
                    break;
                };
            }
            w.done.store(true, .release);
        }
    };
    var worker = Broadcaster{ .topic = &ta, .api = &a, .io = io, .fast_id = fast.localId(), .count = total_messages };
    const thr = try std.Thread.spawn(.{}, Broadcaster.run, .{&worker});

    // Wait until the slow neighbour has bytes waiting in gossip's own queue
    // (the engine holds up to 1 MiB first).
    var saw_slow = false;
    const ws = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - ws < 30 * std.time.ns_per_s) {
        a.core.lockState();
        const waiting = a.node().outbound_peer_bytes.get(slow.localId()) orelse 0;
        a.core.unlockState();
        if (waiting > 0) {
            saw_slow = true;
            break;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try testing.expect(saw_slow);

    // Meanwhile subscribe and broadcast to another topic work.
    const t_other = gossipdialNowNs(io);
    var t2 = try a.subscribe(topic2, &.{});
    defer t2.close() catch {};
    try t2.sender().broadcast("other-topic-msg");
    const other_ms = gossipdialElapsedMs(io, t_other);
    try testing.expect(other_ms < 2000);

    // The sender finishes: the slow neighbour was dropped, the broadcast went on.
    const wd = gossipdialNowNs(io);
    while (!worker.done.load(.acquire) and gossipdialNowNs(io) - wd < 60 * std.time.ns_per_s) {
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    thr.join();
    try testing.expect(worker.err == null);
    try testing.expect(worker.done.load(.acquire));

    // The fast neighbour gets every message. Wait for progress, not for a
    // total time: a busy host slows delivery without losing it.
    var got: usize = 0;
    var order_ok = true;
    var lagged_events: usize = 0;
    var other_events: usize = 0;
    var neighbor_down_events: usize = 0;
    var last_progress = gossipdialNowNs(io);
    while (got < total_messages and gossipdialNowNs(io) - last_progress < 10 * std.time.ns_per_s) {
        var progressed = false;
        while (try tf.receiver().next()) |ev| {
            defer ev.deinit(alloc);
            progressed = true;
            switch (ev) {
                .received => |r| {
                    if (r.content.len == 32 * 1024) {
                        const idx = std.mem.readInt(u32, r.content[0..4], .big);
                        if (idx != got) {
                            std.debug.print("slow-reader: test1 order mismatch got={d} idx={d}\n", .{ got, idx });
                            order_ok = false;
                        }
                        got += 1;
                    } else other_events += 1;
                },
                .lagged => lagged_events += 1,
                .neighbor_down => neighbor_down_events += 1,
                else => other_events += 1,
            }
        }
        if (progressed) {
            last_progress = gossipdialNowNs(io);
        } else {
            io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    const m_snapshot = a.metricsSnapshot();
    std.debug.print("slow-reader: test1 tf got={d} lagged={d} other={d} neighbor_down={d} err={?s} a_stopped={} a_pump_err={?s} fast_stopped={} fast_pump_err={?s} a_fast_conn={} fast_a_conn={} drops_peer={d} drops_node={d} drops_stall={d} drops_slow={d}\n", .{
        got,
        lagged_events,
        other_events,
        neighbor_down_events,
        if (worker.err) |e| @errorName(e) else null,
        a.core.stopped,
        if (a.core.last_pump_error) |e| @errorName(e) else null,
        fast.core.stopped,
        if (fast.core.last_pump_error) |e| @errorName(e) else null,
        a.node().connections.contains(fast.localId()),
        fast.node().connections.contains(a.localId()),
        m_snapshot.outbound_peer_limit_drops,
        m_snapshot.outbound_node_limit_drops,
        m_snapshot.outbound_stall_drops,
        m_snapshot.outbound_slow_drops,
    });
    // The slow neighbour is dropped and reported once.
    var down_reports: usize = 0;
    while (try ta.receiver().next()) |ev| {
        defer ev.deinit(alloc);
        switch (ev) {
            .neighbor_down => |p| if (p.eql(slow.localId())) {
                down_reports += 1;
            },
            else => {},
        }
    }
    const metrics = a.metricsSnapshot();
    const dropped = !a.node().connections.contains(slow.localId());
    const slow_bytes_gone = !a.node().outbound_peer_bytes.contains(slow.localId());
    const node_waiting = a.node().outbound_node_bytes;
    std.debug.print("slow-reader: test1 got={d} order_ok={} other_ms={d} dropped={} down_reports={d} slow_drops={d} slow_bytes_gone={} node_waiting={d} fast_wait_ms={d}\n", .{
        got, order_ok, other_ms, dropped, down_reports, metrics.outbound_slow_drops, slow_bytes_gone, node_waiting, worker.fast_wait_ms,
    });
    try testing.expectEqual(total_messages, got);
    try testing.expect(order_ok);
    try testing.expectEqual(@as(usize, 1), down_reports);
    try testing.expect(metrics.outbound_peer_limit_drops + metrics.outbound_slow_drops >= 1);
    try testing.expect(slow_bytes_gone);
    try testing.expect(node_waiting <= 1024 * 1024);
}

test "slow-reader: without a pump thread a waiting broadcast pumps itself and the neighbour stays" {
    const alloc = testing.allocator;
    const io = testing.io;
    const topic: TopicId = .{0xE9} ** 32;
    const wait_ns = 5 * std.time.ns_per_s;
    var a = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0xEA} ** 32))
        .maxMessageSize(64 * 1024)
        .commandChannelCapacity(4096)
        .outboundSlowBytes(64 * 1024)
        .outboundWaitNs(wait_ns)
        .pumpOwner(false)
        .build();
    defer a.deinit();
    var b = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0xEB} ** 32))
        .maxMessageSize(64 * 1024)
        .pumpOwner(false)
        .build();
    defer b.deinit();
    try a.registerPeer(b.localId(), .{ .id = b.localId(), .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a.localId(), .{ .id = a.localId(), .addrs = &.{.{ .ip = a.localAddress() }} });
    var ta = try a.subscribeWithOptions(topic, .{ .bootstrap = &.{b.localId()}, .subscription_capacity = 4096 });
    defer ta.close() catch {};
    var tb = try b.subscribeWithOptions(topic, .{ .bootstrap = &.{a.localId()}, .subscription_capacity = 4096 });
    defer tb.close() catch {};
    const js = gossipdialNowNs(io);
    while (a.node().neighborCount(topic) < 1 or b.node().neighborCount(topic) < 1) {
        try a.pump();
        try b.pump();
        _ = rejoinIfIdle(&a, &ta, topic, b.localId());
        if (gossipdialNowNs(io) - js > 20 * std.time.ns_per_s) return error.JoinTimeout;
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    // `b` takes nothing until the queue for it is over the limit.
    slowHoldNodeReading(&b, true);
    defer slowHoldNodeReading(&b, false);
    var buf: [32 * 1024]u8 = undefined;
    @memset(buf[0..], 'p');
    var sent: u32 = 0;
    while (!a.node().topicNeighbourOverSlow(topic)) : (sent += 1) {
        if (sent == 1000) return error.NeverOverTheLimit;
        std.mem.writeInt(u32, buf[0..4], sent, .big);
        try ta.sender().broadcast(buf[0..]);
    }
    // From here on `b` reads, on a thread of its own. `a` has only this one:
    // what waits for `b` moves on only if the broadcast itself pumps.
    slowHoldNodeReading(&b, false);
    const Reader = struct {
        api: *GossipApi,
        stop: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(r: *@This()) void {
            while (!r.stop.load(.acquire)) {
                r.api.pump() catch {};
                testing.io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
            }
        }
    };
    var reader = Reader{ .api = &b };
    const thr = try std.Thread.spawn(.{}, Reader.run, .{&reader});
    const t0 = gossipdialNowNs(io);
    const result = ta.sender().broadcast(buf[0..]);
    const waited_ns = gossipdialNowNs(io) - t0;
    reader.stop.store(true, .release);
    thr.join();
    try result;
    const drops = a.node().metrics_sink.?.outbound_slow_drops;
    std.debug.print("slow-reader: test16 sent={d} waited_ms={d} drops={d} neighbours={d}\n", .{ sent, @divTrunc(waited_ns, std.time.ns_per_ms), drops, a.node().neighborCount(topic) });
    try testing.expectEqual(@as(u64, 0), drops);
    try testing.expectEqual(@as(usize, 1), a.node().neighborCount(topic));
    try testing.expect(waited_ns < wait_ns);
}

test "slow-reader: shutdown ends a waiting broadcast at once" {
    const alloc = testing.allocator;
    const io = testing.io;
    const topic: TopicId = .{0xE6} ** 32;
    var a = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0xE7} ** 32))
        .maxMessageSize(64 * 1024)
        .commandChannelCapacity(4096)
        .outboundSlowBytes(64 * 1024)
        .outboundWaitNs(10 * std.time.ns_per_s)
        .build();
    defer a.deinit();
    var slow = try GossipApi.builder(alloc, io, key.SecretKey.fromBytes([_]u8{0xE8} ** 32))
        .maxMessageSize(64 * 1024)
        .pumpOwner(false)
        .build();
    defer slow.deinit();
    try a.registerPeer(slow.localId(), .{ .id = slow.localId(), .addrs = &.{.{ .ip = slow.localAddress() }} });
    try slow.registerPeer(a.localId(), .{ .id = a.localId(), .addrs = &.{.{ .ip = a.localAddress() }} });
    var ta = try a.subscribeWithOptions(topic, .{ .bootstrap = &.{slow.localId()}, .subscription_capacity = 4096 });
    defer ta.close() catch {};
    var ts = try slow.subscribeWithOptions(topic, .{ .bootstrap = &.{a.localId()}, .subscription_capacity = 4096 });
    defer ts.close() catch {};
    const js = gossipdialNowNs(io);
    while (a.node().neighborCount(topic) < 1 or slow.node().neighborCount(topic) < 1) {
        slow.pump() catch {};
        if (gossipdialNowNs(io) - js > 20 * std.time.ns_per_s) {
            std.debug.print("slow-reader: test7 join timeout a_n={d} slow_n={d} a_conn={d} slow_conn={d} a_stopped={} a_err={?s} slow_stopped={} slow_err={?s}\n", .{
                a.node().neighborCount(topic),
                slow.node().neighborCount(topic),
                a.node().connections.count(),
                slow.node().connections.count(),
                a.core.stopped,
                if (a.core.last_pump_error) |e| @errorName(e) else null,
                slow.core.stopped,
                if (slow.core.last_pump_error) |e| @errorName(e) else null,
            });
            return error.JoinTimeout;
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    // slow never pumps again and takes nothing; fill the engine (1 MiB) and
    // then the queue.
    slowHoldNodeReading(&slow, true);
    defer slowHoldNodeReading(&slow, false);
    const broadcast_count: usize = 400;
    const Broadcaster = struct {
        topic: *GossipTopic,
        count: usize,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(w: *@This()) void {
            for (0..w.count) |i| {
                var buf: [32 * 1024]u8 = undefined;
                std.mem.writeInt(u32, buf[0..4], @intCast(i), .big);
                @memset(buf[4..], 'w');
                w.topic.sender().broadcast(buf[0..]) catch |e| {
                    w.err = e;
                    break;
                };
            }
            w.done.store(true, .release);
        }
    };
    var worker = Broadcaster{ .topic = &ta, .count = broadcast_count };
    const thr = try std.Thread.spawn(.{}, Broadcaster.run, .{&worker});
    var waiting = false;
    const ws = gossipdialNowNs(io);
    var last_print = ws;
    while (gossipdialNowNs(io) - ws < 30 * std.time.ns_per_s) {
        a.core.lockState();
        const over = a.node().topicNeighbourOverSlow(topic);
        const node_bytes = a.node().outbound_node_bytes;
        const peer_bytes = a.node().outbound_peer_bytes.get(slow.localId()) orelse 0;
        a.core.unlockState();
        if (over) {
            waiting = true;
            break;
        }
        if (gossipdialNowNs(io) - last_print > 2 * std.time.ns_per_s) {
            last_print = gossipdialNowNs(io);
            std.debug.print("slow-reader: test7 waiting=false node_bytes={d} slow_bytes={d} done={} err={?s} a_n={d} a_conn={d} a_stopped={} a_err={?s} slow_stopped={} slow_err={?s}\n", .{
                node_bytes,
                peer_bytes,
                worker.done.load(.acquire),
                if (worker.err) |e| @errorName(e) else null,
                a.node().neighborCount(topic),
                a.node().connections.count(),
                a.core.stopped,
                if (a.core.last_pump_error) |e| @errorName(e) else null,
                slow.core.stopped,
                if (slow.core.last_pump_error) |e| @errorName(e) else null,
            });
        }
        io.sleep(std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try testing.expect(waiting);
    io.sleep(std.Io.Duration.fromMilliseconds(20), .awake) catch {};
    const t0 = gossipdialNowNs(io);
    try a.shutdown();
    const wd = gossipdialNowNs(io);
    while (!worker.done.load(.acquire) and gossipdialNowNs(io) - wd < 5 * std.time.ns_per_s) {
        io.sleep(std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    const shutdown_ms = gossipdialElapsedMs(io, t0);
    thr.join();
    std.debug.print("slow-reader: test7 shutdown_ms={d} err={?s}\n", .{ shutdown_ms, if (worker.err) |e| @errorName(e) else null });
    try testing.expect(worker.done.load(.acquire));
    try testing.expect(shutdown_ms < 2000);
    try testing.expect(worker.err != null);
    if (worker.err) |e| {
        try testing.expect(e == error.ActorStopped or e == error.Closed);
    }
}
