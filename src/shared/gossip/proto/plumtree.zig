//! Plumtree epidemic broadcast state machine.
const std = @import("std");
const types = @import("../types.zig");
const util = @import("../util.zig");

pub const MessageId = types.MessageId;
pub const Round = types.Round;
pub const Scope = types.Scope;
pub const DeliveryScope = types.DeliveryScope;
pub const GossipPayload = types.GossipPayload;
pub const PlumtreeMessage = types.PlumtreeMessage;
pub const IHave = types.IHave;
pub const Graft = types.Graft;
pub const messageIdFromContent = types.messageIdFromContent;

pub const Config = struct {
    graft_timeout_1_ns: u64 = 80 * std.time.ns_per_ms,
    graft_timeout_2_ns: u64 = 40 * std.time.ns_per_ms,
    dispatch_timeout_ns: u64 = 5 * std.time.ns_per_ms,
    optimization_threshold: Round = .{ .value = 7 },
    message_cache_retention_ns: u64 = 30 * std.time.ns_per_s,
    message_id_retention_ns: u64 = 90 * std.time.ns_per_s,
    cache_evict_interval_ns: u64 = 1 * std.time.ns_per_s,
    /// Hard entry budget for the received-message-id cache: oldest-first
    /// eviction beyond it. Retention time is a SECONDARY bound, never the only
    /// one (T3-11): unique content cannot grow caches for a whole retention
    /// window.
    max_id_cache_entries: usize = 1024,
    /// Hard entry budget for the payload cache.
    max_payload_cache_entries: usize = 256,
    /// Hard byte budget for cached payload content.
    max_payload_cache_bytes: usize = 8 * 1024 * 1024,
    /// Hard total-entry budget across all `missing_messages` lists.
    max_missing_entries: usize = 256,
    /// Hard total-entry budget across all `lazy_push_queue` lists.
    max_lazy_push_entries: usize = 256,
};

pub const Timer = union(enum) {
    send_graft: MessageId,
    dispatch_lazy_push,
    evict_cache,
};

pub fn GossipEvent(comptime PI: type) type {
    return struct {
        content: []const u8,
        delivered_from: PI,
        scope: DeliveryScope,
    };
}

pub fn Event(comptime PI: type) type {
    return struct {
        received: GossipEvent(PI),
    };
}

pub fn InEvent(comptime PI: type) type {
    return union(enum) {
        recv_message: struct { from: PI, message: PlumtreeMessage },
        broadcast: struct { content: []const u8, scope: Scope },
        timer_expired: Timer,
        neighbor_up: PI,
        neighbor_down: PI,
    };
}

pub fn OutEvent(comptime PI: type) type {
    return union(enum) {
        send_message: struct { to: PI, message: PlumtreeMessage },
        schedule_timer: struct { delay_ns: u64, timer: Timer },
        emit_event: Event(PI),
    };
}

pub fn State(comptime PI: type) type {
    const PeerSet = util.IndexSet(PI);
    const MissingEntry = struct { peer: PI, round: Round, seq: u64 = 0 };
    const QueuedIHaveT = struct { seq: u64, ihave: IHave };
    return struct {
        /// One queued lazy-push entry with its global append sequence.
        pub const QueuedIHave = QueuedIHaveT;
        me: PI,
        config: Config,
        eager_push_peers: PeerSet,
        lazy_push_peers: PeerSet,
        lazy_push_queue: std.AutoArrayHashMapUnmanaged(PI, std.ArrayList(QueuedIHaveT)),
        missing_messages: std.AutoHashMapUnmanaged(MessageId, std.ArrayList(MissingEntry)),
        received_messages: util.TimeBoundCache(MessageId, void),
        cache: util.TimeBoundCache(MessageId, GossipPayload),
        graft_timer_scheduled: std.AutoHashMapUnmanaged(MessageId, void),
        dispatch_timer_scheduled: bool = false,
        started: bool = false,
        max_message_size: usize,
        /// Observable hard-budget counters (oldest-first evictions/drops);
        /// separate from time-based expiry.
        evicted_id_cache_entries: usize = 0,
        evicted_payload_cache_entries: usize = 0,
        evicted_payload_cache_bytes: usize = 0,
        dropped_missing_entries: usize = 0,
        dropped_lazy_push_entries: usize = 0,
        cached_payload_bytes: usize = 0,
        missing_entry_count: usize = 0,
        lazy_push_entry_count: usize = 0,
        missing_seq: u64 = 0,
        lazy_seq: u64 = 0,

        pub fn init(me: PI, config: Config, max_message_size: usize, allocator: std.mem.Allocator) @This() {
            return .{
                .me = me,
                .config = config,
                .eager_push_peers = PeerSet.init(),
                .lazy_push_peers = PeerSet.init(),
                .lazy_push_queue = .empty,
                .missing_messages = .empty,
                .received_messages = util.TimeBoundCache(MessageId, void).initWithAllocator(allocator),
                .cache = util.TimeBoundCache(MessageId, GossipPayload).initWithAllocator(allocator),
                .graft_timer_scheduled = .empty,
                .max_message_size = max_message_size,
            };
        }

        pub fn deinit(self: *@This(), allocator: std.mem.Allocator) void {
            self.eager_push_peers.deinit(allocator);
            self.lazy_push_peers.deinit(allocator);
            var qit = self.lazy_push_queue.iterator();
            while (qit.next()) |entry| entry.value_ptr.deinit(allocator);
            self.lazy_push_queue.deinit(allocator);
            var mit = self.missing_messages.iterator();
            while (mit.next()) |entry| entry.value_ptr.deinit(allocator);
            self.missing_messages.deinit(allocator);
            self.cache.deinitValues(allocator);
            self.received_messages.map.deinit(allocator);
            self.received_messages.expiry.deinit();
            self.graft_timer_scheduled.deinit(allocator);
        }

        fn appendSend(allocator: std.mem.Allocator, out: *std.ArrayList(OutEvent(PI)), to: PI, message: PlumtreeMessage) !void {
            out.append(allocator, .{ .send_message = .{ .to = to, .message = message } }) catch |err| {
                var owned = message;
                owned.deinit(allocator);
                return err;
            };
        }

        pub fn cacheLen(self: *const @This()) usize {
            return self.cache.len();
        }

        pub fn handle(self: *@This(), allocator: std.mem.Allocator, event: InEvent(PI), now: u64, out: *std.ArrayList(OutEvent(PI))) !void {
            if (!self.started) {
                self.started = true;
                try self.onEvictCacheTimer(allocator, now, out);
            }
            switch (event) {
                .recv_message => |rm| try self.handleMessage(allocator, rm.from, rm.message, now, out),
                .broadcast => |b| try self.broadcast(allocator, b.content, b.scope, now, out),
                .neighbor_up => |p| try self.onNeighborUp(allocator, p),
                .neighbor_down => |p| try self.onNeighborDown(allocator, p),
                .timer_expired => |t| switch (t) {
                    .dispatch_lazy_push => try self.onDispatchTimer(allocator, out),
                    .send_graft => |id| try self.onSendGraftTimer(allocator, id, out),
                    .evict_cache => try self.onEvictCacheTimer(allocator, now, out),
                },
            }
        }

        fn handleMessage(self: *@This(), allocator: std.mem.Allocator, sender: PI, message: PlumtreeMessage, now: u64, out: *std.ArrayList(OutEvent(PI))) !void {
            switch (message) {
                .gossip => |g| try self.onGossip(allocator, sender, g, now, out),
                .prune => try self.onPrune(allocator, sender),
                .ihave => |list| try self.onIHave(allocator, sender, list, out),
                .graft => |g| try self.onGraft(allocator, sender, g, out),
            }
        }

        fn onDispatchTimer(self: *@This(), allocator: std.mem.Allocator, out: *std.ArrayList(OutEvent(PI))) !void {
            const chunk_size = self.max_message_size - 1 - 2;
            const chunk_len = @max(1, chunk_size / IHave.POSTCARD_MAX_SIZE);
            var keys = try allocator.alloc(PI, self.lazy_push_queue.count());
            defer allocator.free(keys);
            var ki: usize = 0;
            var it = self.lazy_push_queue.iterator();
            while (it.next()) |entry| {
                keys[ki] = entry.key_ptr.*;
                ki += 1;
            }
            for (keys[0..ki]) |peer| {
                const removed = self.lazy_push_queue.fetchSwapRemove(peer) orelse continue;
                var list = removed.value;
                self.lazy_push_entry_count -= @min(self.lazy_push_entry_count, list.items.len);
                defer list.deinit(allocator);
                var offset: usize = 0;
                while (offset < list.items.len) {
                    const end = @min(offset + chunk_len, list.items.len);
                    const chunk = list.items[offset..end];
                    const chunk_copy = try allocator.alloc(IHave, chunk.len);
                    errdefer allocator.free(chunk_copy);
                    for (chunk, chunk_copy) |q, *dst| dst.* = q.ihave;
                    try appendSend(allocator, out, peer, .{ .ihave = chunk_copy });
                    offset = end;
                }
            }
            self.dispatch_timer_scheduled = false;
        }

        fn broadcast(self: *@This(), allocator: std.mem.Allocator, content: []const u8, scope: Scope, now: u64, out: *std.ArrayList(OutEvent(PI))) !void {
            const id = messageIdFromContent(content);
            const delivery: DeliveryScope = switch (scope) {
                .neighbors => .neighbors,
                .swarm => .{ .swarm = .{ .value = 0 } },
            };
            const message = GossipPayload{
                .id = id,
                .content = try allocator.dupe(u8, content),
                .scope = delivery,
            };
            defer message.deinit(allocator);
            switch (delivery) {
                .swarm => {
                    try self.rememberReceivedId(allocator, id, now);
                    const cached = try message.clone(allocator);
                    try self.cacheInsert(allocator, cached, now);
                    try self.lazyPush(allocator, message, self.me, out);
                },
                .neighbors => {},
            }
            try self.eagerPush(allocator, message, self.me, out);
        }

        fn onGossip(self: *@This(), allocator: std.mem.Allocator, sender: PI, message: GossipPayload, now: u64, out: *std.ArrayList(OutEvent(PI))) !void {
            if (!message.validate()) return;
            if (self.received_messages.containsKey(message.id)) {
                try self.addLazy(allocator, sender);
                try appendSend(allocator, out, sender, .prune);
                return;
            }
            switch (message.scope) {
                .swarm => {
                    try self.rememberReceivedId(allocator, message.id, now);
                    const fwd_msg = message.nextRound(allocator) catch return orelse return;
                    const cached = try fwd_msg.clone(allocator);
                    try self.cacheInsert(allocator, cached, now);
                    try self.eagerPush(allocator, fwd_msg, sender, out);
                    try self.lazyPush(allocator, fwd_msg, sender, out);
                    _ = self.graft_timer_scheduled.remove(message.id);
                    if (self.missing_messages.fetchRemove(message.id)) |kv| {
                        var list = kv.value;
                        defer list.deinit(allocator);
                        // F9/B11: delivery removes the whole missing list, so the
                        // budget counter drops by the list length.
                        self.missing_entry_count -|= list.items.len;
                        try self.optimizeTree(allocator, sender, fwd_msg, list.items, out);
                    }
                },
                .neighbors => {},
            }
            try out.append(allocator, .{ .emit_event = .{ .received = .{
                .content = message.content,
                .delivered_from = sender,
                .scope = message.scope,
            } } });
        }

        fn optimizeTree(self: *@This(), allocator: std.mem.Allocator, gossip_sender: PI, message: GossipPayload, previous: []const MissingEntry, out: *std.ArrayList(OutEvent(PI))) !void {
            const round = message.round() orelse return;
            var best: ?MissingEntry = null;
            for (previous) |entry| {
                if (best == null or entry.round.value < best.?.round.value) best = entry;
            }
            if (best) |ihave| {
                if (ihave.round.value < round.value and round.value - ihave.round.value >= self.config.optimization_threshold.value) {
                    if (!self.eager_push_peers.contains(ihave.peer)) {
                        try self.addEager(allocator, ihave.peer);
                        try appendSend(allocator, out, ihave.peer, .{
                            .graft = .{ .id = null, .round = ihave.round },
                        });
                    }
                    try self.addLazy(allocator, gossip_sender);
                    try appendSend(allocator, out, gossip_sender, .prune);
                }
            }
        }

        fn onPrune(self: *@This(), allocator: std.mem.Allocator, sender: PI) !void {
            try self.addLazy(allocator, sender);
        }

        fn onIHave(self: *@This(), allocator: std.mem.Allocator, sender: PI, ihaves: []const IHave, out: *std.ArrayList(OutEvent(PI))) !void {
            for (ihaves) |ihave| {
                if (!self.received_messages.containsKey(ihave.id)) {
                    if (self.config.max_missing_entries == 0) {
                        self.dropped_missing_entries += 1;
                        continue;
                    }
                    // Hard total-entry budget: evict the globally oldest entry
                    // (smallest append sequence) before adding a new one.
                    while (self.missing_entry_count >= self.config.max_missing_entries) {
                        if (!self.evictOldestMissing(allocator)) break;
                    }
                    self.missing_seq += 1;
                    const gop = try self.missing_messages.getOrPut(allocator, ihave.id);
                    if (!gop.found_existing) {
                        gop.value_ptr.* = .empty;
                    }
                    try gop.value_ptr.append(allocator, .{ .peer = sender, .round = ihave.round, .seq = self.missing_seq });
                    self.missing_entry_count += 1;
                    const gt = try self.graft_timer_scheduled.getOrPut(allocator, ihave.id);
                    if (!gt.found_existing) {
                        try out.append(allocator, .{ .schedule_timer = .{
                            .delay_ns = self.config.graft_timeout_1_ns,
                            .timer = .{ .send_graft = ihave.id },
                        } });
                    }
                }
            }
        }

        /// Oldest-first eviction from the missing-messages map (hard budget).
        /// Removes the entry with the globally smallest append sequence.
        fn evictOldestMissing(self: *@This(), allocator: std.mem.Allocator) bool {
            var victim_id: ?MessageId = null;
            var victim_index: usize = 0;
            var victim_seq: u64 = std.math.maxInt(u64);
            var it = self.missing_messages.iterator();
            while (it.next()) |entry| {
                for (entry.value_ptr.items, 0..) |e, i| {
                    if (e.seq < victim_seq) {
                        victim_seq = e.seq;
                        victim_id = entry.key_ptr.*;
                        victim_index = i;
                    }
                }
            }
            const id = victim_id orelse return false;
            const list = self.missing_messages.getPtr(id) orelse return false;
            if (victim_index < list.items.len) _ = list.orderedRemove(victim_index);
            if (self.missing_entry_count > 0) self.missing_entry_count -= 1;
            self.dropped_missing_entries += 1;
            if (list.items.len == 0) {
                if (self.missing_messages.fetchRemove(id)) |kv| {
                    var empty = kv.value;
                    empty.deinit(allocator);
                }
                _ = self.graft_timer_scheduled.remove(id);
            }
            return true;
        }

        fn payloadBytes(msg: GossipPayload) usize {
            // Content bytes plus a fixed allowance for the payload header/round.
            return msg.content.len + 64;
        }

        /// Remember a received message id under the hard id-cache entry budget
        /// (oldest-first eviction by expiry, tie-broken by id order).
        fn rememberReceivedId(self: *@This(), allocator: std.mem.Allocator, id: MessageId, now: u64) !void {
            if (self.config.max_id_cache_entries == 0) return;
            if (!self.received_messages.containsKey(id)) {
                while (self.received_messages.len() >= self.config.max_id_cache_entries) {
                    if (self.received_messages.evictOldest(allocator) != null) {
                        self.evicted_id_cache_entries += 1;
                    } else break;
                }
            }
            try self.received_messages.insert(allocator, id, {}, now + self.config.message_id_retention_ns);
        }

        /// Insert (taking ownership of) a payload into the cache under the hard
        /// entry + byte budgets; the payload is deinited when it cannot fit.
        fn cacheInsert(self: *@This(), allocator: std.mem.Allocator, payload: GossipPayload, now: u64) !void {
            var owned = payload;
            const size = payloadBytes(owned);
            if (self.config.max_payload_cache_entries == 0 or size > self.config.max_payload_cache_bytes) {
                owned.deinit(allocator);
                self.evicted_payload_cache_entries += 1;
                self.evicted_payload_cache_bytes += size;
                return;
            }
            // Replace an existing id first so its bytes leave the accounting.
            if (self.cache.remove(allocator, owned.id)) |old| {
                var doomed = old;
                self.cached_payload_bytes -= @min(self.cached_payload_bytes, payloadBytes(doomed));
                doomed.deinit(allocator);
            }
            while (self.cache.len() > 0 and
                (self.cache.len() >= self.config.max_payload_cache_entries or
                    self.cached_payload_bytes + size > self.config.max_payload_cache_bytes))
            {
                if (self.cache.evictOldest(allocator)) |old| {
                    var doomed = old;
                    const old_size = payloadBytes(doomed);
                    self.cached_payload_bytes -= @min(self.cached_payload_bytes, old_size);
                    self.evicted_payload_cache_entries += 1;
                    self.evicted_payload_cache_bytes += old_size;
                    doomed.deinit(allocator);
                } else break;
            }
            if (self.cache.len() >= self.config.max_payload_cache_entries or
                self.cached_payload_bytes + size > self.config.max_payload_cache_bytes)
            {
                owned.deinit(allocator);
                self.evicted_payload_cache_entries += 1;
                self.evicted_payload_cache_bytes += size;
                return;
            }
            self.cache.insert(allocator, owned.id, owned, now + self.config.message_cache_retention_ns) catch |err| {
                owned.deinit(allocator);
                return err;
            };
            self.cached_payload_bytes += size;
        }

        fn onSendGraftTimer(self: *@This(), allocator: std.mem.Allocator, id: MessageId, out: *std.ArrayList(OutEvent(PI))) !void {
            _ = self.graft_timer_scheduled.remove(id);
            if (self.received_messages.containsKey(id)) return;
            if (self.missing_messages.getPtr(id)) |entries| {
                if (entries.items.len > 0) {
                    const entry = entries.orderedRemove(0);
                    // F9/B11: graft pop is a removal path: decrement the count.
                    self.missing_entry_count -|= 1;
                    try self.addEager(allocator, entry.peer);
                    try appendSend(allocator, out, entry.peer, .{
                        .graft = .{ .id = id, .round = entry.round },
                    });
                    try out.append(allocator, .{ .schedule_timer = .{
                        .delay_ns = self.config.graft_timeout_2_ns,
                        .timer = .{ .send_graft = id },
                    } });
                } else if (self.missing_messages.fetchRemove(id)) |removed| {
                    var empty_entries = removed.value;
                    empty_entries.deinit(allocator);
                }
            }
        }

        fn onGraft(self: *@This(), allocator: std.mem.Allocator, sender: PI, details: Graft, out: *std.ArrayList(OutEvent(PI))) !void {
            try self.addEager(allocator, sender);
            if (details.id) |id| {
                if (self.cache.get(id)) |msg| {
                    const cloned = try msg.clone(allocator);
                    try appendSend(allocator, out, sender, .{ .gossip = cloned });
                }
            }
        }

        fn onNeighborUp(self: *@This(), allocator: std.mem.Allocator, peer: PI) !void {
            try self.addEager(allocator, peer);
        }

        fn peersEqual(a: PI, b: PI) bool {
            if (@typeInfo(PI) == .int) return a == b;
            return a.eql(b);
        }

        fn onNeighborDown(self: *@This(), allocator: std.mem.Allocator, peer: PI) !void {
            var empty_ids = std.ArrayList(MessageId).empty;
            defer empty_ids.deinit(allocator);
            var it = self.missing_messages.iterator();
            while (it.next()) |entry| {
                var i: usize = 0;
                while (i < entry.value_ptr.items.len) {
                    if (peersEqual(entry.value_ptr.items[i].peer, peer)) {
                        _ = entry.value_ptr.orderedRemove(i);
                        if (self.missing_entry_count > 0) self.missing_entry_count -= 1;
                    } else {
                        i += 1;
                    }
                }
                if (entry.value_ptr.items.len == 0) try empty_ids.append(allocator, entry.key_ptr.*);
            }
            for (empty_ids.items) |id| {
                if (self.missing_messages.fetchRemove(id)) |removed| {
                    var empty_entries = removed.value;
                    empty_entries.deinit(allocator);
                }
            }
            _ = self.eager_push_peers.remove(peer);
            _ = self.lazy_push_peers.remove(peer);
        }

        fn onEvictCacheTimer(self: *@This(), allocator: std.mem.Allocator, now: u64, out: *std.ArrayList(OutEvent(PI))) !void {
            _ = self.cache.expireUntil(allocator, now);
            _ = self.received_messages.expireUntil(allocator, now);
            // Time-expiry removed payloads: resynchronize the byte counter with
            // the live map (O(budget entries), once per evict tick).
            self.cached_payload_bytes = 0;
            var cit = self.cache.map.valueIterator();
            while (cit.next()) |entry| self.cached_payload_bytes += payloadBytes(entry.value);
            try out.append(allocator, .{ .schedule_timer = .{
                .delay_ns = self.config.cache_evict_interval_ns,
                .timer = .evict_cache,
            } });
        }

        fn addEager(self: *@This(), allocator: std.mem.Allocator, peer: PI) !void {
            _ = self.lazy_push_peers.remove(peer);
            _ = try self.eager_push_peers.insert(allocator, peer);
        }

        fn addLazy(self: *@This(), allocator: std.mem.Allocator, peer: PI) !void {
            _ = self.eager_push_peers.remove(peer);
            _ = try self.lazy_push_peers.insert(allocator, peer);
        }

        fn peerIsSender(peer: PI, _: PI, sender: PI) bool {
            if (@typeInfo(PI) == .int) return peer == sender;
            return peer.eql(sender);
        }

        fn peerIsSelfOrSender(peer: PI, me: PI, sender: PI) bool {
            if (@typeInfo(PI) == .int) return peer == me or peer == sender;
            return peer.eql(me) or peer.eql(sender);
        }

        fn eagerPush(self: *@This(), allocator: std.mem.Allocator, gossip: GossipPayload, sender: PI, out: *std.ArrayList(OutEvent(PI))) !void {
            for (self.eager_push_peers.keys()) |peer| {
                if (!peerIsSelfOrSender(peer, self.me, sender)) {
                    const cloned = try gossip.clone(allocator);
                    try appendSend(allocator, out, peer, .{ .gossip = cloned });
                }
            }
        }

        fn lazyPush(self: *@This(), allocator: std.mem.Allocator, gossip: GossipPayload, sender: PI, out: *std.ArrayList(OutEvent(PI))) !void {
            const round = gossip.round() orelse return;
            for (self.lazy_push_peers.keys()) |peer| {
                if (peerIsSender(peer, self.me, sender)) continue;
                if (self.config.max_lazy_push_entries == 0) {
                    self.dropped_lazy_push_entries += 1;
                    continue;
                }
                // Hard total-entry budget: evict the globally oldest queued
                // entry (smallest append sequence) before queueing a new one.
                while (self.lazy_push_entry_count >= self.config.max_lazy_push_entries) {
                    if (!self.evictOldestLazy(allocator)) break;
                }
                self.lazy_seq += 1;
                const gop = try self.lazy_push_queue.getOrPut(allocator, peer);
                if (!gop.found_existing) gop.value_ptr.* = .empty;
                try gop.value_ptr.append(allocator, .{ .seq = self.lazy_seq, .ihave = .{ .id = gossip.id, .round = round } });
                self.lazy_push_entry_count += 1;
            }
            if (!self.dispatch_timer_scheduled) {
                try out.append(allocator, .{ .schedule_timer = .{
                    .delay_ns = self.config.dispatch_timeout_ns,
                    .timer = .dispatch_lazy_push,
                } });
                self.dispatch_timer_scheduled = true;
            }
        }

        /// Oldest-first eviction from the lazy-push queue (hard budget).
        fn evictOldestLazy(self: *@This(), allocator: std.mem.Allocator) bool {
            var victim_peer: ?PI = null;
            var victim_index: usize = 0;
            var victim_seq: u64 = std.math.maxInt(u64);
            var it = self.lazy_push_queue.iterator();
            while (it.next()) |entry| {
                for (entry.value_ptr.items, 0..) |q, i| {
                    if (q.seq < victim_seq) {
                        victim_seq = q.seq;
                        victim_peer = entry.key_ptr.*;
                        victim_index = i;
                    }
                }
            }
            const peer = victim_peer orelse return false;
            const list = self.lazy_push_queue.getPtr(peer) orelse return false;
            if (victim_index < list.items.len) _ = list.orderedRemove(victim_index);
            if (self.lazy_push_entry_count > 0) self.lazy_push_entry_count -= 1;
            self.dropped_lazy_push_entries += 1;
            if (list.items.len == 0) {
                if (self.lazy_push_queue.fetchSwapRemove(peer)) |removed| {
                    var empty = removed.value;
                    empty.deinit(allocator);
                }
            }
            return true;
        }
    };
}

/// Peer-visible Plumtree outcome predicates. Driven by the in-file unit tests
/// and by `zig build gossip-sim` so the four floor-required ledger rows bind a
/// real executable observation (not a quota placeholder).
pub const Outcomes = struct {
    pub const Error = error{
        GraftTimerNotScheduled,
        GraftNotSentAfterTimeout,
        GraftSentAfterEagerDelivery,
        EagerPromotionMissing,
        StillLazyAfterRequest,
        DuplicateBroadcastRedelivered,
        IhaveOnKnownIdScheduledGraft,
        MissingMapNotKeyedByMessageId,
        OptimizeDidNotGraftFasterIhaveSender,
        OptimizeDidNotPruneSlowerGossipSender,
        OptimizeFiredBelowThreshold,
        HashIdentityCollision,
    };

    fn deinitOut(allocator: std.mem.Allocator, out: *std.ArrayList(OutEvent(u32))) void {
        for (out.items) |event| {
            if (event == .send_message) event.send_message.message.deinit(allocator);
        }
        out.clearRetainingCapacity();
    }

    fn scheduledGraft(out: []const OutEvent(u32), id: MessageId, delay_ns: u64) bool {
        for (out) |ev| {
            if (ev != .schedule_timer) continue;
            const st = ev.schedule_timer;
            if (st.delay_ns != delay_ns) continue;
            switch (st.timer) {
                .send_graft => |gid| if (std.mem.eql(u8, &gid, &id)) return true,
                else => {},
            }
        }
        return false;
    }

    fn findGraftTo(out: []const OutEvent(u32), peer: u32) ?Graft {
        for (out) |ev| {
            if (ev != .send_message) continue;
            if (ev.send_message.to != peer) continue;
            if (ev.send_message.message != .graft) continue;
            return ev.send_message.message.graft;
        }
        return null;
    }

    fn sentPruneTo(out: []const OutEvent(u32), peer: u32) bool {
        for (out) |ev| {
            if (ev != .send_message) continue;
            if (ev.send_message.to != peer) continue;
            if (ev.send_message.message == .prune) return true;
        }
        return false;
    }

    fn sentGossipTo(out: []const OutEvent(u32), peer: u32) bool {
        for (out) |ev| {
            if (ev != .send_message) continue;
            if (ev.send_message.to != peer) continue;
            if (ev.send_message.message == .gossip) return true;
        }
        return false;
    }

    fn emitCount(out: []const OutEvent(u32)) usize {
        var n: usize = 0;
        for (out) |ev| {
            if (ev == .emit_event) n += 1;
        }
        return n;
    }

    /// Lazy IHAVE schedules `graft_timeout_1_ns`; if eager gossip never arrives,
    /// the timer sends a GRAFT for that MessageId.
    pub fn missingMessageRequestTimeout(allocator: std.mem.Allocator) !void {
        const config = Config{};
        var state = State(u32).init(1, config, 1024, allocator);
        defer state.deinit(allocator);
        var out: std.ArrayList(OutEvent(u32)) = .empty;
        defer {
            deinitOut(allocator, &out);
            out.deinit(allocator);
        }

        const content = "timeout-payload";
        const id = messageIdFromContent(content);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 2,
            .message = .{ .ihave = &[_]IHave{.{ .id = id, .round = .{ .value = 1 } }} },
        } }, 0, &out);
        if (!scheduledGraft(out.items, id, config.graft_timeout_1_ns)) return error.GraftTimerNotScheduled;
        deinitOut(allocator, &out);

        try state.handle(allocator, .{ .timer_expired = .{ .send_graft = id } }, config.graft_timeout_1_ns, &out);
        const graft = findGraftTo(out.items, 2) orelse return error.GraftNotSentAfterTimeout;
        if (graft.id == null or !std.mem.eql(u8, &(graft.id.?), &id)) return error.GraftNotSentAfterTimeout;
        if (!state.eager_push_peers.contains(2)) return error.EagerPromotionMissing;
        deinitOut(allocator, &out);

        // Negative: after eager delivery, a leftover graft timer must not request again.
        var delivered = State(u32).init(1, config, 1024, allocator);
        defer delivered.deinit(allocator);
        try delivered.handle(allocator, .{ .recv_message = .{
            .from = 2,
            .message = .{ .ihave = &[_]IHave{.{ .id = id, .round = .{ .value = 1 } }} },
        } }, 0, &out);
        deinitOut(allocator, &out);
        try delivered.handle(allocator, .{ .recv_message = .{
            .from = 3,
            .message = .{ .gossip = .{
                .id = id,
                .content = content,
                .scope = .{ .swarm = .{ .value = 1 } },
            } },
        } }, 1, &out);
        deinitOut(allocator, &out);
        try delivered.handle(allocator, .{ .timer_expired = .{ .send_graft = id } }, config.graft_timeout_1_ns, &out);
        if (findGraftTo(out.items, 2) != null) return error.GraftSentAfterEagerDelivery;
    }

    /// A peer we had to GRAFT for content is moved onto the eager set; later
    /// swarm broadcasts go as full gossip, not IHAVE.
    pub fn lazyToEagerPromotion(allocator: std.mem.Allocator) !void {
        const config = Config{};
        var state = State(u32).init(1, config, 1024, allocator);
        defer state.deinit(allocator);
        var out: std.ArrayList(OutEvent(u32)) = .empty;
        defer {
            deinitOut(allocator, &out);
            out.deinit(allocator);
        }

        try state.addLazy(allocator, 2);
        if (!state.lazy_push_peers.contains(2)) return error.EagerPromotionMissing;

        const content = "promote-payload";
        const id = messageIdFromContent(content);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 2,
            .message = .{ .ihave = &[_]IHave{.{ .id = id, .round = .{ .value = 3 } }} },
        } }, 0, &out);
        deinitOut(allocator, &out);
        try state.handle(allocator, .{ .timer_expired = .{ .send_graft = id } }, config.graft_timeout_1_ns, &out);
        if (findGraftTo(out.items, 2) == null) return error.GraftNotSentAfterTimeout;
        if (!state.eager_push_peers.contains(2)) return error.EagerPromotionMissing;
        if (state.lazy_push_peers.contains(2)) return error.StillLazyAfterRequest;
        deinitOut(allocator, &out);

        try state.handle(allocator, .{ .broadcast = .{ .content = "next-broadcast", .scope = .swarm } }, 10, &out);
        if (!sentGossipTo(out.items, 2)) return error.EagerPromotionMissing;
        if (state.lazy_push_queue.contains(2)) return error.StillLazyAfterRequest;
    }

    /// MessageId (content hash) is the broadcast identity: IHAVE / missing-map
    /// / received-set key by it, so the same id is one broadcast.
    pub fn messageHashIdentity(allocator: std.mem.Allocator) !void {
        const config = Config{};
        var state = State(u32).init(1, config, 1024, allocator);
        defer state.deinit(allocator);
        var out: std.ArrayList(OutEvent(u32)) = .empty;
        defer {
            deinitOut(allocator, &out);
            out.deinit(allocator);
        }

        const content = "identity-payload";
        const id = messageIdFromContent(content);
        const id_again = messageIdFromContent(content);
        if (!std.mem.eql(u8, &id, &id_again)) return error.HashIdentityCollision;
        const other = messageIdFromContent("identity-payload-other");
        if (std.mem.eql(u8, &id, &other)) return error.HashIdentityCollision;

        try state.handle(allocator, .{ .recv_message = .{
            .from = 2,
            .message = .{ .gossip = .{
                .id = id,
                .content = content,
                .scope = .{ .swarm = .{ .value = 1 } },
            } },
        } }, 0, &out);
        if (emitCount(out.items) != 1) return error.DuplicateBroadcastRedelivered;
        deinitOut(allocator, &out);

        try state.handle(allocator, .{ .recv_message = .{
            .from = 3,
            .message = .{ .ihave = &[_]IHave{.{ .id = id, .round = .{ .value = 2 } }} },
        } }, 1, &out);
        if (scheduledGraft(out.items, id, config.graft_timeout_1_ns)) return error.IhaveOnKnownIdScheduledGraft;
        if (state.missing_messages.contains(id)) return error.IhaveOnKnownIdScheduledGraft;
        deinitOut(allocator, &out);

        try state.handle(allocator, .{ .recv_message = .{
            .from = 3,
            .message = .{ .gossip = .{
                .id = id,
                .content = content,
                .scope = .{ .swarm = .{ .value = 2 } },
            } },
        } }, 2, &out);
        if (emitCount(out.items) != 0) return error.DuplicateBroadcastRedelivered;
        if (!sentPruneTo(out.items, 3)) return error.DuplicateBroadcastRedelivered;
        deinitOut(allocator, &out);

        const missing_content = "missing-identity";
        const missing_id = messageIdFromContent(missing_content);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 2,
            .message = .{ .ihave = &[_]IHave{.{ .id = missing_id, .round = .{ .value = 1 } }} },
        } }, 3, &out);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 4,
            .message = .{ .ihave = &[_]IHave{.{ .id = missing_id, .round = .{ .value = 4 } }} },
        } }, 4, &out);
        const entries = state.missing_messages.get(missing_id) orelse return error.MissingMapNotKeyedByMessageId;
        if (entries.items.len != 2) return error.MissingMapNotKeyedByMessageId;
        var graft_timers: usize = 0;
        for (out.items) |ev| {
            if (ev != .schedule_timer) continue;
            switch (ev.schedule_timer.timer) {
                .send_graft => |gid| if (std.mem.eql(u8, &gid, &missing_id)) {
                    graft_timers += 1;
                },
                else => {},
            }
        }
        if (graft_timers != 1) return error.MissingMapNotKeyedByMessageId;
    }

    /// `optimizeTree` moves a faster previous IHAVE sender onto the eager path
    /// (round-delta ≥ `optimization_threshold`) and prunes the slower gossip sender.
    pub fn latencySelfOptimization(allocator: std.mem.Allocator) !void {
        const config = Config{};
        var state = State(u32).init(1, config, 1024, allocator);
        defer state.deinit(allocator);
        var out: std.ArrayList(OutEvent(u32)) = .empty;
        defer {
            deinitOut(allocator, &out);
            out.deinit(allocator);
        }

        // Below threshold: IHAVE round 2, gossip arrives at round 6 → fwd 7; 7-2=5 < 7.
        const slow_content = "opt-slow";
        const slow_id = messageIdFromContent(slow_content);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 2,
            .message = .{ .ihave = &[_]IHave{.{ .id = slow_id, .round = .{ .value = 2 } }} },
        } }, 0, &out);
        deinitOut(allocator, &out);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 3,
            .message = .{ .gossip = .{
                .id = slow_id,
                .content = slow_content,
                .scope = .{ .swarm = .{ .value = 6 } },
            } },
        } }, 1, &out);
        if (findGraftTo(out.items, 2) != null) return error.OptimizeFiredBelowThreshold;
        if (sentPruneTo(out.items, 3)) return error.OptimizeFiredBelowThreshold;
        deinitOut(allocator, &out);

        // Above threshold: IHAVE round 2, gossip arrives at round 9 → fwd 10; 10-2=8 ≥ 7.
        const fast_content = "opt-fast";
        const fast_id = messageIdFromContent(fast_content);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 2,
            .message = .{ .ihave = &[_]IHave{.{ .id = fast_id, .round = .{ .value = 2 } }} },
        } }, 2, &out);
        deinitOut(allocator, &out);
        try state.handle(allocator, .{ .recv_message = .{
            .from = 3,
            .message = .{ .gossip = .{
                .id = fast_id,
                .content = fast_content,
                .scope = .{ .swarm = .{ .value = 9 } },
            } },
        } }, 3, &out);
        const graft = findGraftTo(out.items, 2) orelse return error.OptimizeDidNotGraftFasterIhaveSender;
        if (graft.id != null) return error.OptimizeDidNotGraftFasterIhaveSender;
        if (!sentPruneTo(out.items, 3)) return error.OptimizeDidNotPruneSlowerGossipSender;
        if (!state.eager_push_peers.contains(2)) return error.OptimizeDidNotGraftFasterIhaveSender;
        if (!state.lazy_push_peers.contains(3)) return error.OptimizeDidNotPruneSlowerGossipSender;
    }
};

test "plumtree-missing-message-request-timeout" {
    try Outcomes.missingMessageRequestTimeout(std.testing.allocator);
}

test "plumtree-lazy-to-eager-promotion" {
    try Outcomes.lazyToEagerPromotion(std.testing.allocator);
}

test "plumtree-message-hash-identity" {
    try Outcomes.messageHashIdentity(std.testing.allocator);
}

test "plumtree-latency-self-optimization" {
    try Outcomes.latencySelfOptimization(std.testing.allocator);
}

test "optimize_tree" {
    const alloc = std.testing.allocator;
    const config = Config{};
    var state = State(u32).init(1, config, 1024, alloc);
    defer state.deinit(alloc);
    const now: u64 = 0;
    var io: std.ArrayList(OutEvent(u32)) = .empty;
    defer io.deinit(alloc);

    const content = "hi";
    const id = messageIdFromContent(content);
    try state.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .ihave = &[_]IHave{.{ .id = id, .round = .{ .value = 2 } }} } } }, now, &io);
    io.clearRetainingCapacity();

    try state.handle(alloc, .{ .recv_message = .{ .from = 3, .message = .{ .gossip = .{
        .id = id,
        .content = content,
        .scope = .{ .swarm = .{ .value = 6 } },
    } } } }, now, &io);
    try std.testing.expectEqual(@as(usize, 2), io.items.len);
    try std.testing.expect(io.items[0] == .schedule_timer);
    try std.testing.expect(io.items[1] == .emit_event);
    io.clearRetainingCapacity();

    const content2 = "hi2";
    const id2 = messageIdFromContent(content2);
    try state.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .ihave = &[_]IHave{.{ .id = id2, .round = .{ .value = 2 } }} } } }, now, &io);
    io.clearRetainingCapacity();

    try state.handle(alloc, .{ .recv_message = .{ .from = 3, .message = .{ .gossip = .{
        .id = id2,
        .content = content2,
        .scope = .{ .swarm = .{ .value = 9 } },
    } } } }, now, &io);
    try std.testing.expectEqual(@as(usize, 3), io.items.len);
    try std.testing.expect(io.items[0] == .send_message);
    try std.testing.expect(io.items[1] == .send_message);
    try std.testing.expect(io.items[2] == .emit_event);
}

test "dispatch lazy push chunks by iroh IHave max size" {
    const alloc = std.testing.allocator;
    var state = State(u32).init(1, .{}, 1023, alloc);
    defer state.deinit(alloc);

    const Queued = State(u32).QueuedIHave;
    var list = std.ArrayList(Queued).empty;
    errdefer list.deinit(alloc);
    for (0..30) |i| {
        var id = [_]u8{0} ** 32;
        id[31] = @intCast(i);
        try list.append(alloc, .{ .seq = i, .ihave = .{ .id = id, .round = .{ .value = std.math.maxInt(u16) } } });
    }
    state.lazy_push_entry_count = list.items.len;
    try state.lazy_push_queue.put(alloc, 2, list);
    state.dispatch_timer_scheduled = true;

    var io: std.ArrayList(OutEvent(u32)) = .empty;
    defer {
        for (io.items) |event| {
            if (event == .send_message) event.send_message.message.deinit(alloc);
        }
        io.deinit(alloc);
    }

    try state.onDispatchTimer(alloc, &io);
    try std.testing.expectEqual(@as(usize, 2), io.items.len);
    for (io.items) |event| {
        try std.testing.expect(event == .send_message);
        const encoded = try event.send_message.message.encode(alloc);
        defer alloc.free(encoded);
        try std.testing.expect(encoded.len <= state.max_message_size);
    }
}

fn checkGraftAllocationFailures(allocator: std.mem.Allocator) !void {
    var state = State(u32).init(1, .{}, 1024, allocator);
    defer state.deinit(allocator);
    const content = try allocator.dupe(u8, "cached-gossip");
    const id = messageIdFromContent(content);
    const payload = GossipPayload{ .id = id, .content = content, .scope = .{ .swarm = .{ .value = 1 } } };
    state.cache.insert(allocator, id, payload, 100) catch |err| {
        payload.deinit(allocator);
        return err;
    };
    var out = std.ArrayList(OutEvent(u32)).empty;
    defer {
        for (out.items) |event| if (event == .send_message) event.send_message.message.deinit(allocator);
        out.deinit(allocator);
    }
    try state.onGraft(allocator, 2, .{ .id = id, .round = .{ .value = 1 } }, &out);
}

test "outbound gossip ownership is transactional across allocation failures" {
    try std.testing.checkAllAllocationFailures(std.testing.allocator, checkGraftAllocationFailures, .{});
}

test "neighbors broadcast pushes only eager neighbors" {
    const alloc = std.testing.allocator;
    var state = State(u32).init(1, .{}, 1024, alloc);
    defer state.deinit(alloc);

    try state.addEager(alloc, 2);
    try state.addLazy(alloc, 3);

    var io: std.ArrayList(OutEvent(u32)) = .empty;
    defer {
        for (io.items) |event| {
            if (event == .send_message) event.send_message.message.deinit(alloc);
        }
        io.deinit(alloc);
    }

    try state.broadcast(alloc, "neighbor-only", .neighbors, 0, &io);
    try std.testing.expectEqual(@as(usize, 1), io.items.len);
    const sent = io.items[0].send_message;
    try std.testing.expectEqual(@as(u32, 2), sent.to);
    try std.testing.expect(sent.message == .gossip);
    try std.testing.expect(sent.message.gossip.scope == .neighbors);
    try std.testing.expectEqual(@as(usize, 0), state.cacheLen());
    try std.testing.expectEqual(@as(usize, 0), state.lazy_push_queue.count());
}

test "spoofed_messages_are_ignored" {
    const alloc = std.testing.allocator;
    const config = Config{};
    var state = State(u32).init(1, config, 1024, alloc);
    defer state.deinit(alloc);
    const now: u64 = 0;
    var io: std.ArrayList(OutEvent(u32)) = .empty;
    defer io.deinit(alloc);

    const content = "hello1";
    try state.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .gossip = .{
        .id = messageIdFromContent(content),
        .content = content,
        .scope = .{ .swarm = .{ .value = 1 } },
    } } } }, now, &io);
    try std.testing.expectEqual(@as(usize, 3), io.items.len);
    io.clearRetainingCapacity();

    const bad = "hello2";
    try state.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .gossip = .{
        .id = messageIdFromContent("foo"),
        .content = bad,
        .scope = .{ .swarm = .{ .value = 1 } },
    } } } }, now, &io);
    try std.testing.expectEqual(@as(usize, 0), io.items.len);
}

test "cache_is_evicted" {
    const alloc = std.testing.allocator;
    const config = Config{};
    var state = State(u32).init(1, config, 1024, alloc);
    defer state.deinit(alloc);
    var now: u64 = 0;
    var io: std.ArrayList(OutEvent(u32)) = .empty;
    defer io.deinit(alloc);

    const content = "hello1";
    try state.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .gossip = .{
        .id = messageIdFromContent(content),
        .content = content,
        .scope = .{ .swarm = .{ .value = 1 } },
    } } } }, now, &io);
    try std.testing.expectEqual(@as(usize, 1), state.cacheLen());

    now += std.time.ns_per_s;
    try state.handle(alloc, .{ .timer_expired = .evict_cache }, now, &io);
    try std.testing.expectEqual(@as(usize, 1), state.cacheLen());

    now += config.message_cache_retention_ns;
    try state.handle(alloc, .{ .timer_expired = .evict_cache }, now, &io);
    try std.testing.expectEqual(@as(usize, 0), state.cacheLen());
}

fn auditDeinitOut(allocator: std.mem.Allocator, out: *std.ArrayList(OutEvent(u32))) void {
    for (out.items) |ev| {
        if (ev == .send_message) ev.send_message.message.deinit(allocator);
    }
    out.clearRetainingCapacity();
}

test "audit: plumtree caches, missing and lazy queues stay within hard budgets" {
    const alloc = std.testing.allocator;
    const cfg = Config{
        .max_id_cache_entries = 4,
        .max_payload_cache_entries = 2,
        .max_payload_cache_bytes = 512,
        .max_missing_entries = 4,
        .max_lazy_push_entries = 3,
    };
    var st = State(u32).init(7, cfg, 4096, alloc);
    defer st.deinit(alloc);
    var out: std.ArrayList(OutEvent(u32)) = .empty;
    defer {
        auditDeinitOut(alloc, &out);
        out.deinit(alloc);
    }

    // Peer 1 eager (neighbor_up), peer 2 lazy (prune).
    try st.handle(alloc, .{ .neighbor_up = 1 }, 1_000, &out);
    auditDeinitOut(alloc, &out);
    try st.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .prune } }, 1_000, &out);
    auditDeinitOut(alloc, &out);

    // Flood unique broadcasts: payload cache (2 entries / 512 B), id cache (4
    // entries) and lazy-push queue (3 entries) all evict oldest-first.
    const B = 6;
    var buf: [16]u8 = undefined;
    for (0..B) |i| {
        const content = try std.fmt.bufPrint(&buf, "b{d}", .{i});
        try st.handle(alloc, .{ .broadcast = .{ .content = content, .scope = .swarm } }, 10_000 + i * 1_000, &out);
        auditDeinitOut(alloc, &out);
    }
    try std.testing.expect(st.cache.len() <= 2);
    try std.testing.expect(st.cached_payload_bytes <= 512);
    try std.testing.expectEqual(@as(usize, 4), st.evicted_payload_cache_entries);
    try std.testing.expect(st.evicted_payload_cache_bytes > 0);
    try std.testing.expect(st.received_messages.len() <= 4);
    try std.testing.expectEqual(@as(usize, 2), st.evicted_id_cache_entries);
    try std.testing.expectEqual(@as(usize, 3), st.lazy_push_entry_count);
    try std.testing.expectEqual(@as(usize, 3), st.dropped_lazy_push_entries);
    // Oldest-first: the surviving lazy entries are the last 3 broadcasts.
    {
        const list = st.lazy_push_queue.get(2).?.items;
        try std.testing.expectEqual(@as(usize, 3), list.len);
        for (list, 0..) |q, k| {
            const want = try std.fmt.bufPrint(&buf, "b{d}", .{k + B - 3});
            try std.testing.expectEqualSlices(u8, &messageIdFromContent(want), &q.ihave.id);
        }
    }
    // Oldest-first in the payload cache: the last two broadcasts remain.
    try std.testing.expect(st.cache.containsKey(messageIdFromContent("b5")));
    try std.testing.expect(st.cache.containsKey(messageIdFromContent("b4")));
    try std.testing.expect(!st.cache.containsKey(messageIdFromContent("b0")));

    // Payload BYTE budget binds before the entry budget: with room for 8
    // entries but only 512 bytes, each 300-byte content accounts as
    // 300 + 64 = 364 B, so two payloads (728 B) cannot coexist even though
    // 7 entry slots remain free. The byte budget must evict oldest-first and
    // keep the cache within 512 bytes.
    {
        const byte_cfg = Config{
            .max_id_cache_entries = 64,
            .max_payload_cache_entries = 8,
            .max_payload_cache_bytes = 512,
            .max_missing_entries = 64,
            .max_lazy_push_entries = 64,
        };
        var bst = State(u32).init(11, byte_cfg, 4096, alloc);
        defer bst.deinit(alloc);
        var bout: std.ArrayList(OutEvent(u32)) = .empty;
        defer {
            auditDeinitOut(alloc, &bout);
            bout.deinit(alloc);
        }
        var big: [300]u8 = undefined;
        var ids: [3]MessageId = undefined;
        for (0..3) |i| {
            @memset(&big, 'x');
            big[0] = @intCast('a' + i);
            ids[i] = messageIdFromContent(&big);
            try bst.handle(alloc, .{ .broadcast = .{ .content = &big, .scope = .swarm } }, 1_000 + i * 100, &bout);
            auditDeinitOut(alloc, &bout);
        }
        // Entry budget (8) never binds: the byte budget (512) leaves exactly
        // the newest 364-byte payload.
        try std.testing.expectEqual(@as(usize, 1), bst.cache.len());
        try std.testing.expectEqual(@as(usize, 364), bst.cached_payload_bytes);
        try std.testing.expect(bst.cached_payload_bytes <= 512);
        try std.testing.expectEqual(@as(usize, 2), bst.evicted_payload_cache_entries);
        try std.testing.expectEqual(@as(usize, 2 * 364), bst.evicted_payload_cache_bytes);
        try std.testing.expect(bst.cache.containsKey(ids[2]));
        try std.testing.expect(!bst.cache.containsKey(ids[0]));
        try std.testing.expect(!bst.cache.containsKey(ids[1]));

        // A single payload larger than the whole byte budget is refused
        // outright and does not displace the resident payload.
        var too_big: [500]u8 = undefined;
        @memset(&too_big, 'z');
        try bst.handle(alloc, .{ .broadcast = .{ .content = &too_big, .scope = .swarm } }, 1_400, &bout);
        auditDeinitOut(alloc, &bout);
        try std.testing.expectEqual(@as(usize, 1), bst.cache.len());
        try std.testing.expect(bst.cache.containsKey(ids[2]));
        try std.testing.expectEqual(@as(usize, 364), bst.cached_payload_bytes);
        try std.testing.expectEqual(@as(usize, 3), bst.evicted_payload_cache_entries);
        try std.testing.expectEqual(@as(usize, 2 * 364 + 564), bst.evicted_payload_cache_bytes);
    }

    // Missing-message flood: 10 unique IHave ids under a 4-entry budget.
    {
        var ihaves: [10]IHave = undefined;
        for (&ihaves, 0..) |*iv, i| {
            var m: MessageId = .{0} ** 32;
            m[0] = 0xE0;
            m[1] = @intCast(i);
            iv.* = .{ .id = m, .round = .{ .value = 1 } };
        }
        try st.handle(alloc, .{ .recv_message = .{ .from = 1, .message = .{ .ihave = &ihaves } } }, 30_000, &out);
        auditDeinitOut(alloc, &out);
        try std.testing.expectEqual(@as(usize, 4), st.missing_entry_count);
        try std.testing.expectEqual(@as(usize, 6), st.dropped_missing_entries);
        try std.testing.expectEqual(@as(usize, 4), st.missing_messages.count());
        try std.testing.expect(st.graft_timer_scheduled.count() <= 4);
        // Oldest-first: ids 0..5 evicted, ids 6..9 remain.
        for (0..10) |i| {
            var m: MessageId = .{0} ** 32;
            m[0] = 0xE0;
            m[1] = @intCast(i);
            try std.testing.expectEqual(i >= 6, st.missing_messages.contains(m));
        }
    }

    // Continued protocol progress after the floods: a fresh gossip payload is
    // still delivered (emit_event present in the output).
    {
        const content = "progress-after-flood";
        const id = messageIdFromContent(content);
        try st.handle(alloc, .{ .recv_message = .{ .from = 1, .message = .{ .gossip = .{
            .id = id,
            .content = content,
            .scope = .{ .swarm = .{ .value = 0 } },
        } } } }, 40_000, &out);
        var delivered = false;
        for (out.items) |ev| {
            if (ev == .emit_event) delivered = true;
        }
        try std.testing.expect(delivered);
        auditDeinitOut(alloc, &out);
    }
}

test "audit: plumtree missing-entry counter tracks every removal path" {
    const alloc = std.testing.allocator;
    const cfg = Config{
        .max_missing_entries = 4,
        .max_id_cache_entries = 16,
        .max_payload_cache_entries = 8,
    };
    var st = State(u32).init(21, cfg, 4096, alloc);
    defer st.deinit(alloc);
    var out: std.ArrayList(OutEvent(u32)) = .empty;
    defer {
        auditDeinitOut(alloc, &out);
        out.deinit(alloc);
    }
    // Resync check: the counter always equals the sum of live list lengths.
    const resync = struct {
        fn check(s: *State(u32)) !void {
            var total: usize = 0;
            var it = s.missing_messages.iterator();
            while (it.next()) |e| total += e.value_ptr.items.len;
            try std.testing.expectEqual(total, s.missing_entry_count);
        }
    }.check;

    const id_a = messageIdFromContent("missing-a");
    const id_b = messageIdFromContent("missing-b");
    const id_c = messageIdFromContent("missing-c");
    const id_d = messageIdFromContent("missing-d");

    // Peers 1 and 2 announce A (two entries for one id), peer 2 announces B.
    try st.handle(alloc, .{ .recv_message = .{ .from = 1, .message = .{ .ihave = &[_]IHave{.{ .id = id_a, .round = .{ .value = 1 } }} } } }, 10, &out);
    try st.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .ihave = &[_]IHave{.{ .id = id_a, .round = .{ .value = 2 } }} } } }, 11, &out);
    try st.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .ihave = &[_]IHave{.{ .id = id_b, .round = .{ .value = 1 } }} } } }, 12, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 3), st.missing_entry_count);
    try resync(&st);

    // Gossip delivery of A removes its whole two-entry list: the counter drops
    // by the list length.
    try st.handle(alloc, .{ .recv_message = .{ .from = 1, .message = .{ .gossip = .{
        .id = id_a,
        .content = "missing-a",
        .scope = .{ .swarm = .{ .value = 0 } },
    } } } }, 13, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 1), st.missing_entry_count);
    try resync(&st);

    // Graft pop on B: the popped entry is decremented.
    try st.handle(alloc, .{ .timer_expired = .{ .send_graft = id_b } }, 20, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 0), st.missing_entry_count);
    try resync(&st);

    // Two entries for C, popped one by one by graft timers.
    try st.handle(alloc, .{ .recv_message = .{ .from = 1, .message = .{ .ihave = &[_]IHave{.{ .id = id_c, .round = .{ .value = 1 } }} } } }, 30, &out);
    try st.handle(alloc, .{ .recv_message = .{ .from = 2, .message = .{ .ihave = &[_]IHave{.{ .id = id_c, .round = .{ .value = 2 } }} } } }, 31, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 2), st.missing_entry_count);
    try st.handle(alloc, .{ .timer_expired = .{ .send_graft = id_c } }, 40, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 1), st.missing_entry_count);
    try resync(&st);
    try st.handle(alloc, .{ .timer_expired = .{ .send_graft = id_c } }, 50, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 0), st.missing_entry_count);
    try resync(&st);

    // Neighbor-down removal path also stays in sync.
    try st.handle(alloc, .{ .recv_message = .{ .from = 3, .message = .{ .ihave = &[_]IHave{.{ .id = id_d, .round = .{ .value = 1 } }} } } }, 60, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 1), st.missing_entry_count);
    try st.handle(alloc, .{ .neighbor_down = 3 }, 61, &out);
    auditDeinitOut(alloc, &out);
    try std.testing.expectEqual(@as(usize, 0), st.missing_entry_count);
    try resync(&st);
}
