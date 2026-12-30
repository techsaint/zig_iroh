//! QUIC-backed gossip network driver over real transport.Connection uni-streams.
const std = @import("std");
const builtin = @import("builtin");
// Fork-isolation S2: the transport surface + engine-select factory arrive
// through the named DOOR module (legacy-backed until the S6/S7 cutover).
const transport = @import("transport");
const factory = @import("transport").factory;
const product_flags = @import("../product_flags.zig");
const key = @import("../key.zig");
const types = @import("types.zig");
const state = @import("proto/state.zig");
const frame = @import("frame.zig");
const util = @import("util.zig");
const net = @import("net.zig");
const postcard = @import("postcard.zig");
const metrics_mod = @import("metrics.zig");

const GOSSIP_ALPN: [:0]const u8 = "/iroh-gossip/1";
const GossipPrng = std.Random.ChaCha;
pub const TopicId = types.TopicId;
pub const NodeId = key.NodeId;
pub const Scope = types.Scope;
pub const StreamHeader = types.StreamHeader;

pub const Error = error{
    PeerAddrUnknown,
    HangWatchdog,
    PumpLimit,
    InvalidConfiguration,
    CommandChannelFull,
    PendingDialQueueFull,
    /// F8/A2: node-wide inbound retained-byte budget exceeded.
    InboundBufferBudgetExceeded,
    /// F15: the dedicated pump-owner thread could not be spawned.
    PumpThreadSpawnFailed,
    /// C: an outbound message would go over the per-connection or node-wide
    /// waiting-byte limit (handled as a failed write: the connection ends).
    OutboundBudgetExceeded,
} || transport.Error || frame.Error || postcard.Error || std.mem.Allocator.Error;

const hang_watchdog_ns: u64 = 30 * std.time.ns_per_s;

pub const Received = struct {
    topic: TopicId,
    content: []const u8,
    delivered_from: NodeId,
    scope: types.DeliveryScope,

    pub fn deinit(self: Received, allocator: std.mem.Allocator) void {
        allocator.free(self.content);
    }
};

/// Peer-observable topic events surfaced for the public GossipApi event stream.
/// Distinct from the protocol-internal topic.Event — this queue is the user-facing
/// fanout (NeighborUp/Down/Received). Lag signaling is owned by the API layer's
/// per-subscriber capacity, not this global inbox.
pub const UserEvent = union(enum) {
    neighbor_up: struct { topic: TopicId, peer: NodeId },
    neighbor_down: struct { topic: TopicId, peer: NodeId },
    received: Received,

    pub fn deinit(self: UserEvent, allocator: std.mem.Allocator) void {
        switch (self) {
            .received => |r| r.deinit(allocator),
            else => {},
        }
    }
};

/// L8 FR2 item 3: fixed cost charged per live inbound stream entry on top of
/// its retained buffer capacity — the map entry, key, and bookkeeping an open
/// stream costs even while it buffers zero bytes. The byte budget charges what
/// an entry costs, not only its buffered bytes.
pub const inbound_stream_entry_overhead: usize = 128;

pub const Options = struct {
    protocol: state.Config = .{},
    endpoint: factory.Options = .{},
    max_received_messages: usize = 2048,
    max_user_events: usize = 4096,
    max_inbox_messages: usize = 1024,
    /// Bound on protocol command-style dispatches that may queue while a dial is in flight
    /// (Zig stand-in for iroh-gossip's actor command-channel capacity).
    command_channel_capacity: usize = 128,
    max_pending_dial_messages: usize = 64,
    /// Bound on the total number of messages queued for a dial over ALL peers
    /// (the per-peer bound is `max_pending_dial_messages`). Bounds the memory
    /// an arbitrary number of unknown peers can hold in the pending queues:
    /// 1024 messages at the default 4 KiB max message is at most ~4 MiB.
    max_pending_dial_total_messages: usize = 1024,
    /// Bound on the number of peers that may have a dial wanted or in flight
    /// (the dial-state map). Keeps the dial queue and its bookkeeping bounded
    /// even for peers with no queued message (e.g. connectTo).
    max_pending_dial_peers: usize = 256,
    /// Says only who runs wanted dials; no method of this Node ever dials by
    /// itself. false (default: a Node used alone — tests, simulations, the
    /// interop peer) runs them inline on the caller's thread at the end of
    /// connectTo, join, the other commands and pump (see runInlineDials). true
    /// (GossipApi) runs them in Core's tasks via beginNextDial/dialAddr/
    /// finishDial, never under the actor lock.
    async_dial: bool = false,
    max_inbound_frames_per_peer_per_pump: usize = 64,
    inbound_chunk_buffer_size: usize = 16 * 1024,
    /// Node-wide retained-byte budget across ALL inbound streams (L8 FR2 item
    /// 3): the memory limit. Charged per stream entry as
    /// `inbound_stream_entry_overhead` plus the entry's retained bytes — what
    /// an entry costs, not only its buffered payload. `null` selects the
    /// default: 16 MiB, but never less than one maximum-size frame
    /// (`inbound_stream_entry_overhead + 4 + max_message_size`), so a legal
    /// maximum-size frame always fits with the limits left at their defaults.
    /// An explicit value below one maximum-size frame is refused with
    /// `error.InvalidConfiguration` in `initOptions`.
    max_inbound_stream_bytes: ?usize = null,
    /// Per-peer share of the inbound retained-byte budget: any single peer's
    /// streams together never retain more than this, so one peer cannot use
    /// up the byte budget other peers need — no matter how many connections
    /// or partial-frame streams it opens. `null` selects the default: 2 MiB,
    /// scaled up the same way as the node-wide budget so one maximum-size
    /// frame always fits. An explicit value below one maximum-size frame is
    /// refused with `error.InvalidConfiguration` in `initOptions`.
    max_inbound_peer_stream_bytes: ?usize = null,
    /// Bound on remembered rejected inbound streams (L8 FR2 item 4: the
    /// drop-not-parse memory). Must be non-zero or `initOptions` fails.
    max_rejected_inbound_streams: usize = 1024,
    max_learned_peers: usize = 4096,
    learned_peer_retention_ns: u64 = 5 * 60 * std.time.ns_per_s,
    learned_peer_eviction_interval_ns: u64 = 30 * std.time.ns_per_s,
    /// C: bytes waiting in gossip's own outbound queues for one connection
    /// (all its streams together). `null` selects the default: 4 MiB, never
    /// less than the first message of a stream needs when it has the maximum
    /// size (its frame and the stream's header frame), so a legal message
    /// always fits into an empty queue. A smaller explicit value is refused
    /// with `error.InvalidConfiguration` in `initOptions`. A message that does
    /// not fit ends the connection the way a failed write does. The engine
    /// holds up to 1 MiB more for each stream that is being sent.
    max_outbound_peer_bytes: ?usize = null,
    /// C: bytes waiting across all connections of the node. `null` selects
    /// the default: 64 MiB (with the same lower limit). When a message would
    /// go over it, the peer that holds the most gives way: first what is stuck
    /// on a connection it has replaced, then its connections.
    max_outbound_node_bytes: ?usize = null,
    /// C: no progress — bytes are waiting and the engine has taken none of
    /// them for this long: the pump ends the connection and reports the peer.
    /// On a connection that is only kept for reading it gives up the stream.
    /// Must be non-zero (`error.InvalidConfiguration`).
    outbound_stall_ns: u64 = 30 * std.time.ns_per_s,
    /// D: a neighbour of the broadcast topic with more than this waiting
    /// slows the sender down before the broadcast goes on.
    outbound_slow_bytes: usize = 1 * 1024 * 1024,
    /// D: at most this long for one broadcast call (default 10 s); after it
    /// the neighbours still over `outbound_slow_bytes` are dropped and the
    /// broadcast goes on.
    outbound_wait_ns: u64 = 10 * std.time.ns_per_s,
};

const InboundStreamKey = struct {
    peer: NodeId,
    stream_id: u64,
    /// Which connection the stream arrived on: the connection's installation
    /// epoch (`next_conn_epoch`). Two connections to one peer (the active one
    /// and one kept for reading, or two successive connections from the same
    /// peer) may use the same stream number, so the epoch is part of the
    /// identity and removing the streams of one connection is a plain field
    /// comparison. Defaults to 0 for direct chunk tests that have no
    /// connection.
    conn_epoch: u64 = 0,
};

const OutboundStreamKey = struct {
    peer: NodeId,
    topic: TopicId,
};

/// Test-only deterministic pause gate (L8 FR1 F14): a dial task publishes
/// `reached` and spins until `release`, proving the actor mutex is not held
/// across the blocking dial. Gated behind `builtin.is_test` (check-only
/// decision, FR1): absent from production builds.
///
/// Extended for the gossip dial tests: `reached_count` counts dials that
/// reached the gate (dial places in use), `skip_peer` lets one peer (the live
/// one) pass untouched, `fail` makes a released dial return an error without
/// touching the transport, and `hold_after_release_ms` gives each released
/// dial a fixed duration so a close that waits for several dials can be shown
/// to wait for them concurrently rather than one after another.
pub const DialGate = if (builtin.is_test) struct {
    reached: std.atomic.Value(bool) = .init(false),
    release: std.atomic.Value(bool) = .init(false),
    fail: std.atomic.Value(bool) = .init(false),
    reached_count: std.atomic.Value(u32) = .init(0),
    skip_peer: ?NodeId = null,
    hold_after_release_ms: u64 = 0,

    pub fn pause(self: *@This(), io: std.Io) void {
        _ = self.reached_count.fetchAdd(1, .acq_rel);
        self.reached.store(true, .release);
        while (!self.release.load(.acquire)) io.sleep(.fromMilliseconds(1), .awake) catch {};
        if (self.hold_after_release_ms > 0) {
            io.sleep(std.Io.Duration.fromMilliseconds(@intCast(self.hold_after_release_ms)), .awake) catch {};
        }
    }
} else void;

/// A2 H5: a long-lived outbound stream retains its caller-owned writer adapter
/// AND its staging buffer together. The buffer is a separate heap allocation
/// (the map value may move on rehash; the adapter's `interface.buffer` slice
/// points at the heap allocation, never into the map entry).
///
/// Slow-reader (B): the encoded frames wait in the stream's own queue, in
/// order, and are handed to the engine with the non-waiting `sendSome`
/// (`outbound_handover_max_held` waiting bytes per stream). The 16 KiB staging
/// buffer is not needed any more: the adapter is only the (empty) writer
/// argument `sendQueueFinish` takes, so its buffer is as small as the
/// transport allows (1 byte).
const OutboundStream = struct {
    stream: transport.SendStream,
    adapter: transport.SendWriter,
    buffer: []u8,
    /// Encoded frames waiting to be handed over, in order. Frames
    /// [0..queue_head) were fully handed and freed; the head frame may be
    /// partially handed (`head_offset`).
    queue: std.ArrayListUnmanaged([]u8) = .empty,
    queue_head: usize = 0,
    head_offset: usize = 0,
    /// Bytes still in `queue` (not yet handed to the engine).
    queued_bytes: usize = 0,
    /// The end of the stream comes after the last queued byte.
    end_after: bool = false,
    /// `sendQueueFinish` was called for this stream.
    finish_queued: bool = false,

    fn create(allocator: std.mem.Allocator, stream: transport.SendStream) !OutboundStream {
        const buffer = try allocator.alloc(u8, 1);
        return .{ .stream = stream, .adapter = stream.writer(buffer), .buffer = buffer };
    }

    fn destroy(self: *OutboundStream, allocator: std.mem.Allocator) void {
        for (self.queue.items[self.queue_head..]) |frame_bytes| allocator.free(frame_bytes);
        self.queue.deinit(allocator);
        self.queue = .empty;
        self.queue_head = 0;
        self.head_offset = 0;
        self.queued_bytes = 0;
        allocator.free(self.buffer);
        self.buffer = &.{};
    }
};

/// B: most bytes of one stream the engine holds waiting at a time (the
/// `max_held` argument of `sendSome`).
const outbound_handover_max_held: usize = 1024 * 1024;

/// The first frame of every outbound stream: length prefix and topic.
const stream_header_frame_len: usize = 4 + @sizeOf(TopicId);

/// C: which limit dropped a neighbour (counted in `metrics.zig`).
pub const OutboundDropKind = enum { peer_bytes, node_bytes, stall, slow };

/// Hard cap on connections kept for reading (one per peer). The oldest kept
/// connection goes when a new one would exceed the cap.
const max_draining_connections: usize = 64;

/// Time a peer gets to receive the protocol's good-bye (`ShuffleReply`,
/// `Disconnect`) and acknowledge the end of its streams after
/// `disconnect_peer` (upstream waits 5 s for its streams to finish).
const disconnect_peer_grace_ns: u64 = 5 * std.time.ns_per_s;

/// State of a wanted or in-flight dial for one peer.
const DialState = enum {
    /// The user named this peer (connectTo, join bootstrap): served before
    /// learned peers, most recently named first.
    wanted_named,
    /// sendWire wants a dial because the protocol has a message for a peer
    /// with no live connection: served after named peers, FIFO.
    wanted_learned,
    in_flight,
    /// In-flight dial for a peer whose connection came up while the dial ran
    /// (the peer dialled us). Remembered so `finishDial` does not report the
    /// peer away a second time if that connection is gone by then.
    in_flight_came_up,
};

/// One dial request handed to the owner (GossipApi.Core, or runInlineDials
/// for a Node used alone) to dial via dialAddr and hand back to finishDial.
pub const DialRequest = struct {
    peer: NodeId,
    /// Owned by the caller: free with the node's allocator.
    addr: transport.NodeAddr,
    /// `next_conn_epoch` when the dial started: a connection installed at or
    /// after it came up while this dial ran (finishDial's failure rule).
    epoch_watermark: u64,
};

/// A connection that is not used for sending any more and is kept for
/// READING only until the peer closes it or it is lost, with everything
/// readable on it delivered (upstream `PeerState::other_conns`). Never used
/// for sending. Operation A puts a connection here; operation B ends it.
/// `deadline_ns` (a `nowNs` value) is the protocol's `disconnect_peer` time
/// limit; null means no limit.
const DrainingConnection = struct {
    peer: NodeId,
    connection: transport.Connection,
    conn_epoch: u64,
    deadline_ns: ?u64 = null,
};

/// An outbound stream whose end was queued without waiting (operation A) and
/// that the transport has not acknowledged yet. The pump polls it
/// (`sendPollFinishComplete`) and destroys it when that says complete or
/// fails, because noq gives the stream's place back only then. It belongs to
/// the connection it was sent on (`conn_epoch`): operation B ends it with
/// that connection at the latest.
const FinishingStream = struct {
    peer: NodeId,
    conn_epoch: u64,
    out: OutboundStream,
    /// Only for a stream on a kept connection that still has bytes waiting:
    /// when the engine last took some (a `nowNs` value, 0 = not looked at yet).
    progress_ns: u64 = 0,
};

const PeerConnection = struct {
    connection: transport.Connection,
    conn_epoch: u64,
    /// C: when this connection last had waiting bytes and the engine took
    /// none; 0 = nothing waiting (or just took some). A `nowNs` value.
    outbound_progress_ns: u64 = 0,
};

const InboundStreamState = struct {
    topic: ?TopicId = null,
    buffer: std.ArrayList(u8) = .empty,
    /// FIN observed on this stream. The stream ends when its buffer is empty;
    /// the FIN may arrive in an earlier round than the last buffered frame.
    fin: bool = false,
    /// True while buffered complete frames are waiting for a later round
    /// (the per-round frame limit or a full inbox stopped decoding early).
    /// Counted in `Node.inbound_decode_pending`.
    queued_for_decode: bool = false,

    fn deinit(self: *InboundStreamState, allocator: std.mem.Allocator) void {
        self.buffer.deinit(allocator);
        self.* = .{};
    }
};

const FrameSlice = struct {
    body: []const u8,
    total_len: usize,
};

fn readFrameSlice(bytes: []const u8, limit: usize) Error!?FrameSlice {
    if (bytes.len < 4) return null;
    const len: usize = @intCast(std.mem.readInt(u32, bytes[0..4], .big));
    if (frame.exceedsReadMax(len, limit)) return error.MessageTooLarge;
    if (bytes.len - 4 < len) return null;
    return .{
        .body = bytes[4..][0..len],
        .total_len = 4 + len,
    };
}

/// B: one encoded frame (BE u32 length prefix + body), with the exclusive
/// write max checked before anything is allocated. Same bytes as
/// `frame.writeFrameLimited` puts on the wire.
fn encodeFrameBytes(allocator: std.mem.Allocator, body: []const u8, max_message_size: usize) frame.Error![]u8 {
    if (frame.exceedsWriteMax(body.len, max_message_size)) return error.MessageTooLarge;
    const buf = try allocator.alloc(u8, 4 + body.len);
    std.mem.writeInt(u32, buf[0..4], @intCast(body.len), .big);
    @memcpy(buf[4..], body);
    return buf;
}

fn encodePeerData(allocator: std.mem.Allocator, direct_address: std.Io.net.IpAddress) ![]u8 {
    var writer = postcard.Writer.init();
    defer writer.deinit(allocator);

    // Rust AddrInfo { relay_url: None, direct_addresses: { direct_address } }.
    try writer.writeByte(allocator, 0);
    try writer.writeVarintUsize(allocator, 1);
    switch (direct_address) {
        .ip4 => |address| {
            try writer.writeEnumDiscriminant(allocator, 0);
            try writer.writeFixed(allocator, &address.bytes);
            try writer.writeVarintU16(allocator, address.port);
        },
        .ip6 => |address| {
            try writer.writeEnumDiscriminant(allocator, 1);
            try writer.writeFixed(allocator, &address.bytes);
            try writer.writeVarintU16(allocator, address.port);
        },
    }
    return allocator.dupe(u8, writer.written());
}

fn decodePeerData(allocator: std.mem.Allocator, peer: NodeId, data: []const u8) !transport.NodeAddr {
    if (data.len == 0) return transport.NodeAddr.new(peer);

    var reader = postcard.Reader.init(data);
    var addrs = std.ArrayList(transport.TransportAddr).empty;
    defer {
        for (addrs.items) |address| address.deinit(allocator);
        addrs.deinit(allocator);
    }

    switch (try reader.readByte()) {
        0 => {},
        1 => {
            const text = try reader.readBytes(allocator);
            defer allocator.free(text);
            var relay = try transport.RelayUrl.parse(allocator, text);
            errdefer relay.deinit(allocator);
            try addrs.append(allocator, .{ .relay = relay });
        },
        else => return error.InvalidOptionTag,
    }

    const direct_count = try reader.readVarintUsize();
    for (0..direct_count) |_| {
        const address: std.Io.net.IpAddress = switch (try reader.readEnumDiscriminant()) {
            0 => .{ .ip4 = .{
                .bytes = try reader.readFixed(4),
                .port = try reader.readVarintU16(),
            } },
            1 => .{ .ip6 = .{
                .bytes = try reader.readFixed(16),
                .port = try reader.readVarintU16(),
            } },
            else => return error.InvalidOptionTag,
        };
        try addrs.append(allocator, .{ .ip = address });
    }
    return transport.NodeAddr.fromParts(allocator, peer, addrs.items);
}

fn dropLearnedPeerMaps(
    allocator: std.mem.Allocator,
    peer_addrs: *std.AutoHashMapUnmanaged(NodeId, transport.NodeAddr),
    learned_updates: *std.AutoHashMapUnmanaged(NodeId, u64),
    peer: NodeId,
) void {
    _ = learned_updates.remove(peer);
    if (peer_addrs.fetchRemove(peer)) |removed| {
        var expired = removed.value;
        expired.deinit(allocator);
    }
}

fn peerBytesLess(a: NodeId, b: NodeId) bool {
    return std.mem.order(u8, &a.bytes, &b.bytes) == .lt;
}

/// One-pass learned-peer sweep (T4-10): expired entries and over-limit
/// entries are collected in a single scan and removed afterwards; the previous
/// implementation restarted the whole iterator after every removed peer
/// (O(n^2) on a mass expiry). Deterministic eviction: oldest update first,
/// ties broken by peer-id byte order.
fn evictLearnedPeerMaps(
    allocator: std.mem.Allocator,
    peer_addrs: *std.AutoHashMapUnmanaged(NodeId, transport.NodeAddr),
    learned_updates: *std.AutoHashMapUnmanaged(NodeId, u64),
    now: u64,
    retention_ns: u64,
    max_learned: usize,
    enforce_limit: bool,
) !void {
    var victims: std.ArrayListUnmanaged(NodeId) = .empty;
    defer victims.deinit(allocator);

    var it = learned_updates.iterator();
    while (it.next()) |entry| {
        if (now -| entry.value_ptr.* > retention_ns) {
            try victims.append(allocator, entry.key_ptr.*);
        }
    }
    for (victims.items) |peer| dropLearnedPeerMaps(allocator, peer_addrs, learned_updates, peer);

    if (!enforce_limit) return;
    if (max_learned == 0) {
        victims.clearRetainingCapacity();
        var all = learned_updates.keyIterator();
        while (all.next()) |peer| try victims.append(allocator, peer.*);
        for (victims.items) |peer| dropLearnedPeerMaps(allocator, peer_addrs, learned_updates, peer);
        return;
    }
    if (learned_updates.count() < max_learned) return;

    // Same boundary as the previous pre-insert loop (`while count >= max`):
    // keep at most max_learned - 1 so one insert fits.
    const Pair = struct { peer: NodeId, update: u64 };
    var live: std.ArrayListUnmanaged(Pair) = .empty;
    defer live.deinit(allocator);
    var lit = learned_updates.iterator();
    while (lit.next()) |entry| try live.append(allocator, .{ .peer = entry.key_ptr.*, .update = entry.value_ptr.* });
    std.mem.sort(Pair, live.items, {}, struct {
        fn lessThan(_: void, a: Pair, b: Pair) bool {
            if (a.update != b.update) return a.update < b.update;
            return peerBytesLess(a.peer, b.peer);
        }
    }.lessThan);
    const target_max = max_learned - 1;
    const excess = learned_updates.count() - target_max;
    for (live.items[0..@min(excess, live.items.len)]) |p| {
        dropLearnedPeerMaps(allocator, peer_addrs, learned_updates, p.peer);
    }
}

pub const Node = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    endpoint: factory.AnyEndpoint,
    transport: transport.Transport,
    id: NodeId,
    protocol: state.State(NodeId, GossipPrng),
    peer_data: []u8,
    max_message_size: usize,
    max_received_messages: usize,
    max_user_events: usize,
    dropped_received_messages: usize = 0,
    dropped_user_events: usize = 0,
    max_inbox_messages: usize,
    command_channel_capacity: usize,
    max_pending_dial_messages: usize,
    max_pending_dial_total_messages: usize,
    max_pending_dial_peers: usize,
    /// True when dials are run by the owner (GossipApi) instead of inline on
    /// the calling thread (standalone Node use: tests, simulations, interop).
    async_dial: bool,
    /// Messages currently queued in `pending_dial` over all peers.
    pending_dial_total_messages: usize = 0,
    /// Commands accepted since the last pump (Zig stand-in for a bounded actor channel).
    commands_since_pump: usize = 0,
    /// Set by pump: the last pump observed real work (accepted connection,
    /// inbound frames, fired timer, or a non-empty inbox). Lets cooperative
    /// pump loops sleep only when the actor is genuinely idle (lane-05 H2).
    last_pump_active: bool = false,
    max_inbound_frames_per_peer_per_pump: usize,
    /// F8/A2 + L8 FR2 item 3: node-wide retained inbound byte budget — the
    /// memory limit. There is NO node-wide stream COUNT: an honest node with
    /// 100 topics and 5 neighbours holds 500 open streams. Charged per entry
    /// as `inbound_stream_entry_overhead` + the entry's retained bytes
    /// (buffers are shrunk tight at every settle point, so retained bytes are
    /// memory actually held). The stream whose growth would exceed the budget
    /// is rejected and its state released; established streams are never
    /// evicted for it.
    max_inbound_stream_bytes: usize = 16 * 1024 * 1024,
    /// L8 FR2 item 3: per-peer share of the retained-byte budget. One peer —
    /// over as many connections and partial-frame streams as it can hold —
    /// cannot use up the byte budget other peers need.
    max_inbound_peer_stream_bytes: usize = 2 * 1024 * 1024,
    /// Retained cost currently held across `inbound_streams` (invariant:
    /// equals the sum of every entry's `inbound_stream_entry_overhead` +
    /// `buffer.items.len`).
    inbound_stream_bytes: usize = 0,
    /// Number of inbound streams with `queued_for_decode` set (complete frames
    /// buffered for a later round). Zero on the common path: the per-connection
    /// drain scan is skipped entirely while nothing is queued.
    inbound_decode_pending: usize = 0,
    /// Per-peer retained-cost totals backing the per-peer share (invariant:
    /// the per-peer entries sum to `inbound_stream_bytes`; zero entries are
    /// removed).
    inbound_peer_bytes: std.AutoHashMapUnmanaged(NodeId, usize) = .empty,
    /// L8 FR2 item 4: inbound streams rejected for a frame/budget error stay
    /// rejected — their later bytes are dropped, never parsed. Insertion
    /// ordered, bounded by `max_rejected_inbound_streams`; a forgotten
    /// rejection means the stream's later bytes are parsed again (and error
    /// again). Eviction removes the oldest entry of the peer with the MOST
    /// rejections (ties go to the peer doing the adding, FR3 item 2), so a
    /// peer with fewer rejections than the adder keeps every one of its
    /// own. An entry goes away when the stream ends (FIN), is reset, or
    /// the peer leaves.
    rejected_inbound_streams: std.ArrayListUnmanaged(InboundStreamKey) = .empty,
    /// Per-peer live rejection counts backing biggest-consumer eviction.
    rejected_inbound_peer_counts: std.AutoHashMapUnmanaged(NodeId, usize) = .empty,
    max_rejected_inbound_streams: usize = 1024,
    /// F17: cap on learned addresses merged per peer.
    max_learned_addrs_per_peer: usize = 16,
    max_learned_peers: usize,
    learned_peer_retention_ns: u64,
    learned_peer_eviction_interval_ns: u64,
    next_learned_peer_eviction_ns: u64 = 0,
    alpn: [:0]const u8,

    connections: std.AutoHashMapUnmanaged(NodeId, PeerConnection),
    peer_addrs: std.AutoHashMapUnmanaged(NodeId, transport.NodeAddr),
    learned_peer_updates: std.AutoHashMapUnmanaged(NodeId, u64),
    /// Peers with a dial wanted or in flight. One dial per peer at a time.
    /// Named peers wait in `dial_stack` (LIFO: the newest user-named peer
    /// first), learned peers in `dial_queue` (FIFO); a peer upgraded from
    /// learned to named stays in both and is skipped from the stale one.
    dial_state: std.AutoHashMapUnmanaged(NodeId, DialState) = .empty,
    dial_stack: std.ArrayListUnmanaged(NodeId) = .empty,
    dial_queue: std.ArrayListUnmanaged(NodeId) = .empty,
    dial_queue_head: usize = 0,
    /// Connections kept for reading only (see DrainingConnection).
    draining_connections: std.ArrayListUnmanaged(DrainingConnection) = .empty,
    /// Outbound streams whose end is queued but not yet acknowledged (see
    /// FinishingStream); polled in the pump and ended with their connection.
    finishing_streams: std.ArrayListUnmanaged(FinishingStream) = .empty,
    pending_dial: std.AutoHashMapUnmanaged(NodeId, std.ArrayList(types.WireMessage(NodeId))),
    inbound_streams: std.AutoHashMapUnmanaged(InboundStreamKey, InboundStreamState),
    outbound_streams: std.AutoHashMapUnmanaged(OutboundStreamKey, OutboundStream),
    max_outbound_peer_bytes: usize,
    max_outbound_node_bytes: usize,
    outbound_stall_ns: u64,
    outbound_slow_bytes: usize,
    outbound_wait_ns: u64,
    /// C: bytes waiting in gossip's own outbound queues per peer (all its
    /// streams, active and finishing) and in total.
    outbound_peer_bytes: std.AutoHashMapUnmanaged(NodeId, usize) = .empty,
    outbound_node_bytes: usize = 0,
    /// Active outbound streams with bytes waiting. Idle streams cost the pump
    /// nothing: the outbound map scan is skipped while this is zero.
    outbound_pending_streams: usize = 0,
    /// Set by GossipApi: neighbours dropped by the outbound rules are counted.
    metrics_sink: ?*metrics_mod.Metrics = null,
    inbound_chunk_buffer: []u8,

    inbox: std.ArrayList(state.InEvent(NodeId)),
    timers: util.TimerMap(state.Timer(NodeId)),
    neighbors: std.AutoHashMapUnmanaged(TopicId, std.AutoHashMapUnmanaged(NodeId, void)),
    received: std.ArrayList(Received),
    user_events: std.ArrayList(UserEvent),
    /// Head indices for the two FIFO queues above: pops advance the head
    /// instead of shifting the tail (regression lane-05 H1 — orderedRemove(0)
    /// made every pop O(n) under backlog). Invariant: head <= items.len; a
    /// fully-drained queue resets to head 0 with items cleared.
    received_head: usize = 0,
    user_events_head: usize = 0,

    start_ns: u64,
    /// Connection-installation epoch (monotonic per node). A connection's
    /// epoch is part of the inbound stream key and owns the streams still
    /// finishing on it, so two connections to one peer stay apart.
    next_conn_epoch: u64 = 1,
    /// Test-only instrumentation (builtin.is_test): transport polls and
    /// stream-map key visits (anti-regression counters for T4-10).
    test_poll_calls: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    test_stream_visits: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    /// Test-only: peer_disconnected reports made by the dial-result paths
    /// (failed dials). Absent from production builds.
    test_peer_disconnected_reports: if (builtin.is_test) usize else void = if (builtin.is_test) 0 else {},
    /// Test-only (builtin.is_test): deterministic pause in the transport dial
    /// path (L8 FR1 F14: subscribe dials bootstrap peers outside the actor lock).
    test_dial_gate: if (builtin.is_test) ?*DialGate else void = if (builtin.is_test) null else {},

    /// Construct a gossip Node with a full 32-byte secret (RPK auth root).
    /// A 1-byte seed is intentionally rejected — that collapsed the identity
    /// space to 256 keys.
    pub fn init(allocator: std.mem.Allocator, io: std.Io, secret: key.SecretKey, alpn: [:0]const u8) !Node {
        return initOptions(allocator, io, secret, alpn, .{});
    }

    pub fn initOptions(allocator: std.mem.Allocator, io: std.Io, secret: key.SecretKey, alpn: [:0]const u8, options: Options) !Node {
        if (options.protocol.max_message_size < types.MIN_MAX_MESSAGE_SIZE) return error.InvalidConfiguration;
        if (options.inbound_chunk_buffer_size == 0) return error.InvalidConfiguration;
        // L8 FR2 item 3 (+coordinator): the byte budgets must always hold one
        // maximum-size frame — otherwise a legal frame can never complete: its
        // partial retention crosses the budget, the stream is rejected, and
        // its later bytes are silently dropped. Defaults scale up to fit; an
        // explicit value below one frame is a misconfiguration, not a posture.
        const min_frame_cost = inbound_stream_entry_overhead + 4 + options.protocol.max_message_size;
        const stream_bytes = options.max_inbound_stream_bytes orelse @max(16 * 1024 * 1024, min_frame_cost);
        const peer_bytes = options.max_inbound_peer_stream_bytes orelse @max(2 * 1024 * 1024, min_frame_cost);
        if (stream_bytes < min_frame_cost) return error.InvalidConfiguration;
        if (peer_bytes < min_frame_cost) return error.InvalidConfiguration;
        if (options.max_rejected_inbound_streams == 0) return error.InvalidConfiguration;
        // C: the outbound byte budgets must hold the first message of a stream
        // at the maximum size: the stream's header frame and one frame (the
        // write max is exclusive: 4 + max_message_size covers the largest
        // legal frame), like the inbound budgets above.
        const min_outbound_bytes = stream_header_frame_len + 4 + options.protocol.max_message_size;
        const outbound_peer_bytes = options.max_outbound_peer_bytes orelse @max(4 * 1024 * 1024, min_outbound_bytes);
        const outbound_node_bytes = options.max_outbound_node_bytes orelse @max(64 * 1024 * 1024, min_outbound_bytes);
        if (outbound_peer_bytes < min_outbound_bytes) return error.InvalidConfiguration;
        if (outbound_node_bytes < min_outbound_bytes) return error.InvalidConfiguration;
        if (options.outbound_stall_ns == 0) return error.InvalidConfiguration;
        var endpoint_options = options.endpoint;
        endpoint_options.accept_unknown_peer = true;
        // A cooperative Node still owns a transport endpoint whose driver must
        // progress without the peer's Node pumping: `join`/`sendWire` dial the
        // bootstrap peer synchronously (like upstream's endpoint actor), so a
        // handshake cannot depend on the remote caller advancing its own pump.
        endpoint_options.background_pump = true;
        const endpoint = try factory.createForProduct(allocator, io, secret, alpn, endpoint_options);
        errdefer endpoint.deinit();
        const peer_data = try encodePeerData(allocator, endpoint.localAddress());
        errdefer allocator.free(peer_data);
        const inbound_chunk_buffer = try allocator.alloc(u8, options.inbound_chunk_buffer_size);
        errdefer allocator.free(inbound_chunk_buffer);
        // Membership randomness is independent of long-term identity key material.
        var seed_bytes: [GossipPrng.secret_seed_length]u8 = undefined;
        io.random(&seed_bytes);
        defer std.crypto.secureZero(u8, &seed_bytes);
        const prng = GossipPrng.init(seed_bytes);
        return .{
            .allocator = allocator,
            .io = io,
            .endpoint = endpoint,
            .transport = endpoint.transport(),
            .id = secret.public(),
            .protocol = state.State(NodeId, GossipPrng).init(
                secret.public(),
                peer_data,
                options.protocol,
                prng,
            ),
            .peer_data = peer_data,
            .max_message_size = options.protocol.max_message_size,
            .max_user_events = options.max_user_events,
            .max_received_messages = options.max_received_messages,
            .max_inbox_messages = options.max_inbox_messages,
            .command_channel_capacity = if (options.command_channel_capacity == 0) 1 else options.command_channel_capacity,
            .max_pending_dial_messages = options.max_pending_dial_messages,
            .max_pending_dial_total_messages = options.max_pending_dial_total_messages,
            .max_pending_dial_peers = options.max_pending_dial_peers,
            .async_dial = options.async_dial,
            .max_inbound_frames_per_peer_per_pump = options.max_inbound_frames_per_peer_per_pump,
            .max_inbound_stream_bytes = stream_bytes,
            .max_inbound_peer_stream_bytes = peer_bytes,
            .max_rejected_inbound_streams = options.max_rejected_inbound_streams,
            .max_learned_peers = options.max_learned_peers,
            .learned_peer_retention_ns = options.learned_peer_retention_ns,
            .learned_peer_eviction_interval_ns = options.learned_peer_eviction_interval_ns,
            .max_outbound_peer_bytes = outbound_peer_bytes,
            .max_outbound_node_bytes = outbound_node_bytes,
            .outbound_stall_ns = options.outbound_stall_ns,
            .outbound_slow_bytes = options.outbound_slow_bytes,
            .outbound_wait_ns = options.outbound_wait_ns,
            .alpn = alpn,
            .connections = .empty,
            .peer_addrs = .empty,
            .learned_peer_updates = .empty,
            .dial_state = .empty,
            .pending_dial = .empty,
            .inbound_streams = .empty,
            .outbound_streams = .empty,
            .inbound_chunk_buffer = inbound_chunk_buffer,
            .inbox = .empty,
            .timers = util.TimerMap(state.Timer(NodeId)).init(allocator),
            .neighbors = .empty,
            .received = .empty,
            .user_events = .empty,
            .start_ns = @intCast(std.Io.Clock.now(.awake, io).nanoseconds),
        };
    }

    pub fn deinit(self: *Node) void {
        self.shutdown() catch {};
        var cit = self.connections.iterator();
        while (cit.next()) |e| e.value_ptr.connection.close();
        self.connections.deinit(self.allocator);
        for (self.draining_connections.items) |d| d.connection.close();
        self.draining_connections.deinit(self.allocator);
        for (self.finishing_streams.items) |fs| {
            var gone = fs;
            gone.out.stream.reset();
            gone.out.destroy(self.allocator);
        }
        self.finishing_streams.deinit(self.allocator);
        var pit = self.peer_addrs.iterator();
        while (pit.next()) |e| e.value_ptr.deinit(self.allocator);
        self.peer_addrs.deinit(self.allocator);
        self.learned_peer_updates.deinit(self.allocator);
        self.dial_state.deinit(self.allocator);
        self.dial_stack.deinit(self.allocator);
        self.dial_queue.deinit(self.allocator);
        var pdit = self.pending_dial.iterator();
        while (pdit.next()) |e| {
            for (e.value_ptr.items) |msg| msg.deinit(self.allocator);
            e.value_ptr.deinit(self.allocator);
        }
        self.pending_dial.deinit(self.allocator);
        self.pending_dial_total_messages = 0;
        var iit = self.inbound_streams.iterator();
        while (iit.next()) |e| e.value_ptr.deinit(self.allocator);
        self.inbound_streams.deinit(self.allocator);
        self.inbound_stream_bytes = 0;
        self.inbound_decode_pending = 0;
        self.inbound_peer_bytes.deinit(self.allocator);
        self.rejected_inbound_streams.deinit(self.allocator);
        self.rejected_inbound_peer_counts.deinit(self.allocator);
        var oit = self.outbound_streams.iterator();
        while (oit.next()) |e| {
            // No finish() that waits on the way down: reset and free.
            e.value_ptr.stream.reset();
            e.value_ptr.destroy(self.allocator);
        }
        self.outbound_streams.deinit(self.allocator);
        self.outbound_peer_bytes.deinit(self.allocator);
        self.outbound_node_bytes = 0;
        self.outbound_pending_streams = 0;
        self.allocator.free(self.inbound_chunk_buffer);
        for (self.inbox.items) |event| self.deinitInEvent(event);
        self.inbox.deinit(self.allocator);
        self.timers.deinit();
        var nit = self.neighbors.iterator();
        while (nit.next()) |e| e.value_ptr.deinit(self.allocator);
        self.neighbors.deinit(self.allocator);
        for (self.received.items[self.received_head..]) |received| received.deinit(self.allocator);
        self.received.deinit(self.allocator);
        for (self.user_events.items[self.user_events_head..]) |event| event.deinit(self.allocator);
        self.user_events.deinit(self.allocator);
        self.protocol.deinit(self.allocator);
        self.allocator.free(self.peer_data);
        self.endpoint.deinit();
    }

    pub fn gossipAlpn(self: *const Node) [:0]const u8 {
        return self.alpn;
    }

    pub fn protocolConfig(self: *const Node) state.Config {
        return self.protocol.config;
    }

    pub fn commandChannelCapacity(self: *const Node) usize {
        return self.command_channel_capacity;
    }

    pub fn localAddress(self: *const Node) std.Io.net.IpAddress {
        return self.endpoint.localAddress();
    }

    pub fn engine(self: *const Node) factory.Engine {
        return self.endpoint.engine();
    }

    pub fn tlsBackend(self: *const Node) factory.TlsBackend {
        return self.endpoint.tlsBackend();
    }

    pub fn productName(_: *const Node) []const u8 {
        return product_flags.product_name;
    }

    pub fn gossipEnabled(_: *const Node) bool {
        return product_flags.has_gossip;
    }

    pub fn registerPeer(self: *Node, peer: NodeId, addr: transport.NodeAddr) Error!void {
        var stored = addr.clone(self.allocator) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.NotConnected,
        };
        errdefer stored.deinit(self.allocator);
        stored.id = peer;
        const gop = try self.peer_addrs.getOrPut(self.allocator, peer);
        if (gop.found_existing) {
            gop.value_ptr.deinit(self.allocator);
        }
        gop.value_ptr.* = stored;
        _ = self.learned_peer_updates.remove(peer);
    }

    fn learnPeer(self: *Node, peer: NodeId, learned: transport.NodeAddr, now: u64) Error!void {
        if (self.peer_addrs.getPtr(peer)) |existing| {
            // Manual registrations are authoritative. Keeping learned addresses in
            // the same record would make untrusted additions permanent because
            // manual records are intentionally excluded from learned expiry.
            const updated = self.learned_peer_updates.getPtr(peer) orelse return;
            // F17: dedup and cap the merged learned addresses per peer. Repeated
            // peer-data from one peer cannot grow its stored record without
            // bound (peer-controlled memory).
            var combined: std.ArrayListUnmanaged(transport.TransportAddr) = .empty;
            defer combined.deinit(self.allocator);
            for (existing.addrs) |a| {
                if (combined.items.len >= self.max_learned_addrs_per_peer) break;
                try combined.append(self.allocator, a);
            }
            outer: for (learned.addrs) |a| {
                if (combined.items.len >= self.max_learned_addrs_per_peer) break;
                for (combined.items) |b| {
                    if (a.eql(b)) continue :outer;
                }
                try combined.append(self.allocator, a);
            }
            updated.* = now;
            if (combined.items.len == existing.addrs.len) return;
            const merged = transport.NodeAddr.fromParts(self.allocator, peer, combined.items) catch return error.OutOfMemory;
            existing.deinit(self.allocator);
            existing.* = merged;
            return;
        }

        if (self.max_learned_peers == 0) return;
        // Expiry is a periodic pump sweep (`next_learned_peer_eviction_ns`);
        // learnPeer only makes deterministic oldest-first room for the new
        // entry (single scan, no full eviction loop per learned address).
        while (self.learned_peer_updates.count() >= self.max_learned_peers) {
            if (!self.evictOldestLearnedPeer()) break;
        }
        try self.peer_addrs.ensureUnusedCapacity(self.allocator, 1);
        try self.learned_peer_updates.ensureUnusedCapacity(self.allocator, 1);
        // L8 FR2 item 5 (F17): a peer's FIRST learned record is capped like a
        // merged one — a single peer-data message cannot store an unbounded
        // address list. (Dedup is inside `fromParts`.)
        var first_capped: std.ArrayListUnmanaged(transport.TransportAddr) = .empty;
        defer first_capped.deinit(self.allocator);
        for (learned.addrs) |a| {
            if (first_capped.items.len >= self.max_learned_addrs_per_peer) break;
            try first_capped.append(self.allocator, a);
        }
        var stored = transport.NodeAddr.fromParts(self.allocator, peer, first_capped.items) catch return error.OutOfMemory;
        errdefer stored.deinit(self.allocator);
        self.peer_addrs.putAssumeCapacity(peer, stored);
        self.learned_peer_updates.putAssumeCapacity(peer, now);
    }

    fn evictLearnedPeers(self: *Node, now: u64, enforce_limit: bool) Error!void {
        try evictLearnedPeerMaps(
            self.allocator,
            &self.peer_addrs,
            &self.learned_peer_updates,
            now,
            self.learned_peer_retention_ns,
            self.max_learned_peers,
            enforce_limit,
        );
    }

    /// Remove the single oldest learned peer (update stamp, then peer-id byte
    /// order). Returns false when no learned peer remains.
    fn evictOldestLearnedPeer(self: *Node) bool {
        var victim: ?NodeId = null;
        var victim_update: u64 = std.math.maxInt(u64);
        var it = self.learned_peer_updates.iterator();
        while (it.next()) |entry| {
            const u = entry.value_ptr.*;
            if (victim == null or u < victim_update or (u == victim_update and peerBytesLess(entry.key_ptr.*, victim.?))) {
                victim = entry.key_ptr.*;
                victim_update = u;
            }
        }
        const peer = victim orelse return false;
        dropLearnedPeerMaps(self.allocator, &self.peer_addrs, &self.learned_peer_updates, peer);
        return true;
    }

    pub fn addConnection(self: *Node, conn: transport.Connection) Error!void {
        const peer = conn.remoteNodeId();
        errdefer conn.close();
        if (self.connections.contains(peer)) {
            // A new connection for a peer that still has a sending connection:
            // stop sending on the old one (operation A, no time limit) and
            // keep it for reading. `stopSending` allocates everything it needs
            // before it changes state, so a failed allocation leaves the old
            // connection in place and the new one is closed by the errdefer.
            try self.stopSending(peer, null);
        } else {
            try self.connections.ensureUnusedCapacity(self.allocator, 1);
        }
        // Commit: nothing below can fail. `stopSending` already removed the
        // old sending connection (its place in the map is free again).
        self.connections.putAssumeCapacity(peer, .{
            .connection = conn,
            .conn_epoch = self.next_conn_epoch,
        });
        self.next_conn_epoch += 1;
        // A dial for this peer is running (the peer dialled us while we dial
        // it): remember that a connection came up during that dial.
        if (self.dial_state.getPtr(peer)) |st| {
            if (st.* == .in_flight) st.* = .in_flight_came_up;
        }
    }

    /// Operation A: stop sending on `peer`'s sending connection. Each of its
    /// outbound streams gets its end queued without waiting
    /// (`sendQueueFinish`); a stream whose end is not acknowledged yet stays
    /// in `finishing_streams` (polled in the pump, destroyed when complete or
    /// failed) and belongs to the connection it was sent on. The connection
    /// moves to the kept list and is read as before; `deadline_ns` (a `nowNs`
    /// value) ends it with operation B when it passes, null keeps it without
    /// a time limit. One kept connection per peer, `max_draining_connections`
    /// in total: a kept connection that has to go is read once more with the
    /// normal round limit and then ended (that read never fails the caller).
    /// Allocates before changing state.
    fn stopSending(self: *Node, peer: NodeId, deadline_ns: ?u64) Error!void {
        const pc = self.connections.get(peer) orelse {
            if (deadline_ns) |deadline| self.setKeptDeadline(peer, deadline);
            return;
        };
        var out_keys: std.ArrayListUnmanaged(OutboundStreamKey) = .empty;
        defer out_keys.deinit(self.allocator);
        {
            var it = self.outbound_streams.keyIterator();
            while (it.next()) |stream_key| {
                if (builtin.is_test) self.test_stream_visits += 1;
                if (stream_key.peer.eql(peer)) try out_keys.append(self.allocator, stream_key.*);
            }
        }
        try self.finishing_streams.ensureUnusedCapacity(self.allocator, out_keys.items.len);
        try self.draining_connections.ensureUnusedCapacity(self.allocator, 1);
        try self.dropKeptForPeer(peer);
        while (self.draining_connections.items.len >= max_draining_connections) {
            const oldest = self.draining_connections.items[0];
            self.readKeptOnceMore(oldest);
            try self.endConnection(oldest.peer, oldest.conn_epoch);
        }
        // Commit: nothing below can fail.
        for (out_keys.items) |stream_key| {
            if (self.outbound_streams.fetchRemove(stream_key)) |entry| {
                var removed = entry.value;
                if (removed.queued_bytes > 0) self.outbound_pending_streams -|= 1;
                // Operation A ends each stream after its last queued byte:
                // the kept connection still delivers what was queued on it.
                removed.end_after = true;
                if (removed.queued_bytes == 0) {
                    self.queueStreamFinish(&removed) catch {
                        removed.stream.reset();
                        removed.destroy(self.allocator);
                        continue;
                    };
                }
                self.finishing_streams.appendAssumeCapacity(.{
                    .peer = peer,
                    .conn_epoch = pc.conn_epoch,
                    .out = removed,
                });
            }
        }
        _ = self.connections.fetchRemove(peer);
        self.draining_connections.appendAssumeCapacity(.{
            .peer = peer,
            .connection = pc.connection,
            .conn_epoch = pc.conn_epoch,
            .deadline_ns = deadline_ns,
        });
    }

    /// Put a time limit on every kept connection of `peer`; an earlier limit
    /// stays.
    fn setKeptDeadline(self: *Node, peer: NodeId, deadline_ns: u64) void {
        for (self.draining_connections.items) |*d| {
            if (!d.peer.eql(peer)) continue;
            d.deadline_ns = if (d.deadline_ns) |old| @min(old, deadline_ns) else deadline_ns;
        }
    }

    /// One kept connection per peer: read each kept connection of `peer` once
    /// more with the normal round limit (that read never fails the caller)
    /// and end it with operation B.
    fn dropKeptForPeer(self: *Node, peer: NodeId) Error!void {
        var i: usize = 0;
        while (i < self.draining_connections.items.len) {
            const d = self.draining_connections.items[i];
            if (!d.peer.eql(peer)) {
                i += 1;
                continue;
            }
            self.readKeptOnceMore(d);
            try self.endConnection(d.peer, d.conn_epoch);
        }
    }

    /// Give a kept connection one more read with the normal per-round frame
    /// limit before it is ended, so the frames it still holds are delivered.
    /// Never fails the caller: an error is swallowed and the connection is
    /// ended anyway.
    fn readKeptOnceMore(self: *Node, d: DrainingConnection) void {
        _ = self.pollInboundForConnection(d.peer, d.connection, d.conn_epoch, self.max_inbound_frames_per_peer_per_pump) catch {};
    }

    /// Operation B: end one connection of `peer` (the sending connection or a
    /// kept one, named by `conn_epoch`). Closes the connection, frees the
    /// inbound streams that arrived on it, the outbound streams it was
    /// sending on (only the sending connection has any) and the streams still
    /// finishing on it. Allocates before changing state, so a failed
    /// allocation leaves the connection and its streams in place.
    fn endConnection(self: *Node, peer: NodeId, conn_epoch: u64) Error!void {
        var active = false;
        var connection: ?transport.Connection = null;
        if (self.connections.get(peer)) |pc| {
            if (pc.conn_epoch == conn_epoch) {
                active = true;
                connection = pc.connection;
            }
        }
        if (connection == null) {
            for (self.draining_connections.items) |d| {
                if (d.peer.eql(peer) and d.conn_epoch == conn_epoch) {
                    connection = d.connection;
                    break;
                }
            }
        }
        var out_keys: std.ArrayListUnmanaged(OutboundStreamKey) = .empty;
        defer out_keys.deinit(self.allocator);
        if (active) {
            var it = self.outbound_streams.keyIterator();
            while (it.next()) |stream_key| {
                if (builtin.is_test) self.test_stream_visits += 1;
                if (stream_key.peer.eql(peer)) try out_keys.append(self.allocator, stream_key.*);
            }
        }
        var in_keys: std.ArrayListUnmanaged(InboundStreamKey) = .empty;
        defer in_keys.deinit(self.allocator);
        {
            var it = self.inbound_streams.keyIterator();
            while (it.next()) |stream_key| {
                if (builtin.is_test) self.test_stream_visits += 1;
                if (stream_key.peer.eql(peer) and stream_key.conn_epoch == conn_epoch) {
                    try in_keys.append(self.allocator, stream_key.*);
                }
            }
        }
        // Commit: nothing below can fail.
        for (out_keys.items) |stream_key| {
            if (self.outbound_streams.fetchRemove(stream_key)) |entry| {
                entry.value.stream.reset();
                var removed = entry.value;
                if (removed.queued_bytes > 0) {
                    self.outbound_pending_streams -|= 1;
                    self.subtractOutboundBytes(peer, removed.queued_bytes);
                }
                removed.destroy(self.allocator);
            }
        }
        for (in_keys.items) |stream_key| self.removeInboundStream(stream_key);
        // A peer that left a connection cannot send on its rejected streams
        // any more, so their rejection memory is freed for other streams.
        {
            var ri: usize = 0;
            while (ri < self.rejected_inbound_streams.items.len) {
                const k = self.rejected_inbound_streams.items[ri];
                if (k.peer.eql(peer) and k.conn_epoch == conn_epoch) {
                    self.removeRejectedInboundAt(ri);
                } else {
                    ri += 1;
                }
            }
        }
        // Streams still finishing on this connection go with it: what is
        // still waiting on them goes with the connection.
        {
            var i: usize = 0;
            while (i < self.finishing_streams.items.len) {
                const fs = self.finishing_streams.items[i];
                if (fs.peer.eql(peer) and fs.conn_epoch == conn_epoch) {
                    var gone = self.finishing_streams.swapRemove(i);
                    if (gone.out.queued_bytes > 0) {
                        self.subtractOutboundBytes(peer, gone.out.queued_bytes);
                        gone.out.queued_bytes = 0;
                    }
                    gone.out.destroy(self.allocator);
                } else {
                    i += 1;
                }
            }
        }
        if (active) {
            _ = self.connections.fetchRemove(peer);
        } else {
            // The kept list is in age order (oldest first): the 64-connection
            // cap ends `items[0]`, so a removal must keep that order.
            var i: usize = 0;
            while (i < self.draining_connections.items.len) {
                if (self.draining_connections.items[i].peer.eql(peer) and
                    self.draining_connections.items[i].conn_epoch == conn_epoch)
                {
                    _ = self.draining_connections.orderedRemove(i);
                } else {
                    i += 1;
                }
            }
        }
        if (connection) |c| c.close();
    }

    /// End the sending connection of `peer` if it has one (operation B).
    fn endActiveConnection(self: *Node, peer: NodeId) Error!void {
        const pc = self.connections.get(peer) orelse return;
        try self.endConnection(peer, pc.conn_epoch);
    }

    /// The protocol's `disconnect_peer`: stop sending on the peer's sending
    /// connection (operation A) and give every kept connection of the peer a
    /// 5 second limit (an earlier limit stays); the pump ends a kept
    /// connection with operation B when its limit passes or when the peer
    /// closes it. Upstream waits 5 s for its streams to finish; the limit
    /// exists because only 128 connections fit in an endpoint and the peer
    /// must learn it is no longer a neighbour.
    fn disconnectPeerSending(self: *Node, peer: NodeId, now: u64) Error!void {
        try self.stopSending(peer, now +| disconnect_peer_grace_ns);
    }

    /// Poll the streams whose end was queued without waiting (operation A):
    /// destroy each one when the transport says its end is complete or
    /// failed (noq gives the stream's place back only then). A stream with
    /// bytes still waiting has no queued end yet and is left to
    /// `pumpOutbound`: picoquic answers "complete" for every stream.
    fn pollFinishingStreams(self: *Node) void {
        var i: usize = 0;
        while (i < self.finishing_streams.items.len) {
            const out = &self.finishing_streams.items[i].out;
            const complete = out.finish_queued and (self.endpoint.sendPollFinishComplete(out.stream) catch true);
            if (!complete) {
                i += 1;
                continue;
            }
            var gone = self.finishing_streams.swapRemove(i);
            gone.out.destroy(self.allocator);
        }
    }

    /// Give up one finishing stream: reset it; what still waits on it is
    /// freed and no longer counted.
    fn dropFinishingStream(self: *Node, index: usize) void {
        var gone = self.finishing_streams.swapRemove(index);
        if (gone.out.queued_bytes > 0) self.subtractOutboundBytes(gone.peer, gone.out.queued_bytes);
        gone.out.stream.reset();
        gone.out.destroy(self.allocator);
    }

    /// Give up the streams of `peer` with bytes still waiting on a connection
    /// that is only kept for reading. True when there was one.
    fn dropKeptBytes(self: *Node, peer: NodeId) bool {
        const epoch = self.epochOf(peer);
        var dropped = false;
        var i: usize = 0;
        while (i < self.finishing_streams.items.len) {
            const fs = &self.finishing_streams.items[i];
            if (fs.out.queued_bytes > 0 and fs.conn_epoch != epoch and fs.peer.eql(peer)) {
                self.dropFinishingStream(i);
                dropped = true;
            } else i += 1;
        }
        return dropped;
    }

    fn epochOf(self: *const Node, peer: NodeId) u64 {
        if (self.connections.get(peer)) |pc| return pc.conn_epoch;
        return 0;
    }

    /// Waiting bytes of `peer`, over all its connections.
    fn outboundPeerWaiting(self: *const Node, peer: NodeId) usize {
        return self.outbound_peer_bytes.get(peer) orelse 0;
    }

    /// Waiting bytes on the peer's sending connection. What a replaced
    /// connection has not delivered yet says nothing about the new one: a
    /// peer that comes back after a crash must not lose its new connection
    /// for what is stuck on the old one.
    fn outboundSendingWaiting(self: *const Node, peer: NodeId) usize {
        var n = self.outboundPeerWaiting(peer);
        if (n == 0) return 0;
        const epoch = self.epochOf(peer);
        for (self.finishing_streams.items) |fs| {
            if (fs.conn_epoch != epoch and fs.peer.eql(peer)) n -|= fs.out.queued_bytes;
        }
        return n;
    }

    fn addOutboundBytesAssumeCapacity(self: *Node, peer: NodeId, n: usize) void {
        const gop = self.outbound_peer_bytes.getOrPutAssumeCapacity(peer);
        if (!gop.found_existing) gop.value_ptr.* = 0;
        gop.value_ptr.* += n;
        self.outbound_node_bytes += n;
    }

    fn subtractOutboundBytes(self: *Node, peer: NodeId, n: usize) void {
        if (self.outbound_peer_bytes.getPtr(peer)) |ptr| {
            ptr.* -|= n;
            if (ptr.* == 0) _ = self.outbound_peer_bytes.remove(peer);
        }
        self.outbound_node_bytes -|= n;
    }

    fn noteOutboundProgress(self: *Node, peer: NodeId, now: u64) void {
        if (self.connections.getPtr(peer)) |pc| pc.outbound_progress_ns = now;
    }

    fn noteOutboundDrop(self: *Node, kind: OutboundDropKind) void {
        const m = self.metrics_sink orelse return;
        switch (kind) {
            .peer_bytes => m.outbound_peer_limit_drops += 1,
            .node_bytes => m.outbound_node_limit_drops += 1,
            .stall => m.outbound_stall_drops += 1,
            .slow => m.outbound_slow_drops += 1,
        }
    }

    /// C: the peer whose connections hold the most waiting outbound bytes.
    fn biggestOutboundPeer(self: *const Node) ?NodeId {
        var best: ?NodeId = null;
        var best_bytes: usize = 0;
        var it = self.outbound_peer_bytes.iterator();
        while (it.next()) |entry| {
            const n = entry.value_ptr.*;
            if (n == 0) continue;
            if (best == null or n > best_bytes or (n == best_bytes and peerBytesLess(entry.key_ptr.*, best.?))) {
                best = entry.key_ptr.*;
                best_bytes = n;
            }
        }
        return best;
    }

    /// C: make room for `bytes` more waiting bytes on `peer`'s connection.
    /// Per connection: a message that does not fit ends the connection the way
    /// a failed write does (`error.OutboundBudgetExceeded`; handleOut calls
    /// `endActiveConnection` and the protocol gets `peer_disconnected`).
    /// Node-wide: the peer that holds the most gives way first.
    fn ensureOutboundRoom(self: *Node, peer: NodeId, bytes: usize) Error!void {
        if (self.outboundSendingWaiting(peer) + bytes > self.max_outbound_peer_bytes) {
            self.noteOutboundDrop(.peer_bytes);
            return error.OutboundBudgetExceeded;
        }
        while (self.outbound_node_bytes + bytes > self.max_outbound_node_bytes) {
            const victim = self.biggestOutboundPeer() orelse return error.OutboundBudgetExceeded;
            // What is stuck on a replaced connection goes first: the peer may
            // be back and reading on its new one.
            if (self.dropKeptBytes(victim)) continue;
            if (victim.eql(peer)) {
                try self.closePeer(peer);
                self.noteOutboundDrop(.node_bytes);
                return error.OutboundBudgetExceeded;
            }
            const before = self.outbound_node_bytes;
            try self.closePeer(victim);
            // This runs under the caller's lock: never go round without
            // having freed something.
            if (self.outbound_node_bytes >= before) return error.OutboundBudgetExceeded;
            self.noteOutboundDrop(.node_bytes);
            try self.inbox.ensureUnusedCapacity(self.allocator, 1);
            self.inbox.appendAssumeCapacity(.{ .peer_disconnected = victim });
        }
    }

    /// B: hand over what the engine takes from `out`'s queue with the
    /// non-waiting `sendSome` (`outbound_handover_max_held` waiting bytes per
    /// stream). Returns the bytes handed over; a transport refusal (reset,
    /// finished, connection gone) is returned.
    fn handOverOutbound(self: *Node, peer: NodeId, out: *OutboundStream) Error!usize {
        var total: usize = 0;
        while (out.queue_head < out.queue.items.len) {
            const frame_bytes = out.queue.items[out.queue_head];
            const rest = frame_bytes[out.head_offset..];
            if (rest.len == 0) {
                self.allocator.free(frame_bytes);
                out.queue_head += 1;
                out.head_offset = 0;
                continue;
            }
            const n = try self.endpoint.sendSome(out.stream, rest, outbound_handover_max_held);
            if (n == 0) break;
            out.head_offset += n;
            out.queued_bytes -|= n;
            self.subtractOutboundBytes(peer, n);
            total += n;
            if (out.head_offset == frame_bytes.len) {
                self.allocator.free(frame_bytes);
                out.queue_head += 1;
                out.head_offset = 0;
            }
        }
        if (out.queue_head == out.queue.items.len) {
            out.queue.clearRetainingCapacity();
            out.queue_head = 0;
            out.head_offset = 0;
        }
        return total;
    }

    /// B: queue the end of `out` on the transport. Its writer is empty (every
    /// queued byte was handed over first); never waits for the peer.
    fn queueStreamFinish(self: *Node, out: *OutboundStream) Error!void {
        if (out.finish_queued) return;
        try self.endpoint.sendQueueFinish(out.stream, &out.adapter);
        out.finish_queued = true;
    }

    /// C: the pump's outbound work: hand over waiting bytes for streams that
    /// have something waiting (idle streams cost nothing: the map scan is
    /// skipped while `outbound_pending_streams` is zero), queue ends, and
    /// enforce the no-progress rule.
    fn pumpOutbound(self: *Node) Error!void {
        // Peers whose sending connection failed or made no progress.
        var lost: std.ArrayListUnmanaged(NodeId) = .empty;
        defer lost.deinit(self.allocator);
        const now = self.nowNs();

        if (self.outbound_pending_streams > 0) {
            var at_end: std.ArrayListUnmanaged(OutboundStreamKey) = .empty;
            defer at_end.deinit(self.allocator);
            var it = self.outbound_streams.iterator();
            while (it.next()) |entry| {
                const out = entry.value_ptr;
                if (out.queued_bytes == 0) continue;
                const taken = self.handOverOutbound(entry.key_ptr.peer, out) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => {
                        try lost.append(self.allocator, entry.key_ptr.peer);
                        continue;
                    },
                };
                if (taken > 0) self.noteOutboundProgress(entry.key_ptr.peer, now);
                if (out.queued_bytes == 0) {
                    self.outbound_pending_streams -|= 1;
                    if (out.end_after) try at_end.append(self.allocator, entry.key_ptr.*);
                }
            }
            // The last byte is handed over: the end follows just below.
            try self.finishing_streams.ensureUnusedCapacity(self.allocator, at_end.items.len);
            for (at_end.items) |skey| {
                const entry = self.outbound_streams.fetchRemove(skey) orelse continue;
                self.finishing_streams.appendAssumeCapacity(.{
                    .peer = skey.peer,
                    .conn_epoch = self.epochOf(skey.peer),
                    .out = entry.value,
                });
            }
        }

        // Finishing streams still deliver what was queued on them, then their
        // end. One that cannot (the peer stopped it, its connection is gone,
        // or a kept connection takes nothing for outbound_stall_ns) is given
        // up alone: the connection may still carry what the peer sends us.
        {
            var i: usize = 0;
            while (i < self.finishing_streams.items.len) {
                const fs = &self.finishing_streams.items[i];
                const out = &fs.out;
                if (out.finish_queued) {
                    i += 1;
                    continue;
                }
                const taken = self.handOverOutbound(fs.peer, out) catch |err| switch (err) {
                    error.OutOfMemory => return err,
                    else => {
                        self.dropFinishingStream(i);
                        continue;
                    },
                };
                if (out.queued_bytes == 0) {
                    self.queueStreamFinish(out) catch |err| switch (err) {
                        error.OutOfMemory => return err,
                        else => {
                            self.dropFinishingStream(i);
                            continue;
                        },
                    };
                }
                if (fs.conn_epoch == self.epochOf(fs.peer)) {
                    // Still the sending connection: the check below covers it.
                    if (taken > 0) self.noteOutboundProgress(fs.peer, now);
                } else if (taken > 0 or fs.progress_ns == 0) {
                    fs.progress_ns = now;
                } else if (now -| fs.progress_ns >= self.outbound_stall_ns) {
                    self.dropFinishingStream(i);
                    continue;
                }
                i += 1;
            }
        }

        // C: no progress — bytes are waiting and the engine has taken none of
        // them for outbound_stall_ns: end the connection and report the peer,
        // the way pollInbound reports a lost one.
        {
            var cit = self.connections.iterator();
            while (cit.next()) |entry| {
                const peer = entry.key_ptr.*;
                const pc = entry.value_ptr;
                if (self.outboundSendingWaiting(peer) == 0) {
                    pc.outbound_progress_ns = 0;
                    continue;
                }
                if (pc.outbound_progress_ns == 0) {
                    pc.outbound_progress_ns = now;
                    continue;
                }
                if (now -| pc.outbound_progress_ns >= self.outbound_stall_ns) {
                    self.noteOutboundDrop(.stall);
                    try lost.append(self.allocator, peer);
                }
            }
        }

        if (lost.items.len > 0) {
            try self.inbox.ensureUnusedCapacity(self.allocator, lost.items.len);
            for (lost.items) |peer| {
                // Several streams of one connection can fail in one round.
                if (!self.connections.contains(peer)) continue;
                try self.endActiveConnection(peer);
                self.inbox.appendAssumeCapacity(.{ .peer_disconnected = peer });
            }
        }
    }

    /// D: true when a neighbour of `topic` has more than `outbound_slow_bytes`
    /// waiting in gossip's own outbound queues.
    pub fn topicNeighbourOverSlow(self: *const Node, topic: TopicId) bool {
        const set = self.neighbors.get(topic) orelse return false;
        var it = set.keyIterator();
        while (it.next()) |peer| {
            if (self.outboundSendingWaiting(peer.*) > self.outbound_slow_bytes) return true;
        }
        return false;
    }

    /// D: drop the neighbours of `topic` still over `outbound_slow_bytes`
    /// (after the wait): end the sending connection of each and report the
    /// peer disconnected, as a failed write does.
    pub fn dropSlowNeighbours(self: *Node, topic: TopicId) Error!void {
        var victims: std.ArrayListUnmanaged(NodeId) = .empty;
        defer victims.deinit(self.allocator);
        if (self.neighbors.get(topic)) |set| {
            var it = set.keyIterator();
            while (it.next()) |peer| {
                if (self.outboundSendingWaiting(peer.*) > self.outbound_slow_bytes) {
                    try victims.append(self.allocator, peer.*);
                }
            }
        }
        if (victims.items.len == 0) return;
        try self.inbox.ensureUnusedCapacity(self.allocator, victims.items.len);
        for (victims.items) |peer| {
            if (self.connections.get(peer)) |pc| {
                try self.endConnection(peer, pc.conn_epoch);
                self.inbox.appendAssumeCapacity(.{ .peer_disconnected = peer });
                self.noteOutboundDrop(.slow);
            }
        }
    }

    /// D: a Node used alone has no pump thread: the waiting broadcast pumps
    /// itself (as runInlineDials does its work on the caller's thread) until
    /// no neighbour of `topic` is over `outbound_slow_bytes` or
    /// `outbound_wait_ns` passed; then the neighbours still over it are
    /// dropped and the broadcast goes on.
    fn waitOutboundRoomInline(self: *Node, topic: TopicId) Error!void {
        if (!self.topicNeighbourOverSlow(topic)) return;
        const start = self.nowNs();
        while (self.topicNeighbourOverSlow(topic)) {
            if (self.nowNs() -| start >= self.outbound_wait_ns) break;
            try self.pump();
            std.Io.sleep(self.io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
        try self.dropSlowNeighbours(topic);
    }

    fn pollTransport(self: *Node) Error!void {
        if (builtin.is_test) self.test_poll_calls += 1;
        const maybe = self.endpoint.tryAcceptReady() catch |err| switch (err) {
            error.ConnectionLost, error.NotConnected, error.StreamReset => null,
            else => return err,
        };
        if (maybe) |conn| {
            self.last_pump_active = true;
            try self.addConnection(conn);
        }
        try self.pollInbound();
        self.pollFinishingStreams();
    }

    fn pollInbound(self: *Node) Error!void {
        const LostActive = struct { peer: NodeId, conn_epoch: u64 };
        var lost_peers = std.ArrayList(LostActive).empty;
        defer lost_peers.deinit(self.allocator);

        var it = self.connections.iterator();
        while (it.next()) |entry| {
            const pc = entry.value_ptr.*;
            if (try self.pollInboundForConnection(entry.key_ptr.*, pc.connection, pc.conn_epoch, self.max_inbound_frames_per_peer_per_pump)) {
                try lost_peers.append(self.allocator, .{ .peer = entry.key_ptr.*, .conn_epoch = pc.conn_epoch });
            }
        }

        // Connections kept for reading only: deliver what the peer sent on
        // them. A kept connection stays until the peer closes it or it is
        // lost and everything readable on it was delivered, or until its time
        // limit (set by the protocol's disconnect_peer) passes. Its loss is
        // not reported to the protocol (only the sending connection's loss
        // is).
        const now = self.nowNs();
        var di: usize = 0;
        while (di < self.draining_connections.items.len) {
            const d = self.draining_connections.items[di];
            if (d.deadline_ns) |deadline| {
                if (now >= deadline) {
                    try self.endConnection(d.peer, d.conn_epoch);
                    continue;
                }
            }
            const lost = try self.pollInboundForConnection(d.peer, d.connection, d.conn_epoch, self.max_inbound_frames_per_peer_per_pump);
            if (!lost) {
                di += 1;
                continue;
            }
            try self.endConnection(d.peer, d.conn_epoch);
        }

        try self.inbox.ensureUnusedCapacity(self.allocator, lost_peers.items.len);
        for (lost_peers.items) |lost| {
            // Operation B for the lost sending connection alone; a kept
            // connection of the peer stays.
            if (self.connections.get(lost.peer)) |pc| {
                if (pc.conn_epoch != lost.conn_epoch) continue;
            } else continue;
            try self.endConnection(lost.peer, lost.conn_epoch);
            self.inbox.appendAssumeCapacity(.{ .peer_disconnected = lost.peer });
        }
    }

    /// Read one connection's inbound uni events up to `frames_budget` units of
    /// work. Returns true when the connection is gone and nothing readable is
    /// left. The transport's close indication is NOT consulted before reading:
    /// the transports keep bytes that arrived before the close, so every
    /// buffered chunk/frame is delivered first; the connection is reported
    /// lost only once the transport has nothing left AND no complete buffered
    /// frame is waiting for a later round.
    fn pollInboundForConnection(self: *Node, peer: NodeId, connection: transport.Connection, conn_epoch: u64, frames_budget: usize) Error!bool {
        var frames_processed: usize = 0;

        // Complete frames left buffered by an earlier round (per-round limit
        // or a full inbox) are decoded before reading more from the transport.
        if (frames_budget > 0) {
            frames_processed += try self.drainConnectionBufferedFrames(peer, conn_epoch, frames_budget);
        }

        while (frames_processed < frames_budget) {
            const maybe_inbound_event = self.endpoint.nextInboundUniEvent(connection, self.inbound_chunk_buffer) catch |err| switch (err) {
                error.ConnectionLost, error.NotConnected => {
                    frames_processed += try self.drainConnectionBufferedFrames(peer, conn_epoch, frames_budget - frames_processed);
                    if (frames_processed >= frames_budget) return false; // budget used; continue next round
                    if (self.connectionHasQueuedFrames(peer, conn_epoch)) return false; // inbox full: drain next round
                    return true;
                },
                else => return err,
            };
            const inbound_event = maybe_inbound_event orelse {
                if (self.endpoint.connectionIsClosed(connection)) {
                    frames_processed += try self.drainConnectionBufferedFrames(peer, conn_epoch, frames_budget - frames_processed);
                    if (frames_processed >= frames_budget) return false;
                    if (self.connectionHasQueuedFrames(peer, conn_epoch)) return false;
                    return true;
                }
                break;
            };
            self.last_pump_active = true;
            const chunk = switch (inbound_event) {
                .chunk => |chunk| chunk,
                .reset => |stream_id| {
                    self.noteInboundStreamResetFrom(peer, conn_epoch, stream_id);
                    // L8 FR3 item 1: a reset is one unit of pump work.
                    // noteInboundStreamReset scans the stream and rejection
                    // tables, and every nextInboundUniEvent call reads the
                    // network, so an uncounted reset loop let one peer pin the
                    // pump on itself while no other peer was served (review A
                    // finding 1). Counting it bounds this peer's slice exactly
                    // as chunks are bounded below.
                    frames_processed += 1;
                    continue;
                },
            };
            const inbox_before = self.inbox.items.len;
            const decoded = self.handleInboundChunkFrom(
                peer,
                conn_epoch,
                chunk.stream_id,
                chunk.bytes,
                chunk.fin,
                frames_budget - frames_processed,
            ) catch |decode_err| {
                if (decode_err == error.OutOfMemory) return decode_err;
                // A bad frame must not abort the whole-node pump.
                self.removeInboundStream(.{ .peer = peer, .stream_id = chunk.stream_id, .conn_epoch = conn_epoch });
                break;
            };
            frames_processed += decoded;
            // L8 FR2 item 4: bytes consumed without a completed frame —
            // a partial frame filling its buffer, or a rejected stream's
            // dropped bytes — are still pump work. Counting the chunk
            // bounds the per-peer pump slice even when a peer streams
            // endless bytes that never complete (or are never parsed as)
            // a frame; without it such a peer could pin the pump here.
            if (decoded == 0 and chunk.bytes.len > 0) frames_processed += 1;
            if (self.inbox.items.len == inbox_before and chunk.bytes.len == 0) break;
        }
        return false;
    }

    /// Whether the connection `(peer, conn_epoch)` still has complete frames
    /// buffered for a later round.
    fn connectionHasQueuedFrames(self: *Node, peer: NodeId, conn_epoch: u64) bool {
        if (self.inbound_decode_pending == 0) return false;
        var it = self.inbound_streams.iterator();
        while (it.next()) |entry| {
            if (entry.key_ptr.peer.eql(peer) and entry.key_ptr.conn_epoch == conn_epoch and entry.value_ptr.queued_for_decode) return true;
        }
        return false;
    }

    /// Decode complete frames buffered on the connection `(peer, conn_epoch)`
    /// up to `max_frames`, respecting the inbox cap. Used for frames an
    /// earlier round left behind (the per-round frame limit or a full inbox
    /// stopped that round early). Another connection of the same peer is not
    /// touched: its frames are not this connection's work.
    fn drainConnectionBufferedFrames(self: *Node, peer: NodeId, conn_epoch: u64, max_frames: usize) Error!usize {
        if (self.inbound_decode_pending == 0 or max_frames == 0) return 0;
        var keys: std.ArrayListUnmanaged(InboundStreamKey) = .empty;
        defer keys.deinit(self.allocator);
        {
            var it = self.inbound_streams.iterator();
            while (it.next()) |entry| {
                if (entry.key_ptr.peer.eql(peer) and entry.key_ptr.conn_epoch == conn_epoch and entry.value_ptr.queued_for_decode) {
                    try keys.append(self.allocator, entry.key_ptr.*);
                }
            }
        }
        var total: usize = 0;
        for (keys.items) |stream_key| {
            if (total >= max_frames or self.inbox.items.len >= self.max_inbox_messages) break;
            const st = self.inbound_streams.getPtr(stream_key) orelse continue;
            if (!st.queued_for_decode) continue;
            const was_fin = st.fin;
            st.queued_for_decode = false;
            self.inbound_decode_pending -|= 1;
            const decoded = self.decodeBufferedStream(stream_key, peer, max_frames - total) catch |err| {
                if (err == error.OutOfMemory) return err;
                self.removeInboundStream(stream_key);
                if (!was_fin) self.markRejectedInbound(stream_key);
                continue;
            };
            total += decoded;
        }
        return total;
    }

    /// What a live inbound stream entry costs the node right now: the fixed
    /// per-entry overhead plus its retained bytes. Retained buffers are
    /// shrunk tight to their length at every settle point, so length is what
    /// the allocator holds for the entry across chunks.
    fn inboundStreamCost(stream_state: *const InboundStreamState) usize {
        return inbound_stream_entry_overhead + stream_state.buffer.items.len;
    }

    /// Settle a stream's retained memory after a chunk — shrink the buffer
    /// tight to its retained length — then enforce the byte budgets. The
    /// shrink keeps the retained cost honest: no entry holds padded capacity
    /// across chunks, so a retained-byte total is memory the node actually
    /// holds. (A shrink is a remap-down, cheap on the allocators in use, and
    /// best-effort here: on a failed remap the buffer keeps its capacity and
    /// the next append re-settles; until then the entry holds more memory
    /// than it is charged for, by the buffer's unused capacity.)
    fn settleInboundAndEnforce(self: *Node, key_for_lookup: InboundStreamKey) Error!void {
        const stream_state = self.inbound_streams.getPtr(key_for_lookup) orelse return;
        if (stream_state.buffer.capacity > stream_state.buffer.items.len) {
            stream_state.buffer.shrinkAndFree(self.allocator, stream_state.buffer.items.len);
        }
        try self.enforceInboundByteBudget(key_for_lookup);
    }

    /// Apply a retained-cost change for `peer`'s streams to the node-wide and
    /// per-peer totals. Infallible: the peer's counter entry is created at
    /// stream-entry creation (`handleInboundChunkBody`), so a live cost always
    /// has its counter and the two totals can never diverge on allocation
    /// failure. A counter that reaches zero is dropped — a peer with any live
    /// stream always owes at least the per-entry overhead.
    fn noteInboundCostDelta(self: *Node, peer: NodeId, delta: isize) void {
        if (delta == 0) return;
        if (delta > 0) {
            self.inbound_stream_bytes += @intCast(delta);
        } else {
            self.inbound_stream_bytes -|= @intCast(-delta);
        }
        const count = self.inbound_peer_bytes.getPtr(peer) orelse return;
        if (delta > 0) {
            count.* += @intCast(delta);
        } else {
            count.* -|= @intCast(-delta);
        }
        if (count.* == 0) _ = self.inbound_peer_bytes.remove(peer);
    }

    /// L8 FR2 item 3: the byte budget is the memory limit, per peer AND node
    /// wide. The stream whose growth would push either total over its budget
    /// is the stream that loses: it is rejected and its state released;
    /// established streams of any peer are never evicted for it.
    fn enforceInboundByteBudget(self: *Node, key_for_lookup: InboundStreamKey) Error!void {
        const peer_total = self.inbound_peer_bytes.get(key_for_lookup.peer) orelse 0;
        if (self.inbound_stream_bytes > self.max_inbound_stream_bytes or
            peer_total > self.max_inbound_peer_stream_bytes)
        {
            self.removeInboundStream(key_for_lookup);
            return error.InboundBufferBudgetExceeded;
        }
    }

    fn removeInboundStream(self: *Node, key_for_lookup: InboundStreamKey) void {
        if (self.inbound_streams.fetchRemove(key_for_lookup)) |entry| {
            var inbound = entry.value;
            if (inbound.queued_for_decode) self.inbound_decode_pending -|= 1;
            self.noteInboundCostDelta(key_for_lookup.peer, -@as(isize, @intCast(inboundStreamCost(&inbound))));
            inbound.deinit(self.allocator);
        }
    }

    // -- L8 FR2 item 4: rejected-stream memory (drop, never re-parse) --------

    fn rejectedInboundIndex(self: *Node, key_for_lookup: InboundStreamKey) ?usize {
        for (self.rejected_inbound_streams.items, 0..) |k, i| {
            if (k.stream_id == key_for_lookup.stream_id and
                k.peer.eql(key_for_lookup.peer) and
                k.conn_epoch == key_for_lookup.conn_epoch) return i;
        }
        return null;
    }

    fn removeRejectedInboundAt(self: *Node, index: usize) void {
        const k = self.rejected_inbound_streams.orderedRemove(index);
        if (self.rejected_inbound_peer_counts.getPtr(k.peer)) |count| {
            count.* -= 1;
            if (count.* == 0) _ = self.rejected_inbound_peer_counts.remove(k.peer);
        }
    }

    fn forgetRejectedInbound(self: *Node, key_for_lookup: InboundStreamKey) void {
        if (self.rejectedInboundIndex(key_for_lookup)) |i| self.removeRejectedInboundAt(i);
    }

    /// Evict the oldest rejection of the peer with the MOST live rejections:
    /// the node-wide bound is enforced without a peer ever pushing out the
    /// rejection memory of a peer with FEWER rejections than the peer doing
    /// the adding. On a tie the eviction comes from the adding peer
    /// (`adding`), never from the other tied peer (L8 FR3 item 2; the
    /// pre-fix strictly-greater scan let map iteration order pick between
    /// equally-big peers, so a victim holding exactly as many rejections
    /// as the adder could lose one). A peer holding MORE rejections than
    /// the adder still sheds first — it became the biggest consumer — and
    /// a forgotten stream's later bytes are parsed again as a new stream:
    /// bad bytes fail the same frame checks, a valid message is accepted as
    /// on any stream the peer opens.
    fn evictBiggestRejectedInbound(self: *Node, adding: NodeId) void {
        var biggest: ?NodeId = null;
        var biggest_count: usize = 0;
        var it = self.rejected_inbound_peer_counts.iterator();
        while (it.next()) |e| {
            // Strictly greater wins; on an exact tie the adding peer wins
            // over any other tied peer, so map order cannot choose.
            const wins = e.value_ptr.* > biggest_count or
                (e.value_ptr.* == biggest_count and e.key_ptr.*.eql(adding));
            if (wins) {
                biggest_count = e.value_ptr.*;
                biggest = e.key_ptr.*;
            }
        }
        const peer = biggest orelse {
            if (self.rejected_inbound_streams.items.len > 0) self.removeRejectedInboundAt(0);
            return;
        };
        for (self.rejected_inbound_streams.items, 0..) |k, i| {
            if (k.peer.eql(peer)) {
                self.removeRejectedInboundAt(i);
                return;
            }
        }
        // Unreachable by construction (counts and list are mutated together);
        // evict the oldest anyway so a divergence can never spin the caller.
        if (self.rejected_inbound_streams.items.len > 0) self.removeRejectedInboundAt(0);
    }

    /// Remember a rejected stream so its later bytes are dropped, never
    /// parsed. Bounded by `max_rejected_inbound_streams`; a forgotten
    /// rejection (bound reached, or an allocation failure here) means the
    /// stream's later bytes are parsed again as a new stream — they fail
    /// the same frame checks and are re-rejected, at re-parse cost, never
    /// acceptance as the original stream. (A forged valid suffix would be
    /// accepted only as a genuinely new stream's message, exactly as if
    /// the peer had opened a new stream, which it can do anyway — review
    /// B, adopted by the ruling; no privilege is gained by the eviction.)
    fn markRejectedInbound(self: *Node, key_for_lookup: InboundStreamKey) void {
        if (self.rejectedInboundIndex(key_for_lookup) != null) return;
        self.rejected_inbound_streams.ensureUnusedCapacity(self.allocator, 1) catch return;
        self.rejected_inbound_peer_counts.ensureUnusedCapacity(self.allocator, 1) catch return;
        self.rejected_inbound_streams.appendAssumeCapacity(key_for_lookup);
        const gop = self.rejected_inbound_peer_counts.getOrPutAssumeCapacity(key_for_lookup.peer);
        if (!gop.found_existing) {
            gop.value_ptr.* = 1;
        } else {
            gop.value_ptr.* += 1;
        }
        while (self.rejected_inbound_streams.items.len > self.max_rejected_inbound_streams) {
            self.evictBiggestRejectedInbound(key_for_lookup.peer);
        }
    }

    /// L8 FR2 item 4, test-only (no connection number: connection epoch 0;
    /// the pump calls `noteInboundStreamResetFrom` with the connection's
    /// epoch): the peer reset this inbound stream — drop its state and forget
    /// its rejection.
    fn noteInboundStreamReset(self: *Node, peer: NodeId, stream_id: u64) void {
        self.noteInboundStreamResetFrom(peer, 0, stream_id);
    }

    /// Same, for a stream that arrived on the connection with `conn_epoch`.
    fn noteInboundStreamResetFrom(self: *Node, peer: NodeId, conn_epoch: u64, stream_id: u64) void {
        const key_for_lookup = InboundStreamKey{ .peer = peer, .stream_id = stream_id, .conn_epoch = conn_epoch };
        self.removeInboundStream(key_for_lookup);
        self.forgetRejectedInbound(key_for_lookup);
    }

    /// L8 FR2 item 4 wrapper, test-only (no connection number: connection
    /// epoch 0; the pump calls `handleInboundChunkFrom` with the connection's
    /// epoch): a rejected stream's later bytes are dropped, never parsed; a
    /// frame/budget error on a live stream rejects it (its entry is released
    /// and the rejection remembered unless the stream ended with this chunk).
    /// OutOfMemory is node-wide, not a stream fault, and never rejects.
    fn handleInboundChunk(self: *Node, from: NodeId, stream_id: u64, bytes: []const u8, fin: bool, max_frames: usize) Error!usize {
        return self.handleInboundChunkFrom(from, 0, stream_id, bytes, fin, max_frames);
    }

    fn handleInboundChunkFrom(self: *Node, from: NodeId, conn_epoch: u64, stream_id: u64, bytes: []const u8, fin: bool, max_frames: usize) Error!usize {
        const key_for_lookup = InboundStreamKey{ .peer = from, .stream_id = stream_id, .conn_epoch = conn_epoch };
        if (self.rejectedInboundIndex(key_for_lookup) != null) {
            // Dropped, never parsed. FIN retires the rejection: no more bytes
            // can arrive on the stream, so nothing needs dropping any more.
            if (fin) self.forgetRejectedInbound(key_for_lookup);
            return 0;
        }
        return self.handleInboundChunkBody(from, conn_epoch, stream_id, bytes, fin, max_frames) catch |err| {
            if (err != error.OutOfMemory) {
                self.removeInboundStream(key_for_lookup);
                if (!fin) self.markRejectedInbound(key_for_lookup);
            }
            return err;
        };
    }

    fn handleInboundChunkBody(self: *Node, from: NodeId, conn_epoch: u64, stream_id: u64, bytes: []const u8, fin: bool, max_frames: usize) Error!usize {
        const key_for_lookup = InboundStreamKey{ .peer = from, .stream_id = stream_id, .conn_epoch = conn_epoch };
        // Entry-cost accounting (L8 FR2 item 3): every cost change is charged
        // synchronously at its mutation point — creation charges the overhead,
        // an append charges the appended bytes, consumption charges them back
        // down, removal charges the full cost back — so an allocation failure
        // anywhere leaves no cost uncharged. The per-peer counter is created
        // BEFORE the stream entry so `noteInboundCostDelta` never allocates.
        if (!self.inbound_streams.contains(key_for_lookup)) {
            const pgop = try self.inbound_peer_bytes.getOrPut(self.allocator, from);
            if (!pgop.found_existing) pgop.value_ptr.* = 0;
        }
        const gop = try self.inbound_streams.getOrPut(self.allocator, key_for_lookup);
        if (!gop.found_existing) {
            gop.value_ptr.* = .{};
            self.noteInboundCostDelta(from, @intCast(inbound_stream_entry_overhead));
        }
        if (bytes.len > 0) {
            // On OutOfMemory the append has not mutated anything and nothing
            // is charged. Consumption charges the bytes back down below, so a
            // stream is charged exactly its retained bytes plus overhead.
            try gop.value_ptr.buffer.appendSlice(self.allocator, bytes);
            self.noteInboundCostDelta(from, @intCast(bytes.len));
        }
        if (fin) gop.value_ptr.fin = true;

        if (gop.value_ptr.topic == null) {
            const rest = gop.value_ptr.buffer.items;
            const header_frame = (try readFrameSlice(rest, self.max_message_size)) orelse {
                if (fin) return error.EndOfStream;
                try self.settleInboundAndEnforce(key_for_lookup);
                return 0;
            };
            const header = try StreamHeader.decode(self.allocator, header_frame.body);
            gop.value_ptr.topic = header.topic_id;
            const header_len = header_frame.total_len;
            if (header_len > 0) {
                const remaining = gop.value_ptr.buffer.items[header_len..];
                std.mem.copyForwards(u8, gop.value_ptr.buffer.items[0..remaining.len], remaining);
                gop.value_ptr.buffer.shrinkRetainingCapacity(remaining.len);
                self.noteInboundCostDelta(from, -@as(isize, @intCast(header_len)));
            }
        }

        return self.decodeBufferedStream(key_for_lookup, from, max_frames);
    }

    /// Decode complete frames already buffered on `key` (its topic header has
    /// been consumed) up to `max_frames` and the inbox cap, consuming the
    /// decoded bytes, settling the retained state, and removing the stream when
    /// it is finished and empty. When the round limit or a full inbox leaves
    /// another complete frame in the buffer, the stream is queued so a later
    /// pump decodes it (the transport may have nothing new to deliver — it
    /// already handed us these bytes). Returns the frames decoded.
    fn decodeBufferedStream(self: *Node, stream_key: InboundStreamKey, from: NodeId, max_frames: usize) Error!usize {
        const st = self.inbound_streams.getPtr(stream_key) orelse return 0;
        const topic = st.topic orelse return 0;
        var rest = st.buffer.items;
        var decoded_frames: usize = 0;
        var consumed: usize = 0;
        while (true) {
            if (decoded_frames >= max_frames or self.inbox.items.len >= self.max_inbox_messages) break;
            const msg_frame = (try readFrameSlice(rest, self.max_message_size)) orelse {
                if (st.fin) {
                    if (rest.len != 0) return error.EndOfStream;
                }
                break;
            };
            {
                const inner = try types.TopicMessage(NodeId).decode(self.allocator, msg_frame.body);
                errdefer inner.deinit(self.allocator);
                const wire = types.WireMessage(NodeId){ .topic = topic, .message = inner };
                try self.inbox.append(self.allocator, .{ .recv_message = .{ .from = from, .message = wire } });
            }
            decoded_frames += 1;
            consumed += msg_frame.total_len;
            rest = rest[msg_frame.total_len..];
        }
        if (consumed > 0) {
            const remaining = st.buffer.items[consumed..];
            std.mem.copyForwards(u8, st.buffer.items[0..remaining.len], remaining);
            st.buffer.shrinkRetainingCapacity(remaining.len);
            self.noteInboundCostDelta(from, -@as(isize, @intCast(consumed)));
        }
        // T3-11: unconditional retained-buffer bound. A single legal frame is
        // at most 4 + max_message_size bytes; more buffered bytes than that can
        // never be one frame (e.g. the inbox is full so the decode loop above
        // stopped draining and the peer keeps streaming). Rejecting here bounds
        // retained bytes independently of inbox state.
        if (st.buffer.items.len > self.max_message_size + 4) {
            self.removeInboundStream(stream_key);
            return error.MessageTooLarge;
        }
        // If the round limit or a full inbox stopped us while another complete
        // frame is already buffered, queue the stream for a later pump.
        var more = false;
        if (st.buffer.items.len > 0 and
            (decoded_frames >= max_frames or self.inbox.items.len >= self.max_inbox_messages))
        {
            more = (try readFrameSlice(st.buffer.items, self.max_message_size)) != null;
        }
        if (more) {
            if (!st.queued_for_decode) {
                st.queued_for_decode = true;
                self.inbound_decode_pending += 1;
            }
        } else if (st.queued_for_decode) {
            st.queued_for_decode = false;
            self.inbound_decode_pending -|= 1;
        }
        // The byte budget is enforced on the settled retained state: the
        // stream whose growth would exceed the budget loses.
        try self.settleInboundAndEnforce(stream_key);
        if (st.fin and st.buffer.items.len == 0) {
            self.removeInboundStream(stream_key);
        }
        return decoded_frames;
    }

    /// Establish a Node-owned connection. The concrete handle is deliberately
    /// not exposed because closing an alias would invalidate Node-owned topic streams.
    ///
    /// Names `peer` for a dial (it goes before peers that were only learned).
    /// With `async_dial` (GossipApi) this only records the want and returns:
    /// the owner runs the dial in a task, never under the actor lock. For a
    /// Node used alone the dial runs inline here and its error is returned.
    pub fn connectTo(self: *Node, peer: NodeId) Error!void {
        if (self.hasLiveConnection(peer)) return;
        if (!self.peer_addrs.contains(peer)) return error.PeerAddrUnknown;
        try self.wantNamedDial(peer);
        if (!self.async_dial) try self.runInlineDials(peer);
    }

    /// Name `peer` for a dial: the user asked for this peer (connectTo, join
    /// bootstrap). Named peers are served before learned ones; a named want
    /// at the peer bound makes room by evicting the oldest queued want, so a
    /// queue full of silent addresses cannot shut a live peer out.
    fn wantNamedDial(self: *Node, peer: NodeId) Error!void {
        if (self.hasLiveConnection(peer)) return;
        if (self.dial_state.contains(peer)) return;
        try self.wantDial(peer, true);
    }

    /// Run wanted dials inline on the calling thread: standalone Node use
    /// (tests, simulations, the interop peer), where there is no task owner.
    /// Called at the end of connectTo, join, the other commands and pump; it
    /// goes through the same beginNextDial / dialAddr / finishDial steps
    /// GossipApi's owner runs in tasks, so the dial path is one path and
    /// `async_dial` only says who runs it. `want_error_for`: return that
    /// peer's dial error (connectTo's contract for a Node used alone).
    fn runInlineDials(self: *Node, want_error_for: ?NodeId) Error!void {
        if (self.async_dial) return;
        while (try self.beginNextDial()) |req| {
            var addr = req.addr;
            defer addr.deinit(self.allocator);
            var conn: ?transport.Connection = null;
            var dial_err: ?Error = null;
            if (self.dialAddr(addr)) |c| {
                conn = c;
            } else |err| {
                if (err == error.OutOfMemory) {
                    try self.finishDial(req.peer, null, req.epoch_watermark);
                    return err;
                }
                dial_err = err;
            }
            try self.finishDial(req.peer, conn, req.epoch_watermark);
            if (dial_err) |e| {
                if (want_error_for) |w| {
                    if (w.eql(req.peer)) return e;
                }
            }
        }
    }

    /// Join a topic. Every bootstrap peer is named for a dial (it goes before
    /// peers that were only learned); the protocol's Join message queues in
    /// sendWire and wants the dial if it was not named already. The dial runs
    /// in the owner's task (GossipApi) or inline at the end of the command
    /// (a Node used alone).
    pub fn join(self: *Node, topic: TopicId, bootstrap: []const NodeId) Error!void {
        for (bootstrap) |peer| self.wantNamedDial(peer) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => {},
        };
        try self.dispatchCommand(.{ .command = .{ .topic = topic, .command = .{ .join = bootstrap } } });
    }

    /// True when `peer` has a live (not closed) connection.
    pub fn hasLiveConnection(self: *Node, peer: NodeId) bool {
        const pc = self.connections.get(peer) orelse return false;
        return !self.endpoint.connectionIsClosed(pc.connection);
    }

    /// Blocking transport dial to `addr` (F14). Touches NO Node map, so it is
    /// safe to call without the actor lock (from a dial task); the engine's
    /// own locks protect the transport. The test dial gate pauses here
    /// (builtin.is_test only).
    pub fn dialAddr(self: *Node, addr: transport.NodeAddr) Error!transport.Connection {
        if (builtin.is_test) {
            if (self.test_dial_gate) |gate| {
                if (gate.skip_peer == null or !addr.id.eql(gate.skip_peer.?)) {
                    gate.pause(self.io);
                    if (gate.fail.load(.acquire)) return error.ConnectionLost;
                }
            }
        }
        return self.transport.connect(addr);
    }

    /// Post-subscribe bootstrap: tell an already-joined topic to connect additional peers.
    pub fn joinPeers(self: *Node, topic: TopicId, peers: []const NodeId) Error!void {
        if (self.protocol.state(topic) == null) return error.InvalidConfiguration;
        try self.join(topic, peers);
    }

    pub fn broadcast(self: *Node, topic: TopicId, content: []const u8) Error!void {
        try self.broadcastScope(topic, content, .swarm);
    }

    pub fn broadcastNeighbors(self: *Node, topic: TopicId, content: []const u8) Error!void {
        try self.broadcastScope(topic, content, .neighbors);
    }

    pub fn broadcastScope(self: *Node, topic: TopicId, content: []const u8, scope: Scope) Error!void {
        // D: a Node used alone has no pump thread: the waiting call pumps
        // itself (as runInlineDials does its work on the caller's thread).
        if (!self.async_dial) try self.waitOutboundRoomInline(topic);
        try self.dispatchCommand(.{ .command = .{ .topic = topic, .command = .{ .broadcast = .{
            .content = content,
            .scope = scope,
        } } } });
    }

    pub fn leave(self: *Node, topic: TopicId) Error!void {
        defer if (self.protocol.state(topic) == null) self.clearTopicNeighbors(topic);
        // Quit/leave is a lifecycle path and must not be blocked by the command-channel
        // bound (auto-quit after half-drop must always succeed).
        try self.dispatch(.{ .command = .{ .topic = topic, .command = .quit } });
    }

    /// Snapshot the current direct-neighbor set for a topic (caller frees).
    pub fn listNeighbors(self: *const Node, allocator: std.mem.Allocator, topic: TopicId) Error![]NodeId {
        const set = self.neighbors.get(topic) orelse {
            return try allocator.alloc(NodeId, 0);
        };
        var out = try allocator.alloc(NodeId, set.count());
        var i: usize = 0;
        var it = set.keyIterator();
        while (it.next()) |peer| {
            out[i] = peer.*;
            i += 1;
        }
        return out;
    }

    pub fn neighborCount(self: *const Node, topic: TopicId) usize {
        const set = self.neighbors.get(topic) orelse return 0;
        return set.count();
    }

    pub fn shutdown(self: *Node) Error!void {
        var topics = std.ArrayList(TopicId).empty;
        defer topics.deinit(self.allocator);

        var it = self.protocol.states.keyIterator();
        while (it.next()) |topic_id| try topics.append(self.allocator, topic_id.*);
        for (topics.items) |topic| try self.leave(topic);

        var peers = std.ArrayList(NodeId).empty;
        defer peers.deinit(self.allocator);
        try peers.ensureTotalCapacity(self.allocator, self.connections.count() + self.draining_connections.items.len);
        var peer_it = self.connections.keyIterator();
        while (peer_it.next()) |peer| peers.appendAssumeCapacity(peer.*);
        // A peer can have a kept connection without a sending one (after
        // disconnect_peer): close it with the rest.
        for (self.draining_connections.items) |d| {
            var seen = false;
            for (peers.items) |p| {
                if (p.eql(d.peer)) {
                    seen = true;
                    break;
                }
            }
            if (!seen) peers.appendAssumeCapacity(d.peer);
        }
        for (peers.items) |peer| try self.closePeer(peer);
    }

    fn clearTopicNeighbors(self: *Node, topic: TopicId) void {
        if (self.neighbors.fetchRemove(topic)) |entry| {
            var set = entry.value;
            set.deinit(self.allocator);
        }
    }

    fn deinitInEvent(self: *Node, event: state.InEvent(NodeId)) void {
        switch (event) {
            .recv_message => |rm| rm.message.deinit(self.allocator),
            else => {},
        }
    }

    fn nowNs(self: *const Node) u64 {
        return @as(u64, @intCast(std.Io.Clock.now(.awake, self.io).nanoseconds)) -| self.start_ns;
    }

    pub fn pump(self: *Node) Error!void {
        self.commands_since_pump = 0;
        self.last_pump_active = false;
        try self.pollTransport();
        try self.pumpOutbound();
        const now = self.nowNs();
        if (now >= self.next_learned_peer_eviction_ns) {
            try self.evictLearnedPeers(now, true);
            self.next_learned_peer_eviction_ns = now +| self.learned_peer_eviction_interval_ns;
        }
        while (self.timers.popBefore(now)) |entry| {
            self.last_pump_active = true;
            const out = try self.protocol.handle(self.allocator, .{ .timer_expired = entry.item }, now);
            defer self.allocator.free(out);
            try self.handleOut(out);
        }
        var batch: std.ArrayList(state.InEvent(NodeId)) = .empty;
        std.mem.swap(std.ArrayList(state.InEvent(NodeId)), &batch, &self.inbox);
        defer batch.deinit(self.allocator);
        if (batch.items.len > 0) self.last_pump_active = true;
        var handled: usize = 0;
        defer for (batch.items[handled..]) |event| self.deinitInEvent(event);
        while (handled < batch.items.len) {
            const event = batch.items[handled];
            handled += 1;
            defer self.deinitInEvent(event);
            // A connection installed after this loss was queued (the peer
            // dialled back / our dial finished) is the live one: do not tear
            // the protocol's view of the peer down for the old connection.
            switch (event) {
                .peer_disconnected => |peer| {
                    if (self.connections.get(peer)) |pc| {
                        if (!self.endpoint.connectionIsClosed(pc.connection)) continue;
                    }
                },
                else => {},
            }
            const out = try self.protocol.handle(self.allocator, event, now);
            defer self.allocator.free(out);
            try self.handleOut(out);
        }
        if (!self.async_dial) try self.runInlineDials(null);
    }

    fn dispatch(self: *Node, event: state.InEvent(NodeId)) Error!void {
        const now = self.nowNs();
        const out = try self.protocol.handle(self.allocator, event, now);
        defer self.allocator.free(out);
        try self.handleOut(out);
        // A Node used alone runs wanted dials inline at the end of every
        // command (GossipApi's owner runs them in tasks instead).
        if (!self.async_dial) try self.runInlineDials(null);
    }

    /// Dispatch a user/protocol command under the command-channel capacity bound.
    /// Capacity is replenished on each `pump` (cooperative actor channel).
    fn dispatchCommand(self: *Node, event: state.InEvent(NodeId)) Error!void {
        if (self.commands_since_pump >= self.command_channel_capacity) return error.CommandChannelFull;
        self.commands_since_pump += 1;
        try self.dispatch(event);
    }

    fn handleOut(self: *Node, events: []const state.OutEvent(NodeId)) Error!void {
        const now = self.nowNs();
        const epoch_watermark = self.next_conn_epoch;
        // Peers this batch disconnects: their good-bye sends must not auto-dial
        // a fresh connection (a teardown re-dial races the peer's own
        // reconnect, and the losing dial drops its already-written frames).
        var disconnecting: std.AutoHashMapUnmanaged(NodeId, void) = .empty;
        defer disconnecting.deinit(self.allocator);
        for (events) |ev| {
            switch (ev) {
                .disconnect_peer => |peer| try disconnecting.put(self.allocator, peer, {}),
                else => {},
            }
        }
        var pending = std.ArrayList(state.OutEvent(NodeId)).empty;
        defer pending.deinit(self.allocator);
        var copied = false;
        errdefer if (!copied) self.deinitOutEvents(events);
        try pending.appendSlice(self.allocator, events);
        copied = true;
        var head: usize = 0;
        errdefer self.deinitOutEvents(pending.items[head..]);

        var steps: usize = 0;
        // Head-index pop (lane-05 H1): consume from the front without shifting
        // the tail; the errdefer below only owns the unconsumed suffix.
        while (head < pending.items.len) {
            if (steps > 10_000) return error.PumpLimit;
            steps += 1;
            const ev = pending.items[head];
            head += 1;
            switch (ev) {
                .send_message => |sm| {
                    // sendWire takes ownership of sm.message on every path (queue, send, or error).
                    self.sendWire(sm.to, sm.message, !disconnecting.contains(sm.to)) catch |err| {
                        if (err == error.OutOfMemory) return err;
                        if (err == error.PendingDialQueueFull) continue;
                        try self.endActiveConnection(sm.to);
                        const failure_events = try self.protocol.handle(self.allocator, .{ .peer_disconnected = sm.to }, now);
                        defer self.allocator.free(failure_events);
                        var moved = false;
                        defer if (!moved) self.deinitOutEvents(failure_events);
                        try pending.appendSlice(self.allocator, failure_events);
                        moved = true;
                        continue;
                    };
                },
                .schedule_timer => |st| try self.timers.insert(now + st.delay_ns, st.timer),
                .emit_event => |em| {
                    switch (em.event) {
                        .neighbor_up => |peer| {
                            const gop = try self.neighbors.getOrPut(self.allocator, em.topic);
                            if (!gop.found_existing) gop.value_ptr.* = .empty;
                            try gop.value_ptr.put(self.allocator, peer, {});
                            try self.pushUserEvent(.{ .neighbor_up = .{ .topic = em.topic, .peer = peer } });
                        },
                        .neighbor_down => |peer| {
                            if (self.neighbors.getPtr(em.topic)) |set| _ = set.remove(peer);
                            try self.pushUserEvent(.{ .neighbor_down = .{ .topic = em.topic, .peer = peer } });
                        },
                        .received => |msg| {
                            const owned = try self.allocator.dupe(u8, msg.content);
                            errdefer self.allocator.free(owned);
                            if (self.received.items.len - self.received_head < self.max_received_messages) {
                                try self.received.ensureUnusedCapacity(self.allocator, 1);
                            } else if (self.received.items.len - self.received_head > 0) {
                                // Drop the oldest pending message (head-index pop —
                                // items.len is unchanged, so reserve for the append).
                                const dropped = self.received.items[self.received_head];
                                self.received_head += 1;
                                dropped.deinit(self.allocator);
                                self.dropped_received_messages += 1;
                                try self.received.ensureUnusedCapacity(self.allocator, 1);
                            } else {
                                self.dropped_received_messages += 1;
                                self.allocator.free(owned);
                                continue;
                            }
                            const received = Received{
                                .topic = em.topic,
                                .content = owned,
                                .delivered_from = msg.delivered_from,
                                .scope = msg.scope,
                            };
                            self.received.appendAssumeCapacity(received);
                            // Fan a separate owned copy into the user-event stream so
                            // popReceived and popUserEvent remain independent consumers.
                            const event_owned = try self.allocator.dupe(u8, received.content);
                            errdefer self.allocator.free(event_owned);
                            try self.pushUserEvent(.{ .received = .{
                                .topic = received.topic,
                                .content = event_owned,
                                .delivered_from = received.delivered_from,
                                .scope = received.scope,
                            } });
                        },
                    }
                },
                .disconnect_peer => |peer| {
                    // A connection installed by this same batch (e.g. a send
                    // re-dialing after the old connection died) is newer than
                    // the protocol state that emitted this disconnect: do not
                    // stop sending on it.
                    const installed_this_batch = if (self.connections.get(peer)) |pc| pc.conn_epoch >= epoch_watermark else false;
                    if (!installed_this_batch) try self.disconnectPeerSending(peer, now);
                },
                .peer_data => |peer_data| {
                    var learned = decodePeerData(self.allocator, peer_data.peer, peer_data.data) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        else => continue,
                    };
                    defer learned.deinit(self.allocator);
                    try self.learnPeer(peer_data.peer, learned, now);
                },
            }
            while (self.timers.popBefore(now)) |entry| {
                const more = try self.protocol.handle(self.allocator, .{ .timer_expired = entry.item }, now);
                defer self.allocator.free(more);
                var moved = false;
                defer if (!moved) self.deinitOutEvents(more);
                try pending.appendSlice(self.allocator, more);
                moved = true;
            }
        }
        // One readiness poll per handled batch (T4-10): the previous per-send
        // poll ran a full transport poll for every fanout message (O(K) polls
        // for a K-peer broadcast).
        try self.pollTransport();
    }

    fn deinitOutEvents(self: *Node, events: []const state.OutEvent(NodeId)) void {
        for (events) |event| switch (event) {
            .send_message => |sent| sent.message.deinit(self.allocator),
            else => {},
        };
    }

    /// End every connection of `peer`: operation B for the sending connection
    /// and for every kept one. Used by shutdown and by callers that drop a
    /// peer entirely; the protocol's `disconnect_peer` is not one of them (it
    /// stops sending and puts a time limit on the kept connections instead).
    fn closePeer(self: *Node, peer: NodeId) Error!void {
        var epochs: std.ArrayListUnmanaged(u64) = .empty;
        defer epochs.deinit(self.allocator);
        if (self.connections.get(peer)) |pc| try epochs.append(self.allocator, pc.conn_epoch);
        for (self.draining_connections.items) |d| {
            if (d.peer.eql(peer)) try epochs.append(self.allocator, d.conn_epoch);
        }
        for (epochs.items) |epoch| try self.endConnection(peer, epoch);
    }

    /// Takes ownership of `wire` on every path (successful send, pending queue,
    /// dropped, or error). When `allow_dial` is false and there is no live
    /// connection, the message is dropped instead of opening a new connection.
    ///
    /// One way to send: without a live connection the message is always queued
    /// and a dial is wanted; sendWire never dials. Who runs the dial is the
    /// only difference between the two Node uses: GossipApi's owner runs it in
    /// a task (async_dial true), a Node used alone runs it inline at the end
    /// of the command or pump (runInlineDials).
    fn sendWire(self: *Node, to: NodeId, wire: types.WireMessage(NodeId), allow_dial: bool) Error!void {
        const dial_pending = self.dial_state.contains(to);
        if (self.connections.get(to)) |pc| {
            if (!self.endpoint.connectionIsClosed(pc.connection)) {
                // Write immediately unless a dial is pending and a new dial may
                // still be wanted: then keep queue order (older messages first).
                if (!dial_pending or !allow_dial) return self.writeWireOnConnection(to, wire);
            }
            // A closed connection stays in the table: the next pump (pollInbound)
            // or beginNextDial closes it AND tells the protocol the peer went
            // away, so its view does not go stale across a re-dial.
        }
        if (!allow_dial) {
            var dropped = wire;
            dropped.deinit(self.allocator);
            return;
        }
        if (!dial_pending and self.dial_state.count() >= self.max_pending_dial_peers) {
            var dropped = wire;
            dropped.deinit(self.allocator);
            return error.PendingDialQueueFull;
        }
        // No live connection: queue while a dial is wanted.
        try self.enqueuePendingDial(to, wire);
        if (!dial_pending) try self.wantDial(to, false);
    }

    fn writeWireOnConnection(self: *Node, to: NodeId, wire: types.WireMessage(NodeId)) Error!void {
        defer wire.deinit(self.allocator);
        const stream_key = OutboundStreamKey{ .peer = to, .topic = wire.topic };
        const is_disconnect = wire.message.isDisconnect();

        // Encode the whole message first: a message too large (or out of
        // memory) leaves nothing on the stream.
        const body = try wire.message.encode(self.allocator);
        defer self.allocator.free(body);
        var body_frame: ?[]u8 = try encodeFrameBytes(self.allocator, body, self.max_message_size);
        defer if (body_frame) |bf| self.allocator.free(bf);
        var header_frame: ?[]u8 = null;
        defer if (header_frame) |hf| self.allocator.free(hf);

        // An existing stream whose end is already queued after its last byte
        // cannot take new bytes: move it to finishing_streams (it still
        // delivers what was queued) and open a new stream for this message.
        var existing: ?*OutboundStream = null;
        if (self.outbound_streams.getPtr(stream_key)) |out| {
            if (out.end_after) {
                if (self.connections.get(to) == null) return error.PeerAddrUnknown;
                try self.finishing_streams.ensureUnusedCapacity(self.allocator, 1);
                const conn_epoch = self.epochOf(to);
                if (self.outbound_streams.fetchRemove(stream_key)) |entry| {
                    const moved = entry.value;
                    if (moved.queued_bytes > 0) self.outbound_pending_streams -|= 1;
                    self.finishing_streams.appendAssumeCapacity(.{ .peer = to, .conn_epoch = conn_epoch, .out = moved });
                }
            } else {
                existing = out;
            }
        }
        var created_here = false;
        if (existing == null) {
            if (self.connections.get(to) == null) return error.PeerAddrUnknown;
            const header = StreamHeader{ .topic_id = wire.topic };
            const header_bytes = try header.encode(self.allocator);
            defer self.allocator.free(header_bytes);
            header_frame = try encodeFrameBytes(self.allocator, header_bytes, self.max_message_size);
            created_here = true;
        }

        const total_new: usize = body_frame.?.len + (if (header_frame) |hf| hf.len else 0);
        // C: the per-connection and node-wide waiting-byte limits.
        try self.ensureOutboundRoom(to, total_new);
        // All allocations before any state changes.
        try self.outbound_peer_bytes.ensureUnusedCapacity(self.allocator, 1);
        if (created_here) try self.outbound_streams.ensureUnusedCapacity(self.allocator, 1);
        if (created_here or is_disconnect) try self.finishing_streams.ensureUnusedCapacity(self.allocator, 1);

        if (created_here) {
            const conn = self.connections.get(to) orelse return error.PeerAddrUnknown;
            const stream = conn.connection.openUni() catch |err| return err;
            var made = OutboundStream.create(self.allocator, stream) catch |err| {
                // The stream was made but its buffer was not: reset the
                // stream. Never destroy a stream that was not made.
                stream.reset();
                return err;
            };
            // Room for the header and the message before the stream is known
            // to anybody: a stream left behind without its header would send
            // the next message in the header's place.
            made.queue.ensureUnusedCapacity(self.allocator, 2) catch |err| {
                made.stream.reset();
                made.destroy(self.allocator);
                return err;
            };
            const gop = self.outbound_streams.getOrPut(self.allocator, stream_key) catch |err| {
                made.stream.reset();
                made.destroy(self.allocator);
                return err;
            };
            if (gop.found_existing) {
                // Not reachable (an end_after entry was moved out above).
                made.stream.reset();
                made.destroy(self.allocator);
                return error.PeerAddrUnknown;
            }
            gop.value_ptr.* = made;
            existing = gop.value_ptr;
        } else {
            try existing.?.queue.ensureUnusedCapacity(self.allocator, 1);
        }
        const out = existing.?;

        // Commit: nothing below can fail before the hand-over.
        if (header_frame) |hf| {
            out.queue.appendAssumeCapacity(hf);
            header_frame = null;
        }
        out.queue.appendAssumeCapacity(body_frame.?);
        body_frame = null;
        const was_empty = out.queued_bytes == 0;
        out.queued_bytes += total_new;
        if (was_empty) self.outbound_pending_streams += 1;
        self.addOutboundBytesAssumeCapacity(to, total_new);
        if (is_disconnect) out.end_after = true;

        // Hand over what fits now (never waits for the peer). A transport
        // refusal is a failed write: handleOut ends the connection.
        const taken = self.handOverOutbound(to, out) catch |err| {
            // A failed write resets and drops the stream (as before): no half
            // message stays on the stream and nothing stays queued.
            if (self.outbound_streams.fetchRemove(stream_key)) |entry| {
                var removed = entry.value;
                if (removed.queued_bytes > 0) {
                    self.outbound_pending_streams -|= 1;
                    self.subtractOutboundBytes(to, removed.queued_bytes);
                    removed.queued_bytes = 0;
                }
                removed.stream.reset();
                removed.destroy(self.allocator);
            }
            return err;
        };
        if (taken > 0) self.noteOutboundProgress(to, self.nowNs());

        if (out.queued_bytes > 0) return;
        self.outbound_pending_streams -|= 1;
        if (out.end_after) {
            // The end comes after the last byte, and the last byte is handed
            // over: queue the end (its writer is empty) and move the stream to
            // finishing_streams for the pump to poll complete.
            try self.queueStreamFinish(out);
            const conn_epoch = self.epochOf(to);
            if (self.outbound_streams.fetchRemove(stream_key)) |entry| {
                self.finishing_streams.appendAssumeCapacity(.{ .peer = to, .conn_epoch = conn_epoch, .out = entry.value });
            }
        }
    }

    fn enqueuePendingDial(self: *Node, to: NodeId, wire: types.WireMessage(NodeId)) Error!void {
        errdefer wire.deinit(self.allocator);
        if (self.pending_dial_total_messages >= self.max_pending_dial_total_messages) {
            return error.PendingDialQueueFull;
        }
        if (!self.pending_dial.contains(to) and self.pending_dial.count() >= self.max_pending_dial_peers) {
            return error.PendingDialQueueFull;
        }
        const gop = try self.pending_dial.getOrPut(self.allocator, to);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        if (gop.value_ptr.items.len >= self.max_pending_dial_messages) {
            return error.PendingDialQueueFull;
        }
        try gop.value_ptr.append(self.allocator, wire);
        self.pending_dial_total_messages += 1;
    }

    fn dropPendingDial(self: *Node, to: NodeId) void {
        if (self.pending_dial.fetchRemove(to)) |entry| {
            var list = entry.value;
            self.pending_dial_total_messages -|= list.items.len;
            for (list.items) |msg| msg.deinit(self.allocator);
            list.deinit(self.allocator);
        }
    }

    fn flushPendingDial(self: *Node, to: NodeId) Error!void {
        const entry = self.pending_dial.fetchRemove(to) orelse return;
        var list = entry.value;
        self.pending_dial_total_messages -|= list.items.len;
        var head: usize = 0;
        defer {
            // Only the unconsumed suffix is still ours to release.
            for (list.items[head..]) |msg| msg.deinit(self.allocator);
            list.deinit(self.allocator);
        }
        while (head < list.items.len) {
            const msg = list.items[head];
            head += 1;
            // Connected path: writeWireOnConnection takes ownership.
            self.writeWireOnConnection(to, msg) catch |err| return err;
        }
    }

    /// Record that a dial is wanted for `peer`. One entry per peer. `named`
    /// (the user named the peer: connectTo, join bootstrap) goes on
    /// `dial_stack`, served first and most recently named first, so a bulk
    /// bootstrap list of silent addresses cannot hold up a later-named live
    /// peer; everything else (sendWire's auto-dial for a peer we only know by
    /// a learned address) goes on `dial_queue`, FIFO after the named ones. A
    /// learned want that is later named is upgraded and pushed on the stack;
    /// its stale queue entry is skipped when popped.
    ///
    /// Bounds: at most `max_pending_dial_peers` peers have a want. A named
    /// want at the bound evicts the oldest queued (not in-flight) want —
    /// oldest learned first, else the oldest named — dropping its queued
    /// messages and telling the protocol it is away. A learned want at the
    /// bound is refused (`PendingDialQueueFull`; sendWire drops the message).
    fn wantDial(self: *Node, peer: NodeId, named: bool) Error!void {
        const want_state: DialState = if (named) .wanted_named else .wanted_learned;
        if (self.dial_state.get(peer)) |existing| {
            if (existing == .wanted_learned and want_state == .wanted_named) {
                try self.dial_stack.append(self.allocator, peer);
                self.dial_state.getPtr(peer).?.* = .wanted_named;
            }
            return;
        }
        if (self.dial_state.count() >= self.max_pending_dial_peers) {
            if (!named) return error.PendingDialQueueFull;
            try self.evictOldestQueuedDial();
        }
        try self.dial_state.put(self.allocator, peer, want_state);
        errdefer _ = self.dial_state.remove(peer);
        if (want_state == .wanted_named) {
            try self.dial_stack.append(self.allocator, peer);
        } else {
            try self.dial_queue.append(self.allocator, peer);
        }
    }

    /// Make room at the dial-peer bound for a named peer: drop the oldest
    /// queued (not in-flight) want — the oldest learned one if any, else the
    /// oldest named one — and tell the protocol that peer is away (its queued
    /// messages are dropped, never silently).
    fn evictOldestQueuedDial(self: *Node) Error!void {
        var victim: ?NodeId = null;
        var victim_qi: ?usize = null;
        var qi = self.dial_queue_head;
        while (qi < self.dial_queue.items.len) : (qi += 1) {
            const cand = self.dial_queue.items[qi];
            if (self.dial_state.get(cand)) |st| {
                if (st == .wanted_learned) {
                    victim = cand;
                    victim_qi = qi;
                    break;
                }
            }
        }
        if (victim == null) {
            var si: usize = 0;
            while (si < self.dial_stack.items.len) : (si += 1) {
                const cand = self.dial_stack.items[si];
                if (self.dial_state.get(cand)) |st| {
                    if (st == .wanted_named) {
                        victim = cand;
                        break;
                    }
                }
            }
        }
        const v = victim orelse return;
        _ = self.dial_state.remove(v);
        // Drop the evicted peer's queue entry too, so no stale entry outlives
        // its want (the queue stays bounded by the wanted peers).
        if (victim_qi) |qi_rm| {
            _ = self.dial_queue.orderedRemove(qi_rm);
        }
        self.dropPendingDial(v);
        try self.reportPeerDisconnected(v);
    }

    /// Next wanted peer: the named stack (newest first), then the learned
    /// queue (FIFO). Entries whose state no longer matches (a learned peer
    /// upgraded to named, or a peer whose want was resolved) are skipped.
    fn popWantedDial(self: *Node) ?NodeId {
        while (self.dial_stack.items.len > 0) {
            const peer = self.dial_stack.items[self.dial_stack.items.len - 1];
            self.dial_stack.items.len -= 1;
            if (self.dial_state.get(peer)) |st| {
                if (st == .wanted_named) return peer;
            }
        }
        while (self.dial_queue_head < self.dial_queue.items.len) {
            const peer = self.dial_queue.items[self.dial_queue_head];
            self.dial_queue_head += 1;
            self.compactDialQueue();
            if (self.dial_state.get(peer)) |st| {
                if (st == .wanted_learned) return peer;
            }
        }
        return null;
    }

    /// Compact `dial_queue` when the used-up front (head index) is larger than
    /// what is left. Bounded by the number of wanted peers, not by time: the
    /// queue holds at most one entry per wanted peer (a learned want upgraded
    /// to named leaves one stale entry, still at most one per peer), and the
    /// used-up front is dropped once it exceeds the tail, so the list stays
    /// below twice the number of wanted peers.
    fn compactDialQueue(self: *Node) void {
        const remaining = self.dial_queue.items.len - self.dial_queue_head;
        if (self.dial_queue_head <= remaining) return;
        if (remaining == 0) {
            self.dial_queue.clearRetainingCapacity();
            self.dial_queue_head = 0;
            return;
        }
        std.mem.copyForwards(NodeId, self.dial_queue.items[0..remaining], self.dial_queue.items[self.dial_queue_head..]);
        self.dial_queue.shrinkRetainingCapacity(remaining);
        self.dial_queue_head = 0;
    }

    /// The owner (GossipApi.Core under the actor lock, or runInlineDials for
    /// a Node used alone) asks for the next wanted dial. Returns the peer + a
    /// cloned address + the epoch watermark and marks the peer in flight, or
    /// null when nothing is wanted. A peer that already has a live connection
    /// (the peer dialled us first) needs no dial: its queued messages are
    /// flushed now. A peer with no address, or a failed flush, is reported as
    /// a failed dial.
    pub fn beginNextDial(self: *Node) Error!?DialRequest {
        var steps: usize = 0;
        while (steps < 4096) {
            const peer = self.popWantedDial() orelse break;
            steps += 1;
            if (self.connections.get(peer)) |pc| {
                if (!self.endpoint.connectionIsClosed(pc.connection)) {
                    _ = self.dial_state.remove(peer);
                    try self.flushPendingDialOrReport(peer);
                    continue;
                }
                // The old connection is gone: tell the protocol the peer went
                // away (so its neighbor view is not stale), then dial again
                // for the queued messages. A connection kept for reading for
                // this peer stays until the peer closes it or it is lost.
                try self.reportPeerDisconnected(peer);
            }
            const addr = self.peer_addrs.get(peer) orelse {
                _ = self.dial_state.remove(peer);
                self.dropPendingDial(peer);
                try self.reportPeerDisconnected(peer);
                continue;
            };
            const cloned = addr.clone(self.allocator) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => {
                    _ = self.dial_state.remove(peer);
                    self.dropPendingDial(peer);
                    try self.reportPeerDisconnected(peer);
                    continue;
                },
            };
            const watermark = self.next_conn_epoch;
            if (self.dial_state.getPtr(peer)) |st| st.* = .in_flight;
            return .{ .peer = peer, .addr = cloned, .epoch_watermark = watermark };
        }
        return null;
    }

    /// Owner applies a dial result under the actor lock (short). `conn` is the
    /// established connection or null on failure. `epoch_watermark` is
    /// `next_conn_epoch` when the dial started: a connection installed at or
    /// after it came up while the dial ran.
    pub fn finishDial(self: *Node, peer: NodeId, conn: ?transport.Connection, epoch_watermark: u64) Error!void {
        const dial_state = self.dial_state.fetchRemove(peer);
        if (conn) |c| {
            self.addConnection(c) catch |err| {
                if (err == error.OutOfMemory) return err;
                try self.reportPeerDisconnected(peer);
                return;
            };
            try self.flushPendingDialOrReport(peer);
            return;
        }
        // Failed dial.
        if (self.connections.get(peer)) |pc| {
            if (!self.endpoint.connectionIsClosed(pc.connection)) {
                // The peer dialled us while our dial ran: the queued messages
                // go out on that live connection and the protocol is not told
                // the peer is away.
                try self.flushPendingDialOrReport(peer);
                return;
            }
        }
        self.dropPendingDial(peer);
        // A connection installed since this dial started already carried the
        // peer's lifecycle; do not report a second peer_disconnected for it.
        // addConnection remembers an in-flight dial whose connection came up
        // (and may have been lost again since), so the report happens once
        // even when that connection is gone now. A second report would reach
        // hyparview with the peer only in its passive view and remove it
        // there (proto/hyparview.zig handleConnectionClosed).
        const came_up = (if (dial_state) |entry| entry.value == .in_flight_came_up else false) or
            (if (self.connections.get(peer)) |pc| pc.conn_epoch >= epoch_watermark else false);
        if (!came_up) try self.reportPeerDisconnected(peer);
    }

    fn flushPendingDialOrReport(self: *Node, peer: NodeId) Error!void {
        self.flushPendingDial(peer) catch |err| {
            if (err == error.OutOfMemory) return error.OutOfMemory;
            try self.reportPeerDisconnected(peer);
        };
    }

    fn reportPeerDisconnected(self: *Node, peer: NodeId) Error!void {
        if (builtin.is_test) self.test_peer_disconnected_reports += 1;
        try self.endActiveConnection(peer);
        const out = try self.protocol.handle(self.allocator, .{ .peer_disconnected = peer }, self.nowNs());
        defer self.allocator.free(out);
        try self.handleOut(out);
    }

    pub fn isJoined(self: *const Node, topic: TopicId) bool {
        const set = self.neighbors.get(topic) orelse return false;
        return set.count() > 0;
    }

    pub fn hasReceived(self: *const Node, topic: TopicId, content: []const u8) bool {
        for (self.received.items[self.received_head..]) |r| {
            if (std.mem.eql(u8, &r.topic, &topic) and std.mem.eql(u8, r.content, content)) return true;
        }
        return false;
    }

    pub fn popReceived(self: *Node) ?Received {
        if (self.received_head >= self.received.items.len) return null;
        const r = self.received.items[self.received_head];
        self.received_head += 1;
        if (self.received_head == self.received.items.len) {
            // Drained: reset so pushes reuse the capacity.
            self.received.clearRetainingCapacity();
            self.received_head = 0;
        }
        return r;
    }

    pub fn maxMessageSize(self: *const Node) usize {
        return self.max_message_size;
    }

    pub fn droppedReceivedCount(self: *const Node) usize {
        return self.dropped_received_messages;
    }

    pub fn droppedUserEventCount(self: *const Node) usize {
        return self.dropped_user_events;
    }

    pub fn popUserEvent(self: *Node) ?UserEvent {
        if (self.user_events_head >= self.user_events.items.len) return null;
        const ev = self.user_events.items[self.user_events_head];
        self.user_events_head += 1;
        if (self.user_events_head == self.user_events.items.len) {
            self.user_events.clearRetainingCapacity();
            self.user_events_head = 0;
        }
        return ev;
    }

    fn pushUserEvent(self: *Node, event: UserEvent) Error!void {
        const pending_count = self.user_events.items.len - self.user_events_head;
        if (pending_count < self.max_user_events) {
            try self.user_events.ensureUnusedCapacity(self.allocator, 1);
        } else if (pending_count > 0) {
            // Drop the oldest pending event (head-index pop — items.len is
            // unchanged, so reserve for the append).
            const dropped = self.user_events.items[self.user_events_head];
            self.user_events_head += 1;
            dropped.deinit(self.allocator);
            self.dropped_user_events += 1;
            try self.user_events.ensureUnusedCapacity(self.allocator, 1);
        } else {
            event.deinit(self.allocator);
            self.dropped_user_events += 1;
            return;
        }
        self.user_events.appendAssumeCapacity(event);
    }

    pub fn runUntilJoined(self: *Node, topic: TopicId) Error!void {
        const deadline = self.nowNs() + hang_watchdog_ns;
        while (!self.isJoined(topic)) {
            if (self.nowNs() > deadline) return error.HangWatchdog;
            try self.pump();
        }
    }

    pub fn runUntilReceived(self: *Node, topic: TopicId, content: []const u8) Error!void {
        const deadline = self.nowNs() + hang_watchdog_ns;
        while (!self.hasReceived(topic, content)) {
            if (self.nowNs() > deadline) return error.HangWatchdog;
            try self.pump();
        }
    }
};

test "Rust AddrInfo peer data encodes and decodes direct IPv4" {
    const allocator = std.testing.allocator;
    const direct: std.Io.net.IpAddress = .{ .ip4 = .{
        .bytes = .{ 127, 0, 0, 1 },
        .port = 1234,
    } };
    const encoded = try encodePeerData(allocator, direct);
    defer allocator.free(encoded);

    try std.testing.expectEqualSlices(u8, &.{ 0, 1, 0, 127, 0, 0, 1, 0xd2, 0x09 }, encoded);

    const peer = key.SecretKey.fromBytes(.{0x51} ** 32).public();
    var decoded = try decodePeerData(allocator, peer, encoded);
    defer decoded.deinit(allocator);
    try std.testing.expect(decoded.id.eql(peer));
    try std.testing.expectEqual(direct, decoded.firstIpAddr().?);
}

test "malformed peer data releases partial relay address" {
    const allocator = std.testing.allocator;
    const peer = key.SecretKey.fromBytes(.{0x52} ** 32).public();
    // Some relay URL followed by a direct-address count with a truncated entry.
    try std.testing.expectError(
        error.EndOfStream,
        decodePeerData(allocator, peer, &.{ 1, 9, 'h', 't', 't', 'p', ':', '/', '/', 'x', '/', 1, 0 }),
    );
}

test "Node rejects unsafe message and inbound chunk buffer limits" {
    const secret = key.SecretKey.fromBytes(.{0x53} ** 32);
    try std.testing.expectError(error.InvalidConfiguration, Node.initOptions(
        std.testing.allocator,
        std.testing.io,
        secret,
        GOSSIP_ALPN,
        .{ .protocol = .{ .max_message_size = types.MIN_MAX_MESSAGE_SIZE - 1 } },
    ));
    try std.testing.expectError(error.InvalidConfiguration, Node.initOptions(
        std.testing.allocator,
        std.testing.io,
        secret,
        GOSSIP_ALPN,
        .{ .inbound_chunk_buffer_size = 0 },
    ));
}

test "readFrameSlice accepts len == max (iroh read_lp inclusive-max)" {
    const max: usize = 4;
    var exact: [8]u8 = undefined;
    std.mem.writeInt(u32, exact[0..4], @as(u32, 4), .big);
    @memset(exact[4..], 1);
    const got_exact = (try readFrameSlice(&exact, max)).?;
    try std.testing.expectEqual(@as(usize, 4), got_exact.body.len);
    try std.testing.expectEqual(@as(usize, 8), got_exact.total_len);

    var under: [7]u8 = undefined;
    std.mem.writeInt(u32, under[0..4], @as(u32, 3), .big);
    @memset(under[4..], 1);
    const got = (try readFrameSlice(&under, max)).?;
    try std.testing.expectEqual(@as(usize, 3), got.body.len);
    try std.testing.expectEqual(@as(usize, 7), got.total_len);

    var over_hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, over_hdr[0..4], @as(u32, 5), .big);
    try std.testing.expectError(error.MessageTooLarge, readFrameSlice(&over_hdr, max));
}

test "readFrameSlice mixed-max: body == receiver.max is accepted" {
    const sender_max: usize = 8192;
    const receiver_max: usize = 4096;
    const body = [_]u8{0xab} ** 4096;

    var out_buf: [4 + 4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out_buf);
    try frame.writeFrameLimited(&w, &body, sender_max);
    const written = w.buffered();

    const got = (try readFrameSlice(written, receiver_max)).?;
    try std.testing.expectEqual(@as(usize, receiver_max), got.body.len);
    try std.testing.expectEqualSlices(u8, &body, got.body);
    try std.testing.expectEqual(@as(usize, 4 + receiver_max), got.total_len);
}

test "evictLearnedPeers drops expired peers even when under the limit" {
    const alloc = std.testing.allocator;
    var addrs: std.AutoHashMapUnmanaged(NodeId, transport.NodeAddr) = .empty;
    defer {
        var it = addrs.iterator();
        while (it.next()) |e| e.value_ptr.deinit(alloc);
        addrs.deinit(alloc);
    }
    var learned: std.AutoHashMapUnmanaged(NodeId, u64) = .empty;
    defer learned.deinit(alloc);

    const stale = key.SecretKey.fromBytes(.{0x11} ** 32).public();
    const fresh = key.SecretKey.fromBytes(.{0x22} ** 32).public();
    const also_fresh = key.SecretKey.fromBytes(.{0x33} ** 32).public();
    try addrs.put(alloc, stale, transport.NodeAddr.new(stale));
    try addrs.put(alloc, fresh, transport.NodeAddr.new(fresh));
    try addrs.put(alloc, also_fresh, transport.NodeAddr.new(also_fresh));
    try learned.put(alloc, fresh, 80);
    try learned.put(alloc, also_fresh, 90);
    try learned.put(alloc, stale, 0);

    try evictLearnedPeerMaps(alloc, &addrs, &learned, 100, 50, 10, true);
    try std.testing.expect(!learned.contains(stale));
    try std.testing.expect(!addrs.contains(stale));
    try std.testing.expect(learned.contains(fresh));
    try std.testing.expect(learned.contains(also_fresh));
    try std.testing.expect(addrs.contains(fresh));
    try std.testing.expect(addrs.contains(also_fresh));
}

test "evictLearnedPeers drops oldest until under max_learned_peers" {
    const alloc = std.testing.allocator;
    var addrs: std.AutoHashMapUnmanaged(NodeId, transport.NodeAddr) = .empty;
    defer {
        var it = addrs.iterator();
        while (it.next()) |e| e.value_ptr.deinit(alloc);
        addrs.deinit(alloc);
    }
    var learned: std.AutoHashMapUnmanaged(NodeId, u64) = .empty;
    defer learned.deinit(alloc);

    const older = key.SecretKey.fromBytes(.{0x41} ** 32).public();
    const newer = key.SecretKey.fromBytes(.{0x42} ** 32).public();
    try addrs.put(alloc, older, transport.NodeAddr.new(older));
    try addrs.put(alloc, newer, transport.NodeAddr.new(newer));
    try learned.put(alloc, older, 10);
    try learned.put(alloc, newer, 20);

    try evictLearnedPeerMaps(alloc, &addrs, &learned, 30, 1_000, 2, true);
    try std.testing.expect(!learned.contains(older));
    try std.testing.expect(!addrs.contains(older));
    try std.testing.expect(learned.contains(newer));
    try std.testing.expect(addrs.contains(newer));
    try std.testing.expectEqual(@as(usize, 1), learned.count());
}

test "evictLearnedPeers leaves manual (non-learned) peers in place" {
    const alloc = std.testing.allocator;
    var addrs: std.AutoHashMapUnmanaged(NodeId, transport.NodeAddr) = .empty;
    defer {
        var it = addrs.iterator();
        while (it.next()) |e| e.value_ptr.deinit(alloc);
        addrs.deinit(alloc);
    }
    var learned: std.AutoHashMapUnmanaged(NodeId, u64) = .empty;
    defer learned.deinit(alloc);

    const manual = key.SecretKey.fromBytes(.{0x61} ** 32).public();
    const stale = key.SecretKey.fromBytes(.{0x62} ** 32).public();
    try addrs.put(alloc, manual, transport.NodeAddr.new(manual));
    try addrs.put(alloc, stale, transport.NodeAddr.new(stale));
    try learned.put(alloc, stale, 0);

    try evictLearnedPeerMaps(alloc, &addrs, &learned, 100, 10, 1, true);
    try std.testing.expect(!learned.contains(stale));
    try std.testing.expect(!addrs.contains(stale));
    try std.testing.expect(addrs.contains(manual));
    try std.testing.expect(!learned.contains(manual));
}

// ---------------------------------------------------------------------------
// stream-r3 S0 M6 delayed-FIN consumer test (gossip QUIC net, A2 v2.1)
// ---------------------------------------------------------------------------

fn acceptOneForTest(t: transport.Transport) !transport.Connection {
    return t.accept();
}

fn finishSendForTest(s: transport.SendStream, w: *transport.SendWriter) !void {
    try s.finish(w);
}

test "stream-r3: M6 delayed FIN consumer gossip net drains to EOF" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    const server_key = key.SecretKey.fromBytes([_]u8{0x57} ** 32);
    const client_key = key.SecretKey.fromBytes([_]u8{0x58} ** 32);
    var receiver = try Node.init(alloc, io, server_key, alpn);
    defer receiver.deinit();
    const client_ep = try factory.createForProduct(alloc, io, client_key, alpn, .{
        .accept_unknown_peer = true,
    });
    defer client_ep.deinit();

    var accept_future = try io.concurrent(acceptOneForTest, .{receiver.transport});
    errdefer _ = accept_future.cancel(io) catch {};
    const client_conn = try client_ep.transport().connect(.{
        .id = receiver.id,
        .addrs = &.{.{ .ip = receiver.localAddress() }},
    });
    defer client_conn.close();
    const srv_conn = try accept_future.await(io);
    try receiver.addConnection(srv_conn);

    const topic: TopicId = .{0x42} ** 32;
    const send = try client_conn.openUni();
    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    const body = try (types.TopicMessage(NodeId){ .gossip = .prune }).encode(alloc);
    defer alloc.free(body);
    var wbuf: [256]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    const w = sw.writer();
    try frame.writeFrame(w, header_bytes);
    try frame.writeFrame(w, body);
    try sw.flush();

    // Pump the receiver until both framed messages are consumed (no FIN yet).
    var waited_ms: usize = 0;
    while (waited_ms < 400) : (waited_ms += 5) {
        std.Io.sleep(io, .fromMilliseconds(5), .awake) catch {};
        try receiver.pump();
        try sw.flush();
        var got_both = false;
        if (receiver.inbound_streams.count() == 1) {
            var it = receiver.inbound_streams.valueIterator();
            if (it.next()) |st| got_both = st.topic != null and st.buffer.items.len == 0;
        }
        if (got_both) break;
    }
    // No STOP_SENDING / RESET_STREAM from the receiver while FIN is held.
    try std.testing.expectEqual(@as(?u64, null), send.resetCode());

    // Release FIN; the receiver consumes the terminal FIN and drops the stream.
    var fin_fut = try io.concurrent(finishSendForTest, .{ send, &sw });
    errdefer _ = fin_fut.cancel(io) catch {};
    var waited_rounds: usize = 0;
    while (waited_rounds < 4000) : (waited_rounds += 1) {
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        try receiver.pump();
        if (receiver.inbound_streams.count() == 0) break;
    }
    try fin_fut.await(io);
    try std.testing.expectEqual(@as(usize, 0), receiver.inbound_streams.count());
    try std.testing.expectEqual(@as(?u64, null), send.resetCode());
}

fn auditAppendFrame(allocator: std.mem.Allocator, list: *std.ArrayList(u8), body: []const u8) !void {
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, @intCast(body.len), .big);
    try list.appendSlice(allocator, &hdr);
    try list.appendSlice(allocator, body);
}

test "audit: gossip polls transport once per batch and closePeer visits streams linearly" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var server = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x79} ** 32), alpn);
    defer server.deinit();

    // Target peer: a real connected client so sendWire succeeds on this peer
    // (a send to an unknown peer `continue`s past the post-sendWire site).
    var client = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x7A} ** 32), alpn);
    defer client.deinit();
    try client.registerPeer(server.id, .{ .id = server.id, .addrs = &.{.{ .ip = server.localAddress() }} });
    var accept_future = try io.concurrent(acceptOneForTest, .{server.transport});
    errdefer _ = accept_future.cancel(io) catch {};
    _ = try client.connectTo(server.id);
    const srv_conn = try accept_future.await(io);
    try server.addConnection(srv_conn);

    // (1) One pollTransport per handled batch: four send_message out-events to
    // a CONNECTED peer all reach the post-sendWire site, so a per-send poll
    // would run four extra polls on top of the one batch-end poll.
    {
        var events: [4]state.OutEvent(NodeId) = undefined;
        for (&events, 0..) |*ev, i| {
            const topic: TopicId = .{@as(u8, @intCast(0x50 + i))} ** 32;
            ev.* = .{ .send_message = .{ .to = client.id, .message = .{ .topic = topic, .message = .{ .gossip = .prune } } } };
        }
        server.test_poll_calls = 0;
        try server.handleOut(events[0..]);
        // Every send took the live-connection path (four streams created); no
        // event fell into the PeerAddrUnknown continue path.
        try std.testing.expectEqual(@as(usize, 4), server.outbound_streams.count());
        try std.testing.expectEqual(@as(usize, 1), server.test_poll_calls);
    }

    // (2) closePeer collects the closing peer's streams in one pass over the
    // map. Other peers' streams are interleaved in the same map, so a
    // rescan-from-start after each removal (O(S^2)) walks the other peers'
    // entries again for every closed stream.
    {
        const T = 8; // streams owned by the closing peer (4 from batch above + 4)
        const OTHERS_PER_PEER = 8;
        const OTHER_PEERS = 3;
        const OTHERS = OTHER_PEERS * OTHERS_PER_PEER;
        const M = T + OTHERS;

        var others: [OTHER_PEERS]Node = undefined;
        var others_init: usize = 0;
        defer {
            for (others[0..others_init]) |*o| o.deinit();
        }
        for (&others, 0..) |*other, k| {
            const secret = key.SecretKey.fromBytes([_]u8{@intCast(0x90 + k)} ** 32);
            other.* = try Node.init(alloc, io, secret, alpn);
            others_init += 1;
            try other.registerPeer(server.id, .{ .id = server.id, .addrs = &.{.{ .ip = server.localAddress() }} });
            var fut = try io.concurrent(acceptOneForTest, .{server.transport});
            errdefer _ = fut.cancel(io) catch {};
            _ = try other.connectTo(server.id);
            const conn = try fut.await(io);
            try server.addConnection(conn);
            for (0..OTHERS_PER_PEER) |i| {
                const topic: TopicId = .{@as(u8, @intCast(0x60 + i))} ** 32;
                try server.sendWire(other.id, .{ .topic = topic, .message = .{ .gossip = .prune } }, true);
            }
            // Interleave one closing-peer stream after each other peer's batch.
            const target_topic: TopicId = .{@as(u8, @intCast(0x54 + k))} ** 32;
            try server.sendWire(client.id, .{ .topic = target_topic, .message = .{ .gossip = .prune } }, true);
        }
        {
            const target_topic: TopicId = .{0x57} ** 32;
            try server.sendWire(client.id, .{ .topic = target_topic, .message = .{ .gossip = .prune } }, true);
        }

        try std.testing.expectEqual(@as(usize, M), server.outbound_streams.count());

        // Inbound half of closePeer: seed inbound streams owned by the closing
        // peer interleaved with other peers' inbound streams, so a rescan-from-
        // start removal loop re-walks the other peers' entries for every
        // closed stream (the M7b mutant on the inbound half).
        const INBOUND_T = 8;
        const INBOUND_OTHERS_PER_PEER = 8;
        const INBOUND_OTHERS = OTHER_PEERS * INBOUND_OTHERS_PER_PEER;
        const INBOUND_M = INBOUND_T + INBOUND_OTHERS;
        const TOTAL_M = M + INBOUND_M;
        const client_epoch = server.connections.get(client.id).?.conn_epoch;
        for (others[0..OTHER_PEERS], 0..) |other, k| {
            const other_epoch = server.connections.get(other.id).?.conn_epoch;
            for (0..INBOUND_OTHERS_PER_PEER) |i| {
                try server.inbound_streams.put(alloc, .{ .peer = other.id, .stream_id = 1_000 + i, .conn_epoch = other_epoch }, .{});
            }
            try server.inbound_streams.put(alloc, .{ .peer = client.id, .stream_id = 2_000 + k, .conn_epoch = client_epoch }, .{});
        }
        for (0..INBOUND_T - OTHER_PEERS) |i| {
            try server.inbound_streams.put(alloc, .{ .peer = client.id, .stream_id = 3_000 + i, .conn_epoch = client_epoch }, .{});
        }
        try std.testing.expectEqual(@as(usize, INBOUND_M), server.inbound_streams.count());

        server.test_stream_visits = 0;
        try server.closePeer(client.id);
        try std.testing.expectEqual(@as(usize, OTHERS), server.outbound_streams.count());
        try std.testing.expectEqual(@as(usize, INBOUND_OTHERS), server.inbound_streams.count());
        {
            var it = server.outbound_streams.keyIterator();
            while (it.next()) |stream_key| {
                try std.testing.expect(!stream_key.peer.eql(client.id));
            }
        }
        {
            var it = server.inbound_streams.keyIterator();
            while (it.next()) |stream_key| {
                try std.testing.expect(!stream_key.peer.eql(client.id));
            }
        }
        // Linear: one pass visits all M outbound keys and all INBOUND_M inbound
        // keys. A rescan-from-start visits the interleaved other-peer entries
        // again for each closed stream (well above 2*TOTAL_M + 2 for this
        // layout).
        try std.testing.expect(server.test_stream_visits <= 2 * TOTAL_M + 2);
        try std.testing.expect(server.test_stream_visits >= TOTAL_M);
    }
}

test "audit: gossip inbound buffer rejected at budget while inbox is full" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x7B} ** 32), alpn);
    defer node.deinit();
    node.max_inbox_messages = 1;
    const peer = key.SecretKey.fromBytes(.{0x7C} ** 32).public();
    const topic: TopicId = .{0x55} ** 32;
    const stream_id: u64 = 9;
    const max = node.max_message_size;

    const header_body = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_body);
    const payload = try alloc.alloc(u8, max / 2);
    defer alloc.free(payload);
    @memset(payload, 'A');
    const payload_id = types.messageIdFromContent(payload);
    const msg_body = try (types.TopicMessage(NodeId){ .gossip = .{ .gossip = .{
        .id = payload_id,
        .content = payload,
        .scope = .{ .swarm = .{ .value = 0 } },
    } } }).encode(alloc);
    defer alloc.free(msg_body);

    var chunk: std.ArrayList(u8) = .empty;
    defer chunk.deinit(alloc);
    try auditAppendFrame(alloc, &chunk, header_body);
    try auditAppendFrame(alloc, &chunk, msg_body);
    const frame_only = chunk.items[4 + header_body.len ..];

    // First chunk: header + one valid message fills the inbox (capacity 1).
    const first_frames = try node.handleInboundChunk(peer, stream_id, chunk.items, false, 64);
    try std.testing.expect(first_frames >= 1);
    try std.testing.expectEqual(@as(usize, 1), node.inbox.items.len);

    // Second valid frame while the inbox is FULL: retained but not decoded.
    const second_frames = try node.handleInboundChunk(peer, stream_id, frame_only, false, 64);
    try std.testing.expectEqual(@as(usize, 0), second_frames);
    {
        const st = node.inbound_streams.get(.{ .peer = peer, .stream_id = stream_id }).?;
        try std.testing.expect(st.buffer.items.len <= max + 4);
    }

    // Next chunk pushes the retained buffer past max + 4: rejected BEFORE the
    // inbox drains (base only rejected when the head frame was incomplete).
    try std.testing.expectError(error.MessageTooLarge, node.handleInboundChunk(peer, stream_id, frame_only, false, 64));
    // The pump removes the stream on a decode error (pollInbound contract):
    // no unbounded retained bytes remain.
    node.removeInboundStream(.{ .peer = peer, .stream_id = stream_id });
    try std.testing.expectEqual(@as(usize, 0), node.inbound_streams.count());
}

/// Test-only compile-compat helper (L8 FR1 F8): sets a struct field by name
/// when the type declares it. On the pre-fix tree the node-wide inbound budget
/// fields are absent, the branch is not analyzed, and the same assertions run
/// against the unbounded behavior (base-RED).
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

test "audit: gossip inbound stream count and bytes stay within node budgets" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const peer = key.SecretKey.fromBytes(.{0x7E} ** 32).public();
    const topic: TopicId = .{0x66} ** 32;

    const header_body = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_body);
    const content = "budget-filler";
    const msg_body = try (types.TopicMessage(NodeId){ .gossip = .{ .gossip = .{
        .id = types.messageIdFromContent(content),
        .content = content,
        .scope = .{ .swarm = .{ .value = 0 } },
    } } }).encode(alloc);
    defer alloc.free(msg_body);
    var fill_chunk: std.ArrayList(u8) = .empty;
    defer fill_chunk.deinit(alloc);
    try auditAppendFrame(alloc, &fill_chunk, header_body);
    try auditAppendFrame(alloc, &fill_chunk, msg_body);

    // A legal partial frame: header frame + a message frame that declares
    // 200 bytes and delivers 100 (retained until the rest arrives).
    var partial_chunk: std.ArrayList(u8) = .empty;
    defer partial_chunk.deinit(alloc);
    try auditAppendFrame(alloc, &partial_chunk, header_body);
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, 200, .big);
    try partial_chunk.appendSlice(alloc, &hdr);
    try partial_chunk.appendNTimes(alloc, 0x41, 100);

    // (i) The byte budget charges what an entry costs, not only its buffered
    // bytes: a zero-byte stream already costs the per-entry overhead.
    {
        var node = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x7C} ** 32), alpn);
        defer node.deinit();
        try std.testing.expectEqual(@as(usize, 0), try node.handleInboundChunk(peer, 50, &.{}, false, 64));
        try std.testing.expect(node.inbound_streams.contains(.{ .peer = peer, .stream_id = 50 }));
        const entry_cost = node.inbound_stream_bytes;
        try std.testing.expect(entry_cost > 0);

        // A second entry pushes the node-wide retained-byte total over the
        // budget: rejected and released.
        node.max_inbound_stream_bytes = entry_cost;
        try std.testing.expectError(error.InboundBufferBudgetExceeded, node.handleInboundChunk(peer, 51, &.{}, false, 64));
        try std.testing.expect(!node.inbound_streams.contains(.{ .peer = peer, .stream_id = 51 }));
        try std.testing.expectEqual(entry_cost, node.inbound_stream_bytes);

        // Growing the first entry past the budget (capacity growth) releases
        // its state too.
        try std.testing.expectError(error.InboundBufferBudgetExceeded, node.handleInboundChunk(peer, 50, &.{ 0, 0 }, false, 64));
        try std.testing.expect(!node.inbound_streams.contains(.{ .peer = peer, .stream_id = 50 }));
        try std.testing.expectEqual(@as(usize, 0), node.inbound_stream_bytes);
    }

    // (ii) Retained bytes across streams: total charged > sum of buffered
    // capacities (entry overhead is counted), and the budget bounds the sum.
    {
        var node = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x71} ** 32), alpn);
        defer node.deinit();
        node.max_inbox_messages = 1;
        _ = try node.handleInboundChunk(peer, 0, fill_chunk.items, false, 64);
        try std.testing.expectEqual(@as(usize, 1), node.inbox.items.len);
        try std.testing.expectEqual(@as(usize, 0), try node.handleInboundChunk(peer, 100, partial_chunk.items, false, 64));
        var sum_cap: usize = 0;
        {
            var it = node.inbound_streams.valueIterator();
            while (it.next()) |st| sum_cap += st.buffer.capacity;
        }
        try std.testing.expect(node.inbound_stream_bytes > sum_cap);
        try std.testing.expect(node.inbound_stream_bytes <= node.max_inbound_stream_bytes);

        // Tighten the budget to exactly what is held: another stream is
        // rejected and released, and the held total never exceeds the budget.
        node.max_inbound_stream_bytes = node.inbound_stream_bytes;
        try std.testing.expectError(error.InboundBufferBudgetExceeded, node.handleInboundChunk(peer, 101, partial_chunk.items, false, 64));
        try std.testing.expect(!node.inbound_streams.contains(.{ .peer = peer, .stream_id = 101 }));
        try std.testing.expect(node.inbound_stream_bytes <= node.max_inbound_stream_bytes);

        // Growing an existing stream past the budget releases its state too.
        try std.testing.expectError(error.InboundBufferBudgetExceeded, node.handleInboundChunk(peer, 100, &.{ 'B', 'B' }, false, 64));
        try std.testing.expect(!node.inbound_streams.contains(.{ .peer = peer, .stream_id = 100 }));
        try std.testing.expect(node.inbound_stream_bytes <= node.max_inbound_stream_bytes);
    }
}

test "audit: gossip learned-peer merge is deduped and capped per peer" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x7F} ** 32), alpn);
    defer node.deinit();
    const peer = key.SecretKey.fromBytes(.{0x80} ** 32).public();

    // First learnPeer creates the learned record for the peer.
    {
        var first = try transport.NodeAddr.fromParts(alloc, peer, &.{.{ .ip = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = 1000 } } }});
        defer first.deinit(alloc);
        try node.learnPeer(peer, first, 1);
    }
    // Repeated peer-data updates carry new addresses: without a per-peer cap
    // the stored record grows by one unique address per update (peer-driven).
    for (0..64) |k| {
        var more = try transport.NodeAddr.fromParts(alloc, peer, &.{.{ .ip = .{ .ip4 = .{ .bytes = .{ 10, 0, 1, @intCast(k) }, .port = 1001 } } }});
        defer more.deinit(alloc);
        try node.learnPeer(peer, more, 2 + k);
    }
    const stored = node.peer_addrs.getPtr(peer) orelse return error.MissingLearnedPeer;
    try std.testing.expect(stored.addrs.len <= 16);
    // Dedup: re-learning an address already stored adds nothing.
    const before = stored.addrs.len;
    var dup = try transport.NodeAddr.fromParts(alloc, peer, &.{.{ .ip = .{ .ip4 = .{ .bytes = .{ 10, 0, 1, 0 }, .port = 1001 } } }});
    defer dup.deinit(alloc);
    try node.learnPeer(peer, dup, 1000);
    try std.testing.expectEqual(before, node.peer_addrs.getPtr(peer).?.addrs.len);

    // L8 FR2 item 5 (F17): a peer's FIRST learned record is capped like a
    // merged one. A single peer-data message cannot store an unbounded
    // address list.
    {
        const peer2 = key.SecretKey.fromBytes(.{0x81} ** 32).public();
        var first_many: [64]transport.TransportAddr = undefined;
        for (&first_many, 0..) |*a, k| {
            a.* = .{ .ip = .{ .ip4 = .{ .bytes = .{ 10, 1, 0, @intCast(k) }, .port = 2000 } } };
        }
        var big = try transport.NodeAddr.fromParts(alloc, peer2, &first_many);
        defer big.deinit(alloc);
        try node.learnPeer(peer2, big, 2000);
        const stored2 = node.peer_addrs.getPtr(peer2) orelse return error.MissingLearnedPeer;
        try std.testing.expect(stored2.addrs.len <= 16);
    }
}

// ---------------------------------------------------------------------------
// L8 FR2 items 3/4: stream limits that fit normal use (no node-wide count),
// byte budget accounting, and a rejected stream stays rejected.
// ---------------------------------------------------------------------------

fn auditGossipFrameChunk(allocator: std.mem.Allocator, topic: TopicId, content: []const u8) !std.ArrayList(u8) {
    var chunk: std.ArrayList(u8) = .empty;
    errdefer chunk.deinit(allocator);
    const header_body = try (StreamHeader{ .topic_id = topic }).encode(allocator);
    defer allocator.free(header_body);
    try auditAppendFrame(allocator, &chunk, header_body);
    const msg_body = try (types.TopicMessage(NodeId){ .gossip = .{ .gossip = .{
        .id = types.messageIdFromContent(content),
        .content = content,
        .scope = .{ .swarm = .{ .value = 0 } },
    } } }).encode(allocator);
    defer allocator.free(msg_body);
    try auditAppendFrame(allocator, &chunk, msg_body);
    return chunk;
}

fn auditPartialFrameChunk(allocator: std.mem.Allocator, topic: TopicId) !std.ArrayList(u8) {
    var chunk: std.ArrayList(u8) = .empty;
    errdefer chunk.deinit(allocator);
    const header_body = try (StreamHeader{ .topic_id = topic }).encode(allocator);
    defer allocator.free(header_body);
    try auditAppendFrame(allocator, &chunk, header_body);
    var hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &hdr, 200, .big);
    try chunk.appendSlice(allocator, &hdr);
    try chunk.appendNTimes(allocator, 0x41, 100);
    return chunk;
}

fn auditInboxHasContent(node: *const Node, from: NodeId, content: []const u8) bool {
    for (node.inbox.items) |ev| switch (ev) {
        .recv_message => |rm| {
            if (!rm.from.eql(from)) continue;
            switch (rm.message.message) {
                .gossip => |pm| switch (pm) {
                    .gossip => |g| if (std.mem.eql(u8, g.content, content)) return true,
                    else => {},
                },
                else => {},
            }
        },
        else => {},
    };
    return false;
}

fn auditRejectedStreamCount(comptime T: type, ptr: *const T) ?usize {
    if (comptime @hasField(T, "rejected_inbound_streams")) {
        const list = @field(ptr, "rejected_inbound_streams");
        var n: usize = @intCast(list.items.len);
        if (comptime @hasField(T, "rejected_inbound_head")) {
            const head: usize = @field(ptr, "rejected_inbound_head");
            n -|= head;
        }
        return n;
    } else {
        return null;
    }
}

test "audit: gossip accepts 500 honest inbound streams across 5 peers" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x8E} ** 32), alpn);
    defer node.deinit();

    const PEERS = 5;
    const STREAMS_PER_PEER = 100; // 100 topics x 5 neighbours = 500 open streams
    const TOTAL = PEERS * STREAMS_PER_PEER;

    for (0..PEERS) |p| {
        const peer = key.SecretKey.fromBytes([_]u8{@intCast(0xA0 + p)} ** 32).public();
        for (0..STREAMS_PER_PEER) |s| {
            var tb: [32]u8 = .{0} ** 32;
            tb[0] = @intCast(p);
            tb[1] = @intCast(s);
            const topic: TopicId = tb;
            var chunk = try auditGossipFrameChunk(alloc, topic, "honest");
            defer chunk.deinit(alloc);
            const frames = try node.handleInboundChunk(peer, s, chunk.items, false, 64);
            try std.testing.expectEqual(@as(usize, 1), frames);
        }
    }

    try std.testing.expectEqual(@as(usize, TOTAL), node.inbox.items.len);
    try std.testing.expectEqual(@as(usize, TOTAL), node.inbound_streams.count());
    try std.testing.expect(node.inbound_stream_bytes <= node.max_inbound_stream_bytes);

    // Each of the 500 streams delivered its own (topic-distinct) message and
    // consumed its frame: the retained state still holds the open stream.
    var seen: std.AutoHashMap(TopicId, void) = .init(alloc);
    defer seen.deinit();
    for (node.inbox.items) |ev| switch (ev) {
        .recv_message => |rm| try seen.put(rm.message.topic, {}),
        else => {},
    };
    try std.testing.expectEqual(@as(usize, TOTAL), seen.count());
    var it = node.inbound_streams.valueIterator();
    while (it.next()) |st| {
        try std.testing.expect(st.topic != null);
        try std.testing.expectEqual(@as(usize, 0), st.buffer.items.len);
    }
}

test "audit: gossip honest endpoints deliver 80 open inbound streams across 5 peers" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x8A} ** 32), alpn);
    defer receiver.deinit();

    // Real endpoints: 5 peers x 16 open uni streams each = 80, which exceeds
    // the old node-wide count of 64.
    const PEERS = 5;
    const STREAMS_PER_PEER = 16;
    const TOTAL = PEERS * STREAMS_PER_PEER;

    var client_eps: [PEERS]factory.AnyEndpoint = undefined;
    var eps_init: usize = 0;
    var client_conns: [PEERS]transport.Connection = undefined;
    var conns_init: usize = 0;
    defer {
        for (client_conns[0..conns_init]) |c| c.close();
        for (client_eps[0..eps_init]) |*ep| ep.deinit();
    }

    for (0..PEERS) |p| {
        const secret = key.SecretKey.fromBytes([_]u8{@intCast(0x8B + p)} ** 32);
        client_eps[eps_init] = try factory.createForProduct(
            alloc,
            io,
            secret,
            alpn,
            .{ .accept_unknown_peer = true },
        );
        eps_init += 1;
        client_conns[conns_init] = try client_eps[p].transport().connect(.{
            .id = receiver.id,
            .addrs = &.{.{ .ip = receiver.localAddress() }},
        });
        conns_init += 1;
        var waited: usize = 0;
        while (receiver.connections.count() < p + 1 and waited < 5_000) : (waited += 1) {
            for (client_eps[0..eps_init]) |*ep| ep.pollOnce() catch {};
            try receiver.pollTransport();
            if (receiver.connections.count() >= p + 1) break;
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expectEqual(@as(usize, p + 1), receiver.connections.count());
    }

    var streams: [PEERS][STREAMS_PER_PEER]transport.SendStream = undefined;
    for (0..PEERS) |p| {
        for (0..STREAMS_PER_PEER) |s| streams[p][s] = try client_conns[p].openUni();
    }
    var wbuf: [512]u8 = undefined;
    for (0..PEERS) |p| {
        for (0..STREAMS_PER_PEER) |s| {
            var tb: [32]u8 = .{0} ** 32;
            tb[0] = @intCast(p);
            tb[1] = @intCast(s);
            const topic: TopicId = tb;
            var cbuf: [32]u8 = undefined;
            const content = try std.fmt.bufPrint(&cbuf, "h{d}-{d}", .{ p, s });
            var chunk = try auditGossipFrameChunk(alloc, topic, content);
            defer chunk.deinit(alloc);
            var sw = streams[p][s].writer(wbuf[0..]);
            try sw.writer().writeAll(chunk.items);
            try sw.flush();
        }
    }

    var waited: usize = 0;
    while (receiver.inbox.items.len < TOTAL and waited < 5_000) : (waited += 1) {
        for (client_eps[0..eps_init]) |*ep| ep.pollOnce() catch {};
        try receiver.pollTransport();
        if (receiver.inbox.items.len >= TOTAL) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, TOTAL), receiver.inbox.items.len);
    try std.testing.expectEqual(@as(usize, TOTAL), receiver.inbound_streams.count());
    try std.testing.expect(receiver.inbound_stream_bytes <= receiver.max_inbound_stream_bytes);
    var seen: std.AutoHashMap(TopicId, void) = .init(alloc);
    defer seen.deinit();
    for (receiver.inbox.items) |ev| switch (ev) {
        .recv_message => |rm| try seen.put(rm.message.topic, {}),
        else => {},
    };
    try std.testing.expectEqual(@as(usize, TOTAL), seen.count());
    var it = receiver.inbound_streams.valueIterator();
    while (it.next()) |st| {
        try std.testing.expect(st.topic != null);
        try std.testing.expectEqual(@as(usize, 0), st.buffer.items.len);
    }
}

test "audit: gossip one peer cannot take the inbound stream budget from another" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0x91} ** 32), alpn);
    defer receiver.deinit();

    const bad_secret = key.SecretKey.fromBytes(.{0x92} ** 32);
    var bad_ep = try factory.createForProduct(alloc, io, bad_secret, alpn, .{ .accept_unknown_peer = true });
    defer bad_ep.deinit();
    const bad_conn = try bad_ep.transport().connect(.{
        .id = receiver.id,
        .addrs = &.{.{ .ip = receiver.localAddress() }},
    });
    defer bad_conn.close();
    {
        var waited: usize = 0;
        while (receiver.connections.count() < 1 and waited < 5_000) : (waited += 1) {
            bad_ep.pollOnce() catch {};
            try receiver.pollTransport();
            if (receiver.connections.count() >= 1) break;
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expectEqual(@as(usize, 1), receiver.connections.count());
    }

    // The bad peer opens as many uni streams as its transport allows, each
    // carrying a partial frame (a valid header plus an incomplete message).
    //
    // "As many as the transport allows" cannot be a count the test names:
    // opening past the receiver's advertised `initial_max_streams_uni`
    // credit is engine-dependent. noq's `openUni` refuses past credit with
    // StreamLimit (the old loop's `catch break` stopped there, so the
    // opened count equaled the delivered count by accident); picoquic's
    // `openUni` succeeds locally and holds streams past credit back, so the
    // old fixed 256-strong loop opened 256 while only the advertised number
    // (100) reached the receiver (`expected 256, found 100`). The brief
    // forbids a new literal for the credit and shared code cannot import an
    // engine module to read it (the S6/S7 boundary: shared sees only the
    // transport door), so the count is discovered the way a real peer
    // discovers it: pump until `openUni` says StreamLimit (the transport
    // contract's documented exhaustion signal), retrying through the
    // receiver's MAX_STREAMS updates as the pump advances, and stop at the
    // first non-StreamLimit outcome. Both engines then deliver every opened
    // stream, and the receiver's inbound entries equal the opened count —
    // what this phase proves (the transport's per-connection limit, not
    // gossip's byte budget, bounds it).
    var partial_chunk = try auditPartialFrameChunk(alloc, .{0x67} ** 32);
    defer partial_chunk.deinit(alloc);
    var bad_streams: std.ArrayList(transport.SendStream) = .empty;
    defer bad_streams.deinit(alloc);
    var wbuf: [512]u8 = undefined;
    {
        var credit_waited: usize = 0;
        while (true) {
            const s = bad_conn.openUni() catch |err| switch (err) {
                error.StreamLimit => {
                    // No credit yet: pump both ends so the receiver's
                    // MAX_STREAMS (noq) can arrive, then retry. Picoquic
                    // never returns StreamLimit here — it opens locally and
                    // holds past-credit streams back — so this branch is the
                    // noq discovery path; the settle below handles picoquic.
                    bad_ep.pollOnce() catch {};
                    try receiver.pollTransport();
                    credit_waited += 1;
                    if (credit_waited >= 5_000) break;
                    std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
                    continue;
                },
                else => break,
            };
            try bad_streams.append(alloc, s);
            var sw = s.writer(wbuf[0..]);
            try sw.writer().writeAll(partial_chunk.items);
            try sw.flush();
            // Picoquic opens past credit locally, so without this stop the
            // loop would open until the local slot table fills and the
            // receiver would still see only its advertised credit. A stream
            // whose first chunk has not reached the receiver after a bounded
            // pumping settle is past credit: stop opening. Noq never gets
            // here with an undelivered stream (it refused at openUni above),
            // so on noq this check passes for every opened stream and the
            // loop ends via StreamLimit instead.
            var settled: usize = 0;
            while (receiver.inbound_streams.count() <= bad_streams.items.len and settled < 200) : (settled += 1) {
                bad_ep.pollOnce() catch {};
                try receiver.pollTransport();
                if (receiver.inbound_streams.count() > bad_streams.items.len) break;
                std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
            }
            if (receiver.inbound_streams.count() <= bad_streams.items.len) break;
        }
    }
    try std.testing.expect(bad_streams.items.len > 0);

    var waited: usize = 0;
    while (receiver.inbound_streams.count() < bad_streams.items.len and waited < 5_000) : (waited += 1) {
        bad_ep.pollOnce() catch {};
        try receiver.pollTransport();
        if (receiver.inbound_streams.count() >= bad_streams.items.len) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expectEqual(bad_streams.items.len, receiver.inbound_streams.count());
    try std.testing.expect(receiver.inbound_stream_bytes <= receiver.max_inbound_stream_bytes);

    // Another peer still gets through with a complete message.
    const good_secret = key.SecretKey.fromBytes(.{0x93} ** 32);
    const good_peer = good_secret.public();
    var good_ep = try factory.createForProduct(alloc, io, good_secret, alpn, .{ .accept_unknown_peer = true });
    defer good_ep.deinit();
    const good_conn = try good_ep.transport().connect(.{
        .id = receiver.id,
        .addrs = &.{.{ .ip = receiver.localAddress() }},
    });
    defer good_conn.close();
    {
        var w: usize = 0;
        while (receiver.connections.count() < 2 and w < 5_000) : (w += 1) {
            bad_ep.pollOnce() catch {};
            good_ep.pollOnce() catch {};
            try receiver.pollTransport();
            if (receiver.connections.count() >= 2) break;
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expectEqual(@as(usize, 2), receiver.connections.count());
    }
    const good_stream = try good_conn.openUni();
    var good_chunk = try auditGossipFrameChunk(alloc, .{0x68} ** 32, "good-ping");
    defer good_chunk.deinit(alloc);
    {
        var sw = good_stream.writer(wbuf[0..]);
        try sw.writer().writeAll(good_chunk.items);
        try sw.flush();
    }
    var w2: usize = 0;
    while (!auditInboxHasContent(&receiver, good_peer, "good-ping") and w2 < 5_000) : (w2 += 1) {
        bad_ep.pollOnce() catch {};
        good_ep.pollOnce() catch {};
        try receiver.pollTransport();
        if (auditInboxHasContent(&receiver, good_peer, "good-ping")) break;
        std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(auditInboxHasContent(&receiver, good_peer, "good-ping"));
    // The bad peer's established partial-frame streams were not evicted or
    // rejected for the good peer's arrival: every one of them is still open.
    {
        var bad_open: usize = 0;
        var bit = receiver.inbound_streams.keyIterator();
        while (bit.next()) |k| {
            if (k.peer.eql(bad_secret.public())) bad_open += 1;
        }
        try std.testing.expectEqual(bad_streams.items.len, bad_open);
    }

    // L8 FR2 item 3, per-peer share: the byte budget is fair per peer. A
    // second attacker inflates its retained bytes with LARGE partial frames
    // driven straight into the chunk path: once its per-peer share is full
    // its further streams are rejected — while the node-wide budget is still
    // almost empty and another peer's streams are still accepted. Driven
    // directly because the real-endpoint phase above proves the transport's
    // stream-count scale; this phase proves the byte-share arithmetic.
    {
        const evil2 = key.SecretKey.fromBytes(.{0x94} ** 32).public();
        receiver.max_inbound_peer_stream_bytes = 4096;

        // A legal partial frame: valid header frame, then a length header
        // declaring 1024 bytes of which only 512 arrive (retained).
        var big_partial: std.ArrayList(u8) = .empty;
        defer big_partial.deinit(alloc);
        {
            const hb = try (StreamHeader{ .topic_id = .{0x69} ** 32 }).encode(alloc);
            defer alloc.free(hb);
            try auditAppendFrame(alloc, &big_partial, hb);
            var lh: [4]u8 = undefined;
            std.mem.writeInt(u32, &lh, 1024, .big);
            try big_partial.appendSlice(alloc, &lh);
            try big_partial.appendNTimes(alloc, 0x42, 512);
        }

        var evil2_open: usize = 0;
        var saw_budget_reject = false;
        for (0..32) |i| {
            _ = receiver.handleInboundChunk(evil2, 30_000 + i, big_partial.items, false, 64) catch |err| switch (err) {
                error.InboundBufferBudgetExceeded => {
                    saw_budget_reject = true;
                    break;
                },
                else => return err,
            };
            evil2_open += 1;
        }
        // The share bit: at least one stream fit inside it, and one peer
        // could not keep opening streams past it.
        try std.testing.expect(evil2_open >= 1);
        try std.testing.expect(saw_budget_reject);
        // What bit was the PER-PEER share, not the node-wide budget: the
        // node-wide total is still a small fraction of its 16 MiB default.
        try std.testing.expect(receiver.inbound_stream_bytes < receiver.max_inbound_stream_bytes / 64);
        // Another peer's share is untouched: its stream is still accepted.
        _ = try receiver.handleInboundChunk(good_peer, 40_000, big_partial.items, false, 64);
        try std.testing.expect(receiver.inbound_streams.contains(.{ .peer = good_peer, .stream_id = 40_000 }));
    }
}

test "audit: gossip rejected inbound stream stays rejected" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0xA4} ** 32), alpn);
    defer node.deinit();
    const peer_secret = key.SecretKey.fromBytes(.{0xA5} ** 32);
    const peer = peer_secret.public();
    const topic: TopicId = .{0xA6} ** 32;
    // A real connection for the peer: inbound stream state is keyed by the
    // connection's epoch, and closePeer ends the peer's connections.
    var raw = try gossipdialRawConnect(alloc, io, &node, peer_secret);
    defer raw.deinit();
    try gossipdialAcceptRaw(&node, io, 1);
    const peer_epoch = node.connections.get(peer).?.conn_epoch;

    const header_body = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_body);
    const content = "rejected-stream-check";
    const msg_body = try (types.TopicMessage(NodeId){ .gossip = .{ .gossip = .{
        .id = types.messageIdFromContent(content),
        .content = content,
        .scope = .{ .swarm = .{ .value = 0 } },
    } } }).encode(alloc);
    defer alloc.free(msg_body);
    var valid_chunk: std.ArrayList(u8) = .empty;
    defer valid_chunk.deinit(alloc);
    try auditAppendFrame(alloc, &valid_chunk, header_body);
    try auditAppendFrame(alloc, &valid_chunk, msg_body);

    // Reject stream 1 in the middle of a frame: a valid header frame followed
    // by a length header that exceeds max_message_size.
    var bad_chunk: std.ArrayList(u8) = .empty;
    defer bad_chunk.deinit(alloc);
    try auditAppendFrame(alloc, &bad_chunk, header_body);
    var over_hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &over_hdr, @intCast(node.max_message_size + 1), .big);
    try bad_chunk.appendSlice(alloc, &over_hdr);

    try std.testing.expectError(error.MessageTooLarge, node.handleInboundChunkFrom(peer, peer_epoch, 1, bad_chunk.items, false, 64));
    // The pump removes the rejected stream's entry (base contract).
    node.removeInboundStream(.{ .peer = peer, .stream_id = 1, .conn_epoch = peer_epoch });
    try std.testing.expectEqual(@as(usize, 0), node.inbox.items.len);

    // Later bytes that would decode as a valid header and message are dropped,
    // never parsed.
    const frames = try node.handleInboundChunkFrom(peer, peer_epoch, 1, valid_chunk.items, false, 64);
    try std.testing.expectEqual(@as(usize, 0), frames);
    try std.testing.expectEqual(@as(usize, 0), node.inbox.items.len);
    try std.testing.expect(!node.inbound_streams.contains(.{ .peer = peer, .stream_id = 1, .conn_epoch = peer_epoch }));

    // The rejection record goes away when the stream ends (FIN).
    _ = try node.handleInboundChunkFrom(peer, peer_epoch, 1, &.{}, true, 64);
    if (auditRejectedStreamCount(Node, &node)) |count| {
        try std.testing.expectEqual(@as(usize, 0), count);
    }

    // Reset also forgets it; a peer leaving forgets every rejection for it.
    try std.testing.expectError(error.MessageTooLarge, node.handleInboundChunkFrom(peer, peer_epoch, 2, bad_chunk.items, false, 64));
    try std.testing.expectError(error.MessageTooLarge, node.handleInboundChunkFrom(peer, peer_epoch, 3, bad_chunk.items, false, 64));
    if (auditRejectedStreamCount(Node, &node)) |count| {
        try std.testing.expectEqual(@as(usize, 2), count);
    }
    node.noteInboundStreamResetFrom(peer, peer_epoch, 2);
    if (auditRejectedStreamCount(Node, &node)) |count| {
        try std.testing.expectEqual(@as(usize, 1), count);
    }
    try node.closePeer(peer);
    if (auditRejectedStreamCount(Node, &node)) |count| {
        try std.testing.expectEqual(@as(usize, 0), count);
    }

    // The rejection memory is bounded.
    _ = auditSetFieldIfPresent(Node, &node, "max_rejected_inbound_streams", @as(usize, 4));
    for (100..110) |sid| {
        try std.testing.expectError(error.MessageTooLarge, node.handleInboundChunkFrom(peer, peer_epoch, sid, bad_chunk.items, false, 64));
    }
    if (auditRejectedStreamCount(Node, &node)) |count| {
        try std.testing.expectEqual(@as(usize, 4), count);
    }
}

test "audit: gossip default byte limits scale to fit one maximum-size frame" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const mms: usize = 3 * 1024 * 1024;

    // Coordinator FR2: a node with max_message_size above the static per-peer
    // default (2 MiB) and the byte limits LEFT AT THEIR DEFAULTS must receive a
    // legal frame larger than 2 MiB. On the pre-fix tip the static 2 MiB share
    // rejects the stream mid-frame.
    var node = try Node.initOptions(alloc, io, key.SecretKey.fromBytes(.{0xA8} ** 32), alpn, .{
        .protocol = .{ .max_message_size = mms },
    });
    defer node.deinit();
    // The effective per-peer share scaled to at least one maximum-size frame.
    try std.testing.expect(node.max_inbound_peer_stream_bytes >= inbound_stream_entry_overhead + 4 + mms);
    try std.testing.expect(node.max_inbound_stream_bytes >= inbound_stream_entry_overhead + 4 + mms);

    const peer = key.SecretKey.fromBytes(.{0xA9} ** 32).public();
    const topic: TopicId = .{0xAA} ** 32;
    const content = try alloc.alloc(u8, 5 * 1024 * 1024 / 2);
    defer alloc.free(content);
    @memset(content, 0x55);
    const header_body = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_body);
    const msg_body = try (types.TopicMessage(NodeId){ .gossip = .{ .gossip = .{
        .id = types.messageIdFromContent(content),
        .content = content,
        .scope = .{ .swarm = .{ .value = 0 } },
    } } }).encode(alloc);
    defer alloc.free(msg_body);
    var wire_bytes: std.ArrayList(u8) = .empty;
    defer wire_bytes.deinit(alloc);
    try auditAppendFrame(alloc, &wire_bytes, header_body);
    try auditAppendFrame(alloc, &wire_bytes, msg_body);
    try std.testing.expect(msg_body.len > 2 * 1024 * 1024);

    // The frame arrives in several chunks; it must complete and decode.
    var frames: usize = 0;
    const CHUNKS = 4;
    var pos: usize = 0;
    for (0..CHUNKS) |ci| {
        const end = if (ci == CHUNKS - 1) wire_bytes.items.len else pos + (wire_bytes.items.len / CHUNKS);
        const fin = ci == CHUNKS - 1;
        frames += try node.handleInboundChunk(peer, 7, wire_bytes.items[pos..end], fin, 64);
        pos = end;
    }
    try std.testing.expectEqual(@as(usize, 1), frames);
    try std.testing.expectEqual(@as(usize, 1), node.inbox.items.len);
    // Completed with fin: the stream entry is gone and the byte total drained.
    try std.testing.expectEqual(@as(usize, 0), node.inbound_streams.count());
    try std.testing.expectEqual(@as(usize, 0), node.inbound_stream_bytes);

    // An explicit limit below one maximum-size frame is refused at init.
    try std.testing.expectError(error.InvalidConfiguration, Node.initOptions(alloc, io, key.SecretKey.fromBytes(.{0xAB} ** 32), alpn, .{
        .max_inbound_stream_bytes = inbound_stream_entry_overhead + 4 + types.DEFAULT_MAX_MESSAGE_SIZE - 1,
    }));
    try std.testing.expectError(error.InvalidConfiguration, Node.initOptions(alloc, io, key.SecretKey.fromBytes(.{0xAC} ** 32), alpn, .{
        .max_inbound_peer_stream_bytes = inbound_stream_entry_overhead + 4 + types.DEFAULT_MAX_MESSAGE_SIZE - 1,
    }));
}

// ---------------------------------------------------------------------------
// L8 FR3: (1) a stream reset counts as one unit of pump work, so a peer that
// keeps resetting streams cannot pin the per-peer pump slice while another
// peer waits (review A finding 1); (2) rejection eviction on a tie takes the
// entry from the peer that is adding, never from an equally-big peer (review
// A finding 2), with the review-B wording the ruling adopts: a peer with
// fewer rejections than the adding peer keeps all of its own, and a forgotten
// stream's later bytes are parsed again as a new stream (failing the same
// frame checks, never silently accepted as the original stream).
// ---------------------------------------------------------------------------

/// Drive `n` rejections for `peer` straight into the chunk path (each chunk
/// fails frame validation; the wrapper remembers the rejection). Attacker
/// helper for the FR3 eviction tests: borrowed from the "stays rejected"
/// audit test's bad chunk — a length header above `max_message_size`.
fn auditRejectStreams(node: *Node, allocator: std.mem.Allocator, peer: NodeId, first_sid: u64, n: usize) !void {
    const topic: TopicId = .{0xB0} ** 32;
    const header_body = try (StreamHeader{ .topic_id = topic }).encode(allocator);
    defer allocator.free(header_body);
    var bad_chunk: std.ArrayList(u8) = .empty;
    defer bad_chunk.deinit(allocator);
    try auditAppendFrame(allocator, &bad_chunk, header_body);
    var over_hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &over_hdr, @intCast(node.max_message_size + 1), .big);
    try bad_chunk.appendSlice(allocator, &over_hdr);
    for (0..n) |i| {
        try std.testing.expectError(
            error.MessageTooLarge,
            node.handleInboundChunk(peer, first_sid + @as(u64, @intCast(i)), bad_chunk.items, false, 64),
        );
        node.removeInboundStream(.{ .peer = peer, .stream_id = first_sid + @as(u64, @intCast(i)) });
    }
}

fn auditRejectedHas(node: *Node, peer: NodeId, stream_id: u64) bool {
    return node.rejectedInboundIndex(.{ .peer = peer, .stream_id = stream_id }) != null;
}

test "audit: gossip reset counts as pump work and frees the pump for the next peer" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // RULING-3 FR3 item 1 (review A finding 1): a reset is one unit of pump
    // work. The per-peer slice is held at 4 so the transport's stream limit
    // is no obstacle (16 streams << the advertised credit on both engines).
    // Scenario per the ruling: one peer has more pending resets than the
    // slice, a second peer has one message; ONE pump call handles at most
    // the slice for the first peer and delivers the second peer's message.
    //
    // Observation: each attacking stream first carries one partial frame, so
    // the receiver holds one live inbound entry per attacking stream before
    // any reset is sent. Consuming a reset removes exactly that stream's
    // entry (noteInboundStreamReset). After the single pump call under test,
    // "at most SLICE resets handled" is therefore visible as "at least
    // RESETS - SLICE live entries of the attacking peer remain" — on the
    // pre-fix tip the uncounted reset loop drains every pending reset in
    // that one call, so no entry remains and the final assertion goes red;
    // the good peer's delivery (same call) is the ruling's second half and
    // holds either way, which is why the live-entry count is the witness.
    const SLICE: usize = 4;
    const RESETS: usize = 16;
    var receiver = try Node.initOptions(alloc, io, key.SecretKey.fromBytes(.{0xB1} ** 32), alpn, .{
        .max_inbound_frames_per_peer_per_pump = SLICE,
    });
    defer receiver.deinit();
    try std.testing.expectEqual(SLICE, receiver.max_inbound_frames_per_peer_per_pump);

    const bad_secret = key.SecretKey.fromBytes(.{0xB2} ** 32);
    const bad_peer = bad_secret.public();
    var bad_ep = try factory.createForProduct(alloc, io, bad_secret, alpn, .{ .accept_unknown_peer = true });
    defer bad_ep.deinit();
    const bad_conn = try bad_ep.transport().connect(.{
        .id = receiver.id,
        .addrs = &.{.{ .ip = receiver.localAddress() }},
    });
    defer bad_conn.close();

    const good_secret = key.SecretKey.fromBytes(.{0xB3} ** 32);
    const good_peer = good_secret.public();
    var good_ep = try factory.createForProduct(alloc, io, good_secret, alpn, .{ .accept_unknown_peer = true });
    defer good_ep.deinit();
    const good_conn = try good_ep.transport().connect(.{
        .id = receiver.id,
        .addrs = &.{.{ .ip = receiver.localAddress() }},
    });
    defer good_conn.close();

    {
        var w: usize = 0;
        while (receiver.connections.count() < 2 and w < 5_000) : (w += 1) {
            bad_ep.pollOnce() catch {};
            good_ep.pollOnce() catch {};
            try receiver.pollTransport();
            if (receiver.connections.count() >= 2) break;
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expectEqual(@as(usize, 2), receiver.connections.count());
    }

    var wbuf: [512]u8 = undefined;

    // The attacking peer: RESETS streams, each carrying one partial frame
    // (a valid header plus an incomplete message), flushed but not finished.
    var partial_chunk = try auditPartialFrameChunk(alloc, .{0x67} ** 32);
    defer partial_chunk.deinit(alloc);
    var bad_streams: [RESETS]transport.SendStream = undefined;
    for (&bad_streams) |*s| {
        s.* = try bad_conn.openUni();
        var sw = s.writer(wbuf[0..]);
        try sw.writer().writeAll(partial_chunk.items);
        try sw.flush();
    }
    // The receiver's live entries are the pre-reset baseline: one per
    // attacking stream.
    {
        var w: usize = 0;
        while (receiver.inbound_streams.count() < RESETS and w < 5_000) : (w += 1) {
            bad_ep.pollOnce() catch {};
            good_ep.pollOnce() catch {};
            try receiver.pollTransport();
            if (receiver.inbound_streams.count() >= RESETS) break;
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
        try std.testing.expectEqual(@as(usize, RESETS), receiver.inbound_streams.count());
    }

    // Now the attack: reset every stream without another byte. A reset
    // stream surfaces to pollInbound as a pure .reset event on both engines
    // (buffered bytes are discarded engine-side, never delivered as chunks).
    for (bad_streams) |s| s.reset();

    // The good peer's single message, sent after the attacker's streams.
    const good_stream = try good_conn.openUni();
    var good_chunk = try auditGossipFrameChunk(alloc, .{0xB4} ** 32, "after-resets");
    defer good_chunk.deinit(alloc);
    {
        var sw = good_stream.writer(wbuf[0..]);
        try sw.writer().writeAll(good_chunk.items);
        try sw.flush();
    }

    // Put every wire event in flight before the pump call under test: pump
    // the endpoints only. receiver.pollTransport is deliberately NOT called
    // here — it is the measured call below; endpoint pumps move packets
    // without consuming inbound uni events.
    {
        var w: usize = 0;
        while (w < 200) : (w += 1) {
            bad_ep.pollOnce() catch {};
            good_ep.pollOnce() catch {};
            receiver.endpoint.pollOnce() catch {};
            std.Io.sleep(io, .fromMilliseconds(1), .awake) catch {};
        }
    }

    // ONE pump call (the ruling's "one pump call"): at most SLICE resets for
    // the attacking peer, and the good peer's message delivered.
    try receiver.pollTransport();
    try std.testing.expect(auditInboxHasContent(&receiver, good_peer, "after-resets"));
    var bad_live: usize = 0;
    var kit = receiver.inbound_streams.keyIterator();
    while (kit.next()) |k| {
        if (k.peer.eql(bad_peer)) bad_live += 1;
    }
    // The call consumed at least one of the attacker's resets, so the attack
    // had arrived, and at most SLICE of them.
    try std.testing.expect(bad_live < RESETS);
    try std.testing.expect(bad_live + SLICE >= RESETS);
}

test "audit: gossip rejection eviction on a tie evicts from the adding peer" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0xB5} ** 32), alpn);
    defer node.deinit();

    // RULING-3 FR3 item 2 (review A finding 2): when the peer that adds a
    // rejection and another peer hold equally many rejections, map
    // iteration order must not decide the victim — the evicted entry comes
    // from the peer that is adding. The claim as written in the ruling
    // ("at the limit, when the peer that adds a rejection and another peer
    // hold equally many") needs one precision, verified in code at the
    // FR3 tip (eb36d23a): `markRejectedInbound` increments the ADDING
    // peer's count BEFORE the eviction loop runs, so at scan time the
    // adder ALREADY leads (3 to 2) in the naive 2-2 shape, and the
    // strictly-greater scan then picks the adder regardless of map order
    // — that shape is green on the pre-fix code by construction (the FR3
    // test's first version demonstrated it). The reachable tie is the one
    // one step earlier: the other peer holds one MORE than the adder
    // before the add, so after the add the counts are EQUAL at scan time
    // and map order decides. That is the shape tested here: victim 3,
    // adder 2, adder's add ties 3-3 and forces the eviction (bound 5).
    // The two tie phases swap the roles of the keys, so whichever of them the
    // map visits first is the victim in one phase and the adder in the other:
    // before the fix exactly one phase failed (with this pair the second), and
    // map order cannot hide the fault.
    _ = auditSetFieldIfPresent(Node, &node, "max_rejected_inbound_streams", @as(usize, 5));

    const peer_a = key.SecretKey.fromBytes(.{0x11} ** 32).public();
    const peer_b = key.SecretKey.fromBytes(.{0x35} ** 32).public();

    // Smaller-peer half (review B finding 2's exact weaker form): a peer
    // with FEWER rejections than the adding peer keeps every one of its
    // own. B holds 1, A adds up to and past B's count while the total is
    // still under the bound — no eviction runs; then A's own add that
    // exceeds the bound (A now strictly biggest) evicts from A, not B.
    try auditRejectStreams(&node, alloc, peer_b, 100, 1);
    try auditRejectStreams(&node, alloc, peer_a, 200, 2);
    try std.testing.expect(auditRejectedHas(&node, peer_b, 100));
    try auditRejectStreams(&node, alloc, peer_a, 202, 1);
    try std.testing.expect(auditRejectedHas(&node, peer_b, 100));
    try auditRejectStreams(&node, alloc, peer_a, 203, 2);
    // Total hit 6 > 5 once: the biggest consumer (A) shed its oldest (200);
    // B's single rejection survived the whole climb.
    try std.testing.expectEqual(@as(usize, 5), node.rejected_inbound_streams.items.len);
    try std.testing.expect(auditRejectedHas(&node, peer_b, 100));
    try std.testing.expect(!auditRejectedHas(&node, peer_a, 200));

    // Tie order 1: fresh node. B (victim) holds 3, A holds 2; A's tie add
    // makes 3-3 with total 6 > 5. The evicted entry must be A's oldest
    // (200); B keeps 100, 101, 102.
    {
        var n1 = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0xB9} ** 32), alpn);
        defer n1.deinit();
        _ = auditSetFieldIfPresent(Node, &n1, "max_rejected_inbound_streams", @as(usize, 5));
        try auditRejectStreams(&n1, alloc, peer_b, 100, 3);
        try auditRejectStreams(&n1, alloc, peer_a, 200, 2);
        try std.testing.expectEqual(@as(usize, 5), n1.rejected_inbound_streams.items.len);
        try auditRejectStreams(&n1, alloc, peer_a, 202, 1);
        try std.testing.expectEqual(@as(usize, 5), n1.rejected_inbound_streams.items.len);
        try std.testing.expect(auditRejectedHas(&n1, peer_b, 100));
        try std.testing.expect(auditRejectedHas(&n1, peer_b, 101));
        try std.testing.expect(auditRejectedHas(&n1, peer_b, 102));
        try std.testing.expect(!auditRejectedHas(&n1, peer_a, 200));
        try std.testing.expect(auditRejectedHas(&n1, peer_a, 201));
        try std.testing.expect(auditRejectedHas(&n1, peer_a, 202));
        // A forgotten stream's later bytes are parsed again as a NEW stream:
        // a valid header+message on the forgotten id is accepted exactly as
        // if the peer had opened a new stream (review B — no privilege gain,
        // the peer can open a fresh stream anyway); genuinely bad later
        // bytes fail the same frame checks and are re-rejected.
        const topic: TopicId = .{0xB8} ** 32;
        var valid_chunk = try auditGossipFrameChunk(alloc, topic, "evicted-reparsed");
        defer valid_chunk.deinit(alloc);
        const frames = try n1.handleInboundChunk(peer_a, 200, valid_chunk.items, false, 64);
        try std.testing.expectEqual(@as(usize, 1), frames);
        try std.testing.expect(auditInboxHasContent(&n1, peer_a, "evicted-reparsed"));
    }
    // Tie order 2 (peer keys swapped): A holds 3, B holds 2; B's tie add
    // makes 3-3. The evicted entry must be B's oldest (400); A keeps all.
    {
        var n2 = try Node.init(alloc, io, key.SecretKey.fromBytes(.{0xBA} ** 32), alpn);
        defer n2.deinit();
        _ = auditSetFieldIfPresent(Node, &n2, "max_rejected_inbound_streams", @as(usize, 5));
        try auditRejectStreams(&n2, alloc, peer_a, 300, 3);
        try auditRejectStreams(&n2, alloc, peer_b, 400, 2);
        try std.testing.expectEqual(@as(usize, 5), n2.rejected_inbound_streams.items.len);
        try auditRejectStreams(&n2, alloc, peer_b, 402, 1);
        try std.testing.expectEqual(@as(usize, 5), n2.rejected_inbound_streams.items.len);
        try std.testing.expect(auditRejectedHas(&n2, peer_a, 300));
        try std.testing.expect(auditRejectedHas(&n2, peer_a, 301));
        try std.testing.expect(auditRejectedHas(&n2, peer_a, 302));
        try std.testing.expect(!auditRejectedHas(&n2, peer_b, 400));
        try std.testing.expect(auditRejectedHas(&n2, peer_b, 401));
        try std.testing.expect(auditRejectedHas(&n2, peer_b, 402));
    }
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

const GossipDialRawPeer = struct {
    endpoint: factory.AnyEndpoint,
    conn: transport.Connection,
    closed: bool = false,

    fn close(self: *GossipDialRawPeer) void {
        if (!self.closed) {
            self.conn.close();
            self.closed = true;
        }
    }

    /// Makes the raw peer take nothing. On noq a peer created with
    /// `background_pump = false` is never pumped. On picoquic the endpoint
    /// loop always reads, and picoquic auto-opens the stream flow-control
    /// window as the wrapper's data callback consumes into the endpoint's own
    /// receive queue (`deps/picoquic/picoquic/frames.c:1522`), so a peer whose
    /// app never reads still ACKs and accepts data without limit; the test-only
    /// close-pump hold stops its loop's pumps so it takes nothing, as a stalled
    /// peer does.
    fn stopReading(self: *GossipDialRawPeer, stop: bool) void {
        if (comptime factory.productEngine() == .picoquic) self.endpoint.inner.testSetFailClosePump(stop);
    }

    fn deinit(self: *GossipDialRawPeer) void {
        self.stopReading(false);
        self.close();
        self.endpoint.deinit();
    }
};

fn gossipdialRawConnect(alloc: std.mem.Allocator, io: std.Io, receiver: *Node, secret: key.SecretKey) !GossipDialRawPeer {
    const ep = try factory.createForProduct(alloc, io, secret, GOSSIP_ALPN, .{ .accept_unknown_peer = true });
    errdefer ep.deinit();
    const conn = try ep.transport().connect(.{
        .id = receiver.id,
        .addrs = &.{.{ .ip = receiver.localAddress() }},
    });
    return .{ .endpoint = ep, .conn = conn };
}

fn gossipdialAcceptRaw(receiver: *Node, io: std.Io, want: usize) !void {
    const start = gossipdialNowNs(io);
    while (receiver.connections.count() < want) {
        try receiver.pollTransport();
        if (receiver.connections.count() >= want) break;
        if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.AcceptTimeout;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
}

fn gossipdialGossipFrame(alloc: std.mem.Allocator, w: *std.Io.Writer, content: []const u8) !void {
    const body = try (types.TopicMessage(NodeId){ .gossip = .{ .gossip = .{
        .id = types.messageIdFromContent(content),
        .content = content,
        .scope = .{ .swarm = .{ .value = 1 } },
    } } }).encode(alloc);
    defer alloc.free(body);
    try frame.writeFrame(w, body);
}

fn gossipdialInboxContent(node: *Node, index: usize) ?[]const u8 {
    if (index >= node.inbox.items.len) return null;
    switch (node.inbox.items[index]) {
        .recv_message => |rm| switch (rm.message.message) {
            .gossip => |pm| switch (pm) {
                .gossip => |g| return g.content,
                else => return null,
            },
            else => return null,
        },
        else => return null,
    }
}

test "gossipdial: two messages and the close in one flight are delivered before peer_disconnected" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x71} ** 32), alpn);
    defer receiver.deinit();
    const topic: TopicId = .{0x51} ** 32;
    try receiver.join(topic, &.{});

    const client_secret = key.SecretKey.fromBytes([_]u8{0x72} ** 32);
    const client_id = client_secret.public();
    var raw = try gossipdialRawConnect(alloc, io, &receiver, client_secret);
    defer raw.deinit();
    try gossipdialAcceptRaw(&receiver, io, 1);

    // Two complete messages, FIN, and CONNECTION_CLOSE in one flight.
    const send = try raw.conn.openUni();
    var wbuf: [512]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    const w = sw.writer();
    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    try frame.writeFrame(w, header_bytes);
    try gossipdialGossipFrame(alloc, w, "last-1");
    try gossipdialGossipFrame(alloc, w, "last-2");
    try sw.flush();
    try send.finish(&sw);
    raw.close();

    // Let the peer's endpoint receive the bytes and the close before the Node
    // reads anything.
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(100), .awake) catch {};
    try receiver.pollTransport();

    // Node inbox: both messages first, then the disconnect.
    try std.testing.expectEqual(@as(usize, 3), receiver.inbox.items.len);
    {
        const c0 = gossipdialInboxContent(&receiver, 0) orelse return error.MissingMessage0;
        try std.testing.expectEqualStrings("last-1", c0);
        const c1 = gossipdialInboxContent(&receiver, 1) orelse return error.MissingMessage1;
        try std.testing.expectEqualStrings("last-2", c1);
        switch (receiver.inbox.items[2]) {
            .peer_disconnected => |p| try std.testing.expect(p.eql(client_id)),
            else => return error.MissingPeerDisconnected,
        }
    }
    // Pumping delivers both to the user stream, in order.
    try receiver.pump();
    {
        const r1 = receiver.popReceived() orelse return error.MissingDelivered0;
        defer r1.deinit(alloc);
        try std.testing.expectEqualStrings("last-1", r1.content);
        const r2 = receiver.popReceived() orelse return error.MissingDelivered1;
        defer r2.deinit(alloc);
        try std.testing.expectEqualStrings("last-2", r2.content);
        try std.testing.expect(receiver.popReceived() == null);
    }
    try std.testing.expectEqual(@as(usize, 0), receiver.connections.count());
}

test "gossipdial: a closed peer with a full queue is read over several rounds and does not hold up others" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x73} ** 32), alpn);
    defer receiver.deinit();
    receiver.max_inbound_frames_per_peer_per_pump = 1;
    const topic: TopicId = .{0x52} ** 32;
    try receiver.join(topic, &.{});

    const a_secret = key.SecretKey.fromBytes([_]u8{0x74} ** 32);
    const a_id = a_secret.public();
    var a_raw = try gossipdialRawConnect(alloc, io, &receiver, a_secret);
    defer a_raw.deinit();
    const b_secret = key.SecretKey.fromBytes([_]u8{0x75} ** 32);
    var b_raw = try gossipdialRawConnect(alloc, io, &receiver, b_secret);
    defer b_raw.deinit();
    try gossipdialAcceptRaw(&receiver, io, 2);

    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);

    // Peer A: four complete messages, FIN and close in one flight.
    const a_send = try a_raw.conn.openUni();
    var a_buf: [512]u8 = undefined;
    var a_sw = a_send.writer(a_buf[0..]);
    const a_w = a_sw.writer();
    try frame.writeFrame(a_w, header_bytes);
    try gossipdialGossipFrame(alloc, a_w, "a1");
    try gossipdialGossipFrame(alloc, a_w, "a2");
    try gossipdialGossipFrame(alloc, a_w, "a3");
    try gossipdialGossipFrame(alloc, a_w, "a4");
    try a_sw.flush();
    try a_send.finish(&a_sw);
    a_raw.close();

    // Peer B (live): one message.
    const b_send = try b_raw.conn.openUni();
    var b_buf: [512]u8 = undefined;
    var b_sw = b_send.writer(b_buf[0..]);
    const b_w = b_sw.writer();
    try frame.writeFrame(b_w, header_bytes);
    try gossipdialGossipFrame(alloc, b_w, "b1");
    try b_sw.flush();

    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(100), .awake) catch {};

    // Count per pollInbound round: one pollTransport call is one round (the
    // inbox is drained between rounds, as a pump would).
    var a_got: [8]u8 = undefined;
    var a_len: usize = 0;
    var b_got: usize = 0;
    var max_a_per_round: usize = 0;
    var rounds: usize = 0;
    while (rounds < 8) : (rounds += 1) {
        const before = receiver.inbox.items.len;
        try receiver.pollTransport();
        var a_this: usize = 0;
        var i = before;
        while (i < receiver.inbox.items.len) : (i += 1) {
            if (gossipdialInboxContent(&receiver, i)) |content| {
                if (content.len == 2 and content[0] == 'a') {
                    if (a_len < a_got.len) {
                        a_got[a_len] = content[1];
                        a_len += 1;
                    }
                    a_this += 1;
                } else if (std.mem.eql(u8, content, "b1")) {
                    b_got += 1;
                }
            }
            receiver.deinitInEvent(receiver.inbox.items[i]);
        }
        receiver.inbox.clearRetainingCapacity();
        if (a_this > max_a_per_round) max_a_per_round = a_this;
        if (a_len >= 4 and !receiver.connections.contains(a_id)) break;
    }
    std.debug.print(
        "gossipdial: test7-per-round rounds={d} a_messages={d} b_messages={d} max_a_per_round={d}\n",
        .{ rounds, a_len, b_got, max_a_per_round },
    );
    try std.testing.expectEqual(@as(usize, 1), max_a_per_round);
    try std.testing.expectEqual(@as(usize, 4), a_len);
    try std.testing.expectEqualSlices(u8, "1234", a_got[0..4]);
    try std.testing.expectEqual(@as(usize, 1), b_got);
    try std.testing.expect(!receiver.connections.contains(a_id));
}

test "gossipdial: a closed peer with a full inbox is drained over several pumps" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x76} ** 32), alpn);
    defer receiver.deinit();
    receiver.max_inbox_messages = 1;
    const topic: TopicId = .{0x53} ** 32;
    try receiver.join(topic, &.{});

    const a_secret = key.SecretKey.fromBytes([_]u8{0x77} ** 32);
    const a_id = a_secret.public();
    var a_raw = try gossipdialRawConnect(alloc, io, &receiver, a_secret);
    defer a_raw.deinit();
    try gossipdialAcceptRaw(&receiver, io, 1);

    const send = try a_raw.conn.openUni();
    var wbuf: [512]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    const w = sw.writer();
    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    try frame.writeFrame(w, header_bytes);
    try gossipdialGossipFrame(alloc, w, "f1");
    try gossipdialGossipFrame(alloc, w, "f2");
    try sw.flush();
    try send.finish(&sw);
    a_raw.close();
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(100), .awake) catch {};

    var got: [8]u8 = undefined;
    var got_len: usize = 0;
    var saw_disconnect = false;
    // Round 1: the inbox holds one message; the second frame stays buffered
    // and the closed connection stays in the table for the next round.
    var round: usize = 0;
    while (round < 4) : (round += 1) {
        const before = receiver.inbox.items.len;
        try receiver.pollTransport();
        var i = before;
        while (i < receiver.inbox.items.len) : (i += 1) {
            switch (receiver.inbox.items[i]) {
                .recv_message => |rm| switch (rm.message.message) {
                    .gossip => |pm| switch (pm) {
                        .gossip => |g| if (g.content.len == 2 and g.content[0] == 'f') {
                            if (got_len < got.len) {
                                got[got_len] = g.content[1];
                                got_len += 1;
                            }
                        },
                        else => {},
                    },
                    else => {},
                },
                .peer_disconnected => saw_disconnect = true,
                else => {},
            }
            receiver.deinitInEvent(receiver.inbox.items[i]);
        }
        receiver.inbox.clearRetainingCapacity();
        if (round == 0) {
            try std.testing.expectEqual(@as(usize, 1), got_len);
            try std.testing.expect(receiver.connections.contains(a_id));
        }
        if (saw_disconnect) break;
    }
    std.debug.print(
        "gossipdial: test7-full-inbox rounds={d} total_messages={d} disconnected={}\n",
        .{ round, got_len, saw_disconnect },
    );
    try std.testing.expectEqual(@as(usize, 2), got_len);
    try std.testing.expectEqualSlices(u8, "12", got[0..2]);
    try std.testing.expect(saw_disconnect);
    try std.testing.expect(!receiver.connections.contains(a_id));
    try std.testing.expectEqual(@as(usize, 0), receiver.inbound_streams.count());
}

test "gossipdial: a stream cut off in the middle of a message gives no message and the peer is removed" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x78} ** 32), alpn);
    defer receiver.deinit();
    const topic: TopicId = .{0x54} ** 32;
    try receiver.join(topic, &.{});

    const a_secret = key.SecretKey.fromBytes([_]u8{0x79} ** 32);
    const a_id = a_secret.public();
    var a_raw = try gossipdialRawConnect(alloc, io, &receiver, a_secret);
    defer a_raw.deinit();
    try gossipdialAcceptRaw(&receiver, io, 1);

    const send = try a_raw.conn.openUni();
    var wbuf: [512]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    const w = sw.writer();
    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    try frame.writeFrame(w, header_bytes);
    try gossipdialGossipFrame(alloc, w, "ok");
    // A frame that declares 100 bytes and delivers 20, then the peer closes.
    var len_hdr: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_hdr, 100, .big);
    try w.writeAll(&len_hdr);
    try w.writeAll("0123456789abcdefghij");
    try sw.flush();
    a_raw.close();
    std.Io.sleep(io, std.Io.Duration.fromMilliseconds(100), .awake) catch {};

    var pumps: usize = 0;
    while (pumps < 8) : (pumps += 1) {
        try receiver.pump();
        if (!receiver.connections.contains(a_id)) break;
    }
    var got: usize = 0;
    while (receiver.popReceived()) |r| {
        defer r.deinit(alloc);
        if (std.mem.eql(u8, r.content, "ok")) got += 1;
    }
    std.debug.print("gossipdial: test7-cutoff pumps={d} complete_messages={d} peer_removed={}\n", .{ pumps, got, !receiver.connections.contains(a_id) });
    try std.testing.expectEqual(@as(usize, 1), got);
    try std.testing.expect(!receiver.connections.contains(a_id));
    try std.testing.expectEqual(@as(usize, 0), receiver.inbound_streams.count());
}

test "gossipdial: pending dial queue total is bounded over many peers" {
    if (comptime @hasField(Options, "async_dial")) {
        const alloc = std.testing.allocator;
        const alpn: [:0]const u8 = "/iroh-gossip/1";
        var threaded: std.Io.Threaded = .init(alloc, .{});
        defer threaded.deinit();
        const io = threaded.io();
        var node = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0x7A} ** 32), alpn, .{ .async_dial = true });
        defer node.deinit();
        var accepted: usize = 0;
        var rejected: usize = 0;
        for (0..40) |p| {
            var sb: [32]u8 = .{0x7B} ** 32;
            sb[0] = @intCast(p + 1);
            const peer = key.SecretKey.fromBytes(sb).public();
            for (0..64) |_| {
                const wire = types.WireMessage(NodeId){
                    .topic = .{0x55} ** 32,
                    .message = .{ .gossip = .prune },
                };
                node.sendWire(peer, wire, true) catch |err| switch (err) {
                    error.PendingDialQueueFull => {
                        rejected += 1;
                        continue;
                    },
                    else => return err,
                };
                accepted += 1;
            }
        }
        std.debug.print("gossipdial: queue-bound accepted={d} rejected={d} total={d} peers={d}\n", .{
            accepted, rejected, node.pending_dial_total_messages, node.pending_dial.count(),
        });
        try std.testing.expectEqual(node.max_pending_dial_total_messages, accepted);
        try std.testing.expect(rejected > 0);
        try std.testing.expectEqual(node.max_pending_dial_total_messages, node.pending_dial_total_messages);
        try std.testing.expect(node.pending_dial.count() <= node.max_pending_dial_peers);
    } else return error.MissingAsyncDialOption;
}

// Fix round 1: connection identity, newest-for-sending, kept connections,
// bounded dial queue.

fn gossipdialRawConnectOpts(alloc: std.mem.Allocator, io: std.Io, receiver: *Node, secret: key.SecretKey, background_pump: bool) !GossipDialRawPeer {
    const ep = try factory.createForProduct(alloc, io, secret, GOSSIP_ALPN, .{
        .accept_unknown_peer = true,
        .background_pump = background_pump,
    });
    errdefer ep.deinit();
    const conn = try ep.transport().connect(.{
        .id = receiver.id,
        .addrs = &.{.{ .ip = receiver.localAddress() }},
    });
    return .{ .endpoint = ep, .conn = conn };
}

fn gossipdialGossipFrameBytes(alloc: std.mem.Allocator, content: []const u8, buf: []u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    try gossipdialGossipFrame(alloc, &w, content);
    return w.buffered();
}

const GossipDialRawReader = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,

    fn poll(self: *@This(), ep: factory.AnyEndpoint, conn: transport.Connection) !void {
        var tmp: [2048]u8 = undefined;
        while (true) {
            const maybe = ep.nextInboundUniEvent(conn, &tmp) catch |err| switch (err) {
                error.ConnectionLost, error.NotConnected => break,
                else => return err,
            };
            const ev = maybe orelse break;
            switch (ev) {
                .chunk => |chunk| {
                    if (self.len + chunk.bytes.len <= self.buf.len) {
                        @memcpy(self.buf[self.len..][0..chunk.bytes.len], chunk.bytes);
                        self.len += chunk.bytes.len;
                    }
                },
                .reset => {},
            }
        }
    }

    fn hasGossip(self: *const @This(), alloc: std.mem.Allocator, want: []const u8) !bool {
        var rest: []const u8 = self.buf[0..self.len];
        var first = true;
        while (true) {
            const fs = (try readFrameSlice(rest, 1 << 20)) orelse return false;
            if (first) {
                first = false;
            } else {
                const inner = try types.TopicMessage(NodeId).decode(alloc, fs.body);
                defer inner.deinit(alloc);
                switch (inner) {
                    .gossip => |pm| switch (pm) {
                        .gossip => |g| if (std.mem.eql(u8, g.content, want)) return true,
                        else => {},
                    },
                    else => {},
                }
            }
            rest = rest[fs.total_len..];
        }
    }
};

fn gossipdialPeerSeed(n: u64) [32]u8 {
    var b: [32]u8 = undefined;
    std.mem.writeInt(u64, b[0..8], n, .big);
    @memset(b[8..], 0x5A);
    return b;
}

const GossipDialTwoNodes = struct {
    a: Node,
    b: Node,
    topic: TopicId,
};

/// Two Nodes that dialled each other (a simultaneous dial): each has one
/// active connection and one connection kept for reading, and both see each
/// other as a neighbour.
fn gossipdialTwoNodes(alloc: std.mem.Allocator, io: std.Io, topic: TopicId, seed: u8) !GossipDialTwoNodes {
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    const sa: [32]u8 = .{seed} ** 32;
    const sb: [32]u8 = .{seed +% 1} ** 32;
    var a = try Node.init(alloc, io, key.SecretKey.fromBytes(sa), alpn);
    errdefer a.deinit();
    var b = try Node.init(alloc, io, key.SecretKey.fromBytes(sb), alpn);
    errdefer b.deinit();
    try a.registerPeer(b.id, .{ .id = b.id, .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a.id, .{ .id = a.id, .addrs = &.{.{ .ip = a.localAddress() }} });
    // Both sides dial before either accepts the other's connection, so the
    // two dials produce two live connections (the simultaneous-dial case).
    try a.connectTo(b.id);
    try b.connectTo(a.id);
    const start = gossipdialNowNs(io);
    while (true) {
        try a.pump();
        try b.pump();
        if (a.connections.count() == 1 and b.connections.count() == 1 and
            a.draining_connections.items.len == 1 and b.draining_connections.items.len == 1)
        {
            break;
        }
        if (gossipdialNowNs(io) - start > 5 * std.time.ns_per_s) return error.TwoConnectionsTimeout;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try a.join(topic, &.{b.id});
    try b.join(topic, &.{a.id});
    while (true) {
        try a.pump();
        try b.pump();
        if (a.neighborCount(topic) == 1 and b.neighborCount(topic) == 1 and
            a.connections.count() == 1 and b.connections.count() == 1 and
            a.draining_connections.items.len == 1 and b.draining_connections.items.len == 1)
        {
            break;
        }
        if (gossipdialNowNs(io) - start > 5 * std.time.ns_per_s) return error.TwoNodesTimeout;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    return .{ .a = a, .b = b, .topic = topic };
}

test "gossipdial: two connections from one peer keep their streams apart" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x80} ** 32), alpn);
    defer receiver.deinit();
    const topic: TopicId = .{0x55} ** 32;
    try receiver.join(topic, &.{});

    const peer_secret = key.SecretKey.fromBytes([_]u8{0x81} ** 32);
    var raw1 = try gossipdialRawConnect(alloc, io, &receiver, peer_secret);
    defer raw1.deinit();
    try gossipdialAcceptRaw(&receiver, io, 1);
    var raw2 = try gossipdialRawConnect(alloc, io, &receiver, peer_secret);
    defer raw2.deinit();
    {
        const start = gossipdialNowNs(io);
        while (receiver.draining_connections.items.len < 1) {
            try receiver.pollTransport();
            if (receiver.draining_connections.items.len >= 1) break;
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.AcceptTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    var f1_buf: [256]u8 = undefined;
    const f1 = try gossipdialGossipFrameBytes(alloc, "one", &f1_buf);
    var f2_buf: [256]u8 = undefined;
    const f2 = try gossipdialGossipFrameBytes(alloc, "two", &f2_buf);
    const split = f1.len / 2;

    // First connection: the header and half of "one"'s frame.
    const s1 = try raw1.conn.openUni();
    var w1_buf: [512]u8 = undefined;
    var sw1 = s1.writer(w1_buf[0..]);
    const w1 = sw1.writer();
    try frame.writeFrame(w1, header_bytes);
    try w1.writeAll(f1[0..split]);
    try sw1.flush();

    // Second connection: the header and the whole "two" frame, same stream
    // number (each connection's first uni stream).
    const s2 = try raw2.conn.openUni();
    var w2_buf: [512]u8 = undefined;
    var sw2 = s2.writer(w2_buf[0..]);
    const w2 = sw2.writer();
    try frame.writeFrame(w2, header_bytes);
    try w2.writeAll(f2);
    try sw2.flush();

    // First connection: the rest of "one"'s frame.
    try w1.writeAll(f1[split..]);
    try sw1.flush();

    var got_one = false;
    var got_two = false;
    const start = gossipdialNowNs(io);
    while (!(got_one and got_two) and gossipdialNowNs(io) - start < 2 * std.time.ns_per_s) {
        try receiver.pump();
        while (receiver.popReceived()) |r| {
            defer r.deinit(alloc);
            if (std.mem.eql(u8, r.content, "one")) got_one = true;
            if (std.mem.eql(u8, r.content, "two")) got_two = true;
        }
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    std.debug.print("gossipdial: T1 one={} two={}\n", .{ got_one, got_two });
    try std.testing.expect(got_one);
    try std.testing.expect(got_two);
}

test "gossipdial: a peer that returns with the same key gets the next message on its new connection" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x82} ** 32), alpn);
    defer receiver.deinit();
    const topic: TopicId = .{0x55} ** 32;
    try receiver.join(topic, &.{});

    const peer_secret = key.SecretKey.fromBytes([_]u8{0x83} ** 32);
    const peer_id = peer_secret.public();
    var old = try gossipdialRawConnectOpts(alloc, io, &receiver, peer_secret, true);
    defer old.deinit();
    try gossipdialAcceptRaw(&receiver, io, 1);
    const old_active = receiver.connections.get(peer_id).?.connection;

    // The peer disappears without closing (its old connection stays open on
    // our side) and comes back with the same key on a new connection.
    var new = try gossipdialRawConnectOpts(alloc, io, &receiver, peer_secret, true);
    defer new.deinit();
    {
        const start = gossipdialNowNs(io);
        while (receiver.draining_connections.items.len < 1) {
            try receiver.pollTransport();
            if (receiver.draining_connections.items.len >= 1) break;
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.AcceptTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }
    const new_active = receiver.connections.get(peer_id).?.connection;
    const active_is_new = @intFromPtr(new_active.impl) != @intFromPtr(old_active.impl);
    std.debug.print("gossipdial: T2 active_is_new={}\n", .{active_is_new});
    try std.testing.expect(active_is_new);

    // Our next message goes to the new connection.
    const content = try alloc.dupe(u8, "to-new");
    try receiver.sendWire(peer_id, .{
        .topic = topic,
        .message = .{ .gossip = .{ .gossip = .{
            .id = types.messageIdFromContent(content),
            .content = content,
            .scope = .{ .swarm = .{ .value = 1 } },
        } } },
    }, false);

    var new_reader = GossipDialRawReader{};
    var old_reader = GossipDialRawReader{};
    var got_new = false;
    const start = gossipdialNowNs(io);
    while (!got_new and gossipdialNowNs(io) - start < 2 * std.time.ns_per_s) {
        try new_reader.poll(new.endpoint, new.conn);
        if (try new_reader.hasGossip(alloc, "to-new")) got_new = true;
        try old_reader.poll(old.endpoint, old.conn);
        if (!got_new) std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    std.debug.print("gossipdial: T2 new_received={} old_received={}\n", .{
        got_new, try old_reader.hasGossip(alloc, "to-new"),
    });
    try std.testing.expect(got_new);
    try std.testing.expect(!(try old_reader.hasGossip(alloc, "to-new")));
}

test "gossipdial: kept connections survive past five seconds after a simultaneous dial" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0x56} ** 32;
    var pair = try gossipdialTwoNodes(alloc, io, topic, 0x84);
    defer pair.a.deinit();
    defer pair.b.deinit();
    const a = &pair.a;
    const b = &pair.b;

    // Start from an empty event stream.
    while (a.popUserEvent()) |ev| ev.deinit(alloc);
    while (b.popUserEvent()) |ev| ev.deinit(alloc);
    while (a.popReceived()) |r| r.deinit(alloc);
    while (b.popReceived()) |r| r.deinit(alloc);

    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);
    try std.testing.expectEqual(@as(usize, 1), b.draining_connections.items.len);
    const a_kept = a.draining_connections.items[0].connection;
    const b_kept = b.draining_connections.items[0].connection;

    // Move both nodes' clocks more than 5 s ahead without sleeping: nowNs is
    // Clock.now - start_ns, so lowering start_ns advances it. Only a host
    // whose monotonic clock is younger than the advance waits the remainder.
    const advance = 6 * std.time.ns_per_s;
    a.start_ns -|= advance;
    b.start_ns -|= advance;
    const a_now = a.nowNs();
    if (a_now < advance) std.Io.sleep(io, std.Io.Duration.fromNanoseconds(@intCast(advance - a_now)), .awake) catch {};
    const b_now = b.nowNs();
    if (b_now < advance) std.Io.sleep(io, std.Io.Duration.fromNanoseconds(@intCast(advance - b_now)), .awake) catch {};

    try a.pump();
    try b.pump();
    try a.pump();
    try b.pump();

    // The kept connection is still there (the old rule closed it at 5 s).
    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);
    try std.testing.expectEqual(@as(usize, 1), b.draining_connections.items.len);

    // A message on each kept connection still arrives.
    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    {
        const sa = try a_kept.openUni();
        var buf_a: [512]u8 = undefined;
        var sw_a = sa.writer(buf_a[0..]);
        const wa = sw_a.writer();
        try frame.writeFrame(wa, header_bytes);
        try gossipdialGossipFrame(alloc, wa, "kept-from-a");
        try sw_a.flush();
    }
    {
        const sb = try b_kept.openUni();
        var buf_b: [512]u8 = undefined;
        var sw_b = sb.writer(buf_b[0..]);
        const wb = sw_b.writer();
        try frame.writeFrame(wb, header_bytes);
        try gossipdialGossipFrame(alloc, wb, "kept-from-b");
        try sw_b.flush();
    }
    var got_a = false; // b received "kept-from-a"
    var got_b = false; // a received "kept-from-b"
    const start = gossipdialNowNs(io);
    while ((!got_a or !got_b) and gossipdialNowNs(io) - start < 3 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (a.popReceived()) |r| {
            defer r.deinit(alloc);
            if (std.mem.eql(u8, r.content, "kept-from-b")) got_b = true;
        }
        while (b.popReceived()) |r| {
            defer r.deinit(alloc);
            if (std.mem.eql(u8, r.content, "kept-from-a")) got_a = true;
        }
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    var a_down = false;
    while (a.popUserEvent()) |ev| {
        defer ev.deinit(alloc);
        switch (ev) {
            .neighbor_down => a_down = true,
            else => {},
        }
    }
    var b_down = false;
    while (b.popUserEvent()) |ev| {
        defer ev.deinit(alloc);
        switch (ev) {
            .neighbor_down => b_down = true,
            else => {},
        }
    }
    std.debug.print("gossipdial: T3 a_got={} b_got={} a_draining={d} b_draining={d} a_neighbors={d} b_neighbors={d} a_down={} b_down={}\n", .{
        got_a,                            got_b,
        a.draining_connections.items.len, b.draining_connections.items.len,
        a.neighborCount(topic),           b.neighborCount(topic),
        a_down,                           b_down,
    });
    try std.testing.expect(got_a and got_b);
    // Neither side reported the other as gone.
    try std.testing.expectEqual(@as(usize, 1), a.neighborCount(topic));
    try std.testing.expectEqual(@as(usize, 1), b.neighborCount(topic));
    try std.testing.expect(!a_down and !b_down);
}

test "gossipdial: a lost sending connection is reported once and the kept one still delivers" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0x57} ** 32;
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x86} ** 32), alpn);
    defer receiver.deinit();
    try receiver.join(topic, &.{});
    const peer_secret = key.SecretKey.fromBytes([_]u8{0x87} ** 32);
    const peer_id = peer_secret.public();

    var raw1 = try gossipdialRawConnect(alloc, io, &receiver, peer_secret);
    defer raw1.deinit();
    try gossipdialAcceptRaw(&receiver, io, 1);
    var raw2 = try gossipdialRawConnect(alloc, io, &receiver, peer_secret);
    defer raw2.deinit();
    {
        const start = gossipdialNowNs(io);
        while (receiver.draining_connections.items.len < 1) {
            try receiver.pollTransport();
            if (receiver.draining_connections.items.len >= 1) break;
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.AcceptTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }
    try std.testing.expectEqual(@as(usize, 1), receiver.connections.count());
    try std.testing.expectEqual(@as(usize, 1), receiver.draining_connections.items.len);
    const active_conn = receiver.connections.get(peer_id).?.connection;

    // Drain pending events so the inbox starts empty.
    try receiver.pump();
    while (receiver.popReceived()) |r| r.deinit(alloc);
    while (receiver.popUserEvent()) |ev| ev.deinit(alloc);
    for (receiver.inbox.items) |ev| receiver.deinitInEvent(ev);
    receiver.inbox.clearRetainingCapacity();

    // Lose the sending connection (the peer closes it).
    active_conn.close();
    const loss_start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - loss_start < 2 * std.time.ns_per_s) {
        try receiver.pollTransport();
        var saw = false;
        for (receiver.inbox.items) |ev| {
            switch (ev) {
                .peer_disconnected => saw = true,
                else => {},
            }
        }
        if (saw) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    var disconnects: usize = 0;
    for (receiver.inbox.items) |ev| {
        switch (ev) {
            .peer_disconnected => disconnects += 1,
            else => {},
        }
    }
    std.debug.print("gossipdial: T4 disconnects={d} kept_after_loss={d} active_after_loss={d}\n", .{
        disconnects, receiver.draining_connections.items.len, receiver.connections.count(),
    });
    // The protocol hears it once and the kept connection is still there.
    try std.testing.expectEqual(@as(usize, 1), disconnects);
    try std.testing.expectEqual(@as(usize, 1), receiver.draining_connections.items.len);
    try std.testing.expectEqual(@as(usize, 0), receiver.connections.count());
    try receiver.pump();
    var disconnects_after: usize = 0;
    for (receiver.inbox.items) |ev| {
        switch (ev) {
            .peer_disconnected => disconnects_after += 1,
            else => {},
        }
    }
    try std.testing.expectEqual(@as(usize, 0), disconnects_after);

    // A message on the kept connection still arrives.
    {
        const send = try raw1.conn.openUni();
        var buf: [512]u8 = undefined;
        var sw = send.writer(buf[0..]);
        const w = sw.writer();
        const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
        defer alloc.free(header_bytes);
        try frame.writeFrame(w, header_bytes);
        try gossipdialGossipFrame(alloc, w, "kept-still-works");
        try sw.flush();
    }
    var got = false;
    const start = gossipdialNowNs(io);
    while (!got and gossipdialNowNs(io) - start < 3 * std.time.ns_per_s) {
        try receiver.pump();
        while (receiver.popReceived()) |r| {
            defer r.deinit(alloc);
            if (std.mem.eql(u8, r.content, "kept-still-works")) got = true;
        }
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    std.debug.print("gossipdial: T4 kept_message_arrived={}\n", .{got});
    try std.testing.expect(got);
}

test "gossipdial: learned dial queue stays bounded over many wanted and resolved peers" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0x88} ** 32), alpn, .{ .async_dial = true });
    defer node.deinit();

    const bound = 2 * node.max_pending_dial_peers;
    var max_len: usize = 0;
    var next: u64 = 1;
    // Seed two wanted peers so the queue is never empty.
    for (0..2) |_| {
        const peer = key.SecretKey.fromBytes(gossipdialPeerSeed(next)).public();
        next += 1;
        try node.wantDial(peer, false);
    }
    var i: usize = 0;
    while (i < 10_000) : (i += 1) {
        const peer = key.SecretKey.fromBytes(gossipdialPeerSeed(next)).public();
        next += 1;
        try node.wantDial(peer, false);
        const popped = node.popWantedDial() orelse return error.QueueEmptied;
        _ = node.dial_state.remove(popped);
        const queued = node.dial_queue.items.len - node.dial_queue_head;
        if (queued == 0) return error.QueueNeverEmptyViolated;
        if (node.dial_queue.items.len > max_len) max_len = node.dial_queue.items.len;
        if (node.dial_queue.items.len > bound) return error.DialQueueUnbounded;
    }
    std.debug.print("gossipdial: T5 iterations=10000 max_queue_len={d} bound={d} final_len={d} final_head={d}\n", .{
        max_len, bound, node.dial_queue.items.len, node.dial_queue_head,
    });
    try std.testing.expect(max_len <= bound);
}

test "gossipdial: N1 a lost sending connection delivers the kept one's split message and reports down once" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0x58} ** 32;
    var pair = try gossipdialTwoNodes(alloc, io, topic, 0x8A);
    defer pair.a.deinit();
    defer pair.b.deinit();
    const a = &pair.a;
    const b = &pair.b;
    // Joined neighbours, two connections each: a's kept connection is b's
    // sending connection.
    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);
    try std.testing.expectEqual(@as(usize, 1), a.neighborCount(topic));
    try std.testing.expectEqual(@as(usize, 1), b.neighborCount(topic));
    while (a.popUserEvent()) |ev| ev.deinit(alloc);
    while (b.popUserEvent()) |ev| ev.deinit(alloc);
    while (a.popReceived()) |r| r.deinit(alloc);
    while (b.popReceived()) |r| r.deinit(alloc);

    const a_active = a.connections.get(b.id).?.connection;
    const b_active = b.connections.get(a.id).?.connection;

    // b sends "split" on its sending connection (a's kept one), part before
    // the loss and the rest after it.
    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    var frame_buf: [256]u8 = undefined;
    const frame_bytes = try gossipdialGossipFrameBytes(alloc, "split", &frame_buf);
    const cut = frame_bytes.len / 2;
    const send = try b_active.openUni();
    var wbuf: [512]u8 = undefined;
    var sw = send.writer(wbuf[0..]);
    const w = sw.writer();
    try frame.writeFrame(w, header_bytes);
    try w.writeAll(frame_bytes[0..cut]);
    try sw.flush();
    // a reads the first part.
    try a.pump();
    try a.pump();

    // a's sending connection is lost.
    a_active.close();
    var down_events: usize = 0;
    const loss_start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - loss_start < 2 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (a.popUserEvent()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_down => down_events += 1,
                else => {},
            }
        }
        if (down_events > 0 and a.connections.count() == 0) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    // The sending connection is gone and the kept one stays.
    try std.testing.expectEqual(@as(usize, 0), a.connections.count());
    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);

    // b writes the rest of the frame on its sending connection.
    try w.writeAll(frame_bytes[cut..]);
    try sw.flush();
    var got = false;
    const rest_start = gossipdialNowNs(io);
    while (!got and gossipdialNowNs(io) - rest_start < 3 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (a.popReceived()) |r| {
            defer r.deinit(alloc);
            if (std.mem.eql(u8, r.content, "split")) got = true;
        }
        while (a.popUserEvent()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_down => down_events += 1,
                else => {},
            }
        }
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    std.debug.print("gossipdial: N1 split_arrived={} down_events={d} kept={d} active={d}\n", .{
        got, down_events, a.draining_connections.items.len, a.connections.count(),
    });
    try std.testing.expect(got);
    // A reported B down exactly once.
    try std.testing.expectEqual(@as(usize, 1), down_events);
}

test "gossipdial: N2 the kept connection is ended five seconds after the sending connection is lost" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0x5F} ** 32;
    var pair = try gossipdialTwoNodes(alloc, io, topic, 0x9A);
    defer pair.a.deinit();
    defer pair.b.deinit();
    const a = &pair.a;
    const b = &pair.b;
    while (a.popUserEvent()) |ev| ev.deinit(alloc);
    while (b.popUserEvent()) |ev| ev.deinit(alloc);
    while (a.popReceived()) |r| r.deinit(alloc);
    while (b.popReceived()) |r| r.deinit(alloc);

    const a_active = a.connections.get(b.id).?.connection;
    a_active.close();
    var a_down: usize = 0;
    var b_down: usize = 0;
    const loss_start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - loss_start < 2 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (a.popUserEvent()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_down => a_down += 1,
                else => {},
            }
        }
        while (b.popUserEvent()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_down => b_down += 1,
                else => {},
            }
        }
        if (a_down > 0 and a.connections.count() == 0) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expectEqual(@as(usize, 1), a_down);
    // Nothing more comes: before the limit the kept connection stays and b
    // has not reported a down.
    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);
    try std.testing.expectEqual(@as(usize, 0), b_down);

    // Move a's clock past the 5 second limit (as T3 does).
    const advance = 6 * std.time.ns_per_s;
    a.start_ns -|= advance;
    const a_now = a.nowNs();
    if (a_now < advance) std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    // Lower start_ns advances nowNs without sleeping: the kept connection's
    // limit (now + 5 s when the loss was handled) has passed.
    try a.pump();
    try b.pump();
    try a.pump();
    try b.pump();
    while (b.popUserEvent()) |ev| {
        defer ev.deinit(alloc);
        switch (ev) {
            .neighbor_down => b_down += 1,
            else => {},
        }
    }
    std.debug.print("gossipdial: N2 a_kept_after_limit={d} b_down={d} b_active={d}\n", .{
        a.draining_connections.items.len, b_down, b.connections.count(),
    });
    try std.testing.expectEqual(@as(usize, 0), a.draining_connections.items.len);
    try std.testing.expectEqual(@as(usize, 1), b_down);
    try std.testing.expectEqual(@as(usize, 0), b.connections.count());
}

/// A gossip message with a caller-allocated content (the wire message takes
/// ownership of it).
fn gossipdialBigMessage(alloc: std.mem.Allocator, payload: []const u8) !types.TopicMessage(NodeId) {
    return .{ .gossip = .{ .gossip = .{
        .id = types.messageIdFromContent(payload),
        .content = try alloc.dupe(u8, payload),
        .scope = .{ .swarm = .{ .value = 1 } },
    } } };
}

test "gossipdial: N3 a replacement connection does not wait for a silent peer's stream end" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x8C} ** 32), alpn);
    defer a.deinit();
    const silent_secret = key.SecretKey.fromBytes([_]u8{0x8D} ** 32);
    const silent_id = silent_secret.public();

    // A second neighbour so a broadcast has a live peer to write to.
    var q = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x8E} ** 32), alpn);
    defer q.deinit();
    try q.registerPeer(a.id, .{ .id = a.id, .addrs = &.{.{ .ip = a.localAddress() }} });
    try a.registerPeer(q.id, .{ .id = q.id, .addrs = &.{.{ .ip = q.localAddress() }} });
    try a.connectTo(q.id);
    {
        const start = gossipdialNowNs(io);
        while (q.connections.count() < 1) {
            try q.pump();
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.AcceptTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }
    const topic: TopicId = .{0x59} ** 32;
    try a.join(topic, &.{q.id});
    try q.join(topic, &.{a.id});
    {
        const start = gossipdialNowNs(io);
        while (a.neighborCount(topic) < 1 or q.neighborCount(topic) < 1) {
            try a.pump();
            try q.pump();
            if (gossipdialNowNs(io) - start > 3 * std.time.ns_per_s) return error.JoinTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    // A silent peer (its endpoint never pumps: it neither closes nor
    // acknowledges) is connected and a has an open outbound stream to it.
    var silent = try gossipdialRawConnectOpts(alloc, io, &a, silent_secret, false);
    defer silent.deinit();
    try gossipdialAcceptRaw(&a, io, 2);
    const silent_topic: TopicId = .{0x5A} ** 32;
    // Enough queued bytes on the silent peer's stream that its end cannot be
    // put on the wire without the peer acknowledging data (the engine sends
    // only what the congestion window allows).
    const big_payload = try alloc.alloc(u8, 3000);
    defer alloc.free(big_payload);
    @memset(big_payload, 'x');
    var m: usize = 0;
    while (m < 40) : (m += 1) {
        try a.sendWire(silent_id, .{ .topic = silent_topic, .message = try gossipdialBigMessage(alloc, big_payload) }, true);
    }
    try std.testing.expect(a.outbound_streams.contains(.{ .peer = silent_id, .topic = silent_topic }));

    // The same key connects again: addConnection must stop sending on the old
    // connection without waiting for its stream end.
    var silent2 = try gossipdialRawConnectOpts(alloc, io, &a, silent_secret, false);
    defer silent2.deinit();
    const old_epoch = a.connections.get(silent_id).?.conn_epoch;
    const t0 = gossipdialNowNs(io);
    while (a.connections.get(silent_id).?.conn_epoch == old_epoch) {
        try a.pollTransport();
        if (gossipdialNowNs(io) - t0 > 5 * std.time.ns_per_s) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    const add_ms = gossipdialElapsedMs(io, t0);
    try std.testing.expect(a.connections.get(silent_id).?.conn_epoch != old_epoch);

    // A broadcast to the other neighbour and a subscribe each return at once.
    const tb = gossipdialNowNs(io);
    try a.broadcast(topic, "after-replacement");
    const broadcast_ms = gossipdialElapsedMs(io, tb);
    const topic2: TopicId = .{0x5B} ** 32;
    const ts = gossipdialNowNs(io);
    try a.join(topic2, &.{q.id});
    const subscribe_ms = gossipdialElapsedMs(io, ts);
    std.debug.print("gossipdial: N3 add_connection_ms={d} broadcast_ms={d} subscribe_ms={d}\n", .{ add_ms, broadcast_ms, subscribe_ms });
    try std.testing.expect(add_ms < 1000);
    try std.testing.expect(broadcast_ms < 1000);
    try std.testing.expect(subscribe_ms < 1000);
}

test "gossipdial: N4 a random active-view drop delivers ShuffleReply and Disconnect without waiting for the stream end" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Active view capacity 1: the next high-priority neighbour evicts b at
    // random (.random).
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0x90} ** 32), alpn, .{
        .protocol = .{ .membership = .{ .active_view_capacity = 1 } },
    });
    defer a.deinit();
    const topic: TopicId = .{0x5C} ** 32;
    try a.join(topic, &.{});

    // A silent peer (endpoint never pumped: it never acknowledges the end of
    // a stream) that sends a high-priority Neighbor so a makes it active.
    const b_secret = key.SecretKey.fromBytes([_]u8{0x91} ** 32);
    const b_id = b_secret.public();
    var b = try gossipdialRawConnectOpts(alloc, io, &a, b_secret, false);
    defer b.deinit();
    try gossipdialAcceptRaw(&a, io, 1);
    // The second peer c, put into a's passive view by b's ShuffleReply so a
    // may admit it at capacity (a known identity is admitted).
    var c = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x92} ** 32), alpn);
    defer c.deinit();
    {
        const send = try b.conn.openUni();
        var buf: [1024]u8 = undefined;
        var sw = send.writer(buf[0..]);
        const w = sw.writer();
        const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
        defer alloc.free(header_bytes);
        try frame.writeFrame(w, header_bytes);
        const neighbor = try (types.TopicMessage(NodeId){ .swarm = .{ .neighbor = .{ .priority = .high, .data = null } } }).encode(alloc);
        defer alloc.free(neighbor);
        try frame.writeFrame(w, neighbor);
        var nodes = [_]types.PeerInfo(NodeId){.{ .id = c.id, .data = null }};
        const shuffle_reply = try (types.TopicMessage(NodeId){ .swarm = .{ .shuffle_reply = .{ .nodes = nodes[0..] } } }).encode(alloc);
        defer alloc.free(shuffle_reply);
        try frame.writeFrame(w, shuffle_reply);
        try sw.flush();
    }
    {
        const start = gossipdialNowNs(io);
        while (a.neighborCount(topic) < 1) {
            try a.pump();
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.NeighborTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }

    // Enough queued bytes on b's topic stream that the end of the Disconnect
    // stream cannot be put on the wire without b acknowledging data.
    const big_payload = try alloc.alloc(u8, 3000);
    defer alloc.free(big_payload);
    @memset(big_payload, 'x');
    var m: usize = 0;
    while (m < 40) : (m += 1) {
        try a.sendWire(b_id, .{ .topic = topic, .message = try gossipdialBigMessage(alloc, big_payload) }, false);
    }

    // The second peer joins a: the full active view drops b at random.
    try c.registerPeer(a.id, .{ .id = a.id, .addrs = &.{.{ .ip = a.localAddress() }} });
    const t0 = gossipdialNowNs(io);
    try c.join(topic, &.{a.id});
    var dropped = false;
    const join_start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - join_start < 2 * std.time.ns_per_s) {
        try a.pump();
        try c.pump();
        while (a.popUserEvent()) |ev| {
            defer ev.deinit(alloc);
            switch (ev) {
                .neighbor_down => |nd| if (nd.peer.eql(b_id)) {
                    dropped = true;
                },
                else => {},
            }
        }
        if (dropped) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    const drop_ms = gossipdialElapsedMs(io, t0);
    std.debug.print("gossipdial: N4 dropped={} drop_ms={d}\n", .{ dropped, drop_ms });
    try std.testing.expect(dropped);
    try std.testing.expect(drop_ms < 1000);

    // b's endpoint is pumped only now (nobody waited for the stream end): the
    // two messages are there, behind the queued payload. a pumps to send what
    // the window allows.
    const got_buf = try alloc.alloc(u8, 256 * 1024);
    defer alloc.free(got_buf);
    var got_len: usize = 0;
    var has_shuffle_reply = false;
    var has_disconnect = false;
    const read_start = gossipdialNowNs(io);
    while ((!has_shuffle_reply or !has_disconnect) and gossipdialNowNs(io) - read_start < 3 * std.time.ns_per_s) {
        try a.pump();
        var tmp: [16 * 1024]u8 = undefined;
        while (true) {
            const maybe = b.endpoint.nextInboundUniEvent(b.conn, &tmp) catch |err| switch (err) {
                error.ConnectionLost, error.NotConnected => break,
                else => return err,
            };
            const ev = maybe orelse break;
            switch (ev) {
                .chunk => |chunk| {
                    if (got_len + chunk.bytes.len <= got_buf.len) {
                        @memcpy(got_buf[got_len..][0..chunk.bytes.len], chunk.bytes);
                        got_len += chunk.bytes.len;
                    }
                },
                .reset => {},
            }
        }
        has_shuffle_reply = false;
        has_disconnect = false;
        var rest: []const u8 = got_buf[0..got_len];
        var first = true;
        while (true) {
            const fs = (try readFrameSlice(rest, 1 << 20)) orelse break;
            if (first) {
                first = false;
            } else {
                const msg = try types.TopicMessage(NodeId).decode(alloc, fs.body);
                defer msg.deinit(alloc);
                switch (msg) {
                    .swarm => |sm| switch (sm) {
                        .shuffle_reply => has_shuffle_reply = true,
                        .disconnect => has_disconnect = true,
                        else => {},
                    },
                    else => {},
                }
            }
            rest = rest[fs.total_len..];
        }
        if (has_shuffle_reply and has_disconnect) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("gossipdial: N4 shuffle_reply={} disconnect={}\n", .{ has_shuffle_reply, has_disconnect });
    try std.testing.expect(has_shuffle_reply);
    try std.testing.expect(has_disconnect);
}

test "gossipdial: N5 a third connection delivers one round of the kept connection's buffered frames before ending it" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var receiver = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x94} ** 32), alpn);
    defer receiver.deinit();
    const topic: TopicId = .{0x5D} ** 32;
    try receiver.join(topic, &.{});
    const peer_secret = key.SecretKey.fromBytes([_]u8{0x95} ** 32);
    const peer_id = peer_secret.public();

    // Two connections: the first is kept for reading, the second sends.
    var raw1 = try gossipdialRawConnect(alloc, io, &receiver, peer_secret);
    defer raw1.deinit();
    try gossipdialAcceptRaw(&receiver, io, 1);
    var raw2 = try gossipdialRawConnect(alloc, io, &receiver, peer_secret);
    defer raw2.deinit();
    {
        const start = gossipdialNowNs(io);
        while (receiver.draining_connections.items.len < 1) {
            try receiver.pollTransport();
            if (receiver.draining_connections.items.len >= 1) break;
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.AcceptTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }
    const round = receiver.max_inbound_frames_per_peer_per_pump;
    const total = round + 36;
    // The kept connection (raw1) holds more complete frames than one round
    // reads, flushed without the receiver pumping.
    const header_bytes = try (StreamHeader{ .topic_id = topic }).encode(alloc);
    defer alloc.free(header_bytes);
    const s1 = try raw1.conn.openUni();
    var wbuf: [32 * 1024]u8 = undefined;
    var sw = s1.writer(wbuf[0..]);
    const w = sw.writer();
    try frame.writeFrame(w, header_bytes);
    var i: usize = 0;
    while (i < total) : (i += 1) {
        try gossipdialGossipFrame(alloc, w, "kept-frame-payload");
    }
    try sw.flush();

    // A third connection from the same key: the kept one goes, after one more
    // read with the normal round limit.
    var raw3 = try gossipdialRawConnect(alloc, io, &receiver, peer_secret);
    defer raw3.deinit();
    const start = gossipdialNowNs(io);
    while (receiver.connections.get(peer_id).?.conn_epoch < 3) {
        try receiver.pollTransport();
        if (receiver.connections.get(peer_id).?.conn_epoch >= 3) break;
        if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.AcceptTimeout;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    var delivered: usize = 0;
    for (receiver.inbox.items) |ev| switch (ev) {
        .recv_message => delivered += 1,
        else => {},
    };
    std.debug.print("gossipdial: N5 round={d} total_frames={d} delivered={d} kept_left={d} kept_epoch={d} active_epoch={d}\n", .{
        round,                                                                                                     total,                                          delivered, receiver.draining_connections.items.len,
        if (receiver.draining_connections.items.len > 0) receiver.draining_connections.items[0].conn_epoch else 0, receiver.connections.get(peer_id).?.conn_epoch,
    });
    // The replaced kept connection (epoch 1) delivered one round of complete
    // frames before it was ended; the rest went with it. The previous active
    // connection (epoch 2) is the kept one now.
    try std.testing.expectEqual(@as(usize, 1), receiver.draining_connections.items.len);
    try std.testing.expectEqual(@as(u64, 2), receiver.draining_connections.items[0].conn_epoch);
    try std.testing.expectEqual(@as(u64, 3), receiver.connections.get(peer_id).?.conn_epoch);
    try std.testing.expectEqual(round, delivered);
    try std.testing.expectEqual(@as(usize, 0), receiver.inbound_streams.count());
}

test "gossipdial: N6 leave and join a second topic 200 times: the connection stays and noq send streams in use stay small" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic1: TopicId = .{0x5E} ** 32;
    const topic2: TopicId = .{0x5F} ** 32;
    var a = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x96} ** 32), alpn);
    defer a.deinit();
    var b = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x97} ** 32), alpn);
    defer b.deinit();
    try a.registerPeer(b.id, .{ .id = b.id, .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a.id, .{ .id = a.id, .addrs = &.{.{ .ip = a.localAddress() }} });
    try a.join(topic1, &.{b.id});
    try b.join(topic1, &.{a.id});
    try a.join(topic2, &.{b.id});
    try b.join(topic2, &.{a.id});
    {
        const start = gossipdialNowNs(io);
        while (a.neighborCount(topic1) == 0 or b.neighborCount(topic1) == 0 or
            a.neighborCount(topic2) == 0 or b.neighborCount(topic2) == 0)
        {
            try a.pump();
            try b.pump();
            if (gossipdialNowNs(io) - start > 5 * std.time.ns_per_s) return error.JoinTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    // Both nodes stay in topic1, so the peer is never gone from every topic:
    // the protocol's disconnect_peer for topic2 does not reach the connection
    // (proto/state.zig handleTopicOut forwards it only once the peer is gone
    // from all topics). The connection therefore stays for all 200 cycles,
    // and the stream ends each leave queues must be given back by polling
    // them (`pollFinishingStreams`).
    const epoch_a0 = a.connections.get(b.id).?.conn_epoch;
    const epoch_b0 = b.connections.get(a.id).?.conn_epoch;
    var epoch_a = epoch_a0;
    var epoch_b = epoch_b0;
    var i: usize = 0;
    while (i < 200) : (i += 1) {
        try a.leave(topic2);
        try a.pump();
        try b.pump();
        try a.join(topic2, &.{b.id});
        const start = gossipdialNowNs(io);
        while (a.neighborCount(topic2) == 0) {
            try a.pump();
            try b.pump();
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.RejoinTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        epoch_a = (a.connections.get(b.id) orelse return error.ConnectionGone).conn_epoch;
        epoch_b = (b.connections.get(a.id) orelse return error.ConnectionGone).conn_epoch;
    }
    // Let the pump give the finishing streams back.
    var k: usize = 0;
    while (k < 20) : (k += 1) {
        try a.pump();
        try b.pump();
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    const slots_a: usize = if (comptime factory.productEngine() == .noq) a.endpoint.noqPtr().occupiedSendSlotsForTest() else 0;
    const slots_b: usize = if (comptime factory.productEngine() == .noq) b.endpoint.noqPtr().occupiedSendSlotsForTest() else 0;
    std.debug.print("gossipdial: N6 cycles=200 epoch_a={d}->{d} epoch_b={d}->{d} draining_a={d} finishing_a={d} slots_a={d} slots_b={d}\n", .{
        epoch_a0,                         epoch_a,
        epoch_b0,                         epoch_b,
        a.draining_connections.items.len, a.finishing_streams.items.len,
        slots_a,                          slots_b,
    });
    try std.testing.expectEqual(epoch_a0, epoch_a);
    try std.testing.expectEqual(epoch_b0, epoch_b);
    try std.testing.expect(slots_a <= 8);
    try std.testing.expect(slots_b <= 8);
}

test "gossipdial: the kept list keeps age order, so the 64-connection cap ends the oldest" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x9A} ** 32), alpn);
    defer node.deinit();

    // 64 kept connections of 64 different peers, oldest first: peers[0] is the
    // oldest kept connection, peers[63] the newest.
    var raws: [64]GossipDialRawPeer = undefined;
    var raws_built: usize = 0;
    defer {
        var i: usize = 0;
        while (i < raws_built) : (i += 1) raws[i].deinit();
    }
    var peers: [64]NodeId = undefined;
    var epochs: [64]u64 = undefined;
    for (0..64) |i| {
        var sb: [32]u8 = .{0x40} ** 32;
        sb[0] = @intCast(i);
        const secret = key.SecretKey.fromBytes(sb);
        peers[i] = secret.public();
        raws[i] = try gossipdialRawConnectOpts(alloc, io, &node, secret, false);
        raws_built = i + 1;
        {
            const t0 = gossipdialNowNs(io);
            while (node.connections.get(peers[i]) == null) {
                try node.pollTransport();
                if (gossipdialNowNs(io) - t0 > 2 * std.time.ns_per_s) return error.AcceptTimeout;
                std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
            }
        }
        epochs[i] = node.connections.get(peers[i]).?.conn_epoch;
        try node.stopSending(peers[i], null);
    }
    try std.testing.expectEqual(@as(usize, 64), node.draining_connections.items.len);
    try std.testing.expectEqual(@as(usize, 0), node.connections.count());

    // One in the middle ends (operation B); the list stays in age order.
    try node.endConnection(peers[10], epochs[10]);
    try std.testing.expectEqual(@as(usize, 63), node.draining_connections.items.len);
    {
        var oi: usize = 1;
        while (oi < node.draining_connections.items.len) : (oi += 1) {
            try std.testing.expect(node.draining_connections.items[oi].conn_epoch >
                node.draining_connections.items[oi - 1].conn_epoch);
        }
    }

    // Three more peers each get a second connection: addConnection stops
    // sending on the old one, so each makes room at the 64-connection cap and
    // the oldest kept connection has to go.
    var more: [3][2]GossipDialRawPeer = undefined;
    var more_built: [3]usize = .{ 0, 0, 0 };
    defer for (&more, 0..) |*pair, j| {
        var k: usize = 0;
        while (k < more_built[j]) : (k += 1) pair[k].deinit();
    };
    var more_ids: [3]NodeId = undefined;
    for (0..3) |j| {
        var sb: [32]u8 = .{0x50} ** 32;
        sb[0] = @intCast(j);
        const secret = key.SecretKey.fromBytes(sb);
        more_ids[j] = secret.public();
        more[j][0] = try gossipdialRawConnectOpts(alloc, io, &node, secret, false);
        more_built[j] = 1;
        {
            const t0 = gossipdialNowNs(io);
            while (node.connections.get(more_ids[j]) == null) {
                try node.pollTransport();
                if (gossipdialNowNs(io) - t0 > 2 * std.time.ns_per_s) return error.AcceptTimeout;
                std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
            }
        }
        more[j][1] = try gossipdialRawConnectOpts(alloc, io, &node, secret, false);
        more_built[j] = 2;
        const old_epoch = node.connections.get(more_ids[j]).?.conn_epoch;
        const t0 = gossipdialNowNs(io);
        while (node.connections.get(more_ids[j]).?.conn_epoch == old_epoch) {
            try node.pollTransport();
            if (gossipdialNowNs(io) - t0 > 2 * std.time.ns_per_s) return error.AcceptTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }
    try std.testing.expectEqual(@as(usize, 64), node.draining_connections.items.len);
    {
        var oi: usize = 1;
        while (oi < node.draining_connections.items.len) : (oi += 1) {
            try std.testing.expect(node.draining_connections.items[oi].conn_epoch >
                node.draining_connections.items[oi - 1].conn_epoch);
        }
    }
    // The two oldest kept connections (peers[0], peers[1]) went; the newest of
    // the first 64 (peers[63]) is still kept.
    var newest_kept = false;
    for (node.draining_connections.items) |d| {
        try std.testing.expect(!d.peer.eql(peers[0]));
        try std.testing.expect(!d.peer.eql(peers[1]));
        try std.testing.expect(!d.peer.eql(peers[10]));
        if (d.peer.eql(peers[63])) newest_kept = true;
    }
    try std.testing.expect(newest_kept);
}

test "gossipdial: a connection that came up and was lost during a dial is reported once" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var node = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0x9B} ** 32), alpn);
    defer node.deinit();
    const peer_secret = key.SecretKey.fromBytes([_]u8{0x9C} ** 32);
    const peer_id = peer_secret.public();

    // A dial for the peer is in flight when the peer dials us.
    try node.dial_state.put(alloc, peer_id, .in_flight);
    const watermark = node.next_conn_epoch;
    var raw = try gossipdialRawConnectOpts(alloc, io, &node, peer_secret, false);
    defer raw.deinit();
    try gossipdialAcceptRaw(&node, io, 1);
    try std.testing.expectEqual(DialState.in_flight_came_up, node.dial_state.get(peer_id).?);

    // The peer closes that connection: the loss reaches the protocol once.
    raw.close();
    {
        const start = gossipdialNowNs(io);
        while (node.connections.count() > 0) {
            try node.pump();
            if (gossipdialNowNs(io) - start > 2 * std.time.ns_per_s) return error.LossTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
        }
    }
    // The dial fails now. A second peer_disconnected would remove the peer
    // from hyparview's passive view (handleConnectionClosed), so it must not
    // be reported again.
    try node.finishDial(peer_id, null, watermark);
    try std.testing.expectEqual(@as(usize, 0), node.test_peer_disconnected_reports);
    try std.testing.expect(!node.dial_state.contains(peer_id));
}


// ---------------------------------------------------------------------------
// Slow gossip neighbours (focused "slow-reader:" tests).
// ---------------------------------------------------------------------------

const slow_big_payload_len: usize = 64 * 1024 - 128;

const SlowParsed = struct {
    gossip_contents: std.ArrayListUnmanaged([]u8) = .empty,
    disconnect_seen: bool = false,
    frames: usize = 0,
    header_seen: bool = false,
    complete: bool = true,

    fn deinit(self: *SlowParsed, alloc: std.mem.Allocator) void {
        for (self.gossip_contents.items) |c| alloc.free(c);
        self.gossip_contents.deinit(alloc);
    }
};

fn slowParseFrames(alloc: std.mem.Allocator, buf: []const u8, out: *SlowParsed) !void {
    var off: usize = 0;
    var first = true;
    while (off < buf.len) {
        if (buf.len - off < 4) {
            out.complete = false;
            return;
        }
        const len: usize = @intCast(std.mem.readInt(u32, buf[off..][0..4], .big));
        if (buf.len - off - 4 < len) {
            out.complete = false;
            return;
        }
        const body = buf[off + 4 ..][0..len];
        off += 4 + len;
        out.frames += 1;
        if (first) {
            first = false;
            out.header_seen = true;
            continue;
        }
        const inner = try types.TopicMessage(NodeId).decode(alloc, body);
        defer inner.deinit(alloc);
        switch (inner) {
            .gossip => |pm| switch (pm) {
                .gossip => |g| try out.gossip_contents.append(alloc, try alloc.dupe(u8, g.content)),
                else => {},
            },
            .swarm => |m| switch (m) {
                .disconnect => out.disconnect_seen = true,
                else => {},
            },
        }
    }
}

const SlowRawLog = struct {
    raw: GossipDialRawPeer,
    /// The bytes of all streams in the order they were read.
    buf: std.ArrayListUnmanaged(u8) = .empty,
    /// The same bytes, kept apart by stream.
    streams: std.AutoArrayHashMapUnmanaged(u64, Stream) = .empty,
    fins: usize = 0,

    const Stream = struct {
        buf: std.ArrayListUnmanaged(u8) = .empty,
        reset: bool = false,
    };

    fn readSome(self: *SlowRawLog, alloc: std.mem.Allocator) !void {
        self.raw.endpoint.pollOnce() catch {};
        var tmp: [8192]u8 = undefined;
        while (true) {
            const maybe = self.raw.endpoint.nextInboundUniEvent(self.raw.conn, &tmp) catch |err| switch (err) {
                error.ConnectionLost, error.NotConnected => break,
                else => return err,
            };
            const ev = maybe orelse break;
            switch (ev) {
                .chunk => |c| {
                    if (c.bytes.len > 0) try self.buf.appendSlice(alloc, c.bytes);
                    const gop = try self.streams.getOrPutValue(alloc, c.stream_id, .{});
                    try gop.value_ptr.buf.appendSlice(alloc, c.bytes);
                    if (c.fin) self.fins += 1;
                },
                .reset => |id| (try self.streams.getOrPutValue(alloc, id, .{})).value_ptr.reset = true,
            }
        }
    }

    fn stopReading(self: *SlowRawLog, stop: bool) void {
        self.raw.stopReading(stop);
    }

    fn deinit(self: *SlowRawLog, alloc: std.mem.Allocator) void {
        self.buf.deinit(alloc);
        for (self.streams.values()) |*one| one.buf.deinit(alloc);
        self.streams.deinit(alloc);
        self.raw.deinit();
    }
};

fn slowRawLog(alloc: std.mem.Allocator, io: std.Io, node: *Node, secret: key.SecretKey) !SlowRawLog {
    const raw = try gossipdialRawConnectOpts(alloc, io, node, secret, false);
    return .{ .raw = raw };
}

/// Fills `peer`'s gossip outbound queue to at least `target` waiting bytes by
/// sending topic messages and pumping the node. The queue only grows once the
/// peer's transport stops taking data: on noq a raw peer with
/// `background_pump = false` is never pumped; on picoquic the endpoint loop
/// always reads and its stream receive window is 16 MiB
/// (`engine-picoquic/connection/context.zig`), so the engine takes that much
/// first. Returns the number of messages sent.
fn slowFillPeerQueue(
    a: *Node,
    io: std.Io,
    peer: NodeId,
    topic: TopicId,
    payload: []const u8,
    target: usize,
    max_messages: usize,
) !usize {
    var sent: usize = 0;
    var engine_full = false;
    const start = gossipdialNowNs(io);
    while (sent < max_messages) {
        if (gossipdialNowNs(io) - start > 60 * std.time.ns_per_s) return error.FillTimeout;
        try a.pump();
        const waiting = a.outboundPeerWaiting(peer);
        if (waiting >= target) return sent;
        if (waiting > 0 and !engine_full) {
            // Give the engine time to take what is queued: any decrease in the
            // queue restarts the wait; a full wait with no progress means the
            // peer's transport is full and the queue grows with the next
            // message.
            var last = waiting;
            var idle = gossipdialNowNs(io);
            while (gossipdialNowNs(io) - idle < 300 * std.time.ns_per_ms) {
                try a.pump();
                const now_waiting = a.outboundPeerWaiting(peer);
                if (now_waiting < last) {
                    last = now_waiting;
                    idle = gossipdialNowNs(io);
                }
                std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
            }
            engine_full = true;
            continue;
        }
        try a.sendWire(peer, .{ .topic = topic, .message = try gossipdialBigMessage(a.allocator, payload) }, true);
        sent += 1;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    return error.FillTimeout;
}

/// Test allocator for the OOM test. It fails allocations only on the test's
/// own thread: the picoquic endpoint runs its actor loop on another thread
/// with the same allocator, and std.testing.FailingAllocator is not
/// thread-safe (and a failed loop-thread allocation can leave a command
/// unanswered). Other threads' allocations are counted and forwarded.
const SlowThreadFailingAllocator = struct {
    backing: std.mem.Allocator,
    test_thread: usize,
    alloc_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    fail_index: std.atomic.Value(usize) = std.atomic.Value(usize).init(std.math.maxInt(usize)),
    allocated_bytes: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),
    freed_bytes: std.atomic.Value(usize) = std.atomic.Value(usize).init(0),

    fn init(backing: std.mem.Allocator) SlowThreadFailingAllocator {
        return .{ .backing = backing, .test_thread = @intCast(std.Thread.getCurrentId()) };
    }
    fn allocator(self: *SlowThreadFailingAllocator) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn reset(self: *SlowThreadFailingAllocator, fail_index: usize) void {
        self.alloc_index.store(0, .monotonic);
        self.fail_index.store(fail_index, .monotonic);
    }
    fn isTestThread(self: *const SlowThreadFailingAllocator) bool {
        return @as(usize, @intCast(std.Thread.getCurrentId())) == self.test_thread;
    }
    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *SlowThreadFailingAllocator = @ptrCast(@alignCast(ctx));
        if (self.isTestThread()) {
            const index = self.alloc_index.load(.monotonic);
            if (index == self.fail_index.load(.monotonic)) return null;
            const result = self.backing.rawAlloc(len, alignment, ra) orelse return null;
            self.alloc_index.store(index + 1, .monotonic);
            _ = self.allocated_bytes.fetchAdd(len, .monotonic);
            return result;
        }
        const result = self.backing.rawAlloc(len, alignment, ra) orelse return null;
        _ = self.allocated_bytes.fetchAdd(len, .monotonic);
        return result;
    }
    fn resize(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const self: *SlowThreadFailingAllocator = @ptrCast(@alignCast(ctx));
        if (!self.backing.rawResize(memory, alignment, new_len, ra)) return false;
        if (new_len < memory.len) {
            _ = self.freed_bytes.fetchAdd(memory.len - new_len, .monotonic);
        } else {
            _ = self.allocated_bytes.fetchAdd(new_len - memory.len, .monotonic);
        }
        return true;
    }
    fn remap(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const self: *SlowThreadFailingAllocator = @ptrCast(@alignCast(ctx));
        const new_ptr = self.backing.rawRemap(memory, alignment, new_len, ra) orelse return null;
        if (new_len < memory.len) {
            _ = self.freed_bytes.fetchAdd(memory.len - new_len, .monotonic);
        } else {
            _ = self.allocated_bytes.fetchAdd(new_len - memory.len, .monotonic);
        }
        return new_ptr;
    }
    fn free(ctx: *anyopaque, memory: []u8, alignment: std.mem.Alignment, ra: usize) void {
        const self: *SlowThreadFailingAllocator = @ptrCast(@alignCast(ctx));
        self.backing.rawFree(memory, alignment, ra);
        _ = self.freed_bytes.fetchAdd(memory.len, .monotonic);
    }
};

test "slow-reader: 10 MiB of broadcasts in a row reach a slow steady reader in order, never dropped" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0xB1} ** 32;
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA1} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
        .command_channel_capacity = 4096,
        .outbound_slow_bytes = 64 * 1024,
        .outbound_wait_ns = 10 * std.time.ns_per_s,
    });
    defer a.deinit();
    var b = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA2} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
    });
    defer b.deinit();
    try a.registerPeer(b.id, .{ .id = b.id, .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a.id, .{ .id = a.id, .addrs = &.{.{ .ip = a.localAddress() }} });
    try a.join(topic, &.{b.id});
    try b.join(topic, &.{a.id});
    {
        const js = gossipdialNowNs(io);
        while (a.neighborCount(topic) < 1 or b.neighborCount(topic) < 1) {
            try a.pump();
            try b.pump();
            if (gossipdialNowNs(io) - js > 5 * std.time.ns_per_s) return error.JoinTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }

    const total_messages: usize = 320; // 320 * 32 KiB = 10 MiB
    const Sender = struct {
        node: *Node,
        topic: TopicId,
        count: usize,
        err: ?anyerror = null,
        done: std.atomic.Value(bool) = std.atomic.Value(bool).init(false),
        fn run(w: *@This()) void {
            for (0..w.count) |i| {
                var buf: [32 * 1024]u8 = undefined;
                std.mem.writeInt(u32, buf[0..4], @intCast(i), .big);
                @memset(buf[4..], 's');
                w.node.broadcast(w.topic, buf[0..]) catch |e| {
                    w.err = e;
                    break;
                };
            }
            w.done.store(true, .release);
        }
    };
    var sender = Sender{ .node = &a, .topic = topic, .count = total_messages };
    const thr = try std.Thread.spawn(.{}, Sender.run, .{&sender});

    var got: usize = 0;
    var order_ok = true;
    const start = gossipdialNowNs(io);
    while (got < total_messages and gossipdialNowNs(io) - start < 40 * std.time.ns_per_s) {
        try b.pump();
        while (b.popReceived()) |r| {
            defer r.deinit(alloc);
            if (r.content.len != 32 * 1024) {
                order_ok = false;
                continue;
            }
            const idx = std.mem.readInt(u32, r.content[0..4], .big);
            if (idx != got) order_ok = false;
            got += 1;
        }
        if (sender.done.load(.acquire)) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    thr.join();
    // After the sender stops, the standalone Node a still hands over what its
    // own queue holds on its pump.
    const tail = gossipdialNowNs(io);
    while (got < total_messages and gossipdialNowNs(io) - tail < 10 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (b.popReceived()) |r| {
            defer r.deinit(alloc);
            if (r.content.len != 32 * 1024) {
                order_ok = false;
                continue;
            }
            const idx = std.mem.readInt(u32, r.content[0..4], .big);
            if (idx != got) order_ok = false;
            got += 1;
        }
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(sender.err == null);
    std.debug.print("slow-reader: test2 got={d} order_ok={} a_conn={} a_waiting={d}\n", .{
        got, order_ok, a.connections.contains(b.id), a.outbound_node_bytes,
    });
    try std.testing.expectEqual(total_messages, got);
    try std.testing.expect(order_ok);
    // The slow reader was never dropped.
    try std.testing.expect(a.connections.contains(b.id));
    try std.testing.expect(a.neighbors.get(topic).?.contains(b.id));
    // The steady reader was never dropped: no peer_disconnected is pending in
    // a's inbox. Another pending event (e.g. a late control frame from b) is
    // not a drop.
    for (a.inbox.items) |ev| {
        std.debug.print("slow-reader: test2 inbox={s}\n", .{@tagName(ev)});
        switch (ev) {
            .peer_disconnected => return error.TestUnexpectedResult,
            else => {},
        }
    }
}

test "slow-reader: no progress for outbound_stall_ns drops the peer though the byte limit is not reached" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0xB2} ** 32;
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA3} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
        .outbound_stall_ns = 1 * std.time.ns_per_s,
        .outbound_slow_bytes = 64 * 1024 * 1024,
        .outbound_wait_ns = 0,
    });
    defer a.deinit();
    const raw_secret = key.SecretKey.fromBytes([_]u8{0xA4} ** 32);
    var raw = try slowRawLog(alloc, io, &a, raw_secret);
    defer raw.deinit(alloc);
    try gossipdialAcceptRaw(&a, io, 1);
    raw.stopReading(true);
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'p');
    // Fill the engine (at most 1 MiB max_held; on picoquic the raw peer's
    // endpoint loop reads and accepts its 16 MiB stream receive window first)
    // and then queue a little in gossip's own queue: bytes waiting, engine
    // takes none.
    _ = try slowFillPeerQueue(&a, io, raw_secret.public(), topic, payload, 128 * 1024, 4000);
    try std.testing.expect(a.outbound_node_bytes > 0);
    const start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - start < 5 * std.time.ns_per_s) {
        try a.pollTransport();
        try a.pumpOutbound();
        if (!a.connections.contains(raw_secret.public())) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
    }
    var disconnected = false;
    for (a.inbox.items) |ev| switch (ev) {
        .peer_disconnected => |peer| if (peer.eql(raw_secret.public())) {
            disconnected = true;
        },
        else => {},
    };
    std.debug.print("slow-reader: test3 disconnected={} waiting={d}\n", .{ disconnected, a.outbound_node_bytes });
    try std.testing.expect(disconnected);
    try std.testing.expect(!a.connections.contains(raw_secret.public()));
    try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
}

test "slow-reader: the node limit ends the neighbour that holds the most, the other stays" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0xB3} ** 32;
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA5} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
        .max_outbound_peer_bytes = 4 * 1024 * 1024,
        .max_outbound_node_bytes = 1024 * 1024,
        .outbound_slow_bytes = 64 * 1024 * 1024,
        .outbound_wait_ns = 0,
    });
    defer a.deinit();
    const r1_secret = key.SecretKey.fromBytes([_]u8{0xA6} ** 32);
    const r2_secret = key.SecretKey.fromBytes([_]u8{0xA7} ** 32);
    var r1 = try slowRawLog(alloc, io, &a, r1_secret);
    defer r1.deinit(alloc);
    var r2 = try slowRawLog(alloc, io, &a, r2_secret);
    defer r2.deinit(alloc);
    try gossipdialAcceptRaw(&a, io, 2);
    r1.stopReading(true);
    r2.stopReading(true);
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'n');
    // r1 holds ~640 KiB waiting in gossip's queue, r2 ~128 KiB. Each fill
    // first fills the engine (1 MiB max_held; on picoquic the raw peer's
    // endpoint loop accepts its 16 MiB stream receive window first).
    _ = try slowFillPeerQueue(&a, io, r1_secret.public(), topic, payload, 640 * 1024, 4000);
    _ = try slowFillPeerQueue(&a, io, r2_secret.public(), topic, payload, 128 * 1024, 4000);
    const w1_before = a.outbound_peer_bytes.get(r1_secret.public()) orelse 0;
    const w2_before = a.outbound_peer_bytes.get(r2_secret.public()) orelse 0;
    try std.testing.expect(w1_before > w2_before);
    // More messages to r2 would go over the 1 MiB node limit: r1, which
    // holds the most, is ended first; r2 keeps the message.
    for (0..8) |_| try a.sendWire(r2_secret.public(), .{ .topic = topic, .message = try gossipdialBigMessage(alloc, payload) }, true);
    var reported_r1 = false;
    for (a.inbox.items) |ev| switch (ev) {
        .peer_disconnected => |peer| if (peer.eql(r1_secret.public())) {
            reported_r1 = true;
        },
        else => {},
    };
    std.debug.print("slow-reader: test4 w1={d} w2={d} r1_conn={} r2_conn={} node={d} reported={}\n", .{
        w1_before, w2_before, a.connections.contains(r1_secret.public()), a.connections.contains(r2_secret.public()), a.outbound_node_bytes, reported_r1,
    });
    try std.testing.expect(!a.connections.contains(r1_secret.public()));
    try std.testing.expect(a.connections.contains(r2_secret.public()));
    try std.testing.expect(reported_r1);
    try std.testing.expect(a.outbound_node_bytes <= a.max_outbound_node_bytes);
    try std.testing.expect(!a.outbound_peer_bytes.contains(r1_secret.public()));
}

test "slow-reader: a message bigger than one hand-over (1 MiB) arrives complete" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0xB4} ** 32;
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA8} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 3 * 1024 * 1024 },
    });
    defer a.deinit();
    var b = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA9} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 3 * 1024 * 1024 },
    });
    defer b.deinit();
    try a.registerPeer(b.id, .{ .id = b.id, .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a.id, .{ .id = a.id, .addrs = &.{.{ .ip = a.localAddress() }} });
    try a.join(topic, &.{b.id});
    try b.join(topic, &.{a.id});
    {
        const js = gossipdialNowNs(io);
        while (a.neighborCount(topic) < 1 or b.neighborCount(topic) < 1) {
            try a.pump();
            try b.pump();
            if (gossipdialNowNs(io) - js > 5 * std.time.ns_per_s) return error.JoinTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    const content = try alloc.alloc(u8, 2 * 1024 * 1024);
    defer alloc.free(content);
    for (content, 0..) |*c, i| c.* = @truncate(i);
    try a.broadcast(topic, content);
    // How much is left depends on how fast the peer reads (printed only).
    const out = a.outbound_streams.getPtr(.{ .peer = b.id, .topic = topic }) orelse return error.MissingOutboundStream;
    const left = out.queued_bytes;
    var got = false;
    const start = gossipdialNowNs(io);
    while (!got and gossipdialNowNs(io) - start < 20 * std.time.ns_per_s) {
        try a.pump();
        try b.pump();
        while (b.popReceived()) |r| {
            defer r.deinit(alloc);
            if (r.content.len == content.len and std.mem.eql(u8, r.content, content)) got = true;
        }
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("slow-reader: test5 left_after_write={d} got={}\n", .{ left, got });
    try std.testing.expect(got);
}

test "slow-reader: order at the end — 2 MiB waiting then disconnect_peer delivers everything, goodbye last, then FIN" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0xB5} ** 32;
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xAA} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
        .max_outbound_peer_bytes = 8 * 1024 * 1024,
        .max_outbound_node_bytes = 16 * 1024 * 1024,
        .outbound_slow_bytes = 64 * 1024 * 1024,
        .outbound_wait_ns = 0,
    });
    defer a.deinit();
    const raw_secret = key.SecretKey.fromBytes([_]u8{0xAB} ** 32);
    var raw = try slowRawLog(alloc, io, &a, raw_secret);
    defer raw.deinit(alloc);
    try gossipdialAcceptRaw(&a, io, 1);
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'o');
    const n_msgs: usize = 48; // 48 * ~64 KiB = 3 MiB: 1 MiB in the engine, 2 MiB waiting
    for (0..n_msgs) |_| try a.sendWire(raw_secret.public(), .{ .topic = topic, .message = try gossipdialBigMessage(alloc, payload) }, true);
    try a.sendWire(raw_secret.public(), .{ .topic = topic, .message = .{ .swarm = .{ .disconnect = .{ .alive = false, .respond = false } } } }, true);
    const start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - start < 15 * std.time.ns_per_s) {
        try a.pump();
        try raw.readSome(alloc);
        if (raw.fins >= 1) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    var parsed: SlowParsed = .{};
    defer parsed.deinit(alloc);
    try slowParseFrames(alloc, raw.buf.items, &parsed);
    std.debug.print("slow-reader: test6a frames={d} msgs={d} disconnect={} complete={} fins={d}\n", .{
        parsed.frames, parsed.gossip_contents.items.len, parsed.disconnect_seen, parsed.complete, raw.fins,
    });
    try std.testing.expect(parsed.complete);
    try std.testing.expect(parsed.header_seen);
    try std.testing.expectEqual(n_msgs, parsed.gossip_contents.items.len);
    try std.testing.expect(parsed.disconnect_seen);
    try std.testing.expect(raw.fins >= 1);
}

test "slow-reader: order at the end — a replaced connection still delivers everything then FIN" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0xB6} ** 32;
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xAC} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
        .max_outbound_peer_bytes = 8 * 1024 * 1024,
        .max_outbound_node_bytes = 16 * 1024 * 1024,
        .outbound_slow_bytes = 64 * 1024 * 1024,
        .outbound_wait_ns = 0,
    });
    defer a.deinit();
    const raw_secret = key.SecretKey.fromBytes([_]u8{0xAD} ** 32);
    var r1 = try slowRawLog(alloc, io, &a, raw_secret);
    defer r1.deinit(alloc);
    try gossipdialAcceptRaw(&a, io, 1);
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'r');
    const n_msgs: usize = 48;
    for (0..n_msgs) |_| try a.sendWire(raw_secret.public(), .{ .topic = topic, .message = try gossipdialBigMessage(alloc, payload) }, true);
    // The same peer connects again: the old connection stops sending but
    // still delivers what was queued on it, then the end of its stream.
    const old_epoch = a.connections.get(raw_secret.public()).?.conn_epoch;
    var r2 = try slowRawLog(alloc, io, &a, raw_secret);
    defer r2.deinit(alloc);
    const aw = gossipdialNowNs(io);
    while (a.connections.get(raw_secret.public()).?.conn_epoch == old_epoch) {
        try a.pollTransport();
        if (gossipdialNowNs(io) - aw > 3 * std.time.ns_per_s) return error.AcceptTimeout;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    const start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - start < 15 * std.time.ns_per_s) {
        try a.pump();
        try r1.readSome(alloc);
        if (r1.fins >= 1) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    var parsed: SlowParsed = .{};
    defer parsed.deinit(alloc);
    try slowParseFrames(alloc, r1.buf.items, &parsed);
    std.debug.print("slow-reader: test6b frames={d} msgs={d} disconnect={} complete={} fins={d} active_epoch={d}\n", .{
        parsed.frames, parsed.gossip_contents.items.len, parsed.disconnect_seen, parsed.complete, r1.fins, a.epochOf(raw_secret.public()),
    });
    try std.testing.expect(parsed.complete);
    try std.testing.expect(parsed.header_seen);
    try std.testing.expectEqual(n_msgs, parsed.gossip_contents.items.len);
    try std.testing.expect(!parsed.disconnect_seen);
    try std.testing.expect(r1.fins >= 1);
}

test "slow-reader: shutdown and deinit with bytes waiting end promptly and leak nothing" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'w');
    // 1. shutdown then deinit while 2 MiB wait.
    {
        const topic: TopicId = .{0xB7} ** 32;
        var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xAE} ** 32), alpn, .{
            .protocol = .{ .max_message_size = 64 * 1024 },
            .max_outbound_peer_bytes = 8 * 1024 * 1024,
            .outbound_slow_bytes = 64 * 1024 * 1024,
            .outbound_wait_ns = 0,
        });
        // A failed check must not leak `a`: its picoquic endpoint loop thread
        // would keep running and `threaded.deinit()` would wait for it forever.
        var a_deinited = false;
        defer if (!a_deinited) a.deinit();
        const raw_secret = key.SecretKey.fromBytes([_]u8{0xAF} ** 32);
        var raw = try slowRawLog(alloc, io, &a, raw_secret);
        defer raw.deinit(alloc);
        try gossipdialAcceptRaw(&a, io, 1);
        raw.stopReading(true);
        _ = try slowFillPeerQueue(&a, io, raw_secret.public(), topic, payload, 128 * 1024, 4000);
        try std.testing.expect(a.outbound_node_bytes > 0);
        const t0 = gossipdialNowNs(io);
        try a.shutdown();
        const ms = gossipdialElapsedMs(io, t0);
        std.debug.print("slow-reader: test7a shutdown_ms={d} waiting_after={d}\n", .{ ms, a.outbound_node_bytes });
        try std.testing.expect(ms < 2000);
        try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
        a.deinit();
        a_deinited = true;
    }
    // 2. deinit directly while 2 MiB wait (no leak: std.testing.allocator).
    {
        const topic: TopicId = .{0xB8} ** 32;
        var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xB0} ** 32), alpn, .{
            .protocol = .{ .max_message_size = 64 * 1024 },
            .max_outbound_peer_bytes = 8 * 1024 * 1024,
            .outbound_slow_bytes = 64 * 1024 * 1024,
            .outbound_wait_ns = 0,
        });
        var a_deinited = false;
        defer if (!a_deinited) a.deinit();
        const raw_secret = key.SecretKey.fromBytes([_]u8{0xB9} ** 32);
        var raw = try slowRawLog(alloc, io, &a, raw_secret);
        defer raw.deinit(alloc);
        try gossipdialAcceptRaw(&a, io, 1);
        raw.stopReading(true);
        _ = try slowFillPeerQueue(&a, io, raw_secret.public(), topic, payload, 128 * 1024, 4000);
        try std.testing.expect(a.outbound_node_bytes > 0);
        const t0 = gossipdialNowNs(io);
        a.deinit();
        a_deinited = true;
        const ms = gossipdialElapsedMs(io, t0);
        std.debug.print("slow-reader: test7b deinit_ms={d}\n", .{ms});
        try std.testing.expect(ms < 2000);
    }
}

test "slow-reader: sendSome alone takes a part, then 0, then more after the peer read; error after reset and close" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try Node.init(alloc, io, key.SecretKey.fromBytes([_]u8{0xC1} ** 32), alpn);
    defer a.deinit();
    const raw_secret = key.SecretKey.fromBytes([_]u8{0xC2} ** 32);
    var raw = try gossipdialRawConnectOpts(alloc, io, &a, raw_secret, false);
    defer raw.deinit();
    try gossipdialAcceptRaw(&a, io, 1);
    raw.stopReading(true);
    const conn = a.connections.get(raw_secret.public()).?.connection;
    const send = try conn.openUni();
    const total: usize = 512 * 1024;
    const data = try alloc.alloc(u8, total);
    defer alloc.free(data);
    @memset(data, 'z');
    const max_held: usize = 64 * 1024;
    var off: usize = 0;
    var saw_partial = false;
    var saw_zero = false;
    var steps: usize = 0;
    while (steps < 4000) : (steps += 1) {
        const n = try a.endpoint.sendSome(send, data[off..], max_held);
        if (n == 0) {
            saw_zero = true;
            break;
        }
        if (n < data.len - off) saw_partial = true;
        off += n;
    }
    std.debug.print("slow-reader: test8 held_off={d} partial={} zero={}\n", .{ off, saw_partial, saw_zero });
    try std.testing.expect(saw_zero);
    try std.testing.expect(saw_partial);
    try std.testing.expect(off < total);
    // Peer reads: the engine takes more again.
    raw.stopReading(false);
    var took_more = false;
    const start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - start < 8 * std.time.ns_per_s) {
        raw.endpoint.pollOnce() catch {};
        var tmp: [64 * 1024]u8 = undefined;
        while (true) {
            const maybe = raw.endpoint.nextInboundUniEvent(raw.conn, &tmp) catch |err| switch (err) {
                error.ConnectionLost, error.NotConnected => break,
                else => return err,
            };
            if (maybe == null) break;
        }
        const n = try a.endpoint.sendSome(send, data[off..], max_held);
        if (n > 0) {
            took_more = true;
            off += n;
            break;
        }
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    try std.testing.expect(took_more);
    // An error after reset.
    send.reset();
    var after_reset_ok = false;
    if (a.endpoint.sendSome(send, data[0..16], max_held)) |_| {} else |_| {
        after_reset_ok = true;
    }
    try std.testing.expect(after_reset_ok);
    // An error after close.
    const send2 = try conn.openUni();
    raw.conn.close();
    var after_close_ok = false;
    const cstart = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - cstart < 3 * std.time.ns_per_s) {
        a.endpoint.pollOnce() catch {};
        a.pollTransport() catch {};
        if (a.endpoint.sendSome(send2, data[0..16], max_held)) |_| {
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(5), .awake) catch {};
        } else |_| {
            after_close_ok = true;
            break;
        }
    }
    try std.testing.expect(after_close_ok);
}

test "slow-reader: out of memory at each allocation of the write path leaves no leak and no half message" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var fa = SlowThreadFailingAllocator.init(alloc);
    const fa_alloc = fa.allocator();
    var a = try Node.initOptions(fa_alloc, io, key.SecretKey.fromBytes([_]u8{0xD1} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
    });
    var a_deinited = false;
    defer if (!a_deinited) a.deinit();
    const raw_secret = key.SecretKey.fromBytes([_]u8{0xD2} ** 32);
    var raw = try slowRawLog(alloc, io, &a, raw_secret);
    defer raw.deinit(alloc);
    try gossipdialAcceptRaw(&a, io, 1);
    const topic: TopicId = .{0xD3} ** 32;
    const payload = try alloc.alloc(u8, 2000);
    defer alloc.free(payload);
    @memset(payload, 'q');
    var saw_oom = false;
    var succeeded = false;
    var k: usize = 0;
    while (k < 1000 and !succeeded) : (k += 1) {
        fa.reset(std.math.maxInt(usize));
        const msg = try gossipdialBigMessage(fa_alloc, payload);
        fa.reset(k);
        if (a.sendWire(raw_secret.public(), .{ .topic = topic, .message = msg }, true)) |_| {
            succeeded = true;
        } else |err| {
            // Nothing half-made stays behind: a stream without its header
            // would send the next message in the header's place.
            try std.testing.expectEqual(@as(usize, 0), a.outbound_streams.count());
            try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
            try std.testing.expectEqual(@as(usize, 0), a.outbound_pending_streams);
            if (err == error.OutOfMemory) {
                saw_oom = true;
                continue;
            }
            // An engine allocation inside its own pump fails as a transport
            // error on this path (existing convention); the failed write
            // still leaves no half message and no leak.
            if (err == error.ConnectionLost or err == error.StreamReset or err == error.NotConnected or err == error.StreamClosed) {
                continue;
            }
            return err;
        }
    }
    std.debug.print("slow-reader: test9 oom_points={d} saw_oom={} succeeded={}\n", .{ k, saw_oom, succeeded });
    try std.testing.expect(saw_oom);
    try std.testing.expect(succeeded);
    // Unarm: one more complete message; every frame on the stream is whole.
    fa.reset(std.math.maxInt(usize));
    try a.sendWire(raw_secret.public(), .{ .topic = topic, .message = try gossipdialBigMessage(fa_alloc, payload) }, true);
    // A failed write resets its stream. The peer may read that stream's header
    // before the reset arrives, so each stream is judged on its own: one is
    // whole and holds both messages, every other one ends with a reset and
    // holds no message.
    const start = gossipdialNowNs(io);
    var whole: usize = 0;
    var open: usize = 0;
    while (gossipdialNowNs(io) - start < 5 * std.time.ns_per_s) {
        try a.pump();
        try raw.readSome(alloc);
        whole = 0;
        open = 0;
        for (raw.streams.values()) |one| {
            var parsed: SlowParsed = .{};
            defer parsed.deinit(alloc);
            try slowParseFrames(alloc, one.buf.items, &parsed);
            if (parsed.gossip_contents.items.len == 2 and parsed.complete) whole += 1 else if (!one.reset) open += 1;
        }
        if (whole == 1 and open == 0) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(2), .awake) catch {};
    }
    std.debug.print("slow-reader: test9 streams={d} whole={d} open={d}\n", .{ raw.streams.count(), whole, open });
    try std.testing.expectEqual(@as(usize, 1), whole);
    try std.testing.expectEqual(@as(usize, 0), open);
    for (raw.streams.values()) |one| {
        var parsed: SlowParsed = .{};
        defer parsed.deinit(alloc);
        try slowParseFrames(alloc, one.buf.items, &parsed);
        if (one.reset) {
            try std.testing.expectEqual(@as(usize, 0), parsed.gossip_contents.items.len);
            continue;
        }
        try std.testing.expect(parsed.complete);
        try std.testing.expect(parsed.header_seen);
        try std.testing.expectEqual(@as(usize, 2), parsed.gossip_contents.items.len);
        for (parsed.gossip_contents.items) |c| try std.testing.expectEqualSlices(u8, payload, c);
    }
    // Once more with the first message of a second stream. The tables have
    // their memory now, so each allocation is hit in turn; above, what a
    // failed write leaves allocated shifts the count and skips some.
    const streams = a.outbound_streams.count();
    var points: usize = 0;
    while (points < 1000) : (points += 1) {
        const msg = try gossipdialBigMessage(fa_alloc, payload);
        fa.reset(points);
        const result = a.sendWire(raw_secret.public(), .{ .topic = .{0xD4} ** 32, .message = msg }, true);
        fa.reset(std.math.maxInt(usize));
        if (result) |_| break else |err| switch (err) {
            error.OutOfMemory, error.ConnectionLost, error.StreamReset, error.NotConnected, error.StreamClosed => {},
            else => return err,
        }
        try std.testing.expectEqual(streams, a.outbound_streams.count());
        try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
        try std.testing.expectEqual(@as(usize, 0), a.outbound_pending_streams);
    }
    std.debug.print("slow-reader: test9 second stream oom_points={d}\n", .{points});
    try std.testing.expect(points > 5);
    try std.testing.expectEqual(streams + 1, a.outbound_streams.count());
    a.deinit();
    a_deinited = true;
    try std.testing.expectEqual(fa.allocated_bytes.load(.monotonic), fa.freed_bytes.load(.monotonic));
}

test "slow-reader: a standalone node's broadcast waits while a neighbour is over outbound_slow_bytes, then drops it" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const topic: TopicId = .{0xB4} ** 32;
    var a = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA5} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
        .command_channel_capacity = 4096,
        .outbound_slow_bytes = 64 * 1024,
        .outbound_wait_ns = 150 * std.time.ns_per_ms,
        .outbound_stall_ns = 60 * std.time.ns_per_s,
    });
    defer a.deinit();
    var b = try Node.initOptions(alloc, io, key.SecretKey.fromBytes([_]u8{0xA6} ** 32), alpn, .{
        .protocol = .{ .max_message_size = 64 * 1024 },
    });
    defer b.deinit();
    try a.registerPeer(b.id, .{ .id = b.id, .addrs = &.{.{ .ip = b.localAddress() }} });
    try b.registerPeer(a.id, .{ .id = a.id, .addrs = &.{.{ .ip = a.localAddress() }} });
    try a.join(topic, &.{b.id});
    try b.join(topic, &.{a.id});
    {
        const js = gossipdialNowNs(io);
        while (a.neighborCount(topic) < 1 or b.neighborCount(topic) < 1) {
            try a.pump();
            try b.pump();
            if (gossipdialNowNs(io) - js > 5 * std.time.ns_per_s) return error.JoinTimeout;
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
    }
    // b stops pumping: it takes nothing, so a's queue to b grows past the
    // slow limit. On picoquic the endpoint loop still reads into its own
    // receive queue (auto flow control), so hold b's loop pumps too.
    if (comptime transport.factory.productEngine() == .picoquic) b.endpoint.inner.testSetFailClosePump(true);
    defer if (comptime transport.factory.productEngine() == .picoquic) b.endpoint.inner.testSetFailClosePump(false);
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'q');
    _ = try slowFillPeerQueue(&a, io, b.id, topic, payload, 128 * 1024, 4000);
    try std.testing.expect(a.outboundPeerWaiting(b.id) > a.outbound_slow_bytes);
    // A standalone Node has no pump thread: broadcast waits outbound_wait_ns
    // pumping itself, then drops the neighbour still over the limit.
    // Forget b's address: after the drop the broadcast must not re-dial b
    // (with b's pumps held that dial would wait for the handshake timeout).
    if (a.peer_addrs.fetchRemove(b.id)) |entry| {
        var addr = entry.value;
        addr.deinit(alloc);
    }
    const start = gossipdialNowNs(io);
    try a.broadcast(topic, "after-wait");
    const waited_ms = gossipdialElapsedMs(io, start);
    var dropped = false;
    for (a.inbox.items) |ev| switch (ev) {
        .peer_disconnected => |peer| if (peer.eql(b.id)) {
            dropped = true;
        },
        else => {},
    };
    std.debug.print("slow-reader: test10 waited_ms={d} dropped={} waiting={d}\n", .{ waited_ms, dropped, a.outboundPeerWaiting(b.id) });
    try std.testing.expect(waited_ms >= 100);
    try std.testing.expect(dropped);
    try std.testing.expectEqual(@as(usize, 0), a.outboundPeerWaiting(b.id));
}

/// A peer (`old`) that stopped reading with bytes waiting for it, and the same
/// peer connected a second time (`new`): the state after a neighbour restarted.
const SlowReplaced = struct {
    old: SlowRawLog,
    new: SlowRawLog,
    sent: usize,
    new_epoch: u64,

    fn init(alloc: std.mem.Allocator, io: std.Io, a: *Node, secret: key.SecretKey, topic: TopicId, payload: []const u8) !SlowReplaced {
        const peer = secret.public();
        var old = try slowRawLog(alloc, io, a, secret);
        errdefer old.deinit(alloc);
        try gossipdialAcceptRaw(a, io, 1);
        const old_epoch = a.epochOf(peer);
        old.stopReading(true);
        const sent = try slowFillPeerQueue(a, io, peer, topic, payload, 256 * 1024, 4000);
        var new = try slowRawLog(alloc, io, a, secret);
        errdefer new.deinit(alloc);
        const start = gossipdialNowNs(io);
        while (a.epochOf(peer) == old_epoch) {
            if (gossipdialNowNs(io) - start > 3 * std.time.ns_per_s) return error.AcceptTimeout;
            try a.pollTransport();
            std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
        }
        return .{ .old = old, .new = new, .sent = sent, .new_epoch = a.epochOf(peer) };
    }

    fn deinit(self: *SlowReplaced, alloc: std.mem.Allocator) void {
        self.new.deinit(alloc);
        self.old.deinit(alloc);
    }
};

fn slowReplacedNode(alloc: std.mem.Allocator, io: std.Io, secret: [32]u8) !Node {
    return Node.initOptions(alloc, io, key.SecretKey.fromBytes(secret), "/iroh-gossip/1", .{
        .protocol = .{ .max_message_size = 64 * 1024 },
        .outbound_slow_bytes = 64 * 1024 * 1024,
        .outbound_wait_ns = 0,
    });
}

test "slow-reader: bytes still waiting when the connection is replaced are kept, delivered in order and counted off" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try slowReplacedNode(alloc, io, .{0xE1} ** 32);
    defer a.deinit();
    const secret = key.SecretKey.fromBytes(.{0xE2} ** 32);
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'k');
    var r = try SlowReplaced.init(alloc, io, &a, secret, .{0xE3} ** 32, payload);
    defer r.deinit(alloc);
    // Many rounds with a peer that still takes nothing: the bytes stay.
    for (0..20) |_| {
        try a.pump();
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    const waiting = a.outboundPeerWaiting(secret.public());
    const finishing = a.finishing_streams.items.len;
    // The peer reads its old connection to the end.
    r.old.stopReading(false);
    const start = gossipdialNowNs(io);
    while (r.old.fins == 0 and gossipdialNowNs(io) - start < 15 * std.time.ns_per_s) {
        try a.pump();
        try r.old.readSome(alloc);
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    var parsed: SlowParsed = .{};
    defer parsed.deinit(alloc);
    try slowParseFrames(alloc, r.old.buf.items, &parsed);
    std.debug.print("slow-reader: test11 waiting={d} finishing={d} sent={d} got={d} fins={d} left={d}\n", .{
        waiting, finishing, r.sent, parsed.gossip_contents.items.len, r.old.fins, a.outbound_node_bytes,
    });
    try std.testing.expect(waiting > 0);
    try std.testing.expectEqual(@as(usize, 1), finishing);
    try std.testing.expect(parsed.complete);
    try std.testing.expect(parsed.header_seen);
    try std.testing.expectEqual(r.sent, parsed.gossip_contents.items.len);
    try std.testing.expect(r.old.fins >= 1);
    try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
    try std.testing.expectEqual(@as(usize, 0), a.outbound_peer_bytes.count());
    try std.testing.expectEqual(r.new_epoch, a.epochOf(secret.public()));
}

test "slow-reader: bytes stuck on a replaced connection do not cost the peer its new connection and are given up" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try slowReplacedNode(alloc, io, .{0xE4} ** 32);
    defer a.deinit();
    const secret = key.SecretKey.fromBytes(.{0xE5} ** 32);
    const peer = secret.public();
    const topic: TopicId = .{0xE6} ** 32;
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 's');
    var r = try SlowReplaced.init(alloc, io, &a, secret, topic, payload);
    defer r.deinit(alloc);
    const stuck = a.outboundPeerWaiting(peer);
    // Every limit on one connection is below what is stuck on the old one.
    a.max_outbound_peer_bytes = 200 * 1024;
    a.outbound_slow_bytes = 100 * 1024;
    a.outbound_stall_ns = 700 * std.time.ns_per_ms;
    const slow_before = blk: {
        const gop = try a.neighbors.getOrPut(alloc, topic);
        if (!gop.found_existing) gop.value_ptr.* = .empty;
        try gop.value_ptr.put(alloc, peer, {});
        break :blk a.topicNeighbourOverSlow(topic);
    };
    // The new connection takes a message at once and stays past the time limit.
    try a.sendWire(peer, .{ .topic = topic, .message = try gossipdialBigMessage(alloc, payload) }, true);
    const start = gossipdialNowNs(io);
    while (gossipdialNowNs(io) - start < 5 * std.time.ns_per_s) {
        try a.pump();
        try r.new.readSome(alloc);
        if (a.epochOf(peer) != r.new_epoch) break;
        if (a.outbound_node_bytes == 0 and r.new.buf.items.len > payload.len and gossipdialElapsedMs(io, start) > 1500) break;
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    var parsed: SlowParsed = .{};
    defer parsed.deinit(alloc);
    try slowParseFrames(alloc, r.new.buf.items, &parsed);
    std.debug.print("slow-reader: test12 stuck={d} slow={} got={d} left={d} same_connection={} ms={d}\n", .{
        stuck, slow_before, parsed.gossip_contents.items.len, a.outbound_node_bytes, a.epochOf(peer) == r.new_epoch, gossipdialElapsedMs(io, start),
    });
    try std.testing.expect(stuck > 200 * 1024);
    try std.testing.expect(!slow_before);
    try std.testing.expectEqual(r.new_epoch, a.epochOf(peer));
    try std.testing.expectEqual(@as(usize, 1), parsed.gossip_contents.items.len);
    // What the old connection never took is given up; the connection itself
    // is still there to be read.
    try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
    try std.testing.expectEqual(@as(usize, 0), a.finishing_streams.items.len);
    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);
}

test "slow-reader: a stream the peer stops gives its waiting bytes back and its connection stays" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try slowReplacedNode(alloc, io, .{0xE7} ** 32);
    defer a.deinit();
    const secret = key.SecretKey.fromBytes(.{0xE8} ** 32);
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 't');
    var r = try SlowReplaced.init(alloc, io, &a, secret, .{0xE9} ** 32, payload);
    defer r.deinit(alloc);
    const waiting = a.outboundPeerWaiting(secret.public());
    // The peer has the stream but does not want it.
    r.old.stopReading(false);
    const recv = try r.old.raw.conn.acceptUni();
    try recv.stop();
    const start = gossipdialNowNs(io);
    while (a.finishing_streams.items.len > 0 and gossipdialNowNs(io) - start < 10 * std.time.ns_per_s) {
        try a.pump();
        r.old.raw.endpoint.pollOnce() catch {};
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    std.debug.print("slow-reader: test13 waiting={d} left={d} finishing={d} kept={d} ms={d}\n", .{
        waiting, a.outbound_node_bytes, a.finishing_streams.items.len, a.draining_connections.items.len, gossipdialElapsedMs(io, start),
    });
    try std.testing.expect(waiting > 0);
    try std.testing.expectEqual(@as(usize, 0), a.finishing_streams.items.len);
    try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
    try std.testing.expectEqual(@as(usize, 0), a.outbound_peer_bytes.count());
    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);
    try std.testing.expectEqual(r.new_epoch, a.epochOf(secret.public()));
}

test "slow-reader: the smallest allowed limits take the first message of a stream at the maximum size" {
    const alloc = std.testing.allocator;
    const alpn: [:0]const u8 = "/iroh-gossip/1";
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'm');
    // The largest legal frame is one byte below `max_message_size`.
    const msg = try gossipdialBigMessage(alloc, payload);
    const body = try msg.encode(alloc);
    const max_message_size = body.len + 1;
    alloc.free(body);
    const need = (4 + 32) + (4 + max_message_size);
    const options: Options = .{
        .protocol = .{ .max_message_size = max_message_size },
        .max_outbound_peer_bytes = need,
        .max_outbound_node_bytes = need,
    };
    const secret = key.SecretKey.fromBytes(.{0xEA} ** 32);
    {
        errdefer msg.deinit(alloc);
        var small_peer = options;
        small_peer.max_outbound_peer_bytes = need - 1;
        var small_node = options;
        small_node.max_outbound_node_bytes = need - 1;
        for ([_]Options{ small_peer, small_node }) |small| {
            if (Node.initOptions(alloc, io, secret, alpn, small)) |started| {
                // End it: its threads would keep `threaded.deinit()` waiting.
                var node = started;
                node.deinit();
                return error.TestLimitBelowOneMessageAccepted;
            } else |err| try std.testing.expectEqual(error.InvalidConfiguration, err);
        }
    }
    var a = try Node.initOptions(alloc, io, secret, alpn, options);
    defer a.deinit();
    const raw_secret = key.SecretKey.fromBytes(.{0xEB} ** 32);
    var raw = try slowRawLog(alloc, io, &a, raw_secret);
    defer raw.deinit(alloc);
    try gossipdialAcceptRaw(&a, io, 1);
    try a.sendWire(raw_secret.public(), .{ .topic = .{0xEC} ** 32, .message = msg }, true);
}

test "slow-reader: over the limit of the node, bytes stuck on a replaced connection go before the new connection" {
    const alloc = std.testing.allocator;
    var threaded: std.Io.Threaded = .init(alloc, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var a = try slowReplacedNode(alloc, io, .{0xED} ** 32);
    defer a.deinit();
    const secret = key.SecretKey.fromBytes(.{0xEE} ** 32);
    const peer = secret.public();
    const topic: TopicId = .{0xEF} ** 32;
    const payload = try alloc.alloc(u8, slow_big_payload_len);
    defer alloc.free(payload);
    @memset(payload, 'n');
    var r = try SlowReplaced.init(alloc, io, &a, secret, topic, payload);
    defer r.deinit(alloc);
    const stuck = a.outbound_node_bytes;
    a.max_outbound_node_bytes = stuck + 1024;
    // Another peer's message does not fit any more.
    try a.ensureOutboundRoom(key.SecretKey.fromBytes(.{0xF0} ** 32).public(), 32 * 1024);
    std.debug.print("slow-reader: test15 stuck={d} left={d} same_connection={} kept={d} inbox={d}\n", .{
        stuck, a.outbound_node_bytes, a.epochOf(peer) == r.new_epoch, a.draining_connections.items.len, a.inbox.items.len,
    });
    try std.testing.expect(stuck > 200 * 1024);
    try std.testing.expectEqual(@as(usize, 0), a.outbound_node_bytes);
    try std.testing.expectEqual(r.new_epoch, a.epochOf(peer));
    try std.testing.expectEqual(@as(usize, 1), a.draining_connections.items.len);
    // The new connection still delivers.
    try a.sendWire(peer, .{ .topic = topic, .message = try gossipdialBigMessage(alloc, payload) }, true);
    const start = gossipdialNowNs(io);
    while (r.new.buf.items.len <= payload.len and gossipdialNowNs(io) - start < 5 * std.time.ns_per_s) {
        try a.pump();
        try r.new.readSome(alloc);
        std.Io.sleep(io, std.Io.Duration.fromMilliseconds(1), .awake) catch {};
    }
    try std.testing.expect(r.new.buf.items.len > payload.len);
}
