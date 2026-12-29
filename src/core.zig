// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! The memberlist state machine: SWIM membership, failure detection and dissemination, with
//! Lifeguard, as a Sans-I/O core.
//!
//! The core never touches sockets, clocks or threads. A driver feeds it inputs and drains its
//! outputs:
//!
//!     inputs:  receive_packet, stream_accept/stream_receive/stream_closed, tick(now)
//!     outputs: poll_packet, poll_stream_command, poll_event, next_deadline
//!
//! Every input takes `now` (monotonic nanoseconds) and randomness comes from a seeded CSPRNG,
//! so a run is fully determined by its inputs: the simulator replays clusters exactly.
//!
//! Slices returned by `poll_*` stay valid until the next call into the core, except stream
//! `send` bytes, which stay valid until the driver reports that stream closed.
//!
//! All memory is allocated in `init`. When a bounded resource is exhausted (member table,
//! packet queue, event queue, stream slots), the work is refused and counted in `counters`.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;
const log = std.log.scoped(.memberlist);

const constants = @import("constants.zig");
const messages = @import("messages.zig");
const msgpack = @import("msgpack.zig");
const packet = @import("packet.zig");
const security = @import("security.zig");
const stream_codec = @import("stream.zig");
const timing = @import("timing.zig");
const members_module = @import("members.zig");
const broadcast_queue = @import("broadcast_queue.zig");
const fifo = @import("fifo.zig");
const Address = @import("address.zig").Address;

const MessageType = constants.MessageType;
const NodeState = constants.NodeState;
const Members = members_module.Members;
const Record = members_module.Record;
pub const Member = members_module.Member;
const BroadcastQueue = broadcast_queue.BroadcastQueue;
const Notify = broadcast_queue.Notify;

const ns_per_ms = std.time.ns_per_ms;
/// User pings that can be in flight at once.
pub const pings_max = 16;
pub const ack_payload_size_max = constants.meta_size_max;

/// Formats bytes from the network for logs: printable ASCII as is, anything else as \xNN,
/// so peers cannot inject control characters or terminal escapes into the operator's logs.
pub const Printable = struct {
    bytes: []const u8,

    pub fn format(value: Printable, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        for (value.bytes) |byte| {
            if (byte >= 0x20 and byte < 0x7f and byte != '\\') {
                try writer.writeByte(byte);
            } else {
                try writer.print("\\x{x:0>2}", .{byte});
            }
        }
    }
};

pub fn printable(bytes: []const u8) Printable {
    return .{ .bytes = bytes };
}

test printable {
    var buffer: [64]u8 = undefined;
    const text = try std.fmt.bufPrint(&buffer, "{f}", .{printable("ok\x1b[31m\n\\")});
    try std.testing.expectEqualStrings("ok\\x1b[31m\\x0a\\x5c", text);
}

/// A synchronous admission check for members announced alive (Go's `AliveDelegate`).
pub const AliveFilter = struct {
    context: *anyopaque,
    allow: *const fn (context: *anyopaque, node: *const Member) bool,
};

pub const Options = struct {
    /// This node's unique name in the cluster.
    name: []const u8,
    /// The address peers use to reach this node, for both UDP and TCP.
    advertise: Address,
    /// Seeds all randomness: probe order, gossip targets, staggering and encryption nonces.
    /// Must come from a cryptographically secure source in production.
    seed: [32]u8,

    // Capacity, all allocated in `init`.
    members_max: u32 = 1024,
    broadcasts_max: u32 = 1024,
    packets_max: u32 = 256,
    events_max: u32 = 256,
    /// Bytes for event payloads (user messages, remote state). 0 derives it.
    event_payload_size: u32 = 0,
    streams_max: u32 = 8,
    /// Stream slots kept for connections peers open to us; the rest are for ours. Keeping
    /// them apart stops a burst of joins from taking the slots our own probes and push/pulls
    /// need, and lets a runtime stop accepting while every inbound slot is busy. 0 means half.
    streams_inbound_max: u32 = 0,
    /// Largest stream message, which bounds push/pull. 0 derives it from `members_max`.
    stream_buffer_size: u32 = 0,
    /// Concurrent indirect probes relayed for other nodes.
    forwards_max: u32 = 64,
    user_state_size_max: u32 = 64 * 1024,

    // Protocol tuning. Defaults are Go's DefaultLANConfig.
    protocol_version: u8 = constants.protocol_version_default,
    delegate_protocol_version: u8 = 0,
    delegate_protocol_min: u8 = 0,
    delegate_protocol_max: u8 = 0,
    probe_interval_ms: u32 = 1000,
    probe_timeout_ms: u32 = 500,
    indirect_checks: u32 = 3,
    retransmit_mult: u32 = 4,
    suspicion_mult: u32 = 4,
    suspicion_max_timeout_mult: u32 = 6,
    push_pull_interval_ms: u32 = 30_000,
    gossip_interval_ms: u32 = 200,
    gossip_nodes: u32 = 3,
    gossip_to_the_dead_ms: u32 = 30_000,
    awareness_max_multiplier: u32 = 8,
    dead_node_reclaim_ms: u32 = 0,
    tcp_timeout_ms: u32 = 10_000,
    disable_tcp_pings: bool = false,
    /// Go's `UDPBufferSize`: the most bytes put in one gossip packet.
    packet_budget: u32 = constants.packet_budget_default,
    enable_compression: bool = true,
    label: []const u8 = "",
    skip_inbound_label_check: bool = false,
    secret_key: ?[]const u8 = null,
    gossip_verify_incoming: bool = true,
    gossip_verify_outgoing: bool = true,
    /// Initial node metadata (Go's `Delegate.NodeMeta`).
    meta: []const u8 = "",
    /// Emit `ping_completed` for every successful probe (Go's `PingDelegate`).
    ping_events: bool = false,
    alive_filter: ?AliveFilter = null,

    /// Go's DefaultWANConfig adjustments.
    pub fn wan(options: Options) Options {
        var result = options;
        result.tcp_timeout_ms = 30_000;
        result.suspicion_mult = 6;
        result.push_pull_interval_ms = 60_000;
        result.probe_timeout_ms = 3_000;
        result.probe_interval_ms = 5_000;
        result.gossip_nodes = 4;
        result.gossip_interval_ms = 500;
        result.gossip_to_the_dead_ms = 60_000;
        return result;
    }

    /// Go's DefaultLocalConfig adjustments.
    pub fn local(options: Options) Options {
        var result = options;
        result.tcp_timeout_ms = 1_000;
        result.indirect_checks = 1;
        result.retransmit_mult = 2;
        result.suspicion_mult = 3;
        result.push_pull_interval_ms = 15_000;
        result.probe_timeout_ms = 200;
        result.probe_interval_ms = 1_000;
        result.gossip_interval_ms = 100;
        result.gossip_to_the_dead_ms = 15_000;
        return result;
    }
};

pub const InitError = Allocator.Error || security.KeyError || error{
    NameInvalid,
    LabelTooLong,
    MetaTooLarge,
    ProtocolVersionInvalid,
    OptionsInvalid,
};

/// Identifies a stream to the driver. Stale ids (for a slot since reused) are ignored.
pub const StreamId = u64;

pub const StreamCommand = union(enum) {
    /// Open a TCP connection. Queue the sends that follow until it is established.
    connect: struct { stream: StreamId, address: Address },
    /// Write all of `bytes`, in order. The bytes stay valid until `stream_closed`.
    send: struct { stream: StreamId, bytes: []const u8 },
    /// Close after the queued sends are written. The driver then calls `stream_closed`.
    close: struct { stream: StreamId },
};

pub const OutPacket = struct {
    address: Address,
    bytes: []const u8,
};

pub const Event = union(enum) {
    member_joined: *const Member,
    member_left: *const Member,
    member_updated: *const Member,
    member_conflict: struct { existing: *const Member, other: Address },
    user_message: []const u8,
    remote_state: struct { state: []const u8, join: bool },
    ping_completed: struct { seq_no: u32, node: *const Member, rtt_ns: u64, payload: []const u8 },
    ping_failed: struct { seq_no: u32 },
    join_completed: struct { contacted: u32, attempted: u32 },
    leave_completed,
    update_completed,
    reliable_send_failed: struct { address: Address },
};

/// Operating conditions worth monitoring: refusals, drops and malformed input.
pub const Counters = struct {
    packets_received: u64 = 0,
    packets_rejected: u64 = 0,
    packets_sent: u64 = 0,
    packets_dropped: u64 = 0,
    messages_invalid: u64 = 0,
    members_refused: u64 = 0,
    events_dropped: u64 = 0,
    streams_refused: u64 = 0,
    stream_errors: u64 = 0,
    forwards_dropped: u64 = 0,
    tcp_fallback_acks: u64 = 0,
    suspicions_started: u64 = 0,
    refutations: u64 = 0,
};

const EventKind = enum(u8) {
    member_joined,
    member_left,
    member_updated,
    member_conflict,
    user_message,
    remote_state,
    ping_completed,
    ping_failed,
    join_completed,
    leave_completed,
    update_completed,
    reliable_send_failed,
};

const EventRecord = struct {
    kind: EventKind,
    node: Member = .{},
    address: Address = .{},
    payload_offset: u32 = 0,
    payload_size: u32 = 0,
    value: u64 = 0,
    count_a: u32 = 0,
    count_b: u32 = 0,
    flag: bool = false,
};

const PacketRecord = struct {
    address: Address,
    size: u32,
};

const Probe = struct {
    active: bool = false,
    phase: enum { direct, indirect } = .direct,
    seq_no: u32 = 0,
    /// A copy of the target as it was when the probe started (Go probes a copy too).
    target: Member = .{},
    sent_ns: u64 = 0,
    direct_deadline_ns: u64 = 0,
    deadline_ns: u64 = 0,
    expected_nacks: u32 = 0,
    nacks: u32 = 0,
    tcp_stream: ?StreamId = null,
    tcp_acked: bool = false,
};

const UserPing = struct {
    active: bool = false,
    seq_no: u32 = 0,
    sent_ns: u64 = 0,
    deadline_ns: u64 = 0,
    node: Member = .{},
};

/// An indirect probe this node relays for another node.
const Forward = struct {
    active: bool = false,
    local_seq_no: u32 = 0,
    requester: Address = .{},
    requester_seq_no: u32 = 0,
    nack: bool = false,
    deadline_ns: u64 = 0,
};

const StreamKind = enum { unknown, push_pull, ping, user_message };

const Stream = struct {
    state: enum { free, open, closing } = .free,
    generation: u32 = 0,
    direction: enum { inbound, outbound } = .inbound,
    kind: StreamKind = .unknown,
    peer: Address = .{},
    deadline_ns: u64 = 0,
    /// Outbound push/pull: a join attempt (counted in `join`).
    join: bool = false,
    succeeded: bool = false,
    ping_seq_no: u32 = 0,
    /// Inbound: bytes of label header consumed, once parsed.
    label_consumed: ?u32 = null,
    /// The message has been handled; later bytes are ignored.
    handled: bool = false,
    recv: []u8 = &.{},
    recv_size: u32 = 0,
    send: []u8 = &.{},
};

const Scratch = struct {
    message_a: [constants.packet_size_max]u8,
    message_b: [constants.packet_size_max]u8,
    compound: [constants.packet_size_max]u8,
};

pub const Memberlist = struct {
    gpa: Allocator,
    options: Options,
    name_buffer: [constants.name_size_max]u8,
    label_buffer: [constants.label_size_max]u8,
    keyring: ?security.Keyring,
    vsn: messages.Vsn,
    csprng: std.Random.DefaultCsprng,

    members: Members,
    local_slot: u32 = 0,
    incarnation: u32 = 0,
    seq_no: u32 = 0,
    awareness: timing.Awareness,
    broadcasts: BroadcastQueue,
    user_broadcasts: BroadcastQueue,

    probe: Probe = .{},
    probe_index: u32 = 0,
    probe_tick_pending: bool = false,
    pings: [pings_max]UserPing = @splat(.{}),
    forwards: []Forward,
    streams: []Stream,
    stream_buffers: []u8,
    stream_commands: fifo.Fifo(StreamCommand),
    stream_codec: stream_codec.Codec,

    packets: fifo.Fifo(PacketRecord),
    packet_storage: []u8,
    packet_slot_size: u32,
    inbound: *packet.InboundCodec,
    outbound: *packet.OutboundCodec,
    decoded: packet.Decoded = .{},
    scratch: *Scratch,
    parts: [constants.compound_messages_max][]const u8 = undefined,

    events: fifo.Fifo(EventRecord),
    event_payloads: fifo.ByteRing,
    /// Member slots with membership news for the application, each at most once.
    notify_queue: fifo.Fifo(u32),
    /// The member a membership event points at, until the next call into the core.
    notify_view: Member = .{},

    local_state: []u8,
    local_state_size: u32 = 0,
    ack_payload: [ack_payload_size_max]u8 = undefined,
    ack_payload_size: u32 = 0,

    started: bool = false,
    left: bool = false,
    leave_pending: bool = false,
    update_pending: bool = false,
    join_state: struct { active: bool = false, pending: u32 = 0, contacted: u32 = 0, attempted: u32 = 0 } = .{},
    next_probe_ns: u64 = 0,
    next_gossip_ns: u64 = 0,
    next_push_pull_ns: u64 = 0,
    /// A lower bound on the earliest suspicion deadline: may be stale-early, never late.
    suspicion_deadline_ns: u64 = std.math.maxInt(u64),

    counters: Counters = .{},

    pub fn init(self: *Memberlist, gpa: Allocator, options: Options) InitError!void {
        try validate(options);
        const stream_buffer_size = if (options.stream_buffer_size != 0)
            options.stream_buffer_size
        else
            derived_stream_buffer_size(options);
        const event_payload_size = if (options.event_payload_size != 0)
            options.event_payload_size
        else
            @max(stream_buffer_size, constants.packet_size_max) + options.user_state_size_max;

        self.* = .{
            .gpa = gpa,
            .options = options,
            .name_buffer = undefined,
            .label_buffer = undefined,
            .keyring = null,
            .vsn = messages.Vsn.init(.{
                constants.protocol_version_min,
                constants.protocol_version_max,
                options.protocol_version,
                options.delegate_protocol_min,
                options.delegate_protocol_max,
                options.delegate_protocol_version,
            }),
            .csprng = std.Random.DefaultCsprng.init(options.seed),
            .members = undefined,
            .awareness = timing.Awareness.init(options.awareness_max_multiplier),
            .broadcasts = undefined,
            .user_broadcasts = undefined,
            .forwards = &.{},
            .streams = &.{},
            .stream_buffers = &.{},
            .stream_commands = undefined,
            .stream_codec = undefined,
            .packets = undefined,
            .packet_storage = &.{},
            .packet_slot_size = options.packet_budget + 64 + constants.label_size_max +
                constants.encryption_overhead_padded + constants.crc_header_size,
            .inbound = undefined,
            .outbound = undefined,
            .scratch = undefined,
            .events = undefined,
            .event_payloads = undefined,
            .notify_queue = undefined,
            .local_state = &.{},
        };
        self.options.streams_inbound_max = streams_inbound(options);
        @memcpy(self.name_buffer[0..options.name.len], options.name);
        self.options.name = self.name_buffer[0..options.name.len];
        @memcpy(self.label_buffer[0..options.label.len], options.label);
        self.options.label = self.label_buffer[0..options.label.len];
        self.options.secret_key = null;
        self.options.meta = "";
        if (options.secret_key) |key| self.keyring = try security.Keyring.init(key);
        try self.allocate(gpa, options, stream_buffer_size, event_payload_size);

        // The local node is added at start; reserve its metadata now.
        const local = self.members.add(self.options.name, self.random()).?;
        self.local_slot = local;
        const member = self.members.at(local);
        member.view.address = options.advertise;
        member.view.set_meta(options.meta);
        member.view.vsn = self.vsn;
    }

    /// Allocates every buffer the node will ever use.
    fn allocate(
        self: *Memberlist,
        gpa: Allocator,
        options: Options,
        stream_buffer_size: u32,
        event_payload_size: u32,
    ) Allocator.Error!void {
        try self.members.init(gpa, options.members_max);
        errdefer self.members.deinit(gpa);
        try self.broadcasts.init(gpa, .{
            .capacity = options.broadcasts_max,
            .message_size_max = options.packet_budget,
            .retransmit_mult = options.retransmit_mult,
        });
        errdefer self.broadcasts.deinit(gpa);
        try self.user_broadcasts.init(gpa, .{
            .capacity = options.broadcasts_max,
            .message_size_max = options.packet_budget,
            .retransmit_mult = options.retransmit_mult,
        });
        errdefer self.user_broadcasts.deinit(gpa);

        self.forwards = try gpa.alloc(Forward, options.forwards_max);
        errdefer gpa.free(self.forwards);
        @memset(self.forwards, .{});
        self.streams = try gpa.alloc(Stream, options.streams_max);
        errdefer gpa.free(self.streams);
        self.stream_buffers = try gpa.alloc(u8, 2 * @as(usize, stream_buffer_size) * options.streams_max);
        errdefer gpa.free(self.stream_buffers);
        for (self.streams, 0..) |*stream, index| {
            const base = 2 * @as(usize, stream_buffer_size) * index;
            stream.* = .{
                .recv = self.stream_buffers[base..][0..stream_buffer_size],
                .send = self.stream_buffers[base + stream_buffer_size ..][0..stream_buffer_size],
            };
        }
        self.stream_commands = try fifo.Fifo(StreamCommand).init(gpa, 3 * options.streams_max);
        errdefer self.stream_commands.deinit(gpa);
        try self.stream_codec.init(gpa, stream_buffer_size);
        errdefer self.stream_codec.deinit(gpa);

        self.packets = try fifo.Fifo(PacketRecord).init(gpa, options.packets_max);
        errdefer self.packets.deinit(gpa);
        self.packet_storage = try gpa.alloc(u8, @as(usize, self.packet_slot_size) * options.packets_max);
        errdefer gpa.free(self.packet_storage);
        self.inbound = try gpa.create(packet.InboundCodec);
        errdefer gpa.destroy(self.inbound);
        self.outbound = try gpa.create(packet.OutboundCodec);
        errdefer gpa.destroy(self.outbound);
        self.scratch = try gpa.create(Scratch);
        errdefer gpa.destroy(self.scratch);

        self.events = try fifo.Fifo(EventRecord).init(gpa, options.events_max);
        errdefer self.events.deinit(gpa);
        self.event_payloads = try fifo.ByteRing.init(gpa, event_payload_size);
        errdefer self.event_payloads.deinit(gpa);
        self.notify_queue = try fifo.Fifo(u32).init(gpa, options.members_max);
        errdefer self.notify_queue.deinit(gpa);
        self.local_state = try gpa.alloc(u8, options.user_state_size_max);
    }

    pub fn deinit(self: *Memberlist) void {
        const gpa = self.gpa;
        self.members.deinit(gpa);
        self.broadcasts.deinit(gpa);
        self.user_broadcasts.deinit(gpa);
        gpa.free(self.forwards);
        gpa.free(self.streams);
        gpa.free(self.stream_buffers);
        self.stream_commands.deinit(gpa);
        self.stream_codec.deinit(gpa);
        self.packets.deinit(gpa);
        gpa.free(self.packet_storage);
        gpa.destroy(self.inbound);
        gpa.destroy(self.outbound);
        gpa.destroy(self.scratch);
        self.events.deinit(gpa);
        self.event_payloads.deinit(gpa);
        self.notify_queue.deinit(gpa);
        gpa.free(self.local_state);
        self.* = undefined;
    }

    fn validate(options: Options) InitError!void {
        if (options.name.len == 0 or options.name.len > constants.name_size_max) {
            return error.NameInvalid;
        }
        if (options.label.len > constants.label_size_max) return error.LabelTooLong;
        if (options.meta.len > constants.meta_size_max) return error.MetaTooLarge;
        if (options.protocol_version < constants.protocol_version_min or
            options.protocol_version > constants.protocol_version_max)
        {
            return error.ProtocolVersionInvalid;
        }
        if (options.members_max < 1 or options.streams_max < 1 or options.forwards_max < 1 or
            options.events_max < 1 or options.packets_max < 1 or options.broadcasts_max < 1)
        {
            return error.OptionsInvalid;
        }
        if (options.streams_max < 2 or streams_inbound(options) >= options.streams_max) {
            return error.OptionsInvalid;
        }
        // Completions always fit, with room left for user messages and remote state.
        if (options.events_max < events_reserved(options) + 1) return error.OptionsInvalid;
        if (options.suspicion_mult < 2 or
            options.suspicion_mult > constants.suspicion_confirmations_max)
        {
            return error.OptionsInvalid;
        }
        if (options.awareness_max_multiplier < 1) return error.OptionsInvalid;
        if (options.probe_interval_ms == 0 or options.gossip_interval_ms == 0) {
            return error.OptionsInvalid;
        }
        // An alive message with the largest name and metadata must fit in one gossip packet.
        if (options.packet_budget < constants.alive_size_max + 64 or
            options.packet_budget > constants.packet_size_max - 512)
        {
            return error.OptionsInvalid;
        }
        if (options.secret_key) |key| _ = try security.Key.init(key);
    }

    fn streams_inbound(options: Options) u32 {
        return if (options.streams_inbound_max != 0)
            options.streams_inbound_max
        else
            @max(1, options.streams_max / 2);
    }

    /// Event queue entries kept for completions, whose number is bounded by the requests that
    /// can be in flight: user pings, a join, a leave, an update, and a reliable send per stream.
    fn events_reserved(options: Options) u32 {
        return pings_max + 3 + options.streams_max;
    }

    fn derived_stream_buffer_size(options: Options) u32 {
        // Header, one maximal node state per member, the user state, and slack for the
        // compression and encryption envelopes.
        const node_state_size_max = constants.alive_size_max + 32;
        const size = 64 + @as(u64, options.members_max) * node_state_size_max +
            options.user_state_size_max + 1024;
        return @intCast(@min(size, std.math.maxInt(u32) / 4));
    }

    fn random(self: *Memberlist) std.Random {
        return self.csprng.random();
    }

    fn name(self: *const Memberlist) []const u8 {
        return self.options.name;
    }

    fn ns(milliseconds: u32) u64 {
        return @as(u64, milliseconds) * ns_per_ms;
    }

    fn next_seq_no(self: *Memberlist) u32 {
        // Wraps, as Go's atomic.AddUint32 does.
        self.seq_no +%= 1;
        return self.seq_no;
    }

    fn next_incarnation(self: *Memberlist) u32 {
        self.incarnation +%= 1;
        return self.incarnation;
    }

    fn encryption_version(self: *const Memberlist) u8 {
        return if (self.options.protocol_version == 1)
            constants.encryption_version_padded
        else
            constants.encryption_version_unpadded;
    }

    fn encrypting_outgoing(self: *const Memberlist) bool {
        return self.keyring != null and self.options.gossip_verify_outgoing;
    }

    fn encryption_overhead(self: *const Memberlist) u32 {
        if (self.keyring == null) return 0;
        return if (self.encryption_version() == constants.encryption_version_padded)
            constants.encryption_overhead_padded
        else
            constants.encryption_overhead_unpadded;
    }

    fn local_member(self: *Memberlist) *Record {
        return self.members.at(self.local_slot);
    }

    // ---------------------------------------------------------------------------------------
    // Public API.

    /// Announces this node alive and starts the protocol timers (Go's `Create`).
    pub fn start(self: *Memberlist, now: u64) void {
        assert(!self.started);
        self.started = true;
        const member = self.local_member();
        const alive: AliveInput = .{
            .incarnation = self.next_incarnation(),
            .name = self.name(),
            .address = self.options.advertise,
            .meta = member.view.meta(),
            .vsn = self.vsn,
        };
        // The local record exists (reserved in init) but is not yet alive: copy its metadata
        // out first, since processing rewrites it.
        var meta_copy: [constants.meta_size_max]u8 = undefined;
        @memcpy(meta_copy[0..alive.meta.len], alive.meta);
        var input = alive;
        input.meta = meta_copy[0..alive.meta.len];
        self.process_alive(input, .{ .bootstrap = true, .notify = .none }, now);

        const random_ = self.random();
        self.next_probe_ns = now + random_.uintLessThan(u64, ns(self.options.probe_interval_ms));
        self.next_gossip_ns = now + random_.uintLessThan(u64, ns(self.options.gossip_interval_ms));
        self.next_push_pull_ns = if (self.options.push_pull_interval_ms == 0)
            std.math.maxInt(u64)
        else
            now + random_.uintLessThan(u64, ns(self.options.push_pull_interval_ms));
        self.flush_notifications();
    }

    /// Starts a push/pull join with each address. Completion is reported by `join_completed`.
    pub fn join(self: *Memberlist, addresses: []const Address, now: u64) error{JoinInProgress}!void {
        assert(self.started);
        if (self.join_state.active) return error.JoinInProgress;
        self.join_state = .{ .active = true, .attempted = @intCast(addresses.len) };
        for (addresses) |address| {
            if (self.push_pull_start(address, true, now)) {
                self.join_state.pending += 1;
            } else {
                self.counters.streams_refused += 1;
            }
        }
        self.join_maybe_complete();
    }

    /// Broadcasts that this node is leaving. `leave_completed` follows once the news has been
    /// fully disseminated (or immediately when there is nobody to tell).
    pub fn leave(self: *Memberlist, now: u64) void {
        assert(self.started);
        if (self.left) return;
        self.left = true;
        const member = self.local_member();
        self.process_dead(.{
            .incarnation = member.view.incarnation,
            .node = self.name(),
            .from = self.name(),
        }, now);
        if (self.any_alive_peer()) {
            self.leave_pending = true;
        } else {
            self.emit_simple(.leave_completed, 0, 0, 0);
        }
        self.flush_notifications();
    }

    /// Updates this node's metadata and gossips it (Go's `UpdateNode`). `update_completed`
    /// follows once disseminated.
    pub fn update_meta(self: *Memberlist, meta: []const u8, now: u64) error{MetaTooLarge}!void {
        assert(self.started);
        if (meta.len > constants.meta_size_max) return error.MetaTooLarge;
        var meta_copy: [constants.meta_size_max]u8 = undefined;
        @memcpy(meta_copy[0..meta.len], meta);
        const member = self.local_member();
        self.process_alive(.{
            .incarnation = self.next_incarnation(),
            .name = self.name(),
            .address = member.view.address,
            .meta = meta_copy[0..meta.len],
            .vsn = self.vsn,
        }, .{ .bootstrap = true, .notify = .update }, now);
        if (self.any_alive_peer()) {
            self.update_pending = true;
        } else {
            self.emit_simple(.update_completed, 0, 0, 0);
        }
        self.flush_notifications();
    }

    /// Sets the opaque state exchanged during push/pull (Go's `Delegate.LocalState`).
    pub fn set_local_state(self: *Memberlist, state: []const u8) error{TooLarge}!void {
        if (state.len > self.local_state.len) return error.TooLarge;
        @memcpy(self.local_state[0..state.len], state);
        self.local_state_size = @intCast(state.len);
    }

    /// Sets the payload attached to acks (Go's `PingDelegate.AckPayload`).
    pub fn set_ack_payload(self: *Memberlist, payload: []const u8) error{TooLarge}!void {
        if (payload.len > ack_payload_size_max) return error.TooLarge;
        @memcpy(self.ack_payload[0..payload.len], payload);
        self.ack_payload_size = @intCast(payload.len);
    }

    /// Queues a user broadcast for gossip dissemination (Go's `Delegate.GetBroadcasts`).
    pub fn queue_user_broadcast(self: *Memberlist, data: []const u8) error{TooLarge}!void {
        const size_max = self.broadcast_payload_max();
        if (data.len == 0 or data.len + constants.user_message_overhead > size_max) return error.TooLarge;
        const message = self.scratch.message_a[0 .. data.len + 1];
        message[0] = @intFromEnum(MessageType.user);
        @memcpy(message[1..], data);
        self.user_broadcasts.push("", message, .none);
    }

    /// Sends a user message in one packet, without retransmission (Go's `SendBestEffort`).
    pub fn send_best_effort(
        self: *Memberlist,
        address: Address,
        data: []const u8,
    ) error{TooLarge}!void {
        if (data.len + constants.user_message_overhead > self.options.packet_budget) {
            return error.TooLarge;
        }
        const message = self.scratch.message_a[0 .. data.len + 1];
        message[0] = @intFromEnum(MessageType.user);
        @memcpy(message[1..], data);
        self.raw_send(address, message, false);
    }

    /// Sends a user message over a stream (Go's `SendReliable`). Failure to connect or write
    /// is reported by `reliable_send_failed`.
    pub fn send_reliable(
        self: *Memberlist,
        address: Address,
        data: []const u8,
        now: u64,
    ) error{ TooLarge, NoStreamAvailable }!void {
        const index = self.stream_allocate(.outbound, .user_message, address, now) orelse {
            self.counters.streams_refused += 1;
            return error.NoStreamAvailable;
        };
        var encoder = msgpack.Encoder.init(self.stream_codec.message_out);
        const header: messages.UserMessageHeader = .{ .user_message_size = @intCast(data.len) };
        encoder.write_byte(@intFromEnum(MessageType.user)) catch return self.stream_abandon(index);
        header.encode(&encoder) catch return self.stream_abandon(index);
        encoder.write_raw(data) catch return self.stream_abandon(index);
        if (!self.stream_send_message(index, encoder.size)) return self.stream_abandon(index);
        self.stream_command(.{ .close = .{ .stream = self.stream_id(index) } });
    }

    /// Pings a node directly (Go's `Ping`). Reports `ping_completed` or `ping_failed`.
    pub fn ping(
        self: *Memberlist,
        node_name: []const u8,
        address: Address,
        now: u64,
    ) error{ TooManyPings, NameInvalid }!u32 {
        if (node_name.len > constants.name_size_max) return error.NameInvalid;
        const slot = for (&self.pings) |*slot| {
            if (!slot.active) break slot;
        } else return error.TooManyPings;
        const seq_no = self.next_seq_no();
        slot.* = .{
            .active = true,
            .seq_no = seq_no,
            .sent_ns = now,
            .deadline_ns = now + ns(self.options.probe_timeout_ms),
        };
        slot.node.set_name(node_name);
        slot.node.address = address;
        const message = self.encode_ping(&self.scratch.message_a, seq_no, node_name);
        self.send_message(address, message, false);
        return seq_no;
    }

    pub fn find_member(self: *Memberlist, node_name: []const u8) ?*const Member {
        const slot = self.members.get(node_name) orelse return null;
        return &self.members.at(slot).view;
    }

    pub fn local_node(self: *Memberlist) *const Member {
        return &self.local_member().view;
    }

    /// Members known to be alive or suspect (Go's `NumMembers`), including this node.
    pub fn alive_count(self: *Memberlist) u32 {
        var count: u32 = 0;
        for (self.members.order[0..self.members.order_count]) |slot| {
            if (!self.members.at(slot).view.state.dead_or_left()) count += 1;
        }
        return count;
    }

    /// Every known member, dead and left ones included until they are reaped.
    pub fn members_iterator(self: *Memberlist) MemberIterator {
        return .{ .members = &self.members };
    }

    pub const MemberIterator = struct {
        members: *Members,
        index: u32 = 0,

        pub fn next(iterator: *MemberIterator) ?*const Member {
            if (iterator.index >= iterator.members.order_count) return null;
            defer iterator.index += 1;
            return &iterator.members.at(iterator.members.order[iterator.index]).view;
        }
    };

    pub fn health_score(self: *const Memberlist) u32 {
        return self.awareness.score;
    }

    /// Asserts the invariants that tie the core's state together. Linear in the member and
    /// broadcast counts: for tests and the simulator, which calls it after every step.
    pub fn check_invariants(self: *Memberlist) void {
        self.members.check_invariants();
        self.broadcasts.check_invariants();
        self.user_broadcasts.check_invariants();
        assert(self.awareness.score < self.awareness.max);

        // We always know ourselves, at our own incarnation, alive unless we left.
        const local = self.local_member();
        assert(self.members.get(self.name()).? == self.local_slot);
        if (self.started) {
            assert(local.view.incarnation == self.incarnation);
            assert(local.view.state == if (self.left) NodeState.left else NodeState.alive);
            assert(!local.suspicion.active);
        }

        // The cached suspicion deadline is a lower bound: it may fire early, never late.
        for (self.members.order[0..self.members.order_count]) |slot| {
            const suspicion = &self.members.at(slot).suspicion;
            if (suspicion.active) assert(self.suspicion_deadline_ns <= suspicion.deadline_ns);
        }

        // Every pending join attempt is an open (or closing) join stream, and vice versa.
        var join_streams: u32 = 0;
        for (self.streams) |*stream| {
            if (stream.state != .free and stream.join) join_streams += 1;
        }
        assert(join_streams == self.join_state.pending);
        assert(self.join_state.active or self.join_state.pending == 0);

        if (self.probe.active) {
            assert(self.probe.direct_deadline_ns <= self.probe.deadline_ns);
            assert(self.probe.phase == .direct or self.probe.expected_nacks <= self.options.indirect_checks);
            assert(self.probe.nacks <= self.probe.expected_nacks);
        }
        assert(self.stream_commands.count <= self.stream_commands.items.len);

        // Exactly the queued members are in the notification queue, each once.
        var queued: u32 = 0;
        for (self.members.order[0..self.members.order_count]) |slot| {
            if (self.members.at(slot).notify.queued) queued += 1;
        }
        assert(queued == self.notify_queue.count);
        var index: u32 = 0;
        while (index < self.notify_queue.count) : (index += 1) {
            const slot = self.notify_queue.items[(self.notify_queue.head + index) % self.notify_queue.items.len];
            assert(self.members.at(slot).notify.queued);
        }
    }

    pub fn poll_packet(self: *Memberlist) ?OutPacket {
        const record = self.packets.pop() orelse return null;
        const index = record - self.packets.items.ptr;
        const storage = self.packet_storage[@as(usize, index) * self.packet_slot_size ..];
        return .{ .address = record.address, .bytes = storage[0..record.size] };
    }

    pub fn poll_stream_command(self: *Memberlist) ?StreamCommand {
        const command = self.stream_commands.pop() orelse return null;
        return command.*;
    }

    /// The next event. Membership events come first: they are derived from what the
    /// application was last told about each member, so none is ever lost, and several changes
    /// to one member arrive as the fewest events that bring the application up to date.
    pub fn poll_event(self: *Memberlist) ?Event {
        if (self.poll_member_event()) |event| return event;
        return self.poll_queued_event();
    }

    /// Whether membership news is waiting. It may yield no event: changes can cancel out.
    pub fn member_events_pending(self: *const Memberlist) bool {
        return self.notify_queue.count > 0;
    }

    /// The next event other than membership: completions, user messages, remote state,
    /// conflicts. A runtime that holds membership events back while its consumer is slow
    /// still takes these, so completions are never stuck behind membership news.
    pub fn poll_queued_event(self: *Memberlist) ?Event {
        const record = self.events.pop() orelse return null;
        var payload: []const u8 = "";
        if (record.payload_size > 0) {
            payload = self.event_payloads.slice(record.payload_offset, record.payload_size);
            // Released now; the bytes are only overwritten by a later call into the core.
            self.event_payloads.release(record.payload_offset, record.payload_size);
        }
        return switch (record.kind) {
            .member_joined => .{ .member_joined = &record.node },
            .member_left => .{ .member_left = &record.node },
            .member_updated => .{ .member_updated = &record.node },
            .member_conflict => .{ .member_conflict = .{ .existing = &record.node, .other = record.address } },
            .user_message => .{ .user_message = payload },
            .remote_state => .{ .remote_state = .{ .state = payload, .join = record.flag } },
            .ping_completed => .{ .ping_completed = .{
                .seq_no = record.count_a,
                .node = &record.node,
                .rtt_ns = record.value,
                .payload = payload,
            } },
            .ping_failed => .{ .ping_failed = .{ .seq_no = record.count_a } },
            .join_completed => .{ .join_completed = .{
                .contacted = record.count_a,
                .attempted = record.count_b,
            } },
            .leave_completed => .leave_completed,
            .update_completed => .update_completed,
            .reliable_send_failed => .{ .reliable_send_failed = .{ .address = record.address } },
        };
    }

    /// The time at which `tick` next has work to do, or null before `start`.
    pub fn next_deadline(self: *const Memberlist) ?u64 {
        if (!self.started) return null;
        var deadline = @min(self.next_probe_ns, self.next_gossip_ns);
        deadline = @min(deadline, self.next_push_pull_ns);
        deadline = @min(deadline, self.suspicion_deadline_ns);
        if (self.probe.active) {
            if (self.probe.phase == .direct) deadline = @min(deadline, self.probe.direct_deadline_ns);
            deadline = @min(deadline, self.probe.deadline_ns);
        }
        for (&self.pings) |*slot| {
            if (slot.active) deadline = @min(deadline, slot.deadline_ns);
        }
        for (self.forwards) |*forward| {
            if (forward.active) deadline = @min(deadline, forward.deadline_ns);
        }
        for (self.streams) |*stream| {
            if (stream.state == .open) deadline = @min(deadline, stream.deadline_ns);
        }
        return deadline;
    }

    /// Runs everything that is due at `now`.
    pub fn tick(self: *Memberlist, now: u64) void {
        if (!self.started) return;
        self.suspicions_expire(now);
        self.probe_advance(now);
        self.forwards_expire(now);
        self.pings_expire(now);
        self.streams_expire(now);

        if (now >= self.next_probe_ns) {
            self.next_probe_ns = next_tick(self.next_probe_ns, ns(self.options.probe_interval_ms), now);
            if (self.probe.active) {
                // Go's ticker buffers one tick while a probe is running.
                self.probe_tick_pending = true;
            } else {
                self.probe_start_next(now);
            }
        }
        if (now >= self.next_gossip_ns) {
            self.next_gossip_ns = next_tick(self.next_gossip_ns, ns(self.options.gossip_interval_ms), now);
            if (self.options.gossip_nodes > 0) self.gossip(now);
        }
        if (now >= self.next_push_pull_ns) {
            self.push_pull_periodic(now);
            const interval = timing.push_pull_scale(ns(self.options.push_pull_interval_ms), self.members.count());
            self.next_push_pull_ns = now + interval;
        }
        self.flush_notifications();
    }

    /// The first tick strictly after `now` on the cadence that started at `previous`. Missed
    /// ticks collapse into one, like a Go ticker.
    fn next_tick(previous: u64, interval: u64, now: u64) u64 {
        assert(interval > 0);
        assert(now >= previous);
        return previous + interval * ((now - previous) / interval + 1);
    }

    // ---------------------------------------------------------------------------------------
    // Packet input.

    pub fn receive_packet(self: *Memberlist, from: Address, bytes: []const u8, now: u64) void {
        if (!self.started) return;
        self.counters.packets_received += 1;
        const options: packet.InboundOptions = .{
            .label = self.options.label,
            .skip_inbound_label_check = self.options.skip_inbound_label_check,
            .keys = if (self.keyring) |*keyring| keyring.installed() else null,
            .verify_incoming = self.options.gossip_verify_incoming,
        };
        self.inbound.decode(options, bytes, &self.decoded) catch |err| {
            self.counters.packets_rejected += 1;
            log.debug("{s}: rejected packet from {f}: {s}", .{ self.name(), from, @errorName(err) });
            return;
        };
        // Messages are processed in order, inline. Go hands alive/suspect/dead/user messages
        // to a separate goroutine; the protocol does not depend on that ordering.
        for (self.decoded.messages_slice()) |message| {
            self.handle_message(from, message, now);
        }
        self.flush_notifications();
    }

    fn handle_message(self: *Memberlist, from: Address, message: []const u8, now: u64) void {
        assert(message.len >= 1);
        const body = message[1..];
        const message_type: MessageType = @enumFromInt(message[0]);
        const result = switch (message_type) {
            .ping => self.handle_ping(from, body),
            .indirect_ping => self.handle_indirect_ping(from, body, now),
            .ack_resp => self.handle_ack(body, now),
            .nack_resp => self.handle_nack(body),
            .suspect => self.handle_suspect(body, now),
            .alive => self.handle_alive(body, now),
            .dead => self.handle_dead(body, now),
            .user => self.handle_user(body),
            else => error.Invalid,
        };
        result catch {
            self.counters.messages_invalid += 1;
            // The type byte comes from the network: never @tagName it (the enum is non-exhaustive).
            log.debug("{s}: invalid message (type {d}) from {f}", .{ self.name(), message[0], from });
        };
    }

    fn handle_ping(self: *Memberlist, from: Address, body: []const u8) msgpack.DecodeError!void {
        const ping_message = try messages.decode_body(messages.Ping, body);
        if (ping_message.node.len > 0 and !std.mem.eql(u8, ping_message.node, self.name())) {
            return error.Invalid; // A ping for another node: we may have been restarted.
        }
        const ack: messages.Ack = .{
            .seq_no = ping_message.seq_no,
            .payload = self.ack_payload[0..self.ack_payload_size],
        };
        const reply_to = reply_address(from, ping_message.source_addr, ping_message.source_port);
        const encoded = messages.encode_message(&self.scratch.message_a, &ack) catch unreachable;
        self.send_message(reply_to, encoded, false);
    }

    fn reply_address(from: Address, source_addr: []const u8, source_port: u16) Address {
        if (source_addr.len > 0 and source_port > 0) {
            if (Address.from_wire(source_addr, source_port)) |address| return address;
        }
        return from;
    }

    fn handle_indirect_ping(
        self: *Memberlist,
        from: Address,
        body: []const u8,
        now: u64,
    ) msgpack.DecodeError!void {
        const request = try messages.decode_body(messages.IndirectPing, body);
        const port = if (self.options.protocol_version < 2 or request.port == 0)
            self.options.advertise.port
        else
            request.port;
        const target = Address.from_wire(request.target, port) orelse return error.Invalid;
        if (request.node.len > constants.name_size_max) return error.Invalid;

        const forward = for (self.forwards) |*forward| {
            if (!forward.active) break forward;
        } else {
            self.counters.forwards_dropped += 1;
            return;
        };
        const local_seq_no = self.next_seq_no();
        forward.* = .{
            .active = true,
            .local_seq_no = local_seq_no,
            .requester = reply_address(from, request.source_addr, request.source_port),
            .requester_seq_no = request.seq_no,
            .nack = request.nack,
            .deadline_ns = now + ns(self.options.probe_timeout_ms),
        };
        const encoded = self.encode_ping(&self.scratch.message_a, local_seq_no, request.node);
        self.send_message(target, encoded, false);
    }

    fn handle_ack(self: *Memberlist, body: []const u8, now: u64) msgpack.DecodeError!void {
        const ack = try messages.decode_body(messages.Ack, body);
        if (self.probe.active and self.probe.seq_no == ack.seq_no) {
            if (self.probe.phase == .direct and self.options.ping_events) {
                self.emit_ping_completed(ack.seq_no, &self.probe.target, now - self.probe.sent_ns, ack.payload);
            }
            self.probe_finish_success(now);
            return;
        }
        for (&self.pings) |*slot| {
            if (slot.active and slot.seq_no == ack.seq_no) {
                slot.active = false;
                self.emit_ping_completed(ack.seq_no, &slot.node, now - slot.sent_ns, ack.payload);
                return;
            }
        }
        for (self.forwards) |*forward| {
            if (forward.active and forward.local_seq_no == ack.seq_no) {
                forward.active = false;
                const relay: messages.Ack = .{ .seq_no = forward.requester_seq_no };
                const encoded = messages.encode_message(&self.scratch.message_b, &relay) catch unreachable;
                self.send_message(forward.requester, encoded, false);
                return;
            }
        }
    }

    fn handle_nack(self: *Memberlist, body: []const u8) msgpack.DecodeError!void {
        const nack = try messages.decode_body(messages.Nack, body);
        if (self.probe.active and self.probe.seq_no == nack.seq_no and
            self.probe.phase == .indirect and self.probe.nacks < self.probe.expected_nacks)
        {
            // Capped, as Go's buffered nack channel is: duplicates must not inflate the count.
            self.probe.nacks += 1;
        }
    }

    fn handle_user(self: *Memberlist, body: []const u8) msgpack.DecodeError!void {
        if (body.len == 0) return error.Invalid;
        _ = self.emit_payload(.user_message, body, false);
    }

    fn handle_suspect(self: *Memberlist, body: []const u8, now: u64) msgpack.DecodeError!void {
        const suspect = try messages.decode_body(messages.Suspect, body);
        self.process_suspect(suspect, now);
    }

    fn handle_dead(self: *Memberlist, body: []const u8, now: u64) msgpack.DecodeError!void {
        const dead = try messages.decode_body(messages.Dead, body);
        self.process_dead(dead, now);
    }

    fn handle_alive(self: *Memberlist, body: []const u8, now: u64) msgpack.DecodeError!void {
        const alive = try messages.decode_body(messages.Alive, body);
        const port = if (self.options.protocol_version < 2 or alive.port == 0)
            self.options.advertise.port
        else
            alive.port;
        const address = Address.from_wire(alive.addr, port) orelse return error.Invalid;
        self.process_alive(.{
            .incarnation = alive.incarnation,
            .name = alive.node,
            .address = address,
            .meta = alive.meta,
            .vsn = alive.vsn,
        }, .{ .bootstrap = false, .notify = .none }, now);
    }

    // ---------------------------------------------------------------------------------------
    // Membership state transitions (Go's aliveNode, suspectNode, deadNode, refute).

    const AliveInput = struct {
        incarnation: u32,
        name: []const u8,
        address: Address,
        meta: []const u8,
        vsn: messages.Vsn,
    };

    fn process_alive(
        self: *Memberlist,
        alive: AliveInput,
        options: struct { bootstrap: bool, notify: Notify },
        now: u64,
    ) void {
        const is_local = std.mem.eql(u8, alive.name, self.name());
        // A queued alive about ourselves must not undo a leave.
        if (self.left and is_local) return;
        if (!self.alive_admissible(alive)) return;

        var updates_node = false;
        const slot = if (self.members.get(alive.name)) |existing| blk: {
            const member_ = self.members.at(existing);
            if (!member_.view.address.eql(alive.address)) {
                const can_reclaim = self.options.dead_node_reclaim_ms > 0 and
                    now -| member_.state_change_ns > ns(self.options.dead_node_reclaim_ms);
                if (member_.view.state == .left or (member_.view.state == .dead and can_reclaim)) {
                    updates_node = true;
                } else {
                    log.warn("{s}: conflicting address for {f}: mine {f}, theirs {f}", .{
                        self.name(), printable(alive.name), member_.view.address, alive.address,
                    });
                    self.emit_conflict(&member_.view, alive.address);
                    return;
                }
            }
            break :blk existing;
        } else self.member_add(alive) orelse return;

        const member_ = self.members.at(slot);
        // Ignore old incarnations, except for ourselves (where equal is checked below) and
        // for an address update of a departed node.
        if (alive.incarnation <= member_.view.incarnation and !is_local and !updates_node) return;
        if (alive.incarnation < member_.view.incarnation and is_local) return;

        member_.suspicion.active = false;
        const old_state = member_.view.state;
        const meta_changed = !std.mem.eql(u8, member_.view.meta(), alive.meta);

        if (!options.bootstrap and is_local) {
            const same_vsn = std.mem.eql(u8, alive.vsn.slice(), member_.view.vsn.slice()) and
                alive.vsn.size == constants.vsn_size;
            if (alive.incarnation == member_.view.incarnation and !meta_changed and same_vsn) return;
            self.refute(member_, alive.incarnation);
            log.warn("{s}: refuting an alive message", .{self.name()});
        } else {
            self.broadcast_alive(alive, options.notify);
            if (alive.vsn.complete()) member_.view.vsn = alive.vsn;
            member_.view.incarnation = alive.incarnation;
            member_.view.set_meta(alive.meta);
            member_.view.address = alive.address;
            if (member_.view.state != .alive) {
                member_.view.state = .alive;
                member_.state_change_ns = now;
            }
        }

        if (old_state == .dead or old_state == .left) {
            self.notify_member(.joined, member_);
        } else if (meta_changed and !(is_local and !options.bootstrap)) {
            self.notify_member(.updated, member_);
        }
    }

    /// Checks done before an alive message may touch the member table.
    fn alive_admissible(self: *Memberlist, alive: AliveInput) bool {
        if (alive.name.len == 0 or alive.name.len > constants.name_size_max or
            alive.meta.len > constants.meta_size_max)
        {
            self.counters.members_refused += 1;
            return false;
        }
        if (alive.vsn.size >= 3) {
            const vsn = alive.vsn;
            if (vsn.protocol_min() == 0 or vsn.protocol_max() == 0 or
                vsn.protocol_min() > vsn.protocol_max())
            {
                self.counters.members_refused += 1;
                return false;
            }
        }
        if (self.options.alive_filter) |filter| {
            if (!alive.vsn.complete()) {
                self.counters.members_refused += 1;
                return false;
            }
            var view: Member = .{
                .address = alive.address,
                .incarnation = alive.incarnation,
                .state = .alive,
                .vsn = alive.vsn,
            };
            view.set_name(alive.name);
            view.set_meta(alive.meta);
            if (!filter.allow(filter.context, &view)) {
                self.counters.members_refused += 1;
                return false;
            }
        }
        return true;
    }

    /// Records a newly seen member, initially dead at incarnation zero, as Go does.
    fn member_add(self: *Memberlist, alive: AliveInput) ?u32 {
        const slot = self.members.add(alive.name, self.random()) orelse {
            self.counters.members_refused += 1;
            log.warn("{s}: member table full, refusing {f}", .{ self.name(), printable(alive.name) });
            return null;
        };
        const member_ = self.members.at(slot);
        member_.view.address = alive.address;
        member_.view.set_meta(alive.meta);
        member_.view.state = .dead;
        if (alive.vsn.complete()) member_.view.vsn = alive.vsn;
        return slot;
    }

    fn broadcast_alive(self: *Memberlist, alive: AliveInput, notify: Notify) void {
        const message: messages.Alive = .{
            .incarnation = alive.incarnation,
            .node = alive.name,
            .addr = alive.address.ip_bytes(),
            .port = alive.address.port,
            .meta = alive.meta,
            .vsn = alive.vsn,
        };
        const encoded = messages.encode_message(&self.scratch.message_b, &message) catch unreachable;
        self.broadcasts.push(alive.name, encoded, notify);
    }

    /// Answers an accusation against ourselves with a higher incarnation.
    fn refute(self: *Memberlist, local: *Record, accused_incarnation: u32) void {
        var incarnation = self.next_incarnation();
        if (accused_incarnation >= incarnation) {
            self.incarnation +%= accused_incarnation - incarnation + 1;
            incarnation = self.incarnation;
        }
        local.view.incarnation = incarnation;
        self.awareness.apply_delta(1);
        self.counters.refutations += 1;
        self.broadcast_alive(.{
            .incarnation = incarnation,
            .name = local.name(),
            .address = local.view.address,
            .meta = local.view.meta(),
            .vsn = local.view.vsn,
        }, .none);
    }

    fn process_suspect(self: *Memberlist, suspect: messages.Suspect, now: u64) void {
        const slot = self.members.get(suspect.node) orelse return;
        const member_ = self.members.at(slot);
        if (suspect.incarnation < member_.view.incarnation) return;

        if (member_.suspicion.active) {
            if (member_.suspicion.confirm(members_module.name_hash(suspect.from), now)) {
                self.suspicion_deadline_ns = @min(self.suspicion_deadline_ns, member_.suspicion.deadline_ns);
                self.broadcast_accusation(messages.Suspect, suspect, .none);
            }
            return;
        }
        if (member_.view.state != .alive) return;

        if (slot == self.local_slot) {
            self.refute(member_, suspect.incarnation);
            log.warn("{s}: refuting a suspect message from {f}", .{ self.name(), printable(suspect.from) });
            return;
        }
        self.broadcast_accusation(messages.Suspect, suspect, .none);
        self.counters.suspicions_started += 1;
        member_.view.incarnation = suspect.incarnation;
        member_.view.state = .suspect;
        member_.state_change_ns = now;

        // Expect k independent confirmations, two probe intervals short of the multiplier;
        // none in a cluster too small to provide them.
        const node_count = self.members.count();
        var k: u32 = self.options.suspicion_mult - 2;
        if (node_count < k + 2) k = 0;
        const timeout_min = timing.suspicion_timeout(
            self.options.suspicion_mult,
            node_count,
            ns(self.options.probe_interval_ms),
        );
        member_.suspicion.start(.{
            .from_hash = members_module.name_hash(suspect.from),
            .k = k,
            .timeout_min_ns = timeout_min,
            .timeout_max_ns = timeout_min * self.options.suspicion_max_timeout_mult,
            .now_ns = now,
        });
        self.suspicion_deadline_ns = @min(self.suspicion_deadline_ns, member_.suspicion.deadline_ns);
    }

    fn process_dead(self: *Memberlist, dead: messages.Dead, now: u64) void {
        const slot = self.members.get(dead.node) orelse return;
        const member_ = self.members.at(slot);
        if (dead.incarnation < member_.view.incarnation) return;
        member_.suspicion.active = false;
        if (member_.view.state.dead_or_left()) return;

        if (slot == self.local_slot) {
            if (!self.left) {
                self.refute(member_, dead.incarnation);
                log.warn("{s}: refuting a dead message from {f}", .{ self.name(), printable(dead.from) });
                return;
            }
            self.broadcast_accusation(messages.Dead, dead, .leave);
        } else {
            self.broadcast_accusation(messages.Dead, dead, .none);
        }

        member_.view.incarnation = dead.incarnation;
        // A node declaring itself dead has left gracefully.
        member_.view.state = if (std.mem.eql(u8, dead.node, dead.from)) .left else .dead;
        member_.state_change_ns = now;
        self.notify_member(.left, member_);
    }

    fn broadcast_accusation(self: *Memberlist, comptime T: type, message: T, notify: Notify) void {
        const encoded = messages.encode_message(&self.scratch.message_b, &message) catch unreachable;
        self.broadcasts.push(message.node, encoded, notify);
    }

    fn suspicions_expire(self: *Memberlist, now: u64) void {
        if (now < self.suspicion_deadline_ns) return;
        var earliest: u64 = std.math.maxInt(u64);
        for (self.members.order[0..self.members.order_count]) |slot| {
            const member_ = self.members.at(slot);
            if (!member_.suspicion.active) continue;
            if (now < member_.suspicion.deadline_ns) {
                earliest = @min(earliest, member_.suspicion.deadline_ns);
                continue;
            }
            member_.suspicion.active = false;
            const still_suspect = member_.view.state == .suspect and
                member_.state_change_ns == member_.suspicion.state_change_ns;
            if (!still_suspect) continue;
            log.info("{s}: marking {f} as failed, suspect timeout reached ({d} confirmations)", .{
                self.name(), printable(member_.name()), member_.suspicion.confirmations,
            });
            self.process_dead(.{
                .incarnation = member_.view.incarnation,
                .node = member_.name(),
                .from = self.name(),
            }, now);
        }
        self.suspicion_deadline_ns = earliest;
    }

    fn any_alive_peer(self: *Memberlist) bool {
        for (self.members.order[0..self.members.order_count]) |slot| {
            if (slot == self.local_slot) continue;
            if (!self.members.at(slot).view.state.dead_or_left()) return true;
        }
        return false;
    }

    // ---------------------------------------------------------------------------------------
    // Failure detection (Go's probe, probeNode).

    fn probe_start_next(self: *Memberlist, now: u64) void {
        var checked: u32 = 0;
        var iterations: u32 = 0;
        while (checked < self.members.count()) : (iterations += 1) {
            assert(iterations <= 2 * self.members.capacity() + 2);
            if (self.probe_index >= self.members.count()) {
                // Wrapped around: reap long-dead members and reshuffle (Go's resetNodes).
                _ = self.members_reap(now);
                self.probe_index = 0;
                checked += 1;
                continue;
            }
            const slot = self.members.order[self.probe_index];
            self.probe_index += 1;
            const member_ = self.members.at(slot);
            if (slot == self.local_slot or member_.view.state.dead_or_left()) {
                checked += 1;
                continue;
            }
            self.probe_node(slot, now);
            return;
        }
    }

    fn members_reap(self: *Memberlist, now: u64) u32 {
        // Never reap ourselves, even after leaving.
        const local = self.local_member();
        const saved_state = local.view.state;
        local.view.state = .alive;
        defer self.local_member().view.state = saved_state;
        return self.members.reap(now, ns(self.options.gossip_to_the_dead_ms), self.random());
    }

    fn probe_node(self: *Memberlist, slot: u32, now: u64) void {
        const target = self.members.at(slot);
        const interval = self.awareness.scale_timeout(ns(self.options.probe_interval_ms));
        const seq_no = self.next_seq_no();
        self.probe = .{
            .active = true,
            .seq_no = seq_no,
            .target = target.view,
            .sent_ns = now,
            .direct_deadline_ns = now + @min(ns(self.options.probe_timeout_ms), interval),
            .deadline_ns = now + interval,
        };
        const ping_message = self.encode_ping(&self.scratch.message_a, seq_no, target.name());
        if (target.view.state == .alive) {
            self.send_message(target.view.address, ping_message, false);
            return;
        }
        // A suspect node also gets the accusation, so it can refute as soon as possible.
        const suspect: messages.Suspect = .{
            .incarnation = target.view.incarnation,
            .node = target.name(),
            .from = self.name(),
        };
        const suspect_message = messages.encode_message(&self.scratch.message_b, &suspect) catch unreachable;
        const compound = packet.compound_encode(&.{ ping_message, suspect_message }, &self.scratch.compound) catch unreachable;
        self.raw_send(target.view.address, compound, target.view.vsn.protocol_max() >= 5);
    }

    fn probe_advance(self: *Memberlist, now: u64) void {
        if (!self.probe.active) return;
        if (self.probe.phase == .direct and now >= self.probe.direct_deadline_ns) {
            self.probe_indirect(now);
        }
        if (now >= self.probe.deadline_ns) self.probe_finish_timeout(now);
    }

    fn exclude_indirect(self: *Memberlist, member_: *const Record) bool {
        return std.mem.eql(u8, member_.name(), self.name()) or
            std.mem.eql(u8, member_.name(), self.probe.target.name()) or
            member_.view.state != .alive;
    }

    fn probe_indirect(self: *Memberlist, now: u64) void {
        assert(self.probe.phase == .direct);
        self.probe.phase = .indirect;
        const target = &self.probe.target;
        const peers = self.members.random_sample(self.options.indirect_checks, self.random(), self, exclude_indirect);
        for (peers) |slot| {
            const peer = self.members.at(slot);
            // Only peers speaking protocol 4 or later send nacks.
            const nack = peer.view.vsn.protocol_max() >= 4;
            if (nack) self.probe.expected_nacks += 1;
            const request: messages.IndirectPing = .{
                .seq_no = self.probe.seq_no,
                .target = target.address.ip_bytes(),
                .port = target.address.port,
                .node = target.name(),
                .nack = nack,
                .source_addr = self.options.advertise.ip_bytes(),
                .source_port = self.options.advertise.port,
                .source_node = self.name(),
            };
            const encoded = messages.encode_message(&self.scratch.message_a, &request) catch unreachable;
            self.send_message(peer.view.address, encoded, false);
        }

        // Also try TCP: a node cut off from UDP but reachable over TCP should not be marked
        // dead (it could still spread misinformation through push/pull).
        if (self.options.disable_tcp_pings or target.vsn.protocol_max() < 3) return;
        const index = self.stream_allocate(.outbound, .ping, target.address, now) orelse {
            self.counters.streams_refused += 1;
            return;
        };
        const stream = &self.streams[index];
        stream.deadline_ns = self.probe.deadline_ns;
        stream.ping_seq_no = self.probe.seq_no;
        const ping_message = self.encode_ping(self.stream_codec.message_out, self.probe.seq_no, target.name());
        if (!self.stream_send_message(index, @intCast(ping_message.len))) {
            self.stream_close(index);
            return;
        }
        self.probe.tcp_stream = self.stream_id(index);
    }

    fn probe_finish_success(self: *Memberlist, now: u64) void {
        assert(self.probe.active);
        self.awareness.apply_delta(-1);
        self.probe_end(now);
    }

    fn probe_finish_timeout(self: *Memberlist, now: u64) void {
        assert(self.probe.active);
        if (self.probe.tcp_acked) {
            log.warn("{s}: reached {f} over TCP but UDP probes failed: network misconfigured?", .{
                self.name(), printable(self.probe.target.name()),
            });
            self.counters.tcp_fallback_acks += 1;
            self.awareness.apply_delta(-1);
            self.probe_end(now);
            return;
        }
        // Missing nacks from peers we expected to answer suggest that we are the problem.
        var delta: u32 = 0;
        if (self.probe.expected_nacks > 0) {
            if (self.probe.nacks < self.probe.expected_nacks) {
                delta = self.probe.expected_nacks - self.probe.nacks;
            }
        } else {
            delta = 1;
        }
        self.awareness.apply_delta(@intCast(delta));
        log.info("{s}: suspect {f} has failed, no acks received", .{ self.name(), printable(self.probe.target.name()) });
        const suspect: messages.Suspect = .{
            .incarnation = self.probe.target.incarnation,
            .node = self.probe.target.name(),
            .from = self.name(),
        };
        // `suspect.node` aliases the probe's copy, which survives until `probe_end`.
        self.process_suspect(suspect, now);
        self.probe_end(now);
    }

    fn probe_end(self: *Memberlist, now: u64) void {
        if (self.probe.tcp_stream) |id| {
            if (self.stream_index(id)) |index| self.stream_close(index);
        }
        self.probe.active = false;
        self.probe.tcp_stream = null;
        if (self.probe_tick_pending) {
            self.probe_tick_pending = false;
            self.probe_start_next(now);
        }
    }

    fn forwards_expire(self: *Memberlist, now: u64) void {
        for (self.forwards) |*forward| {
            if (!forward.active or now < forward.deadline_ns) continue;
            forward.active = false;
            if (!forward.nack) continue;
            const nack: messages.Nack = .{ .seq_no = forward.requester_seq_no };
            const encoded = messages.encode_message(&self.scratch.message_a, &nack) catch unreachable;
            self.send_message(forward.requester, encoded, false);
        }
    }

    fn pings_expire(self: *Memberlist, now: u64) void {
        for (&self.pings) |*slot| {
            if (!slot.active or now < slot.deadline_ns) continue;
            slot.active = false;
            self.emit_simple(.ping_failed, 0, slot.seq_no, 0);
        }
    }

    fn encode_ping(self: *Memberlist, buffer: []u8, seq_no: u32, node_name: []const u8) []u8 {
        const message: messages.Ping = .{
            .seq_no = seq_no,
            .node = node_name,
            .source_addr = self.options.advertise.ip_bytes(),
            .source_port = self.options.advertise.port,
            .source_node = self.name(),
        };
        return messages.encode_message(buffer, &message) catch unreachable;
    }

    // ---------------------------------------------------------------------------------------
    // Dissemination (Go's gossip, sendMsg, rawSendMsgPacket).

    fn exclude_gossip(context: struct { self: *Memberlist, now: u64 }, member_: *const Record) bool {
        const self = context.self;
        if (std.mem.eql(u8, member_.name(), self.name())) return true;
        return switch (member_.view.state) {
            .alive, .suspect => false,
            .dead => context.now -| member_.state_change_ns > ns(self.options.gossip_to_the_dead_ms),
            .left => true,
        };
    }

    fn gossip(self: *Memberlist, now: u64) void {
        const targets = self.members.random_sample(
            self.options.gossip_nodes,
            self.random(),
            @as(@typeInfo(@TypeOf(exclude_gossip)).@"fn".params[0].type.?, .{ .self = self, .now = now }),
            exclude_gossip,
        );
        const fixed = constants.compound_header_overhead + packet.label_overhead(self.options.label) +
            self.encryption_overhead();
        const available = self.options.packet_budget - fixed;
        for (targets) |slot| {
            const count = self.select_broadcasts(constants.compound_entry_overhead, available, &self.parts);
            if (count == 0) return;
            const target = self.members.at(slot);
            const checksum = target.view.vsn.protocol_max() >= 5;
            if (count == 1) {
                self.raw_send(target.view.address, self.parts[0], checksum);
            } else {
                const compound = packet.compound_encode(self.parts[0..count], &self.scratch.compound) catch unreachable;
                self.raw_send(target.view.address, compound, checksum);
            }
        }
    }

    /// Membership broadcasts first, then user broadcasts in the space left (Go's
    /// getBroadcasts).
    fn select_broadcasts(self: *Memberlist, overhead: u32, limit: u32, target: [][]const u8) u32 {
        const node_count = self.members.count();
        var count = self.broadcasts.select(overhead, limit, node_count, target);
        var used: u32 = 0;
        for (target[0..count]) |message| used += overhead + @as(u32, @intCast(message.len));
        if (limit > used + overhead + constants.user_message_overhead and count < target.len) {
            count += self.user_broadcasts.select(overhead, limit - used, node_count, target[count..]);
        }
        return count;
    }

    /// The largest broadcast that fits in one gossip packet alongside the compound framing.
    fn broadcast_payload_max(self: *const Memberlist) u32 {
        return self.options.packet_budget - constants.compound_header_overhead -
            constants.compound_entry_overhead - packet.label_overhead(self.options.label) -
            self.encryption_overhead();
    }

    /// Sends one message, piggybacking queued broadcasts in the space left (Go's sendMsg).
    fn send_message(self: *Memberlist, address: Address, message: []const u8, checksum: bool) void {
        const fixed = @as(u32, @intCast(message.len)) + constants.compound_header_overhead +
            packet.label_overhead(self.options.label) +
            (if (self.encrypting_outgoing()) self.encryption_overhead() else 0);
        if (fixed >= self.options.packet_budget) {
            self.raw_send(address, message, checksum);
            return;
        }
        self.parts[0] = message;
        const extra = self.select_broadcasts(
            constants.compound_entry_overhead,
            self.options.packet_budget - fixed,
            self.parts[1..],
        );
        if (extra == 0) {
            self.raw_send(address, message, checksum);
            return;
        }
        const compound = packet.compound_encode(self.parts[0 .. 1 + extra], &self.scratch.compound) catch unreachable;
        self.raw_send(address, compound, checksum);
    }

    /// Applies compression, checksum, encryption and label, and queues the packet.
    fn raw_send(self: *Memberlist, address: Address, payload: []const u8, checksum: bool) void {
        assert(payload.len >= 1);
        assert(payload.len <= self.options.packet_budget + constants.compound_entry_overhead);
        const record = self.packets.push() orelse {
            self.counters.packets_dropped += 1;
            return;
        };
        const index = record - self.packets.items.ptr;
        const storage = self.packet_storage[@as(usize, index) * self.packet_slot_size ..][0..self.packet_slot_size];
        var nonce: security.Nonce = undefined;
        const encryption: @FieldType(packet.OutboundOptions, "encryption") = if (self.encrypting_outgoing()) blk: {
            self.random().bytes(&nonce);
            break :blk .{
                .key = self.keyring.?.primary().?,
                .version = self.encryption_version(),
                .nonce = nonce,
            };
        } else null;
        const encoded = self.outbound.encode(.{
            .label = self.options.label,
            .compress = self.options.enable_compression,
            .checksum = checksum,
            .encryption = encryption,
        }, payload, storage) catch unreachable;
        record.* = .{ .address = address, .size = @intCast(encoded.len) };
        self.counters.packets_sent += 1;
    }

    fn flush_notifications(self: *Memberlist) void {
        if (self.broadcasts.take_finished(.leave) and self.leave_pending) {
            self.leave_pending = false;
            self.emit_simple(.leave_completed, 0, 0, 0);
        }
        if (self.broadcasts.take_finished(.update) and self.update_pending) {
            self.update_pending = false;
            self.emit_simple(.update_completed, 0, 0, 0);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Anti-entropy (Go's pushPull, sendAndReceiveState, mergeState).

    fn exclude_push_pull(self: *Memberlist, member_: *const Record) bool {
        return std.mem.eql(u8, member_.name(), self.name()) or member_.view.state != .alive;
    }

    fn push_pull_periodic(self: *Memberlist, now: u64) void {
        const targets = self.members.random_sample(1, self.random(), self, exclude_push_pull);
        if (targets.len == 0) return;
        const address = self.members.at(targets[0]).view.address;
        if (!self.push_pull_start(address, false, now)) self.counters.streams_refused += 1;
    }

    fn push_pull_start(self: *Memberlist, address: Address, join_: bool, now: u64) bool {
        const index = self.stream_allocate(.outbound, .push_pull, address, now) orelse return false;
        if (!self.stream_send_local_state(index, join_)) {
            self.stream_close(index);
            return false;
        }
        // Set only on success: `stream_closed` counts join streams down.
        self.streams[index].join = join_;
        return true;
    }

    /// Encodes our full state into the stream's send buffer and queues it.
    fn stream_send_local_state(self: *Memberlist, index: u32, join_: bool) bool {
        var encoder = msgpack.Encoder.init(self.stream_codec.message_out);
        self.encode_local_state(&encoder, join_) catch {
            log.warn("{s}: local state exceeds the stream buffer", .{self.name()});
            self.counters.stream_errors += 1;
            return false;
        };
        return self.stream_send_message(index, encoder.size);
    }

    fn encode_local_state(self: *Memberlist, encoder: *msgpack.Encoder, join_: bool) msgpack.EncodeError!void {
        try encoder.write_byte(@intFromEnum(MessageType.push_pull));
        const header: messages.PushPullHeader = .{
            .nodes = self.members.count(),
            .user_state_size = self.local_state_size,
            .join = join_,
        };
        try header.encode(encoder);
        for (self.members.order[0..self.members.order_count]) |slot| {
            const view = &self.members.at(slot).view;
            const state: messages.PushNodeState = .{
                .name = view.name(),
                .addr = view.address.ip_bytes(),
                .port = view.address.port,
                .meta = view.meta(),
                .incarnation = view.incarnation,
                .state = view.state,
                .vsn = view.vsn,
            };
            try state.encode(encoder);
        }
        try encoder.write_raw(self.local_state[0..self.local_state_size]);
    }

    /// Checks that every node's current versions fall in the range the whole cluster
    /// understands (Go's verifyProtocol).
    fn verify_protocol(self: *Memberlist, remote: *const stream_codec.RemoteState) bool {
        var protocol_min: u8 = 0;
        var protocol_max: u8 = std.math.maxInt(u8);
        var delegate_min: u8 = 0;
        var delegate_max: u8 = std.math.maxInt(u8);
        var nodes = remote.iterator();
        while (nodes.next()) |node| {
            if (node.state != .alive or node.vsn.size < 5) continue;
            protocol_min = @max(protocol_min, node.vsn.protocol_min());
            protocol_max = @min(protocol_max, node.vsn.protocol_max());
            delegate_min = @max(delegate_min, node.vsn.delegate_min());
            delegate_max = @min(delegate_max, node.vsn.delegate_max());
        }
        for (self.members.order[0..self.members.order_count]) |slot| {
            const view = &self.members.at(slot).view;
            if (view.state != .alive) continue;
            protocol_min = @max(protocol_min, view.vsn.protocol_min());
            protocol_max = @min(protocol_max, view.vsn.protocol_max());
            delegate_min = @max(delegate_min, view.vsn.delegate_min());
            delegate_max = @min(delegate_max, view.vsn.delegate_max());
        }
        nodes = remote.iterator();
        while (nodes.next()) |node| {
            const protocol_current: u8 = if (node.vsn.size >= 6) node.vsn.protocol_current() else 0;
            const delegate_current: u8 = if (node.vsn.size >= 6) node.vsn.delegate_current() else 0;
            if (protocol_current < protocol_min or protocol_current > protocol_max) return false;
            if (delegate_current < delegate_min or delegate_current > delegate_max) return false;
        }
        for (self.members.order[0..self.members.order_count]) |slot| {
            const vsn = self.members.at(slot).view.vsn;
            if (vsn.protocol_current() < protocol_min or vsn.protocol_current() > protocol_max) return false;
            if (vsn.delegate_current() < delegate_min or vsn.delegate_current() > delegate_max) return false;
        }
        return true;
    }

    fn merge_remote_state(self: *Memberlist, remote: *const stream_codec.RemoteState, now: u64) void {
        if (!self.verify_protocol(remote)) {
            log.warn("{s}: push/pull with incompatible protocol versions", .{self.name()});
            self.counters.stream_errors += 1;
            return;
        }
        var nodes = remote.iterator();
        while (nodes.next()) |node| {
            const port = if (self.options.protocol_version < 2 or node.port == 0)
                self.options.advertise.port
            else
                node.port;
            switch (node.state) {
                .alive => {
                    const address = Address.from_wire(node.addr, port) orelse {
                        self.counters.messages_invalid += 1;
                        continue;
                    };
                    self.process_alive(.{
                        .incarnation = node.incarnation,
                        .name = node.name,
                        .address = address,
                        .meta = node.meta,
                        .vsn = node.vsn,
                    }, .{ .bootstrap = false, .notify = .none }, now);
                },
                .left => self.process_dead(.{
                    .incarnation = node.incarnation,
                    .node = node.name,
                    .from = node.name,
                }, now),
                // A remote belief that a node is dead only makes us suspect it.
                .dead, .suspect => self.process_suspect(.{
                    .incarnation = node.incarnation,
                    .node = node.name,
                    .from = self.name(),
                }, now),
            }
        }
        if (remote.user_state.len > 0) {
            _ = self.emit_payload(.remote_state, remote.user_state, remote.header.join);
        }
    }

    // ---------------------------------------------------------------------------------------
    // Streams.

    pub fn stream_id(self: *const Memberlist, index: u32) StreamId {
        return (@as(u64, self.streams[index].generation) << 32) | index;
    }

    fn stream_index(self: *const Memberlist, id: StreamId) ?u32 {
        const index: u32 = @truncate(id);
        const generation: u32 = @intCast(id >> 32);
        if (index >= self.streams.len) return null;
        const stream = &self.streams[index];
        if (stream.state == .free or stream.generation != generation) return null;
        return index;
    }

    fn stream_allocate(
        self: *Memberlist,
        direction: @FieldType(Stream, "direction"),
        kind: StreamKind,
        peer: Address,
        now: u64,
    ) ?u32 {
        // Inbound streams use the first slots, outbound ones the rest.
        const inbound_max = self.options.streams_inbound_max;
        const first: u32 = if (direction == .inbound) 0 else inbound_max;
        const end: u32 = if (direction == .inbound) inbound_max else @intCast(self.streams.len);
        for (self.streams[first..end], first..) |*stream, index| {
            if (stream.state != .free) continue;
            const generation = stream.generation +% 1;
            stream.* = .{
                .state = .open,
                .generation = generation,
                .direction = direction,
                .kind = kind,
                .peer = peer,
                .deadline_ns = now + ns(self.options.tcp_timeout_ms),
                .recv = stream.recv,
                .send = stream.send,
            };
            if (direction == .outbound) {
                self.stream_command(.{ .connect = .{ .stream = self.stream_id(@intCast(index)), .address = peer } });
            }
            return @intCast(index);
        }
        return null;
    }

    /// Gives up on a stream that was allocated but could not be used.
    fn stream_abandon(self: *Memberlist, index: u32) error{ TooLarge, NoStreamAvailable } {
        self.stream_close(index);
        return error.TooLarge;
    }

    fn stream_command(self: *Memberlist, command: StreamCommand) void {
        // At most connect, send and close per stream: the queue cannot overflow.
        const slot = self.stream_commands.push() orelse unreachable;
        slot.* = command;
    }

    /// Wraps `message_out[0..size]` (compression, encryption, label) and queues the send.
    fn stream_send_message(self: *Memberlist, index: u32, size: u32) bool {
        const stream = &self.streams[index];
        var nonce: security.Nonce = undefined;
        const encryption: @FieldType(stream_codec.WriteOptions, "encryption") = if (self.encrypting_outgoing()) blk: {
            self.random().bytes(&nonce);
            break :blk .{
                .key = self.keyring.?.primary().?,
                .version = self.encryption_version(),
                .nonce = nonce,
            };
        } else null;
        const bytes = self.stream_codec.write(.{
            .label = self.options.label,
            .write_label_header = stream.direction == .outbound,
            .compress = self.options.enable_compression,
            .encryption = encryption,
        }, size, stream.send) catch {
            self.counters.stream_errors += 1;
            return false;
        };
        self.stream_command(.{ .send = .{ .stream = self.stream_id(index), .bytes = bytes } });
        return true;
    }

    fn stream_close(self: *Memberlist, index: u32) void {
        const stream = &self.streams[index];
        if (stream.state != .open) return;
        stream.state = .closing;
        self.stream_command(.{ .close = .{ .stream = self.stream_id(index) } });
    }

    fn streams_expire(self: *Memberlist, now: u64) void {
        for (self.streams, 0..) |*stream, index| {
            if (stream.state != .open or now < stream.deadline_ns) continue;
            self.counters.stream_errors += 1;
            self.stream_close(@intCast(index));
        }
    }

    /// A peer opened a stream. Returns null to refuse it (the driver closes the connection).
    pub fn stream_accept(self: *Memberlist, from: Address, now: u64) ?StreamId {
        if (!self.started) return null;
        const index = self.stream_allocate(.inbound, .unknown, from, now) orelse {
            self.counters.streams_refused += 1;
            return null;
        };
        return self.stream_id(index);
    }

    /// Bytes arrived on a stream.
    pub fn stream_receive(self: *Memberlist, id: StreamId, bytes: []const u8, now: u64) void {
        const index = self.stream_index(id) orelse return;
        const stream = &self.streams[index];
        if (stream.state != .open or stream.handled) return;
        if (stream.recv.len - stream.recv_size < bytes.len) {
            self.stream_fail(index, error.TooLarge);
            return;
        }
        @memcpy(stream.recv[stream.recv_size..][0..bytes.len], bytes);
        stream.recv_size += @intCast(bytes.len);
        self.stream_process(index, now) catch |err| self.stream_fail(index, err);
        self.flush_notifications();
    }

    /// The connection is gone: closed as asked, closed by the peer, or failed. Frees the id.
    pub fn stream_closed(self: *Memberlist, id: StreamId, graceful: bool, now: u64) void {
        _ = now;
        const index = self.stream_index(id) orelse return;
        const stream = &self.streams[index];
        if (stream.direction == .outbound and stream.kind == .user_message and !graceful) {
            self.emit_simple_address(.reliable_send_failed, stream.peer);
        }
        if (stream.join) {
            assert(self.join_state.pending > 0);
            self.join_state.pending -= 1;
            if (stream.succeeded) self.join_state.contacted += 1;
            self.join_maybe_complete();
        }
        if (self.probe.tcp_stream == id) self.probe.tcp_stream = null;
        stream.state = .free;
        stream.recv_size = 0;
        stream.label_consumed = null;
        self.flush_notifications();
    }

    fn join_maybe_complete(self: *Memberlist) void {
        if (!self.join_state.active or self.join_state.pending > 0) return;
        self.join_state.active = false;
        self.emit_simple(.join_completed, 0, self.join_state.contacted, self.join_state.attempted);
    }

    fn stream_fail(self: *Memberlist, index: u32, err: anyerror) void {
        const stream = &self.streams[index];
        self.counters.stream_errors += 1;
        log.debug("{s}: stream with {f} failed: {s}", .{ self.name(), stream.peer, @errorName(err) });
        if (stream.direction == .inbound and !stream.handled) {
            // Relay the failure, as Go does, so the initiator gets a useful error.
            stream.handled = true;
            const message: messages.Err = .{ .message = @errorName(err) };
            const encoded = messages.encode_message(self.stream_codec.message_out, &message) catch unreachable;
            _ = self.stream_send_message(index, @intCast(encoded.len));
        }
        stream.handled = true;
        self.stream_close(index);
    }

    fn stream_process(self: *Memberlist, index: u32, now: u64) anyerror!void {
        const stream = &self.streams[index];
        var bytes = stream.recv[0..stream.recv_size];
        if (stream.direction == .inbound) {
            if (stream.label_consumed == null) {
                switch (try stream_codec.parse_label(bytes)) {
                    .need_more => return,
                    .label => |label| {
                        var expected = label.label;
                        if (self.options.skip_inbound_label_check) {
                            if (label.label.len != 0) return error.LabelUnexpected;
                            expected = self.options.label;
                        }
                        if (!std.mem.eql(u8, expected, self.options.label)) return error.LabelMismatch;
                        stream.label_consumed = label.consumed;
                    },
                }
            }
            bytes = bytes[stream.label_consumed.?..];
        }
        const options: stream_codec.ReadOptions = .{
            .label = self.options.label,
            .keys = if (self.keyring) |*keyring| keyring.installed() else null,
            .verify_incoming = self.options.gossip_verify_incoming,
            .size_max = @intCast(stream.recv.len),
        };
        const message = switch (try self.stream_codec.read(options, bytes)) {
            .need_more => return,
            .message => |message| message,
        };
        switch (stream.direction) {
            .inbound => try self.stream_handle_request(index, message, now),
            .outbound => try self.stream_handle_response(index, message, now),
        }
    }

    fn stream_handle_request(self: *Memberlist, index: u32, message: stream_codec.Message, now: u64) anyerror!void {
        const stream = &self.streams[index];
        switch (message.message_type) {
            .push_pull => {
                const remote = switch (try stream_codec.parse_remote_state(
                    message.body,
                    message.complete,
                    std.math.maxInt(u32),
                    self.options.user_state_size_max,
                )) {
                    .need_more => return,
                    .state => |state| state,
                };
                stream.handled = true;
                stream.kind = .push_pull;
                // Go answers with our state before merging theirs.
                if (!self.stream_send_local_state(index, remote.header.join)) return error.TooLarge;
                self.merge_remote_state(&remote, now);
                self.stream_close(index);
            },
            .ping => {
                var decoder = msgpack.Decoder.init(message.body);
                const ping_message = messages.Ping.decode(&decoder) catch |err| switch (err) {
                    error.Truncated => if (message.complete) return error.MessageInvalid else return,
                    error.Invalid => return error.MessageInvalid,
                };
                stream.handled = true;
                stream.kind = .ping;
                if (ping_message.node.len > 0 and !std.mem.eql(u8, ping_message.node, self.name())) {
                    self.stream_close(index);
                    return;
                }
                const ack: messages.Ack = .{ .seq_no = ping_message.seq_no };
                const encoded = messages.encode_message(self.stream_codec.message_out, &ack) catch unreachable;
                if (!self.stream_send_message(index, @intCast(encoded.len))) return error.TooLarge;
                self.stream_close(index);
            },
            .user => {
                const data = try stream_codec.parse_user_message(
                    message.body,
                    message.complete,
                    @intCast(stream.recv.len),
                ) orelse return;
                stream.handled = true;
                stream.kind = .user_message;
                _ = self.emit_payload(.user_message, data, false);
                self.stream_close(index);
            },
            else => return error.MessageInvalid,
        }
    }

    fn stream_handle_response(self: *Memberlist, index: u32, message: stream_codec.Message, now: u64) anyerror!void {
        const stream = &self.streams[index];
        switch (message.message_type) {
            .err => {
                var decoder = msgpack.Decoder.init(message.body);
                const remote_error = messages.Err.decode(&decoder) catch |err| switch (err) {
                    error.Truncated => if (message.complete) return error.MessageInvalid else return,
                    error.Invalid => return error.MessageInvalid,
                };
                log.warn("{s}: remote error from {f}: {f}", .{ self.name(), stream.peer, printable(remote_error.message) });
                return error.RemoteError;
            },
            .push_pull => {
                if (stream.kind != .push_pull) return error.MessageInvalid;
                const remote = switch (try stream_codec.parse_remote_state(
                    message.body,
                    message.complete,
                    std.math.maxInt(u32),
                    self.options.user_state_size_max,
                )) {
                    .need_more => return,
                    .state => |state| state,
                };
                stream.handled = true;
                stream.succeeded = true;
                self.merge_remote_state(&remote, now);
                self.stream_close(index);
            },
            .ack_resp => {
                if (stream.kind != .ping) return error.MessageInvalid;
                var decoder = msgpack.Decoder.init(message.body);
                const ack = messages.Ack.decode(&decoder) catch |err| switch (err) {
                    error.Truncated => if (message.complete) return error.MessageInvalid else return,
                    error.Invalid => return error.MessageInvalid,
                };
                stream.handled = true;
                if (self.probe.active and self.probe.seq_no == ack.seq_no and ack.seq_no == stream.ping_seq_no) {
                    self.probe.tcp_acked = true;
                }
                self.stream_close(index);
            },
            else => return error.MessageInvalid,
        }
    }

    // ---------------------------------------------------------------------------------------
    // Events.

    /// Whether an event of this kind may be dropped: user messages, remote state and
    /// conflicts only use the part of the queue not reserved for completions.
    fn event_optional(kind: EventKind) bool {
        return switch (kind) {
            .user_message, .remote_state, .member_conflict => true,
            else => false,
        };
    }

    fn event_room(self: *const Memberlist, kind: EventKind) bool {
        const limit = if (event_optional(kind))
            self.events.items.len - events_reserved(self.options)
        else
            self.events.items.len;
        return self.events.count < limit;
    }

    fn event_push(self: *Memberlist, kind: EventKind) ?*EventRecord {
        if (!self.event_room(kind)) {
            self.counters.events_dropped += 1;
            return null;
        }
        return self.events.push().?;
    }

    /// Records membership news about a member. The event itself is derived when polled.
    fn notify_member(self: *Memberlist, kind: enum { joined, updated, left }, member_: *Record) void {
        const notify = &member_.notify;
        switch (kind) {
            .joined => {},
            .updated => notify.update = true,
            .left => if (notify.told) {
                notify.departed = member_.view.state;
            },
        }
        if (notify.queued) return;
        notify.queued = true;
        const slot: u32 = @intCast(member_ - self.members.slots.ptr);
        // Each slot is queued at most once, and the queue holds every slot.
        self.notify_queue.push().?.* = slot;
    }

    /// The next membership event, derived from the notification queue.
    pub fn poll_member_event(self: *Memberlist) ?Event {
        while (self.notify_queue.peek()) |head| {
            const member_ = self.members.at(head.*);
            const notify = &member_.notify;
            assert(notify.queued);
            const present = member_.view.state == .alive or member_.view.state == .suspect;
            self.notify_view = member_.view;
            var kind: ?EventKind = null;
            if (notify.told) {
                const departed = notify.departed orelse if (present) null else member_.view.state;
                if (departed) |state| {
                    self.notify_view.state = state;
                    notify.* = .{ .queued = true };
                    kind = .member_left;
                } else if (notify.update) {
                    notify.update = false;
                    kind = .member_updated;
                }
            } else if (present) {
                notify.* = .{ .queued = true, .told = true };
                kind = .member_joined;
            }
            // A member that departed and came back still owes the application its rejoin.
            const owed = present and !notify.told;
            if (!owed) {
                _ = self.notify_queue.pop();
                notify.queued = false;
            }
            const event_kind = kind orelse continue;
            return switch (event_kind) {
                .member_joined => .{ .member_joined = &self.notify_view },
                .member_left => .{ .member_left = &self.notify_view },
                .member_updated => .{ .member_updated = &self.notify_view },
                else => unreachable,
            };
        }
        return null;
    }

    fn emit_conflict(self: *Memberlist, existing: *const Member, other: Address) void {
        const record = self.event_push(.member_conflict) orelse return;
        record.* = .{ .kind = .member_conflict, .node = existing.*, .address = other };
    }

    fn emit_simple(self: *Memberlist, kind: EventKind, value: u64, count_a: u32, count_b: u32) void {
        const record = self.event_push(kind) orelse return;
        record.* = .{ .kind = kind, .value = value, .count_a = count_a, .count_b = count_b };
    }

    fn emit_simple_address(self: *Memberlist, kind: EventKind, address: Address) void {
        const record = self.event_push(kind) orelse return;
        record.* = .{ .kind = kind, .address = address };
    }

    /// Copies `payload` into the event payload ring. Returns null when either queue is full.
    fn emit_payload(self: *Memberlist, kind: EventKind, payload: []const u8, flag: bool) ?*EventRecord {
        if (!self.event_room(kind)) {
            self.counters.events_dropped += 1;
            return null;
        }
        var offset: u32 = 0;
        if (payload.len > 0) {
            offset = self.event_payloads.allocate(@intCast(payload.len)) orelse {
                self.counters.events_dropped += 1;
                return null;
            };
            @memcpy(self.event_payloads.slice(offset, @intCast(payload.len)), payload);
        }
        const record = self.events.push().?;
        record.* = .{
            .kind = kind,
            .payload_offset = offset,
            .payload_size = @intCast(payload.len),
            .flag = flag,
        };
        return record;
    }

    fn emit_ping_completed(self: *Memberlist, seq_no: u32, node: *const Member, rtt_ns: u64, payload: []const u8) void {
        const record = self.emit_payload(.ping_completed, payload, false) orelse return;
        record.node = node.*;
        record.value = rtt_ns;
        record.count_a = seq_no;
    }
};
