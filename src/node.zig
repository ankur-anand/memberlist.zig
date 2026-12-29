// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! The threaded runtime: a cluster member on real UDP and TCP sockets, built on `std.Io`.
//!
//! One core task owns the Sans-I/O `Memberlist`. Every other task only moves bytes or waits
//! on the core: a UDP receiver, a TCP acceptor, and a reader and a writer per open stream.
//! They hand work to the core through one bounded inbox and wake it with an `Io.Event`; the
//! core sleeps until an input arrives or its next timer is due.
//!
//! Every public method is safe to call from any thread. A call becomes a command in the
//! inbox, carrying a reply slot on the caller's stack; the core task fills it in and signals.
//! Calls that wait on the protocol (join, leave, ping) are bounded by timeouts, so no caller
//! waits forever. Events reach the application through `next_event`, on its own thread, from
//! a fixed outbox. Membership changes are held in the core while the outbox is full, so a slow
//! consumer loses none of them and never slows the protocol.
//!
//! The core task never waits on another task: it only drains the inbox without blocking,
//! puts into queues sized so they cannot fill, and sleeps in `wake.waitTimeout`. Every other
//! wait points at the core, so the runtime cannot deadlock.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const net = std.Io.net;
const log = std.log.scoped(.memberlist_node);

const core = @import("core.zig");
const constants = @import("constants.zig");
const fifo = @import("fifo.zig");
const Address = @import("address.zig").Address;
const Memberlist = core.Memberlist;

pub const Member = core.Member;
pub const Event = core.Event;

pub const Options = struct {
    /// The local address to bind, for both UDP and TCP.
    bind: Address,
    /// The protocol's options. An `advertise` address with port 0 means `bind`.
    memberlist: core.Options,
    /// Receive buffers shared by the UDP receiver and stream readers.
    buffer_count: u32 = 64,
    buffer_size: u32 = constants.packet_size_max,
    /// Inputs waiting for the core task: packets, stream data and calls.
    inbox_max: u32 = 256,
    /// Events waiting for the application.
    outbox_max: u32 = 64,
    /// Bytes of event payloads (user messages, remote state) waiting for the application.
    /// 0 means the core's event payload size.
    outbox_payload_size: u32 = 0,
};

pub const Error = error{
    /// The node is not running: not started yet, or stopped.
    Stopped,
    JoinInProgress,
    LeaveInProgress,
    TooManyPings,
    PingFailed,
    Timeout,
    NameInvalid,
    MetaTooLarge,
    TooLarge,
    NoStreamAvailable,
    BufferTooSmall,
};

pub const Stats = struct {
    counters: core.Counters,
    /// Lifeguard's awareness score: 0 is healthy.
    health_score: u32,
    /// Members alive or suspect, this node included.
    alive_count: u32,
    /// User messages, remote state and conflicts dropped because the application fell behind.
    events_dropped: u64,
};

const Reply = struct {
    done: Io.Event = .unset,
    err: ?Error = null,
    value: u64 = 0,
    count: u32 = 0,
    found: bool = false,

    fn finish(reply: *Reply, io: Io, err: ?Error) void {
        reply.err = err;
        reply.done.set(io);
    }
};

const Op = union(enum) {
    join: []const Address,
    leave: u32,
    update_meta: []const u8,
    broadcast: []const u8,
    send_best_effort: struct { address: Address, data: []const u8 },
    send_reliable: struct { address: Address, data: []const u8 },
    ping: struct { name: []const u8, address: Address },
    set_local_state: []const u8,
    set_ack_payload: []const u8,
    members: []Member,
    member: struct { name: []const u8, out: *Member },
    local_member: *Member,
    stats: *Stats,
};

const Command = struct { op: Op, reply: *Reply };

const Input = union(enum) {
    command: Command,
    stop,
    packet: struct { buffer: u32, size: u32, from: Address },
    accepted: net.Stream,
    connected: struct { slot: u32, id: core.StreamId, stream: net.Stream },
    stream_data: struct { slot: u32, id: core.StreamId, buffer: u32, size: u32 },
    stream_end: struct { slot: u32, id: core.StreamId, graceful: bool },
    writer_done: struct { slot: u32, id: core.StreamId, ok: bool },
};

const WriteCommand = union(enum) {
    send: []const u8,
    close,
};

const Connection = struct {
    active: bool = false,
    inbound: bool = false,
    id: core.StreamId = 0,
    stream: ?net.Stream = null,
    commands_buffer: [4]WriteCommand = undefined,
    commands: Io.Queue(WriteCommand) = undefined,
    reader: ?Io.Future(void) = null,
    writer: ?Io.Future(void) = null,
    graceful: bool = true,
};

const PingReply = struct { seq_no: u32 = 0, reply: ?*Reply = null };

const OutKind = enum { member_joined, member_left, member_updated, member_conflict, user_message, remote_state, ping_completed, reliable_send_failed };

const OutRecord = struct {
    kind: OutKind,
    member: Member = .{},
    address: Address = .{},
    payload_offset: u32 = 0,
    payload_size: u32 = 0,
    flag: bool = false,
    seq_no: u32 = 0,
    rtt_ns: u64 = 0,
};

/// Events waiting for the application. The core task pushes, `next_event` takes. The record
/// handed out last stays in place until the next call, so the event's pointers stay valid.
const Outbox = struct {
    mutex: Io.Mutex = .init,
    ready: Io.Condition = .init,
    records: fifo.Fifo(OutRecord),
    payloads: fifo.ByteRing,
    held: bool = false,
    closed: bool = false,
    /// The core found the outbox full with membership news waiting: wake it on release.
    starved: bool = false,
};

const State = enum(u8) { initialized, running, stopped };

pub const Node = struct {
    io: Io,
    gpa: Allocator,
    options: Options,
    memberlist: Memberlist,
    state: std.atomic.Value(State) = .init(.initialized),
    udp: net.Socket,
    tcp: net.Server,

    inbox_buffer: []Input,
    inbox: Io.Queue(Input),
    wake: Io.Event = .unset,
    buffers: []u8,
    free_buffer: []u32,
    free: Io.Queue(u32),
    connections: []Connection,
    accept_permits: Io.Semaphore,
    tasks: Io.Group = .init,
    core_task: ?Io.Future(void) = null,

    // Owned by the core task.
    stopping: bool = false,
    join_reply: ?*Reply = null,
    leave_reply: ?*Reply = null,
    leave_deadline_ns: u64 = std.math.maxInt(u64),
    ping_replies: [core.pings_max]PingReply = @splat(.{}),
    events_dropped: u64 = 0,

    outbox: Outbox,
    consumer_active: std.atomic.Value(bool) = .init(false),

    /// Allocates everything and binds the sockets. No task runs until `start`. The node must
    /// not move afterwards: tasks hold pointers to it.
    pub fn init(node: *Node, io: Io, gpa: Allocator, options: Options) !void {
        var memberlist_options = options.memberlist;
        if (memberlist_options.advertise.port == 0) memberlist_options.advertise = options.bind;
        node.* = .{
            .io = io,
            .gpa = gpa,
            .options = options,
            .memberlist = undefined,
            .udp = undefined,
            .tcp = undefined,
            .inbox_buffer = &.{},
            .inbox = undefined,
            .buffers = &.{},
            .free_buffer = &.{},
            .free = undefined,
            .connections = &.{},
            .accept_permits = .{},
            .outbox = undefined,
        };
        try node.memberlist.init(gpa, memberlist_options);
        errdefer node.memberlist.deinit();
        node.options.memberlist = node.memberlist.options;
        node.accept_permits.permits = node.memberlist.options.streams_inbound_max;
        try node.allocate();
        errdefer node.free_memory();

        const bind = to_ip(options.bind);
        node.udp = try bind.bind(io, .{ .mode = .dgram });
        errdefer node.udp.close(io);
        node.tcp = try bind.listen(io, .{ .reuse_address = true });
    }

    fn allocate(node: *Node) Allocator.Error!void {
        const gpa = node.gpa;
        const options = node.options;
        node.inbox_buffer = try gpa.alloc(Input, options.inbox_max);
        errdefer gpa.free(node.inbox_buffer);
        node.inbox = .init(node.inbox_buffer);
        node.buffers = try gpa.alloc(u8, @as(usize, options.buffer_count) * options.buffer_size);
        errdefer gpa.free(node.buffers);
        node.free_buffer = try gpa.alloc(u32, options.buffer_count);
        errdefer gpa.free(node.free_buffer);
        node.free = .init(node.free_buffer);
        for (0..options.buffer_count) |index| node.release(@intCast(index));
        node.connections = try gpa.alloc(Connection, node.memberlist.streams.len);
        errdefer gpa.free(node.connections);
        @memset(node.connections, .{});
        const payload_size = if (options.outbox_payload_size != 0)
            options.outbox_payload_size
        else
            @as(u32, @intCast(node.memberlist.event_payloads.buffer.len));
        node.outbox = .{
            .records = try fifo.Fifo(OutRecord).init(gpa, options.outbox_max),
            .payloads = undefined,
        };
        errdefer node.outbox.records.deinit(gpa);
        node.outbox.payloads = try fifo.ByteRing.init(gpa, payload_size);
    }

    fn free_memory(node: *Node) void {
        const gpa = node.gpa;
        gpa.free(node.inbox_buffer);
        gpa.free(node.buffers);
        gpa.free(node.free_buffer);
        gpa.free(node.connections);
        node.outbox.records.deinit(gpa);
        node.outbox.payloads.deinit(gpa);
    }

    /// Stops the node if it is running, then frees everything. Call it once every thread has
    /// stopped calling into the node, the event consumer included.
    pub fn deinit(node: *Node) void {
        node.stop();
        const io = node.io;
        node.udp.close(io);
        node.tcp.deinit(io);
        node.free_memory();
        node.memberlist.deinit();
        node.* = undefined;
    }

    /// Announces this node alive and starts the core, receiver and acceptor tasks. Returns at
    /// once.
    pub fn start(node: *Node) !void {
        assert(node.state.load(.acquire) == .initialized);
        const io = node.io;
        node.memberlist.start(node.now());
        try node.tasks.concurrent(io, udp_receiver, .{node});
        errdefer node.tasks.cancel(io);
        try node.tasks.concurrent(io, acceptor, .{node});
        node.core_task = try io.concurrent(core_loop, .{node});
        node.state.store(.running, .release);
    }

    /// Stops every task and closes the outbox: `next_event` returns null, and calls still
    /// pending or made later fail with `error.Stopped`. Does not leave the cluster: call
    /// `leave` first for a graceful exit. Safe to call more than once.
    pub fn stop(node: *Node) void {
        if (node.state.swap(.stopped, .acq_rel) != .running) return;
        // Closed only by the core task, after this input.
        node.inbox.putOneUncancelable(node.io, .stop) catch unreachable;
        node.core_task.?.await(node.io);
        node.core_task = null;
    }

    // -------------------------------------------------------------------------------------
    // Public API: thread-safe.

    /// Pushes and pulls state with each address. Returns how many were reached. Completes
    /// within `tcp_timeout_ms`.
    pub fn join(node: *Node, addresses: []const Address) Error!u32 {
        var reply: Reply = .{};
        try node.call(.{ .join = addresses }, &reply);
        return reply.count;
    }

    /// Tells the cluster this node is leaving, and waits until the news has been spread or
    /// `timeout_ms` has passed. The node keeps running until `stop`.
    pub fn leave(node: *Node, timeout_ms: u32) Error!void {
        var reply: Reply = .{};
        try node.call(.{ .leave = timeout_ms }, &reply);
    }

    /// Replaces this node's metadata and starts gossiping it.
    pub fn update_meta(node: *Node, meta: []const u8) Error!void {
        var reply: Reply = .{};
        try node.call(.{ .update_meta = meta }, &reply);
    }

    /// Gossips a user message to every member.
    pub fn broadcast(node: *Node, data: []const u8) Error!void {
        var reply: Reply = .{};
        try node.call(.{ .broadcast = data }, &reply);
    }

    /// Sends a user message in one UDP packet, without retransmission.
    pub fn send_best_effort(node: *Node, address: Address, data: []const u8) Error!void {
        var reply: Reply = .{};
        try node.call(.{ .send_best_effort = .{ .address = address, .data = data } }, &reply);
    }

    /// Sends a user message over TCP. Returns once queued; a failure to deliver arrives as a
    /// `reliable_send_failed` event.
    pub fn send_reliable(node: *Node, address: Address, data: []const u8) Error!void {
        var reply: Reply = .{};
        try node.call(.{ .send_reliable = .{ .address = address, .data = data } }, &reply);
    }

    /// Pings a node directly and returns the round-trip time. Completes within
    /// `probe_timeout_ms`.
    pub fn ping(node: *Node, node_name: []const u8, address: Address) Error!u64 {
        var reply: Reply = .{};
        try node.call(.{ .ping = .{ .name = node_name, .address = address } }, &reply);
        return reply.value;
    }

    /// Sets the opaque state exchanged during push/pull.
    pub fn set_local_state(node: *Node, state: []const u8) Error!void {
        var reply: Reply = .{};
        try node.call(.{ .set_local_state = state }, &reply);
    }

    /// Sets the payload attached to acks.
    pub fn set_ack_payload(node: *Node, payload: []const u8) Error!void {
        var reply: Reply = .{};
        try node.call(.{ .set_ack_payload = payload }, &reply);
    }

    /// Copies the members that are alive or suspect, this node included, into `buffer`.
    pub fn members(node: *Node, buffer: []Member) Error![]Member {
        var reply: Reply = .{};
        try node.call(.{ .members = buffer }, &reply);
        return buffer[0..reply.count];
    }

    /// A copy of the named member, in any state, or null when it is not known.
    pub fn member(node: *Node, node_name: []const u8) Error!?Member {
        var result: Member = undefined;
        var reply: Reply = .{};
        try node.call(.{ .member = .{ .name = node_name, .out = &result } }, &reply);
        return if (reply.found) result else null;
    }

    pub fn local_member(node: *Node) Error!Member {
        var result: Member = undefined;
        var reply: Reply = .{};
        try node.call(.{ .local_member = &result }, &reply);
        return result;
    }

    pub fn stats(node: *Node) Error!Stats {
        var result: Stats = undefined;
        var reply: Reply = .{};
        try node.call(.{ .stats = &result }, &reply);
        return result;
    }

    /// Hands a command to the core task and waits for its reply. The wait cannot be
    /// cancelled: the reply lives on this stack until the core has signalled. Every command
    /// is bounded, by the core's timeouts or the caller's.
    fn call(node: *Node, op: Op, reply: *Reply) Error!void {
        if (node.state.load(.acquire) != .running) return error.Stopped;
        node.inbox.putOneUncancelable(node.io, .{ .command = .{ .op = op, .reply = reply } }) catch {
            return error.Stopped;
        };
        node.wake.set(node.io);
        reply.done.waitUncancelable(node.io);
        if (reply.err) |err| return err;
    }

    /// Blocks until the next event, and returns it; null once the node has stopped. The
    /// event's pointers stay valid until the next call. Call it from one thread at a time.
    /// Completions (join, leave, ping) are returned to their callers and do not appear here.
    pub fn next_event(node: *Node) Io.Cancelable!?Event {
        assert(!node.consumer_active.swap(true, .acquire));
        defer node.consumer_active.store(false, .release);
        const io = node.io;
        const outbox = &node.outbox;
        try outbox.mutex.lock(io);
        defer outbox.mutex.unlock(io);
        if (outbox.held) {
            outbox.held = false;
            const record = outbox.records.pop().?;
            if (record.payload_size > 0) outbox.payloads.release(record.payload_offset, record.payload_size);
            if (outbox.starved) {
                outbox.starved = false;
                node.wake.set(io);
            }
        }
        while (outbox.records.count == 0) {
            if (outbox.closed) return null;
            try outbox.ready.wait(io, &outbox.mutex);
        }
        outbox.held = true;
        return node.event_of(outbox.records.peek().?);
    }

    fn event_of(node: *Node, record: *const OutRecord) Event {
        const payload = node.outbox.payloads.slice(record.payload_offset, record.payload_size);
        return switch (record.kind) {
            .member_joined => .{ .member_joined = &record.member },
            .member_left => .{ .member_left = &record.member },
            .member_updated => .{ .member_updated = &record.member },
            .member_conflict => .{ .member_conflict = .{ .existing = &record.member, .other = record.address } },
            .user_message => .{ .user_message = payload },
            .remote_state => .{ .remote_state = .{ .state = payload, .join = record.flag } },
            .ping_completed => .{ .ping_completed = .{
                .seq_no = record.seq_no,
                .node = &record.member,
                .rtt_ns = record.rtt_ns,
                .payload = payload,
            } },
            .reliable_send_failed => .{ .reliable_send_failed = .{ .address = record.address } },
        };
    }

    // -------------------------------------------------------------------------------------
    // The core task.

    fn now(node: *const Node) u64 {
        return @intCast(Io.Clock.awake.now(node.io).toNanoseconds());
    }

    fn core_loop(node: *Node) void {
        const io = node.io;
        var batch: [64]Input = undefined;
        while (!node.stopping) {
            // Reset before draining: an input put after the drain sets the event again, so
            // the wait below returns at once and no wakeup is lost.
            node.wake.reset();
            const count = node.inbox.get(io, &batch, 0) catch unreachable;
            for (batch[0..count]) |input| node.handle(input);
            const now_ns = node.now();
            node.memberlist.tick(now_ns);
            node.expire(now_ns);
            node.flush();
            if (node.stopping) break;
            if (count == batch.len) continue;
            const deadline: Io.Clock.Timestamp = .{ .raw = .{ .nanoseconds = node.wake_deadline() }, .clock = .awake };
            node.wake.waitTimeout(io, .{ .deadline = deadline }) catch |err| switch (err) {
                error.Timeout => {},
                error.Canceled => break,
            };
        }
        node.shutdown();
    }

    fn wake_deadline(node: *const Node) u64 {
        const core_deadline = node.memberlist.next_deadline() orelse std.math.maxInt(u64);
        // Clamp so the deadline fits in the clock's representation.
        return @min(@min(core_deadline, node.leave_deadline_ns), std.math.maxInt(i64));
    }

    fn expire(node: *Node, now_ns: u64) void {
        if (now_ns < node.leave_deadline_ns) return;
        node.leave_deadline_ns = std.math.maxInt(u64);
        if (node.leave_reply) |reply| {
            node.leave_reply = null;
            reply.finish(node.io, error.Timeout);
        }
    }

    fn handle(node: *Node, input: Input) void {
        const io = node.io;
        const memberlist = &node.memberlist;
        switch (input) {
            .command => |command| node.execute(command),
            .stop => node.stopping = true,
            .packet => |packet| {
                memberlist.receive_packet(packet.from, node.receive_buffer(packet.buffer)[0..packet.size], node.now());
                node.release(packet.buffer);
            },
            .accepted => |stream| {
                // std.Io does not report the peer address of an accepted connection. A permit
                // was taken for an inbound slot, so the core has one free.
                const id = memberlist.stream_accept(.{}, node.now()) orelse {
                    stream.close(io);
                    node.accept_permits.post(io);
                    return;
                };
                node.open(id, stream, null);
            },
            .connected => |connected| {
                const connection = &node.connections[connected.slot];
                if (!connection.active or connection.id != connected.id) {
                    connected.stream.close(io);
                    return;
                }
                assert(connection.stream == null);
                connection.stream = connected.stream;
                node.spawn_reader(connected.slot);
            },
            .stream_data => |data| {
                const connection = &node.connections[data.slot];
                if (connection.active and connection.id == data.id) {
                    memberlist.stream_receive(data.id, node.receive_buffer(data.buffer)[0..data.size], node.now());
                }
                node.release(data.buffer);
            },
            .stream_end => |end| node.stream_ended(end.slot, end.id, end.graceful),
            .writer_done => |done| {
                const connection = &node.connections[done.slot];
                if (!connection.active or connection.id != done.id) return;
                node.teardown(done.slot, done.ok and connection.graceful);
            },
        }
    }

    fn execute(node: *Node, command: Command) void {
        const io = node.io;
        const memberlist = &node.memberlist;
        const reply = command.reply;
        const now_ns = node.now();
        const err: ?Error = switch (command.op) {
            .join => |addresses| return node.execute_join(addresses, reply, now_ns),
            .leave => |timeout_ms| return node.execute_leave(timeout_ms, reply, now_ns),
            .ping => |target| return node.execute_ping(target.name, target.address, reply, now_ns),
            .update_meta => |meta| if (memberlist.update_meta(meta, now_ns)) null else |e| e,
            .broadcast => |data| if (memberlist.queue_user_broadcast(data)) null else |e| e,
            .send_best_effort => |send| if (memberlist.send_best_effort(send.address, send.data)) null else |e| e,
            .send_reliable => |send| if (memberlist.send_reliable(send.address, send.data, now_ns)) null else |e| e,
            .set_local_state => |state| if (memberlist.set_local_state(state)) null else |e| e,
            .set_ack_payload => |payload| if (memberlist.set_ack_payload(payload)) null else |e| e,
            .members => |buffer| node.copy_members(buffer, reply),
            .member => |query| blk: {
                const found = memberlist.find_member(query.name);
                if (found) |view| query.out.* = view.*;
                reply.found = found != null;
                break :blk null;
            },
            .local_member => |out| blk: {
                out.* = memberlist.local_node().*;
                break :blk null;
            },
            .stats => |out| blk: {
                out.* = .{
                    .counters = memberlist.counters,
                    .health_score = memberlist.health_score(),
                    .alive_count = memberlist.alive_count(),
                    .events_dropped = node.events_dropped,
                };
                break :blk null;
            },
        };
        reply.finish(io, err);
    }

    fn copy_members(node: *Node, buffer: []Member, reply: *Reply) ?Error {
        var iterator = node.memberlist.members_iterator();
        var count: u32 = 0;
        while (iterator.next()) |view| {
            if (view.state.dead_or_left()) continue;
            if (count == buffer.len) return error.BufferTooSmall;
            buffer[count] = view.*;
            count += 1;
        }
        reply.count = count;
        return null;
    }

    fn execute_join(node: *Node, addresses: []const Address, reply: *Reply, now_ns: u64) void {
        if (node.join_reply != null) return reply.finish(node.io, error.JoinInProgress);
        node.memberlist.join(addresses, now_ns) catch return reply.finish(node.io, error.JoinInProgress);
        // Completed by `join_completed`, possibly already queued.
        node.join_reply = reply;
    }

    fn execute_leave(node: *Node, timeout_ms: u32, reply: *Reply, now_ns: u64) void {
        if (node.leave_reply != null) return reply.finish(node.io, error.LeaveInProgress);
        // Leaving again is done at once: the core reports nothing the second time.
        if (node.memberlist.left) return reply.finish(node.io, null);
        node.leave_reply = reply;
        node.leave_deadline_ns = now_ns + @as(u64, timeout_ms) * std.time.ns_per_ms;
        node.memberlist.leave(now_ns);
    }

    fn execute_ping(node: *Node, node_name: []const u8, address: Address, reply: *Reply, now_ns: u64) void {
        const seq_no = node.memberlist.ping(node_name, address, now_ns) catch |err| {
            return reply.finish(node.io, err);
        };
        // The core allows at most `pings_max` pings in flight, so a slot is free.
        for (&node.ping_replies) |*slot| {
            if (slot.reply != null) continue;
            slot.* = .{ .seq_no = seq_no, .reply = reply };
            return;
        }
        unreachable;
    }

    /// Drains the core's outputs until nothing is left: packets, stream commands, then
    /// events. Membership events are taken only while the outbox has room.
    fn flush(node: *Node) void {
        const io = node.io;
        const memberlist = &node.memberlist;
        var progress = true;
        while (progress) {
            progress = false;
            while (memberlist.poll_packet()) |packet| {
                progress = true;
                const destination = to_ip(packet.address);
                node.udp.send(io, &destination, packet.bytes) catch |err| {
                    log.debug("udp send to {f} failed: {s}", .{ packet.address, @errorName(err) });
                };
            }
            while (memberlist.poll_stream_command()) |command| {
                progress = true;
                node.stream_command(command);
            }
            while (memberlist.poll_queued_event()) |event| {
                progress = true;
                node.route(event);
            }
            while (memberlist.member_events_pending() and node.outbox_room()) {
                const event = memberlist.poll_member_event() orelse break;
                progress = true;
                // Only the core task pushes, so the room checked above is still there.
                assert(node.outbox_push(event));
            }
        }
    }

    /// Completions go to the callers waiting for them; everything else to the outbox.
    fn route(node: *Node, event: Event) void {
        const io = node.io;
        switch (event) {
            .join_completed => |join_| if (node.join_reply) |reply| {
                node.join_reply = null;
                reply.count = join_.contacted;
                reply.finish(io, null);
            },
            .leave_completed => if (node.leave_reply) |reply| {
                node.leave_reply = null;
                node.leave_deadline_ns = std.math.maxInt(u64);
                reply.finish(io, null);
            },
            .update_completed => {},
            .ping_failed => |failed| if (node.take_ping(failed.seq_no)) |reply| {
                reply.finish(io, error.PingFailed);
            },
            .ping_completed => |completed| {
                if (node.take_ping(completed.seq_no)) |reply| {
                    reply.value = completed.rtt_ns;
                    reply.finish(io, null);
                } else node.push_or_drop(event);
            },
            else => node.push_or_drop(event),
        }
    }

    fn take_ping(node: *Node, seq_no: u32) ?*Reply {
        for (&node.ping_replies) |*slot| {
            const reply = slot.reply orelse continue;
            if (slot.seq_no != seq_no) continue;
            slot.reply = null;
            return reply;
        }
        return null;
    }

    fn push_or_drop(node: *Node, event: Event) void {
        if (!node.outbox_push(event)) node.events_dropped += 1;
    }

    /// Whether a membership event (which has no payload) fits. Records that membership news
    /// is waiting if not, so the consumer wakes the core when it makes room.
    fn outbox_room(node: *Node) bool {
        const outbox = &node.outbox;
        outbox.mutex.lockUncancelable(node.io);
        defer outbox.mutex.unlock(node.io);
        const room = !outbox.records.full();
        if (!room) outbox.starved = true;
        return room;
    }

    fn outbox_push(node: *Node, event: Event) bool {
        const outbox = &node.outbox;
        outbox.mutex.lockUncancelable(node.io);
        defer outbox.mutex.unlock(node.io);
        if (outbox.closed or outbox.records.full()) return false;
        var record: OutRecord = switch (event) {
            .member_joined => |view| .{ .kind = .member_joined, .member = view.* },
            .member_left => |view| .{ .kind = .member_left, .member = view.* },
            .member_updated => |view| .{ .kind = .member_updated, .member = view.* },
            .member_conflict => |conflict| .{ .kind = .member_conflict, .member = conflict.existing.*, .address = conflict.other },
            .user_message => .{ .kind = .user_message },
            .remote_state => |remote| .{ .kind = .remote_state, .flag = remote.join },
            .ping_completed => |completed| .{ .kind = .ping_completed, .member = completed.node.*, .seq_no = completed.seq_no, .rtt_ns = completed.rtt_ns },
            .reliable_send_failed => |failed| .{ .kind = .reliable_send_failed, .address = failed.address },
            .ping_failed, .join_completed, .leave_completed, .update_completed => unreachable,
        };
        const payload: []const u8 = switch (event) {
            .user_message => |message| message,
            .remote_state => |remote| remote.state,
            .ping_completed => |completed| completed.payload,
            else => "",
        };
        if (payload.len > 0) {
            record.payload_offset = outbox.payloads.allocate(@intCast(payload.len)) orelse return false;
            record.payload_size = @intCast(payload.len);
            @memcpy(outbox.payloads.slice(record.payload_offset, record.payload_size), payload);
        }
        outbox.records.push().?.* = record;
        outbox.ready.signal(node.io);
        return true;
    }

    /// Runs on the core task once stopping: fails every pending call, closes the outbox and
    /// the inbox, and stops every other task.
    fn shutdown(node: *Node) void {
        const io = node.io;
        node.inbox.close(io);
        // Inputs still queued: fail the calls, give back what the others hold.
        var batch: [64]Input = undefined;
        while (true) {
            const count = node.inbox.get(io, &batch, 0) catch break;
            for (batch[0..count]) |input| node.discard(input);
        }
        if (node.join_reply) |reply| reply.finish(io, error.Stopped);
        if (node.leave_reply) |reply| reply.finish(io, error.Stopped);
        for (&node.ping_replies) |*slot| {
            if (slot.reply) |reply| reply.finish(io, error.Stopped);
        }
        node.join_reply = null;
        node.leave_reply = null;
        node.ping_replies = @splat(.{});

        node.tasks.cancel(io);
        for (node.connections, 0..) |*connection, slot| {
            if (connection.active) node.teardown(@intCast(slot), false);
        }

        node.outbox.mutex.lockUncancelable(io);
        node.outbox.closed = true;
        node.outbox.ready.broadcast(io);
        node.outbox.mutex.unlock(io);
    }

    fn discard(node: *Node, input: Input) void {
        const io = node.io;
        switch (input) {
            .command => |command| command.reply.finish(io, error.Stopped),
            .packet => |packet| node.release(packet.buffer),
            .stream_data => |data| node.release(data.buffer),
            .accepted => |stream| stream.close(io),
            .connected => |connected| connected.stream.close(io),
            .stop, .stream_end, .writer_done => {},
        }
    }

    // -------------------------------------------------------------------------------------
    // Connections, owned by the core task.

    fn slot_of(id: core.StreamId) u32 {
        return @truncate(id);
    }

    fn stream_command(node: *Node, command: core.StreamCommand) void {
        switch (command) {
            .connect => |connect| node.open(connect.stream, null, connect.address),
            .send => |send| node.write_command(send.stream, .{ .send = send.bytes }),
            .close => |close| node.write_command(close.stream, .close),
        }
    }

    fn write_command(node: *Node, id: core.StreamId, command: WriteCommand) void {
        const connection = &node.connections[slot_of(id)];
        if (!connection.active or connection.id != id) return;
        // The core issues at most one send and one close per stream, so this never blocks.
        const put = connection.commands.put(node.io, &.{command}, 0) catch return;
        assert(put == 1);
    }

    fn open(node: *Node, id: core.StreamId, stream: ?net.Stream, outbound_address: ?Address) void {
        const slot = slot_of(id);
        const connection = &node.connections[slot];
        assert(!connection.active);
        connection.* = .{ .active = true, .inbound = outbound_address == null, .id = id, .stream = stream };
        connection.commands = .init(&connection.commands_buffer);
        connection.writer = node.io.concurrent(writer, .{ node, slot, id, outbound_address }) catch {
            connection.writer = null;
            node.teardown(slot, false);
            return;
        };
        if (stream != null) node.spawn_reader(slot);
    }

    fn spawn_reader(node: *Node, slot: u32) void {
        const connection = &node.connections[slot];
        connection.reader = node.io.concurrent(reader, .{ node, slot, connection.id, connection.stream.? }) catch {
            connection.reader = null;
            node.stream_ended(slot, connection.id, false);
            return;
        };
    }

    fn stream_ended(node: *Node, slot: u32, id: core.StreamId, graceful: bool) void {
        const connection = &node.connections[slot];
        if (!connection.active or connection.id != id) return;
        connection.graceful = connection.graceful and graceful;
        // Let the writer finish what it is doing; it reports `writer_done`.
        connection.commands.close(node.io);
        if (connection.writer == null) node.teardown(slot, connection.graceful);
    }

    /// Stops the connection's tasks, closes its socket, frees the core's stream slot, and
    /// for an inbound connection gives the acceptor its permit back.
    fn teardown(node: *Node, slot: u32, graceful: bool) void {
        const io = node.io;
        const connection = &node.connections[slot];
        assert(connection.active);
        if (connection.writer) |*future| {
            connection.commands.close(io);
            future.cancel(io);
        }
        if (connection.reader) |*future| future.cancel(io);
        if (connection.stream) |stream| stream.close(io);
        const id = connection.id;
        const inbound = connection.inbound;
        connection.* = .{};
        node.memberlist.stream_closed(id, graceful, node.now());
        if (inbound) node.accept_permits.post(io);
    }

    // -------------------------------------------------------------------------------------
    // Receive buffers.

    fn receive_buffer(node: *Node, index: u32) []u8 {
        return node.buffers[@as(usize, index) * node.options.buffer_size ..][0..node.options.buffer_size];
    }

    fn release(node: *Node, index: u32) void {
        // The free queue holds every buffer, so this never blocks.
        const put = node.free.put(node.io, &.{index}, 0) catch unreachable;
        assert(put == 1);
    }

    fn take_buffer(node: *Node) error{Canceled}!u32 {
        var index: [1]u32 = undefined;
        _ = node.free.get(node.io, &index, 1) catch return error.Canceled;
        return index[0];
    }

    // -------------------------------------------------------------------------------------
    // Background tasks. They touch only the queues, the buffers and their own socket.

    fn post(node: *Node, input: Input) error{Canceled}!void {
        node.inbox.putOne(node.io, input) catch return error.Canceled;
        node.wake.set(node.io);
    }

    fn udp_receiver(node: *Node) void {
        udp_receive_loop(node) catch {};
    }

    fn udp_receive_loop(node: *Node) error{Canceled}!void {
        while (true) {
            const index = try node.take_buffer();
            const message = node.udp.receive(node.io, node.receive_buffer(index)) catch |err| {
                node.release(index);
                if (err == error.Canceled) return error.Canceled;
                continue;
            };
            if (message.flags.trunc or message.data.len == 0) {
                node.release(index);
                continue;
            }
            node.post(.{ .packet = .{
                .buffer = index,
                .size = @intCast(message.data.len),
                .from = from_ip(message.from),
            } }) catch {
                node.release(index);
                return error.Canceled;
            };
        }
    }

    /// Accepts only while the core has a free inbound slot. Connections beyond that wait in
    /// the kernel's listen backlog instead of being refused.
    fn acceptor(node: *Node) void {
        const io = node.io;
        while (true) {
            node.accept_permits.wait(io) catch return;
            const stream = node.tcp.accept(io) catch |err| {
                node.accept_permits.post(io);
                if (err == error.Canceled) return;
                log.warn("accept failed: {s}", .{@errorName(err)});
                io.sleep(.fromMilliseconds(100), .awake) catch return;
                continue;
            };
            node.post(.{ .accepted = stream }) catch {
                stream.close(io);
                return;
            };
        }
    }

    fn reader(node: *Node, slot: u32, id: core.StreamId, stream: net.Stream) void {
        const graceful = read_loop(node, slot, id, stream) catch return;
        node.post(.{ .stream_end = .{ .slot = slot, .id = id, .graceful = graceful } }) catch {};
    }

    /// Returns whether the stream ended cleanly.
    fn read_loop(node: *Node, slot: u32, id: core.StreamId, stream: net.Stream) error{Canceled}!bool {
        var stream_reader = stream.reader(node.io, &.{});
        while (true) {
            const index = try node.take_buffer();
            var data: [1][]u8 = .{node.receive_buffer(index)};
            const size = stream_reader.interface.readVec(&data) catch |err| {
                node.release(index);
                return switch (err) {
                    error.EndOfStream => true,
                    error.ReadFailed => if (stream_reader.err) |read_err| switch (read_err) {
                        error.Canceled => error.Canceled,
                        else => false,
                    } else false,
                };
            };
            if (size == 0) {
                node.release(index);
                continue;
            }
            node.post(.{ .stream_data = .{ .slot = slot, .id = id, .buffer = index, .size = @intCast(size) } }) catch {
                node.release(index);
                return error.Canceled;
            };
        }
    }

    fn writer(node: *Node, slot: u32, id: core.StreamId, outbound_address: ?Address) void {
        const ok = write_loop(node, slot, id, outbound_address) catch return;
        node.post(.{ .writer_done = .{ .slot = slot, .id = id, .ok = ok } }) catch {};
    }

    fn write_loop(node: *Node, slot: u32, id: core.StreamId, outbound_address: ?Address) error{Canceled}!bool {
        const io = node.io;
        var stream = node.connections[slot].stream;
        if (outbound_address) |address| {
            const destination = to_ip(address);
            // No connect timeout: the core's stream deadline (`tcp_timeout`) closes the
            // stream and teardown cancels the connect. (std.Io.Threaded has none yet either.)
            const connected = destination.connect(io, .{ .mode = .stream }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return false,
            };
            stream = connected;
            node.post(.{ .connected = .{ .slot = slot, .id = id, .stream = connected } }) catch {
                connected.close(io);
                return error.Canceled;
            };
        }
        var stream_writer = stream.?.writer(io, &.{});
        const commands = &node.connections[slot].commands;
        while (true) {
            var command: [1]WriteCommand = undefined;
            _ = commands.get(io, &command, 1) catch |err| switch (err) {
                error.Closed => return true,
                error.Canceled => return error.Canceled,
            };
            switch (command[0]) {
                .send => |bytes| stream_writer.interface.writeAll(bytes) catch return false,
                .close => return true,
            }
        }
    }
};

pub fn to_ip(address: Address) net.IpAddress {
    return switch (address.family) {
        .ip4 => .{ .ip4 = .{ .bytes = address.ip[0..4].*, .port = address.port } },
        .ip6 => .{ .ip6 = .{ .bytes = address.ip, .port = address.port } },
    };
}

pub fn from_ip(address: net.IpAddress) Address {
    return switch (address) {
        .ip4 => |ip4| Address.ip4(ip4.bytes, ip4.port),
        .ip6 => |ip6| Address.from_wire(&ip6.bytes, ip6.port).?,
    };
}

test "address conversion round trips" {
    const v4 = Address.ip4(.{ 127, 0, 0, 1 }, 7946);
    try std.testing.expect(from_ip(to_ip(v4)).eql(v4));
    var bytes: [16]u8 = @splat(0);
    bytes[15] = 1;
    const v6 = Address.ip6(bytes, 7947);
    try std.testing.expect(from_ip(to_ip(v6)).eql(v6));
}
