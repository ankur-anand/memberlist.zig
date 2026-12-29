// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! A deterministic cluster simulator: a virtual clock, a network that can delay, drop and
//! partition packets, and an emulated TCP for streams. It drives `Memberlist` cores exactly as
//! a real driver would, so scenario tests exercise the whole protocol without sockets.
//!
//! The simulator allocates freely (it is test code); the cores under test do not.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

const core = @import("../core.zig");
const Address = @import("../address.zig").Address;
const Memberlist = core.Memberlist;

pub const Options = struct {
    node_count: u32,
    seed: u64 = 1,
    latency_min_ns: u64 = std.time.ns_per_ms / 2,
    latency_jitter_ns: u64 = std.time.ns_per_ms,
    /// Probability, in parts per million, that a packet is lost.
    packet_loss_ppm: u32 = 0,
    /// Applied to every node before `init`.
    template: core.Options,
    /// Check every node's invariants, and cross-node ones, after every step.
    check_invariants: bool = true,
    /// Adjusts one node's options before `init` (and again on restart).
    customize: ?*const fn (index: u32, options: *core.Options) void = null,
};

const Kind = enum { packet, connect, data, fin, closed_local };

const Pending = struct {
    time_ns: u64,
    sequence: u64,
    kind: Kind,
    /// For packets: sender and receiver nodes. For stream events: the connection.
    from: u32 = 0,
    to: u32 = 0,
    connection: u32 = 0,
    /// For stream events: which side receives the event.
    side: Side = .a,
    bytes: []u8 = &.{},
};

const Side = enum { a, b };

const Seen = struct { generation: u32 = 0, incarnation: u32 = 0 };

/// An emulated TCP connection. Side `a` initiated it.
const Connection = struct {
    a: u32,
    a_id: core.StreamId,
    a_open: bool = true,
    b: u32,
    b_id: ?core.StreamId = null,
    b_open: bool = false,
    refused: bool = false,
    /// Side a asked to close before the connect resolved.
    a_close_deferred: bool = false,
};

pub const EventLog = struct {
    joined: u32 = 0,
    left: u32 = 0,
    updated: u32 = 0,
    conflicts: u32 = 0,
    user_messages: u32 = 0,
    last_user_message: [64]u8 = undefined,
    last_user_message_size: u32 = 0,
    remote_states: u32 = 0,
    pings_completed: u32 = 0,
    pings_failed: u32 = 0,
    joins_completed: u32 = 0,
    join_contacted: u32 = 0,
    leaves_completed: u32 = 0,
    updates_completed: u32 = 0,
    reliable_failures: u32 = 0,
};

pub const Simulator = struct {
    gpa: Allocator,
    options: Options,
    prng: std.Random.DefaultPrng,
    now_ns: u64 = 0,
    sequence: u64 = 0,
    nodes: []*Memberlist,
    names: [][16]u8,
    logs: []EventLog,
    down: []bool,
    /// partition[i] == partition[j] means i and j can talk.
    partition: []u8,
    /// Drop every UDP packet addressed to the node (TCP still works).
    udp_in_blocked: []bool,
    /// Extra loss, in parts per million, on packets the node sends.
    loss_out_ppm: []u32,
    /// The last (member generation, incarnation) each observer held for each subject.
    seen: []Seen,
    /// Nodes declared dead (not left) while they were actually up.
    false_deaths: u32 = 0,
    /// False deaths by subject.
    false_deaths_of: []u32,
    /// What each node's application believes, built only from the events it received:
    /// `believed[observer * n + subject]` is true between `member_joined` and `member_left`.
    believed: []bool,
    pending: std.ArrayList(Pending) = .empty,
    connections: std.ArrayList(Connection) = .empty,
    packets_delivered: u64 = 0,

    pub fn init(gpa: Allocator, options: Options) !*Simulator {
        const simulator = try gpa.create(Simulator);
        simulator.* = .{
            .gpa = gpa,
            .options = options,
            .prng = std.Random.DefaultPrng.init(options.seed),
            .nodes = try gpa.alloc(*Memberlist, options.node_count),
            .names = try gpa.alloc([16]u8, options.node_count),
            .logs = try gpa.alloc(EventLog, options.node_count),
            .down = try gpa.alloc(bool, options.node_count),
            .partition = try gpa.alloc(u8, options.node_count),
            .udp_in_blocked = try gpa.alloc(bool, options.node_count),
            .loss_out_ppm = try gpa.alloc(u32, options.node_count),
            .seen = try gpa.alloc(Seen, @as(usize, options.node_count) * options.node_count),
            .false_deaths_of = try gpa.alloc(u32, options.node_count),
            .believed = try gpa.alloc(bool, @as(usize, options.node_count) * options.node_count),
        };
        @memset(simulator.logs, .{});
        @memset(simulator.down, false);
        @memset(simulator.partition, 0);
        @memset(simulator.udp_in_blocked, false);
        @memset(simulator.loss_out_ppm, 0);
        @memset(simulator.seen, .{});
        @memset(simulator.false_deaths_of, 0);
        @memset(simulator.believed, false);
        for (simulator.nodes, 0..) |*node, index| {
            var node_options = options.template;
            const node_name = std.fmt.bufPrint(&simulator.names[index], "node-{d}", .{index}) catch unreachable;
            node_options.name = node_name;
            node_options.advertise = address_of(@intCast(index));
            var seed: [32]u8 = @splat(0);
            std.mem.writeInt(u64, seed[0..8], options.seed, .little);
            std.mem.writeInt(u32, seed[8..12], @intCast(index), .little);
            node_options.seed = seed;
            if (options.customize) |customize| customize(@intCast(index), &node_options);
            node.* = try gpa.create(Memberlist);
            try node.*.init(gpa, node_options);
        }
        return simulator;
    }

    pub fn deinit(simulator: *Simulator) void {
        const gpa = simulator.gpa;
        for (simulator.nodes) |node| {
            node.deinit();
            gpa.destroy(node);
        }
        for (simulator.pending.items) |pending| gpa.free(pending.bytes);
        simulator.pending.deinit(gpa);
        simulator.connections.deinit(gpa);
        gpa.free(simulator.nodes);
        gpa.free(simulator.names);
        gpa.free(simulator.logs);
        gpa.free(simulator.down);
        gpa.free(simulator.partition);
        gpa.free(simulator.udp_in_blocked);
        gpa.free(simulator.loss_out_ppm);
        gpa.free(simulator.seen);
        gpa.free(simulator.believed);
        gpa.free(simulator.false_deaths_of);
        gpa.destroy(simulator);
    }

    pub fn address_of(index: u32) Address {
        return Address.ip4(.{ 10, 0, @intCast(index >> 8), @intCast(index & 0xff) }, 7946);
    }

    fn node_of(simulator: *const Simulator, address: Address) ?u32 {
        for (simulator.nodes, 0..) |_, index| {
            if (address_of(@intCast(index)).eql(address)) return @intCast(index);
        }
        return null;
    }

    pub fn name(simulator: *const Simulator, index: u32) []const u8 {
        return simulator.names[index][0..name_size(&simulator.names[index])];
    }

    fn name_size(buffer: *const [16]u8) usize {
        // Names are "node-N"; bufPrint does not terminate, so find the last digit.
        var size: usize = 5;
        while (size < 16 and std.ascii.isDigit(buffer[size])) size += 1;
        return size;
    }

    fn reachable(simulator: *const Simulator, from: u32, to: u32) bool {
        return !simulator.down[from] and !simulator.down[to] and
            simulator.partition[from] == simulator.partition[to];
    }

    fn schedule(simulator: *Simulator, delay_ns: u64, event: Pending) void {
        var pending = event;
        pending.time_ns = simulator.now_ns + delay_ns;
        pending.sequence = simulator.sequence;
        simulator.sequence += 1;
        simulator.pending.append(simulator.gpa, pending) catch @panic("out of memory");
    }

    fn latency(simulator: *Simulator) u64 {
        const jitter = simulator.prng.random().uintLessThan(u64, simulator.options.latency_jitter_ns + 1);
        return simulator.options.latency_min_ns + jitter;
    }

    /// Streams use a fixed latency so their bytes stay in order.
    fn stream_latency(simulator: *const Simulator) u64 {
        return simulator.options.latency_min_ns;
    }

    pub fn start_all(simulator: *Simulator) void {
        for (simulator.nodes) |node| node.start(simulator.now_ns);
        simulator.drain_all();
    }

    /// Every node but the first joins the first, all at once. Joins beyond the seed's inbound
    /// slots wait in the listen backlog.
    pub fn join_all(simulator: *Simulator) void {
        for (simulator.nodes[1..]) |node| {
            node.join(&.{address_of(0)}, simulator.now_ns) catch unreachable;
        }
        simulator.drain_all();
    }

    pub fn run_for(simulator: *Simulator, duration_ns: u64) void {
        const end = simulator.now_ns + duration_ns;
        var steps: u64 = 0;
        while (true) : (steps += 1) {
            assert(steps < 100_000_000);
            simulator.drain_all();
            const next = simulator.next_time() orelse break;
            if (next > end) break;
            assert(next >= simulator.now_ns);
            simulator.now_ns = next;
            simulator.step();
        }
        simulator.now_ns = end;
    }

    fn next_time(simulator: *const Simulator) ?u64 {
        var next: ?u64 = null;
        for (simulator.pending.items) |pending| {
            next = if (next) |n| @min(n, pending.time_ns) else pending.time_ns;
        }
        for (simulator.nodes, 0..) |node, index| {
            if (simulator.down[index]) continue;
            const deadline = node.next_deadline() orelse continue;
            next = if (next) |n| @min(n, deadline) else deadline;
        }
        return next;
    }

    fn step(simulator: *Simulator) void {
        // Deliver every event due now, in order, then tick nodes that are due.
        while (simulator.pop_due()) |pending| {
            defer simulator.gpa.free(pending.bytes);
            simulator.deliver(pending);
            simulator.drain_all();
        }
        for (simulator.nodes, 0..) |node, index| {
            if (simulator.down[index]) continue;
            const deadline = node.next_deadline() orelse continue;
            if (deadline <= simulator.now_ns) node.tick(simulator.now_ns);
        }
        // Deliver what the ticks produced, so the application's view is current when checked.
        simulator.drain_all();
        if (simulator.options.check_invariants) simulator.check();
    }

    fn pop_due(simulator: *Simulator) ?Pending {
        var best: ?usize = null;
        for (simulator.pending.items, 0..) |pending, index| {
            if (pending.time_ns > simulator.now_ns) continue;
            if (best) |b| {
                if (pending.sequence < simulator.pending.items[b].sequence) best = index;
            } else best = index;
        }
        const index = best orelse return null;
        return simulator.pending.swapRemove(index);
    }

    fn deliver(simulator: *Simulator, pending: Pending) void {
        const now = simulator.now_ns;
        switch (pending.kind) {
            .packet => {
                if (!simulator.reachable(pending.from, pending.to)) return;
                if (simulator.udp_in_blocked[pending.to]) return;
                simulator.packets_delivered += 1;
                simulator.nodes[pending.to].receive_packet(address_of(pending.from), pending.bytes, now);
            },
            .connect => {
                // A close right after a send must not cancel the connect: TCP still delivers.
                const connection = &simulator.connections.items[pending.connection];
                const b_id = if (simulator.reachable(connection.a, connection.b))
                    simulator.nodes[connection.b].stream_accept(address_of(connection.a), now)
                else
                    null;
                if (b_id) |id| {
                    connection.b_id = id;
                    connection.b_open = true;
                    if (connection.a_close_deferred) simulator.close_side(pending.connection, .a);
                } else if (simulator.reachable(connection.a, connection.b) and !connection.a_close_deferred) {
                    // No free inbound slot: the connection waits in the listen backlog, as with
                    // the runtime, which accepts only while the core has a slot free.
                    simulator.schedule(backlog_retry_ns, pending_without_bytes(pending));
                } else {
                    connection.refused = true;
                    if (connection.a_open) {
                        connection.a_open = false;
                        simulator.nodes[connection.a].stream_closed(connection.a_id, false, now);
                    }
                }
            },
            .data => {
                const connection = &simulator.connections.items[pending.connection];
                switch (pending.side) {
                    .b => if (connection.b_open) {
                        simulator.nodes[connection.b].stream_receive(connection.b_id.?, pending.bytes, now);
                    } else if (connection.b_id == null and !connection.refused) {
                        // Not accepted yet: the bytes wait in the socket buffer.
                        var retry = pending;
                        retry.bytes = simulator.gpa.dupe(u8, pending.bytes) catch @panic("out of memory");
                        simulator.schedule(backlog_retry_ns, retry);
                    },
                    .a => if (connection.a_open) {
                        simulator.nodes[connection.a].stream_receive(connection.a_id, pending.bytes, now);
                    },
                }
            },
            .fin, .closed_local => {
                const connection = &simulator.connections.items[pending.connection];
                switch (pending.side) {
                    .a => if (connection.a_open) {
                        connection.a_open = false;
                        simulator.nodes[connection.a].stream_closed(connection.a_id, true, now);
                    },
                    .b => if (connection.b_open) {
                        connection.b_open = false;
                        simulator.nodes[connection.b].stream_closed(connection.b_id.?, true, now);
                    },
                }
            },
        }
    }

    fn drain_all(simulator: *Simulator) void {
        for (simulator.nodes, 0..) |_, index| simulator.drain(@intCast(index));
    }

    fn drain(simulator: *Simulator, index: u32) void {
        const node = simulator.nodes[index];
        while (node.poll_packet()) |out| {
            const to = simulator.node_of(out.address) orelse continue;
            if (simulator.down[index]) continue;
            const loss = simulator.options.packet_loss_ppm + simulator.loss_out_ppm[index];
            if (loss > 0 and simulator.prng.random().uintLessThan(u32, 1_000_000) < loss) continue;
            const bytes = simulator.gpa.dupe(u8, out.bytes) catch @panic("out of memory");
            simulator.schedule(simulator.latency(), .{ .time_ns = 0, .sequence = 0, .kind = .packet, .from = index, .to = to, .bytes = bytes });
        }
        while (node.poll_stream_command()) |command| simulator.stream_command(index, command);
        while (node.poll_event()) |event| simulator.record(index, event);
    }

    fn stream_command(simulator: *Simulator, index: u32, command: core.StreamCommand) void {
        switch (command) {
            .connect => |connect| {
                const target = simulator.node_of(connect.address) orelse simulator.nodes.len;
                simulator.connections.append(simulator.gpa, .{
                    .a = index,
                    .a_id = connect.stream,
                    .b = @intCast(target),
                }) catch @panic("out of memory");
                const connection: u32 = @intCast(simulator.connections.items.len - 1);
                if (target == simulator.nodes.len) {
                    simulator.connections.items[connection].a_open = false;
                    simulator.nodes[index].stream_closed(connect.stream, false, simulator.now_ns);
                    return;
                }
                simulator.schedule(simulator.stream_latency(), .{ .time_ns = 0, .sequence = 0, .kind = .connect, .connection = connection });
            },
            .send => |send| {
                const found = simulator.find_connection(index, send.stream) orelse return;
                const bytes = simulator.gpa.dupe(u8, send.bytes) catch @panic("out of memory");
                const side: Side = if (found.side == .a) .b else .a;
                simulator.schedule(simulator.stream_latency(), .{ .time_ns = 0, .sequence = 0, .kind = .data, .connection = found.connection, .side = side, .bytes = bytes });
            },
            .close => |close| {
                const found = simulator.find_connection(index, close.stream) orelse return;
                const connection = &simulator.connections.items[found.connection];
                if (found.side == .a and connection.b_id == null and !connection.refused) {
                    connection.a_close_deferred = true;
                    return;
                }
                simulator.close_side(found.connection, found.side);
            },
        }
    }

    /// How often a backlogged connection retries being accepted.
    const backlog_retry_ns = std.time.ns_per_ms;

    fn pending_without_bytes(pending: Pending) Pending {
        assert(pending.bytes.len == 0);
        return pending;
    }

    fn close_side(simulator: *Simulator, connection: u32, side: Side) void {
        const other: Side = if (side == .a) .b else .a;
        simulator.schedule(0, .{ .time_ns = 0, .sequence = 0, .kind = .closed_local, .connection = connection, .side = side });
        simulator.schedule(simulator.stream_latency(), .{ .time_ns = 0, .sequence = 0, .kind = .fin, .connection = connection, .side = other });
    }

    fn find_connection(simulator: *const Simulator, index: u32, id: core.StreamId) ?struct { connection: u32, side: Side } {
        var position = simulator.connections.items.len;
        while (position > 0) {
            position -= 1;
            const connection = &simulator.connections.items[position];
            if (connection.a == index and connection.a_id == id and connection.a_open) {
                return .{ .connection = @intCast(position), .side = .a };
            }
            if (connection.b == index and connection.b_id == id and connection.b_open) {
                return .{ .connection = @intCast(position), .side = .b };
            }
        }
        return null;
    }

    fn record(simulator: *Simulator, index: u32, event: core.Event) void {
        const log = &simulator.logs[index];
        switch (event) {
            .member_joined => |node| {
                log.joined += 1;
                // Joined twice without a left in between is a protocol bug.
                if (simulator.believed_of(index, node.name())) |believed| {
                    assert(!believed.*);
                    believed.* = true;
                }
            },
            .member_left => |node| {
                log.left += 1;
                if (simulator.believed_of(index, node.name())) |believed| {
                    assert(believed.*);
                    believed.* = false;
                }
                if (node.state == .dead) {
                    if (simulator.index_of(node.name())) |subject| {
                        if (!simulator.down[subject]) {
                            simulator.false_deaths += 1;
                            simulator.false_deaths_of[subject] += 1;
                        }
                    }
                }
            },
            .member_updated => |node| {
                log.updated += 1;
                if (simulator.believed_of(index, node.name())) |believed| assert(believed.*);
            },
            .member_conflict => log.conflicts += 1,
            .user_message => |message| {
                log.user_messages += 1;
                const size = @min(message.len, log.last_user_message.len);
                @memcpy(log.last_user_message[0..size], message[0..size]);
                log.last_user_message_size = @intCast(size);
            },
            .remote_state => log.remote_states += 1,
            .ping_completed => log.pings_completed += 1,
            .ping_failed => log.pings_failed += 1,
            .join_completed => |join| {
                log.joins_completed += 1;
                log.join_contacted += join.contacted;
            },
            .leave_completed => log.leaves_completed += 1,
            .update_completed => log.updates_completed += 1,
            .reliable_send_failed => log.reliable_failures += 1,
        }
    }

    /// Asserts that each application's view, built from events, matches its core.
    pub fn check_app_views(simulator: *Simulator) void {
        Checks.app_views(simulator);
    }

    fn believed_of(simulator: *Simulator, observer: u32, subject_name: []const u8) ?*bool {
        const subject = simulator.index_of(subject_name) orelse return null;
        return &simulator.believed[@as(usize, observer) * simulator.nodes.len + subject];
    }

    fn check(simulator: *Simulator) void {
        Checks.run(simulator);
    }

    fn index_of(simulator: *const Simulator, node_name: []const u8) ?u32 {
        for (simulator.nodes, 0..) |_, index| {
            if (std.mem.eql(u8, simulator.name(@intCast(index)), node_name)) return @intCast(index);
        }
        return null;
    }

    pub fn crash(simulator: *Simulator, index: u32) void {
        simulator.down[index] = true;
    }

    /// Replaces a node with a fresh process of the same name and address, as after a reboot,
    /// and joins it through `via`.
    pub fn restart(simulator: *Simulator, index: u32, via: u32) void {
        const node = simulator.nodes[index];
        var node_options = node.options;
        node_options.secret_key = simulator.options.template.secret_key;
        node_options.meta = simulator.options.template.meta;
        node_options.label = simulator.options.template.label;
        node_options.name = simulator.name(index);
        node_options.seed[12] +%= 1;
        if (simulator.options.customize) |customize| customize(index, &node_options);
        node.deinit();
        node.init(simulator.gpa, node_options) catch @panic("init failed");
        // Connections to the old process are gone.
        for (simulator.connections.items) |*connection| {
            if (connection.a == index) connection.a_open = false;
            if (connection.b == index) connection.b_open = false;
        }
        @memset(simulator.seen[@as(usize, index) * simulator.nodes.len ..][0..simulator.nodes.len], .{});
        @memset(simulator.believed[@as(usize, index) * simulator.nodes.len ..][0..simulator.nodes.len], false);
        simulator.down[index] = false;
        node.start(simulator.now_ns);
        node.join(&.{address_of(via)}, simulator.now_ns) catch unreachable;
        simulator.drain_all();
    }

    /// The state `observer` holds for `subject`, or null when it does not know it.
    pub fn state(simulator: *Simulator, observer: u32, subject: u32) ?core.Member {
        const view = simulator.nodes[observer].find_member(simulator.name(subject)) orelse return null;
        return view.*;
    }

    /// Whether every live node sees exactly the live nodes as alive and the others as
    /// `expected_down` (or unknown).
    pub fn converged(simulator: *Simulator, expected_down: @import("../constants.zig").NodeState) bool {
        for (simulator.nodes, 0..) |_, observer| {
            if (simulator.down[observer]) continue;
            for (simulator.nodes, 0..) |_, subject| {
                const view = simulator.state(@intCast(observer), @intCast(subject));
                if (simulator.down[subject]) {
                    if (view) |v| if (v.state != expected_down) return false;
                } else {
                    const v = view orelse return false;
                    if (v.state != .alive) return false;
                }
            }
        }
        return true;
    }
};

// Invariant checking, after every step.
const Checks = struct {
    fn run(simulator: *Simulator) void {
        const n = simulator.nodes.len;
        for (simulator.nodes, 0..) |node, observer| {
            node.check_invariants();
            if (simulator.down[observer]) continue;
            for (0..n) |subject| {
                const slot = node.members.get(simulator.name(@intCast(subject))) orelse continue;
                const member = node.members.at(slot);
                const seen = &simulator.seen[observer * n + subject];
                // Within one record of a member, incarnations never go backwards.
                if (seen.generation == member.generation) {
                    std.debug.assert(member.view.incarnation >= seen.incarnation);
                }
                seen.* = .{ .generation = member.generation, .incarnation = member.view.incarnation };
            }
        }
        app_views(simulator);
    }

    /// Every event has been delivered, so each application's view must equal its core's
    /// member table: exactly the members that are alive or suspect. A lost or duplicated
    /// membership event breaks this.
    fn app_views(simulator: *Simulator) void {
        const n = simulator.nodes.len;
        for (simulator.nodes, 0..) |node, observer| {
            for (0..n) |subject| {
                const present = if (node.find_member(simulator.name(@intCast(subject)))) |view|
                    view.state == .alive or view.state == .suspect
                else
                    false;
                if (simulator.believed[observer * n + subject] != present) {
                    std.debug.panic("node-{d}'s application believes node-{d} present={}, its core says {}", .{
                        observer, subject, simulator.believed[observer * n + subject], present,
                    });
                }
            }
        }
    }
};
