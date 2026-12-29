// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! A `std.Io` driver: real UDP and TCP sockets around the Sans-I/O core.
//!
//! One task owns the core. Background tasks only move bytes: a UDP receiver, a TCP acceptor,
//! a ticker, and per connection a reader and a writer. They hand work to the core task
//! through one bounded input queue, so the core is never shared and needs no locks.
//!
//! Memory is bounded as in the core: a fixed pool of receive buffers (a slow core makes the
//! UDP receiver wait for a free buffer, and the kernel drops packets, as it would for Go)
//! and one connection record per core stream slot.
//!
//! Application code runs on the core task, inside `Handler.on_event`, and may call any
//! `Memberlist` method there. Other tasks use `submit`.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;
const Io = std.Io;
const net = std.Io.net;
const log = std.log.scoped(.memberlist_driver);

const core = @import("core.zig");
const constants = @import("constants.zig");
const Address = @import("address.zig").Address;
const Memberlist = core.Memberlist;

pub const Options = struct {
    /// The local address to bind for both UDP and TCP.
    bind: Address,
    /// Receive buffers shared by the UDP receiver and stream readers.
    buffer_count: u32 = 64,
    buffer_size: u32 = constants.packet_size_max,
    inputs_max: u32 = 256,
    /// How often the ticker wakes the core. Timers fire with at most this much delay.
    tick_granularity_ms: u32 = 5,
};

pub const Handler = struct {
    context: ?*anyopaque = null,
    /// Runs on the core task for every event; may call into `memberlist`.
    on_event: *const fn (context: ?*anyopaque, memberlist: *Memberlist, event: core.Event) void,
};

/// Work submitted from tasks other than the core task.
pub const Request = union(enum) {
    join: struct { addresses: [joins_max]Address, count: u8 },
    leave,
    stop,

    pub const joins_max = 8;
};

const Input = union(enum) {
    tick,
    request: Request,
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
    id: core.StreamId = 0,
    stream: ?net.Stream = null,
    commands_buffer: [4]WriteCommand = undefined,
    commands: Io.Queue(WriteCommand) = undefined,
    reader: ?Io.Future(void) = null,
    writer: ?Io.Future(void) = null,
    /// The reader saw the end of the stream, or the core asked to close.
    ending: bool = false,
    graceful: bool = true,
};

pub const Driver = struct {
    io: Io,
    gpa: Allocator,
    options: Options,
    memberlist: *Memberlist,
    handler: Handler,
    udp: net.Socket,
    tcp: net.Server,
    inputs_buffer: []Input,
    inputs: Io.Queue(Input),
    buffers: []u8,
    free_buffer: []u32,
    free: Io.Queue(u32),
    connections: []Connection,
    tasks: Io.Group = .init,
    tick_pending: std.atomic.Value(bool) = .init(false),
    stopping: bool = false,

    pub fn init(
        driver: *Driver,
        io: Io,
        gpa: Allocator,
        memberlist: *Memberlist,
        handler: Handler,
        options: Options,
    ) !void {
        const bind = to_ip(options.bind);
        driver.* = .{
            .io = io,
            .gpa = gpa,
            .options = options,
            .memberlist = memberlist,
            .handler = handler,
            .udp = undefined,
            .tcp = undefined,
            .inputs_buffer = &.{},
            .inputs = undefined,
            .buffers = &.{},
            .free_buffer = &.{},
            .free = undefined,
            .connections = &.{},
        };
        driver.udp = try bind.bind(io, .{ .mode = .dgram });
        errdefer driver.udp.close(io);
        driver.tcp = try bind.listen(io, .{ .reuse_address = true });
        errdefer driver.tcp.deinit(io);

        driver.inputs_buffer = try gpa.alloc(Input, options.inputs_max);
        errdefer gpa.free(driver.inputs_buffer);
        driver.inputs = .init(driver.inputs_buffer);
        driver.buffers = try gpa.alloc(u8, @as(usize, options.buffer_count) * options.buffer_size);
        errdefer gpa.free(driver.buffers);
        driver.free_buffer = try gpa.alloc(u32, options.buffer_count);
        errdefer gpa.free(driver.free_buffer);
        driver.free = .init(driver.free_buffer);
        for (0..options.buffer_count) |index| {
            assert(driver.free.put(io, &.{@intCast(index)}, 0) catch unreachable == 1);
        }
        driver.connections = try gpa.alloc(Connection, memberlist.streams.len);
        for (driver.connections) |*connection| connection.* = .{};
    }

    pub fn deinit(driver: *Driver) void {
        const io = driver.io;
        driver.udp.close(io);
        driver.tcp.deinit(io);
        driver.gpa.free(driver.inputs_buffer);
        driver.gpa.free(driver.buffers);
        driver.gpa.free(driver.free_buffer);
        driver.gpa.free(driver.connections);
        driver.* = undefined;
    }

    /// Thread-safe: hands a request to the core task.
    pub fn submit(driver: *Driver, request: Request) Io.Cancelable!void {
        driver.inputs.putOne(driver.io, .{ .request = request }) catch |err| switch (err) {
            error.Closed => {},
            error.Canceled => return error.Canceled,
        };
    }

    fn now(driver: *const Driver) u64 {
        return @intCast(Io.Clock.awake.now(driver.io).toNanoseconds());
    }

    fn buffer(driver: *Driver, index: u32) []u8 {
        return driver.buffers[@as(usize, index) * driver.options.buffer_size ..][0..driver.options.buffer_size];
    }

    /// Runs the core until a `stop` request. Starts the protocol, then joins `seeds`, if any.
    pub fn run(driver: *Driver, seeds: []const Address) !void {
        const io = driver.io;
        try driver.tasks.concurrent(io, udp_receiver, .{driver});
        try driver.tasks.concurrent(io, acceptor, .{driver});
        try driver.tasks.concurrent(io, ticker, .{driver});
        defer driver.shutdown();

        driver.memberlist.start(driver.now());
        if (seeds.len > 0) driver.memberlist.join(seeds, driver.now()) catch unreachable;
        var batch: [32]Input = undefined;
        while (!driver.stopping) {
            driver.flush();
            const count = driver.inputs.get(io, &batch, 1) catch |err| switch (err) {
                error.Closed => break,
                error.Canceled => return error.Canceled,
            };
            for (batch[0..count]) |input| driver.handle(input);
        }
    }

    fn shutdown(driver: *Driver) void {
        const io = driver.io;
        driver.tasks.cancel(io);
        for (driver.connections, 0..) |*connection, slot| {
            if (connection.active) driver.teardown(@intCast(slot), false);
        }
        driver.flush();
    }

    fn handle(driver: *Driver, input: Input) void {
        const memberlist = driver.memberlist;
        const io = driver.io;
        switch (input) {
            .tick => {
                driver.tick_pending.store(false, .release);
                memberlist.tick(driver.now());
            },
            .request => |request| driver.handle_request(request),
            .packet => |packet| {
                memberlist.receive_packet(packet.from, driver.buffer(packet.buffer)[0..packet.size], driver.now());
                driver.release(packet.buffer);
            },
            .accepted => |stream| {
                // std.Io does not report the peer address of an accepted connection.
                const id = memberlist.stream_accept(.{}, driver.now()) orelse {
                    stream.close(io);
                    return;
                };
                driver.open(id, stream, null);
            },
            .connected => |connected| {
                const connection = &driver.connections[connected.slot];
                if (!connection.active or connection.id != connected.id) {
                    connected.stream.close(io);
                    return;
                }
                assert(connection.stream == null);
                connection.stream = connected.stream;
                driver.spawn_reader(connected.slot);
            },
            .stream_data => |data| {
                const connection = &driver.connections[data.slot];
                if (connection.active and connection.id == data.id) {
                    memberlist.stream_receive(data.id, driver.buffer(data.buffer)[0..data.size], driver.now());
                }
                driver.release(data.buffer);
            },
            .stream_end => |end| driver.stream_ended(end.slot, end.id, end.graceful),
            .writer_done => |done| {
                const connection = &driver.connections[done.slot];
                if (!connection.active or connection.id != done.id) return;
                // The writer finished; `teardown` collects its future.
                driver.teardown(done.slot, done.ok and connection.graceful);
            },
        }
    }

    fn handle_request(driver: *Driver, request: Request) void {
        switch (request) {
            .join => |join| driver.memberlist.join(join.addresses[0..join.count], driver.now()) catch |err| {
                log.warn("join refused: {s}", .{@errorName(err)});
            },
            .leave => driver.memberlist.leave(driver.now()),
            .stop => driver.stopping = true,
        }
    }

    fn release(driver: *Driver, index: u32) void {
        // The free queue holds every buffer, so this never blocks.
        assert(driver.free.put(driver.io, &.{index}, 0) catch unreachable == 1);
    }

    /// Drains the core's outputs: packets, stream commands and events.
    fn flush(driver: *Driver) void {
        const io = driver.io;
        const memberlist = driver.memberlist;
        var progress = true;
        while (progress) {
            progress = false;
            while (memberlist.poll_packet()) |packet| {
                progress = true;
                const destination = to_ip(packet.address);
                driver.udp.send(io, &destination, packet.bytes) catch |err| {
                    log.debug("udp send to {f} failed: {s}", .{ packet.address, @errorName(err) });
                };
            }
            while (memberlist.poll_stream_command()) |command| {
                progress = true;
                driver.stream_command(command);
            }
            while (memberlist.poll_event()) |event| {
                progress = true;
                driver.handler.on_event(driver.handler.context, memberlist, event);
            }
        }
    }

    fn slot_of(id: core.StreamId) u32 {
        return @truncate(id);
    }

    fn stream_command(driver: *Driver, command: core.StreamCommand) void {
        switch (command) {
            .connect => |connect| driver.open_outbound(connect.stream, connect.address),
            .send => |send| driver.write_command(send.stream, .{ .send = send.bytes }),
            .close => |close| {
                const slot = slot_of(close.stream);
                if (driver.connections[slot].id != close.stream) return;
                driver.connections[slot].ending = true;
                driver.write_command(close.stream, .close);
            },
        }
    }

    fn write_command(driver: *Driver, id: core.StreamId, command: WriteCommand) void {
        const connection = &driver.connections[slot_of(id)];
        if (!connection.active or connection.id != id) return;
        // The core issues at most a send and a close per stream: the queue never fills.
        _ = connection.commands.put(driver.io, &.{command}, 0) catch {};
    }

    fn open(driver: *Driver, id: core.StreamId, stream: ?net.Stream, outbound_address: ?Address) void {
        const slot = slot_of(id);
        const connection = &driver.connections[slot];
        assert(!connection.active);
        connection.* = .{ .active = true, .id = id, .stream = stream };
        connection.commands = .init(&connection.commands_buffer);
        connection.writer = driver.io.concurrent(writer, .{ driver, slot, id, outbound_address }) catch {
            connection.writer = null;
            driver.teardown(slot, false);
            return;
        };
        if (stream != null) driver.spawn_reader(slot);
    }

    fn open_outbound(driver: *Driver, id: core.StreamId, address: Address) void {
        driver.open(id, null, address);
    }

    fn spawn_reader(driver: *Driver, slot: u32) void {
        const connection = &driver.connections[slot];
        connection.reader = driver.io.concurrent(reader, .{ driver, slot, connection.id, connection.stream.? }) catch {
            connection.reader = null;
            driver.stream_ended(slot, connection.id, false);
            return;
        };
    }

    fn stream_ended(driver: *Driver, slot: u32, id: core.StreamId, graceful: bool) void {
        const connection = &driver.connections[slot];
        if (!connection.active or connection.id != id) return;
        connection.graceful = connection.graceful and graceful;
        connection.ending = true;
        // Let the writer finish what it is doing, then tear down when it reports.
        connection.commands.close(driver.io);
        if (connection.writer == null) driver.teardown(slot, connection.graceful);
    }

    /// Stops the connection's tasks, closes its socket and frees the core's stream slot.
    fn teardown(driver: *Driver, slot: u32, graceful: bool) void {
        const io = driver.io;
        const connection = &driver.connections[slot];
        assert(connection.active);
        if (connection.writer) |*future| {
            connection.commands.close(io);
            future.cancel(io);
        }
        if (connection.reader) |*future| future.cancel(io);
        if (connection.stream) |stream| stream.close(io);
        const id = connection.id;
        connection.* = .{};
        driver.memberlist.stream_closed(id, graceful, driver.now());
    }

    // -------------------------------------------------------------------------------------
    // Background tasks. They touch only the queues, buffers and their own socket.

    fn post(driver: *Driver, input: Input) error{Canceled}!void {
        driver.inputs.putOne(driver.io, input) catch |err| switch (err) {
            error.Closed, error.Canceled => return error.Canceled,
        };
    }

    fn take_buffer(driver: *Driver) error{Canceled}!u32 {
        var index: [1]u32 = undefined;
        _ = driver.free.get(driver.io, &index, 1) catch return error.Canceled;
        return index[0];
    }

    fn udp_receiver(driver: *Driver) void {
        udp_receive_loop(driver) catch {};
    }

    fn udp_receive_loop(driver: *Driver) error{Canceled}!void {
        while (true) {
            const index = try driver.take_buffer();
            errdefer driver.release(index);
            const message = driver.udp.receive(driver.io, driver.buffer(index)) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => {
                    driver.release(index);
                    continue;
                },
            };
            if (message.flags.trunc or message.data.len == 0) {
                driver.release(index);
                continue;
            }
            try driver.post(.{ .packet = .{
                .buffer = index,
                .size = @intCast(message.data.len),
                .from = from_ip(message.from),
            } });
        }
    }

    fn acceptor(driver: *Driver) void {
        while (true) {
            const stream = driver.tcp.accept(driver.io) catch |err| switch (err) {
                error.Canceled => return,
                else => {
                    log.warn("accept failed: {s}", .{@errorName(err)});
                    driver.io.sleep(.fromMilliseconds(100), .awake) catch return;
                    continue;
                },
            };
            driver.post(.{ .accepted = stream }) catch {
                stream.close(driver.io);
                return;
            };
        }
    }

    fn ticker(driver: *Driver) void {
        const interval: Io.Duration = .fromMilliseconds(driver.options.tick_granularity_ms);
        while (true) {
            driver.io.sleep(interval, .awake) catch return;
            if (driver.tick_pending.swap(true, .acq_rel)) continue;
            driver.post(.tick) catch return;
        }
    }

    fn reader(driver: *Driver, slot: u32, id: core.StreamId, stream: net.Stream) void {
        const graceful = read_loop(driver, slot, id, stream) catch |err| switch (err) {
            error.Canceled => return,
        };
        driver.post(.{ .stream_end = .{ .slot = slot, .id = id, .graceful = graceful } }) catch {};
    }

    /// Returns whether the stream ended cleanly.
    fn read_loop(driver: *Driver, slot: u32, id: core.StreamId, stream: net.Stream) error{Canceled}!bool {
        var stream_reader = stream.reader(driver.io, &.{});
        while (true) {
            const index = try driver.take_buffer();
            var data: [1][]u8 = .{driver.buffer(index)};
            const size = stream_reader.interface.readVec(&data) catch |err| {
                driver.release(index);
                return switch (err) {
                    error.EndOfStream => true,
                    error.ReadFailed => if (stream_reader.err) |read_err| switch (read_err) {
                        error.Canceled => error.Canceled,
                        else => false,
                    } else false,
                };
            };
            if (size == 0) {
                driver.release(index);
                continue;
            }
            driver.post(.{ .stream_data = .{ .slot = slot, .id = id, .buffer = index, .size = @intCast(size) } }) catch {
                driver.release(index);
                return error.Canceled;
            };
        }
    }

    fn writer(driver: *Driver, slot: u32, id: core.StreamId, outbound_address: ?Address) void {
        const ok = write_loop(driver, slot, id, outbound_address) catch |err| switch (err) {
            error.Canceled => return,
        };
        driver.post(.{ .writer_done = .{ .slot = slot, .id = id, .ok = ok } }) catch {};
    }

    fn write_loop(driver: *Driver, slot: u32, id: core.StreamId, outbound_address: ?Address) error{Canceled}!bool {
        const io = driver.io;
        var stream = driver.connections[slot].stream;
        if (outbound_address) |address| {
            const destination = to_ip(address);
            // No connect timeout here: the core's stream deadline (`tcp_timeout`) closes the
            // stream, and teardown cancels a pending connect. (std.Io.Threaded does not yet
            // implement connect timeouts either.)
            const connected = destination.connect(io, .{ .mode = .stream }) catch |err| switch (err) {
                error.Canceled => return error.Canceled,
                else => return false,
            };
            stream = connected;
            driver.post(.{ .connected = .{ .slot = slot, .id = id, .stream = connected } }) catch {
                connected.close(io);
                return error.Canceled;
            };
        }
        var stream_writer = stream.?.writer(io, &.{});
        var commands = &driver.connections[slot].commands;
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

const LoopbackNode = struct {
    memberlist: Memberlist,
    driver: Driver,
    joined: std.atomic.Value(u32) = .init(0),
    name_buffer: [16]u8 = undefined,

    fn on_event(context: ?*anyopaque, memberlist: *Memberlist, event: core.Event) void {
        _ = memberlist;
        const node: *LoopbackNode = @ptrCast(@alignCast(context.?));
        switch (event) {
            .member_joined => _ = node.joined.fetchAdd(1, .acq_rel),
            else => {},
        }
    }

    fn run(node: *LoopbackNode, seeds: []const Address) void {
        node.driver.run(seeds) catch |err| log.err("driver stopped: {s}", .{@errorName(err)});
    }
};

test "three nodes converge over loopback" {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    const node_count = 3;
    // Pick a port range unlikely to collide; skip the test if the ports are taken.
    const base_port: u16 = 47_000 + @as(u16, @intCast(@mod(Io.Clock.real.now(io).toNanoseconds(), 1000))) * 3;
    var nodes: [node_count]*LoopbackNode = undefined;
    var created: usize = 0;
    defer for (nodes[0..created]) |node| gpa.destroy(node);

    for (&nodes, 0..) |*slot, index| {
        const node = try gpa.create(LoopbackNode);
        slot.* = node;
        created += 1;
        node.* = .{ .memberlist = undefined, .driver = undefined };
        const address = Address.ip4(.{ 127, 0, 0, 1 }, base_port + @as(u16, @intCast(index)));
        var seed: [32]u8 = @splat(0);
        seed[0] = @intCast(index);
        try node.memberlist.init(gpa, (core.Options{
            .name = std.fmt.bufPrint(&node.name_buffer, "loop-{d}", .{index}) catch unreachable,
            .advertise = address,
            .seed = seed,
            .members_max = 16,
            .streams_max = 4,
            .user_state_size_max = 1024,
        }).local());
        node.driver.init(io, gpa, &node.memberlist, .{ .context = node, .on_event = LoopbackNode.on_event }, .{
            .bind = address,
            .buffer_count = 16,
        }) catch |err| {
            node.memberlist.deinit();
            if (err == error.AddressInUse) return error.SkipZigTest;
            return err;
        };
    }
    defer for (nodes) |node| {
        node.driver.deinit();
        node.memberlist.deinit();
    };

    var group: Io.Group = .init;
    const seeds = [_]Address{Address.ip4(.{ 127, 0, 0, 1 }, base_port)};
    for (nodes, 0..) |node, index| {
        try group.concurrent(io, LoopbackNode.run, .{ node, if (index == 0) &.{} else &seeds });
    }

    var waited_ms: u32 = 0;
    const converged = while (waited_ms < 5_000) : (waited_ms += 50) {
        var all = true;
        for (nodes) |node| all = all and node.joined.load(.acquire) == node_count;
        if (all) break true;
        try io.sleep(.fromMilliseconds(50), .awake);
    } else false;

    for (nodes) |node| try node.driver.submit(.stop);
    try group.await(io);
    try std.testing.expect(converged);
}
