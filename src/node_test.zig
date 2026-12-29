// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! Runtime tests: real sockets on loopback, real threads, real time.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;

const node_module = @import("node.zig");
const Node = node_module.Node;
const Member = node_module.Member;
const Address = @import("address.zig").Address;
const core = @import("core.zig");

const Cluster = struct {
    gpa: std.mem.Allocator,
    io: Io,
    nodes: []*Node,
    base_port: u16,

    const Customize = *const fn (index: u32, options: *node_module.Options) void;

    /// Creates and starts `count` nodes on consecutive loopback ports. Skips the test when
    /// the ports are taken.
    fn init(count: u32, customize: ?Customize) !Cluster {
        const gpa = testing.allocator;
        const io = testing.io;
        var random_bytes: [2]u8 = undefined;
        io.random(&random_bytes);
        const base_port: u16 = 30_000 + (std.mem.readInt(u16, &random_bytes, .little) % 1500) * 20;
        var cluster: Cluster = .{ .gpa = gpa, .io = io, .nodes = try gpa.alloc(*Node, count), .base_port = base_port };
        var created: u32 = 0;
        errdefer {
            for (cluster.nodes[0..created]) |node| {
                node.deinit();
                gpa.destroy(node);
            }
            gpa.free(cluster.nodes);
        }
        while (created < count) : (created += 1) {
            const node = try gpa.create(Node);
            errdefer gpa.destroy(node);
            var name_buffer: [16]u8 = undefined;
            var seed: [32]u8 = @splat(0);
            seed[0] = @intCast(created);
            var options: node_module.Options = .{
                .bind = cluster.address(created),
                .buffer_count = 8,
                .memberlist = (core.Options{
                    .name = std.fmt.bufPrint(&name_buffer, "node-{d}", .{created}) catch unreachable,
                    .advertise = .{},
                    .seed = seed,
                    .members_max = 32,
                    .user_state_size_max = 1024,
                }).local(),
            };
            if (customize) |f| f(created, &options);
            node.init(io, gpa, options) catch |err| {
                if (err == error.AddressInUse) return error.SkipZigTest;
                return err;
            };
            errdefer node.deinit();
            try node.start();
            cluster.nodes[created] = node;
        }
        return cluster;
    }

    fn deinit(cluster: *Cluster) void {
        for (cluster.nodes) |node| {
            node.deinit();
            cluster.gpa.destroy(node);
        }
        cluster.gpa.free(cluster.nodes);
    }

    fn address(cluster: *const Cluster, index: u32) Address {
        return Address.ip4(.{ 127, 0, 0, 1 }, cluster.base_port + @as(u16, @intCast(index)));
    }

    fn join_all(cluster: *Cluster) !void {
        for (cluster.nodes[1..]) |node| {
            try testing.expectEqual(@as(u32, 1), try node.join(&.{cluster.address(0)}));
        }
    }

    /// Waits until every node sees every node alive.
    fn converge(cluster: *Cluster, timeout_ms: u32) !void {
        var buffer: [32]Member = undefined;
        var waited_ms: u32 = 0;
        while (waited_ms < timeout_ms) : (waited_ms += 20) {
            var all = true;
            for (cluster.nodes) |node| {
                const list = try node.members(&buffer);
                all = all and list.len == cluster.nodes.len;
            }
            if (all) return;
            try cluster.io.sleep(.fromMilliseconds(20), .awake);
        }
        return error.NotConverged;
    }
};

test "node: three nodes converge over loopback" {
    var cluster = try Cluster.init(3, null);
    defer cluster.deinit();
    try cluster.join_all();
    try cluster.converge(5_000);
    const local = try cluster.nodes[1].local_member();
    try testing.expectEqualStrings("node-1", local.name());
    const seed = (try cluster.nodes[2].member("node-0")).?;
    try testing.expect(seed.address.eql(cluster.address(0)));
    try testing.expect((try cluster.nodes[2].member("nobody")) == null);
}

/// Counts what one node's application sees, from its own thread.
const Consumer = struct {
    node: *Node,
    delay_ms: u32 = 0,
    believed: std.StringHashMapUnmanaged(void) = .empty,
    name_storage: [32][16]u8 = undefined,
    names: u32 = 0,
    joined: u32 = 0,
    user_messages: u32 = 0,

    fn run(consumer: *Consumer) void {
        consumer.loop() catch |err| std.debug.panic("consumer failed: {s}", .{@errorName(err)});
    }

    fn loop(consumer: *Consumer) !void {
        const io = consumer.node.io;
        if (consumer.delay_ms > 0) try io.sleep(.fromMilliseconds(consumer.delay_ms), .awake);
        while (try consumer.node.next_event()) |event| switch (event) {
            .member_joined => |view| {
                consumer.joined += 1;
                const stored = &consumer.name_storage[consumer.names];
                consumer.names += 1;
                @memcpy(stored[0..view.name().len], view.name());
                try consumer.believed.putNoClobber(testing.allocator, stored[0..view.name().len], {});
            },
            .member_left => |view| _ = consumer.believed.remove(view.name()),
            .user_message => consumer.user_messages += 1,
            else => {},
        };
    }

    fn deinit(consumer: *Consumer) void {
        consumer.believed.deinit(testing.allocator);
    }
};

test "node: a slow consumer loses no membership event and slows nothing" {
    const small_outbox = struct {
        fn customize(index: u32, options: *node_module.Options) void {
            if (index == 0) options.outbox_max = 2;
        }
    }.customize;
    var cluster = try Cluster.init(5, small_outbox);
    defer cluster.deinit();
    var consumer: Consumer = .{ .node = cluster.nodes[0], .delay_ms = 1_500 };
    defer consumer.deinit();
    var future = try testing.io.concurrent(Consumer.run, .{&consumer});

    try cluster.join_all();
    try cluster.converge(5_000);
    // The consumer is still asleep with a full outbox; the protocol is unaffected.
    try testing.io.sleep(.fromMilliseconds(500), .awake);
    try testing.expectEqual(@as(u32, 0), (try cluster.nodes[0].stats()).health_score);
    try testing.expectEqual(@as(u32, 0), consumer.joined);

    // Once it wakes up it receives every member, and nothing more.
    try testing.io.sleep(.fromMilliseconds(1_500), .awake);
    cluster.nodes[0].stop();
    future.await(testing.io);
    try testing.expectEqual(@as(u32, 5), consumer.joined);
    try testing.expectEqual(@as(u32, 5), consumer.believed.count());
}

test "node: many threads call in at once" {
    var cluster = try Cluster.init(4, null);
    defer cluster.deinit();
    try cluster.join_all();
    try cluster.converge(5_000);

    const Caller = struct {
        fn run(node: *Node, target: Address, failures: *std.atomic.Value(u32)) void {
            var buffer: [32]Member = undefined;
            var meta_buffer: [16]u8 = undefined;
            for (0..100) |round| {
                const meta = std.fmt.bufPrint(&meta_buffer, "round={d}", .{round}) catch unreachable;
                var ok = true;
                node.update_meta(meta) catch {
                    ok = false;
                };
                if (node.members(&buffer)) |list| {
                    if (list.len != 4) ok = false;
                } else |_| ok = false;
                node.broadcast("hello") catch {
                    ok = false;
                };
                _ = node.stats() catch {
                    ok = false;
                };
                if (round % 10 == 0) _ = node.ping("node-1", target) catch {
                    ok = false;
                };
                if (!ok) _ = failures.fetchAdd(1, .monotonic);
            }
        }
    };
    var failures: std.atomic.Value(u32) = .init(0);
    var group: Io.Group = .init;
    for (0..8) |_| try group.concurrent(testing.io, Caller.run, .{ cluster.nodes[0], cluster.address(1), &failures });
    try group.await(testing.io);
    try testing.expectEqual(@as(u32, 0), failures.load(.monotonic));
    // Nobody consumed node 0's events: the user messages it received were dropped, and the
    // cluster stayed healthy.
    const stats = try cluster.nodes[0].stats();
    try testing.expectEqual(@as(u32, 4), stats.alive_count);
}

test "node: stopping fails every pending call" {
    var cluster = try Cluster.init(1, null);
    defer cluster.deinit();
    const io = testing.io;
    // A UDP socket that never answers pings, and a TCP listener that never accepts: the
    // calls stay pending until the node stops.
    const silent = Address.ip4(.{ 127, 0, 0, 1 }, cluster.base_port + 10);
    var silent_udp = try node_module.to_ip(silent).bind(io, .{ .mode = .dgram });
    defer silent_udp.close(io);
    var silent_tcp = try node_module.to_ip(silent).listen(io, .{ .reuse_address = true });
    defer silent_tcp.deinit(io);

    const Caller = struct {
        fn ping(node: *Node, target: Address) node_module.Error!void {
            _ = try node.ping("silent", target);
        }
        fn join(node: *Node, target: Address) node_module.Error!void {
            _ = try node.join(&.{target});
        }
    };
    const node = cluster.nodes[0];
    var join_future = try io.concurrent(Caller.join, .{ node, silent });
    var ping_future = try io.concurrent(Caller.ping, .{ node, silent });
    try io.sleep(.fromMilliseconds(100), .awake);
    node.stop();
    try testing.expectError(error.Stopped, join_future.await(io));
    try testing.expectError(error.Stopped, ping_future.await(io));
    try testing.expectError(error.Stopped, node.broadcast("late"));
    // Events already in the outbox are still handed out, then the stream ends.
    var drained: u32 = 0;
    while (try node.next_event()) |_| drained += 1;
    try testing.expect(drained <= 1);
    try testing.expectEqual(@as(?core.Event, null), try node.next_event());
}

test "node: a burst of joins waits in the listen backlog instead of failing" {
    const node_count = 12;
    var cluster = try Cluster.init(node_count, null);
    defer cluster.deinit();
    const Joiner = struct {
        fn run(node: *Node, seed: Address, contacted: *std.atomic.Value(u32)) void {
            const count = node.join(&.{seed}) catch 0;
            _ = contacted.fetchAdd(count, .monotonic);
        }
    };
    var contacted: std.atomic.Value(u32) = .init(0);
    var group: Io.Group = .init;
    for (cluster.nodes[1..]) |node| try group.concurrent(testing.io, Joiner.run, .{ node, cluster.address(0), &contacted });
    try group.await(testing.io);
    try testing.expectEqual(@as(u32, node_count - 1), contacted.load(.monotonic));
    try cluster.converge(10_000);
}

test "node: leave is gossiped, then the node stops" {
    var cluster = try Cluster.init(3, null);
    defer cluster.deinit();
    try cluster.join_all();
    try cluster.converge(5_000);
    try cluster.nodes[2].leave(2_000);
    cluster.nodes[2].stop();
    var buffer: [32]Member = undefined;
    var waited_ms: u32 = 0;
    while (waited_ms < 5_000) : (waited_ms += 20) {
        if ((try cluster.nodes[0].members(&buffer)).len == 2) break;
        try testing.io.sleep(.fromMilliseconds(20), .awake);
    }
    const left = (try cluster.nodes[0].member("node-2")).?;
    try testing.expectEqual(@import("constants.zig").NodeState.left, left.state);
}
