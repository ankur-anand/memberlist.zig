// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! Cluster scenarios run in the deterministic simulator.

const std = @import("std");
const testing = std.testing;

const core = @import("core.zig");
const Simulator = @import("testing/simulator.zig").Simulator;

const s = std.time.ns_per_s;

fn template() core.Options {
    return .{
        .name = "template",
        .advertise = .{},
        .seed = @splat(0),
        .members_max = 64,
        .broadcasts_max = 256,
        .streams_max = 8,
        .user_state_size_max = 4096,
    };
}

fn cluster(node_count: u32, options: core.Options, seed: u64) !*Simulator {
    const simulator = try Simulator.init(testing.allocator, .{
        .node_count = node_count,
        .seed = seed,
        .template = options,
    });
    simulator.start_all();
    simulator.join_all();
    return simulator;
}

test "simulation: join converges" {
    const simulator = try cluster(8, template(), 1);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    try testing.expect(simulator.converged(.dead));
    for (simulator.logs[1..]) |log| {
        try testing.expectEqual(@as(u32, 1), log.joins_completed);
        try testing.expectEqual(@as(u32, 1), log.join_contacted);
    }
    for (simulator.logs) |log| try testing.expectEqual(@as(u32, 8), log.joined);
}

test "simulation: no membership event is lost when the event queue is small" {
    // One push/pull can report far more members than the event queue holds. The simulator
    // checks after every step that each application's view, built only from events, matches
    // its core's member table.
    var options = template();
    options.events_max = 32;
    const simulator = try cluster(40, options, 1);
    defer simulator.deinit();
    simulator.run_for(10 * s);
    try testing.expect(simulator.converged(.dead));
    simulator.crash(39);
    simulator.run_for(60 * s);
    try testing.expect(simulator.converged(.dead));
    for (simulator.nodes) |node| try testing.expectEqual(@as(u64, 0), node.counters.events_dropped);
}

test "simulation: crashed node is detected and declared dead" {
    const simulator = try cluster(6, template(), 2);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    try testing.expect(simulator.converged(.dead));
    simulator.crash(5);
    simulator.run_for(60 * s);
    try testing.expect(simulator.converged(.dead));
    for (simulator.logs[0..5]) |log| try testing.expectEqual(@as(u32, 1), log.left);
}

test "simulation: graceful leave" {
    const simulator = try cluster(5, template(), 3);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    simulator.nodes[4].leave(simulator.now_ns);
    simulator.run_for(5 * s);
    try testing.expectEqual(@as(u32, 1), simulator.logs[4].leaves_completed);
    simulator.crash(4);
    simulator.run_for(10 * s);
    try testing.expect(simulator.converged(.left));
}

test "simulation: metadata update propagates" {
    const simulator = try cluster(5, template(), 4);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    try simulator.nodes[2].update_meta("rack=b", simulator.now_ns);
    simulator.run_for(5 * s);
    try testing.expectEqual(@as(u32, 1), simulator.logs[2].updates_completed);
    for (simulator.nodes, 0..) |_, observer| {
        const view = simulator.state(@intCast(observer), 2).?;
        try testing.expectEqualStrings("rack=b", view.meta());
        if (observer != 2) try testing.expectEqual(@as(u32, 1), simulator.logs[observer].updated);
    }
}

test "simulation: encrypted, labeled, compressed cluster" {
    var options = template();
    options.secret_key = "0123456789abcdef0123456789abcdef";
    options.label = "prod";
    options.protocol_version = 5;
    const simulator = try cluster(6, options, 5);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    try testing.expect(simulator.converged(.dead));
    for (simulator.nodes) |node| try testing.expectEqual(@as(u64, 0), node.counters.packets_rejected);
    simulator.crash(0);
    simulator.run_for(60 * s);
    try testing.expect(simulator.converged(.dead));
}

test "simulation: user broadcasts and reliable messages" {
    const simulator = try cluster(5, template(), 6);
    defer simulator.deinit();
    simulator.run_for(5 * s);

    try simulator.nodes[3].send_reliable(Simulator.address_of(0), "direct", simulator.now_ns);
    simulator.run_for(1 * s);
    const log = &simulator.logs[0];
    try testing.expectEqual(@as(u32, 1), log.user_messages);
    try testing.expectEqualStrings("direct", log.last_user_message[0..log.last_user_message_size]);
    try testing.expectEqual(@as(u32, 0), simulator.logs[3].reliable_failures);

    // As in Go, only the originator retransmits a user broadcast: retransmit_limit times,
    // 4 * ceil(log10(5 + 1)) = 4 deliveries on a lossless network.
    try simulator.nodes[1].queue_user_broadcast("hello all");
    simulator.run_for(5 * s);
    var received: u32 = 0;
    for (simulator.logs) |entry| received += entry.user_messages;
    try testing.expectEqual(@as(u32, 1 + 4), received);
    try testing.expectEqual(@as(u32, 0), simulator.logs[1].user_messages);

    // A reliable send to a crashed node fails.
    simulator.crash(4);
    try simulator.nodes[3].send_reliable(Simulator.address_of(4), "lost", simulator.now_ns);
    simulator.run_for(1 * s);
    try testing.expectEqual(@as(u32, 1), simulator.logs[3].reliable_failures);
}

test "simulation: long partition heals through a rejoin" {
    const simulator = try cluster(6, template(), 7);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    for (simulator.partition[3..]) |*side| side.* = 1;
    simulator.run_for(20 * s);
    // Each side declares the other dead.
    try testing.expect(simulator.state(0, 4).?.state == .dead);
    try testing.expect(simulator.state(4, 0).?.state == .dead);
    @memset(simulator.partition, 0);
    // As in Go, dead members are neither probed nor pushed to, so the halves stay apart until
    // the application rejoins (as Serf's reconnector does).
    simulator.run_for(60 * s);
    try testing.expect(!simulator.converged(.dead));
    try simulator.nodes[0].join(&.{Simulator.address_of(3)}, simulator.now_ns);
    simulator.run_for(10 * s);
    try testing.expect(simulator.converged(.dead));
}

test "simulation: a blip shorter than a probe cycle kills nobody" {
    const simulator = try cluster(6, template(), 11);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    for (simulator.partition[3..]) |*side| side.* = 1;
    simulator.run_for(s / 2);
    @memset(simulator.partition, 0);
    simulator.run_for(30 * s);
    try testing.expect(simulator.converged(.dead));
    try testing.expectEqual(@as(u32, 0), simulator.false_deaths);
}

test "simulation: a short partition heals by refutation" {
    // Two seconds can be enough for a death: the suspect broadcasts are spent during the
    // partition, confirmations shrink the timeout to ~3 s, and the suspect only learns of it when
    // probed again. Go behaves the same. Either way the cluster must heal on its own, since dead
    // members still get gossip for `gossip_to_the_dead` and refute.
    const simulator = try cluster(6, template(), 11);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    for (simulator.partition[3..]) |*side| side.* = 1;
    simulator.run_for(2 * s);
    @memset(simulator.partition, 0);
    simulator.run_for(30 * s);
    try testing.expect(simulator.converged(.dead));
}

test "simulation: lossy network still converges without false positives" {
    const simulator = try Simulator.init(testing.allocator, .{
        .node_count = 8,
        .seed = 8,
        .packet_loss_ppm = 50_000,
        .template = template(),
    });
    defer simulator.deinit();
    simulator.start_all();
    simulator.join_all();
    simulator.run_for(60 * s);
    try testing.expect(simulator.converged(.dead));
}

test "simulation: runs are deterministic" {
    var counters: [2]core.Counters = undefined;
    for (&counters) |*result| {
        const simulator = try cluster(6, template(), 9);
        defer simulator.deinit();
        simulator.run_for(30 * s);
        simulator.crash(2);
        simulator.run_for(30 * s);
        result.* = simulator.nodes[0].counters;
    }
    try testing.expectEqualDeep(counters[0], counters[1]);
}

test "simulation: user ping" {
    const simulator = try cluster(3, template(), 10);
    defer simulator.deinit();
    simulator.run_for(3 * s);
    _ = try simulator.nodes[0].ping(simulator.name(1), Simulator.address_of(1), simulator.now_ns);
    simulator.run_for(1 * s);
    try testing.expectEqual(@as(u32, 1), simulator.logs[0].pings_completed);
    simulator.crash(2);
    _ = try simulator.nodes[0].ping(simulator.name(2), Simulator.address_of(2), simulator.now_ns);
    simulator.run_for(1 * s);
    try testing.expectEqual(@as(u32, 1), simulator.logs[0].pings_failed);
}

test "simulation: restarted node refutes its death and rejoins" {
    const simulator = try cluster(5, template(), 12);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    simulator.crash(3);
    simulator.run_for(30 * s);
    try testing.expect(simulator.state(0, 3).?.state == .dead);
    simulator.restart(3, 0);
    simulator.run_for(10 * s);
    try testing.expect(simulator.converged(.dead));
    try testing.expect(simulator.nodes[3].counters.refutations >= 1);
}

test "simulation: chaos then convergence" {
    const seeds = @import("build_options").chaos_seeds;
    for (100..100 + seeds) |seed| try chaos(@intCast(seed));
}

fn chaos(seed: u64) !void {
    var options = template();
    options.dead_node_reclaim_ms = 5_000;
    const node_count = 12;
    const simulator = try Simulator.init(testing.allocator, .{
        .node_count = node_count,
        .seed = seed,
        .packet_loss_ppm = 20_000,
        .template = options,
    });
    defer simulator.deinit();
    simulator.start_all();
    simulator.join_all();
    var prng = std.Random.DefaultPrng.init(seed);
    const random = prng.random();
    var round: u32 = 0;
    while (round < 120) : (round += 1) {
        const victim = random.intRangeLessThan(u32, 1, node_count);
        switch (random.uintLessThan(u32, 10)) {
            0 => simulator.crash(victim),
            1 => if (simulator.down[victim]) simulator.restart(victim, 0),
            2 => simulator.partition[victim] = random.uintLessThan(u8, 2),
            3 => @memset(simulator.partition, 0),
            else => {},
        }
        simulator.run_for(s);
    }
    // Heal everything, bring every node back, and let the cluster settle.
    @memset(simulator.partition, 0);
    simulator.options.packet_loss_ppm = 0;
    for (1..node_count) |index| {
        if (simulator.down[index]) simulator.restart(@intCast(index), 0);
    }
    simulator.run_for(5 * s);
    // Rejoin one node at a time: a burst beyond `streams_max` is refused by design.
    for (1..node_count) |index| {
        simulator.nodes[index].join(&.{Simulator.address_of(0)}, simulator.now_ns) catch {};
        simulator.run_for(s / 5);
    }
    simulator.run_for(60 * s);
    if (!simulator.converged(.dead)) {
        std.debug.print("chaos seed {d} did not converge\n", .{seed});
        return error.NotConverged;
    }
}

// ---------------------------------------------------------------------------------------------
// Targeted scenarios: Lifeguard, fallbacks, versions, keys, labels, filters, limits.

const core_constants = @import("constants.zig");
const messages = @import("messages.zig");
const Address = @import("address.zig").Address;

test "simulation: healthy clusters never declare a live node dead" {
    const simulator = try cluster(10, template(), 20);
    defer simulator.deinit();
    simulator.run_for(120 * s);
    try testing.expect(simulator.converged(.dead));
    try testing.expectEqual(@as(u32, 0), simulator.false_deaths);
    for (simulator.nodes) |node| try testing.expectEqual(@as(u32, 0), node.health_score());
}

/// Runs eight nodes for a minute while node 7 loses 90% of what it sends. Returns how often
/// healthy nodes were declared dead, and node 7's highest health score.
fn degraded_node(seed: u64, awareness_max_multiplier: u32) !struct { false_deaths: u32, health_max: u32 } {
    // Without TCP pings, so the degradation (UDP loss) cannot be routed around: a node starved
    // of CPU would lose TCP as well, which this simulator does not model.
    var options = template();
    options.disable_tcp_pings = true;
    options.awareness_max_multiplier = awareness_max_multiplier;
    const simulator = try cluster(8, options, seed);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    simulator.loss_out_ppm[7] = 900_000;
    var health_max: u32 = 0;
    for (0..60) |_| {
        simulator.run_for(s);
        health_max = @max(health_max, simulator.nodes[7].health_score());
    }
    var false_deaths: u32 = 0;
    for (simulator.false_deaths_of[0..7]) |deaths| false_deaths += deaths;
    // Every false death of a healthy node is refuted: once node 7 recovers, the healthy nodes
    // see each other alive. (Node 7 itself may stay dead to them until it rejoins, as in Go.)
    simulator.loss_out_ppm[7] = 0;
    simulator.run_for(30 * s);
    for (0..7) |observer| for (0..7) |subject| {
        const view = simulator.state(@intCast(observer), @intCast(subject)).?;
        try testing.expectEqual(@import("constants.zig").NodeState.alive, view.state);
    };
    return .{ .false_deaths = false_deaths, .health_max = health_max };
}

test "simulation: lifeguard: a degraded node slows itself and kills fewer healthy peers" {
    // A node losing most of its packets still accuses healthy peers now and then: its
    // suspicion rarely reaches the suspect, so nobody refutes it before it declares the death,
    // and other nodes accept the death (plain SWIM, as in Go). Lifeguard cuts how often this
    // happens; it cannot stop it. Measured over 20 seeds: 202 false deaths without it, 73
    // with it.
    var with_lifeguard: u32 = 0;
    var without_lifeguard: u32 = 0;
    for (21..25) |seed| {
        const on = try degraded_node(seed, 8);
        // The degraded node notices that it is the problem (missing nacks)...
        try testing.expect(on.health_max >= 2);
        with_lifeguard += on.false_deaths;
        // ...while with awareness disabled its score cannot move.
        const off = try degraded_node(seed, 1);
        try testing.expectEqual(@as(u32, 0), off.health_max);
        without_lifeguard += off.false_deaths;
    }
    try testing.expect(with_lifeguard * 2 < without_lifeguard);
}

test "simulation: tcp fallback keeps a node with blocked inbound udp alive" {
    const simulator = try cluster(6, template(), 22);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    simulator.udp_in_blocked[3] = true;
    simulator.run_for(60 * s);
    var fallbacks: u64 = 0;
    for (simulator.nodes) |node| fallbacks += node.counters.tcp_fallback_acks;
    try testing.expect(fallbacks > 0);
    try testing.expectEqual(@as(u32, 0), simulator.false_deaths);
    try testing.expect(simulator.converged(.dead));
}

test "simulation: confirmations shorten suspicion" {
    const simulator = try cluster(10, template(), 23);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    simulator.crash(9);
    // Without confirmations the timeout would be the maximum: 6 * 4 * log10(10) s = 24 s.
    // Independent suspicions from several probers shrink it toward the 4 s minimum.
    var elapsed_s: u32 = 0;
    while (elapsed_s < 30 and !simulator.converged(.dead)) : (elapsed_s += 1) simulator.run_for(s);
    try testing.expect(simulator.converged(.dead));
    try testing.expect(elapsed_s >= 4);
    try testing.expect(elapsed_s <= 15);
}

test "simulation: an address conflict is reported, not applied" {
    const simulator = try cluster(4, template(), 24);
    defer simulator.deinit();
    simulator.run_for(5 * s);
    // Someone claims node-1's name from another address.
    var buffer: [256]u8 = undefined;
    const impostor = try messages.encode_message(&buffer, &messages.Alive{
        .incarnation = 100,
        .node = simulator.name(1),
        .addr = &.{ 10, 9, 9, 9 },
        .port = 7946,
        .vsn = messages.Vsn.init(.{ 1, 5, 2, 0, 0, 0 }),
    });
    simulator.nodes[0].receive_packet(Address.ip4(.{ 10, 9, 9, 9 }, 7946), impostor, simulator.now_ns);
    simulator.run_for(s);
    try testing.expectEqual(@as(u32, 1), simulator.logs[0].conflicts);
    try testing.expect(simulator.state(0, 1).?.address.eql(Simulator.address_of(1)));
    try testing.expect(simulator.converged(.dead));
}

fn mixed_versions(index: u32, options: *core.Options) void {
    options.protocol_version = if (index % 2 == 0) 1 else 5;
}

test "simulation: mixed protocol versions with encryption" {
    var options = template();
    options.secret_key = "0123456789abcdef";
    const simulator = try Simulator.init(testing.allocator, .{
        .node_count = 6,
        .seed = 25,
        .template = options,
        .customize = mixed_versions,
    });
    defer simulator.deinit();
    simulator.start_all();
    simulator.join_all();
    simulator.run_for(10 * s);
    try testing.expect(simulator.converged(.dead));
    for (simulator.nodes) |node| try testing.expectEqual(@as(u64, 0), node.counters.packets_rejected);
}

fn refuse_node_3(_: *anyopaque, node: *const core.Member) bool {
    return !std.mem.eql(u8, node.name(), "node-3");
}

var filter_context: u8 = 0;

fn filtered(index: u32, options: *core.Options) void {
    if (index == 0) options.alive_filter = .{ .context = &filter_context, .allow = refuse_node_3 };
}

test "simulation: alive filter keeps a node out of one member's view" {
    const simulator = try Simulator.init(testing.allocator, .{
        .node_count = 5,
        .seed = 26,
        .template = template(),
        .customize = filtered,
    });
    defer simulator.deinit();
    simulator.start_all();
    simulator.join_all();
    simulator.run_for(10 * s);
    try testing.expect(simulator.state(0, 3) == null);
    try testing.expect(simulator.nodes[0].counters.members_refused > 0);
    try testing.expect(simulator.state(1, 3).?.state == .alive);
}

test "simulation: user state is exchanged during push/pull" {
    const simulator = try Simulator.init(testing.allocator, .{ .node_count = 3, .seed = 27, .template = template() });
    defer simulator.deinit();
    for (simulator.nodes) |node| try node.set_local_state("app-state");
    simulator.start_all();
    simulator.join_all();
    simulator.run_for(2 * s);
    // Joins exchange state both ways: node 0 hears from both joiners, each joiner from node 0.
    try testing.expectEqual(@as(u32, 2), simulator.logs[0].remote_states);
    try testing.expectEqual(@as(u32, 1), simulator.logs[1].remote_states);
    try testing.expectEqual(@as(u32, 1), simulator.logs[2].remote_states);
}

test "simulation: rolling key rotation without disruption" {
    const key_old = "0123456789abcdef";
    const key_new = "fedcba9876543210";
    var options = template();
    options.secret_key = key_old;
    const simulator = try cluster(5, options, 28);
    defer simulator.deinit();
    simulator.run_for(5 * s);

    // Install the new key everywhere, switch primaries one node at a time, then retire the old.
    for (simulator.nodes) |node| try node.keyring.?.add(key_new);
    simulator.run_for(2 * s);
    for (simulator.nodes) |node| {
        try node.keyring.?.use(key_new);
        simulator.run_for(s);
    }
    for (simulator.nodes) |node| try node.keyring.?.remove(key_old);
    simulator.run_for(10 * s);
    try testing.expect(simulator.converged(.dead));
    try testing.expectEqual(@as(u32, 0), simulator.false_deaths);
    for (simulator.nodes) |node| try testing.expectEqual(@as(u64, 0), node.counters.packets_rejected);
}

fn two_labels(index: u32, options: *core.Options) void {
    options.label = if (index < 3) "blue" else "green";
}

test "simulation: labels keep clusters apart" {
    const simulator = try Simulator.init(testing.allocator, .{
        .node_count = 6,
        .seed = 29,
        .template = template(),
        .customize = two_labels,
    });
    defer simulator.deinit();
    simulator.start_all();
    simulator.join_all(); // Everyone tries node 0: the green nodes must fail.
    simulator.run_for(5 * s);
    for (simulator.logs[3..]) |log| try testing.expectEqual(@as(u32, 0), log.join_contacted);
    for (simulator.nodes[4..]) |node| try node.join(&.{Simulator.address_of(3)}, simulator.now_ns);
    simulator.run_for(10 * s);
    for (0..6) |observer| {
        for (0..6) |subject| {
            const same = (observer < 3) == (subject < 3);
            const view = simulator.state(@intCast(observer), @intCast(subject));
            if (same) try testing.expect(view.?.state == .alive) else try testing.expect(view == null);
        }
    }
}

fn small_table(index: u32, options: *core.Options) void {
    if (index == 0) options.members_max = 4;
}

test "simulation: a full member table refuses newcomers and keeps working" {
    const simulator = try Simulator.init(testing.allocator, .{
        .node_count = 8,
        .seed = 30,
        .template = template(),
        .customize = small_table,
    });
    defer simulator.deinit();
    simulator.start_all();
    simulator.join_all();
    simulator.run_for(30 * s);
    try testing.expect(simulator.nodes[0].counters.members_refused > 0);
    try testing.expectEqual(@as(u32, 4), simulator.nodes[0].members.count());
    // Everyone else sees the whole cluster, node 0 included.
    for (1..8) |observer| {
        for (0..8) |subject| try testing.expect(simulator.state(@intCast(observer), @intCast(subject)).?.state == .alive);
    }
    try testing.expectEqual(@as(u32, 0), simulator.false_deaths);
}
