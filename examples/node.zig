// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! A memberlist node over real sockets.
//!
//!     memberlist-node --name a --bind 127.0.0.1:7946 [--join 127.0.0.1:7947]
//!                     [--key HEX] [--label L] [--leave-after SECONDS] [--run-for SECONDS]
//!
//! Prints membership changes. Interoperates with HashiCorp's Go memberlist.

const std = @import("std");
const memberlist = @import("memberlist");

const Address = memberlist.Address;
const Node = memberlist.Node;

const Arguments = struct {
    name: []const u8 = "zig-node",
    bind: Address = Address.ip4(.{ 127, 0, 0, 1 }, 7946),
    join: ?Address = null,
    key: ?[]const u8 = null,
    label: []const u8 = "",
    leave_after_s: ?u32 = null,
    run_for_s: ?u32 = null,
};

fn parse_arguments(args: []const [:0]const u8, key_buffer: []u8) !Arguments {
    var result: Arguments = .{};
    var index: usize = 1;
    while (index < args.len) : (index += 2) {
        if (index + 1 >= args.len) return error.MissingValue;
        const flag = args[index];
        const value = args[index + 1];
        if (std.mem.eql(u8, flag, "--name")) {
            result.name = value;
        } else if (std.mem.eql(u8, flag, "--bind")) {
            result.bind = try Address.parse(value);
        } else if (std.mem.eql(u8, flag, "--join")) {
            result.join = try Address.parse(value);
        } else if (std.mem.eql(u8, flag, "--key")) {
            result.key = try std.fmt.hexToBytes(key_buffer, value);
        } else if (std.mem.eql(u8, flag, "--label")) {
            result.label = value;
        } else if (std.mem.eql(u8, flag, "--leave-after")) {
            result.leave_after_s = try std.fmt.parseInt(u32, value, 10);
        } else if (std.mem.eql(u8, flag, "--run-for")) {
            result.run_for_s = try std.fmt.parseInt(u32, value, 10);
        } else {
            return error.UnknownFlag;
        }
    }
    return result;
}

/// Runs on its own thread, at its own pace, until the node stops.
fn print_events(node: *Node) void {
    while (node.next_event() catch return) |event| switch (event) {
        .member_joined => |member| std.debug.print("joined {s} {f}\n", .{ member.name(), member.address }),
        .member_left => |member| std.debug.print("left {s} ({s})\n", .{ member.name(), @tagName(member.state) }),
        .member_updated => |member| std.debug.print("updated {s}\n", .{member.name()}),
        .user_message => |bytes| std.debug.print("user message: {s}\n", .{bytes}),
        else => {},
    };
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var key_buffer: [32]u8 = undefined;
    const arguments = try parse_arguments(args, &key_buffer);

    var seed: [32]u8 = undefined;
    try io.randomSecure(&seed);

    const node = try gpa.create(Node);
    defer gpa.destroy(node);
    try node.init(io, gpa, .{
        .bind = arguments.bind,
        .memberlist = .{
            .name = arguments.name,
            .advertise = arguments.bind,
            .seed = seed,
            .secret_key = arguments.key,
            .label = arguments.label,
            .members_max = 256,
        },
    });
    defer node.deinit();
    try node.start();

    var printer = try io.concurrent(print_events, .{node});
    if (arguments.join) |seed_address| {
        const contacted = try node.join(&.{seed_address});
        std.debug.print("join completed: {d}/1\n", .{contacted});
    }

    if (arguments.leave_after_s) |seconds| {
        try io.sleep(.fromSeconds(seconds), .awake);
        node.leave(5_000) catch |err| std.debug.print("leave: {s}\n", .{@errorName(err)});
        std.debug.print("leave completed\n", .{});
    } else if (arguments.run_for_s) |seconds| {
        try io.sleep(.fromSeconds(seconds), .awake);
    } else {
        // Run until killed.
        while (true) try io.sleep(.fromSeconds(3600), .awake);
    }

    var buffer: [256]memberlist.Member = undefined;
    const members = try node.members(&buffer);
    std.debug.print("final members:", .{});
    for (members) |member| std.debug.print(" {s}={s}", .{ member.name(), @tagName(member.state) });
    std.debug.print("\n", .{});

    // Stop first, so the printer sees the end of the events, then wait for it.
    node.stop();
    printer.await(io);
}
