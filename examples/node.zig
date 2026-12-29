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
const Memberlist = memberlist.Memberlist;
const Driver = memberlist.driver.Driver;

const Arguments = struct {
    name: []const u8 = "zig-node",
    bind: Address = Address.ip4(.{ 127, 0, 0, 1 }, 7946),
    join: ?Address = null,
    key: ?[]const u8 = null,
    label: []const u8 = "",
    leave_after_s: ?u32 = null,
    run_for_s: ?u32 = null,
};

fn parse_address(text: []const u8) !Address {
    const ip = try std.Io.net.IpAddress.parseLiteral(text);
    return memberlist.driver.from_ip(ip);
}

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
            result.bind = try parse_address(value);
        } else if (std.mem.eql(u8, flag, "--join")) {
            result.join = try parse_address(value);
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

fn print_event(context: ?*anyopaque, list: *Memberlist, event: memberlist.core.Event) void {
    _ = context;
    switch (event) {
        .member_joined => |node| std.debug.print("joined {s} {f}\n", .{ node.name(), node.address }),
        .member_left => |node| std.debug.print("left {s} ({s})\n", .{ node.name(), @tagName(node.state) }),
        .member_updated => |node| std.debug.print("updated {s}\n", .{node.name()}),
        .join_completed => |join| std.debug.print("join completed: {d}/{d}\n", .{ join.contacted, join.attempted }),
        .leave_completed => std.debug.print("leave completed\n", .{}),
        .user_message => |bytes| std.debug.print("user message: {s}\n", .{bytes}),
        else => {},
    }
    _ = list;
}

fn schedule(io: std.Io, driver: *Driver, arguments: Arguments) void {
    if (arguments.leave_after_s) |seconds| {
        io.sleep(.fromSeconds(seconds), .awake) catch return;
        driver.submit(.leave) catch return;
        io.sleep(.fromSeconds(2), .awake) catch return;
        driver.submit(.stop) catch return;
        return;
    }
    if (arguments.run_for_s) |seconds| {
        io.sleep(.fromSeconds(seconds), .awake) catch return;
        driver.submit(.stop) catch return;
    }
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var key_buffer: [32]u8 = undefined;
    const arguments = try parse_arguments(args, &key_buffer);

    var seed: [32]u8 = undefined;
    try io.randomSecure(&seed);

    const list = try gpa.create(Memberlist);
    defer gpa.destroy(list);
    try list.init(gpa, .{
        .name = arguments.name,
        .advertise = arguments.bind,
        .seed = seed,
        .secret_key = arguments.key,
        .label = arguments.label,
        .members_max = 256,
    });
    defer list.deinit();

    var driver: Driver = undefined;
    try driver.init(io, gpa, list, .{ .on_event = print_event }, .{ .bind = arguments.bind });
    defer driver.deinit();

    var scheduler = try io.concurrent(schedule, .{ io, &driver, arguments });
    defer scheduler.cancel(io);
    const seeds: []const Address = if (arguments.join) |*address| address[0..1] else &.{};
    try driver.run(seeds);

    var members = list.members_iterator();
    std.debug.print("final members:", .{});
    while (members.next()) |node| std.debug.print(" {s}={s}", .{ node.name(), @tagName(node.state) });
    std.debug.print("\n", .{});
}
