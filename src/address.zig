// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! A peer address: an IPv4 or IPv6 address and a port, stored inline (no allocation).

const std = @import("std");
const assert = std.debug.assert;

pub const Address = struct {
    /// IPv4 addresses use the first four bytes; the rest are zero.
    ip: [16]u8 = @splat(0),
    family: Family = .ip4,
    port: u16 = 0,

    pub const Family = enum(u8) { ip4, ip6 };

    pub fn ip4(bytes: [4]u8, port: u16) Address {
        var address: Address = .{ .family = .ip4, .port = port };
        address.ip[0..4].* = bytes;
        return address;
    }

    pub fn ip6(bytes: [16]u8, port: u16) Address {
        return .{ .ip = bytes, .family = .ip6, .port = port };
    }

    /// Builds an address from the raw IP bytes carried in a message (Go `net.IP`). An IPv4
    /// address in IPv6-mapped form (::ffff:a.b.c.d, which is how Go's `net.ParseIP` stores IPv4)
    /// is canonicalized to IPv4, so a node has a single identity regardless of spelling.
    /// Returns null for any length other than 4 or 16.
    pub fn from_wire(wire: []const u8, port: u16) ?Address {
        if (wire.len == 4) {
            return ip4(wire[0..4].*, port);
        }
        if (wire.len == 16) {
            const mapped_prefix = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff };
            if (std.mem.eql(u8, wire[0..12], &mapped_prefix)) {
                return ip4(wire[12..16].*, port);
            }
            return ip6(wire[0..16].*, port);
        }
        return null;
    }

    /// The IP bytes as they go on the wire: 4 bytes for IPv4, 16 for IPv6.
    /// Parses "1.2.3.4:7946" or "[::1]:7946".
    pub fn parse(text: []const u8) error{AddressInvalid}!Address {
        const ip = std.Io.net.IpAddress.parseLiteral(text) catch return error.AddressInvalid;
        return switch (ip) {
            .ip4 => |v4| Address.ip4(v4.bytes, v4.port),
            .ip6 => |v6| Address.from_wire(&v6.bytes, v6.port).?,
        };
    }

    pub fn ip_bytes(address: *const Address) []const u8 {
        return switch (address.family) {
            .ip4 => address.ip[0..4],
            .ip6 => address.ip[0..16],
        };
    }

    pub fn eql(a: Address, b: Address) bool {
        if (a.family != b.family) return false;
        if (a.port != b.port) return false;
        return std.mem.eql(u8, a.ip_bytes(), b.ip_bytes());
    }

    pub fn eql_ip(a: Address, b: Address) bool {
        if (a.family != b.family) return false;
        return std.mem.eql(u8, a.ip_bytes(), b.ip_bytes());
    }

    pub fn format(address: Address, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        switch (address.family) {
            .ip4 => try writer.print("{d}.{d}.{d}.{d}:{d}", .{
                address.ip[0], address.ip[1], address.ip[2], address.ip[3], address.port,
            }),
            .ip6 => {
                try writer.writeAll("[");
                var index: u32 = 0;
                while (index < 16) : (index += 2) {
                    if (index > 0) try writer.writeAll(":");
                    const group = std.mem.readInt(u16, address.ip[index..][0..2], .big);
                    try writer.print("{x}", .{group});
                }
                try writer.print("]:{d}", .{address.port});
            },
        }
    }
};

const testing = std.testing;

test "from_wire canonicalizes v4-mapped addresses" {
    const mapped = [_]u8{0} ** 10 ++ [_]u8{ 0xff, 0xff, 10, 0, 0, 1 };
    const address = Address.from_wire(&mapped, 7946).?;
    try testing.expectEqual(Address.Family.ip4, address.family);
    try testing.expect(address.eql(Address.ip4(.{ 10, 0, 0, 1 }, 7946)));
    try testing.expectEqual(@as(usize, 4), address.ip_bytes().len);
}

test "from_wire rejects bad lengths and keeps ipv6" {
    try testing.expect(Address.from_wire(&.{ 1, 2, 3 }, 1) == null);
    const loopback = [_]u8{0} ** 15 ++ [_]u8{1};
    const address = Address.from_wire(&loopback, 1).?;
    try testing.expectEqual(Address.Family.ip6, address.family);
    try testing.expect(!address.eql(Address.ip4(.{ 0, 0, 0, 1 }, 1)));
}

test "parse" {
    try testing.expect((try Address.parse("10.0.0.5:7946")).eql(Address.ip4(.{ 10, 0, 0, 5 }, 7946)));
    var loopback: [16]u8 = @splat(0);
    loopback[15] = 1;
    try testing.expect((try Address.parse("[::1]:7947")).eql(Address.ip6(loopback, 7947)));
    try testing.expectError(error.AddressInvalid, Address.parse("nope"));
}
