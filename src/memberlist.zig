// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! A port of HashiCorp memberlist: SWIM gossip membership and failure detection, with
//! Lifeguard extensions, wire-compatible with the Go implementation.

pub const constants = @import("constants.zig");
pub const msgpack = @import("msgpack.zig");
pub const messages = @import("messages.zig");
pub const lzw = @import("lzw.zig");
pub const security = @import("security.zig");
pub const packet = @import("packet.zig");
pub const timing = @import("timing.zig");
pub const broadcast_queue = @import("broadcast_queue.zig");
pub const members = @import("members.zig");
pub const fifo = @import("fifo.zig");
pub const stream = @import("stream.zig");
pub const core = @import("core.zig");
pub const Memberlist = core.Memberlist;
pub const driver = @import("driver.zig");
pub const Address = @import("address.zig").Address;

test {
    _ = constants;
    _ = msgpack;
    _ = messages;
    _ = lzw;
    _ = security;
    _ = packet;
    _ = timing;
    _ = broadcast_queue;
    _ = members;
    _ = fifo;
    _ = stream;
    _ = core;
    _ = driver;
    _ = @import("simulation_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("address.zig");
}
