// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! A port of HashiCorp memberlist: SWIM gossip membership and failure detection, with
//! Lifeguard extensions, wire-compatible with the Go implementation.
//!
//! Most applications create a `Node`: a cluster member running on real sockets, safe to call
//! from any thread. Applications with their own event loop can drive the Sans-I/O protocol
//! core directly through `core`.

const node = @import("node.zig");
const core_module = @import("core.zig");
const constants = @import("constants.zig");

pub const Node = node.Node;
pub const Options = node.Options;
pub const Error = node.Error;
pub const Stats = node.Stats;
pub const Event = core_module.Event;
pub const Member = core_module.Member;
pub const MemberState = constants.NodeState;
pub const Address = @import("address.zig").Address;

/// The Sans-I/O protocol core, for applications that run their own event loop: feed it
/// packets, stream bytes and the time, and carry out the packets, stream commands and events
/// it returns. It never blocks, allocates only in `init`, and is not thread-safe.
pub const core = struct {
    pub const Memberlist = core_module.Memberlist;
    pub const Options = core_module.Options;
    pub const InitError = core_module.InitError;
    pub const AliveFilter = core_module.AliveFilter;
    pub const Event = core_module.Event;
    pub const OutPacket = core_module.OutPacket;
    pub const StreamCommand = core_module.StreamCommand;
    pub const StreamId = core_module.StreamId;
    pub const Counters = core_module.Counters;
};

test {
    _ = @import("constants.zig");
    _ = @import("msgpack.zig");
    _ = @import("messages.zig");
    _ = @import("lzw.zig");
    _ = @import("security.zig");
    _ = @import("packet.zig");
    _ = @import("timing.zig");
    _ = @import("broadcast_queue.zig");
    _ = @import("members.zig");
    _ = @import("fifo.zig");
    _ = @import("stream.zig");
    _ = @import("core.zig");
    _ = @import("node.zig");
    _ = @import("node_test.zig");
    _ = @import("simulation_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("address.zig");
}
