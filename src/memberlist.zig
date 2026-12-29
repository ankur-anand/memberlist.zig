//! A port of HashiCorp memberlist: SWIM gossip membership and failure detection, with
//! Lifeguard extensions, wire-compatible with the Go implementation.

pub const constants = @import("constants.zig");
pub const msgpack = @import("msgpack.zig");

test {
    _ = constants;
    _ = msgpack;
}
