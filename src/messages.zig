// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! Protocol message bodies, encoded and decoded exactly as HashiCorp memberlist does.
//!
//! Each struct mirrors a Go struct field for field. Encoding emits keys in sorted order and
//! omits `omitempty` fields that are zero, which reproduces Go's bytes exactly (checked against
//! golden vectors in testdata/go_vectors.txt). Decoding accepts keys in any order, ignores
//! unknown keys, and leaves missing fields at their zero value, as go-msgpack does.
//!
//! Decoded slices alias the input buffer: they are valid only as long as that buffer is.

const std = @import("std");
const assert = std.debug.assert;

const constants = @import("constants.zig");
const msgpack = @import("msgpack.zig");

const MessageType = constants.MessageType;
const NodeState = constants.NodeState;
const Encoder = msgpack.Encoder;
const Decoder = msgpack.Decoder;
const EncodeError = msgpack.EncodeError;
const DecodeError = msgpack.DecodeError;

/// The protocol/delegate version vector: [pmin, pmax, pcur, dmin, dmax, dcur].
/// Go treats it as a variable-length byte slice and checks its length before use, so the
/// wire length is kept alongside the (at most six) bytes we care about.
pub const Vsn = struct {
    bytes: [constants.vsn_size]u8 = @splat(0),
    /// Length on the wire, saturated at 255. May be shorter than 6 for very old peers.
    size: u8 = 0,

    pub fn init(versions: [constants.vsn_size]u8) Vsn {
        return .{ .bytes = versions, .size = constants.vsn_size };
    }

    pub fn complete(vsn: Vsn) bool {
        return vsn.size >= constants.vsn_size;
    }

    pub fn slice(vsn: *const Vsn) []const u8 {
        return vsn.bytes[0..@min(vsn.size, constants.vsn_size)];
    }

    pub fn protocol_min(vsn: Vsn) u8 {
        return vsn.bytes[0];
    }
    pub fn protocol_max(vsn: Vsn) u8 {
        return vsn.bytes[1];
    }
    pub fn protocol_current(vsn: Vsn) u8 {
        return vsn.bytes[2];
    }
    pub fn delegate_min(vsn: Vsn) u8 {
        return vsn.bytes[3];
    }
    pub fn delegate_max(vsn: Vsn) u8 {
        return vsn.bytes[4];
    }
    pub fn delegate_current(vsn: Vsn) u8 {
        return vsn.bytes[5];
    }

    fn encode(vsn: *const Vsn, encoder: *Encoder) EncodeError!void {
        try encoder.bytes_or_nil(vsn.slice());
    }

    fn decode(decoder: *Decoder) DecodeError!Vsn {
        var vsn: Vsn = .{};
        const size = try decoder.bytes_into(&vsn.bytes);
        vsn.size = @intCast(@min(size, std.math.maxInt(u8)));
        return vsn;
    }
};

pub const Ping = struct {
    seq_no: u32 = 0,
    /// The intended recipient, so a restarted node with a new name can reject the ping.
    node: []const u8 = "",
    /// Where to send the ack. Optional: older peers reply to the packet's source address.
    source_addr: []const u8 = "",
    source_port: u16 = 0,
    source_node: []const u8 = "",

    pub const message_type: MessageType = .ping;

    pub fn encode(ping: *const Ping, encoder: *Encoder) EncodeError!void {
        const omit_addr = ping.source_addr.len == 0;
        const omit_port = ping.source_port == 0;
        const omit_node = ping.source_node.len == 0;
        const count: u32 = 2 + @as(u32, @intFromBool(!omit_addr)) +
            @intFromBool(!omit_port) + @intFromBool(!omit_node);
        try encoder.map_header(count);
        try encoder.string("Node");
        try encoder.string(ping.node);
        try encoder.string("SeqNo");
        try encoder.uint(ping.seq_no);
        if (!omit_addr) {
            try encoder.string("SourceAddr");
            try encoder.string(ping.source_addr);
        }
        if (!omit_node) {
            try encoder.string("SourceNode");
            try encoder.string(ping.source_node);
        }
        if (!omit_port) {
            try encoder.string("SourcePort");
            try encoder.uint(ping.source_port);
        }
    }

    pub fn decode(decoder: *Decoder) DecodeError!Ping {
        var ping: Ping = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "SeqNo")) {
                ping.seq_no = try decoder.uint(u32);
            } else if (eql(key, "Node")) {
                ping.node = try decoder.string();
            } else if (eql(key, "SourceAddr")) {
                ping.source_addr = try decoder.string();
            } else if (eql(key, "SourcePort")) {
                ping.source_port = try decoder.uint(u16);
            } else if (eql(key, "SourceNode")) {
                ping.source_node = try decoder.string();
            } else {
                try decoder.skip();
            }
        }
        return ping;
    }
};

pub const IndirectPing = struct {
    seq_no: u32 = 0,
    target: []const u8 = "",
    port: u16 = 0,
    node: []const u8 = "",
    /// Whether the requester wants a nack if the target does not answer.
    nack: bool = false,
    source_addr: []const u8 = "",
    source_port: u16 = 0,
    source_node: []const u8 = "",

    pub const message_type: MessageType = .indirect_ping;

    pub fn encode(ping: *const IndirectPing, encoder: *Encoder) EncodeError!void {
        const omit_addr = ping.source_addr.len == 0;
        const omit_port = ping.source_port == 0;
        const omit_node = ping.source_node.len == 0;
        const count: u32 = 5 + @as(u32, @intFromBool(!omit_addr)) +
            @intFromBool(!omit_port) + @intFromBool(!omit_node);
        try encoder.map_header(count);
        try encoder.string("Nack");
        try encoder.boolean(ping.nack);
        try encoder.string("Node");
        try encoder.string(ping.node);
        try encoder.string("Port");
        try encoder.uint(ping.port);
        try encoder.string("SeqNo");
        try encoder.uint(ping.seq_no);
        if (!omit_addr) {
            try encoder.string("SourceAddr");
            try encoder.string(ping.source_addr);
        }
        if (!omit_node) {
            try encoder.string("SourceNode");
            try encoder.string(ping.source_node);
        }
        if (!omit_port) {
            try encoder.string("SourcePort");
            try encoder.uint(ping.source_port);
        }
        try encoder.string("Target");
        try encoder.bytes_or_nil(ping.target);
    }

    pub fn decode(decoder: *Decoder) DecodeError!IndirectPing {
        var ping: IndirectPing = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "SeqNo")) {
                ping.seq_no = try decoder.uint(u32);
            } else if (eql(key, "Target")) {
                ping.target = try decoder.string();
            } else if (eql(key, "Port")) {
                ping.port = try decoder.uint(u16);
            } else if (eql(key, "Node")) {
                ping.node = try decoder.string();
            } else if (eql(key, "Nack")) {
                ping.nack = try decoder.boolean();
            } else if (eql(key, "SourceAddr")) {
                ping.source_addr = try decoder.string();
            } else if (eql(key, "SourcePort")) {
                ping.source_port = try decoder.uint(u16);
            } else if (eql(key, "SourceNode")) {
                ping.source_node = try decoder.string();
            } else {
                try decoder.skip();
            }
        }
        return ping;
    }
};

pub const Ack = struct {
    seq_no: u32 = 0,
    payload: []const u8 = "",

    pub const message_type: MessageType = .ack_resp;

    pub fn encode(ack: *const Ack, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(2);
        try encoder.string("Payload");
        try encoder.bytes_or_nil(ack.payload);
        try encoder.string("SeqNo");
        try encoder.uint(ack.seq_no);
    }

    pub fn decode(decoder: *Decoder) DecodeError!Ack {
        var ack: Ack = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "SeqNo")) {
                ack.seq_no = try decoder.uint(u32);
            } else if (eql(key, "Payload")) {
                ack.payload = try decoder.string();
            } else {
                try decoder.skip();
            }
        }
        return ack;
    }
};

pub const Nack = struct {
    seq_no: u32 = 0,

    pub const message_type: MessageType = .nack_resp;

    pub fn encode(nack: *const Nack, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(1);
        try encoder.string("SeqNo");
        try encoder.uint(nack.seq_no);
    }

    pub fn decode(decoder: *Decoder) DecodeError!Nack {
        var nack: Nack = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "SeqNo")) {
                nack.seq_no = try decoder.uint(u32);
            } else {
                try decoder.skip();
            }
        }
        return nack;
    }
};

/// Sent over a stream to relay a failure from the remote end.
pub const Err = struct {
    message: []const u8 = "",

    pub const message_type: MessageType = .err;

    pub fn encode(err: *const Err, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(1);
        try encoder.string("Error");
        try encoder.string(err.message);
    }

    pub fn decode(decoder: *Decoder) DecodeError!Err {
        var err: Err = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "Error")) {
                err.message = try decoder.string();
            } else {
                try decoder.skip();
            }
        }
        return err;
    }
};

/// Shared shape of suspect and dead: an accusation about `node` at `incarnation` by `from`.
/// A dead message whose `node` equals `from` is a graceful leave.
fn Accusation(comptime tag: MessageType) type {
    return struct {
        incarnation: u32 = 0,
        node: []const u8 = "",
        from: []const u8 = "",

        const Self = @This();
        pub const message_type: MessageType = tag;

        pub fn encode(accusation: *const Self, encoder: *Encoder) EncodeError!void {
            try encoder.map_header(3);
            try encoder.string("From");
            try encoder.string(accusation.from);
            try encoder.string("Incarnation");
            try encoder.uint(accusation.incarnation);
            try encoder.string("Node");
            try encoder.string(accusation.node);
        }

        pub fn decode(decoder: *Decoder) DecodeError!Self {
            var accusation: Self = .{};
            var count = try decoder.map_header();
            while (count > 0) : (count -= 1) {
                const key = try decoder.string();
                if (eql(key, "Incarnation")) {
                    accusation.incarnation = try decoder.uint(u32);
                } else if (eql(key, "Node")) {
                    accusation.node = try decoder.string();
                } else if (eql(key, "From")) {
                    accusation.from = try decoder.string();
                } else {
                    try decoder.skip();
                }
            }
            return accusation;
        }
    };
}

pub const Suspect = Accusation(.suspect);
pub const Dead = Accusation(.dead);

pub const Alive = struct {
    incarnation: u32 = 0,
    node: []const u8 = "",
    addr: []const u8 = "",
    port: u16 = 0,
    meta: []const u8 = "",
    vsn: Vsn = .{},

    pub const message_type: MessageType = .alive;

    pub fn encode(alive: *const Alive, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(6);
        try encoder.string("Addr");
        try encoder.bytes_or_nil(alive.addr);
        try encoder.string("Incarnation");
        try encoder.uint(alive.incarnation);
        try encoder.string("Meta");
        try encoder.bytes_or_nil(alive.meta);
        try encoder.string("Node");
        try encoder.string(alive.node);
        try encoder.string("Port");
        try encoder.uint(alive.port);
        try encoder.string("Vsn");
        try alive.vsn.encode(encoder);
    }

    pub fn decode(decoder: *Decoder) DecodeError!Alive {
        var alive: Alive = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "Incarnation")) {
                alive.incarnation = try decoder.uint(u32);
            } else if (eql(key, "Node")) {
                alive.node = try decoder.string();
            } else if (eql(key, "Addr")) {
                alive.addr = try decoder.string();
            } else if (eql(key, "Port")) {
                alive.port = try decoder.uint(u16);
            } else if (eql(key, "Meta")) {
                alive.meta = try decoder.string();
            } else if (eql(key, "Vsn")) {
                alive.vsn = try Vsn.decode(decoder);
            } else {
                try decoder.skip();
            }
        }
        return alive;
    }
};

/// Opens a push/pull exchange: how many node states follow, and how many bytes of opaque
/// user (delegate) state follow those.
pub const PushPullHeader = struct {
    nodes: u32 = 0,
    user_state_size: u32 = 0,
    join: bool = false,

    pub const message_type: MessageType = .push_pull;

    pub fn encode(header: *const PushPullHeader, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(3);
        try encoder.string("Join");
        try encoder.boolean(header.join);
        try encoder.string("Nodes");
        try encoder.int(header.nodes);
        try encoder.string("UserStateLen");
        try encoder.int(header.user_state_size);
    }

    pub fn decode(decoder: *Decoder) DecodeError!PushPullHeader {
        var header: PushPullHeader = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "Nodes")) {
                header.nodes = try decoder.uint(u32);
            } else if (eql(key, "UserStateLen")) {
                header.user_state_size = try decoder.uint(u32);
            } else if (eql(key, "Join")) {
                header.join = try decoder.boolean();
            } else {
                try decoder.skip();
            }
        }
        return header;
    }
};

/// Precedes a user message sent over a stream (`SendReliable`).
pub const UserMessageHeader = struct {
    user_message_size: u32 = 0,

    pub const message_type: MessageType = .user;

    pub fn encode(header: *const UserMessageHeader, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(1);
        try encoder.string("UserMsgLen");
        try encoder.int(header.user_message_size);
    }

    pub fn decode(decoder: *Decoder) DecodeError!UserMessageHeader {
        var header: UserMessageHeader = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "UserMsgLen")) {
                header.user_message_size = try decoder.uint(u32);
            } else {
                try decoder.skip();
            }
        }
        return header;
    }
};

/// One member's state in a push/pull exchange.
pub const PushNodeState = struct {
    name: []const u8 = "",
    addr: []const u8 = "",
    port: u16 = 0,
    meta: []const u8 = "",
    incarnation: u32 = 0,
    state: NodeState = .alive,
    vsn: Vsn = .{},

    pub fn encode(node: *const PushNodeState, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(7);
        try encoder.string("Addr");
        try encoder.bytes_or_nil(node.addr);
        try encoder.string("Incarnation");
        try encoder.uint(node.incarnation);
        try encoder.string("Meta");
        try encoder.bytes_or_nil(node.meta);
        try encoder.string("Name");
        try encoder.string(node.name);
        try encoder.string("Port");
        try encoder.uint(node.port);
        try encoder.string("State");
        try encoder.int(@intFromEnum(node.state));
        try encoder.string("Vsn");
        try node.vsn.encode(encoder);
    }

    pub fn decode(decoder: *Decoder) DecodeError!PushNodeState {
        var node: PushNodeState = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "Name")) {
                node.name = try decoder.string();
            } else if (eql(key, "Addr")) {
                node.addr = try decoder.string();
            } else if (eql(key, "Port")) {
                node.port = try decoder.uint(u16);
            } else if (eql(key, "Meta")) {
                node.meta = try decoder.string();
            } else if (eql(key, "Incarnation")) {
                node.incarnation = try decoder.uint(u32);
            } else if (eql(key, "State")) {
                const state = try decoder.uint(u8);
                if (state > @intFromEnum(NodeState.left)) return error.Invalid;
                node.state = @enumFromInt(state);
            } else if (eql(key, "Vsn")) {
                node.vsn = try Vsn.decode(decoder);
            } else {
                try decoder.skip();
            }
        }
        return node;
    }
};

/// Wraps a compressed payload. The payload is itself a complete message (type byte first).
pub const Compress = struct {
    algo: u8 = constants.compression_algo_lzw,
    buf: []const u8 = "",

    pub const message_type: MessageType = .compress;

    pub fn encode(compress: *const Compress, encoder: *Encoder) EncodeError!void {
        try encoder.map_header(2);
        try encoder.string("Algo");
        try encoder.uint(compress.algo);
        try encoder.string("Buf");
        try encoder.bytes_or_nil(compress.buf);
    }

    pub fn decode(decoder: *Decoder) DecodeError!Compress {
        var compress: Compress = .{};
        var count = try decoder.map_header();
        while (count > 0) : (count -= 1) {
            const key = try decoder.string();
            if (eql(key, "Algo")) {
                compress.algo = try decoder.uint(u8);
            } else if (eql(key, "Buf")) {
                compress.buf = try decoder.string();
            } else {
                try decoder.skip();
            }
        }
        return compress;
    }
};

/// Encodes `[type byte][msgpack body]`, the framing of every packet-plane message.
pub fn encode_message(buffer: []u8, message: anytype) EncodeError![]u8 {
    const Message = @TypeOf(message.*);
    var encoder = Encoder.init(buffer);
    try encoder.write_byte(@intFromEnum(Message.message_type));
    try message.encode(&encoder);
    return encoder.written();
}

/// Decodes a message body (the bytes after the type byte). Trailing bytes are ignored, as Go
/// decodes one value and stops.
pub fn decode_body(comptime Message: type, body: []const u8) DecodeError!Message {
    var decoder = Decoder.init(body);
    return Message.decode(&decoder);
}

fn eql(a: []const u8, b: []const u8) bool {
    return std.mem.eql(u8, a, b);
}

const testing = std.testing;
const golden = @import("testing/golden.zig");

fn expect_encodes(name: []const u8, message: anytype) !void {
    var buffer: [2048]u8 = undefined;
    const encoded = try encode_message(&buffer, message);
    try golden.expect_vector(name, encoded);
}

test "messages encode byte-for-byte like Go" {
    const ip_a = [_]u8{ 10, 0, 0, 1 };
    const ip_b = [_]u8{ 10, 0, 0, 2 };
    try expect_encodes("ping", &Ping{
        .seq_no = 42,
        .node = "node-b",
        .source_addr = &ip_a,
        .source_port = 7946,
        .source_node = "node-a",
    });
    try expect_encodes("ping_min", &Ping{ .seq_no = 1 });
    try expect_encodes("indirect", &IndirectPing{
        .seq_no = 7,
        .target = &ip_b,
        .port = 7946,
        .node = "node-c",
        .nack = true,
        .source_addr = &ip_a,
        .source_port = 7946,
        .source_node = "node-a",
    });
    try expect_encodes("ack", &Ack{ .seq_no = 42 });
    try expect_encodes("ack_payload", &Ack{ .seq_no = 300, .payload = "hello" });
    try expect_encodes("nack", &Nack{ .seq_no = 70000 });
    try expect_encodes("err", &Err{ .message = "boom" });
    try expect_encodes("suspect", &Suspect{ .incarnation = 5, .node = "node-b", .from = "node-a" });
    try expect_encodes("alive", &Alive{
        .incarnation = 3,
        .node = "node-a",
        .addr = &ip_a,
        .port = 7946,
        .meta = "meta",
        .vsn = Vsn.init(.{ 1, 5, 2, 0, 0, 0 }),
    });
    const loopback6 = [_]u8{0} ** 15 ++ [_]u8{1};
    try expect_encodes("alive_nilmeta", &Alive{
        .incarnation = 1,
        .node = "n",
        .addr = &loopback6,
        .port = 1,
        .vsn = Vsn.init(.{ 1, 5, 2, 2, 5, 4 }),
    });
    try expect_encodes("dead", &Dead{ .incarnation = 9, .node = "node-b", .from = "node-b" });
    try expect_encodes("pp_header", &PushPullHeader{
        .nodes = 2,
        .user_state_size = 300,
        .join = true,
    });
    try expect_encodes("pp_header_big", &PushPullHeader{ .nodes = 70000 });
    try expect_encodes("user_header", &UserMessageHeader{ .user_message_size = 5 });

    var long_meta: [300]u8 = undefined;
    for (&long_meta, 0..) |*byte, index| byte.* = @truncate(index);
    try expect_encodes("alive_longmeta", &Alive{
        .incarnation = std.math.maxInt(u32),
        .node = "x" ** 40,
        .addr = &ip_a,
        .port = 65535,
        .meta = &long_meta,
        .vsn = Vsn.init(.{ 1, 5, 2, 0, 0, 0 }),
    });
}

test "push node state matches Go" {
    var buffer: [256]u8 = undefined;
    var encoder = Encoder.init(&buffer);
    // The Go vector was produced by `encode(pushPullMsg, &pushNodeState{...})`.
    try encoder.write_byte(@intFromEnum(MessageType.push_pull));
    const node: PushNodeState = .{
        .name = "node-a",
        .addr = &.{ 10, 0, 0, 1 },
        .port = 7946,
        .meta = "m",
        .incarnation = 4,
        .state = .suspect,
        .vsn = Vsn.init(.{ 1, 5, 2, 0, 0, 0 }),
    };
    try node.encode(&encoder);
    try golden.expect_vector("push_node", encoder.written());

    const decoded = try decode_body(PushNodeState, encoder.written()[1..]);
    try testing.expectEqualStrings("node-a", decoded.name);
    try testing.expectEqual(NodeState.suspect, decoded.state);
    try testing.expectEqual(@as(u32, 4), decoded.incarnation);
    try testing.expect(decoded.vsn.complete());
}

test "decode Go vectors" {
    var buffer: [2048]u8 = undefined;
    const ping = try decode_body(Ping, (try golden.vector("ping", &buffer))[1..]);
    try testing.expectEqual(@as(u32, 42), ping.seq_no);
    try testing.expectEqualStrings("node-b", ping.node);
    try testing.expectEqualStrings("node-a", ping.source_node);
    try testing.expectEqual(@as(u16, 7946), ping.source_port);

    const alive = try decode_body(Alive, (try golden.vector("alive_nilmeta", &buffer))[1..]);
    try testing.expectEqual(@as(usize, 0), alive.meta.len);
    try testing.expectEqual(@as(usize, 16), alive.addr.len);
    try testing.expectEqual(@as(u8, 4), alive.vsn.delegate_current());

    const header = try decode_body(PushPullHeader, (try golden.vector("pp_header", &buffer))[1..]);
    try testing.expect(header.join);
    try testing.expectEqual(@as(u32, 300), header.user_state_size);
}

test "decode ignores unknown keys and tolerates missing ones" {
    // {"Extra": [1, 2], "SeqNo": 9}
    const body = [_]u8{ 0x82, 0xa5, 'E', 'x', 't', 'r', 'a', 0x92, 1, 2, 0xa5, 'S', 'e', 'q', 'N', 'o', 9 };
    const ack = try decode_body(Ack, &body);
    try testing.expectEqual(@as(u32, 9), ack.seq_no);
    try testing.expectEqual(@as(usize, 0), ack.payload.len);
}

test "decode rejects negative lengths and bad states" {
    // {"Nodes": -1}
    const negative = [_]u8{ 0x81, 0xa5, 'N', 'o', 'd', 'e', 's', 0xff };
    try testing.expectError(error.Invalid, decode_body(PushPullHeader, &negative));
    // {"State": 9}
    const bad_state = [_]u8{ 0x81, 0xa5, 'S', 't', 'a', 't', 'e', 9 };
    try testing.expectError(error.Invalid, decode_body(PushNodeState, &bad_state));
}
