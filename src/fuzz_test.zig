// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! Fuzz tests for everything that reads bytes from the network.
//!
//! Two drivers share each target:
//! - A deterministic mutation fuzzer that runs in every `zig build test`: valid seed inputs
//!   (built here, so they track the encoders) are mutated by a seeded PRNG.
//! - `std.testing.fuzz`, for coverage-guided fuzzing with `zig build test --fuzz` where the
//!   platform supports it.
//!
//! The property is always the same: arbitrary input never crashes, trips an assertion, leaks,
//! or reads out of bounds. Decoders return errors; the core counts and drops.

const std = @import("std");
const testing = std.testing;
const assert = std.debug.assert;

const constants = @import("constants.zig");
const core = @import("core.zig");
const lzw = @import("lzw.zig");
const messages = @import("messages.zig");
const msgpack = @import("msgpack.zig");
const packet = @import("packet.zig");
const security = @import("security.zig");
const stream = @import("stream.zig");
const Address = @import("address.zig").Address;

const build_options = @import("build_options");
const iterations = build_options.fuzz_iterations;
const input_size_max = 4096;

// ---------------------------------------------------------------------------------------------
// Mutation.

const interesting_bytes = [_]u8{
    0x00, 0x01, 0x7f, 0x80, 0xff, 0xc0, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xcc, 0xcd, 0xce, 0xcf,
    0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf, 0x90, 0x9f, 0xa0, 0xbf, 0x8f, 7,    9,    10,
    12,   244,
};

/// Writes a mutated copy of `seed` into `target` and returns it.
fn mutate(random: std.Random, seed: []const u8, target: []u8) []u8 {
    var size: usize = @min(seed.len, target.len);
    @memcpy(target[0..size], seed[0..size]);
    const rounds = 1 + random.uintLessThan(u32, 4);
    for (0..rounds) |_| {
        switch (random.uintLessThan(u32, 8)) {
            0 => if (size > 0) {
                const index = random.uintLessThan(usize, size);
                target[index] ^= @as(u8, 1) << random.int(u3);
            },
            1 => if (size > 0) {
                target[random.uintLessThan(usize, size)] =
                    interesting_bytes[random.uintLessThan(usize, interesting_bytes.len)];
            },
            2 => if (size > 0) {
                size = random.uintLessThan(usize, size + 1);
            },
            3 => if (size + 8 <= target.len) {
                // Insert random bytes.
                const index = random.uintLessThan(usize, size + 1);
                const count = 1 + random.uintLessThan(usize, 8);
                std.mem.copyBackwards(u8, target[index + count .. size + count], target[index..size]);
                random.bytes(target[index..][0..count]);
                size += count;
            },
            4 => if (size >= 2) {
                // Overwrite a big-endian length field with an extreme value.
                const index = random.uintLessThan(usize, size - 1);
                const value: u16 = switch (random.uintLessThan(u32, 3)) {
                    0 => 0,
                    1 => 0xffff,
                    else => random.int(u16),
                };
                std.mem.writeInt(u16, target[index..][0..2], value, .big);
            },
            5 => if (size >= 4) {
                // Duplicate a chunk over another position.
                const from = random.uintLessThan(usize, size);
                const to = random.uintLessThan(usize, size);
                const count = @min(size - from, size - to, 1 + random.uintLessThan(usize, 16));
                std.mem.copyForwards(u8, target[to..][0..count], target[from..][0..count]);
            },
            6 => if (size > 0) {
                const index = random.uintLessThan(usize, size);
                target[index] = random.int(u8);
            },
            else => {
                // Entirely random input, occasionally.
                if (random.uintLessThan(u32, 16) == 0) {
                    size = random.uintLessThan(usize, @min(target.len, 256));
                    random.bytes(target[0..size]);
                }
            },
        }
    }
    return target[0..size];
}

fn run_mutations(
    seed_inputs: []const []const u8,
    context: anytype,
    comptime check: fn (@TypeOf(context), []const u8) anyerror!void,
) !void {
    var prng = std.Random.DefaultPrng.init(build_options.fuzz_seed);
    const random = prng.random();
    var buffer: [input_size_max]u8 = undefined;
    for (seed_inputs) |seed| try check(context, seed);
    for (0..iterations) |_| {
        const seed = seed_inputs[random.uintLessThan(usize, seed_inputs.len)];
        try check(context, mutate(random, seed, &buffer));
    }
}

/// Adapts a byte-slice check to `std.testing.fuzz`.
fn fuzz_bytes(context: anytype, comptime check: fn (@TypeOf(context), []const u8) anyerror!void) !void {
    const Adapter = struct {
        fn one(ctx: @TypeOf(context), smith: *testing.Smith) anyerror!void {
            var buffer: [input_size_max]u8 = undefined;
            const size = smith.slice(&buffer);
            try check(ctx, buffer[0..size]);
        }
    };
    try testing.fuzz(context, Adapter.one, .{});
}

// ---------------------------------------------------------------------------------------------
// Seeds: valid inputs built with the encoders.

const Seeds = struct {
    storage: [24][input_size_max]u8 = undefined,
    slices: [24][]const u8 = undefined,
    count: usize = 0,

    fn add(seeds: *Seeds, bytes: []const u8) void {
        assert(seeds.count < seeds.storage.len);
        const slot = &seeds.storage[seeds.count];
        @memcpy(slot[0..bytes.len], bytes);
        seeds.slices[seeds.count] = slot[0..bytes.len];
        seeds.count += 1;
    }

    fn all(seeds: *const Seeds) []const []const u8 {
        return seeds.slices[0..seeds.count];
    }
};

const vsn = messages.Vsn.init(.{ 1, 5, 2, 0, 0, 0 });

fn message_seeds(seeds: *Seeds) !void {
    var buffer: [input_size_max]u8 = undefined;
    seeds.add(try messages.encode_message(&buffer, &messages.Ping{
        .seq_no = 7,
        .node = "node-1",
        .source_addr = &.{ 10, 0, 0, 2 },
        .source_port = 7946,
        .source_node = "node-2",
    }));
    seeds.add(try messages.encode_message(&buffer, &messages.IndirectPing{
        .seq_no = 8,
        .target = &.{ 10, 0, 0, 3 },
        .port = 7946,
        .node = "node-3",
        .nack = true,
        .source_addr = &.{ 10, 0, 0, 2 },
        .source_port = 7946,
        .source_node = "node-2",
    }));
    seeds.add(try messages.encode_message(&buffer, &messages.Ack{ .seq_no = 9, .payload = "pong" }));
    seeds.add(try messages.encode_message(&buffer, &messages.Nack{ .seq_no = 10 }));
    seeds.add(try messages.encode_message(&buffer, &messages.Suspect{ .incarnation = 3, .node = "node-1", .from = "node-2" }));
    seeds.add(try messages.encode_message(&buffer, &messages.Dead{ .incarnation = 4, .node = "node-3", .from = "node-3" }));
    seeds.add(try messages.encode_message(&buffer, &messages.Alive{
        .incarnation = 5,
        .node = "node-4",
        .addr = &.{ 10, 0, 0, 4 },
        .port = 7946,
        .meta = "rack=a",
        .vsn = vsn,
    }));
    seeds.add(&.{ @intFromEnum(constants.MessageType.user), 'h', 'i' });
}

fn packet_seeds(seeds: *Seeds, outbound: *packet.OutboundCodec, key: *const security.Key) !void {
    var message_seeds_: Seeds = .{};
    try message_seeds(&message_seeds_);
    for (message_seeds_.all()) |message| seeds.add(message);

    var compound_buffer: [input_size_max]u8 = undefined;
    const compound = try packet.compound_encode(message_seeds_.all()[0..4], &compound_buffer);
    seeds.add(compound);

    var target: [input_size_max]u8 = undefined;
    const variants = [_]packet.OutboundOptions{
        .{ .label = "", .compress = true, .checksum = true, .encryption = null },
        .{ .label = "prod", .compress = false, .checksum = true, .encryption = null },
        .{ .label = "prod", .compress = true, .checksum = true, .encryption = .{ .key = key, .version = 1, .nonce = @splat(3) } },
        .{ .label = "", .compress = false, .checksum = false, .encryption = .{ .key = key, .version = 0, .nonce = @splat(4) } },
    };
    // A compressible payload so the compression layer is actually used.
    var repetitive: [512]u8 = undefined;
    for (&repetitive, 0..) |*byte, index| byte.* = @intCast(index % 7);
    repetitive[0] = @intFromEnum(constants.MessageType.user);
    for (variants) |options| {
        seeds.add(try outbound.encode(options, compound, &target));
        seeds.add(try outbound.encode(options, &repetitive, &target));
    }
}

// ---------------------------------------------------------------------------------------------
// Targets.

fn check_msgpack(_: void, bytes: []const u8) anyerror!void {
    var decoder = msgpack.Decoder.init(bytes);
    var values: u32 = 0;
    while (values < 64) : (values += 1) {
        decoder.skip() catch break;
    }
    inline for (.{
        messages.Ping,          messages.IndirectPing, messages.Ack,               messages.Nack,
        messages.Err,           messages.Suspect,      messages.Dead,              messages.Alive,
        messages.PushPullHeader, messages.PushNodeState, messages.UserMessageHeader, messages.Compress,
    }) |Message| {
        _ = messages.decode_body(Message, bytes) catch {};
        if (bytes.len > 0) _ = messages.decode_body(Message, bytes[1..]) catch {};
    }
}

test "fuzz: msgpack decoding" {
    var seeds: Seeds = .{};
    try message_seeds(&seeds);
    // Bodies without the type byte decode as messages directly.
    var bodies: Seeds = .{};
    for (seeds.all()) |message| bodies.add(message[1..]);
    try run_mutations(bodies.all(), {}, check_msgpack);
    try fuzz_bytes({}, check_msgpack);
}

const LzwContext = struct {
    compressor: *lzw.Compressor,
    decompressor: *lzw.Decompressor,
    output: []u8,
};

fn check_lzw(context: *const LzwContext, bytes: []const u8) anyerror!void {
    // Arbitrary input to the decompressor never misbehaves.
    _ = context.decompressor.decompress(bytes, context.output) catch {};
    // Compression of arbitrary input round trips.
    var compressed: [2 * input_size_max + 64]u8 = undefined;
    const encoded = try context.compressor.compress(bytes, &compressed);
    const decoded = try context.decompressor.decompress(encoded, context.output);
    try testing.expectEqualSlices(u8, bytes, decoded);
}

test "fuzz: lzw" {
    const gpa = testing.allocator;
    const compressor = try gpa.create(lzw.Compressor);
    defer gpa.destroy(compressor);
    const decompressor = try gpa.create(lzw.Decompressor);
    defer gpa.destroy(decompressor);
    const output = try gpa.alloc(u8, constants.packet_size_max);
    defer gpa.free(output);
    const context: LzwContext = .{ .compressor = compressor, .decompressor = decompressor, .output = output };

    var compressed: [input_size_max]u8 = undefined;
    var seeds: Seeds = .{};
    seeds.add(try compressor.compress("hello hello hello hello", &compressed));
    seeds.add(try compressor.compress("abababababababababababababab", &compressed));
    seeds.add(&.{});
    try run_mutations(seeds.all(), &context, check_lzw);
    try fuzz_bytes(&context, check_lzw);
}

const PacketContext = struct {
    inbound: *packet.InboundCodec,
    keys: []const security.Key,
};

fn check_packet(context: *const PacketContext, bytes: []const u8) anyerror!void {
    var decoded: packet.Decoded = .{};
    const option_sets = [_]packet.InboundOptions{
        .{ .label = "", .skip_inbound_label_check = false, .keys = null, .verify_incoming = false },
        .{ .label = "prod", .skip_inbound_label_check = false, .keys = context.keys, .verify_incoming = true },
        .{ .label = "", .skip_inbound_label_check = true, .keys = context.keys, .verify_incoming = false },
    };
    for (option_sets) |options| {
        context.inbound.decode(options, bytes, &decoded) catch continue;
        // Whatever decodes must be well formed: non-empty messages inside the input bounds.
        assert(decoded.count <= constants.compound_messages_max);
        for (decoded.messages_slice()) |message| {
            try testing.expect(message.len >= 1);
            check_msgpack({}, message) catch unreachable;
        }
    }
}

test "fuzz: inbound packet layers" {
    const gpa = testing.allocator;
    const inbound = try gpa.create(packet.InboundCodec);
    defer gpa.destroy(inbound);
    const outbound = try gpa.create(packet.OutboundCodec);
    defer gpa.destroy(outbound);
    const keyring = try security.Keyring.init("0123456789abcdef");

    var seeds: Seeds = .{};
    try packet_seeds(&seeds, outbound, keyring.primary().?);
    const context: PacketContext = .{ .inbound = inbound, .keys = keyring.installed() };
    try run_mutations(seeds.all(), &context, check_packet);
    try fuzz_bytes(&context, check_packet);
}

const StreamContext = struct {
    codec: *stream.Codec,
    keys: []const security.Key,
};

fn check_stream(context: *const StreamContext, bytes: []const u8) anyerror!void {
    const option_sets = [_]stream.ReadOptions{
        .{ .label = "", .keys = null, .verify_incoming = false, .size_max = input_size_max },
        .{ .label = "prod", .keys = context.keys, .verify_incoming = true, .size_max = input_size_max },
    };
    _ = stream.parse_label(bytes) catch {};
    for (option_sets) |options| {
        // Feed every prefix, as bytes trickle in, then the whole input.
        var size: usize = 0;
        while (size <= bytes.len) : (size += @max(1, bytes.len / 7)) {
            const result = context.codec.read(options, bytes[0..size]) catch break;
            const message = switch (result) {
                .need_more => continue,
                .message => |message| message,
            };
            _ = stream.parse_remote_state(message.body, message.complete, 1024, 1024) catch {};
            _ = stream.parse_user_message(message.body, message.complete, 1024) catch {};
            if (message.complete) break;
        }
    }
}

test "fuzz: stream framing" {
    const gpa = testing.allocator;
    var codec: stream.Codec = undefined;
    try codec.init(gpa, input_size_max);
    defer codec.deinit(gpa);
    const keyring = try security.Keyring.init("0123456789abcdef");

    var seeds: Seeds = .{};
    var target: [2 * input_size_max]u8 = undefined;
    for ([_]bool{ false, true }) |encrypt| {
        for ([_]bool{ false, true }) |compress| {
            var encoder = msgpack.Encoder.init(codec.message_out);
            try encoder.write_byte(@intFromEnum(constants.MessageType.push_pull));
            try (messages.PushPullHeader{ .nodes = 2, .user_state_size = 3, .join = true }).encode(&encoder);
            try (messages.PushNodeState{ .name = "a", .addr = &.{ 1, 2, 3, 4 }, .port = 1, .incarnation = 1, .vsn = vsn }).encode(&encoder);
            try (messages.PushNodeState{ .name = "b", .addr = &.{ 1, 2, 3, 5 }, .port = 1, .incarnation = 2, .state = .dead, .vsn = vsn }).encode(&encoder);
            try encoder.write_raw("xyz");
            const written = try codec.write(.{
                .label = if (encrypt) "prod" else "",
                .write_label_header = false,
                .compress = compress,
                .encryption = if (encrypt) .{ .key = keyring.primary().?, .version = 1, .nonce = @splat(5) } else null,
            }, encoder.size, &target);
            seeds.add(written);
        }
    }
    const context: StreamContext = .{ .codec = &codec, .keys = keyring.installed() };
    try run_mutations(seeds.all(), &context, check_stream);
    try fuzz_bytes(&context, check_stream);
}

// ---------------------------------------------------------------------------------------------
// The whole core: arbitrary packets and streams against a running node.

const CoreContext = struct {
    node: *core.Memberlist,
    now_ns: *u64,
};

fn drain(node: *core.Memberlist) void {
    while (node.poll_packet()) |_| {}
    while (node.poll_event()) |_| {}
    while (node.poll_stream_command()) |command| switch (command) {
        // Report outbound streams as failed so their slots come back.
        .close => |close| node.stream_closed(close.stream, true, 0),
        .connect => |connect| node.stream_closed(connect.stream, false, 0),
        .send => {},
    };
}

fn check_core_packet(context: *const CoreContext, bytes: []const u8) anyerror!void {
    const node = context.node;
    context.now_ns.* += 10 * std.time.ns_per_ms;
    node.receive_packet(Address.ip4(.{ 10, 0, 0, 9 }, 7946), bytes, context.now_ns.*);
    node.tick(context.now_ns.*);
    drain(node);
}

fn check_core_stream(context: *const CoreContext, bytes: []const u8) anyerror!void {
    const node = context.node;
    context.now_ns.* += 10 * std.time.ns_per_ms;
    const id = node.stream_accept(Address.ip4(.{ 10, 0, 0, 9 }, 7946), context.now_ns.*) orelse {
        drain(node);
        return;
    };
    // Deliver in uneven chunks.
    var offset: usize = 0;
    var chunk: usize = 1;
    while (offset < bytes.len) {
        const end = @min(bytes.len, offset + chunk);
        node.stream_receive(id, bytes[offset..end], context.now_ns.*);
        offset = end;
        chunk = chunk * 3 + 1;
    }
    node.stream_closed(id, true, context.now_ns.*);
    drain(node);
}

fn core_node(gpa: std.mem.Allocator, secret_key: ?[]const u8) !*core.Memberlist {
    const node = try gpa.create(core.Memberlist);
    errdefer gpa.destroy(node);
    try node.init(gpa, .{
        .name = "node-1",
        .advertise = Address.ip4(.{ 10, 0, 0, 1 }, 7946),
        .seed = @splat(1),
        .members_max = 16,
        .streams_max = 2,
        .broadcasts_max = 32,
        .events_max = 24,
        .packets_max = 16,
        .forwards_max = 4,
        .user_state_size_max = 256,
        .secret_key = secret_key,
        .gossip_verify_incoming = secret_key != null,
    });
    node.start(0);
    return node;
}

test "fuzz: core receives arbitrary packets and streams" {
    const gpa = testing.allocator;
    const outbound = try gpa.create(packet.OutboundCodec);
    defer gpa.destroy(outbound);
    const keyring = try security.Keyring.init("0123456789abcdef");

    for ([_]?[]const u8{ null, "0123456789abcdef" }) |secret_key| {
        const node = try core_node(gpa, secret_key);
        defer {
            node.deinit();
            gpa.destroy(node);
        }
        var now_ns: u64 = 0;
        const context: CoreContext = .{ .node = node, .now_ns = &now_ns };

        var seeds: Seeds = .{};
        try packet_seeds(&seeds, outbound, keyring.primary().?);
        try run_mutations(seeds.all(), &context, check_core_packet);
        try run_mutations(seeds.all(), &context, check_core_stream);
        try fuzz_bytes(&context, check_core_packet);
        // The node keeps working: it still knows itself and is alive.
        try testing.expectEqual(constants.NodeState.alive, node.local_node().state);
    }
}
