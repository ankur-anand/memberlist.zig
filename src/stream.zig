// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! Stream (TCP) message framing, compatible with memberlist's net.go.
//!
//! A stream carries one message each way. The initiator first writes a label header if a label
//! is configured. Each message is then optionally compressed, then optionally encrypted:
//!
//!     [compress][msgpack Compress{Algo, Buf: lzw(message)}]
//!     [encrypt][size: u32 big endian][payload]   (additional data: the first 5 bytes + label)
//!
//! A plaintext stream has no length prefix: the message is msgpack values back to back, so the
//! reader must parse incrementally and treat a truncated value as "need more bytes".
//!
//! The codec owns scratch buffers sized for the largest stream message, allocated once.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

const constants = @import("constants.zig");
const lzw = @import("lzw.zig");
const messages = @import("messages.zig");
const msgpack = @import("msgpack.zig");
const packet = @import("packet.zig");
const security = @import("security.zig");

const MessageType = constants.MessageType;

pub const Error = error{
    LabelEmpty,
    LabelMismatch,
    LabelUnexpected,
    EncryptionNotConfigured,
    EncryptionRequired,
    TooLarge,
    DecryptFailed,
    CompressInvalid,
    DecompressFailed,
    Empty,
    MessageInvalid,
};

/// The result of trying to parse the label header at the start of an inbound stream.
pub const LabelResult = union(enum) {
    need_more,
    label: struct { label: []const u8, consumed: u32 },
};

pub fn parse_label(bytes: []const u8) Error!LabelResult {
    if (bytes.len == 0) return .need_more;
    if (bytes[0] != @intFromEnum(MessageType.has_label)) return .{ .label = .{ .label = "", .consumed = 0 } };
    if (bytes.len < 2) return .need_more;
    const size = bytes[1];
    if (size == 0) return error.LabelEmpty;
    if (bytes.len < 2 + @as(usize, size)) return .need_more;
    return .{ .label = .{ .label = bytes[2..][0..size], .consumed = 2 + @as(u32, size) } };
}

/// A message read from a stream, after decryption and decompression.
pub const Message = struct {
    message_type: MessageType,
    body: []const u8,
    /// Whether `body` holds the whole message (it came out of an encrypted or compressed
    /// envelope), so a truncated value inside it is an error rather than "need more".
    complete: bool,
};

pub const ReadResult = union(enum) {
    need_more,
    message: Message,
};

pub const ReadOptions = struct {
    label: []const u8,
    keys: ?[]const security.Key,
    verify_incoming: bool,
    size_max: u32,
};

pub const WriteOptions = struct {
    /// Written as a label header first (initiator only) and authenticated when encrypting.
    label: []const u8,
    write_label_header: bool,
    compress: bool,
    encryption: ?struct {
        key: *const security.Key,
        version: u8,
        nonce: security.Nonce,
    },
};

pub const Codec = struct {
    size_max: u32,
    compressor: *lzw.Compressor,
    decompressor: *lzw.Decompressor,
    /// Inbound: decrypted plaintext, and decompressed message.
    plain_in: []u8,
    decompressed: []u8,
    /// Outbound: the message being built, its LZW output, and the Compress envelope.
    message_out: []u8,
    compressed: []u8,
    envelope: []u8,

    pub fn init(codec: *Codec, gpa: Allocator, size_max: u32) Allocator.Error!void {
        codec.* = .{
            .size_max = size_max,
            .compressor = undefined,
            .decompressor = undefined,
            .plain_in = &.{},
            .decompressed = &.{},
            .message_out = &.{},
            .compressed = &.{},
            .envelope = &.{},
        };
        codec.compressor = try gpa.create(lzw.Compressor);
        errdefer gpa.destroy(codec.compressor);
        codec.decompressor = try gpa.create(lzw.Decompressor);
        errdefer gpa.destroy(codec.decompressor);
        codec.plain_in = try gpa.alloc(u8, size_max);
        errdefer gpa.free(codec.plain_in);
        codec.decompressed = try gpa.alloc(u8, size_max);
        errdefer gpa.free(codec.decompressed);
        codec.message_out = try gpa.alloc(u8, size_max);
        errdefer gpa.free(codec.message_out);
        // LZW output can exceed its input slightly for incompressible data.
        codec.compressed = try gpa.alloc(u8, size_max + size_max / 2 + 64);
        errdefer gpa.free(codec.compressed);
        codec.envelope = try gpa.alloc(u8, size_max + size_max / 2 + 128);
    }

    pub fn deinit(codec: *Codec, gpa: Allocator) void {
        gpa.destroy(codec.compressor);
        gpa.destroy(codec.decompressor);
        gpa.free(codec.plain_in);
        gpa.free(codec.decompressed);
        gpa.free(codec.message_out);
        gpa.free(codec.compressed);
        gpa.free(codec.envelope);
        codec.* = undefined;
    }

    /// Reads one message from the bytes received so far (after any label header).
    pub fn read(codec: *Codec, options: ReadOptions, bytes: []const u8) Error!ReadResult {
        if (bytes.len == 0) return .need_more;
        var message_type: MessageType = @enumFromInt(bytes[0]);
        var body = bytes[1..];
        var complete = false;

        if (message_type == .encrypt) {
            const keys = options.keys orelse return error.EncryptionNotConfigured;
            if (bytes.len < 5) return .need_more;
            const size = std.mem.readInt(u32, bytes[1..5], .big);
            if (size > options.size_max) return error.TooLarge;
            if (bytes.len - 5 < size) return .need_more;
            var additional_buffer: [5 + constants.label_size_max]u8 = undefined;
            const additional = additional_data(bytes[0..5].*, options.label, &additional_buffer);
            const plain = security.decrypt(keys, bytes[5..][0..size], additional, codec.plain_in) catch {
                return error.DecryptFailed;
            };
            if (plain.len == 0) return error.Empty;
            message_type = @enumFromInt(plain[0]);
            body = plain[1..];
            complete = true;
        } else if (options.keys != null and options.verify_incoming) {
            return error.EncryptionRequired;
        }

        if (message_type == .compress) {
            var decoder = msgpack.Decoder.init(body);
            const compress = messages.Compress.decode(&decoder) catch |err| switch (err) {
                error.Truncated => if (complete) return error.CompressInvalid else return .need_more,
                error.Invalid => return error.CompressInvalid,
            };
            if (compress.algo != constants.compression_algo_lzw) return error.CompressInvalid;
            const decompressed = codec.decompressor.decompress(compress.buf, codec.decompressed) catch {
                return error.DecompressFailed;
            };
            if (decompressed.len == 0) return error.Empty;
            message_type = @enumFromInt(decompressed[0]);
            body = decompressed[1..];
            complete = true;
        }
        return .{ .message = .{ .message_type = message_type, .body = body, .complete = complete } };
    }

    /// Wraps a message already built in `message_out[0..size]` into `target`.
    pub fn write(
        codec: *Codec,
        options: WriteOptions,
        message_size: u32,
        target: []u8,
    ) Error![]u8 {
        assert(message_size >= 1);
        assert(message_size <= codec.message_out.len);
        var offset: usize = 0;
        if (options.write_label_header) {
            offset = (packet.label_write(options.label, target) catch return error.TooLarge).len;
        }
        var payload: []const u8 = codec.message_out[0..message_size];
        if (options.compress) {
            // Unlike packets, Go compresses stream messages even when it does not save space.
            const raw = codec.compressor.compress(payload, codec.compressed) catch return error.TooLarge;
            const envelope: messages.Compress = .{ .buf = raw };
            payload = messages.encode_message(codec.envelope, &envelope) catch return error.TooLarge;
        }
        if (options.encryption) |encryption| {
            const encrypted_size = security.encrypted_size(encryption.version, @intCast(payload.len));
            if (target.len - offset < 5 + encrypted_size) return error.TooLarge;
            const header = target[offset..][0..5];
            header[0] = @intFromEnum(MessageType.encrypt);
            std.mem.writeInt(u32, header[1..5], encrypted_size, .big);
            var additional_buffer: [5 + constants.label_size_max]u8 = undefined;
            const additional = additional_data(header.*, options.label, &additional_buffer);
            const encrypted = security.encrypt(
                encryption.version,
                encryption.key,
                encryption.nonce,
                payload,
                additional,
                target[offset + 5 ..],
            ) catch return error.TooLarge;
            assert(encrypted.len == encrypted_size);
            return target[0 .. offset + 5 + encrypted.len];
        }
        if (target.len - offset < payload.len) return error.TooLarge;
        @memcpy(target[offset..][0..payload.len], payload);
        return target[0 .. offset + payload.len];
    }
};

fn additional_data(header: [5]u8, label: []const u8, buffer: []u8) []const u8 {
    assert(buffer.len >= 5 + label.len);
    buffer[0..5].* = header;
    @memcpy(buffer[5..][0..label.len], label);
    return buffer[0 .. 5 + label.len];
}

/// The decoded push/pull state: the header, plus where the node states and user state live,
/// so callers can iterate the states without allocating.
pub const RemoteState = struct {
    header: messages.PushPullHeader,
    /// The msgpack-encoded node states, back to back.
    nodes: []const u8,
    user_state: []const u8,

    pub fn iterator(state: *const RemoteState) NodeIterator {
        return .{ .decoder = msgpack.Decoder.init(state.nodes), .remaining = state.header.nodes };
    }
};

pub const NodeIterator = struct {
    decoder: msgpack.Decoder,
    remaining: u32,

    pub fn next(iterator: *NodeIterator) ?messages.PushNodeState {
        if (iterator.remaining == 0) return null;
        iterator.remaining -= 1;
        // The states were validated by `parse_remote_state`.
        return messages.PushNodeState.decode(&iterator.decoder) catch unreachable;
    }
};

pub const ParseResult = union(enum) {
    need_more,
    state: RemoteState,
};

/// Parses a push/pull body: header, node states, then raw user state bytes. Every node state
/// is decoded once here so later iteration cannot fail.
pub fn parse_remote_state(body: []const u8, complete: bool, nodes_max: u32, user_state_max: u32) Error!ParseResult {
    var decoder = msgpack.Decoder.init(body);
    const header = messages.PushPullHeader.decode(&decoder) catch |err| {
        return truncation(err, complete);
    };
    if (header.nodes > nodes_max) return error.TooLarge;
    if (header.user_state_size > user_state_max) return error.TooLarge;
    const nodes_start = decoder.offset;
    var index: u32 = 0;
    while (index < header.nodes) : (index += 1) {
        _ = messages.PushNodeState.decode(&decoder) catch |err| return truncation(err, complete);
    }
    const nodes = body[nodes_start..decoder.offset];
    const rest = decoder.remaining();
    if (rest.len < header.user_state_size) {
        if (complete) return error.MessageInvalid;
        return .need_more;
    }
    return .{ .state = .{
        .header = header,
        .nodes = nodes,
        .user_state = rest[0..header.user_state_size],
    } };
}

pub fn truncation(err: msgpack.DecodeError, complete: bool) Error!ParseResult {
    return switch (err) {
        error.Truncated => if (complete) error.MessageInvalid else .need_more,
        error.Invalid => error.MessageInvalid,
    };
}

/// Parses a user message body: header then raw bytes.
pub fn parse_user_message(body: []const u8, complete: bool, size_max: u32) Error!?[]const u8 {
    var decoder = msgpack.Decoder.init(body);
    const header = messages.UserMessageHeader.decode(&decoder) catch |err| switch (err) {
        error.Truncated => if (complete) return error.MessageInvalid else return null,
        error.Invalid => return error.MessageInvalid,
    };
    if (header.user_message_size > size_max) return error.TooLarge;
    const rest = decoder.remaining();
    if (rest.len < header.user_message_size) {
        if (complete) return error.MessageInvalid;
        return null;
    }
    return rest[0..header.user_message_size];
}

const testing = std.testing;

test "stream round trip with every layer" {
    var codec: Codec = undefined;
    try codec.init(testing.allocator, 4096);
    defer codec.deinit(testing.allocator);
    const keyring = try security.Keyring.init("0123456789abcdef");

    var encoder = msgpack.Encoder.init(codec.message_out);
    try encoder.write_byte(@intFromEnum(MessageType.user));
    try (messages.UserMessageHeader{ .user_message_size = 5 }).encode(&encoder);
    try encoder.write_raw("hello");

    var target: [4096]u8 = undefined;
    const written = try codec.write(.{
        .label = "prod",
        .write_label_header = true,
        .compress = true,
        .encryption = .{ .key = keyring.primary().?, .version = 1, .nonce = @splat(9) },
    }, encoder.size, &target);

    // The reader sees the bytes arrive one at a time.
    var received: u32 = 0;
    var label_consumed: ?u32 = null;
    while (received <= written.len) : (received += 1) {
        const so_far = written[0..received];
        if (label_consumed == null) {
            switch (try parse_label(so_far)) {
                .need_more => continue,
                .label => |label| {
                    try testing.expectEqualStrings("prod", label.label);
                    label_consumed = label.consumed;
                },
            }
        }
        const options: ReadOptions = .{
            .label = "prod",
            .keys = keyring.installed(),
            .verify_incoming = true,
            .size_max = 4096,
        };
        switch (try codec.read(options, so_far[label_consumed.?..])) {
            .need_more => try testing.expect(received < written.len),
            .message => |message| {
                try testing.expectEqual(@as(usize, written.len), received);
                try testing.expectEqual(MessageType.user, message.message_type);
                const user = (try parse_user_message(message.body, message.complete, 64)).?;
                try testing.expectEqualStrings("hello", user);
            },
        }
    }
}

test "plaintext push pull parses incrementally" {
    var buffer: [512]u8 = undefined;
    var encoder = msgpack.Encoder.init(&buffer);
    try (messages.PushPullHeader{ .nodes = 2, .user_state_size = 3, .join = true }).encode(&encoder);
    try (messages.PushNodeState{ .name = "a", .incarnation = 1 }).encode(&encoder);
    try (messages.PushNodeState{ .name = "b", .incarnation = 2, .state = .dead }).encode(&encoder);
    try encoder.write_raw("xyz");
    const body = encoder.written();

    var size: usize = 0;
    while (size < body.len) : (size += 1) {
        try testing.expect((try parse_remote_state(body[0..size], false, 10, 10)) == .need_more);
    }
    const state = (try parse_remote_state(body, false, 10, 10)).state;
    try testing.expect(state.header.join);
    try testing.expectEqualStrings("xyz", state.user_state);
    var iterator = state.iterator();
    try testing.expectEqualStrings("a", iterator.next().?.name);
    try testing.expectEqual(constants.NodeState.dead, iterator.next().?.state);
    try testing.expect(iterator.next() == null);

    try testing.expectError(error.TooLarge, parse_remote_state(body, false, 1, 10));
    try testing.expectError(error.MessageInvalid, parse_remote_state(body[0 .. body.len - 1], true, 10, 10));
}

test "encryption policy on inbound streams" {
    var codec: Codec = undefined;
    try codec.init(testing.allocator, 256);
    defer codec.deinit(testing.allocator);
    const keyring = try security.Keyring.init("0123456789abcdef");
    const plain = [_]u8{ @intFromEnum(MessageType.ping), 0x80 };
    try testing.expectError(error.EncryptionRequired, codec.read(.{
        .label = "",
        .keys = keyring.installed(),
        .verify_incoming = true,
        .size_max = 256,
    }, &plain));
    const encrypted_header = [_]u8{ @intFromEnum(MessageType.encrypt), 0, 0, 0, 1 };
    try testing.expectError(error.EncryptionNotConfigured, codec.read(.{
        .label = "",
        .keys = null,
        .verify_incoming = true,
        .size_max = 256,
    }, &encrypted_header));
}
