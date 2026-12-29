// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! The packet (UDP) framing layers, outermost first:
//!
//!     [label header]? [encryption]? [crc header]? [compress]? [compound]? message...
//!
//! Go's receiver handles these recursively (a compound may hold a compressed message holding a
//! compound...), bounded only by packet size. Go's sender only ever produces the order above,
//! with each layer at most once, so this decoder peels the layers in that fixed order, once
//! each, and refuses anything else. That keeps it wire-compatible while removing recursion and
//! the nested decompression it allows.
//!
//! Nothing here allocates. The codecs own their scratch buffers, sized for the largest packet.

const std = @import("std");
const assert = std.debug.assert;

const constants = @import("constants.zig");
const lzw = @import("lzw.zig");
const messages = @import("messages.zig");
const msgpack = @import("msgpack.zig");
const security = @import("security.zig");

const MessageType = constants.MessageType;
const packet_size_max = constants.packet_size_max;

pub const DecodeError = error{
    LabelTruncated,
    LabelEmpty,
    LabelMismatch,
    /// A second label header while the inbound label check is skipped.
    LabelUnexpected,
    DecryptFailed,
    /// Encryption is required (verify incoming) but the packet is plaintext.
    EncryptionRequired,
    ChecksumMismatch,
    CompressInvalid,
    CompressAlgoUnsupported,
    DecompressFailed,
    CompoundInvalid,
    /// A layer appeared where Go's sender never puts it (for example compress inside compound).
    LayerUnexpected,
    Empty,
};

pub const EncodeError = error{BufferTooSmall};

/// The label header: [has_label][size][label]. Returns the label and the rest of the packet.
pub fn label_strip(packet: []const u8) DecodeError!struct { label: []const u8, rest: []const u8 } {
    if (packet.len == 0 or packet[0] != @intFromEnum(MessageType.has_label)) {
        return .{ .label = "", .rest = packet };
    }
    if (packet.len < 2) return error.LabelTruncated;
    const size = packet[1];
    if (size == 0) return error.LabelEmpty;
    if (packet.len < 2 + @as(usize, size)) return error.LabelTruncated;
    return .{ .label = packet[2..][0..size], .rest = packet[2 + @as(usize, size) ..] };
}

pub fn label_overhead(label: []const u8) u32 {
    assert(label.len <= constants.label_size_max);
    if (label.len == 0) return 0;
    return 2 + @as(u32, @intCast(label.len));
}

pub fn label_write(label: []const u8, target: []u8) EncodeError![]u8 {
    const size = label_overhead(label);
    if (target.len < size) return error.BufferTooSmall;
    if (size == 0) return target[0..0];
    target[0] = @intFromEnum(MessageType.has_label);
    target[1] = @intCast(label.len);
    @memcpy(target[2..][0..label.len], label);
    return target[0..size];
}

/// Encodes a compound message: [compound][count][u16 big endian lengths...][messages...].
pub fn compound_encode(parts: []const []const u8, target: []u8) EncodeError![]u8 {
    assert(parts.len >= 1);
    assert(parts.len <= constants.compound_messages_max);
    var size: usize = 2 + 2 * parts.len;
    for (parts) |part| {
        assert(part.len <= std.math.maxInt(u16));
        size += part.len;
    }
    if (target.len < size) return error.BufferTooSmall;
    target[0] = @intFromEnum(MessageType.compound);
    target[1] = @intCast(parts.len);
    var offset: usize = 2;
    for (parts) |part| {
        std.mem.writeInt(u16, target[offset..][0..2], @intCast(part.len), .big);
        offset += 2;
    }
    for (parts) |part| {
        @memcpy(target[offset..][0..part.len], part);
        offset += part.len;
    }
    assert(offset == size);
    return target[0..size];
}

/// The messages of one decoded packet. Slices alias the packet or the codec's scratch.
pub const Decoded = struct {
    label: []const u8 = "",
    parts: [constants.compound_messages_max][]const u8 = undefined,
    count: u32 = 0,
    /// Messages a compound header promised but the packet did not contain (Go logs these).
    truncated: u32 = 0,

    pub fn messages_slice(decoded: *const Decoded) []const []const u8 {
        return decoded.parts[0..decoded.count];
    }
};

pub const InboundOptions = struct {
    label: []const u8,
    /// Go's `SkipInboundLabelCheck`: accept unlabeled packets as if they carried our label.
    skip_inbound_label_check: bool,
    /// Null when encryption is disabled.
    keys: ?[]const security.Key,
    /// Go's `GossipVerifyIncoming`: when false, packets that fail to decrypt are treated as
    /// plaintext (used while rolling encryption out across a cluster).
    verify_incoming: bool,
};

pub const InboundCodec = struct {
    decompressor: lzw.Decompressor,
    decrypted: [packet_size_max]u8,
    decompressed: [packet_size_max]u8,

    pub fn decode(
        codec: *InboundCodec,
        options: InboundOptions,
        packet: []const u8,
        decoded: *Decoded,
    ) DecodeError!void {
        decoded.* = .{};
        const stripped = try label_strip(packet);
        var label = stripped.label;
        if (options.skip_inbound_label_check) {
            if (label.len != 0) return error.LabelUnexpected;
            label = options.label;
        }
        if (!std.mem.eql(u8, label, options.label)) return error.LabelMismatch;
        decoded.label = options.label;

        var payload = stripped.rest;
        if (options.keys) |keys| {
            if (security.decrypt(keys, payload, label, &codec.decrypted)) |plain| {
                payload = plain;
            } else |_| {
                if (options.verify_incoming) return error.DecryptFailed;
            }
        }

        if (payload.len >= constants.crc_header_size and
            payload[0] == @intFromEnum(MessageType.has_crc))
        {
            const expected = std.mem.readInt(u32, payload[1..5], .big);
            payload = payload[constants.crc_header_size..];
            if (std.hash.Crc32.hash(payload) != expected) return error.ChecksumMismatch;
        }

        if (payload.len == 0) return error.Empty;
        if (payload[0] == @intFromEnum(MessageType.compress)) {
            payload = try codec.decompress(payload[1..]);
            if (payload.len == 0) return error.Empty;
        }

        if (payload[0] == @intFromEnum(MessageType.compound)) {
            try compound_decode(payload[1..], decoded);
        } else {
            decoded.parts[0] = payload;
            decoded.count = 1;
        }
        for (decoded.messages_slice()) |part| {
            if (part.len == 0) return error.CompoundInvalid;
            switch (@as(MessageType, @enumFromInt(part[0]))) {
                .compound, .compress, .encrypt, .has_crc, .has_label => {
                    return error.LayerUnexpected;
                },
                else => {},
            }
        }
    }

    fn decompress(codec: *InboundCodec, body: []const u8) DecodeError![]const u8 {
        const compress = messages.decode_body(messages.Compress, body) catch {
            return error.CompressInvalid;
        };
        if (compress.algo != constants.compression_algo_lzw) {
            return error.CompressAlgoUnsupported;
        }
        return codec.decompressor.decompress(compress.buf, &codec.decompressed) catch {
            return error.DecompressFailed;
        };
    }
};

fn compound_decode(body: []const u8, decoded: *Decoded) DecodeError!void {
    if (body.len < 1) return error.CompoundInvalid;
    const count: u32 = body[0];
    const lengths = body[1..];
    if (lengths.len < 2 * count) return error.CompoundInvalid;
    var rest = lengths[2 * count ..];
    var index: u32 = 0;
    while (index < count) : (index += 1) {
        const size = std.mem.readInt(u16, lengths[2 * index ..][0..2], .big);
        if (rest.len < size) {
            decoded.truncated = count - index;
            return;
        }
        decoded.parts[decoded.count] = rest[0..size];
        decoded.count += 1;
        rest = rest[size..];
    }
}

pub const OutboundOptions = struct {
    label: []const u8,
    compress: bool,
    /// Whether the recipient understands CRC headers (protocol version 5 or later).
    checksum: bool,
    /// Null when outgoing encryption is disabled.
    encryption: ?struct {
        key: *const security.Key,
        version: u8,
        nonce: security.Nonce,
    },
};

pub const OutboundCodec = struct {
    compressor: lzw.Compressor,
    compressed: [packet_size_max]u8,
    compress_message: [packet_size_max]u8,
    plain: [packet_size_max]u8,

    /// Wraps `payload` (one message or a compound) in the enabled layers, into `target`.
    pub fn encode(
        codec: *OutboundCodec,
        options: OutboundOptions,
        payload: []const u8,
        target: []u8,
    ) EncodeError![]u8 {
        assert(payload.len > 0);
        var body = payload;
        if (options.compress) {
            if (codec.compress(payload)) |compressed| {
                // Go only uses compression when it actually saves space.
                if (compressed.len < payload.len) body = compressed;
            } else |_| {}
        }

        const label_size = (try label_write(options.label, target)).len;
        var plain = body;
        if (options.checksum) {
            const size = constants.crc_header_size + body.len;
            const destination = if (options.encryption == null)
                target[label_size..]
            else
                codec.plain[0..];
            if (destination.len < size) return error.BufferTooSmall;
            destination[0] = @intFromEnum(MessageType.has_crc);
            std.mem.writeInt(u32, destination[1..5], std.hash.Crc32.hash(body), .big);
            @memcpy(destination[constants.crc_header_size..][0..body.len], body);
            plain = destination[0..size];
        }

        if (options.encryption) |encryption| {
            const encrypted = security.encrypt(
                encryption.version,
                encryption.key,
                encryption.nonce,
                plain,
                options.label,
                target[label_size..],
            ) catch return error.BufferTooSmall;
            return target[0 .. label_size + encrypted.len];
        }
        if (!options.checksum) {
            if (target.len - label_size < plain.len) return error.BufferTooSmall;
            @memcpy(target[label_size..][0..plain.len], plain);
        }
        return target[0 .. label_size + plain.len];
    }

    fn compress(codec: *OutboundCodec, payload: []const u8) EncodeError![]const u8 {
        const raw = try codec.compressor.compress(payload, &codec.compressed);
        const message: messages.Compress = .{ .buf = raw };
        return messages.encode_message(&codec.compress_message, &message);
    }
};

const testing = std.testing;
const golden = @import("testing/golden.zig");

const plain_inbound: InboundOptions = .{
    .label = "",
    .skip_inbound_label_check = false,
    .keys = null,
    .verify_incoming = true,
};

test "compound encodes like Go and decodes" {
    var buffer: [512]u8 = undefined;
    var ping_buffer: [64]u8 = undefined;
    var suspect_buffer: [64]u8 = undefined;
    const ping = try messages.encode_message(&ping_buffer, &messages.Ping{ .seq_no = 1, .node = "b" });
    const suspect = try messages.encode_message(
        &suspect_buffer,
        &messages.Suspect{ .incarnation = 1, .node = "b", .from = "a" },
    );
    const compound = try compound_encode(&.{ ping, suspect }, &buffer);
    try golden.expect_vector("compound", compound);

    const codec = try testing.allocator.create(InboundCodec);
    defer testing.allocator.destroy(codec);
    var decoded: Decoded = undefined;
    try codec.decode(plain_inbound, compound, &decoded);
    try testing.expectEqual(@as(u32, 2), decoded.count);
    try testing.expectEqualSlices(u8, ping, decoded.parts[0]);
    try testing.expectEqualSlices(u8, suspect, decoded.parts[1]);
}

test "decode Go's compressed compound" {
    var tokens = try golden.fields("compress", 0);
    var compound_buffer: [256]u8 = undefined;
    var compressed_buffer: [256]u8 = undefined;
    const compound = try golden.decode_hex(tokens.next().?, &compound_buffer);
    const compressed = try golden.decode_hex(tokens.next().?, &compressed_buffer);

    const inbound = try testing.allocator.create(InboundCodec);
    defer testing.allocator.destroy(inbound);
    var decoded: Decoded = undefined;
    try inbound.decode(plain_inbound, compressed, &decoded);
    try testing.expectEqual(@as(u32, 2), decoded.count);

    // Our compression of the same compound is byte-identical to Go's `compressPayload`.
    const outbound = try testing.allocator.create(OutboundCodec);
    defer testing.allocator.destroy(outbound);
    try testing.expectEqualSlices(u8, compressed, try outbound.compress(compound));

    // That output is larger than the input, so the sender skips compression, as Go does.
    var packet: [512]u8 = undefined;
    const encoded = try outbound.encode(
        .{ .label = "", .compress = true, .checksum = false, .encryption = null },
        compound,
        &packet,
    );
    try testing.expectEqualSlices(u8, compound, encoded);
}

test "all layers round trip" {
    const outbound = try testing.allocator.create(OutboundCodec);
    defer testing.allocator.destroy(outbound);
    const inbound = try testing.allocator.create(InboundCodec);
    defer testing.allocator.destroy(inbound);
    const keyring = try security.Keyring.init("0123456789abcdef");

    var ack_buffer: [64]u8 = undefined;
    const ack = try messages.encode_message(&ack_buffer, &messages.Ack{ .seq_no = 9 });
    var packet: [512]u8 = undefined;
    const encoded = try outbound.encode(.{
        .label = "prod",
        .compress = true,
        .checksum = true,
        .encryption = .{ .key = keyring.primary().?, .version = 1, .nonce = @splat(3) },
    }, ack, &packet);
    try testing.expectEqualSlices(u8, &.{ 0xf4, 4, 'p', 'r', 'o', 'd' }, encoded[0..6]);

    var decoded: Decoded = undefined;
    const options: InboundOptions = .{
        .label = "prod",
        .skip_inbound_label_check = false,
        .keys = keyring.installed(),
        .verify_incoming = true,
    };
    try inbound.decode(options, encoded, &decoded);
    try testing.expectEqual(@as(u32, 1), decoded.count);
    try testing.expectEqualSlices(u8, ack, decoded.parts[0]);

    var wrong_label = options;
    wrong_label.label = "dev";
    try testing.expectError(error.LabelMismatch, inbound.decode(wrong_label, encoded, &decoded));

    // Flip one ciphertext bit: authentication must fail.
    var corrupt = packet;
    corrupt[20] ^= 1;
    try testing.expectError(error.DecryptFailed, inbound.decode(options, corrupt[0..encoded.len], &decoded));
}

test "checksum mismatch and nested layers are rejected" {
    const inbound = try testing.allocator.create(InboundCodec);
    defer testing.allocator.destroy(inbound);
    var decoded: Decoded = undefined;
    // [has_crc][wrong crc][nack...]
    const bad_crc = [_]u8{ 12, 0, 0, 0, 0, 11, 0x81, 0xa5, 'S', 'e', 'q', 'N', 'o', 1 };
    try testing.expectError(error.ChecksumMismatch, inbound.decode(plain_inbound, &bad_crc, &decoded));

    // A compound containing a compound.
    const nested = [_]u8{ 7, 1, 0, 3, 7, 0, 0 };
    try testing.expectError(error.LayerUnexpected, inbound.decode(plain_inbound, &nested, &decoded));
}

test "truncated compound keeps the complete messages" {
    const inbound = try testing.allocator.create(InboundCodec);
    defer testing.allocator.destroy(inbound);
    var decoded: Decoded = undefined;
    // Two parts declared (1 byte and 5 bytes), only the first present in full.
    const truncated = [_]u8{ 7, 2, 0, 1, 0, 5, 8, 8, 1 };
    try inbound.decode(plain_inbound, &truncated, &decoded);
    try testing.expectEqual(@as(u32, 1), decoded.count);
    try testing.expectEqual(@as(u32, 1), decoded.truncated);
}

test "label header matches Go" {
    var buffer: [16]u8 = undefined;
    const header = try label_write("prod", &buffer);
    var expected: [16]u8 = undefined;
    const golden_bytes = try golden.vector("label", &expected);
    try testing.expectEqualSlices(u8, golden_bytes[0..header.len], header);
}
