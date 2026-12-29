// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! The subset of MessagePack that HashiCorp memberlist puts on the wire, encoded the way
//! `github.com/hashicorp/go-msgpack/v2` does with its default `MsgpackHandle`:
//!
//! - Structs are maps keyed by Go field name, with keys sorted.
//! - Strings and `[]byte` (including `Vsn []uint8`) both use the old "raw" family:
//!   fixstr, str16, str32. Never str8 and never bin.
//! - Unsigned integers use the smallest of positive fixint, uint8/16/32/64.
//! - Signed integers use positive fixint, then int16/int32/int64 (never uint).
//! - A nil slice is nil.
//!
//! The decoder is deliberately more liberal than the encoder (it accepts str8, bin and any
//! integer width) so that peers using a newer msgpack configuration still interoperate.
//!
//! Neither side allocates. The encoder writes into a caller-owned buffer. The decoder returns
//! slices that alias its input.

const std = @import("std");
const assert = std.debug.assert;

pub const EncodeError = error{BufferTooSmall};

pub const DecodeError = error{
    /// The input ended in the middle of a value. On a stream this means "need more bytes".
    Truncated,
    /// The input is not valid for the expected type.
    Invalid,
};

pub const Encoder = struct {
    buffer: []u8,
    size: u32 = 0,

    pub fn init(buffer: []u8) Encoder {
        assert(buffer.len <= std.math.maxInt(u32));
        return .{ .buffer = buffer };
    }

    pub fn written(encoder: *const Encoder) []u8 {
        return encoder.buffer[0..encoder.size];
    }

    fn reserve(encoder: *Encoder, count: u32) EncodeError![]u8 {
        assert(encoder.size <= encoder.buffer.len);
        if (encoder.buffer.len - encoder.size < count) return error.BufferTooSmall;
        const slice = encoder.buffer[encoder.size..][0..count];
        encoder.size += count;
        return slice;
    }

    pub fn write_byte(encoder: *Encoder, byte: u8) EncodeError!void {
        const slice = try encoder.reserve(1);
        slice[0] = byte;
    }

    pub fn write_raw(encoder: *Encoder, bytes: []const u8) EncodeError!void {
        assert(bytes.len <= std.math.maxInt(u32));
        const slice = try encoder.reserve(@intCast(bytes.len));
        @memcpy(slice, bytes);
    }

    fn write_big(encoder: *Encoder, comptime T: type, value: T) EncodeError!void {
        const slice = try encoder.reserve(@sizeOf(T));
        std.mem.writeInt(T, slice[0..@sizeOf(T)], value, .big);
    }

    pub fn map_header(encoder: *Encoder, count: u32) EncodeError!void {
        if (count <= 15) {
            try encoder.write_byte(0x80 | @as(u8, @intCast(count)));
        } else if (count <= std.math.maxInt(u16)) {
            try encoder.write_byte(0xde);
            try encoder.write_big(u16, @intCast(count));
        } else {
            try encoder.write_byte(0xdf);
            try encoder.write_big(u32, count);
        }
    }

    pub fn array_header(encoder: *Encoder, count: u32) EncodeError!void {
        if (count <= 15) {
            try encoder.write_byte(0x90 | @as(u8, @intCast(count)));
        } else if (count <= std.math.maxInt(u16)) {
            try encoder.write_byte(0xdc);
            try encoder.write_big(u16, @intCast(count));
        } else {
            try encoder.write_byte(0xdd);
            try encoder.write_big(u32, count);
        }
    }

    /// Strings and byte slices share the raw encoding, as in go-msgpack without `WriteExt`.
    pub fn string(encoder: *Encoder, bytes: []const u8) EncodeError!void {
        assert(bytes.len <= std.math.maxInt(u32));
        const size: u32 = @intCast(bytes.len);
        if (size <= 31) {
            try encoder.write_byte(0xa0 | @as(u8, @intCast(size)));
        } else if (size <= std.math.maxInt(u16)) {
            try encoder.write_byte(0xda);
            try encoder.write_big(u16, @intCast(size));
        } else {
            try encoder.write_byte(0xdb);
            try encoder.write_big(u32, size);
        }
        try encoder.write_raw(bytes);
    }

    /// A Go `[]byte` field: nil when empty (Go encodes a nil slice as nil, and every empty
    /// slice memberlist sends is nil).
    pub fn bytes_or_nil(encoder: *Encoder, bytes: []const u8) EncodeError!void {
        if (bytes.len == 0) {
            try encoder.nil();
        } else {
            try encoder.string(bytes);
        }
    }

    pub fn nil(encoder: *Encoder) EncodeError!void {
        try encoder.write_byte(0xc0);
    }

    pub fn boolean(encoder: *Encoder, value: bool) EncodeError!void {
        try encoder.write_byte(if (value) 0xc3 else 0xc2);
    }

    pub fn uint(encoder: *Encoder, value: u64) EncodeError!void {
        if (value <= 0x7f) {
            try encoder.write_byte(@intCast(value));
        } else if (value <= std.math.maxInt(u8)) {
            try encoder.write_byte(0xcc);
            try encoder.write_byte(@intCast(value));
        } else if (value <= std.math.maxInt(u16)) {
            try encoder.write_byte(0xcd);
            try encoder.write_big(u16, @intCast(value));
        } else if (value <= std.math.maxInt(u32)) {
            try encoder.write_byte(0xce);
            try encoder.write_big(u32, @intCast(value));
        } else {
            try encoder.write_byte(0xcf);
            try encoder.write_big(u64, value);
        }
    }

    /// Mirrors go-msgpack's `EncodeInt`: fixint for [-32, 127], otherwise the smallest signed
    /// width. Positive values above 127 use int16 rather than int8.
    pub fn int(encoder: *Encoder, value: i64) EncodeError!void {
        if (value > std.math.maxInt(i8)) {
            if (value <= std.math.maxInt(i16)) {
                try encoder.write_byte(0xd1);
                try encoder.write_big(i16, @intCast(value));
            } else if (value <= std.math.maxInt(i32)) {
                try encoder.write_byte(0xd2);
                try encoder.write_big(i32, @intCast(value));
            } else {
                try encoder.write_byte(0xd3);
                try encoder.write_big(i64, value);
            }
        } else if (value >= -32) {
            try encoder.write_byte(@bitCast(@as(i8, @intCast(value))));
        } else if (value >= std.math.minInt(i8)) {
            try encoder.write_byte(0xd0);
            try encoder.write_big(i8, @intCast(value));
        } else if (value >= std.math.minInt(i16)) {
            try encoder.write_byte(0xd1);
            try encoder.write_big(i16, @intCast(value));
        } else if (value >= std.math.minInt(i32)) {
            try encoder.write_byte(0xd2);
            try encoder.write_big(i32, @intCast(value));
        } else {
            try encoder.write_byte(0xd3);
            try encoder.write_big(i64, value);
        }
    }
};

pub const Decoder = struct {
    buffer: []const u8,
    offset: u32 = 0,

    pub fn init(buffer: []const u8) Decoder {
        assert(buffer.len <= std.math.maxInt(u32));
        return .{ .buffer = buffer };
    }

    pub fn remaining(decoder: *const Decoder) []const u8 {
        return decoder.buffer[decoder.offset..];
    }

    fn take(decoder: *Decoder, count: u32) DecodeError![]const u8 {
        assert(decoder.offset <= decoder.buffer.len);
        if (decoder.buffer.len - decoder.offset < count) return error.Truncated;
        const slice = decoder.buffer[decoder.offset..][0..count];
        decoder.offset += count;
        return slice;
    }

    fn take_byte(decoder: *Decoder) DecodeError!u8 {
        return (try decoder.take(1))[0];
    }

    fn peek_byte(decoder: *const Decoder) DecodeError!u8 {
        if (decoder.offset == decoder.buffer.len) return error.Truncated;
        return decoder.buffer[decoder.offset];
    }

    fn take_big(decoder: *Decoder, comptime T: type) DecodeError!T {
        const slice = try decoder.take(@sizeOf(T));
        return std.mem.readInt(T, slice[0..@sizeOf(T)], .big);
    }

    pub fn map_header(decoder: *Decoder) DecodeError!u32 {
        const tag = try decoder.take_byte();
        return switch (tag) {
            0x80...0x8f => tag & 0x0f,
            0xde => try decoder.take_big(u16),
            0xdf => try decoder.take_big(u32),
            else => error.Invalid,
        };
    }

    pub fn array_header(decoder: *Decoder) DecodeError!u32 {
        const tag = try decoder.take_byte();
        return switch (tag) {
            0x90...0x9f => tag & 0x0f,
            0xdc => try decoder.take_big(u16),
            0xdd => try decoder.take_big(u32),
            else => error.Invalid,
        };
    }

    /// Accepts any string or binary encoding, and nil as the empty slice.
    pub fn string(decoder: *Decoder) DecodeError![]const u8 {
        const tag = try decoder.take_byte();
        const size: u32 = switch (tag) {
            0xa0...0xbf => tag & 0x1f,
            0xd9, 0xc4 => try decoder.take_byte(),
            0xda, 0xc5 => try decoder.take_big(u16),
            0xdb, 0xc6 => try decoder.take_big(u32),
            0xc0 => 0,
            else => return error.Invalid,
        };
        return decoder.take(size);
    }

    /// Reads a byte slice into `target`, accepting the raw/bin encodings and also an array of
    /// small integers (how a Go `[]uint8` would look under a different codec configuration).
    /// Returns the number of bytes on the wire, which may exceed `target.len`: the excess is
    /// consumed and dropped, because callers only ever care about a fixed-size prefix (Vsn).
    pub fn bytes_into(decoder: *Decoder, target: []u8) DecodeError!u32 {
        const tag = try decoder.peek_byte();
        if ((tag >= 0x90 and tag <= 0x9f) or tag == 0xdc or tag == 0xdd) {
            const count = try decoder.array_header();
            var index: u32 = 0;
            while (index < count) : (index += 1) {
                const value = try decoder.uint(u8);
                if (index < target.len) target[index] = value;
            }
            return count;
        }
        const bytes = try decoder.string();
        const count: u32 = @intCast(@min(bytes.len, target.len));
        @memcpy(target[0..count], bytes[0..count]);
        return @intCast(bytes.len);
    }

    pub fn boolean(decoder: *Decoder) DecodeError!bool {
        return switch (try decoder.take_byte()) {
            0xc3 => true,
            0xc2 => false,
            0xc0 => false,
            else => error.Invalid,
        };
    }

    /// Reads any integer encoding into a signed 64-bit value. Nil decodes as zero.
    pub fn int(decoder: *Decoder) DecodeError!i64 {
        const tag = try decoder.take_byte();
        return switch (tag) {
            0x00...0x7f => tag,
            0xe0...0xff => @as(i8, @bitCast(tag)),
            0xcc => try decoder.take_byte(),
            0xcd => try decoder.take_big(u16),
            0xce => try decoder.take_big(u32),
            0xcf => std.math.cast(i64, try decoder.take_big(u64)) orelse error.Invalid,
            0xd0 => try decoder.take_big(i8),
            0xd1 => try decoder.take_big(i16),
            0xd2 => try decoder.take_big(i32),
            0xd3 => try decoder.take_big(i64),
            0xc0 => 0,
            else => error.Invalid,
        };
    }

    /// Reads any integer encoding that fits in the unsigned type `T`.
    pub fn uint(decoder: *Decoder, comptime T: type) DecodeError!T {
        comptime assert(@typeInfo(T).int.signedness == .unsigned);
        comptime assert(@bitSizeOf(T) <= 64);
        const tag = try decoder.peek_byte();
        if (tag == 0xcf) {
            decoder.offset += 1;
            return std.math.cast(T, try decoder.take_big(u64)) orelse error.Invalid;
        }
        const value = try decoder.int();
        return std.math.cast(T, value) orelse error.Invalid;
    }

    /// Skips one complete value of any type, including nested maps and arrays. Iterative, not
    /// recursive: `pending` counts the values still to skip, and is bounded because every
    /// value occupies at least one byte of input.
    pub fn skip(decoder: *Decoder) DecodeError!void {
        var pending: u64 = 1;
        while (pending > 0) {
            pending -= 1;
            const tag = try decoder.take_byte();
            switch (tag) {
                0x00...0x7f, 0xe0...0xff, 0xc0, 0xc2, 0xc3 => {},
                0x80...0x8f => pending += 2 * @as(u64, tag & 0x0f),
                0x90...0x9f => pending += tag & 0x0f,
                0xa0...0xbf => _ = try decoder.take(tag & 0x1f),
                0xc4, 0xd9 => _ = try decoder.take(try decoder.take_byte()),
                0xc5, 0xda => _ = try decoder.take(try decoder.take_big(u16)),
                0xc6, 0xdb => _ = try decoder.take(try decoder.take_big(u32)),
                0xc7 => _ = try decoder.take(@as(u32, try decoder.take_byte()) + 1),
                0xc8 => _ = try decoder.take(@as(u32, try decoder.take_big(u16)) + 1),
                0xc9 => {
                    const size = try decoder.take_big(u32);
                    if (size == std.math.maxInt(u32)) return error.Truncated;
                    _ = try decoder.take(size + 1);
                },
                0xca => _ = try decoder.take(4),
                0xcb => _ = try decoder.take(8),
                0xcc, 0xd0 => _ = try decoder.take(1),
                0xcd, 0xd1 => _ = try decoder.take(2),
                0xce, 0xd2 => _ = try decoder.take(4),
                0xcf, 0xd3 => _ = try decoder.take(8),
                0xd4 => _ = try decoder.take(2),
                0xd5 => _ = try decoder.take(3),
                0xd6 => _ = try decoder.take(5),
                0xd7 => _ = try decoder.take(9),
                0xd8 => _ = try decoder.take(17),
                0xdc => pending += try decoder.take_big(u16),
                0xdd => pending += try decoder.take_big(u32),
                0xde => pending += 2 * @as(u64, try decoder.take_big(u16)),
                0xdf => pending += 2 * @as(u64, try decoder.take_big(u32)),
                0xc1 => return error.Invalid,
            }
            // Every pending value needs at least one more byte. A declared count beyond that
            // is a truncated (or malicious) input; failing now keeps the loop bounded.
            if (pending > decoder.buffer.len - decoder.offset) return error.Truncated;
        }
    }
};

const testing = std.testing;

test "encode integers like go-msgpack" {
    var buffer: [16]u8 = undefined;
    const cases = [_]struct { value: i64, expected: []const u8 }{
        .{ .value = 2, .expected = &.{0x02} },
        .{ .value = 127, .expected = &.{0x7f} },
        .{ .value = 128, .expected = &.{ 0xd1, 0x00, 0x80 } },
        .{ .value = 300, .expected = &.{ 0xd1, 0x01, 0x2c } },
        .{ .value = 70000, .expected = &.{ 0xd2, 0x00, 0x01, 0x11, 0x70 } },
        .{ .value = -1, .expected = &.{0xff} },
        .{ .value = -33, .expected = &.{ 0xd0, 0xdf } },
    };
    for (cases) |case| {
        var encoder = Encoder.init(&buffer);
        try encoder.int(case.value);
        try testing.expectEqualSlices(u8, case.expected, encoder.written());
        var decoder = Decoder.init(encoder.written());
        try testing.expectEqual(case.value, try decoder.int());
    }
}

test "encode unsigned and strings like go-msgpack" {
    var buffer: [80]u8 = undefined;
    var encoder = Encoder.init(&buffer);
    try encoder.uint(42);
    try encoder.uint(300);
    try encoder.uint(70000);
    try testing.expectEqualSlices(
        u8,
        &.{ 0x2a, 0xcd, 0x01, 0x2c, 0xce, 0x00, 0x01, 0x11, 0x70 },
        encoder.written(),
    );

    encoder = Encoder.init(&buffer);
    const long = "x" ** 40;
    try encoder.string(long);
    // No str8: go-msgpack without WriteExt jumps from fixstr to str16.
    try testing.expectEqualSlices(u8, &.{ 0xda, 0x00, 40 }, encoder.written()[0..3]);
    var decoder = Decoder.init(encoder.written());
    try testing.expectEqualSlices(u8, long, try decoder.string());
}

test "decoder accepts str8 and bin" {
    var decoder = Decoder.init(&.{ 0xd9, 2, 'h', 'i', 0xc4, 1, 7 });
    try testing.expectEqualSlices(u8, "hi", try decoder.string());
    try testing.expectEqualSlices(u8, &.{7}, try decoder.string());
}

test "decoder reports truncation" {
    var decoder = Decoder.init(&.{ 0xda, 0x00, 0x05, 'a' });
    try testing.expectError(error.Truncated, decoder.string());
    decoder = Decoder.init(&.{0xcd});
    try testing.expectError(error.Truncated, decoder.uint(u16));
}

test "uint range checks" {
    var decoder = Decoder.init(&.{ 0xcd, 0x01, 0x00 });
    try testing.expectError(error.Invalid, decoder.uint(u8));
    decoder = Decoder.init(&.{0xff});
    try testing.expectError(error.Invalid, decoder.uint(u32));
}

test "skip nested values without recursion" {
    // {"a": [1, {"b": "c"}], "d": nil}
    const input = [_]u8{ 0x82, 0xa1, 'a', 0x92, 0x01, 0x81, 0xa1, 'b', 0xa1, 'c', 0xa1, 'd', 0xc0, 0x07 };
    var decoder = Decoder.init(&input);
    try decoder.skip();
    try testing.expectEqual(@as(u32, input.len - 1), decoder.offset);
}

test "skip rejects counts larger than the input" {
    var decoder = Decoder.init(&.{ 0xdd, 0xff, 0xff, 0xff, 0xff });
    try testing.expectError(error.Truncated, decoder.skip());
}

test "bytes_into accepts arrays and strings" {
    var target: [6]u8 = undefined;
    var decoder = Decoder.init(&.{ 0x93, 0x01, 0x05, 0x02 });
    try testing.expectEqual(@as(u32, 3), try decoder.bytes_into(&target));
    try testing.expectEqualSlices(u8, &.{ 1, 5, 2 }, target[0..3]);
    decoder = Decoder.init(&.{ 0xa6, 1, 5, 2, 0, 0, 0 });
    try testing.expectEqual(@as(u32, 6), try decoder.bytes_into(&target));
    try testing.expectEqualSlices(u8, &.{ 1, 5, 2, 0, 0, 0 }, &target);
}
