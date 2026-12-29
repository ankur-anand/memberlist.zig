// Copyright 2011 The Go Authors. All rights reserved.
// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: BSD-3-Clause
//
// Ported from Go's compress/lzw. Use of this source code is governed by a BSD-style
// license that can be found in LICENSES/BSD-3-Clause-Go.txt.

//! LZW compression compatible with Go's `compress/lzw` in LSB order with 8-bit literals, which
//! is the only compression memberlist uses on the wire. Ported from Go's reader.go/writer.go.
//!
//! Both directions work on whole buffers (memberlist always compresses complete messages) and
//! never allocate: the coding tables live in the `Compressor`/`Decompressor` structs, which
//! callers keep around (they are large: 64 KiB and 20 KiB).

const std = @import("std");
const assert = std.debug.assert;

const literal_width = 8;
const width_max = 12;
const code_max: u32 = (1 << width_max) - 1;
const code_clear: u32 = 1 << literal_width;
const code_eof: u32 = code_clear + 1;

pub const CompressError = error{BufferTooSmall};

pub const DecompressError = error{
    /// The compressed stream ended without an EOF code.
    Truncated,
    /// A code that cannot appear in a valid stream.
    InvalidCode,
    /// The output exceeds the caller's buffer (the decompression-bomb limit).
    OutputTooLarge,
};

const BitWriter = struct {
    target: []u8,
    size: u32 = 0,
    bits: u32 = 0,
    bit_count: u5 = 0,

    fn write(writer: *BitWriter, code: u32, width: u5) CompressError!void {
        assert(code < (@as(u32, 1) << width));
        writer.bits |= code << writer.bit_count;
        writer.bit_count += width;
        while (writer.bit_count >= 8) {
            if (writer.size == writer.target.len) return error.BufferTooSmall;
            writer.target[writer.size] = @truncate(writer.bits);
            writer.size += 1;
            writer.bits >>= 8;
            writer.bit_count -= 8;
        }
    }

    fn flush(writer: *BitWriter) CompressError!void {
        if (writer.bit_count == 0) return;
        if (writer.size == writer.target.len) return error.BufferTooSmall;
        writer.target[writer.size] = @truncate(writer.bits);
        writer.size += 1;
        writer.bits = 0;
        writer.bit_count = 0;
    }
};

pub const Compressor = struct {
    const table_size = 4 * (1 << width_max);
    const table_mask = table_size - 1;
    const entry_invalid = 0;

    /// Open-addressed hash table: entry = (prefix_code << 8 | literal) << 12 | code.
    table: [table_size]u32,

    /// Compresses `source` into `target`, producing exactly the bytes Go's writer produces for
    /// a single Write followed by Close. Returns the compressed bytes.
    pub fn compress(compressor: *Compressor, source: []const u8, target: []u8) CompressError![]u8 {
        @memset(&compressor.table, entry_invalid);
        var writer: BitWriter = .{ .target = target };
        var width: u5 = literal_width + 1;
        var hi: u32 = code_eof;
        var overflow: u32 = code_clear << 1;

        // Go emits a clear code before the first literal, and a clear code alone for empty
        // input.
        try writer.write(code_clear, width);
        if (source.len == 0) {
            try writer.write(code_eof, width);
            try writer.flush();
            return target[0..writer.size];
        }

        var code: u32 = source[0];
        for (source[1..]) |byte| {
            const literal: u32 = byte;
            const key = code << 8 | literal;
            var hash = (key >> 12 ^ key) & table_mask;
            if (compressor.find(key, hash)) |found| {
                code = found;
                continue;
            }
            try writer.write(code, width);
            code = literal;
            // Allocate the next code, resetting the table when codes run out (incHi in Go).
            hi += 1;
            if (hi == overflow) {
                width += 1;
                overflow <<= 1;
            }
            if (hi == code_max) {
                try writer.write(code_clear, width);
                width = literal_width + 1;
                hi = code_eof;
                overflow = code_clear << 1;
                @memset(&compressor.table, entry_invalid);
                continue;
            }
            while (compressor.table[hash] != entry_invalid) {
                hash = (hash + 1) & table_mask;
            }
            compressor.table[hash] = (key << 12) | hi;
        }

        try writer.write(code, width);
        hi += 1;
        if (hi == overflow) {
            width += 1;
            overflow <<= 1;
        }
        if (hi == code_max) {
            try writer.write(code_clear, width);
            width = literal_width + 1;
        }
        try writer.write(code_eof, width);
        try writer.flush();
        return target[0..writer.size];
    }

    fn find(compressor: *const Compressor, key: u32, hash_start: u32) ?u32 {
        var hash = hash_start;
        // Bounded: the table is never more than a quarter full (4096 codes in 16384 slots).
        var probes: u32 = 0;
        while (probes < table_size) : (probes += 1) {
            const entry = compressor.table[hash];
            if (entry == entry_invalid) return null;
            if (key == entry >> 12) return entry & code_max;
            hash = (hash + 1) & table_mask;
        }
        unreachable;
    }
};

pub const Decompressor = struct {
    const code_invalid: u16 = 0xffff;

    suffix: [1 << width_max]u8,
    prefix: [1 << width_max]u16,
    /// Scratch for expanding one code, which is written back to front.
    expansion: [1 << width_max]u8,

    /// Decompresses a complete stream into `target`. Fails with `OutputTooLarge` rather than
    /// writing past `target`, which bounds memory against decompression bombs.
    pub fn decompress(
        decompressor: *Decompressor,
        source: []const u8,
        target: []u8,
    ) DecompressError![]u8 {
        var bits: u32 = 0;
        var bit_count: u5 = 0;
        var source_index: u32 = 0;
        var target_size: u32 = 0;

        var width: u5 = literal_width + 1;
        var hi: u16 = code_eof;
        var overflow: u16 = 1 << (literal_width + 1);
        var last: u16 = code_invalid;

        while (true) {
            while (bit_count < width) {
                if (source_index == source.len) return error.Truncated;
                bits |= @as(u32, source[source_index]) << bit_count;
                source_index += 1;
                bit_count += 8;
            }
            const code: u16 = @intCast(bits & ((@as(u32, 1) << width) - 1));
            bits >>= width;
            bit_count -= width;

            if (code == code_clear) {
                width = literal_width + 1;
                hi = code_eof;
                overflow = 1 << (literal_width + 1);
                last = code_invalid;
                continue;
            }
            if (code == code_eof) return target[0..target_size];

            const expansion = if (code < code_clear)
                decompressor.expand_literal(code, last, hi)
            else if (code <= hi)
                try decompressor.expand_code(code, last, hi)
            else
                return error.InvalidCode;

            if (target.len - target_size < expansion.len) return error.OutputTooLarge;
            @memcpy(target[target_size..][0..expansion.len], expansion);
            target_size += @intCast(expansion.len);

            last = code;
            hi += 1;
            if (hi >= overflow) {
                assert(hi == overflow);
                if (width == width_max) {
                    last = code_invalid;
                    hi -= 1;
                } else {
                    width += 1;
                    overflow = @as(u16, 1) << @intCast(width);
                }
            }
        }
    }

    fn expand_literal(decompressor: *Decompressor, code: u16, last: u16, hi: u16) []const u8 {
        assert(code < code_clear);
        if (last != code_invalid) {
            decompressor.suffix[hi] = @intCast(code);
            decompressor.prefix[hi] = last;
        }
        const index = decompressor.expansion.len - 1;
        decompressor.expansion[index] = @intCast(code);
        return decompressor.expansion[index..];
    }

    fn expand_code(
        decompressor: *Decompressor,
        code: u16,
        last: u16,
        hi: u16,
    ) DecompressError![]const u8 {
        assert(code > code_eof);
        assert(code <= hi);
        var index: usize = decompressor.expansion.len - 1;
        var current = code;
        if (code == hi and last != code_invalid) {
            // The KwKwK case: the code being defined is used immediately.
            current = last;
            while (current >= code_clear) current = decompressor.prefix[current];
            decompressor.expansion[index] = @intCast(current);
            index -= 1;
            current = last;
        }
        // Each step moves to a strictly smaller code, so this terminates within 4096 steps.
        while (current >= code_clear) {
            if (index == 0) return error.InvalidCode;
            decompressor.expansion[index] = decompressor.suffix[current];
            index -= 1;
            current = decompressor.prefix[current];
        }
        decompressor.expansion[index] = @intCast(current);
        if (last != code_invalid) {
            decompressor.suffix[hi] = @intCast(current);
            decompressor.prefix[hi] = last;
        }
        return decompressor.expansion[index..];
    }
};

const testing = std.testing;
const golden = @import("testing/golden.zig");

test "compress and decompress match Go byte-for-byte" {
    const compressor = try testing.allocator.create(Compressor);
    defer testing.allocator.destroy(compressor);
    const decompressor = try testing.allocator.create(Decompressor);
    defer testing.allocator.destroy(decompressor);

    var source_buffer: [8192]u8 = undefined;
    var expected_buffer: [8192]u8 = undefined;
    var output_buffer: [8192]u8 = undefined;
    var case: u32 = 0;
    while (case < 5) : (case += 1) {
        var name_buffer: [8]u8 = undefined;
        const name = try std.fmt.bufPrint(&name_buffer, "lzw{d}", .{case});
        var tokens = try golden.fields(name, 0);
        // An empty input has an empty hex field, which the tokenizer skips.
        const first = tokens.next().?;
        const second = tokens.next();
        const source_hex = if (second == null) "" else first;
        const expected_hex = second orelse first;
        const source = try golden.decode_hex(source_hex, &source_buffer);
        const expected = try golden.decode_hex(expected_hex, &expected_buffer);

        const compressed = try compressor.compress(source, &output_buffer);
        try testing.expectEqualSlices(u8, expected, compressed);

        var round_trip: [8192]u8 = undefined;
        const decompressed = try decompressor.decompress(expected, &round_trip);
        try testing.expectEqualSlices(u8, source, decompressed);
    }
}

test "round trip through a table reset" {
    const compressor = try testing.allocator.create(Compressor);
    defer testing.allocator.destroy(compressor);
    const decompressor = try testing.allocator.create(Decompressor);
    defer testing.allocator.destroy(decompressor);

    // Pseudo-random bytes exhaust all 4096 codes several times over.
    const source = try testing.allocator.alloc(u8, 200_000);
    defer testing.allocator.free(source);
    var prng = std.Random.DefaultPrng.init(42);
    prng.random().bytes(source);
    for (source[100_000..], 0..) |*byte, index| byte.* = @truncate(index % 7);

    const compressed_buffer = try testing.allocator.alloc(u8, 400_000);
    defer testing.allocator.free(compressed_buffer);
    const compressed = try compressor.compress(source, compressed_buffer);

    const output = try testing.allocator.alloc(u8, source.len);
    defer testing.allocator.free(output);
    const decompressed = try decompressor.decompress(compressed, output);
    try testing.expectEqualSlices(u8, source, decompressed);

    // One byte short of room must fail cleanly, not overflow.
    try testing.expectError(
        error.OutputTooLarge,
        decompressor.decompress(compressed, output[0 .. output.len - 1]),
    );
}

test "decompress rejects truncated and invalid input" {
    const decompressor = try testing.allocator.create(Decompressor);
    defer testing.allocator.destroy(decompressor);
    var output: [64]u8 = undefined;
    // "a" compressed is 00c30404; dropping the last byte loses the EOF code.
    try testing.expectError(error.Truncated, decompressor.decompress(&.{ 0x00, 0xc3, 0x04 }, &output));
    // A first code of 0x1ff (above hi) is invalid.
    try testing.expectError(error.InvalidCode, decompressor.decompress(&.{ 0xff, 0x01 }, &output));
}
