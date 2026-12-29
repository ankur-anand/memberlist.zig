// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

//! Fixed-capacity queues, allocated once.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

/// A ring buffer of `T` with a fixed capacity.
pub fn Fifo(comptime T: type) type {
    return struct {
        items: []T,
        head: u32 = 0,
        count: u32 = 0,

        const Self = @This();

        pub fn init(gpa: Allocator, capacity: u32) Allocator.Error!Self {
            assert(capacity >= 1);
            return .{ .items = try gpa.alloc(T, capacity) };
        }

        pub fn deinit(fifo: *Self, gpa: Allocator) void {
            gpa.free(fifo.items);
            fifo.* = undefined;
        }

        pub fn full(fifo: *const Self) bool {
            return fifo.count == fifo.items.len;
        }

        /// Returns a pointer to a new tail item to fill in, or null when full.
        pub fn push(fifo: *Self) ?*T {
            if (fifo.full()) return null;
            const index = (fifo.head + fifo.count) % fifo.items.len;
            fifo.count += 1;
            return &fifo.items[index];
        }

        /// The head item, without removing it.
        pub fn peek(fifo: *const Self) ?*T {
            if (fifo.count == 0) return null;
            return &fifo.items[fifo.head];
        }

        /// Removes the head item. The pointer stays valid until the next `push`.
        pub fn pop(fifo: *Self) ?*T {
            if (fifo.count == 0) return null;
            const item = &fifo.items[fifo.head];
            fifo.head = @intCast((fifo.head + 1) % fifo.items.len);
            fifo.count -= 1;
            return item;
        }
    };
}

/// Variable-size byte records released in the order they were allocated. Each record is
/// contiguous: when the tail does not fit before the end of the buffer, it wraps to the start
/// and the gap at the end is skipped.
pub const ByteRing = struct {
    buffer: []u8,
    /// Start of the oldest live record.
    head: u32 = 0,
    /// Where the next record goes.
    tail: u32 = 0,
    /// When the live records wrap, the end of the records before the wrap; otherwise null.
    wrap_end: ?u32 = null,
    records: u32 = 0,

    pub fn init(gpa: Allocator, capacity: u32) Allocator.Error!ByteRing {
        return .{ .buffer = try gpa.alloc(u8, capacity) };
    }

    pub fn deinit(ring: *ByteRing, gpa: Allocator) void {
        gpa.free(ring.buffer);
        ring.* = undefined;
    }

    /// Reserves `size` contiguous bytes. Returns the offset, or null when there is no room.
    pub fn allocate(ring: *ByteRing, size: u32) ?u32 {
        if (ring.records == 0) {
            ring.head = 0;
            ring.tail = 0;
            ring.wrap_end = null;
        }
        if (ring.wrap_end == null) {
            if (ring.buffer.len - ring.tail >= size) {
                defer ring.tail += size;
                ring.records += 1;
                return ring.tail;
            }
            // Wrap: the new record must end at or before the start of the oldest live record.
            // `wrap_end` tells a full wrapped ring apart from an empty one.
            if (size <= ring.head) {
                ring.wrap_end = ring.tail;
                ring.tail = size;
                ring.records += 1;
                return 0;
            }
            return null;
        }
        if (ring.head - ring.tail >= size) {
            defer ring.tail += size;
            ring.records += 1;
            return ring.tail;
        }
        return null;
    }

    pub fn slice(ring: *const ByteRing, offset: u32, size: u32) []u8 {
        return ring.buffer[offset..][0..size];
    }

    /// Releases the oldest record, which must be the one at `offset`.
    pub fn release(ring: *ByteRing, offset: u32, size: u32) void {
        assert(ring.records > 0);
        if (ring.wrap_end) |wrap_end| {
            if (ring.head == wrap_end) {
                // The pre-wrap records are all gone; the oldest record is at the start.
                ring.head = 0;
                ring.wrap_end = null;
            }
        }
        assert(offset == ring.head);
        ring.head += size;
        ring.records -= 1;
        if (ring.wrap_end) |wrap_end| {
            if (ring.head == wrap_end) {
                ring.head = 0;
                ring.wrap_end = null;
            }
        }
    }
};

const testing = std.testing;

test "fifo wraps" {
    var fifo = try Fifo(u32).init(testing.allocator, 3);
    defer fifo.deinit(testing.allocator);
    var value: u32 = 0;
    var expected: u32 = 0;
    while (value < 10) : (value += 1) {
        fifo.push().?.* = value;
        if (fifo.full()) {
            try testing.expectEqual(expected, fifo.pop().?.*);
            expected += 1;
        }
    }
    try testing.expect(fifo.push() != null);
    try testing.expect(fifo.push() == null);
}

test "byte ring allocates contiguously in FIFO order" {
    var ring = try ByteRing.init(testing.allocator, 10);
    defer ring.deinit(testing.allocator);
    const a = ring.allocate(4).?;
    const b = ring.allocate(4).?;
    try testing.expect(ring.allocate(3) == null);
    ring.release(a, 4);
    // 2 bytes left at the end: a 3 byte record wraps to the start (before b at 4).
    const c = ring.allocate(3).?;
    try testing.expectEqual(@as(u32, 0), c);
    try testing.expectEqual(@as(u32, 3), ring.allocate(1).?);
    try testing.expect(ring.allocate(1) == null);
    ring.release(b, 4);
    ring.release(c, 3);
    ring.release(3, 1);
    try testing.expectEqual(@as(u32, 0), ring.records);
    try testing.expectEqual(@as(u32, 0), ring.allocate(10).?);
}

test "byte ring random workload preserves records" {
    var ring = try ByteRing.init(testing.allocator, 64);
    defer ring.deinit(testing.allocator);
    var prng = std.Random.DefaultPrng.init(3);
    const random = prng.random();
    const Record = struct { offset: u32, size: u32, fill: u8 };
    var live = try Fifo(Record).init(testing.allocator, 64);
    defer live.deinit(testing.allocator);
    var step: u32 = 0;
    while (step < 5000) : (step += 1) {
        if (random.boolean()) {
            const size = 1 + random.uintLessThan(u32, 20);
            if (ring.allocate(size)) |offset| {
                const fill: u8 = @truncate(step);
                @memset(ring.slice(offset, size), fill);
                live.push().?.* = .{ .offset = offset, .size = size, .fill = fill };
            }
        } else if (live.pop()) |record| {
            for (ring.slice(record.offset, record.size)) |byte| try testing.expectEqual(record.fill, byte);
            ring.release(record.offset, record.size);
        }
    }
}
