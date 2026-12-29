// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! Go's `TransmitLimitedQueue` over a fixed pool: broadcasts waiting to be piggybacked onto
//! gossip, each retransmitted `retransmit_mult * ceil(log10(n + 1))` times.
//!
//! Ordering matches Go's btree exactly: fewest transmits first, then largest message, then
//! newest. A named broadcast (membership news about a node) invalidates any queued broadcast
//! with the same name, so stale news is never sent. When the pool is full, the broadcast Go's
//! `Prune` would drop first (most transmitted, smallest, oldest) is evicted.
//!
//! All memory is allocated in `init`. The order is a sorted array of slot indexes, so
//! selecting the next broadcast that fits is a binary search.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

const constants = @import("constants.zig");
const timing = @import("timing.zig");

/// Who to tell when a broadcast is finished (fully retransmitted, invalidated or evicted).
pub const Notify = enum(u8) {
    none = 0,
    leave = 1,
    update = 2,
};

const Slot = struct {
    transmits: u32,
    size: u32,
    id: u64,
    name_size: u16,
    notify: Notify,
    name: [constants.name_size_max]u8,
};

pub const BroadcastQueue = struct {
    slots: []Slot,
    messages: []u8,
    message_size_max: u32,
    /// Slot indexes sorted by (transmits ascending, size descending, id descending).
    order: []u32,
    order_count: u32 = 0,
    free: []u32,
    free_count: u32,
    /// Scratch for `select`: broadcasts to reinsert after one selection pass.
    reinsert: []u32,
    by_name: std.StringHashMapUnmanaged(u32) = .empty,
    id_next: u64 = 0,
    retransmit_mult: u32,
    /// Notifications for broadcasts finished since the last `take_finished`.
    finished_leave: bool = false,
    finished_update: bool = false,

    pub fn init(
        queue: *BroadcastQueue,
        gpa: Allocator,
        options: struct { capacity: u32, message_size_max: u32, retransmit_mult: u32 },
    ) Allocator.Error!void {
        assert(options.capacity >= 1);
        assert(options.message_size_max >= 1);
        queue.* = .{
            .slots = &.{},
            .messages = &.{},
            .message_size_max = options.message_size_max,
            .order = &.{},
            .free = &.{},
            .free_count = 0,
            .reinsert = &.{},
            .retransmit_mult = options.retransmit_mult,
        };
        errdefer queue.deinit(gpa);

        queue.slots = try gpa.alloc(Slot, options.capacity);
        queue.messages = try gpa.alloc(u8, @as(usize, options.capacity) * options.message_size_max);
        queue.order = try gpa.alloc(u32, options.capacity);
        queue.free = try gpa.alloc(u32, options.capacity);
        queue.reinsert = try gpa.alloc(u32, options.capacity);
        try queue.by_name.ensureTotalCapacity(gpa, options.capacity);

        for (queue.free, 0..) |*free, index| {
            free.* = @intCast(options.capacity - 1 - index);
        }
        queue.free_count = options.capacity;
    }

    pub fn deinit(queue: *BroadcastQueue, gpa: Allocator) void {
        gpa.free(queue.slots);
        gpa.free(queue.messages);
        gpa.free(queue.order);
        gpa.free(queue.free);
        gpa.free(queue.reinsert);
        queue.by_name.deinit(gpa);
        queue.* = undefined;
    }

    pub fn count(queue: *const BroadcastQueue) u32 {
        return queue.order_count;
    }

    /// Asserts the structural invariants: sorted order, every slot either queued or free, and
    /// names indexed exactly once. Linear in the queue size; for tests and simulation.
    pub fn check_invariants(queue: *const BroadcastQueue) void {
        assert(queue.order_count + queue.free_count == queue.slots.len);
        var named: u32 = 0;
        for (queue.order[0..queue.order_count], 0..) |slot_index, index| {
            const slot = &queue.slots[slot_index];
            if (slot.name_size > 0) {
                named += 1;
                assert(queue.by_name.get(slot.name[0..slot.name_size]).? == slot_index);
            }
            if (index == 0) continue;
            const previous = queue.slots[queue.order[index - 1]];
            assert(!queue.less(slot_index, previous.transmits, previous.size, previous.id));
        }
        assert(named == queue.by_name.count());
    }

    fn message(queue: *const BroadcastQueue, slot_index: u32) []u8 {
        const slot = &queue.slots[slot_index];
        const start = @as(usize, slot_index) * queue.message_size_max;
        return queue.messages[start..][0..slot.size];
    }

    fn name_of(queue: *const BroadcastQueue, slot_index: u32) []const u8 {
        const slot = &queue.slots[slot_index];
        return slot.name[0..slot.name_size];
    }

    /// Queues a broadcast. `name` is the node the news is about (empty for user broadcasts,
    /// which never invalidate each other).
    pub fn push(
        queue: *BroadcastQueue,
        name: []const u8,
        bytes: []const u8,
        notify: Notify,
    ) void {
        assert(bytes.len >= 1);
        assert(bytes.len <= queue.message_size_max);
        assert(name.len <= constants.name_size_max);

        if (name.len > 0) {
            if (queue.by_name.get(name)) |old| queue.finish(queue.order_remove_slot(old));
        }
        if (queue.free_count == 0) {
            // Evict what Go's Prune would drop first: the last broadcast in order.
            assert(queue.order_count > 0);
            queue.finish(queue.order_remove_at(queue.order_count - 1));
        }

        queue.free_count -= 1;
        const slot_index = queue.free[queue.free_count];
        queue.id_next += 1;
        const slot = &queue.slots[slot_index];
        slot.* = .{
            .transmits = 0,
            .size = @intCast(bytes.len),
            .id = queue.id_next,
            .name_size = @intCast(name.len),
            .notify = notify,
            .name = undefined,
        };
        @memcpy(slot.name[0..name.len], name);
        @memcpy(queue.message(slot_index), bytes);
        if (name.len > 0) {
            queue.by_name.putAssumeCapacityNoClobber(queue.name_of(slot_index), slot_index);
        }
        queue.order_insert(slot_index);
    }

    /// Fills `target` with broadcasts that fit in `limit` bytes, each costing its size plus
    /// `overhead`. Returns how many were selected. The slices stay valid until the next
    /// `push` (a finished broadcast's slot is only reused by `push`).
    pub fn select(
        queue: *BroadcastQueue,
        overhead: u32,
        limit: u32,
        node_count: u32,
        target: [][]const u8,
    ) u32 {
        if (queue.order_count == 0) return 0;
        const transmit_limit = timing.retransmit_limit(queue.retransmit_mult, node_count);
        var bytes_used: u32 = 0;
        var selected: u32 = 0;
        var reinsert_count: u32 = 0;

        var transmits = queue.slots[queue.order[0]].transmits;
        const transmits_max = queue.slots[queue.order[queue.order_count - 1]].transmits;
        while (transmits <= transmits_max and selected < target.len) {
            if (limit <= bytes_used + overhead) break;
            const free = limit - bytes_used - overhead;
            const index = queue.lower_bound(transmits, free, std.math.maxInt(u64));
            if (index == queue.order_count or queue.slots[queue.order[index]].transmits != transmits) {
                transmits += 1;
                continue;
            }
            const slot_index = queue.order_remove_at(index);
            const slot = &queue.slots[slot_index];
            assert(slot.size <= free);
            target[selected] = queue.message(slot_index);
            selected += 1;
            bytes_used += overhead + slot.size;

            if (slot.transmits + 1 >= transmit_limit) {
                queue.finish(slot_index);
            } else {
                slot.transmits += 1;
                queue.reinsert[reinsert_count] = slot_index;
                reinsert_count += 1;
            }
        }
        for (queue.reinsert[0..reinsert_count]) |slot_index| queue.order_insert(slot_index);
        return selected;
    }

    /// Drops every queued broadcast (Go's `Reset`).
    pub fn reset(queue: *BroadcastQueue) void {
        while (queue.order_count > 0) queue.finish(queue.order_remove_at(queue.order_count - 1));
        queue.id_next = 0;
    }

    pub fn take_finished(queue: *BroadcastQueue, notify: Notify) bool {
        const result = switch (notify) {
            .none => unreachable,
            .leave => queue.finished_leave,
            .update => queue.finished_update,
        };
        switch (notify) {
            .none => unreachable,
            .leave => queue.finished_leave = false,
            .update => queue.finished_update = false,
        }
        return result;
    }

    /// Releases a slot that has already been removed from the order.
    fn finish(queue: *BroadcastQueue, slot_index: u32) void {
        const slot = &queue.slots[slot_index];
        if (slot.name_size > 0) {
            const removed = queue.by_name.remove(queue.name_of(slot_index));
            assert(removed);
        }
        switch (slot.notify) {
            .none => {},
            .leave => queue.finished_leave = true,
            .update => queue.finished_update = true,
        }
        assert(queue.free_count < queue.free.len);
        queue.free[queue.free_count] = slot_index;
        queue.free_count += 1;
        if (queue.order_count == 0) queue.id_next = 0;
    }

    fn less(queue: *const BroadcastQueue, a: u32, transmits: u32, size: u32, id: u64) bool {
        const slot = &queue.slots[a];
        if (slot.transmits != transmits) return slot.transmits < transmits;
        if (slot.size != size) return slot.size > size;
        return slot.id > id;
    }

    /// The first position whose broadcast is not less than the key.
    fn lower_bound(queue: *const BroadcastQueue, transmits: u32, size: u32, id: u64) u32 {
        var low: u32 = 0;
        var high: u32 = queue.order_count;
        while (low < high) {
            const middle = low + (high - low) / 2;
            if (queue.less(queue.order[middle], transmits, size, id)) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        return low;
    }

    fn order_insert(queue: *BroadcastQueue, slot_index: u32) void {
        assert(queue.order_count < queue.order.len);
        const slot = &queue.slots[slot_index];
        const index = queue.lower_bound(slot.transmits, slot.size, slot.id);
        const order = queue.order[0 .. queue.order_count + 1];
        std.mem.copyBackwards(u32, order[index + 1 ..], order[index .. order.len - 1]);
        order[index] = slot_index;
        queue.order_count += 1;
    }

    fn order_remove_at(queue: *BroadcastQueue, index: u32) u32 {
        assert(index < queue.order_count);
        const slot_index = queue.order[index];
        const order = queue.order[0..queue.order_count];
        std.mem.copyForwards(u32, order[index .. order.len - 1], order[index + 1 ..]);
        queue.order_count -= 1;
        return slot_index;
    }

    fn order_remove_slot(queue: *BroadcastQueue, slot_index: u32) u32 {
        const slot = &queue.slots[slot_index];
        const index = queue.lower_bound(slot.transmits, slot.size, slot.id);
        assert(index < queue.order_count);
        assert(queue.order[index] == slot_index);
        return queue.order_remove_at(index);
    }
};

const testing = std.testing;

fn init_test_queue(queue: *BroadcastQueue, capacity: u32) !void {
    try queue.init(testing.allocator, .{
        .capacity = capacity,
        .message_size_max = 64,
        .retransmit_mult = 1,
    });
}

test "named broadcasts invalidate older news about the same node" {
    var queue: BroadcastQueue = undefined;
    try init_test_queue(&queue, 8);
    defer queue.deinit(testing.allocator);

    queue.push("node-a", "suspect", .none);
    queue.push("node-b", "alive-b", .none);
    queue.push("node-a", "alive-a", .leave);
    try testing.expectEqual(@as(u32, 2), queue.count());

    var target: [8][]const u8 = undefined;
    const selected = queue.select(2, 1000, 10, &target);
    try testing.expectEqual(@as(u32, 2), selected);
    // Same transmits and size: newest first.
    try testing.expectEqualStrings("alive-a", target[0]);
    try testing.expectEqualStrings("alive-b", target[1]);
}

test "select ordering and limits mirror Go's GetBroadcasts" {
    var queue: BroadcastQueue = undefined;
    try init_test_queue(&queue, 8);
    defer queue.deinit(testing.allocator);

    // TestTransmitLimited_GetBroadcasts_Limit: four 18 byte messages, overhead 3, limit 80,
    // 10 nodes with retransmit_mult 1, so each broadcast is sent ceil(log10(11)) = 2 times.
    queue.push("test", "1. this is a test.", .none);
    queue.push("foo", "2. this is a test.", .none);
    queue.push("bar", "3. this is a test.", .none);
    queue.push("baz", "4. this is a test.", .none);

    var target: [8][]const u8 = undefined;
    try testing.expectEqual(@as(u32, 3), queue.select(3, 80, 10, &target));
    // Equal transmits and sizes: newest first.
    try testing.expectEqualStrings("4. this is a test.", target[0]);
    try testing.expectEqual(@as(u32, 3), queue.select(3, 80, 10, &target));
    try testing.expectEqual(@as(u32, 2), queue.select(3, 80, 10, &target));
    try testing.expectEqual(@as(u32, 0), queue.count());
    try testing.expectEqual(@as(u64, 0), queue.id_next);
    try testing.expectEqual(@as(u32, 0), queue.select(3, 80, 10, &target));
}

test "a full pool evicts what Prune would drop and reports notifications" {
    var queue: BroadcastQueue = undefined;
    try init_test_queue(&queue, 2);
    defer queue.deinit(testing.allocator);

    queue.push("node-a", "aaaa", .leave);
    queue.push("node-b", "bb", .none);
    // Full: the smallest (and so last-ordered) broadcast, "bb", is evicted.
    queue.push("node-c", "cccccc", .none);
    try testing.expect(!queue.take_finished(.leave));

    var target: [4][]const u8 = undefined;
    try testing.expectEqual(@as(u32, 2), queue.select(0, 100, 1, &target));
    try testing.expectEqualStrings("cccccc", target[0]);
    try testing.expectEqualStrings("aaaa", target[1]);
    // retransmit limit for 1 node with mult 1 is 1: both finished.
    try testing.expectEqual(@as(u32, 0), queue.count());
    try testing.expect(queue.take_finished(.leave));
    try testing.expect(!queue.take_finished(.leave));
}

test "random operations keep the order sorted" {
    var queue: BroadcastQueue = undefined;
    try queue.init(testing.allocator, .{ .capacity = 32, .message_size_max = 64, .retransmit_mult = 3 });
    defer queue.deinit(testing.allocator);
    var prng = std.Random.DefaultPrng.init(7);
    const random = prng.random();
    var bytes: [64]u8 = @splat('x');
    var name_buffer: [8]u8 = undefined;
    var target: [32][]const u8 = undefined;

    var step: u32 = 0;
    while (step < 2000) : (step += 1) {
        if (random.boolean()) {
            const name = std.fmt.bufPrint(&name_buffer, "n{d}", .{random.uintLessThan(u32, 40)}) catch unreachable;
            const size = 1 + random.uintLessThan(usize, 63);
            queue.push(if (random.boolean()) name else "", bytes[0..size], .none);
        } else {
            _ = queue.select(2, 1 + random.uintLessThan(u32, 300), 50, &target);
        }
        queue.check_invariants();
    }
}
