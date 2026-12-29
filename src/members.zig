// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! The member table: a fixed pool of member records, a name index, and the probe order list
//! (Go's `m.nodes`), all allocated once at startup.
//!
//! Records never move, so the name index can key on each record's inline name buffer. A slot
//! that is freed (a dead node reaped) gets a new generation when reused, so anything holding a
//! slot index (an in-flight probe) can tell that its member was replaced.

const std = @import("std");
const assert = std.debug.assert;
const Allocator = std.mem.Allocator;

const constants = @import("constants.zig");
const messages = @import("messages.zig");
const timing = @import("timing.zig");
const Address = @import("address.zig").Address;

const NodeState = constants.NodeState;

/// A snapshot of a member as the application sees it.
pub const Member = struct {
    name_buffer: [constants.name_size_max]u8 = undefined,
    name_size: u16 = 0,
    meta_buffer: [constants.meta_size_max]u8 = undefined,
    meta_size: u16 = 0,
    address: Address = .{},
    incarnation: u32 = 0,
    state: NodeState = .dead,
    vsn: messages.Vsn = .{},

    pub fn name(view: *const Member) []const u8 {
        return view.name_buffer[0..view.name_size];
    }

    pub fn meta(view: *const Member) []const u8 {
        return view.meta_buffer[0..view.meta_size];
    }

    pub fn set_name(view: *Member, value: []const u8) void {
        assert(value.len <= constants.name_size_max);
        @memcpy(view.name_buffer[0..value.len], value);
        view.name_size = @intCast(value.len);
    }

    pub fn set_meta(view: *Member, value: []const u8) void {
        assert(value.len <= constants.meta_size_max);
        @memcpy(view.meta_buffer[0..value.len], value);
        view.meta_size = @intCast(value.len);
    }
};

/// A pending suspicion (Go's `suspicion`): the node is declared dead at `deadline_ns` unless
/// refuted. Independent confirmations from other members shorten the deadline (Lifeguard).
pub const Suspicion = struct {
    active: bool = false,
    /// Confirmations expected before the timeout reaches its minimum.
    k: u32 = 0,
    confirmations: u32 = 0,
    /// Hashes of the members that have accused this node, including the first accuser. Hashes
    /// rather than names keep the record small; a 64-bit collision only costs a confirmation.
    confirmers: [constants.suspicion_confirmations_max]u64 = undefined,
    confirmer_count: u32 = 0,
    start_ns: u64 = 0,
    timeout_min_ns: u64 = 0,
    timeout_max_ns: u64 = 0,
    deadline_ns: u64 = 0,
    /// The member's state change time when the suspicion began. The timeout only applies if
    /// the member is still in that same suspect state.
    state_change_ns: u64 = 0,

    pub fn start(
        suspicion: *Suspicion,
        options: struct {
            from_hash: u64,
            k: u32,
            timeout_min_ns: u64,
            timeout_max_ns: u64,
            now_ns: u64,
        },
    ) void {
        assert(options.k + 1 <= constants.suspicion_confirmations_max);
        assert(options.timeout_min_ns <= options.timeout_max_ns);
        suspicion.* = .{
            .active = true,
            .k = options.k,
            .start_ns = options.now_ns,
            .timeout_min_ns = options.timeout_min_ns,
            .timeout_max_ns = options.timeout_max_ns,
            .deadline_ns = options.now_ns +
                if (options.k < 1) options.timeout_min_ns else options.timeout_max_ns,
            .state_change_ns = options.now_ns,
        };
        suspicion.confirmers[0] = options.from_hash;
        suspicion.confirmer_count = 1;
    }

    /// Records an accusation from `from_hash`. Returns true if it was new information (a
    /// fresh confirmation), which the caller re-gossips.
    pub fn confirm(suspicion: *Suspicion, from_hash: u64, now_ns: u64) bool {
        assert(suspicion.active);
        if (suspicion.confirmations >= suspicion.k) return false;
        for (suspicion.confirmers[0..suspicion.confirmer_count]) |confirmer| {
            if (confirmer == from_hash) return false;
        }
        assert(suspicion.confirmer_count < suspicion.confirmers.len);
        suspicion.confirmers[suspicion.confirmer_count] = from_hash;
        suspicion.confirmer_count += 1;
        suspicion.confirmations += 1;

        // Go only reschedules a timer that has not fired yet.
        if (now_ns >= suspicion.deadline_ns) return true;
        const remaining = timing.remaining_suspicion_time(
            suspicion.confirmations,
            suspicion.k,
            now_ns - suspicion.start_ns,
            suspicion.timeout_min_ns,
            suspicion.timeout_max_ns,
        );
        suspicion.deadline_ns = if (remaining > 0) now_ns + @as(u64, @intCast(remaining)) else now_ns;
        return true;
    }
};

/// What the application has been told about a member. Membership events are derived from
/// this and the member's current state when the application polls, instead of being queued
/// one by one: changes to one member collapse, and none can be lost.
pub const Notify = struct {
    /// The application was told the member joined, and has not been told it left.
    told: bool = false,
    /// The slot is in the core's notification queue.
    queued: bool = false,
    /// The metadata changed since the application was last told.
    update: bool = false,
    /// The member departed (dead or left) while the application believed it present. Kept
    /// even if the member is back, so the application sees the departure and then the rejoin.
    departed: ?NodeState = null,
};

pub const Record = struct {
    view: Member = .{},
    state_change_ns: u64 = 0,
    suspicion: Suspicion = .{},
    generation: u32 = 0,
    notify: Notify = .{},

    pub fn name(member: *const Record) []const u8 {
        return member.view.name();
    }
};

pub fn name_hash(name: []const u8) u64 {
    return std.hash.Wyhash.hash(0, name);
}

pub const Members = struct {
    slots: []Record,
    free: []u32,
    free_count: u32,
    /// Slot indexes in probe order (Go's `m.nodes`), including dead members not yet reaped.
    order: []u32,
    order_count: u32 = 0,
    /// Scratch for `random_sample`.
    sample: []u32,
    by_name: std.StringHashMapUnmanaged(u32) = .empty,
    generation_next: u32 = 1,

    pub fn init(members: *Members, gpa: Allocator, slot_count: u32) Allocator.Error!void {
        assert(slot_count >= 1);
        members.* = .{
            .slots = &.{},
            .free = &.{},
            .free_count = 0,
            .order = &.{},
            .sample = &.{},
        };
        errdefer members.deinit(gpa);
        members.slots = try gpa.alloc(Record, slot_count);
        members.free = try gpa.alloc(u32, slot_count);
        members.order = try gpa.alloc(u32, slot_count);
        members.sample = try gpa.alloc(u32, slot_count);
        try members.by_name.ensureTotalCapacity(gpa, slot_count);
        for (members.free, 0..) |*free, index| free.* = @intCast(slot_count - 1 - index);
        members.free_count = slot_count;
    }

    pub fn deinit(members: *Members, gpa: Allocator) void {
        gpa.free(members.slots);
        gpa.free(members.free);
        gpa.free(members.order);
        gpa.free(members.sample);
        members.by_name.deinit(gpa);
        members.* = undefined;
    }

    pub fn capacity(members: *const Members) u32 {
        return @intCast(members.slots.len);
    }

    /// Number of known members, dead ones included until reaped (Go's `estNumNodes`).
    pub fn count(members: *const Members) u32 {
        return members.order_count;
    }

    /// Asserts the structural invariants: every slot either listed or free, and the name index
    /// maps each listed member's name to its slot. For tests and simulation.
    pub fn check_invariants(members: *const Members) void {
        assert(members.order_count + members.free_count == members.slots.len);
        assert(members.by_name.count() == members.order_count);
        for (members.order[0..members.order_count]) |slot| {
            const member = &members.slots[slot];
            assert(members.by_name.get(member.name()).? == slot);
            assert(!member.suspicion.active or member.view.state == .suspect);
            const notify = member.notify;
            if (notify.departed != null) assert(notify.told and notify.queued);
            if (notify.update) assert(notify.queued);
            const present = member.view.state == .alive or member.view.state == .suspect;
            if (notify.told and !present) assert(notify.queued);
        }
    }

    pub fn get(members: *const Members, name: []const u8) ?u32 {
        return members.by_name.get(name);
    }

    pub fn at(members: *Members, slot: u32) *Record {
        assert(slot < members.slots.len);
        return &members.slots[slot];
    }

    /// Adds a member at a random position of the probe order (appending would make the failure
    /// detection bound much worse on average). Returns null when the table is full.
    pub fn add(members: *Members, name: []const u8, random: std.Random) ?u32 {
        assert(name.len >= 1);
        assert(name.len <= constants.name_size_max);
        assert(members.get(name) == null);
        if (members.free_count == 0) return null;
        members.free_count -= 1;
        const slot = members.free[members.free_count];
        const member = &members.slots[slot];
        member.* = .{ .generation = members.generation_next };
        members.generation_next +%= 1;
        if (members.generation_next == 0) members.generation_next = 1;
        member.view.set_name(name);
        members.by_name.putAssumeCapacityNoClobber(member.name(), slot);

        const position = members.order_count;
        members.order[position] = slot;
        members.order_count += 1;
        const offset = if (position == 0) 0 else random.uintLessThan(u32, position);
        std.mem.swap(u32, &members.order[offset], &members.order[position]);
        assert(members.order_count + members.free_count == members.slots.len);
        return slot;
    }

    /// Removes dead and left members whose state has not changed for `retain_ns`, then
    /// shuffles the probe order (Go's `resetNodes`). Returns how many were removed. A member
    /// whose departure the application has not been told yet stays until it has.
    pub fn reap(members: *Members, now_ns: u64, retain_ns: u64, random: std.Random) u32 {
        var index: u32 = 0;
        var reaped: u32 = 0;
        while (index < members.order_count) {
            const slot = members.order[index];
            const member = &members.slots[slot];
            const expired = member.view.state.dead_or_left() and
                now_ns -| member.state_change_ns > retain_ns and
                !member.notify.told and !member.notify.queued;
            if (!expired) {
                index += 1;
                continue;
            }
            const removed = members.by_name.remove(member.name());
            assert(removed);
            member.generation = 0;
            members.free[members.free_count] = slot;
            members.free_count += 1;
            members.order_count -= 1;
            members.order[index] = members.order[members.order_count];
            reaped += 1;
        }
        random.shuffle(u32, members.order[0..members.order_count]);
        assert(members.order_count + members.free_count == members.slots.len);
        return reaped;
    }

    /// Selects up to `k` distinct members for which `exclude` is false (Go's `kRandomNodes`).
    /// Small tables are shuffled and scanned exhaustively; large ones are sampled up to 3n
    /// times. Returns the selected slots, which alias internal scratch until the next call.
    pub fn random_sample(
        members: *Members,
        k: u32,
        random: std.Random,
        context: anytype,
        comptime exclude: fn (@TypeOf(context), *const Record) bool,
    ) []const u32 {
        const n = members.order_count;
        var selected: u32 = 0;
        if (n < k * 3) {
            const shuffled = members.sample[0..n];
            @memcpy(shuffled, members.order[0..n]);
            random.shuffle(u32, shuffled);
            for (shuffled) |slot| {
                if (selected == k) break;
                if (exclude(context, &members.slots[slot])) continue;
                members.sample[selected] = slot;
                selected += 1;
            }
            return members.sample[0..selected];
        }
        var attempt: u32 = 0;
        outer: while (attempt < 3 * n and selected < k) : (attempt += 1) {
            const slot = members.order[random.uintLessThan(u32, n)];
            if (exclude(context, &members.slots[slot])) continue;
            for (members.sample[0..selected]) |chosen| {
                if (chosen == slot) continue :outer;
            }
            members.sample[selected] = slot;
            selected += 1;
        }
        return members.sample[0..selected];
    }
};

const testing = std.testing;

test "add, lookup, reap and reuse slots" {
    var members: Members = undefined;
    try members.init(testing.allocator, 4);
    defer members.deinit(testing.allocator);
    var prng = std.Random.DefaultPrng.init(1);
    const random = prng.random();

    const a = members.add("a", random).?;
    const b = members.add("b", random).?;
    const c = members.add("c", random).?;
    const d = members.add("d", random).?;
    try testing.expect(members.add("e", random) == null);
    for ([_]u32{ a, b, c, d }) |slot| members.at(slot).view.state = .alive;
    try testing.expectEqual(a, members.get("a").?);

    members.at(b).view.state = .dead;
    members.at(b).state_change_ns = 100;
    const generation_b = members.at(b).generation;
    // Not yet past the retention window.
    try testing.expectEqual(@as(u32, 0), members.reap(150, 100, random));
    try testing.expectEqual(@as(u32, 1), members.reap(201, 100, random));
    try testing.expect(members.get("b") == null);
    try testing.expectEqual(@as(u32, 3), members.count());

    const e = members.add("e", random).?;
    try testing.expectEqual(b, e);
    try testing.expect(members.at(e).generation != generation_b);
}

fn exclude_dead(_: void, member: *const Record) bool {
    return member.view.state != .alive;
}

test "random sample is distinct and honors exclusion" {
    var members: Members = undefined;
    try members.init(testing.allocator, 64);
    defer members.deinit(testing.allocator);
    var prng = std.Random.DefaultPrng.init(2);
    const random = prng.random();
    var name_buffer: [8]u8 = undefined;
    var index: u32 = 0;
    while (index < 64) : (index += 1) {
        const name = try std.fmt.bufPrint(&name_buffer, "n{d}", .{index});
        const slot = members.add(name, random).?;
        members.at(slot).view.state = if (index % 2 == 0) .alive else .dead;
    }
    var trial: u32 = 0;
    while (trial < 100) : (trial += 1) {
        const sample = members.random_sample(3, random, {}, exclude_dead);
        try testing.expectEqual(@as(usize, 3), sample.len);
        for (sample, 0..) |slot, i| {
            try testing.expectEqual(NodeState.alive, members.at(slot).view.state);
            for (sample[0..i]) |other| try testing.expect(other != slot);
        }
    }
    // Asking for more than exist (small path) returns what is available.
    const all = members.random_sample(40, random, {}, exclude_dead);
    try testing.expectEqual(@as(usize, 32), all.len);
}

test "suspicion confirmations shorten the deadline" {
    var suspicion: Suspicion = .{};
    const s = std.time.ns_per_s;
    suspicion.start(.{
        .from_hash = name_hash("a"),
        .k = 3,
        .timeout_min_ns = 2 * s,
        .timeout_max_ns = 30 * s,
        .now_ns = 0,
    });
    try testing.expectEqual(@as(u64, 30 * s), suspicion.deadline_ns);
    try testing.expect(!suspicion.confirm(name_hash("a"), 1 * s));
    try testing.expect(suspicion.confirm(name_hash("b"), 2 * s));
    // remaining(1 of 3, elapsed 2s) = 14s, so the deadline is 2s + 14s.
    try testing.expectEqual(@as(u64, 16 * s), suspicion.deadline_ns);
    try testing.expect(suspicion.confirm(name_hash("c"), 3 * s));
    try testing.expect(suspicion.confirm(name_hash("d"), 4 * s));
    // The third confirmation reaches k: the timeout is the minimum, already passed.
    try testing.expectEqual(@as(u64, 4 * s), suspicion.deadline_ns);
    try testing.expect(!suspicion.confirm(name_hash("e"), 5 * s));
}
