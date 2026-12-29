// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! The protocol's scaling formulas (util.go, suspicion.go, awareness.go), as pure functions of
//! integers. Durations are nanoseconds.
//!
//! Go computes these with float64; the same expressions are used here so results agree with Go
//! to the nanosecond for every realistic input (checked against Go's own test tables).

const std = @import("std");
const assert = std.debug.assert;

pub const ns_per_ms: u64 = std.time.ns_per_ms;

/// Go's `pushPullScaleThreshold`: push/pull is not slowed down below this many nodes.
pub const push_pull_scale_threshold: u32 = 32;

/// How long a node stays suspect before being declared dead, absent confirmations:
/// `suspicion_mult * max(1, log10(max(1, n))) * interval`.
pub fn suspicion_timeout(suspicion_mult: u32, node_count: u32, interval_ns: u64) u64 {
    const n: f64 = @floatFromInt(@max(1, node_count));
    const node_scale = @max(1.0, std.math.log10(n));
    // Go multiplies by 1000 to keep precision in integer Durations; mirror that exactly.
    const scale_milli: u64 = @intFromFloat(node_scale * 1000.0);
    return @as(u64, suspicion_mult) * scale_milli * interval_ns / 1000;
}

/// How many times a broadcast is retransmitted: `retransmit_mult * ceil(log10(n + 1))`.
pub fn retransmit_limit(retransmit_mult: u32, node_count: u32) u32 {
    const n: f64 = @floatFromInt(@as(u64, node_count) + 1);
    const node_scale: u32 = @intFromFloat(@ceil(std.math.log10(n)));
    return retransmit_mult * node_scale;
}

/// Push/pull interval, stretched as the cluster grows so anti-entropy traffic stays bounded:
/// `interval * (ceil(log2(n) - log2(32)) + 1)` above 32 nodes.
pub fn push_pull_scale(interval_ns: u64, node_count: u32) u64 {
    if (node_count <= push_pull_scale_threshold) return interval_ns;
    const n: f64 = @floatFromInt(node_count);
    const threshold: f64 = @floatFromInt(push_pull_scale_threshold);
    const multiplier: u64 = @intFromFloat(@ceil(std.math.log2(n) - std.math.log2(threshold)) + 1.0);
    return multiplier * interval_ns;
}

/// The remaining suspicion time after `confirmations` of an expected `k` independent
/// confirmations: interpolates from `max` down to `min` on a log scale. May be negative
/// (the timeout has already passed), hence the signed result.
pub fn remaining_suspicion_time(
    confirmations: u32,
    k: u32,
    elapsed_ns: u64,
    min_ns: u64,
    max_ns: u64,
) i64 {
    assert(min_ns <= max_ns);
    const fraction = @log(@as(f64, @floatFromInt(confirmations)) + 1.0) /
        @log(@as(f64, @floatFromInt(k)) + 1.0);
    const min_s = @as(f64, @floatFromInt(min_ns)) / 1e9;
    const max_s = @as(f64, @floatFromInt(max_ns)) / 1e9;
    const raw = max_s - fraction * (max_s - min_s);
    // Go truncates to whole milliseconds.
    var timeout_ns: i64 = @as(i64, @intFromFloat(@floor(1000.0 * raw))) * std.time.ns_per_ms;
    if (timeout_ns < @as(i64, @intCast(min_ns))) timeout_ns = @intCast(min_ns);
    return timeout_ns - @as(i64, @intCast(elapsed_ns));
}

/// Lifeguard's local health score: 0 is healthy; it rises when this node seems to be the slow
/// one (missed nacks, having to refute) and stretches probe timeouts accordingly.
pub const Awareness = struct {
    max: u32,
    score: u32 = 0,

    pub fn init(max: u32) Awareness {
        assert(max >= 1);
        return .{ .max = max };
    }

    pub fn apply_delta(awareness: *Awareness, delta: i32) void {
        const score: i64 = @as(i64, awareness.score) + delta;
        awareness.score = @intCast(std.math.clamp(score, 0, @as(i64, awareness.max) - 1));
        assert(awareness.score < awareness.max);
    }

    pub fn scale_timeout(awareness: *const Awareness, timeout_ns: u64) u64 {
        return timeout_ns * (@as(u64, awareness.score) + 1);
    }
};

const testing = std.testing;
const ns_per_s = std.time.ns_per_s;

test "suspicion timeout matches Go's table" {
    // From util_test.go TestSuspicionTimeout.
    const cases = [_]struct { n: u32, expected_ns: u64 }{
        .{ .n = 5, .expected_ns = 1000 * ns_per_ms },
        .{ .n = 10, .expected_ns = 1000 * ns_per_ms },
        .{ .n = 50, .expected_ns = 1698 * ns_per_ms },
        .{ .n = 100, .expected_ns = 2000 * ns_per_ms },
        .{ .n = 500, .expected_ns = 2698 * ns_per_ms },
        .{ .n = 1000, .expected_ns = 3000 * ns_per_ms },
    };
    for (cases) |case| {
        const timeout = suspicion_timeout(3, case.n, ns_per_s) / 3;
        try testing.expectEqual(case.expected_ns, timeout);
    }
}

test "retransmit limit matches Go" {
    try testing.expectEqual(@as(u32, 0), retransmit_limit(3, 0));
    try testing.expectEqual(@as(u32, 3), retransmit_limit(3, 1));
    try testing.expectEqual(@as(u32, 6), retransmit_limit(3, 99));
}

test "push pull scale matches Go" {
    const cases = [_]struct { n: u32, multiplier: u64 }{
        .{ .n = 1, .multiplier = 1 },
        .{ .n = 32, .multiplier = 1 },
        .{ .n = 33, .multiplier = 2 },
        .{ .n = 64, .multiplier = 2 },
        .{ .n = 65, .multiplier = 3 },
        .{ .n = 128, .multiplier = 3 },
        .{ .n = 129, .multiplier = 4 },
        .{ .n = 4096, .multiplier = 8 },
        .{ .n = 4097, .multiplier = 9 },
    };
    for (cases) |case| {
        try testing.expectEqual(case.multiplier * ns_per_s, push_pull_scale(ns_per_s, case.n));
    }
}

test "remaining suspicion time matches Go's table" {
    // From suspicion_test.go TestSuspicion_remainingSuspicionTime.
    const cases = [_]struct { n: u32, k: u32, elapsed_ns: u64, min_s: u64, max_s: u64, expected_ns: i64 }{
        .{ .n = 0, .k = 3, .elapsed_ns = 0, .min_s = 2, .max_s = 30, .expected_ns = 30 * ns_per_s },
        .{ .n = 1, .k = 3, .elapsed_ns = 2 * ns_per_s, .min_s = 2, .max_s = 30, .expected_ns = 14 * ns_per_s },
        .{ .n = 2, .k = 3, .elapsed_ns = 3 * ns_per_s, .min_s = 2, .max_s = 30, .expected_ns = 4810 * std.time.ns_per_ms },
        .{ .n = 3, .k = 3, .elapsed_ns = 4 * ns_per_s, .min_s = 2, .max_s = 30, .expected_ns = -2 * ns_per_s },
        .{ .n = 4, .k = 3, .elapsed_ns = 5 * ns_per_s, .min_s = 2, .max_s = 30, .expected_ns = -3 * ns_per_s },
        .{ .n = 5, .k = 3, .elapsed_ns = 10 * ns_per_s, .min_s = 2, .max_s = 30, .expected_ns = -8 * ns_per_s },
    };
    for (cases) |case| {
        const remaining = remaining_suspicion_time(
            case.n,
            case.k,
            case.elapsed_ns,
            case.min_s * ns_per_s,
            case.max_s * ns_per_s,
        );
        try testing.expectEqual(case.expected_ns, remaining);
    }
}

test "awareness clamps and scales" {
    var awareness = Awareness.init(8);
    awareness.apply_delta(-1);
    try testing.expectEqual(@as(u32, 0), awareness.score);
    awareness.apply_delta(100);
    try testing.expectEqual(@as(u32, 7), awareness.score);
    try testing.expectEqual(@as(u64, 8 * ns_per_s), awareness.scale_timeout(ns_per_s));
    awareness.apply_delta(-3);
    try testing.expectEqual(@as(u32, 4), awareness.score);
}
