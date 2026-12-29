// Copyright The memberlist.zig Authors
// SPDX-License-Identifier: MPL-2.0

const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const tsan = b.option(bool, "tsan", "Build with ThreadSanitizer, to check the runtime's threads") orelse false;

    const memberlist_module = b.addModule("memberlist", .{
        .root_source_file = b.path("src/memberlist.zig"),
        .target = target,
        .optimize = optimize,
        .sanitize_thread = if (tsan) true else null,
    });

    const build_options = b.addOptions();
    build_options.addOption(u32, "fuzz_iterations", b.option(u32, "fuzz-iterations", "Mutations per fuzz target (default 3000)") orelse 3000);
    build_options.addOption(u64, "fuzz_seed", b.option(u64, "fuzz-seed", "Seed for the mutation fuzzer") orelse 0x6d656d62);
    build_options.addOption(u32, "chaos_seeds", b.option(u32, "chaos-seeds", "Seeds for the chaos simulation (default 10)") orelse 10);
    memberlist_module.addOptions("build_options", build_options);

    const test_filters = b.option([]const []const u8, "test-filter", "Run only tests whose names contain this") orelse &.{};
    const unit_tests = b.addTest(.{ .root_module = memberlist_module, .filters = test_filters });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    // Golden vectors captured from HashiCorp's Go implementation are embedded from src/testing.
    run_unit_tests.setCwd(b.path("."));

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    const node = b.addExecutable(.{
        .name = "memberlist-node",
        .root_module = b.createModule(.{
            .root_source_file = b.path("examples/node.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{.{ .name = "memberlist", .module = memberlist_module }},
        }),
    });
    b.installArtifact(node);
}
