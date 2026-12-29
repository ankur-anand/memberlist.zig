const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const memberlist_module = b.addModule("memberlist", .{
        .root_source_file = b.path("src/memberlist.zig"),
        .target = target,
        .optimize = optimize,
    });

    const build_options = b.addOptions();
    build_options.addOption(u32, "chaos_seeds", b.option(u32, "chaos-seeds", "Seeds for the chaos simulation (default 10)") orelse 10);
    memberlist_module.addOptions("build_options", build_options);

    const unit_tests = b.addTest(.{ .root_module = memberlist_module });
    const run_unit_tests = b.addRunArtifact(unit_tests);
    // Golden vectors captured from HashiCorp's Go implementation are embedded from src/testing.
    run_unit_tests.setCwd(b.path("."));

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);
}
