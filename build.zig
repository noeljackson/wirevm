const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const exe_mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .strip = optimize != .Debug,
    });

    const exe = b.addExecutable(.{
        .name = "zig-hypervisor",
        .root_module = exe_mod,
    });
    if (optimize == .ReleaseFast) {
        exe.want_lto = true;
    }
    b.installArtifact(exe);

    const tests = b.addTest(.{
        .root_module = exe_mod,
    });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run zig-hypervisor unit tests");
    test_step.dependOn(&run_tests.step);
}
