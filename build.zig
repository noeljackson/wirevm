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
        .name = "wirevm",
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
    const test_step = b.step("test", "Run wirevm unit tests");
    test_step.dependOn(&run_tests.step);

    const fuzz_mod = b.createModule(.{
        .root_source_file = b.path("src/fuzz.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    const fuzz_exe = b.addExecutable(.{
        .name = "wirevm-fuzz",
        .root_module = fuzz_mod,
    });
    const run_fuzz_smoke = b.addRunArtifact(fuzz_exe);
    run_fuzz_smoke.addArgs(&.{ "--iters", "50000" });
    const fuzz_smoke_step = b.step("fuzz-smoke", "Run ReleaseSafe fuzz smoke across untrusted boundaries (50k iters/target)");
    fuzz_smoke_step.dependOn(&run_fuzz_smoke.step);

    const run_fuzz_deep = b.addRunArtifact(fuzz_exe);
    run_fuzz_deep.addArgs(&.{ "--iters", "500000" });
    const fuzz_deep_step = b.step("fuzz-deep", "Run deep ReleaseSafe fuzz campaign (500k iters/target)");
    fuzz_deep_step.dependOn(&run_fuzz_deep.step);
}
