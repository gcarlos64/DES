const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const cryptdes = b.addModule("cryptdes", .{
        .root_source_file = b.path("src/cryptdes.zig"),
        .target = target,
    });

    const args_pkg = b.dependency("args", .{
        .target = target,
        .optimize = optimize,
    });
    const args = args_pkg.module("args");

    const exe = b.addExecutable(.{
        .name = "cryptdes",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "cryptdes", .module = cryptdes },
                .{ .name = "args", .module = args },
            },
        }),
    });
    b.installArtifact(exe);

    const run_exe = b.addRunArtifact(exe);
    const run_step = b.step("run", "Run the app");
    run_step.dependOn(&run_exe.step);
    if (b.args) |build_args| {
        run_exe.addArgs(build_args);
    }

    const tests = b.addTest(.{
        .root_module = cryptdes,
    });
    const tests_run = b.addRunArtifact(tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&tests_run.step);
}
