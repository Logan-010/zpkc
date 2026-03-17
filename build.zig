const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const exe = b.addExecutable(.{
        .name = "zpkc",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });

    b.installArtifact(exe);

    const run_step = b.step("run", "Run the app");

    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);

    run_cmd.step.dependOn(b.getInstallStep());

    if (b.args) |args| {
        run_cmd.addArgs(args);
    }

    const key_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/keys.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });

    const run_key_tests = b.addRunArtifact(key_tests);

    const cipher_tests = b.addTest(.{
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/cipher.zig"),
            .target = target,
            .optimize = optimize,
        }),
    });

    const run_cipher_tests = b.addRunArtifact(cipher_tests);

    const test_step = b.step("test", "Run tests");
    test_step.dependOn(&run_key_tests.step);
    test_step.dependOn(&run_cipher_tests.step);
}
