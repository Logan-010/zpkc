const std = @import("std");
const keys = @import("keys.zig");
const cipher = @import("cipher.zig");
const Cli = @import("cli.zig");

pub fn main(init: std.process.Init.Minimal) !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}).init;
    defer {
        if (gpa.deinit() == .leak) {
            @panic("memory leaked :(");
        }
    }

    var arena = std.heap.ArenaAllocator.init(gpa.allocator());
    defer arena.deinit();

    var runtime = std.Io.Threaded.init_single_threaded;

    const args = try init.args.toSlice(arena.allocator());

    var stdoutBuf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(runtime.io(), &stdoutBuf);

    var cli = try Cli.init(gpa.allocator(), runtime.io(), &stdout.interface, args);
    defer cli.deinit();

    if (cli.mode) |mode| {
        switch (mode) {
            .GenerateKey => {
                var privateFile = try std.Io.Dir.cwd().createFile(runtime.io(), cli.privatePath, .{ .exclusive = !cli.force });
                defer privateFile.close(runtime.io());
                var privateFileBuf: [1024]u8 = undefined;
                var privateFileWriter = privateFile.writer(runtime.io(), &privateFileBuf);

                const pair = try keys.generatePrivate(runtime.io(), &privateFileWriter.interface);

                var publicFile = try std.Io.Dir.cwd().createFile(runtime.io(), cli.publicPath, .{ .exclusive = !cli.force });
                defer publicFile.close(runtime.io());
                var publicFileBuf: [1024]u8 = undefined;
                var publicFileWriter = publicFile.writer(runtime.io(), &publicFileBuf);

                try publicFileWriter.interface.writeAll(&pair.public_key);
                try publicFileWriter.interface.flush();

                var encoded: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
                _ = std.base64.standard.Encoder.encode(&encoded, &pair.public_key);

                try stdout.interface.print("public key: {s}\n", .{encoded});
                try stdout.interface.flush();
            },
            .RecreatePublic => {
                var privateFile = try std.Io.Dir.cwd().openFile(runtime.io(), cli.privatePath, .{});
                defer privateFile.close(runtime.io());
                var privateFileBuf: [1024]u8 = undefined;
                var privateFileReader = privateFile.reader(runtime.io(), &privateFileBuf);

                const pair = try keys.loadPrivate(&privateFileReader.interface);

                var publicFile = try std.Io.Dir.cwd().createFile(runtime.io(), cli.publicPath, .{ .exclusive = !cli.force });
                defer publicFile.close(runtime.io());
                var publicFileBuf: [1024]u8 = undefined;
                var publicFileWriter = publicFile.writer(runtime.io(), &publicFileBuf);

                try publicFileWriter.interface.writeAll(&pair.public_key);
                try publicFileWriter.interface.flush();

                var encoded: [std.base64.standard.Encoder.calcSize(32)]u8 = undefined;
                _ = std.base64.standard.Encoder.encode(&encoded, &pair.public_key);

                try stdout.interface.print("public key: {s}\n", .{encoded});
                try stdout.interface.flush();
            },
            .Encrypt => {
                const inputBuf = try gpa.allocator().alloc(u8, cipher.capacity);
                defer gpa.allocator().free(inputBuf);
                var input = if (cli.inFile) |file| try std.Io.Dir.cwd().openFile(runtime.io(), file, .{}) else std.Io.File.stdin();
                defer input.close(runtime.io());
                var inputReader = input.reader(runtime.io(), inputBuf);

                var privateFile = try std.Io.Dir.cwd().openFile(runtime.io(), cli.privatePath, .{});
                defer privateFile.close(runtime.io());
                var privateFileBuf: [1024]u8 = undefined;
                var privateFileReader = privateFile.reader(runtime.io(), &privateFileBuf);

                const pair = try keys.loadPrivate(&privateFileReader.interface);

                var output = if (cli.outFile) |path| try std.Io.Dir.cwd().createFile(runtime.io(), path, .{ .exclusive = !cli.force }) else std.Io.File.stdout();
                defer output.close(runtime.io());

                const key = try cipher.encodeHeader(runtime.io(), &output, pair, cli.recepiants.items);

                try cipher.encrypt(gpa.allocator(), runtime.io(), &inputReader.interface, &output, key);
            },
            .Decrypt => {
                const inputBuf = try gpa.allocator().alloc(u8, cipher.capacity);
                defer gpa.allocator().free(inputBuf);
                var input = if (cli.inFile) |file| try std.Io.Dir.cwd().openFile(runtime.io(), file, .{}) else std.Io.File.stdin();
                defer input.close(runtime.io());
                var inputReader = input.reader(runtime.io(), inputBuf);

                var privateFile = try std.Io.Dir.cwd().openFile(runtime.io(), cli.privatePath, .{});
                defer privateFile.close(runtime.io());
                var privateFileBuf: [1024]u8 = undefined;
                var privateFileReader = privateFile.reader(runtime.io(), &privateFileBuf);

                const pair = try keys.loadPrivate(&privateFileReader.interface);

                var output = if (cli.outFile) |path| try std.Io.Dir.cwd().createFile(runtime.io(), path, .{ .exclusive = !cli.force }) else std.Io.File.stdout();
                defer output.close(runtime.io());

                const key = try cipher.decodeHeader(&inputReader.interface, pair);

                try cipher.decrypt(gpa.allocator(), runtime.io(), &inputReader.interface, &output, key);
            },
        }
    } else {
        try Cli.displayHelp(&stdout.interface);
    }
}
