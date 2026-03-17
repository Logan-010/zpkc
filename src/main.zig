const std = @import("std");
const keys = @import("keys.zig");
const Cli = @import("cli.zig");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    var stdoutBuf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(init.io, &stdoutBuf);

    const cli = try Cli.parse(init.gpa, init.io, &stdout.interface, args);

    if (cli.mode) |mode| {
        switch (mode) {
            .GenerateKey => {
                var privateFile = try std.Io.Dir.cwd().createFile(init.io, cli.privatePath, .{ .exclusive = !cli.force });
                defer privateFile.close(init.io);
                var privateFileBuf: [1024]u8 = undefined;
                var privateFileWriter = privateFile.writer(init.io, &privateFileBuf);

                const pair = try keys.generatePrivate(init.io, &privateFileWriter.interface);

                var publicFile = try std.Io.Dir.cwd().createFile(init.io, cli.publicPath, .{ .exclusive = !cli.force });
                defer publicFile.close(init.io);
                var publicFileBuf: [1024]u8 = undefined;
                var publicFileWriter = publicFile.writer(init.io, &publicFileBuf);

                try publicFileWriter.interface.writeAll(&pair.public_key);
                try publicFileWriter.interface.flush();
            },
            .RecreatePublic => {
                var privateFile = try std.Io.Dir.cwd().openFile(init.io, cli.privatePath, .{});
                defer privateFile.close(init.io);
                var privateFileBuf: [1024]u8 = undefined;
                var privateFileReader = privateFile.reader(init.io, &privateFileBuf);

                const pair = try keys.loadPrivate(&privateFileReader.interface);

                var publicFile = try std.Io.Dir.cwd().createFile(init.io, cli.publicPath, .{ .exclusive = !cli.force });
                defer publicFile.close(init.io);
                var publicFileBuf: [1024]u8 = undefined;
                var publicFileWriter = publicFile.writer(init.io, &publicFileBuf);

                try publicFileWriter.interface.writeAll(&pair.public_key);
                try publicFileWriter.interface.flush();
            },
            .Encrypt => {},
            .Decrypt => {},
        }
    } else {
        try Cli.displayHelp(&stdout.interface);
    }
}
