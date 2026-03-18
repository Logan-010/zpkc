const std = @import("std");

const Self = @This();

const Mode = enum { Help, GenerateKey, RecreatePublic, Encrypt, Decrypt };

mode: Mode = .Help,
privatePath: []const u8 = "private.key",
publicPath: []const u8 = "public.key",
inFile: ?[]const u8 = null,
outFile: ?[]const u8 = null,
recepiants: std.ArrayList([32]u8) = std.ArrayList([32]u8).empty,
force: bool = false,
allocator: std.mem.Allocator,

const help =
    \\zpkc: public key based file encryption
    \\
    \\usage:
    \\  zpkc <flags>
    \\
    \\flags:
    \\  -h/H      display this menu
    \\  -G        generate a keypair
    \\  -R        recreate a public key from a private key
    \\  -E        encrypt a file
    \\  -D        decrypt a file
    \\  -i <path> file path (to encrypt/decrypt)
    \\  -o <path> output file path
    \\  -f        force an operation (overide files)
    \\  -s <path> private key path
    \\  -p <path> public key path
    \\  -r <path> add a recepiant for file encryption
    \\  -e <key>  add a recepiant for file encryption with a Base64 encoded public key
;

pub fn init(allocator: std.mem.Allocator, io: std.Io, stdout: *std.Io.Writer, args: []const [:0]const u8) !Self {
    var out: Self = .{ .allocator = allocator };

    var nextIsPrivatePath = false;
    var nextIsPublicPath = false;
    var nextIsInFile = false;
    var nextIsOutFile = false;
    var nextIsRecepiant = false;
    var nextIsRecepiantEncoded = false;
    for (args[1..]) |arg| {
        if (nextIsPrivatePath) {
            out.privatePath = arg;
            nextIsPrivatePath = false;
        } else if (nextIsPublicPath) {
            out.publicPath = arg;
            nextIsPublicPath = false;
        } else if (nextIsInFile) {
            out.inFile = arg;
            nextIsInFile = false;
        } else if (nextIsOutFile) {
            out.outFile = arg;
            nextIsOutFile = false;
        } else if (nextIsRecepiant) {
            var keyBytes: [32]u8 = undefined;

            var file = try std.Io.Dir.cwd().openFile(io, arg, .{});
            defer file.close(io);
            var fileBuf: [1024]u8 = undefined;
            var reader = file.reader(io, &fileBuf);

            try reader.interface.readSliceAll(&keyBytes);

            try out.recepiants.append(allocator, keyBytes);

            nextIsRecepiant = false;
        } else if (nextIsRecepiantEncoded) {
            var decoder = std.base64.standard.Decoder;

            const size = try decoder.calcSizeForSlice(arg);

            if (size != 32) {
                try stdout.print("invalid public key\n", .{});
                try stdout.flush();
                return error.ParseFailure;
            }

            var keyBytes: [32]u8 = undefined;

            try decoder.decode(&keyBytes, arg);

            try out.recepiants.append(allocator, keyBytes);

            nextIsRecepiantEncoded = false;
        } else if (arg.len > 1 and arg[0] == '-') {
            for (arg[1..]) |char| {
                switch (char) {
                    'h' | 'H' => {
                        out.mode = .Help;
                        return out;
                    },
                    'G' => out.mode = .GenerateKey,
                    'R' => out.mode = .RecreatePublic,
                    'E' => out.mode = .Encrypt,
                    'D' => out.mode = .Decrypt,
                    'f' => out.force = true,
                    'i' => nextIsInFile = true,
                    'o' => nextIsOutFile = true,
                    's' => nextIsPrivatePath = true,
                    'p' => nextIsPublicPath = true,
                    'r' => nextIsRecepiant = true,
                    'e' => nextIsRecepiantEncoded = true,
                    else => {
                        try stdout.print("unknown arg {c}\n", .{char});
                        try stdout.flush();
                        return error.ParseFailure;
                    },
                }
            }
        }
    }

    if (nextIsInFile) {
        try stdout.print("missing input file\n", .{});
        try stdout.flush();
        return error.ParseFailure;
    } else if (nextIsOutFile) {
        try stdout.print("missing output file\n", .{});
        try stdout.flush();
        return error.ParseFailure;
    } else if (nextIsPrivatePath) {
        try stdout.print("missing private key path\n", .{});
        try stdout.flush();
        return error.ParseFailure;
    } else if (nextIsPublicPath) {
        try stdout.print("missing public key path\n", .{});
        try stdout.flush();
        return error.ParseFailure;
    } else if (nextIsRecepiant) {
        try stdout.print("missing recepiant public key path\n", .{});
        try stdout.flush();
        return error.ParseFailure;
    } else if (nextIsRecepiantEncoded) {
        try stdout.print("missing recepiant encoded public key\n", .{});
        try stdout.flush();
        return error.ParseFailure;
    }

    return out;
}

pub fn deinit(self: *Self) void {
    self.recepiants.deinit(self.allocator);
}

pub fn displayHelp(stdout: *std.Io.Writer) !void {
    try stdout.print("{s}\n", .{help});
    try stdout.flush();
}
