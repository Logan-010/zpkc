const std = @import("std");
const Cipher = std.crypto.aead.aes_gcm_siv.Aes256GcmSiv;

const capacity = 2 * 1024 * 1024;

pub fn encrypt(allocator: std.mem.Allocator, io: std.Io, from: *std.Io.Reader, to: *std.Io.Writer, key: [32]u8) !void {
    var buf = try allocator.alloc(u8, capacity + Cipher.nonce_length + Cipher.tag_length);
    defer allocator.free(buf);

    var counter: u64 = 0;

    var done = false;
    while (!done) {
        const read = try from.readSliceShort(buf[Cipher.nonce_length + Cipher.tag_length ..]);

        if (read != capacity) {
            done = true;
        }

        io.random(buf[0..Cipher.nonce_length]);

        Cipher.encrypt(buf[Cipher.nonce_length + Cipher.tag_length .. Cipher.nonce_length + Cipher.tag_length + read], buf[Cipher.nonce_length .. Cipher.tag_length + Cipher.nonce_length], buf[Cipher.nonce_length + Cipher.tag_length .. Cipher.nonce_length + Cipher.tag_length + read], std.mem.asBytes(&counter), buf[0..Cipher.nonce_length].*, key);

        try to.writeAll(buf[0 .. read + Cipher.nonce_length + Cipher.tag_length]);

        counter += 1;
    }
}

pub fn decrypt(allocator: std.mem.Allocator, from: *std.Io.Reader, to: *std.Io.Writer, key: [32]u8) !void {
    var buf = try allocator.alloc(u8, capacity + Cipher.nonce_length + Cipher.tag_length);
    defer allocator.free(buf);

    var counter: u64 = 0;

    var done = false;
    while (!done) {
        const read = try from.readSliceShort(buf);

        if (read < Cipher.nonce_length + Cipher.tag_length) {
            return error.ReadTooShort;
        }

        if (read != capacity) {
            done = true;
        }

        try Cipher.decrypt(buf[Cipher.nonce_length + Cipher.tag_length .. read], buf[Cipher.nonce_length + Cipher.tag_length .. read], buf[Cipher.nonce_length .. Cipher.nonce_length + Cipher.tag_length].*, std.mem.asBytes(&counter), buf[0..Cipher.nonce_length].*, key);

        try to.writeAll(buf[Cipher.nonce_length + Cipher.tag_length .. read]);

        counter += 1;
    }
}

test "cipher test" {
    const plaintext = "Hello, world!";
    const key = [_]u8{1} ** 32;

    var from = std.Io.Reader.fixed(plaintext);
    var to = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer to.deinit();

    try encrypt(std.testing.allocator, std.testing.io, &from, &to.writer, key);

    var from2 = std.Io.Reader.fixed(to.written());
    var to2 = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer to2.deinit();

    try decrypt(std.testing.allocator, &from2, &to2.writer, key);

    try std.testing.expect(std.mem.eql(u8, plaintext, to2.written()));
}
