const std = @import("std");
const Cipher = std.crypto.aead.aes_gcm_siv.Aes256GcmSiv;
const X25519 = std.crypto.dh.X25519;

pub const capacity = 2 * 1024 * 1024;
const context = "ZPKC Key Creation";

pub fn encrypt(allocator: std.mem.Allocator, io: std.Io, from: *std.Io.Reader, to: *std.Io.File, key: [32]u8) !void {
    var buf = try allocator.alloc(u8, capacity + Cipher.nonce_length + Cipher.tag_length);
    defer allocator.free(buf);

    var counter: u64 = 0;

    var done = false;
    while (!done) {
        const read = try from.readSliceShort(buf[Cipher.nonce_length + Cipher.tag_length ..]);

        io.random(buf[0..Cipher.nonce_length]);

        Cipher.encrypt(buf[Cipher.nonce_length + Cipher.tag_length .. Cipher.nonce_length + Cipher.tag_length + read], buf[Cipher.nonce_length .. Cipher.tag_length + Cipher.nonce_length], buf[Cipher.nonce_length + Cipher.tag_length .. Cipher.nonce_length + Cipher.tag_length + read], std.mem.asBytes(&counter), buf[0..Cipher.nonce_length].*, key);

        try to.writeStreamingAll(io, buf[0 .. read + Cipher.nonce_length + Cipher.tag_length]);

        counter += 1;

        if (read != capacity) {
            done = true;
        }
    }
}

pub fn decrypt(allocator: std.mem.Allocator, io: std.Io, from: *std.Io.Reader, to: *std.Io.File, key: [32]u8) !void {
    var buf = try allocator.alloc(u8, capacity + Cipher.nonce_length + Cipher.tag_length);
    defer allocator.free(buf);

    var counter: u64 = 0;

    var done = false;
    while (!done) {
        const read = try from.readSliceShort(buf);

        if (read < Cipher.nonce_length + Cipher.tag_length) {
            return error.ReadTooShort;
        }

        try Cipher.decrypt(buf[Cipher.nonce_length + Cipher.tag_length .. read], buf[Cipher.nonce_length + Cipher.tag_length .. read], buf[Cipher.nonce_length .. Cipher.nonce_length + Cipher.tag_length].*, std.mem.asBytes(&counter), buf[0..Cipher.nonce_length].*, key);

        try to.writeStreamingAll(io, buf[Cipher.nonce_length + Cipher.tag_length .. read]);

        counter += 1;

        if (read != capacity + Cipher.nonce_length + Cipher.tag_length) {
            done = true;
        }
    }
}

pub fn encodeHeader(io: std.Io, to: *std.Io.File, keypair: X25519.KeyPair, recipiants: []const [32]u8) ![32]u8 {
    var masterKey: [32]u8 = undefined;
    io.random(&masterKey);

    try to.writeStreamingAll(io, &keypair.public_key);

    var nonce: [32]u8 = undefined;
    io.random(&nonce);

    try to.writeStreamingAll(io, &nonce);
    try to.writeStreamingAll(io, std.mem.asBytes(&recipiants.len));

    for (recipiants) |recipiant| {
        try to.writeStreamingAll(io, &recipiant);

        const shared = try X25519.scalarmult(keypair.secret_key, recipiant);

        var keyStream: [32]u8 = undefined;
        var hasher = std.crypto.hash.Blake3.initKdf(context, .{});
        hasher.update(&nonce);
        hasher.update(&shared);
        hasher.final(&keyStream);

        for (0..32) |n| {
            keyStream[n] ^= masterKey[n];
        }

        try to.writeStreamingAll(io, &keyStream);
    }

    return masterKey;
}

pub fn decodeHeader(from: *std.Io.Reader, keypair: X25519.KeyPair) ![32]u8 {
    var pk: [32]u8 = undefined;
    try from.readSliceAll(&pk);

    var nonce: [32]u8 = undefined;
    try from.readSliceAll(&nonce);

    var nRecipiants: u64 = undefined;
    try from.readSliceAll(std.mem.asBytes(&nRecipiants));

    for (0..nRecipiants) |_| {
        var mpk: [32]u8 = undefined;
        try from.readSliceAll(&mpk);

        if (std.mem.eql(u8, &mpk, &keypair.public_key)) {
            const shared = try X25519.scalarmult(keypair.secret_key, pk);

            var keyStream: [32]u8 = undefined;
            var hasher = std.crypto.hash.Blake3.initKdf(context, .{});
            hasher.update(&nonce);
            hasher.update(&shared);
            hasher.final(&keyStream);

            var encrypted: [32]u8 = undefined;
            try from.readSliceAll(&encrypted);

            for (0..32) |n| {
                keyStream[n] ^= encrypted[n];
            }

            return keyStream;
        }
    }

    return error.NoRecipientFound;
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

test "header test" {
    var to = std.Io.Writer.Allocating.init(std.testing.allocator);
    defer to.deinit();

    const key1 = X25519.KeyPair.generate(std.testing.io);
    const key2 = X25519.KeyPair.generate(std.testing.io);

    const master1 = try encodeHeader(std.testing.io, &to.writer, key1, &[_][32]u8{key2.public_key});

    var from = std.Io.Reader.fixed(to.written());

    const master2 = try decodeHeader(&from, key2);

    try std.testing.expect(std.mem.eql(u8, &master1, &master2));
}
