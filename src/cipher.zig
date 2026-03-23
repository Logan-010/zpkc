const std = @import("std");
const Cipher = std.crypto.aead.aes_gcm_siv.Aes256GcmSiv;
const X25519 = std.crypto.dh.X25519;

pub const capacity = 2 * 1024 * 1024;
const context = "ZPKC Key Creation";

pub fn encrypt(allocator: std.mem.Allocator, io: std.Io, from: *std.Io.Reader, to: *std.Io.File, key: [32]u8, stdout: *std.Io.Writer, total: u64) !void {
    var buf = try allocator.alloc(u8, capacity + Cipher.nonce_length + Cipher.tag_length);
    defer allocator.free(buf);

    const startTime = @as(f32, @floatFromInt(std.Io.Timestamp.now(io, .awake).toMilliseconds()));

    var counter: u64 = 0;
    var totalRead: u64 = 0;
    while (totalRead < total) {
        const read = try from.readSliceShort(buf[Cipher.nonce_length + Cipher.tag_length ..]);

        io.random(buf[0..Cipher.nonce_length]);

        Cipher.encrypt(buf[Cipher.nonce_length + Cipher.tag_length .. Cipher.nonce_length + Cipher.tag_length + read], buf[Cipher.nonce_length .. Cipher.tag_length + Cipher.nonce_length], buf[Cipher.nonce_length + Cipher.tag_length .. Cipher.nonce_length + Cipher.tag_length + read], std.mem.asBytes(&counter), buf[0..Cipher.nonce_length].*, key);

        try to.writeStreamingAll(io, buf[0 .. read + Cipher.nonce_length + Cipher.tag_length]);

        counter += 1;

        totalRead += read;

        try stdout.print("\r%{d:.2} complete", .{(@as(f32, @floatFromInt(totalRead)) / @as(f32, @floatFromInt(total))) * 100});
        try stdout.flush();
    }

    const endTime = @as(f32, @floatFromInt(std.Io.Timestamp.now(io, .awake).toMilliseconds()));

    try stdout.print("\nfinished in {d:.2} seconds.\n", .{(endTime - startTime) / 1000});
    try stdout.flush();
}

pub fn decrypt(allocator: std.mem.Allocator, io: std.Io, from: *std.Io.Reader, to: *std.Io.File, key: [32]u8, stdout: *std.Io.Writer, total: u64) !void {
    var buf = try allocator.alloc(u8, capacity + Cipher.nonce_length + Cipher.tag_length);
    defer allocator.free(buf);

    const startTime = @as(f32, @floatFromInt(std.Io.Timestamp.now(io, .awake).toMilliseconds()));

    var counter: u64 = 0;
    var totalRead: u64 = 0;
    while (totalRead < total) {
        const read = try from.readSliceShort(buf);

        if (read < Cipher.nonce_length + Cipher.tag_length) {
            return error.ReadTooShort;
        }

        try Cipher.decrypt(buf[Cipher.nonce_length + Cipher.tag_length .. read], buf[Cipher.nonce_length + Cipher.tag_length .. read], buf[Cipher.nonce_length .. Cipher.nonce_length + Cipher.tag_length].*, std.mem.asBytes(&counter), buf[0..Cipher.nonce_length].*, key);

        try to.writeStreamingAll(io, buf[Cipher.nonce_length + Cipher.tag_length .. read]);

        counter += 1;

        totalRead += read;

        try stdout.print("\r%{d:.2} complete", .{(@as(f32, @floatFromInt(totalRead)) / @as(f32, @floatFromInt(total))) * 100});
        try stdout.flush();
    }

    const endTime = @as(f32, @floatFromInt(std.Io.Timestamp.now(io, .awake).toMilliseconds()));

    try stdout.print("\nfinished in {d:.2} seconds.\n", .{(endTime - startTime) / 1000});
    try stdout.flush();
}

pub fn encodeHeader(io: std.Io, to: *std.Io.File, keypair: X25519.KeyPair, recipiants: []const [32]u8) ![32]u8 {
    var masterKey: [32]u8 = undefined;
    io.random(&masterKey);

    try to.writeStreamingAll(io, &keypair.public_key);

    var nonce: [32]u8 = undefined;
    io.random(&nonce);

    const nRecipiants = @as(u64, recipiants.len);

    try to.writeStreamingAll(io, &nonce);
    try to.writeStreamingAll(io, std.mem.asBytes(&nRecipiants));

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

pub fn decodeHeader(from: *std.Io.Reader, keypair: X25519.KeyPair) !struct { key: [32]u8, size: u64 } {
    var pk: [32]u8 = undefined;
    try from.readSliceAll(&pk);

    var nonce: [32]u8 = undefined;
    try from.readSliceAll(&nonce);

    var nRecipiants: u64 = undefined;
    try from.readSliceAll(std.mem.asBytes(&nRecipiants));

    var size = 32 + 32 + std.mem.asBytes(&nRecipiants).len;

    var key: ?[32]u8 = null;

    for (0..nRecipiants) |_| {
        var mpk: [32]u8 = undefined;
        try from.readSliceAll(&mpk);

        var encrypted: [32]u8 = undefined;
        try from.readSliceAll(&encrypted);

        size += 64;

        if (std.mem.eql(u8, &mpk, &keypair.public_key)) {
            const shared = try X25519.scalarmult(keypair.secret_key, pk);

            var keyStream: [32]u8 = undefined;
            var hasher = std.crypto.hash.Blake3.initKdf(context, .{});
            hasher.update(&nonce);
            hasher.update(&shared);
            hasher.final(&keyStream);

            for (0..32) |n| {
                keyStream[n] ^= encrypted[n];
            }

            key = keyStream;
        }
    }

    if (key) |k| {
        return .{ .size = size, .key = k };
    } else {
        return error.NoRecepientFound;
    }
}
