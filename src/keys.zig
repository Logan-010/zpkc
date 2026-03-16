const std = @import("std");
const x25519 = std.crypto.dh.X25519;
const KeyPair = std.crypto.dh.X25519.KeyPair;

pub fn generatePrivate(io: std.Io, to: *std.Io.Writer) !KeyPair {
    var data: [96]u8 = undefined;

    var seed: [32]u8 = undefined;
    io.random(&seed);

    const pair = try KeyPair.generateDeterministic(seed);
    const public = pair.public_key;

    var checksum: [32]u8 = undefined;

    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update(&seed);
    hasher.update(&public);
    hasher.final(&checksum);

    @memcpy(data[0..32], &seed);
    @memcpy(data[32..64], &public);
    @memcpy(data[64..96], &checksum);

    try to.writeAll(&data);

    try to.flush();

    return pair;
}

pub fn loadPrivate(from: *std.Io.Reader) !KeyPair {
    var data: [96]u8 = undefined;

    try from.readSliceAll(&data);

    const seed = data[0..32];
    const public = data[32..64];
    const checksum = data[64..96];

    var hash: [32]u8 = undefined;
    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update(seed);
    hasher.update(public);
    hasher.final(&hash);

    if (!std.mem.eql(u8, checksum, &hash)) {
        return error.ChecksumMismatch;
    }

    const pair = try KeyPair.generateDeterministic(seed.*);

    return pair;
}

pub fn loadPublic(from: *std.Io.Reader) ![32]u8 {
    var out: [32]u8 = undefined;
    try from.readSliceAll(&out);
    return out;
}

test "loadKeys" {
    var seed: [32]u8 = undefined;

    std.testing.io.random(&seed);

    const pair = try KeyPair.generateDeterministic(seed);

    var decoded: [96]u8 = undefined;

    var hasher = std.crypto.hash.Blake3.init(.{});
    hasher.update(&seed);
    hasher.update(&pair.public_key);
    hasher.final(decoded[64..96]);

    @memcpy(decoded[0..32], &seed);
    @memcpy(decoded[32..64], &pair.public_key);

    var reader = std.Io.Reader.fixed(&decoded);

    const pair2 = try loadPrivate(&reader);

    try std.testing.expect(std.mem.eql(u8, std.mem.asBytes(&pair), std.mem.asBytes(&pair2)));
}
