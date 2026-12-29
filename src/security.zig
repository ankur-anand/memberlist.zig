// Copyright The memberlist.zig Authors
// Portions ported from hashicorp/memberlist: Copyright IBM Corp. 2013, 2026
// SPDX-License-Identifier: MPL-2.0

//! AES-GCM payload encryption compatible with HashiCorp memberlist (security.go), and the
//! keyring of installed keys.
//!
//! An encrypted payload is [version: 1][nonce: 12][ciphertext][tag: 16]. Version 0 pads the
//! plaintext with PKCS7 first (only used at protocol version 1); version 1 does not pad.
//!
//! Go accepts 16, 24 and 32 byte keys. Zig's standard library has no AES-192-GCM, so 24 byte
//! keys are refused when installed, not silently mishandled.

const std = @import("std");
const assert = std.debug.assert;

const constants = @import("constants.zig");
const aes_gcm = std.crypto.aead.aes_gcm;

const nonce_size = constants.encryption_nonce_size;
const tag_size = constants.encryption_tag_size;
const block_size = constants.encryption_block_size;

pub const Nonce = [nonce_size]u8;

pub const KeyError = error{
    /// AES-192 (24 byte keys) is valid in Go but unavailable in Zig's standard library.
    KeySizeUnsupported,
    KeySizeInvalid,
    KeyringFull,
    KeyNotInstalled,
    /// The primary key cannot be removed.
    KeyIsPrimary,
};

pub const DecryptError = error{
    VersionUnsupported,
    PayloadTooSmall,
    /// No installed key authenticates the payload.
    AuthenticationFailed,
    PaddingInvalid,
    BufferTooSmall,
};

pub const Key = struct {
    bytes: [32]u8 = @splat(0),
    size: u8 = 0,

    pub fn init(bytes: []const u8) KeyError!Key {
        switch (bytes.len) {
            16, 32 => {},
            24 => return error.KeySizeUnsupported,
            else => return error.KeySizeInvalid,
        }
        var key: Key = .{ .size = @intCast(bytes.len) };
        @memcpy(key.bytes[0..bytes.len], bytes);
        return key;
    }

    pub fn slice(key: *const Key) []const u8 {
        assert(key.size == 16 or key.size == 32);
        return key.bytes[0..key.size];
    }
};

/// Installed keys. Index 0 is the primary key: it encrypts outgoing messages and is tried
/// first when decrypting. Fixed capacity, so key rotation never allocates.
pub const Keyring = struct {
    pub const keys_max = 16;

    keys: [keys_max]Key = undefined,
    count: u32 = 0,

    pub fn init(primary_key: []const u8) KeyError!Keyring {
        var keyring: Keyring = .{};
        keyring.keys[0] = try Key.init(primary_key);
        keyring.count = 1;
        return keyring;
    }

    pub fn installed(keyring: *const Keyring) []const Key {
        assert(keyring.count <= keys_max);
        return keyring.keys[0..keyring.count];
    }

    pub fn primary(keyring: *const Keyring) ?*const Key {
        if (keyring.count == 0) return null;
        return &keyring.keys[0];
    }

    fn find(keyring: *const Keyring, bytes: []const u8) ?u32 {
        for (keyring.installed(), 0..) |*key, index| {
            if (std.mem.eql(u8, key.slice(), bytes)) return @intCast(index);
        }
        return null;
    }

    /// Installs a secondary key (decryption only). Installing an existing key is a no-op.
    pub fn add(keyring: *Keyring, bytes: []const u8) KeyError!void {
        const key = try Key.init(bytes);
        if (keyring.find(bytes) != null) return;
        if (keyring.count == keys_max) return error.KeyringFull;
        keyring.keys[keyring.count] = key;
        keyring.count += 1;
    }

    /// Makes an installed key the primary key.
    pub fn use(keyring: *Keyring, bytes: []const u8) KeyError!void {
        const index = keyring.find(bytes) orelse return error.KeyNotInstalled;
        std.mem.swap(Key, &keyring.keys[0], &keyring.keys[index]);
    }

    pub fn remove(keyring: *Keyring, bytes: []const u8) KeyError!void {
        const index = keyring.find(bytes) orelse return error.KeyNotInstalled;
        if (index == 0) return error.KeyIsPrimary;
        keyring.keys[index] = keyring.keys[keyring.count - 1];
        keyring.count -= 1;
    }
};

/// Total size of an encrypted payload for a plaintext of `plain_size` bytes.
pub fn encrypted_size(version: u8, plain_size: u32) u32 {
    assert(version <= constants.encryption_version_unpadded);
    if (version == constants.encryption_version_unpadded) {
        return constants.encryption_overhead_unpadded + plain_size;
    }
    const padding = block_size - (plain_size % block_size);
    return constants.encryption_overhead_unpadded + plain_size + padding;
}

/// Encrypts `plain` into `target` with `key`, authenticating `additional` (the cluster label,
/// or the stream header and label). The caller supplies a fresh random nonce.
pub fn encrypt(
    version: u8,
    key: *const Key,
    nonce: Nonce,
    plain: []const u8,
    additional: []const u8,
    target: []u8,
) error{BufferTooSmall}![]u8 {
    assert(version <= constants.encryption_version_unpadded);
    assert(plain.len <= std.math.maxInt(u32));
    const total = encrypted_size(version, @intCast(plain.len));
    if (target.len < total) return error.BufferTooSmall;

    target[0] = version;
    target[1..][0..nonce_size].* = nonce;
    const body = target[1 + nonce_size .. total - tag_size];
    const tag = target[total - tag_size ..][0..tag_size];

    // Version 0 encrypts the padded plaintext, in place.
    @memcpy(body[0..plain.len], plain);
    if (version == constants.encryption_version_padded) {
        const padding: u8 = @intCast(body.len - plain.len);
        assert(padding >= 1);
        assert(padding <= block_size);
        @memset(body[plain.len..], padding);
    } else {
        assert(body.len == plain.len);
    }

    switch (key.size) {
        16 => aes_gcm.Aes128Gcm.encrypt(body, tag, body, additional, nonce, key.bytes[0..16].*),
        32 => aes_gcm.Aes256Gcm.encrypt(body, tag, body, additional, nonce, key.bytes[0..32].*),
        else => unreachable,
    }
    return target[0..total];
}

/// Decrypts `payload` with each installed key in turn, writing the plaintext to `target`.
pub fn decrypt(
    keys: []const Key,
    payload: []const u8,
    additional: []const u8,
    target: []u8,
) DecryptError![]u8 {
    if (payload.len == 0) return error.PayloadTooSmall;
    const version = payload[0];
    if (version > constants.encryption_version_unpadded) return error.VersionUnsupported;
    if (payload.len < encrypted_size(version, 0)) return error.PayloadTooSmall;

    const nonce = payload[1..][0..nonce_size].*;
    const body = payload[1 + nonce_size .. payload.len - tag_size];
    const tag = payload[payload.len - tag_size ..][0..tag_size].*;
    if (target.len < body.len) return error.BufferTooSmall;
    const plain = target[0..body.len];

    for (keys) |*key| {
        const result = switch (key.size) {
            16 => aes_gcm.Aes128Gcm.decrypt(plain, body, tag, additional, nonce, key.bytes[0..16].*),
            32 => aes_gcm.Aes256Gcm.decrypt(plain, body, tag, additional, nonce, key.bytes[0..32].*),
            else => unreachable,
        };
        result catch continue;
        if (version == constants.encryption_version_unpadded) return plain;
        return pkcs7_strip(plain);
    }
    return error.AuthenticationFailed;
}

fn pkcs7_strip(plain: []u8) DecryptError![]u8 {
    // Go trusts the last byte blindly (and can panic on a bad value); we validate it. The
    // payload was authenticated, so a bad pad means a buggy peer, not an attacker.
    if (plain.len == 0) return error.PaddingInvalid;
    const padding = plain[plain.len - 1];
    if (padding == 0 or padding > block_size or padding > plain.len) {
        return error.PaddingInvalid;
    }
    return plain[0 .. plain.len - padding];
}

const testing = std.testing;
const golden = @import("testing/golden.zig");

test "decrypt payloads produced by Go" {
    var occurrence: u32 = 0;
    while (occurrence < 4) : (occurrence += 1) {
        var tokens = try golden.fields("enc", occurrence);
        var key_buffer: [32]u8 = undefined;
        var plain_buffer: [64]u8 = undefined;
        var label_buffer: [16]u8 = undefined;
        var payload_buffer: [128]u8 = undefined;
        const key_bytes = try golden.decode_hex(tokens.next().?, &key_buffer);
        const version = try std.fmt.parseInt(u8, tokens.next().?, 10);
        const plain = try golden.decode_hex(tokens.next().?, &plain_buffer);
        const label = try golden.decode_hex(tokens.next().?, &label_buffer);
        const payload = try golden.decode_hex(tokens.next().?, &payload_buffer);
        try testing.expectEqual(version, payload[0]);

        const keyring = try Keyring.init(key_bytes);
        var output: [128]u8 = undefined;
        const decrypted = try decrypt(keyring.installed(), payload, label, &output);
        try testing.expectEqualSlices(u8, plain, decrypted);

        // The label is authenticated: a different one must fail.
        try testing.expectError(
            error.AuthenticationFailed,
            decrypt(keyring.installed(), payload, "other", &output),
        );

        // Our encryption with Go's nonce reproduces Go's bytes exactly.
        var encrypted: [128]u8 = undefined;
        const ours = try encrypt(
            version,
            keyring.primary().?,
            payload[1..][0..nonce_size].*,
            plain,
            label,
            &encrypted,
        );
        try testing.expectEqualSlices(u8, payload, ours);
    }
}

test "keyring tries every key and rotates" {
    const old_key = "0123456789abcdef";
    const new_key = "fedcba9876543210fedcba9876543210";
    var keyring = try Keyring.init(old_key);
    var payload_buffer: [128]u8 = undefined;
    const payload = try encrypt(1, keyring.primary().?, @splat(7), "hello", "", &payload_buffer);

    try keyring.add(new_key);
    try keyring.use(new_key);
    try testing.expectEqualSlices(u8, new_key, keyring.primary().?.slice());
    var output: [64]u8 = undefined;
    try testing.expectEqualSlices(u8, "hello", try decrypt(keyring.installed(), payload, "", &output));

    try testing.expectError(error.KeyIsPrimary, keyring.remove(new_key));
    try keyring.remove(old_key);
    try testing.expectError(
        error.AuthenticationFailed,
        decrypt(keyring.installed(), payload, "", &output),
    );
    try testing.expectError(error.KeySizeUnsupported, keyring.add("0123456789abcdef01234567"));
    try testing.expectError(error.KeySizeInvalid, keyring.add("short"));
}

test "padding sizes" {
    try testing.expectEqual(@as(u32, 29 + 14), encrypted_size(1, 14));
    try testing.expectEqual(@as(u32, 29 + 16), encrypted_size(0, 14));
    // A full block of plaintext still gets a full block of padding.
    try testing.expectEqual(@as(u32, 29 + 32), encrypted_size(0, 16));
}
