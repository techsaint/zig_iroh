//! iroh-docs author + namespace keys.
//!
//! Behavioral match for `iroh-docs/src/keys.rs` (v0.101.0 / 091e8cac):
//! both are Ed25519 seeds wrapping iroh `SecretKey`. Public identifiers are the
//! corresponding 32-byte public keys. Signing is plain RFC 8032 Ed25519 — the
//! same primitive as `shared/key.zig` (already pinned against iroh-base).
//!
//! Hygiene: iroh `Display` for `Author`/`NamespaceSecret` hex-dumps the seed.
//! Zig redacts (`Author(..)`, `NamespaceSecret(..)`) like `SecretKey`. Not wire.

const std = @import("std");
const key = @import("../key.zig");

pub const KeyError = key.KeyError;
pub const Signature = key.Signature;
pub const SecretKey = key.SecretKey;
pub const PublicKey = key.PublicKey;

/// Author signing key (iroh-docs `Author`). Seed is 32 bytes.
pub const Author = struct {
    secret: SecretKey,

    pub fn generate(io: std.Io) Author {
        return .{ .secret = .generate(io) };
    }

    pub fn fromSecret(secret: SecretKey) Author {
        return .{ .secret = secret };
    }

    pub fn fromBytes(bytes: [32]u8) Author {
        return .{ .secret = .fromBytes(bytes) };
    }

    pub fn fromHex(s: []const u8) KeyError!Author {
        return .{ .secret = try .fromHex(s) };
    }

    pub fn toBytes(self: Author) [32]u8 {
        return self.secret.toBytes();
    }

    pub fn public(self: Author) PublicKey {
        return self.secret.public();
    }

    pub fn id(self: Author) AuthorId {
        return .fromPublic(self.public());
    }

    pub fn sign(self: Author, msg: []const u8) Signature {
        return self.secret.sign(msg);
    }

    pub fn verify(self: Author, msg: []const u8, sig: Signature) KeyError!void {
        return self.public().verify(msg, sig);
    }

    pub fn zeroize(self: *Author) void {
        self.secret.zeroize();
    }

    pub fn deinit(self: *Author) void {
        self.secret.deinit();
    }

    pub fn format(self: Author, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        _ = self;
        try writer.writeAll("Author(..)");
    }
};

/// Namespace write capability (iroh-docs `NamespaceSecret`).
pub const NamespaceSecret = struct {
    secret: SecretKey,

    pub fn generate(io: std.Io) NamespaceSecret {
        return .{ .secret = .generate(io) };
    }

    pub fn fromSecret(secret: SecretKey) NamespaceSecret {
        return .{ .secret = secret };
    }

    pub fn fromBytes(bytes: [32]u8) NamespaceSecret {
        return .{ .secret = .fromBytes(bytes) };
    }

    pub fn fromHex(s: []const u8) KeyError!NamespaceSecret {
        return .{ .secret = try .fromHex(s) };
    }

    pub fn toBytes(self: NamespaceSecret) [32]u8 {
        return self.secret.toBytes();
    }

    pub fn public(self: NamespaceSecret) PublicKey {
        return self.secret.public();
    }

    pub fn id(self: NamespaceSecret) NamespaceId {
        return .fromPublic(self.public());
    }

    pub fn sign(self: NamespaceSecret, msg: []const u8) Signature {
        return self.secret.sign(msg);
    }

    pub fn verify(self: NamespaceSecret, msg: []const u8, sig: Signature) KeyError!void {
        return self.public().verify(msg, sig);
    }

    pub fn zeroize(self: *NamespaceSecret) void {
        self.secret.zeroize();
    }

    pub fn deinit(self: *NamespaceSecret) void {
        self.secret.deinit();
    }

    pub fn format(self: NamespaceSecret, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        _ = self;
        try writer.writeAll("NamespaceSecret(..)");
    }
};

/// 32-byte author identifier (iroh-docs `AuthorId`). Raw public-key bytes;
/// curve validation happens at `toPublic`.
pub const AuthorId = struct {
    bytes: [32]u8,

    pub fn fromBytes(bytes: [32]u8) AuthorId {
        return .{ .bytes = bytes };
    }

    pub fn fromPublic(pk: PublicKey) AuthorId {
        return .{ .bytes = pk.bytes };
    }

    pub fn toPublic(self: AuthorId) KeyError!PublicKey {
        return PublicKey.fromBytes(self.bytes);
    }

    pub fn toBytes(self: AuthorId) [32]u8 {
        return self.bytes;
    }

    pub fn eql(self: AuthorId, other: AuthorId) bool {
        return std.mem.eql(u8, &self.bytes, &other.bytes);
    }

    pub fn toHex(self: AuthorId) [64]u8 {
        return std.fmt.bytesToHex(self.bytes, .lower);
    }

    pub fn fromHex(s: []const u8) KeyError!AuthorId {
        return .fromPublic(try PublicKey.fromHex(s));
    }

    pub fn format(self: AuthorId, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("AuthorId({s})", .{&self.toHex()});
    }
};

/// 32-byte namespace identifier (iroh-docs `NamespaceId`). Equals the namespace
/// public key; also the replica id.
pub const NamespaceId = struct {
    bytes: [32]u8,

    pub fn fromBytes(bytes: [32]u8) NamespaceId {
        return .{ .bytes = bytes };
    }

    pub fn fromPublic(pk: PublicKey) NamespaceId {
        return .{ .bytes = pk.bytes };
    }

    pub fn toPublic(self: NamespaceId) KeyError!PublicKey {
        return PublicKey.fromBytes(self.bytes);
    }

    pub fn toBytes(self: NamespaceId) [32]u8 {
        return self.bytes;
    }

    pub fn eql(self: NamespaceId, other: NamespaceId) bool {
        return std.mem.eql(u8, &self.bytes, &other.bytes);
    }

    pub fn toHex(self: NamespaceId) [64]u8 {
        return std.fmt.bytesToHex(self.bytes, .lower);
    }

    pub fn fromHex(s: []const u8) KeyError!NamespaceId {
        return .fromPublic(try PublicKey.fromHex(s));
    }

    pub fn format(self: NamespaceId, writer: *std.Io.Writer) std.Io.Writer.Error!void {
        try writer.print("NamespaceId({s})", .{&self.toHex()});
    }
};

const testing = std.testing;

test "author id is the public key of the seed" {
    const author = Author.fromBytes([_]u8{0x22} ** 32);
    try testing.expectEqualSlices(u8, &author.public().bytes, &author.id().bytes);
}

test "namespace id is the public key of the seed" {
    const ns = NamespaceSecret.fromBytes([_]u8{0x11} ** 32);
    try testing.expectEqualSlices(u8, &ns.public().bytes, &ns.id().bytes);
}

test "author format redacts the seed" {
    const author = Author.fromBytes([_]u8{0x22} ** 32);
    var buf: [32]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try author.format(&w);
    try testing.expectEqualStrings("Author(..)", w.buffered());
}

test "namespace secret format redacts the seed" {
    const ns = NamespaceSecret.fromBytes([_]u8{0x11} ** 32);
    var buf: [32]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try ns.format(&w);
    try testing.expectEqualStrings("NamespaceSecret(..)", w.buffered());
}
