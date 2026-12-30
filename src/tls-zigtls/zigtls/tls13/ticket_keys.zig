const std = @import("std");

pub const max_ticket_keys: usize = 8;

const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;

pub const protected_ticket_version: u8 = 1;
pub const protected_ticket_key_id_offset: usize = 1;
pub const protected_ticket_nonce_offset: usize = protected_ticket_key_id_offset + 4;
pub const protected_ticket_nonce_len: usize = Aead.nonce_length;
pub const protected_ticket_tag_len: usize = Aead.tag_length;
pub const protected_ticket_header_len: usize = protected_ticket_nonce_offset + protected_ticket_nonce_len;
pub const protected_ticket_overhead: usize = protected_ticket_header_len + protected_ticket_tag_len;

pub const TicketNonce = [protected_ticket_nonce_len]u8;

pub const TicketKey = struct {
    key_id: u32,
    material: [32]u8,
    not_before_unix: i64,
    not_after_unix: i64,
    can_encrypt: bool = true,
};

const Slot = struct {
    key: TicketKey,
    generation: u64,
};

/// Rotating store for ticket-encryption keys.
///
/// COPY DISCIPLINE (security): key material lives ONLY in the inline `slots`
/// storage. Every read path (`currentEncryptKey` / `findDecryptKey` /
/// `protect` / `unprotect`) BORROWS a `*const TicketKey` into that storage —
/// no secret-bearing by-value receiver, loop binding, or return copy exists
/// anywhere in the copy graph. The single irreducible transient copy is the
/// AEAD key argument handoff into std.crypto. Borrows are invalidated by
/// `rotate` / `deinit`; never hold one across either.
pub const Manager = struct {
    slots: [max_ticket_keys]?Slot = [_]?Slot{null} ** max_ticket_keys,
    generation_counter: u64 = 0,

    pub fn init() Manager {
        return .{};
    }

    /// Scrub every resident key's material and clear the slots. Call at owner
    /// teardown — the slots are inline value memory, so without this the key
    /// material survives wherever the Manager was stored. The tag is cleared
    /// BEFORE the scrub through the captured slot pointer, so a compiler that
    /// clobbers the payload on the null store (Debug undefined-fill) runs
    /// before the secureZero and the observable end state is deterministically
    /// zeros.
    pub fn deinit(self: *Manager) void {
        for (&self.slots) |*opt| {
            if (opt.*) |*slot| {
                opt.* = null;
                std.crypto.secureZero(u8, &slot.key.material);
            }
        }
    }

    /// Insert `key` as the newest generation, demoting every resident key to
    /// decrypt-only and (when full) evicting the oldest generation after
    /// scrubbing its material.
    ///
    /// OWNERSHIP: the Manager copies `key` into its own slot storage; the
    /// CALLER keeps ownership of the input and MUST scrub its copy once the
    /// call returns (the Manager never touches caller storage). An invalid
    /// key is rejected BEFORE any slot is touched.
    pub fn rotate(self: *Manager, key: *const TicketKey) Error!void {
        try validateKey(key);

        // Existing active key remains decrypt-only after rotation.
        for (&self.slots) |*opt| {
            if (opt.*) |*slot| {
                slot.key.can_encrypt = false;
            }
        }

        const idx = self.findInsertIndex();
        // Scrub the evicted key's material before the overwrite.
        if (self.slots[idx]) |*evicted| std.crypto.secureZero(u8, &evicted.key.material);
        self.generation_counter += 1;
        self.slots[idx] = Slot{ .key = key.*, .generation = self.generation_counter };
    }

    /// The newest encrypt-capable key valid at `now_unix`, BORROWED from the
    /// resident slot (see the copy-discipline note on `Manager`).
    pub fn currentEncryptKey(self: *const Manager, now_unix: i64) Error!*const TicketKey {
        var best: ?*const Slot = null;

        for (&self.slots) |*opt| {
            if (opt.*) |*slot| {
                if (!slot.key.can_encrypt) continue;
                if (!isValidAt(&slot.key, now_unix)) continue;
                if (best == null or slot.generation > best.?.generation) {
                    best = slot;
                }
            }
        }

        if (best) |slot| return &slot.key;
        return error.NoEncryptKeyAvailable;
    }

    /// The newest key with `key_id` valid at `now_unix`, BORROWED from the
    /// resident slot (same no-copy contract as `currentEncryptKey`).
    pub fn findDecryptKey(self: *const Manager, key_id: u32, now_unix: i64) ?*const TicketKey {
        var best: ?*const Slot = null;
        for (&self.slots) |*opt| {
            if (opt.*) |*slot| {
                if (slot.key.key_id != key_id) continue;
                if (!isValidAt(&slot.key, now_unix)) continue;
                if (best == null or slot.generation > best.?.generation) {
                    best = slot;
                }
            }
        }
        return if (best) |slot| &slot.key else null;
    }

    pub fn protect(
        self: *const Manager,
        io: std.Io,
        allocator: std.mem.Allocator,
        now_unix: i64,
        plaintext: []const u8,
        aad: ?[]const u8,
    ) Error![]u8 {
        var nonce: TicketNonce = undefined;
        io.random(&nonce);
        return self.protectWithNonce(allocator, now_unix, nonce, plaintext, aad);
    }

    pub fn protectWithNonce(
        self: *const Manager,
        allocator: std.mem.Allocator,
        now_unix: i64,
        nonce: TicketNonce,
        plaintext: []const u8,
        aad: ?[]const u8,
    ) Error![]u8 {
        // Borrowed slot key — no local key-material copy to scrub.
        const key = try self.currentEncryptKey(now_unix);
        const out_len = try protectedTicketLen(plaintext.len);
        var out = try allocator.alloc(u8, out_len);
        errdefer allocator.free(out);

        const header = writeProtectedHeader(out, key.key_id, nonce);
        const caller_aad = aad orelse "";
        const auth_data = try buildAssociatedData(allocator, header, caller_aad);
        defer auth_data.deinit(allocator);

        const ciphertext_end = protected_ticket_header_len + plaintext.len;
        const ciphertext = out[protected_ticket_header_len..ciphertext_end];
        const tag = out[ciphertext_end..][0..protected_ticket_tag_len];
        Aead.encrypt(ciphertext, tag, plaintext, auth_data.bytes, nonce, key.material);
        return out;
    }

    pub fn unprotect(
        self: *const Manager,
        allocator: std.mem.Allocator,
        now_unix: i64,
        protected_ticket: []const u8,
        aad: ?[]const u8,
    ) Error!UnprotectedTicket {
        if (protected_ticket.len < protected_ticket_overhead) return error.InvalidProtectedTicket;

        const header_slice = protected_ticket[0..protected_ticket_header_len];
        const header = try parseProtectedHeader(header_slice);
        // Borrowed slot key — no local key-material copy to scrub.
        const key = self.findDecryptKey(header.key_id, now_unix) orelse return error.NoDecryptKeyAvailable;

        const caller_aad = aad orelse "";
        const auth_data = try buildAssociatedData(allocator, header_slice, caller_aad);
        defer auth_data.deinit(allocator);

        const ciphertext_end = protected_ticket.len - protected_ticket_tag_len;
        const ciphertext = protected_ticket[protected_ticket_header_len..ciphertext_end];
        const tag = protected_ticket[ciphertext_end..][0..protected_ticket_tag_len].*;

        const plaintext = try allocator.alloc(u8, ciphertext.len);
        errdefer {
            std.crypto.secureZero(u8, plaintext);
            allocator.free(plaintext);
        }

        Aead.decrypt(plaintext, ciphertext, tag, auth_data.bytes, header.nonce, key.material) catch |err| switch (err) {
            error.AuthenticationFailed => return error.AuthenticationFailed,
        };

        return .{
            .key_id = header.key_id,
            .plaintext = plaintext,
        };
    }

    pub fn count(self: *const Manager) usize {
        var n: usize = 0;
        for (&self.slots) |*opt| {
            if (opt.* != null) n += 1;
        }
        return n;
    }

    fn findInsertIndex(self: *const Manager) usize {
        var empty_index: ?usize = null;
        var oldest_index: usize = 0;
        var oldest_generation: u64 = std.math.maxInt(u64);

        var i: usize = 0;
        while (i < self.slots.len) : (i += 1) {
            if (self.slots[i] == null) {
                empty_index = i;
                break;
            }
            const generation = self.slots[i].?.generation;
            if (generation < oldest_generation) {
                oldest_generation = generation;
                oldest_index = i;
            }
        }

        return empty_index orelse oldest_index;
    }
};

pub const Error = error{
    InvalidValidityWindow,
    InvalidProtectedTicket,
    NoDecryptKeyAvailable,
    NoEncryptKeyAvailable,
    ProtectedTicketTooLarge,
    AuthenticationFailed,
    OutOfMemory,
};

pub const UnprotectedTicket = struct {
    key_id: u32,
    plaintext: []u8,

    pub fn deinit(self: *UnprotectedTicket, allocator: std.mem.Allocator) void {
        std.crypto.secureZero(u8, self.plaintext);
        allocator.free(self.plaintext);
        self.* = undefined;
    }
};

const ProtectedHeader = struct {
    key_id: u32,
    nonce: TicketNonce,
};

const AssociatedData = struct {
    bytes: []const u8,
    owned: ?[]u8 = null,

    fn deinit(self: AssociatedData, allocator: std.mem.Allocator) void {
        if (self.owned) |owned| allocator.free(owned);
    }
};

fn protectedTicketLen(plaintext_len: usize) Error!usize {
    const header_and_body = std.math.add(usize, protected_ticket_header_len, plaintext_len) catch return error.ProtectedTicketTooLarge;
    return std.math.add(usize, header_and_body, protected_ticket_tag_len) catch return error.ProtectedTicketTooLarge;
}

fn writeProtectedHeader(out: []u8, key_id: u32, nonce: TicketNonce) []const u8 {
    std.debug.assert(out.len >= protected_ticket_header_len);
    out[0] = protected_ticket_version;
    std.mem.writeInt(u32, out[protected_ticket_key_id_offset..protected_ticket_nonce_offset], key_id, .big);
    @memcpy(out[protected_ticket_nonce_offset..][0..protected_ticket_nonce_len], nonce[0..]);
    return out[0..protected_ticket_header_len];
}

fn parseProtectedHeader(header: []const u8) Error!ProtectedHeader {
    if (header.len != protected_ticket_header_len) return error.InvalidProtectedTicket;
    if (header[0] != protected_ticket_version) return error.InvalidProtectedTicket;
    return .{
        .key_id = std.mem.readInt(u32, header[protected_ticket_key_id_offset..protected_ticket_nonce_offset], .big),
        .nonce = header[protected_ticket_nonce_offset..][0..protected_ticket_nonce_len].*,
    };
}

fn buildAssociatedData(allocator: std.mem.Allocator, header: []const u8, caller_aad: []const u8) Error!AssociatedData {
    if (caller_aad.len == 0) return .{ .bytes = header };

    const len = std.math.add(usize, header.len, caller_aad.len) catch return error.ProtectedTicketTooLarge;
    const bytes = try allocator.alloc(u8, len);
    @memcpy(bytes[0..header.len], header);
    @memcpy(bytes[header.len..], caller_aad);
    return .{ .bytes = bytes, .owned = bytes };
}

fn validateKey(key: *const TicketKey) Error!void {
    if (key.not_after_unix <= key.not_before_unix) return error.InvalidValidityWindow;
}

fn isValidAt(key: *const TicketKey, now_unix: i64) bool {
    return key.not_before_unix <= now_unix and now_unix <= key.not_after_unix;
}

fn mkMaterial(byte: u8) [32]u8 {
    return [_]u8{byte} ** 32;
}

fn mkNonce(byte: u8) TicketNonce {
    return [_]u8{byte} ** protected_ticket_nonce_len;
}

test "rotate selects newest valid encrypt key" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 1, .material = mkMaterial(1), .not_before_unix = 0, .not_after_unix = 100 });
    try m.rotate(&.{ .key_id = 2, .material = mkMaterial(2), .not_before_unix = 0, .not_after_unix = 100 });

    const active = try m.currentEncryptKey(10);
    try std.testing.expectEqual(@as(u32, 2), active.key_id);
}

test "rotation keeps prior keys decrypt-capable" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 10, .material = mkMaterial(0xaa), .not_before_unix = 0, .not_after_unix = 50 });
    try m.rotate(&.{ .key_id = 20, .material = mkMaterial(0xbb), .not_before_unix = 0, .not_after_unix = 100 });

    const old = m.findDecryptKey(10, 10) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 10), old.key_id);

    const active = try m.currentEncryptKey(10);
    try std.testing.expectEqual(@as(u32, 20), active.key_id);
    try std.testing.expect(active.can_encrypt);
    try std.testing.expect(!(old.can_encrypt));
}

test "expired key is not selected" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 1, .material = mkMaterial(1), .not_before_unix = 0, .not_after_unix = 5 });

    try std.testing.expectError(error.NoEncryptKeyAvailable, m.currentEncryptKey(6));
    try std.testing.expect(m.findDecryptKey(1, 6) == null);
}

test "invalid validity window is rejected" {
    var m = Manager.init();
    try std.testing.expectError(error.InvalidValidityWindow, m.rotate(&.{
        .key_id = 1,
        .material = mkMaterial(1),
        .not_before_unix = 10,
        .not_after_unix = 10,
    }));
}

test "manager evicts oldest generation when full" {
    var m = Manager.init();
    var i: usize = 0;
    while (i < max_ticket_keys) : (i += 1) {
        try m.rotate(&.{
            .key_id = @as(u32, @intCast(i + 1)),
            .material = mkMaterial(@as(u8, @intCast(i + 1))),
            .not_before_unix = 0,
            .not_after_unix = 100,
        });
    }

    try std.testing.expectEqual(max_ticket_keys, m.count());
    const first_old = m.findDecryptKey(1, 10) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u32, 1), first_old.key_id);

    try m.rotate(&.{ .key_id = 99, .material = mkMaterial(99), .not_before_unix = 0, .not_after_unix = 100 });
    try std.testing.expectEqual(max_ticket_keys, m.count());
    try std.testing.expect(m.findDecryptKey(1, 10) == null);
    try std.testing.expectEqual(@as(u32, 99), (try m.currentEncryptKey(10)).key_id);
}

test "protect and unprotect round-trip with aad" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 7, .material = mkMaterial(0x7a), .not_before_unix = 10, .not_after_unix = 100 });

    const protected = try m.protectWithNonce(std.testing.allocator, 20, mkNonce(0x42), "ticket-state", "quic tls13");
    defer std.testing.allocator.free(protected);

    try std.testing.expectEqual(protected_ticket_overhead + "ticket-state".len, protected.len);
    try std.testing.expectEqual(protected_ticket_version, protected[0]);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, protected[protected_ticket_key_id_offset..protected_ticket_nonce_offset], .big));

    var opened = try m.unprotect(std.testing.allocator, 20, protected, "quic tls13");
    defer opened.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u32, 7), opened.key_id);
    try std.testing.expectEqualSlices(u8, "ticket-state", opened.plaintext);
}

test "protect uses io nonce source" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 8, .material = mkMaterial(0x08), .not_before_unix = 0, .not_after_unix = 100 });

    const protected = try m.protect(std.testing.io, std.testing.allocator, 50, "state", null);
    defer std.testing.allocator.free(protected);

    var opened = try m.unprotect(std.testing.allocator, 50, protected, null);
    defer opened.deinit(std.testing.allocator);

    try std.testing.expectEqual(@as(u32, 8), opened.key_id);
    try std.testing.expectEqualSlices(u8, "state", opened.plaintext);
}

test "unprotect rejects wrong aad and modified ciphertext" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 11, .material = mkMaterial(0x11), .not_before_unix = 0, .not_after_unix = 100 });

    const protected = try m.protectWithNonce(std.testing.allocator, 1, mkNonce(0x99), "secret ticket", "aad-a");
    defer std.testing.allocator.free(protected);

    try std.testing.expectError(error.AuthenticationFailed, m.unprotect(std.testing.allocator, 1, protected, "aad-b"));

    var modified = try std.testing.allocator.dupe(u8, protected);
    defer std.testing.allocator.free(modified);
    modified[protected_ticket_header_len] ^= 0x01;
    try std.testing.expectError(error.AuthenticationFailed, m.unprotect(std.testing.allocator, 1, modified, "aad-a"));
}

test "unprotect validates key id and time window" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 21, .material = mkMaterial(0x21), .not_before_unix = 0, .not_after_unix = 10 });

    const protected = try m.protectWithNonce(std.testing.allocator, 5, mkNonce(0x21), "state", null);
    defer std.testing.allocator.free(protected);

    try std.testing.expectError(error.NoDecryptKeyAvailable, m.unprotect(std.testing.allocator, 11, protected, null));

    var unknown_key_id = try std.testing.allocator.dupe(u8, protected);
    defer std.testing.allocator.free(unknown_key_id);
    std.mem.writeInt(u32, unknown_key_id[protected_ticket_key_id_offset..protected_ticket_nonce_offset], 99, .big);
    try std.testing.expectError(error.NoDecryptKeyAvailable, m.unprotect(std.testing.allocator, 5, unknown_key_id, null));
}

test "unprotect authenticates key id header when alternate key exists" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 31, .material = mkMaterial(0x31), .not_before_unix = 0, .not_after_unix = 100 });
    try m.rotate(&.{ .key_id = 32, .material = mkMaterial(0x32), .not_before_unix = 0, .not_after_unix = 100 });

    const protected = try m.protectWithNonce(std.testing.allocator, 5, mkNonce(0x32), "state", null);
    defer std.testing.allocator.free(protected);

    var tampered = try std.testing.allocator.dupe(u8, protected);
    defer std.testing.allocator.free(tampered);
    std.mem.writeInt(u32, tampered[protected_ticket_key_id_offset..protected_ticket_nonce_offset], 31, .big);
    try std.testing.expectError(error.AuthenticationFailed, m.unprotect(std.testing.allocator, 5, tampered, null));
}

test "unprotect rejects malformed envelopes" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 41, .material = mkMaterial(0x41), .not_before_unix = 0, .not_after_unix = 100 });

    try std.testing.expectError(error.InvalidProtectedTicket, m.unprotect(std.testing.allocator, 1, "", null));

    const protected = try m.protectWithNonce(std.testing.allocator, 1, mkNonce(0x41), "", null);
    defer std.testing.allocator.free(protected);

    var bad_version = try std.testing.allocator.dupe(u8, protected);
    defer std.testing.allocator.free(bad_version);
    bad_version[0] = protected_ticket_version + 1;
    try std.testing.expectError(error.InvalidProtectedTicket, m.unprotect(std.testing.allocator, 1, bad_version, null));
}

// ── COV-5: memory-state + ownership tests for the zeroization discipline ─────

test "deinit scrubs every resident key's material and clears the slots" {
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 1, .material = mkMaterial(0xa1), .not_before_unix = 0, .not_after_unix = 100 });
    try m.rotate(&.{ .key_id = 2, .material = mkMaterial(0xb2), .not_before_unix = 0, .not_after_unix = 100 });

    // The slots are inline value storage, so a pointer captured before deinit
    // still addresses the same bytes after it — that is exactly the residue
    // surface this test pins.
    const mat0 = &m.slots[0].?.key.material;
    const mat1 = &m.slots[1].?.key.material;

    m.deinit();

    // Deterministic exact-zero assertion: deinit clears the tag BEFORE the
    // secureZero, so even a Debug undefined-fill clobber lands before the
    // zeros (see the deinit comment). Removing the secureZero turns this red.
    try std.testing.expectEqual([_]u8{0} ** 32, mat0.*);
    try std.testing.expectEqual([_]u8{0} ** 32, mat1.*);
    try std.testing.expectEqual(@as(usize, 0), m.count());
    try std.testing.expect(m.slots[0] == null and m.slots[1] == null);
}

test "rotate stores its own copy; the caller's input key is left untouched" {
    // The ownership contract: the Manager copies into its slot and NEVER
    // scrubs caller storage — scrubbing the caller's copy is the caller's job.
    var m = Manager.init();
    var caller_key = TicketKey{ .key_id = 5, .material = mkMaterial(0x5c), .not_before_unix = 0, .not_after_unix = 100 };
    defer std.crypto.secureZero(u8, &caller_key.material);

    try m.rotate(&caller_key);

    const stored = m.findDecryptKey(5, 10) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualSlices(u8, &caller_key.material, &stored.material);
    // Untouched: still holds the material (rotate did not scrub or alias it).
    try std.testing.expectEqual(mkMaterial(0x5c), caller_key.material);
    // And the borrow really is the slot, not a snapshot: demotion by a later
    // rotation is visible through the earlier pointer.
    try m.rotate(&.{ .key_id = 6, .material = mkMaterial(0x6d), .not_before_unix = 0, .not_after_unix = 100 });
    try std.testing.expect(!stored.can_encrypt);
}

test "eviction keeps surviving keys' material intact" {
    // The evicted slot's pre-overwrite scrub is not post-hoc observable (the
    // new key occupies the storage); what IS pinnable is that the eviction
    // path never bleeds into the SURVIVING slots' material.
    var m = Manager.init();
    var i: usize = 0;
    while (i < max_ticket_keys) : (i += 1) {
        try m.rotate(&.{
            .key_id = @as(u32, @intCast(i + 1)),
            .material = mkMaterial(@as(u8, @intCast(i + 1))),
            .not_before_unix = 0,
            .not_after_unix = 100,
        });
    }
    try m.rotate(&.{ .key_id = 99, .material = mkMaterial(0x99), .not_before_unix = 0, .not_after_unix = 100 });

    i = 2; // key_id 1 was the oldest generation and is gone.
    while (i <= max_ticket_keys) : (i += 1) {
        const k = m.findDecryptKey(@as(u32, @intCast(i)), 10) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(mkMaterial(@as(u8, @intCast(i))), k.material);
    }
    const newest = m.findDecryptKey(99, 10) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(mkMaterial(0x99), newest.material);
}

test "borrowed keys stay valid across protect and unprotect (no snapshot scrub)" {
    // Regression pin for the pointer redesign: a borrow taken BEFORE the call
    // must still resolve the same key material AFTER it (the removed
    // value-copy defers zeroized only the copy; zeroing the borrow would have
    // destroyed the resident slot).
    var m = Manager.init();
    try m.rotate(&.{ .key_id = 77, .material = mkMaterial(0x77), .not_before_unix = 0, .not_after_unix = 100 });

    const borrow = try m.currentEncryptKey(10);
    const protected = try m.protectWithNonce(std.testing.allocator, 10, mkNonce(0x42), "state", null);
    defer std.testing.allocator.free(protected);
    var opened = try m.unprotect(std.testing.allocator, 10, protected, null);
    defer opened.deinit(std.testing.allocator);

    try std.testing.expectEqual(mkMaterial(0x77), borrow.material);
    try std.testing.expectEqualSlices(u8, "state", opened.plaintext);
}
