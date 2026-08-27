const std = @import("std");

pub const MAX_PARSE_DEPTH: usize = 128;

pub const Value = union(enum) {
    integer: i64,
    string: []const u8,
    list: []const Value,
    dict: []const KV,

    pub const KV = struct {
        key: []const u8,
        value: Value,
    };

    pub fn deinit(self: Value, allocator: std.mem.Allocator) void {
        switch (self) {
            .list => |l| {
                for (l) |item| {
                    item.deinit(allocator);
                }
                allocator.free(l);
            },
            .dict => |d| {
                for (d) |kv| {
                    kv.value.deinit(allocator);
                }
                allocator.free(d);
            },
            else => {},
        }
    }

    /// Deep-copy list/dict structure. Strings and dict keys are newly
    /// allocated. On mid-clone failure, already-cloned items (including
    /// those string/key allocations) are freed before the error returns.
    pub fn clone(self: Value, allocator: std.mem.Allocator) anyerror!Value {
        switch (self) {
            .integer => |i| return Value{ .integer = i },
            .string => |s| return Value{ .string = try allocator.dupe(u8, s) },
            .list => |l| {
                const new_l = try allocator.alloc(Value, l.len);
                var cloned: usize = 0;
                errdefer {
                    for (new_l[0..cloned]) |item| deinitCloned(item, allocator);
                    allocator.free(new_l);
                }
                for (l) |item| {
                    new_l[cloned] = try item.clone(allocator);
                    cloned += 1;
                }
                return Value{ .list = new_l };
            },
            .dict => |d| {
                const new_d = try allocator.alloc(KV, d.len);
                var cloned: usize = 0;
                errdefer {
                    for (new_d[0..cloned]) |kv| deinitClonedKv(kv, allocator);
                    allocator.free(new_d);
                }
                for (d) |kv| {
                    const key = try allocator.dupe(u8, kv.key);
                    errdefer allocator.free(key);
                    const value = try kv.value.clone(allocator);
                    new_d[cloned] = .{ .key = key, .value = value };
                    cloned += 1;
                }
                return Value{ .dict = new_d };
            },
        }
    }

    pub fn get(self: Value, key: []const u8) ?Value {
        switch (self) {
            .dict => |d| {
                for (d) |kv| {
                    if (std.mem.eql(u8, kv.key, key)) return kv.value;
                }
            },
            else => {},
        }
        return null;
    }

    pub fn getAsString(self: Value, key: []const u8) ?[]const u8 {
        const val = self.get(key) orelse return null;
        return switch (val) {
            .string => |s| s,
            else => null,
        };
    }

    pub fn getAsInteger(self: Value, key: []const u8) ?i64 {
        const val = self.get(key) orelse return null;
        return switch (val) {
            .integer => |i| i,
            else => null,
        };
    }

    pub fn getAsList(self: Value, key: []const u8) ?[]const Value {
        const val = self.get(key) orelse return null;
        return switch (val) {
            .list => |l| l,
            else => null,
        };
    }

    pub fn getAsDict(self: Value, key: []const u8) ?[]const KV {
        const val = self.get(key) orelse return null;
        return switch (val) {
            .dict => |d| d,
            else => null,
        };
    }
};

/// Unwind a Value produced by `Value.clone` (strings/keys are owned).
/// Distinct from `Value.deinit`, which does not free borrowed parse strings.
fn deinitCloned(self: Value, allocator: std.mem.Allocator) void {
    switch (self) {
        .string => |s| allocator.free(s),
        .list => |l| {
            for (l) |item| deinitCloned(item, allocator);
            allocator.free(l);
        },
        .dict => |d| {
            for (d) |kv| deinitClonedKv(kv, allocator);
            allocator.free(d);
        },
        .integer => {},
    }
}

fn deinitClonedKv(kv: Value.KV, allocator: std.mem.Allocator) void {
    allocator.free(kv.key);
    deinitCloned(kv.value, allocator);
}

pub const Parser = struct {
    input: []const u8,
    pos: usize,

    pub fn init(input: []const u8) Parser {
        return .{ .input = input, .pos = 0 };
    }

    fn peek(self: Parser) ?u8 {
        if (self.pos >= self.input.len) return null;
        return self.input[self.pos];
    }

    fn advance(self: *Parser) void {
        self.pos += 1;
    }

    pub fn parse(self: *Parser, allocator: std.mem.Allocator) !Value {
        return self.parseDepth(allocator, 0);
    }

    fn parseDepth(self: *Parser, allocator: std.mem.Allocator, depth: usize) !Value {
        if (depth > MAX_PARSE_DEPTH) return error.BencodeDepthExceeded;
        const next = self.peek() orelse return error.UnexpectedEof;
        switch (next) {
            'i' => {
                self.advance();
                const start = self.pos;
                while (self.peek()) |c| {
                    if (c == 'e') break;
                    self.advance();
                } else return error.UnexpectedEof;
                const end = self.pos;
                self.advance(); // consume 'e'
                const raw = self.input[start..end];
                if (!isCanonicalInteger(raw)) return error.NonCanonicalInteger;
                const val = try std.fmt.parseInt(i64, raw, 10);
                return Value{ .integer = val };
            },
            'l' => {
                self.advance();
                var list: std.ArrayList(Value) = .empty;
                errdefer {
                    for (list.items) |item| item.deinit(allocator);
                    list.deinit(allocator);
                }
                while (self.peek()) |c| {
                    if (c == 'e') break;
                    const item = try self.parseDepth(allocator, depth + 1);
                    list.append(allocator, item) catch |err| {
                        item.deinit(allocator);
                        return err;
                    };
                } else return error.UnexpectedEof;
                self.advance(); // consume 'e'
                return Value{ .list = try list.toOwnedSlice(allocator) };
            },
            'd' => {
                self.advance();
                var dict: std.ArrayList(Value.KV) = .empty;
                errdefer {
                    for (dict.items) |kv| kv.value.deinit(allocator);
                    dict.deinit(allocator);
                }
                while (self.peek()) |c| {
                    if (c == 'e') break;
                    const key_val = try self.parseDepth(allocator, depth + 1);
                    const key = switch (key_val) {
                        .string => |s| s,
                        else => {
                            key_val.deinit(allocator);
                            return error.InvalidDictKey;
                        },
                    };
                    const value = try self.parseDepth(allocator, depth + 1);
                    dict.append(allocator, .{ .key = key, .value = value }) catch |err| {
                        value.deinit(allocator);
                        return err;
                    };
                } else return error.UnexpectedEof;
                self.advance(); // consume 'e'

                const sortFn = struct {
                    fn lessThan(_: void, lhs: Value.KV, rhs: Value.KV) bool {
                        return std.mem.lessThan(u8, lhs.key, rhs.key);
                    }
                }.lessThan;
                std.mem.sort(Value.KV, dict.items, {}, sortFn);

                return Value{ .dict = try dict.toOwnedSlice(allocator) };
            },
            '0'...'9' => {
                const start = self.pos;
                while (self.peek()) |c| {
                    if (c == ':') break;
                    self.advance();
                } else return error.UnexpectedEof;
                const end = self.pos;
                self.advance(); // consume ':'
                const len = try std.fmt.parseInt(usize, self.input[start..end], 10);
                // Checked remaining length — `pos + len` can wrap on attacker-controlled len.
                if (len > self.input.len - self.pos) return error.UnexpectedEof;
                const str = self.input[self.pos .. self.pos + len];
                self.pos += len;
                return Value{ .string = str };
            },
            else => return error.InvalidCharacter,
        }
    }
};

pub fn parse(input: []const u8, allocator: std.mem.Allocator) !Value {
    var parser = Parser.init(input);
    const val = try parser.parse(allocator);
    if (parser.pos < input.len) {
        val.deinit(allocator);
        return error.ExtraData;
    }
    return val;
}

fn isCanonicalInteger(raw: []const u8) bool {
    // BEP-3: no empty integer, no leading zeros, no negative zero.
    if (raw.len == 0) return false;
    if (raw[0] == '-') {
        if (raw.len == 1) return false;
        if (raw[1] == '0') return false;
        return true;
    }
    if (raw[0] == '0') return raw.len == 1;
    return true;
}

fn dictKeysSorted(dict: []const Value.KV) bool {
    if (dict.len < 2) return true;
    var i: usize = 1;
    while (i < dict.len) : (i += 1) {
        if (!std.mem.lessThan(u8, dict[i - 1].key, dict[i].key)) return false;
    }
    return true;
}

pub fn encode(value: Value, allocator: std.mem.Allocator, writer: anytype) !void {
    switch (value) {
        .integer => |val| {
            try writer.writeAll("i");
            try writer.print("{d}", .{val});
            try writer.writeAll("e");
        },
        .string => |str| {
            try writer.print("{d}:", .{str.len});
            try writer.writeAll(str);
        },
        .list => |list| {
            try writer.writeAll("l");
            for (list) |item| {
                try encode(item, allocator, writer);
            }
            try writer.writeAll("e");
        },
        .dict => |dict| {
            try writer.writeAll("d");
            const sorted = if (dictKeysSorted(dict)) dict else blk: {
                const copy = try allocator.alloc(Value.KV, dict.len);
                @memcpy(copy, dict);
                const sortFn = struct {
                    fn lessThan(_: void, lhs: Value.KV, rhs: Value.KV) bool {
                        return std.mem.lessThan(u8, lhs.key, rhs.key);
                    }
                }.lessThan;
                std.mem.sort(Value.KV, copy, {}, sortFn);
                break :blk copy;
            };
            defer if (sorted.ptr != dict.ptr) allocator.free(sorted);

            for (sorted) |kv| {
                // key
                try writer.print("{d}:", .{kv.key.len});
                try writer.writeAll(kv.key);
                // value
                try encode(kv.value, allocator, writer);
            }
            try writer.writeAll("e");
        },
    }
}

pub fn encodeAlloc(value: Value, allocator: std.mem.Allocator) ![]u8 {
    var buf: std.Io.Writer.Allocating = .init(allocator);
    errdefer buf.deinit();
    try encode(value, allocator, &buf.writer);
    return buf.toOwnedSlice();
}

test "bencode: integer" {
    const io = std.testing.io;
    _ = io;
    const a = std.testing.allocator;

    const v1 = try parse("i42e", a);
    defer v1.deinit(a);
    try std.testing.expectEqual(v1.integer, 42);

    const v2 = try parse("i-100e", a);
    defer v2.deinit(a);
    try std.testing.expectEqual(v2.integer, -100);

    const enc1 = try encodeAlloc(v1, a);
    defer a.free(enc1);
    try std.testing.expectEqualStrings(enc1, "i42e");
}

test "bencode: parser rejects non-canonical integers" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.NonCanonicalInteger, parse("i-0e", a));
    try std.testing.expectError(error.NonCanonicalInteger, parse("i03e", a));
    try std.testing.expectError(error.NonCanonicalInteger, parse("ie", a));
    try std.testing.expectError(error.NonCanonicalInteger, parse("i-03e", a));
    const zero = try parse("i0e", a);
    defer zero.deinit(a);
    try std.testing.expectEqual(@as(i64, 0), zero.integer);
    const neg = try parse("i-1e", a);
    defer neg.deinit(a);
    try std.testing.expectEqual(@as(i64, -1), neg.integer);
}

test "bencode: sorted dict encode skips the copy allocation" {
    const a = std.testing.allocator;
    const sorted_kvs = [_]Value.KV{
        .{ .key = "cow", .value = .{ .string = "moo" } },
        .{ .key = "spam", .value = .{ .string = "eggs" } },
    };
    const sorted = Value{ .dict = &sorted_kvs };
    var fail_state = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try encode(sorted, fail_state.allocator(), &w);
    try std.testing.expectEqualStrings("d3:cow3:moo4:spam4:eggse", w.buffered());

    const unsorted_kvs = [_]Value.KV{
        .{ .key = "spam", .value = .{ .string = "eggs" } },
        .{ .key = "cow", .value = .{ .string = "moo" } },
    };
    const unsorted = Value{ .dict = &unsorted_kvs };
    var fail_unsorted = std.testing.FailingAllocator.init(a, .{ .fail_index = 0 });
    var buf2: [64]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&buf2);
    try std.testing.expectError(error.OutOfMemory, encode(unsorted, fail_unsorted.allocator(), &w2));
}

test "bencode: string" {
    const a = std.testing.allocator;

    const v1 = try parse("4:spam", a);
    defer v1.deinit(a);
    try std.testing.expectEqualStrings(v1.string, "spam");

    const enc1 = try encodeAlloc(v1, a);
    defer a.free(enc1);
    try std.testing.expectEqualStrings(enc1, "4:spam");
}

test "bencode: list" {
    const a = std.testing.allocator;

    const v1 = try parse("l4:spami42ee", a);
    defer v1.deinit(a);
    try std.testing.expect(v1 == .list);
    try std.testing.expectEqual(v1.list.len, 2);
    try std.testing.expectEqualStrings(v1.list[0].string, "spam");
    try std.testing.expectEqual(v1.list[1].integer, 42);

    const enc1 = try encodeAlloc(v1, a);
    defer a.free(enc1);
    try std.testing.expectEqualStrings(enc1, "l4:spami42ee");
}

test "bencode: dict" {
    const a = std.testing.allocator;

    const v1 = try parse("d3:cow3:moo4:spam4:eggse", a);
    defer v1.deinit(a);
    try std.testing.expect(v1 == .dict);
    try std.testing.expectEqual(v1.dict.len, 2);
    try std.testing.expectEqualStrings(v1.getAsString("cow").?, "moo");
    try std.testing.expectEqualStrings(v1.getAsString("spam").?, "eggs");

    // Test unsorted dict encoding forces sorted output
    const raw_kvs = [_]Value.KV{
        .{ .key = "spam", .value = .{ .string = "eggs" } },
        .{ .key = "cow", .value = .{ .string = "moo" } },
    };
    const v2 = Value{ .dict = &raw_kvs };
    const enc2 = try encodeAlloc(v2, a);
    defer a.free(enc2);
    try std.testing.expectEqualStrings(enc2, "d3:cow3:moo4:spam4:eggse");
}

test "bencode: malformed non-string dict key is rejected without leaking" {
    const a = std.testing.allocator;
    try std.testing.expectError(error.InvalidDictKey, parse("dli1ee1:ve", a));
}

test "bencode: string length that would wrap pos+len is rejected" {
    const a = std.testing.allocator;
    // Length parses as usize but exceeds remaining bytes (no pos+len wrap).
    try std.testing.expectError(error.UnexpectedEof, parse("1000:x", a));
    // Oversize digit string rejected by parseInt before the length check.
    try std.testing.expectError(error.Overflow, parse("99999999999999999999:x", a));
}

test "bencode: parser rejects excessive nesting depth" {
    const a = std.testing.allocator;
    var input: [((MAX_PARSE_DEPTH + 2) * 2)]u8 = undefined;
    var i: usize = 0;
    while (i < MAX_PARSE_DEPTH + 2) : (i += 1) input[i] = 'l';
    while (i < input.len) : (i += 1) input[i] = 'e';

    try std.testing.expectError(error.BencodeDepthExceeded, parse(&input, a));
}

test "bencode: clone mid-failure errdefer does not leak" {
    const a = std.testing.allocator;

    // [[1],[2]] — clone allocates the outer array plus each inner array.
    // Failing the second inner alloc (after the first inner list is cloned)
    // is the mutation-RED case: pre-fix errdefer freed only the outer
    // array and leaked the first inner list.
    const list_src = try parse("lli1eeli2eee", a);
    defer list_src.deinit(a);

    var list_counter = std.testing.FailingAllocator.init(a, .{});
    {
        const cloned = try list_src.clone(list_counter.allocator());
        cloned.deinit(a);
    }
    try std.testing.expect(list_counter.allocations >= 3);

    var fail_at: usize = 0;
    while (fail_at < list_counter.allocations) : (fail_at += 1) {
        var fail_state = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_at });
        try std.testing.expectError(error.OutOfMemory, list_src.clone(fail_state.allocator()));
        try std.testing.expect(fail_state.has_induced_failure);
    }

    // {a:[1], b:[2]} — also locks in dict-key unwind (key dupe then
    // value clone; a later failure must free the already-duped key).
    const dict_src = try parse("d1:ali1ee1:bli2eee", a);
    defer dict_src.deinit(a);

    var dict_counter = std.testing.FailingAllocator.init(a, .{});
    {
        const cloned = try dict_src.clone(dict_counter.allocator());
        deinitCloned(cloned, a);
    }
    try std.testing.expect(dict_counter.allocations >= 3);

    fail_at = 0;
    while (fail_at < dict_counter.allocations) : (fail_at += 1) {
        var fail_state = std.testing.FailingAllocator.init(a, .{ .fail_index = fail_at });
        try std.testing.expectError(error.OutOfMemory, dict_src.clone(fail_state.allocator()));
        try std.testing.expect(fail_state.has_induced_failure);
    }
}
