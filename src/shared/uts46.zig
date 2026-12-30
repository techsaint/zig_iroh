//! UTS #46 + WHATWG URL domain-to-ASCII, matching rust `idna` 1.1.0
//! with `idna_adapter` 1.2.2 / ICU4X 2.2.0 (iroh@255a939b1a floor).
//!
//! Processing (FailFast, AsciiDenyList::URL, Hyphens::Allow, DnsLength::Ignore,
//! non-transitional):
//!   1. IdnaMappingTable map (ignored dropped, mapped replaced, deviation kept,
//!      disallowed rejected)
//!   2. NFC
//!   3. URL forbidden-domain-code-point deny list
//!   4. ACE decode + normalize_validate (must be identity)
//!   5. leading-mark + ContextJ + bidi
//!   6. Punycode encode of non-ASCII labels
//!
//! Tables: `uts46_tables.zig`, generated from Unicode 17.0.0
//! (ICU4X 2.2.0 compiled data = ICU release-78.1rc = Unicode 17).

const std = @import("std");
const tables = @import("uts46_tables.zig");

pub const Error = error{ InvalidRelayUrl, OutOfMemory };

const punycode_decode_max = 2000;
const punycode_encode_max = 1000;

const s_base: u32 = 0xAC00;
const l_base: u32 = 0x1100;
const v_base: u32 = 0x1161;
const t_base: u32 = 0x11A7;
const l_count: u32 = 19;
const v_count: u32 = 21;
const t_count: u32 = 28;
const n_count: u32 = v_count * t_count;
const s_count: u32 = l_count * n_count;

pub fn domainToAscii(allocator: std.mem.Allocator, decoded: []const u8) Error![]u8 {
    if (decoded.len == 0) return error.InvalidRelayUrl;

    var cps: std.ArrayList(u32) = .empty;
    defer cps.deinit(allocator);
    var i: usize = 0;
    while (i < decoded.len) {
        const seq_len = std.unicode.utf8ByteSequenceLength(decoded[i]) catch return error.InvalidRelayUrl;
        if (i + seq_len > decoded.len) return error.InvalidRelayUrl;
        const cp = std.unicode.utf8Decode(decoded[i..][0..seq_len]) catch return error.InvalidRelayUrl;
        i += seq_len;
        try cps.append(allocator, cp);
    }

    var mapped: std.ArrayList(u32) = .empty;
    defer mapped.deinit(allocator);
    try mapNormalize(allocator, cps.items, &mapped);
    if (mapped.items.len == 0) return error.InvalidRelayUrl;

    try nfcInPlace(allocator, &mapped);

    for (mapped.items) |cp| {
        if (isUrlDeniedAscii(cp)) return error.InvalidRelayUrl;
    }

    var labels: std.ArrayList(Label) = .empty;
    defer {
        for (labels.items) |*lab| lab.deinit(allocator);
        labels.deinit(allocator);
    }

    var start: usize = 0;
    var idx: usize = 0;
    while (idx <= mapped.items.len) : (idx += 1) {
        if (idx < mapped.items.len and mapped.items[idx] != '.') continue;
        try labels.append(allocator, try processLabel(allocator, mapped.items[start..idx]));
        start = idx + 1;
    }

    if (isBidiDomain(labels.items)) {
        for (labels.items) |lab| {
            if (!bidiLabelOk(lab.unicode)) return error.InvalidRelayUrl;
        }
    }

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (labels.items, 0..) |lab, li| {
        if (li != 0) try out.append(allocator, '.');
        try out.appendSlice(allocator, lab.ascii);
    }
    if (out.items.len == 0) return error.InvalidRelayUrl;
    return out.toOwnedSlice(allocator);
}

const Label = struct {
    unicode: []u32,
    ascii: []u8,

    fn deinit(self: *Label, allocator: std.mem.Allocator) void {
        allocator.free(self.unicode);
        allocator.free(self.ascii);
    }
};

fn processLabel(allocator: std.mem.Allocator, label: []const u32) Error!Label {
    if (label.len == 0) {
        return .{
            .unicode = try allocator.alloc(u32, 0),
            .ascii = try allocator.alloc(u8, 0),
        };
    }

    const all_ascii = labelIsAscii(label);
    // UTS46 P4 / rust idna 1.1.0 uts46.rs: after map+NFC, a label starting
    // `xn--` must be a well-formed ASCII ACE or FailFast-REJECT. A non-ASCII
    // payload (`xn--a-Ä`) must not fall through to punycode-encode (that
    // yields `xn--xn--a--gua`, which Zig used to ACCEPT and live REJECTS).
    if (isAcePrefix(label)) {
        if (!all_ascii) return error.InvalidRelayUrl;
        return processAceLabel(allocator, label);
    }
    try checkLabel(label, true, !all_ascii);
    if (!all_ascii and label.len > punycode_encode_max) return error.InvalidRelayUrl;

    const uni = try allocator.dupe(u32, label);
    errdefer allocator.free(uni);
    const ascii = if (all_ascii)
        try asciiFromCps(allocator, label)
    else
        try punycodeEncodeCps(allocator, label);
    return .{ .unicode = uni, .ascii = ascii };
}

fn processAceLabel(allocator: std.mem.Allocator, label: []const u32) Error!Label {
    if (label.len < 4) return error.InvalidRelayUrl;
    if (label[label.len - 1] == '-') return error.InvalidRelayUrl;
    const ace_cps = label[4..];
    if (ace_cps.len == 0 or ace_cps.len > punycode_decode_max) return error.InvalidRelayUrl;

    const ace = try asciiFromCps(allocator, ace_cps);
    defer allocator.free(ace);
    const decoded = punycodeDecode(allocator, ace) catch return error.InvalidRelayUrl;
    defer allocator.free(decoded);
    if (decoded.len == 0) return error.InvalidRelayUrl;

    var validated: std.ArrayList(u32) = .empty;
    defer validated.deinit(allocator);
    try normalizeValidate(allocator, decoded, &validated);
    if (validated.items.len != decoded.len) return error.InvalidRelayUrl;
    for (validated.items, decoded) |a, b| {
        if (a != b) return error.InvalidRelayUrl;
    }
    for (decoded) |cp| {
        if (cp == '.' or isUrlDeniedAscii(cp)) return error.InvalidRelayUrl;
    }
    try checkLabel(decoded, true, true);
    if (decoded.len > punycode_encode_max) return error.InvalidRelayUrl;

    return .{
        .unicode = try allocator.dupe(u32, decoded),
        .ascii = try asciiFromCps(allocator, label),
    };
}

fn checkLabel(label: []const u32, check_mark: bool, check_joiners: bool) Error!void {
    if (check_mark and label.len > 0 and isMark(label[0])) return error.InvalidRelayUrl;
    if (!check_joiners) return;
    for (label, 0..) |c, i| {
        if (c != 0x200C and c != 0x200D) continue;
        if (i == 0) return error.InvalidRelayUrl;
        if (combiningClass(label[i - 1]) == 9) continue; // virama
        if (c == 0x200D) return error.InvalidRelayUrl; // ZWJ only has the virama rule
        if (!hasJoining(label[0..i], true) or !hasJoining(label[i + 1 ..], false))
            return error.InvalidRelayUrl;
    }
}

fn hasJoining(seq: []const u32, looking_left: bool) bool {
    if (looking_left) {
        var k = seq.len;
        while (k > 0) {
            k -= 1;
            const jt = joiningType(seq[k]);
            if (jt == .l or jt == .d) return true;
            if (jt == .t) continue;
            return false;
        }
        return false;
    }
    for (seq) |cp| {
        const jt = joiningType(cp);
        if (jt == .r or jt == .d) return true;
        if (jt == .t) continue;
        return false;
    }
    return false;
}

fn isBidiDomain(labels: []const Label) bool {
    for (labels) |lab| {
        for (lab.unicode) |cp| {
            const bc = bidiClass(cp);
            if (bc == .r or bc == .al or bc == .an) return true;
        }
    }
    return false;
}

fn bidiLabelOk(label: []const u32) bool {
    if (label.len == 0) return true;
    const first = bidiClass(label[0]);
    const is_ltr = first == .l;
    if (!(first == .l or first == .r or first == .al)) return false;

    var end: usize = label.len;
    while (end > 1) {
        const bc = bidiClass(label[end - 1]);
        if (bc == .nsm) {
            end -= 1;
            continue;
        }
        if (is_ltr) {
            if (!(bc == .l or bc == .en)) return false;
        } else {
            if (!(bc == .r or bc == .al or bc == .en or bc == .an)) return false;
        }
        var numeral: enum { undecided, european, arabic } = .undecided;
        var i: usize = 1;
        while (i < end - 1) : (i += 1) {
            const m = bidiClass(label[i]);
            if (is_ltr) {
                if (!middleLtr(m)) return false;
            } else {
                if (!middleRtl(m)) return false;
                if (m == .en) {
                    if (numeral == .arabic) return false;
                    numeral = .european;
                } else if (m == .an) {
                    if (numeral == .european) return false;
                    numeral = .arabic;
                }
            }
        }
        if (!is_ltr) {
            if (numeral == .european and (bc == .an)) return false;
            if (numeral == .arabic and (bc == .en)) return false;
        }
        return true;
    }
    return true;
}

fn middleLtr(bc: tables.Bidi) bool {
    return switch (bc) {
        .l, .en, .es, .cs, .et, .on, .bn, .nsm => true,
        else => false,
    };
}

fn middleRtl(bc: tables.Bidi) bool {
    return switch (bc) {
        .r, .al, .an, .en, .es, .cs, .et, .on, .bn, .nsm => true,
        else => false,
    };
}

fn mapNormalize(allocator: std.mem.Allocator, cps: []const u32, out: *std.ArrayList(u32)) Error!void {
    for (cps) |cp| {
        const rec = mapLookup(cp);
        switch (rec.kind) {
            .ignored => {},
            .mapped => {
                const slice = tables.map_blob[rec.off .. rec.off + rec.len];
                try out.appendSlice(allocator, slice);
            },
            .deviation, .valid => try out.append(allocator, cp),
            .disallowed => return error.InvalidRelayUrl,
        }
    }
}

fn normalizeValidate(allocator: std.mem.Allocator, cps: []const u32, out: *std.ArrayList(u32)) Error!void {
    for (cps) |cp| {
        const rec = mapLookup(cp);
        switch (rec.kind) {
            .ignored, .disallowed => return error.InvalidRelayUrl,
            .mapped => {
                const slice = tables.map_blob[rec.off .. rec.off + rec.len];
                try out.appendSlice(allocator, slice);
            },
            .deviation, .valid => try out.append(allocator, cp),
        }
    }
    try nfcInPlace(allocator, out);
}

const MapRec = struct {
    kind: tables.MapKind,
    off: usize,
    len: usize,
};

fn mapLookup(cp: u32) MapRec {
    const idx = findRange(&tables.map_start, &tables.map_end, cp) orelse {
        return .{ .kind = .disallowed, .off = 0, .len = 0 };
    };
    return .{
        .kind = @enumFromInt(tables.map_kind[idx]),
        .off = tables.map_off[idx],
        .len = tables.map_len[idx],
    };
}

fn nfcInPlace(allocator: std.mem.Allocator, cps: *std.ArrayList(u32)) Error!void {
    var decomp: std.ArrayList(u32) = .empty;
    defer decomp.deinit(allocator);
    for (cps.items) |cp| {
        try decompose(allocator, cp, &decomp);
    }
    sortCombining(decomp.items);
    const n = composeInPlace(decomp.items);
    decomp.shrinkRetainingCapacity(n);
    cps.clearRetainingCapacity();
    try cps.appendSlice(allocator, decomp.items);
}

fn decompose(allocator: std.mem.Allocator, cp: u32, out: *std.ArrayList(u32)) Error!void {
    if (cp >= s_base and cp < s_base + s_count) {
        const s_index = cp - s_base;
        const l = l_base + s_index / n_count;
        const v = v_base + (s_index % n_count) / t_count;
        const t = t_base + s_index % t_count;
        try out.append(allocator, l);
        try out.append(allocator, v);
        if (t != t_base) try out.append(allocator, t);
        return;
    }
    if (findExact(&tables.decomp_cp, cp)) |idx| {
        const off = tables.decomp_off[idx];
        const len = tables.decomp_len[idx];
        const seq = tables.decomp_blob[off .. off + len];
        for (seq) |d| try decompose(allocator, d, out);
        return;
    }
    try out.append(allocator, cp);
}

fn sortCombining(s: []u32) void {
    var i: usize = 0;
    while (i < s.len) {
        if (combiningClass(s[i]) == 0) {
            i += 1;
            continue;
        }
        var j = i + 1;
        while (j < s.len and combiningClass(s[j]) != 0) j += 1;
        var a = i + 1;
        while (a < j) : (a += 1) {
            const ch = s[a];
            const cc = combiningClass(ch);
            var b = a;
            while (b > i and combiningClass(s[b - 1]) > cc) {
                s[b] = s[b - 1];
                b -= 1;
            }
            s[b] = ch;
        }
        i = j;
    }
}

fn composeInPlace(buf: []u32) usize {
    if (buf.len == 0) return 0;
    var starter_idx: usize = 0;
    var starter = buf[0];
    var last_ccc: u8 = combiningClass(starter);
    var w: usize = 1;
    var i: usize = 1;
    while (i < buf.len) : (i += 1) {
        const ch = buf[i];
        const cc = combiningClass(ch);
        if (last_ccc == 0 or last_ccc < cc) {
            if (composePair(starter, ch)) |comp| {
                starter = comp;
                buf[starter_idx] = comp;
                continue;
            }
        }
        if (cc == 0) {
            starter_idx = w;
            starter = ch;
            last_ccc = 0;
        } else {
            last_ccc = cc;
        }
        buf[w] = ch;
        w += 1;
    }
    return w;
}

fn composePair(a: u32, b: u32) ?u32 {
    if (hangulCompose(a, b)) |c| return c;
    var lo: usize = 0;
    var hi: usize = tables.compose_a.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        const ma = tables.compose_a[mid];
        const mb = tables.compose_b[mid];
        if (ma < a or (ma == a and mb < b)) {
            lo = mid + 1;
        } else if (ma > a or (ma == a and mb > b)) {
            hi = mid;
        } else {
            return tables.compose_c[mid];
        }
    }
    return null;
}

fn hangulCompose(a: u32, b: u32) ?u32 {
    if (a >= l_base and a < l_base + l_count and b >= v_base and b < v_base + v_count) {
        return s_base + (a - l_base) * n_count + (b - v_base) * t_count;
    }
    if (a >= s_base and a < s_base + s_count) {
        const s_index = a - s_base;
        if (s_index % t_count == 0 and b > t_base and b < t_base + t_count) {
            return a + (b - t_base);
        }
    }
    return null;
}

fn combiningClass(cp: u32) u8 {
    const idx = findRange(&tables.ccc_start, &tables.ccc_end, cp) orelse return 0;
    return tables.ccc_value[idx];
}

fn bidiClass(cp: u32) tables.Bidi {
    const idx = findRange(&tables.bidi_start, &tables.bidi_end, cp) orelse return .l;
    return @enumFromInt(tables.bidi_value[idx]);
}

fn joiningType(cp: u32) tables.Join {
    const idx = findRange(&tables.join_start, &tables.join_end, cp) orelse return .u;
    return @enumFromInt(tables.join_value[idx]);
}

fn isMark(cp: u32) bool {
    return findRange(&tables.mark_start, &tables.mark_end, cp) != null;
}

fn isUrlDeniedAscii(cp: u32) bool {
    if (cp > 0x7F) return false;
    const b: u8 = @intCast(cp);
    if (b <= 0x20 or b == 0x7F) return true;
    return switch (b) {
        '%', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|' => true,
        else => false,
    };
}

fn labelIsAscii(label: []const u32) bool {
    for (label) |cp| {
        if (cp > 0x7F) return false;
    }
    return true;
}

fn isAcePrefix(label: []const u32) bool {
    return label.len >= 4 and
        (label[0] == 'x' or label[0] == 'X') and
        (label[1] == 'n' or label[1] == 'N') and
        label[2] == '-' and
        label[3] == '-';
}

fn asciiFromCps(allocator: std.mem.Allocator, cps: []const u32) Error![]u8 {
    const out = try allocator.alloc(u8, cps.len);
    for (cps, out) |cp, *d| {
        if (cp > 0x7F) {
            allocator.free(out);
            return error.InvalidRelayUrl;
        }
        const b: u8 = @intCast(cp);
        d.* = if (b >= 'A' and b <= 'Z') b + 32 else b;
    }
    return out;
}

fn findRange(starts: []const u32, ends: []const u32, cp: u32) ?usize {
    var lo: usize = 0;
    var hi: usize = starts.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (cp < starts[mid]) {
            hi = mid;
        } else if (cp > ends[mid]) {
            lo = mid + 1;
        } else {
            return mid;
        }
    }
    return null;
}

fn findExact(arr: []const u32, cp: u32) ?usize {
    var lo: usize = 0;
    var hi: usize = arr.len;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (arr[mid] < cp) {
            lo = mid + 1;
        } else if (arr[mid] > cp) {
            hi = mid;
        } else {
            return mid;
        }
    }
    return null;
}

const PunyInsert = struct { i: u32, cp: u32 };

/// RFC 3492 decode. Pass 1 records each decoded code point as produced
/// (O(n) appends; no array shifting). Pass 2 places them via a Fenwick
/// tree of empty slots in reverse-insert order — O(n log² n), not the
/// previous O(n²) `ArrayList.insert` at the running index.
fn punycodeDecode(allocator: std.mem.Allocator, ace: []const u8) Error![]u32 {
    if (ace.len == 0) return error.InvalidRelayUrl;

    var basics: std.ArrayList(u32) = .empty;
    defer basics.deinit(allocator);
    var inserts: std.ArrayList(PunyInsert) = .empty;
    defer inserts.deinit(allocator);

    var in_i: usize = 0;
    var outlen: u32 = 0;
    if (std.mem.lastIndexOfScalar(u8, ace, '-')) |delim| {
        try basics.ensureTotalCapacity(allocator, delim);
        for (ace[0..delim]) |c| {
            if (c >= 0x80) return error.InvalidRelayUrl;
            if (outlen >= punycode_decode_max) return error.InvalidRelayUrl;
            try basics.append(allocator, c);
            outlen += 1;
        }
        in_i = delim + 1;
    }

    var n: u32 = 128;
    var bias: u32 = 72;
    var i: u32 = 0;
    while (in_i < ace.len) {
        const old_i = i;
        var w: u32 = 1;
        var k: u32 = 36;
        while (true) {
            if (in_i >= ace.len) return error.InvalidRelayUrl;
            const digit = punyDigit(ace[in_i]) orelse return error.InvalidRelayUrl;
            in_i += 1;
            const next_i = @as(u64, i) + @as(u64, digit) * @as(u64, w);
            if (next_i > std.math.maxInt(u32)) return error.InvalidRelayUrl;
            i = @intCast(next_i);
            const t: u32 = if (k <= bias) 1 else if (k >= bias + 26) 26 else k - bias;
            if (digit < t) break;
            const w64 = @as(u64, w) * (36 - t);
            if (w64 > std.math.maxInt(u32)) return error.InvalidRelayUrl;
            w = @intCast(w64);
            k += 36;
        }
        const new_len: u32 = outlen + 1;
        bias = punyAdapt(i - old_i, new_len, old_i == 0);
        const n64 = @as(u64, n) + i / new_len;
        if (n64 > 0x10FFFF) return error.InvalidRelayUrl;
        n = @intCast(n64);
        i = i % new_len;
        if (outlen >= punycode_decode_max) return error.InvalidRelayUrl;
        try inserts.append(allocator, .{ .i = i, .cp = n });
        outlen = new_len;
        i += 1;
    }

    if (outlen == 0) return error.InvalidRelayUrl;
    const total: usize = outlen;
    if (basics.items.len + inserts.items.len != total) return error.InvalidRelayUrl;

    const out = try allocator.alloc(u32, total);
    errdefer allocator.free(out);
    const filled = try allocator.alloc(u8, total);
    defer allocator.free(filled);
    @memset(filled, 0);

    const bit = try allocator.alloc(i32, total + 1);
    defer allocator.free(bit);
    @memset(bit, 0);
    var slot: usize = 1;
    while (slot <= total) : (slot += 1) fenwickAdd(bit, slot, 1);

    var ins_i = inserts.items.len;
    while (ins_i > 0) {
        ins_i -= 1;
        const ins = inserts.items[ins_i];
        const kth: i32 = @intCast(ins.i + 1);
        const pos = fenwickFindKth(bit, kth) orelse return error.InvalidRelayUrl;
        out[pos] = ins.cp;
        filled[pos] = 1;
        fenwickAdd(bit, pos + 1, -1);
    }
    var b: usize = 0;
    for (filled, 0..) |flag, p| {
        if (flag == 0) {
            if (b >= basics.items.len) return error.InvalidRelayUrl;
            out[p] = basics.items[b];
            b += 1;
        }
    }
    if (b != basics.items.len) return error.InvalidRelayUrl;
    return out;
}

fn fenwickAdd(bit: []i32, i: usize, delta: i32) void {
    var x = i;
    while (x < bit.len) {
        bit[x] += delta;
        x += x & (~x +% 1);
    }
}

fn fenwickPrefix(bit: []const i32, i: usize) i32 {
    var s: i32 = 0;
    var x = i;
    while (x > 0) {
        s += bit[x];
        x -= x & (~x +% 1);
    }
    return s;
}

fn fenwickFindKth(bit: []const i32, k: i32) ?usize {
    if (k <= 0) return null;
    var lo: usize = 1;
    var hi: usize = bit.len - 1;
    if (hi == 0 or fenwickPrefix(bit, hi) < k) return null;
    while (lo < hi) {
        const mid = lo + (hi - lo) / 2;
        if (fenwickPrefix(bit, mid) >= k) {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    return lo - 1;
}

fn punycodeEncodeCps(allocator: std.mem.Allocator, cps: []const u32) Error![]u8 {
    if (cps.len == 0 or cps.len > punycode_encode_max) return error.InvalidRelayUrl;
    var encoded: std.ArrayList(u8) = .empty;
    errdefer encoded.deinit(allocator);
    try encoded.appendSlice(allocator, "xn--");
    var basic: usize = 0;
    for (cps) |cp| {
        if (cp < 0x80) {
            try encoded.append(allocator, @intCast(cp));
            basic += 1;
        }
    }
    const h0 = basic;
    if (basic > 0) try encoded.append(allocator, '-');

    var n: u32 = 128;
    var delta: u32 = 0;
    var bias: u32 = 72;
    var h: usize = basic;
    while (h < cps.len) {
        var m: u32 = std.math.maxInt(u32);
        for (cps) |cp| {
            if (cp >= n and cp < m) m = cp;
        }
        const step = @as(u64, m - n) * @as(u64, h + 1);
        if (step > std.math.maxInt(u32) - delta) return error.InvalidRelayUrl;
        delta += @intCast(step);
        n = m;
        for (cps) |cp| {
            if (cp < n) {
                delta +%= 1;
            } else if (cp == n) {
                var q = delta;
                var k: u32 = 36;
                while (true) {
                    const t: u32 = if (k <= bias) 1 else if (k >= bias + 26) 26 else k - bias;
                    if (q < t) break;
                    try encoded.append(allocator, punyDigitChar(t + (q - t) % (36 - t)));
                    q = (q - t) / (36 - t);
                    k += 36;
                }
                try encoded.append(allocator, punyDigitChar(q));
                bias = punyAdapt(delta, @intCast(h + 1), h == h0);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    return encoded.toOwnedSlice(allocator);
}

fn punyDigitChar(d: u32) u8 {
    return if (d < 26) @intCast('a' + d) else @intCast('0' + (d - 26));
}

fn punyDigit(c: u8) ?u32 {
    return switch (c) {
        'a'...'z' => c - 'a',
        'A'...'Z' => c - 'A',
        '0'...'9' => c - '0' + 26,
        else => null,
    };
}

fn punyAdapt(delta: u32, numpoints: u32, first: bool) u32 {
    var d = if (first) delta / 700 else delta / 2;
    d += d / numpoints;
    var k: u32 = 0;
    while (d > ((36 - 1) * 26) / 2) {
        d /= (36 - 1);
        k += 36;
    }
    return k + (((36 - 1 + 1) * d) / (d + 38));
}

test "uts46 map: fullwidth latin and mapped-dot" {
    const allocator = std.testing.allocator;
    // ｅｘａｍｐｌｅ.com
    const fullwidth = "\u{ff45}\u{ff58}\u{ff41}\u{ff4d}\u{ff50}\u{ff4c}\u{ff45}.com";
    const got = try domainToAscii(allocator, fullwidth);
    defer allocator.free(got);
    try std.testing.expectEqualStrings("example.com", got);

    const dot = "foo\u{3002}com";
    const got2 = try domainToAscii(allocator, dot);
    defer allocator.free(got2);
    try std.testing.expectEqualStrings("foo.com", got2);
}

test "uts46 map: ignorables stripped, disallowed rejected" {
    const allocator = std.testing.allocator;
    const soft = "exam\u{00ad}ple.com";
    const got = try domainToAscii(allocator, soft);
    defer allocator.free(got);
    try std.testing.expectEqualStrings("example.com", got);

    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "xn--kba"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "foo\u{2024}com"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "foo\u{fe52}com"));
}

test "uts46 nfc: combining diaeresis composes" {
    const allocator = std.testing.allocator;
    // u + combining diaeresis + nchen
    const decomposed = "mu\u{0308}nchen.example";
    const got = try domainToAscii(allocator, decomposed);
    defer allocator.free(got);
    try std.testing.expectEqualStrings("xn--mnchen-3ya.example", got);
}

test "uts46 mapped letters and ligatures" {
    const allocator = std.testing.allocator;
    const kelvin = "\u{212a}elvin.com";
    const got = try domainToAscii(allocator, kelvin);
    defer allocator.free(got);
    try std.testing.expectEqualStrings("kelvin.com", got);

    const lig = "\u{fb01}.com";
    const got2 = try domainToAscii(allocator, lig);
    defer allocator.free(got2);
    try std.testing.expectEqualStrings("fi.com", got2);
}

test "uts46 P4: xn-- plus non-ASCII or invalid ACE is rejected" {
    const allocator = std.testing.allocator;
    // IdnaTestV2 [P4] ~304-311: post-map ACE prefix with non-ASCII payload.
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "xn--a-\u{00c4}.pt"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "xn--a-\u{00e4}.pt"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "XN--A-\u{00c4}.PT"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "xn--a-A\u{0308}.pt"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "xn--0.pt"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "xn--"));
    try std.testing.expectError(error.InvalidRelayUrl, domainToAscii(allocator, "xn--a-"));
}

test "uts46 U17 Ext J is valid" {
    const allocator = std.testing.allocator;
    // U+323B0 is U16-disallowed reserved, U17 CJK Ext J valid.
    const got = try domainToAscii(allocator, "\u{323b0}.example");
    defer allocator.free(got);
    try std.testing.expect(std.mem.startsWith(u8, got, "xn--"));
    try std.testing.expect(std.mem.endsWith(u8, got, ".example"));

    const last = try domainToAscii(allocator, "\u{33479}.example");
    defer allocator.free(last);
    try std.testing.expect(std.mem.startsWith(u8, last, "xn--"));
}

test "fenwickFindKth walks empty slots in order" {
    var bit = [_]i32{0} ** 6; // 1-based, 5 slots
    var s: usize = 1;
    while (s <= 5) : (s += 1) fenwickAdd(&bit, s, 1);
    try std.testing.expectEqual(@as(?usize, 0), fenwickFindKth(&bit, 1));
    try std.testing.expectEqual(@as(?usize, 2), fenwickFindKth(&bit, 3));
    fenwickAdd(&bit, 2, -1); // fill slot 1 (0-based)
    try std.testing.expectEqual(@as(?usize, 0), fenwickFindKth(&bit, 1));
    try std.testing.expectEqual(@as(?usize, 2), fenwickFindKth(&bit, 2));
    try std.testing.expectEqual(@as(?usize, 4), fenwickFindKth(&bit, 4));
}

test "punycodeDecode reconstructs münchen without ArrayList.insert" {
    const allocator = std.testing.allocator;
    const decoded = try punycodeDecode(allocator, "mnchen-3ya");
    defer allocator.free(decoded);
    const want = [_]u32{ 'm', 0x00FC, 'n', 'c', 'h', 'e', 'n' };
    try std.testing.expectEqualSlices(u32, &want, decoded);
}

test "punycodeDecode of a 200-cp ACE is linear (encode/decode identity)" {
    const allocator = std.testing.allocator;
    const cps = [_]u32{0x00E4} ** 200;
    const ace = try punycodeEncodeCps(allocator, &cps);
    defer allocator.free(ace);
    try std.testing.expect(std.mem.startsWith(u8, ace, "xn--"));
    const decoded = try punycodeDecode(allocator, ace["xn--".len..]);
    defer allocator.free(decoded);
    try std.testing.expectEqualSlices(u32, &cps, decoded);
}
