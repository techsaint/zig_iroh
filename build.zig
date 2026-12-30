const std = @import("std");
const manifest = @import("build.zig.zon");
const products = @import("src/products.zig");

// SHA-256 of the generated C tree, encoded as sorted
// `<mode> <relative path> <file SHA-256>` lines. Default input is the pruned
// in-tree `deps/` export (F1 convention) AFTER the iroh-port fork deltas are
// present in those files. VCS metadata is stripped before hashing.
// `-Ddeps_path=<deps>` (a full external deps tree) will NOT match these
// hashes — see the project docs.
// Recompute after a fork-tip bump that changes compiled C.
const materialized_c_deps_tree_hash = .{
    .picotls = "e502fa69edb4351ec34c2f60e58a5b992e99b3f125042b682073b5e35efe45da",
    .picoquic_picotls = "65eb8fae19c63a7622689b400c736517237c55639c7ba1a6e690801ae4621bb5",
};

// Pinned `ianic/tls.zig` dependency materialization (patches/tls-x509-validation.patch;
// see patches/tls-x509-validation.PROVENANCE.md for the recorded provenance).
// The upstream URL + content hash stay the .zon pin (`tls-0.1.0-ER2e0pGrBQDyyQ14DfnO03olbgccQGv_lwpUcUmizHcG`);
// any source/patch/output drift fails configuration/build. Never silently upgrade.
const tls_pre_patch_tree_hash = "9fb71a5a07c4de49945f930ae5ddfe5af37c606402aee2bfbcb46217258e7736";
const tls_patch_sha256 = "efca7038c46b2e5eb215919e8998418195f5e41c2f2296a608e4268d24b9fb57";
const tls_post_patch_tree_hash = "74f39874247cab279640156339f53912ff3828cd785cefe752e44cf05e5fd487";

/// True when a DEV-ONLY source is present in this tree.
///
/// The public source mirror (dist/) ships src/ + deps/ + licenses and deliberately EXCLUDES
/// the dev harnesses (bench/, fuzz/, tools/, testutil/). Zig resolves `b.path(...)` at
/// configure/build time, so any target unconditionally declared against a missing source
/// breaks the whole build for consumers. Gate such targets on this instead of maintaining a
/// second build.zig — one file, correct in both trees.
///
/// NOTE (Zig 0.16): `Dir` moved under `std.Io` and `access` takes an `io` param; there is no
/// `std.fs.cwd()` in a build script.
fn devSourcePresent(b: *std.Build, rel: []const u8) bool {
    b.build_root.handle.access(b.graph.io, rel, .{}) catch return false;
    return true;
}

/// One filtered unit-test gate = one call: compiles
/// root_mod once per distinct filter set (0.16 filters are compile-time —
/// there is no runtime --filter), wires the run artifact and the named step.
///
/// K2 FR2: a filter set that matches zero tests in `root_mod` is a green
/// no-op (Zig 0.16 runs an empty test binary and exits 0 — `test_runner.zig`
/// prints "All 0 tests passed."), so the configure-time scan below refuses it
/// with a named `b.addFail` wired into the step. The runtime zero-test guard
/// in `scripts/run_regression_matrix.py` remains the second line.
fn addFilteredTestStep(
    b: *std.Build,
    root_mod: *std.Build.Module,
    name: []const u8,
    description: []const u8,
    filters: []const []const u8,
) *std.Build.Step {
    const step = b.step(name, description);
    addFilteredTestDependency(b, step, root_mod, name, filters);
    return step;
}

/// Wire an EXISTING named step to a filtered test run, or to a configure-time
/// failure when any filter matches zero named tests in `root_mod`.
fn addFilteredTestDependency(
    b: *std.Build,
    step: *std.Build.Step,
    root_mod: *std.Build.Module,
    step_name: []const u8,
    filters: []const []const u8,
) void {
    if (filterMatchFailure(b, root_mod, step_name, filters)) |message| {
        const fail = b.addFail(message);
        step.dependOn(&fail.step);
        return;
    }
    const tests = b.addTest(.{ .root_module = root_mod, .filters = filters });
    const run = b.addRunArtifact(tests);
    step.dependOn(&run.step);
}

/// Wire `step` to an already-built run/install step, or to a configure-time
/// filter-mismatch failure when any filter matches zero named tests.
fn wireFilteredRun(
    b: *std.Build,
    step: *std.Build.Step,
    root_mod: *std.Build.Module,
    step_name: []const u8,
    filters: []const []const u8,
    run_step: *std.Build.Step,
) void {
    if (filterMatchFailure(b, root_mod, step_name, filters)) |message| {
        const fail = b.addFail(message);
        step.dependOn(&fail.step);
        return;
    }
    step.dependOn(run_step);
}

fn moduleRootSourcePath(b: *std.Build, mod: *std.Build.Module) ?[]const u8 {
    const lp = mod.root_source_file orelse return null;
    return switch (lp) {
        .src_path => |sp| sp.sub_path,
        .cwd_relative => |p| p,
        else => lp.getPath2(b, null),
    };
}

fn isZigIdentChar(c: u8) bool {
    return (c >= 'a' and c <= 'z') or (c >= 'A' and c <= 'Z') or
        (c >= '0' and c <= '9') or c == '_';
}

fn isZigWhitespace(c: u8) bool {
    return c == ' ' or c == '\t' or c == '\n' or c == '\r';
}

fn joinRelativePath(allocator: std.mem.Allocator, base_dir: []const u8, rel: []const u8) ![]const u8 {
    var parts: std.ArrayList([]const u8) = .empty;
    var it_base = std.mem.splitScalar(u8, base_dir, '/');
    while (it_base.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        try parts.append(allocator, seg);
    }
    var it_rel = std.mem.splitScalar(u8, rel, '/');
    while (it_rel.next()) |seg| {
        if (seg.len == 0 or std.mem.eql(u8, seg, ".")) continue;
        if (std.mem.eql(u8, seg, "..")) {
            if (parts.items.len > 0) parts.items.len -= 1;
            continue;
        }
        try parts.append(allocator, seg);
    }
    return try std.mem.join(allocator, "/", parts.items);
}

/// Configure-time filtered-test-name scan (K2 FR2, closes the zero-test-
/// filter class at configure time).
///
/// Zig 0.16's `--test-filter` keeps ONLY tests whose NAME contains the filter
/// text (`doc/langref.html`; unnamed `test { ... }` blocks still run). A
/// filter matching nothing compiles an empty test binary that exits 0, so the
/// step is a silent green no-op. This scans `mod`'s relative-@import closure
/// (named imports such as `shared` are separate modules; `b.addTest` does NOT
/// collect them) and requires EVERY filter string to match at least one named
/// `test "..."` declaration. Returns a named failure message on the first
/// unmatched filter, or null when all match.
///
/// The scan follows every static relative `@import("*.zig")` edge, including
/// conditionally imported harnesses, so it is a conservative superset of what
/// a given product collects: it can only reject filters that match nothing at
/// all. A filter that matches only an uncollected harness is still caught by
/// the runtime zero-test guard in scripts/run_regression_matrix.py.
fn filterMatchFailure(
    b: *std.Build,
    mod: *std.Build.Module,
    step_name: []const u8,
    filters: []const []const u8,
) ?[]const u8 {
    if (filters.len == 0) return null;
    const root_label = moduleRootSourcePath(b, mod) orelse {
        return b.fmt("step '{s}': module has no root source file to scan for filtered tests", .{step_name});
    };
    const arena = b.allocator;
    const matched = arena.alloc(bool, filters.len) catch @panic("OOM");
    for (matched) |*m| m.* = false;

    var queue: std.ArrayList([]const u8) = .empty;
    var visited: std.ArrayList([]const u8) = .empty;
    queue.append(arena, root_label) catch @panic("OOM");
    var scanned: usize = 0;
    while (queue.items.len > 0) {
        const rel = queue.pop().?;
        var already = false;
        for (visited.items) |v| {
            if (std.mem.eql(u8, v, rel)) {
                already = true;
                break;
            }
        }
        if (already) continue;
        visited.append(arena, rel) catch @panic("OOM");
        const src = b.build_root.handle.readFileAlloc(
            b.graph.io,
            rel,
            arena,
            .limited(16 * 1024 * 1024),
        ) catch continue;
        scanned += 1;
        const dir = std.fs.path.dirname(rel) orelse "";
        scanZigSourceForFilters(arena, src, dir, filters, matched, &queue) catch @panic("OOM");
    }
    for (filters, 0..) |f, idx| {
        if (!matched[idx]) {
            return b.fmt(
                "step '{s}': filter '{s}' matches zero tests in module '{s}' (configure-time scan of {d} files; Zig 0.16 --test-filter is a test-name substring match)",
                .{ step_name, f, root_label, scanned },
            );
        }
    }
    return null;
}

fn scanZigSourceForFilters(
    arena: std.mem.Allocator,
    src: []const u8,
    rel_dir: []const u8,
    filters: []const []const u8,
    matched: []bool,
    queue: *std.ArrayList([]const u8),
) !void {
    var i: usize = 0;
    while (i < src.len) {
        const c = src[i];
        if (c == '/' and i + 1 < src.len and src[i + 1] == '/') {
            while (i < src.len and src[i] != '\n') i += 1;
            continue;
        }
        if (c == '"') {
            i += 1;
            while (i < src.len) : (i += 1) {
                if (src[i] == '\\') {
                    i += 1;
                    continue;
                }
                if (src[i] == '"') break;
            }
            if (i < src.len) i += 1;
            continue;
        }
        if (c == '\'') {
            i += 1;
            while (i < src.len) : (i += 1) {
                if (src[i] == '\\') {
                    i += 1;
                    continue;
                }
                if (src[i] == '\'') break;
            }
            if (i < src.len) i += 1;
            continue;
        }
        if (c == '\\' and i + 1 < src.len and src[i + 1] == '\\') {
            while (i < src.len and src[i] != '\n') i += 1;
            continue;
        }
        if (c == '@' and std.mem.startsWith(u8, src[i..], "@import(")) {
            var j = i + "@import(".len;
            while (j < src.len and isZigWhitespace(src[j])) j += 1;
            if (j < src.len and src[j] == '"') {
                j += 1;
                const name_start = j;
                while (j < src.len) : (j += 1) {
                    if (src[j] == '\\') {
                        j += 1;
                        continue;
                    }
                    if (src[j] == '"') break;
                }
                const imp = src[name_start..@min(j, src.len)];
                if (std.mem.endsWith(u8, imp, ".zig")) {
                    const next = try joinRelativePath(arena, rel_dir, imp);
                    try queue.append(arena, next);
                }
                i = @min(j + 1, src.len);
                continue;
            }
        }
        if (isZigIdentChar(c)) {
            const ident_start = i;
            while (i < src.len and isZigIdentChar(src[i])) i += 1;
            const ident = src[ident_start..i];
            if (std.mem.eql(u8, ident, "test")) {
                var j = i;
                while (j < src.len and isZigWhitespace(src[j])) j += 1;
                if (j < src.len and src[j] == '"') {
                    j += 1;
                    const name_start = j;
                    while (j < src.len) : (j += 1) {
                        if (src[j] == '\\') {
                            j += 1;
                            continue;
                        }
                        if (src[j] == '"') break;
                    }
                    const test_name = src[name_start..@min(j, src.len)];
                    for (filters, 0..) |f, fi| {
                        if (std.mem.indexOf(u8, test_name, f) != null) matched[fi] = true;
                    }
                }
            }
            continue;
        }
        i += 1;
    }
}

/// Run a test artifact in terminal mode (no `--listen=-`).
///
/// `b.addRunArtifact` on a test compile calls `enableTestRunnerMode()`, which
/// injects `--listen=-`. That protocol stream can abort with sparse output and
/// still exit 0, hiding a real fail. Terminal mode of the same binary uses the
/// process exit code (`expectExitCode(0)`) so a fail cannot hide.
fn addTerminalTestRun(b: *std.Build, tests: *std.Build.Step.Compile) *std.Build.Step.Run {
    const run = std.Build.Step.Run.create(b, b.fmt("terminal {s}", .{tests.name}));
    run.addArtifactArg(tests);
    run.addPrefixedDirectoryArg("--cache-dir=", .{ .cwd_relative = b.cache_root.path orelse "." });
    run.addArg(b.fmt("--seed=0x{x}", .{b.graph.random_seed}));
    run.expectExitCode(0);
    run.has_side_effects = true;
    return run;
}

/// Colocated GH forks (techsaint/picoquic + techsaint/picotls, `iroh-port`) already
/// carry the three iroh deltas as real commits. Native products consume only this
/// generated root: a build-cache-local copy of those fork trees with VCS metadata
/// stripped. Historical owner-local `.patch` files stay as byte-oracles and are
/// not applied here.
fn materializeCDeps(
    b: *std.Build,
    deps: std.Build.LazyPath,
    include_picoquic: bool,
) std.Build.LazyPath {
    const materialize = b.addSystemCommand(&.{
        "sh",
        "-eu",
        "-c",
        \\output=$1
        \\source=$2
        \\include_picoquic=$3
        \\expected_tree_hash=$4
        \\
        \\tree_hash() {
        \\    (
        \\        cd "$1"
        \\        # Of the mode only "executable or not" counts, as in git: a checkout
        \\        # made with umask 002 has group-writable files.
        \\        LC_ALL=C find . -type f -printf '%m %P\n' |
        \\            sed -e 's/^[0-7]*[1357][0-7][0-7] /755 /' -e t -e 's/^[0-7]* /644 /' |
        \\            LC_ALL=C sort | while IFS=' ' read -r mode path; do
        \\            printf '%s %s %s\n' "$mode" "$path" "$(sha256sum "$path" | cut -d ' ' -f1)"
        \\        done | sha256sum | cut -d ' ' -f1
        \\    )
        \\}
        \\
        \\strip_vcs() {
        \\    find "$1" \( -name .git -o -name .jj \) | sort -r | while IFS= read -r p; do
        \\        rm -rf "$p"
        \\    done
        \\}
        \\
        \\test -d "$source/picotls"
        \\test -f "$source/picotls/lib/picotls.c"
        \\grep -q 'PTLS_EXTENSION_TYPE_CLIENT_CERTIFICATE_TYPE 19' "$source/picotls/lib/picotls.c" || {
        \\    printf 'C fork missing RPK delta (ext 19) in %s\\n' "$source/picotls/lib/picotls.c" >&2
        \\    exit 1
        \\}
        \\if [ "$include_picoquic" = true ]; then
        \\    test -d "$source/picoquic"
        \\    grep -q 'ph->offset + ph->payload_length - byte_index' "$source/picoquic/picoquic/packet.c" || {
        \\        printf 'C fork missing initial ACK-scan underflow delta in %s\\n' "$source/picoquic/picoquic/packet.c" >&2
        \\        exit 1
        \\    }
        \\    grep -q 'iroh_skip_nat_traversal_frame' "$source/picoquic/picoquic/frames.c" || {
        \\        printf 'C fork missing NAT-frames delta in %s\\n' "$source/picoquic/picoquic/frames.c" >&2
        \\        exit 1
        \\    }
        \\    grep -q 'initial_max_stream_id_bidir, cnx->client_mode ^ 1' "$source/picoquic/picoquic/quicctx.c" || {
        \\        printf 'C fork missing peer-stream-limit parity delta in %s\\n' "$source/picoquic/picoquic/quicctx.c" >&2
        \\        exit 1
        \\    }
        \\    grep -q 'tp->do_grease_quic_bit = (tp_value != 0)' "$source/picoquic/picoquic/quicctx.c" || {
        \\        printf 'C fork missing transport-parameter setter delta in %s\\n' "$source/picoquic/picoquic/quicctx.c" >&2
        \\        exit 1
        \\    }
        \\    grep -q 'tp->address_discovery_mode = (int)tp_value' "$source/picoquic/picoquic/quicctx.c" || {
        \\        printf 'C fork missing address-discovery setter delta in %s\\n' "$source/picoquic/picoquic/quicctx.c" >&2
        \\        exit 1
        \\    }
        \\    grep -q 'picoquic_tls_global_lock' "$source/picoquic/picoquic/tls_api.c" || {
        \\        printf 'C fork missing public-RNG/provider lock delta in %s\\n' "$source/picoquic/picoquic/tls_api.c" >&2
        \\        exit 1
        \\    }
        \\fi
        \\
        \\# Zig may retain an output directory after a failed or interrupted command.
        \\rm -rf "$output"
        \\mkdir -p "$output"
        \\cp -a "$source/picotls" "$output/picotls"
        \\strip_vcs "$output/picotls"
        \\if [ "$include_picoquic" = true ]; then
        \\    cp -a "$source/picoquic" "$output/picoquic"
        \\    strip_vcs "$output/picoquic"
        \\fi
        \\
        \\tree_root="$output"
        \\if [ "$include_picoquic" != true ]; then
        \\    tree_root="$output/picotls"
        \\fi
        \\actual_tree_hash=$(tree_hash "$tree_root")
        \\if [ "$actual_tree_hash" != "$expected_tree_hash" ]; then
        \\    printf 'C fork materialization content mismatch: expected %s, got %s\\n' "$expected_tree_hash" "$actual_tree_hash" >&2
        \\    exit 1
        \\fi
        ,
        "materialize-c-deps",
    });
    const expected_tree_hash = if (include_picoquic)
        materialized_c_deps_tree_hash.picoquic_picotls
    else
        materialized_c_deps_tree_hash.picotls;
    // The output identity includes the asserted content digest. That prevents a
    // cache entry produced before a fork-tip change from satisfying this materializer.
    const output = materialize.addOutputDirectoryArg(
        b.fmt("forked-c-deps-{s}", .{expected_tree_hash}),
    );
    materialize.addDirectoryArg(deps);
    materialize.addArg(if (include_picoquic) "true" else "false");
    materialize.addArg(expected_tree_hash);

    const materialize_step = b.step(
        "materialize-c-deps",
        "Materialize colocated C forks into the build cache",
    );
    materialize_step.dependOn(&materialize.step);
    return output;
}

/// Materialize the pinned `tls` dependency with `patches/tls-x509-validation.patch`
/// applied into a fresh build-cache output directory. Returns the output
/// directory; callers create modules rooted at `src/root.zig` and MUST attach
/// the `x509_validation` import. No direct dependency-module wiring remains.
fn materializePatchedTlsDep(b: *std.Build, tls_dep: *std.Build.Dependency) std.Build.LazyPath {
    const materialize = b.addSystemCommand(&.{"python3"});
    materialize.addFileArg(b.path("tools/materialize_tls_dep.py"));
    materialize.addArg("--source");
    materialize.addDirectoryArg(tls_dep.path(""));
    materialize.addArg("--patch");
    materialize.addFileArg(b.path("patches/tls-x509-validation.patch"));
    materialize.addArg("--output");
    const output = materialize.addOutputDirectoryArg(b.fmt("tls-patched-x509-{s}", .{tls_post_patch_tree_hash}));
    materialize.addArg("--expected-pre-hash");
    materialize.addArg(tls_pre_patch_tree_hash);
    materialize.addArg("--expected-patch-sha256");
    materialize.addArg(tls_patch_sha256);
    materialize.addArg("--expected-post-hash");
    materialize.addArg(tls_post_patch_tree_hash);
    return output;
}

/// Walk the step graph collecting every executable and test compile step
/// into `out`, so `check-programs` depends on their compilation without
/// running them. `seen` guards against cycles and shared subgraphs. The
/// step graph is fully wired by the time `build()` calls this (it runs at
/// the end of `build()`), so every top-level step's transitive compiles are
/// visible. Object compiles (`.obj`) and library compiles (`.lib`) are not
/// programs and are not collected; the library FFI surface is covered by
/// the `ffi` step.
fn collectProgramCompiles(
    allocator: std.mem.Allocator,
    s: *std.Build.Step,
    seen: *std.AutoHashMapUnmanaged(*std.Build.Step, void),
    out: *std.Build.Step,
) void {
    if ((seen.getOrPut(allocator, s) catch @panic("OOM")).found_existing) return;
    if (s.cast(std.Build.Step.Compile)) |c| {
        if (c.kind == .exe or c.kind == .@"test") out.dependOn(s);
    }
    for (s.dependencies.items) |d| collectProgramCompiles(allocator, d, seen, out);
}

pub fn build(b: *std.Build) void {
    const requested_target = b.standardTargetOptions(.{});
    const target = completeAesGcmCpuFeatures(requested_target);
    const optimize = b.standardOptimizeOption(.{});
    // ── Product selection (component-repo restructure Phase 1) ──────────────
    // `-Dproduct=<id>` chooses which engines/features compile in. The resolved
    // profile drives BOTH the native link/C-source selection below AND the
    // `build_options` comptime flags Zig uses to elide disabled subsystems.
    // Every product is mono (one QUIC engine). An omitted `-Dproduct` picks
    // picoquic-picotls; `test-all-mono-products` covers both engines by
    // re-invoking this build once per id.
    const product_name = b.option([]const u8, "product", b.fmt("Product profile: {s}", .{products.id_list})) orelse "picoquic-picotls";
    const product_id = products.parseId(product_name) orelse {
        std.debug.panic("unknown -Dproduct='{s}'; valid: {s}", .{ product_name, products.id_list });
    };
    const product = products.get(product_id);
    // The release package carries picoquic + picotls under deps/. Local
    // development can continue to select the sibling tree explicitly.
    const deps_path = b.option([]const u8, "deps_path", "Path to dependency tree; default deps") orelse "deps";
    const deps: std.Build.LazyPath = if (std.fs.path.isAbsolute(deps_path))
        .{ .cwd_relative = deps_path }
    else
        b.path(deps_path);
    const zigtls_opt = b.option(bool, "zigtls", "Enable the experimental pure-Zig TLS backend; every shipped product pins it") orelse false;
    // `product.zigtls == null` means "inherit -Dzigtls"; a concrete bool pins it.
    // All three shipped products pin (noq-zigtls on, the other two off), so
    // -Dzigtls is inert today — select `-Dproduct=noq-zigtls` to get zigtls.
    const zigtls_enabled = product.zigtls orelse zigtls_opt;
    // F2 owns the maintained zigtls fork in the release closure. The pristine
    // dependency mirror is provenance-only; no build path may resolve it.
    const zigtls_root = b.path("src/tls-zigtls/zigtls");
    // Project-owned X.509 path validator: std-only, one instance shared by the
    // shared module, every zigtls module, and the materialized `tls` package.
    // No target/optimize here so each parent compilation owns its own mode.
    const x509_validation_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/x509_validation.zig"),
        .target = target,
        .optimize = optimize,
    });

    // Short commit stamped into product `/healthz` payloads. `-Dgit_hash=` lets a
    // release pipeline pin it when the source is exported without a .git dir.
    const git_hash = b.option([]const u8, "git_hash", "Short commit to report in /healthz") orelse
        resolveGitHash(b);

    const build_options = b.addOptions();
    // Experimental: `-Deventing=true` enables the Evented (Uring) Io probe path.
    // Default OFF — the product still uses Threaded + Part-B ppoll waits. The
    // Evented backend needs a patched std overlay (tools/patch_evented_std.py);
    // see the `evented-probe` step. Default builds are byte-unchanged.
    const eventing = b.option(bool, "eventing", "EXPERIMENTAL: enable std.Io.Evented probe path (default off)") orelse false;
    // Real-socket NOQ harnesses are opt-in: unit `test` stays peerless, while
    // dedicated socket and interop targets re-invoke this build with it enabled.
    const collect_noq_socket_harness = b.option(
        bool,
        "collect_noq_socket_harness",
        "INTERNAL: collect real-socket NOQ harness tests (used only by dedicated gates)",
    ) orelse false;
    // Multipath / n0 NAT traversal build defaults (DESIGN v2 §3.1). S1 declares
    // both flags default-off with no runtime effect yet; S2+ reads them.
    const noq_multipath = b.option(
        bool,
        "noq_multipath",
        "Enable noq multipath transport-parameter advertisement (default off)",
    ) orelse false;
    const noq_nat = b.option(
        bool,
        "noq_nat",
        "Enable noq n0 NAT traversal transport-parameter advertisement (default off)",
    ) orelse false;
    // Opt-in pico slot-table full-fill test: allocates all 16,777,216 live send
    // slots (the 24-bit index-space bound, about 1.3 GB) and checks the next
    // allocation returns null. Default OFF: the routine `test-pico-slot-table`
    // run reports it skipped; the CI host runs it via
    // `-Dpico_slot_table_full_fill=true` (or `test-pico-slot-table-full-fill`).
    const pico_slot_table_full_fill = b.option(
        bool,
        "pico_slot_table_full_fill",
        "OPT-IN (about 1.3 GB): run the 16,777,216-live-slot full-fill pico slot-table test (default off)",
    ) orelse false;
    // X.509 FR4 (RULING-4; operator QUEUE Q12): test-utils build option,
    // default OFF, mirroring upstream iroh's `test-utils` cargo feature. Only
    // when true may the FFI export the per-endpoint relay-certificate skip
    // (`iroh_endpoint_set_insecure_skip_relay_cert_verify`) and only then does
    // `CaTlsConfig` grow its `insecure_skip_verify` variant. Default/release
    // builds (`ffi`, every product) contain neither the export nor the skip
    // path (`check-ffi-test-utils-absent` proves the export is absent).
    // `test-projection` builds its own FFI library with this option on.
    const test_utils = b.option(
        bool,
        "test_utils",
        "TEST ONLY: compile the test-utils FFI surface (upstream test-utils parity relay-cert skip; default off)",
    ) orelse false;

    build_options.addOption([]const u8, "product", product_name);
    build_options.addOption(bool, "picoquic", product.picoquic);
    build_options.addOption(bool, "noq", product.noq);
    build_options.addOption(bool, "picotls", product.picotls);
    build_options.addOption(bool, "zigtls", zigtls_enabled);
    build_options.addOption(bool, "gossip", product.gossip);
    build_options.addOption([]const u8, "git_hash", git_hash);
    build_options.addOption(bool, "discovery", product.discovery);
    build_options.addOption(bool, "eventing", eventing);
    build_options.addOption(bool, "collect_noq_socket_harness", collect_noq_socket_harness);
    build_options.addOption(bool, "noq_multipath", noq_multipath);
    build_options.addOption(bool, "noq_nat", noq_nat);
    build_options.addOption(bool, "pico_slot_table_full_fill", pico_slot_table_full_fill);
    build_options.addOption(bool, "test_utils", test_utils);
    // Fork-isolation S1: ONE build_options module instance, shared by every
    // module wired from this Options step — module instances of the same
    // generated options.zig may not coexist in one compilation.
    const build_options_module = build_options.createModule();

    // Native C engines are constructed ONLY when the product needs them
    // (component-repo restructure). picotls is required whenever picoquic is
    // (picoquic bundles it) OR when picotls is the selected TLS backend; a
    // noq-zigtls product constructs neither, so nothing pulls libpicotls/
    // libpicoquic/libcrypto.
    const need_picotls = product.picotls or product.picoquic;
    const materialized_c_deps = materializeCDeps(b, deps, product.picoquic);
    const picotls: ?*std.Build.Step.Compile = if (need_picotls)
        addPicotls(b, target, optimize, materialized_c_deps)
    else
        null;
    const picoquic: ?*std.Build.Step.Compile = if (product.picoquic)
        addPicoquic(b, target, optimize, materialized_c_deps, picotls.?)
    else
        null;
    const safety_picotls: ?*std.Build.Step.Compile = if (need_picotls)
        addPicotlsWithOptions(b, target, .ReleaseSafe, materialized_c_deps, .{
            .name = "picotls-iroh-safety",
            .c_flags = &c_flags,
            .sanitize_c = .full,
        })
    else
        null;
    const safety_picoquic: ?*std.Build.Step.Compile = if (product.picoquic)
        addPicoquicWithOptions(b, target, .ReleaseSafe, materialized_c_deps, safety_picotls.?, .{
            .name = "picoquic-iroh-safety",
            .c_flags = &c_flags,
            .sanitize_c = .full,
        })
    else
        null;

    // tls.zig dependency: fetched from the content-pinned .zon entry, then
    // materialized with the X.509 validation patch. Production wiring uses the
    // materialized module ONLY (see materializePatchedTlsDep).
    const tls_dep = b.dependency("tls", .{
        .target = target,
        .optimize = optimize,
    });
    const patched_tls_dir = materializePatchedTlsDep(b, tls_dep);
    const tls_module = blk: {
        const m = b.createModule(.{
            .root_source_file = patched_tls_dir.path(b, "src/root.zig"),
            .target = target,
            .optimize = optimize,
        });
        m.addImport("x509_validation", x509_validation_mod);
        break :blk m;
    };
    const safety_tls_module = blk: {
        const m = b.createModule(.{
            .root_source_file = patched_tls_dir.path(b, "src/root.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        });
        m.addImport("x509_validation", x509_validation_mod);
        break :blk m;
    };
    const zigtls_mod: ?*std.Build.Module = if (zigtls_enabled) blk: {
        const m = b.createModule(.{
            .root_source_file = zigtls_root.path(b, "root.zig"),
            .target = target,
            .optimize = optimize,
        });
        m.addImport("x509_validation", x509_validation_mod);
        break :blk m;
    } else null;
    const safety_zigtls_mod: ?*std.Build.Module = if (zigtls_enabled) blk: {
        const m = b.createModule(.{
            .root_source_file = zigtls_root.path(b, "root.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        });
        m.addImport("x509_validation", x509_validation_mod);
        break :blk m;
    } else null;
    const zigtls_disabled_step = b.addFail("zigtls is disabled; requires -Dproduct=noq-zigtls");
    // L2 FR1: termination.zig (record-mode termination API) is not collected by
    // the zigtls unit root — root.zig only references tls13 — and its sibling
    // test blocks carry pre-existing Zig 0.16 API drift (`Io.Dir.writeFile`
    // needs the io argument, `realpathAlloc` is gone). Compile it as a separate
    // filtered test root so the L2 termination regression test runs in `test`
    // and `test-zigtls-l2` while the drifted sibling tests stay uncollected.
    const zigtls_termination_mod: ?*std.Build.Module = if (zigtls_enabled) blk: {
        const m = b.createModule(.{
            .root_source_file = zigtls_root.path(b, "termination.zig"),
            .target = target,
            .optimize = optimize,
        });
        m.addImport("x509_validation", x509_validation_mod);
        break :blk m;
    } else null;

    // Explicit ASan runtime location override (default: gcc probe → linker default
    // paths; see linkAsanRuntime). Declared once — b.option panics on redeclaration.
    const asan_lib_path = b.option(
        []const u8,
        "asan_lib_path",
        "Directory containing libasan.a (default: probe `gcc -print-file-name=libasan.a`, then linker default paths)",
    );

    // The public `zig_iroh` library is now the selected product root. Its
    // imports are direct product composition; the retired legacy root is not
    // part of this closure.
    const root_mod = b.addModule("zig_iroh", .{
        .root_source_file = b.path(b.fmt("src/products/{s}/root.zig", .{product_name})),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const seam = createSeamModules(b, product_name, target, optimize, build_options_module, tls_module, x509_validation_mod, product.noq, zigtls_mod, null, product);
    const root_surface_mod = b.createModule(.{
        .root_source_file = b.path("src/products/root_surface_fixture.zig"),
        .target = target,
        .optimize = optimize,
    });
    const shared_mod = seam.shared;
    const door_mod = seam.door;
    root_mod.addImport("root_surface", root_surface_mod);
    root_mod.addImport("shared", shared_mod);
    root_mod.addImport("transport", door_mod);
    root_mod.addImport("engine", seam.engine);
    if (seam.tls_backend) |tb| root_mod.addImport("tls_backend", tb);
    if (seam.tls_backend) |tb| {
        // Any picotls product that materializes tls_backend needs the RPK C
        // glue + libpicotls + libcrypto on that module (adapter unit tests and
        // noq engine both call into it).
        if (product.picotls) {
            configureTlsBackendPicotlsNativeDeps(b, tb, materialized_c_deps, picotls, &c_flags);
        }
    }
    if (product.picoquic) {
        configurePicoquicEngineNativeDeps(b, seam.engine, materialized_c_deps, picoquic.?, &c_flags);
    }
    // Fork-isolation S4: the S1 DOORLESS harness_shared_mod is RETIRED. The
    // four tree-compiling harness roots (interop / interop-noq /
    // test-noq-large-transfer / test-relay) converted to module style — they
    // consume `zig_iroh` + `shared` + (noq roots) `engine` by name, so one
    // compilation holds exactly one instance of every file.

    // RELAY-SERVER ROOT VARIANT: the relay server binary always builds on the
    // pure-Zig stack (noq engine + zigtls TLS), whatever the selected product.
    // Its QAD listener needs X.509 server certs — only the pure-Zig TLS
    // backend supports them — and the relay data plane (TCP/WS) is
    // engine-independent, so one uniform stack beats per-product QAD
    // divergence. No C/native deps are added to any product by this variant.
    const relay_build_options = b.addOptions();
    relay_build_options.addOption([]const u8, "product", product_name);
    relay_build_options.addOption(bool, "picoquic", false);
    relay_build_options.addOption(bool, "noq", true);
    relay_build_options.addOption(bool, "picotls", false);
    relay_build_options.addOption(bool, "zigtls", true);
    relay_build_options.addOption(bool, "gossip", product.gossip);
    relay_build_options.addOption([]const u8, "git_hash", git_hash);
    relay_build_options.addOption(bool, "discovery", product.discovery);
    // Relay compilation shares the NOQ root but never collects its socket harnesses.
    relay_build_options.addOption(bool, "collect_noq_socket_harness", false);
    relay_build_options.addOption(bool, "noq_multipath", noq_multipath);
    relay_build_options.addOption(bool, "noq_nat", noq_nat);
    relay_build_options.addOption(bool, "test_utils", test_utils);
    const relay_build_options_module = relay_build_options.createModule();
    const relay_zigtls_mod = b.createModule(.{
        .root_source_file = zigtls_root.path(b, "root.zig"),
        .target = target,
        .optimize = optimize,
    });
    relay_zigtls_mod.addImport("x509_validation", x509_validation_mod);
    const relay_root_mod = b.createModule(.{
        .root_source_file = b.path("src/products/relay-server/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const relay_seam = createSeamModules(b, "relay-server", target, optimize, relay_build_options_module, tls_module, x509_validation_mod, true, relay_zigtls_mod, null, .{ .picoquic = false, .noq = true, .picotls = false, .zigtls = true, .gossip = product.gossip, .discovery = product.discovery });
    const relay_root_surface_mod = b.createModule(.{
        .root_source_file = b.path("src/products/root_surface_fixture.zig"),
        .target = target,
        .optimize = optimize,
    });
    relay_root_mod.addImport("root_surface", relay_root_surface_mod);
    relay_root_mod.addImport("shared", relay_seam.shared);
    relay_root_mod.addImport("transport", relay_seam.door);
    relay_root_mod.addImport("engine", relay_seam.engine);
    if (relay_seam.tls_backend) |tb| relay_root_mod.addImport("tls_backend", tb);

    // Compile/link the released library test graph without running tests. This
    // is the clean-extract package-consumer proof used by package-check.
    const unit_tests = b.addTest(.{ .root_module = root_mod });
    const package_compile_step = b.step(
        "package-compile",
        "Compile and link the released package graph without running tests",
    );
    package_compile_step.dependOn(&unit_tests.step);

    // `zig build test` — run the library unit tests (listen-mode runner).
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    // `zig build test-terminal` — same artifacts, no `--listen=-`.
    // Discriminating harness when listen-mode output is sparse or RC=0 hides a fail.
    const test_terminal_step = b.step(
        "test-terminal",
        "Run unit tests in terminal mode (no --listen=-; discriminating harness)",
    );
    test_terminal_step.dependOn(&addTerminalTestRun(b, unit_tests).step);

    // Per-module test binaries (P5: `b.addTest` does NOT collect another
    // module's tests). `zig build test` aggregates the final product root,
    // shared, engine, and TLS-backend suites; the committed floor
    // (zig_iroh/test-counts.yaml via scripts/check_test_counts.py) grades the
    // aggregate Build Summary, so coverage cannot silently drop.
    {
        const close_tests = b.addTest(.{ .root_module = seam.engine, .filters = &.{"close-flight:"} });
        const step = b.step("test-close-flight", "Drain peer data across immediate connection close");
        step.dependOn(&b.addRunArtifact(close_tests).step);
    }
    {
        const ceiling_tests = b.addTest(.{ .root_module = seam.engine, .filters = &.{"ceiling-1"} });
        const step = b.step("test-ceiling-1", "Per-connection stream handle bank tests");
        step.dependOn(&b.addRunArtifact(ceiling_tests).step);
    }
    {
        const ceiling2_tests = b.addTest(.{ .root_module = seam.engine, .filters = &.{"ceiling-2"} });
        const step = b.step("test-ceiling-2", "Stream ceiling commit 2: 400/300/300/200 tables");
        step.dependOn(&b.addRunArtifact(ceiling2_tests).step);
    }
    {
        const send_retention_tests = b.addTest(.{ .root_module = seam.engine, .filters = &.{"send-retention:"} });
        const step = b.step("test-send-retention", "Per-connection send-retention bound tests (design B5)");
        step.dependOn(&b.addRunArtifact(send_retention_tests).step);
    }
    const shared_unit_tests = b.addTest(.{ .root_module = shared_mod });
    const run_shared_unit_tests = b.addRunArtifact(shared_unit_tests);
    test_step.dependOn(&run_shared_unit_tests.step);
    test_terminal_step.dependOn(&addTerminalTestRun(b, shared_unit_tests).step);
    package_compile_step.dependOn(&shared_unit_tests.step);

    // Project-owned X.509 path validator unit matrix (real-DER corpus under
    // relay-testdata/x509-corpus). Its own test binary: the module is shared by
    // `shared`, zigtls and the materialized `tls` package, and a file may live
    // in only one module of a compilation, so shared does not re-import it.
    const x509_unit_tests = b.addTest(.{ .root_module = x509_validation_mod });
    const run_x509_unit_tests = b.addRunArtifact(x509_unit_tests);
    test_step.dependOn(&run_x509_unit_tests.step);
    test_terminal_step.dependOn(&addTerminalTestRun(b, x509_unit_tests).step);
    package_compile_step.dependOn(&x509_unit_tests.step);

    // `zig build check-tls-patched-module-wiring` — fails if build.zig still
    // wires the unpatched `tls` dependency module directly (pattern assembled
    // at runtime so this check script's own text in build.zig cannot match),
    // or if the materializer pins are missing.
    const tls_wiring_check = b.addSystemCommand(&.{
        "sh",                              "-eu", "-c",
        \\build_zig="$1"
        \\p1='[.]module[(]"tls"[)]'
        \\p2='tls_dep[.]module'
        \\p3='safety_tls_d[e]p'
        \\if grep -nE "$p1|$p2|$p3" "$build_zig"; then
        \\    echo "check-tls-patched-module-wiring FAIL: direct tls dependency module wiring remains in build.zig" >&2
        \\    exit 1
        \\fi
        \\grep -q 'materializePatchedTlsDep' "$build_zig"
        \\grep -q 'tls_post_patch_tree_hash' "$build_zig"
        \\grep -q 'iroh_x509_validation_wired' src/shared/relay/tls_wrapper.zig
        \\echo "check-tls-patched-module-wiring OK"
        ,
        "check-tls-patched-module-wiring",
    });
    tls_wiring_check.addFileArg(b.path("build.zig"));
    const tls_wiring_check_step = b.step("check-tls-patched-module-wiring", "Fail if build.zig wires the unpatched tls dependency module directly");
    tls_wiring_check_step.dependOn(&tls_wiring_check.step);
    tls_wiring_check_step.dependOn(&unit_tests.step);

    // `zig build test-tls-package` — materialized package unit tests + the new
    // TLS 1.2/1.3 X.509 validation tests. Zero collected tests is a failure
    // (counted from the terminal-mode test output, not just process exit).
    const tls_pkg_unit_tests = b.addTest(.{ .root_module = tls_module });
    const tls_validation_tests_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/tls_package_validation_tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    tls_validation_tests_mod.addImport("tls", tls_module);
    tls_validation_tests_mod.addImport("x509_validation", x509_validation_mod);
    const tls_pkg_validation_tests = b.addTest(.{ .root_module = tls_validation_tests_mod });
    const test_tls_package_step = b.step(
        "test-tls-package",
        "Materialized tls package unit tests + TLS 1.2/1.3 X.509 validation tests (zero collected tests fails)",
    );
    const tls_pkg_specs = .{
        .{ tls_pkg_unit_tests, 10, "" },
        .{ tls_pkg_validation_tests, 11, "tls-package: TLS 1.3 forged chain [F, L] rejected" },
    };
    inline for (tls_pkg_specs) |spec| {
        const run_check = b.addSystemCommand(&.{
            "sh",                     "-eu", "-c",
            \\bin="$1"; min="$2"; need="$3"; cache="$4"
            \\out=$("$bin" --cache-dir="$cache" 2>&1) || { printf '%s\n' "$out"; exit 1; }
            \\count=$(printf '%s\n' "$out" | grep -Ec '^[0-9]+/[0-9]+ .*\.\.\.(OK|SKIP)' || true)
            \\printf 'tls-package collected=%s min=%s\n' "$count" "$min"
            \\if [ "$count" -lt "$min" ]; then echo "FAIL: zero/too few tls-package tests collected" >&2; printf '%s\n' "$out"; exit 1; fi
            \\if [ -n "$need" ]; then printf '%s\n' "$out" | grep -Fq "$need" || { echo "FAIL: expected named test missing: $need" >&2; printf '%s\n' "$out"; exit 1; }; fi
            \\echo "test-tls-package OK: $count tests (min $min)"
            ,
            "test-tls-package-check",
        });
        run_check.addArtifactArg(spec[0]);
        run_check.addArg(b.fmt("{d}", .{spec[1]}));
        run_check.addArg(spec[2]);
        run_check.addArg(b.cache_root.path orelse ".");
        run_check.has_side_effects = true;
        test_tls_package_step.dependOn(&run_check.step);
    }

    // `zig build test-x509-path` — focused X.509 production-path gate: the
    // shared HTTPS/DoT/ACME protocol rows plus the engine QAD cert-matrix rows
    // (real loopback sockets through the production clients). Used for
    // mutation-RED evidence and fast local iteration.
    {
        const x509_path_shared_tests = b.addTest(.{ .root_module = shared_mod, .filters = &.{"x509-path:"} });
        const run_x509_path_shared = b.addRunArtifact(x509_path_shared_tests);
        const x509_path_engine_tests = b.addTest(.{ .root_module = seam.engine, .filters = &.{"x509-path:"} });
        const run_x509_path_engine = b.addRunArtifact(x509_path_engine_tests);
        const x509_path_step = b.step("test-x509-path", "Run the X.509 production-path tests (shared HTTPS/DoT/ACME rows + QAD)");
        x509_path_step.dependOn(&run_x509_path_shared.step);
        x509_path_step.dependOn(&run_x509_path_engine.step);
    }

    // `zig build test-http-body` — focused hostile-HTTP crash gate: the
    // http_body unit rows plus the raw-socket rounds against the real DNS
    // server and pkarr server accept loops and the hostile-server client
    // rounds (shared module, filter `httpcrash:`).
    {
        const httpcrash_tests = b.addTest(.{ .root_module = shared_mod, .filters = &.{"httpcrash:"} });
        const run_httpcrash = b.addRunArtifact(httpcrash_tests);
        const httpcrash_step = b.step("test-http-body", "Run the hostile-HTTP crash tests (httpcrash: rows, shared module)");
        httpcrash_step.dependOn(&run_httpcrash.step);
    }

    // `zig build check-x509-bypass-closure` — NON-test compile+run gate for the
    // X.509 fix-round-1 bypass closure: a real executable (builtin.is_test is
    // false for every module in this graph) that compiles the production
    // compile-time assertions (x509_validation.Options.bypass is void;
    // PeerValidationConfig has no production enforce switch; the product root
    // cannot reach the raw patched tls package) and runs the zigtls no-anchor
    // server_auth configuration probe. Requires a zigtls product
    // (`-Dproduct=noq-zigtls`).
    {
        const check_x509_bypass_closure_step = b.step(
            "check-x509-bypass-closure",
            "Non-test compile+run gate for the X.509 FR1 bypass closure (compile assertions + no-anchor zigtls probe)",
        );
        if (zigtls_mod) |zm| {
            const x509_probe_mod = b.createModule(.{
                .root_source_file = b.path("tools/x509_fr1_probe.zig"),
                .target = target,
                .optimize = optimize,
                .link_libc = true,
            });
            x509_probe_mod.addImport("x509_validation", x509_validation_mod);
            x509_probe_mod.addImport("zig_iroh", root_mod);
            x509_probe_mod.addImport("zigtls", zm);
            const x509_probe_exe = b.addExecutable(.{ .name = "x509-fr1-probe", .root_module = x509_probe_mod });
            const run_x509_probe = b.addRunArtifact(x509_probe_exe);
            run_x509_probe.setCwd(b.path("."));
            run_x509_probe.has_side_effects = true;
            check_x509_bypass_closure_step.dependOn(&run_x509_probe.step);
        } else {
            check_x509_bypass_closure_step.dependOn(&b.addFail("check-x509-bypass-closure requires zigtls (use -Dproduct=noq-zigtls)").step);
        }
    }

    // `zig build test-cryptowire` — the crypto-wire-only scoped gate (tier-0
    // flip-path). Runs a DEDICATED test-aggregation module
    // (src/shared/crypto_wire_tests.zig) that imports ONLY the 6 crypto-wire
    // files {hash,key,addr,ticket,base_postcard,uts46}.zig (precise scope, no
    // name-filter substring risk). It does NOT root at shared_mod, whose unit
    // binary ALSO collects endpoint/relay/magicsock/protocol/blobs/discovery/
    // gossip/portmapper — a transport/TLS failure there (e.g. the
    // TlsHandshakeFailed endpoint test) must never block the crypto-wire flip.
    // Terminal mode (addTerminalTestRun, expectExitCode(0)) so a failing
    // crypto-wire test REDs this step instead of hiding behind sparse output.
    const crypto_wire_test_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/crypto_wire_tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    const crypto_wire_unit_tests = b.addTest(.{ .root_module = crypto_wire_test_mod });
    const test_cryptowire_step = b.step(
        "test-cryptowire",
        "Run ONLY the crypto-wire unit tests (hash/key/addr/ticket/base_postcard/uts46)",
    );
    test_cryptowire_step.dependOn(&addTerminalTestRun(b, crypto_wire_unit_tests).step);

    // Fork-isolation S5: every mono product owns a real ENGINE module. Its
    // tests must be collected by this binary; another module's root cannot
    // collect them (P5).
    const engine_unit_tests = b.addTest(.{ .root_module = seam.engine });
    const run_engine_unit_tests = b.addRunArtifact(engine_unit_tests);
    test_step.dependOn(&run_engine_unit_tests.step);
    test_terminal_step.dependOn(&addTerminalTestRun(b, engine_unit_tests).step);
    package_compile_step.dependOn(&engine_unit_tests.step);

    // Socket-owning engine probes deliberately live outside the peerless unit
    // graph. The public gate re-invokes this build with collection enabled;
    // this internal leaf is its sole collection site. Keeping the opt-in at a
    // module boundary (rather than test-time skipping) retains the probes and
    // makes a unit invocation unable to start endpoint pumps by accident.
    const noq_socket_harness_collected_step = b.step(
        "noq-real-socket-harness-collected",
        "INTERNAL: run the collected real-socket NOQ engine harnesses",
    );
    if (product.noq and collect_noq_socket_harness) {
        const noq_socket_harness_tests = b.addTest(.{ .root_module = seam.engine });
        const run_noq_socket_harness_tests = b.addRunArtifact(noq_socket_harness_tests);
        noq_socket_harness_collected_step.dependOn(&run_noq_socket_harness_tests.step);
    } else {
        const socket_collection_disabled = b.addFail(
            "noq-real-socket-harness-collected requires a NOQ product and -Dcollect_noq_socket_harness=true",
        );
        noq_socket_harness_collected_step.dependOn(&socket_collection_disabled.step);
    }
    const noq_socket_harness_step = b.step(
        "test-noq-real-socket-harness",
        "Run real-socket NOQ engine probes outside the peerless unit suite",
    );
    if (product.noq) {
        const run_collected_socket_harness = b.addSystemCommand(&.{
            b.graph.zig_exe,
            "build",
            b.fmt("-Dproduct={s}", .{product_name}),
            "-Dcollect_noq_socket_harness=true",
            b.fmt("-Dnoq_multipath={}", .{noq_multipath}),
            b.fmt("-Dnoq_nat={}", .{noq_nat}),
            "noq-real-socket-harness-collected",
            "--summary",
            "all",
        });
        run_collected_socket_harness.setCwd(b.path("."));
        run_collected_socket_harness.has_side_effects = true;
        noq_socket_harness_step.dependOn(&run_collected_socket_harness.step);
    } else {
        const socket_harness_unsupported = b.addFail("test-noq-real-socket-harness requires a NOQ product");
        noq_socket_harness_step.dependOn(&socket_harness_unsupported.step);
    }

    const noq_unit_harness_split_check = b.addSystemCommand(&.{
        "python3",
        "scripts/check_noq_unit_harness_split.py",
    });
    noq_unit_harness_split_check.setCwd(b.path("."));
    const noq_unit_harness_split_step = b.step(
        "check-noq-unit-harness-split",
        "Reject real-socket NOQ harness imports from the peerless unit graph",
    );
    noq_unit_harness_split_step.dependOn(&noq_unit_harness_split_check.step);
    test_step.dependOn(&noq_unit_harness_split_check.step);
    test_terminal_step.dependOn(&noq_unit_harness_split_check.step);

    // S6: per-module tls_backend test binary (P5 — adapter unit tests live there).
    if (seam.tls_backend) |tls_backend_mod| {
        const tls_unit_tests = b.addTest(.{ .root_module = tls_backend_mod });
        const run_tls_unit_tests = b.addRunArtifact(tls_unit_tests);
        test_step.dependOn(&run_tls_unit_tests.step);
        test_terminal_step.dependOn(&addTerminalTestRun(b, tls_unit_tests).step);
        package_compile_step.dependOn(&tls_unit_tests.step);
    }

    // zigtls library unit tests (session/ticket_keys SEC-6/COV-5 live here). The
    // adapter's tls_backend binary does not collect nested zigtls-module tests
    // (P5), so the library needs its own root when the product enables zigtls.
    if (zigtls_mod) |zm| {
        const zigtls_unit_tests = b.addTest(.{ .root_module = zm });
        const run_zigtls_unit_tests = b.addRunArtifact(zigtls_unit_tests);
        test_step.dependOn(&run_zigtls_unit_tests.step);
        test_terminal_step.dependOn(&addTerminalTestRun(b, zigtls_unit_tests).step);
        package_compile_step.dependOn(&zigtls_unit_tests.step);
    }
    // L2 FR1: termination.zig regression test (filtered root; the sibling
    // termination tests are pre-existing Zig 0.16-drift dead island, see the
    // module definition above).
    if (zigtls_termination_mod) |tm| {
        const termination_l2_tests = b.addTest(.{
            .root_module = tm,
            .filters = &.{"termination ingest returns actions after copying connection effects"},
        });
        const run_termination_l2_tests = b.addRunArtifact(termination_l2_tests);
        test_step.dependOn(&run_termination_l2_tests.step);
        test_terminal_step.dependOn(&addTerminalTestRun(b, termination_l2_tests).step);
    }

    // ── FFI C-ABI shared library (iroh-ffi language packages) ────────────
    // `zig build ffi` — the native artifact the Kotlin / Python / Swift
    // packages bind: libiroh_ffi.so plus its C header. Additive layer over
    // the public Endpoint facade (src/ffi/c_api.zig); the core API and the
    // key-material surface are unchanged (only the public node id crosses).
    const ffi_version = b.fmt("zig-iroh-ffi/{s}+{s}", .{ product_name, git_hash });
    const ffi_build_options = b.addOptions();
    ffi_build_options.addOption([]const u8, "version", ffi_version);
    ffi_build_options.addOption(bool, "test_utils", test_utils);
    const ffi_mod = b.createModule(.{
        .root_source_file = b.path("src/ffi/c_api.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const ffi_build_options_module = ffi_build_options.createModule();
    ffi_mod.addImport("zig_iroh", root_mod);
    ffi_mod.addImport("shared", shared_mod);
    ffi_mod.addImport("build_options", ffi_build_options_module);
    const ffi_lib = b.addLibrary(.{
        .name = "iroh_ffi",
        .linkage = .dynamic,
        .root_module = ffi_mod,
    });
    const ffi_install = b.addInstallArtifact(ffi_lib, .{});
    const ffi_header = b.addInstallHeaderFile(b.path("src/ffi/iroh_ffi.h"), "iroh_ffi.h");
    const ffi_step = b.step("ffi", "Build the iroh C-ABI shared library (libiroh_ffi) + C header");
    ffi_step.dependOn(&ffi_install.step);
    ffi_step.dependOn(&ffi_header.step);

    // X.509 FR4 (RULING-4 Required 2): default/release FFI absence check.
    // Compiles the DEFAULT FFI library (`-Dtest_utils=false`, the default) and
    // asserts the test-utils-only relay-certificate skip export is absent from
    // its ELF symbol tables, while stable exports are asserted PRESENT so the
    // check cannot pass vacuously. Under `-Dtest_utils=true` the library
    // intentionally carries the export, so the check refuses that config.
    const check_ffi_test_utils_absent_step = b.step(
        "check-ffi-test-utils-absent",
        "Prove the default FFI library has no test-utils relay-certificate skip export",
    );
    if (test_utils) {
        check_ffi_test_utils_absent_step.dependOn(&b.addFail(
            "check-ffi-test-utils-absent requires the default -Dtest_utils=false configuration",
        ).step);
    } else {
        const ffi_symbols_check = b.addSystemCommand(&.{
            "python3",
            "tools/check_ffi_symbols.py",
        });
        ffi_symbols_check.addArtifactArg(ffi_lib);
        ffi_symbols_check.addArg("--absent");
        ffi_symbols_check.addArg("iroh_endpoint_set_insecure_skip_relay_cert_verify");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_endpoint_create");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_endpoint_create_with_opts");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_endpoint_create_custom_relay_with_ca");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_endpoint_online");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_ffi_version");
        // Quiet-streams C calls (additive): present in the default library too.
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_send_stream_set_timeout_ms");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_send_stream_stopped");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_send_stream_write");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_recv_stream_set_timeout_ms");
        ffi_symbols_check.addArg("--present");
        ffi_symbols_check.addArg("iroh_connection_set_accept_timeout_ms");
        ffi_symbols_check.setCwd(b.path("."));
        ffi_symbols_check.has_side_effects = true;
        check_ffi_test_utils_absent_step.dependOn(&ffi_symbols_check.step);
    }

    // `zig build test-ffi` — FFI constructor regressions run against real
    // loopback wss relay fixtures through the C entrypoints under
    // builtin.is_test: the stable custom-relay constructor verifies system
    // roots (rejects the self-signed fixture relay); the additive explicit
    // local-dev anchor constructor accepts a relay chained to the supplied
    // fixture anchor and rejects an unrelated anchor. Zero collected tests is
    // a failure (counted from terminal-mode output, like test-tls-package).
    const ffi_tests_mod = b.createModule(.{
        .root_source_file = b.path("src/ffi/c_api_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    ffi_tests_mod.addImport("zig_iroh", root_mod);
    ffi_tests_mod.addImport("shared", shared_mod);
    ffi_tests_mod.addImport("build_options", ffi_build_options_module);
    const ffi_tests = b.addTest(.{ .root_module = ffi_tests_mod });
    const test_ffi_step = b.step(
        "test-ffi",
        "Run FFI constructor regressions (system roots vs explicit anchor; zero collected tests fails)",
    );
    {
        const ffi_run_check = b.addSystemCommand(&.{
            "sh",             "-eu", "-c",
            \\bin="$1"; min="$2"; need="$3"; cache="$4"
            \\out=$("$bin" --cache-dir="$cache" 2>&1) || { printf '%s\n' "$out"; exit 1; }
            \\count=$(printf '%s\n' "$out" | grep -Ec '^[0-9]+/[0-9]+ ' || true)
            \\printf 'test-ffi collected=%s min=%s\n' "$count" "$min"
            \\if [ "$count" -lt "$min" ]; then echo "FAIL: zero/too few test-ffi tests collected" >&2; printf '%s\n' "$out"; exit 1; fi
            \\if [ -n "$need" ]; then printf '%s\n' "$out" | grep -Fq "$need" || { echo "FAIL: expected named test missing: $need" >&2; printf '%s\n' "$out"; exit 1; }; fi
            \\echo "test-ffi OK: $count tests (min $min)"
            ,
            "test-ffi-check",
        });
        ffi_run_check.addArtifactArg(ffi_tests);
        ffi_run_check.addArg("4");
        ffi_run_check.addArg("ffi: local-dev explicit-anchor constructor accepts");
        ffi_run_check.addArg(b.cache_root.path orelse ".");
        ffi_run_check.setCwd(b.path("."));
        ffi_run_check.has_side_effects = true;
        test_ffi_step.dependOn(&ffi_run_check.step);
    }

    // FFI reap-as-drop unit proofs (design §8.3) run on every product's unit
    // suite; the projection flows use the same C ABI. FR3 B6: collection is
    // ungated on pico (noq-only cases carry comptime product guards).
    {
        const ffi_unit_tests = b.addTest(.{ .root_module = ffi_mod });
        const run_ffi_unit_tests = b.addRunArtifact(ffi_unit_tests);
        test_step.dependOn(&run_ffi_unit_tests.step);
        test_terminal_step.dependOn(&addTerminalTestRun(b, ffi_unit_tests).step);
    }

    // `zig build test-blobs-ffi` — stable FFI blob-buffer regressions
    // (length/query/undersized/exact/ranges/verification-failure/concurrent).
    // Compiles the c_api.zig export surface on every product (round 3 removed
    // the T2-7 picoquic-only close-reason accessors that used to block noq).
    const blob_ffi_tests_mod = b.createModule(.{
        .root_source_file = b.path("src/ffi/blob_ffi_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    blob_ffi_tests_mod.addImport("zig_iroh", root_mod);
    blob_ffi_tests_mod.addImport("shared", shared_mod);
    blob_ffi_tests_mod.addOptions("build_options", ffi_build_options);
    const blob_ffi_tests = b.addTest(.{ .root_module = blob_ffi_tests_mod });
    const test_blobs_ffi_step = b.step(
        "test-blobs-ffi",
        "Run stable FFI blob-buffer regressions (test-blobs-ffi)",
    );
    test_blobs_ffi_step.dependOn(&addTerminalTestRun(b, blob_ffi_tests).step);

    // `zig build test-all-mono-products` — the engine-coverage gate that
    // replaced `-Dproduct=default`. Every product is mono now, so no single
    // build compiles both engines; this re-invokes the build once per product
    // id so CI still exercises picoquic AND noq (and both TLS backends).
    // Nested `addSystemCommand` starts a fresh `zig build` that does NOT inherit
    // the outer `-j` (Zig 0.16 default = all cores). Cap each nested argv in
    // attached form (`-j<N>`): inherit `graph.max_jobs` when the outer invocation
    // passed `-j`, hard-cap at 4 (standing fence; same token `zig_build_guard`
    // emits). Chain the per-product steps so the outer job runner cannot launch
    // two fresh-cache product builds in parallel.
    const all_products_step = b.step(
        "test-all-mono-products",
        "Run `test` once per product id (both engines, both TLS backends)",
    );
    const nested_jobs_cap: u32 = @min(b.graph.max_jobs orelse 4, 4);
    const nested_jobs_flag = b.fmt("-j{d}", .{nested_jobs_cap});

    // `zig build test-projection` — informational Rust behavioral projection
    // over a native FFI library built with the test-utils option ON. A test
    // assertion's cargo exit is intentionally reported rather than propagated:
    // known reds are reconciled floor gaps, not promotion-gate failures. Each
    // invocation writes fresh per-test outcomes only after libtest reports its
    // result, so the reporter fails closed when cargo cannot compile or run a
    // registered test.
    //
    // X.509 FR4 (RULING-4 Required 1+3): the projection's endpoints dial
    // upstream `iroh::test_utils::run_relay_server()`'s self-signed relay, so
    // they need the test-utils-gated relay-certificate skip that upstream iroh
    // tests set via `CaTlsConfig::insecure_skip_verify()`. The `test_utils`
    // option is baked into `build_options` (one global value per graph), and
    // the default/release `ffi` artifact must stay skip-free, so this step
    // builds its OWN FFI library with `-Dtest_utils=true` into a private
    // prefix (nested build, jobs capped like `test-all-mono-products`) and
    // points cargo's `IROH_FFI_LIB_DIR` at that library.
    const projection_root = b.option([]const u8, "projection_root", "Path (relative to zig_iroh, or absolute) to the tree holding tools/ + docs/ for the test-projection gate; default '..' for the main checkout, set to the paired -root workspace for an isolated lane") orelse "..";
    const test_projection_ffi_prefix = b.pathFromRoot(".zig-cache/test-projection-ffi");
    const test_projection_ffi_build = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        b.fmt("-Dproduct={s}", .{product_name}),
        "-Dtest_utils=true",
        b.fmt("-Doptimize={s}", .{@tagName(optimize)}),
        b.fmt("-Ddeps_path={s}", .{deps_path}),
        nested_jobs_flag,
        "--prefix",
        test_projection_ffi_prefix,
        "ffi",
        "--summary",
        "all",
    });
    test_projection_ffi_build.setCwd(b.path("."));
    test_projection_ffi_build.has_side_effects = true;
    const projection_tests = b.addSystemCommand(&.{
        "sh",
        "-c",
        \\set -e
        \\execution_dir=.zig-cache/test-projection-execution
        \\rm -rf "$execution_dir"
        \\mkdir -p "$execution_dir"
        \\if ! env LD_LIBRARY_PATH="${IROH_FFI_LIB_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" cargo test --locked --manifest-path ${PROJECTION_ROOT}/tools/rust_behavioral_test_projection/Cargo.toml --test endpoint_projection --no-run; then
        \\  echo "test-projection: pre-build endpoint_projection --no-run failed." >&2
        \\  exit 1
        \\fi
        \\if ! env LD_LIBRARY_PATH="${IROH_FFI_LIB_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" cargo test --locked --manifest-path ${PROJECTION_ROOT}/tools/rust_behavioral_test_projection/Cargo.toml --test protocol_projection --no-run; then
        \\  echo "test-projection: pre-build protocol_projection --no-run failed." >&2
        \\  exit 1
        \\fi
        \\if ! env LD_LIBRARY_PATH="${IROH_FFI_LIB_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" cargo test --locked --manifest-path ${PROJECTION_ROOT}/tools/rust_behavioral_test_projection/Cargo.toml --test blobs_projection --no-run; then
        \\  echo "test-projection: pre-build blobs_projection --no-run failed." >&2
        \\  exit 1
        \\fi
        \\if ! env LD_LIBRARY_PATH="${IROH_FFI_LIB_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" cargo test --locked --manifest-path ${PROJECTION_ROOT}/tools/rust_behavioral_test_projection/Cargo.toml --test gossip_projection --no-run; then
        \\  echo "test-projection: pre-build gossip_projection --no-run failed." >&2
        \\  exit 1
        \\fi
        \\set +e
        \\cargo_status=0
        \\for test_name in endpoint_connect_close graceful_close endpoint_bidi_send_recv connect_multiple_alpn_negotiated endpoint_send_via_rust_test_utils_relay test_connect_self endpoint_relay_connect_loop endpoint_send_relay endpoint_two_direct_only endpoint_two_relay_only_becomes_direct endpoint_two_direct_add_relay endpoint_relay_map_change test_direct_addresses_no_qad_relay test_external_addr connect_multi_time test_custom_relay test_bind_addr_clear test_bind_addr_no_clear test_bind_addr_default test_bind_addr_nonzero_prefix test_bind_addr_badport test_bind_addr_badport_notrequired test_bind_addr_badport_default_notrequired test_bind_addr_badport_notrequired_no_other_transports test_bind_addr_prefix_len_0_not_default connect_via_relay_becomes_direct_and_sends_direct test_closed_endpoint_behaviour test_closed_endpoint_unpolled_accept_fut test_closed_endpoint_polled_accept_fut test_endpoint_online_add_relay test_endpoint_online_close test_0rtt test_0rtt_non_consecutive test_0rtt_after_server_restart test_paths_watcher test_shutdown test_accepting_remote_addr test_graceful_shutdown addr_retry addr_reject addr_ignore relay_reject relay_ignore addr_retry_then_validated relay_retry_then_validated blobs_smoke_mem tags_smoke_mem two_nodes_get_blobs_mem export_ranges_smoke_mem two_nodes_get_many_mem node_smoke_mem gossip_net_smoke gossip_change_alpn gossip_rely_on_gossip_address_lookup can_reconnect topic_stays_alive_after_sender_drop; do
        \\  output="$execution_dir/$test_name.log"
        \\  test_target=endpoint_projection
        \\  case "$test_name" in
        \\    test_shutdown|test_accepting_remote_addr|test_graceful_shutdown|addr_retry|addr_reject|addr_ignore|relay_reject|relay_ignore|addr_retry_then_validated|relay_retry_then_validated) test_target=protocol_projection ;;
        \\    blobs_smoke_mem|tags_smoke_mem|two_nodes_get_blobs_mem|export_ranges_smoke_mem|two_nodes_get_many_mem|node_smoke_mem) test_target=blobs_projection ;;
        \\    gossip_net_smoke|gossip_change_alpn|gossip_rely_on_gossip_address_lookup|can_reconnect|topic_stays_alive_after_sender_drop) test_target=gossip_projection ;;
        \\  esac
        \\  timeout 180s env LD_LIBRARY_PATH="${IROH_FFI_LIB_DIR}${LD_LIBRARY_PATH:+:${LD_LIBRARY_PATH}}" cargo test --locked --manifest-path ${PROJECTION_ROOT}/tools/rust_behavioral_test_projection/Cargo.toml --test "$test_target" "$test_name" -- --exact --test-threads=1 >"$output" 2>&1
        \\  status="$?"
        \\  cat "$output"
        \\  if grep -Fq "test $test_name ... " "$output"; then
        \\    if [ "$status" -eq 0 ]; then printf 'passed\n' > "$execution_dir/$test_name"; else printf 'failed\n' > "$execution_dir/$test_name"; fi
        \\  fi
        \\  if [ "$status" -ne 0 ]; then cargo_status="$status"; fi
        \\done
        \\set -e
        \\python3 ${PROJECTION_ROOT}/tools/rust_behavioral_test_projection/report_reconciliation.py ${PROJECTION_ROOT}/docs/product/bench/projection-reconciliation.yaml "$execution_dir"
        \\echo "test-projection: cargo test exit ${cargo_status} is informational only after every registered test reports a fresh result."
        \\exit 0
        ,
    });
    projection_tests.setCwd(b.path("."));
    projection_tests.setEnvironmentVariable("CARGO_TARGET_DIR", ".zig-cache/test-projection-rust-target");
    projection_tests.setEnvironmentVariable("IROH_FFI_LIB_DIR", b.pathJoin(&.{ test_projection_ffi_prefix, "lib" }));
    projection_tests.setEnvironmentVariable("PROJECTION_ROOT", projection_root);
    projection_tests.step.dependOn(&test_projection_ffi_build.step);
    const test_projection_step = b.step(
        "test-projection",
        "INFORMATIONAL: run reconciled Rust behavioral tests against the test-utils FFI library",
    );
    test_projection_step.dependOn(&projection_tests.step);

    var prev_product_step: ?*std.Build.Step = null;
    inline for (@typeInfo(products.Id).@"enum".fields) |field| {
        const per_product = b.addSystemCommand(&.{
            b.graph.zig_exe,
            "build",
            nested_jobs_flag,
            "-Dproduct=" ++ field.name,
            "test",
        });
        per_product.setCwd(b.path("."));
        per_product.has_side_effects = true;
        if (prev_product_step) |prev| per_product.step.dependOn(prev);
        prev_product_step = &per_product.step;
        all_products_step.dependOn(&per_product.step);
    }

    // Same nested product matrix as `test-all-mono-products`, but each inner
    // build runs `test-terminal` so a listen-protocol abort cannot mask a fail.
    const all_products_terminal_step = b.step(
        "test-all-mono-products-terminal",
        "Run `test-terminal` once per product id (discriminating, no --listen=-)",
    );
    var prev_terminal_product_step: ?*std.Build.Step = null;
    inline for (@typeInfo(products.Id).@"enum".fields) |field| {
        const per_product = b.addSystemCommand(&.{
            b.graph.zig_exe,
            "build",
            nested_jobs_flag,
            "-Dproduct=" ++ field.name,
            "test-terminal",
        });
        per_product.setCwd(b.path("."));
        per_product.has_side_effects = true;
        if (prev_terminal_product_step) |prev| per_product.step.dependOn(prev);
        prev_terminal_product_step = &per_product.step;
        all_products_terminal_step.dependOn(&per_product.step);
    }

    // `zig build check-32bit` — 32-bit portability gate. Compiles AtomicU64 for
    // x86-linux-musl in-graph, compiles the shared UDP ancillary-data module
    // (src/shared/transport/udp_cmsg.zig) for x86_64-linux-gnux32 in-graph
    // (compile-only, fix round 7 item 3), then nested-invokes `package-compile`
    // for noq-zigtls (no C engines) at x86-linux-musl and riscv32-linux-musl.
    // Discriminating control (raw `std.atomic.Value(u64)` MUST fail on this
    // target):
    //   zig test -target x86-linux-musl tools/atomic_u64_32bit_control.zig
    //
    // GNU x32 (x86_64-linux-gnux32): the FULL `package-compile` is NOT a gate
    // step: the noq product test roots compile there (fix round 6 item 1 added
    // the old-payload-16 + reserved-conversion 144/176 sizing branch, verified
    // 9/11 package-compile steps), but `package-compile` also compiles the
    // tls-zigtls/zigtls unit root, which fails in the pinned Zig 0.16.0 stdlib
    // x32 syscall shim (std/os/linux.zig:1161,1454,1665;
    // std/os/linux/x32.zig:69; syscalls.X32 has no `llseek`) — unrelated
    // porting, so a full gnux32 step would be a RED gate for an upstream-stdlib
    // gap (Recorded in FIXROUND-6.md). Fix round 7 item 3 closes the sizeable
    // part of that gap without touching stdlib/picotls: the shared transport
    // root's udp_cmsg test binary is compiled (not run) for gnux32 below, which
    // executes the native comptime layout assertions (144/176) and compiles
    // the sizing/classification table tests on that target.
    const check_32bit = b.step(
        "check-32bit",
        "Compile noq-zigtls + AtomicU64 for x86-linux-musl and riscv32-linux-musl, and UDP cmsg for x86_64-linux-gnux32 (32-bit portability gate)",
    );
    const x86_linux_musl = b.resolveTargetQuery(.{
        .cpu_arch = .x86,
        .os_tag = .linux,
        .abi = .musl,
    });
    const atomic_u64_32_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/atomic_u64.zig"),
        .target = x86_linux_musl,
        .optimize = optimize,
    });
    const atomic_u64_32_test = b.addTest(.{
        .name = "atomic-u64-x86-linux-musl",
        .root_module = atomic_u64_32_mod,
    });
    check_32bit.dependOn(&atomic_u64_32_test.step);
    // RULING-6 item 3 (A F3): compile-only GNU x32 check of the shared UDP
    // ancillary-data module. Its native comptime layout assertions (old
    // timespec payload 16 + reserved conversion -> required 144 / space 176)
    // and its classification/sizing table tests only compile on that target;
    // without this step a round-5-class regression of the old-payload-16
    // branch would be invisible to the gate. E8 mutation (removing that
    // branch) makes this step RED at comptime.
    const x86_64_linux_gnux32 = b.resolveTargetQuery(.{
        .cpu_arch = .x86_64,
        .os_tag = .linux,
        .abi = .gnux32,
    });
    const udp_cmsg_gnux32_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/transport/udp_cmsg.zig"),
        .target = x86_64_linux_gnux32,
        .optimize = optimize,
        // Link libc (as the product modules do) so the test runner's std.Io
        // path does not reach the pinned 0.16.0 stdlib x32 raw-syscall shim
        // (std/os/linux.zig:1161,1454,1665), which is unrelated to udp_cmsg.
        .link_libc = true,
    });
    const udp_cmsg_gnux32_test = b.addTest(.{
        .name = "udp-cmsg-x86_64-linux-gnux32",
        .root_module = udp_cmsg_gnux32_mod,
    });
    check_32bit.dependOn(&udp_cmsg_gnux32_test.step);
    const check_32bit_product = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        nested_jobs_flag,
        "-Dproduct=noq-zigtls",
        "-Dtarget=x86-linux-musl",
        "package-compile",
    });
    check_32bit_product.setCwd(b.path("."));
    check_32bit_product.has_side_effects = true;
    check_32bit.dependOn(&check_32bit_product.step);
    // RULING-4 item 1e: riscv32-linux-musl compiles the noq product without
    // unrelated porting, so it is part of the 32-bit portability gate (its
    // old-timespec payload is two 32-bit kernel longs while Zig's
    // linux.timespec is two i64 — the ABI the round-4 predicate misclassified).
    const check_32bit_riscv32_product = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        nested_jobs_flag,
        "-Dproduct=noq-zigtls",
        "-Dtarget=riscv32-linux-musl",
        "package-compile",
    });
    check_32bit_riscv32_product.setCwd(b.path("."));
    check_32bit_riscv32_product.has_side_effects = true;
    check_32bit.dependOn(&check_32bit_riscv32_product.step);

    // `zig build check-pico-32bit` — picoquic-picotls 32-bit rejection gate.
    // The pico engine/token boundary (`src/engine-picoquic/transport/
    // slot_token.zig`) carries a comptime 64-bit pointer-width assertion. The
    // full pico product graph cannot cross-compile its C dependency for
    // x86-linux-musl (picotls needs openssl headers for that target), so this
    // gate compiles the C-free token boundary module directly with
    // `-Dproduct=picoquic-picotls -Dtarget=x86-linux-musl` and requires the
    // compiler to reject it on the NAMED assertion (a successful compile, or a
    // failure without that assertion text, fails the gate).
    const pico_token_check_mod = b.createModule(.{
        .root_source_file = b.path("src/engine-picoquic/transport/slot_token.zig"),
        .target = target,
        .optimize = optimize,
    });
    const pico_token_check_obj = b.addObject(.{
        .name = "pico-slot-token-compile",
        .root_module = pico_token_check_mod,
    });
    const pico_token_compile_step = b.step(
        "pico-slot-token-compile",
        "Compile-only pico slot token boundary for the selected target (32-bit rejection gate leg)",
    );
    pico_token_compile_step.dependOn(&pico_token_check_obj.step);

    const check_pico_32bit_run = b.addSystemCommand(&.{
        "python3",
        "scripts/check_pico_32bit.py",
        b.graph.zig_exe,
        nested_jobs_flag,
    });
    check_pico_32bit_run.setCwd(b.path("."));
    check_pico_32bit_run.has_side_effects = true;
    const check_pico_32bit_step = b.step(
        "check-pico-32bit",
        "Prove picoquic-picotls rejects a 32-bit configuration on the named 64-bit pointer-width assertion",
    );
    check_pico_32bit_step.dependOn(&check_pico_32bit_run.step);

    // S7 closure guard: the named-module assertions in createSeamModules cover
    // build wiring; this source lint catches forbidden direct imports that
    // bypass that table and would let shared depend on an engine or legacy.
    const module_closure_check = b.addSystemCommand(&.{
        "python3",
        "scripts/check_module_closure.py",
    });
    module_closure_check.setCwd(b.path("."));
    const module_closure_step = b.step(
        "check-module-closure",
        "Assert shared imports neither an engine nor the retired legacy module",
    );
    module_closure_step.dependOn(&module_closure_check.step);

    // Io.async may run inline, deadlocking long-lived workers at low CPU counts.
    const async_check = b.addSystemCommand(&.{ "python3", "scripts/check_no_async_loops.py" });
    async_check.setCwd(b.path("."));
    const async_step = b.step("check-no-async-loops", "Reject inline-capable async launches outside test blocks");
    async_step.dependOn(&async_check.step);
    test_step.dependOn(async_step);

    // Secret-format redaction lint: Zig 0.16 invokes a custom format() ONLY
    // for `{f}`; `{}`/`{any}` format structurally and would dump secret
    // material (SecretKey's union wrap defends that one type, nothing else).
    // Fails on any structural placeholder fed a secret-bearing expression;
    // the convention + gate are documented in
    // the guidance docs. Self-test (RED/GREEN
    // fixtures): `python3 scripts/check_secret_format_redaction.py --selftest`.
    const secret_format_redaction_check = b.addSystemCommand(&.{
        "python3",
        "scripts/check_secret_format_redaction.py",
    });
    secret_format_redaction_check.setCwd(b.path("."));
    const secret_format_redaction_step = b.step(
        "check-secret-format-redaction",
        "Reject {}/{any} structural formatting of secret-bearing values",
    );
    secret_format_redaction_step.dependOn(&secret_format_redaction_check.step);
    test_step.dependOn(&secret_format_redaction_check.step);

    // `zig build -Dproduct=<id> check-product-linkmap` — steering guardrail
    // (component-repo restructure). For a NO-native-C product (no picoquic AND
    // no picotls, e.g. noq-zigtls) the unit-test binary MUST NOT link libcrypto;
    // this fails the build if it does. For products that legitimately link
    // libcrypto it is a no-op (N/A). Complements the manual `ldd` proof.
    const linkmap_step = b.step(
        "check-product-linkmap",
        "Assert a no-native-C product (e.g. noq-zigtls) links no libcrypto",
    );
    if (need_picotls) {
        const linkmap_na = b.addSystemCommand(&.{ "sh", "-c", "echo \"check-product-linkmap: N/A for product '$0' (links libcrypto by design)\"", product_name });
        linkmap_step.dependOn(&linkmap_na.step);
    } else {
        const linkmap_check = b.addSystemCommand(&.{
            "sh",         "-c",
            \\if ldd "$1" | grep -qi crypto; then
            \\  echo "check-product-linkmap FAIL: product '$0' links libcrypto but must not" >&2
            \\  ldd "$1" | grep -i crypto >&2
            \\  exit 1
            \\fi
            \\echo "check-product-linkmap OK: product '$0' links no libcrypto"
            ,
            product_name,
        });
        linkmap_check.addArtifactArg(unit_tests);
        linkmap_step.dependOn(&linkmap_check.step);
    }

    const native_leaks_step = b.step(
        "check-product-native-leaks",
        "Assert product binaries do not leak disabled native engine/TLS symbols",
    );

    // Focused transport stability gates for the S2/S4 real-QUIC paths.
    // FR1 (K2): old filters matched ZERO tests (legacy tests retired); the
    // retargeted shared-module endpoint tests drive the product engine over
    // real UDP: S2 = loopback connect/accept + bi stream, S4 = relay fallback
    // bi stream. regression H1/H3: one filtered gate = one helper call.
    const s2_transport_step = addFilteredTestStep(b, shared_mod, "test-transport-s2", "Run focused S2 real-QUIC transport test", &.{"Endpoint connectById merges composed address-lookup services over a real loopback"});
    const s4_transport_step = addFilteredTestStep(b, shared_mod, "test-transport-s4", "Run focused S4 relay fallback transport test", &.{"Endpoint connectById falls back to relay when the direct path fails"});
    const transport_stability_step = b.step("test-transport-stability", "Run focused S2/S4 transport stability tests");
    transport_stability_step.dependOn(s2_transport_step);
    transport_stability_step.dependOn(s4_transport_step);

    // G2 greenfield endpoint lifecycle tests (transport/endpoint.zig) live in the
    // selected ENGINE module. FR2: re-pointed from root_mod (which collected ZERO
    // tests: named module imports are separate modules) to seam.engine. On the
    // picoquic engine this is the G2 endpoint lifecycle subset; on noq it is the
    // frame/connection G2 unit tests (fast, real, nonzero on every product).
    _ = addFilteredTestStep(b, seam.engine, "test-endpoint-g2", "Run G2-prefixed selected-engine tests (picoquic: greenfield endpoint lifecycle; noq: frame/connection G2 codecs)", &.{"G2:"});
    // noq connection-ID lifecycle tests: engine CID table / loss records /
    // retirement queue (connection.zig) and transport slot-reuse registration
    // (transport_noq.zig), all named with the "CID:" prefix.
    const cid_step = b.step("test-cid", "Run noq connection-ID lifecycle tests (CID: prefix)");
    if (product.noq) {
        addFilteredTestDependency(b, cid_step, seam.engine, "test-cid", &.{"CID:"});
    } else {
        cid_step.dependOn(&b.addFail("test-cid requires a NOQ product").step);
    }
    // online() worker-limit gates (std.Io.Threaded async_limit 0 then 1): online
    // returns, publishes, the republish / portmapper loops run on workers, and
    // close stops them. Fails loud through a watchdog instead of hanging.
    _ = addFilteredTestStep(b, shared_mod, "test-online-async-limit", "Run online() worker-limit (async_limit 0/1) hang gates", &.{"online async-limit"});
    const fr3_r2_step = addFilteredTestStep(b, shared_mod, "test-fr3-r2", "Run FR3 R2 close tests (filter: FR3 R2)", &.{"FR3 R2"});
    if (product.picoquic) addFilteredTestDependency(b, fr3_r2_step, seam.engine, "test-fr3-r2-engine", &.{"FR3 R2"});
    _ = addFilteredTestStep(b, shared_mod, "test-fr3-b", "Run FR3 fault-B racing-online tests (filter: FR3 B)", &.{"FR3 B"});
    _ = addFilteredTestStep(b, shared_mod, "test-fr3-r6", "Run FR3 R6 two-phase close tests (filter: FR3 R6)", &.{"FR3 R6"});
    _ = addFilteredTestStep(b, shared_mod, "test-fr3-r7", "Run FR3 R7 lifetime slot tests (filter: FR3 R7)", &.{"FR3 R7"});
    _ = addFilteredTestStep(b, shared_mod, "test-upnp-deadline", "Run UPnP deadline tests", &.{"UPnP deadline:"});
    _ = addFilteredTestStep(b, shared_mod, "test-relaysend", "Run relay send queue tests (filter: relay-send:)", &.{"relay-send:"});
    _ = addFilteredTestStep(b, shared_mod, "test-relay-redial", "Run relay redial tests (filter: relay-redial:)", &.{"relay-redial:"});
    // Net faults: a stranger's source port 0 / a refused send must never stop
    // the program or the server (filter: net-faults:).
    const net_faults_step = b.step("test-net-faults", "Run net-faults tests (filter: net-faults:)");
    if (product.noq) {
        addFilteredTestDependency(b, net_faults_step, seam.engine, "test-net-faults", &.{"net-faults:"});
    } else {
        net_faults_step.dependOn(&b.addFail("test-net-faults requires a NOQ product").step);
    }
    addFilteredTestDependency(b, net_faults_step, shared_mod, "test-net-faults-shared", &.{"net-faults:"});
    // The bounded address-text parser is hosted by the std-only x509_validation
    // module (a file may belong to only one module of a compilation).
    addFilteredTestDependency(b, net_faults_step, x509_validation_mod, "test-net-faults-ip-text", &.{"net-faults:"});
    // FR2: noq-only engine suites — gate the product so the other product does
    // not silently run a zero-test filtered binary (the configure-time check
    // below would reject the empty match anyway; this gives the named product
    // requirement instead of a bare filter failure).
    const pre_handshake_step = b.step("test-pre-handshake-1rtt", "Run noq pre-handshake 1-RTT gate tests");
    if (product.noq) {
        addFilteredTestDependency(b, pre_handshake_step, seam.engine, "test-pre-handshake-1rtt", &.{"P1RTT:"});
    } else {
        pre_handshake_step.dependOn(&b.addFail("test-pre-handshake-1rtt requires a NOQ product").step);
    }
    // S2 multipath: focused engine tests (filters: "S2b:", "S2c:", "S2d:",
    // "S2e:", "S3b:", "S3c:" + the S1 frame vector test that carries the four-byte path-number
    // regression vector).
    const multipath_step = b.step("test-noq-multipath", "Run noq multipath S2/S3b/S3c tests (filters: S2b:, S2c:, S2d:, S2e:, S3b:, S3c:, S1 path table, S1 multipath frame vectors)");
    if (product.noq) {
        addFilteredTestDependency(b, multipath_step, seam.engine, "test-noq-multipath", &.{ "S2b:", "S2c:", "S2d:", "S2e:", "S3b:", "S3c:", "S1 path table", "S1 multipath frame vectors" });
    } else {
        multipath_step.dependOn(&b.addFail("test-noq-multipath requires a NOQ product").step);
    }
    const noq_ecn_step = b.step("test-noq-ecn", "Run noq ECN authenticated-per-packet / per-space tests");
    if (product.noq) {
        addFilteredTestDependency(b, noq_ecn_step, seam.engine, "test-noq-ecn", &.{ "ECN:", "ingestEcn:" });
    } else {
        noq_ecn_step.dependOn(&b.addFail("test-noq-ecn requires a NOQ product").step);
    }
    // noq long-header DCID routing repros: unit tests in the peerless engine
    // root plus the relay re-label repro in the collected socket harness. The
    // public step re-invokes with collection enabled (same pattern as
    // test-noq-real-socket-harness) and filters on the "DCID:" prefix.
    const noq_dcid_routing_step = b.step(
        "test-noq-dcid-routing",
        "Run noq long-header DCID routing repro tests (unit + relay)",
    );
    if (product.noq) {
        if (collect_noq_socket_harness) {
            const dcid_routing_filters: []const []const u8 = &.{"DCID:"};
            const dcid_routing_tests = b.addTest(.{
                .root_module = seam.engine,
                .filters = dcid_routing_filters,
            });
            const run_dcid_routing_tests = b.addRunArtifact(dcid_routing_tests);
            wireFilteredRun(b, noq_dcid_routing_step, seam.engine, "test-noq-dcid-routing", dcid_routing_filters, &run_dcid_routing_tests.step);
        } else {
            const run_collected_dcid = b.addSystemCommand(&.{
                b.graph.zig_exe,
                "build",
                b.fmt("-Dproduct={s}", .{product_name}),
                "-Dcollect_noq_socket_harness=true",
                b.fmt("-Dnoq_multipath={}", .{noq_multipath}),
                b.fmt("-Dnoq_nat={}", .{noq_nat}),
                "test-noq-dcid-routing",
                "--summary",
                "all",
            });
            run_collected_dcid.setCwd(b.path("."));
            run_collected_dcid.has_side_effects = true;
            noq_dcid_routing_step.dependOn(&run_collected_dcid.step);
        }
    } else {
        const dcid_routing_unsupported = b.addFail("test-noq-dcid-routing requires a NOQ product");
        noq_dcid_routing_step.dependOn(&dcid_routing_unsupported.step);
    }
    // Pre-handshake incoming-filter tests live in the selected engine: picoquic
    // in engine-picoquic/connection/incoming_filter.zig + endpoint.zig, noq in
    // engine-noq/transport_noq.zig ("IncomingFilter ..."). FR2: filters are
    // product-specific because the two engines name the tests differently; the
    // old pico-only filter set matched ZERO tests on both noq products.
    const incoming_filter_step = b.step("test-incoming-filter", "Run selected-engine pre-handshake incoming-filter tests");
    const incoming_filter_filters: []const []const u8 = if (product.picoquic)
        &.{
            "incoming filter",
            "filtered reject",
            "filtered always-retry",
            "filtered ignore",
        }
    else
        &.{
            "IncomingFilter reject sends Initial CONNECTION_REFUSED before handshake",
            "IncomingFilter ignore drops first flight silently",
            "IncomingFilter retry issues Retry for unvalidated",
            "IncomingFilter accept allows normal connection minting",
        };
    addFilteredTestDependency(b, incoming_filter_step, seam.engine, "test-incoming-filter", incoming_filter_filters);

    // K2 FR2 retirement: test-vc-carryover named three tests that existed only
    // in the retired legacy src/transport/quic.zig endpoint ("recvReader
    // survives peer stream reset", "two dials keep isolated magicsock
    // path state", "lockPump acquires under contention with bounded
    // backoff"). None exists anywhere in the current tree, and the code paths
    // were restructured (actor-loop endpoint serialization, per-connection
    // magicsock state). Successor coverage lives in the engine suites collected
    // by `test` (e.g. "G2: greenfield recvReader survives peer stream reset
    // without process abort", "G2: concurrent callers on one endpoint are
    // serialized by the loop"). The step and its floor row are deleted
    // (FIXROUND-2.md item 1).

    // stream-r3 S0 baseline: one filtered step for the round-3 stream-lifecycle
    // tests (common "stream-r3" prefix across engine, shared, and FFI modules).
    const stream_r3_step = b.step("test-stream-r3", "Run the stream-r3 S0 stream-lifecycle tests (filter: stream-r3)");
    stream_r3_step.dependOn(addFilteredTestStep(b, seam.engine, "test-stream-r3-engine", "stream-r3 engine tests", &.{"stream-r3"}));
    stream_r3_step.dependOn(addFilteredTestStep(b, shared_mod, "test-stream-r3-shared", "stream-r3 shared tests", &.{"stream-r3"}));
    {
        const stream_r3_ffi_tests = b.addTest(.{ .root_module = ffi_mod, .filters = &.{"stream-r3"} });
        const run_stream_r3_ffi = b.addRunArtifact(stream_r3_ffi_tests);
        stream_r3_step.dependOn(&run_stream_r3_ffi.step);
    }

    // picoend: picoquic stream/dial end-semantics lane (new tests plus the
    // updated pins). Quick-slot friendly.
    const picoend_step = b.step("test-picoend", "Run the picoquic stream/dial end-semantics tests");
    if (product.picoquic) picoend_step.dependOn(addFilteredTestStep(b, seam.engine, "test-picoend-engine", "picoend engine tests", &.{
        "picoend",
        "incoming filter reject never establishes",
        "G2: greenfield recvReader survives peer stream reset",
        "G2: receive-stall timeout",
        "FR3 R2 a closed endpoint refuses new connections",
        "CHAR greenfield: cross-identity dial rejected",
        "configured picoquic connection cap exceeds 128",
        "S3b pico stale token after slot reuse",
    }));
    picoend_step.dependOn(addFilteredTestStep(b, shared_mod, "test-picoend-shared", "picoend shared tests", &.{"picoend"}));
    picoend_step.dependOn(addFilteredTestStep(b, ffi_mod, "test-picoend-ffi", "picoend ffi tests", &.{"FR3 R345 blocked recv read ends promptly on endpoint close"}));

    // pico-relay: a relayed datagram is tied to the exact connection that
    // took it (two connections from one node, no binding on no-connection
    // datagrams, a flood of first flights must not break the endpoint).
    _ = if (product.picoquic)
        addFilteredTestStep(b, seam.engine, "test-pico-relay", "Run the picoquic relay-peer binding proofs (filter: pico-relay:)", &.{"pico-relay:"})
    else
        &b.addFail("test-pico-relay requires -Dproduct=picoquic-picotls").step;

    // Quiet streams (part 1): exactly the new wait-limit tests on the product
    // that is built — the selected engine's quiet tests, the C API timeout
    // setters, and the blobs service wait limit. A filter that matches nothing
    // fails at configure (addFilteredTestStep).
    {
        const quiet_step = b.step("test-quiet", "Run the quiet-streams part-1 tests (engine, C API, blobs)");
        if (product.noq) {
            quiet_step.dependOn(addFilteredTestStep(b, seam.engine, "test-quiet-engine", "quiet-streams engine tests", &.{"quiet-streams:"}));
        } else {
            quiet_step.dependOn(addFilteredTestStep(b, seam.engine, "test-quiet-engine", "quiet-streams engine tests", &.{"picoend Q"}));
        }
        quiet_step.dependOn(addFilteredTestStep(b, shared_mod, "test-quiet-shared", "quiet streams blobs service limit test", &.{"quiet streams: a blobs service"}));
        quiet_step.dependOn(addFilteredTestStep(b, ffi_mod, "test-quiet-ffi", "quiet streams C API tests", &.{"quiet streams C API:"}));
    }

    // FR3 R1 focused step: entry-helper scan plus the three deferred-reap
    // proofs (recv stream, blob store, gossip node). Quick-slot friendly.
    _ = addFilteredTestStep(b, ffi_mod, "test-fr3-r1", "Run FR3 R1 lifetime tests (filter: FR3 R1)", &.{"FR3 R1"});
    _ = addFilteredTestStep(b, ffi_mod, "test-fr3-r345", "Run FR3 R3/R4/R5 callback+serving tests (filter: FR3 R345)", &.{"FR3 R345"});
    const fr3_r10_step = b.step("test-fr3-r10", "Run the default peer policy tests (facade and C constructors)");
    fr3_r10_step.dependOn(addFilteredTestStep(b, shared_mod, "test-fr3-r10-shared", "Facade default peer policy test", &.{"FR3 R10"}));
    fr3_r10_step.dependOn(addFilteredTestStep(b, ffi_mod, "test-fr3-r10-ffi", "C constructors' peer policy test", &.{"FFI endpoint constructors"}));

    // FR3 step-1 focused step: double-reap proofs, serve-box race, gate
    // isolation. Quick-slot friendly.
    const fr3_s1_step = b.step("test-fr3-s1", "Run FR3 step-1 lifetime tests (filter: FR3 S1)");
    fr3_s1_step.dependOn(addFilteredTestStep(b, ffi_mod, "test-fr3-s1-ffi", "FR3 S1 FFI tests", &.{"FR3 S1"}));

    // Dedicated pico slot-table capacity/generation target (isolated binary:
    // the send/recv slot tables are process-wide, so these >65,536-live-slot
    // controls must not share a process with the ordinary engine tests).
    const pico_slot_table_step = b.step(
        "test-pico-slot-table",
        "Run the dedicated picoquic slot-table capacity/generation tests (isolated process)",
    );
    if (product.picoquic) {
        const slot_table_test_mod = b.createModule(.{
            .root_source_file = b.path("src/engine-picoquic/transport/slot_table_tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        slot_table_test_mod.addImport("engine", seam.engine);
        slot_table_test_mod.addImport("shared", shared_mod);
        slot_table_test_mod.addImport("transport", door_mod);
        slot_table_test_mod.addImport("build_options", build_options_module);
        const slot_table_tests = b.addTest(.{ .root_module = slot_table_test_mod });
        const run_slot_table_tests = b.addRunArtifact(slot_table_tests);
        pico_slot_table_step.dependOn(&run_slot_table_tests.step);
    } else {
        const pico_slot_table_unsupported = b.addFail(
            "test-pico-slot-table requires -Dproduct=picoquic-picotls",
        );
        pico_slot_table_step.dependOn(&pico_slot_table_unsupported.step);
    }

    // Opt-in full-fill leg: re-invokes this build with the
    // `-Dpico_slot_table_full_fill=true` option so the 16,777,216-live-slot
    // test runs on the CI host only (about 1.3 GB RSS; never a routine gate).
    const pico_slot_table_full_fill_run = b.addSystemCommand(&.{
        b.graph.zig_exe,
        "build",
        nested_jobs_flag,
        "-Dproduct=picoquic-picotls",
        "-Dpico_slot_table_full_fill=true",
        "test-pico-slot-table",
        "--summary",
        "all",
    });
    pico_slot_table_full_fill_run.setCwd(b.path("."));
    pico_slot_table_full_fill_run.has_side_effects = true;
    const pico_slot_table_full_fill_step = b.step(
        "test-pico-slot-table-full-fill",
        "Run the opt-in 16,777,216-live-slot full-fill pico slot-table test (about 1.3 GB; CI host only)",
    );
    pico_slot_table_full_fill_step.dependOn(&pico_slot_table_full_fill_run.step);

    // GAP-1 throwaway: compile-only F5/F6/F9 runtime-repro binary. NOT a
    // dependency of `test` — the tests SkipZigTest unless IROH_UAF_REPRO is set,
    // and the sketches are expected to crash / splice / double-free.
    if (product.noq) {
        const uaf_repro_filters: []const []const u8 = &.{
            "REPRO-F5:",
            "REPRO-F6:",
            "REPRO-F9:",
        };
        const uaf_repro_tests = b.addTest(.{
            .root_module = seam.engine,
            .filters = uaf_repro_filters,
        });
        const install_uaf = b.addInstallArtifact(uaf_repro_tests, .{
            .dest_sub_path = "uaf-runtime-repro",
        });
        const uaf_step = b.step(
            "uaf-runtime-repro",
            "Compile throwaway F5/F6/F9 UAF runtime-repro test binary (NOT part of zig build test)",
        );
        wireFilteredRun(b, uaf_step, seam.engine, "uaf-runtime-repro", uaf_repro_filters, &install_uaf.step);
    }

    // Protocol accept-path tests (Router accept/on_accepting/reaping). Focused
    // target for the poll-with-timeout flake-hardening gate (N>=20 reruns).
    // Fork-isolation S3: protocol.zig moved to shared/ — its tests are
    // collected by the SHARED module, so this step filters shared_mod.
    _ = addFilteredTestStep(b, shared_mod, "test-protocol-accept", "Run protocol accept-path tests", &.{
        "ProtocolHandler.on_accepting",
        "router serves the registered ALPN",
        "router serves two distinct ALPNs",
        "router reaps completed handler threads",
    });

    // Transport characterization belongs to the extracted picoquic engine;
    // filter its OWN test root so the moved tests remain collected (P5).
    const char_greenfield_step: *std.Build.Step = if (product.picoquic)
        addFilteredTestStep(b, seam.engine, "test-transport-char-greenfield", "Run the transport characterization suite against the greenfield backend", &.{"CHAR greenfield"})
    else
        &b.addFail("test-transport-char requires -Dproduct=picoquic-picotls").step;

    const char_step = b.step("test-transport-char", "Run the full transport characterization suite");
    char_step.dependOn(char_greenfield_step);
    // FR2: deleted the orphan `test-one` step (description "one", root_mod
    // filter "CHAR greenfield: bi echo" — matched ZERO tests in root_mod and is
    // not in the regression floor; the real test is in engine-picoquic and is
    // collected by test-transport-char's "CHAR greenfield" filter).

    // Peer-initiated stream-limit parity repro (backlog P1): a client's N-th
    // peer-opened uni/bidi stream must be legal, N+1 still rejected with 0x4.
    _ = if (product.picoquic)
        addFilteredTestStep(b, seam.engine, "test-picoquic-stream-limit", "Run the picoquic peer stream-limit parity repro tests", &.{"PICOQUIC stream limit:"})
    else
        &b.addFail("test-picoquic-stream-limit requires -Dproduct=picoquic-picotls").step;

    // Own-key probe (pico-key-of-one-handshake-checked-in-another): X dials Y
    // while Z dials X from two threads, roles rotate, both ends of every
    // connection report the real peer key. Quick-slot friendly at low rounds.
    _ = if (product.picoquic)
        addFilteredTestStep(b, seam.engine, "test-pico-own-key", "Run the picoquic own-key probe (filter: pico-own-key:)", &.{"pico-own-key:"})
    else
        &b.addFail("test-pico-own-key requires -Dproduct=picoquic-picotls").step;

    // F13 QAD client vs a real Zig QAD server. zigtls is product-pinned, so run
    // this under `-Dproduct=noq-zigtls` (mode gated below). FR2: the tests live
    // in the ENGINE module (engine-noq/qad.zig), not root_mod; filters match both
    // the happy-path observe test and the wrong-trust mutation-red control
    // (prefix "F13 QAD client"). They SkipZigTest unless zigtls is enabled, so
    // the step addFails on non-zigtls products instead of running skips.
    const qad_client_step = b.step(
        "test-qad-client",
        "Run the QAD Client-vs-Zig-QAD-Server address-discovery tests (use -Dproduct=noq-zigtls)",
    );
    if (product.noq and zigtls_enabled) {
        addFilteredTestDependency(b, qad_client_step, seam.engine, "test-qad-client", &.{"F13 QAD client"});
    } else {
        qad_client_step.dependOn(&b.addFail("test-qad-client requires -Dproduct=noq-zigtls (the F13 QAD tests SkipZigTest on non-zigtls products)").step);
    }

    // Certificate-validation production matrix (chain/hostname/trust/OCSP
    // positive+negative+mutation-red on the real QAD X.509 path). FR2: tests live
    // in engine-noq/qad.zig; zigtls-pinned like test-qad-client.
    const cert_matrix_step = b.step(
        "test-cert-val-matrix",
        "Run the X.509 cert-validation production matrix (use -Dproduct=noq-zigtls)",
    );
    if (product.noq and zigtls_enabled) {
        addFilteredTestDependency(b, cert_matrix_step, seam.engine, "test-cert-val-matrix", &.{"cert-matrix:"});
    } else {
        cert_matrix_step.dependOn(&b.addFail("test-cert-val-matrix requires -Dproduct=noq-zigtls (the cert-matrix tests SkipZigTest on non-zigtls products)").step);
    }

    // Multi-relay map probe gate (relay-multi-relay-map-config mutation-red).
    // Fork-isolation S3: the test lives in endpoint.zig, now in shared/.
    _ = addFilteredTestStep(
        b,
        shared_mod,
        "test-multi-relay-map",
        "Run multi-relay map selection/probe gate (dead-first → live-second)",
        &.{"online probes past a dead first relay to a live second"},
    );

    // Pkarr publication lifecycle + relay publication controls
    // (core-pkarr-address-lookup-provider): TTL observed on the wire record,
    // relay-only filter default, republish-on-interval vs far-interval-stale,
    // plus the two endpoint publish gates they compose with.
    // Fork-isolation S3: these tests live in endpoint.zig, now in shared/.
    _ = addFilteredTestStep(
        b,
        shared_mod,
        "test-pkarr-publish-controls",
        "Run pkarr publish controls + republish lifecycle gates",
        &.{
            "Endpoint.online pkarr publish controls",
            "Endpoint.online pkarr republish",
            "Endpoint.online custom + local pkarr publishes relay-only record",
            "Endpoint.online publishes advertised external addresses via pkarr",
        },
    );

    // Frame-by-frame audit tag density + version gates. FR2: the test lives in
    // shared/relay/proto.zig — collected by shared_mod, not root_mod.
    _ = addFilteredTestStep(
        b,
        shared_mod,
        "test-relay-frame-audit",
        "Run relay wire frame-by-frame tag 0..13 audit coverage",
        &.{"frame-by-frame audit: tags 0..13 dense and version-gated"},
    );

    // C4 preflight: prove the reference trees are pinned, the
    // Cargo wiring is applied, the C-fork deltas are present, and the peer mirrors
    // are current BEFORE any cargo-spawning gate runs — fail fast with the exact
    // materialization remedy (interop/rust-peer/README.md#fresh-materialization-recipe),
    // not an opaque cargo error.
    // --root=.. : trees root = the zig package's parent (in a plain
    // checkout; in a jj lane it is the lane parent whose reference trees are
    // symlinks to the shared trees). Tracked inputs resolve from the script's own root.
    const reference_preflight = b.addSystemCommand(&.{"python3"});
    reference_preflight.addFileArg(b.path("scripts/check_reference_sha.py"));
    reference_preflight.addArg("--root=..");
    // The C patch sources belong to this inner workspace, not the shared outer root.
    reference_preflight.addArg("--source-root=.");
    const reference_preflight_step = b.step(
        "reference-preflight",
        "Verify reference trees are pinned, patched, and mirrored (interop C4 preflight)",
    );
    reference_preflight_step.dependOn(&reference_preflight.step);

    // C4 probe (gate-integrity): the preflight itself must go RED on wrong-SHA /
    // missing-cargo-wiring / missing-mirror / missing-C-patch mutations. The script's
    // hermetic --self-test synthesizes each broken state in a temp dir; a preflight
    // that cannot go red is theater.
    const reference_preflight_selftest = b.addSystemCommand(&.{"python3"});
    reference_preflight_selftest.addFileArg(b.path("scripts/check_reference_sha.py"));
    reference_preflight_selftest.addArg("--root=..");
    reference_preflight_selftest.addArg("--source-root=.");
    reference_preflight_selftest.addArg("--self-test");

    // Shared interop peer lifecycle helper: deadline-on-read watchdog,
    // group kill + reap, bounded stderr capture, cargo/manifest probes. Imported by
    // every cargo-spawning gate (a ReleaseSafe variant serves the sanitized gates).
    const interop_lifecycle_mod = b.createModule(.{
        .root_source_file = b.path("testutil/interop_lifecycle.zig"),
        .target = target,
        .optimize = optimize,
    });
    const safety_interop_lifecycle_mod = b.createModule(.{
        .root_source_file = b.path("testutil/interop_lifecycle.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });

    // `zig build bench` — emit smoke BENCH lines from Zig and the Rust peer.
    // bench/main.zig drives the picoquic `quic.Endpoint` surface
    // (`zig_iroh.quic.Endpoint`), which is empty on noq products
    // (`transport_endpoint = struct {}` in the noq product roots), so the
    // executable is created only for picoquic products. On other products
    // the step still exists and fails with a named message (the addFail
    // pattern used by noq-wire-diff / test-pre-handshake-1rtt), so a caller
    // asking for it gets a clear non-zero exit instead of a compile error.
    // check-programs therefore never sees this exe on noq products.
    var bench_exe_opt: ?*std.Build.Step.Compile = null;
    if (product.picoquic) {
        const bench_mod = b.createModule(.{
            .root_source_file = b.path("bench/main.zig"),
            .target = target,
            .optimize = optimize,
        });
        bench_mod.addImport("zig_iroh", root_mod);
        bench_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
        bench_exe_opt = b.addExecutable(.{ .name = "bench", .root_module = bench_mod });
    }
    const bench_exe = bench_exe_opt; // null on non-picoquic products; see gating below
    const run_bench_opt: ?*std.Build.Step.Run = if (bench_exe) |be| b.addRunArtifact(be) else null;
    const run_bench = run_bench_opt; // null on non-picoquic products
    const rust_peer_sync_check = b.addSystemCommand(&.{"python3"});
    rust_peer_sync_check.addFileArg(b.path("scripts/sync_rust_peer_examples.py"));
    rust_peer_sync_check.addArg("--check");
    // Trees root = the zig package's parent (lane parent in jj lanes —
    // same split as the C4 preflight). Sources resolve from the script's own root.
    rust_peer_sync_check.addArg("--root");
    rust_peer_sync_check.addArg("..");
    // Mutation-RED for the 2026-07-26 false-red: last-writer-wins rust-peer copies
    // into shared original/, plus silent unknown-flag parsing. `--check` agreeing
    // that root and original/ match is not enough (they matched throughout the
    // incident while two lanes' peers were both stale relative to each other).
    const rust_peer_clobber_test = b.addSystemCommand(&.{"python3"});
    rust_peer_clobber_test.addFileArg(b.path("scripts/test_rust_peer_sync_no_clobber.py"));
    const rust_peer_sync_step = b.step("rust-peer-sync-check", "Check Rust peer examples mirror the source examples");
    rust_peer_sync_step.dependOn(&rust_peer_sync_check.step);
    rust_peer_sync_step.dependOn(&rust_peer_clobber_test.step);
    if (run_bench) |rb| {
        rb.step.dependOn(&rust_peer_sync_check.step);
        rb.step.dependOn(&rust_peer_clobber_test.step);
    }
    const bench_step = b.step("bench", "Run benchmark smoke telemetry (needs a local reference checkout; picoquic products only)");
    if (!product.picoquic) {
        bench_step.dependOn(&b.addFail("bench requires -Dproduct=picoquic-picotls (bench/main.zig needs the picoquic quic.Endpoint surface)").step);
    } else {
        bench_step.dependOn(&reference_preflight.step);
        bench_step.dependOn(&run_bench.?.step);
    }

    // `zig build cross-host-bench` — install the B8 anchor/requester runner.
    const cross_host_mod = b.createModule(.{
        .root_source_file = b.path("bench/cross_host.zig"),
        .target = target,
        .optimize = optimize,
    });
    cross_host_mod.addImport("zig_iroh", root_mod);
    cross_host_mod.addImport("shared", shared_mod);
    const cross_host_exe = b.addExecutable(.{ .name = "cross-host-bench", .root_module = cross_host_mod });
    const install_cross_host = b.addInstallArtifact(cross_host_exe, .{});
    const cross_host_test_mod = b.createModule(.{
        .root_source_file = b.path("bench/cross_host.zig"),
        .target = target,
        .optimize = optimize,
    });
    cross_host_test_mod.addImport("zig_iroh", root_mod);
    cross_host_test_mod.addImport("shared", shared_mod);
    const cross_host_tests = b.addTest(.{ .root_module = cross_host_test_mod });
    const run_cross_host_tests = b.addRunArtifact(cross_host_tests);
    const cross_host_step = b.step("cross-host-bench", "Build the B8 cross-host anchor/requester runner");
    cross_host_step.dependOn(&install_cross_host.step);
    cross_host_step.dependOn(&run_cross_host_tests.step);

    // `zig build test-pico-single-cpu` — product-level regression for the
    // 2026-08-09 single-CPU deadlock: under a 1-CPU taskset pin the pico
    // greenfield actor loop used to inline via Io.async (async_limit=0) and
    // hang with zero OutDatagrams. Wire-observable handshake under the pin
    // is the floor. Pico-only; other products report N/A.
    const pico_single_cpu_step = b.step(
        "test-pico-single-cpu",
        "Pico product: cross-host-bench transfer under taskset -c 3 (single-CPU deadlock regression)",
    );
    if (product.picoquic) {
        const run_single_cpu = b.addSystemCommand(&.{
            "bash", "-c",
            // bash -c sets the first post-script arg as $0 (not $1).
            \\set -euo pipefail
            \\BIN="$0"
            \\test -x "$BIN"
            \\PORT=$((18780 + ($$ % 200)))
            \\SCRATCH="$(mktemp -d)"
            \\trap 'kill $APID 2>/dev/null || true; wait $APID 2>/dev/null || true; rm -rf "$SCRATCH"' EXIT
            \\taskset -c 3 "$BIN" anchor --bind "127.0.0.1:$PORT" --public "127.0.0.1:$PORT" --bytes 65536 --trials 1 \
            \\  >"$SCRATCH/anchor.log" 2>&1 &
            \\APID=$!
            \\# give the pinned anchor a moment to bind
            \\for _ in 1 2 3 4 5 6 7 8 9 10; do
            \\  if grep -q 'ANCHOR_BOUND_PORT' "$SCRATCH/anchor.log" 2>/dev/null; then break; fi
            \\  sleep 0.2
            \\done
            \\timeout 30 taskset -c 3 "$BIN" requester --peer "127.0.0.1:$PORT" --bytes 65536 --trials 1 \
            \\  >"$SCRATCH/req.log" 2>&1
            \\grep -q '"success":true' "$SCRATCH/req.log"
            \\grep -q 'BENCH' "$SCRATCH/req.log"
            \\echo "test-pico-single-cpu OK (taskset -c 3, 64 KiB transfer, success:true)"
            ,
        });
        run_single_cpu.addArtifactArg(cross_host_exe);
        run_single_cpu.has_side_effects = true;
        run_single_cpu.step.dependOn(&install_cross_host.step);
        pico_single_cpu_step.dependOn(&run_single_cpu.step);
    } else {
        const na = b.addSystemCommand(&.{
            "sh",                                                                  "-c",
            "echo \"test-pico-single-cpu: N/A for product '$0' (picoquic only)\"", product_name,
        });
        pico_single_cpu_step.dependOn(&na.step);
    }

    // `zig build evented-probe` — EXPERIMENTAL std.Io.Evented (Uring) probe.
    // Patches a local std overlay (does NOT touch the shared toolchain), then
    // builds+runs tools/evented_probe.zig against it. Default `-Deventing=false`
    // leaves product builds byte-identical; this step is opt-in only and is
    // never a dependency of `test` / package / default.
    // (`eventing` is also exported via build_options for consumers.)
    {
        const evented_step = b.step(
            "evented-probe",
            "EXPERIMENTAL: patch std overlay + build/run std.Io.Evented UDP probe (opt-in)",
        );
        const run_evented = b.addSystemCommand(&.{
            "bash", "-c",
            \\set -euo pipefail
            \\ROOT="$(pwd)"
            \\OVERLAY="$ROOT/zig-cache/evented-std"
            \\mkdir -p "$ROOT/zig-out/bin"
            \\python3 "$ROOT/tools/patch_evented_std.py" --out "$OVERLAY"
            \\zig build-exe "$ROOT/tools/evented_probe.zig" \
            \\  --zig-lib-dir "$OVERLAY" \
            \\  -femit-bin="$ROOT/zig-out/bin/evented-probe" \
            \\  -OReleaseSafe
            \\"$ROOT/zig-out/bin/evented-probe"
        });
        evented_step.dependOn(&run_evented.step);
    }

    // `zig build transfer-node` — the netsim/chuck transfer-example adapter node
    // (ALPN n0/iroh/transfer/example/1 + postcard Request + NDJSON; harness
    // adapter, not a product feature).
    const transfer_node_mod = b.createModule(.{
        .root_source_file = b.path("bench/transfer_node.zig"),
        .target = target,
        .optimize = optimize,
    });
    transfer_node_mod.addImport("zig_iroh", root_mod);
    transfer_node_mod.addImport("shared", shared_mod);
    const transfer_node_exe = b.addExecutable(.{ .name = "transfer-node", .root_module = transfer_node_mod });
    const install_transfer_node = b.addInstallArtifact(transfer_node_exe, .{});
    const transfer_node_test_mod = b.createModule(.{
        .root_source_file = b.path("bench/transfer_node.zig"),
        .target = target,
        .optimize = optimize,
    });
    transfer_node_test_mod.addImport("zig_iroh", root_mod);
    transfer_node_test_mod.addImport("shared", shared_mod);
    const transfer_node_tests = b.addTest(.{ .root_module = transfer_node_test_mod });
    const run_transfer_node_tests = b.addRunArtifact(transfer_node_tests);
    // The overlap-timing test is load-sensitive and SkipZigTest unless
    // IROH_TRANSFER_OVERLAP is set. Default `test` / `test-terminal` must not
    // run it (false-RED under concurrent gate load). The dedicated
    // `transfer-node` step is the quiet-context opt-in and still does.
    const run_transfer_node_tests_optin = b.addRunArtifact(transfer_node_tests);
    run_transfer_node_tests_optin.setEnvironmentVariable("IROH_TRANSFER_OVERLAP", "1");
    const transfer_node_step = b.step("transfer-node", "Build the netsim transfer-example adapter node");
    transfer_node_step.dependOn(&install_transfer_node.step);
    transfer_node_step.dependOn(&run_transfer_node_tests_optin.step);
    test_step.dependOn(&run_transfer_node_tests.step);
    test_terminal_step.dependOn(&addTerminalTestRun(b, transfer_node_tests).step);

    // `zig build bench-analyze -- --a <file> --b <file>` — diff BENCH lines.
    const bench_analyze_mod = b.createModule(.{
        .root_source_file = b.path("bench/analyze.zig"),
        .target = target,
        .optimize = optimize,
    });
    const bench_analyze_exe = b.addExecutable(.{ .name = "bench-analyze", .root_module = bench_analyze_mod });
    const run_bench_analyze = b.addRunArtifact(bench_analyze_exe);
    if (b.args) |args| run_bench_analyze.addArgs(args);
    const bench_analyze_step = b.step("bench-analyze", "Diff two BENCH line files");
    bench_analyze_step.dependOn(&run_bench_analyze.step);
    const bench_analyze_proof = b.addSystemCommand(&.{"python3"});
    bench_analyze_proof.addFileArg(b.path("bench/analyze_proof.py"));
    bench_analyze_proof.addArtifactArg(bench_analyze_exe);
    const bench_analyze_proof_step = b.step("bench-analyze-proof", "Prove BENCH analyzer multi-row and missing-row behavior");
    bench_analyze_proof_step.dependOn(&bench_analyze_proof.step);

    // `zig build differential` — replay committed decision vectors.
    const differential_mod = b.createModule(.{
        .root_source_file = b.path("bench/differential.zig"),
        .target = target,
        .optimize = optimize,
    });
    differential_mod.addImport("zig_iroh", root_mod);
    const differential_exe = b.addExecutable(.{ .name = "differential", .root_module = differential_mod });
    const run_differential = b.addRunArtifact(differential_exe);
    if (b.args) |args| {
        run_differential.addArgs(args);
    } else {
        run_differential.addArg("vectors/differential");
    }
    const differential_step = b.step("differential", "Replay differential decision vectors");
    differential_step.dependOn(&run_differential.step);

    // `zig build -Dproduct=<mono> check-mono-differential-compile` — COMPILE-ONLY
    // assertion that bench/differential.zig builds under a mono product. This
    // class hid because package-check previously bailed at the missing packaged
    // zigtls source; F2 unmasked it when differential began compiling under a
    // mono `tr.Connection` (no `context` field). Depending on the exe's compile
    // step (NOT the run) makes this a durable compile gate with no peer/env
    // sensitivity. Run once per mono product that ships package-check.
    const check_mono_differential_compile_step = b.step(
        "check-mono-differential-compile",
        "Compile-only gate: differential benchmark under a mono product Connection seam",
    );
    check_mono_differential_compile_step.dependOn(&differential_exe.step);

    // `zig build gen-stream-vectors` — regenerate the committed noq-engine stream
    // capability wire vectors. A reviewed golden amendment (Tier-0: goldens are
    // never auto-updated); the replay gate runs in `zig build test`.
    // tools/stream_capability_vector_gen.zig calls
    // `zig_iroh.stream_capability_vectors.buildTranscriptJson`, which is the
    // noq-engine transcript; it does not exist on the picoquic-picotls root.
    // Create the executable only for noq products; elsewhere the step fails
    // with a named message (addFail pattern, as for noq-wire-diff).
    var stream_vec_gen_exe_opt: ?*std.Build.Step.Compile = null;
    if (product.noq) {
        const stream_vec_gen_mod = b.createModule(.{
            .root_source_file = b.path("tools/stream_capability_vector_gen.zig"),
            .target = target,
            .optimize = optimize,
        });
        stream_vec_gen_mod.addImport("zig_iroh", root_mod);
        stream_vec_gen_exe_opt = b.addExecutable(.{ .name = "stream-capability-vector-gen", .root_module = stream_vec_gen_mod });
    }
    const stream_vec_gen_step = b.step("gen-stream-vectors", "Regenerate vectors/transport/stream-capabilities.json (reviewed golden amendment; requires a NOQ product)");
    if (!product.noq) {
        stream_vec_gen_step.dependOn(&b.addFail("gen-stream-vectors requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls); stream_capability_vectors is noq-only").step);
    } else {
        const run_stream_vec_gen = b.addRunArtifact(stream_vec_gen_exe_opt.?);
        stream_vec_gen_step.dependOn(&run_stream_vec_gen.step);
    }

    // `zig build noq-wire-diff -Dproduct=noq-picotls` — generate Rust noq fixtures,
    // check Zig decode/re-encode, then re-validate the Zig-emitted bytes through
    // noq's public parsers/recognizers.
    // Requires a noq product: the default picoquic-picotls root exports an empty
    // `noq_quic` stub (`src/products/picoquic-picotls/root.zig`), so the tool
    // cannot compile without `-Dproduct=noq-*`. A stub varint on the picoquic
    // root would fake the substrate the oracle grades — demand the flag instead
    // (same owning-layer shape as `noq-oracle` below).
    const noq_wire_diff_step = b.step(
        "noq-wire-diff",
        "Run noq Rust<->Zig codec byte-diff oracle (requires -Dproduct=noq-picotls|noq-zigtls)",
    );
    if (!product.noq) {
        noq_wire_diff_step.dependOn(&b.addFail(
            "noq-wire-diff requires -Dproduct=noq-picotls or -Dproduct=noq-zigtls (default picoquic-picotls has empty noq_quic)",
        ).step);
    } else {
        const noq_fixture_gen_target_dir = ".zig-cache/noq-fixture-gen-target";
        const noq_fixture_gen = b.addSystemCommand(&.{
            "cargo",
            "run",
            "--quiet",
            "--manifest-path",
            "tools/noq_fixture_gen/Cargo.toml",
            "--",
            "generate",
        });
        noq_fixture_gen.setEnvironmentVariable("CARGO_TARGET_DIR", noq_fixture_gen_target_dir);
        const noq_rust_fixtures = noq_fixture_gen.captureStdOut(.{
            .basename = "noq-rust-fixtures.json",
            .trim_whitespace = .none,
        });

        const noq_wire_diff_mod = b.createModule(.{
            .root_source_file = b.path("tools/noq_wire_diff.zig"),
            .target = target,
            .optimize = optimize,
        });
        noq_wire_diff_mod.addImport("zig_iroh", root_mod);
        const noq_wire_diff_exe = b.addExecutable(.{ .name = "noq-wire-diff", .root_module = noq_wire_diff_mod });
        const run_noq_wire_diff = b.addRunArtifact(noq_wire_diff_exe);
        run_noq_wire_diff.addFileArg(noq_rust_fixtures);
        const noq_zig_fixtures = run_noq_wire_diff.addOutputFileArg("noq-zig-fixtures.json");
        // Surface the diff report (per-fixture NOQ_WIRE_DIFF pass lines + the
        // NOQ_WIRE_DIFF_SUMMARY total=N unexpected=M line the floor's diff-count marker policy
        // grades) in gate.log. Do NOT rely on the Run child writing to an inherited fd under
        // the remote gate's plain `> gate.log 2>&1` redirect: std.Io.File.writer defaults to
        // positional pwrite, which does NOT advance the shared file position, so a later
        // child's plain write(2) silently overwrites earlier output (measured locally: the
        // cargo verify step clobbered the exe's first 1426 bytes; the summary survived only by
        // byte-count luck). Capture to an artifact instead (pipe -> single-writer cache file,
        // immune to fd-position games) and re-emit via a system-command step, the same output
        // class as the cargo verify below whose lines provably land intact and ordered.
        const noq_wire_diff_stdout = run_noq_wire_diff.captureStdOut(.{
            .basename = "noq-wire-diff.stdout",
            .trim_whitespace = .none,
        });
        const noq_wire_diff_echo = b.addSystemCommand(&.{"cat"});
        noq_wire_diff_echo.addFileArg(noq_wire_diff_stdout);

        const noq_verify_zig_fixtures = b.addSystemCommand(&.{
            "cargo",
            "run",
            "--quiet",
            "--manifest-path",
            "tools/noq_fixture_gen/Cargo.toml",
            "--",
            "verify",
        });
        noq_verify_zig_fixtures.setEnvironmentVariable("CARGO_TARGET_DIR", noq_fixture_gen_target_dir);
        noq_verify_zig_fixtures.addFileArg(noq_zig_fixtures);

        noq_wire_diff_step.dependOn(&noq_verify_zig_fixtures.step);
        noq_wire_diff_step.dependOn(&noq_wire_diff_echo.step);
    }

    // `zig build addr-ticket-diff` — ID1b: Rust iroh-base/iroh-tickets fixtures ↔ Zig library model.
    const addr_fixture_gen_target_dir = ".zig-cache/addr-ticket-fixture-gen-target";
    const addr_fixture_gen = b.addSystemCommand(&.{
        "cargo",
        "run",
        "--quiet",
        "--manifest-path",
        "tools/addr_ticket_fixture_gen/Cargo.toml",
        "--",
        "generate",
    });
    addr_fixture_gen.setEnvironmentVariable("CARGO_TARGET_DIR", addr_fixture_gen_target_dir);
    const addr_rust_fixtures = addr_fixture_gen.captureStdOut(.{
        .basename = "addr-ticket-rust-fixtures.json",
        .trim_whitespace = .none,
    });

    const addr_ticket_diff_mod = b.createModule(.{
        .root_source_file = b.path("tools/addr_ticket_diff.zig"),
        .target = target,
        .optimize = optimize,
    });
    addr_ticket_diff_mod.addImport("zig_iroh", root_mod);
    const addr_ticket_diff_exe = b.addExecutable(.{ .name = "addr-ticket-diff", .root_module = addr_ticket_diff_mod });
    const run_addr_ticket_diff = b.addRunArtifact(addr_ticket_diff_exe);
    run_addr_ticket_diff.addFileArg(addr_rust_fixtures);

    const addr_ticket_diff_step = b.step("addr-ticket-diff", "Run EndpointAddr postcard + EndpointTicket vector gate (ID1b)");
    addr_ticket_diff_step.dependOn(&run_addr_ticket_diff.step);

    // `zig build tier0-fuzz-diff` — compile the fuzz-differential Zig consumer.
    // The Python orchestrator supplies the generated corpus; this step does not
    // run cargo generate (profile/seed live in the orchestrator).
    const tier0_fuzz_diff_mod = b.createModule(.{
        .root_source_file = b.path("tools/tier0_fuzz_diff.zig"),
        .target = target,
        .optimize = optimize,
    });
    tier0_fuzz_diff_mod.addImport("zig_iroh", root_mod);
    const tier0_fuzz_diff_exe = b.addExecutable(.{ .name = "tier0-fuzz-diff", .root_module = tier0_fuzz_diff_mod });
    const install_tier0_fuzz_diff = b.addInstallArtifact(tier0_fuzz_diff_exe, .{});
    const tier0_fuzz_diff_step = b.step("tier0-fuzz-diff", "Build the tier-0 fuzz-differential Zig consumer");
    tier0_fuzz_diff_step.dependOn(&install_tier0_fuzz_diff.step);

    // `zig build blobs-ticket-diff` — real iroh-blobs BlobTicket bytes/string.
    const blobs_ticket_fixture_gen = b.addSystemCommand(&.{
        "cargo",
        "run",
        "--quiet",
        "--manifest-path",
    });
    blobs_ticket_fixture_gen.addFileArg(b.path("tools/blobs_observe_push_fixture_gen/Cargo.toml"));
    blobs_ticket_fixture_gen.addArgs(&.{ "--", "--ticket-only" });
    blobs_ticket_fixture_gen.setEnvironmentVariable("CARGO_TARGET_DIR", ".zig-cache/blobs-observe-push-fixture-target");
    const blobs_ticket_fixture = blobs_ticket_fixture_gen.captureStdOut(.{
        .basename = "blobs-ticket-rust-fixture.json",
    });
    const blobs_ticket_diff_mod = b.createModule(.{
        .root_source_file = b.path("tools/blobs_ticket_diff.zig"),
        .target = target,
        .optimize = optimize,
    });
    blobs_ticket_diff_mod.addImport("zig_iroh", root_mod);
    const blobs_ticket_diff_exe = b.addExecutable(.{
        .name = "blobs-ticket-diff",
        .root_module = blobs_ticket_diff_mod,
    });
    const run_blobs_ticket_diff = b.addRunArtifact(blobs_ticket_diff_exe);
    run_blobs_ticket_diff.addFileArg(blobs_ticket_fixture);
    const blobs_ticket_diff_step = b.step("blobs-ticket-diff", "Diff BlobTicket bytes/string against real iroh-blobs");
    blobs_ticket_diff_step.dependOn(&run_blobs_ticket_diff.step);

    // `zig build blobs-observe-push-diff` — real Rust writer/provider fixtures vs Zig production encoders.
    const blobs_observe_push_fixture_gen_target_dir = ".zig-cache/blobs-observe-push-fixture-target";
    const blobs_observe_push_fixture_gen = b.addSystemCommand(&.{
        "cargo",
        "run",
        "--quiet",
        "--locked",
        "--manifest-path",
    });
    blobs_observe_push_fixture_gen.addFileArg(b.path("tools/blobs_observe_push_fixture_gen/Cargo.toml"));
    // The source is not part of the manifest path the build system tracks, so pass it as a
    // no-op program argument after `--` to ensure the step reruns when main.rs changes.
    blobs_observe_push_fixture_gen.addArg("--");
    blobs_observe_push_fixture_gen.addFileArg(b.path("tools/blobs_observe_push_fixture_gen/src/main.rs"));
    blobs_observe_push_fixture_gen.setEnvironmentVariable("CARGO_TARGET_DIR", blobs_observe_push_fixture_gen_target_dir);
    const blobs_observe_push_rust_fixture = blobs_observe_push_fixture_gen.captureStdOut(.{
        .basename = "blobs-observe-push-rust-fixture.json",
        .trim_whitespace = .none,
    });

    const blobs_observe_push_diff_mod = b.createModule(.{
        .root_source_file = b.path("tools/blobs_observe_push_diff.zig"),
        .target = target,
        .optimize = optimize,
    });
    blobs_observe_push_diff_mod.addImport("zig_iroh", root_mod);
    const blobs_observe_push_diff_exe = b.addExecutable(.{
        .name = "blobs-observe-push-diff",
        .root_module = blobs_observe_push_diff_mod,
    });
    const run_blobs_observe_push_diff = b.addRunArtifact(blobs_observe_push_diff_exe);
    run_blobs_observe_push_diff.addFileArg(blobs_observe_push_rust_fixture);

    const blobs_observe_push_diff_step = b.step("blobs-observe-push-diff", "Diff Rust blobs Observe/Push writer bytes against Zig production encoders");
    blobs_observe_push_diff_step.dependOn(&run_blobs_observe_push_diff.step);

    // `zig build test-releasesafe` — run the unit suite under ReleaseSafe.
    // Truthful naming: this graph builds the C engine
    // UN-sanitized, so C-side UAF is invisible here (Zig-side safety + the Zig test
    // allocator's leak checks only). The sanitized-C UNIT gate is `test-safe-c`
    // (below); the sanitized INTEROP gate is `safety-sanitizers`.
    const safe_root_mod = b.addModule("zig_iroh_safe", .{
        .root_source_file = b.path(b.fmt("src/products/{s}/root.zig", .{product_name})),
        .target = target,
        .optimize = .ReleaseSafe,
        .link_libc = true,
    });
    const safe_seam = createSeamModules(b, product_name, target, .ReleaseSafe, build_options_module, safety_tls_module, x509_validation_mod, product.noq, safety_zigtls_mod, null, product);
    const safe_root_surface_mod = b.createModule(.{
        .root_source_file = b.path("src/products/root_surface_fixture.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    safe_root_mod.addImport("root_surface", safe_root_surface_mod);
    safe_root_mod.addImport("shared", safe_seam.shared);
    safe_root_mod.addImport("transport", safe_seam.door);
    safe_root_mod.addImport("engine", safe_seam.engine);
    if (safe_seam.tls_backend) |tb| safe_root_mod.addImport("tls_backend", tb);
    if (safe_seam.tls_backend) |tb| {
        if (product.picotls) {
            // Any picotls product's safe tls_backend module carries the
            // picotls C deps (picoquic-picotls too: its module is a test
            // root, not only an engine import).
            configureTlsBackendPicotlsNativeDeps(b, tb, materialized_c_deps, picotls, &c_flags);
        }
    }
    if (product.picoquic) {
        configurePicoquicEngineNativeDeps(b, safe_seam.engine, materialized_c_deps, picoquic.?, &c_flags);
    }
    const safe_unit_tests = b.addTest(.{ .root_module = safe_root_mod });
    safe_unit_tests.bundle_ubsan_rt = true;
    const run_safe_unit_tests = b.addRunArtifact(safe_unit_tests);
    const test_releasesafe_step = b.step(
        "test-releasesafe",
        "Run unit tests under ReleaseSafe (Zig-side safety only; C engine unsanitized — see test-safe-c / safety-sanitizers)",
    );
    test_releasesafe_step.dependOn(&run_safe_unit_tests.step);
    // Compat ALIAS (do NOT hard-rename — the standing promote command and historical
    // invocations name `test-safe`; the v1 kickoff's hard-rename was a pre-fire FAIL).
    const test_safe_step = b.step("test-safe", "Compatibility alias for test-releasesafe");
    test_safe_step.dependOn(&run_safe_unit_tests.step);
    // The ReleaseSafe suite must collect the per-module suites too (a test
    // binary rooted at the product root alone collects only its own tests).
    // New X.509 validator, shared in-tree HTTPS-client/discovery, engine
    // cert-matrix, tls_backend, zigtls library and fetched-package validation
    // tests all run under ReleaseSafe here.
    {
        const safe_shared_unit_tests = b.addTest(.{ .root_module = safe_seam.shared });
        safe_shared_unit_tests.bundle_ubsan_rt = true;
        const run_safe_shared_unit_tests = b.addRunArtifact(safe_shared_unit_tests);
        test_safe_step.dependOn(&run_safe_shared_unit_tests.step);
        const safe_engine_unit_tests = b.addTest(.{ .root_module = safe_seam.engine });
        safe_engine_unit_tests.bundle_ubsan_rt = true;
        const run_safe_engine_unit_tests = b.addRunArtifact(safe_engine_unit_tests);
        test_safe_step.dependOn(&run_safe_engine_unit_tests.step);
        if (safe_seam.tls_backend) |tb| {
            const safe_tls_backend_tests = b.addTest(.{ .root_module = tb });
            safe_tls_backend_tests.bundle_ubsan_rt = true;
            const run_safe_tls_backend_tests = b.addRunArtifact(safe_tls_backend_tests);
            test_safe_step.dependOn(&run_safe_tls_backend_tests.step);
        }
        if (safety_zigtls_mod) |zm| {
            const safe_zigtls_tests = b.addTest(.{ .root_module = zm });
            safe_zigtls_tests.bundle_ubsan_rt = true;
            const run_safe_zigtls_tests = b.addRunArtifact(safe_zigtls_tests);
            test_safe_step.dependOn(&run_safe_zigtls_tests.step);
        }
        const safe_x509_mod = b.createModule(.{
            .root_source_file = b.path("src/shared/x509_validation.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        });
        const safe_x509_tests = b.addTest(.{ .root_module = safe_x509_mod });
        safe_x509_tests.bundle_ubsan_rt = true;
        const run_safe_x509_tests = b.addRunArtifact(safe_x509_tests);
        test_safe_step.dependOn(&run_safe_x509_tests.step);
        const safe_tls_validation_mod = b.createModule(.{
            .root_source_file = b.path("src/shared/tls_package_validation_tests.zig"),
            .target = target,
            .optimize = .ReleaseSafe,
        });
        safe_tls_validation_mod.addImport("tls", safety_tls_module);
        safe_tls_validation_mod.addImport("x509_validation", x509_validation_mod);
        const safe_tls_validation_tests = b.addTest(.{ .root_module = safe_tls_validation_mod });
        safe_tls_validation_tests.bundle_ubsan_rt = true;
        const run_safe_tls_validation_tests = b.addRunArtifact(safe_tls_validation_tests);
        test_safe_step.dependOn(&run_safe_tls_validation_tests.step);
    }

    const safety_root_mod = b.addModule("zig_iroh_safety", .{
        .root_source_file = b.path(b.fmt("src/products/{s}/root.zig", .{product_name})),
        .target = target,
        .optimize = .ReleaseSafe,
        .link_libc = true,
        .sanitize_c = .full,
    });
    const safety_seam = createSeamModules(b, product_name, target, .ReleaseSafe, build_options_module, safety_tls_module, x509_validation_mod, product.noq, safety_zigtls_mod, .full, product);
    const safety_root_surface_mod = b.createModule(.{
        .root_source_file = b.path("src/products/root_surface_fixture.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    safety_root_mod.addImport("root_surface", safety_root_surface_mod);
    safety_root_mod.addImport("shared", safety_seam.shared);
    safety_root_mod.addImport("transport", safety_seam.door);
    safety_root_mod.addImport("engine", safety_seam.engine);
    if (safety_seam.tls_backend) |tb| safety_root_mod.addImport("tls_backend", tb);
    if (safety_seam.tls_backend) |tb| {
        if (product.picotls and product.noq) {
            configureTlsBackendPicotlsNativeDeps(b, tb, materialized_c_deps, safety_picotls, &c_sanitizer_flags);
            // Same ASan-runtime link the picoquic engine gets below: without it
            // the noq+picotls safety binary fails to resolve __asan_* symbols
            // contributed by the sanitized picotls wire-decode archive.
            linkAsanRuntime(b, tb, asan_lib_path);
        }
    }
    if (product.picoquic) {
        configurePicoquicEngineNativeDeps(b, safety_seam.engine, materialized_c_deps, safety_picoquic.?, &c_sanitizer_flags);
        linkAsanRuntime(b, safety_seam.engine, asan_lib_path);
    }

    // `test-safe-c` — unit suite under ReleaseSafe + sanitized C (ASan).
    // `test-releasesafe` still links the UN-sanitized `picoquic` (above); C-side UAF is
    // invisible there. The sanitized-C UAF gates use this target. The mutation control: rewiring
    // THIS graph to the ordinary (unsanitized) picoquic must turn `uaf-inject-probe` RED —
    // the probe imports this same safety_root_mod, so the rewire removes its SIGABRT.
    const safety_unit_tests = b.addTest(.{ .root_module = safety_root_mod });
    safety_unit_tests.bundle_ubsan_rt = true;
    const run_safety_unit_tests = b.addRunArtifact(safety_unit_tests);
    configureAsanRun(run_safety_unit_tests);
    const test_safe_c_step = b.step("test-safe-c", "Run unit tests under ReleaseSafe + sanitized C (ASan)");
    test_safe_c_step.dependOn(&run_safety_unit_tests.step);

    const safety_bench_telemetry_mod = b.createModule(.{
        .root_source_file = b.path("bench/telemetry.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });

    // `zig build relay` — relay server binary.
    const relay_mod = b.createModule(.{
        .root_source_file = b.path("relay_main.zig"),
        .target = target,
        .optimize = optimize,
    });
    relay_mod.addImport("zig_iroh", relay_root_mod);
    relay_mod.addImport("tls", tls_module);
    relay_mod.addImport("x509_validation", x509_validation_mod);
    const relay_exe = b.addExecutable(.{ .name = "relay", .root_module = relay_mod });
    const install_relay = b.addInstallArtifact(relay_exe, .{});
    const relay_step = b.step("relay", "Build the relay server binary");
    relay_step.dependOn(&install_relay.step);

    // Compatibility target retained for automation: it now compiles the final
    // relay-server public root, not an S1 legacy scaffold.
    const relay_scaffold_tests = b.addTest(.{ .root_module = relay_root_mod });
    const run_relay_scaffold_tests = b.addRunArtifact(relay_scaffold_tests);
    const relay_scaffold_step = b.step("test-relay-scaffold", "Run the relay-server final product-root seam proof");
    relay_scaffold_step.dependOn(&run_relay_scaffold_tests.step);
    // The relay binary is a shipped product surface: its compile must hold
    // from a clean package extract too (the 2026-07-23 parity scan caught the
    // archive shipping relay_main.zig without anything compiling it).
    package_compile_step.dependOn(&relay_exe.step);

    // `zig build test-relay` — standalone relay round-trip test (ws:// + wss://).
    const rt_mod = b.createModule(.{
        .root_source_file = b.path("relay_roundtrip_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    rt_mod.addImport("tls", tls_module);
    // S4: module-style (the doorless harness_shared_mod is retired) — the
    // doored shared instance serves this root; it path-imports nothing.
    rt_mod.addImport("shared", shared_mod);
    const rt_exe = b.addExecutable(.{ .name = "relay_roundtrip_test", .root_module = rt_mod });
    const run_rt = b.addRunArtifact(rt_exe);
    const rt_step = b.step("test-relay", "Run standalone relay round-trip test");
    rt_step.dependOn(&run_rt.step);

    // `zig build relay-interop` — Zig relay clients through a real Rust iroh-relay.
    const relay_interop_mod = b.createModule(.{
        .root_source_file = b.path("relay_interop_test.zig"),
        .target = target,
        .optimize = optimize,
    });
    relay_interop_mod.addImport("zig_iroh", root_mod);
    relay_interop_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    const relay_interop_exe = b.addExecutable(.{ .name = "relay-interop", .root_module = relay_interop_mod });
    const install_relay_interop = b.addInstallArtifact(relay_interop_exe, .{});
    const run_relay_interop = b.addRunArtifact(relay_interop_exe);
    const relay_interop_step = b.step("relay-interop", "Run real iroh-relay interop gate");
    relay_interop_step.dependOn(&reference_preflight.step);
    relay_interop_step.dependOn(&run_relay_interop.step);

    // `zig build pkarr-resolver` — self-hostable discovery resolver.
    const resolver_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/discovery/resolver_main.zig"),
        .target = target,
        .optimize = optimize,
    });
    resolver_mod.addImport("zig_iroh", root_mod);
    const resolver_exe = b.addExecutable(.{ .name = "pkarr-resolver", .root_module = resolver_mod });
    const install_resolver = b.addInstallArtifact(resolver_exe, .{});
    const resolver_step = b.step("pkarr-resolver", "Build pkarr resolver executable");
    resolver_step.dependOn(&install_resolver.step);

    // `zig build iroh-dns-server` — pkarr relay + authoritative DNS + DoH product.
    const dns_server_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/dns_server/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    dns_server_mod.addImport("zig_iroh", root_mod);
    const dns_server_exe = b.addExecutable(.{ .name = "iroh-dns-server", .root_module = dns_server_mod });
    const install_dns_server = b.addInstallArtifact(dns_server_exe, .{});
    const dns_server_step = b.step("iroh-dns-server", "Build the iroh-dns-server product binary");
    dns_server_step.dependOn(&install_dns_server.step);
    package_compile_step.dependOn(&dns_server_exe.step);

    // `zig build iroh-dns-pkarr` — operator CLI that publishes/resolves signed
    // packets against a pkarr relay (the client side of `/pkarr/{z32}`).
    const pkarr_cli_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/dns_server/pkarr_cli.zig"),
        .target = target,
        .optimize = optimize,
    });
    pkarr_cli_mod.addImport("zig_iroh", root_mod);
    pkarr_cli_mod.addImport("shared", shared_mod);
    const pkarr_cli_exe = b.addExecutable(.{ .name = "iroh-dns-pkarr", .root_module = pkarr_cli_mod });
    const install_pkarr_cli = b.addInstallArtifact(pkarr_cli_exe, .{});
    const pkarr_cli_step = b.step("iroh-dns-pkarr", "Build the pkarr publish/resolve CLI");
    pkarr_cli_step.dependOn(&install_pkarr_cli.step);
    // Shipped alongside the server, so a clean package extract must compile it.
    package_compile_step.dependOn(&pkarr_cli_exe.step);
    dns_server_step.dependOn(&install_pkarr_cli.step);

    // `zig build dns-server-serve-gate` — UAF guard: serve real UDP+DoH under ReleaseSafe.
    const serve_gate_optimize: std.builtin.OptimizeMode = if (b.option(bool, "dns_serve_gate_debug", "Run dns-server-serve-gate in Debug") orelse false)
        .Debug
    else
        .ReleaseSafe;
    const serve_gate_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/dns_server/serve_gate.zig"),
        .target = target,
        .optimize = serve_gate_optimize,
    });
    // serve_gate pulls server.zig (+ siblings) directly; they import ../root via dns.zig.
    // Provide the same module graph as unit tests by compiling against root.
    serve_gate_mod.addImport("zig_iroh", root_mod);
    const serve_gate_exe = b.addExecutable(.{ .name = "dns-server-serve-gate", .root_module = serve_gate_mod });
    const run_serve_gate = b.addRunArtifact(serve_gate_exe);
    // The gate drives the CLI as a child process, so it needs the built binary's path.
    run_serve_gate.addFileArg(pkarr_cli_exe.getEmittedBin());
    const serve_gate_step = b.step("dns-server-serve-gate", "Serve UDP+DoH against returned Server (ReleaseSafe UAF guard)");
    serve_gate_step.dependOn(&run_serve_gate.step);

    // `zig build dns-cross-impl-oracle` — absent-012: the REAL Rust
    // `PkarrRelayClient` (iroh crate example `dns_pkarr_cross_impl`) against a
    // LIVE Zig iroh-dns-server: Rust verifies a Zig-signed record, then Rust
    // signs+publishes+re-resolves its own record, and Zig verifies it + serves
    // it through the authoritative DNS TXT path. Prebuild the example (cold
    // cargo is minutes) as a build step; the gate warm-launches via cargo run.
    const rust_pkarr_peer_prebuild = b.addSystemCommand(&.{
        "cargo",
        "build",
        "--locked",
        "--manifest-path",
        "../iroh/Cargo.toml",
        "--example",
        "dns_pkarr_cross_impl",
    });
    configureRustPeerRun(rust_pkarr_peer_prebuild);
    rust_pkarr_peer_prebuild.step.dependOn(&reference_preflight.step);
    rust_pkarr_peer_prebuild.step.dependOn(&rust_peer_sync_check.step);
    rust_pkarr_peer_prebuild.step.dependOn(&rust_peer_clobber_test.step);

    const dns_cross_impl_mod = b.createModule(.{
        .root_source_file = b.path("dns_cross_impl_oracle.zig"),
        .target = target,
        .optimize = optimize,
    });
    dns_cross_impl_mod.addImport("zig_iroh", root_mod);
    dns_cross_impl_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    const dns_cross_impl_exe = b.addExecutable(.{ .name = "dns-cross-impl-oracle", .root_module = dns_cross_impl_mod });
    const run_dns_cross_impl = b.addRunArtifact(dns_cross_impl_exe);
    run_dns_cross_impl.step.dependOn(&rust_pkarr_peer_prebuild.step);
    const dns_cross_impl_step = b.step("dns-cross-impl-oracle", "Real Rust PkarrRelayClient vs LIVE Zig iroh-dns-server (cross-impl pkarr oracle)");
    dns_cross_impl_step.dependOn(&run_dns_cross_impl.step);

    // `zig build qad-live-iroh` — Zig QAD client vs a LIVE rustls/iroh `/iroh-qad/0`
    // server (ECDSA P-256 CertificateVerify + OBSERVED_ADDRESS wire outcome).
    // zigtls-only: the client path is `crypto.caps.x509_trust_store`.
    const qad_live_iroh_step = b.step(
        "qad-live-iroh",
        "Zig QAD client vs live rustls/iroh /iroh-qad/0 server (use -Dproduct=noq-zigtls)",
    );
    if (zigtls_enabled and product.noq) {
        const rust_qad_server_prebuild = b.addSystemCommand(&.{
            "cargo",
            "build",
            "--locked",
            "--manifest-path",
            "../iroh/Cargo.toml",
            "-p",
            "iroh-relay",
            "--features",
            "server",
            "--example",
            "qad_server",
        });
        configureRustPeerRun(rust_qad_server_prebuild);
        rust_qad_server_prebuild.step.dependOn(&reference_preflight.step);

        const qad_live_mod = b.createModule(.{
            .root_source_file = b.path("qad_live_iroh.zig"),
            .target = target,
            .optimize = optimize,
        });
        qad_live_mod.addImport("zig_iroh", root_mod);
        qad_live_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
        const qad_live_exe = b.addExecutable(.{ .name = "qad-live-iroh", .root_module = qad_live_mod });
        const run_qad_live = b.addRunArtifact(qad_live_exe);
        configureRustPeerRun(run_qad_live);
        run_qad_live.step.dependOn(&rust_qad_server_prebuild.step);
        qad_live_iroh_step.dependOn(&run_qad_live.step);
    } else {
        qad_live_iroh_step.dependOn(&b.addFail("qad-live-iroh requires -Dproduct=noq-zigtls").step);
    }

    // `zig build blobs-quic-interop` — blobs over real QUIC gate.
    const blobs_quic_mod = b.createModule(.{
        .root_source_file = b.path("src/blobs_quic_interop.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    // Fork-isolation S1: consumes the library via the `zig_iroh` module (its
    // compilation now contains root_mod+shared+door; path-importing the tree
    // from here would dual-member files). Native deps flow from root_mod.
    blobs_quic_mod.addImport("zig_iroh", root_mod);
    const blobs_quic_tests = b.addTest(.{ .root_module = blobs_quic_mod });
    const run_blobs_quic_tests = b.addRunArtifact(blobs_quic_tests);
    const blobs_quic_step = b.step("blobs-quic-interop", "Run blobs-over-real-QUIC integration gate");
    blobs_quic_step.dependOn(&run_blobs_quic_tests.step);

    // `zig build nat-endpoint-peer` — endpoint peer binary for the patchbay
    // NAT-traversal / multipath scenario (tools/nat_endpoint_peer.zig). Built
    // per product; the patchbay driver spawns it inside a device netns.
    const nat_peer_mod = b.createModule(.{
        .root_source_file = b.path("tools/nat_endpoint_peer.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    nat_peer_mod.addImport("zig_iroh", root_mod);
    nat_peer_mod.addImport("shared", shared_mod);
    if (product.picoquic) {
        addPicoquicIncludes(nat_peer_mod, b, materialized_c_deps);
        nat_peer_mod.addIncludePath(b.path("tools"));
        nat_peer_mod.addCSourceFiles(.{
            .root = b.path("."),
            .files = &.{"tools/pico_internal_tp_shim.c"},
            .flags = &c_flags,
        });
    }
    const nat_peer_exe = b.addExecutable(.{ .name = "nat-endpoint-peer", .root_module = nat_peer_mod });
    const install_nat_peer = b.addInstallArtifact(nat_peer_exe, .{});
    const nat_peer_step = b.step("nat-endpoint-peer", "Build the NAT-traversal endpoint peer binary (selected product)");
    nat_peer_step.dependOn(&install_nat_peer.step);

    // `zig build blobs-interop` — Zig getter pulls from a real Rust iroh-blobs provider.
    const blobs_interop_mod = b.createModule(.{
        .root_source_file = b.path("src/blobs_interop.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const bench_telemetry_mod = b.createModule(.{
        .root_source_file = b.path("bench/telemetry.zig"),
        .target = target,
        .optimize = optimize,
    });
    blobs_interop_mod.addImport("bench_telemetry", bench_telemetry_mod);
    blobs_interop_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    // Fork-isolation S1: module-import conversion (see blobs_quic_mod note).
    blobs_interop_mod.addImport("zig_iroh", root_mod);
    // Exe form (W2 #4): a zig test binary's stdout is the runner's --listen protocol
    // channel — raw BENCH writes from a test deadlock the runner. Exe = real stdout.
    const blobs_interop_exe = b.addExecutable(.{ .name = "blobs-interop", .root_module = blobs_interop_mod });
    const install_blobs_interop = b.addInstallArtifact(blobs_interop_exe, .{});
    const run_blobs_interop = b.addRunArtifact(blobs_interop_exe);
    const blobs_interop_step = b.step("blobs-interop", "Run real iroh-blobs provider interop gate");
    blobs_interop_step.dependOn(&reference_preflight.step);
    blobs_interop_step.dependOn(&run_blobs_interop.step);

    // `zig build blobs-large-interop` — real iroh-blobs >64 MiB provider
    // acceptance + corrupt/truncated large-provider controls (orchestrator /
    // CI-host driven; requires pinned iroh-blobs + cargo).
    const blobs_large_interop_mod = b.createModule(.{
        .root_source_file = b.path("src/blobs_large_interop.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    blobs_large_interop_mod.addImport("bench_telemetry", bench_telemetry_mod);
    blobs_large_interop_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    blobs_large_interop_mod.addImport("zig_iroh", root_mod);
    const blobs_large_interop_exe = b.addExecutable(.{ .name = "blobs-large-interop", .root_module = blobs_large_interop_mod });
    const run_blobs_large_interop = b.addRunArtifact(blobs_large_interop_exe);
    const blobs_large_interop_step = b.step("blobs-large-interop", "Run real iroh-blobs >64 MiB provider interop gate with corrupt/truncated controls");
    blobs_large_interop_step.dependOn(&reference_preflight.step);
    blobs_large_interop_step.dependOn(&run_blobs_large_interop.step);

    // `zig build blobs-policy-deny-interop` — reverse-direction deny path:
    // Zig provider under policy deny/rate-limit; real rust iroh-blobs client
    // observes RESET_STREAM application codes 1/2 on the wire.
    const blobs_policy_deny_mod = b.createModule(.{
        .root_source_file = b.path("src/blobs_policy_deny_interop.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    blobs_policy_deny_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    // Fork-isolation S1: module-import conversion (see blobs_quic_mod note).
    blobs_policy_deny_mod.addImport("zig_iroh", root_mod);
    const blobs_policy_deny_exe = b.addExecutable(.{
        .name = "blobs-policy-deny-interop",
        .root_module = blobs_policy_deny_mod,
    });
    const run_blobs_policy_deny = b.addRunArtifact(blobs_policy_deny_exe);
    const blobs_policy_deny_step = b.step(
        "blobs-policy-deny-interop",
        "Run real-peer blobs policy deny interop (Zig provider → rust client, codes 1/2)",
    );
    blobs_policy_deny_step.dependOn(&reference_preflight.step);
    blobs_policy_deny_step.dependOn(&run_blobs_policy_deny.step);

    // `zig build discovery-live-interop` — live iroh DoH interop gate.
    const live_interop_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/discovery/live_interop_main.zig"),
        .target = target,
        .optimize = optimize,
    });
    live_interop_mod.addImport("zig_iroh", root_mod);
    live_interop_mod.addImport("shared", shared_mod);
    const live_interop_exe = b.addExecutable(.{ .name = "discovery-live-interop", .root_module = live_interop_mod });
    const run_live_interop = b.addRunArtifact(live_interop_exe);
    const live_interop_step = b.step("discovery-live-interop", "Run live iroh DoH discovery interop gate");
    live_interop_step.dependOn(&run_live_interop.step);
    // COMPILE-ONLY gate (do not run the live step): the live tool's main
    // compiles against the migrated in-tree HTTPS client / trust input.
    const check_live_interop_compile_step = b.step(
        "check-discovery-live-interop-compile",
        "Compile-only gate: discovery-live-interop live-tool main (no live run)",
    );
    check_live_interop_compile_step.dependOn(&live_interop_exe.step);

    // `zig build discovery-live-canary` — publish a project-owned record to
    // the REAL dns.iroh.link pkarr relay, then resolve `_iroh.<z32>.dns.iroh.link`
    // via PUBLIC DoH (cloudflare-dns.com, dns.google) on the production path.
    const live_canary_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/discovery/live_canary_main.zig"),
        .target = target,
        .optimize = optimize,
    });
    live_canary_mod.addImport("zig_iroh", root_mod);
    live_canary_mod.addImport("shared", shared_mod);
    const live_canary_exe = b.addExecutable(.{ .name = "discovery-live-canary", .root_module = live_canary_mod });
    const run_live_canary = b.addRunArtifact(live_canary_exe);
    const live_canary_step = b.step("discovery-live-canary", "Run live public discovery canary (real dns.iroh.link publish + public DoH resolve)");
    live_canary_step.dependOn(&run_live_canary.step);
    // COMPILE-ONLY gate (do not run the live step).
    const check_live_canary_compile_step = b.step(
        "check-discovery-live-canary-compile",
        "Compile-only gate: discovery-live-canary live-tool main (no live run)",
    );
    check_live_canary_compile_step.dependOn(&live_canary_exe.step);

    // `zig build iroh-oracle` — honest iroh integration-suite oracle floor.
    // N-row report card: control green (overlap/control) + converted rows with
    // honest pass|fail|blocked. False green / control regression / harness crash
    // fails the step; honest reds do not.
    // Native C sources live on their owning library module (legacy for
    // noq-picotls, engine-picoquic for picoquic); do not re-apply either
    // native helper here or the RPK glue would link twice.
    const iroh_oracle_mod = b.createModule(.{
        .root_source_file = b.path("src/oracle/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    iroh_oracle_mod.addImport("zig_iroh", root_mod);
    iroh_oracle_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    // Fork-isolation S3: oracle/{shape,report}.zig moved to shared/oracle/;
    // the consumer module reaches them as @import("shared").oracle_{shape,report}
    // (same shared_mod instance root_mod already wires — one type graph).
    iroh_oracle_mod.addImport("shared", shared_mod);
    const iroh_oracle_exe = b.addExecutable(.{ .name = "iroh-oracle", .root_module = iroh_oracle_mod });
    const run_iroh_oracle = b.addRunArtifact(iroh_oracle_exe);
    // cwd = package root so relative original/ + src/ structural checks resolve.
    run_iroh_oracle.setCwd(b.path("."));
    const iroh_oracle_step = b.step("iroh-oracle", "Run iroh integration-suite oracle multi-row report-card gate");
    // The oracle EXECUTES the peers from the reference tree, not the tracked copies. If the
    // two have diverged, every real-peer row is measuring a peer nobody reviewed —
    // which on 2026-07-26 reported a product RED for a peer that simply predated the
    // lane's own `--datagram-server` support. Gate the divergence check ON the oracle,
    // where the mirror is actually load-bearing (it was previously wired only to `bench`).
    //
    // ORDERING MATTERS: this is a dependency of the RUN, not a sibling of the step.
    // Two `iroh_oracle_step.dependOn(...)` edges let Zig run both concurrently, so the
    // rows still execute against the stale peer and merely exit non-zero afterwards —
    // measured. Making the run depend on the check means a divergence STOPS the gate
    // before a single row is measured.
    run_iroh_oracle.step.dependOn(&rust_peer_sync_check.step);
    run_iroh_oracle.step.dependOn(&rust_peer_clobber_test.step);

    // `zig build -Dproduct=<mono> check-mono-iroh-oracle-compile` — COMPILE-ONLY
    // assertion that the datagram/path-instantiating oracle module builds under a
    // mono product. This class hid because `zig build test` (default product) keeps
    // `tr.Connection.context` and `noq-oracle` never instantiates the datagram API;
    // only `iroh-oracle` instantiates `connectionSendDatagram` & co. through
    // `src/oracle/runner.zig` under a mono `tr.Connection` (no `context` field).
    // Depending on the exe's compile step (NOT the run) makes this a durable
    // compile gate with no peer/environment sensitivity. Run once per mono product:
    //   noq-zigtls, noq-picotls, picoquic-picotls.
    const check_mono_iroh_oracle_compile_step = b.step(
        "check-mono-iroh-oracle-compile",
        "Compile-only gate: iroh-oracle datagram/path module under a mono product",
    );
    check_mono_iroh_oracle_compile_step.dependOn(&iroh_oracle_exe.step);

    // relay_operator_config spawns the production binary; keep it built.
    iroh_oracle_step.dependOn(&install_nat_peer.step);
    iroh_oracle_step.dependOn(&install_relay.step);
    // control_relay_datagram_forward executes the real relay-interop gate binary.
    iroh_oracle_step.dependOn(&install_relay_interop.step);
    // control_blobs_wire_get_push_observe: install-then-spawn (runner.runInstalledGateControl).
    // gossip-interop / gossip-sim / store+tags smokes install below (declared later).
    iroh_oracle_step.dependOn(&install_blobs_interop.step);
    iroh_oracle_step.dependOn(&run_iroh_oracle.step);

    // `zig build blobs-store-api-smoke` — Mem/Fs shared API + reopen durability.
    const blobs_store_smoke_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/blobs/store_api_smoke.zig"),
        .target = target,
        .optimize = optimize,
    });
    blobs_store_smoke_mod.addImport("zig_iroh", root_mod);
    const blobs_store_smoke_exe = b.addExecutable(.{ .name = "blobs-store-api-smoke", .root_module = blobs_store_smoke_mod });
    const install_blobs_store_smoke = b.addInstallArtifact(blobs_store_smoke_exe, .{});
    const run_blobs_store_smoke = b.addRunArtifact(blobs_store_smoke_exe);
    const blobs_store_smoke_step = b.step("blobs-store-api-smoke", "Run Mem/Fs Store API and durability smoke (blobs_store_api)");
    blobs_store_smoke_step.dependOn(&run_blobs_store_smoke.step);
    iroh_oracle_step.dependOn(&install_blobs_store_smoke.step);

    // `zig build blobs-tags-api-smoke` — Tags public API (oracle blobs_tags_api).
    const blobs_tags_smoke_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/blobs/tags_api_smoke.zig"),
        .target = target,
        .optimize = optimize,
    });
    blobs_tags_smoke_mod.addImport("zig_iroh", root_mod);
    const blobs_tags_smoke_exe = b.addExecutable(.{ .name = "blobs-tags-api-smoke", .root_module = blobs_tags_smoke_mod });
    const install_blobs_tags_smoke = b.addInstallArtifact(blobs_tags_smoke_exe, .{});
    const run_blobs_tags_smoke = b.addRunArtifact(blobs_tags_smoke_exe);
    const blobs_tags_smoke_step = b.step("blobs-tags-api-smoke", "Run Tags public API smoke (blobs_tags_api)");
    blobs_tags_smoke_step.dependOn(&run_blobs_tags_smoke.step);
    iroh_oracle_step.dependOn(&install_blobs_tags_smoke.step);

    // `zig build blobs-rpc-remote-store` — remote store RPC control plane.
    // Terminal mode so a listen-protocol abort cannot mask a fail. Filters the
    // shared module tests prefixed `remote-store:` (framing, per-op handleRequest,
    // real two-endpoint differential). Compiles through the product door, not a
    // concrete picoquic endpoint.
    const blobs_rpc_filters: []const []const u8 = &.{"remote-store:"};
    const blobs_rpc_tests = b.addTest(.{
        .root_module = shared_mod,
        .filters = blobs_rpc_filters,
    });
    const blobs_rpc_step = b.step(
        "blobs-rpc-remote-store",
        "Run remote store RPC control-plane gates (real two-endpoint + framing)",
    );
    if (filterMatchFailure(b, shared_mod, "blobs-rpc-remote-store", blobs_rpc_filters)) |message| {
        blobs_rpc_step.dependOn(&b.addFail(message).step);
    } else {
        blobs_rpc_step.dependOn(&addTerminalTestRun(b, blobs_rpc_tests).step);
    }

    // `zig build test-blobs-streaming` — focused blobs streaming-decode-to-sink
    // gates (sink decoder, streaming get/push, provider reader encode, partial
    // placement/PartialHandle, FsStore reader/import, downloader, remote-store
    // streaming, FFI-shaped buffer semantics). Filters the shared-module tests
    // prefixed `blobs-streaming:`.
    const blobs_streaming_tests = b.addTest(.{
        .root_module = shared_mod,
        .filters = &.{"blobs-streaming:"},
    });
    const blobs_streaming_step = b.step(
        "test-blobs-streaming",
        "Run focused blobs streaming-decode-to-sink gates (`blobs-streaming:`)",
    );
    blobs_streaming_step.dependOn(&addTerminalTestRun(b, blobs_streaming_tests).step);

    // Unit tests for the N-row oracleGateOk predicate (conversion-sweep acceptance).
    const iroh_oracle_test_mod = b.createModule(.{
        .root_source_file = b.path("src/oracle/runner.zig"),
        .target = target,
        .optimize = optimize,
    });
    iroh_oracle_test_mod.addImport("zig_iroh", root_mod);
    iroh_oracle_test_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    iroh_oracle_test_mod.addImport("shared", shared_mod); // S3: oracle shape/report in shared/
    const iroh_oracle_tests = b.addTest(.{ .root_module = iroh_oracle_test_mod });
    const run_iroh_oracle_tests = b.addRunArtifact(iroh_oracle_tests);
    const iroh_oracle_test_step = b.step("test-iroh-oracle", "Unit-test iroh-oracle N-row gate predicate");
    iroh_oracle_test_step.dependOn(&run_iroh_oracle_tests.step);

    // `zig build noq-oracle` — noq BEHAVIORAL oracle floor (D5 trajectory harness).
    // Control stream-echo green + honest fail/blocked for absent engine capabilities.
    // False green (GSO/0-RTT pass) or control non-pass fails the step.
    // Native C sources stay on their owning library module; re-applying a
    // native helper here would double-link the RPK glue.
    // Requires a noq product: the default picoquic-picotls root exports an empty
    // `noq_quic` stub, so the oracle cannot compile without `-Dproduct=noq-*`.
    const noq_oracle_step = b.step(
        "noq-oracle",
        "Run noq BEHAVIORAL oracle scaffold/control gate (requires -Dproduct=noq-picotls|noq-zigtls)",
    );
    if (!product.noq) {
        noq_oracle_step.dependOn(&b.addFail(
            "noq-oracle requires -Dproduct=noq-picotls or -Dproduct=noq-zigtls (default picoquic-picotls has empty noq_quic)",
        ).step);
    } else {
        const noq_oracle_mod = b.createModule(.{
            .root_source_file = b.path("src/engine-noq/oracle/main.zig"),
            .target = target,
            .optimize = optimize,
        });
        noq_oracle_mod.addImport("zig_iroh", root_mod);
        const noq_oracle_exe = b.addExecutable(.{ .name = "noq-oracle", .root_module = noq_oracle_mod });
        const run_noq_oracle = b.addRunArtifact(noq_oracle_exe);
        run_noq_oracle.setCwd(b.path("."));
        noq_oracle_step.dependOn(&run_noq_oracle.step);

        // `zig build test-noq-oracle` — unit tests for the scaffold gate
        // predicates (the false-green guards). The oracle executable never
        // runs these; without this step they compile nowhere.
        const noq_oracle_test_mod = b.createModule(.{
            .root_source_file = b.path("src/engine-noq/oracle/runner.zig"),
            .target = target,
            .optimize = optimize,
        });
        noq_oracle_test_mod.addImport("zig_iroh", root_mod);
        const noq_oracle_tests = b.addTest(.{ .root_module = noq_oracle_test_mod });
        const run_noq_oracle_tests = b.addRunArtifact(noq_oracle_tests);
        const noq_oracle_test_step = b.step("test-noq-oracle", "Unit-test noq-oracle gate predicates (false-green guards)");
        noq_oracle_test_step.dependOn(&run_noq_oracle_tests.step);
        // Round-2 fix: the predicate tests were a standalone step nothing
        // depended on, so they rotted outside the default gate. The default
        // `test` / `test-terminal` gates now run them (noq products only —
        // the module needs the noq engine).
        test_step.dependOn(&run_noq_oracle_tests.step);
        test_terminal_step.dependOn(&addTerminalTestRun(b, noq_oracle_tests).step);
    }

    // `zig build interop` — live picoquic interop handshake + byte checks.
    // Pico-only: the harness drives `zig_iroh.quic.Endpoint`, which is empty
    // on noq products. Create the test compile only for picoquic products;
    // elsewhere the step fails with a named message (the addFail pattern
    // used by test-pico-slot-table above), so check-programs never sees an
    // uncompilable pico test root on a noq product.
    var interop_tests_opt: ?*std.Build.Step.Compile = null;
    if (product.picoquic) {
        const interop_mod = b.createModule(.{
            .root_source_file = b.path("src/engine-picoquic/interop_tests.zig"),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
        });
        interop_mod.addImport("tls", tls_module);
        interop_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
        // Fork-isolation S5: module-style conversion (harness_shared_mod retired).
        // The root consumes the library via `zig_iroh`; picoquic native C flows
        // transitively from its selected engine module. Re-applying the engine
        // helper here would double-link rpk.c.
        interop_mod.addImport("shared", shared_mod);
        interop_mod.addImport("zig_iroh", root_mod);
        interop_tests_opt = b.addTest(.{ .root_module = interop_mod });
    }
    const interop_step = b.step("interop", "Run cross-impl interop integration gate (picoquic products only; use interop-noq for noq)");
    if (!product.picoquic) {
        interop_step.dependOn(&b.addFail("interop requires -Dproduct=picoquic-picotls (use interop-noq for noq products)").step);
    } else {
        const run_interop_tests = b.addRunArtifact(interop_tests_opt.?);
        interop_step.dependOn(&reference_preflight.step);
        interop_step.dependOn(&run_interop_tests.step);
    }

    // `zig build interop-noq` — greenfield noq client against the
    // same cargo-spawned real iroh server. Keep `interop` on picoquic.
    const noq_interop_mod = b.createModule(.{
        .root_source_file = b.path("src/engine-noq/harness/noq_interop_tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    noq_interop_mod.addImport("tls", tls_module);
    noq_interop_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    // Fork-isolation S4: module-style conversion (harness_shared_mod retired).
    // The root consumes `zig_iroh` + `shared` + the selected `engine` by name.
    // Native C remains attached to its owning library module; re-applying a
    // native helper here would double-link RPK glue. This harness names engine
    // only on noq products; under picoquic the step remains non-functional.
    noq_interop_mod.addImport("shared", shared_mod);
    noq_interop_mod.addImport("zig_iroh", root_mod);
    if (product.noq) noq_interop_mod.addImport("engine", seam.engine);
    configureZigtlsFeature(noq_interop_mod, build_options_module, zigtls_mod);

    // The mirror check lives in the C4 reference-preflight now (all four peers,
    // lane-aware) — the old single-file `cmp` was both redundant and fragile outside
    // the shared-root layout (a jj lane has no ../interop sibling).
    const rust_peer_prebuild = b.addSystemCommand(&.{
        "cargo",
        "build",
        "--locked",
        "--manifest-path",
        "../iroh/Cargo.toml",
        "--example",
        "interop_peer",
    });
    configureRustPeerRun(rust_peer_prebuild);
    rust_peer_prebuild.step.dependOn(&reference_preflight.step);

    // Prebuild the raw-noq hostile peer used by realpeer H1/M1/H3 legs.
    const hostile_peer_prebuild = b.addSystemCommand(&.{
        "cargo",
        "build",
        "--locked",
        "--manifest-path",
        "../iroh/Cargo.toml",
        "--example",
        "noq_hostile_peer",
    });
    configureRustPeerRun(hostile_peer_prebuild);
    hostile_peer_prebuild.step.dependOn(&reference_preflight.step);

    // Keep picotls interop-noq as the regression anchor; zigtls probe is separate.
    // realpeer H1/M1/H3(+mutation-RED)/H5/H2 close the real-peer verification
    // legs against the raw-noq hostile peer (or frame-level for H5/H2).
    // K2 split (FR2 merged onto current main): the "5d-B" filter is pruned from
    // THIS module's filter set — the test lives in harness/noq_gate.zig (owned
    // by the collected variant step below), so it matched zero tests in
    // noq_interop_mod (known OBS-3 dangling filter; the configure-time filter
    // check rejects dangling filters outright). Current-main D10 stream-credit
    // probes are retained, and the SAME array is used for configure-time
    // checking and compilation (CONFIRM-FR4 F13).
    const noq_interop_filters: []const []const u8 = &.{
        "5d-A: Zig-noq client completes RPK handshake and echo with real Rust iroh server",
        "5f-A: real Rust iroh client completes RPK handshake and echo with Zig-noq server",
        "realpeer H1: smoothed RTT not inflated after handshake with raw-noq peer",
        "realpeer M1: non-v1 long header inject during live conn does not kill it",
        "realpeer H3: raw-noq peer induces real RFC 9000 §10.3 reset → Zig drains",
        "realpeer H3 mutation-RED: disable peer-token match misses the real reset",
        "realpeer H5 decode: ACK with 32 ranges accepted (cap is 64)",
        "realpeer H2 forTest: data-space PTO includes max_ack_delay (peer-load ready)",
        "D10 realpeer: Rust client opens 401 sequential bidi streams over one Zig-noq connection",
        "D10 realpeer: Zig-noq client opens 401 sequential bidi streams against a Rust server",
        "ceiling-1 realpeer: five Rust clients hold 14 bidi streams each on one Zig-noq endpoint",
        "ceiling-3 realpeer: Rust client holds 100 bidi streams on one Zig-noq connection",
        "ceiling-3 realpeer: Rust client holds 100 uni streams on one Zig-noq connection",
        "ceiling-3 realpeer: Zig-noq client holds 100 bidi streams against a Rust server",
        "ceiling-3 realpeer: Zig-noq client holds 100 uni streams against a Rust server",
        "D10 canary: three product-loopback stream-credit legs on one connection per leg",
        "DCID: one real Rust iroh endpoint opens two concurrent ALPN connections to one Zig endpoint under handshake-datagram loss",
        "ticket-redial: Zig-noq-zigtls client redials two-ALPN Rust server with second ALPN after the ticket arrived",
        "close-at-once realpeer: Zig client reads both streams after Rust server writes and closes",
        "close-at-once realpeer: Zig client keeps 20 connections whose Rust peer closes before writing",
        "close-at-once realpeer: Zig server accepts after Rust client writes and closes",
        "S2b realpeer: Zig-noq client uses path 0 with a real Rust noq server",
        "S2b realpeer: real Rust noq client uses path 0 with a Zig-noq server",
        "S2b realpeer legacy control: non-negotiating Rust peer still uses legacy path 0",
    };
    // Noq-only test compiles: the harness @imports "engine" (wired only on
    // noq products above), so on picoquic these compiles cannot succeed.
    // Create them only for noq products; elsewhere their steps fail with a
    // named message. This keeps check-programs' test walk green per product.
    var noq_interop_tests_opt: ?*std.Build.Step.Compile = null;
    var run_noq_interop_tests_opt: ?*std.Build.Step.Run = null;
    if (product.noq) {
        noq_interop_tests_opt = b.addTest(.{
            .root_module = noq_interop_mod,
            .filters = noq_interop_filters,
        });
        const run_ni = b.addRunArtifact(noq_interop_tests_opt.?);
        configureRustPeerRun(run_ni);
        run_ni.step.dependOn(&rust_peer_prebuild.step);
        run_ni.step.dependOn(&hostile_peer_prebuild.step);
        run_noq_interop_tests_opt = run_ni;
    }
    const noq_interop_step = b.step("interop-noq", "Run bidirectional Zig-noq interop against the real Rust iroh peer (NOQ products only)");
    if (!product.noq) {
        noq_interop_step.dependOn(&b.addFail("interop-noq requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else {
        noq_interop_step.dependOn(&reference_preflight.step);
        wireFilteredRun(b, noq_interop_step, noq_interop_mod, "interop-noq", noq_interop_filters, &run_noq_interop_tests_opt.?.step);
    }
    const check_noq_interop_compile_step = b.step(
        "check-noq-interop-compile",
        "Compile-only gate: noq interop test graph without cargo/Rust peers (NOQ products only)",
    );
    if (!product.noq) {
        check_noq_interop_compile_step.dependOn(&b.addFail("check-noq-interop-compile requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else {
        check_noq_interop_compile_step.dependOn(&noq_interop_tests_opt.?.step);
    }
    // The 5d-B server-side RPK spoof oracle is owned by noq_gate.zig, which
    // is intentionally absent from the peerless engine unit root. Re-invoke a
    // filtered engine test binary with the explicit socket-harness collection
    // option so `interop-noq` retains the same probe without making `test`
    // collect it incidentally.
    const noq_interop_5db_collected_step = b.step(
        "interop-noq-5db-collected",
        "INTERNAL: run the collected 5d-B NOQ server-side RPK interop oracle",
    );
    if (product.noq and collect_noq_socket_harness) {
        const noq_gate_5db_filters: []const []const u8 = &.{"5d-B: server learns a verified peer, mints a fresh CID, and rejects a spoofed RPK"};
        const noq_gate_5db_tests = b.addTest(.{
            .root_module = seam.engine,
            .filters = noq_gate_5db_filters,
        });
        const run_noq_gate_5db_tests = b.addRunArtifact(noq_gate_5db_tests);
        wireFilteredRun(b, noq_interop_5db_collected_step, seam.engine, "interop-noq-5db-collected", noq_gate_5db_filters, &run_noq_gate_5db_tests.step);
    } else {
        const interop_5db_collection_disabled = b.addFail(
            "interop-noq-5db-collected requires a NOQ product and -Dcollect_noq_socket_harness=true",
        );
        noq_interop_5db_collected_step.dependOn(&interop_5db_collection_disabled.step);
    }
    if (product.noq) {
        const run_collected_5db = b.addSystemCommand(&.{
            b.graph.zig_exe,
            "build",
            b.fmt("-Dproduct={s}", .{product_name}),
            "-Dcollect_noq_socket_harness=true",
            b.fmt("-Dnoq_multipath={}", .{noq_multipath}),
            b.fmt("-Dnoq_nat={}", .{noq_nat}),
            "interop-noq-5db-collected",
            "--summary",
            "all",
        });
        run_collected_5db.setCwd(b.path("."));
        run_collected_5db.has_side_effects = true;
        noq_interop_step.dependOn(&run_collected_5db.step);
    }

    // Informational: Zig-noq-zigtls client → real iroh. NOT a promotion gate
    // (wire-compat vs rustls is unproven; red is diagnostic, not a S3-core fail).
    const noq_interop_zigtls_filters: []const []const u8 = &.{"S3-probe: Zig-noq-zigtls client vs real Rust iroh server"};
    var noq_interop_zigtls_tests_opt: ?*std.Build.Step.Compile = null;
    var run_noq_interop_zigtls_tests_opt: ?*std.Build.Step.Run = null;
    if (product.noq and zigtls_enabled) {
        noq_interop_zigtls_tests_opt = b.addTest(.{
            .root_module = noq_interop_mod,
            .filters = noq_interop_zigtls_filters,
        });
        const run_nz = b.addRunArtifact(noq_interop_zigtls_tests_opt.?);
        configureRustPeerRun(run_nz);
        run_nz.step.dependOn(&rust_peer_prebuild.step);
        run_noq_interop_zigtls_tests_opt = run_nz;
    }
    const noq_interop_zigtls_step = b.step("interop-noq-zigtls", "INFORMATIONAL: Zig-noq-zigtls client vs real Rust iroh (not a promotion gate)");
    if (!product.noq) {
        noq_interop_zigtls_step.dependOn(&b.addFail("interop-noq-zigtls requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else if (zigtls_enabled) {
        wireFilteredRun(b, noq_interop_zigtls_step, noq_interop_mod, "interop-noq-zigtls", noq_interop_zigtls_filters, &run_noq_interop_zigtls_tests_opt.?.step);
    } else {
        noq_interop_zigtls_step.dependOn(&zigtls_disabled_step.step);
    }

    const zigtls_resumption_filters: []const []const u8 = &.{"B1-resumption: Zig-noq-zigtls resumes a second connection with real Rust iroh"};
    var zigtls_resumption_interop_tests_opt: ?*std.Build.Step.Compile = null;
    var run_zigtls_resumption_interop_tests_opt: ?*std.Build.Step.Run = null;
    if (product.noq and zigtls_enabled) {
        zigtls_resumption_interop_tests_opt = b.addTest(.{
            .root_module = noq_interop_mod,
            .filters = zigtls_resumption_filters,
        });
        const run_zigtls_resumption_interop = b.addRunArtifact(zigtls_resumption_interop_tests_opt.?);
        configureRustPeerRun(run_zigtls_resumption_interop);
        run_zigtls_resumption_interop.step.dependOn(&rust_peer_prebuild.step);
        run_zigtls_resumption_interop_tests_opt = run_zigtls_resumption_interop;
    }
    const zigtls_resumption_interop_step = b.step("test-zigtls-resumption-interop", "Run real rustls/iroh two-connection zigtls PSK resumption oracle");
    if (!product.noq) {
        zigtls_resumption_interop_step.dependOn(&b.addFail("test-zigtls-resumption-interop requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else if (zigtls_enabled) {
        wireFilteredRun(b, zigtls_resumption_interop_step, noq_interop_mod, "test-zigtls-resumption-interop", zigtls_resumption_filters, &run_zigtls_resumption_interop_tests_opt.?.step);
    } else {
        zigtls_resumption_interop_step.dependOn(&zigtls_disabled_step.step);
    }

    const f2_certreq_filters: []const []const u8 = &.{
        "F2-positive: real Rust iroh client completes client auth with Zig-noq-zigtls server",
        "F2-negative: zigtls server rejects Rust client when CertificateRequest has no common signature schemes",
        "F2-negative: Zig-noq-zigtls client rejects CertificateRequest without offered Ed25519 through NOQ",
    };
    var f2_certreq_oracle_tests_opt: ?*std.Build.Step.Compile = null;
    var run_f2_certreq_oracle_tests_opt: ?*std.Build.Step.Run = null;
    if (product.noq and zigtls_enabled) {
        f2_certreq_oracle_tests_opt = b.addTest(.{
            .root_module = noq_interop_mod,
            .filters = f2_certreq_filters,
        });
        const run_f2_certreq_oracle = b.addRunArtifact(f2_certreq_oracle_tests_opt.?);
        configureRustPeerRun(run_f2_certreq_oracle);
        run_f2_certreq_oracle.step.dependOn(&rust_peer_prebuild.step);
        run_f2_certreq_oracle_tests_opt = run_f2_certreq_oracle;
    }
    const f2_certreq_oracle_step = b.step("test-f2-certreq-oracle", "Run zigtls F2 CertificateRequest Rust-client oracle");
    if (!product.noq) {
        f2_certreq_oracle_step.dependOn(&b.addFail("test-f2-certreq-oracle requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else if (zigtls_enabled) {
        wireFilteredRun(b, f2_certreq_oracle_step, noq_interop_mod, "test-f2-certreq-oracle", f2_certreq_filters, &run_f2_certreq_oracle_tests_opt.?.step);
    } else {
        f2_certreq_oracle_step.dependOn(&zigtls_disabled_step.step);
    }

    const malformed_spki_filters: []const []const u8 = &.{
        "SPKI-negative: zigtls server rejects malformed client raw public key certificate",
    };
    var malformed_spki_oracle_tests_opt: ?*std.Build.Step.Compile = null;
    var run_malformed_spki_oracle_tests_opt: ?*std.Build.Step.Run = null;
    if (product.noq and zigtls_enabled) {
        malformed_spki_oracle_tests_opt = b.addTest(.{
            .root_module = noq_interop_mod,
            .filters = malformed_spki_filters,
        });
        const run_malformed_spki_oracle = b.addRunArtifact(malformed_spki_oracle_tests_opt.?);
        configureRustPeerRun(run_malformed_spki_oracle);
        run_malformed_spki_oracle_tests_opt = run_malformed_spki_oracle;
    }
    const malformed_spki_oracle_step = b.step("test-zigtls-malformed-spki-oracle", "Run zigtls malformed-SPKI live reject oracle");
    if (!product.noq) {
        malformed_spki_oracle_step.dependOn(&b.addFail("test-zigtls-malformed-spki-oracle requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else if (zigtls_enabled) {
        wireFilteredRun(b, malformed_spki_oracle_step, noq_interop_mod, "test-zigtls-malformed-spki-oracle", malformed_spki_filters, &run_malformed_spki_oracle_tests_opt.?.step);
    } else {
        malformed_spki_oracle_step.dependOn(&zigtls_disabled_step.step);
    }

    // `zig build test-zigtls-noq` — S3 core + SECURITY-PREP live spoof-reject:
    // Zig↔Zig zigtls over real UDP (positive smoke) + forged-RPK reject (negative).
    // P5: these probes live in the ENGINE module (noq_zigtls_gate.zig +
    // connection.zig); a root_mod addTest cannot collect another module's
    // tests, which silently ran ZERO tests here after the fork-isolation S5
    // engine-module split. Filter the engine test binary instead. Filters are
    // EXACT test names — keep them byte-identical to the test declarations.
    // FR2: removed the else-branch `root_mod` test compile with an EMPTY filter
    // list (an empty list runs EVERY root test — a latent false-green trap).
    const zigtls_noq_step = b.step("test-zigtls-noq", "Run Zig-noq↔Zig-noq zigtls smoke + live forged-RPK reject (S3 + SECURITY-PREP)");
    if (zigtls_enabled and product.noq) {
        addFilteredTestDependency(b, zigtls_noq_step, seam.engine, "test-zigtls-noq", &.{
            "S3: Zig-noq <-> Zig-noq zigtls real-socket 1-RTT+RPK+echo",
            "S3-diag: zigtls Connection TestPair establish + stream echo",
            "zigtls-sec: live connection rejects forged-RPK / wrong-SPKI (server verify)",
            "noq-zigtls saved ticket: a ticket bound to another ALPN does not fit a 0-RTT dial",
            "noq-zigtls saved ticket: an expired ticket does not fit a 0-RTT dial and is dropped",
            "noq-zigtls saved ticket: explicit 0-RTT ticket that does not fit the dial is declined",
            "noq-zigtls saved ticket: a non-0-RTT ticket is not reported as offering 0-RTT",
        });
    } else if (zigtls_enabled) {
        zigtls_noq_step.dependOn(&b.addFail("test-zigtls-noq requires a NOQ product").step);
    } else {
        zigtls_noq_step.dependOn(&zigtls_disabled_step.step);
    }

    // `zig build test-ticket-redial` — noq-zigtls-saved-ticket-breaks-redial:
    // a saved TLS ticket must never fail a dial that would succeed without it.
    // Focused evidence gate over the two owning modules: the public Endpoint
    // redial tests (shared) and the engine dial-fit tests (engine-noq). The
    // interop leg (real Rust peer) is the `interop-noq` step's, not this one's.
    const ticket_redial_step = b.step("test-ticket-redial", "Run the saved-ticket redial dial-fit tests (public Endpoint + noq engine)");
    if (zigtls_enabled and product.noq) {
        const ticket_public_filters: []const []const u8 = &.{
            "saved zigtls ticket: public Endpoint",
            "zero-rtt: public Endpoint 0-RTT dial falls back",
        };
        const ticket_public_tests = b.addTest(.{ .root_module = seam.shared, .filters = ticket_public_filters });
        const run_ticket_public_tests = b.addRunArtifact(ticket_public_tests);
        wireFilteredRun(b, ticket_redial_step, seam.shared, "test-ticket-redial", ticket_public_filters, &run_ticket_public_tests.step);
        const ticket_engine_filters: []const []const u8 = &.{
            "noq-zigtls saved ticket:",
        };
        const ticket_engine_tests = b.addTest(.{ .root_module = seam.engine, .filters = ticket_engine_filters });
        const run_ticket_engine_tests = b.addRunArtifact(ticket_engine_tests);
        wireFilteredRun(b, ticket_redial_step, seam.engine, "test-ticket-redial", ticket_engine_filters, &run_ticket_engine_tests.step);
    } else if (zigtls_enabled) {
        ticket_redial_step.dependOn(&b.addFail("test-ticket-redial requires a NOQ product").step);
    } else {
        ticket_redial_step.dependOn(&zigtls_disabled_step.step);
    }

    // `zig build test-zigtls-client-cert` — F2 client-side certificate-required
    // gap. The `ZCERT:` repro + stay-GREEN controls span three modules: the
    // zigtls engine session (zigtls_mod), the noq-zigtls adapter + its PSK
    // resumption control (seam.tls_backend), and the noq-zigtls transport
    // (seam.engine). Filters are substring matches (per the test-zigtls-noq
    // note), so "ZCERT:" collects every prefixed test; one exact name adds the
    // PSK-resumption control the fix must not regress. P5: each module's tests
    // are collected by that module's own test binary, so there is one leg each.
    //
    // The zigtls leg ALSO names "library root is wired": session.zig and
    // state.zig are only analysed through root.zig's named test (`_ = tls13;`)
    // and the unnamed collection block in tls13.zig. A filter that drops the
    // root test severs that chain, and the leg then passes having run ZERO
    // tests (measured on the phase-1 step: "run test success", no count).
    const zcert_step = b.step("test-zigtls-client-cert", "Run the F2 zigtls client missing-server-certificate repro + controls");
    if (zigtls_enabled) {
        if (zigtls_mod) |zm| {
            const zcert_session_filters: []const []const u8 = &.{ "ZCERT:", "library root is wired" };
            const zcert_engine_session_tests = b.addTest(.{ .root_module = zm, .filters = zcert_session_filters });
            const run_zcert_engine_session_tests = b.addRunArtifact(zcert_engine_session_tests);
            wireFilteredRun(b, zcert_step, zm, "test-zigtls-client-cert", zcert_session_filters, &run_zcert_engine_session_tests.step);
        }
        if (seam.tls_backend) |tb| {
            const zcert_adapter_filters: []const []const u8 = &.{ "ZCERT:", "tls-zig-native protected ticket resumes second session" };
            const zcert_adapter_tests = b.addTest(.{
                .root_module = tb,
                .filters = zcert_adapter_filters,
            });
            const run_zcert_adapter_tests = b.addRunArtifact(zcert_adapter_tests);
            wireFilteredRun(b, zcert_step, tb, "test-zigtls-client-cert", zcert_adapter_filters, &run_zcert_adapter_tests.step);
        }
        if (product.noq) {
            const zcert_transport_filters: []const []const u8 = &.{"ZCERT:"};
            const zcert_transport_tests = b.addTest(.{ .root_module = seam.engine, .filters = zcert_transport_filters });
            const run_zcert_transport_tests = b.addRunArtifact(zcert_transport_tests);
            wireFilteredRun(b, zcert_step, seam.engine, "test-zigtls-client-cert", zcert_transport_filters, &run_zcert_transport_tests.step);
        }
    } else {
        zcert_step.dependOn(&zigtls_disabled_step.step);
    }

    // `zig build test-zigtls-l2` — focused zigtls memory-safety (L2) tests.
    // Filters are substring matches; each leg names the owning module's test
    // binary (P5: the zigtls unit root and the tls_backend adapter root collect
    // their own tests). The zigtls leg also names "library root is wired" so
    // the root→tls13→session collection chain stays wired (a filter that drops
    // it collects ZERO session tests and silently passes).
    const zigtls_l2_step = b.step("test-zigtls-l2", "Run the focused zigtls memory-safety (L2) tests in both owning modules");
    if (zigtls_enabled) {
        if (zigtls_mod) |zm| {
            const l2_session_tests = b.addTest(.{
                .root_module = zm,
                .filters = &.{
                    "ServerHello encode allocation failures leave no double free and preserve OutOfMemory",
                    "enqueue handshake record consumes an owned body exactly once",
                    "application_data action lifetime is explicit and scratch is scrubbed at deinit",
                    "coalesced legal flight with more than sixteen actions completes in order",
                    "pending handshake exceeds configured cap before authentication and fails closed",
                    "EncryptedExtensions self-check failure frees its output",
                    "failed key-ready action append preserves pending event",
                    "application_data append OOM releases the owned plaintext copy without leaking",
                    "appendOutput failure preserves target bytes/offsets and stays deinitializable",
                    "QUIC handshake retains no record-mode flight",
                    "zigtls-oom:",
                    "library root is wired",
                },
            });
            zigtls_l2_step.dependOn(&b.addRunArtifact(l2_session_tests).step);
        }
        if (seam.tls_backend) |tb| {
            const l2_adapter_tests = b.addTest(.{
                .root_module = tb,
                .filters = &.{
                    "appendOutput failure preserves target bytes/offsets and stays deinitializable",
                    "QUIC handshake retains no record-mode flight",
                    "QUIC handshake overflow past pending cap classifies as decode_error",
                },
            });
            zigtls_l2_step.dependOn(&b.addRunArtifact(l2_adapter_tests).step);
        }
        if (zigtls_termination_mod) |tm| {
            const l2_termination_tests = b.addTest(.{
                .root_module = tm,
                .filters = &.{"termination ingest returns actions after copying connection effects"},
            });
            zigtls_l2_step.dependOn(&b.addRunArtifact(l2_termination_tests).step);
        }
    } else {
        zigtls_l2_step.dependOn(&zigtls_disabled_step.step);
    }

    // `zig build test-tls-audit` - the regression tests of the 2026-12-29 outside audit of the TLS code. Every
    // test name starts with "TLS-AUDIT:"; each leg is the test binary of the module that owns the tests.
    const tls_audit_step = b.step("test-tls-audit", "Run the regression tests of the TLS audit (2026-12-29)");
    // "library root is wired" keeps the library's files in the test binary; without it the leg runs no test at all.
    const tls_audit_filters: []const []const u8 = &.{ "TLS-AUDIT:", "library root is wired" };
    if (zigtls_mod) |zm| {
        const tls_audit_library_tests = b.addTest(.{ .root_module = zm, .filters = tls_audit_filters });
        tls_audit_step.dependOn(&b.addRunArtifact(tls_audit_library_tests).step);
    } else {
        tls_audit_step.dependOn(&zigtls_disabled_step.step);
    }
    // The noq engine owns its own tests (connection/packet/frame/...): its leg
    // is the engine module's test binary. addFilteredTestDependency refuses at
    // configure time when "TLS-AUDIT:" matches zero tests in the module.
    if (product.noq) {
        addFilteredTestDependency(b, tls_audit_step, seam.engine, "test-tls-audit-noq-engine", &.{"TLS-AUDIT:"});
    }
    // The TLS adapter (src/tls-zigtls/adapter/) owns its own tests: its leg is
    // the tls_backend module's test binary.
    if (seam.tls_backend) |tb| {
        addFilteredTestDependency(b, tls_audit_step, tb, "test-tls-audit-tls-adapter", &.{"TLS-AUDIT:"});
    }
    // src/shared/x509_validation.zig owns its own tests (F-16): its leg is the
    // x509_validation module's test binary.
    addFilteredTestDependency(b, tls_audit_step, x509_validation_mod, "test-tls-audit-x509", &.{"TLS-AUDIT:"});

    // B1 feature-driver composite oracle. The standalone `interop-noq-zigtls`
    // remains diagnostic; this bundle is the run's real-grounded security
    // steering oracle and deliberately reuses, rather than edits, the frozen
    // `test-zigtls-noq` SECURITY-PREP surface.
    const zigtls_library_security_oracle_step = b.step(
        "test-zigtls-library-security-oracle",
        "Run B1 zigtls library security oracle bundle (real Rust peer + live NOQ negatives)",
    );
    if (!product.noq) {
        zigtls_library_security_oracle_step.dependOn(&b.addFail("test-zigtls-library-security-oracle requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else if (zigtls_enabled) {
        zigtls_library_security_oracle_step.dependOn(&run_noq_interop_zigtls_tests_opt.?.step);
        zigtls_library_security_oracle_step.dependOn(&run_zigtls_resumption_interop_tests_opt.?.step);
        zigtls_library_security_oracle_step.dependOn(&run_f2_certreq_oracle_tests_opt.?.step);
        zigtls_library_security_oracle_step.dependOn(&run_malformed_spki_oracle_tests_opt.?.step);
        zigtls_library_security_oracle_step.dependOn(zigtls_noq_step);
    } else {
        zigtls_library_security_oracle_step.dependOn(&zigtls_disabled_step.step);
    }

    // `zig build test-noq-large-transfer` — N-0 production-boundary gate:
    // large stream transfers must cross factory -> transport.zig vtable ->
    // transport_noq socket pump, not the raw sans-io driver. F2 requires
    // LOSSY / BDP-THROTTLED / NEVER-DRAIN discriminating variants (not lossless-only).
    const noq_large_transfer_mod = b.createModule(.{
        .root_source_file = b.path("src/engine-noq/harness/noq_large_transfer_gate.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    noq_large_transfer_mod.addImport("tls", tls_module);
    // Fork-isolation S4: module-style conversion (harness_shared_mod retired;
    // native deps flow from their owning module; this harness needs `engine`
    // only on noq products).
    noq_large_transfer_mod.addImport("shared", shared_mod);
    noq_large_transfer_mod.addImport("zig_iroh", root_mod);
    if (product.noq) noq_large_transfer_mod.addImport("engine", seam.engine);
    const noq_large_transfer_filters: []const []const u8 = &.{"N-0"};
    var noq_large_transfer_tests_opt: ?*std.Build.Step.Compile = null;
    var run_noq_large_transfer_tests_opt: ?*std.Build.Step.Run = null;
    if (product.noq) {
        noq_large_transfer_tests_opt = b.addTest(.{
            .root_module = noq_large_transfer_mod,
            .filters = noq_large_transfer_filters,
        });
        run_noq_large_transfer_tests_opt = b.addRunArtifact(noq_large_transfer_tests_opt.?);
    }
    const noq_large_transfer_step = b.step("test-noq-large-transfer", "Run production-boundary noq large-transfer gate (lossy/BDP/never-drain; NOQ products only)");
    if (!product.noq) {
        noq_large_transfer_step.dependOn(&b.addFail("test-noq-large-transfer requires a NOQ product (-Dproduct=noq-picotls or -Dproduct=noq-zigtls)").step);
    } else {
        wireFilteredRun(b, noq_large_transfer_step, noq_large_transfer_mod, "test-noq-large-transfer", noq_large_transfer_filters, &run_noq_large_transfer_tests_opt.?.step);
    }

    // `zig build gossip-quic-interop` — Zig-to-Zig gossip over real QUIC (3a).
    const gossip_quic_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/gossip/gates/gossip_quic_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    gossip_quic_mod.addImport("zig_iroh", root_mod);
    const gossip_quic_exe = b.addExecutable(.{ .name = "gossip-quic-interop", .root_module = gossip_quic_mod });
    const run_gossip_quic = b.addRunArtifact(gossip_quic_exe);
    const gossip_quic_step = b.step("gossip-quic-interop", "Run Zig-to-Zig gossip-over-QUIC gate");
    gossip_quic_step.dependOn(&run_gossip_quic.step);

    // `zig build safety-sanitizers` — run interop gates under the best sanitizer substitute
    // available in this Zig build. C ASan/UBSan link attempts are recorded in the report.
    const safety_blobs_interop_mod = b.createModule(.{
        .root_source_file = b.path("src/blobs_interop.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
        .link_libc = true,
    });
    safety_blobs_interop_mod.addImport("bench_telemetry", safety_bench_telemetry_mod);
    safety_blobs_interop_mod.addImport("interop_lifecycle", safety_interop_lifecycle_mod);
    // Fork-isolation S1: module-import conversion; the sanitized tree, native
    // deps, and ASan runtime all flow from safety_root_mod.
    safety_blobs_interop_mod.addImport("zig_iroh", safety_root_mod);
    const safety_blobs_interop_exe = b.addExecutable(.{ .name = "blobs-interop-safety", .root_module = safety_blobs_interop_mod });
    safety_blobs_interop_exe.bundle_ubsan_rt = true;
    const run_safety_blobs_interop = b.addRunArtifact(safety_blobs_interop_exe);
    configureAsanRun(run_safety_blobs_interop);

    const safety_relay_interop_mod = b.createModule(.{
        .root_source_file = b.path("relay_interop_test.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
    });
    safety_relay_interop_mod.addImport("zig_iroh", safety_root_mod);
    safety_relay_interop_mod.addImport("interop_lifecycle", safety_interop_lifecycle_mod);
    const safety_relay_interop_exe = b.addExecutable(.{ .name = "relay-interop-safety", .root_module = safety_relay_interop_mod });
    safety_relay_interop_exe.bundle_ubsan_rt = true;
    const run_safety_relay_interop = b.addRunArtifact(safety_relay_interop_exe);
    configureAsanRun(run_safety_relay_interop);

    const safety_gossip_quic_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/gossip/gates/gossip_quic_test.zig"),
        .target = target,
        .optimize = .ReleaseSafe,
        .link_libc = true,
    });
    safety_gossip_quic_mod.addImport("zig_iroh", safety_root_mod);
    const safety_gossip_quic_exe = b.addExecutable(.{ .name = "gossip-quic-interop-safety", .root_module = safety_gossip_quic_mod });
    safety_gossip_quic_exe.bundle_ubsan_rt = true;
    const run_safety_gossip_quic = b.addRunArtifact(safety_gossip_quic_exe);
    configureAsanRun(run_safety_gossip_quic);

    const safety_sanitizers_step = b.step("safety-sanitizers", "Run ReleaseSafe interop sanitizer substitute gates");
    // Serialize the three safety legs so their stdout cannot interleave under
    // parallel -jN (marker grading needs each PASS line intact in gate.log).
    run_safety_relay_interop.step.dependOn(&run_safety_blobs_interop.step);
    run_safety_gossip_quic.step.dependOn(&run_safety_relay_interop.step);
    safety_sanitizers_step.dependOn(&run_safety_gossip_quic.step);

    // `zig build safety-leaks` — run debug allocator interop leak checks.
    // Honest coverage: blobs via the Zig test allocator (leaks
    // fail the test binary), relay + gossip via their own DebugAllocator with
    // leak=fail at exit (they used page_allocator before, which made the old
    // "GPA leak checking for all 3 targets" claim false).
    const safety_leaks_step = b.step(
        "safety-leaks",
        "Run interop gates under Zig GPA leak checking (blobs: test allocator; relay/gossip: DebugAllocator, leak=fail)",
    );
    safety_leaks_step.dependOn(&run_blobs_interop.step);
    safety_leaks_step.dependOn(&run_relay_interop.step);
    safety_leaks_step.dependOn(&run_gossip_quic.step);

    // `zig build fuzz-decoders -- --iters 256` — bounded corpus fuzz for wire decoders.
    // Product-aware (K2 / BA-06): builds under every mono product. Shared
    // decoders run on all three; bench/fuzz_decoders.zig reports the noq-only
    // quic targets as FUZZ_SKIPPED on picoquic-picotls (and the summary carries
    // ran=/skipped=/product=).
    // The exe links the ASan-instrumented safety wire-decode archives via
    // safety_root_mod; link inputs do not propagate sanitizer requirements to
    // the exe link (the picoquic products get it transitively from the safety
    // engine wiring above, a pure-Zig exe root does not), so attach the ASan
    // runtime here too for the products that carry sanitized C archives.
    const fuzz_decoders_mod = b.createModule(.{
        .root_source_file = b.path("bench/fuzz_decoders.zig"),
        .target = target,
        .optimize = optimize,
    });
    fuzz_decoders_mod.addImport("zig_iroh", safety_root_mod);
    if (product.picotls or product.picoquic) linkAsanRuntime(b, fuzz_decoders_mod, asan_lib_path);
    const fuzz_decoders_exe = b.addExecutable(.{ .name = "fuzz-decoders", .root_module = fuzz_decoders_mod });
    fuzz_decoders_exe.bundle_ubsan_rt = true;
    const run_fuzz_decoders = b.addRunArtifact(fuzz_decoders_exe);
    configureAsanRun(run_fuzz_decoders);
    // Explicit package-relative corpus path — the harness's
    // built-in default ("fuzz/corpus") is cwd-relative and silently breaks from any
    // other cwd. A user --corpus still wins (parseArgs takes the last occurrence).
    run_fuzz_decoders.addArg("--corpus");
    run_fuzz_decoders.addFileArg(b.path("fuzz/corpus"));
    if (b.args) |args| run_fuzz_decoders.addArgs(args);
    const fuzz_decoders_step = b.step("fuzz-decoders", "Run bounded decoder fuzz harness");
    fuzz_decoders_step.dependOn(&run_fuzz_decoders.step);

    // Gate-integrity: prove the nets catch injected defects (not theater).
    // Nested gates (rebase onto lyntqrpm): product.picoquic OUTER (engine present?)
    // then devSourcePresent INNER (source present?). Both required.
    // These two probes intentionally import picoquic-only surfaces; do not pull
    // them into noq-only product builds where the engine is correctly elided.
    var uaf_inject_gate_dep: ?*std.Build.Step = null;
    if (product.picoquic) {
        // (1) C-side double picoquic_delete_cnx → ASan abort under safety_picoquic.
        // GATED: absent in the released package (bench/ is not shipped).
        if (devSourcePresent(b, "bench/uaf_inject_probe.zig")) {
            const uaf_inject_mod = b.createModule(.{
                .root_source_file = b.path("bench/uaf_inject_probe.zig"),
                .target = target,
                .optimize = .ReleaseSafe,
            });
            uaf_inject_mod.addImport("zig_iroh", safety_root_mod);
            const uaf_inject_exe = b.addExecutable(.{ .name = "uaf-inject-probe", .root_module = uaf_inject_mod });
            uaf_inject_exe.bundle_ubsan_rt = true;
            const run_uaf_inject = b.addRunArtifact(uaf_inject_exe);
            configureAsanRun(run_uaf_inject);
            // Sanitized C traps the double-free (UBSan illegal-instruction → ABRT). That
            // is the catch; exit-0 / UAF_INJECT_MISS would mean the net is blind.
            run_uaf_inject.addCheck(.{ .expect_term = .{ .signal = std.posix.SIG.ABRT } });
            const uaf_inject_step = b.step("uaf-inject-probe", "injected C-side UAF must be caught by sanitized build (expect SIGABRT)");
            uaf_inject_step.dependOn(&run_uaf_inject.step);
            uaf_inject_gate_dep = &run_uaf_inject.step;
        }

        // The `quic-ownership-probe` step lived here. It pinned the exclusive-owner
        // panic of the legacy `transport/quic.zig` Endpoint (stopgap);
        // both the guard and the endpoint were retired with the default product, so
        // there is nothing left for it to mutate-RED against. The greenfield actor
        // owns its own loop instead of policing caller threads.
    } else {
        const uaf_disabled = b.addFail("uaf-inject-probe requires a product with picoquic enabled");
        const uaf_inject_step = b.step("uaf-inject-probe", "Picoquic-only UAF probe (disabled for this product)");
        uaf_inject_step.dependOn(&uaf_disabled.step);
    }

    // (2) Fuzz harness must exit nonzero when crashes > 0 (self-check path).
    // The harness now compiles on every product (K2: product-aware targets),
    // but this leg stays NOQ-only by gate-integrity design: gate-integrity runs
    // one negative-control leg per product — the sanitized-C UAF catch on
    // picoquic-picotls, the fuzz fail-on-crash self-check on the noq products.
    // regression-matrix-floor.yaml `fuzz-crash-exit-probe` applies_to tracks this.
    var fuzz_crash_exit_gate_dep: ?*std.Build.Step = null;
    const fuzz_crash_exit_step = b.step("fuzz-crash-exit-probe", "fuzz step must fail when crashes > 0 (expect exit 1)");
    if (product.noq) {
        const run_fuzz_crash_exit = b.addRunArtifact(fuzz_decoders_exe);
        configureAsanRun(run_fuzz_crash_exit);
        run_fuzz_crash_exit.addArg("--self-check-nonzero-on-crash");
        run_fuzz_crash_exit.expectExitCode(1);
        fuzz_crash_exit_step.dependOn(&run_fuzz_crash_exit.step);
        fuzz_crash_exit_gate_dep = &run_fuzz_crash_exit.step;
    } else {
        const fuzz_crash_exit_disabled = b.addFail("fuzz-crash-exit-probe is NOQ-only (gate-integrity runs one negative-control leg per product: the sanitized-C UAF catch on picoquic-picotls, the fuzz fail-on-crash self-check on noq products)");
        fuzz_crash_exit_step.dependOn(&fuzz_crash_exit_disabled.step);
    }

    const gate_integrity_step = b.step("gate-integrity", "sanitized-C UAF catch + fuzz fail-on-crash + C4 preflight self-test");
    if (uaf_inject_gate_dep) |dep| gate_integrity_step.dependOn(dep);
    if (fuzz_crash_exit_gate_dep) |dep| gate_integrity_step.dependOn(dep);
    gate_integrity_step.dependOn(&reference_preflight_selftest.step);

    // Best-effort valgrind/memcheck second opinion on
    // the C engine path — the non-sanitized blobs-quic-interop test binary (real QUIC
    // workload). Explicitly NOT a mandatory gate: an absent valgrind prints
    // VALGRIND_UNAVAILABLE and exits 0; that is the honest "unavailable" outcome,
    // not a pass and not a fail.
    const valgrind_probe = b.addSystemCommand(&.{
        "sh",
        "-c",
        "if command -v valgrind >/dev/null 2>&1; then exec valgrind --tool=memcheck --error-exitcode=99 --errors-for-leak-kinds=none --num-callers=20 \"$1\"; else echo 'VALGRIND_UNAVAILABLE: valgrind not on PATH; memcheck second opinion not run (best-effort, not a mandatory gate)' >&2; fi",
        "sh",
    });
    valgrind_probe.addArtifactArg(blobs_quic_tests);
    const valgrind_memcheck_step = b.step(
        "valgrind-memcheck",
        "Best-effort valgrind memcheck second opinion on the C-engine QUIC path (honest unavailable when absent)",
    );
    valgrind_memcheck_step.dependOn(&valgrind_probe.step);

    // Build the release archive only from build.zig.zon
    // `.paths`, then regenerate it canonically, compare it byte-for-byte,
    // clean-extract it, and compile/run package-local gates with fresh caches.
    const package_release_mod = b.createModule(.{
        .root_source_file = b.path("package_release_main.zig"),
        .target = b.graph.host,
        .optimize = .ReleaseSafe,
    });
    const package_release_exe = b.addExecutable(.{
        .name = "package-release",
        .root_module = package_release_mod,
    });
    const package_archive_path = b.fmt(
        "zig-out/{s}-{s}.tar",
        .{ @tagName(manifest.name), manifest.version },
    );

    const create_package_archive = b.addRunArtifact(package_release_exe);
    create_package_archive.addArgs(&.{ "create", package_archive_path });
    const package_release_step = b.step(
        "package-release",
        "Create the deterministic release archive from build.zig.zon .paths",
    );
    package_release_step.dependOn(&create_package_archive.step);

    const check_package_archive = b.addRunArtifact(package_release_exe);
    check_package_archive.addArgs(&.{ "check", package_archive_path });
    check_package_archive.step.dependOn(&create_package_archive.step);
    const package_check_step = b.step(
        "package-check",
        "Package-local: verify, clean-extract, compile, and exercise the archive",
    );
    package_check_step.dependOn(&check_package_archive.step);

    const package_paths_step = b.step(
        "package-paths-check",
        "Compatibility alias for package-check",
    );
    package_paths_step.dependOn(package_check_step);

    // Release-buildability is green only when the clean package and the
    // behavioral NAT/RPK oracles all pass against the default vendored C root.
    const release_buildability_step = b.step(
        "release-buildability",
        "Run package-local and vendored-source WIRE/AUTH release gates",
    );
    release_buildability_step.dependOn(package_check_step);
    release_buildability_step.dependOn(s2_transport_step);
    release_buildability_step.dependOn(noq_wire_diff_step);
    release_buildability_step.dependOn(interop_step);
    release_buildability_step.dependOn(noq_interop_step);

    // `zig build gossip-interop` — live gate vs real iroh-gossip (3b).
    const gossip_interop_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/gossip/gates/gossip_interop_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    gossip_interop_mod.addImport("zig_iroh", root_mod);
    gossip_interop_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    const gossip_interop_exe = b.addExecutable(.{ .name = "gossip-interop", .root_module = gossip_interop_mod });
    const install_gossip_interop = b.addInstallArtifact(gossip_interop_exe, .{});
    const run_gossip_interop = b.addRunArtifact(gossip_interop_exe);
    const gossip_interop_step = b.step("gossip-interop", "Run real iroh-gossip interop gate");
    gossip_interop_step.dependOn(&reference_preflight.step);
    gossip_interop_step.dependOn(&run_gossip_interop.step);
    // control_gossip_live_broadcast receipt-ingest (iroh-oracle declared earlier).
    iroh_oracle_step.dependOn(&install_gossip_interop.step);

    // `zig build docs-interop` — live `/iroh-sync/1` ranger gate vs real iroh-docs.
    const docs_interop_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/docs/gates/docs_interop_test.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    docs_interop_mod.addImport("zig_iroh", root_mod);
    docs_interop_mod.addImport("interop_lifecycle", interop_lifecycle_mod);
    const docs_interop_exe = b.addExecutable(.{ .name = "docs-interop", .root_module = docs_interop_mod });
    const run_docs_interop = b.addRunArtifact(docs_interop_exe);
    const docs_interop_step = b.step("docs-interop", "Run real iroh-docs /iroh-sync/1 ranger interop gate");
    docs_interop_step.dependOn(&reference_preflight.step);
    docs_interop_step.dependOn(&run_docs_interop.step);

    // `zig build gossip-sim` — in-process HyParView/PlumTree sim gate (oracle gossip_simulator).
    const gossip_sim_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/gossip/gates/gossip_sim_gate.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    gossip_sim_mod.addImport("zig_iroh", root_mod);
    const gossip_sim_exe = b.addExecutable(.{ .name = "gossip-sim", .root_module = gossip_sim_mod });
    const install_gossip_sim = b.addInstallArtifact(gossip_sim_exe, .{});
    const run_gossip_sim = b.addRunArtifact(gossip_sim_exe);
    const gossip_sim_step = b.step("gossip-sim", "Run in-process gossip simulator smoke gate");
    gossip_sim_step.dependOn(&run_gossip_sim.step);
    iroh_oracle_step.dependOn(&install_gossip_sim.step);

    // `zig build gossip-api` — public GossipApi / handles / lag / control / metrics gate.
    const gossip_api_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/gossip/gates/gossip_api_gate.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    gossip_api_mod.addImport("zig_iroh", root_mod);
    const gossip_api_exe = b.addExecutable(.{ .name = "gossip-api", .root_module = gossip_api_mod });
    const run_gossip_api = b.addRunArtifact(gossip_api_exe);
    const gossip_api_step = b.step("gossip-api", "Run public GossipApi topic-handle/lifecycle/control/metrics gate");
    gossip_api_step.dependOn(&run_gossip_api.step);

    // `zig build gossip-router` — Router + gossip ProtocolHandler composition gate.
    const gossip_router_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/gossip/gates/gossip_router_gate.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    gossip_router_mod.addImport("zig_iroh", root_mod);
    const gossip_router_exe = b.addExecutable(.{ .name = "gossip-router", .root_module = gossip_router_mod });
    const run_gossip_router = b.addRunArtifact(gossip_router_exe);
    const gossip_router_step = b.step("gossip-router", "Run Router+gossip multi-ALPN composition gate");
    gossip_router_step.dependOn(&run_gossip_router.step);

    // `test-gossip-docs-audit` — focused L8 audit tests (shared_mod, filter
    // "audit:"): gossip pump owner + bounds, docs session deadline/ceiling,
    // store lock/index, atomic FS, ranger comparison budgets, control posture.
    // Exact expected-count check: zero collected tests (or a dropped test)
    // fails the step. New step only; existing steps are untouched (K2).
    {
        const audit_expected_tests = 51;
        const audit_tests = b.addTest(.{ .root_module = shared_mod, .filters = &.{"test.audit:"} });
        const audit_run = std.Build.Step.Run.create(b, "run test-gossip-docs-audit");
        audit_run.addArtifactArg(audit_tests);
        audit_run.addPrefixedDirectoryArg("--cache-dir=", .{ .cwd_relative = b.cache_root.path orelse "." });
        audit_run.addArg(b.fmt("--seed=0x{x}", .{b.graph.random_seed}));
        audit_run.expectExitCode(0);
        audit_run.has_side_effects = true;
        const audit_log = audit_run.captureStdErr(.{});
        const audit_count_check = b.addSystemCommand(&.{
            "sh", "-c",
            \\set -eu
            \\log="$0"; want="$1"
            \\if ! grep -q '^All [0-9][0-9]* tests passed\.$' "$log"; then
            \\  echo "test-gossip-docs-audit: no terminal completion line (zero collected, skipped or crashed)" >&2
            \\  cat "$log" >&2 || true
            \\  exit 1
            \\fi
            \\got="$(grep -c '\.test\.audit:.*\.\.\.OK$' "$log" || true)"
            \\if [ "$got" != "$want" ]; then
            \\  echo "test-gossip-docs-audit: expected $want audit tests passed, got $got" >&2
            \\  cat "$log" >&2 || true
            \\  exit 1
            \\fi
            \\echo "test-gossip-docs-audit: exact count OK ($got audit tests passed)"
            ,
        });
        audit_count_check.addFileArg(audit_log);
        audit_count_check.addArg(b.fmt("{d}", .{audit_expected_tests}));
        const audit_step = b.step("test-gossip-docs-audit", "Run focused L8 gossip/docs audit tests (filter: audit:) with exact expected-count check");
        audit_step.dependOn(&audit_count_check.step);
    }

    // `zig build test-gossipdial` — focused gossip dial-under-lock and
    // last-message tests (shared_mod, filter "gossipdial:").
    _ = addFilteredTestStep(
        b,
        shared_mod,
        "test-gossipdial",
        "Run focused gossip dial and last-message tests (filter: gossipdial:)",
        &.{"gossipdial:"},
    );

    // `zig build test-gossip-slow` — focused slow-gossip-neighbour tests
    // (shared_mod, filter "slow-reader:").
    _ = addFilteredTestStep(
        b,
        shared_mod,
        "test-gossip-slow",
        "Run focused slow gossip neighbour tests (filter: slow-reader:)",
        &.{"slow-reader:"},
    );

    // `zig build gossip-example` — runnable public-API example over real QUIC.
    const gossip_example_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/gossip/gates/gossip_example.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    gossip_example_mod.addImport("zig_iroh", root_mod);
    const gossip_example_exe = b.addExecutable(.{ .name = "gossip-example", .root_module = gossip_example_mod });
    const run_gossip_example = b.addRunArtifact(gossip_example_exe);
    const gossip_example_step = b.step("gossip-example", "Run gossip public-API example (two local peers)");
    gossip_example_step.dependOn(&run_gossip_example.step);

    const native_leaks_check = b.addSystemCommand(&.{
        "sh",         "-c",
        \\set -eu
        \\product="$0"
        \\case "$product" in
        \\  noq-picotls)
        \\    sym_re='picoquic_|iroh_picoquic'
        \\    soname_re='a^'
        \\    ;;
        \\  noq-zigtls)
        \\    sym_re='picoquic_|iroh_picoquic|ptls_|SSL_|EVP_|OPENSSL_'
        \\    soname_re='crypto|ssl|picotls|picoquic'
        \\    ;;
        \\  *)
        \\    echo "check-product-native-leaks: N/A for product '$product'"
        \\    exit 0
        \\    ;;
        \\esac
        \\fail=0
        \\for bin in "$@"; do
        \\  echo "check-product-native-leaks: inspect $bin"
        \\  if [ "$soname_re" != "a^" ]; then
        \\    sonames="$(ldd "$bin" 2>/dev/null | grep -Ei "$soname_re" || true)"
        \\    if [ -n "$sonames" ]; then
        \\      echo "check-product-native-leaks FAIL: product '$product' links forbidden native library in $bin" >&2
        \\      printf '%s\n' "$sonames" >&2
        \\      fail=1
        \\    fi
        \\  fi
        \\  undef="$(nm -u "$bin" 2>/dev/null | grep -E "$sym_re" || true)"
        \\  if [ -n "$undef" ]; then
        \\    echo "check-product-native-leaks FAIL: product '$product' has forbidden undefined symbols in $bin" >&2
        \\    printf '%s\n' "$undef" >&2
        \\    fail=1
        \\  fi
        \\  syms="$(readelf -Ws "$bin" 2>/dev/null | grep -E "$sym_re" || true)"
        \\  if [ -n "$syms" ]; then
        \\    echo "check-product-native-leaks FAIL: product '$product' has forbidden symbols in $bin" >&2
        \\    printf '%s\n' "$syms" >&2
        \\    fail=1
        \\  fi
        \\done
        \\if [ "$fail" -ne 0 ]; then
        \\  exit 1
        \\fi
        \\echo "check-product-native-leaks OK: product '$product'"
        ,
        product_name,
    });
    native_leaks_check.addArtifactArg(unit_tests);
    native_leaks_check.addArtifactArg(gossip_quic_exe);
    native_leaks_check.addArtifactArg(gossip_interop_exe);
    native_leaks_step.dependOn(&native_leaks_check.step);

    // `zig build check-programs` — compile every executable program that any
    // top-level step uses, without running it. Programs that no landing
    // check builds otherwise stop compiling silently (the cross-host bench,
    // the differential bench, and the DNS cross-impl oracle all broke this
    // way). The collector walks the step graph at configure time, so a new
    // program wired into any step is covered without a list to maintain.
    //
    // Test binaries are covered too: every `b.addTest` compile is a program,
    // and several test steps (filtered suites, safety variants, the
    // 32-bit cross-compiles) are not dependencies of the normal `test`
    // step, so walking only `.exe` compiles would miss them. Including
    // `.test` compiles here means a test program that `test` does not build
    // is still compile-checked. The two cross-target test compiles in
    // `check-32bit` (x86-linux-musl, x86_64-linux-gnux32) compile for their
    // foreign targets as part of this walk.
    //
    // Product-incompatible programs are excluded by NOT creating them for
    // that product (bench/main.zig needs picoquic; the stream-capability
    // generator needs noq — see their gating above), never by compile
    // error. Their steps still exist and fail with a named addFail message.
    const check_programs_step = b.step(
        "check-programs",
        "Compile every program that a build step uses, without running it",
    );
    var seen_steps: std.AutoHashMapUnmanaged(*std.Build.Step, void) = .empty;
    seen_steps.put(b.allocator, check_programs_step, {}) catch @panic("OOM");
    var top_it = b.top_level_steps.iterator();
    while (top_it.next()) |top_entry| {
        collectProgramCompiles(b.allocator, &top_entry.value_ptr.*.step, &seen_steps, check_programs_step);
    }
}

/// Short HEAD commit, or "unknown" when neither VCS can answer (exported
/// tarball, no git/jj on PATH).
///
/// `git rev-parse` first — it covers plain checkouts and the colocated root.
/// A `jj workspace add` tree has only `.jj`, so git fails there and the jj probe
/// is what makes the stamp work in a lane workspace. Both commands are read-only,
/// which the jj-colocation rule requires of anything `git`-shaped.
/// Fork-isolation §3.6: the declared module graph stays the intended graph.
/// Reads the import table beside the wiring it checks — it cannot go stale —
/// and runs at configure time of EVERY build of EVERY product (including the
/// default, closing the five-default-only-verifier gap class).
fn assertImportClosure(mod: *std.Build.Module, comptime allowed: []const []const u8) void {
    var it = mod.import_table.iterator();
    while (it.next()) |entry| {
        const name = entry.key_ptr.*;
        for (allowed) |ok| {
            if (std.mem.eql(u8, name, ok)) break;
        } else {
            std.debug.panic(
                "module-closure violation: module imports '{s}' outside its allowed set",
                .{name},
            );
        }
    }
}

const SeamModules = struct {
    shared: *std.Build.Module,
    door: *std.Build.Module,
    /// Fork-isolation S5: every mono product has one real selected engine.
    engine: *std.Build.Module,
    /// Fork-isolation S6: product-selected TLS backend (null on pico-only path
    /// that does not wire the noq crypto adapter).
    tls_backend: ?*std.Build.Module,
};

/// Create one selected product's shared/door/engine composition. S7 gives the
/// door direct `shared` + `engine` imports; neither side names a legacy root.
fn createSeamModules(
    b: *std.Build,
    product_name: []const u8,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    build_options_module: *std.Build.Module,
    tls_module: *std.Build.Module,
    x509_module: *std.Build.Module,
    noq_engine: bool,
    zigtls_module: ?*std.Build.Module,
    sanitize_c: ?std.zig.SanitizeC,
    /// Product TLS axis: picotls backend vs zigtls backend vs none (pico only).
    product: products.Product,
) SeamModules {
    const shared_mod = b.createModule(.{
        .root_source_file = b.path("src/shared/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    const door_mod = b.createModule(.{
        .root_source_file = b.path(b.fmt("src/products/{s}/transport_api.zig", .{product_name})),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    shared_mod.addImport("transport", door_mod);
    shared_mod.addImport("build_options", build_options_module);
    // S2: the relay data plane (WS/TLS wrapper) lives in shared; the external
    // `tls` package is engine-agnostic and inside shared's allowed set (§3.6).
    shared_mod.addImport("tls", tls_module);
    shared_mod.addImport("x509_validation", x509_module);
    // The only shared-code seam: shared → transport door. The door in turn
    // binds its concrete product engine below.
    door_mod.addImport("shared", shared_mod);

    // S6: product-selected TLS backend module (`tls_backend` role name).
    // Picotls products (noq-picotls AND picoquic-picotls) both collect the
    // relocated adapter unit tests via a per-module binary (P5). Only the noq
    // engine imports `tls_backend` as a dependency — pico keeps its C-engine
    // TLS path and uses the module solely for test collection + future seams.
    const tls_backend_root: ?[]const u8 = if (product.zigtls == true)
        "src/tls-zigtls/adapter/root.zig"
    else if (product.picotls)
        "src/tls-picotls/root.zig"
    else
        null;

    const tls_backend_mod: ?*std.Build.Module = if (tls_backend_root) |root_path| blk: {
        const m = b.createModule(.{
            .root_source_file = b.path(root_path),
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .sanitize_c = sanitize_c,
        });
        m.addImport("shared", shared_mod);
        m.addImport("build_options", build_options_module);
        if (zigtls_module) |zm| m.addImport("zigtls", zm);
        // Cycle-free: tls_backend → {shared, build_options, zigtls}
        assertImportClosure(m, &.{ "shared", "build_options", "zigtls" });
        break :blk m;
    } else null;

    const engine_root = if (noq_engine) "src/engine-noq/root.zig" else "src/engine-picoquic/root.zig";
    const engine_mod = b.createModule(.{
        .root_source_file = b.path(engine_root),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
        .sanitize_c = sanitize_c,
    });
    engine_mod.addImport("shared", shared_mod);
    engine_mod.addImport("transport", door_mod);
    engine_mod.addImport("build_options", build_options_module);
    if (noq_engine) {
        if (zigtls_module) |zm| engine_mod.addImport("zigtls", zm);
        if (tls_backend_mod) |tb| engine_mod.addImport("tls_backend", tb);
    }
    door_mod.addImport("engine", engine_mod);
    assertImportClosure(engine_mod, &.{ "shared", "transport", "build_options", "zigtls", "tls_backend" });

    // The boundary IS this table (§3.2): shared may name nothing else.
    assertImportClosure(shared_mod, &.{ "transport", "build_options", "tls", "x509_validation" });
    assertImportClosure(door_mod, &.{ "shared", "engine" });
    return .{ .shared = shared_mod, .door = door_mod, .engine = engine_mod, .tls_backend = tls_backend_mod };
}

fn resolveGitHash(b: *std.Build) []const u8 {
    const probes = [_][]const []const u8{
        &.{ "git", "rev-parse", "--short=12", "HEAD" },
        &.{ "jj", "log", "--no-graph", "-r", "@", "-T", "commit_id.short(12)" },
    };
    for (probes) |argv| {
        var code: u8 = 0;
        const out = b.runAllowFail(argv, &code, .ignore) catch continue;
        if (code != 0) continue;
        const trimmed = std.mem.trim(u8, out, " \t\r\n");
        if (trimmed.len == 0) continue;
        return b.dupe(trimmed);
    }
    return "unknown";
}

fn configureZigtlsFeature(
    module: *std.Build.Module,
    build_options_module: *std.Build.Module,
    zigtls_mod: ?*std.Build.Module,
) void {
    module.addImport("build_options", build_options_module);
    if (zigtls_mod) |mod| module.addImport("zigtls", mod);
}

/// S6: picotls RPK setup glue + libpicotls + OpenSSL attach to the
/// `tls_backend` module (noq-picotls). Picoquic products attach their own
/// natives via configurePicoquicEngineNativeDeps.
fn configureTlsBackendPicotlsNativeDeps(
    b: *std.Build,
    mod: *std.Build.Module,
    deps: std.Build.LazyPath,
    picotls_lib: ?*std.Build.Step.Compile,
    c_flags_slice: []const []const u8,
) void {
    addPicotlsIncludes(mod, b, deps);
    // Resolves `rpk_picotls.h` from the tls-picotls module root.
    mod.addIncludePath(b.path("src/tls-picotls"));
    mod.addCSourceFiles(.{
        .root = b.path("."),
        .files = &.{"src/tls-picotls/rpk_picotls.c"},
        .flags = c_flags_slice,
    });
    mod.linkLibrary(picotls_lib.?);
    mod.linkSystemLibrary("crypto", .{});
}

/// S5 moves every picoquic-specific native edge to engine-picoquic: picoquic
/// and picotls header trees, local RPK C glue, libpicoquic (and its transitive
/// picotls dependency), and OpenSSL libcrypto. No public/legacy root module
/// owns a picoquic native input after this call.
fn configurePicoquicEngineNativeDeps(
    b: *std.Build,
    engine_mod: *std.Build.Module,
    deps: std.Build.LazyPath,
    picoquic_lib: *std.Build.Step.Compile,
    c_flags_slice: []const []const u8,
) void {
    addPicoquicIncludes(engine_mod, b, deps);
    // rpk.c includes the colocated rpk.h after the S5 relocation.
    engine_mod.addIncludePath(b.path("src/engine-picoquic"));
    engine_mod.addCSourceFiles(.{
        .root = b.path("."),
        .files = &.{"src/engine-picoquic/rpk.c"},
        .flags = c_flags_slice,
    });
    engine_mod.linkLibrary(picoquic_lib);
    engine_mod.linkSystemLibrary("crypto", .{});
}

fn addPicotls(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: std.Build.LazyPath,
) *std.Build.Step.Compile {
    return addPicotlsWithOptions(b, target, optimize, deps, .{
        .name = "picotls-iroh",
        .c_flags = &c_flags,
        .sanitize_c = null,
    });
}

const CBuildOptions = struct {
    name: []const u8,
    c_flags: []const []const u8,
    sanitize_c: ?std.zig.SanitizeC,
};

fn addPicotlsWithOptions(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: std.Build.LazyPath,
    options: CBuildOptions,
) *std.Build.Step.Compile {
    const with_fusion = hasFusionCpuFeatures(target);
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addPicotlsIncludes(mod, b, deps);
    const lib = b.addLibrary(.{ .name = options.name, .linkage = .static, .root_module = mod });
    lib.root_module.addCSourceFiles(.{
        .root = deps,
        .files = if (options.sanitize_c == null) &picotls_sources else &picotls_non_wire_decode_sources,
        .flags = options.c_flags,
    });
    if (with_fusion) {
        lib.root_module.addCSourceFiles(.{
            .root = deps,
            .files = &picotls_fusion_sources,
            .flags = options.c_flags,
        });
    }
    if (options.sanitize_c) |sanitize_c| {
        const sanitize_mod = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .sanitize_c = sanitize_c,
        });
        addPicotlsIncludes(sanitize_mod, b, deps);
        const sanitize_lib = b.addLibrary(.{
            .name = b.fmt("{s}-wire-decode", .{options.name}),
            .linkage = .static,
            .root_module = sanitize_mod,
        });
        sanitize_lib.root_module.addCSourceFiles(.{
            .root = deps,
            .files = &picotls_wire_decode_sources,
            .flags = &c_sanitizer_flags,
        });
        lib.root_module.linkLibrary(sanitize_lib);
    }
    return lib;
}

fn addPicoquic(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: std.Build.LazyPath,
    picotls: *std.Build.Step.Compile,
) *std.Build.Step.Compile {
    return addPicoquicWithOptions(b, target, optimize, deps, picotls, .{
        .name = "picoquic-iroh",
        .c_flags = &c_flags,
        .sanitize_c = null,
    });
}

fn addPicoquicWithOptions(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    deps: std.Build.LazyPath,
    picotls: *std.Build.Step.Compile,
    options: CBuildOptions,
) *std.Build.Step.Compile {
    const with_fusion = hasFusionCpuFeatures(target);
    const mod = b.createModule(.{
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    addPicoquicIncludes(mod, b, deps);
    if (!with_fusion) {
        mod.addCMacro("PTLS_WITHOUT_FUSION", "1");
    }
    const lib = b.addLibrary(.{ .name = options.name, .linkage = .static, .root_module = mod });
    lib.root_module.addCSourceFiles(.{
        .root = deps,
        .files = if (options.sanitize_c == null) &picoquic_sources else &picoquic_non_wire_decode_sources,
        .flags = options.c_flags,
    });
    if (with_fusion) {
        lib.root_module.addCSourceFiles(.{
            .root = deps,
            .files = &picoquic_fusion_sources,
            .flags = options.c_flags,
        });
    }
    lib.root_module.linkLibrary(picotls);
    if (options.sanitize_c) |sanitize_c| {
        const sanitize_mod = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = true,
            .sanitize_c = sanitize_c,
        });
        addPicoquicIncludes(sanitize_mod, b, deps);
        if (!with_fusion) {
            sanitize_mod.addCMacro("PTLS_WITHOUT_FUSION", "1");
        }
        const sanitize_lib = b.addLibrary(.{
            .name = b.fmt("{s}-wire-decode", .{options.name}),
            .linkage = .static,
            .root_module = sanitize_mod,
        });
        sanitize_lib.root_module.addCSourceFiles(.{
            .root = deps,
            .files = &picoquic_wire_decode_sources,
            .flags = &c_sanitizer_flags,
        });
        lib.root_module.linkLibrary(sanitize_lib);
    }
    return lib;
}

fn addPicoquicIncludes(mod: *std.Build.Module, b: *std.Build, deps: std.Build.LazyPath) void {
    mod.addIncludePath(deps.path(b, "picoquic/picoquic"));
    addPicotlsIncludes(mod, b, deps);
}

fn addPicotlsIncludes(mod: *std.Build.Module, b: *std.Build, deps: std.Build.LazyPath) void {
    mod.addIncludePath(deps.path(b, "picotls/include"));
    mod.addIncludePath(deps.path(b, "picotls/deps/cifra/src/ext"));
    mod.addIncludePath(deps.path(b, "picotls/deps/cifra/src"));
    mod.addIncludePath(deps.path(b, "picotls/deps/micro-ecc"));
}

fn linkAsanRuntime(b: *std.Build, mod: *std.Build.Module, asan_lib_path: ?[]const u8) void {
    // Locate the GCC ASan runtime WITHOUT a host-hardcoded
    // path (was /usr/lib/gcc/x86_64-linux-gnu/15 — broke any other host/compiler).
    // Order: explicit -Dasan_lib_path → `gcc -print-file-name=libasan.a` probe
    // (precise — NOT -print-libgcc-file-name, which names a different archive) →
    // the linker's default search paths (a missing -lasan then fails the LINK with a
    // clear error naming the -Dasan_lib_path override, never a build-graph panic).
    if (asan_lib_path orelse probeGccLibDir(b)) |dir| {
        mod.addLibraryPath(.{ .cwd_relative = dir });
    }
    mod.linkSystemLibrary("asan", .{ .preferred_link_mode = .static });
    mod.linkSystemLibrary("gcc_s", .{});
}

/// Best-effort libasan.a directory probe; null when gcc is absent or cannot find it.
fn probeGccLibDir(b: *std.Build) ?[]const u8 {
    var code: u8 = 0;
    const out = b.runAllowFail(&.{ "gcc", "-print-file-name=libasan.a" }, &code, .ignore) catch return null;
    const trimmed = std.mem.trim(u8, out, &std.ascii.whitespace);
    // gcc echoes the bare name back when it cannot find the file.
    if (code == 0 and trimmed.len != 0 and !std.mem.eql(u8, trimmed, "libasan.a") and std.fs.path.isAbsolute(trimmed)) {
        return std.fs.path.dirname(trimmed);
    }
    return null;
}

fn configureAsanRun(run: *std.Build.Step.Run) void {
    run.setEnvironmentVariable("ASAN_OPTIONS", "use_sigaltstack=0");
}

fn configureRustPeerRun(run: *std.Build.Step.Run) void {
    // The pinned Rust source carries a host-local clang/lld override. Keep the
    // interop oracle reproducible on hosts where that linker pair is absent.
    run.setEnvironmentVariable("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER", "cc");
    run.setEnvironmentVariable("CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS", "");
    // AO-0094: isolate cargo artifacts from the ambient $CARGO_TARGET_DIR /
    // host target/ tree. Fixture gens already pin this; interop/oracle peer
    // runs must too or parallel builds clobber each other and the ambient dir.
    run.setEnvironmentVariable("CARGO_TARGET_DIR", ".zig-cache/rust-peer-target");
}

fn completeAesGcmCpuFeatures(target: std.Build.ResolvedTarget) std.Build.ResolvedTarget {
    if (target.result.cpu.arch != .x86_64) return target;

    // Product benchmark builds deliberately target `baseline+aes+avx+avx2` rather
    // than `native` to stay portable across the shared x86 bench hosts. AES-GCM's
    // AES path uses `aes`, but GHASH separately needs carryless multiply; Zig
    // std.crypto selects its hardware GHASH path only when both `pclmul` and `avx`
    // are present. Complete that product target here while preserving a bare
    // `-Dcpu=baseline` software fallback and respecting explicit `-pclmul`.
    //
    // ONLY complete an explicitly-requested baseline-derived product target
    // (`-Dcpu=baseline+…`, cpu_model == .baseline). We must NOT touch a
    // host-detected target: `.native` (`-Dcpu=native`) AND the DEFAULT
    // `.determined_by_arch_os` (a bare `zig build` with no `-Dcpu`, which the
    // native arch resolves to the native CPU) both already carry the host's OWN
    // authoritative `pclmul` bit — as does a named model (`.explicit`). Adding
    // `pclmul` to a host/VM whose CPUID reports `aes`+`avx` but MASKS `pclmul`
    // would make std.crypto's GHASH emit PCLMULQDQ and SIGILL at runtime. The
    // product deploy contract is the operator's assertion (any real x86 with
    // `aes`+`avx` also has `pclmul`); a masked-pclmul fleet must build bare
    // `-Dcpu=baseline`. (protected-floor crypto review, 2026-08-01: the prior
    // `== .native`-only guard missed the default `.determined_by_arch_os` query.)
    if (target.query.cpu_model != .baseline) return target;
    if (std.Target.x86.featureSetHas(target.query.cpu_features_sub, .pclmul)) return target;
    if (std.Target.x86.featureSetHas(target.result.cpu.features, .pclmul)) return target;
    if (!std.Target.x86.featureSetHasAll(target.result.cpu.features, .{ .aes, .avx })) return target;

    var adjusted = target;
    const pclmul = std.Target.x86.featureSet(&.{.pclmul});
    adjusted.query.cpu_features_add.addFeatureSet(pclmul);
    adjusted.result.cpu.features.addFeatureSet(pclmul);
    adjusted.result.cpu.features.populateDependencies(adjusted.result.cpu.arch.allFeaturesList());
    return adjusted;
}

test "completeAesGcmCpuFeatures upgrades only a baseline-derived product target" {
    const has = std.Target.x86.featureSetHas;
    const aes_avx = std.Target.x86.featureSet(&.{ .aes, .avx });
    const none = std.Target.Cpu.Feature.Set.empty;
    const mk = struct {
        fn f(model: std.Target.Query.CpuModel, features: std.Target.Cpu.Feature.Set) std.Build.ResolvedTarget {
            var result = @import("builtin").target;
            result.cpu.arch = .x86_64;
            result.cpu.features = features;
            return .{
                .query = .{ .cpu_arch = .x86_64, .cpu_model = model },
                .result = result,
            };
        }
    }.f;

    // The regression the protected-floor review caught: a bare `zig build` (no `-Dcpu`)
    // resolves to `.determined_by_arch_os`, NOT `.native`. On a host/VM that reports
    // aes+avx but masks pclmul it must stay software — force-adding pclmul would SIGILL.
    try std.testing.expect(!has(completeAesGcmCpuFeatures(mk(.determined_by_arch_os, aes_avx)).result.cpu.features, .pclmul));
    // Explicit `-Dcpu=native` is likewise host-authoritative: never upgrade.
    try std.testing.expect(!has(completeAesGcmCpuFeatures(mk(.native, aes_avx)).result.cpu.features, .pclmul));
    // The product recipe `-Dcpu=baseline+aes+avx+avx2` (cpu_model == .baseline) IS completed.
    try std.testing.expect(has(completeAesGcmCpuFeatures(mk(.baseline, aes_avx)).result.cpu.features, .pclmul));
    // Bare `-Dcpu=baseline` (no aes/avx) stays software.
    try std.testing.expect(!has(completeAesGcmCpuFeatures(mk(.baseline, none)).result.cpu.features, .pclmul));
}

fn hasFusionCpuFeatures(target: std.Build.ResolvedTarget) bool {
    if (target.result.cpu.arch != .x86_64) return false;
    return std.Target.x86.featureSetHasAll(target.result.cpu.features, .{ .vaes, .vpclmulqdq });
}

const c_flags = [_][]const u8{
    "-std=c99",
    "-D_GNU_SOURCE",
    "-Wall",
    "-Wno-unused-parameter",
    "-Wno-unused-function",
    "-Wno-sign-compare",
    "-Wno-shift-count-overflow",
    "-Wno-typedef-redefinition",
};

const c_sanitizer_flags = c_flags ++ [_][]const u8{
    "-fsanitize=address",
    "-fno-omit-frame-pointer",
};

const picotls_sources = [_][]const u8{
    "picotls/deps/micro-ecc/uECC.c",
    "picotls/deps/cifra/src/aes.c",
    "picotls/deps/cifra/src/blockwise.c",
    "picotls/deps/cifra/src/chacha20.c",
    "picotls/deps/cifra/src/chash.c",
    "picotls/deps/cifra/src/curve25519.c",
    "picotls/deps/cifra/src/drbg.c",
    "picotls/deps/cifra/src/hmac.c",
    "picotls/deps/cifra/src/gcm.c",
    "picotls/deps/cifra/src/gf128.c",
    "picotls/deps/cifra/src/modes.c",
    "picotls/deps/cifra/src/poly1305.c",
    "picotls/deps/cifra/src/sha256.c",
    "picotls/deps/cifra/src/sha512.c",
    "picotls/lib/hpke.c",
    "picotls/lib/picotls.c",
    "picotls/lib/pembase64.c",
    "picotls/lib/cifra.c",
    "picotls/lib/cifra/x25519.c",
    "picotls/lib/cifra/chacha20.c",
    "picotls/lib/cifra/aes128.c",
    "picotls/lib/cifra/aes256.c",
    "picotls/lib/cifra/random.c",
    "picotls/lib/minicrypto-pem.c",
    "picotls/lib/uecc.c",
    "picotls/lib/asn1.c",
    "picotls/lib/ffx.c",
    "picotls/lib/openssl.c",
};

const picotls_wire_decode_sources = [_][]const u8{
    "picotls/lib/picotls.c",
    "picotls/lib/asn1.c",
};

const picotls_non_wire_decode_sources = [_][]const u8{
    "picotls/deps/micro-ecc/uECC.c",
    "picotls/deps/cifra/src/aes.c",
    "picotls/deps/cifra/src/blockwise.c",
    "picotls/deps/cifra/src/chacha20.c",
    "picotls/deps/cifra/src/chash.c",
    "picotls/deps/cifra/src/curve25519.c",
    "picotls/deps/cifra/src/drbg.c",
    "picotls/deps/cifra/src/hmac.c",
    "picotls/deps/cifra/src/gcm.c",
    "picotls/deps/cifra/src/gf128.c",
    "picotls/deps/cifra/src/modes.c",
    "picotls/deps/cifra/src/poly1305.c",
    "picotls/deps/cifra/src/sha256.c",
    "picotls/deps/cifra/src/sha512.c",
    "picotls/lib/hpke.c",
    "picotls/lib/pembase64.c",
    "picotls/lib/cifra.c",
    "picotls/lib/cifra/x25519.c",
    "picotls/lib/cifra/chacha20.c",
    "picotls/lib/cifra/aes128.c",
    "picotls/lib/cifra/aes256.c",
    "picotls/lib/cifra/random.c",
    "picotls/lib/minicrypto-pem.c",
    "picotls/lib/uecc.c",
    "picotls/lib/ffx.c",
    "picotls/lib/openssl.c",
};

const picotls_fusion_sources = [_][]const u8{
    "picotls/lib/fusion.c",
};

// Reference list of C RPK glue after S5 native ownership split. The two
// helpers above add their own owner-specific source, never this as a bundle:
//   "src/engine-picoquic/rpk.c" → engine-picoquic RPK verification glue.
//   "src/tls-picotls/rpk_picotls.c"   → legacy picotls-backend RPK setup until S6.
const connection_c_sources = [_][]const u8{
    "src/engine-picoquic/rpk.c",
    "src/tls-picotls/rpk_picotls.c",
};

const picoquic_sources = [_][]const u8{
    "picoquic/picoquic/bbr.c",
    "picoquic/picoquic/bbr1.c",
    "picoquic/picoquic/bytestream.c",
    "picoquic/picoquic/cc_common.c",
    "picoquic/picoquic/config.c",
    "picoquic/picoquic/cubic.c",
    "picoquic/picoquic/c4.c",
    "picoquic/picoquic/dualq_aqm.c",
    "picoquic/picoquic/ech.c",
    "picoquic/picoquic/error_names.c",
    "picoquic/picoquic/fastcc.c",
    "picoquic/picoquic/frames.c",
    "picoquic/picoquic/frame_names.c",
    "picoquic/picoquic/intformat.c",
    "picoquic/picoquic/logger.c",
    "picoquic/picoquic/logwriter.c",
    "picoquic/picoquic/loss_recovery.c",
    "picoquic/picoquic/newreno.c",
    "picoquic/picoquic/pacing.c",
    "picoquic/picoquic/packet.c",
    "picoquic/picoquic/packet_names.c",
    "picoquic/picoquic/paths.c",
    "picoquic/picoquic/performance_log.c",
    "picoquic/picoquic/picohash.c",
    "picoquic/picoquic/picoquic_lb.c",
    "picoquic/picoquic/picoquic_ptls_minicrypto.c",
    "picoquic/picoquic/picoquic_ptls_openssl.c",
    "picoquic/picoquic/picoquic_mbedtls.c",
    "picoquic/picoquic/picosocks.c",
    "picoquic/picoquic/picosplay.c",
    "picoquic/picoquic/port_blocking.c",
    "picoquic/picoquic/prague.c",
    "picoquic/picoquic/qmux.c",
    "picoquic/picoquic/quicctx.c",
    "picoquic/picoquic/register_all_cc_algorithms.c",
    "picoquic/picoquic/sacks.c",
    "picoquic/picoquic/scone.c",
    "picoquic/picoquic/sender.c",
    "picoquic/picoquic/sim_link.c",
    "picoquic/picoquic/siphash.c",
    "picoquic/picoquic/sockloop.c",
    "picoquic/picoquic/spinbit.c",
    "picoquic/picoquic/streams.c",
    "picoquic/picoquic/ticket_store.c",
    "picoquic/picoquic/timing.c",
    "picoquic/picoquic/token_store.c",
    "picoquic/picoquic/tls_api.c",
    "picoquic/picoquic/tp_names.c",
    "picoquic/picoquic/transport.c",
    "picoquic/picoquic/unified_log.c",
    "picoquic/picoquic/util.c",
};

const picoquic_wire_decode_sources = [_][]const u8{
    "picoquic/picoquic/frames.c",
    "picoquic/picoquic/intformat.c",
    "picoquic/picoquic/packet.c",
    "picoquic/picoquic/scone.c",
    "picoquic/picoquic/tls_api.c",
    "picoquic/picoquic/transport.c",
};

const picoquic_non_wire_decode_sources = [_][]const u8{
    "picoquic/picoquic/bbr.c",
    "picoquic/picoquic/bbr1.c",
    "picoquic/picoquic/bytestream.c",
    "picoquic/picoquic/cc_common.c",
    "picoquic/picoquic/config.c",
    "picoquic/picoquic/cubic.c",
    "picoquic/picoquic/c4.c",
    "picoquic/picoquic/dualq_aqm.c",
    "picoquic/picoquic/ech.c",
    "picoquic/picoquic/error_names.c",
    "picoquic/picoquic/fastcc.c",
    "picoquic/picoquic/frame_names.c",
    "picoquic/picoquic/logger.c",
    "picoquic/picoquic/logwriter.c",
    "picoquic/picoquic/loss_recovery.c",
    "picoquic/picoquic/newreno.c",
    "picoquic/picoquic/pacing.c",
    "picoquic/picoquic/packet_names.c",
    "picoquic/picoquic/paths.c",
    "picoquic/picoquic/performance_log.c",
    "picoquic/picoquic/picohash.c",
    "picoquic/picoquic/picoquic_lb.c",
    "picoquic/picoquic/picoquic_ptls_minicrypto.c",
    "picoquic/picoquic/picoquic_ptls_openssl.c",
    "picoquic/picoquic/picoquic_mbedtls.c",
    "picoquic/picoquic/picosocks.c",
    "picoquic/picoquic/picosplay.c",
    "picoquic/picoquic/port_blocking.c",
    "picoquic/picoquic/prague.c",
    "picoquic/picoquic/qmux.c",
    "picoquic/picoquic/quicctx.c",
    "picoquic/picoquic/register_all_cc_algorithms.c",
    "picoquic/picoquic/sacks.c",
    "picoquic/picoquic/sender.c",
    "picoquic/picoquic/sim_link.c",
    "picoquic/picoquic/siphash.c",
    "picoquic/picoquic/sockloop.c",
    "picoquic/picoquic/spinbit.c",
    "picoquic/picoquic/streams.c",
    "picoquic/picoquic/ticket_store.c",
    "picoquic/picoquic/timing.c",
    "picoquic/picoquic/token_store.c",
    "picoquic/picoquic/tp_names.c",
    "picoquic/picoquic/unified_log.c",
    "picoquic/picoquic/util.c",
};

const picoquic_fusion_sources = [_][]const u8{
    "picoquic/picoquic/picoquic_ptls_fusion.c",
};
