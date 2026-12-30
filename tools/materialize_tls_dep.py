#!/usr/bin/env python3
"""Materialize the pinned `ianic/tls.zig` dependency with the X.509 validation
patch applied.

Deterministic, fail-closed build-input materializer (modeled on
`materializeCDeps` in build.zig):

  1. Verify the patch file's SHA-256 against the pin in build.zig.
  2. Verify the pre-patch dependency tree's canonical tree hash against the pin.
  3. Copy the exact source tree into a fresh build-supplied output directory
     (never deletes or overwrites a tree; an already-materialized output with
     the exact post-patch hash is accepted idempotently, anything else fails).
  4. Apply `patches/tls-x509-validation.patch` strictly (exact context match;
     no fuzz; no path escape).
  5. Verify the post-patch canonical tree hash against the pin.

Tree hash format (same convention as the C-deps materializer):
  sorted `<mode> <relative/path> <sha256>` lines, SHA-256 of the concatenation.

Usage:
  materialize_tls_dep.py --source DIR --patch FILE --output DIR \
      --expected-pre-hash H --expected-patch-sha256 H --expected-post-hash H
"""

import argparse
import hashlib
import os
import shutil
import sys


def die(msg):
    sys.stderr.write("materialize_tls_dep: FAIL: " + msg + "\n")
    sys.exit(1)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def tree_hash(root):
    lines = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for f in sorted(filenames):
            p = os.path.join(dirpath, f)
            if os.path.islink(p) or not os.path.isfile(p):
                die("non-regular file in tree: " + p)
            rel = os.path.relpath(p, root).replace(os.sep, "/")
            st = os.stat(p)
            # As in git, only "executable or not" counts: the package cache of a
            # user with umask 002 has group-writable files.
            mode = "755" if st.st_mode & 0o100 else "644"
            h = sha256_bytes(open(p, "rb").read())
            lines.append((rel, "%s %s %s\n" % (mode, rel, h)))
    lines.sort(key=lambda x: x[0].encode())
    blob = "".join(l[1] for l in lines).encode()
    return sha256_bytes(blob), len(lines)


def apply_patch(root, patch_text):
    """Strict unified-diff applier. No fuzzy matching, no offset guessing."""
    lines = patch_text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    i = 0
    files = 0
    while i < len(lines):
        if not lines[i].startswith("--- "):
            die("patch parse: expected '--- ' header at line %d" % (i + 1))
        old_hdr = lines[i]
        i += 1
        if i >= len(lines) or not lines[i].startswith("+++ "):
            die("patch parse: expected '+++ ' header")
        new_hdr = lines[i]
        i += 1
        rel = new_hdr[4:]
        if not rel.startswith("b/"):
            die("patch path must be b/-prefixed: " + rel)
        rel = rel[2:]
        norm = os.path.normpath(rel)
        if norm.startswith("..") or os.path.isabs(norm):
            die("patch path escapes output tree: " + rel)
        target = os.path.join(root, norm)
        if not os.path.isfile(target):
            die("patch target missing: " + rel)
        with open(target, "r", encoding="utf-8") as fh:
            src = fh.read().split("\n")
        if src and src[-1] == "":
            src.pop()
        out = []
        pos = 0
        hunks = 0
        while i < len(lines) and lines[i].startswith("@@ "):
            hdr = lines[i]
            i += 1
            # @@ -old_start,old_len +new_start,new_len @@
            parts = hdr[3:].split(" @@")[0].split(" ")
            old_rng = parts[0][1:]
            if "," in old_rng:
                old_start, old_len = [int(x) for x in old_rng.split(",")]
            else:
                old_start, old_len = int(old_rng), 1
            if old_start == 0 and old_len == 0:
                tgt = 0
            else:
                tgt = old_start - 1
            if tgt < pos or tgt > len(src):
                die("hunk start out of range in " + rel)
            out.extend(src[pos:tgt])
            pos = tgt
            consumed = 0
            while i < len(lines) and not lines[i].startswith("@@ ") and not lines[i].startswith("--- "):
                l = lines[i]
                i += 1
                if l.startswith("+"):
                    out.append(l[1:])
                elif l.startswith("-"):
                    if pos >= len(src) or src[pos] != l[1:]:
                        die("patch context mismatch (deletion) in %s" % rel)
                    pos += 1
                    consumed += 1
                elif l.startswith(" "):
                    if pos >= len(src) or src[pos] != l[1:]:
                        die("patch context mismatch in %s" % rel)
                    out.append(src[pos])
                    pos += 1
                    consumed += 1
                elif l == "":
                    # a bare empty line in a unified diff is an empty context line
                    if pos < len(src) and src[pos] == "":
                        out.append("")
                        pos += 1
                        consumed += 1
                    else:
                        die("patch parse: stray empty line in " + rel)
                else:
                    die("patch parse: unexpected line in %s: %r" % (rel, l))
            if consumed != old_len:
                die("hunk length mismatch in %s (consumed %d, expected %d)" % (rel, consumed, old_len))
            hunks += 1
        if hunks == 0:
            die("patch file has no hunks: " + rel)
        out.extend(src[pos:])
        with open(target, "w", encoding="utf-8") as fh:
            fh.write("\n".join(out) + "\n")
        files += 1
    return files


def copy_tree(src_root, dst_root):
    count = 0
    for dirpath, dirnames, filenames in os.walk(src_root):
        dirnames.sort()
        rel_dir = os.path.relpath(dirpath, src_root)
        out_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
        os.makedirs(out_dir, exist_ok=True)
        for f in sorted(filenames):
            p = os.path.join(dirpath, f)
            if os.path.islink(p) or not os.path.isfile(p):
                die("non-regular file in source tree: " + p)
            dest = os.path.join(out_dir, f)
            shutil.copyfile(p, dest)
            os.chmod(dest, os.stat(p).st_mode & 0o777)
            count += 1
    return count


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", required=True)
    ap.add_argument("--patch", required=True)
    ap.add_argument("--output", required=True)
    ap.add_argument("--expected-pre-hash", required=True)
    ap.add_argument("--expected-patch-sha256", required=True)
    ap.add_argument("--expected-post-hash", required=True)
    args = ap.parse_args()

    patch_bytes = open(args.patch, "rb").read()
    got_patch = sha256_bytes(patch_bytes)
    if got_patch != args.expected_patch_sha256:
        die("patch hash mismatch: expected %s, got %s" % (args.expected_patch_sha256, got_patch))

    if not os.path.isdir(args.source):
        die("source dependency dir missing: " + args.source)
    pre, pre_n = tree_hash(args.source)
    if pre != args.expected_pre_hash:
        die("pre-patch dependency tree hash mismatch: expected %s, got %s" % (args.expected_pre_hash, pre))

    # Idempotent accept of an already-materialized output; never overwrite a
    # tree with different contents.
    if os.path.isdir(args.output) and os.listdir(args.output):
        post, post_n = tree_hash(args.output)
        if post == args.expected_post_hash:
            print("materialize_tls_dep OK (cached): %d files, post %s" % (post_n, post))
            return
        die("output directory %s exists with unexpected contents (%s); refusing to overwrite" % (args.output, post))

    os.makedirs(args.output, exist_ok=True)
    copied = copy_tree(args.source, args.output)
    if copied != pre_n:
        die("copied file count mismatch: %d vs %d" % (copied, pre_n))

    changed = apply_patch(args.output, patch_bytes.decode("utf-8"))
    post, post_n = tree_hash(args.output)
    if post != args.expected_post_hash:
        die("post-patch dependency tree hash mismatch: expected %s, got %s" % (args.expected_post_hash, post))
    print("materialize_tls_dep OK: %d files, %d patched files, post %s" % (post_n, changed, post))


if __name__ == "__main__":
    main()
