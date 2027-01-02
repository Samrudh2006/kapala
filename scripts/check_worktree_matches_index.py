#!/usr/bin/env python3
"""Every tracked file on disk must be the file git says it holds.

Git decides a file is unchanged from its stat cache: size, mtime, ctime. If those match
what the index recorded, git does not read the file at all. So a file edited in a way
that preserves them - written by a tool that restores mtimes, or written and then
touched back - can be committed as "unmodified" while the working tree holds something
else. The commit message describes a change the commit does not contain, and the working
tree is the one place it cannot be seen, because there the file is correct.

This hashes every tracked file and compares it with the blob the index holds, so the
comparison does not go through the stat cache at all.

Line endings are normalised to LF on both sides before hashing. A Windows checkout with
core.autocrlf=true writes CRLF for blobs that hold LF, and git is right to call those
files clean; without the normalisation every one of them is reported as an edit. The cost
is stated because it is real: a change to line endings alone is not caught by this guard.
A change to content is.

    python3 scripts/check_worktree_matches_index.py
    python3 scripts/check_worktree_matches_index.py --quiet   # only failures
"""

from __future__ import annotations

import argparse
import hashlib
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _sha(data: bytes) -> str:
    return hashlib.sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def worktree_sha(path: str) -> str:
    with open(path, "rb") as fh:
        return _sha(fh.read())


def index_sha(blob: str) -> str:
    out = subprocess.run(["git", "-C", ROOT, "cat-file", "blob", blob], capture_output=True)
    if out.returncode != 0:
        return ""
    return _sha(out.stdout)


def index_entries():
    out = subprocess.run(["git", "-C", ROOT, "ls-files", "-s"], capture_output=True, text=True)
    if out.returncode != 0:
        return []
    entries = []
    for line in out.stdout.splitlines():
        parts = line.split("\t", 1)
        if len(parts) != 2:
            continue
        meta, path = parts
        fields = meta.split()
        if len(fields) < 3:
            continue
        entries.append((fields[1], path))
    return entries


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="does the worktree hold what the index says?")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)

    entries = index_entries()
    if not entries:
        print("worktree: git ls-files returned nothing", file=sys.stderr)
        return 1
    # Every tracked path is compared, including the ones git reports as changed. This guard used to
    # skip those, on the reasoning that an edit in progress is visible and therefore not its
    # business. That reasoning is wrong for the state it runs in: the build record is generated from
    # the worktree and the commit carries the index, so a worktree edit at landing time produces a
    # record describing bytes the commit does not contain. Measured 2027-01-02: an edit git reports
    # left this guard green.
    dirty = set()
    status = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"],
                            capture_output=True, text=True)
    for line in status.stdout.splitlines():
        if len(line) > 3:
            dirty.add(line[3:].strip().strip('"'))

    problems = []
    for blob, path in entries:
        full = os.path.join(ROOT, path)
        if not os.path.exists(full):
            problems.append("%s is in the index and not on disk" % path)
            continue
        if worktree_sha(full) != index_sha(blob):
            if path in dirty:
                problems.append("%s differs from the blob the index holds (%s) and git reports it "
                                "modified - the worktree and the index are not the same bytes, so "
                                "commit the edit or revert it before landing"
                                % (path, blob[:12]))
            else:
                problems.append("%s differs from the blob the index holds (%s) and git calls it clean"
                                % (path, blob[:12]))
    if problems:
        for problem in problems:
            print("worktree: " + problem, file=sys.stderr)
        print("worktree: %d of %d tracked files are not what the index holds - "
              "a commit now would record the index, not this file" % (len(problems), len(entries)),
              file=sys.stderr)
        return 1
    if not args.quiet:
        print("all %d tracked files are exactly the blobs the index holds" % len(entries))
    return 0


if __name__ == "__main__":
    sys.exit(main())
