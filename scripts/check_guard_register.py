#!/usr/bin/env python3
"""Every check script on disk runs somewhere, and every skip names one that exists.

A guard in no list is checked by nothing, and it looks like coverage because the file is
there: pramana found five check_*.py in neither its run nor an exclusion, each kept alive
by a hook or a CI step that nobody had compared against the directory. The next guard
anyone adds would have run in no path at all.

So both directions, because a register that only grows decays: a check script on disk has
to be in the runner's list or in its SKIP map with a reason and a route, and a name in
SKIP has to be a guard that exists. The runner's own list is read from the runner, not
copied here, so the two cannot disagree.
"""

from __future__ import annotations

import glob
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import check  # the runner: its list is the list, read rather than restated

MIN_REASON = 20


def in_the_run() -> set[str]:
    names = set()
    for _path, command in check.guards():
        for part in command:
            if isinstance(part, str) and part.endswith(".py"):
                names.add(os.path.basename(part)[:-3])
                break
    return names


def skip_floor():
    try:
        with open(os.path.join(ROOT, "scripts", "check.json"), encoding="utf-8") as fh:
            value = json.load(fh).get("skip_floor")
        return int(value) if value is not None else None
    except (OSError, ValueError):
        return None


def on_disk() -> set[str]:
    return {os.path.basename(path)[:-3]
            for path in glob.glob(os.path.join(ROOT, "scripts", "check_*.py"))}


def main() -> int:
    run = in_the_run()
    disk = on_disk()
    skip = getattr(check, "SKIP", {}) or {}
    if not disk:
        print("CANNOT DECIDE: no check script found on disk", file=sys.stderr)
        return 3

    skip_names = {name[:-3] if name.endswith(".py") else name for name in skip}
    problems = []
    for name in sorted(disk - run - skip_names):
        problems.append("%s.py is on disk and in neither the run nor SKIP, so nothing runs it"
                        % name)
    for name in sorted(skip_names - disk):
        problems.append("SKIP names %s.py, which is not a check script on disk" % name)
    for name, record in sorted(skip.items()):
        if isinstance(record, str):
            problems.append("SKIP's entry for %s is a bare reason; it needs a reason, where it "
                            "runs instead, and who owns closing it" % name)
            continue
        for field, least in (("reason", MIN_REASON), ("runs_by", 10), ("owner", 3)):
            if len(str(record.get(field, "")).strip()) < least:
                problems.append("SKIP's %s for %s does not say %s" % (field, name, field))

    # The skipped count is ratcheted: it is the one number here that can only go wrong quietly.
    floor = skip_floor()
    if floor is None:
        problems.append("no skip_floor in the runner's config, so a rise in skipped guards has "
                        "nothing to be measured against")
    elif len(skip) > floor:
        problems.append("%d guard(s) are skipped and the recorded floor is %d: a rise needs the "
                        "floor raised in the same commit, with the entry naming what closes it"
                        % (len(skip), floor))

    if problems:
        for problem in problems:
            print("REGISTER: " + problem, file=sys.stderr)
        return 1
    note = "" if floor is None or len(skip) >= floor else \
        " (the floor may be lowered to %d in this commit)" % len(skip)
    print("%d check script(s) on disk, %d in the run, %d skipped with a reason, a route and an "
          "owner (floor %s), none in neither%s"
          % (len(disk), len(disk & run), len(skip_names), floor, note))
    return 0


if __name__ == "__main__":
    sys.exit(main())
