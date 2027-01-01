#!/usr/bin/env python3
"""One entry point for every check this repo has.

Run it before a commit and it runs in CI. A check that nothing invokes is
documentation, so everything lives here by name:

  1. the commit history             scripts/check_commit_identity.py
  2. the rule pack's own cases      python3 kapala.py selftest
  3. the engine and the results/    tests/test_*.py
  4. the console's wiring           tests/console_harness.mjs (needs node)
  5. the runtime loader             tests/console_boot.mjs (needs node and Chrome)
  6. the console at 390x844         tests/console_mobile.mjs (needs node and Chrome)
  7. use now lands on a scan        tests/console_run_arrival.mjs (needs node and Chrome)
  8. CI and this runner agree       scripts/check_ci_parity.py

    python3 scripts/check.py [--quiet]

Exit code 0 only when every check passed. A skipped check is named in the
summary; it is never counted as a pass.
"""

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


CHROME_PROFILE_PREFIX = "instinct-chrome-"


def sweep_chrome_groups(verbose=True):
    """Kill browser process groups a hard-killed harness left behind.

    A harness reaps its own browser group on every path it can see, including an
    exception. SIGKILL to the harness runs no code at all, so the browser survives as an
    orphaned group; this finds those by the profile directory in their command line and
    kills the group. Without it a timeouted run leaves a browser tree that makes the
    next guard look slow or broken.
    """
    try:
        listing = subprocess.run(["ps", "-eo", "pgid=,args="], capture_output=True,
                                 text=True).stdout
    except OSError:
        return 0
    groups = set()
    for line in listing.splitlines():
        if CHROME_PROFILE_PREFIX not in line:
            continue
        parts = line.split(None, 1)
        if parts:
            groups.add(parts[0])
    killed = 0
    for group in groups:
        try:
            os.killpg(int(group), 9)
            killed += 1
        except (OSError, ValueError):
            continue
    if killed and verbose:
        print("swept %d browser group(s) left behind by an earlier run" % killed)
    return killed


def run(label, command, cwd=ROOT):
    print("\n== " + label + "\n   " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode == 3:
        # cannot decide: the subject was absent, not wrong. Not a pass, and not the same
        # fault as a wrong answer - the two are reported differently so a reader can tell
        # "I could not look" from "I looked and it is broken".
        print(output.rstrip())
        print("   CANNOT DECIDE (exit 3)")
        return None
    if result.returncode != 0:
        print(output.rstrip())
        print("   FAIL (exit %d)" % result.returncode)
        return False
    tail = [line for line in output.strip().splitlines() if line.strip()]
    # unittest's last line is "OK (skipped=1)", which says nothing about how many
    # tests ran: a discovery that matched nothing prints "OK" and passes. The count
    # comes from its own "Ran N tests" line, and N of 0 is a failure.
    if "unittest" in command:
        ran = [line for line in tail if line.strip().startswith("Ran ")]
        count = int(ran[0].split()[1]) if ran else 0
        if count == 0:
            print(output.rstrip())
            print("   FAIL - the test suite ran no tests at all")
            return False
        skipped_note = ""
        if tail and "skipped=" in tail[-1]:
            skipped_note = ", " + tail[-1].strip().replace("OK (", "").rstrip(")")
        print("   PASS - %d test(s) ran%s" % (count, skipped_note))
        return True
    print("   PASS" + (" - " + tail[-1].strip() if tail else ""))
    return True


LABELS = {
    "check_commit_identity.py": "commit identity",
    "check_asset_stamps.py": "asset stamps",
    "check_ci_parity.py": "CI parity",
    "render_figures.py": "published figures",
    "kapala.py": "rule pack selftest",
    "console_harness.mjs": "console wiring",
    "console_boot.mjs": "runtime loader",
    "console_mobile.mjs": "console layout at 390x844",
    "console_run_arrival.mjs": "use now lands on a scan",
}


# A check script on disk that runs in no path looks like coverage because the file exists.
# Each name here has to say where it does run instead, and check_guard_register.py fails on
# a guard in neither this map nor the run, and on a name here that is not a guard at all.
SKIP = {
    "check_all.py": {
        "reason": "an alias that runs this runner; a runner cannot run itself",
        "runs_by": "every other guard here runs from this runner, and CI runs it directly",
        "owner": "this lane",
    },
    "check_staged.py": {
        "reason": "it reads what a commit intends, and there is no intent until a commit exists",
        "runs_by": "commit.py on every commit; check_worktree_matches_index.py covers the half "
                   "that runs without one",
        "owner": "this lane",
    },
}


def guards():
    """Every check this runner runs, as (path, argv) pairs.

    scripts/check_ci_parity.py reads this list instead of a copy of it: a check
    added to the runner has to be in this list the day it is added, or the parity
    guard cannot see it and CI and a local run stop agreeing.
    """
    python = sys.executable
    found = [
        (os.path.join(ROOT, "scripts", "check_guards.py"),
         [python, os.path.join(ROOT, "scripts", "check_guards.py")]),
        (os.path.join(ROOT, "scripts", "check_commit_identity.py"),
         [python, os.path.join(ROOT, "scripts", "check_commit_identity.py")]),
        (os.path.join(ROOT, "scripts", "check_asset_stamps.py"),
         [python, os.path.join(ROOT, "scripts", "check_asset_stamps.py")]),
        (os.path.join(ROOT, "scripts", "check_ci_parity.py"),
         [python, os.path.join(ROOT, "scripts", "check_ci_parity.py")]),
        (os.path.join(ROOT, "scripts", "render_figures.py"),
         [python, os.path.join(ROOT, "scripts", "render_figures.py"), "--check"]),
        (os.path.join(ROOT, "scripts", "check_export_transcript.py"),
         [python, os.path.join(ROOT, "scripts", "check_export_transcript.py")]),
        (os.path.join(ROOT, "scripts", "make_chart.py"),
         [python, os.path.join(ROOT, "scripts", "make_chart.py"), "--check"]),
        (os.path.join(ROOT, "scripts", "make_build.py"),
         [python, os.path.join(ROOT, "scripts", "make_build.py"), "--check"]),
        (os.path.join(ROOT, "scripts", "measure_blind_spot.py"),
         [python, os.path.join(ROOT, "scripts", "measure_blind_spot.py"), "--check"]),
        (os.path.join(ROOT, "scripts", "check_claims.py"),
         [python, os.path.join(ROOT, "scripts", "check_claims.py"), "--local"]),
        (os.path.join(ROOT, "scripts"),
         [python, os.path.join(ROOT, "scripts", "check_browser_teardown.py")]),
        (os.path.join(ROOT, "scripts"),
         [python, os.path.join(ROOT, "scripts", "check_no_generated_tracked.py")]),
        # The staged-commit rule has two halves. check_staged.py runs from commit.py on every
        # commit, which is the only path a commit takes here, and it is the half that can see
        # an intent. This is the half that can run in CI: it hashes every tracked file and
        # compares it with the blob the index holds, so a tree that disagrees with HEAD is
        # caught without a hook and without a commit to inspect.
        (os.path.join(ROOT, "scripts"),
         [python, os.path.join(ROOT, "scripts", "check_worktree_matches_index.py")]),
        # A killed run must not leave a page that is a prefix of itself: it draws its header,
        # loses its footer, and ships. The pages and the writers that produce them are checked
        # together, because either half alone passes a tree that is already wrong.
        (os.path.join(ROOT, "scripts"),
         [python, os.path.join(ROOT, "scripts", "check_page_complete.py")]),
        (os.path.join(ROOT, "scripts", "check_checkout_bytes.py"),
         [python, os.path.join(ROOT, "scripts", "check_checkout_bytes.py")]),
        (os.path.join(ROOT, "scripts", "check_suite_count.py"),
         [python, os.path.join(ROOT, "scripts", "check_suite_count.py")]),
        (os.path.join(ROOT, "scripts", "check_guard_register.py"),
         [python, os.path.join(ROOT, "scripts", "check_guard_register.py")]),
        (os.path.join(ROOT, "kapala.py"),
         [python, os.path.join(ROOT, "kapala.py"), "selftest"]),
        (os.path.join(ROOT, "tests"),
         [python, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"]),
    ]
    node = shutil.which("node")
    if node:
        for name in ("console_harness.mjs", "console_boot.mjs", "console_mobile.mjs",
                     "console_run_arrival.mjs"):
            found.append((os.path.join(ROOT, "tests", name), [node, os.path.join(ROOT, "tests", name)]))
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    node = shutil.which("node")
    results = []
    for path, argv in guards():
        label = LABELS.get(os.path.basename(path), os.path.basename(path))
        if path.endswith(".mjs") and not node:
            results.append((label, None))
            continue
        results.append((label, run(label, argv)))
        if path.endswith(".mjs"):
            # a hard-killed harness runs no code, so its browser group outlives it
            sweep_chrome_groups()

    if not node:
        print("\n== console checks\n   SKIPPED: node is not installed, so the console is unproven here")

    failed = [name for name, ok in results if ok is False]
    skipped = [name for name, ok in results if ok is None]  # exit 3, or node absent
    # An aggregate inherits the codes of what it aggregates: 1 when something is wrong, 3 when
    # nothing failed but something could not be decided, 0 only when everything decided and
    # agreed. Flattening the two makes a gate red for reasons nobody can act on.
    print(
        "\n%d passed, %d failed, %d skipped"
        % (len(results) - len(failed) - len(skipped), len(failed), len(skipped))
    )
    for name in skipped:
        print("  cannot decide: " + name)
    for name in failed:
        print("  failed:  " + name)
    if failed:
        return 1
    # nothing wrong, but something was not answered: 3, so a caller can tell this from a
    # pass and from a fault, and can retry it without guessing
    return 3 if skipped else 0


if __name__ == "__main__":
    sys.exit(main())
