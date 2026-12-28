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


def run(label, command, cwd=ROOT):
    print("\n== " + label + "\n   " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True)
    output = (result.stdout or "") + (result.stderr or "")
    if result.returncode != 0:
        print(output.rstrip())
        print("   FAIL (exit %d)" % result.returncode)
        return False
    tail = [line for line in output.strip().splitlines() if line.strip()]
    print("   PASS" + (" - " + tail[-1].strip() if tail else ""))
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--quiet", action="store_true")
    args = parser.parse_args()

    python = sys.executable
    results = []

    results.append(
        (
            "commit identity",
            run("commit identity", [python, os.path.join(ROOT, "scripts", "check_commit_identity.py")]),
        )
    )
    results.append(
        (
            "asset stamps",
            run("asset stamps", [python, os.path.join(ROOT, "scripts", "check_asset_stamps.py")]),
        )
    )
    results.append(
        (
            "rule pack selftest",
            run("rule pack selftest", [python, os.path.join(ROOT, "kapala.py"), "selftest"]),
        )
    )
    results.append(
        (
            "engine, results and page",
            run(
                "engine, results and page",
                [python, "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"],
            ),
        )
    )

    node = shutil.which("node")
    if node:
        results.append(
            (
                "console wiring",
                run("console wiring", [node, os.path.join(ROOT, "tests", "console_harness.mjs")]),
            )
        )
        results.append(
            (
                "runtime loader",
                run("runtime loader", [node, os.path.join(ROOT, "tests", "console_boot.mjs")]),
            )
        )
        results.append(
            (
                "console layout at 390x844",
                run(
                    "console layout at 390x844",
                    [node, os.path.join(ROOT, "tests", "console_mobile.mjs")],
                ),
            )
        )
        results.append(
            (
                "use now lands on a scan",
                run(
                    "use now lands on a scan",
                    [node, os.path.join(ROOT, "tests", "console_run_arrival.mjs")],
                ),
            )
        )
    else:
        results.append(("console wiring", None))
        results.append(("runtime loader", None))
        results.append(("console layout at 390x844", None))
        results.append(("use now lands on a scan", None))
        print("\n== console checks\n   SKIPPED: node is not installed, so the console is unproven here")

    failed = [name for name, ok in results if ok is False]
    skipped = [name for name, ok in results if ok is None]
    print(
        "\n%d passed, %d failed, %d skipped"
        % (len(results) - len(failed) - len(skipped), len(failed), len(skipped))
    )
    for name in skipped:
        print("  skipped: " + name)
    for name in failed:
        print("  failed:  " + name)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
