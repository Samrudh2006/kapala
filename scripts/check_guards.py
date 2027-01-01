#!/usr/bin/env python3
"""Prove that every guard in this repository can fail.

A guard that cannot fail is a script that prints OK. Every number a page shows
comes from a file some script wrote, and each of those files has a guard meant to
notice when it drifts. This script tests that claim the only way it can be
tested: break the field the guard actually reads, run that guard, and require it
to refuse. Every file a case touches is restored from a snapshot taken before the
fault, whether the case passed, failed or crashed.

    python3 scripts/check_guards.py

Four verdicts, and they are not the same thing:

    refused            exit 1, a message, no traceback. The guard saw the fault.
    passed             exit 0 with the fault planted. The guard does not read
                       that field, whatever its docstring says.
    crashed            a traceback, or exit 2. The guard died on the fault
                       instead of refusing it, so a real drift would look like a
                       broken guard rather than a broken repository.
    declared           the case cannot be built from inside this repository, and
                       the declaration says why in terms of what the guard reads.
                       A skip with no reason is the thing this file exists to
                       make visible.

A case is only planted after its guard has passed on the tree as it stands, so a
refusal below is caused by the fault and not by the tree being dirty.

Exit status is non-zero when any guard passes with its fault planted, crashes, is
neither faulted nor declared, or when the run leaves a file changed.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import atomic_io  # noqa: E402  - the repository's own atomic writer

CONFIG = os.path.join(ROOT, "scripts", "check.json")
TIMEOUT = 300


class CaseUnbuildable(Exception):
    """The fault could not be planted, so the case proves nothing either way."""


# ---------------------------------------------------------------- file helpers

def _path(rel: str) -> str:
    return os.path.join(ROOT, rel)


def _read(rel: str) -> bytes:
    with open(_path(rel), "rb") as fh:
        return fh.read()


def _text(rel: str) -> str:
    return _read(rel).decode("utf-8")


def _put_text(rel: str, text: str) -> None:
    atomic_io.write_text(_path(rel), text)


def _put_bytes(rel: str, data: bytes) -> None:
    atomic_io.write_bytes(_path(rel), data)


def _sub(rel: str, pattern: str, replacement, count: int = 1) -> str:
    """Replace the first match of a pattern in a committed file.

    Raises when the pattern is not there: a mutator that silently does nothing
    would report a pass as a fault caught.
    """
    text = _text(rel)
    broken, replaced = re.subn(pattern, replacement, text, count=count)
    if not replaced:
        raise CaseUnbuildable("%s does not contain %r" % (rel, pattern))
    _put_text(rel, broken)
    return broken


def _snapshot(rel: str):
    full = _path(rel)
    if not os.path.exists(full):
        return None
    stat = os.stat(full)
    return (_read(rel), stat.st_atime_ns, stat.st_mtime_ns)


def _restore(rel: str, snapshot) -> None:
    full = _path(rel)
    if snapshot is None:
        if os.path.exists(full):
            os.remove(full)
        return
    data, atime_ns, mtime_ns = snapshot
    _put_bytes(rel, data)
    os.utime(full, ns=(atime_ns, mtime_ns))


# ------------------------------------------------------------------- mutators

def _break_export_line() -> str:
    """Change one line of the transcript the install band shows."""
    text = _text("index.html")
    match = re.search(r'(<pre id="export-run">)(.*?)(</pre>)', text, re.S)
    if not match:
        raise CaseUnbuildable("index.html has no export-run block")
    lines = match.group(2).split("\n")
    for i, line in enumerate(lines):
        if line.strip():
            lines[i] = line + " planted"
            break
    else:
        raise CaseUnbuildable("the export-run block is empty")
    _put_text("index.html", text[:match.start(2)] + "\n".join(lines) + text[match.end(2):])
    return "one line of the shown transcript"


def _break_asset_stamp() -> str:
    """Give an asset a version token that is not the digest of the file it loads."""
    text = _text("index.html")
    match = re.search(r'(?:href|src)="([^"?#]+)\?v=([0-9a-f]+)"', text)
    if not match:
        raise CaseUnbuildable("no stamped asset in index.html")
    token = match.group(2)
    forged = ("0" if token[0] != "0" else "1") + token[1:]
    _put_text("index.html", text.replace(match.group(0), match.group(0).replace(token, forged), 1))
    return "the ?v= stamp on %s" % match.group(1)


def _break_suite_count() -> str:
    """Record one more test than the suite contains."""
    rel = "tests/suite-count.json"
    with open(_path(rel), encoding="utf-8") as fh:
        record = json.load(fh)
    if "count" not in record:
        raise CaseUnbuildable("%s records no count" % rel)
    record["count"] = int(record["count"]) + 1
    _put_text(rel, json.dumps(record, indent=2) + "\n")
    return "the recorded test count"


def _break_claim() -> str:
    """Remove from the page a string a commit message claimed it carries."""
    with open(_path("scripts/claims.json"), encoding="utf-8") as fh:
        claims = json.load(fh)["claims"]
    page = _text("index.html")
    for claim in claims:
        if claim.get("page") != "index.html":
            continue
        for wanted in claim.get("contains", []):
            if wanted in page:
                _put_text("index.html", page.replace(wanted, "", 1))
                return "the claim %r" % claim["name"]
    raise CaseUnbuildable("no claim string is present in index.html")


def _break_ci_parity() -> str:
    """Add a step to CI that nothing local runs."""
    rel = ".github/workflows/ci.yml"
    text = _text(rel)
    if "python scripts/" not in text:
        raise CaseUnbuildable("ci.yml has no python script step to add one after")
    _put_text(rel, text.rstrip("\n") + "\n"
              + "      - run: python scripts/check_planted_by_the_guard_harness.py\n")
    return "a CI step running a check no local runner runs"


def _break_guard_register() -> str:
    """Add a guard on disk that no runner and no CI workflow invokes."""
    _put_text("scripts/check_planted_by_the_guard_harness.py",
              '#!/usr/bin/env python3\n"""A guard nothing runs."""\n\nimport sys\n\n'
              'print("planted: nothing runs me")\nsys.exit(0)\n')
    return "a check script nothing invokes"


def _break_worktree() -> str:
    """Remove a tracked file from disk, leaving it in the index.

    The guard has two halves. This is the one that can be built here: a path git
    holds that is no longer on disk. Its other half - a file git calls clean
    while its bytes differ - cannot be built on this platform: git re-hashes any
    file whose stat does not match the index, so a byte flipped in place with the
    mtime restored to the nanosecond still shows as modified, with
    core.trustctime off as well. That half is declared in DECLARED_HALVES below
    rather than pretended.
    """
    rel = _tracked_text_file()
    os.remove(_path(rel))
    return "the file %s, still in the index" % rel


def _break_checkout_bytes() -> str:
    """Remove the rule that stops git rewriting line endings on checkout."""
    broken, replaced = re.subn(r"(?m)^\*\s+-text\s*$\n?", "", _text(".gitattributes"), count=1)
    if not replaced:
        raise CaseUnbuildable(".gitattributes carries no `* -text` rule")
    _put_text(".gitattributes", broken)
    return "the `* -text` rule"


def _break_browser_teardown() -> str:
    """Add a file that starts a browser and never takes it down."""
    _put_text("tests/planted_launcher.mjs",
              "import { chromium } from 'playwright';\n\n"
              "const browser = await chromium.launch({ headless: true });\n"
              "const page = await browser.newPage();\n"
              "await page.goto(process.env.URL);\n")
    return "a browser launch with no teardown"


def _break_page_complete_writer() -> str:
    """Add a writer that truncates before it fills, and routes nothing.

    The fault goes in a file the guard has not seen, because its check is per
    file: a script that mentions atomic_io anywhere is skipped whole, so a bare
    open added to an existing writer lands where the guard does not look.
    """
    _put_text("scripts/planted_writer.py",
              '#!/usr/bin/env python3\n"""A writer added after the list was typed."""\n\n'
              'import sys\n\n\n'
              'def write(path, text):\n'
              '    with open(path, "w") as fh:\n'
              '        fh.write(text)\n\n\n'
              'if __name__ == "__main__":\n'
              '    write(sys.argv[1], "planted")\n')
    return "a writer that truncates before it fills"


def _break_page_complete_existing_writer() -> str:
    """Add a truncating write to a writer that already routes one write atomically.

    This is the case that used to be ACCEPTED: the guard skipped any file that
    mentioned atomic_io anywhere, so the fault went in beside a compliant write
    and nothing looked at the line.
    """
    rel = "scripts/make_chart.py"
    text = _text(rel)
    marker = "\ndef main("
    if marker not in text:
        raise CaseUnbuildable("%s has no main() to add a writer beside" % rel)
    planted = ('\n\ndef _planted_writer(path, text):\n'
               '    with open(path, "w") as fh:\n'
               '        fh.write(text)\n')
    _put_text(rel, text.replace(marker, planted + marker, 1))
    return "a bare open inside a writer that already writes atomically"


def _break_page_complete_json() -> str:
    """Leave a JSON a page reads half-written."""
    rel = "results/figures.json"
    _put_text(rel, _text(rel)[: max(1, len(_text(rel)) // 2)])
    return "a truncated %s" % rel


def _break_figure_value() -> str:
    """Publish a figure its own source file does not support."""
    rel = "results/figures.json"
    with open(_path(rel), encoding="utf-8") as fh:
        data = json.load(fh)
    for figure in data.get("figures", []):
        value = str(figure.get("value", ""))
        if re.fullmatch(r"\d+", value):
            figure["value"] = str(int(value) + 1)
            _put_text(rel, json.dumps(data, indent=2) + "\n")
            return "the figure %r in %s" % (figure.get("name"), rel)
    raise CaseUnbuildable("%s publishes no whole-number figure to move" % rel)


def _break_chart_bar() -> str:
    """Change a number drawn in the severity chart the page shows."""
    text = _text("index.html")
    match = re.search(r'(<svg class="sevchart".*?</svg>)', text, re.S)
    if not match:
        raise CaseUnbuildable("index.html has no severity chart")
    chart = match.group(1)
    number = re.search(r">(\d+)<", chart)
    if not number:
        raise CaseUnbuildable("the severity chart draws no number")
    broken = chart[:number.start(1)] + str(int(number.group(1)) + 1) + chart[number.end(1):]
    _put_text("index.html", text.replace(chart, broken, 1))
    return "a number in the severity chart"


def _break_build_hash() -> str:
    """Record a page hash that the page at HEAD does not have."""
    rel = "build.json"
    text = _text(rel)
    broken, replaced = re.subn(r'("page_hash":\s*")([0-9a-f]+)',
                               lambda m: m.group(1) + ("0" if m.group(2)[0] != "0" else "1")
                               + m.group(2)[1:], text, count=1)
    if not replaced:
        raise CaseUnbuildable("%s records no page hash" % rel)
    _put_text(rel, broken)
    return "the page hash in build.json"


def _break_blind_spot() -> str:
    """Change a measured finding count the page states."""
    rel = "results/blind-spot.json"
    text = _text(rel)
    broken, replaced = re.subn(r'("findings":\s*)(\d+)',
                               lambda m: m.group(1) + str(int(m.group(2)) + 1), text, count=1)
    if not replaced:
        raise CaseUnbuildable("%s records no finding count" % rel)
    _put_text(rel, broken)
    return "a finding count in %s" % rel


def _tracked_text_file() -> str:
    out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    for rel in out.stdout.split():
        if not rel.endswith((".md", ".txt")):
            continue
        try:
            text = _text(rel)
        except (OSError, UnicodeDecodeError):
            continue
        if len(text) > 200:
            return rel
    raise CaseUnbuildable("no tracked text file to change")


# --------------------------------------------------------------------- cases
# Each case names the files its mutator touches, so the run can restore exactly
# those and nothing else.
CASES = [
    dict(artefact="index.html", mutate=_break_export_line,
         guard="scripts/check_export_transcript.py", args=[], touches=["index.html"]),
    dict(artefact="index.html", mutate=_break_asset_stamp,
         guard="scripts/check_asset_stamps.py", args=[], touches=["index.html"]),
    dict(artefact="tests/suite-count.json", mutate=_break_suite_count,
         guard="scripts/check_suite_count.py", args=[], touches=["tests/suite-count.json"]),
    dict(artefact="index.html", mutate=_break_claim,
         guard="scripts/check_claims.py", args=["--local"], touches=["index.html"]),
    dict(artefact=".github/workflows/ci.yml", mutate=_break_ci_parity,
         guard="scripts/check_ci_parity.py", args=[], touches=[".github/workflows/ci.yml"]),
    dict(artefact="scripts/", mutate=_break_guard_register,
         guard="scripts/check_guard_register.py", args=[],
         touches=["scripts/check_planted_by_the_guard_harness.py"]),
    dict(artefact="a tracked file", mutate=_break_worktree,
         guard="scripts/check_worktree_matches_index.py", args=[], touches=[]),
    dict(artefact=".gitattributes", mutate=_break_checkout_bytes,
         guard="scripts/check_checkout_bytes.py", args=[], touches=[".gitattributes"]),
    dict(artefact="tests/", mutate=_break_browser_teardown,
         guard="scripts/check_browser_teardown.py", args=[],
         touches=["tests/planted_launcher.mjs"]),
    dict(artefact="scripts/planted_writer.py", mutate=_break_page_complete_writer,
         guard="scripts/check_page_complete.py", args=[],
         touches=["scripts/planted_writer.py"]),
    dict(artefact="scripts/make_chart.py", mutate=_break_page_complete_existing_writer,
         guard="scripts/check_page_complete.py", args=[], touches=["scripts/make_chart.py"]),
    dict(artefact="results/figures.json", mutate=_break_page_complete_json,
         guard="scripts/check_page_complete.py", args=[], touches=["results/figures.json"]),
    dict(artefact="results/figures.json", mutate=_break_figure_value,
         guard="scripts/render_figures.py", args=["--check"], touches=["results/figures.json"]),
    dict(artefact="index.html", mutate=_break_chart_bar,
         guard="scripts/make_chart.py", args=["--check"], touches=["index.html"]),
    dict(artefact="results/blind-spot.json", mutate=_break_blind_spot,
         guard="scripts/measure_blind_spot.py", args=["--check"],
         touches=["results/blind-spot.json"]),
    dict(artefact="build.json", mutate=_break_build_hash,
         guard="scripts/make_build.py", args=["--check"], touches=["build.json"]),
]

# The worktree case has to discover its own target before the snapshot is taken.
for _case in CASES:
    if _case["mutate"] is _break_worktree:
        _case["touches"] = [_tracked_text_file()]

# Halves of a guard that this harness does not exercise, and why.
DECLARED_HALVES = {
    "scripts/check_worktree_matches_index.py":
        "the stat-cache half: a file git calls clean while its bytes differ. A byte "
        "flipped in place, with the mtime restored to the nanosecond and "
        "core.trustctime off, is still reported modified, because git re-hashes a "
        "file whose stat it does not recognise. The missing-file half is faulted above",
}

# Guards whose fault cannot be built from inside the repository they test, and why.
DECLARED = {
    "scripts/check_commit_identity.py":
        "reads this repository's commit history; the only fault is a commit by another "
        "author or committer, and building it means writing a commit into the history "
        "under test",
    "scripts/check_no_generated_tracked.py":
        "reads the git index; the fault is a generated file added to the index, which "
        "changes the state the harness itself is running in",
    "scripts/check_staged.py":
        "reads the index entries git would refuse to stage; the fault is an index flag "
        "(skip-worktree, intent-to-add) set on a tracked file, which outlives a crash",
    "scripts/check_all.py":
        "the runner, not a guard: it is the thing that runs the others, and its own "
        "fault is a guard that cannot fail, which is what this file tests",
    "scripts/check_guards.py":
        "this harness: its own failure is a case that stops refusing, which the floor "
        "and the FAIL lines below report, so it cannot fault itself",
}


def _guards() -> list:
    found = []
    for name in sorted(os.listdir(os.path.join(ROOT, "scripts"))):
        if name.startswith("check_") and name.endswith(".py"):
            found.append("scripts/" + name)
        elif name.startswith(("render_", "make_", "measure_")) and name.endswith(".py"):
            if "--check" in _text("scripts/" + name):
                found.append("scripts/" + name)
    return found


def _run(guard: str, args: list) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, _path(guard)] + list(args), cwd=ROOT,
                          capture_output=True, text=True, timeout=TIMEOUT)


def _verdict(result: subprocess.CompletedProcess) -> str:
    if result.returncode == 3:
        return "cannot-decide"
    if result.returncode == 0:
        return "passed"
    combined = (result.stdout or "") + (result.stderr or "")
    if "Traceback (most recent call last)" in combined or result.returncode == 2:
        return "crashed"
    return "refused"


def _floor() -> int:
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("guard_fault_cases_floor", 0))
    except (OSError, ValueError):
        return 0


def _status_paths() -> set:
    out = subprocess.run(["git", "-C", ROOT, "status", "--porcelain", "--untracked-files=no"],
                         capture_output=True, text=True)
    return {line[3:].strip() for line in out.stdout.splitlines() if len(line) > 3}


def main() -> int:
    before = _status_paths()
    failures = []
    faulted = 0
    print("%-26s %-34s %s" % ("artefact broken", "guard", "verdict"))
    for case in CASES:
        guard, args, artefact = case["guard"], case["args"], case["artefact"]
        clean = _verdict(_run(guard, args))
        if clean not in ("passed", "cannot-decide"):
            failures.append("%s is %s on the tree as it stands, so its case proves nothing"
                            % (guard, clean))
            print("%-26s %-34s %s (before any fault)" % (artefact, guard, clean.upper()))
            continue

        snapshots = {rel: _snapshot(rel) for rel in case["touches"]}
        what = artefact
        try:
            what = case["mutate"]()
            verdict = _verdict(_run(guard, args))
        except CaseUnbuildable as exc:
            verdict = "unbuildable: %s" % exc
        finally:
            for rel, snapshot in snapshots.items():
                _restore(rel, snapshot)

        if verdict == "refused":
            faulted += 1
            print("%-26s %-34s refused (%s)" % (artefact, guard, what))
        else:
            failures.append("%s did not refuse a broken %s: %s" % (guard, what, verdict))
            print("%-26s %-34s %s (%s)" % (artefact, guard, verdict.upper(), what))

    guards = _guards()
    covered = {case["guard"] for case in CASES} | set(DECLARED)
    for guard in guards:
        if guard not in covered:
            failures.append("%s is neither faulted nor declared" % guard)
            print("%-26s %-34s NOT COVERED" % ("-", guard))

    floor = _floor()
    if faulted < floor:
        failures.append("%d guard(s) faulted, and the floor is %d: a case was removed or "
                        "stopped refusing" % (faulted, floor))

    after = _status_paths()
    if after != before:
        failures.append("the run changed the tree: %s"
                        % ", ".join(sorted(after ^ before)))

    print()
    if failures:
        for failure in failures:
            print("FAIL " + failure, file=sys.stderr)
        return 1
    print("ok   %d of %d guard(s) refuse a broken artefact, %d declared with a reason, "
          "%d with a declared half, floor %d, tree unchanged"
          % (faulted, len(guards), len(DECLARED), len(DECLARED_HALVES), floor))
    return 0


if __name__ == "__main__":
    sys.exit(main())
