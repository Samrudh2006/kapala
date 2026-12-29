#!/usr/bin/env python3
"""The install band shows a transcript. This keeps it equal to the captured file.

results/export-run.txt is the unedited stdout of the three export commands. The
page prints that file inside <pre id="export-run">. If either drifts - a command
reworded, a count changed by hand, a rule pack that now exports a different
number of Sigma rules - the page is telling a story the tool no longer prints.
This compares them byte for byte after unescaping the HTML entities the page
needs.

    python3 scripts/check_export_transcript.py
"""

from __future__ import annotations

import html
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
CAPTURE = os.path.join(ROOT, "results", "export-run.txt")


def main() -> int:
    with open(CAPTURE, encoding="utf-8") as fh:
        captured = fh.read().rstrip("\n")
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    match = re.search(r'<pre id="export-run">(.*?)</pre>', page, re.S)
    if not match:
        print("EXPORT TRANSCRIPT: index.html has no <pre id=\"export-run\"> block, so the install "
              "band shows no captured output - this is not a pass", file=sys.stderr)
        return 1
    shown = html.unescape(match.group(1)).rstrip("\n")
    lines = shown.count("\n") + 1
    if shown != captured:
        shown_lines = shown.splitlines()
        captured_lines = captured.splitlines()
        for i in range(max(len(shown_lines), len(captured_lines))):
            a = shown_lines[i] if i < len(shown_lines) else "<missing>"
            b = captured_lines[i] if i < len(captured_lines) else "<missing>"
            if a != b:
                print("EXPORT TRANSCRIPT: line %d of the page is %r but results/export-run.txt "
                      "line %d is %r" % (i + 1, a, i + 1, b), file=sys.stderr)
                break
        print("EXPORT TRANSCRIPT: the page does not match results/export-run.txt",
              file=sys.stderr)
        return 1
    print("export transcript: %d line(s) shown on the page, identical to results/export-run.txt"
          % lines)
    return 0


if __name__ == "__main__":
    sys.exit(main())
