#!/usr/bin/env python3
"""Every generated page on disk is a whole page, not a prefix of one.

`open(path, "w")` truncates first and fills after, so a run killed between the two leaves a
prefix of the new page: not an empty file, but a file that still draws its header and has
lost its footer and its console script. That is plausible-but-wrong rather than obviously
broken, so it ships. Measured elsewhere on this box: 5 of 5 interrupted in-place writes left
a prefix, and 5 of 5 writes through a temp file and os.replace were intact.

So the pages are checked for being pages, and the scripts that write them are checked for
writing them atomically:

  - an HTML page ends with </html> and is at least MIN_BYTES long;
  - README.md ends with a newline and is at least MIN_BYTES long;
  - the committed JSON a page reads parses, and still holds what the page needs from it;
  - every writer below goes through scripts/atomic_io.py.

    python3 scripts/check_page_complete.py

What this does not cover, said rather than assumed: a page truncated in the middle that still
ends with </html> passes, because the size floor is a floor and not a shape. And the writer
list is written out by hand, so a new writer nobody adds to it is not checked - which is why
the list is short and printed on every run.
"""

from __future__ import annotations

import glob
import io
import json
import os
import re
import sys
import tokenize

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MIN_BYTES = 512

# A write-mode open: the thing that truncates a page before filling it.
# Matches open(path, "w"), Path(...).open("w") and open(path, mode="w"). The first version
# required a comma, so `.open("w")` slipped past it - found by planting a writer, not by
# reading the pattern.
WRITE_OPEN = re.compile(r"open\([^)]*[\"']w")
# The declaration that makes a write site an exception rather than an oversight, with its
# reason on the same line. A marker without a reason is not an exemption.
EXEMPT = re.compile(r"atomic-io-exempt:\s*(\S.{10,})")

# Every script the gate runs that writes a tracked page or a JSON a page reads.
WRITERS = [
    "scripts/bundle_rules.py",
    "scripts/make_build.py",
    "scripts/make_chart.py",
    "scripts/measure_blind_spot.py",
    "scripts/render_figures.py",
    "scripts/stamp_assets.py",
]

# A JSON a page reads, and the key that proves the write finished.
JSON_PAGES = {
    "build.json": "page_hash",
    "results/measurement.json": "rules",
    "results/figures.json": "figures",
    "results/blind-spot.json": "cases",
    "results/rules-index.json": None,     # a list: parsing is the proof it finished
    "results/sample-scan.json": "findings",
}


def _prose_spans(source: str) -> list:
    """Character spans of every comment and string literal in a file."""
    offsets = [0]
    for line in source.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))

    def absolute(position) -> int:
        row, column = position
        row = min(max(row - 1, 0), len(offsets) - 1)
        return offsets[row] + column

    spans = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(source).readline):
            if token.type in (tokenize.COMMENT, tokenize.STRING):
                spans.append((absolute(token.start), absolute(token.end)))
    except (tokenize.TokenError, IndentationError):
        return spans
    return spans


def pages(root: str = ROOT) -> list:
    found = sorted(glob.glob(os.path.join(root, "*.html")))
    readme = os.path.join(root, "README.md")
    if os.path.exists(readme):
        found.append(readme)
    for name in JSON_PAGES:
        path = os.path.join(root, name)
        if os.path.exists(path):
            found.append(path)
    return found


def problems(root: str = ROOT) -> list:
    found = []
    for path in pages(root):
        rel = os.path.relpath(path, root)
        size = os.path.getsize(path)
        if size < MIN_BYTES:
            found.append("%s is %d bytes: a page that small is a truncated write, not a page. "
                         "Regenerate it rather than editing it." % (rel, size))
            continue
        if path.endswith(".html"):
            with open(path, encoding="utf-8", errors="replace") as handle:
                tail = handle.read()[-200:].rstrip()
            if not tail.endswith("</html>"):
                found.append("%s does not end with </html>: it was written as a prefix. "
                             "Regenerate it rather than editing it." % rel)
        elif path.endswith(".json"):
            try:
                with open(path, encoding="utf-8") as handle:
                    data = json.load(handle)
            except ValueError as exc:
                found.append("%s does not parse: %s" % (rel, exc))
                continue
            key = JSON_PAGES.get(rel)
            if key and not data.get(key):
                found.append("%s parses but holds no %r, so it is a partial write" % (rel, key))
        else:
            with open(path, "rb") as handle:
                if not handle.read().endswith(b"\n"):
                    found.append("%s does not end with a newline: the tail of it is missing" % rel)
    # The list above is typed by hand, so on its own it knows nothing about a writer added
    # tomorrow. This is the derived half: every write-mode open in this repository has to be
    # either routed through atomic_io or carrying an exemption with its reason at that site.
    # The check is per site, not per file: a script that routes one write through atomic_io
    # and truncates another was passing whole, which is the hole a planted writer found -
    # the fault landed in the file and the guard never looked at the line.
    for path in sorted(glob.glob(os.path.join(root, "scripts", "*.py"))):
        rel = os.path.relpath(path, root)
        if rel == os.path.join("scripts", "atomic_io.py"):
            continue
        with open(path, encoding="utf-8", errors="replace") as handle:
            source = handle.read()
        lines = source.splitlines()
        # A match inside a comment or a string is prose about a write, not a write: this
        # guard's own docstring quotes the pattern, and a case that plants a writer holds
        # one as text. tokenize tells them apart from a real call.
        prose = _prose_spans(source)
        for match in WRITE_OPEN.finditer(source):
            if any(start <= match.start() < end for start, end in prose):
                continue
            number = source.count("\n", 0, match.start()) + 1
            # The site itself and the two lines above it: an exemption has to be at the
            # open it excuses, so a file-wide comment cannot excuse a later write.
            window = "\n".join(lines[max(0, number - 3):number])
            if EXEMPT.search(window):
                continue
            found.append("%s:%d opens a file for writing and neither routes it through "
                         "atomic_io.write_text nor declares an exemption at that site "
                         "(# atomic-io-exempt: ...)" % (rel, number))
    for name in WRITERS:
        path = os.path.join(root, name)
        if not os.path.exists(path):
            found.append("%s is named as a page writer and is not there" % name)
            continue
        with open(path, encoding="utf-8") as handle:
            source = handle.read()
        if "atomic_io.write_text" not in source:
            found.append("%s writes a tracked page without atomic_io.write_text, so a kill "
                         "mid-write leaves a prefix of the new page" % name)
    return found


def main() -> int:
    found = problems()
    if found:
        for line in found:
            print("FAIL %s" % line, file=sys.stderr)
        return 1
    print("ok   %d page(s) complete, %d writer(s) go through atomic_io"
          % (len(pages()), len(WRITERS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
