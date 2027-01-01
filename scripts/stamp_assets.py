#!/usr/bin/env python3
"""Put a content hash on every asset the pages fetch by URL.

GitHub Pages serves a static file with a ten-minute cache, so a page that asks
for kapala.py, an example trace or the rule bundle by an unchanging URL can be
handing a returning reader yesterday's file next to today's console. That is not
a theoretical worry on this site: the console loads the engine, the examples and
the rule bundle at boot, and a stale bundle would make the page's "18 rules
loaded" disagree with the rule files in the repository.

    python3 scripts/stamp_assets.py          # write the stamps
    python3 scripts/stamp_assets.py --check  # exit non-zero if any is stale

Two shapes are stamped:

  * href/src references in the pages (the stylesheet, the screenshot, the icon),
  * the STAMPS map in console.html, which the fetch calls append to their URL.

Both are derived from the file's own bytes, so running this twice is the same as
running it once.
"""

from __future__ import annotations

import hashlib

import file_bytes
import os
import re
import sys
import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Assets a page asks for with href/src.
LINKED = ("style.css", "build-line.js", "art/scan-output.png", "art/scan-output-390.png")
# Assets console.html fetches by URL and writes into the Python filesystem.
FETCHED = (
    "kapala.py",
    "examples/sample-trace.jsonl",
    "examples/quiet-trace.jsonl",
    "examples/opaque-trace.jsonl",
    "results/rules-bundle.json",
)

STAMP = re.compile(r'(?P<pre>(?:href|src)=")(?P<path>[^"?#]+)(?:\?v=[0-9a-f]+)?(?P<post>")')
# A <source srcset> is an asset URL too, and a phone-only capture with no version token
# is exactly the file a cache would serve stale. The descriptor is optional here.
STAMP_SRCSET = re.compile(r'(?P<pre>srcset=")(?P<path>[^"?#\s]+)(?:\?v=[0-9a-f]+)?(?P<post>")')
STAMPS_MAP = re.compile(r"(var STAMPS = \{)(?P<body>.*?)(\n  \};)", re.S)


def digest(rel: str) -> str:
    # Content, not the checkout's line endings: see scripts/file_bytes.py. A CRLF checkout
    # made every stamp look stale.
    return file_bytes.sha256(os.path.join(ROOT, rel))[:10]


def stamp_links(text: str) -> str:
    def replace(match):
        rel = match.group("path").lstrip("./")
        if rel not in LINKED:
            return match.group(0)
        return "%s%s?v=%s%s" % (match.group("pre"), match.group("path"), digest(rel), match.group("post"))

    text = STAMP.sub(replace, text)
    return STAMP_SRCSET.sub(replace, text)


def stamp_map(text: str) -> str:
    def replace(match):
        rows = "".join(
            '\n    "%s": "%s",' % (path, digest(path)) for path in FETCHED
        )
        return match.group(1) + rows + match.group(3)

    return STAMPS_MAP.sub(replace, text)


def main() -> int:
    check = "--check" in sys.argv[1:]
    stale = []
    for page in sorted(p for p in os.listdir(ROOT) if p.endswith(".html")):
        path = os.path.join(ROOT, page)
        with open(path, encoding="utf-8") as fh:
            before = fh.read()
        after = stamp_links(before)
        if page == "console.html":
            if not STAMPS_MAP.search(after):
                print("console.html has no STAMPS map; the guard is checking nothing", file=sys.stderr)
                return 1
            after = stamp_map(after)
        if after != before:
            stale.append(page)
            if not check:
                atomic_io.write_text(path, after)
    if check:
        if stale:
            print("stale asset stamps in: %s (run python3 scripts/stamp_assets.py)" % ", ".join(stale),
                  file=sys.stderr)
            return 1
        print("asset stamps match the files (%d fetched, %d linked)" % (len(FETCHED), len(LINKED)))
        return 0
    print("stamped %d page(s); %d fetched assets, %d linked" % (len(stale), len(FETCHED), len(LINKED)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
