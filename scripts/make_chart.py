#!/usr/bin/env python3
"""Draw the rule pack's severity split as an SVG, from the file that measured it.

The chart on the page is a drawing of numbers that already exist in
results/measurement.json. Nothing here invents a value: every bar height and
every label comes from `rules.severities`, and the total comes from
`rules.count`. That is the rule this repository holds every figure to - a number
on a page is measured, reproducible, and stated in a file the page cites.

    python3 scripts/make_chart.py           # rewrite the block in index.html
    python3 scripts/make_chart.py --check   # fail if the page and the file disagree

--check is what the runner and CI run, so a rule pack that changes its severity
split without the chart following it is a failing build, not a stale picture.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
MEASURED = os.path.join(ROOT, "results", "measurement.json")
START = "<!-- chart:rule-severity:start -->"
END = "<!-- chart:rule-severity:end -->"
TEXT_START = "<!-- chart:rule-severity-text:start -->"
TEXT_END = "<!-- chart:rule-severity-text:end -->"

ORDER = ["critical", "high", "medium", "low", "informational"]
FILL = {
    "critical": "#ff4d4f",
    "high": "#ff8a3d",
    "medium": "#d9a257",
    "low": "#7b8490",
    "informational": "#5c6675",
}


def numbers() -> tuple[dict[str, int], int]:
    with open(MEASURED, encoding="utf-8") as fh:
        data = json.load(fh)
    sev = data["rules"]["severities"]
    total = data["rules"]["count"]
    missing = [k for k in ORDER if k not in sev]
    if missing:
        raise SystemExit("make_chart: measurement.json has no severity count for %s"
                         % ", ".join(missing))
    if sum(sev[k] for k in ORDER) != total:
        raise SystemExit("make_chart: the severity counts sum to %d but rules.count is %d"
                         % (sum(sev[k] for k in ORDER), total))
    return sev, total


def svg() -> str:
    sev, total = numbers()
    top = max(sev.values()) or 1
    row_h, gap, bar_x, bar_max = 30, 6, 96, 430
    height = len(ORDER) * (row_h + gap) + 16
    parts = [
        # No height attribute: with width:100% and a fixed height the browser letterboxes
        # the drawing and centres it, so the chart shrank to the middle of the column
        # instead of filling it. height:auto keeps the viewBox ratio at any width.
        '<svg class="sevchart" viewBox="0 0 640 %d" width="100%%" '
        'style="height:auto" role="img" '
        'aria-label="The %d rules in the pack by severity: %s">'
        % (height, total,
           ", ".join("%s %d" % (k, sev[k]) for k in ORDER)),
    ]
    for i, key in enumerate(ORDER):
        y = 12 + i * (row_h + gap)
        width = round(bar_max * sev[key] / top, 1)
        parts.append('<text x="0" y="%d" class="sevchart-label">%s</text>' % (y + 20, key))
        parts.append('<rect x="%d" y="%d" width="%d" height="%d" rx="2" fill="%s"/>'
                     % (bar_x, y, bar_max, row_h, "#1b2029"))
        if width > 0:
            parts.append('<rect x="%d" y="%d" width="%s" height="%d" rx="2" fill="%s"/>'
                         % (bar_x, y, width, row_h, FILL[key]))
        parts.append('<text x="%d" y="%d" class="sevchart-value">%d</text>'
                     % (bar_x + bar_max + 14, y + 20, sev[key]))
    parts.append("</svg>")
    return "\n".join(parts)


def norm(text: str) -> str:
    return "\n".join(line.strip() for line in text.strip().splitlines())


def text_fallback() -> str:
    """The same numbers as lines of text, for a phone.

    At 390 the drawing renders about 340px wide from a 640-unit viewBox, so a 12px
    label paints at 6.4px: it loads, it is not zero-sized, its numbers are right,
    and it cannot be read. The lines below carry the same values at the size the
    page uses for text.
    """
    sev, total = numbers()
    rows = "".join(
        '<li><span class="chart-text-label">%s</span><span class="chart-text-value">%d</span></li>'
        % (key, sev[key]) for key in ORDER
    )
    return ('<ul class="chart-text" aria-label="The %d rules in the pack by severity">%s</ul>'
            % (total, rows))


def page() -> str:
    with open(PAGE, encoding="utf-8") as fh:
        return fh.read()


def block_text(text: str) -> str | None:
    match = re.search(re.escape(TEXT_START) + r"(.*?)" + re.escape(TEXT_END), text, re.S)
    return match.group(1).strip() if match else None


def block(text: str) -> str | None:
    match = re.search(re.escape(START) + r"(.*?)" + re.escape(END), text, re.S)
    return match.group(1).strip() if match else None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true",
                    help="compare the page to the measured file instead of writing")
    args = ap.parse_args()
    want = svg()
    text_want = text_fallback()
    # A zero value draws no fill rect, so count the labelled rows rather than the
    # rectangles: five severities must produce five lines, whatever the values are.
    bars = len(re.findall(r'class="sevchart-value">', want))
    lines = len(re.findall(r"<li>", text_want))
    if bars != lines:
        print("CHART: the drawing has %d bar(s) and the text fallback has %d line(s); they "
              "describe different data" % (bars, lines), file=sys.stderr)
        return 1

    text = page()
    have = block(text)
    text_have = block_text(text)
    if have is None:
        print("CHART: index.html has no %s block, so the chart is not on the page - "
              "this is not a pass" % START, file=sys.stderr)
        return 1
    if text_have is None:
        print("CHART: index.html has no %s block, so a phone has no readable fallback - "
              "this is not a pass" % TEXT_START, file=sys.stderr)
        return 1

    if args.check:
        if norm(text_have) != norm(text_want):
            print("CHART: the text fallback does not match results/measurement.json",
                  file=sys.stderr)
            return 1
        # Compare by content, not by indentation: the block sits inside a section, so
        # whoever moves it re-indents it. Only the drawn values and structure matter.
        if norm(have) != norm(want):
            got = re.findall(r'class="sevchart-value">(\d+)<', have)
            exp = re.findall(r'class="sevchart-value">(\d+)<', want)
            print("CHART: the page draws %s but results/measurement.json says %s"
                  % (got or "no counts", exp or "no counts"), file=sys.stderr)
            return 1
        sev, total = numbers()
        print("rule severity chart: %d bar(s), %d line(s) of text fallback, %d number(s) checked "
              "against results/measurement.json, 0 stale (total %d rules)"
              % (bars, lines, len(ORDER) + 1, total))
        return 0

    out = re.sub(re.escape(START) + r".*?" + re.escape(END),
                 lambda _: START + "\n" + want + "\n" + END, text, flags=re.S)
    out = re.sub(re.escape(TEXT_START) + r".*?" + re.escape(TEXT_END),
                 lambda _: TEXT_START + "\n" + text_want + "\n" + TEXT_END, out, flags=re.S)
    if out == text:
        print("chart already current")
        return 0
    with open(PAGE, "w", encoding="utf-8") as fh:
        fh.write(out)
    print("chart and text fallback rewritten from results/measurement.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
