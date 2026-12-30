#!/usr/bin/env python3
"""Publish every figure this tool stands behind as a file a reader can open at HEAD.

A figure used to be cited by the commit that produced it. A commit is provenance:
it says where a number came from, and it stops being a useful gate the moment a
history is rewritten or a clone is shallow, because then a correct number looks
untraceable. This file is the gate instead: each figure names the file it lives in
and the key inside it, so a person, a hub page or a guard can read the value at
HEAD and compare.

    python3 scripts/render_figures.py            # write results/figures.json
    python3 scripts/render_figures.py --check    # fail when a value disagrees

A figure that looks bare on a citing page is a pin question before it is a missing record.
A page that reads this file at a commit pinned before the file existed cannot see it, and
nothing published here changes that: check the pin first, then the record. The last pin this
repository saw was 2026-12-28, one day before results/figures.json was added.
"""

from __future__ import annotations

import json
import os
import sys
import atomic_io

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "figures.json")

# (name, value, file, keys, note[, hub_name]). The first key is the figure itself;
# extra keys are the denominator or the rest of the sentence, joined for the reader.
# hub_name is the label a citing page uses when it differs from the name here, so a
# reader can match the two without guessing.
FIGURES = [
    ("Rules in the pack", "18", "results/measurement.json", ["rules.count"],
     "12 pattern, 4 protocol, 2 behavioral"),
    ("Rule test cases passing", "37/37", "results/measurement.json", ["selftest.passed", "selftest.cases"],
     "one case per rule, plus the multi-event cases"),
    ("Findings on the sample trace", "7", "results/sample-scan.json", ["summary.findings"],
     "examples/sample-trace.jsonl, 4 critical, 1 high, 2 medium"),
    ("Events in the sample trace", "10", "results/sample-scan.json", ["summary.events"],
     "the example that ships in the repo"),
    ("Rules loaded by the console", "18", "results/sample-scan.json", ["summary.rules"],
     "the rule bundle the browser engine loads", "Rules loaded"),
    ("Findings on unmodified real traffic", "0", "results/measurement.json", ["real_traffic.findings"],
     "one day of this workspace's agent activity; a count, not a rate"),
    ("Real events scanned", "10,000", "results/measurement.json", ["real_traffic.events"],
     "27 agent runs; the trace itself is not in the repository"),
    ("Planted violations found", "18/18", "results/measurement.json", ["planted.detected", "planted.rules_planted"],
     "recall on planted cases, not precision on an attack corpus"),
    ("ATR exports that parse", "18/18", "results/measurement.json",
     ["interop.atr_parsed_ok", "interop.atr_files"], "every rule exports"),
    ("Sigma exports that parse", "14/14", "results/measurement.json",
     ["interop.sigma_parsed_ok", "interop.sigma_files"],
     "4 sequence rules are not exported: Sigma cannot express event order"),
]


def read_json(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return json.load(handle)


def resolve(document: dict, key: str):
    node = document
    for part in key.split("."):
        node = node[part]
    return node


def formatted(number) -> str:
    return "{:,}".format(int(number))


def expected(figure) -> str:
    values = [resolve(read_json(figure["file"]), key) for key in figure["keys"]]
    if len(values) == 1:
        return formatted(values[0])
    return "/".join(formatted(value) for value in values)


def build() -> dict:
    measurement = read_json("results/measurement.json")
    return {
        "_comment": "Every figure this tool publishes, with the file it lives in and the key inside it. "
                    "A citation reads this file at HEAD; a commit is provenance, not the gate.",
        "tool": measurement.get("tool", {}).get("name", "kapala"),
        "version": measurement.get("tool", {}).get("version"),
        "measurement_generated": measurement.get("generated"),
        "figures": [
            dict({"name": name, "value": value, "file": rel, "keys": keys, "note": note},
                 **({"hub_name": rest[0]} if rest else {}))
            for name, value, rel, keys, note, *rest in FIGURES
        ],
    }


def check() -> int:
    if not os.path.exists(OUT):
        print("results/figures.json is missing (run python3 scripts/render_figures.py)", file=sys.stderr)
        return 1
    with open(OUT, encoding="utf-8") as handle:
        published = json.load(handle)
    problems = []
    for figure in published.get("figures", []):
        try:
            want = expected(figure)
        except (OSError, ValueError, KeyError) as exc:
            problems.append("%r names %s, which does not carry it: %s" % (figure["name"], figure["file"], exc))
            continue
        if want != figure["value"]:
            problems.append("%r publishes %s; %s now says %s"
                            % (figure["name"], figure["value"], figure["file"], want))
    if problems:
        for problem in problems:
            print("figures: " + problem, file=sys.stderr)
        return 1
    print("figures: %d published, every value matches the file it names" % len(published.get("figures", [])))
    return 0


def main() -> int:
    if "--check" in sys.argv[1:]:
        return check()
    atomic_io.write_text(OUT, json.dumps(build(), indent=1) + "\n")
    print("wrote results/figures.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
