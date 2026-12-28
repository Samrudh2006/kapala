#!/usr/bin/env python3
"""Write the rule pack as one file for the console to load.

The console used to fetch eighteen rule files one at a time, so a slow connection
paid eighteen round trips and any single miss took the whole engine down with
"cannot fetch rules/KPL-2026-0NN.json". One bundle is one request, and a bundle
that has drifted from rules/ fails tests/test_results.py instead of quietly
serving an old rule.

    python3 scripts/bundle_rules.py
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import kapala  # noqa: E402

OUT = os.path.join(ROOT, "results", "rules-bundle.json")


def main():
    rules = kapala.load_rules(os.path.join(ROOT, "rules"))
    payload = {
        "count": len(rules),
        "rules": [{k: v for k, v in rule.items() if k != "_file"} for rule in rules],
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=1, sort_keys=True)
        fh.write("\n")
    print("wrote %s: %d rules, %d bytes" % (OUT, payload["count"], os.path.getsize(OUT)))


if __name__ == "__main__":
    main()
