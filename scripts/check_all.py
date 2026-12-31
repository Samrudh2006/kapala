#!/usr/bin/env python3
"""The gate, under the name every repository in this fleet uses.

This repository has always had a runner: scripts/check.py runs every guard, the suite, and
the browser harnesses, and CI invokes it on every push. What it did not have is the name the
fleet's coverage harness looks for, so a measurement that asks "did anything execute this
repository's guards" answered no - and a guard nobody's tooling can see run is a guard that
reads as unexecuted whether or not it is.

So this file exists as the canonical entry point and delegates: one implementation, two
names. scripts/check.py keeps working for everything that already calls it.

    python3 scripts/check_all.py
    python3 scripts/check_all.py --quiet
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import check  # noqa: E402  - the runner, imported rather than copied

if __name__ == "__main__":
    raise SystemExit(check.main())
