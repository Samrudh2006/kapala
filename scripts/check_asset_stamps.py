#!/usr/bin/env python3
"""Every asset a page fetches by URL must carry the hash of the file it points at.

scripts/stamp_assets.py writes the stamps; this refuses a commit where one is
stale, which is the same thing as a page asking for an engine, an example or a
rule bundle that no longer exists.

    python3 scripts/check_asset_stamps.py
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main() -> int:
    result = subprocess.run(
        [sys.executable, os.path.join(ROOT, "scripts", "stamp_assets.py"), "--check"],
        cwd=ROOT, capture_output=True, text=True,
    )
    sys.stdout.write(result.stdout)
    sys.stderr.write(result.stderr)
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
