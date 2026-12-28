#!/usr/bin/env python3
"""A measurement never replaces the one before it.

The page's figures come from results/measurement.json, and the day will come when
that file is regenerated on different traffic or a different pack. Keeping every
run, with a was/now diff, is what lets a reader tell a re-measurement from a
correction - so the page can show yesterday's number beside today's instead of
quietly swapping one for the other.
"""

import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import measure  # noqa: E402


def fake(generated, **overrides):
    result = {
        "generated": generated,
        "tool": {"name": "kapala", "version": "1.0.0"},
        "rules": {"count": 18, "tiers": {"pattern": 12, "protocol": 4, "behavioral": 2}},
        "selftest": {"rules": 18, "cases": 37, "passed": 37, "failures": []},
        "real_traffic": {"trace": "kapala-trace.jsonl", "events": 10000, "agents": 27, "findings": 0},
        "planted": {"rules_planted": 18, "detected": 18, "recall_pct": 100.0, "cases": []},
        "interop": {"atr_parsed_ok": 18, "sigma_parsed_ok": 14},
    }
    for path, value in overrides.items():
        head, _, tail = path.partition("__")
        result[head][tail] = value
    return result


class History(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, ignore_errors=True))

    def index(self):
        with open(os.path.join(self.dir, "index.json"), encoding="utf-8") as fh:
            return json.load(fh)

    def test_first_run_has_no_changes(self):
        entry = measure.record_history(fake("2026-12-25T03:46:19Z"), self.dir)
        self.assertEqual(entry["changes"], {})
        self.assertEqual(len(self.index()["runs"]), 1)
        self.assertTrue(os.path.exists(os.path.join(self.dir, entry["file"])))

    def test_second_run_records_was_and_now(self):
        measure.record_history(fake("2026-12-25T03:46:19Z"), self.dir)
        entry = measure.record_history(
            fake("2026-12-28T09:00:00Z", real_traffic__events=25000, planted__detected=17),
            self.dir,
        )
        self.assertEqual(
            entry["changes"],
            {
                "real_events": {"was": 10000, "now": 25000},
                "detected": {"was": 18, "now": 17},
            },
        )
        runs = self.index()["runs"]
        self.assertEqual([run["generated"] for run in runs],
                         ["2026-12-25T03:46:19Z", "2026-12-28T09:00:00Z"])
        self.assertEqual(runs[0]["summary"]["real_events"], 10000, "the earlier figure is kept")
        self.assertEqual(runs[1]["summary"]["real_events"], 25000)

    def test_the_earlier_snapshot_stays_on_disk(self):
        first = measure.record_history(fake("2026-12-25T03:46:19Z"), self.dir)
        measure.record_history(fake("2026-12-28T09:00:00Z", rules__count=19), self.dir)
        with open(os.path.join(self.dir, first["file"]), encoding="utf-8") as fh:
            kept = json.load(fh)
        self.assertEqual(kept["rules"]["count"], 18)
        self.assertEqual(sorted(n for n in os.listdir(self.dir) if n.startswith("measurement-")).__len__(), 2)

    def test_recording_the_same_run_twice_does_not_duplicate_it(self):
        result = fake("2026-12-25T03:46:19Z")
        measure.record_history(result, self.dir)
        measure.record_history(result, self.dir)
        self.assertEqual(len(self.index()["runs"]), 1)

    def test_a_changed_trace_is_visible_as_a_change(self):
        measure.record_history(fake("2026-12-25T03:46:19Z"), self.dir)
        entry = measure.record_history(fake("2026-12-28T09:00:00Z", real_traffic__trace="other.jsonl"), self.dir)
        self.assertEqual(entry["changes"]["trace"], {"was": "kapala-trace.jsonl", "now": "other.jsonl"})

    def test_summary_is_the_figures_the_page_quotes(self):
        summary = measure.summarise(fake("2026-12-25T03:46:19Z"))
        self.assertEqual(summary["rules"], 18)
        self.assertEqual(summary["cases_passed"], 37)
        self.assertEqual(summary["real_findings"], 0)
        self.assertEqual(summary["detected"], 18)


if __name__ == "__main__":
    unittest.main()
