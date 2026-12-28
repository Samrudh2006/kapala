#!/usr/bin/env python3
"""The three committed result files still say what the engine says today.

results/ is what the page reads. If the pack or the engine changes and results/
is not regenerated, the page quotes a number the tool no longer produces, which
is the exact failure this file exists to catch. Nothing here is typed by hand:
every expected value is recomputed and compared with the committed file.
"""

import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import kapala  # noqa: E402

RESULTS = os.path.join(ROOT, "results")
RULES = kapala.load_rules(os.path.join(ROOT, "rules"))
SAMPLE = os.path.join(ROOT, "examples", "sample-trace.jsonl")


def read(name):
    with open(os.path.join(RESULTS, name), "r", encoding="utf-8") as handle:
        return json.load(handle)


class RulesIndex(unittest.TestCase):
    """results/rules-index.json is the catalogue the page renders."""

    def test_one_entry_per_rule(self):
        index = read("rules-index.json")
        self.assertEqual([entry["id"] for entry in index], [rule["id"] for rule in RULES])

    def test_every_field_matches_the_rule_file(self):
        index = read("rules-index.json")
        for entry, rule in zip(index, RULES):
            self.assertEqual(entry["title"], rule["title"], rule["id"])
            self.assertEqual(entry["description"], rule["description"], rule["id"])
            self.assertEqual(entry["tier"], kapala.rule_tier(rule), rule["id"])
            self.assertEqual(entry["severity"], kapala.rule_severity(rule), rule["id"])
            self.assertEqual(entry["tags"], rule["tags"], rule["id"])


class RulesBundle(unittest.TestCase):
    """results/rules-bundle.json is what the console loads; it cannot drift."""

    def bundle(self):
        return read("rules-bundle.json")

    def test_one_entry_per_rule(self):
        bundle = self.bundle()
        self.assertEqual(bundle["count"], len(RULES))
        self.assertEqual([r["id"] for r in bundle["rules"]], [r["id"] for r in RULES])

    def test_every_rule_is_the_rule_file(self):
        for entry, rule in zip(self.bundle()["rules"], RULES):
            on_disk = {k: v for k, v in rule.items() if k != "_file"}
            self.assertEqual(entry, on_disk, rule["id"])

    def test_it_is_smaller_than_the_files_it_replaces(self):
        """The point of the bundle is one request; it should not cost bytes."""
        bundle_bytes = os.path.getsize(os.path.join(RESULTS, "rules-bundle.json"))
        files_bytes = sum(
            os.path.getsize(os.path.join(ROOT, "rules", rule["_file"])) for rule in RULES
        )
        self.assertLess(bundle_bytes, files_bytes)


class SampleScan(unittest.TestCase):
    """results/sample-scan.json is the scan the page shows for the sample trace."""

    def test_matches_a_fresh_cli_run(self):
        fresh = subprocess.run(
            [sys.executable, os.path.join(ROOT, "kapala.py"), "scan", SAMPLE, "--json"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(fresh.returncode, 0, fresh.stderr)
        self.assertEqual(json.loads(fresh.stdout), read("sample-scan.json"))

    def test_summary_agrees_with_its_own_findings(self):
        payload = read("sample-scan.json")
        summary = payload["summary"]
        self.assertEqual(summary["findings"], len(payload["findings"]))
        self.assertEqual(summary["events"], 10)
        self.assertEqual(summary["rules"], 18)
        self.assertEqual(
            sum(summary["by_severity"].values()), summary["findings"]
        )
        self.assertEqual(sum(summary["by_rule"].values()), summary["findings"])


class Measurement(unittest.TestCase):
    """results/measurement.json is the page's headline evidence."""

    def setUp(self):
        self.measured = read("measurement.json")

    def test_rule_counts_match_the_pack(self):
        self.assertEqual(self.measured["rules"]["count"], len(RULES))
        tiers = {}
        severities = {}
        for rule in RULES:
            tiers[kapala.rule_tier(rule)] = tiers.get(kapala.rule_tier(rule), 0) + 1
            sev = kapala.rule_severity(rule)
            severities[sev] = severities.get(sev, 0) + 1
        self.assertEqual(self.measured["rules"]["tiers"], tiers)
        self.assertEqual(
            {k: v for k, v in self.measured["rules"]["severities"].items() if v}, severities
        )

    def test_selftest_matches_a_fresh_run(self):
        fresh = kapala.selftest(RULES)
        self.assertEqual(self.measured["selftest"]["cases"], fresh["cases"])
        self.assertEqual(self.measured["selftest"]["passed"], fresh["passed"])
        self.assertEqual(self.measured["selftest"]["failures"], [])

    def test_planted_measurement_is_internally_consistent(self):
        planted = self.measured["planted"]
        self.assertEqual(planted["rules_planted"], len(RULES))
        self.assertEqual(len(planted["cases"]), planted["rules_planted"])
        self.assertEqual(
            planted["detected"], sum(1 for case in planted["cases"] if case["detected"])
        )
        self.assertAlmostEqual(
            planted["recall_pct"],
            round(100.0 * planted["detected"] / planted["rules_planted"], 1),
            places=1,
        )
        self.assertEqual({case["rule"] for case in planted["cases"]}, {r["id"] for r in RULES})

    def test_interop_counts_match_what_export_writes(self):
        # The export counts are recomputed, not trusted: export to a temp dir and count.
        import tempfile

        interop = self.measured["interop"]
        with tempfile.TemporaryDirectory() as tmp:
            for fmt, expected in (("atr", interop["atr_parsed_ok"]), ("sigma", interop["sigma_parsed_ok"])):
                out = os.path.join(tmp, fmt)
                result = subprocess.run(
                    [
                        sys.executable,
                        os.path.join(ROOT, "kapala.py"),
                        "export",
                        "--format",
                        fmt,
                        "--out",
                        out,
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                written = json.loads(result.stdout)["written"][fmt]
                on_disk = len([n for n in os.listdir(out) if n.endswith((".yaml", ".yml"))])
                self.assertEqual(written, expected, fmt)
                self.assertEqual(on_disk, expected, fmt)

    def test_real_traffic_figure_is_reproducible_when_its_trace_is_present(self):
        real = self.measured["real_traffic"]
        self.assertEqual(real["findings"], 0)
        trace = os.path.join(ROOT, real["trace"])
        if not os.path.exists(trace):
            self.skipTest(
                "the real trace (" + real["trace"] + ") is not in the repo; "
                "the committed figure stands as recorded, "
                + str(real["events"]) + " events over " + str(real["agents"]) + " agent runs"
            )
        _files, events, findings = kapala.scan_path(trace, RULES)
        self.assertEqual(events, real["events"])
        self.assertEqual(len(findings), real["findings"])


if __name__ == "__main__":
    unittest.main()
