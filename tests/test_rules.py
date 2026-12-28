#!/usr/bin/env python3
"""The rule pack is pinned: 18 rules, three tiers, 37 built-in cases, all passing.

The rule count, the tier split and the case count are public claims: the page, the
README and FACTS.md all quote them. A change to the pack has to change this file
on purpose, so the numbers cannot drift away from the rules while the prose stays.
"""

import collections
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import kapala  # noqa: E402

RULE_DIR = os.path.join(ROOT, "rules")
RULES = kapala.load_rules(RULE_DIR)
IDS = ["KPL-2026-%03d" % n for n in range(1, 19)]


class RulePack(unittest.TestCase):
    def test_eighteen_rules_in_order(self):
        self.assertEqual([r["id"] for r in RULES], IDS)

    def test_file_name_is_the_rule_id(self):
        for rule in RULES:
            self.assertEqual(rule["_file"], rule["id"] + ".json")

    def test_tier_split(self):
        tiers = collections.Counter(kapala.rule_tier(r) for r in RULES)
        self.assertEqual(dict(tiers), {"pattern": 12, "protocol": 4, "behavioral": 2})

    def test_severity_split(self):
        sev = collections.Counter(kapala.rule_severity(r) for r in RULES)
        self.assertEqual(dict(sev), {"critical": 6, "high": 7, "medium": 5})

    def test_every_rule_carries_both_kinds_of_case(self):
        total = 0
        for rule in RULES:
            tests = rule.get("tests", {})
            self.assertTrue(tests.get("true_positives"), rule["id"] + " has no true positive")
            self.assertTrue(tests.get("true_negatives"), rule["id"] + " has no true negative")
            total += len(tests["true_positives"]) + len(tests["true_negatives"])
        self.assertEqual(total, 37)

    def test_selftest_passes(self):
        result = kapala.selftest(RULES)
        self.assertEqual(result["failures"], [])
        self.assertEqual(
            (result["rules"], result["cases"], result["passed"]), (18, 37, 37)
        )

    def test_every_rule_has_the_sections_atr_uses(self):
        for rule in RULES:
            for key in (
                "id",
                "title",
                "description",
                "classification",
                "references",
                "tags",
                "detection",
                "response",
                "tests",
            ):
                self.assertIn(key, rule, rule.get("id"))
            self.assertTrue(rule["response"].get("message"), rule["id"] + " has no response")
            self.assertTrue(rule.get("description"), rule["id"] + " has no description")

    def test_detection_is_one_of_the_three_tiers(self):
        for rule in RULES:
            detection = rule["detection"]
            kinds = [k for k in ("sequence", "count", "all") if k in detection]
            self.assertEqual(len(kinds), 1, rule["id"] + " has " + repr(kinds))
            tier = kapala.rule_tier(rule)
            expected = {"sequence": "protocol", "count": "behavioral", "all": "pattern"}[kinds[0]]
            self.assertEqual(tier, expected, rule["id"])

    def test_window_is_a_positive_integer(self):
        for rule in RULES:
            window = rule["detection"].get("window", 1)
            self.assertIsInstance(window, int, rule["id"])
            self.assertGreaterEqual(window, 1, rule["id"])


if __name__ == "__main__":
    unittest.main()
