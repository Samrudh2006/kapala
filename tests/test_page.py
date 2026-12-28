#!/usr/bin/env python3
"""The page's numbers come from results/, and the console is what it claims.

Two guards, both about the same failure: a page that says something the tool does
not do. The first checks every figure quoted on the page, in the README and in
FACTS.md against results/measurement.json. The second checks that the console has
the input it says it has and wires it to the real engine.
"""

import html
import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(path):
    with open(os.path.join(ROOT, path), "r", encoding="utf-8") as handle:
        return handle.read()


MEASURED = json.loads(read("results/measurement.json"))
SCAN = json.loads(read("results/sample-scan.json"))
INDEX = read("index.html")
README = read("README.md")
FACTS = read("FACTS.md")
CONSOLE = read("console.html")

RULES = MEASURED["rules"]["count"]
CASES = MEASURED["selftest"]["cases"]
PASSED = MEASURED["selftest"]["passed"]
PLANTED = MEASURED["planted"]["rules_planted"]
DETECTED = MEASURED["planted"]["detected"]
EVENTS = MEASURED["real_traffic"]["events"]
AGENTS = MEASURED["real_traffic"]["agents"]
CLEAN = MEASURED["real_traffic"]["findings"]
ATR = MEASURED["interop"]["atr_parsed_ok"]
SIGMA = MEASURED["interop"]["sigma_parsed_ok"]
TIERS = MEASURED["rules"]["tiers"]


class PageQuotesTheMeasurement(unittest.TestCase):
    def test_rule_count(self):
        self.assertIn("%d rules" % RULES, INDEX)
        self.assertIn("%d rules" % RULES, README)
        self.assertIn("| Rules | %d |" % RULES, FACTS)

    def test_tier_split(self):
        self.assertIn("%d pattern" % TIERS["pattern"], INDEX)
        self.assertIn("%d protocol" % TIERS["protocol"], INDEX)
        self.assertIn("%d behavioral" % TIERS["behavioral"], INDEX)
        self.assertIn("%d `protocol`" % TIERS["protocol"], README)
        self.assertIn("%d `pattern`" % TIERS["pattern"], README)
        self.assertIn("%d `behavioral`" % TIERS["behavioral"], README)

    def test_case_counts(self):
        self.assertIn("%d/%d" % (PASSED, CASES), INDEX)
        self.assertIn("%d of %d" % (PASSED, CASES), README)
        self.assertIn("| Built-in test cases | %d |" % CASES, FACTS)
        self.assertIn("| Test cases passing | %d |" % PASSED, FACTS)

    def test_planted_recall(self):
        self.assertIn("%d/%d" % (DETECTED, PLANTED), INDEX)
        self.assertIn("%d of %d" % (DETECTED, PLANTED), README)
        self.assertIn("%d of %d" % (DETECTED, PLANTED), FACTS)

    def test_real_traffic_figures(self):
        self.assertIn("{:,}".format(EVENTS), INDEX)
        self.assertIn("{:,}".format(EVENTS), README)
        self.assertIn("{:,}".format(EVENTS), FACTS)
        self.assertIn(str(AGENTS), INDEX)

    def test_export_counts(self):
        self.assertIn("%d/%d" % (ATR, ATR), INDEX)
        self.assertIn("%d/%d" % (SIGMA, SIGMA), INDEX)
        self.assertIn("%d of %d" % (SIGMA, ATR), README)

    def test_the_page_counts_the_examples_the_console_offers(self):
        """The page names how many bundled traces there are; the console decides.

        It said two while the console offered three, which is the same class of
        drift as a stale figure: a sentence about the tool that the tool has
        outgrown.
        """
        import re as _re

        words = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}
        offered = _re.findall(r'<option value="(examples/[^"]+)"', CONSOLE)
        self.assertIn(len(offered), words, "add the word for %d examples" % len(offered))
        self.assertIn("the %s sample" % words[len(offered)], INDEX)
        for path in offered:
            self.assertTrue(os.path.exists(os.path.join(ROOT, path)), path)

    def test_the_page_quotes_the_real_thresholds(self):
        """The two count rules carry chosen numbers, and the page must quote them.

        A threshold that appears in prose and not in the rule file, or the other
        way round, is a reader being told something the tool does not do.
        """
        import json as _json

        for rule_id, on_page, in_facts in (
            (
                "KPL-2026-013",
                "%d or more delegating tool calls inside %d events",
                "| %d or more delegating tool calls | %d events |",
            ),
            (
                "KPL-2026-017",
                "%d or more outbound requests inside %d",
                "| %d or more outbound requests | %d events |",
            ),
        ):
            with open(os.path.join(ROOT, "rules", rule_id + ".json"), encoding="utf-8") as handle:
                detection = _json.load(handle)["detection"]
            values = (detection["count"]["count_gte"], detection.get("window", 1))
            self.assertIn(on_page % values, INDEX, rule_id)
            self.assertIn(in_facts % values, FACTS, rule_id)

    def test_the_unreproducible_figure_says_so(self):
        """A figure the repo cannot reproduce has to say that on the page.

        The 10,000-event trace is gitignored, so the real-traffic number can only
        be quoted as recorded. Saying so is the honest alternative to a fresh
        number that quietly means something else.
        """
        for name, text in (("index.html", INDEX), ("FACTS.md", FACTS)):
            self.assertIn("cannot be re-derived", text, name)
            self.assertIn("as recorded on 2026-12-25", text, name)

    def test_no_stale_figures(self):
        """A number the pack no longer produces must not survive on the page."""
        stale = []
        for wrong in range(10, RULES):
            if re.search(r"\b%d rules\b" % wrong, INDEX + README + FACTS):
                stale.append("%d rules" % wrong)
        for wrong in (CASES - 1, CASES + 1):
            if "%d/%d" % (wrong, CASES) in INDEX + FACTS:
                stale.append("%d/%d" % (wrong, CASES))
        self.assertEqual(stale, [])


class PageShowsTheSampleScan(unittest.TestCase):
    """The 'what the sample scan found' table is results/sample-scan.json."""

    def table_rows(self):
        section = INDEX.split('id="rules"', 1)[1]
        rows = re.findall(
            r"<tr><td class=\"mono\">(KPL-2026-\d{3})</td><td>(.*?)</td><td class=\"mono\">(.*?)</td><td class=\"mono\">(.*?)</td></tr>",
            section,
        )
        return [row for row in rows if row[0].startswith("KPL-2026-")]

    def test_every_finding_on_the_page_is_in_the_scan(self):
        findings = {f["rule"]: f for f in SCAN["findings"]}
        # The rule table comes first and ends in a severity; the finding table ends
        # in the event indexes, which is what selects it here.
        rows = [row for row in self.table_rows() if re.fullmatch(r"[\d,\s]+", row[3])]
        self.assertEqual(len(rows), SCAN["summary"]["findings"])
        for rule_id, title, _tier, events in rows:
            self.assertIn(rule_id, findings, rule_id)
            on_page = [int(n) for n in events.split(",")]
            self.assertEqual(on_page, findings[rule_id]["events"], rule_id)
            self.assertEqual(html.unescape(title), findings[rule_id]["title"], rule_id)


class ConsoleTakesYourInput(unittest.TestCase):
    """The console must accept a visitor's own trace, not only the two samples."""

    def test_has_a_file_input(self):
        self.assertIn('type="file"', CONSOLE)
        self.assertIn("accept=", CONSOLE)
        self.assertIn(".jsonl", CONSOLE)

    def test_has_a_paste_box(self):
        self.assertIn("<textarea", CONSOLE)
        self.assertIn('id="usepaste"', CONSOLE)

    def test_writes_the_visitors_trace_and_scans_that_path(self):
        self.assertIn("pyodide.FS.writeFile(path, text)", CONSOLE)
        self.assertIn("kapala.main(['scan', trace_path, '--min-severity', min_sev])", CONSOLE)
        self.assertIn('pyodide.globals.set("trace_path", path)', CONSOLE)

    def test_the_result_can_be_copied_out(self):
        self.assertIn('id="copyjson"', CONSOLE)
        self.assertIn("kapala.main(['scan', trace_path, '--json', '--min-severity', min_sev])", CONSOLE)
        self.assertIn("navigator.clipboard.writeText", CONSOLE)

    def test_the_severity_floor_reaches_the_engine(self):
        self.assertIn('id="severity"', CONSOLE)
        self.assertIn('pyodide.globals.set("min_sev", severityFloor())', CONSOLE)
        for level in ("informational", "low", "medium", "high", "critical"):
            self.assertIn('value="%s"' % level, CONSOLE)

    def test_refuses_an_empty_or_non_trace_input(self):
        self.assertIn("nothing to scan", CONSOLE)
        self.assertIn("no JSON events", CONSOLE)

    def test_the_page_no_longer_claims_more_than_the_console_does(self):
        # index.html says the console runs a trace you open or paste; that claim is
        # only true while the file input and the paste box exist.
        self.assertIn("open your own <code>.jsonl</code> file, or paste a trace", INDEX)
        self.assertIn('type="file"', CONSOLE)
        self.assertIn("<textarea", CONSOLE)


class RepoHygiene(unittest.TestCase):
    def test_no_browser_download_duplicates(self):
        for junk in ("index (2).html", "style (2).css"):
            self.assertFalse(
                os.path.exists(os.path.join(ROOT, junk)), junk + " is a duplicate download"
            )

    def test_no_reference_to_the_duplicates(self):
        for name in ("index.html", "console.html", "README.md", "FACTS.md"):
            self.assertNotIn("(2).", read(name), name)

    def test_ci_runs_the_checks(self):
        workflow = read(".github/workflows/ci.yml")
        self.assertIn("scripts/check.py", workflow)


class EntryPointTests(unittest.TestCase):
    """The landing page's use-now control must land on a scan, not on a scroll.

    The console has taken ?run=1 for a while; the landing page did not use it, so
    "Use now" opened a console that said "engine ready" and waited for a press.
    A stranger read the button, got a page that had done nothing, and had to find
    the control that worked. These two tests hold the link and the behaviour.
    """

    def test_every_console_link_on_the_landing_page_carries_the_run_flag(self):
        links = re.findall(r'<a\b[^>]*href="([^"]*console\.html[^"]*)"', INDEX)
        self.assertTrue(links, "the landing page links to the console at least once")
        for href in links:
            self.assertEqual(
                href,
                "./console.html?run=1&trace=examples/sample-trace.jsonl",
                "a console link has to carry both the run flag and the trace it will scan, "
                "or it lands on a button with nothing named",
            )

    def test_the_trace_parameter_can_only_pick_a_bundled_example(self):
        """A link may choose an input; it may not choose a path or a rule set."""
        self.assertIn('offered.indexOf(params.get("trace")) >= 0', CONSOLE,
                      "?trace= has to be matched against the select's own options")
        # the rules the engine runs come from the fetched bundle, never from a URL
        self.assertIn('stamped("results/rules-bundle.json")', CONSOLE)
        self.assertNotIn('params.get("rules")', CONSOLE)
        self.assertNotIn('params.get("bundle")', CONSOLE)

    def test_the_console_runs_on_arrival_and_says_so(self):
        self.assertIn('params.get("run")', CONSOLE)
        # the trace parameter is what makes the link deterministic: the arrival
        # scans the file the link names, not whatever the select happens to hold
        self.assertIn('traceSel.value = params.get("trace")', CONSOLE)
        self.assertIn('params.get("trace")', CONSOLE, "a second input has to be reachable through the same link")
        self.assertIn("if (autoRun)", CONSOLE, "the scan is conditional on the flag, not run for every visitor")
        self.assertIn("runBtn.click()", CONSOLE, "the flag presses the same control a reader would")
        self.assertIn("ran on arrival from the link", CONSOLE,
                      "the console has to say the scan came from the link rather than from a press")


if __name__ == "__main__":
    unittest.main()


