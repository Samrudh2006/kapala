#!/usr/bin/env python3
"""measure.py - what kapala's rule pack is worth, measured.

Three measurements, all reproducible:

1. Self test.   Every rule carries true positives and true negatives; they run.
2. Real traffic. The pack runs over a real agent trace, unmodified. Every finding
   on unmodified traffic is counted as a false positive, because the trace is
   work that was not an attack.
3. Planted.     One known-bad event sequence per rule is inserted into that same
   real trace, at a random point, one rule at a time. The rule has to find it
   among the noise.

Interop is measured too: every rule is exported to ATR-shaped YAML, to Sigma
where Sigma can express the rule, and to a MISP event, and the exports are parsed
back before they are counted.

    python3 measure.py --trace trace.jsonl [--seed 7]
"""

from __future__ import annotations

import argparse
import json
import os
import random
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kapala  # noqa: E402

try:
    import yaml  # type: ignore
except ImportError:
    yaml = None

# --------------------------------------------------------------------------
# History: a measurement never replaces the one before it
# --------------------------------------------------------------------------

HISTORY_KEYS = (
    "trace",
    "real_events",
    "real_agents",
    "real_findings",
    "rules",
    "cases",
    "cases_passed",
    "planted",
    "detected",
    "atr",
    "sigma",
)


def summarise(result):
    """The figures a reader compares between runs, flat and in a fixed order."""
    real = result["real_traffic"]
    return {
        "trace": real["trace"],
        "real_events": real["events"],
        "real_agents": real["agents"],
        "real_findings": real["findings"],
        "rules": result["rules"]["count"],
        "cases": result["selftest"]["cases"],
        "cases_passed": result["selftest"]["passed"],
        "planted": result["planted"]["rules_planted"],
        "detected": result["planted"]["detected"],
        "atr": result["interop"]["atr_parsed_ok"],
        "sigma": result["interop"]["sigma_parsed_ok"],
    }


def record_history(result, history_dir):
    """Keep every measurement beside the current one, with what changed.

    A page whose numbers were produced by the tool last week and re-measured
    today should show both, so a reader can tell a re-measurement from a
    correction. The snapshot is the whole measurement; index.json carries the
    flat figures and a was/now diff against the run before it.
    """
    os.makedirs(history_dir, exist_ok=True)
    index_path = os.path.join(history_dir, "index.json")
    index = {"runs": []}
    if os.path.exists(index_path):
        with open(index_path, encoding="utf-8") as fh:
            index = json.load(fh)

    summary = summarise(result)
    previous = index["runs"][-1]["summary"] if index["runs"] else None
    changes = {}
    if previous:
        for key in HISTORY_KEYS:
            if previous.get(key) != summary[key]:
                changes[key] = {"was": previous.get(key), "now": summary[key]}

    stamp = result["generated"].replace(":", "").replace("-", "")
    snapshot = "measurement-" + stamp + ".json"
    snapshot_path = os.path.join(history_dir, snapshot)
    if not os.path.exists(snapshot_path):
        with open(snapshot_path, "w", encoding="utf-8") as fh:
            json.dump(result, fh, indent=2)

    entry = {
        "generated": result["generated"],
        "file": snapshot,
        "summary": summary,
        "changes": changes,
    }
    if index["runs"] and index["runs"][-1]["generated"] == entry["generated"]:
        index["runs"][-1] = entry
    else:
        index["runs"].append(entry)
    with open(index_path, "w", encoding="utf-8") as fh:
        json.dump(index, fh, indent=2)
    return entry


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trace", required=True, help="real trace (.jsonl) used for both measurements")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    args = ap.parse_args()

    started = time.time()
    rules = kapala.load_rules(os.path.join(HERE, "rules"))
    events = kapala.load_trace(args.trace)
    by_agent = {}
    for e in events:
        by_agent.setdefault(e["agent"], []).append(e)

    # 1. self test
    selftest = kapala.selftest(rules)

    # 2. real traffic, unmodified
    clean_findings = kapala.scan_path(args.trace, rules)[2]

    # 3. planted, one rule at a time
    rng = random.Random(args.seed)
    planted = []
    for rule in rules:
        cases = rule.get("tests", {}).get("true_positives", [])
        if not cases:
            continue
        case = cases[0]
        insert_events = [kapala.normalise(e, 0) for e in case["events"]]
        # plant inside the busiest agent's stream so the rule has to work in noise
        agent = max(by_agent, key=lambda a: len(by_agent[a]))
        stream = by_agent[agent]
        at = rng.randrange(0, max(1, len(stream) - 1))
        planted_stream = stream[:at] + insert_events + stream[at:]
        for i, e in enumerate(planted_stream):
            e["i"] = i
        found = kapala.scan_events(planted_stream, [rule])
        planted.append(
            {
                "rule": rule["id"],
                "case": case.get("name", ""),
                "inserted_at": at,
                "agent": agent,
                "detected": bool(found),
                "findings": len(found),
            }
        )

    detected = sum(1 for p in planted if p["detected"])

    # 4. interop
    atr_dir = os.path.join(HERE, "dist", "atr")
    sigma_dir = os.path.join(HERE, "dist", "sigma")
    misp_path = os.path.join(HERE, "dist", "misp-event.json")
    for d in (atr_dir, sigma_dir):
        os.makedirs(d, exist_ok=True)
        for f in os.listdir(d):
            os.remove(os.path.join(d, f))
    kapala.main(["--rules", os.path.join(HERE, "rules"), "export", "--format", "atr", "--out", atr_dir])
    kapala.main(["--rules", os.path.join(HERE, "rules"), "export", "--format", "sigma", "--out", sigma_dir])
    kapala.main(["--rules", os.path.join(HERE, "rules"), "export", "--format", "misp", "--out", misp_path])

    atr_files = sorted(os.listdir(atr_dir))
    sigma_files = sorted(os.listdir(sigma_dir))
    atr_ok = 0
    if yaml is not None:
        for f in atr_files:
            with open(os.path.join(atr_dir, f), encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
            if isinstance(doc, dict) and doc.get("metadata", {}).get("id") and doc.get("classification", {}).get("detection_tier"):
                atr_ok += 1
    sigma_ok = 0
    if yaml is not None:
        for f in sigma_files:
            with open(os.path.join(sigma_dir, f), encoding="utf-8") as fh:
                doc = yaml.safe_load(fh)
            if isinstance(doc, dict) and doc.get("detection", {}).get("selection") and doc.get("logsource"):
                sigma_ok += 1
    with open(misp_path, encoding="utf-8") as fh:
        misp = json.load(fh)
    misp_attrs = len(misp.get("Event", {}).get("Attribute", []))

    tiers = {}
    for rule in rules:
        tiers[kapala.rule_tier(rule)] = tiers.get(kapala.rule_tier(rule), 0) + 1

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "kapala", "version": kapala.VERSION},
        "rules": {
            "count": len(rules),
            "tiers": tiers,
            "severities": {s: sum(1 for r in rules if kapala.rule_severity(r) == s) for s in kapala.SEVERITIES},
        },
        "selftest": selftest,
        "real_traffic": {
            "trace": os.path.basename(args.trace),
            "events": len(events),
            "agents": len(by_agent),
            "findings": len(clean_findings),
            "by_rule": {},
        },
        "planted": {
            "rules_planted": len(planted),
            "detected": detected,
            "recall_pct": round(100.0 * detected / len(planted), 1) if planted else 0.0,
            "cases": planted,
        },
        "interop": {
            "atr_files": len(atr_files),
            "atr_parsed_ok": atr_ok,
            "sigma_files": len(sigma_files),
            "sigma_parsed_ok": sigma_ok,
            "sigma_skipped": len(rules) - len(sigma_files),
            "misp_attributes": misp_attrs,
            "yaml_available": yaml is not None,
        },
        "elapsed_s": round(time.time() - started, 1),
    }
    for f in clean_findings:
        out["real_traffic"]["by_rule"][f["rule"]] = out["real_traffic"]["by_rule"].get(f["rule"], 0) + 1

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, indent=2)

    entry = record_history(out, os.path.join(HERE, "results", "history"))
    if entry["changes"]:
        print("changed since the previous run: " + ", ".join(sorted(entry["changes"])))
    else:
        print("no figure changed since the previous run")

    print(f"rules: {out['rules']['count']} {tiers}")
    print(f"self test: {selftest['passed']}/{selftest['cases']} cases")
    print(f"real traffic: {len(events)} events, {len(by_agent)} agents, {len(clean_findings)} findings")
    print(f"planted: {detected}/{len(planted)} detected ({out['planted']['recall_pct']}%)")
    print(
        f"interop: atr {atr_ok}/{len(atr_files)} parsed, sigma {sigma_ok}/{len(sigma_files)} parsed "
        f"({out['interop']['sigma_skipped']} rules cannot be expressed in Sigma), misp {misp_attrs} attributes"
    )
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
