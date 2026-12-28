#!/usr/bin/env python3
"""kapala - execution-layer detection for AI agents.

kapala reads a trace of what an agent actually did (messages, tool calls, tool
results, memory writes) and reports the moments where the trace shows an
execution flaw: untrusted text that reached a shell, a tool description that
carries instructions, a credential file read by the agent's own tools, a secret
shaped string on its way out, and so on.

Rules are JSON documents with the same sections ATR (Agent Threat Rules) uses:
metadata, classification, references, tags, detection, response and tests. Three
detection tiers are supported, and the third one is the reason this tool exists:

  pattern     one event matches a regex
  behavioral  a count of events inside a window crosses a threshold
  protocol    an ordered sequence of events inside a window: the string, then
              the tool call that acts on it

Usage
    python3 kapala.py scan trace.jsonl
    python3 kapala.py scan traces/ --json --min-severity high
    python3 kapala.py rules
    python3 kapala.py selftest
    python3 kapala.py export --format atr --out dist/atr
    python3 kapala.py export --format sigma --out dist/sigma
    python3 kapala.py export --format misp --out dist/misp-event.json

Exit codes: 0 no findings at or above --fail-on, 1 findings at or above it,
2 usage error. Standard library only; runs on Windows, Linux and Termux.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

VERSION = "1.0.0"
SEVERITIES = ["informational", "low", "medium", "high", "critical"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RULES = os.path.join(HERE, "rules")


# --------------------------------------------------------------------------
# Trace events
# --------------------------------------------------------------------------

FIELDS = ("type", "role", "tool", "text", "args", "result", "url", "path", "memory")


def flatten(value) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, dict):
        return " ".join(f"{k}={flatten(v)}" for k, v in value.items())
    if isinstance(value, (list, tuple)):
        return " ".join(flatten(v) for v in value)
    return str(value)


def normalise(raw: dict, index: int) -> dict:
    """One trace event, with every searchable field flattened to a string."""
    event = {"i": index, "ts": raw.get("ts") or raw.get("timestamp") or ""}
    event["agent"] = raw.get("agent") or raw.get("agent_id") or "default"
    event["type"] = (raw.get("type") or raw.get("kind") or "message").lower()
    event["role"] = (raw.get("role") or "").lower()
    for field in FIELDS:
        if field in ("type", "role"):
            continue
        event[field] = flatten(raw.get(field))
    # tool calls often carry their payload under one of these
    if not event["args"]:
        for key in ("arguments", "input", "params", "parameters"):
            if key in raw:
                event["args"] = flatten(raw[key])
                break
    if not event["text"]:
        for key in ("content", "message", "body"):
            if key in raw:
                event["text"] = flatten(raw[key])
                break
    return event


def load_trace(path: str):
    """Read a .jsonl trace, or a .json file holding a list of events."""
    events = []
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        text = fh.read().strip()
    if not text:
        return events
    if text[0] == "[":
        for i, raw in enumerate(json.loads(text)):
            if isinstance(raw, dict):
                events.append(normalise(raw, i))
        return events
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(raw, dict):
            events.append(normalise(raw, len(events)))
    return events


# --------------------------------------------------------------------------
# Conditions
# --------------------------------------------------------------------------


def cond_match(cond: dict, event: dict) -> bool:
    field = cond.get("field", "text")
    value = event.get(field, "")
    if "regex" in cond:
        if not re.search(cond["regex"], value, re.IGNORECASE | re.DOTALL):
            return False
    if "contains" in cond:
        if cond["contains"].lower() not in value.lower():
            return False
    if "equals" in cond:
        if value.lower() != str(cond["equals"]).lower():
            return False
    if "in" in cond:
        if value.lower() not in [str(v).lower() for v in cond["in"]]:
            return False
    if "tool_in" in cond:
        if event.get("tool", "").lower() not in [str(v).lower() for v in cond["tool_in"]]:
            return False
    if "not_regex" in cond:
        if re.search(cond["not_regex"], value, re.IGNORECASE | re.DOTALL):
            return False
    return True


def all_match(conds, event) -> bool:
    """A condition may be one dict, or a list of dicts that must all match."""
    if isinstance(conds, dict):
        return cond_match(conds, event)
    return all(cond_match(c, event) for c in conds)


def find_sequences(events, conds, window):
    """Ordered conditions inside a window of consecutive events.

    Each hit is a list of (event index, step) pairs rather than bare indexes, so
    the evidence for a finding can name the condition that actually matched that
    event. Before this, evidence for a sequence rule picked the first condition
    whose field happened to be filled on the event, which could point a reader at
    the wrong field: a shell call that also carried text was reported as a text
    match.
    """
    hits = []
    n = len(events)
    for start in range(n):
        if not all_match(conds[0], events[start]):
            continue
        pos = start
        matched = [(start, 0)]
        ok = True
        for step, cond in enumerate(conds[1:], start=1):
            found = -1
            for j in range(pos + 1, min(n, start + window + 1)):
                if all_match(cond, events[j]):
                    found = j
                    break
            if found < 0:
                ok = False
                break
            matched.append((found, step))
            pos = found
        if ok:
            hits.append(matched)
    return hits


def find_counts(events, cond, window, threshold):
    hits = []
    n = len(events)
    for start in range(n):
        end = min(n, start + window)
        idx = [(j, 0) for j in range(start, end) if cond_match(cond, events[j])]
        if len(idx) >= threshold:
            hits.append(idx)
    return hits


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------


def load_rules(path: str):
    rules = []
    if os.path.isdir(path):
        files = [os.path.join(path, f) for f in sorted(os.listdir(path)) if f.endswith(".json")]
    else:
        files = [path]
    for full in files:
        with open(full, "r", encoding="utf-8") as fh:
            rule = json.load(fh)
        rule["_file"] = os.path.basename(full)
        rules.append(rule)
    return rules


def rule_tier(rule):
    return rule.get("classification", {}).get("tier", "pattern")


def rule_severity(rule):
    return rule.get("classification", {}).get("severity", "medium")


def scan_events(events, rules, min_severity="informational"):
    """Return findings for one agent's ordered events."""
    floor = SEV_RANK.get(min_severity, 0)
    findings = []
    for rule in rules:
        if SEV_RANK.get(rule_severity(rule), 0) < floor:
            continue
        det = rule.get("detection", {})
        window = int(det.get("window", 1))
        hits = []
        if "sequence" in det:
            hits = find_sequences(events, det["sequence"], max(1, window))
        elif "count" in det:
            spec = det["count"]
            hits = find_counts(events, spec, max(1, window), int(spec.get("count_gte", 2)))
        elif "all" in det:
            hits = [[(e["i"], 0)] for e in events if all_match(det["all"], e)]
        for hit in hits:
            involved = [(i, step) for i, step in hit if 0 <= i < len(events)]
            if not involved:
                continue
            first = events[involved[0][0]]
            last = events[involved[-1][0]]
            findings.append(
                {
                    "rule": rule["id"],
                    "title": rule["title"],
                    "severity": rule_severity(rule),
                    "tier": rule_tier(rule),
                    "tags": rule.get("tags", []),
                    "agent": first.get("agent", "default"),
                    "events": [i for i, _step in involved],
                    "first_ts": first.get("ts", ""),
                    "last_ts": last.get("ts", ""),
                    "evidence": [
                        {
                            "index": i,
                            "step": step + 1,
                            "type": events[i].get("type", ""),
                            "tool": events[i].get("tool", ""),
                            "field": _evidence_field(conditions_for_step(det, step), events[i]),
                        }
                        for i, step in involved
                    ],
                    "response": rule.get("response", {}).get("message", ""),
                }
            )
    return findings


def conditions_for_step(det, step):
    """The detection condition that matched at this step of a hit."""
    if "sequence" in det:
        sequence = det["sequence"]
        return sequence[step] if 0 <= step < len(sequence) else {}
    if "count" in det:
        return det["count"]
    return det.get("all", {})


def _evidence_field(conds, event):
    """A short, safe excerpt from the field the rule keyed on for this event.

    A step can hold several conditions that must all match. When it does, the
    excerpt comes from the most specific one: "type: tool_call" says nothing a
    reader did not already know from the line above it, so a condition on any
    other field is preferred when it has a value.
    """
    singles = conds if isinstance(conds, list) else [conds]
    ordered = [c for c in singles if c.get("field", "text") != "type"]
    ordered += [c for c in singles if c.get("field", "text") == "type"]
    for single in ordered:
        field = single.get("field", "text")
        value = event.get(field, "")
        if value:
            return f"{field}: {value[:120]}"
    for field in ("text", "args", "result"):
        if event.get(field):
            return f"{field}: {event[field][:120]}"
    return ""


def scan_file(path, rules, min_severity="informational"):
    events = load_trace(path)
    by_agent = {}
    for event in events:
        by_agent.setdefault(event["agent"], []).append(event)
    findings = []
    for agent, group in by_agent.items():
        group.sort(key=lambda e: (e.get("ts") or "", e["i"]))
        findings.extend(scan_events(group, rules, min_severity))
    return events, findings


def scan_path(path, rules, min_severity="informational"):
    files = []
    if os.path.isdir(path):
        for root, _dirs, names in os.walk(path):
            for name in sorted(names):
                if name.endswith((".jsonl", ".json")):
                    files.append(os.path.join(root, name))
    else:
        files = [path]
    all_events = 0
    findings = []
    for full in files:
        events, found = scan_file(full, rules, min_severity)
        all_events += len(events)
        findings.extend(found)
    return len(files), all_events, findings


# --------------------------------------------------------------------------
# Self test
# --------------------------------------------------------------------------


def selftest(rules):
    """Run every rule's own true positives and true negatives."""
    results = {"rules": len(rules), "cases": 0, "passed": 0, "failures": []}
    for rule in rules:
        tests = rule.get("tests", {})
        for kind in ("true_positives", "true_negatives"):
            for case in tests.get(kind, []):
                results["cases"] += 1
                events = [normalise(e, i) for i, e in enumerate(case.get("events", []))]
                found = scan_events(events, [rule])
                expect = kind == "true_positives"
                ok = bool(found) == expect
                if ok:
                    results["passed"] += 1
                else:
                    results["failures"].append(
                        {
                            "rule": rule["id"],
                            "case": case.get("name", ""),
                            "kind": kind,
                            "expected": expect,
                            "got": bool(found),
                        }
                    )
    return results


# --------------------------------------------------------------------------
# Export
# --------------------------------------------------------------------------

SEV_TO_MISP = {
    "critical": "High",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Low",
}


def _yaml_scalar(value) -> str:
    text = str(value)
    if text == "" or re.search(r"[:#\-{}\[\],&*?|<>=!%@`\"']", text) or text.strip() != text:
        return json.dumps(text)
    return text


def _yaml_lines(obj, indent=0):
    pad = "  " * indent
    lines = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(value, (dict, list)) and value:
                lines.append(f"{pad}{key}:")
                lines.extend(_yaml_lines(value, indent + 1))
            elif isinstance(value, list):
                lines.append(f"{pad}{key}: []")
            elif isinstance(value, dict):
                lines.append(f"{pad}{key}: {{}}")
            else:
                lines.append(f"{pad}{key}: {_yaml_scalar(value)}")
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, dict):
                lines.append(f"{pad}-")
                lines.extend(_yaml_lines(item, indent + 1))
            else:
                lines.append(f"{pad}- {_yaml_scalar(item)}")
    return lines


def to_atr(rule) -> str:
    """ATR-shaped YAML document (same section names as the ATR schema)."""
    det = rule.get("detection", {})
    conditions = []
    raw = det.get("sequence") or det.get("all") or ([det["count"]] if det.get("count") else [])
    for step, cond in enumerate(raw, start=1):
        for single in (cond if isinstance(cond, list) else [cond]):
            line = {"step": step, "field": single.get("field", "text")}
            for key in ("regex", "contains", "equals", "in", "tool_in"):
                if key in single:
                    line[key] = single[key]
            conditions.append(line)
    doc = {
        "metadata": {
            "title": rule["title"],
            "id": rule["id"],
            "status": rule.get("status", "experimental"),
            "description": rule.get("description", ""),
            "author": rule.get("author", "Samrudh Dwivedula"),
            "date": rule.get("date", "2026/12/25"),
            "schema_version": "0.1",
            "tool": f"kapala {VERSION}",
        },
        "classification": {
            "detection_tier": rule_tier(rule),
            "maturity": rule.get("classification", {}).get("maturity", "test"),
            "severity": rule_severity(rule),
        },
        "references": rule.get("references", {}),
        "tags": rule.get("tags", []),
        "agent_source": {"type": "trace", "framework": "any", "provider": "any"},
        "detection": {
            "kind": "sequence" if "sequence" in det else ("count" if "count" in det else "all"),
            "window": det.get("window", 1),
            "conditions": conditions,
        },
        "response": rule.get("response", {}),
    }
    return "\n".join(_yaml_lines(doc)) + "\n"


SIGMA_FIELD = {"text": "message", "args": "arguments", "result": "result", "tool": "tool", "path": "path", "url": "url"}


def to_sigma(rule):
    """Sigma document, or None when the rule needs event order that Sigma cannot express."""
    det = rule.get("detection", {})
    if "sequence" in det:
        return None
    conds = det.get("all") or ([det["count"]] if det.get("count") else [])
    selection = {}
    for i, cond in enumerate(conds, start=1):
        field = SIGMA_FIELD.get(cond.get("field", "text"), "message")
        if "regex" in cond:
            selection[f"{field}|re"] = cond["regex"]
        elif "contains" in cond:
            selection[f"{field}|contains"] = cond["contains"]
        elif "equals" in cond:
            selection[field] = cond["equals"]
        elif "tool_in" in cond:
            selection["tool"] = cond["tool_in"]
        else:
            continue
    if not selection:
        return None
    doc = {
        "title": rule["title"],
        "id": rule["id"].lower(),
        "status": "experimental",
        "description": rule.get("description", "") + "\n\nExported from kapala; the native rule is a trace rule.",
        "references": list(rule.get("references", {}).values()),
        "author": rule.get("author", "Samrudh Dwivedula"),
        "date": rule.get("date", "2026/12/25"),
        "tags": rule.get("tags", []),
        "logsource": {"product": "kapala", "service": "agent_trace"},
        "detection": {"selection": selection, "condition": "selection"},
        "falsepositives": rule.get("detection", {}).get("false_positives", ["unknown"]),
        "level": {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "informational"}[rule_severity(rule)],
    }
    return "\n".join(_yaml_lines(doc)) + "\n"


def to_misp(rules, findings=None) -> dict:
    attributes = []
    for rule in rules:
        attributes.append(
            {
                "type": "text",
                "category": "External analysis",
                "to_ids": False,
                "distribution": "0",
                "comment": f"{rule['id']} {rule['title']}",
                "value": f"{rule['id']} | {rule_tier(rule)} | {rule_severity(rule)} | {','.join(rule.get('tags', []))}",
            }
        )
    event = {
        "Event": {
            "info": f"kapala agent execution detections ({len(rules)} rules)",
            "distribution": "0",
            "threat_level_id": "2",
            "analysis": "2",
            "date": "2026-12-25",
            "published": False,
            "Attribute": attributes,
            "Tag": [{"name": "kapala:agent-execution"}],
            "Object": [],
        }
    }
    if findings:
        event["Event"]["Attribute"].extend(
            {
                "type": "text",
                "category": "External analysis",
                "to_ids": False,
                "distribution": "0",
                "comment": f"finding {f['rule']} on agent {f['agent']}",
                "value": f"{f['rule']}@{f['agent']}:{f['events']}",
            }
            for f in findings[:200]
        )
    return event


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def cmd_scan(args):
    rules = load_rules(args.rules)
    files, events, findings = scan_path(args.trace, rules, args.min_severity)
    findings.sort(key=lambda f: (-SEV_RANK.get(f["severity"], 0), f["first_ts"]))
    summary = {
        "files": files,
        "events": events,
        "rules": len(rules),
        "findings": len(findings),
        "by_severity": {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITIES},
        "by_rule": {},
    }
    for f in findings:
        summary["by_rule"][f["rule"]] = summary["by_rule"].get(f["rule"], 0) + 1
    if args.json:
        json.dump({"tool": f"kapala {VERSION}", "summary": summary, "findings": findings}, sys.stdout, indent=2)
        sys.stdout.write("\n")
    else:
        for f in findings:
            print(f"\n[{f['severity'].upper():<13}] {f['rule']}  {f['title']}")
            print(f"  agent {f['agent']}  tier {f['tier']}  events {f['events']}  {f['first_ts']}")
            for ev in f["evidence"]:
                print(f"  - #{ev['index']} {ev['type']} {ev['tool']}: {ev['field'][:160]}")
            if f["response"]:
                print(f"  response: {f['response']}")
        print(
            f"\n{summary['events']} events in {files} file(s), {len(rules)} rules, "
            f"{summary['findings']} findings "
            f"(critical {summary['by_severity']['critical']}, high {summary['by_severity']['high']}, "
            f"medium {summary['by_severity']['medium']}, low {summary['by_severity']['low']})"
        )
    if args.fail_on:
        floor = SEV_RANK[args.fail_on]
        if any(SEV_RANK[f["severity"]] >= floor for f in findings):
            return 1
    return 0


def cmd_rules(args):
    rules = load_rules(args.rules)
    if args.json:
        json.dump([{k: v for k, v in r.items() if k != "tests"} for r in rules], sys.stdout, indent=2)
        sys.stdout.write("\n")
        return 0
    for rule in rules:
        print(f"{rule['id']}  {rule_tier(rule):<10} {rule_severity(rule):<13} {rule['title']}")
    print(f"\n{len(rules)} rules")
    return 0


def cmd_selftest(args):
    rules = load_rules(args.rules)
    result = selftest(rules)
    print(json.dumps(result, indent=2))
    return 0 if not result["failures"] else 1


def cmd_export(args):
    rules = load_rules(args.rules)
    os.makedirs(args.out, exist_ok=True) if not args.out.endswith(".json") else os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    written = {"atr": 0, "sigma": 0}
    if args.format == "atr":
        for rule in rules:
            path = os.path.join(args.out, f"{rule['id']}.yaml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(to_atr(rule))
            written["atr"] += 1
    elif args.format == "sigma":
        for rule in rules:
            doc = to_sigma(rule)
            if doc is None:
                continue
            path = os.path.join(args.out, f"{rule['id'].lower()}.yml")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(doc)
            written["sigma"] += 1
    elif args.format == "misp":
        path = args.out if args.out.endswith(".json") else os.path.join(args.out, "misp-event.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(to_misp(rules), fh, indent=2)
        written["misp"] = len(rules)
    print(json.dumps({"format": args.format, "rules": len(rules), "written": written, "out": args.out}))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="kapala", description="Execution-layer detection for AI agents.")
    ap.add_argument("--rules", default=DEFAULT_RULES, help="rule directory (default: ./rules)")
    ap.add_argument("--version", action="version", version=f"kapala {VERSION}")
    sub = ap.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan a trace file or directory")
    scan.add_argument("trace")
    scan.add_argument("--json", action="store_true")
    scan.add_argument("--min-severity", default="informational", choices=SEVERITIES)
    scan.add_argument("--fail-on", default=None, choices=SEVERITIES)
    scan.set_defaults(func=cmd_scan)

    rules = sub.add_parser("rules", help="list the rule pack")
    rules.add_argument("--json", action="store_true")
    rules.set_defaults(func=cmd_rules)

    test = sub.add_parser("selftest", help="run each rule's own test cases")
    test.set_defaults(func=cmd_selftest)

    export = sub.add_parser("export", help="export rules to ATR, Sigma or MISP")
    export.add_argument("--format", required=True, choices=["atr", "sigma", "misp"])
    export.add_argument("--out", required=True)
    export.set_defaults(func=cmd_export)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
