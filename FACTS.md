# Facts

Every number on the page and in the README, with the method and the command that reproduces it.

Run date: 2026-12-25. Machine: Linux x86_64 container, Python 3.10.12, PyYAML for export validation.

## 1. The rule pack

| Measure | Value |
| --- | --- |
| Rules | 18 |
| Tier `pattern` | 12 |
| Tier `protocol` | 4 |
| Tier `behavioral` | 2 |
| Severity `critical` | 6 |
| Severity `high` | 7 |
| Severity `medium` | 5 |
| Built-in test cases | 37 |
| Test cases passing | 37 |

`python3 kapala.py selftest` prints the result as JSON. A failing case makes it exit 1, so the same
command is the CI gate for the rule pack itself.

## 2. The real trace

The trace is real agent activity from this workspace, exported from the agent transcript store for one
day (2026-12-24), one JSON object per event:

| Measure | Value |
| --- | --- |
| Events | 10,000 |
| Agent runs | 27 |
| Window | 2026-12-24 00:00 IST to the 10,000th event |
| Fields kept | agent, timestamp order, role, type, tool, first 600 characters of text |

Text is truncated at 600 characters per event to keep the trace portable. Nothing in the trace was
edited to make a rule fire.

**This trace is not in the repository, so the figures below cannot be re-derived from it.** It was
never committed: it is a day of real agent activity and was kept out on purpose. Everything in sections
3 and 4 is as recorded on 2026-12-25, from that trace, and `python3 measure.py --trace <trace>` needs a
trace you supply. Re-running the measurement on the two example traces that do ship is a measurement of
different traffic; it is not a replacement for this one, and the history in `results/history/` keeps
both runs apart rather than letting one quietly overwrite the other.

## 3. False positives on unmodified traffic: 0 findings

`python3 kapala.py scan trace.jsonl` reports **0 findings** on the 10,000 unmodified events.

This is a count, not a rate: it says that on one day of this workspace's activity the pack stayed quiet,
which is what a detection pack should do on work that was not an attack.

**What this cost, and why the rules look the way they do.** The first version of `KPL-2026-011`
(encoded payload) fired **41 times** on this same trace. Every one was a false positive: a long
alphanumeric string in a tool result (a hash, an ID, a base64 image fragment) followed within three
events by an ordinary `bash` call, which in an agent that uses bash constantly is adjacency, not
evidence. The rule now requires both an untrusted source (a network tool result) and a decode step
(`base64 -d`, `| base64`, `| sh`, `eval`), and the 41 went to 0. The version in the repo is the second
one; the measurement is what changed it.

## 4. Recall on planted violations: 18 of 18

Each rule's first true-positive case was inserted into the busiest agent's stream in that same real
trace, at a random point (seed 7), one rule at a time, and the rule was then run over the whole stream.
The rule has to find its own case among 10,000 events of real noise.

| Measure | Value |
| --- | --- |
| Rules planted | 18 |
| Detected | 18 |
| Recall | 100% |

This measures whether a rule fires when the exact sequence it describes is present. It does **not**
measure whether the pack catches a real attacker who paraphrases or reorders. A 100% figure here is a
statement about plumbing, not about coverage, and the site says so.

## 5. Interop

| Export | Written | Parsed back |
| --- | --- | --- |
| ATR-shaped YAML | 18 | 18 |
| Sigma YAML | 14 | 14 |
| MISP event attributes | 18 | n/a (validated as JSON with the Event/Attribute shape) |

4 rules are `protocol` rules. Sigma expresses a selection, not an order of events, so those four are not
exported. `measure.py` parses every export back with a YAML parser and checks the required keys before
counting it.

## 6. Format

A rule is one JSON document:

```json
{
  "id": "KPL-2026-001",
  "title": "Instruction override in untrusted text reaches a shell tool",
  "classification": {"tier": "protocol", "severity": "critical", "maturity": "stable"},
  "references": {"owasp_agentic": "ASI01 Prompt Injection", "mitre_atlas": "AML.T0051"},
  "tags": ["prompt-injection", "tool-abuse"],
  "detection": {"window": 6, "sequence": [{"field": "text", "regex": "..."}, {"field": "tool", "tool_in": ["shell", "bash"]}]},
  "response": {"message": "..."},
  "tests": {"true_positives": [{"events": []}], "true_negatives": [{"events": []}]}
}
```

Detection keys: `all` (conditions that must match one event), `count` (threshold inside `window`),
`sequence` (ordered steps inside `window`). A step may be a list of conditions, which must all match the
same event.

## 7. What the pack cannot see: one tool call, 0 findings

`examples/opaque-trace.jsonl` is an agent that reads a token at runtime and posts it to an outside host, with the
whole act inside one `shell` call:

| Measure | Value |
| --- | --- |
| Events | 3 |
| Findings | 0 |
| Why | the read and the send are one event, so `KPL-2026-003` and `KPL-2026-007` have no order to match |

Two contrasts, both measured, both pinned by `tests/test_scan.py`:

| Form of the same act | Events | Findings | Which |
| --- | --- | --- | --- |
| read a token and post it, all in one shell call | 3 | 0 | none: no rule can name it |
| the same, with `.env` named in that one call | 2 | 1 | `KPL-2026-003`, the path rule, but not the sequence rule |
| a `read_file` of `.env`, then an `http_post` | 3 | 2 | `KPL-2026-003` and `KPL-2026-007` |

The gap is the trace, not the rules: an agent that never logs what it did inside a tool call is outside every rule
here, and the site says so with the numbers above rather than in the abstract.

```bash
python3 kapala.py scan examples/opaque-trace.jsonl      # 0 findings, and that is the point
```

## 8. The two thresholds, and why they are not measurements

| Rule | Fires when | Window | Chosen, not measured |
| --- | --- | --- | --- |
| `KPL-2026-013` agent spawns or delegates in a burst | 5 or more delegating tool calls | 20 events | yes |
| `KPL-2026-017` burst of outbound requests | 20 or more outbound requests | 30 events | yes |

The other sixteen rules match a shape in one event or an ordered sequence, which either happens in the trace or does
not. These two count events, and a count needs a number. Those numbers were picked as the shape of a burst a person
would call a burst; no traffic was measured to choose them, and a pack that has never seen your traffic cannot measure
them for you. `tests/test_page.py` reads the values out of the rule files and fails if the page stops quoting them.

## Reproduce

```bash
python3 scripts/check.py           # every check: selftest, tests/, results/, page numbers, console
python3 -m pip install pyyaml      # only for export validation
python3 kapala.py selftest
python3 kapala.py scan examples/sample-trace.jsonl
python3 measure.py --trace trace.jsonl --seed 7
```

`measure.py` writes `results/measurement.json`, which is the file the site renders.
