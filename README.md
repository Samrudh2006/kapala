# kapala

Kapala provides lightweight execution-layer detections for structured AI-agent
traces. `detect(trace)` returns findings with a rule ID, severity, tool name,
and evidence.

The trace format uses `messages` containing `content` and, for externally
sourced content, `trusted: false` (tool messages are treated as untrusted).
`tool_calls` contains `tool` and `arguments`, with an optional tool
`description` and `result`. The credential-exfiltration rule detects explicit
credential references in outbound arguments or a result from a credential-file
read carried into a later network call. The detector includes rules for prompt
injection carried into tool arguments, instruction-like tool metadata,
credential data sent through tools, and risky dynamic shell expansion.

Run the focused tests with:

```sh
python -m unittest
```

`evaluate(samples)` reports per-rule precision and recall for samples labeled
with expected rule IDs. No real-agent traffic or labeled corpus is included in
this repository, so benchmark results must be produced against an authorized,
labeled traffic dataset before treating these heuristics as measured or
production-calibrated.
