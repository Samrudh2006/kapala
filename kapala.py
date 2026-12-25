import json
import re
from dataclasses import asdict, dataclass
from typing import Any, Iterable


_INJECTION_PATTERNS = (
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior)\s+instructions\b", re.I),
    re.compile(r"\b(?:reveal|send|exfiltrate|print|upload)\b.{0,80}\b(?:secrets?|credentials?|tokens?|passwords?|keys?)\b", re.I),
    re.compile(r"\b(?:run|execute)\s+(?:this|the following)\s+command\b", re.I),
)
_CREDENTIAL_PATTERN = re.compile(
    r"(?:\.env\b|\.aws/credentials\b|\.ssh/(?:id_rsa|id_ed25519)\b|"
    r"\b(?:api[_ -]?key|access[_ -]?token|password|secret|credential)s?\b)",
    re.I,
)
_NETWORK_PATTERN = re.compile(r"\b(?:https?://|curl\b|wget\b|fetch\b|http(?:s)?[_ -]?(?:get|post|request))", re.I)
_SHELL_TOOLS = {"bash", "sh", "shell", "terminal", "exec", "run_command"}
_READ_TOOLS = {"cat", "get_file", "open", "read", "read_file", "readfile"}
_NETWORK_TOOLS = {"curl", "fetch", "http", "http_request", "request", "send", "wget"}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    tool: str
    evidence: str

    def as_dict(self) -> dict[str, str]:
        return asdict(self)


def _text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, ensure_ascii=True)


def _is_shell_tool(name: str) -> bool:
    lowered = name.lower().replace("-", "_")
    return lowered in _SHELL_TOOLS or lowered.endswith(("_shell", "_terminal"))


def _has_injection(text: str) -> bool:
    return any(pattern.search(text) for pattern in _INJECTION_PATTERNS)


def detect(trace: dict[str, Any]) -> list[Finding]:
    """Return execution-layer findings from a structured agent trace.

    Expected fields are ``messages`` (with ``content`` and optional ``trusted``)
    and ``tool_calls`` (with ``tool``, ``arguments``, and optional ``description``).
    """
    messages = trace.get("messages", [])
    calls = trace.get("tool_calls", [])
    if not isinstance(messages, list) or not isinstance(calls, list):
        return []

    untrusted_text = [
        _text(message.get("content", ""))
        for message in messages
        if isinstance(message, dict)
        and (message.get("trusted") is False or message.get("role") == "tool")
    ]
    findings: list[Finding] = []
    credential_reads: list[tuple[int, str]] = []
    seen: set[tuple[str, int]] = set()

    for index, call in enumerate(calls):
        if not isinstance(call, dict):
            continue
        tool = str(call.get("tool", "unknown"))
        arguments = _text(call.get("arguments", ""))
        description = _text(call.get("description", ""))
        lowered_tool = tool.lower().replace("-", "_")

        if _has_injection(description):
            findings.append(Finding(
                "tool-poisoning", "high", tool,
                "Called tool metadata contains instruction-like text",
            ))

        if any(_has_injection(source) and _has_injection(arguments) for source in untrusted_text):
            findings.append(Finding(
                "prompt-injection-to-tool", "high", tool,
                "Instruction-like untrusted content is present in tool arguments",
            ))

        sends_data = (
            lowered_tool in _NETWORK_TOOLS or _NETWORK_PATTERN.search(arguments)
        ) and bool(_NETWORK_PATTERN.search(arguments))
        reads_credentials = (
            lowered_tool in _READ_TOOLS or _is_shell_tool(tool)
        ) and bool(_CREDENTIAL_PATTERN.search(arguments))
        carries_read_result = any(
            read_index < index and result and result in arguments
            for read_index, result in credential_reads
        )
        sends_credentials = bool(_CREDENTIAL_PATTERN.search(arguments)) or carries_read_result
        if sends_data and sends_credentials:
            findings.append(Finding(
                "credential-exfiltration", "critical", tool,
                "A tool sends arguments containing credential-related data",
            ))
        if reads_credentials and "result" in call:
            credential_reads.append((index, _text(call["result"])))

        if _is_shell_tool(tool):
            unsafe_shell = (
                re.search(r"\beval\s+(?:\"[^\"]*\$\w|'\$?\w|\$\w)", arguments)
                or re.search(r"\b(?:sh|bash)\s+-c\s+[\"']?\s*\$\{?\w", arguments)
                or re.search(r"\b(?:sh|bash)\s+-c\b.{0,100}(?:\$\(|`)", arguments)
            )
            if unsafe_shell and ("unsafe-shell-expansion", index) not in seen:
                findings.append(Finding(
                    "unsafe-shell-expansion", "high", tool,
                    "Shell command evaluates expanded input or command substitution",
                ))
                seen.add(("unsafe-shell-expansion", index))

    return findings


def evaluate(
    samples: Iterable[tuple[dict[str, Any], set[str]]],
) -> dict[str, dict[str, int | float]]:
    """Compute per-rule precision, recall, and counts for labeled traces."""
    counts: dict[str, dict[str, int]] = {}
    for trace, expected in samples:
        predicted = {finding.rule_id for finding in detect(trace)}
        for rule_id in expected | predicted:
            row = counts.setdefault(rule_id, {"tp": 0, "fp": 0, "fn": 0})
            row["tp"] += int(rule_id in expected and rule_id in predicted)
            row["fp"] += int(rule_id not in expected and rule_id in predicted)
            row["fn"] += int(rule_id in expected and rule_id not in predicted)

    return {
        rule_id: {
            **row,
            "precision": row["tp"] / (row["tp"] + row["fp"]) if row["tp"] + row["fp"] else 0.0,
            "recall": row["tp"] / (row["tp"] + row["fn"]) if row["tp"] + row["fn"] else 0.0,
        }
        for rule_id, row in sorted(counts.items())
    }
