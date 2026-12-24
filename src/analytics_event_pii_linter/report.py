"""Markdown and JSON reports. Both are deterministic: the same plan gives the same bytes."""

from __future__ import annotations

import json

from .core import SEVERITIES, Finding


def _summary(findings: list[Finding]) -> dict[str, int]:
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    counts["total"] = len(findings)
    return counts


def render_markdown(findings: list[Finding], events: int) -> str:
    counts = _summary(findings)
    lines = [
        "# Analytics event PII lint",
        "",
        f"Events: {events}. Findings: {counts['total']} "
        f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']}).",
        "",
        "| Severity | Event | Property | Rule | Message |",
        "| --- | --- | --- | --- | --- |",
    ]
    lines += [
        f"| {f.severity} | {f.event} | {f.property or '-'} | {f.rule} | {f.message} |"
        for f in findings
    ]
    if not findings:
        lines.append("| - | - | - | - | No findings. |")
    lines += ["", "This is a review aid. It is not a legal assessment.", ""]
    return "\n".join(lines)


def render_json(findings: list[Finding], events: int) -> str:
    payload = {
        "events": events,
        "summary": _summary(findings),
        "findings": [
            {
                "severity": f.severity,
                "event": f.event,
                "property": f.property,
                "rule": f.rule,
                "message": f.message,
            }
            for f in findings
        ],
    }
    return json.dumps(payload, indent=2) + "\n"
