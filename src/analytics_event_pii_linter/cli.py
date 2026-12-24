"""Command-line entry point.

  analytics-event-pii-linter PLAN [--format md|json] [--out FILE] [--fail-on high|medium|low]


Exit 0 when no finding is at or above --fail-on, 1 when one is, 2 for an invalid plan.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .core import SEVERITIES, PlanError, lint, parse_plan
from .report import render_json, render_markdown


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="analytics-event-pii-linter",
        description="Lint an analytics tracking plan for personal data and retention gaps.",
    )
    parser.add_argument("plan", type=Path, help="tracking plan as YAML or JSON")
    parser.add_argument("--format", choices=["md", "json"], default="md")
    parser.add_argument("--out", type=Path, help="write the report here instead of stdout")
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default="high",
        help="exit 1 at or above this severity (default high)",
    )
    args = parser.parse_args(argv)
    try:
        text = args.plan.read_text(encoding="utf-8")
    except OSError as exc:
        print(f"error: cannot read {args.plan}: {exc.strerror}", file=sys.stderr)
        return 2
    try:
        plan = parse_plan(text)
    except PlanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = lint(plan)
    events = len(plan["events"])
    output = (
        render_json(findings, events)
        if args.format == "json"
        else render_markdown(findings, events)
    )
    if args.out:
        args.out.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    threshold = SEVERITIES.index(args.fail_on)
    failing = [f for f in findings if SEVERITIES.index(f.severity) <= threshold]
    return 1 if failing else 0


if __name__ == "__main__":
    raise SystemExit(main())
