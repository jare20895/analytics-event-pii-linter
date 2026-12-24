"""Parse a tracking plan and produce severity-ranked findings.

Findings come from three kinds of rule:
  name and format heuristics  property names and format hints that suggest personal data
  free-text and URL rules     properties that may carry personal data in their values
  metadata rules              events without a purpose, retention period, or description

The checks are heuristics on names, types, and descriptions. They do not read data,
and a finding is a prompt for review, not a legal determination.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import yaml

SEVERITIES = ("high", "medium", "low")
RANK = {"high": 0, "medium": 1, "low": 2}
MAX_RETENTION_DAYS = 730

NAME_RULES = [
    (r"e_?mail", "high", "email address"),
    (r"phone|mobile|msisdn", "high", "phone number"),
    (r"ssn|social_security|passport|national_id|tax_id", "high", "government identifier"),
    (r"card|iban|bank_account|account_number", "high", "financial identifier"),
    (r"password|passwd|secret", "high", "credential"),
    (r"^(?:(?:first|last|full|given|sur|display|user|customer|contact)_?)?name$", "medium", "name"),
    (r"(^|_)ip(_address)?(_|$)|ipv[46]", "medium", "IP address"),
    (r"address|postcode|postal|zip|street", "medium", "postal address"),
    (r"birth|dob|birthday|(^|_)age$", "medium", "date of birth or age"),
    (r"user_id|customer_id|device_id|advertising_id|cookie_id", "low", "persistent identifier"),
]
FORMAT_RULES = {"email": "high", "phone": "high", "ip": "medium"}
HASHED = re.compile(r"hash|pseudonym|anonym|masked|redact")
FREE_TEXT_NAME = re.compile(r"query|search|comment|message|note|feedback|text|input|description")
URL_NAME = re.compile(r"url|uri|href|referrer|referer|(^|_)path$")


class PlanError(ValueError):
    """Raised for an invalid tracking plan. The message names the event or field."""


@dataclass(frozen=True)
class Finding:
    severity: str
    event: str
    property: str | None
    rule: str
    message: str


def _require_text(value: Any, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PlanError(f"{where}: must be a non-empty string")
    return value.strip()


def parse_plan(text: str) -> dict[str, Any]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise PlanError(f"not valid YAML or JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        raise PlanError('plan must be a mapping with an "events" list')
    seen: set[str] = set()
    for i, event in enumerate(data["events"]):
        if not isinstance(event, dict):
            raise PlanError(f"event {i}: must be a mapping")
        name = _require_text(event.get("name"), f'event {i}: "name"')
        if name in seen:
            raise PlanError(f'duplicate event name "{name}"')
        seen.add(name)
        props = event.get("properties", [])
        if not isinstance(props, list):
            raise PlanError(f'event "{name}": "properties" must be a list')
        for j, prop in enumerate(props):
            if not isinstance(prop, dict):
                raise PlanError(f'event "{name}" property {j}: must be a mapping')
            _require_text(prop.get("name"), f'event "{name}" property {j}: "name"')
    return data


def _name_rule(name: str) -> tuple[str, str] | None:
    key = name.lower()
    for pattern, severity, label in NAME_RULES:
        if re.search(pattern, key):
            if HASHED.search(key):
                return "low", f"{label} (name suggests a hashed or pseudonymised value; confirm)"
            return severity, label
    return None


def _property_findings(event: str, prop: dict[str, Any]) -> list[Finding]:
    name = prop["name"].strip()
    ptype = str(prop.get("type", "")).lower()
    fmt = str(prop.get("format", "")).lower()
    out: list[Finding] = []
    hit = _name_rule(name)
    if hit:
        severity, label = hit
        out.append(Finding(severity, event, name, "pii-name", f"name suggests {label}"))
    if fmt in FORMAT_RULES:
        out.append(
            Finding(
                FORMAT_RULES[fmt], event, name, "pii-format", f'format "{fmt}" holds personal data'
            )
        )
    is_text = ptype in ("string", "text") or fmt == "free_text"
    if is_text and (fmt == "free_text" or FREE_TEXT_NAME.search(name.lower())):
        out.append(
            Finding("medium", event, name, "free-text", "free-text value may contain personal data")
        )
    if URL_NAME.search(name.lower()) or fmt == "url":
        out.append(
            Finding(
                "medium",
                event,
                name,
                "url",
                "URL may include query strings that carry personal data",
            )
        )
    return out


def _metadata_findings(event: dict[str, Any]) -> list[Finding]:
    name = event["name"].strip()
    out: list[Finding] = []
    purpose = event.get("purpose")
    if not isinstance(purpose, str) or not purpose.strip():
        out.append(
            Finding("high", name, None, "missing-purpose", "no purpose recorded for this event")
        )
    retention = event.get("retention_days")
    if retention is None:
        out.append(Finding("high", name, None, "missing-retention", "no retention period recorded"))
    elif not isinstance(retention, int) or isinstance(retention, bool) or retention <= 0:
        out.append(
            Finding(
                "high",
                name,
                None,
                "bad-retention",
                "retention_days must be a positive whole number",
            )
        )
    elif retention > MAX_RETENTION_DAYS:
        out.append(
            Finding(
                "medium",
                name,
                None,
                "long-retention",
                f"retention is over {MAX_RETENTION_DAYS} days; record the justification",
            )
        )
    description = event.get("description")
    if not isinstance(description, str) or not description.strip():
        out.append(Finding("low", name, None, "missing-description", "no description recorded"))
    return out


def lint(plan: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    for event in plan["events"]:
        name = event["name"].strip()
        findings.extend(_metadata_findings(event))
        for prop in event.get("properties", []):
            findings.extend(_property_findings(name, prop))
    return sorted(
        findings, key=lambda f: (RANK[f.severity], f.event, f.property or "", f.rule, f.message)
    )
