import json
from pathlib import Path

import pytest

from analytics_event_pii_linter import (
    PlanError,
    lint,
    parse_plan,
    render_json,
    render_markdown,
)
from analytics_event_pii_linter.core import Finding

ROOT = Path(__file__).resolve().parent.parent


def one_event(prop=None, **meta):
    event = {
        "name": "e",
        "description": "d",
        "purpose": "p",
        "retention_days": 30,
        "properties": [prop] if prop else [],
    }
    event.update(meta)
    return {"events": [event]}


def rules_for(prop):
    return [(f.rule, f.severity) for f in lint(one_event(prop))]


@pytest.mark.parametrize(
    "name, rule, severity",
    [
        ("user_email", "pii-name", "high"),
        ("phone_number", "pii-name", "high"),
        ("card_number", "pii-name", "high"),
        ("password", "pii-name", "high"),
        ("first_name", "pii-name", "medium"),
        ("name", "pii-name", "medium"),
        ("home_address", "pii-name", "medium"),
        ("birth_year", "pii-name", "medium"),
        ("ip_address", "pii-name", "medium"),
        ("device_id", "pii-name", "low"),
    ],
)
def test_name_heuristics(name, rule, severity):
    assert (rule, severity) in rules_for({"name": name, "type": "integer"})


@pytest.mark.parametrize("name", ["plan_name", "product_name", "page_title"])
def test_non_personal_names_are_not_flagged(name):
    assert rules_for({"name": name, "type": "integer"}) == []


def test_hashed_or_masked_values_are_downgraded_and_say_why():
    (f,) = [
        f for f in lint(one_event({"name": "email_hash", "type": "string"})) if f.rule == "pii-name"
    ]
    assert f.severity == "low"
    assert "hashed or pseudonymised" in f.message


def test_ip_address_masked_is_labelled_as_ip_not_address():
    (f,) = [
        f
        for f in lint(one_event({"name": "ip_address_masked", "type": "string"}))
        if f.rule == "pii-name"
    ]
    assert "IP address" in f.message


def test_format_hint_flags_email_and_phone():
    assert ("pii-format", "high") in rules_for({"name": "contact", "format": "email"})


def test_free_text_needs_a_string_type_and_a_free_text_name():
    assert ("free-text", "medium") in rules_for({"name": "search_query", "type": "string"})
    assert ("free-text", "medium") not in rules_for({"name": "query_length", "type": "integer"})


def test_url_properties_are_flagged_by_name_or_format():
    assert ("url", "medium") in rules_for({"name": "page_url", "type": "string"})
    assert ("url", "medium") in rules_for({"name": "landing", "format": "url"})


def test_missing_purpose_and_retention_are_high():
    found = {f.rule for f in lint({"events": [{"name": "e", "description": "d"}]})}
    assert {"missing-purpose", "missing-retention"} <= found


@pytest.mark.parametrize(
    "value, rule",
    [
        (0, "bad-retention"),
        (-5, "bad-retention"),
        ("90", "bad-retention"),
        (True, "bad-retention"),
        (731, "long-retention"),
    ],
)
def test_retention_values(value, rule):
    assert rule in {f.rule for f in lint(one_event(retention_days=value))}


def test_missing_description_is_low():
    assert ("missing-description", "low") in [
        (f.rule, f.severity)
        for f in lint({"events": [{"name": "e", "purpose": "p", "retention_days": 1}]})
    ]


def test_a_clean_event_has_no_findings():
    assert lint(one_event({"name": "product_id", "type": "string"})) == []


def test_findings_are_ranked_high_first_then_by_event_and_property():
    plan = parse_plan((ROOT / "examples" / "sample-input.yaml").read_text(encoding="utf-8"))
    findings = lint(plan)
    assert [f.severity for f in findings] == sorted(
        (f.severity for f in findings), key=["high", "medium", "low"].index
    )
    highs = [(f.event, f.property or "") for f in findings if f.severity == "high"]
    assert highs == sorted(highs)


@pytest.mark.parametrize(
    "text, message",
    [
        ("- just a list", 'plan must be a mapping with an "events" list'),
        ("events: nope", 'plan must be a mapping with an "events" list'),
        ("events:\n  - purpose: x", 'event 0: "name": must be a non-empty string'),
        ("events:\n  - name: a\n  - name: a", 'duplicate event name "a"'),
        ("events:\n  - name: a\n    properties: nope", '"properties" must be a list'),
        (
            "events:\n  - name: a\n    properties:\n      - type: string",
            '"name": must be a non-empty string',
        ),
        ("events: [", "not valid YAML or JSON"),
    ],
)
def test_invalid_plans_name_the_problem(text, message):
    with pytest.raises(PlanError, match=message):
        parse_plan(text)


def test_markdown_report_has_the_summary_and_a_row_per_finding():
    findings = [Finding("high", "e", "p", "pii-name", "m")]
    text = render_markdown(findings, events=1)
    assert "Findings: 1 (high 1, medium 0, low 0)." in text
    assert "| high | e | p | pii-name | m |" in text


def test_empty_report_says_so():
    assert "No findings." in render_markdown([], events=0)


def test_json_report_round_trips():
    payload = json.loads(
        render_json([Finding("low", "e", None, "missing-description", "x")], events=1)
    )
    assert payload["summary"] == {"high": 0, "medium": 0, "low": 1, "total": 1}
    assert payload["findings"][0]["property"] is None
