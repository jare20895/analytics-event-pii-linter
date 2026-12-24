# Validation

Run from the project folder on Linux with Python 3.12.3 in a fresh virtualenv. Dependencies: PyYAML 6.0.3 (runtime, declared in `pyproject.toml`), pytest 9.1.1 and ruff 0.17.2 (checks only). The plan files are synthetic.

## Commands Run

```bash
python3 -m venv <venv> && <venv>/bin/pip install "PyYAML>=6.0" pytest ruff
PYTHONPATH=src <venv>/bin/python -m pytest -q
<venv>/bin/ruff check src tests
PYTHONPATH=src <venv>/bin/python -m analytics_event_pii_linter examples/sample-input.yaml
PYTHONPATH=src <venv>/bin/python -m analytics_event_pii_linter examples/sample-input.yaml --format json
PYTHONPATH=src <venv>/bin/python -m analytics_event_pii_linter examples/edge-case-input.yaml
PYTHONPATH=src <venv>/bin/python -m analytics_event_pii_linter examples/invalid-input.yaml
python3 -m venv <venv2> && <venv2>/bin/pip install .          # fresh virtualenv, non-editable
<venv2>/bin/analytics-event-pii-linter examples/sample-input.yaml --format json   # diffed with the golden
```

## Output Produced

Tests:

```
44 passed in 0.04s
```

Lint (`ruff check src tests`, with the rules in `pyproject.toml`):

```
All checks passed!
```

Sample (`examples/sample-input.yaml`), exit status 1. This is the Markdown report; the JSON report is in `examples/expected-report.json`:

# Analytics event PII lint

Events: 4. Findings: 10 (high 4, medium 4, low 2).

| Severity | Event | Property | Rule | Message |
| --- | --- | --- | --- | --- |
| high | checkout_started | - | missing-purpose | no purpose recorded for this event |
| high | checkout_started | card_last4 | pii-name | name suggests financial identifier |
| high | page_viewed | user_email | pii-name | name suggests email address |
| high | signup_completed | - | missing-retention | no retention period recorded |
| medium | checkout_started | - | long-retention | retention is over 730 days; record the justification |
| medium | checkout_started | referrer | url | URL may include query strings that carry personal data |
| medium | page_viewed | page_url | url | URL may include query strings that carry personal data |
| medium | search_performed | search_query | free-text | free-text value may contain personal data |
| low | signup_completed | - | missing-description | no description recorded |
| low | signup_completed | device_id | pii-name | name suggests persistent identifier |

This is a review aid. It is not a legal assessment.

Edge cases (`examples/edge-case-input.yaml`), exit status 1:

```
| Severity | Event | Property | Rule | Message |
| --- | --- | --- | --- | --- |
| high | retention_zero | - | bad-retention | retention_days must be a positive whole number |
| low | consent_updated | email_hash | pii-name | name suggests email address (name suggests a hashed or pseudonymised value; confirm) |
| low | consent_updated | ip_address_masked | pii-name | name suggests IP address (name suggests a hashed or pseudonymised value; confirm) |
```

Invalid input (`examples/invalid-input.yaml`), exit status 2:

```
error: event 0: "name": must be a non-empty string
```

Installed console script: `pip install .` into a fresh virtualenv succeeded. The installed command matched `examples/expected-report.json` and `examples/expected-report.md` exactly.

## Why the output is correct

- `user_email`, `card_last4`, and `page_url` are flagged by name, and `search_query` by the free-text rule; each is reported at the severity its rule sets.
- `plan_name` and `product_name` are not flagged, because the name rule matches only personal names. A regression test covers this.
- `ip_address_masked` is reported as an IP address at low severity, because of the masked suffix. `email_hash` is reported as an email address at low severity, for the same reason.
- `query_length` is an integer and is not flagged as free text, though its name contains `query`.
- `checkout_started` has a retention of 2555 days, reported as long retention. `signup_completed` has no retention and no description, so it gets a high and a low finding.
- The invalid plan has an event with no name, so the run stops with exit 2 and names the field.

## Environment

- Python 3.12.3. The package declares `requires-python >= 3.11`; only this version was run.

## Not Verified

- Any plan from a real product. The fixtures are invented.
- Python versions other than the one above.
- The demo recording (a GIF). The Markdown report in the sample output is the only demo.
