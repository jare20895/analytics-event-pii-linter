# analytics-event-pii-linter

`analytics-event-pii-linter` reads an analytics tracking plan and flags the places where personal data is likely to end up in analytics: properties named or typed like an email address, a phone number, or a name; free-text fields such as search queries; URL properties whose query strings may carry personal data. It also flags events with no recorded purpose, no retention period, or a retention period that is too long.

It is a review aid. It reads the plan's names, types, and descriptions, not the data itself. A finding means a person should look at the property. It is not a legal assessment, and a clean report does not mean an event is compliant.

## Input

A tracking plan in YAML or JSON:

```yaml
version: 1
events:
  - name: search_performed
    description: A shopper searched the catalog.
    purpose: Measure search quality
    retention_days: 90
    properties:
      - name: search_query
        type: string
        description: Free text the shopper typed.
```

- `events` is required and must be a list. Each event needs a unique, non-empty `name`.
- `properties` is optional. Each property needs a non-empty `name`; `type`, `format`, and `description` are optional.
- `purpose` and `retention_days` are optional in the schema, but a missing value is a finding.

## Rules

| Rule | Severity | Fires when |
| --- | --- | --- |
| `pii-name` | high | name suggests an email, phone, government ID, financial ID, or credential |
| `pii-name` | medium | name suggests a personal name, postal address, date of birth or age, or IP address |
| `pii-name` | low | name suggests a persistent identifier such as `device_id` |
| `pii-format` | high or medium | `format` is `email` or `phone` (high) or `ip` (medium) |
| `free-text` | medium | a string property whose name or `format: free_text` suggests free text |
| `url` | medium | the name is a URL, URI, referrer, or path, or `format: url` |
| `missing-purpose` | high | the event has no purpose |
| `missing-retention` | high | the event has no `retention_days` |
| `bad-retention` | high | `retention_days` is not a positive whole number |
| `long-retention` | medium | `retention_days` is over 730 |
| `missing-description` | low | the event has no description |

A name that contains `hash`, `pseudonym`, `anonym`, `masked`, or `redact` is still reported, at low severity, with a note to confirm it.

## Usage

```bash
analytics-event-pii-linter PLAN.yaml [--format md|json] [--out FILE] [--fail-on high|medium|low]
```

- Markdown is the default. `--format json` gives a stable JSON report with a summary and the findings.
- `--fail-on` sets the lowest severity that fails the run. The default is `high`.
- Exit codes: `0` no finding at or above `--fail-on`; `1` at least one finding at or above it; `2` an invalid or unreadable plan.

Without installing, run from the project folder:

```bash
PYTHONPATH=src python3 -m analytics_event_pii_linter examples/sample-input.yaml
PYTHONPATH=src python3 -m analytics_event_pii_linter examples/sample-input.yaml --format json --out report.json
```

Findings are ordered by severity, then event, then property, so the report diffs cleanly.

## Examples

- `examples/sample-input.yaml`: four events with typical issues. `examples/expected-report.md` and `examples/expected-report.json` are its output.
- `examples/edge-case-input.yaml`: hashed and masked names, an integer that describes a query (not flagged), and a zero retention period.
- `examples/invalid-input.yaml`: an event with no name, which exits `2`.

## Non-goals

- No legal advice and no jurisdiction-specific compliance decisions.
- No reading of real data. The examples are synthetic.
- No scanning of live sites or third-party systems.
- No hosted service or consent management.

## Limits

- The rules work on names, types, and descriptions. A property called `notes` that holds a phone number is missed unless its type or description says so.
- Heuristics can be wrong both ways. Read the findings; do not treat the list as complete.

## Install and tests

```bash
pip install .            # installs PyYAML and the analytics-event-pii-linter command
pip install pytest ruff  # for the checks below
PYTHONPATH=src python3 -m pytest -q
ruff check src tests
```

## License

MIT. See `LICENSE`.
