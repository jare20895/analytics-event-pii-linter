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
