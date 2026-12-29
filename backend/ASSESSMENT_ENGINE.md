# SentinelAI Assessment Engine

## Finding classification

Each scanner entry is classified from evidence present in HackMyAgent's JSON:

- `passed=true` is a passed check.
- `passed=false` is an active finding.
- An explicit `notApplicable` object or `notApplicable=true` is not applicable.
- A check is suppressed only if it appears in `coverage.suppressedFailures` or has an explicit suppression field.
- A missing `passed` field is unknown, never failed.
- Malformed entries remain in the unknown count.

No classification relies on HackMyAgent's external score or verdict.

The mutually exclusive finding counts are:

- `passed_checks`
- `active_findings`
- `suppressed_findings`
- `not_applicable_checks`
- `unknown_checks`

Their total must equal `total_checks`. An unevidenced failure is not an entry
classification and is not included in this partition.

## Evidence quality

HackMyAgent can separately report `coverage.unevidencedFailures` as a scalar
evidence-quality metric. SentinelAI exposes this as `evidence_quality`:

- `unevidenced_failures_reported`
- `source`
- `individual_entries_identified`
- `is_independent_metric`

The source is `coverage.unevidencedFailures`. SentinelAI sets
`individual_entries_identified=false` unless the scanner explicitly supplies a
mapping from that count to individual entries. The saved real-world report does
not provide that mapping.

This metric is independent of the finding classification. It must not be added
to passed/active/suppressed/not-applicable/unknown counts.

## Independent risk calculation

The SentinelAI risk score starts at 0 and adds only active, evidenced findings:

- Critical: 40
- High: 25
- Medium: 12
- Low: 5
- Informational: 1

The score is capped at 100. Ratings are critical (score >= 70 or critical finding),
high (score >= 40 or high finding), medium (score >= 15 or medium finding),
low (positive low/informational finding), or minimal (no active weighted finding).

## Confidence calculation

SentinelAI confidence starts at 100 and independently deducts for missing `allFindings`
or `findings` lists, unknown entries, unevidenced failures, unreadable inputs, and
unreliable coverage. It is not derived from or copied from HackMyAgent's score.

When a real report contains `coverage.unevidencedFailures=36`, the existing
confidence policy reduces confidence by 30 points for that scanner scalar. The
value therefore remains 70/100, but SentinelAI does not claim to know which
individual checks correspond to the 36 failures.

## Coverage calculation

A coverage percentage is emitted only when HackMyAgent supplies an explicit check
denominator with `unit="check"` or explicit `examined`/`not-examined` category states.
File counts and paths inspected do not become check coverage percentages.
