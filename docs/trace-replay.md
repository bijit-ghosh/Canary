# Continuous counterfactual trace replay

Replay review can test proposed policy behavior before the release team publishes it. The command reconstructs bounded, synthetic trace observations in a loopback Canary instance with an in-memory database and ephemeral keys. It sends those fixtures to the existing policy regression engine. Source environment keys, historical event files, and external system URLs stay outside the test instance. The command tests decision behavior and never dispatches an action.

```sh
npm run trace:replay -- examples/trace-replay/regulated.json > trace-review.json
```

The included fixture covers exact-action approval, approval tightening, revoked approvals, pause, missing validation, an active incident, mismatched deployment scope, and a tier promotion that requires new validation. The report compares live and candidate eligibility, versions, and decision reasons against reviewed expectations. It records SHA-256 of the fixture bytes, the Canary package version, and the Git revision supplied by GitHub Actions. Each run checks that the regression route did not change the temporary journal.

The command exits with 0 when all expectations pass, 2 when a trace identifies a regression, and 1 for input, server, or setup errors. The workflow runs on pull requests, updates to `main`, version tags, and a daily schedule. It retains the result as a GitHub Actions artifact, including reports containing a regression.

## Convert a reviewed failure into a fixture

Translate an approved observation into the states below. Assign an unrelated synthetic ID and keep source system identifiers, customer data, action arguments, tool payloads, and credentials in the governed source system. The parser rejects unknown fields and accepts up to 25 traces and 16 KiB. The fixture is an abstract projection of the case.

| Field | Required values |
| --- | --- |
| `version` | `1` |
| `traces[].id` | Unique `trace-NNN` placeholder |
| `observed.requiresApproval` | Boolean |
| `observed.approval` | `absent`, `recorded`, or `revoked` |
| `observed.state` | `ready`, `paused`, or `incident` |
| `observed.scope` | `match` or `mismatch` |
| `observed.capability` | `current` or `missing` |
| `observed.requestedTier` | Optional `sandbox` or `limited`, with sandbox as the default |
| `candidate` | One or more of boolean `paused`, boolean `requireApproval`, or `tier` set to `sandbox` or `limited` |
| `expected` | `eligible` or `blocked` |
| `expectedReason` | Optional reason code such as `approval-required`, `approval-revoked`, `capability-required`, `deployment-paused`, `incident-hold`, `scope-mismatch`, or `policy-passed` |

File-reviewed expectations belong with deployment approval criteria. Compare reports in release review and attach the approved fixture and matching report to the release record. Use [coverage reconciliation](coverage-review.md) and independent evaluations for live control coverage and agent behavior.
