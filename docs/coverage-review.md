# Find assurance gaps

Canary now supports two read-only reviews. Compare an independent system-of-record export with runtime evidence to find missing controls. Run synthetic policy scenarios against the actual decision engine to detect candidate policy regressions before publication.

## Reconcile independently observed actions

Have a verifier export observations from a trusted tool, broker, or system of record. Preserve the Canary attempt ID as the downstream idempotency key. Use the digest of the exact dispatched request and the observed start time in canonical UTC with milliseconds. Submit batches of 1–25 distinct attempt IDs within the normal API body limit. Keep sensitive action payloads in their original systems.

```json
{
  "source": "Synthetic support ledger",
  "observations": [
    {
      "id": "example-attempt",
      "deployment": "support-pilot",
      "action": "create-draft",
      "actionDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "occurredAt": "2026-01-01T00:00:00.000Z"
    }
  ]
}
```

`POST /api/coverage/reconcile` checks for a matching gate, a valid claim at the observed start, and a matching reported assessment. It returns one status per observation. Missing, denied, mismatched, or failed records remain visible. The denominator is the observations delivered in that batch. Coverage outside that input requires a separate inventory, with reliable upstream collection and correlation. The source name records the reviewer's label for the input.

## Run adversarial policy regressions

An operator calls `POST /api/policies/regressions` with 1–25 named `cases`. Each case has `name`, `expected` (`eligible` or `blocked`), an optional exact `expectedReason`, and a `request` shaped like [policy simulation](policy-simulation.md), including a candidate change and an unused attempt ID. Compare both the current and candidate decision for each case. Useful scenarios cover missing approvals, a disabled deployment, a mismatched scope, and tool actions outside a registered agent’s allowlist. No gate, claim, incident, or evidence record is written during the review.

## Automate and follow up

Set `CANARY_URL` to the Canary origin. Use a verifier key for reconciliation and an operator key for regressions.

```sh
npm run assurance:review -- reconcile observations.json
npm run assurance:review -- regressions cases.json
```

The commands print JSON and exit with 0 on a clean review, 2 when a review finds gaps or unmet expectations, and 1 on input or request errors. Archive results in your review system. Convert material gaps into [owned risks](risk.md) or [incident response](operations.md#incident-runbook), and add confirmed failures to your regression suite.
