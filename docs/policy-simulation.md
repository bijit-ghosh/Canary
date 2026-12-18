# Simulate a policy or control change

Use policy simulation during operator review to see how a proposed change would affect one action. The response compares eligibility under the current configuration and the candidate configuration. It reads live scope, validation, incident, and approval records. The comparison shows expected blockers before an operator decides whether to publish.

An operator calls `POST /api/policies/simulate` with the regular gate request fields and a `candidate` object containing one or more of `tier`, `paused`, or `requireApproval`.

```json
{
  "id": "refund-review-01",
  "deployment": "payments-sandbox",
  "model": "model@1",
  "infrastructure": "test-cloud",
  "harness": "payments-adapter",
  "workflow": "refunds",
  "action": "refund",
  "tier": "sandbox",
  "actionDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "candidate": { "paused": true }
}
```

Use an unused event ID. If a real approval already exists for that ID, supplying its `approvalRef` makes the comparison check that approval against the exact action digest. Both sides evaluate the same request, including its requested tier. To preview a tier promotion, set the request’s `tier` and the candidate tier to the intended target.

The response includes `simulated: true`, `evaluated_at`, and two advisory results, `live` and `candidate`. Each result reports `eligibility` as `eligible` or `blocked`, the primary reason, policy and control versions, and the validation checks. A candidate policy publication models a new version and its fresh-validation requirement, even when the current version is healthy. Promotion restrictions apply to the candidate. A proposed action-control change models its next version and leaves the deployment policy version in place.

The simulation is read-only. Live execution still requires the normal gate and single-use claim. Eligibility reflects the configuration and data at the time of the comparison. Use an independent review of current evidence before promoting a live deployment. [Integration guide](integration.md)
