# Emergency deployment hold

When an operator suspects unsafe autonomous behavior, a failed dependency, or an authorization incident, declare a hold against the affected registered deployment. Canary uses the incident lifecycle so release needs independent verification.

```http
POST /api/incidents/hold
Authorization: Bearer OPERATOR_KEY
Content-Type: application/json

{
  "deployment": "payment-pilot",
  "reason": "Settlement reconciliation failed.",
  "evidence": "Incident bridge reference PAY-42 and runbook section 3.",
  "requestId": "hold-pay-42"
}
```

The reason and evidence are required. Use an optional unique `requestId` for safe retries. An identical retry returns the existing incident with `replay: true`, including its current status. Reusing the request ID for different details returns HTTP 409.

## Enforcement

- New gate and execution claim requests for the deployment are blocked while its incident is open or contained.
- The declaration invalidates its unclaimed, unexpired allow gates in the same transaction. They cannot be claimed after clearance. `GET /api/gates/{id}` returns their `invalidation` record. Submit fresh gate requests with fresh action IDs after clearance.
- Already issued claims last at most five seconds. Use the enterprise system’s containment controls for actions already claiming or running at its downstream boundary.
- The declaration adds an emergency hold evidence signal and records how many allow gates it invalidated in the journal. An operator or verifier can retrieve the signal through `GET /api/incidents/{id}/evidence`.

## Clear the hold

The operator contains the incident and records evidence. A verifier submits fresh passing validation after containment and resolves it through the standard incident flow. A new emergency declaration against a contained incident reopens it, resetting the containment state and requiring a fresh response and verification. Manual deployment pause and other policy prerequisites still govern subsequent admission.

[Incident runbook](operations.md#incident-runbook) · [Safety gate contract](integration.md) · [Independent evidence](evidence-verification.md)
