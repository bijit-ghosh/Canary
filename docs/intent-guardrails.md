# Intent and consent guardrails

For actions that need a known purpose and independently reviewed consent, publish an intent rule for the existing deployment and action control. Canary compares a structured purpose code with the rule allowlist and requires a verifier’s attestation for the reserved event ID and exact action digest. Rules use deterministic matching. The enterprise reviewer interprets purpose, checks the underlying consent evidence, and controls which verifier credentials can record that conclusion.

## Configure and attest

The operator calls `POST /api/intent/rules` with the exact deployment and action, one to twenty distinct lowercase intent codes, the maximum attestation lifetime in seconds, and the expected rule version. Use `expectedVersion: 0` for the initial publication.

```json
{
  "deployment": "support-export",
  "action": "export-customer-thread",
  "allowedIntents": ["customer-request", "case-review"],
  "maxAgeSeconds": 120,
  "expectedVersion": 0
}
```

Operators and verifiers can read current rules from `GET /api/intent/rules`. The verifier calls `POST /api/intent/attestations` before admission. Use the same event ID, intent, and digest as the eventual action request:

```json
{
  "id": "export-attempt-42",
  "deployment": "support-export",
  "action": "export-customer-thread",
  "intent": "customer-request",
  "actionDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  "consent": "granted",
  "evidence": "consent-record-247",
  "ruleVersion": 1,
  "policyVersion": 1,
  "controlVersion": 1,
  "expiresAt": "2026-06-01T12:00:30.000Z"
}
```

Choose an expiry in the future, within the rule lifetime, in UTC ISO format with milliseconds. Use an external evidence identifier in `evidence` and keep sensitive consent records in the enterprise evidence system. A verifier can supersede a grant with `consent: "denied"` before the execution claim. A recorded denial becomes the current verdict for that event ID. A successful claim closes the attestation window.

## Admit and dispatch

Submit the intent code alongside the normal gate, atomic admission, and execution outcome payloads. For the hosted gateway, send the code in the `Canary-Intent` header on `POST /execute`. For MCP, include `intent` with the arguments to `canary_execute`. The Node governed runtime accepts `intent` in `execute` and carries it through admission and outcome reporting.

Canary checks the current purpose rule, deployment policy, action-control version, consent verdict, digest, and expiry at both gate and claim. It caps authorization expiry at the consent deadline. A deployment policy, action control, or intent-rule change requires a current attestation. If a gate has already been denied, reserve a new event ID to retry after correcting the issue. Consent supplements any human approval required by the action control.

The journal links successful gates and claims to their attestation IDs. Reported outcomes carry the original intent and can arrive after its attestation expires if the action began within the claim window. To investigate a withdrawn or changed purpose after dispatch, follow the existing incident and remediation workflow. [Integration guide](integration.md)
