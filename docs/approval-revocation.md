# Revoke an action approval

If an approval is withdrawn before dispatch, the operator can call `POST /api/approvals/revoke` with the reserved event ID and a reason. Canary records a journal entry and blocks the event ID at admission and claim checks. Use a new reserved event ID and follow the normal approval workflow for a replacement action.

```json
{
  "id": "refund-attempt-42",
  "note": "The settlement destination changed after approval."
}
```

A successful response reports `event_id`, `revoked_at`, and `note`. Repeating the same input returns the original record and timestamp. A different reason for an already revoked approval returns HTTP 409. Missing approvals return HTTP 404. The endpoint is available to the operator role.

A recorded gate decision stays in the journal as evidence of what Canary decided at its original evaluation time. Every claim checks for a revocation, including when the action control later makes approval optional. A claim or reported outcome closes the revocation window. The competing claim and revocation transactions have one winner. Once a claim wins, use your workflow’s incident and remediation procedure for any action you need to stop or unwind. [Execution claims and outcomes](integration.md)

An attempt to act on a revoked approval is denied, and monitoring raises a high-priority `revoked_approval_use` signal for the deployment for 24 hours, so the attempt is investigated as well as blocked.
