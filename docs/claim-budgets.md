# Rolling execution claim budgets

A rolling claim budget caps successful claims across workflow runs. Each deployment can have one aggregate budget and a separate budget for each registered agent. Agent budgets follow the registered agent name across its revisions and runs within that deployment. Both configured budgets apply to a claim.

The counter uses actual successful claims in the trailing window. Denied claims and provisional gate decisions consume no capacity. A successful claim consumes capacity until the window rolls forward, even if the action later fails. New gates and final claims check both budgets. Final claim checks and inserts share the same transaction, so simultaneous requests cannot consume the same remaining capacity.

The service resolves agent identity from the registered run attached to the action. Control owners should govern which agent runs trusted adapters can open. The recorded units are execution claims.

## API

| Method and path | Role | Body or response |
| --- | --- | --- |
| `GET /api/claim-budgets` | Operator or verifier | `budgets` with current limits, exact UTC window start, usage, and remaining claims |
| `POST /api/claim-budgets` | Operator | `deployment`, optional registered `agent`, `expectedVersion`, `limit`, and `windowSeconds` |

Use `expectedVersion: 0` to create a budget. Omitting `agent` sets the aggregate deployment budget. Limits range from 1 to 1,000,000 claims, with rolling windows from 1 second to 7 days. To disable an existing budget, submit its current version and `limit: null`. Updating or re-enabling a budget immediately measures existing claims within the selected window.

```json
{
  "deployment": "payments",
  "agent": "refund-agent",
  "expectedVersion": 0,
  "limit": 10,
  "windowSeconds": 3600
}
```

An exhausted budget produces a denial reason on the gate or claim. Read current usage before scheduling a new attempt. Budget changes are recorded in the evidence journal.

[Gate and claim API](integration.md) · [Agent execution controls](agent-inventory.md)
