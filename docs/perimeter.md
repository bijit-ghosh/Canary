# Enterprise perimeter

Canary sits around the enterprise, not beside it. Agents and models are outside the ring. Every system they can act on is inside it, and every action that crosses the ring passes Canary. A pass protects a system only if that system refuses calls without one. The perimeter register records that proof for each system and shows the gaps.

## Register the systems inside the ring

An operator registers each system an agent can reach, with the actions it serves and how it enforces the boundary:

| `enforcement` | Meaning |
| --- | --- |
| `receipt` | The system verifies a Canary receipt bound to the exact request bytes. See [tool boundary](tool-boundary.md#claim-receipts). |
| `gateway` | Only the credential-holding [gateway](tool-gateway.md) can reach the system. Agents never hold its credential. |
| `none` | The system is known, but it is not yet behind Canary. Registering it keeps the gap visible. |

```json
POST /api/perimeter/systems
{ "system": "ledger", "kind": "tool", "owner": "payments-team", "enforcement": "receipt",
  "endpoint": "https://ledger.example/act", "actions": ["pay", "refund"], "expectedVersion": 0 }
```

`kind` is one of `tool`, `mcp`, `saas`, `database`, `workflow` or `other`. Changing a system publishes a new version and needs `expectedVersion`. Evidence recorded for an earlier version no longer counts.

## Prove it from where agents run

A verifier runs the [boundary probe](tool-boundary.md) with the network access and credentials an agent has. The probe sends direct calls with no receipt, a malformed receipt, a forged receipt and, when given one, a replayed receipt. Recording the result:

```sh
CANARY_PROBE_TOOL_URL=https://ledger.example/act CANARY_PROBE_TOOL_KEY=... \
CANARY_PROBE_SYSTEM=ledger CANARY_URL=https://canary.example CANARY_VERIFIER_KEY=... \
  node scripts/boundary-probe.js
```

Canary accepts the report only unchanged: its SHA-256 must match, `passed` must agree with its results, and the probed URL must be the registered endpoint.

## Read the perimeter

`GET /api/perimeter` (operator, verifier or auditor) returns each system with a status:

| Status | Meaning |
| --- | --- |
| `enforced` | The latest probe of the current version refused every direct call, within `CANARY_PERIMETER_PROBE_MAX_AGE_HOURS` (default 168). The reason says whether the probe held a tool credential. |
| `unverified` | No probe yet, or the latest one is too old. |
| `open` | The latest probe was accepted without a valid receipt. Agents can bypass Canary here. |
| `outside` | Registered with `enforcement: none`. |

It also lists three gaps:
- `unmapped_observed_actions`: actions Canary admitted in the last 30 days for which no system is registered. They crossed the ring at a point nobody has mapped.
- `unmapped_controlled_actions`: actions with a control but no registered system.
- `exposed_actions`: actions whose weakest system is not `enforced`.

Every registration and probe is written to the hash-chained journal. Open systems, unmapped actions, and unverified or outside systems also appear as [monitoring signals](monitoring.md) under the deployment name `workspace`. The [alert webhook](alert-webhook.md) can forward them. The dashboard shows the perimeter in its own panel.

## What it is not

The perimeter is evidence, not authority. It does not change an admission decision. If Canary refused to issue passes for an open system, agents could still call that system directly. Fix an open system at the tool or move it behind the gateway, then probe it again. Pair the perimeter with [coverage reconciliation](coverage-review.md). The perimeter checks that the door is locked. Reconciliation checks that nothing came through it without a pass.
