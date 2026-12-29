# Cooling-off windows: time to stop an irreversible action

Approval and the [judges](assurance-modes.md) decide whether an action may run. Some actions cannot be undone once they run: a payment, a deletion, a message to every customer, a production deploy. If a judge was fooled, or the approver missed something, it is too late.

A cooling-off window adds a pause between "allowed" and "runs". Canary admits the action as usual, then refuses to issue the single-use pass until the window has passed. During the window, the action is listed for people to see, monitoring raises a signal, and an operator can veto it. A veto is final for that attempt.

The window does not replace approval. It is a last chance to catch a mistake, for the few actions where a mistake is permanent.

## Set it up

Give the action's control a window, in whole minutes from 1 to 10,080 (one week):

```bash
curl -X POST "$CANARY/api/controls" -H "Authorization: Bearer $OPERATOR_KEY" -H 'Content-Type: application/json' \
  -d '{"action":"wire_transfer","requireApproval":true,"coolingOffMinutes":30}'
```

Leaving `coolingOffMinutes` out keeps the current window. `0` or `null` removes it. Like every control change, it is under [two-person control](change-control.md) when that is on, and it creates a new control version, so actions admitted under the old version must be admitted again.

## What the agent sees

1. The gate allows the action. The claim is refused with `Cooling-off window: the action can be claimed from <time>`.
2. The agent waits and claims again with the same attempt ID and the same bytes: `client.claim(id, actionBytes)` in JavaScript, `client.claim(attempt_id, action_bytes)` in Python. The window starts at the gate, so claiming early only gets the same refusal; it never restarts or shortens the wait.
3. From the release time, the claim is checked in full again: policy and control versions, holds, validation freshness, budgets. If everything still passes and nobody vetoed the action, it gets its single-use pass.

The action can be claimed for five minutes after the window ends. After that the gate expires and the agent must start a new attempt, which starts a new window. A window longer than the deployment's validation freshness is refused at the gate (check `cooling_off`), because the action could never be claimed.

## What people see and do

| | |
| --- | --- |
| `GET /api/cooling-off?deployment=…` | Operator, verifier or auditor. Admitted actions still waiting, with when each can run. |
| `POST /api/vetoes` | Operator. `{"id": "<attempt ID>", "note": "<why>"}`. Stops the action for good. Repeating the same veto returns the same record; a different note for the same attempt is refused. |
| Monitoring | `action_cooling_off` (medium) for each deployment with actions waiting, with the earliest release time. |
| Journal | `action.vetoed` with who vetoed and why, and `execution.claim_denied` for each refused claim. |

A veto is refused for an action that was already claimed (it may have run: use [incident response](recovery.md)), and for actions with no window (use [approval revocation](approval-revocation.md) or an [emergency hold](emergency-hold.md)). An operator key scoped to deployments can veto only in those deployments.

Vetoes are never held for a second person, like other containment: stopping an action must not wait for a colleague.

## Limits

- The window only helps if someone looks. Route the `action_cooling_off` signal to the on-call channel through the [alert webhook](alert-webhook.md).
- It delays every action of that kind, including correct ones. Use it for actions whose damage cannot be reversed, not as a general brake.
- It protects only actions that go through Canary's claim. Tools reachable without a pass are listed by the [perimeter register](perimeter.md).
