# Two-person control changes

Canary can require a second person before anyone changes its own controls. Without this, one operator key, whether stolen, misused or simply wrong, could loosen a policy, raise a budget, approve a new agent revision or remove an approval requirement, and the change would take effect at once. The agents' actions already need a second person where policy says so; this applies the same rule to the rules themselves.

## Turn it on

```bash
CANARY_CONTROL_CHANGES=two-person
CANARY_CONTROL_CHANGE_TTL_MINUTES=1440   # optional: 5 to 10080, default one day
```

The default, `direct`, applies changes immediately, as before. Two-person mode needs [named operator keys](identity.md) or [SSO sign-in](sso.md). A shared, unnamed operator key identifies no particular person, so it cannot propose or decide a change.

## What it covers

These operator routes are held for a second person:
- `POST /api/policies` and `POST /api/controls`;
- `POST /api/intent/rules` and `POST /api/claim-budgets`;
- `POST /api/agents`;
- `POST /api/assurance/profiles` and `POST /api/pilots/install`;
- `POST /api/probes` and `POST /api/probes/retire`;
- `POST /api/perimeter/systems`;
- `POST /api/model-assurance`;
- `POST /api/compliance/requirements`.
- `POST /api/context/sources` and `POST /api/context/policies`.
- `POST /api/model-identity`.

The OpenAPI description marks each of them with `x-canary-change-control`.

**Containment is never held.** Emergency holds, incident triage and containment, approval revocation and [cooling-off vetoes](cooling-off.md) stay immediate for one person, because they only tighten and an incident must not wait for a colleague. Lifting containment already needs a verifier, a separate role.

## How a change flows

1. **Propose.** An operator sends the request as usual. Canary answers `202` with a pending change instead of applying it, and journals `change.proposed`. Nothing changes yet.
2. **Decide.** A different named operator calls `POST /api/changes/decide` with the change `id`, a `decision` of `approve` or `reject`, and an optional `note`. The proposer cannot decide their own change.
3. **Apply.** On approval, Canary runs the stored request through the route's own handler and checks, as the approver, in the same transaction. The journal records `change.applied`, naming both the proposer and the approver.
   - If the handler refuses (for example, the policy version moved on), nothing is applied and the change stays pending.
4. **Expire.** A change nobody decides expires after the TTL and is journaled as `change.expired`.

`GET /api/changes` lists the mode, the routes under review and the latest 100 changes, for operators, verifiers and auditors. While a change waits, monitoring raises the low-severity signal `control_change_pending`.

```bash
# Alice proposes; Bob approves.
curl -s -X POST "$CANARY/api/policies" -H "Authorization: Bearer $ALICE_KEY" -H 'Content-Type: application/json' -d @policy.json
curl -s -X POST "$CANARY/api/changes/decide" -H "Authorization: Bearer $BOB_KEY" -H 'Content-Type: application/json' \
  -d '{"id":"<change id>","decision":"approve","note":"Checked the tier"}'
```

## What it does not do

- **It does not stop two people who collude.** It makes one person's mistake or stolen key insufficient, and the journal shows who agreed.
- **It does not review a change's effect.** Use [policy simulation](policy-simulation.md) on the proposal before approving it.
- **It does not cover the server's own configuration.** Environment variables and the credentials file are deployment changes; govern them with your change process and [release verification](release-verification.md).

Evidence: `test/change-control.test.js`.
