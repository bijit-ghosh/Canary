# Agent inventory and behavior traces

Register a revision for each governed agent. Record its deployment, accountable owner, an external release reference, and the exact action controls it may use. Use an immutable release reference that resolves to the model, prompts, configuration, and tools approved by your organization. Canary stores the reference and action names.

Publishing the first revision opts the deployment into run-bound admission. Coordinate adapter changes before enrollment. Gate requests then need an open run from the same deployment, a current agent revision, and a listed action. Canary rechecks these conditions at claim time. Closing a run or publishing a new revision blocks pending claims on the old run. Outcomes from already authorized actions can still be delivered later against their original run.

| Method and path | Role | Fields |
| --- | --- | --- |
| `POST /api/agents` | Operator | `deployment`, `agent`, `owner`, `releaseRef`, `allowedActions`, `expectedVersion` (0 for first publication), and optional `maxClaims` (1–10,000 or null) |
| `GET /api/agents` | Operator or verifier | Current revisions and the latest 100 runs |
| `POST /api/agent-runs` | Ingest | Unique run `id`, `deployment`, `agent`, `version`. For a [delegated run](#delegated-runs), also `parentRunId`, `delegatedActions` and optional `maxClaims` |
| `POST /api/agent-runs/close` | Ingest | Run `id` |
| `GET /api/agent-runs/{id}` | Operator or verifier | Run, original revision, and up to 100 action records. Use `after=next_cursor` for another page. |

Use `client.openRun` before calling the [governed runtime](agent-runtime.md). Pass the resulting run ID as `runId` to each `runtime.execute` call, then use `client.closeRun`. HTTP integrations include `runId` in the gate and outcome, and report the registered agent name. Add the two run routes to scoped ingestion credentials as needed.

A trace includes action names, gate decisions and reasons, claim times, and reported assessment results. Action bytes, prompts, and tool outputs stay with your enterprise systems. Registration, run lifecycle, gates, claims, and outcomes are also available through the journal. [Architecture](architecture.md)


## Execution budgets

Publish an agent revision with `maxClaims` to cap the number of authorized tool attempts in each run. Each successful claim consumes one unit. An unused gate consumes none. Failures, missing outcomes, and expired claims still consume their units because authorization had already been issued. Existing revisions without a cap retain their current behavior. Set `maxClaims` to null for an uncapped revision.

Canary checks the budget before gating and again in the serialized claim transaction. Concurrent claims cannot spend the same unit. The trace returns `budget.limit`, `budget.used`, and `budget.remaining`. Monitoring surfaces exhausted current open runs. The cap applies per run, so upstream run creation and identity scope matter when setting enterprise-wide limits.

## Delegated runs

When one agent hands work to another, open the receiving agent's run as a delegated run. Authority can only narrow along the chain:

- **Actions.** `delegatedActions` must be within the delegating run's effective actions and the receiving agent revision's allowlist. A run's effective actions are its revision allowlist, narrowed by its own grant and by every delegating run above it.
- **Budget.** Every claim in a delegated run also counts against each delegating run's budget, so a chain of handoffs cannot exceed the original limit. An optional `maxClaims` sets a smaller limit for the delegate and its own delegates. It cannot exceed the remaining budget of any delegating run.
- **Lifetime.** Closing a delegating run, or publishing a new revision of its agent, blocks new gates and claims in every run below it.
- **Depth.** A chain can be at most four delegations deep.

Delegated runs must be in the same deployment as their parent. The journal records each handoff as `agent.run_delegated`. The trace adds a `delegation` object with `parent_run_id`, `root_run_id`, `depth`, `granted_actions`, `effective_actions`, the direct `children`, and `blocked_by` when a delegating run no longer supports the run. `budget.used` counts claims by the run and all of its delegates.

```js
await client.delegateRun({ id: 'research-17', parentRunId: 'plan-17', deployment: 'support-assistant',
  agent: 'research-agent', version: 3, delegatedActions: ['search-orders'], maxClaims: 5 });
```

Monitoring flags an open run whose budget is used up, including when its delegates used it.

