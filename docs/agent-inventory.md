# Agent inventory and behavior traces

Register a revision for each governed agent. Record its deployment, accountable owner, an external release reference, and the exact action controls it may use. Use an immutable release reference that resolves to the model, prompts, configuration, and tools approved by your organization. Canary stores the reference and action names.

Publishing the first revision opts the deployment into run-bound admission. Coordinate adapter changes before enrollment. Gate requests then need an open run from the same deployment, a current agent revision, and a listed action. Canary rechecks these conditions at claim time. Closing a run or publishing a new revision blocks pending claims on the old run. Outcomes from already authorized actions can still be delivered later against their original run.

| Method and path | Role | Fields |
| --- | --- | --- |
| `POST /api/agents` | Operator | `deployment`, `agent`, `owner`, `releaseRef`, `allowedActions`, `expectedVersion` (0 for first publication), and optional `maxClaims` (1–10,000 or null) |
| `GET /api/agents` | Operator or verifier | Current revisions and the latest 100 runs |
| `POST /api/agent-runs` | Ingest | Unique run `id`, `deployment`, `agent`, `version` |
| `POST /api/agent-runs/close` | Ingest | Run `id` |
| `GET /api/agent-runs/{id}` | Operator or verifier | Run, original revision, and up to 100 action records. Use `after=next_cursor` for another page. |

Use `client.openRun` before calling the [governed runtime](agent-runtime.md). Pass the resulting run ID as `runId` to each `runtime.execute` call, then use `client.closeRun`. HTTP integrations include `runId` in the gate and outcome, and report the registered agent name. Add the two run routes to scoped ingestion credentials as needed.

A trace includes action names, gate decisions and reasons, claim times, and reported assessment results. Action bytes, prompts, and tool outputs stay with your enterprise systems. Registration, run lifecycle, gates, claims, and outcomes are also available through the journal. [Architecture](architecture.md)


## Execution budgets

Publish an agent revision with `maxClaims` to cap the number of authorized tool attempts in each run. Each successful claim consumes one unit. An unused gate consumes none. Failures, missing outcomes, and expired claims still consume their units because authorization had already been issued. Existing revisions without a cap retain their current behavior. Set `maxClaims` to null for an uncapped revision.

Canary checks the budget before gating and again in the serialized claim transaction. Concurrent claims cannot spend the same unit. The trace returns `budget.limit`, `budget.used`, and `budget.remaining`. Monitoring surfaces exhausted current open runs. The cap applies per run, so upstream run creation and identity scope matter when setting enterprise-wide limits.
