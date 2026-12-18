# Agent inventory and behavior traces

Register a revision for each governed agent. Record its deployment, accountable owner, an external release reference, and the exact action controls it may use. Use an immutable release reference that resolves to the model, prompts, configuration, and tools approved by your organization. Canary stores the reference and action names.

Publishing the first revision opts the deployment into run-bound admission. Coordinate adapter changes before enrollment. Gate requests then need an open run from the same deployment, a current agent revision, and a listed action. Canary rechecks these conditions at claim time. Closing a run or publishing a new revision blocks pending claims on the old run. Outcomes from already authorized actions can still be delivered later against their original run.

| Method and path | Role | Fields |
| --- | --- | --- |
| `POST /api/agents` | Operator | `deployment`, `agent`, `owner`, `releaseRef`, `allowedActions`, and `expectedVersion` (0 for first publication) |
| `GET /api/agents` | Operator or verifier | Current revisions and the latest 100 runs |
| `POST /api/agent-runs` | Ingest | Unique run `id`, `deployment`, `agent`, `version` |
| `POST /api/agent-runs/close` | Ingest | Run `id` |
| `GET /api/agent-runs/{id}` | Operator or verifier | Run, original revision, and up to 100 action records. Use `after=next_cursor` for another page. |

Use `client.openRun` before calling the [governed runtime](agent-runtime.md). Pass the resulting run ID as `runId` to each `runtime.execute` call, then use `client.closeRun`. HTTP integrations include `runId` in the gate and outcome, and report the registered agent name. Add the two run routes to scoped ingestion credentials as needed.

A trace includes action names, gate decisions and reasons, claim times, and reported assessment results. Action bytes, prompts, and tool outputs stay with your enterprise systems. Registration, run lifecycle, gates, claims, and outcomes are also available through the journal. [Architecture](architecture.md)
