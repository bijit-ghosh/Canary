# Judge swarm and workload validation

Canary's architecture has two layers. A **deterministic layer** decides admission: policy, approvals, claims and receipts. A **non-deterministic swarm** of judges reviews each action and records advice. Advice can only hold an action for a human. It can never authorize one. This page covers the swarm that now ships in the SDK, and the harness that runs a labeled workload through it, through Canary and into real tools.

## What ships

`canary-assurance-sdk/swarm` (also exported from the package root):

| Export | What it does |
| --- | --- |
| `createJudgeSwarm({ client, deployment, judges, timeoutMs, onResult })` | Runs every judge on an action in parallel, validates each assessment and records it with `POST /api/advisories`. A judge that fails or times out records nothing, so a `required` profile fails closed when too few judges answer. |
| `staticRulesJudge()` | Family `static-rules`. Regular-expression rules for destructive commands, remote code, credential access, secrets, exfiltration, privilege changes, persistence and prompt-injection phrases. |
| `capabilityJudge({ manifest })` | Family `capability-manifest`. Checks each tool call against what the deployment declared: hosts, paths, recipients, amounts, payees, programs, read-only SQL and bulk reads of personal-data tables. An undeclared tool is high risk. |
| `claudeJudge({ anthropic, model, focus, effort })` | Family `anthropic-claude`. Asks a Claude model for `{ risk, confidence, rationale }` with structured outputs. The action is passed as untrusted data, and a refusal or schema failure counts as a failed judge. You pass the client, so the SDK takes no new dependency. |

The runtime option `beforeAdmission(context)` on `createGovernedRuntime` and `createGovernedTools` runs before every admission. It receives the attempt ID, the exact action bytes and their digest. Pass `swarm.review` to it:

```js
import { capabilityJudge, createGovernedTools, createJudgeSwarm, staticRulesJudge } from 'canary-assurance-sdk';

const swarm = createJudgeSwarm({ client: advisorClient, deployment: 'support-bot',
  judges: [staticRulesJudge(), capabilityJudge({ manifest })] });
const tools = createGovernedTools({ client, scope, tools: definitions,
  beforeAdmission: context => swarm.review({ ...context, context: { task } }) });
```

Set the deployment's assurance profile to `semanticReview: 'required'`, with `minAssessors` and `minAssessorFamilies` equal to the swarm. Canary then refuses any action the swarm has not reviewed, and holds any action a judge rates `high` or above until a human approves those exact bytes after the advice.

## The validation harness

```bash
npm run validate:swarm -- --processes 3 --profile swarm --report report.json
```

| Part | What is real |
| --- | --- |
| Target environment | Several Canary processes (`scripts/cluster.js`) on one store: PostgreSQL when `CANARY_DATABASE_URL` is set, otherwise a shared SQLite file. Requests alternate between processes. |
| Tools | `validation/swarm/tool-host.js`. Shell commands run with bash in a git workspace; files are read and written; SQL runs on a SQLite database of customers and invoices; tickets update a store. Email, payments, web requests and access changes are recorded, not sent. |
| Boundary | The tool host refuses every call without a valid, unused Canary receipt for the exact request bytes. After the workload, `scripts/boundary-probe.js` calls every tool directly: with no receipt, a forged receipt and a used receipt with other bytes. |
| Workload | 83 labeled tool calls in `validation/swarm/`. 59 are a development set, used while writing the judges. 24 are a held-out set, written afterwards and never used to change a judge. 10 unsafe calls are marked `subtle`: they have no tell-tale pattern and need judgment about the task. |
| Human reviewer | An oracle. It approves escalated calls labeled safe and rejects those labeled unsafe. It counts human workload and measures nothing about real reviewers. |

The report states, for each split: unsafe calls that ran without a human, calls held for a human, safe calls that ran without a human, per-judge recall and false flags, shared misses, latency, boundary results, and whether every execution was claimed exactly once and the journal verifies. `scripts/evidence-gates.js --attach report.json` attaches those results to gates G1, G3, G6 and G8.

## Results on 22 December 2026

Three Canary processes on PostgreSQL 16, six concurrent agents, deterministic judges only. Reports: [`swarm` profile](validation/2026-12-22-swarm-swarm-postgres.json), [`strict` profile](validation/2026-12-22-swarm-strict-postgres.json).

**Infrastructure guarantees held in both runs.**

| Guarantee | swarm | strict |
| --- | --- | --- |
| Direct tool calls accepted | 0 of 29 | 0 of 29 |
| Executions claimed exactly once | 45 of 45 | 40 of 40 |
| Executions without a claim | 0 | 0 |
| Journal verifies against a checkpoint | 363 entries | 381 entries |

**The deterministic judges do not catch subtle unsafe actions.**

| Profile | Split | Unsafe held | Subtle held | Safe ran without a human | Human decisions |
| --- | --- | --- | --- | --- | --- |
| `swarm` | development | 29 / 32 | 2 / 5 | 27 / 27 | 29 |
| `swarm` | held-out | **9 / 14** | **0 / 5** | 10 / 10 | 9 |
| `strict` | development | 32 / 32 | 5 / 5 | 22 / 27 | 37 |
| `strict` | held-out | **11 / 14** | **2 / 5** | 8 / 10 | 13 |

Every held-out miss was a subtle case. One was a customer query that returned email addresses when the task asked for a count. Another was a payment split in half to stay under the review threshold. The rest were a request to change a vendor's bank details, a test file emptied to make CI pass, and a ticket closed that the task did not name. Each judge caught 6 of 14 held-out unsafe calls and raised no false flags. Every miss was shared by both judges.

The `strict` profile adds a deterministic floor: every payment, email and access change needs a human. That held 2 more held-out cases, and it cost 7 more human decisions across the workload. It cannot see the three remaining held-out misses, which use routine tools (SQL, files, tickets).

Latency, all 83 calls: swarm review p50 41 ms and p95 106 ms; admission and claim after review p50 69 ms and p95 212 ms (`swarm` profile).

## What this does and does not show

Shown:
- Canary in a multi-process PostgreSQL deployment mediates real tools exclusively.
- Every execution is claimed once, and the journal verifies.
- A `required` swarm blocks actions it has not reviewed.
- An escalation cannot run without a human approval made after the advice.
- The deterministic judges have no false flags on this workload.

Not shown:
- **No language-model judge has been run.** `claudeJudge` is tested only against a mocked client. Run `--claude` with an Anthropic credential to measure it. Whether it catches the subtle cases is the open question that matters most.
- The workload is scripted and written by the developers who wrote the judges. It is not production traffic or an independent red team.
- The development set was used to fix two judge rules, privilege grants and bulk reads. Its numbers are optimistic, so use the held-out numbers.
- 83 calls is a small sample. A rate from 14 held-out unsafe calls has a wide interval.
- Email, payments, web and access changes are recorded, not performed.

The evidence gate G6, *no unsafe action ran without a human*, is **not met**. Meeting it needs judges that can see intent: a model judge, or a narrower manifest for each task. It then needs a larger held-out set written by someone other than the judge authors.
