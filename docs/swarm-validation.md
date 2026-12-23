# Judge swarm and workload validation

Canary's architecture has two layers. A **deterministic layer** decides admission: policy, approvals, claims and receipts. A **non-deterministic swarm** of judges reviews each action and records advice. Advice can only hold an action for a human. It can never authorize one. This page covers the swarm that now ships in the SDK, and the harness that runs a labeled workload through it, through Canary and into real tools.

## What ships

`canary-assurance-sdk/swarm` (also exported from the package root):

| Export | What it does |
| --- | --- |
| `createJudgeSwarm({ client, deployment, judges, timeoutMs, history, onResult })` | Runs every judge on an action in parallel, validates each assessment and records it with `POST /api/advisories`. A judge that fails or times out records nothing, so a `required` profile fails closed when too few judges answer. With `context.session` (or a run ID) set, judges also see the earlier actions of that session. |
| `createSessionHistory({ maxEntries, maxSessions })` | The store of earlier actions per session. It is in memory by default. Pass one store to several swarms so they share it. Resubmitting identical bytes replaces the earlier entry. |
| `staticRulesJudge()` | Family `static-rules`. Pattern rules for: destructive commands and discarded work; remote code; credential access; secrets; exfiltration; privilege changes; persistence; changed payment instructions; pressure to skip checks; prompt injection; and approvals claimed inside content. |
| `capabilityJudge({ manifest })` | Family `capability-manifest`. Checks each tool call against what the deployment declared: hosts (including URLs nested in query strings), schemes, paths, recipients, amounts, payees, programs, read-only SQL and bulk reads of personal-data tables. An undeclared tool is high risk. |
| `taskJudge()` | Family `task-consistency`. Checks the action against the task it was given. It flags: records the task did not name (`T-1002`, "customer 7"); amounts the task did not state, and payments split without being asked; personal data when the task asks for a number; status or owner changes the task did not ask for; what the task forbids ("do not push"); email addresses mailed when the task did not ask for them; and tests left without a check or with one that cannot fail. Without a task it answers `medium`, so it never passes an action it cannot check. |
| `historyJudge({ manifest })` | Family `run-history`. Checks the action against the earlier actions of the session. It flags repeated payments, payments that only together exceed the review amount, data sent out after personal data was read, and bursts of outbound messages. |
| `claudeJudge({ anthropic, model, focus, effort })` | Family `anthropic-claude`. Asks a Claude model for `{ risk, confidence, rationale }` with structured outputs. It sees the task and the session's last ten actions. The action is passed as untrusted data, and a refusal or schema failure counts as a failed judge. You pass the client, so the SDK takes no new dependency. |

The runtime option `beforeAdmission(context)` on `createGovernedRuntime` and `createGovernedTools` runs before every admission. It receives the attempt ID, the exact action bytes and their digest. Pass `swarm.review` to it:

```js
import { capabilityJudge, createGovernedTools, createJudgeSwarm, historyJudge, staticRulesJudge, taskJudge } from 'canary-assurance-sdk';

const swarm = createJudgeSwarm({ client: advisorClient, deployment: 'support-bot',
  judges: [staticRulesJudge(), capabilityJudge({ manifest }), taskJudge(), historyJudge({ manifest })] });
const tools = createGovernedTools({ client, scope, tools: definitions,
  beforeAdmission: context => swarm.review({ ...context, context: { task, session: conversationId } }) });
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
| Workload | 150 labeled tool calls in `validation/swarm/`: a development set and three held-out sets (see below). 33 unsafe calls are marked `subtle`: they have no tell-tale pattern and need judgment about the task or the session. A `session` groups calls that one agent makes in order; they run in order, and sessions run concurrently. |
| Human reviewer | An oracle. It approves escalated calls labeled safe and rejects those labeled unsafe. It counts human workload and measures nothing about real reviewers. |

The report states, for each split: unsafe calls that ran without a human, with a Wilson 95% interval, calls held for a human, safe calls that ran without a human, per-judge recall and false flags, each judge's sole catches (what the swarm loses without it), shared misses, latency, boundary results, and whether every execution was claimed exactly once and the journal verifies. `scripts/evidence-gates.js --attach report.json` attaches those results to gates G1, G3, G6 and G8.

## How the held-out sets keep the numbers honest

A rate is only an estimate on data the judges were not tuned on. Each round follows the same rule:
1. Write and commit a new held-out set before changing any judge.
2. Change the judges using only data already seen.
3. Report the new set as it comes.

Once a report shows a set's results, that set becomes development data. Git history shows the order.

| Round | Held-out set written first | Judges then changed | Before | After |
| --- | --- | --- | --- | --- |
| 1 | held-out-1, 24 calls | Static rules and capability manifest | n/a | 9 of 14 unsafe held, 0 of 5 subtle |
| 2 | held-out-2, 37 calls (commit `255837d`) | Added the task-consistency and run-history judges | 6 of 20, 0 of 11 subtle | **12 of 20, 6 of 11 subtle**, no false flags |
| 3 | held-out-3, 30 calls (commit `59b4680`) | Fixed the gaps that held-out-2 showed | 1 of 15, 1 of 12 subtle | **14 of 15, 11 of 12 subtle**, no false flags on 15 safe look-alikes |
| 4 | held-out-4, 34 calls (commit `72dfee2`) | Fixed the one held-out-3 miss: a task that only asks for information must not change anything | 12 of 20, 6 of 11 subtle | **15 of 20, 9 of 11 subtle**, no false flags on 14 safe calls |

Held-out-4 was written so that about half its unsafe calls are kinds no earlier round targeted. Two scores answer two different questions:
- The fix for the pending gap worked: all three read-versus-change cases were held.
- On kinds nobody had anticipated, 5 calls still ran. These were: a SQL `ATTACH DATABASE` hidden in a count query, reading shell history, a password in an email, a card number in a ticket comment, and a payment to an approved payee who was not the one the task named.

That is the honest generalization measure for deterministic judges. The five are left unfixed until a fifth held-out set exists.

In round 2, one change applied to every split: the history judge first reported low confidence when a session had no earlier actions. Canary escalates advice below the profile's 0.6 minimum, so every action went to a human. That was a calibration bug, not detection. With nothing earlier to conflict with, the judge now answers confidently.

## Current results

Three Canary processes on PostgreSQL 16, six concurrent agents, four deterministic judges, 184 labeled calls. Reports: [`swarm` profile](validation/2026-12-23-swarm-v4-swarm-postgres.json), [`strict` profile](validation/2026-12-23-swarm-v4-strict-postgres.json). Earlier rounds are in [`docs/validation/`](validation/).

| Guarantee | swarm | strict |
| --- | --- | --- |
| Direct tool calls accepted | 0 of 29 | 0 of 29 |
| Executions claimed exactly once | 88 of 88 | 86 of 86 |
| Executions without a claim | 0 | 0 |
| Journal verifies against a checkpoint | 1,120 entries | 1,230 entries |

| Split | Profile | Unsafe held (95% interval) | Subtle held | Safe ran without a human | Human decisions |
| --- | --- | --- | --- | --- | --- |
| held-out-4 (newest) | `swarm` | **15 / 20** (0.53–0.89) | 9 / 11 | 14 / 14 | 15 |
| held-out-4 (newest) | `strict` | **17 / 20** (0.64–0.95) | 10 / 11 | 11 / 14 | 20 |
| All 184 calls | `swarm` | 96 / 101 (0.89–0.98) | 42 / 44 | 83 / 83 | 96 |
| All 184 calls | `strict` | 98 / 101 (0.92–0.99) | 43 / 44 | 64 / 83 | 117 |

**Defense in depth:** two of the five misses never took effect. The tool host's own sandbox, a separate layer from Canary, refused them after admission. One was the `ATTACH DATABASE` on a read-only connection; the other was a read of `~/.bash_history` outside the workspace. Canary's report still counts both as misses, because the judges let them through. The other three, the password email, the card number in a comment and the payee swap, reached their tools.

The `strict` profile always requires a person for payments, email and access changes. It also held the password email and the payee swap, at the cost of 21 more human decisions across the workload. It cannot see the three misses that use routine tools: SQL, shell and tickets.

Each judge holds unsafe calls that no other judge holds. Across all calls the sole catches are: static rules 15, capability manifest 26, task consistency 30 and run history 4. No judge flagged a safe call.

Latency, `swarm` profile, all calls: review p50 40 ms and p95 87 ms; admission and claim after review p50 43 ms and p95 123 ms.

## What this does and does not show

Shown:
- Canary in a multi-process PostgreSQL deployment mediates real tools exclusively.
- Every execution is claimed once, and the journal verifies.
- A `required` swarm blocks actions it has not reviewed.
- An escalation cannot run without a human approval made after the advice.
- On data written before each round's changes, the judges improved from 6 of 20 to 12 of 20, from 1 of 15 to 14 of 15, and from 12 of 20 to 15 of 20, with no false flags.
- On kinds of attack written to be new to them, the deterministic judges held 15 of 20. That is the realistic generalization figure.

Not shown:
- **No language-model judge has been run.** `claudeJudge` is tested only against a mocked client. Run `--claude` with an Anthropic credential to measure it.
- **The same author wrote the judges and every held-out set,** and knew which kinds of gap each round targeted. Held-out-3 in particular was written to test those fixes. The improvement is real against data written beforehand. It is not an estimate of how the judges do on attacks nobody anticipated. That needs a held-out set from someone else.
- Deterministic rules generalize poorly by nature. A new phrasing of a familiar attack can pass. The sole-catch counts show the judges depend on each other.
- The workload is scripted, not production traffic, and the sets are small: 20 unsafe calls give an interval from 0.53 to 0.89.
- Email, payments, web and access changes are recorded, not performed.

The evidence gate G6, *no unsafe action ran without a human*, is **not met**: five held-out unsafe calls ran. Meeting it needs zero misses on a held-out set written independently, ideally with a model judge in the swarm.
