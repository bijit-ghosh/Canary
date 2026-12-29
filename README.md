<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/canary-logo-dark.svg">
    <img src="docs/assets/canary-logo-light.svg" alt="Canary" width="380">
  </picture>
</p>

<p align="center"><strong>Independent assurance for autonomous AI actions.</strong><br>
Control what agents may do, hold them when a control fails, and prove every fix with independent evidence.</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> ·
  <a href="docs/architecture.md">Architecture</a> ·
  <a href="docs/integration.md">API reference</a> ·
  <a href="docs/packaging.md">Deploy</a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="https://github.com/bijit-ghosh/Canary/releases/latest">Downloads</a>
</p>

<p align="center">
  <a href="https://github.com/bijit-ghosh/Canary/actions/workflows/ci.yml"><img src="https://github.com/bijit-ghosh/Canary/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/bijit-ghosh/Canary/releases/latest"><img src="https://img.shields.io/github/v/release/bijit-ghosh/Canary" alt="Release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/node-%E2%89%A524-3c873a" alt="Node.js 24 or later">
  <img src="https://img.shields.io/badge/runtime%20deps-0-f2d978" alt="No runtime dependencies">
</p>

---

## Why Canary

Autonomous agents now call tools that move money, change records and message customers. Model-side guardrails cannot prove what actually ran. Logs written by the agent cannot prove it either.

Canary sits at the action boundary. Before a tool runs, the adapter sends a digest of the exact bytes. Canary checks them against versioned policy, validation freshness, approvals and open incidents. It returns a short-lived claim that works once, for those bytes only. Every decision, claim and outcome lands in a hash-chained journal that an auditor can verify offline.

Advice from models, judges and monitors can **add** a denial, an escalation or a hold. It can never turn a denial into an allow.

## What Canary does

| | Capability | What you get |
| --- | --- | --- |
| 🛡️ | **Deterministic action boundary** | Pre-execution gates and single-use claims bound to the SHA-256 of the exact action bytes. The claim is also bound to the identity that asked for it. |
| 📈 | **Responsible scaling** | Versioned policies for sandbox, limited rollout and production tiers. Each promotion needs stronger evaluation evidence. [Guide](docs/responsible-scaling.md) |
| ✋ | **Human approval** | Asynchronous decisions on the exact request, its blast radius and its rollback plan. Optional approval quorum. [Guide](docs/human-approval.md) |
| 🧪 | **Continuous validation** | Freshness checked at admission. Optional signed results from pinned evaluators, including held-out metrics and thresholds. [Guide](docs/validation-attestation.md) |
| 🚨 | **Incidents and recovery** | Emergency holds, approval revocation and runtime-signal holds. An independent verifier must close an incident. [Guide](docs/emergency-hold.md) |
| 🔍 | **Decision explanations** | Every gate stores its ordered check trace and joins the approval, advice, signals and outcome behind it. [Guide](docs/assurance-modes.md) |
| 🧭 | **Judge swarm and advisory review** | Independent judges review each action: static rules, capability manifest, task consistency, session history and optional Claude. Their advice is frozen at admission. A fixed rule can only deny or escalate, with assessor-family diversity. Measured on held-out workloads. [Validation](docs/swarm-validation.md) · [Architecture](docs/architecture.md#the-two-planes) |
| 🔬 | **Interpretability plane** | Preregistered experiments, provenance hashes and independent review. Results link to decisions as context only. [Guide](docs/interpretability.md) |
| 🔌 | **Tool gateway and runtime** | A credential-holding gateway with a durable outbox, payload rules and reconciliation of uncertain sends, plus a governed Node runtime. [Gateway](docs/tool-gateway.md) · [Runtime](docs/agent-runtime.md) |
| 📜 | **Audit evidence** | Hash-chained journal, export-only auditor access, checkpoints, anchors, external checkpoint exchange and an offline verifier. [Guide](docs/evidence-verification.md) · [Exchange](docs/audit-exchange.md) |
| 🗂️ | **Compliance and risk** | Versioned requirements mapped to action controls, with reviews that expire when versions or evidence age. [Register](docs/compliance.md) · [Risk](docs/risk.md) |
| 🎯 | **Intent and cumulative limits** | Allowed-purpose rules backed by independent, digest-bound consent attestations. Rolling claim ceilings per deployment and agent across runs. [Intent](docs/intent-guardrails.md) · [Budgets](docs/claim-budgets.md) |
| 🪪 | **Workload identity** | Route-scoped named keys, plus OIDC workload tokens verified against pinned issuer keys and subject mappings. [Identity](docs/identity.md) · [OIDC](docs/oidc.md) |
| 🛡️ | **API protection** | Throttles sources that keep failing sign-in, can cap each credential's request rate, and alerts on keys probing outside their scope and on aging receipt keys. Request IDs and an optional access log with no payloads or keys. [Protect Canary's API](docs/identity.md#protect-canarys-own-api) · [Access log](docs/observability.md#request-ids-and-the-access-log) |
| 🧹 | **Tool result screening** | Governed tools in both SDKs screen each result before the agent reads it: credentials are redacted, plain injected instructions are withheld or marked, and hidden text is decoded and removed. Canary records the finding kinds, never the result, and raises alerts. [Guide](docs/result-screening.md) |
| 🧭 | **Context governance** | Register each retrieval index, memory store and inbox as trusted or untrusted, and record what each run reads, by digest only. Once a run reads untrusted content, its next risky action needs a person, so a planted request cannot act alone. [Context governance](docs/context-governance.md) |
| ⏳ | **Cooling-off windows** | Irreversible actions wait a set time after they are allowed. They are listed and signalled, and an operator can veto one before it runs. [Cooling-off](docs/cooling-off.md) |
| 🪪 | **Model identity** | Fingerprint open weights, or pin a hosted API's exact model ID. The serving stack attests what is actually running, and actions stop if the weights are swapped or the provider serves a different model. [Model identity](docs/model-identity.md) |
| 👥 | **Two-person control changes** | With `CANARY_CONTROL_CHANGES=two-person`, a change to policies, controls, intent rules, budgets, agent revisions, profiles, probes or the perimeter register waits for a second named operator, and the journal names both. Containment stays immediate. [Guide](docs/change-control.md) |
| 🏰 | **Enterprise perimeter** | A register of every system inside the ring, with probe evidence that each refuses calls without a pass. It reports systems that are open, unverified or outside, and actions admitted for no known system. [Guide](docs/perimeter.md) |
| 🧩 | **MCP and provider connectors** | The gateway speaks MCP. Node adapters cover OpenAI-style and Anthropic tool definitions. [Connectors](docs/mcp-connectors.md) |
| 🔁 | **Counterfactual replay** | Replays bounded trace fixtures through the real policy simulator in CI, with an evidence report. [Replay](docs/trace-replay.md) |
| 📊 | **Coverage and monitoring** | Per-deployment coverage of what is enforced, observing or assumed. Also prioritized signals and policy simulation, with webhook forwarding of alerts. [Coverage](docs/coverage-review.md) · [Monitoring](docs/monitoring.md) · [Webhooks](docs/alert-webhook.md) |

> Released in [1.2.0](releases/v1.2.0/README.md): intent guardrails, claim budgets, OIDC, MCP connectors, replay and checkpoint exchange. Rows covering assurance profiles, advisory review, the interpretability plane, runtime response, outbox reconciliation and evidence gates describe **unreleased** work on the current development branch. The [changelog](CHANGELOG.md) and the [status page](docs/status/index.html) say what is tested and what is not.

## How it works

![Canary reference architecture: agents outside a ring; the edge decides every action; inside, every system checks the pass; the assurance loop feeds back to the edge; an evidence spine and the platform underneath.](docs/assets/canary-reference-architecture.svg)

[Interactive explorer: play an action through the ring, trace a threat, open any part](docs/explorer/index.html) · [Watch one action cross the ring](docs/assets/canary-architecture.gif) · [Capability map: every module in its layer](docs/architecture.md#capability-map)

**Canary sits around the enterprise, not after it.** People govern it through a control plane, where changes to its own rules can require two people. Agents and models are outside the ring. Every system they can act on is inside it, and every action crosses the ring in three layers:
1. **The edge decides.** Identity, policy, judges and approval produce a single-use pass bound to the exact bytes, or a denial.
2. **Every system checks the pass.** Tools verify the receipt themselves, and SaaS and data sit behind the gateway. The [perimeter register](docs/perimeter.md) proves with probes which systems refuse direct calls, and shows any that are open or still outside.
3. **An assurance loop watches inside.** Outcomes, monitoring, incidents and the journal feed back into the edge.

At the edge, Canary has two planes:
- **The deterministic plane holds all authority.** It runs policy, scope, approvals, holds and ordered checks, then issues a single-use claim and a signed receipt bound to the exact bytes. The same state and the same bytes always give the same answer.
- **The non-deterministic plane only advises.** A swarm of independent judges rates each action: pattern rules, a capability manifest, task consistency, session history and optional model judges such as Claude.

One deterministic rule joins them: **advice can deny or escalate to a person, never allow.** Judges raise how much is caught. The guarantees rest on the deterministic plane.

```mermaid
flowchart LR
    M["Agent / model<br/>proposes a tool call"]

    subgraph ND["Non-deterministic plane: advice only"]
        direction TB
        J1["Static rules"]
        J2["Capability manifest"]
        J3["Task consistency"]
        J4["Session history"]
        J5["Model judges<br/>(Claude, others)"]
    end

    subgraph D["Deterministic plane: all authority"]
        direction TB
        F["SDK adapter<br/>freezes exact bytes + digest"]
        G["Admission engine<br/>ordered checks"]
        R{"Composition rule<br/>advice can deny or<br/>escalate, never allow"}
        H["Person approves<br/>exact digest, after advice"]
        C["Single-use claim<br/>+ signed receipt"]
        X["Denied<br/>reason journaled"]
        J[("Hash-chained journal")]
    end

    TG["Tool or gateway<br/>verifies receipt against bytes"]

    M -->|tool call| F
    F -->|bytes, task, session| ND
    ND -->|"risk, confidence, rationale"| R
    F -->|admit| G
    G --> R
    R -->|escalate| H
    H -->|approval| G
    R -->|deny| X
    R -->|allow| C
    C -->|bytes + receipt| TG
    X -.-> J
    C -.-> J
    TG -.->|outcome| J

    classDef det fill:#fff4d6,stroke:#b07d00,color:#3d2c00;
    classDef nd fill:#ece6ff,stroke:#6a4fc9,color:#24164f;
    classDef ext fill:#dff4f1,stroke:#1d7f73,color:#0b3530;
    class F,G,R,H,C,X,J det;
    class J1,J2,J3,J4,J5 nd;
    class M,TG ext;
    style ND fill:#f6f2ff,stroke:#6a4fc9,color:#24164f
    style D fill:#fffaf0,stroke:#b07d00,color:#3d2c00
```

Admission runs one ordered, deterministic set of checks. The checks cover:

- deployment policy, scope and tier;
- incident hold and deployment pause;
- approval revocation and the human review queue;
- validation freshness and agent revision;
- action control and execution path;
- prior approval or quorum;
- semantic review: the judges' advice, frozen at admission and applied by the rule above.

The first failure decides the outcome, and the full trace is stored. [Architecture: the two planes and how they combine](docs/architecture.md) · [Judge swarm validation](docs/swarm-validation.md)

## Use Canary

| You are… | Start with |
| --- | --- |
| **An enterprise platform or risk team** putting agents in front of regulated workflows | The [regulated pilot guide](docs/regulated-pilot.md) and the paused starter baselines for banking, fintech and insurance in [release 1.2.0](releases/v1.2.0/README.md). |
| **A safety or evaluation team** that needs evidence an auditor will accept | [Validation attestation](docs/validation-attestation.md), the [evidence gates](docs/evidence-gates.md) and the [interpretability plane](docs/interpretability.md). |
| **An agent or tool builder** wiring the boundary into a runtime | The [agent SDKs and framework adapters](docs/sdk.md), the [governed runtime](docs/agent-runtime.md), the [tool gateway](docs/tool-gateway.md) and the [integration contract](docs/integration.md). |
| **Evaluating it yourself** | The [quickstart](#quickstart) below, then the dashboard with `npm run demo`. |

## Quickstart

Requires Node.js 24 or later. There are no runtime package dependencies.

```sh
git clone https://github.com/bijit-ghosh/Canary.git
cd Canary
npm run quickstart
```

The quickstart runs an isolated in-memory service on a temporary port. It shows:

- an expected block;
- an allowed execution;
- an incident hold after a failed validation;
- independent recovery;
- a journal export.

The sample action prepares a synthetic support note.

For the dashboard, run `npm run demo` and open [127.0.0.1:3000](http://127.0.0.1:3000) on the machine running Canary. The demo dashboard keys are `demo-operator` and `demo-verifier`. Use `demo-ingest` for example API calls. Demo mode has no auditor key: set `CANARY_AUDITOR_KEY` (at least 24 characters outside demo mode) to try export-only audit access. The [tool gateway](docs/tool-gateway.md) requires keys of at least 24 characters, so start the demo with a longer `CANARY_INGEST_KEY` to try it.

## Integrate

With `npm run demo` running, `node examples/integrate.js` runs this example end to end. Each deployment needs a one-time setup first: an operator registers a policy and an action control, and an independent verifier records a passing validation. Until then Canary blocks the action, which is the intended behavior.

```js
import { randomUUID } from 'node:crypto';
import { createCanaryClient } from 'canary-assurance/client';
import { createGovernedRuntime } from 'canary-assurance/runtime';

const baseUrl = process.env.CANARY_URL ?? 'http://127.0.0.1:3000';
const keys = { operator: 'demo-operator', verifier: 'demo-verifier', ingest: 'demo-ingest' };
const api = async (route, key, body) => {
  const response = await fetch(baseUrl + '/api/' + route, { method: 'POST', body: JSON.stringify(body),
    headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' } });
  if (!response.ok) throw new Error(route + ': ' + (await response.json()).error);
  return response.json();
};

const scope = {
  deployment: 'support-assistant', model: 'support-model@1',
  infrastructure: 'private-pilot', harness: 'node-adapter',
  workflow: 'support', tier: 'sandbox',
};

// 1. One-time setup: policy and action control (operator), then a passing validation (verifier).
const policy = await api('policies', keys.operator, { ...scope, maxAgeMinutes: 60, paused: false });
await api('controls', keys.operator, { action: 'prepare-note', requireApproval: false });
await api('validations', keys.verifier, { deployment: scope.deployment, version: policy.version,
  check: 'capability', verdict: 'pass', evidence: 'Example capability review' });

// 2. In the agent: the tool runs only with a single-use claim for these exact bytes.
const client = createCanaryClient({ baseUrl, key: keys.ingest });
const runtime = createGovernedRuntime({
  client, scope,
  agent: 'support-agent',
  allowedActions: ['prepare-note'],
  dispatch: ({ actionBytes }) => JSON.parse(actionBytes.toString()).note,
});

const note = await runtime.execute({ id: randomUUID(), action: 'prepare-note',
  actionBytes: JSON.stringify({ note: 'Sample response' }) });
console.log('Allowed and recorded · ' + note);
```

In production, use your own keys rather than the demo keys, and keep setup with the operator and verifier teams, not in the agent.

The runtime copies the bytes it receives. Just before dispatch it checks that the claim's digest and deadline still match. Keep real tool credentials, deduplication and timeouts in your adapter, or put them behind the [tool gateway](docs/tool-gateway.md). For plain HTTP, see the [API reference](docs/integration.md) and the [OpenAPI description](docs/openapi.json), which a running server also serves at `/openapi.json`.

### Agent frameworks (unreleased)

The integration SDKs wrap tool functions as governed tools and adapt them to agent frameworks. Each call runs only with a claim for the canonical JSON bytes of its input, and a blocked call returns to the model as text. They are prepared for publishing as `canary-assurance-sdk` on npm and `canary-assurance` on PyPI, and are not published yet.

| Language | Package source | Adapters |
| --- | --- | --- |
| JavaScript and TypeScript | [`packages/sdk`](packages/sdk/README.md) | OpenAI Agents SDK, LangChain and LangGraph, Claude Agent SDK tools and hooks |
| Python | [`python/`](python/README.md) | OpenAI Agents SDK, LangChain and LangGraph, CrewAI |

```js
import { tool } from '@openai/agents';
import { createCanaryClient, createGovernedTools, openaiAgentsTools } from 'canary-assurance-sdk';

const governed = createGovernedTools({ client, scope, agent: 'support-agent', tools: {
  prepare_note: { description: 'Prepare a support note', inputSchema: noteSchema, run: ({ note }) => drafts.save(note) },
} });
const tools = openaiAgentsTools(governed, { tool });
```

See the [SDK guide](docs/sdk.md) for approvals, attempt IDs and the enforcement boundary.

### Map it to the EU AI Act and the NIST AI RMF (unreleased)

[Compliance packs](docs/compliance.md#framework-packs) map Articles 9, 12, 14, 15, 26, 72 and 73 of the EU AI Act, and nine NIST AI RMF subcategories, to the Canary evidence behind them. They also list what Canary does not cover. One command loads them into the compliance register for your deployment.

### Interpretability at decision time (unreleased)

A probe over model internals, such as a linear probe for deception on activations, can now take part in admission. It must be backed by an independently validated research finding, and it can only escalate an action to a human, never allow it. The SDKs report readings for the exact action bytes before each call and fail closed ([runtime probes](docs/interpretability.md#runtime-probes)).

### Trust it: threat model and verifiable releases (unreleased)

The [threat model](docs/threat-model.md) maps each threat to its defence and the test that exercises it, and states the residual risks. Tagged releases carry SBOMs and Sigstore-signed build provenance that anyone can check with `gh attestation verify` ([release verification](docs/release-verification.md)).

### Operate it: metrics, traces and measured latency (unreleased)

`GET /metrics` serves Prometheus metrics. Admissions can be exported as OpenTelemetry spans that join your agent's trace through `traceparent` ([observability](docs/observability.md)). `npm run bench` measures admission latency on your hardware. The reference 4 vCPU run recorded 1.3 ms p50 for a sequential admission and about 930 admissions per second. [Performance and scaling](docs/performance.md) states the single-writer limits honestly. `/readyz` and a SIGTERM drain support rolling restarts. Set `CANARY_DATABASE_URL` to run on [PostgreSQL](docs/postgres.md) with processes on several hosts. It needs no added dependency, and the whole test suite runs against it in CI.

### Prove the tool boundary and govern handoffs (unreleased)

Every claim now carries a signed receipt for the exact action bytes. A tool that verifies receipts refuses calls that bypass Canary, even when the caller holds the tool's credential. `npm run boundary:probe` tests that from where the agent runs ([exclusive tool boundary](docs/tool-boundary.md)). [Delegated runs](docs/agent-inventory.md#delegated-runs) let one agent hand work to another with a subset of its actions and a share of its budget, never more.

## Configure assurance per deployment

The [1.3.0 release candidate](releases/v1.3.0-rc.1/README.md) adds versioned training disclosures and client data restrictions. See [model assurance](docs/model-assurance.md) for the inventory, review, and trace APIs.

Operators publish a versioned profile with `POST /api/assurance/profiles`. A deployment with no profile keeps the original defaults. Canary refuses to relax a mode while the deployment has an open incident. [Full reference](docs/assurance-modes.md)

| Setting | Default | Stricter options |
| --- | --- | --- |
| `approvals` | `per-control` | `all`: every action needs an approval bound to its exact digest; `approvalQuorum: 2` asks for two distinct reviewers |
| `semanticReview` | `off` | `advisory` or `required`, with minimum assessors and assessor families |
| `runtimeMonitor` | `record` | `hold`: high or critical signals open an incident |
| `evaluationEvidence` | `optional` | `required`: a passing validation must carry held-out metrics that meet the threshold |
| `signedValidation` | `optional` | `required`: only validations signed by an enrolled key count, and it fails closed with no keys |
| `executionPath` | `any` | `gateway`: only a gateway principal may claim |

Roles are deliberately narrow:

| Role | Can do |
| --- | --- |
| `ingest` | Report events, runs, outcomes and runtime signals; request gates and claims |
| `operator` | Set policy, controls and profiles; decide approvals; hold and contain incidents |
| `verifier` | Submit validations; review risks, compliance and interpretability; resolve incidents |
| `auditor` | Read and export evidence only |
| `advisor` | Submit advisory risk assessments only |
| `researcher` | Register interpretability experiments and report results only |

Named credentials can be scoped to deployments and reloaded without a restart. [Identity guide](docs/identity.md)

## Verify the evidence

```sh
npm test                 # full integration suite (node:test)
npm run evidence:gates   # runs evidence gates G1–G10 and reports pass/fail per gate
npm run verify:evidence  # offline check of a journal export against a trusted checkpoint
npm run recovery         # checkpoint-verified SQLite backup and restore
npm run load:local       # single-machine latency and burst smoke test
npm run trace:replay     # counterfactual replay of trace fixtures through the policy simulator
npm run audit:exchange   # upload a checkpoint to external storage and read it back
```

The evidence gates are local, synthetic checks. They do not stand in for target-environment load tests, independent penetration testing or a real pilot. [What each gate proves](docs/evidence-gates.md) · [Pilot and market work that code cannot finish](docs/pilot-and-market.md)

## Deploy

Run Canary self-hosted with Docker Compose, as API-only, or as an internal Node package. The dashboard is optional. [Packaging and deployment](docs/packaging.md) · [Operations](docs/operations.md) · [Recovery](docs/recovery.md)

**Current limits:** By default each Canary workspace runs as a single-instance service on SQLite. With [PostgreSQL storage](docs/postgres.md), several processes on separate hosts can serve one workspace; database failover is your PostgreSQL deployment's. Compose can run [isolated workspaces](docs/workspace-isolation.md) side by side. People can be provisioned with SCIM and sign in with [single sign-on](docs/sso.md). Shared multi-tenant storage is on the [roadmap](ROADMAP.md). It is not yet proven in production. Treat it as a pilot-grade control with a stated scope. [Validation status](docs/status.md)

## Repository map

| Path | Start here for |
| --- | --- |
| [`src/`](src/) | HTTP service, safety engine, assurance profiles, advisory, monitoring, interpretability, gateway |
| [`packages/sdk/`](packages/sdk/) | JavaScript and TypeScript SDK: client, governed runtime and tools, framework adapters |
| [`python/`](python/) | Python SDK and framework adapters |
| [`public/`](public/) | Operator and verifier dashboard |
| [`examples/`](examples/) | Runnable end-to-end onboarding |
| [`scripts/`](scripts/) | Evidence verification, evidence gates, recovery, load smoke and release tooling |
| [`test/`](test/) | Integration, adversarial and failure tests |
| [`docs/`](docs/) | Product model, architecture, deployment, integrations and operations |
| [`releases/`](releases/) | Versioned scope and verification notes |
| [`.github/workflows/`](.github/workflows/) | Tests and package build checks |

## Contributing and security

Read the [contributing guide](CONTRIBUTING.md) before opening a pull request. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), not in public issues.

---

<p align="center">
  <img src="docs/assets/canary-mark.svg" alt="" width="28"><br>
  <a href="docs/README.md">Documentation</a> ·
  <a href="docs/status/index.html">Project status</a> ·
  <a href="ROADMAP.md">Roadmap</a> ·
  <a href="CHANGELOG.md">Changelog</a> ·
  <a href="LICENSE">MIT License</a>
</p>
