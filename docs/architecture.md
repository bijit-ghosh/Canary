# Architecture

**Canary sits around the enterprise, not after it.** Agents and models are outside the ring. Every system they can act on, and every person who approves or verifies, is inside it. Each action that crosses the ring passes the same three layers:

1. **The edge decides.** Identity, policy, scope, holds and approvals are checked deterministically. A judge swarm gives advice that can only add caution. The result is a single-use pass bound to the exact action bytes, or a denial.
2. **Every system checks the pass.** Tools and MCP servers verify the signed receipt against the bytes they receive. SaaS and databases sit behind the credential-holding gateway. The [perimeter register](perimeter.md) records probe evidence that each system refuses calls without a pass. It shows any system that is open, unverified or still outside the ring.
3. **An assurance loop watches what happens inside.** Outcomes, runtime signals and probe results feed monitoring, incident holds, approval revocation, coverage reconciliation and a hash-chained journal. The loop tightens the edge when something goes wrong.

```mermaid
flowchart LR
    subgraph OUT["Outside the ring: agents and models, any vendor or harness"]
        direction TB
        A1["Coding agent"]
        A2["Support agent"]
        A3["Multi-agent workflow"]
    end

    subgraph RING["Canary perimeter"]
        direction TB
        E["1. Edge<br/>identity · policy · judge swarm<br/>human approval · single-use pass"]
        subgraph ENT["Enterprise, inside the ring"]
            direction TB
            S1["Tools and MCP servers<br/>verify the receipt"]
            S2["SaaS, data and payments<br/>behind the gateway"]
            S3["People<br/>operators · approvers · verifiers"]
        end
        L["3. Assurance loop<br/>monitoring · incidents · perimeter probes<br/>coverage · hash-chained journal"]
    end

    A1 -->|every action| E
    A2 -->|every action| E
    A3 -->|every action| E
    E -->|"2. pass bound to exact bytes"| S1
    E -->|"2. pass bound to exact bytes"| S2
    E <-->|approve exact digest| S3
    S1 -.->|outcomes| L
    S2 -.->|outcomes| L
    L -.->|boundary probes| ENT
    L -.->|"holds, revocations"| E

    classDef out fill:#ece6ff,stroke:#6a4fc9,color:#24164f;
    classDef ring fill:#fff4d6,stroke:#b07d00,color:#3d2c00;
    classDef ent fill:#dff4f1,stroke:#1d7f73,color:#0b3530;
    class A1,A2,A3 out;
    class E,L ring;
    class S1,S2,S3 ent;
    style OUT fill:#f6f2ff,stroke:#6a4fc9,color:#24164f
    style RING fill:#fffaf0,stroke:#b07d00,stroke-width:3px,color:#3d2c00
    style ENT fill:#effaf8,stroke:#1d7f73,color:#0b3530
```

![Animated Canary architecture: agents outside, Canary as a ring around the enterprise, and an action crossing the edge, reaching a system with a pass, and feeding the assurance loop.](assets/canary-architecture.gif)

Why around rather than in front:
- **A gate in front can be walked around.** A check that sits only on the agent's path protects nothing if the tool also accepts direct calls. Canary makes each system check the pass itself, then proves with probes that it does.
- **Decisions don't end at the gate.** What happens after admission, such as outcomes, drift and incidents, feeds back into the edge. A hold or revocation stops the next action, not just the current one.
- **Evidence covers the whole estate.** The perimeter lists what is inside, what is still outside, and what crossed for a system nobody registered.

## Inside the edge

Within the edge, Canary puts two kinds of machinery around every action:

- **A deterministic plane that holds all authority.** Policy, scope, approvals, validations and incident holds are evaluated in a fixed order. A single-use claim is bound to the exact action bytes, and a signed receipt is checked by the tool. Given the same state and the same bytes, it always gives the same answer, and every answer is journaled.
- **A non-deterministic plane that only gives advice.** A swarm of independent judges reviews each action: pattern rules, a capability manifest, task consistency, session history and, optionally, language models. Judges can be wrong and can disagree.

The two planes are joined by one rule, which is itself deterministic: **advice can only tighten a decision, never loosen it.**
- When review is required, an action without enough advice is denied.
- An action any judge rates high is held until a person approves those exact bytes after reading the advice.
- No advice turns a denial into an allowance.

So judges improve how much is caught, while every guarantee rests on the deterministic plane.

## The two planes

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

| | Deterministic plane | Non-deterministic plane |
| --- | --- | --- |
| Purpose | Decide and enforce | Notice and explain |
| Parts | SDK adapter, admission engine, composition rule, human approval queue, claim and receipt, tool-side receipt check, journal | Judge swarm in the SDK: `staticRulesJudge`, `capabilityJudge`, `taskJudge`, `historyJudge`, `claudeJudge` and your own judges |
| Inputs | Registered policy, controls, profile, approvals, validations, holds, exact bytes | The exact bytes, the task, the session's earlier actions |
| Output | allow, deny or escalate; a single-use claim; a signed receipt | Risk (`low` to `critical`), confidence and rationale, submitted as advice |
| Same input, same output? | Yes. Replay and policy simulation depend on it. | Not guaranteed. Model judges vary, and rule judges change with their version. |
| When it fails | Fails closed: an outage returns 503 and nothing is admitted | A failed or timed-out judge submits nothing; under `required` review the action is then denied for missing advice |
| Trust | Holds the authority; its code and configuration are reviewed and versioned | Holds none; each judge is identified by name, family and version in the journal |
| Measured by | Tests, outage and boundary drills, journal verification | Held-out workloads: what was held, what was missed, false flags ([swarm validation](swarm-validation.md)) |

## How the planes combine for one action

```mermaid
sequenceDiagram
    autonumber
    participant A as Agent
    participant S as SDK adapter
    participant W as Judge swarm
    participant C as Canary (deterministic)
    participant P as Person
    participant T as Tool

    A->>S: tool call (input)
    S->>S: canonical bytes + SHA-256 digest
    S->>W: review(bytes, digest, task, session)
    par each judge, with a timeout
        W->>C: advice(digest, judge, family, version, risk, confidence)
    end
    S->>C: admit(digest, scope, run)
    C->>C: ordered checks, then the composition rule on the frozen advice
    alt denied (policy, scope, hold, or missing advice)
        C-->>S: deny + reason (journaled)
    else escalated (risk >= profile threshold, low confidence, or disagreement)
        C-->>S: needs a human approval made after the advice
        P->>C: approve exact digest (or reject)
        S->>C: admit again with the approval reference
    end
    C-->>S: claim + Ed25519 receipt (single use, bound to bytes)
    S->>T: exact bytes + receipt
    T->>T: verify signature, digest, expiry, single use
    T-->>S: result
    S->>C: outcome (journaled)
```

The composition rule, in the order Canary applies it to the advice frozen at admission:

| Condition | Result |
| --- | --- |
| The profile does not require semantic review | Advice is recorded and explained; it cannot block |
| Fewer assessors or assessor families than the profile requires | Deny: required review is incomplete |
| Any assessor at or above `escalateAt`, below `minConfidence`, or assessors disagree | Escalate: a person must approve these exact bytes after the latest advice |
| Otherwise | The decision of the deterministic checks stands |

Every row only removes permission. There is no row in which advice grants it. That is what lets judges be imperfect without weakening Canary's guarantees: a judge that misses something leaves the deterministic checks in force, and a judge that over-flags costs a person's time, not safety.

## What each plane guarantees, and what it does not

| Guarantee | Plane | Evidence |
| --- | --- | --- |
| A tool runs only bytes Canary admitted, once | Deterministic | Receipts and the boundary probe: 0 of 29 direct calls accepted in the multi-process run |
| Every system in the enterprise is behind the ring | Deterministic per system, proven by probes | The perimeter register reports each system as enforced, unverified, open or outside, and lists actions admitted for no registered system. An open or unregistered system is a gap, not a guarantee |
| Each execution is claimed exactly once, across processes | Deterministic | 88 of 88 in a three-process PostgreSQL run; atomic-admission tests |
| History cannot be rewritten unnoticed | Deterministic | Hash-chained journal verified offline against a checkpoint |
| Unsafe actions are held for a person | Both: the rule is deterministic, catching them depends on the judges | 15 of 20 on the newest held-out set with deterministic judges; not yet met (evidence gate G6) |
| Safe work is not slowed | Non-deterministic | No false flags so far on held-out sets; human workload reported per run |

Choose how much to rely on judgment per deployment. A `strict` profile requires a person for whole classes of action (payments, email, access) whatever the judges say. A `swarm` profile lets the judges decide which actions need a person.

### Static topology

```mermaid
flowchart LR
    subgraph Agent side
        W[Agent runtime + SDK adapter]
        SW[Judge swarm<br/>advisor credential]
    end
    W -->|admit / claim / outcome| API[Canary HTTP API<br/>one or more processes]
    SW -->|advice| API
    API -->|decision, claim, receipt| W
    W -->|bytes + receipt| GW[Tool or tool gateway<br/>receipt verification]
    O[Operator] -->|policy, profile, approvals, holds| API
    V[Independent verifier] -->|validation evidence| API
    API --> E[Admission engine and composition rule]
    API --> A[Outcome assessment, findings, incidents]
    API --> CR[Compliance and risk registers]
    E & A & CR --> DB[(Journal and state<br/>SQLite or PostgreSQL)]
    API -->|status and evidence export| D[Dashboard, auditors, offline verifier]
```

## Responsibility and trust boundaries

| Component | Owns |
| --- | --- |
| Workflow adapter | Stable action-attempt IDs, actual runtime metadata, enforcement at the side-effect boundary, execution idempotency, and durable outcome delivery |
| Evaluation producer and verifier | Test design and execution, evidence references, verdict integrity, and independent review |
| HTTP service | Bearer role checks, bounded JSON input, dispatch, action assessment, and evidence export |
| Scaling engine | Deployment policy versions, validation freshness, admission decisions, execution claims, pauses, incident holds, triage, and recovery criteria |
| Storage (SQLite or PostgreSQL) | Current state, decision history, associations across workflow stages, and the hash-chained journal |
| Judge swarm | Advice only: identity, family and version of each judge, its risk, confidence and rationale. No authority. |
| Dashboard | Operator and verifier workflows using the same HTTP API as integrations |

The model, its generated text and every judge are outside the authority boundary. Only trusted workflow code should receive the ingestion key. Model, infrastructure, harness, and workflow are integration assertions. Canary checks them against the registered scope and associated gate record.

## Modular deployment boundary

The supported deployment unit is a single process or container. The bundled frontend is an API client that can be disabled independently. Workflow enforcement, evaluation, and evidence collection integrate through role-scoped HTTP interfaces. The optional Node client supplies digest and gate/claim handling and can be installed from the internal tarball. Evaluation criteria, dispatch and outcome delivery stay in their respective enterprise systems. An auditor-only credential supports journal export without operational privileges. See the [packaging guide](packaging.md) for supported deployment options.

## Data and consistency

| Record | Identity and relationships |
| --- | --- |
| Deployment policy | Deployment ID binds immutable model revision, infrastructure, harness, and workflow. Publication increments the version. |
| Action control | Exact action name identifies the current approval requirement and version. Changes are recorded in the journal. |
| Validation | Deployment, policy version, check, verdict, evidence reference, and intake timestamp. Latest submission for a check governs readiness. |
| Approval | Reserved event ID binds workflow, action, approval reference, action digest, and timestamp. |
| Gate decision | Reserved event ID binds deployment, policy and control versions, request scope, approval reference, exact action digest, decision, and expiration. |
| Execution claim | A unique row per event ID records the admitted digest, policy and control versions, claim time, and execution deadline. |
| Action event and finding | Event ID correlates reported outcome, gate, assessment and any finding. A finding can link a later retest event. |
| Safety incident | At most one active incident per deployment. Further invalid signals are recorded against the active incident. |
| Incident triage | Operator-assigned owner and severity, with changes recorded in the journal. |
| Incident signal | Incident ID links to the triggering validation or reported action ID. The evidence endpoint joins the immutable source record. |
| Compliance mapping and assessment | Requirement, deployment and action identify a versioned mapping. Independent assessments bind the current mapping, policy and control versions to action evidence, review rationale and expiry. |
| Journal | Ordered role-attributed changes and decisions. Each record includes the prior entry hash. |

Writes and their evidence entries run in one SQLite transaction. Duplicate execution telemetry with the same normalized content returns the existing assessment without recording it twice. Reuse with different content is rejected. Canary serializes competing claims in the same SQLite write transaction that checks current policy, approvals, validations, incident holds, and control versions. The unique event ID allows one successful claim. Rejected claims and conflicting reports are journaled. A delayed report is compared with the scope, digest, and start window of its immutable claim. Later policy changes do not alter the historical admission. The adapter owns execution idempotency and enforces the claim at the side-effect boundary. A claim authorizes one dispatch and cannot prove whether the side effect occurred.

## Operations read model

The dashboard computes readiness on request from the same validation checks used for admission. It reports concurrent deployment blockers, the active incident ID, and the next expiry among currently passing checks. A validation enters its warning window during the last quarter of its lifetime, capped at 15 minutes. Expiring validations still satisfy the gate until their deadline.

Incident triage and signals are persisted alongside existing incident rows. New signals link directly to validation and event records, including additional signals on an incident already in progress. Older incidents retain their recorded reason and can be triaged. Incidents created before structured signals were introduced may have an empty evidence view. The dashboard’s evidence endpoint is available only to operators and verifiers.

## Sector pilot provisioning

The [sector pilot installer](regulated-pilot.md) provisions a paused sandbox policy, namespaced approval-required controls, and compliance mappings through the same core services used by individual operator actions. The policy, mappings, controls, and audit record are committed in one transaction. An installation key is the deployment ID. An identical retry returns the first manifest without overwriting the live deployment.

## Compliance evidence read model

The [compliance register](compliance.md) follows the currently published deployment policy and action control. A verifier can record a passing assessment against a successful action with a valid execution claim from those versions. Mapping, policy, and control changes invalidate assessment currency without rewriting history. Assessment validity is also bounded by the evidence cadence. Deployment pauses and incident holds remain visible beside the assessment. All register changes enter the same audit journal and write transaction as the underlying state.

## Assurance modes and advisory review

A versioned [assurance profile](assurance-modes.md) per deployment selects the extra checks that run: approval for every action, required or advisory semantic review, runtime-monitor holds, and held-out evaluation evidence. Advisory assessments from agents or model judges are frozen into a snapshot at admission. A fixed rule can only deny or escalate an action to digest-bound human approval. Each gate stores an ordered trace of its checks and the profile version. A profile change invalidates unclaimed gates. The coverage report lists enforced boundaries, gaps and external assumptions. It never claims more coverage than the enabled modes provide.

## Perimeter register

The [perimeter register](perimeter.md) lists each enterprise system inside the ring, with its actions and how it enforces the boundary: receipt, gateway, or none. Verifiers submit unchanged boundary-probe reports taken from where agents run. `GET /api/perimeter` reports each system as enforced, unverified, open or outside. It also lists actions admitted for no registered system, and actions whose weakest system is not enforced. The register is evidence and does not change admission.

## Coverage reviews

[Coverage reconciliation](coverage-review.md) compares independently observed actions with the persisted gate, claim, and outcome. Adversarial regression reviews exercise candidate changes through the existing read-only policy simulator. Both return explicit gaps for separate review and remediation.

## Agent inventory and run traces

A [published agent revision](agent-inventory.md) binds ownership and allowed actions to an external release reference. Run-bound attempts are checked at gate and claim time. Optional per-run claim budgets are consumed inside the admission transaction and exposed in traces and monitoring. The trace joins admission, claim, and outcome records while preserving the original revision for review.

## Enforcement changes and trust

[Intent and consent](intent-guardrails.md) tie independently recorded purpose evidence to the action digest. [Rolling budgets](claim-budgets.md) count recorded claims across runs inside the claim transaction. The [MCP gateway](mcp-connectors.md) exposes the same admission and approval path to tool clients. [OIDC workload identity](oidc.md) maps pinned issuer claims to existing scoped principals.

The [human approval queue](human-approval.md) gives operators a time-bounded review of exact action bytes, impact, and rollback. Gate and claim both verify the approval against the current deployment and control versions.

The [reference tool gateway](tool-gateway.md) separates agent credentials from tool credentials, requests atomic admission, and persists outcomes for delivery. Deployments must restrict downstream ingress for the gateway to be the exclusive execution path.

The [governed runtime](agent-runtime.md) connects gate and claim requests to a trusted tool dispatcher, bounds allowed actions, and delivers execution outcomes separately. A named ingestion credential can be restricted to specific deployments, in addition to its method and route permissions. Authorization checks associated gate or event records before scoped writes. Registered workflows can require [signed evaluator attestations](validation-attestation.md), and the same trust checks apply to admission, claims, deployment readiness, and policy simulation.

[Approval revocation](approval-revocation.md) invalidates a reserved attempt before it is claimed. [Emergency holds](emergency-hold.md) stop new admission across a deployment and preserve the incident path for containment and independent resolution. The trusted workflow remains responsible for stopping work that was already dispatched.

## Assurance operations and recovery

The [monitoring snapshot](monitoring.md) combines deployment readiness, active incidents, compliance evidence, and overdue claims into priority-ordered signals for the dashboard and enterprise pollers.

[Named credentials](identity.md) add route allowlists and principal attribution within each existing role. [Policy simulation](policy-simulation.md) compares live and candidate decisions through the same evaluation engine while keeping admission state read-only. [Risk treatment](risk.md) connects an owned deployment risk to independent review and can reference an incident and a compliance requirement. [Assurance metrics](metrics.md) aggregate decisions, claims, reported outcomes, and current oversight state using explicit reporting windows.

The [recovery command](recovery.md) copies a consistent SQLite snapshot, checks its integrity, and verifies the journal against a separately controlled checkpoint. Exercise recovery under the same workflow hold and reconciliation procedures used for an outage.

## Evidence export and verification

Export from the dashboard or use `GET /api/evidence` with an operator, verifier, or auditor key. The offline verifier checks format 1 sequences and hashes using the same canonical serialization as the journal writer. Teams can compare an export against a checkpoint kept outside the service. Checkpoints authenticate the history through the anchored sequence. Later entries receive chain-consistency checks. [Offline verifier and checkpoint workflow](evidence-verification.md)

## Capacity and deployment model

[Isolated workspace instances](workspace-isolation.md) use separate Compose networks, listeners, and SQLite volumes. The [audit exchange](audit-exchange.md) sends compact checkpoints to external storage. [Trace replay](trace-replay.md) exercises candidate policies in CI using bounded fixtures.

The default topology is one service instance with a durable SQLite volume. With [PostgreSQL storage](postgres.md), several instances on separate hosts serve one workspace, serialized by a per-workspace write lock. Dashboard action, validation, and gate tables show up to the latest 100 records per category. Evidence export includes the full journal. Plan for journal growth and whole-export size. Several instances can serve one workspace on PostgreSQL. Multi-workspace data isolation in one store requires further architecture work. See [operations](operations.md).
