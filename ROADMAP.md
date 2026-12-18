# Canary’s five-year direction

Canary’s product objective is to make assurance, risk treatment, compliance evidence, and control verification part of how enterprises operate autonomous systems. The horizons below are proposed sequencing from the current release baseline. Delivery depends on pilot results, customer needs, and the operating environment. [Current status](docs/status.md)

## Foundation shipped

Canary 1.0.0 adds named route-scoped credentials, independently reviewed risk treatment, policy simulation, assurance metrics, and verified snapshot recovery. The self-hosted, single-workspace service connects scoped responsible scaling policies, admission gates and execution claims, independent validation, incident holds, remediation, and checkpoint-verifiable audit evidence. The [compliance evidence register](docs/compliance.md) maps an enterprise requirement to a deployment and action control, records independent assessments, and surfaces when they become stale.

## Execution boundary

The [reference tool gateway](docs/tool-gateway.md) separates workflow credentials from downstream tool credentials, checks atomic admission, and uses a persistent outcome outbox. Validate exclusive downstream access first, then extend the boundary to an enterprise MCP integration, approval queues, identity federation, and independently anchored evidence.

## Proposed horizons

| Horizon | Challenge | Capability to build | Acceptance evidence |
| --- | --- | --- | --- |
| Year 1 · Prove the control loop | Enterprise teams lack coverage data and depend on shared keys and manual workflows. | Enterprise identity federation, automated principal lifecycle, incident and validation connectors, and live pilot reporting. | A pilot traces governed actions from the actual tool boundary to admission, outcome, and independent review. It can quantify missing telemetry and test key revocation. |
| Year 2 · Scale risk and compliance operations | Control changes and overlapping obligations create duplicate review work and stale evidence. | Federated control catalogs, portfolio-level risk reporting, approval-backed exceptions with expiry, and automated evidence refresh. | A policy or control change flags impacted requirements. An expired exception loses effect automatically. Reviewers can retrieve the historical assessment basis and corrective actions. |
| Year 3 · Govern delegated and evolving workflows | Agent-to-agent handoffs and workflows spanning multiple providers obscure accountability and cumulative impact. | Delegation-aware identity, budget and scope limits across workflow hops, control simulation before release, and cross-workspace isolation. | Test cases demonstrate that delegated actions inherit bounded authority, policy changes can be replayed against historical traces, and tenants cannot access each other’s state. |
| Year 4 · Establish resilient, portable assurance | Operational incidents and third-party changes can interrupt enforcement or weaken audit continuity. | Tested recovery objectives, policy distribution with fail-closed adapters, signed evidence ingestion, interoperable export, and supplier assurance workflows. | Recovery exercises verify that admission remains controlled during outages and that an independent verifier can authenticate evidence across system boundaries. |
| Year 5 · Verify adaptive operations | Model and tool behavior changes over time, including when policies and evaluations lag behind deployment changes. | Continuous drift evaluation, risk-based reassessment, governed scaling and rollback, and independently reviewable assurance cases that link claims, controls, tests, and exceptions. | Pilots demonstrate that detected changes prompt reassessment, high-impact actions stay within authorized bounds, and reviewers can reconstruct the evidence behind a decision. |

Track enforcement coverage, current evidence coverage, time to containment, time to verified resolution, recurring failures, stale exceptions, and recovery outcomes. Establish a baseline in each pilot before setting targets. [Platform measures](docs/platform.md#measures-for-a-pilot)

[Architecture](docs/architecture.md) · [Contributing](docs/CONTRIBUTING.md)
