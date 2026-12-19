# Canary

**Independent assurance for autonomous AI actions.**

Canary helps enterprises control what autonomous systems can do, remediate risks when a control fails, and verify fixes with independent evidence. It works through a trusted integration across models, infrastructure, and harnesses.

[![CI](https://github.com/bijit-ghosh/Canary/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/bijit-ghosh/Canary/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/bijit-ghosh/Canary)](https://github.com/bijit-ghosh/Canary/releases/latest)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

[Quickstart](#run-it-locally) · [Architecture](docs/architecture.md) · [Deploy](docs/packaging.md) · [API reference](docs/integration.md) · [Downloads](https://github.com/bijit-ghosh/Canary/releases/latest)

## Run it locally

Requires Node.js 24 or later. There are no runtime package dependencies.

```sh
git clone https://github.com/bijit-ghosh/Canary.git
cd Canary
npm run quickstart
```

The quickstart runs an isolated in-memory service on a temporary port. It demonstrates an expected block, an allowed execution, an incident hold after a failed validation, independent recovery, and a journal export. The sample action prepares a synthetic support note.

To use the dashboard, run `npm run demo` and open [127.0.0.1:3000](http://127.0.0.1:3000) on the machine running Canary. In Codex Cloud, use the workspace’s private preview URL. Demo dashboard keys are `demo-operator` and `demo-verifier`. Use `demo-ingest` for example API calls.

## What Canary does today

| Platform capability | What ships |
| --- | --- |
| Responsible scaling | Versioned deployment policies for sandbox, limited rollout, and production tiers. Promotions require progressively stronger evaluation evidence. |
| Agent inventory and traces | Versioned ownership and tool permissions, with run-level visibility into gate decisions, claims, and outcomes. [Guide](docs/agent-inventory.md) |
| Human approval | High and critical actions can require an asynchronous operator decision on the exact request, blast radius, and rollback plan. [Approval guide](docs/human-approval.md) |
| Tool gateway | A reference credential-holding gateway requires an atomic claim before forwarding exact bytes to one configured HTTPS tool. [Gateway guide](docs/tool-gateway.md) |
| Governed agent runtime | A trusted Node adapter checks allowed tools and action size, claims exact action bytes, and separates outcome recovery from dispatch. [Runtime guide](docs/agent-runtime.md) |
| Proactive control | Pre-execution gates and short-lived, single-use claims tied to the exact action bytes. Canary blocks execution admission when policy, validation, approval, or incident conditions fail. |
| Continuous validation | Canary checks freshness at admission and can require signed validation from pinned evaluators. Independent jobs and reviewers supply results and references. |
| Risk treatment | Own, prioritize, and treat deployment risks. Independent review checks linked incidents and compliance evidence. |
| Remediation and verification | Operators revoke pending approvals, declare emergency holds, and record containment and remediation. A verifier reviews fresh evidence or a passing retest before closure. |
| Compliance evidence | Versioned requirements map to deployment action controls. Independent reviews link to execution evidence and expire when versions or evidence age change. [Register](docs/compliance.md) |
| Audit evidence | A hash-chained journal links policies, approvals, gates, claims, outcomes, and incident history. An optional auditor key grants export-only access. The offline verifier checks exports against trusted checkpoints. |
| Blind-spot review | Reconcile downstream actions with Canary evidence and test expected blocks against candidate policy. [Coverage guide](docs/coverage-review.md) |
| Model assurance preview | Versioned training disclosures, client data restrictions, evidence reviews, and decisions linked to the model profile. [Release scope](releases/v1.3.0-rc.1/README.md) |
| Enterprise assurance expansion | MCP, scoped OIDC, rolling claim limits, consent-backed intent, repeatable replay, and external evidence anchoring. [Release scope](releases/v1.2.0/README.md) |
| Monitoring and alignment | Prioritized signals for incident holds, validation freshness, compliance evidence, and overdue action outcomes. [Monitoring guide](docs/monitoring.md) |
| Operations and recovery | Windowed assurance metrics, policy simulation, checkpoint-verified SQLite recovery, and named route-scoped credentials. |
| Enterprise integration | Self-hosted Docker Compose or a native Node package, with a dashboard or API-only operation. A Node client and HTTP APIs connect enterprise workflows. |

## How the platform works

![Animated Canary architecture. Purple identifies model providers, teal identifies enterprise systems, gold identifies Canary, and blue traces the action from intent through audit export.](docs/assets/canary-architecture.gif)

**Purple** model providers · **Teal** enterprise systems · **Gold** Canary platform · **Blue** end-to-end action and evidence flow

The adapter sends a digest of the exact action request, enforces the claim at the point of execution, and reports the outcome. Canary evaluates the request against current policy and controls, holds affected deployments when incidents open, and links remediation to subsequent evidence. The enterprise owns workflow execution and the tests that produce evaluation evidence. [Architecture and trust boundaries](docs/architecture.md)

## Adopt it in stages

The [1.2.0 release](releases/v1.2.0/README.md) includes paused starter baselines for banking, fintech, insurance, and cross-sector workflows.

1. **Evaluate.** Run the quickstart and inspect a seeded deployment in the dashboard.
2. **Pilot one workflow.** Register its model revision, infrastructure, harness, and workflow. Define permitted actions and any approval requirements.
3. **Connect independent validation.** Have your evaluation jobs submit evidence. Integrate the gate and claim at the actual tool boundary.
4. **Operate and audit.** Use Canary’s dashboard or your existing incident console. Send journal exports to your evidence archive with a dedicated auditor credential.

Use [Docker Compose, API-only deployment, or the internal Node package](docs/packaging.md), then follow the [integration contract](docs/integration.md).

## What comes next

Canary currently runs as a single-instance, single-workspace service. Proposed milestones cover enterprise identity, isolation, integration adapters, and resilient operation. [Current validation status](docs/status.md) · [Roadmap](ROADMAP.md) · [Agent assurance program](docs/agent-assurance-program.md)

## Repository map

| Path | Start here for |
| --- | --- |
| [`src/`](src/) | HTTP service, safety and scaling engine, workflow client |
| [`public/`](public/) | Operator and verifier dashboard |
| [`examples/`](examples/) | Runnable end-to-end onboarding |
| [`scripts/`](scripts/) | Evidence verification, database recovery, and release tooling |
| [`test/`](test/) | Integration tests for policy, gating, remediation, and recovery |
| [`docs/`](docs/) | Product model, architecture, deployment, integrations, and operations |
| [`releases/`](releases/) | Versioned scope and verification notes |
| [`.github/workflows/`](.github/workflows/) | Tests and package build checks |

[Documentation index](docs/README.md) · [Project status](docs/status/index.html) · [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [License](LICENSE)
