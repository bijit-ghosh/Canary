# Canary 1.0.0

Canary 1.0.0 packages the stable self-hosted assurance service for one workspace. It builds on the banking, fintech, insurance, and cross-sector pilot baselines.

| Maturity pass | What it adds | Verification |
| --- | --- | --- |
| 1. Identity | Named role and route-scoped service credentials with attribution in the journal | Exercise permitted routes, denied routes, and audit attribution |
| 2. Risk treatment | Owned, versioned risks linked to operational evidence, with separate treatment and review roles | Exercise creation, treatment, independent review, and conflicting versions |
| 3. Control change | Read-only simulation of candidate policy and approval settings | Compare with live admission and verify that simulation creates no claim or journal entry |
| 4. Operations | Deployment assurance metrics with explicit reporting windows and denominators | Reconcile gate, claim, outcome, incident, and compliance counts |
| 5. Recovery and packaging | SQLite snapshots, checkpoint verification, and revision-bound release artifacts | Verify prior-version migration, recovery, and clean-package startup |

## Install

Use the [GitHub release](https://github.com/bijit-ghosh/Canary/releases/tag/v1.0.0) for the Node tarball, Docker Compose source bundle, checksums, and source revision manifest. Verify the downloaded files with `sha256sum -c SHA256SUMS`. The Node runtime requires Node.js 24 or later. The Compose bundle includes `.env.example`; supply separate operator, verifier, and ingestion credentials or configure named credentials.

Start with the [regulated-sector pilot guide](../../docs/regulated-pilot.md), [deployment choices](../../docs/packaging.md), and [operations guide](../../docs/operations.md).

## Operating scope

The supported topology remains one instance with a durable SQLite volume and a trusted workflow adapter. Each institution establishes production suitability through identity integration and governance, live enforcement coverage, representative control testing, and measured recovery. Shared multi-tenant operation, external identity federation, and multi-instance availability remain on the [roadmap](../../ROADMAP.md).

[Architecture](../../docs/architecture.md) · [Integration API](../../docs/integration.md)
