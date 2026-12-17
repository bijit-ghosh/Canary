# Canary 0.1.0

The packaged pilot baseline includes responsible scaling policies, independent validation intake, digest-bound gates and claims, remediation and incident review, and audit journal export. It supports a bundled dashboard or API-only operation, an optional export-only audit key, a Node integration client, and an offline verifier for exported evidence.

## Install and evaluate

- Run `npm run quickstart` on Node.js 24 or later for the synthetic end-to-end example.
- Run `npm run demo` for the local dashboard.
- Build the Docker Compose package or create an internal Node tarball with `npm pack`. [Deployment and packaging guide](../../docs/packaging.md)

## Verification and adoption

Both assurance integration suites cover policy and evidence flows. Packaging smoke checks have exercised a live container, dashboard-free operation, audit export, the packed client, and persistence across container recreation. The demo uses synthetic data. Production rollout requires verification at the organization’s execution boundary, independent validation ownership, and backup and recovery checks.

[Platform status](../../docs/status.md) · [Architecture](../../docs/architecture.md) · [Roadmap](../../ROADMAP.md)
