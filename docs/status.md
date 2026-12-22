# Current status

Canary is packaged for a controlled pilot on one workspace. The default scope is a single instance with SQLite, role-based API keys, and a trusted workflow adapter. [PostgreSQL storage](postgres.md) lets several processes on separate hosts serve one workspace. Organizations should evaluate their own deployment, evaluator, and permissions before enabling real side effects.

| Area | Current implementation and verification |
| --- | --- |
| Core assurance | HTTP integration tests cover admission, control failure, digest and claim handling, expiry, incident containment, and independent verification. |
| Operations | The dashboard surfaces deployment readiness, expiring checks, triage, and triggering evidence. An earlier headless browser smoke check exercised those paths. |
| Packaging | The Compose pilot has been exercised with a persistent volume, dashboard-disabled configuration, and export-only audit credential. The tarball’s Node client has exercised the live service. |
| 1.0.0 maturity | Scope-limited named credentials, independent risk treatment, candidate-policy simulation, operational metrics, and checkpoint-verified SQLite recovery. |
| Sector pilot installation | Four baselines install a paused sandbox, approval-required controls, and compliance mappings atomically. Tests exercise role isolation, repeat installs, configuration conflicts, and end-to-end payment approval. |
| Compliance mapping | Role-separated assessments link current requirements, policies and action controls to execution evidence. Integration tests cover expiry, revision changes and journal integrity. |
| Audit verification | The offline verifier detects changed entries, broken chains, and truncation before an external checkpoint. |
| Demonstration | The synthetic quickstart runs locally and exercises block, allow, hold, verified recovery and journal export. |
| PostgreSQL storage | The full test suite, both SDK suites and the quickstart run against PostgreSQL 16 in CI. A multi-process test races several processes on one schema and checks single claims and one verifiable chain. Reconnection, transaction-abort handling and TLS modes have their own tests. CI restarts the database under load on every change and checks that no attempt is claimed twice and the chain verifies; a test cuts a process off from the database and checks `503` and recovery. |
| People and SSO | SCIM 2.0 provisioning and OpenID Connect sign-in with PKCE are covered by integration tests against a test identity provider and by a browser run. One role per person is enforced, and deprovisioning takes effect at the next request. |
| Production evaluation | Real workload coverage, a failover exercise on a managed PostgreSQL service, tenant isolation within one service, and sign-in against a live Okta or Entra ID tenant remain to be demonstrated or built as outlined in the roadmap. |

A pilot is ready to expand once operators can establish upstream enforcement coverage, maintain fresh independent evaluations, recover from an incident, and demonstrate backup restoration with journal checkpoints. See the [operations guide](operations.md) and [roadmap](../ROADMAP.md).
