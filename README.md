# Canary

**Autonomous actions need verifiable controls.** Canary evaluates actions against versioned responsible scaling policies, tracks risk remediation, and records the independent evidence needed to verify a fix. Workflows integrate through HTTP across models, infrastructure, and harnesses.

## Start locally

Requires Node.js 24 or later. There are no package dependencies.

```sh
CANARY_DEMO=1 npm start
```

Open [the dashboard](http://127.0.0.1:3000). The demo uses in-memory data and seeds deployment policies, validation results, a denied gate, an incident with evidence, and an audit finding. Sign in with `demo-operator` to manage controls and remediation or `demo-verifier` to review evidence. The integration API uses `demo-ingest`. Run `npm test` to exercise both assurance lifecycles.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Architecture](docs/architecture.md) | System boundaries, runtime components, transaction model, and audit evidence |
| [Responsible scaling and safety](docs/responsible-scaling.md) | Promotion rules, validation requirements, gate decisions, incident holds, and independent resolution |
| [Integration API](docs/integration.md) | Role permissions, endpoint contracts, retry behavior, and a runnable gated workflow |
| [Deployment and operations](docs/operations.md) | Runtime configuration, secrets, backups, monitoring, incident response, and recovery |
| [Security](SECURITY.md) | Trust assumptions, access boundaries, evidence protection, and vulnerability reporting |

## Repository layout

| Path | Contents |
| --- | --- |
| [`src/`](src/) | HTTP service, action assurance, SQLite persistence, and scaling policy engine |
| [`public/`](public/) | Operator and verifier dashboard |
| [`test/`](test/) | HTTP integration tests for assurance and responsible scaling |
| [`docs/`](docs/) | Architecture, policy, integration, and operations guides |
| [`.github/workflows/`](.github/workflows/) | Automated repository checks |

Canary runs as a single-workspace service with SQLite and role-scoped bearer keys. The connected workflow enforces single-use, digest-bound claims at execution time. Independent evaluation jobs or reviewers run evaluations and submit evidence to Canary.

See [LICENSE](LICENSE) for license terms.
