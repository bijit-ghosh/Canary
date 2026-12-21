# Deployment and integration options

Canary ships as one service and a small Node client. Enterprises can adopt each integration interface independently while operating one shared policy and evidence plane.

| Option | Run it when | What's included |
| --- | --- | --- |
| Guided demo | Evaluating the product locally or in a private Cloud preview | Seeded policies, gates, findings and incidents, in-memory state, sample keys |
| Self-hosted container | Running a pilot inside a private network or on a VM | Docker image built from the repository, Compose, durable SQLite volume, health check, dashboard and APIs |
| API-only control plane | Using an existing enterprise portal, workflow engine, or incident console | The same service and APIs with its dashboard disabled. Operations and evidence APIs remain available to authorized roles. |
| Internal Node distribution | Installing in an offline environment or shipping through internal artifact storage | A tarball built with `npm pack`, with the service, dashboard, documentation, and Node client export |

## Run the self-hosted package

For an end-to-end release installation and recovery check, use the [client acceptance runbook](client-installation.md).

Install Docker with the Compose plugin. Copy the template and add strong, distinct values from your secret manager. Leave the optional auditor key empty to disable it.

```sh
cp .env.example .env
# Set CANARY_OPERATOR_KEY, CANARY_VERIFIER_KEY, and CANARY_INGEST_KEY in .env.
docker compose config --quiet
docker compose up --build -d
curl -fsS http://127.0.0.1:3000/healthz
```

The dashboard listens on the Docker host at [127.0.0.1:3000](http://127.0.0.1:3000). In Codex Cloud, open the workspace’s authenticated preview URL. On a remote enterprise host, expose Canary through your authenticated HTTPS ingress and keep the loopback binding for a host-based reverse proxy. Use `CANARY_PUBLISH_PORT` to change the host port. Sign in with the operator or verifier key that you configured.

Compose uses a read-only root filesystem, drops capabilities, and runs as the image's unprivileged user. The named volume stores SQLite and its journal files. Configure backups, ingress restrictions and log retention on the host. Set `CANARY_DASHBOARD=0` in `.env` for API-only operation, then recreate the service. The unauthenticated `/healthz` endpoint checks that the service can query SQLite without exposing operational data.

For native installation, run `npm pack` from the checkout and move the tarball to the target host. Extract it, enter its `package/` directory, and run `npm start` using Node.js 24 or later with the same role keys and storage configuration. No npm dependency installation is needed. The package is marked private and can be distributed as an internal artifact. The container recipe builds from source.

## Mount named credentials in Compose

Create a [named credential configuration](identity.md), keep bearer secrets in your secret manager, and restrict access to the fingerprint file. Ensure the container's unprivileged user can read the mounted file. Set `CANARY_CREDENTIALS_HOST_FILE` to the file's host path, then start Compose with both manifests.

```sh
docker compose -f compose.yaml -f compose.identity.yaml up --build -d
```

Configured role keys remain available. To use named credentials exclusively, leave the legacy key fields empty and include active named credentials for ingestion, operator, and verifier. Restart the container after credential changes so it reloads the file.

## Compose the integration modules

| Module | Connect an existing system | Interface and boundary |
| --- | --- | --- |
| Workflow enforcement | An agent tool adapter, orchestrator, or job runner | Ingestion role calls gates, claims, and outcomes. The adapter freezes the request bytes, requires a fresh claim, enforces the side-effect boundary, and handles retries. |
| Responsible scaling | An internal release process or change-management service | Operator role publishes scoped policies, action controls, and digest-bound approvals. |
| Continuous validation | An evaluation suite or CI release job | Verifier role submits a verdict and evidence reference for the current policy version. Your evaluator owns the checks. |
| Incident operations | The Canary dashboard or an existing incident console | Operator and verifier APIs expose readiness and triage. Your automation can poll the operations API and sync incidents with its case management system. |
| Independent evidence | An audit job or archive pipeline | Optional auditor role can only export the journal. Set a distinct `CANARY_AUDITOR_KEY` to delegate read-only export without assigning a review or operator role. |

Teams can begin by validating a single sandbox workflow, add enforcement at that workflow’s tool boundary, then connect an independent evaluator and evidence pipeline. Live admission requires configured policy, required validation, and an action control even when the dashboard is disabled.

### Node client

Install the tarball into the adapter’s project with `npm install /path/to/canary-assurance-VERSION.tgz`, or use the [agent SDKs](sdk.md) in `packages/sdk` and `python/`. Any other language can use the [HTTP contract](integration.md).

```js
import { createCanaryClient } from 'canary-assurance/client';

const canary = createCanaryClient({
  baseUrl: process.env.CANARY_URL,
  key: process.env.CANARY_INGEST_KEY,
});

// attempt carries the reserved ID, deployment scope, action name, tier, and approvalRef if required.
// actionBytes are the exact request bytes to dispatch.
const { actionDigest, expiresAt } = await canary.admit(attempt, actionBytes);
if (!(Date.parse(expiresAt) > Date.now())) throw new Error('Claim expired before dispatch');
// Record the actual start time and dispatch the same bytes once using attempt.id for idempotency.
// Queue canary.report({ ...attempt, actionDigest, agent, occurredAt, outcome }) for durable delivery.
```

Create separate clients for evaluation (`submitValidation`) and audit export (`exportEvidence`) with their own keys. The client stops on a denied, expired, or ambiguous admission response. The adapter owns actual dispatch, time checks, and outcome delivery.

The current service is single-instance and single-workspace. Enterprise SSO, tenant isolation inside one process, highly available storage, and direct vendor connectors are architecture extensions. Teams can deploy separate instances and credentials for isolated environments today. See [architecture](architecture.md) and [operations](operations.md).


## Reproduce a release

From a clean checkout at the chosen commit, run `sh scripts/package-release.sh /path/to/new-output-directory`. The output directory must be new. It receives the Node package, Docker Compose source archive, a `RELEASE` manifest with the exact Git revision, and checksums. Run `sha256sum -c SHA256SUMS` in that directory before distributing the artifacts.
