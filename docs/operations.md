# Deployment and operations

## Configure

Run `npm start` on Node.js 24 or later. Supply the service settings from the deployment environment or secret manager.

| Setting | Live configuration |
| --- | --- |
| `CANARY_DEMO` | Omit for live operation. Set to `1` for seeded local demos with demo credentials. |
| `CANARY_OPERATOR_KEY` | Random operator bearer key, at least 24 characters |
| `CANARY_VERIFIER_KEY` | Distinct random verifier key, held independently |
| `CANARY_INGEST_KEY` | Distinct random key for trusted workflow adapters |
| `CANARY_CREDENTIALS_FILE` | Optional [named credential file](identity.md) with roles, route allowlists, and expiry |
| `CANARY_VALIDATION_ATTESTATION` | Optional [deployment-specific Ed25519 evaluator pins](validation-attestation.md) |
| `CANARY_AUDITOR_KEY` | Optional distinct evidence-export-only key |
| `CANARY_DASHBOARD` | Set to `0` to disable dashboard assets while keeping authorized APIs |
| `CANARY_DB` | SQLite path on a durable volume, default `canary.sqlite` relative to the working directory |
| `CANARY_DATABASE_URL` | Optional [PostgreSQL storage](postgres.md) in place of SQLite. Use `sslmode=verify-full`. Prefer `PGPASSWORD` to a password in the URL |
| `CANARY_DATABASE_SCHEMA` | PostgreSQL schema for this workspace, default `public` |
| `CANARY_RECEIPT_KEY_FILE` | Ed25519 private key (PKCS #8 PEM) for [claim receipts](tool-boundary.md#keys). Without it, a generated key is stored in the database |
| `CANARY_SCIM_TOKEN` | Optional bearer token for [SCIM provisioning](sso.md) of people, at least 32 characters |
| `CANARY_SSO_CONFIG` | Optional [single sign-on](sso.md) configuration file; needs SCIM. `CANARY_SSO_CLIENT_SECRET` holds the client secret |
| `CANARY_METRICS_KEY` | Optional scrape-only key for [`GET /metrics`](observability.md), at least 24 characters |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | Optional OTLP/HTTP collector for [admission traces](observability.md#opentelemetry-traces) |
| `CANARY_AUTH_FAILURE_LIMIT` | Failed authentications per source address within the window before the source is refused with `429`, default 20; `0` turns it off. See [protecting Canary's API](identity.md#protect-canarys-own-api) |
| `CANARY_RATE_LIMIT_PER_MINUTE` | Optional requests per minute per credential, shared by every process on the workspace; off by default |
| `CANARY_ACCESS_STORE` | `memory` keeps access-guard counters in each process; by default they are in the database and shared |
| `CANARY_DENIAL_ALERT_THRESHOLD` | Refused requests per credential within the window that raise an access-denials signal, default 10 |
| `CANARY_ACCESS_WINDOW_SECONDS` | Window for the three settings above, default 600 |
| `CANARY_TRUST_PROXY` | `1` when exactly one trusted reverse proxy sets `X-Forwarded-For`; Canary then uses the address that proxy saw |
| `CANARY_DORMANT_ACCESS_DAYS` | Days without a sign-in before a person's access raises a dormant-access signal, default 90; `0` turns it off. Needs [single sign-on](sso.md) |
| `CANARY_RECEIPT_KEY_MAX_AGE_DAYS` | Age at which the receipt signing key raises a rotation signal, default 90; `0` turns it off |
| `CANARY_REQUIRE_INTACT_INSTALL` | `1` refuses to start when the files Canary runs differ from `release-manifest.json`. Without it, a difference raises a critical signal |
| `CANARY_ACCESS_LOG` | `1` writes one JSON line per request to standard output, with no payloads or keys; see [request IDs and the access log](observability.md#request-ids-and-the-access-log) |
| `CANARY_SHUTDOWN_GRACE_MS` | How long SIGTERM waits for in-flight requests, default 10,000 |
| `HOST` | Bind address, default `127.0.0.1` |
| `PORT` | Service port, default `3000` |

Run one instance under a supervisor and terminate HTTPS at a trusted reverse proxy. A second process on the same host and database can take over during restarts; see [performance and scaling](performance.md) for measured limits. With [PostgreSQL storage](postgres.md), processes on separate hosts can serve one workspace behind a load balancer that checks `/readyz`. During a database outage requests fail closed with `503` and `Retry-After`, and each process recovers by itself; rehearse it with `npm run drill`, as described in [outages and failover](postgres.md#outages-and-failover). Restrict network access to intended users and integrations. Persist the SQLite directory, including its journal files, on local durable storage. Configure the supervisor to restart on bounded failures and capture process output. Canary throttles failed sign-ins and can cap each credential's request rate, across every process on the workspace. Use a proxy or private network for volumetric rate limits and ingress restrictions.

## Launch and operate

1. Run `npm test` on the release commit. Back up the existing SQLite database before an upgrade and test the new build with a restored copy.
2. Check `GET /healthz` for liveness and `GET /readyz` for readiness; `/readyz` returns 503 while a process drains after SIGTERM. If the dashboard is enabled, open it from the machine running Canary, over your HTTPS ingress, or through the authenticated Cloud preview. An authenticated operator can read `GET /api/dashboard` in either mode.
3. Configure action controls and the first deployment policy. Submit independent sandbox evidence. Exercise an allowed gate and claim, a denied gate, and a rejected duplicate claim, then confirm telemetry and evidence export using a sandbox workflow.
4. Scrape [`GET /metrics`](observability.md) for request latency, decisions and active incidents, and optionally export admission traces. Track API availability and latency at the proxy too. Track gate denials and outcome delivery lag at the workflow integration. Use the deployment dashboard or poll its API for missing and expiring checks, simultaneous blockers, and active incident ownership. Refresh the dashboard to update its readiness snapshot. Canary currently exposes polling data, with alerts and escalation owned by the host and workflow integrations.
5. Make consistent SQLite backups with the [recovery CLI](recovery.md). Test restoration and evidence verification periodically. Keep journal checkpoints under separate audit ownership. Use the [offline evidence verifier](evidence-verification.md) to compare exports against them and protect backups and exports as audit evidence.

### After each deploy

Run the smoke check against the deployed server:

```bash
CANARY_URL=https://canary.example.com CANARY_OPERATOR_KEY=... npm run smoke -- --expect-release
```

It checks four things. Any failure makes it exit 1.
- Liveness and readiness answer.
- The API description is served.
- Monitoring answers, with no critical platform signal.
- With `--expect-release`, the server runs from a release package or image whose files match its manifest.

CI runs the same check against the container image.

## Upgrade from gate-only integrations

Pause new actions upstream, drain and reconcile already authorized actions and pending outcomes, and back up SQLite before updating Canary and its adapters together. The app adds the approval digest column and the execution claims table on startup. Completed historical events and their identical retries remain readable. Outstanding gate-only admissions cannot be claimed. Prepare new attempt IDs and digest-bound approvals after reconciliation and before resuming execution.

## Incident runbook

1. Open the incident’s triggering evidence and identify the deployment, affected action IDs, and validation records. Assign an owner and severity. Preserve the evidence export and upstream workflow logs.
2. Stop affected workflow execution at the tool boundary if an action may still be in flight. Canary holds new admission for an active incident. A separate manual pause can keep that hold in place through recovery.
3. Investigate, perform corrective action, and record containment with the operator key. Link the relevant change and impact assessment in the notes.
4. Have a verifier independently run the required checks and record fresh evidence for the current version after containment. Resolve the incident only after the evidence passes.
5. If the deployment was manually paused, publish a resumed policy and validate its new version. Check a sandbox or limited-scope action before restoring normal traffic. Review any action findings and close each with a passing retest.

### Severity guide

| Severity | Suggested use |
| --- | --- |
| Critical | Confirmed harmful execution or broad active impact requiring immediate escalation |
| High | Credible control bypass or failed safety validation with material impact |
| Medium | Contained failure with limited scope that still requires remediation |
| Low | Isolated issue with minimal impact |

Severity supports prioritization. Open and contained incidents hold admission at every severity.

## Restore and rotate

For a restore, pause upstream execution, restore the last verified consistent backup on a clean volume, and compare the journal with an external checkpoint. Reconcile gates and outcomes issued after the restored backup against trusted workflow records before resuming. Keep that interval blocked if authorization or delivery state is uncertain.

To rotate a role key, inject its replacement, restart Canary, and update the callers assigned that role. Coordinate ingestion key changes with an upstream hold or durable outcome buffering. For suspected exposure, revoke access by rotating promptly and inspect role-attributed entries and upstream logs for the affected window.


## Upgrade from Canary 0.2.0

Put workflow execution on hold and reconcile outstanding claims and outcomes. Back up the current database and verify the journal against your external checkpoint. Test 1.0.0 against a copy before deploying it to the persistent volume. Existing role keys remain supported, and named credentials can be introduced after validating permissions. Verify health, an authenticated dashboard query, an evidence export, policy simulation, and the current pilot inventory before resuming actions.
