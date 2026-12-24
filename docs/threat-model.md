# Threat model

This model covers the Canary service, its tool gateway, the JavaScript and Python SDKs, and the release pipeline. It describes the defences Canary has now, the tests that exercise them, and the risks that remain. Review it when a trust boundary changes and at least once per release.

## What Canary protects

| Asset | Why it matters |
| --- | --- |
| Admission decisions | A wrong `allow` lets an agent take an action its operators did not authorize |
| Execution claims and receipts | A forged, replayed or reused authorization lets one approval cover other actions |
| The hash-chained journal | It is the audit evidence; silent edits would defeat accountability |
| Role credentials (operator, verifier, ingest, auditor, metrics) | Each role can change or read a different part of the system |
| Receipt signing key | Whoever holds it can mint receipts that tools accept |
| Policy, validations, controls and agent revisions | They define what may be admitted |
| Telemetry | It could leak action content or identifiers if it carried them |

## Trust boundaries

1. **Agent → adapter or gateway.** The agent and its model are untrusted. They can request any action with any arguments.
2. **Adapter or gateway → Canary.** Trusted integration code holds the ingest credential.
3. **People and evaluators → Canary.** Operators configure, verifiers attest evidence, auditors export. These roles are kept separate.
4. **Canary or gateway → tool.** The side-effect boundary. Canary cannot see this network path.
5. **Canary → telemetry collectors and alert webhooks.** Outbound only.
6. **Repository → release artifacts.** The build pipeline and its dependencies.

## Threats and defences

| # | Threat | Defence | Evidence |
| --- | --- | --- | --- |
| T1 | An agent calls the tool directly and skips Canary | The tool verifies the signed claim receipt for the exact bytes and refuses calls without one. The gateway holds the tool credential, so the agent never sees it. The boundary probe tests this from the agent's environment. A probe that finds a system open raises a critical monitoring signal, and coverage reconciliation finds actions in a system of record that have no claim. | `test/receipts.test.js`, `test/gateway.test.js`, `test/perimeter.test.js`, `test/coverage.test.js`, [tool boundary](tool-boundary.md) |
| T2 | An admitted action is executed with different arguments | The claim and receipt bind the SHA-256 of the exact action bytes. Runtimes dispatch only those bytes. | `test/action-boundary.test.js`, `test/runtime.test.js`, `test/receipts.test.js` |
| T3 | One authorization is replayed or claimed twice | Claims are single-use and expire after five seconds. Receipts are single-use per verifier. Several processes on one database still claim once, on SQLite or on PostgreSQL across hosts, through a per-workspace write lock. | `test/atomic-admission.test.js`, `test/multi-process.test.js`, `test/postgres.test.js`, `test/receipts.test.js` |
| T4 | An agent escalates authority by delegating to another agent | A delegate's actions must be a subset of its parent's. Budgets are shared up the chain, depth is limited, and closing or changing a parent revokes the chain. An exhausted run budget raises a monitoring signal. | `test/delegation.test.js`, `test/agents.test.js` |
| T5 | A model judge or advisor is manipulated into approving | Advisors can only escalate or deny. They never allow. Escalations need digest-bound human approval. Afterwards, monitoring flags each judge that rated a failed action low or medium risk, and raises a high signal when every judge on an action missed it, which points to content written to mislead them all. | `test/advisory-isolation.test.js`, `test/assurance-modes.test.js`, `test/assurance-modes.test.js` |
| T5b | A probe service reports false readings, or a weak probe is deployed | Probes need an independently validated finding with intact provenance, readings need the advisor credential, and probes can only deny or escalate. Calibration against outcomes is reported per version. | `test/probes.test.js` |
| T6 | An approval is reused for a changed action, or after revocation | Approvals are bound to the action digest. Revoking an approval blocks its event ID at admission and claim. A quorum of two distinct reviewers is optional. An attempt to act on a revoked approval raises a high-priority signal. | `test/approval-revocation.test.js`, `test/approval-queue.test.js` |
| T7 | A stolen or over-broad credential is misused | Roles are separate, and named credentials can carry route allowlists, deployment scopes and expiry. Keys are compared as SHA-256 digests in constant time. OIDC workload identity avoids static keys. A source that keeps failing authentication is throttled, and a credential that keeps hitting routes or deployments outside its scope raises a high-priority signal. | `test/access-guard.test.js`, `test/identity.test.js`, `test/identity-rotation.test.js`, `test/oidc.test.js`, `test/deployment-scope.test.js` |
| T8 | Someone edits or deletes journal history | Each entry hashes the previous one. Checkpoints and external anchors let auditors detect rewrites offline, and recovery verifies restored databases. | `test/evidence.test.js`, `test/recovery.test.js`, [evidence verification](evidence-verification.md) |
| T9 | Admission continues during an incident or on stale evidence | Incidents, pauses and validation freshness are checked at gate and again at claim. Runtime-monitor holds can block new admissions. | `test/safety.test.js`, `test/emergency-hold.test.js`, `test/runtime-monitor.test.js` |
| T10 | Receipts are forged after the signing key leaks | `CANARY_RECEIPT_KEY_FILE` keeps the key out of the database. Rotation publishes the old public key only until its receipts expire. Receipts last at most five seconds. A signing key older than `CANARY_RECEIPT_KEY_MAX_AGE_DAYS` (90 by default) raises a signal to rotate it. | `test/receipts.test.js`, `test/access-guard.test.js`, [keys](tool-boundary.md#keys) |
| T11 | Telemetry leaks sensitive content | Metric labels and span attributes are limited to route templates, names, decisions and Canary-written reasons. Action bytes, approval references and credentials are never included. As a last check, any span value, request ID or log value containing a configured secret, a receipt, a bearer token, a private key or a token that is a Canary key is withheld, counted in `canary_telemetry_withheld_total`, and raised as a monitoring signal. | `test/telemetry.test.js`, `test/telemetry.test.js` |
| T12 | Request floods or oversized bodies | JSON bodies are capped at 16 KiB, the tool gateway caps its input, and claims expire quickly. `CANARY_RATE_LIMIT_PER_MINUTE` caps each credential across every instance on the workspace, and answers 429 with `Retry-After`. Volumetric floods still belong to the ingress proxy. | `test/gateway.test.js`, `test/access-guard.test.js` |
| T13 | A tampered release or dependency | The service and SDKs have no runtime package dependencies. Releases carry SHA-256 sums, CycloneDX SBOMs, Sigstore build provenance and SBOM attestations. npm and PyPI publishing use trusted publishing without long-lived tokens. Each package and image carries `release-manifest.json` with the SHA-256 of every file the service runs. Canary rechecks its files at startup and every 15 minutes, raises a critical signal for any file changed, missing or added, journals each manifest it runs from, and with `CANARY_REQUIRE_INTACT_INSTALL=1` refuses to start. | `test/sbom.test.js`, [release verification](release-verification.md), `.github/workflows/release.yml`, `test/integrity.test.js` |
| T14 | A person keeps access after leaving, or holds two conflicting roles | SCIM deactivation, deletion or a group change ends access at the next request, because every session request is checked against the directory. A person in two role groups gets no access. `GET /api/access/review` lists roles, conflicts and sessions. Monitoring raises a high-priority signal for a role conflict, and a medium one for access unused for `CANARY_DORMANT_ACCESS_DAYS` (90). | `test/scim-sso.test.js`, [people and SSO](sso.md) |
| T15 | A sign-in is forged, replayed or planted | PKCE, single-use state and nonce, pinned ID-token keys with exact issuer and audience, refusal of unverified email, and a browser-binding cookie against login CSRF. Session tokens travel in the URL fragment and as bearer tokens, never as cookies. Refused sign-ins and wrong SCIM tokens count toward the same per-source throttle as wrong keys. | `test/scim-sso.test.js`, `test/access-guard.test.js` |
| T16 | An enterprise system is reachable without Canary, and nobody knows | The perimeter register lists each system with probe evidence that it refuses calls without a pass. Open, unverified and outside systems, and actions admitted for no registered system, raise monitoring signals. | `test/perimeter.test.js`, [perimeter](perimeter.md) |
| T17 | A receipt is replayed against another instance of the same tool | A shared replay store records each receipt ID atomically across every instance, in JavaScript and Python. Tools without a store of their own can redeem receipts at Canary, which checks its own signature and expiry, records each receipt once and journals the redemption. | `test/receipts.test.js`, `python/tests/test_receipts.py`, [tool boundary](tool-boundary.md) |
| T18 | One operator weakens the controls alone | With `CANARY_CONTROL_CHANGES=two-person`, changes to policies, controls, intent rules, budgets, agent revisions, profiles, probes, the perimeter register and compliance requirements wait for a second named operator; the proposer cannot approve. The journal names both people, waiting changes raise a monitoring signal, and containment stays immediate. | `test/change-control.test.js`, [change control](change-control.md) |
| T19 | A tool result carries a credential or a planted instruction back to the agent | Governed tools in both SDKs screen each result before the agent reads it: known credential shapes and configured secrets are redacted, plain instructions aimed at the model are withheld (or marked), and hidden text is decoded, screened and removed. Findings, kinds only, are recorded against the claimed attempt and raise monitoring signals. Reworded instructions can still pass, so the edge decides every next action. | `packages/sdk/test/result-screen.test.js`, `python/tests/test_screen.py`, [result screening](result-screening.md) |

## Residual risks

- **Tools that do not verify receipts.** For those tools, exclusivity depends on network controls and on keeping the credential away from the agent. Canary cannot see an individual direct call. The [perimeter](perimeter.md) probe shows whether one is possible, and [coverage reconciliation](coverage-review.md) finds actions in a system of record that have no claim.
- **A compromised ingest integration.** Trusted adapter code that holds the ingest key can request admission for any action its scope allows. Scope ingest credentials narrowly, and use per-gateway principals.
- **Collusion between roles.** An operator and a verifier who collude can approve changes together. Role separation detects mistakes and single bad actors, not coordinated insiders. The journal records who did what.
- **Semantic harm within an allowed action.** Canary decides whether an action may run, not whether its content is wise. Advisory review and human approval reduce this risk; they do not remove it.
- **Single host.** SQLite keeps the journal on one host. Losing it without a backup loses evidence after the last backup. See [recovery](recovery.md). With [PostgreSQL storage](postgres.md), durability and failover are the database deployment's.
- **Database administrators.** Whoever can write to Canary's database or schema can change state, including SQLite files and PostgreSQL tables. The hash chain and external checkpoints detect changes to recorded history but do not prevent them. Give the Canary database role to Canary alone, use `sslmode=verify-full`, and keep checkpoints outside the database.
- **Not yet independently assessed.** No external penetration test or audit has been performed. This model is the maintainers' own analysis.

## Keeping this model current

Add a row when you add a trust boundary, a credential type or a way to admit actions. Link the test that exercises the defence. Remove a residual risk only when a defence and its test exist.
