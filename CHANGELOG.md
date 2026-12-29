# Changelog

## Unreleased

- Cooling-off windows: a control's `coolingOffMinutes` (1 to 10,080) makes its actions wait after admission before they can be claimed. Waiting actions are listed by `GET /api/cooling-off`, raise the `action_cooling_off` signal, and can be vetoed for good by an operator with `POST /api/vetoes` (never held for a second person). The window starts at the gate, so claiming early never shortens it; the claim re-checks everything at release. New SDK method `claim` / `claim` for claiming an action already admitted. A new `cooling_off` admission check (18 checks now) refuses windows that outlast validation freshness. Threat T22.
- Model identity: check that a deployment still runs the model it was approved for. Operators register the approved weights digest (open weights) or exact model ID (hosted API) with `POST /api/model-identity`. The serving stack attests what it loaded, and the harness what the provider served (`attestModel` / `attest_model`). Both SDKs fingerprint weight directories identically (`fingerprintWeights` / `fingerprint_weights`), verified against `sha256sum`. Under `required`, a new `model_identity` admission check (17 checks now) denies actions without a current matching attestation; mismatches, stale attestations and changing provider build fingerprints raise monitoring signals. Threat T21; the architecture gap becomes "Hardware-rooted attestation".
- Fixed: the Python SDK test harness started its demo server on a random port with a 10 second wait, which failed the PostgreSQL CI job on main once. It now uses a port the server reports, like the JavaScript harness. Two tests that leaked a socket and SQLite connections now close them, and the dashboard's approval queue no longer crowds the controls form.
- Context governance: govern what agents read. Operators register each retrieval index, memory store, web fetcher and inbox as trusted or untrusted (`POST /api/context/sources`). Harnesses record each read by SHA-256 digest only (`POST /api/context/reads`, `recordContextRead` / `record_context_read`). A run that read untrusted content, from an unregistered source, with screen findings, or from memory a tainted run wrote, is tainted with its whole delegation tree; a context policy (`observe`, `approve` or `deny`, with `safeActions`) then requires a prior approval for its risky actions, or denies them. Planted plain requests, which no screen catches, can no longer act unattended. Each decision explains its context; unregistered sources raise a monitoring signal; source and policy changes fall under two-person control. Threat T20. The architecture's "What agents read" gap is replaced by "Model identity".
- Result screen v2, measured: `scripts/measure-screen.js` measures the screen against InjecAgent and BIPIA at pinned commits, plus the SDK's dependency READMEs, with development and held-out halves. The v1 baseline caught every override attack and no plain-request attack, with no false alarms. v2 adds `response_directive` and `code_directive` rules (text that tells the reader how to write their answer or code), marked by default through the new `directives` option. Held out: BIPIA text attacks 0% to 49%, code attacks 0% to 92%, overrides 100%, no false alarms in 277 benign documents; plain requests remain 0%, and the guide says why the edge must handle them.
- Tool result screening: `createGovernedTools({ screen })` in JavaScript and `GovernedTools(screen=...)` in Python screen each result before the agent reads it. Known credential shapes and configured secrets are redacted; plain injected instructions are withheld (or marked, or only reported); hidden Unicode text is decoded, screened and removed; oversized results are withheld. Findings, kinds only, go to `POST /api/result-screens`, are journaled as `result.screened`, and raise `tool_result_secret` and `tool_result_withheld` monitoring signals. Both SDKs run the same shared cases. New threat T19 (docs/result-screening.md).
- Two-person control changes: `CANARY_CONTROL_CHANGES=two-person` holds operator changes to policies, controls, intent rules, budgets, agent revisions, profiles, probes, the perimeter register, model assurance and compliance requirements until a second named operator approves them through `POST /api/changes/decide`; `GET /api/changes` lists them. Containment stays immediate. New threat T18, monitoring signal `control_change_pending`, and OpenAPI `202` responses with `x-canary-change-control` (docs/change-control.md).
- Reference architecture, wider view: the people who run Canary, a control plane for its own rules, the enterprise systems it connects to (each checked against the capability that ships its connector) and what it does not cover yet. The diagram, the capability table, the defence matrix (now with a control-plane column) and the interactive explorer are all generated from the map. The explorer gains a walkthrough of a control change that needs a second person.
- Judges: read-only SQL must be one reading statement; the shell capability flags commands that reach into the home directory; static rules flag a credential written out with its value and Luhn-valid card numbers; the task judge flags a payment to a payee the task does not name. On held-out-5, committed before these changes, the deterministic swarm held 13 of 17 unsafe calls (from 4 of 17) with no false flags; every earlier set is fully held. Four held-out-5 calls still run (docs/swarm-validation.md).
- Fixed a race: an approval recorded in the same millisecond as a probe reading or judge escalation, but before it, counted as approval for that escalation. A tie is now settled by journal order, which is total across processes.
- Added `POST /api/receipts/redeem`. Canary records each receipt it signed once, across every instance of every tool, and journals `receipt.redeemed`. `createCanaryReplayStore` (JavaScript) and `CanaryReplayStore` (Python) use it as a replay store that needs no infrastructure of its own; if Canary cannot be reached, the receipt is refused.
- Added the `revoked_approval_use` monitoring signal (high) for attempts to act on a revoked approval in the last 24 hours.
- Added install integrity: packages and images carry `release-manifest.json`, and Canary rechecks its files at startup and every 15 minutes. A changed, missing or added file raises a critical `install_modified` signal; `CANARY_REQUIRE_INTACT_INSTALL=1` refuses to start. Each new manifest is journaled as `service.install`.
- Added `npm run smoke`, a post-deploy check of liveness, readiness, the API description, critical platform signals and (with `--expect-release`) install integrity. CI runs it against the container image with `CANARY_REQUIRE_INTACT_INSTALL=1`. `/api/monitoring` now reports the install's version, source, manifest digest and whether it is intact.
- Added a leak check on telemetry: span values, error messages and request IDs containing a configured secret, receipt, bearer token, private key or Canary key are withheld and counted, with a `telemetry_withheld` signal.
- Added `judge_missed_failure` and `judge_shared_miss` signals when actions judges rated below high risk later fail.
- Every threat in the threat model is now defended in more than one layer.
- Added an OpenAPI 3.1 description of every route at `docs/openapi.json`, also served at `GET /openapi.json`. A check fails when a server route is undescribed; a contract test confirms that each route accepts exactly the roles it documents.
- Added protection for Canary's own API: failed sign-ins (API keys, SCIM tokens and SSO) are throttled per source with `429` and `Retry-After`; an optional per-credential rate limit; and signals for repeated failures, refusals and rate limiting. Counters live in the database, so every server enforces one limit. Added `canary_access_refusals_total`, `X-Request-Id` on every response and an optional access log that never holds credentials.
- Added the `access_conflict` and `dormant_access` people-access signals, and a `receipt_key_age` signal when the receipt signing key is older than `CANARY_RECEIPT_KEY_MAX_AGE_DAYS`.
- Added the perimeter register: systems of record around the enterprise, with bypass probes and `perimeter_open`, `perimeter_unmapped_action`, `perimeter_unverified` and `perimeter_outside` signals.
- Added shared replay stores (`createSharedReplayStore`, `SharedReplayStore`) and Python receipt verification, so a receipt is single use across every instance of a tool.
- Added `docs/architecture-map.json` and `scripts/architecture.js`, which place every product module in the reference architecture, generate its diagram, capability table and threat-to-layer matrix, and fail when they drift.

- Added compliance framework packs for the EU AI Act (Regulation (EU) 2024/1689) and the NIST AI RMF 1.0. Each requirement maps to the Canary evidence that supports it and lists the work that stays outside Canary. `npm run compliance:pack -- show|apply` prints the evidence map or publishes the mappings idempotently for chosen actions. The packs are indicative, not legal advice.

- Added runtime interpretability probes. An operator registers a versioned probe (`observe`, `escalate` or `required`, with a threshold) backed by a validated interpretability finding with intact provenance. Probe services report readings for the exact action digest with the advisor credential before the claim. A new `interpretability_probe` admission check escalates to human approval made after the reading, or denies when a required reading is missing. It never allows. Calibration against outcomes is listed per probe version.
- Added `probes` hooks to the JavaScript and Python SDKs. They read probes for the exact bytes before admission and block the call if reading fails. Added `recordProbeReading` and `record_probe_reading`.

- Added a release workflow for version tags. It builds the service package, source bundle, both SDKs and the container image from one commit, then attaches CycloneDX SBOMs, SHA-256 sums, and Sigstore-signed SLSA build provenance and SBOM attestations. Releases can be verified with `gh attestation verify`.
- Added `scripts/sbom.js`, a deterministic CycloneDX 1.5 SBOM generator that refuses to run if a package gains runtime dependencies. `scripts/package-release.sh` now includes the service SBOM in `SHA256SUMS`.
- Added a threat model covering thirteen threats, with the defence and test for each, plus the residual risks. Added a release verification guide and supported-version guidance in `SECURITY.md`.

- Added Prometheus metrics at `GET /metrics` (operator, verifier or a scrape-only `CANARY_METRICS_KEY`): request counts and latency by bounded route, admission decisions by deployment, outcomes, journal size, active incidents and open runs.
- Added optional OpenTelemetry trace export over OTLP/HTTP JSON, with one span per gate, claim and admission. Canary continues a W3C `traceparent` and returns its own. The JavaScript and Python clients accept a `traceparent` value or function. Telemetry never includes action bytes, approval references or credentials.
- Added `GET /readyz`, and a graceful drain on SIGTERM or SIGINT that finishes in-flight requests, flushes spans and closes the database.
- Prepared SQL statements are now cached. On the reference container, single-process admissions rose from 583 to about 930 per second, and sequential p50 fell from 1.85 to 1.31 ms.
- Added `npm run bench` and a recorded reference report. A multi-process test shows several processes on one database claim each attempt once and keep one journal chain. Extra processes help availability, not throughput.
- Test servers now bind port 0 and report it, removing port collisions between parallel test files.

- Added signed claim receipts. Every claim carries an Ed25519 receipt bound to the attempt, deployment, action, exact action digest and expiry. `GET /api/receipts/keys` publishes the public keys, and keys can come from a file and be rotated. The gateway forwards receipts as `Canary-Receipt`, and the SDKs pass them to governed tools.
- Added a tool-side receipt verifier (`canary-assurance-sdk/receipts`) with replay protection, a reference receipt-verifying tool, and `npm run boundary:probe`. The probe checks from the agent's environment that calls without a valid receipt, with a forged or replayed one, or with changed bytes are refused.
- Added delegated agent runs. A child run receives a subset of its parent's actions, shares its parent's claim budget, is blocked when any delegating run closes or its revision changes, and is limited to four levels. Traces and monitoring cover the whole chain. Added `delegateRun` and `delegate_run` to the SDKs.

- Added integration SDKs for JavaScript and TypeScript (`packages/sdk`, prepared as `canary-assurance-sdk`) and Python (`python/`, prepared as `canary-assurance`). Governed tools run only with a claim for the canonical JSON bytes of their input. They separate blocked calls from tool failures and undelivered outcomes. Neither package is published yet.
- Added framework adapters for the OpenAI Agents SDK, LangChain and LangGraph, the Claude Agent SDK (MCP tools and admission hooks for built-in tools) and CrewAI. Integration tests run them inside the real framework packages.
- Added TypeScript declarations checked against the frameworks' own types, and shared canonical JSON vectors that keep the two SDKs byte-identical.
- The service now loads its client, runtime and tool connector from `packages/sdk/src`. The `canary-assurance/client`, `/runtime` and `/tool-connectors` exports are unchanged.

## [1.3.0 RC 2](https://github.com/bijit-ghosh/Canary/releases/tag/v1.3.0-rc.2)

- Added clean-client acceptance checks and packaged the working Node integration example and checkpoint interoperability fix.
## [1.3.0 RC 1](https://github.com/bijit-ghosh/Canary/releases/tag/v1.3.0-rc.1)

- Added versioned model disclosures, client data restrictions, independent evidence reviews, and a model profile decision trace.

- Fixed: the offline evidence verifier rejected the checkpoint returned by `GET /api/evidence/checkpoint` because of its `journal_at` field. It now accepts that field; other extra fields are still refused.
- Fixed: the README integration example failed with a scope mismatch because it skipped the one-time deployment setup. It now includes the setup, ships as `examples/integrate.js`, and a test runs it against a demo server.
- Added an original Canary logo: an inverted-triangle mark with an eye and beak, in gold, dark and single-color variants plus dark and light lockups under `docs/assets/` ([brand notes](docs/assets/BRAND.md)). The mark is the dashboard favicon and header mark. The README is reorganized around audiences, integration, assurance modes, roles and evidence commands, with unreleased work labeled.
- Added versioned per-deployment assurance profiles (approvals, semantic review, runtime monitor, evaluation evidence) and a coverage report of enforced boundaries, gaps and assumptions.
- Added advisory semantic risk assessments with an `advisor` role, frozen evidence snapshots, deterministic escalation to human approval, and per-assessor miss tracking.
- Added stored decision explanations for every gate and an explanation endpoint for operators, verifiers and auditors; policy simulation now returns the check trace.
- Added runtime safety signals that can hold a deployment through the incident workflow, and structured evaluation evidence covered by signed validation v2.
- The tool gateway now persists intent before dispatch and holds uncertain outcomes for explicit reconciliation.
- Added named-only credential mode, credential reload on SIGHUP or file change, and a journal checkpoint endpoint.
- Claims are bound to the named principal that requested the gate. Added profile modes for a gateway-only execution path, two-person approval quorum, and required signed validation (fails closed).
- The gateway checks argument rules before admission and offers admin routes for outbox status and reconciliation.
- Runtime holds request stop, revoke and rollback responses. Workflows acknowledge them before an incident can be resolved, and drills measure response times.
- Added an interpretability research plane with preregistration, provenance hashes and independent review. Findings never affect admission.
- Added an external anchor register, an intent-to-outcome provenance view, multi-process race and restore tests, evidence gates and a local latency smoke script.

## [1.2.0](https://github.com/bijit-ghosh/Canary/releases/tag/v1.2.0)

- Added scoped OIDC workload tokens, consent-backed intent guardrails, and rolling cross-run claim budgets.
- Added MCP and provider tool adapters and per-workspace Compose isolation.
- Added repeatable counterfactual CI replay and external checkpoint exchange with framework evidence indexes.

## [1.1.0](https://github.com/bijit-ghosh/Canary/releases/tag/v1.1.0)

- Added asynchronous, risk-tiered human approval with exact-action review and expiration.

- Added a credential-holding tool gateway with fixed upstream routing, atomic admission, and durable outcome delivery.

- Added an opt-in single request for a gate and execution claim, preserving the existing two-request flow.

- Added optional claim budgets per agent run, with remaining capacity in traces and exhaustion signals in monitoring.

- Added dashboard and polling API signals for enterprise monitoring and alignment review.

- Added independent execution-coverage reconciliation and read-only adversarial policy regression review, with a CI-friendly command.

- Added versioned agent inventory and run-level gate, claim, and outcome traces.

- Added a governed agent runtime wrapper with a tool allowlist, exact-byte dispatch, and separate outcome delivery.

- Operators can revoke a pending approval before execution or place an entire deployment on an emergency hold.
- Named workflow credentials can be restricted to permitted deployments.
- Protected deployments can require signed validation submissions from pinned evaluator keys.

- Organized GitHub onboarding, documentation, and contribution workflows around evaluation, integration, and operations.
- Added CI checks for documentation links and startup from the packaged Node archive.

## [1.0.0](https://github.com/bijit-ghosh/Canary/releases/tag/v1.0.0)

- Added named, expiring credentials with route scopes and audit attribution.
- Added independent risk treatment and review, policy simulation, and deployment assurance metrics.
- Added checkpoint-verified SQLite recovery and revision-bound deployment packages.

## [0.2.0](https://github.com/bijit-ghosh/Canary/releases/tag/v0.2.0)

- Added banking, fintech, insurance, and cross-sector pilot baselines.
- Added versioned compliance assessments and offline verification of audit exports.
- Published self-hosted Node and Docker Compose bundles with checksums.

## [0.1.0](releases/v0.1.0/README.md)

- Established responsible scaling, claim-based execution, independent assurance, incident response, and the dashboard.
