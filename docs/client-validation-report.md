# Canary 1.3.0 RC 2 · New-client validation report

**Sandbox acceptance passed.** Canary started on fresh Docker Compose and native Node installations, processed a governed workflow, and produced evidence that could be verified after restart and restore. The Compose sandbox was left running for review. This result covers the tested sandbox and synthetic workflow.

## Results

| Check | Result | Evidence |
| --- | --- | --- |
| Published RC 1 baseline | Pass with a confirmed defect | Downloaded the four published files. Checksums, the Node quickstart, Docker build, and the governed action passed. The offline verifier rejected the checkpoint returned by the same version of the service. |
| RC 2 packages | Pass | The Node archive, Compose source archive, and release manifest matched the generated SHA-256 checksums. |
| Docker Compose installation | Pass | A new project built the image and created a fresh network and named volume. The container reported healthy and `/healthz` returned `{"status":"ok"}`. |
| Native Node and SDK | Pass | The extracted package started on Node 24. The same client check succeeded against a fresh native database. An offline npm install into an empty adapter project resolved and imported the public SDK. |
| Browser access and roles | Pass | Chromium signed in with a fresh sandbox operator credential and rendered the dashboard. Anonymous dashboard API access and auditor access to the operator dashboard were denied. |
| Governed action | Pass | Missing model review evidence blocked the synthetic action. Independent verifier reviews cleared the action. The runtime dispatched once, a second claim was refused, and the auditor saw the linked gate, claim, model revision, and passing outcome. The monitoring endpoint responded. |
| Audit export and checkpoint | Pass | On Compose and native installs, the offline verifier accepted the unchanged API checkpoint and verified all 11 journal entries in each fresh acceptance run. |
| Restart and SQLite recovery | Pass | Compose returned to healthy after restart and preserved the same checkpoint. A SQLite backup restored into a new file and verified against the same checkpoint. The restored instance started with the dashboard disabled and served that checkpoint over the API. |
| Source regression suite | Pass | All 50 tests passed. The suite includes local gateway, review, monitoring, incident, and persistence coverage. |

## What was fixed

The published RC 1 service includes a `journal_at` timestamp in its checkpoint response, but its offline verifier rejected that field. The compatible verifier had already been merged into `main` after RC 1 was packaged. RC 2 ships that fix, the corrected runnable Node integration example, and a repeatable new-client acceptance script. The sandbox used the exact RC 2 package checksums and passed the API-to-offline-verifier round trip without editing the checkpoint response.

## What remains unverified

Enterprise HTTPS ingress and exclusive tool permissions, live model-provider and identity integrations, third-party audit retention, production traffic and failover, and enterprise recovery time objectives remain unverified. The live installation check used one synthetic business action. Browser validation covered sign-in and rendering.

[Install and validate Canary](client-installation.md) · [Release and downloads](https://github.com/bijit-ghosh/Canary/releases/tag/v1.3.0-rc.2) · [Board status](status/index.html)
