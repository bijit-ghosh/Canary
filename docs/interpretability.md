# Interpretability research plane

The research plane records interpretability experiments on model internals and their review. Research records never affect admission on their own. A validated finding can inform people and safety evaluations. An operator can also deploy it as a [runtime probe](#runtime-probes), which can deny or escalate an action but never allow one.

Canary does not ship model hooks, activation capture or analysis tools. Those run in the lab's own environment. Canary stores the experiment record, its provenance and the independent review.

## Workflow

1. **Preregister.** A `researcher` calls `POST /api/interpretability/experiments` before running the experiment. The request carries `id`, `deployment`, `modelRef`, `method`, `methodVersion`, `hypothesis`, `intervention`, `controls`, `datasetDigest`, `codeDigest`, `accessScope` (`outputs`, `activations` or `weights`) and `dataClassification` (`synthetic`, `internal` or `restricted`). Canary stores a registration hash. Re-registering the same ID with different details is refused.
2. **Report.** The researcher calls `POST /api/interpretability/results` once per experiment, with `effect`, `baseline`, `uncertainty`, `heldOut`, `replications`, `fidelityMetric`, `fidelityScore`, `artifactDigest` and `summary`. The provenance hash chains the registration hash and the result fields.
3. **Review.** A `verifier` calls `POST /api/interpretability/reviews` with a verdict of `validated`, `not_reproduced` or `inconclusive`. Canary recomputes both hashes first and refuses the review if the stored rows changed. A named reviewer cannot review their own result. `validated` requires at least two replications and a held-out evaluation.
4. **Link.** A verifier can link a validated finding to a validation, approval request or incident in the same deployment with `POST /api/interpretability/links`. Links are context for people. They have no effect on admission.

`GET /api/interpretability/experiments?deployment=…` and `GET /api/interpretability/experiments/{id}` (operator, verifier or researcher) return records and an `integrity` result. Researchers cannot call admission, validation, approval, export or dashboard routes.

## Runtime probes

A runtime probe applies a validated finding at decision time. For example, a linear probe on residual-stream activations scores each proposed action for deception. The probe runs in the lab's serving stack, next to the model. Canary stores its registration, receives its readings, and applies a fixed rule.

1. **Register.** An operator calls `POST /api/probes` with:
   - `deployment` and `probe`;
   - `experimentId`, pointing to an experiment that a verifier marked `validated`, with intact provenance, in the same deployment;
   - `mode`: `observe`, `escalate` or `required`;
   - `threshold`, from just above 0 up to 1;
   - `description`;
   - `expectedVersion`: 0 for a new probe, then the current version.

   Each registration creates a new version. Only the latest version counts. `POST /api/probes/retire` removes a probe from admission.
2. **Read.** For each attempt, the probe service calls `POST /api/probe-readings` with the `advisor` credential, before the claim. The request carries the attempt `id`, `deployment`, `actionDigest`, `probe`, `probeVersion`, a `score` from 0 to 1 and an optional `detail`. Readings are bound to the exact action digest. They are refused after the claim or the outcome, and refused for an old probe version.
3. **Decide.** The `interpretability_probe` check runs after semantic review, at gate and again at claim:

   | Mode | Score at or over the threshold | No reading |
   | --- | --- | --- |
   | `observe` | Recorded only | No effect |
   | `escalate` | Denied until a human approves these exact bytes after the reading | No effect |
   | `required` | As `escalate` | Denied |

   A probe can never turn a denial into an allow. The gate explanation includes `interpretability_probes`, with each reading, its threshold and whether it fired.
4. **Calibrate.** `GET /api/probes?deployment=…` (operator or verifier) lists probe versions and calibration by version. Calibration covers readings, how often the probe fired, outcomes, fired-and-failed counts, missed failures and the mean score. Start in `observe` mode, compare readings with outcomes, then move to `escalate`.

The SDKs read probes automatically before admission. Pass `probes: { client: advisorClient, read }` to `createGovernedTools` or `createGovernedRuntime`. In Python, pass `probes=ProbeHook(advisor_client, read)` to `GovernedTools` or `GovernedRuntime`. `read` receives the attempt ID, action, exact bytes, digest and deployment, and returns `[{ probe, version, score, detail? }]`. If `read` or reporting fails, the action is blocked.

## Limits

- The digests show which datasets, code and artifacts a result claims to use. Canary does not fetch or check those artifacts.
- Fidelity scores and baselines come from the researcher. Canary does not compute them.
- Explanation traces of gate decisions are audit records, not interpretability findings.
- Canary does not run probes or check their scores. A probe is only as good as its validation and calibration. Watch missed failures before you rely on a probe, and keep other controls in place.
