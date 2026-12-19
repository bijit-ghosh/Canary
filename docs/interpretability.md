# Interpretability research plane

The research plane records interpretability experiments on model internals and their review. It is separate from admission: no gate, claim or approval reads it. A validated finding can inform people and safety evaluations. It never grants execution authority.

Canary does not ship model hooks, activation capture or analysis tools. Those run in the lab's own environment. Canary stores the experiment record, its provenance and the independent review.

## Workflow

1. **Preregister.** A `researcher` calls `POST /api/interpretability/experiments` before running the experiment. The request carries `id`, `deployment`, `modelRef`, `method`, `methodVersion`, `hypothesis`, `intervention`, `controls`, `datasetDigest`, `codeDigest`, `accessScope` (`outputs`, `activations` or `weights`) and `dataClassification` (`synthetic`, `internal` or `restricted`). Canary stores a registration hash. Re-registering the same ID with different details is refused.
2. **Report.** The researcher calls `POST /api/interpretability/results` once per experiment, with `effect`, `baseline`, `uncertainty`, `heldOut`, `replications`, `fidelityMetric`, `fidelityScore`, `artifactDigest` and `summary`. The provenance hash chains the registration hash and the result fields.
3. **Review.** A `verifier` calls `POST /api/interpretability/reviews` with a verdict of `validated`, `not_reproduced` or `inconclusive`. Canary recomputes both hashes first and refuses the review if the stored rows changed. A named reviewer cannot review their own result. `validated` requires at least two replications and a held-out evaluation.
4. **Link.** A verifier can link a validated finding to a validation, approval request or incident in the same deployment with `POST /api/interpretability/links`. Links are context for people. They have no effect on admission.

`GET /api/interpretability/experiments?deployment=…` and `GET /api/interpretability/experiments/{id}` (operator, verifier or researcher) return records and an `integrity` result. Researchers cannot call admission, validation, approval, export or dashboard routes.

## Limits

- The digests show which datasets, code and artifacts a result claims to use. Canary does not fetch or check those artifacts.
- Fidelity scores and baselines come from the researcher. Canary does not compute them.
- Explanation traces of gate decisions are audit records, not interpretability findings.
