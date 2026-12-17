# Responsible scaling and safety

A deployment ID identifies an immutable combination of model revision, infrastructure, harness, and workflow. Register a new deployment when any element changes. Use a model identifier that includes the exact deployed revision.

## Promotion and validation

| Tier | Required passing checks | Suggested evaluation evidence |
| --- | --- | --- |
| Sandbox | Capability | Intended use, permitted actions, representative task results, and failure cases |
| Limited | Capability and safety | Capability evidence plus permission boundaries, unsafe-input handling, and human approval tests |
| Production | Capability, safety, and operational | Earlier checks plus monitoring, recovery, incident response, and rollback exercises |

Start in sandbox and advance one tier at a time. Promotion requires fresh passing evidence on the current version and a deployment free of pauses and incident holds. Any policy publication increments the version. New versions require their own evidence before admission, including promotion, pause, and resume changes.

An independent verifier submits a verdict and evidence reference for each check. Give each version a validation lifetime from 1 to 1440 minutes. Schedule evaluation refreshes before expiry and re-evaluate when risk changes. Canary checks the latest result and freshness at admission. Evaluation producers own test selection, measured pass criteria, and the referenced evidence.

## Admission

Canary denies an action when the deployment policy is missing, the request conflicts with the deployment scope or tier, an incident or pause is active, required validation is missing or stale, the action control is missing, or a required approval is invalid. An allow expires at the earlier of 60 seconds and the earliest required validation expiry.

Request a single-use claim immediately before the side effect. Canary rechecks all admission criteria, requires the same action digest and gate policy and control versions, and records at most one claim per event. Execute only once after an explicit, unexpired claim. Treat unavailable Canary, unexpected responses, and rejected requests as blocked. Apply containment at the workflow or tool boundary to stop in-flight work. Outcomes are assessed against the claim in force when the action started. A later policy change does not turn a compliant historical action into a finding.

## Incident and finding lifecycle

Failed validations and failed or invalid gated executions can open a deployment incident. A deployment incident holds admission while it is open or contained. The operator records containment and corrective action. The verifier submits fresh passing required checks after containment and records an independent resolution. A separate manual pause remains until an operator publishes a resumed policy and that version is validated.

An action-level finding records a specific failed assessment. The operator submits remediation, and a verifier links a passing retest after remediation on the same workflow, action, and stack with the current action control. For a gated finding, clear the deployment incident before running the retest through a fresh gate. The verifier can reopen the finding with notes if the evidence is insufficient.

See the [incident runbook](operations.md#incident-runbook) for operational steps.
