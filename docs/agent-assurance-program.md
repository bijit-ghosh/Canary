# Agent assurance program

Canary’s goal is to make autonomous work governable across models, agent harnesses, and enterprise tools. Each capability below has a testable outcome. The first release slice connects an agent’s proposed tool call to a scoped execution claim, an observed outcome, and independent review.

| Priority | Capability | Build target | Acceptance evidence |
| --- | --- | --- | --- |
| P0 | Governed execution | Bind registered agent scope, tool allowlists, exact action bytes, and expiry to a single dispatch | Forbidden tools, changed bytes, expired claims, and duplicate attempts fail before dispatch. |
| P0 | Emergency intervention | Revoke unclaimed approvals and stop new execution for an affected deployment | Previously allowed attempts cannot be claimed after intervention. Independent review is required to clear a hold. |
| P0 | Evaluator provenance | Accept signed evaluations only from pinned evaluator keys for protected deployments | Forged, replayed, expired, or wrong-scope evidence is rejected. Replacing a key invalidates its prior evidence. |
| P0 | Identity boundaries | Apply route and deployment scope to per-workflow credentials | Cross-deployment gate, claim, lookup, and outcome attempts fail without changing state. |
| P1 | Agent inventory | Register owners, model and prompt revisions, harness and tool versions, data classes, and impact tier | An auditor can reconstruct the exact active agent configuration and owner for each covered action. |
| P1 | Behavior traces | Correlate runs, tool decisions, handoffs, outcomes, and human overrides with privacy-aware retention | An investigator can trace an outcome to its run and approvals using redacted metadata. |
| P1 | Runtime budgets | Enforce per-run limits for steps, retries, tool calls, spend, and time | Concurrent calls cannot exceed assigned limits. Reserve and release behavior is tested across retries. |
| P1 | Data and tool guardrails | Evaluate permitted destinations, input and output schemas, and sensitive-data handling before dispatch | A representative test corpus verifies expected blocks and permits. Tool arguments remain bound to claims after review. |
| P1 | Guarded agent improvement | Store reviewed failure cases, replay baseline and candidate versions, and require independent promotion decisions | Regressions block rollout according to explicit thresholds. Evidence identifies the baseline, candidate, policy, and test versions. |
| P1 | Exceptions and risk | Tie bounded, expiring exceptions to named approvers, ownership, and remediation dates | Expiry and revocation remove the exception at the execution boundary. Independent review can reconstruct the decision. |
| P2 | Delegated authority | Carry scoped, non-escalating authority through agent-to-agent handoffs | A delegated action cannot exceed the original scope or budget. Parent and child evidence remain correlated. |
| P2 | Behavior drift | Compare real workflow outcomes and overrides with approved behavior baselines | Measured drift triggers review or a controlled hold. Operators can investigate the triggering evidence. |
| P2 | Resilient enforcement | Test guarded execution, recovery, reconciliation, and durable outcome delivery under failure | An outage exercise measures blocked dispatch, duplicate suppression, missing outcomes, and recovery against explicit objectives. |
| P2 | Enterprise assurance cases | Link control claims, failure cases, evaluations, remediation and risk acceptance for independent review | An auditor can verify an exported evidence set and identify stale findings and coverage gaps. |

## Current build

Canary now provides a [governed runtime adapter](agent-runtime.md), [approval revocation](approval-revocation.md), [deployment holds](emergency-hold.md), [signed validation](validation-attestation.md), and per-deployment credential scope. The base platform already has scoped scaling policies, a risk register, independent compliance assessments, metrics, and checkpoint-verified recovery.

The P1 and P2 rows define the expansion program. The [agent inventory and run traces](agent-inventory.md) now cover versioned ownership, tool permissions, and correlated gate, claim, and outcome records. Delegation, detailed behavior telemetry, and evaluation replay remain expansion work. Set evaluation thresholds and approval ownership before deploying candidate changes to a controlled pilot. Apply [operations procedures](operations.md) and measure coverage at the actual execution boundary.
