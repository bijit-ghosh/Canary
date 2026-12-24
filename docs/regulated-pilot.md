# Regulated-sector pilot guide

Canary packages four starter baselines for a controlled pilot. Use synthetic or approved test data with a dedicated deployment, independent reviewer, and a tool adapter that enforces authorization at the point of execution.

| Baseline | Approval-required example controls | Independent evaluation focus |
| --- | --- | --- |
| Banking | Release payment, change payment limit, export customer data | Review duplicate payment handling, approval segregation, customer data scope, and reconciliation against the system of record. |
| Fintech | Release payout, issue refund, override fraud hold | Review idempotency, permissions, refund scope, exception handling, and fraud-control handoff. |
| Insurance | Authorize claim payment, send coverage decision, export policyholder data | Review authority limits, human review of coverage communications, privacy boundaries, and evidence retention. |
| Cross-sector | Change critical record, send external message, export sensitive data | Review change authority, approved destinations, restricted fields, and rollback behavior. |

The baselines are operational starting points. Control owners define the specific thresholds, decision rights, retention rules, and obligations for the jurisdictions, products, and data in scope. The control created by each baseline requires a prior operator approval, separate from workflow ingestion, bound to the exact action digest. Domain criteria such as dollar limits and fraud thresholds belong in the enterprise’s workflow and independent evaluations.

## Install

1. Start Canary from the [deployment package](../releases/v1.0.0/README.md). Sign in with the operator key and use **Start a sector pilot** under **Deployments**. Choose a new deployment ID, exact model revision, infrastructure, harness, workflow, and accountable owner.
2. Review the returned action IDs. The workflow must use the exact namespaced actions, such as `bank-pilot:release-payment`. Canary installs a paused sandbox policy, the approval-required action controls, and matching unassessed compliance requirements in one transaction. Repeating the same request returns the original manifest without rewriting its configuration. A conflicting existing deployment or action control blocks installation.
3. Publish a resumed sandbox policy after owner review. The verifier records fresh capability evidence for that policy version. Verify that Canary blocks actions without approval and that the trusted adapter obtains the single-use claim before dispatch.
4. Run controlled positive and negative scenarios. Report each outcome and record an independent assessment against the appropriate mapped requirement. Export the journal and [verify it offline](evidence-verification.md).

For a headless installation use the operator API. `GET /api/pilots/profiles` returns the available baselines. `POST /api/pilots/install` takes the following fields:

```json
{
  "profile": "banking",
  "deployment": "bank-pilot",
  "model": "internal-model@revision-1",
  "infrastructure": "private-pilot",
  "harness": "payment-adapter",
  "workflow": "customer-payments",
  "owner": "Payment operations"
}
```

The installer always creates a paused sandbox with a 60-minute validation lifetime and 30-day evidence cadences. Operators can review those settings through the existing policy and compliance interfaces.

## Production decision evidence

| Area | Evidence for the release decision |
| --- | --- |
| Ownership and materiality | Named owners, documented intended uses, documented limits on delegated authority, and a signed-off workflow and data inventory |
| Identity and segregation | Independent operator and verifier identities in the enterprise access layer, restricted service credentials, rotation tests, and audit attribution to people and services |
| Privacy and third parties | Approved model and infrastructure providers, handling and residency decisions, lawful retention, and verification that logs exclude sensitive content outside approved policy |
| Control effectiveness | Positive, negative, and degraded-mode exercises including duplicate attempts, revoked approvals, stale validation, incident holds, and reconciliation against the actual system of record |
| Resilience | Measured recovery and fail-closed behavior, restore rehearsal, external evidence checkpoints, and capacity testing for expected traffic |
| Governance | Independent control review, risk acceptance, operating runbooks, and an approval record for the intended production scope |

This package targets an isolated pilot. The current topology is single-instance and single-workspace, with role-scoped keys and SQLite. Named enterprise identities, multi-tenant isolation, and high-availability deployment remain [roadmap items](../ROADMAP.md). Production suitability depends on the institution’s controls and verified deployment evidence.
