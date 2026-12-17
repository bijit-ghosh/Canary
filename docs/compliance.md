# Continuous compliance evidence

The register connects a requirement from an enterprise’s internal policy, contractual obligation, or control framework to an actual deployment and action control. Each mapping records the framework and reference, accountable owner, review cadence, and mapping version. Organizations own interpretation of the requirement, sampling methodology, and formal compliance decisions.

## Map, review, and follow up

1. An operator publishes a mapping after registering its deployment and action control. The dashboard identifies a mapping by framework, reference, deployment, and action. Updating the title, owner, or cadence publishes a new mapping version.
2. A verifier reads the current mapping, policy, and action-control versions, reviews the requirement and evidence, then records a pass, failure, or insufficient-evidence assessment with a rationale. A pass requires a reported successful action bound to a valid execution claim under the current versions. Failure and insufficient-evidence assessments may reference a reported action from the same deployment and action.
3. Review expires when its cadence elapses. For a pass, expiry is capped by the age of the evidence action’s claim, so reviewing old evidence cannot extend its useful life. Changing the mapping, policy, or control version also makes the latest assessment stale. Pauses and active incidents appear alongside the assessment to keep runtime risk visible.
4. Export the journal for audit. It retains mappings, assessments, reviewer role, linked outcome IDs, versions, rationale, and expiry. Check the archive against a trusted checkpoint using the [offline verifier](evidence-verification.md).

Each mapping covers one action on one deployment. Use separate mappings to collect evidence across multiple actions or deployments. The register provides a point-in-time assessment. [Responsible scaling policies and action controls](responsible-scaling.md) govern admission. A passing sample supports the reviewer’s conclusion for its recorded scope and time.

## API

| Endpoint | Role | Body |
| --- | --- | --- |
| `POST /api/compliance/requirements` | Operator | `framework`, `reference`, `title`, `owner`, `deployment`, `action`, integer `cadenceDays` (1–365) |
| `POST /api/compliance/assessments` | Verifier | Numeric mapping `id`, mapping `version`, `policyVersion`, `controlVersion`, `verdict` (`pass`, `fail`, `insufficient`), review `note`, optional `eventId` (required to pass) |
| `GET /api/compliance/requirements` | Operator or verifier | Returns `requirements` with live status and latest assessments |
| `GET /api/dashboard` | Operator or verifier | Returns the register under `compliance`, with live status and the latest assessment for each mapping |
