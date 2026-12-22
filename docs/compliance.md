# Continuous compliance evidence

The register connects a requirement from an enterprise’s internal policy, contractual obligation, or control framework to an actual deployment and action control. Each mapping records the framework and reference, accountable owner, review cadence, and mapping version. Organizations own interpretation of the requirement, sampling methodology, and formal compliance decisions.

## Map, review, and follow up

1. An operator publishes a mapping after registering its deployment and action control. The dashboard identifies a mapping by framework, reference, deployment, and action. Updating the title, owner, or cadence publishes a new mapping version.
2. A verifier reads the current mapping, policy, and action-control versions, reviews the requirement and evidence, then records a pass, failure, or insufficient-evidence assessment with a rationale. A pass requires a reported successful action bound to a valid execution claim under the current versions. Failure and insufficient-evidence assessments may reference a reported action from the same deployment and action.
3. Review expires when its cadence elapses. For a pass, expiry is capped by the age of the evidence action’s claim, so reviewing old evidence cannot extend its useful life. Changing the mapping, policy, or control version also makes the latest assessment stale. Pauses and active incidents appear alongside the assessment to keep runtime risk visible.
4. Export the journal for audit. It retains mappings, assessments, reviewer role, linked outcome IDs, versions, rationale, and expiry. Check the archive against a trusted checkpoint using the [offline verifier](evidence-verification.md).

Each mapping covers one action on one deployment. Use separate mappings to collect evidence across multiple actions or deployments. The register provides a point-in-time assessment. [Responsible scaling policies and action controls](responsible-scaling.md) govern admission. A passing sample supports the reviewer’s conclusion for its recorded scope and time.

## Framework packs

Packs in [`compliance/packs/`](../compliance/packs/) map framework requirements to the Canary evidence behind them. Each requirement also lists the work the organisation must do outside Canary. Two packs are included:

| Pack | Covers |
| --- | --- |
| [`eu-ai-act.json`](../compliance/packs/eu-ai-act.json) | Regulation (EU) 2024/1689: Articles 9, 12, 14(4)(d), 14(4)(e), 15, 26(5), 26(6), 72 and 73 |
| [`nist-ai-rmf.json`](../compliance/packs/nist-ai-rmf.json) | AI RMF 1.0: GOVERN 1.5 and 2.1, MAP 3.5, MEASURE 2.4, 2.7 and 2.9, MANAGE 2.4, 4.1 and 4.3 |

The packs are indicative mappings, not legal advice or a conformity assessment. Titles are paraphrased; read the source text. Your counsel and compliance owners decide applicability and interpretation.

Print a pack's evidence map, check the plan, then publish it for the actions of one deployment:

```bash
node scripts/compliance-pack.js show compliance/packs/eu-ai-act.json
```

```bash
node scripts/compliance-pack.js apply compliance/packs/eu-ai-act.json --deployment support-assistant --actions issue_refund,send_email --owner "AI governance" --dry-run
```

```bash
CANARY_URL=https://canary.example CANARY_OPERATOR_KEY=... node scripts/compliance-pack.js apply compliance/packs/eu-ai-act.json --deployment support-assistant --actions issue_refund,send_email --owner "AI governance"
```

Each requirement becomes one mapping per action. Reapplying an unchanged pack keeps the mapping versions. Verifiers then assess each mapping as usual. To write your own pack, copy the format (`canary-compliance-pack.v1`); `loadPack` validates it.

## API

| Endpoint | Role | Body |
| --- | --- | --- |
| `POST /api/compliance/requirements` | Operator | `framework`, `reference`, `title`, `owner`, `deployment`, `action`, integer `cadenceDays` (1–365) |
| `POST /api/compliance/assessments` | Verifier | Numeric mapping `id`, mapping `version`, `policyVersion`, `controlVersion`, `verdict` (`pass`, `fail`, `insufficient`), review `note`, optional `eventId` (required to pass) |
| `GET /api/compliance/requirements` | Operator or verifier | Returns `requirements` with live status and latest assessments |
| `GET /api/dashboard` | Operator or verifier | Returns the register under `compliance`, with live status and the latest assessment for each mapping |
