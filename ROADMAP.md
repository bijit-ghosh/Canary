# Canary roadmap

Canary’s current baseline is a self-hosted, single-workspace assurance platform. The sequence below describes proposed work. It does not imply delivery dates or release commitments. See [current status](docs/status.md) for the verified scope.

## Next candidate

| Milestone | Exit condition |
| --- | --- |
| Offline evidence verification | Audit exports can be checked independently, with integrity failures and truncation detected against a trusted checkpoint. The operator runbook describes how checkpoints are stored outside Canary. |

## Expand an enterprise pilot

| Milestone | Exit condition |
| --- | --- |
| Managed identity and least privilege | Operators, evaluators, auditors, and workflow adapters have independently attributable identities, scoped access, and rotation procedures. |
| Evaluation and incident integrations | Reference adapters demonstrate evidence intake and case synchronization with clear retry, ownership, and trust semantics. |
| Pilot measures | A real workflow can calculate enforcement coverage, containment time, verified resolution time, and recurring failures from Canary and upstream records. |

## Support broader deployment

| Milestone | Exit condition |
| --- | --- |
| Workspace isolation | Data, policy, keys, and journal queries are partitioned and exercised with cross-workspace isolation tests. |
| Resilient operation | Recovery and fail-closed execution are tested against an agreed service and data recovery objective. |
| Enterprise evidence exchange | Evidence producers, archived checkpoints, and downstream audit consumers can be authenticated and verified within their documented trust boundaries. |

[Platform approach](docs/platform.md) · [Architecture](docs/architecture.md) · [Contributing](docs/CONTRIBUTING.md)
