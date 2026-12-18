# Deployment assurance metrics

The dashboard and `GET /api/metrics?days=1|7|30` show the same per-deployment counts. Access requires an operator or verifier credential. The default window is seven days. `since` and `as_of` bound the window inclusively in UTC, and `days` is an elapsed duration in 24-hour units.

| Measure | How it is counted |
| --- | --- |
| Gate requests, allowed, and denied | Each recorded gate decision belongs to the reporting window based on its gate timestamp. Each event ID has at most one decision. |
| Claims with reported outcomes | The denominator is claims attached to that gate cohort by the snapshot timestamp. The numerator is cohort claims with an outcome record received by that timestamp. A matching report may itself have failed assessment. An allowed gate with no claim stays outside the denominator. A claim with an absent outcome can still be in progress or delayed. |
| Reported outcomes | Counts passed, failed, and unassessed action reports by receipt time. This cohort includes reports with no gate and can differ from the gate cohort. |
| Findings and incidents | Current status totals, regardless of reporting window. An incident is active while open or contained. |
| Passing reviews | The denominator is all registered compliance requirements for the deployment. The numerator is requirements with fresh passing reviews matched to current mapping, policy, and control versions. Stale, unassessed, failed, and insufficient reviews remain in the denominator. |

Records without a current registered deployment fall into the unregistered or unscoped row. A known gate determines attribution; otherwise the submitted event deployment is used. A registered deployment appears even without recorded activity. Empty denominators display as a dash.

Use these counts alongside upstream execution instrumentation and reviewer evidence. The available population is the activity recorded by Canary. System-wide coverage, control effectiveness, and compliance conclusions require additional evidence about the governed workflow.

See the [compliance register](compliance.md) for currency rules and the [integration API](integration.md) for action-report semantics.
