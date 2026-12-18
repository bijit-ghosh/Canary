# Risk register and treatment review

Use the risk register to assign an owner and due date, record a treatment proposal, and issue an independent review. Each risk belongs to a registered deployment. Incidents and compliance mappings from the same deployment can be linked when they are part of the treatment evidence.

## Workflow

1. An operator opens a risk, records its impact, assigns its owner and severity, and selects a UTC due date. Unresolved risks become overdue at the end of that date.
2. The operator submits a treatment strategy and rationale for independent review. Supported strategies are mitigate, avoid, transfer, and accept.
3. A verifier approves the treatment or reopens the risk with a review note. Approval requires resolution of any linked incident and a current passing assessment for any linked compliance mapping.
4. The approved risk retains the exact assessment used at review time. A later expiry, policy change, or replacement assessment flags it for follow-up. The verifier can reopen it for a new treatment and decision.

Current risk status is available in the dashboard data and on the risk API. Every transition is recorded in the evidence journal. Admission continues to follow active deployment policy, controls, and incident holds. A recorded risk acceptance is a governance decision within the register.

## API

| Method and path | Role | JSON body |
| --- | --- | --- |
| `GET /api/risks` | Operator or verifier | Returns `risks`, sorted by active status, severity, and due date |
| `POST /api/risks` | Operator | `deployment`, `title`, `owner`, `severity` (critical, high, medium, low), `description`, `dueAt` (`YYYY-MM-DD`), optional numeric `incidentId` and `requirementId` |
| `POST /api/risks/treat` | Operator | Numeric `id`, current `version`, `strategy`, and `note` |
| `POST /api/risks/review` | Verifier | Numeric `id`, current `version`, `verdict` (approve, reopen), and `note` |

A stale version returns HTTP 409. Refresh the risk and confirm its current treatment before resubmitting. The evidence bundle preserves the review history across reopenings.

[Compliance evidence](compliance.md) · [Gating and incident response](responsible-scaling.md) · [Evidence verification](evidence-verification.md)
