# Canary platform

## Product objective

Make risk remediation, control verification, and audit evidence part of the everyday operation of autonomous AI. Canary gives a platform team a place to set the rules, a workflow a place to request admission, and an independent reviewer a record they can use to verify remediation.

## The assurance lifecycle

| Stage | Platform module | Enterprise responsibility |
| --- | --- | --- |
| Register | Scaling policy and deployment scope | Identify the exact model revision, infrastructure, harness, workflow, and owner. |
| Prove | Independent validation | Run capability, safety, and operational checks appropriate to the tier, and submit evidence for the current policy version. |
| Admit | Policy engine, action controls, gate and claim | Put the adapter at the tool boundary and require an unexpired claim before dispatch. |
| Observe | Outcome assessment and audit journal | Deliver durable action outcomes and correlate them with the reserved event ID. |
| Remediate | Findings, incident hold, and operator workflow | Assign an owner, contain exposure, and record the corrective action. |
| Verify | Independent review and evidence export | Supply fresh passing evidence, close the incident or finding, and preserve the journal externally. |

Canary is deployed as one service. Enterprises can use the bundled dashboard, or compose workflow, evaluation, incident management, and audit systems around the same APIs. See the [module interfaces and deployment options](packaging.md).

## Example enterprise pilot

Start with a single customer support automation. Register the isolated sandbox deployment and add a control for an action such as preparing a message or issuing a refund. Have the evaluation team submit evidence for the scoped model revision. Integrate the gate and claim before the tool call. A validation failure holds the deployment. An operator can document a fix and containment, and an independent verifier can review fresh evidence before clearing the incident.

The workflow adapter and evaluator are selected by the enterprise. The quickstart demonstrates the same loop with synthetic inputs.

## Measures for a pilot

| Measure | Definition |
| --- | --- |
| Gated action coverage | Actions with a corresponding valid claim divided by all in-scope actions measured at the upstream execution boundary |
| Evidence coverage | Deployments with current passing evidence for every required check divided by deployments in scope |
| Time to containment | Time from incident opening to the recorded containment response |
| Time to verified resolution | Time from incident opening or finding creation to independent closure |
| Recurrence | Repeat failures for the same deployment, action, and control after a recorded resolution |

These are suggested pilot measures. The dashboard exposes operational records and readiness, and an enterprise can derive baselines from exports and upstream telemetry. [Architecture](architecture.md) · [Pilot readiness](status.md)
