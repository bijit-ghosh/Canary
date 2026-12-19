# Pilot and market work outside the code

Code changes cannot complete the items below. Each needs an environment, workload, people or an outside party. The ID in brackets is the item's ID in the [improvement inventory](improvement-inventory.md).

## Target-environment validation

- **Gateway exclusivity [N1, R1, P0].** For each real tool, enforce at the network and identity-provider layers that only the gateway holds its credential. Then run direct-call, replay and expiry tests there.
- **Identity and transport [N2, R2].** Integrate federation or workload identity. Terminate TLS at a reviewed ingress. Verify reviewer identity proofing and separation of duties against enterprise identity, not shared keys.
- **Reliability [N3, R3, R6].** Agree on SLOs, RTO and RPO. Measure them with load at target rates, outage drills, and restores from off-site backups covering both Canary and the gateway outbox.
- **Tenancy and availability [N2].** Decide whether workspace isolation and high availability are needed. If they are, design beyond single-instance SQLite.

## Independent assurance

- **Security assessment [R3].** An external penetration test and code review of the admission boundary, gateway and identity.
- **Audit anchoring [N4].** Choose an external immutable store and operate checkpoint publication. An independent auditor should verify exports against it.
- **Judge evaluation [H2].** Label a held-out set from the target workload. Measure each assessor's miss and false-escalation rates and how their errors correlate, before enabling `required` semantic review.
- **Evaluation thresholds [L5].** Safety evaluators and the deployment owner agree on risk-tiered thresholds and held-out suites.
- **Interpretability [L3, D4].** Connect lab model hooks. Establish fidelity baselines and arrange reproduction by an independent team.

## Pilots and market

- **Real-workload pilot [N5].** One enterprise sandbox and one lab evaluation pipeline, gated on the [evidence gates](evidence-gates.md). Measure bypass denial, approval latency, recovery time, coverage and admission overhead.
- **Workflow routing [N4].** Route incidents, response requests and approvals to the customer's ticketing and paging systems, with owners and timeouts.
- **Adapters and shadow replay [N5].** Build connectors for the pilot's tools, including any MCP integration, and replay production traffic against candidate policies.
- **Release posture [R4].** Describe the release as a bounded pilot until the gates above are demonstrated.
- **ROI and pricing [P1].** Gather time-to-approve, incident-response time and audit-preparation effort from pilots, then develop a pricing model. Market sizing and pricing are not engineering deliverables.
