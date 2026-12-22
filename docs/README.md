# Canary documentation

## Evaluate Canary

- [Quickstart](../README.md#run-it-locally) and [runnable example](../examples/quickstart.js)
- [Platform and adoption lifecycle](platform.md)
- [Architecture, including the animated workflow](architecture.md)
- [Current validation and pilot scope](status.md)

## Deploy and integrate

- [Self-hosted, API-only, and internal Node packages](packaging.md)
- [Banking, fintech, insurance, and cross-sector pilots](regulated-pilot.md)
- [Agent inventory and behavior traces](agent-inventory.md)
- [One-request gate and claim](atomic-admission.md)
- [Risk-tiered human approvals](human-approval.md)
- [MCP and provider tool connectors](mcp-connectors.md)
- [Workspace isolation](workspace-isolation.md)
- [Credential-holding tool gateway](tool-gateway.md)
- [Governed agent runtime](agent-runtime.md), [agent SDKs and framework adapters](sdk.md), and [delegated runs](agent-inventory.md#delegated-runs)
- [Exclusive tool boundary: claim receipts and the boundary probe](tool-boundary.md)
- [Workflow, evaluator, and auditor API](integration.md)
- [Named credentials and route access](identity.md) and [OIDC workload access](oidc.md)

## Operate and audit

- [Monitoring and alignment signals](monitoring.md) and [alert webhook forwarding](alert-webhook.md)
- [Assurance modes, advisory review, runtime monitor and decision explanations](assurance-modes.md)
- [Interpretability research plane](interpretability.md) and [evidence gates](evidence-gates.md)
- [Improvement inventory](improvement-inventory.md) and [pilot and market work outside the code](pilot-and-market.md)
- [Threat model](threat-model.md) and [release verification](release-verification.md)
- [Operations and incident runbooks](operations.md), [observability: metrics and traces](observability.md), [performance and scaling](performance.md), and [PostgreSQL storage](postgres.md), and [SCIM provisioning and single sign-on](sso.md)
- [Responsible scaling and safety controls](responsible-scaling.md) and [policy simulation](policy-simulation.md)
- [Emergency holds](emergency-hold.md), [approval revocation](approval-revocation.md), and [signed validation](validation-attestation.md)
- [Coverage reconciliation and adversarial policy regression](coverage-review.md)
- [Compliance assessments](compliance.md), [risk treatment](risk.md), and [assurance metrics](metrics.md)
- [Consent and intent](intent-guardrails.md), [rolling claim budgets](claim-budgets.md), and [counterfactual replay](trace-replay.md)
- [External anchoring and audit indexes](audit-exchange.md)
- [Audit export verification](evidence-verification.md) and [database recovery](recovery.md)

## Build and contribute

- [Contributor guide](../CONTRIBUTING.md) and [security reporting](../SECURITY.md)
- [Agent assurance program](agent-assurance-program.md)
- [Versioned release notes](../releases/README.md), [changelog](../CHANGELOG.md), and [roadmap](../ROADMAP.md)
