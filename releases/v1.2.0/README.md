# Canary 1.2.0 · Enterprise assurance expansion

This release expands all ten platform workstreams. The table states the implementation boundary so enterprise teams can distinguish a verified reference capability from integration and production work.

| Workstream | Packaged capability | Remaining adoption or implementation work |
| --- | --- | --- |
| 1. Exclusive enforcement | Credential-holding HTTP and MCP gateway, atomic claim, and direct-tool rejection in a controlled fixture. | Configure and verify exclusive ingress and downstream permissions at each real tool. |
| 2. Human approval | High and critical review queues for exact arguments, impact, and rollback. Reviewer decisions, expiry, and revocation govern admission. | Instantiate reviewer ownership and integrate external approval channels. |
| 3. Intent guardrails | Deterministic allowed-purpose policy backed by independent, digest-bound attestations. | Semantic classification and evaluation of indirect injection, goal drift, and tool chains. |
| 4. Cumulative limits | Rolling action-claim ceilings by deployment and registered agent across runs. | Trusted user and spend or data-volume metering, and policy for emergency holds on breach. |
| 5. Consent provenance | Journal links consent and purpose evidence to the exact action, gate, and claim. | Full user-request, input-source, model-version, and delegated-agent causal lineage. |
| 6. Workload identity | Scoped workload access tokens verified against pinned OIDC issuer keys and subject mappings. | Live federation, SAML/SCIM, SPIFFE/mTLS, and managed signer integrations. |
| 7. Workspace operation | Single-transaction gate and claim plus Compose-isolated workspace instances with separate state and ingress. | Shared Postgres tenancy, failover, multi-region replication, and throughput qualification. |
| 8. Connectors | MCP gateway, Node adapters for OpenAI-style and Anthropic definitions, and a durable monitoring webhook forwarder. | Live provider, framework, and incident-platform qualification. |
| 9. Counterfactual replay | Bounded trace fixtures through the real policy simulator with repeatable CI and evidence reports. | Connect privacy-reviewed traces from live tools and incorporate independent promotion review. |
| 10. External audit | Conditional checkpoint upload with readback verification and illustrative evidence indexes for EU AI Act, ISO/IEC 42001, and SOC 2. | Provision and verify independent retention enforcement and review mapping applicability with control owners. |

[GitHub release and downloads](https://github.com/bijit-ghosh/Canary/releases/tag/v1.2.0) · [Architecture](../../docs/architecture.md) · [Project status](../../docs/status/index.html)
