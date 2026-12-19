# Canary 1.1.0 · Governed execution and human approval

This release packages the reference credential-holding tool gateway and a risk-tiered human approval queue, alongside the agent inventory, run budgets, atomic admission, scoped workflow credentials, signed validation, coverage reconciliation, and operational monitoring introduced on main after 1.0.0.

## What was validated

A local tool rejected the caller credential and accepted an exact-byte request from the gateway after human approval. Tests exercised pending review, manual approval rejection, denied and expired reviews, policy or control changes, payload mismatch, replay, Canary outage, and durable outcome delivery after restart.

## Deploy

Download the Node package and Docker Compose source bundle from the [GitHub release](https://github.com/bijit-ghosh/Canary/releases/tag/v1.1.0). Verify the revision and package checksums from the release. Start with the [tool gateway guide](../../docs/tool-gateway.md) and [human approval guide](../../docs/human-approval.md).

## Operating scope

The supported baseline remains a single-workspace self-hosted service. The HTTP reference gateway serves one fixed action and endpoint. Real enterprise deployments must restrict network access and downstream credentials to make that boundary exclusive. External approval-channel integrations and a native MCP gateway remain roadmap work.
