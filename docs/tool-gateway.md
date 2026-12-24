# Credential-holding tool gateway

The reference gateway serves one configured action and one fixed downstream endpoint. It receives raw UTF-8 JSON tool arguments at `POST /execute`, requests atomic admission for those exact bytes, and dispatches once using a credential held by the gateway. It passes the original attempt ID as the downstream idempotency key. A durable SQLite outbox retries delivery of recorded outcomes separately from dispatch.

## Deploy a reference gateway

Run `npm run tool:gateway` on Node.js 24 or later. Set deployment configuration and keys through the host's secret and configuration management.

| Setting | Purpose |
| --- | --- |
| `CANARY_URL`, `CANARY_INGEST_KEY` | Canary origin and ingestion credential with access to `POST /api/admissions` and `POST /api/events`. |
| `CANARY_GATEWAY_SCOPE`, `CANARY_GATEWAY_AGENT`, `CANARY_GATEWAY_ACTION` | Registered deployment scope as JSON, agent name, and the single allowed action. |
| `CANARY_GATEWAY_CALLER_KEY` | Credential given to the calling workflow. Keep the three keys distinct. |
| `CANARY_GATEWAY_TOOL_URL`, `CANARY_GATEWAY_TOOL_KEY` | Fixed HTTPS endpoint and its bearer credential, held by the gateway. |
| `CANARY_GATEWAY_OUTBOX` | Persistent local SQLite file on a restricted volume. |
| `CANARY_GATEWAY_HOST`, `CANARY_GATEWAY_PORT` | Listener address and port. Defaults to loopback on port 3010. |

Send the caller key as a bearer credential, a unique `Idempotency-Key` header, and `Content-Type: application/json`. Add `Canary-Approval`, `Canary-Run`, or `Canary-Intent` when the policy requires them. The request body reaches the configured endpoint byte for byte. A successful response reports `status: forwarded` and `outcome: queued`. A downstream 2xx acknowledges the request, and the downstream system remains authoritative for completion and business effects. Caller input cannot choose a target or supply downstream headers. The gateway forwards the signed claim receipt as `Canary-Receipt`, so the tool can [refuse calls that bypass the gateway](tool-boundary.md).

Sensitive actions can start with the [human approval workflow](human-approval.md).

The [MCP and provider connectors](mcp-connectors.md) use the same gateway enforcement boundary.

## Argument rules and administration

`payloadRules` (`CANARY_GATEWAY_PAYLOAD_RULES` in the reference script) accepts `requiredKeys`, `allowedKeys`, `maxStringLength` and `maxDepth`. The gateway checks the tool arguments against these rules before it requests admission, for both `/execute` and the MCP `canary_execute` tool. `maxStringLength` applies to property names as well as string values. A violation returns 422 and does not use up a claim. These checks complement the digest binding; they do not replace validation by the tool itself.

With or without rules, the gateway refuses tool arguments that repeat a property name in one object, such as `{"amount":1,"amount":900}`, with a 400. Parsers disagree about which value wins, so the checked value might not be the one the tool uses. It also refuses text that is not exact UTF-8 or starts with a byte-order mark.

An optional `adminKey` (`CANARY_GATEWAY_ADMIN_KEY`) must differ from the other gateway keys. It enables two routes:

- `GET /admin/outbox` returns pending, rejected, dispatching and uncertain counts and rows.
- `POST /admin/reconcile` takes `{ "id", "outcome", "note" }` and calls `resolve` for an uncertain attempt.

## Enforcement boundary

Give the tool credential to the gateway alone. Restrict downstream ingress and execution permissions so agents and other paths cannot invoke the protected tool directly. Keep the registered deployment tied to the fixed target configuration. Require downstream idempotency and cancellation or reconciliation procedures. This is an HTTP reference deployment for one tool action. Enterprise network enforcement and any MCP interface require integration testing at the deployment boundary.

## Reconcile errors and retries

A 409 means the gateway received no new authorization. A timeout, 502, or 503 requires reconciliation with the original attempt ID before creating another attempt. A claim can be consumed before dispatch, and a process can stop after dispatch before persisting its outcome. Reconcile these cases through the system of record and Canary’s [coverage review](coverage-review.md). The gateway does not retry tool dispatch.

The gateway writes the attempt's intent to the outbox before it dispatches. If the process stops before the outcome is stored, or the tool connection fails in a way that leaves the effect unknown, the row becomes `uncertain`. The gateway never reports an uncertain row as failed or succeeded on its own. `gateway.uncertain()` lists these rows. After confirming the effect with the tool's system of record, call `gateway.resolve(id, 'succeeded' | 'failed', note)` to queue the confirmed outcome. Reconciliation never dispatches again. Until resolved, the claim appears as overdue in [monitoring](monitoring.md).

The outbox stores outcome metadata after dispatch and retries transient reporting errors. Permanently rejected deliveries remain in `tool_outbox` with their HTTP status for operator reconciliation. Track pending and rejected rows in the gateway’s operational monitoring, use persistent storage, and retain only approved metadata.
