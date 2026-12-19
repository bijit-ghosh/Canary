# Governed agent runtime

Canary’s Node runtime wrapper sits at the enterprise tool boundary. The enterprise runs model inference and orchestration. For a consequential tool call, the wrapper receives the exact request bytes, requests a gate and single-use claim, dispatches through trusted tool code, and reports the outcome.

Configure the wrapper once with an exact agent identity and registered deployment scope, an allowlist of tool actions, and a maximum action size. Use the reserved action ID as the downstream idempotency key. Give the adapter a [deployment-scoped ingestion credential](identity.md) and keep the credential out of model prompts and tool inputs.

The deployment needs a one-time setup before the wrapper can act: an operator registers its policy and action control, and an independent verifier records a passing validation. Without it, Canary blocks the action. [`examples/integrate.js`](../examples/integrate.js) runs the setup and this wrapper end to end against `npm run demo`.

```js
import { randomUUID } from 'node:crypto';
import { createCanaryClient } from 'canary-assurance/client';
import { createGovernedRuntime } from 'canary-assurance/runtime';

const client = createCanaryClient({
  baseUrl: process.env.CANARY_URL,
  key: process.env.CANARY_INGEST_KEY,
});

const runtime = createGovernedRuntime({
  client,
  scope: {
    deployment: 'support-assistant', model: 'support-model@1',
    infrastructure: 'private-pilot', harness: 'node-adapter',
    workflow: 'support', tier: 'sandbox',
  },
  agent: 'support-agent',
  allowedActions: ['prepare-note'],
  dispatch: ({ actionBytes }) => JSON.parse(actionBytes.toString()).note,
});

// Reserve a unique ID upstream. Attach approvalRef for approval-controlled actions.
await runtime.execute({ id: randomUUID(), action: 'prepare-note',
  actionBytes: JSON.stringify({ note: 'Sample response' }) });
```

The sample dispatcher returns a local value. In a live integration, dispatch the same bytes exactly once through a trusted tool client and pass the idempotency key to that system. The runtime copies incoming bytes, checks the claim’s digest and deadline immediately before dispatch, and reports success or failure. Treat an ambiguous upstream result as a failure for review. Reconcile the actual side effect at the system of record.

By default, the wrapper delivers outcomes directly to Canary. For a durable queue, override `deliverOutcome(event)` with a function that acknowledges only after durable storage and subsequently forwards the same event to Canary. On delivery failure, `OutcomeDeliveryError.outcome` contains the immutable event for reconciliation or retry. Execute calls have no automatic dispatch retry. Keep real tool credentials, timeout behavior, deduplication, and cancellation in the enterprise adapter.

See [`examples/integrate.js`](../examples/integrate.js) and the [quickstart](../examples/quickstart.js) for complete configured examples and the [agent assurance program](agent-assurance-program.md) for the remaining platform work.
