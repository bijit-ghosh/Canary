# MCP and provider tool connectors

Canary’s credential-holding gateway exposes a stateless JSON-RPC endpoint at `POST /mcp` for MCP clients that support Streamable HTTP with JSON responses. The gateway uses the same caller bearer key, fixed upstream URL, gate and claim checks, and outcome outbox as the HTTP tool route. It accepts the fixture-verified protocol version `2025-03-26` and supports initialization, ping, tool discovery, and tool calls.

| Tool | Purpose |
| --- | --- |
| `canary_execute` | Admit and dispatch the exact `actionJson` bytes with the reserved `id` and any approval, run, or intent reference required by policy. |
| `canary_request_approval` | Queue a risk-tiered review without calling the downstream system. |
| `canary_approval_status` | Poll a review state and retrieve its approval reference. |

Use a trusted MCP client or the checked-in Node connector. It supplies Chat Completions-style OpenAI function definitions and Anthropic tool definitions. In a LangGraph or custom harness tool node, call the same connector explicitly. The Node client sends requests to the gateway and returns the acknowledgment. The real model API, framework, and live enterprise tools remain integration points to validate in the target environment.

```js
import { createToolConnector } from 'canary-assurance/tool-connectors';

const tools = createToolConnector({
  gatewayUrl: process.env.CANARY_GATEWAY_URL,
  key: process.env.CANARY_GATEWAY_CALLER_KEY,
});
const openAI = await tools.openAITools();
const anthropic = await tools.anthropicTools();
```

Keep caller and downstream credentials in trusted adapter code. The gateway rejects requests carrying a browser Origin, uses no resumable sessions, and never follows downstream redirects. Test the selected client and deployment with the [gateway pilot](tool-gateway.md).
