# Canary SDK for JavaScript and TypeScript

Govern AI agent tool calls with [Canary](https://github.com/bijit-ghosh/Canary). A governed tool runs only after Canary admits the call and issues a single-use claim for the exact canonical bytes of its input. The tool receives input parsed back from those bytes, and the outcome is recorded. The package has no runtime dependencies, ships TypeScript types, and runs on Node.js 20 or later.

```bash
npm install canary-assurance-sdk
```

## Govern tools

```js
import { createCanaryClient, createGovernedTools } from 'canary-assurance-sdk';

const client = createCanaryClient({ baseUrl: process.env.CANARY_URL, key: process.env.CANARY_INGEST_KEY });
const governed = createGovernedTools({
  client,
  scope: { deployment: 'support-assistant', model: 'support-model@1', infrastructure: 'private-pilot',
    harness: 'openai-agents', workflow: 'support', tier: 'limited' },
  agent: 'support-agent',
  tools: {
    lookup_order: {
      description: 'Look up an order by ID',
      inputSchema: { type: 'object', properties: { order: { type: 'string' } }, required: ['order'], additionalProperties: false },
      run: ({ order }, { idempotencyKey }) => orders.get(order, { idempotencyKey }),
    },
  },
});

await governed.execute('lookup_order', { order: 'A-17' });
```

`execute` throws:

- `CanaryBlockedError` when nothing ran: a denial, a replayed attempt ID, an unreachable Canary, or input without an exact JSON form.
- The tool's own error after recording a failed outcome.
- `OutcomeDeliveryError` when the tool ran but the outcome was not recorded. Retry only the outcome delivery.

## Framework adapters

Pass the framework's own factory, so the SDK has no framework dependency. A blocked call goes back to the model as text: `Canary blocked <tool>: <reason>. The action did not run.` Pass `onBlocked: 'throw'` to throw instead, or a function to build your own result.

```js
// OpenAI Agents SDK
import { Agent, tool } from '@openai/agents';
import { openaiAgentsTools } from 'canary-assurance-sdk';
const agent = new Agent({ name: 'support', tools: openaiAgentsTools(governed, { tool }) });

// LangChain and LangGraph (ToolNode, createReactAgent)
import { tool as lcTool } from '@langchain/core/tools';
import { langchainTools } from 'canary-assurance-sdk';
const tools = langchainTools(governed, { tool: lcTool });

// Claude Agent SDK: governed tools served over in-process MCP (inputSchema is a Zod raw shape)
import { createSdkMcpServer, tool as claudeTool } from '@anthropic-ai/claude-agent-sdk';
import { claudeAgentTools, claudeAgentHooks } from 'canary-assurance-sdk';
const canary = createSdkMcpServer({ name: 'canary', tools: claudeAgentTools(governed, { tool: claudeTool }) });

// Claude Agent SDK: admission hooks for built-in tools such as Bash and Write
const hooks = claudeAgentHooks({ client, scope, agent: 'coding-agent', actions: { Bash: 'run-shell', Write: 'write-file' } });
```

`claudeAgentHooks` admits each built-in tool call under its tool-use ID and records the outcome. The SDK process still holds the capability, so the hooks are an admission check, not an exclusive execution boundary. Use governed tools or the [credential-holding gateway](../../docs/tool-gateway.md) for actions that must never run without a claim.

## Judge swarm

`createJudgeSwarm` runs judges on each action before admission and records their advice in Canary. Pass `swarm.review` as `beforeAdmission`. Under a `required` semantic-review profile, Canary refuses unreviewed actions and holds high-risk ones for a human.

```js
import { capabilityJudge, createJudgeSwarm, historyJudge, staticRulesJudge, taskJudge } from 'canary-assurance-sdk';

const swarm = createJudgeSwarm({ client: advisorClient, deployment: 'support-bot',
  judges: [staticRulesJudge(), capabilityJudge({ manifest }), taskJudge(), historyJudge({ manifest })] });
const tools = createGovernedTools({ client, scope, tools: definitions,
  beforeAdmission: context => swarm.review({ ...context, context: { task, session: conversationId } }) });
```

`taskJudge` checks each action against the task, and `historyJudge` checks it against earlier actions in the same session. `claudeJudge({ anthropic })` adds a Claude model as a judge. Measured results and limits are in [swarm validation](../../docs/swarm-validation.md).

## Other entry points

| Import | Purpose |
| --- | --- |
| `canary-assurance-sdk/client` | `createCanaryClient`, `digestAction` |
| `canary-assurance-sdk/runtime` | `createGovernedRuntime` for one trusted dispatch function |
| `canary-assurance-sdk/canonical` | `canonicalJson`, byte-identical to the Python SDK |
| `canary-assurance-sdk/swarm` | `createJudgeSwarm`, `createSessionHistory`, `staticRulesJudge`, `capabilityJudge`, `taskJudge`, `historyJudge`, `claudeJudge` |
| `canary-assurance-sdk/tool-connectors` | MCP connector for the Canary tool gateway |

The [SDK guide](../../docs/sdk.md) covers deployment registration, approvals, attempt IDs and the enforcement boundary. The Python SDK is in [`python/`](../../python/README.md).
