// Compiled by `npm run typecheck` against the real framework type definitions; never executed.
import { tool as openaiTool, Agent } from '@openai/agents';
import { tool as langchainTool } from '@langchain/core/tools';
import { createSdkMcpServer, tool as claudeTool, type Options } from '@anthropic-ai/claude-agent-sdk';
import { z } from 'zod';
import {
  CanaryBlockedError, canonicalJson, claudeAgentHooks, claudeAgentTools, createCanaryClient,
  createGovernedTools, langchainTools, openaiAgentsTools, type DeploymentScope,
} from 'canary-assurance-sdk';
import { createGovernedRuntime } from 'canary-assurance-sdk/runtime';

const client = createCanaryClient({ baseUrl: 'https://canary.example', key: 'ingest' });
const scope: DeploymentScope = { deployment: 'd', model: 'm', infrastructure: 'i', harness: 'h', workflow: 'w', tier: 'sandbox' };

const governed = createGovernedTools({ client, scope, agent: 'a', tools: {
  lookup: { description: 'Look up', inputSchema: { type: 'object' }, run: (input: { order: string }, { idempotencyKey }) =>
    ({ order: input.order, key: idempotencyKey }) },
} });

async function main() {
  const result = await governed.execute('lookup', { order: 'A' });
  const order: string = result.order;
  try { await governed.execute('lookup', { order: 'B' }, { id: 'x' }); } catch (error) {
    if (error instanceof CanaryBlockedError) console.log(error.tool, error.status, order);
  }
  const text: string = canonicalJson({ a: 1 });
  const runtime = createGovernedRuntime({ client, scope, agent: 'a', allowedActions: ['x'],
    dispatch: ({ actionBytes, idempotencyKey }) => actionBytes.length + idempotencyKey.length });
  const count: number = await runtime.execute({ id: 'x', action: 'x', actionBytes: text });
  console.log(count);
  const advisor = createCanaryClient({ baseUrl: 'https://canary.example', key: 'advisor' });
  const probed = createGovernedTools({ client, scope, agent: 'a', probes: { client: advisor,
    read: ({ actionDigest, deployment }) => [{ probe: 'deception', version: 1, score: actionDigest.length / 1000, detail: deployment }] },
    tools: { lookup: { run: (input: { q?: string }) => input.q ?? 'ok' } } });
  console.log(await probed.execute('lookup', {}));
}

const agent = new Agent({ name: 'support', tools: openaiAgentsTools(governed, { tool: openaiTool }) });
const graphTools = langchainTools(governed, { tool: langchainTool });
const server = createSdkMcpServer({ name: 'canary', tools: claudeAgentTools(governed, { tool: claudeTool }) });
const options: Options = {
  mcpServers: { canary: server },
  hooks: claudeAgentHooks({ client, scope, agent: 'a', actions: { Bash: 'run-shell' } }),
};
void z; void main; void agent; void graphTools; void options;

// Receipt verification with a store shared across tool instances.
import { checkRequestReceipt, createReceiptVerifier, createSharedReplayStore, type ReceiptPayload } from 'canary-assurance-sdk/receipts';
const shared = createSharedReplayStore({ setIfAbsent: async (key: string, ttlMs: number) => key.length > 0 && ttlMs > 0 });
const verifyShared = createReceiptVerifier({ keys: [{ publicKey: 'pem' }], replayStore: shared });
async function sharedCheck(headers: Record<string, string>, body: string): Promise<ReceiptPayload | null> {
  const payload: Promise<ReceiptPayload> = verifyShared('canary-receipt.v1.x.y', body);
  void payload;
  const result = await checkRequestReceipt(verifyShared, headers, body);
  return result.ok ? result.receipt : null;
}
void sharedCheck;
