// Run the adapters inside the real framework packages. These packages are devDependencies of
// the SDK, so the tests skip when they are not installed (for example from the service root).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { claudeAgentHooks, claudeAgentTools, createCanaryClient, createGovernedTools,
  langchainTools, openaiAgentsTools } from '../src/index.js';
import { journal, registerDeployment, startCanary } from './canary-server.js';

const load = async name => { try { return await import(name); } catch { return null; } };
const openai = await load('@openai/agents');
const langchain = await load('@langchain/core/tools');
const langgraph = await load('@langchain/langgraph/prebuilt');
const messages = await load('@langchain/core/messages');
const claude = await load('@anthropic-ai/claude-agent-sdk');
const zod = await load('zod');

async function setup(t, extraControls = {}) {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { lookup_order: false, issue_credit: true, ...extraControls });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const runs = [];
  const governed = createGovernedTools({ client, scope, agent: 'framework-agent', tools: {
    lookup_order: { description: 'Look up an order by ID',
      inputSchema: { type: 'object', properties: { order: { type: 'string' } }, required: ['order'], additionalProperties: false },
      run: input => { runs.push(['lookup_order', input]); return { order: input.order, status: 'shipped' }; } },
    issue_credit: { description: 'Issue account credit',
      inputSchema: { type: 'object', properties: { amount: { type: 'number' } }, required: ['amount'], additionalProperties: false },
      run: input => { runs.push(['issue_credit', input]); return 'credited'; } },
  } });
  return { canary, scope, client, governed, runs };
}

test('OpenAI Agents SDK: a model-driven run calls the governed tool and sees Canary blocks', { skip: !openai && 'install @openai/agents' }, async t => {
  const { governed, runs } = await setup(t);
  const tools = openaiAgentsTools(governed, { tool: openai.tool });
  let turn = 0;
  const usage = new openai.Usage();
  const model = {
    async getResponse() {
      turn++;
      if (turn === 1) return { usage, output: [
        { type: 'function_call', callId: 'call_1', name: 'lookup_order', arguments: '{"order":"A-7"}', status: 'completed' },
        { type: 'function_call', callId: 'call_2', name: 'issue_credit', arguments: '{"amount":50}', status: 'completed' }] };
      return { usage, output: [{ type: 'message', role: 'assistant', status: 'completed',
        content: [{ type: 'output_text', text: 'done' }] }] };
    },
    // eslint-disable-next-line require-yield
    async *getStreamedResponse() { throw new Error('not used'); },
  };
  const agent = new openai.Agent({ name: 'support', instructions: 'Help', model, tools });
  const result = await openai.run(agent, 'Check order A-7 and credit 50');
  assert.equal(result.finalOutput, 'done');
  // What the model receives for each call.
  const outputs = result.newItems.filter(item => item.type === 'tool_call_output_item').map(item => item.rawItem.output.text);
  assert.deepEqual(JSON.parse(outputs[0]), { order: 'A-7', status: 'shipped' });
  assert.match(outputs[1], /^Canary blocked issue_credit: Missing or invalid prior approval\. The action did not run\.$/);
  assert.deepEqual(runs, [['lookup_order', { order: 'A-7' }]]);
});

test('OpenAI Agents SDK: Zod input schemas use strict mode and the tool receives parsed input', { skip: !(openai && zod) && 'install @openai/agents and zod' }, async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { lookup_order: false });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const runs = [];
  const governed = createGovernedTools({ client, scope, agent: 'zod-agent', tools: {
    lookup_order: { description: 'Look up an order', inputSchema: zod.z.object({ order: zod.z.string() }),
      run: input => { runs.push(input); return 'shipped'; } } } });
  const [lookup] = openaiAgentsTools(governed, { tool: openai.tool });
  assert.equal(lookup.strict, true);
  assert.equal(await lookup.invoke(new openai.RunContext(), '{"order":"Z-9"}'), 'shipped');
  assert.deepEqual(runs, [{ order: 'Z-9' }]);
});

test('LangChain and LangGraph: ToolNode runs governed tools and returns blocks as tool messages', { skip: !(langchain && langgraph && messages) && 'install @langchain/core and @langchain/langgraph' }, async t => {
  const { governed, runs } = await setup(t);
  const tools = langchainTools(governed, { tool: langchain.tool });
  assert.deepEqual(tools.map(item => item.name), ['lookup_order', 'issue_credit']);
  const node = new langgraph.ToolNode(tools);
  const output = await node.invoke({ messages: [new messages.AIMessage({ content: '', tool_calls: [
    { id: 'tc_1', name: 'lookup_order', args: { order: 'B-2' }, type: 'tool_call' },
    { id: 'tc_2', name: 'issue_credit', args: { amount: 10 }, type: 'tool_call' }] })] });
  const [lookup, credit] = output.messages;
  assert.deepEqual(JSON.parse(lookup.content), { order: 'B-2', status: 'shipped' });
  assert.match(credit.content, /^Canary blocked issue_credit/);
  assert.deepEqual(runs, [['lookup_order', { order: 'B-2' }]]);
});

test('Claude Agent SDK: MCP tool handlers run governed tools and flag blocks as errors', { skip: !(claude && zod) && 'install @anthropic-ai/claude-agent-sdk and zod' }, async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { lookup_order: false, issue_credit: true });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const runs = [];
  const { z } = zod;
  const governed = createGovernedTools({ client, scope, agent: 'claude-agent', tools: {
    lookup_order: { description: 'Look up an order', inputSchema: { order: z.string() },
      run: input => { runs.push(input); return { order: input.order, status: 'shipped' }; } },
    issue_credit: { description: 'Issue credit', inputSchema: { amount: z.number() }, run: () => 'credited' },
  } });
  const tools = claudeAgentTools(governed, { tool: claude.tool });
  const server = claude.createSdkMcpServer({ name: 'canary', version: '1.0.0', tools });
  assert.equal(server.type, 'sdk');
  const [lookup, credit] = tools;
  assert.deepEqual(await lookup.handler({ order: 'C-3' }, {}),
    { content: [{ type: 'text', text: '{"order":"C-3","status":"shipped"}' }] });
  const blocked = await credit.handler({ amount: 5 }, {});
  assert.equal(blocked.isError, true);
  assert.match(blocked.content[0].text, /^Canary blocked issue_credit/);
  assert.deepEqual(runs, [{ order: 'C-3' }]);
});

test('Claude Agent SDK hooks admit built-in tool calls by tool-use ID and record outcomes', { skip: !claude && 'install @anthropic-ai/claude-agent-sdk' }, async t => {
  const canary = await startCanary(t);
  const scope = await registerDeployment(canary, { 'read-file': false, 'run-shell': true });
  const client = createCanaryClient({ baseUrl: canary.baseUrl, key: canary.ingestKey });
  const hooks = claudeAgentHooks({ client, scope, agent: 'claude-agent', allowOnAdmit: true,
    actions: { Read: 'read-file', Bash: 'run-shell' } });
  const signal = AbortSignal.timeout(5000);
  const pre = (name, input, id) => hooks.PreToolUse[0].hooks[0]({ hook_event_name: 'PreToolUse', tool_name: name,
    tool_input: input, tool_use_id: id, session_id: 's', transcript_path: '', cwd: '/' }, id, { signal });

  assert.deepEqual(await pre('Read', { file_path: '/srv/notes.txt' }, 'toolu_read_1'),
    { hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'allow', permissionDecisionReason: 'Admitted by Canary.' } });
  await hooks.PostToolUse[0].hooks[0]({ hook_event_name: 'PostToolUse', tool_name: 'Read', tool_input: { file_path: '/srv/notes.txt' },
    tool_response: 'ok', tool_use_id: 'toolu_read_1' }, 'toolu_read_1', { signal });

  const shell = await pre('Bash', { command: 'rm -rf /tmp/x' }, 'toolu_bash_1');
  assert.equal(shell.hookSpecificOutput.permissionDecision, 'deny');
  assert.match(shell.hookSpecificOutput.permissionDecisionReason, /^Canary blocked Bash/);
  const unmapped = await pre('WebFetch', { url: 'https://example.com' }, 'toolu_fetch_1');
  assert.equal(unmapped.hookSpecificOutput.permissionDecision, 'deny');
  // A replayed tool-use ID cannot be admitted twice.
  assert.equal((await pre('Read', { file_path: '/srv/notes.txt' }, 'toolu_read_1')).hookSpecificOutput.permissionDecision, 'deny');

  const recorded = (await journal(canary)).entries.filter(entry => entry.kind === 'event.assessed')
    .map(entry => JSON.parse(JSON.parse(entry.data).payload)).filter(payload => payload.id === 'toolu_read_1');
  assert.equal(recorded.length, 1);
  assert.equal(recorded[0].outcome, 'succeeded');
  assert.equal(recorded[0].agent, 'claude-agent');
  // The hook shapes match the SDK's Options['hooks'] at runtime.
  assert.deepEqual(Object.keys(hooks).every(name => claude.HOOK_EVENTS.includes(name)), true);
});
