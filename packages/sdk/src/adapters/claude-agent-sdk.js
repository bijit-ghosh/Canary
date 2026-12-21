import { canonicalJson } from '../canonical.js';
import { digestAction } from '../client.js';
import { asText, checkFactory } from './shared.js';
import { blockedMessage } from '../tools.js';

/**
 * Build Claude Agent SDK MCP tools from a governed toolset. Each tool's `inputSchema` must be
 * a Zod raw shape, as the SDK's `tool()` requires.
 *
 *   import { createSdkMcpServer, tool } from '@anthropic-ai/claude-agent-sdk';
 *   const server = createSdkMcpServer({ name: 'canary', tools: claudeAgentTools(governed, { tool }) });
 */
export function claudeAgentTools(governed, { tool, onBlocked } = {}) {
  checkFactory(tool, 'tool');
  return governed.list().map(({ name, description, inputSchema }) => tool(name, description, inputSchema ?? {},
    async input => {
      try {
        return { content: [{ type: 'text', text: asText(await governed.execute(name, input)) }] };
      } catch (error) {
        if (error?.name !== 'CanaryBlockedError' || onBlocked === 'throw') throw error;
        const text = typeof onBlocked === 'function' ? asText(onBlocked(error)) : blockedMessage(error);
        return { content: [{ type: 'text', text }], isError: true };
      }
    }));
}

/**
 * Admission hooks for the Claude Agent SDK's own tools (Bash, Write, Edit, WebFetch and others).
 * PreToolUse asks Canary to admit the exact canonical tool input under the tool-use ID, and
 * PostToolUse or PostToolUseFailure records the outcome.
 *
 * The SDK process still holds the capability, so this is an admission check, not an exclusive
 * execution boundary. For tools that must never run without a claim, use claudeAgentTools or the
 * credential-holding gateway.
 */
export function claudeAgentHooks({ client, scope, agent, actions, unmapped = 'deny', allowOnAdmit = false,
  approvalRef, runId, onOutcomeError = () => {} }) {
  if (typeof client?.admit !== 'function' || typeof client?.report !== 'function') {
    throw new TypeError('Provide a Canary client with admit and report.');
  }
  const fields = ['deployment', 'model', 'infrastructure', 'harness', 'workflow', 'tier'];
  if (typeof agent !== 'string' || !agent || !fields.every(field => typeof scope?.[field] === 'string' && scope[field])) {
    throw new TypeError('Provide the registered deployment scope, tier, and agent.');
  }
  const registered = Object.fromEntries(fields.map(field => [field, scope[field]]));
  if (!['deny', 'allow'].includes(unmapped)) throw new TypeError('unmapped must be deny or allow.');
  const actionFor = typeof actions === 'function' ? actions : name => actions?.[name];
  const admitted = new Map();
  const decision = (permissionDecision, permissionDecisionReason) => ({
    hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision, permissionDecisionReason } });

  async function preToolUse(input) {
    const action = actionFor(input.tool_name, input.tool_input);
    if (!action) {
      return unmapped === 'deny'
        ? decision('deny', 'Canary has no action mapped for ' + input.tool_name + '.')
        : {};
    }
    try {
      const bytes = canonicalJson(input.tool_input ?? {});
      const extra = name => typeof name === 'function' ? name(input.tool_name, input.tool_input) : name;
      const attempt = { ...registered, id: input.tool_use_id, action };
      const reference = extra(approvalRef);
      const run = extra(runId);
      if (reference != null) attempt.approvalRef = reference;
      if (run != null) attempt.runId = run;
      const claim = await client.admit(attempt, bytes);
      if (claim?.actionDigest !== digestAction(bytes)) throw new Error('Claim does not match the tool input.');
      admitted.set(input.tool_use_id, { ...attempt, actionDigest: claim.actionDigest, agent,
        occurredAt: new Date().toISOString() });
    } catch (error) {
      return decision('deny', 'Canary blocked ' + input.tool_name + ': ' + (error?.message || 'admission failed') + '.');
    }
    return allowOnAdmit ? decision('allow', 'Admitted by Canary.') : {};
  }

  const recordOutcome = outcome => async input => {
    const event = admitted.get(input.tool_use_id);
    if (!event) return {};
    admitted.delete(input.tool_use_id);
    try {
      await client.report({ ...event, outcome });
    } catch (error) {
      onOutcomeError(error, { ...event, outcome });
    }
    return {};
  };

  return {
    PreToolUse: [{ hooks: [preToolUse] }],
    PostToolUse: [{ hooks: [recordOutcome('succeeded')] }],
    PostToolUseFailure: [{ hooks: [recordOutcome('failed')] }],
  };
}
