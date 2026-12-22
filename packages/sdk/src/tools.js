import { randomUUID } from 'node:crypto';
import { canonicalJson } from './canonical.js';
import { createGovernedRuntime } from './runtime.js';

/**
 * Canary refused the action, or could not be reached, before anything was dispatched.
 * Nothing ran, so the caller can report the reason to the model or ask for approval.
 */
export class CanaryBlockedError extends Error {
  constructor(tool, cause) {
    super(cause?.message || 'Canary did not admit the action.', { cause });
    this.name = 'CanaryBlockedError';
    this.tool = tool;
    this.status = cause?.status;
  }
}

const toolName = /^[A-Za-z0-9_.:-]{1,64}$/;
const optionValue = (value, name, input) => typeof value === 'function' ? value(name, input) : value;

/**
 * Wrap trusted tool functions so each call runs only with a single-use Canary claim for the
 * canonical JSON bytes of its input. The tool receives input parsed back from those bytes, so
 * what runs is exactly what was admitted.
 */
export function createGovernedTools({ client, scope, agent, tools, approvalRef, runId, intent,
  attemptId = () => randomUUID(), deliverOutcome, beforeDispatch, beforeAdmission, probes, maxActionBytes }) {
  if (!tools || typeof tools !== 'object' || Array.isArray(tools) || !Object.keys(tools).length) {
    throw new TypeError('Provide at least one tool.');
  }
  for (const [name, definition] of Object.entries(tools)) {
    if (!toolName.test(name) || typeof definition?.run !== 'function' ||
        (definition.description !== undefined && typeof definition.description !== 'string')) {
      throw new TypeError('Tool ' + JSON.stringify(name) + ' needs a name of up to 64 letters, digits, _ . : or -, and a run function.');
    }
  }
  if (typeof attemptId !== 'function') throw new TypeError('attemptId must be a function.');
  const definitions = new Map(Object.entries(tools));

  const pending = new Map();
  const runtime = createGovernedRuntime({
    client, scope, agent, deliverOutcome, beforeDispatch, beforeAdmission, probes, maxActionBytes,
    allowedActions: [...definitions.keys()],
    dispatch: ({ action, actionBytes, idempotencyKey, receipt }) => {
      pending.get(idempotencyKey)?.();
      return definitions.get(action).run(JSON.parse(actionBytes.toString('utf8')), { idempotencyKey, action, receipt });
    },
  });

  async function execute(name, input, options = {}) {
    if (!definitions.has(name)) throw new CanaryBlockedError(name, new Error('Tool ' + name + ' is not governed by this toolset.'));
    let actionBytes;
    let id;
    try {
      actionBytes = canonicalJson(input ?? {});
      id = options.id ?? attemptId(name, input);
    } catch (error) {
      throw new CanaryBlockedError(name, error);
    }
    if (pending.has(id)) throw new CanaryBlockedError(name, new Error('Attempt ' + id + ' is already in progress.'));
    let ran = false;
    pending.set(id, () => { ran = true; });
    try {
      return await runtime.execute({ id, action: name, actionBytes,
        approvalRef: options.approvalRef ?? optionValue(approvalRef, name, input),
        runId: options.runId ?? optionValue(runId, name, input),
        intent: options.intent ?? optionValue(intent, name, input) });
    } catch (error) {
      // Before dispatch nothing ran: report a block. After dispatch, surface the tool's own
      // error, or OutcomeDeliveryError when the outcome still has to be delivered.
      if (!ran) throw new CanaryBlockedError(name, error);
      throw error;
    } finally {
      pending.delete(id);
    }
  }

  return {
    execute,
    /** Tool names, descriptions and input schemas, for building framework tool definitions. */
    list: () => [...definitions].map(([name, definition]) => ({
      name, description: definition.description ?? name, inputSchema: definition.inputSchema, strict: definition.strict })),
  };
}

/** The text a framework adapter returns to the model when Canary blocks a call. */
export function blockedMessage(error) {
  return 'Canary blocked ' + error.tool + ': ' + error.message.replace(/[\s.]+$/, '') + '. The action did not run.';
}
