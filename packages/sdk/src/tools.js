import { randomUUID } from 'node:crypto';
import { canonicalJson } from './canonical.js';
import { createGovernedRuntime } from './runtime.js';
import { createResultScreen } from './result-screen.js';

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
 *
 * With `screen` (true, screen options, or a screen from createResultScreen), each result is
 * screened before it is returned: credentials redacted, plain injected instructions withheld or
 * marked. Findings (kinds only, never content) go to `reportScreen`, by default the client's
 * reportResultScreen; a failed report goes to `onScreenReportError` and never releases the result.
 */
export function createGovernedTools({ client, scope, agent, tools, approvalRef, runId, intent,
  attemptId = () => randomUUID(), deliverOutcome, beforeDispatch, beforeAdmission, probes, maxActionBytes,
  screen, reportScreen, onScreenReportError = () => {} }) {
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
  const resultScreen = screen === undefined || screen === false ? null
    : typeof screen?.screen === 'function' ? screen : createResultScreen(screen === true ? {} : screen);
  const report = reportScreen ?? (typeof client?.reportResultScreen === 'function' ? finding => client.reportResultScreen(finding) : null);
  if (reportScreen !== undefined && typeof reportScreen !== 'function') throw new TypeError('reportScreen must be a function.');
  if (typeof onScreenReportError !== 'function') throw new TypeError('onScreenReportError must be a function.');

  async function screened(id, name, result) {
    if (!resultScreen) return result;
    let outcome;
    try {
      outcome = resultScreen.screen(result, { tool: name });
    } catch {
      // A screen that fails never releases the unscreened result.
      outcome = { verdict: 'withheld', findings: ['unreadable'], redactions: 0,
        value: 'Canary withheld the result of ' + name + ': it could not be screened. The action ran; ask a person to review the result.' };
    }
    if (outcome.verdict !== 'clean' && report) {
      try {
        await report({ id, deployment: scope.deployment, action: name, verdict: outcome.verdict, findings: outcome.findings,
          redactions: outcome.redactions });
      } catch (error) {
        onScreenReportError(error, { id, action: name, verdict: outcome.verdict });
      }
    }
    return outcome.value;
  }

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
    let result;
    pending.set(id, () => { ran = true; });
    try {
      result = await runtime.execute({ id, action: name, actionBytes,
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
    return screened(id, name, result);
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
