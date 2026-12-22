import { digestAction } from './client.js';

const scopeFields = ['deployment', 'model', 'infrastructure', 'harness', 'workflow', 'tier'];
const canonical = value => typeof value === 'string' && value.length > 0 &&
  value.length <= 120 && value === value.trim();

export class OutcomeDeliveryError extends Error {
  constructor(outcome, cause, executionError) {
    super('The action was attempted. Retry delivery of the outcome only.', { cause });
    this.name = 'OutcomeDeliveryError';
    this.outcome = outcome;
    this.executionError = executionError;
  }
}

export function createGovernedRuntime({ client, scope, agent, allowedActions, dispatch,
  deliverOutcome, beforeDispatch, beforeAdmission, probes, maxActionBytes = 65_536 }) {
  if (typeof client?.admit !== 'function' || typeof dispatch !== 'function' ||
      (deliverOutcome === undefined ? typeof client.report !== 'function' : typeof deliverOutcome !== 'function') ||
      (beforeDispatch !== undefined && typeof beforeDispatch !== 'function') ||
      (beforeAdmission !== undefined && typeof beforeAdmission !== 'function')) {
    throw new TypeError('Configure a Canary client, a trusted dispatch function, and an outcome delivery path.');
  }
  if (!scopeFields.every(field => canonical(scope?.[field])) || !canonical(agent) ||
      !['sandbox', 'limited', 'production'].includes(scope.tier)) {
    throw new TypeError('Configure the exact registered deployment scope, tier, and agent.');
  }
  if (!Array.isArray(allowedActions) || !allowedActions.length || !allowedActions.every(canonical) ||
      !Number.isSafeInteger(maxActionBytes) || maxActionBytes < 1) {
    throw new TypeError('Configure a nonempty action allowlist and a positive byte limit.');
  }
  if (probes !== undefined && (typeof probes?.read !== 'function' || typeof probes?.client?.recordProbeReading !== 'function')) {
    throw new TypeError('probes needs a read function and a Canary client with the advisor credential.');
  }
  const registered = Object.fromEntries(scopeFields.map(field => [field, scope[field]]));
  const allowed = new Set(allowedActions);
  const deliver = deliverOutcome ?? (event => client.report(event));

  async function execute({ id, action, actionBytes, approvalRef, runId, intent }) {
    if (!canonical(id) || !allowed.has(action) || (approvalRef != null && !canonical(approvalRef)) ||
        (runId != null && !canonical(runId)) || (intent != null && (!canonical(intent) || intent.length > 64))) {
      throw new Error('Action is outside the runtime allowlist or has an invalid attempt ID or approval.');
    }
    if (typeof actionBytes !== 'string' && !(actionBytes instanceof Uint8Array)) {
      throw new TypeError('Action bytes must be a string or a byte array.');
    }
    if (Buffer.byteLength(actionBytes) > maxActionBytes) throw new Error('Action exceeds the runtime byte limit.');
    const bytes = Buffer.from(actionBytes);
    const actionDigest = digestAction(bytes);
    const attempt = { ...registered, id, action, ...(approvalRef == null ? {} : { approvalRef }),
      ...(runId == null ? {} : { runId }), ...(intent == null ? {} : { intent }) };
    // Runtime interpretability probes read the model's internals for this exact action and report
    // before admission. A failing probe hook blocks the action: it never runs unread.
    if (probes) {
      const readings = await probes.read(Object.freeze({ id, action, actionBytes: bytes, actionDigest,
        deployment: registered.deployment, ...(runId == null ? {} : { runId }) }));
      if (!Array.isArray(readings)) throw new TypeError('probes.read must return an array of readings.');
      for (const reading of readings) {
        await probes.client.recordProbeReading({ id, deployment: registered.deployment, actionDigest, probe: reading.probe,
          probeVersion: reading.version, score: reading.score, detail: reading.detail });
      }
    }
    // A judge swarm or other reviewer submits advice for these exact bytes before admission. A
    // failing hook blocks the action.
    if (beforeAdmission) {
      await beforeAdmission(Object.freeze({ id, action, actionBytes: bytes, actionDigest, deployment: registered.deployment,
        ...(runId == null ? {} : { runId }), ...(intent == null ? {} : { intent }) }));
    }
    const claim = await client.admit(attempt, bytes);
    const occurredAt = new Date().toISOString();
    if (claim?.actionDigest !== actionDigest || digestAction(bytes) !== actionDigest ||
        !(Date.parse(claim.expiresAt) > Date.parse(occurredAt))) {
      throw new Error('Execution claim failed the local digest or deadline check.');
    }

    // Persist the intent before the side effect so a crash leaves a record to reconcile.
    if (beforeDispatch) await beforeDispatch(Object.freeze({ ...attempt, actionDigest, agent, occurredAt }));

    let result;
    let executionError;
    let outcome = 'succeeded';
    try {
      result = await dispatch({ action, actionBytes: bytes, idempotencyKey: id, receipt: claim.receipt });
    } catch (error) {
      executionError = error;
      outcome = 'failed';
    }
    const event = Object.freeze({ ...attempt, actionDigest, agent, occurredAt, outcome });
    try {
      await deliver(event);
    } catch (error) {
      throw new OutcomeDeliveryError(event, error, executionError);
    }
    if (outcome === 'failed') throw executionError;
    return result;
  }

  return { execute };
}
