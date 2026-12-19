import { createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, rename, rm, rmdir, writeFile } from 'node:fs/promises';

const levels = ['critical', 'high', 'medium', 'low'];
const fingerprintPattern = /^[a-f0-9]{64}$/;
const kindPattern = /^[a-z][a-z0-9_]{0,63}$/;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');

function url(value, forCanary) {
  let parsed;
  try { parsed = new URL(value); }
  catch { throw new Error(forCanary ? 'Set CANARY_URL to a valid origin.' : 'Set CANARY_ALERT_WEBHOOK_URL to a valid HTTPS URL.'); }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname);
  if ((parsed.protocol !== 'https:' && !(forCanary && parsed.protocol === 'http:' && loopback)) ||
      parsed.username || parsed.password || parsed.hash || (forCanary && (parsed.pathname !== '/' || parsed.search))) {
    throw new Error(forCanary ? 'Use an HTTPS Canary origin or loopback HTTP.' : 'Use an HTTPS webhook URL without embedded credentials or a fragment.');
  }
  return parsed;
}

function summary(snapshot, minimum, includeDeployment) {
  if (!snapshot || typeof snapshot.truncated !== 'boolean' || !Array.isArray(snapshot.signals) || snapshot.signals.length > 100) {
    throw new Error('Canary returned a malformed monitoring snapshot.');
  }
  const alerts = new Map();
  for (const signal of snapshot.signals) {
    if (!signal || typeof signal.kind !== 'string' || !kindPattern.test(signal.kind) ||
        !levels.includes(signal.severity) ||
        (includeDeployment && (typeof signal.deployment !== 'string' || signal.deployment.length > 120))) {
      throw new Error('Canary returned an invalid monitoring signal.');
    }
    if (levels.indexOf(signal.severity) > levels.indexOf(minimum)) continue;
    const group = { kind: signal.kind, severity: signal.severity,
      ...(includeDeployment ? { deployment: signal.deployment } : {}) };
    const key = JSON.stringify(group);
    if (!alerts.has(key)) alerts.set(key, { ...group, count: 0 });
    alerts.get(key).count++;
  }
  return { minimum_severity: minimum, truncated: snapshot.truncated,
    alerts: [...alerts.keys()].sort().map(key => alerts.get(key)) };
}

function validPendingSummary(summary, minimum, includeDeployment) {
  return summary && Object.keys(summary).length === 3 && summary.minimum_severity === minimum &&
    typeof summary.truncated === 'boolean' && Array.isArray(summary.alerts) && summary.alerts.length <= 100 &&
    summary.alerts.every(group => group && Object.keys(group).length === (includeDeployment ? 4 : 3) &&
      typeof group.kind === 'string' && kindPattern.test(group.kind) &&
      levels.includes(group.severity) && levels.indexOf(group.severity) <= levels.indexOf(minimum) &&
      Number.isInteger(group.count) && group.count >= 1 && group.count <= 100 &&
      (!includeDeployment || typeof group.deployment === 'string' && group.deployment.length <= 120));
}

async function readState(file, context, minimum, includeDeployment) {
  let state;
  try { state = JSON.parse(await readFile(file, 'utf8')); }
  catch (error) {
    if (error.code !== 'ENOENT') throw new Error('Could not read the webhook state file.');
    return { version: 1, context, sequence: 0, delivered: null, pending: null };
  }
  const pending = state?.pending;
  if (!state || state.version !== 1 || state.context !== context ||
      !Number.isSafeInteger(state.sequence) || state.sequence < 0 ||
      !(state.delivered === null || typeof state.delivered === 'string' && fingerprintPattern.test(state.delivered)) ||
      !(pending === null || pending?.sequence === state.sequence + 1 &&
        validPendingSummary(pending.summary, minimum, includeDeployment))) {
    throw new Error('Webhook state is invalid or belongs to a different configuration.');
  }
  return state;
}

async function saveState(file, state) {
  const temp = file + '.' + randomBytes(8).toString('hex') + '.tmp';
  try {
    await writeFile(temp, JSON.stringify(state, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
    await rename(temp, file);
  } finally {
    await rm(temp, { force: true });
  }
}

export async function forwardAlerts(settings, fetcher = fetch) {
  const { source, key, webhook, webhookKey, stateFile, minimum = 'high', includeDeployment = false } = settings;
  const origin = url(source, true);
  const destination = url(webhook, false);
  if (typeof key !== 'string' || !key.trim() || typeof stateFile !== 'string' || !stateFile.trim() ||
      !levels.includes(minimum) || typeof includeDeployment !== 'boolean') {
    throw new Error('Set a Canary monitoring credential, a state path, and a valid minimum severity.');
  }
  const context = hash(JSON.stringify([origin.href, destination.href, minimum, includeDeployment]));
  const lock = stateFile + '.lock';
  try { await mkdir(lock, { mode: 0o700 }); }
  catch (error) {
    if (error.code === 'EEXIST') throw new Error('Another webhook run owns the state lock.');
    throw new Error('Could not create the webhook state lock.');
  }

  try {
    const state = await readState(stateFile, context, minimum, includeDeployment);
    if (!state.pending) {
      let snapshot;
      try {
        const response = await fetcher(new URL('/api/monitoring', origin), {
          headers: { Authorization: 'Bearer ' + key }, redirect: 'error', signal: AbortSignal.timeout(5000),
        });
        if (!response.ok) throw new Error('HTTP ' + response.status);
        snapshot = await response.json();
      } catch {
        throw new Error('Could not read a successful Canary monitoring snapshot.');
      }
      const next = summary(snapshot, minimum, includeDeployment);
      const fingerprint = hash(JSON.stringify(next));
      if (fingerprint === state.delivered || (!state.delivered && !next.alerts.length && !next.truncated)) {
        return { status: 'unchanged', sequence: state.sequence };
      }
      if (state.sequence === Number.MAX_SAFE_INTEGER) throw new Error('Webhook sequence exhausted.');
      state.pending = { summary: next, sequence: state.sequence + 1 };
      await saveState(stateFile, state);
    }

    const outgoing = JSON.stringify({ schema_version: 1, type: 'canary.monitoring.snapshot',
      sequence: state.pending.sequence, ...state.pending.summary });
    const idempotencyKey = hash(context + '\n' + outgoing);
    try {
      const response = await fetcher(destination, {
        method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5000),
        headers: { 'Content-Type': 'application/json', 'Idempotency-Key': idempotencyKey,
          ...(webhookKey ? { Authorization: 'Bearer ' + webhookKey } : {}) },
        body: outgoing,
      });
      if (!response.ok) throw new Error('HTTP ' + response.status);
    } catch {
      throw new Error('Webhook delivery failed. The pending snapshot will be retried on the next run.');
    }
    state.delivered = hash(JSON.stringify(state.pending.summary));
    state.sequence = state.pending.sequence;
    state.pending = null;
    await saveState(stateFile, state);
    return { status: 'forwarded', sequence: state.sequence };
  } finally {
    await rmdir(lock);
  }
}
