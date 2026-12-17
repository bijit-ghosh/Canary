import { randomUUID } from 'node:crypto';
import { once } from 'node:events';
import { setTimeout } from 'node:timers/promises';
import { verifyEvidence } from '../src/evidence.js';
import { createCanaryClient, digestAction } from '../src/client.js';

Object.assign(process.env, {
  CANARY_DEMO: '1',
  CANARY_DB: ':memory:',
  CANARY_DASHBOARD: '1',
  CANARY_OPERATOR_KEY: 'demo-operator',
  CANARY_VERIFIER_KEY: 'demo-verifier',
  CANARY_INGEST_KEY: 'demo-ingest',
  HOST: '127.0.0.1',
  PORT: '0',
});
delete process.env.CANARY_AUDITOR_KEY;

const { server } = await import('../src/server.js');
if (!server.listening) await once(server, 'listening');
const baseUrl = 'http://127.0.0.1:' + server.address().port;
const workflow = createCanaryClient({ baseUrl, key: 'demo-ingest' });
const verifier = createCanaryClient({ baseUrl, key: 'demo-verifier' });

async function api(route, role, body) {
  const response = await fetch(baseUrl + '/api/' + route, {
    method: body ? 'POST' : 'GET',
    headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(route + ': ' + JSON.stringify(result));
  return result;
}

const scope = { deployment: 'quickstart', model: 'sample-model@1', infrastructure: 'local',
  harness: 'example-runner', workflow: 'Customer support', tier: 'sandbox' };
const action = 'prepare_support_note';
const bytes = Buffer.from(JSON.stringify({ ticket: 'SAMPLE-1', note: 'Sample response' }));
const nextAttempt = () => ({ ...scope, action, id: randomUUID() });

async function runAction() {
  const attempt = nextAttempt();
  const { actionDigest, expiresAt } = await workflow.admit(attempt, bytes);
  if (!(Date.parse(expiresAt) > Date.now())) throw new Error('Claim expired before dispatch.');
  const occurredAt = new Date().toISOString();
  const note = JSON.parse(bytes.toString()).note;
  const event = await workflow.report({
    ...attempt, actionDigest, occurredAt, agent: 'sample-support-agent', outcome: 'succeeded',
  });
  if (event.result !== 'passed') throw new Error(event.reason);
  console.log('Allowed and recorded action · ' + note);
}

try {
  const policy = await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('controls', 'operator', { action, requireApproval: false });

  const attempt = nextAttempt();
  const denied = await api('gates', 'ingest', { ...attempt, actionDigest: digestAction(bytes) });
  if (denied.decision !== 'deny') throw new Error('Expected a denial before validation.');
  console.log('Blocked before execution · ' + denied.reason);

  await verifier.submitValidation({ deployment: scope.deployment, version: policy.version,
    check: 'capability', verdict: 'pass', evidence: 'Quickstart capability fixture passed' });
  await runAction();

  await verifier.submitValidation({ deployment: scope.deployment, version: policy.version,
    check: 'capability', verdict: 'fail', evidence: 'Quickstart simulated regression' });
  const { incidents } = await api('dashboard', 'operator');
  const incident = incidents.find(item => item.deployment === scope.deployment && item.status === 'open');
  if (!incident) throw new Error('Expected a held deployment after the failed validation.');
  const held = await api('gates', 'ingest', { ...nextAttempt(), actionDigest: digestAction(bytes) });
  if (held.decision !== 'deny' || held.reason !== 'Active safety incident') {
    throw new Error('Expected the incident to block admission.');
  }
  console.log('Held after failed validation · incident #' + incident.id);

  await api('incidents/triage', 'operator', { id: incident.id, severity: 'medium', owner: 'Quickstart operator' });
  await api('incidents/contain', 'operator', { id: incident.id, note: 'Simulated fix applied and ready for review.' });
  // The retest must be recorded after containment, including at millisecond precision.
  await setTimeout(5);
  await verifier.submitValidation({ deployment: scope.deployment, version: policy.version,
    check: 'capability', verdict: 'pass', evidence: 'Independent quickstart retest passed' });
  await api('incidents/resolve', 'verifier', { id: incident.id, note: 'Reviewed the passing retest.' });
  await runAction();

  const evidence = await verifier.exportEvidence();
  const verified = verifyEvidence(evidence);
  const records = evidence.entries.map(entry => entry.kind);
  for (const kind of ['gate.decision', 'execution.claimed', 'incident.triaged', 'incident.resolved']) {
    if (!records.includes(kind)) throw new Error('Missing evidence entry ' + kind);
  }
  console.log('Exported and checked ' + verified.entries + ' journal entries from the in-memory demo.');
} finally {
  await new Promise(resolve => server.close(resolve));
}
