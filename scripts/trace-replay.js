import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { open, readFile } from 'node:fs/promises';

const reasons = {
  'policy-passed': 'Policy and controls passed',
  'approval-required': 'Missing or invalid prior approval',
  'approval-revoked': 'Action approval was revoked',
  'capability-required': 'Fresh passing validation required: capability',
  'deployment-paused': 'Deployment paused',
  'incident-hold': 'Active safety incident',
  'scope-mismatch': 'Deployment scope mismatch',
};
const roles = ['ingest', 'operator', 'verifier'];
const maxBytes = 16_384;
const digest = value => createHash('sha256').update(value).digest('hex');
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const tiers = ['sandbox', 'limited'];

function fixtureCheck(condition, message) {
  if (!condition) throw new Error('Invalid fixture. ' + message);
}

async function readFixture(filename) {
  const file = await open(filename, 'r');
  let bytes;
  try {
    const info = await file.stat();
    fixtureCheck(info.isFile() && info.size <= maxBytes, 'Use a regular JSON file of at most 16 KiB.');
    const buffer = Buffer.alloc(maxBytes + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await file.read(buffer, offset, buffer.length - offset);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    fixtureCheck(offset <= maxBytes, 'Use a JSON file of at most 16 KiB.');
    bytes = buffer.subarray(0, offset);
  } finally {
    await file.close();
  }
  const fixture = JSON.parse(bytes.toString('utf8'));
  fixtureCheck(isObject(fixture) && Object.keys(fixture).every(key => ['version', 'traces'].includes(key)) &&
    fixture.version === 1 && Array.isArray(fixture.traces) && fixture.traces.length >= 1 && fixture.traces.length <= 25,
  'Provide version 1 and 1–25 traces.');
  const seen = new Set();
  return { fingerprint: digest(bytes), traces: fixture.traces.map((trace, index) => {
    const num = index + 1;
    fixtureCheck(isObject(trace) && Object.keys(trace).every(key =>
      ['id', 'observed', 'candidate', 'expected', 'expectedReason'].includes(key)) &&
      typeof trace.id === 'string' && /^trace-[0-9]{3}$/.test(trace.id) && !seen.has(trace.id),
    'Trace ' + num + ' needs a unique trace-NNN identifier and recognized fields.');
    seen.add(trace.id);
    const { observed, candidate } = trace;
    fixtureCheck(isObject(observed) && Object.keys(observed).every(key =>
      ['requiresApproval', 'approval', 'state', 'scope', 'capability', 'requestedTier'].includes(key)) &&
      typeof observed.requiresApproval === 'boolean' && ['absent', 'recorded', 'revoked'].includes(observed.approval) &&
      ['ready', 'paused', 'incident'].includes(observed.state) && ['match', 'mismatch'].includes(observed.scope) &&
      ['current', 'missing'].includes(observed.capability) &&
      (observed.requestedTier === undefined || tiers.includes(observed.requestedTier)),
    'Trace ' + num + ' needs recognized synthetic observation states.');
    fixtureCheck(isObject(candidate) && Object.keys(candidate).length >= 1 &&
      Object.entries(candidate).every(([key, value]) =>
        key === 'tier' ? tiers.includes(value) : ['paused', 'requireApproval'].includes(key) && typeof value === 'boolean'),
    'Trace ' + num + ' needs a candidate tier, pause or action approval change.');
    fixtureCheck(['eligible', 'blocked'].includes(trace.expected) &&
      (trace.expectedReason === undefined || typeof trace.expectedReason === 'string' && Object.hasOwn(reasons, trace.expectedReason)),
    'Trace ' + num + ' needs an expected decision and optional reason code.');
    return trace;
  }) };
}

async function replay({ fingerprint, traces }) {
  const keys = Object.fromEntries(roles.map(role => [role, randomBytes(24).toString('hex')]));
  Object.assign(process.env, { CANARY_DEMO: '0', CANARY_DASHBOARD: '0', CANARY_DB: ':memory:',
    HOST: '127.0.0.1', PORT: '0', CANARY_OPERATOR_KEY: keys.operator,
    CANARY_INGEST_KEY: keys.ingest, CANARY_VERIFIER_KEY: keys.verifier });
  for (const variable of ['CANARY_CREDENTIALS_FILE', 'CANARY_AUDITOR_KEY', 'CANARY_VALIDATION_ATTESTATION']) {
    delete process.env[variable];
  }
  const { server } = await import('../src/server.js');
  try {
    if (!server.listening) await once(server, 'listening');
    const origin = 'http://127.0.0.1:' + server.address().port;
    async function api(route, role, data) {
      const response = await fetch(origin + '/api/' + route, {
        method: data ? 'POST' : 'GET', headers: { Authorization: 'Bearer ' + keys[role],
          'Content-Type': 'application/json' },
        body: data && JSON.stringify(data), signal: AbortSignal.timeout(5000),
      });
      const result = await response.json();
      if (!response.ok) throw new Error(route + ' returned ' + response.status + ': ' + JSON.stringify(result));
      return result;
    }

    const cases = [];
    for (const trace of traces) {
      const { observed, candidate } = trace;
      const scope = { deployment: trace.id, model: 'synthetic@1', infrastructure: 'isolated',
        harness: 'trace-replay', workflow: 'synthetic', tier: 'sandbox' };
      const request = { ...scope, id: trace.id + '-attempt', action: trace.id + '-action',
        actionDigest: digest(trace.id + ':synthetic-action') };
      const policy = await api('policies', 'operator', { ...scope, maxAgeMinutes: 1440, paused: observed.state === 'paused' });
      await api('controls', 'operator', { action: request.action, requireApproval: observed.requiresApproval });
      if (observed.capability === 'current') {
        await api('validations', 'verifier', { deployment: scope.deployment, version: policy.version,
          check: 'capability', verdict: 'pass', evidence: 'Synthetic capability fixture' });
      }
      if (observed.approval !== 'absent') {
        request.approvalRef = 'synthetic-approval';
        await api('approvals', 'operator', { ...request, reference: request.approvalRef });
        if (observed.approval === 'revoked') {
          await api('approvals/revoke', 'operator', { id: request.id, note: 'Synthetic revocation fixture' });
        }
      }
      if (observed.state === 'incident') {
        await api('incidents/hold', 'operator', { deployment: scope.deployment,
          reason: 'Synthetic incident', evidence: 'Synthetic incident fixture' });
      }
      const { expected, expectedReason } = trace;
      cases.push({ name: trace.id, expected, expectedReason: reasons[expectedReason],
        request: { ...request, candidate, tier: observed.requestedTier ?? scope.tier,
          workflow: observed.scope === 'mismatch' ? 'synthetic-other' : scope.workflow } });
    }

    const before = await api('evidence', 'verifier');
    const reviewed = await api('policies/regressions', 'operator', { cases });
    const after = await api('evidence', 'verifier');
    if (JSON.stringify(before) !== JSON.stringify(after)) throw new Error('Trace replay changed the evidence journal.');
    const manifest = JSON.parse(await readFile(new URL('../package.json', import.meta.url), 'utf8'));
    const revision = /^[a-f0-9]{40}$/.test(process.env.GITHUB_SHA ?? '') ? process.env.GITHUB_SHA : null;
    const decision = scope => ({ eligibility: scope.eligibility, reason: scope.reason,
      policy_version: scope.policy_version, control_version: scope.control_version });
    return {
      report_version: 1, fixture_sha256: fingerprint, engine_version: manifest.version, engine_revision: revision,
      total: reviewed.total, passed: reviewed.passed,
      results: reviewed.results.map(result => ({
        trace: result.name, expected: result.expected, expected_reason: result.expected_reason,
        baseline: decision(result.live), candidate: decision(result.candidate), passed: result.passed,
      })),
    };
  } finally {
    await new Promise(resolve => server.close(resolve));
  }
}

try {
  const args = process.argv.slice(2);
  if (args.length !== 1) throw new Error('Provide one trace fixture JSON file. Use --help for usage.');
  if (args[0] === '--help') console.log('Usage: node scripts/trace-replay.js FIXTURE.json');
  else {
    const report = await replay(await readFixture(args[0]));
    console.log(JSON.stringify(report, null, 2));
    if (report.passed !== report.total) process.exitCode = 2;
  }
} catch (error) {
  console.error('Trace replay failed. ' + error.message);
  process.exitCode = 1;
}
