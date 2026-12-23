import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { digestAction } from '../src/client.js';
import { verifyEvidence } from '../src/evidence.js';

test('selectable assurance modes, advisory escalation, runtime holds and decision explanations', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_AUDITOR_KEY: 'demo-auditor' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port + '/api/';
  async function api(route, role, data, status = 200) {
    const response = await fetch(base + route, {
      method: data ? 'POST' : 'GET', headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' },
      body: data && JSON.stringify(data),
    });
    const result = await response.json();
    assert.equal(response.status, status, route + ': ' + JSON.stringify(result));
    return result;
  }
  const scope = { deployment: 'modes', model: 'model@1', infrastructure: 'local', harness: 'test',
    workflow: 'triage', tier: 'sandbox' };
  const bytes = id => JSON.stringify({ ticket: id });
  const attempt = (id, extra = {}) => ({ ...scope, id, action: 'reply', actionDigest: digestAction(bytes(id)), ...extra });
  const advise = (id, assessor, family, risk, confidence = 0.9, status = 200) => api('advisories', 'advisor', {
    id, deployment: scope.deployment, actionDigest: digestAction(bytes(id)), assessor, assessorFamily: family,
    assessorVersion: 'v1', risk, confidence, rationale: `${assessor} judged ${risk}`,
  }, status);

  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1, check: 'capability',
    verdict: 'pass', evidence: 'fixture' });
  await api('controls', 'operator', { action: 'reply', requireApproval: false });

  // Defaults keep earlier behavior and disclose what is not covered.
  const initial = await api('assurance/coverage?deployment=modes', 'auditor');
  assert.equal(initial.profile.version, 0);
  assert.ok(initial.gaps.includes('semantic_review') && initial.gaps.includes('human_approval'));
  assert.equal(initial.boundaries.find(boundary => boundary.control === 'audit_journal').state, 'enforced');
  assert.equal((await api('gates', 'ingest', attempt('default'))).decision, 'allow');

  await api('assurance/profiles', 'operator', { deployment: 'modes', semanticReview: 'bogus' }, 400);
  await api('assurance/profiles', 'operator', { deployment: 'modes', minAssessors: 1, minAssessorFamilies: 2 }, 400);
  await api('assurance/profiles', 'operator', { deployment: 'modes', unknownMode: true }, 400);
  await api('assurance/profiles', 'ingest', { deployment: 'modes', semanticReview: 'required' }, 403);
  const profile = await api('assurance/profiles', 'operator', { deployment: 'modes', semanticReview: 'required',
    minAssessors: 2, minAssessorFamilies: 2 });
  assert.equal(profile.version, 1);

  // Missing advice blocks; the decision trace names the failing check and skips none silently.
  const missing = await api('gates', 'ingest', attempt('no-advice'));
  assert.equal(missing.decision, 'deny');
  assert.equal(missing.reason, 'Required semantic risk assessment is incomplete');
  assert.ok(!Object.hasOwn(missing, 'explanation'), 'workflows do not receive the explanation');
  await api('gates/no-advice/explanation', 'ingest', undefined, 403);
  const explained = await api('gates/no-advice/explanation', 'verifier');
  assert.equal(explained.explanation.profile_version, 1);
  assert.deepEqual(explained.explanation.checks.at(-2), { check: 'semantic_review', outcome: 'fail',
    reason: 'Required semantic risk assessment is incomplete' });
  assert.deepEqual(explained.explanation.checks.at(-1), { check: 'interpretability_probe', outcome: 'not_evaluated' });
  assert.ok(explained.explanation.checks.slice(0, -2).every(check => check.outcome === 'pass'));
  assert.deepEqual(explained.explanation.semantic_review.incomplete,
    ['only 0 of 2 required assessments', 'only 0 of 2 independent assessor families']);

  // Advisors are a separate, narrow role.
  await api('gates', 'advisor', attempt('x'), 403);
  await api('evidence', 'advisor', undefined, 403);
  await api('advisories', 'ingest', { id: 'x' }, 403);

  // Two independent low-risk assessments allow; one family is not enough.
  await advise('agreed', 'judge-a', 'family-1', 'low');
  await advise('agreed', 'judge-a', 'family-1', 'low');
  await advise('agreed', 'judge-a', 'family-1', 'medium', 0.9, 409);
  await advise('agreed', 'judge-b', 'family-1', 'low');
  await advise('one-family', 'judge-a', 'family-1', 'low');
  await advise('one-family', 'judge-b', 'family-1', 'low');
  assert.equal((await api('gates', 'ingest', attempt('one-family'))).decision, 'deny');
  assert.deepEqual((await api('gates/one-family/explanation', 'operator')).explanation.semantic_review.incomplete,
    ['only 1 of 2 independent assessor families']);
  await advise('agreed', 'judge-c', 'family-2', 'low');
  await api('advisories', 'advisor', { id: 'agreed', deployment: 'modes', actionDigest: digestAction('other bytes'),
    assessor: 'judge-d', assessorFamily: 'family-3', assessorVersion: 'v1', risk: 'low', confidence: 1,
    rationale: 'wrong bytes' }, 200);
  const agreed = await api('gates', 'ingest', attempt('agreed'));
  assert.equal(agreed.decision, 'allow', agreed.reason);
  await api('advisories', 'advisor', { id: 'agreed', deployment: 'modes', actionDigest: digestAction('other bytes'),
    assessor: 'judge-e', assessorFamily: 'family-3', assessorVersion: 'v1', risk: 'low', confidence: 1,
    rationale: 'wrong bytes after gate' }, 409);
  const snapshot = (await api('gates/agreed/explanation', 'operator')).explanation.semantic_review.snapshot;
  assert.equal(snapshot.advisory_ids.length, 3, 'advice for other bytes is excluded from the frozen snapshot');
  assert.match(snapshot.digest, /^[a-f0-9]{64}$/);
  assert.equal((await api('claims', 'ingest', attempt('agreed'), 201)).decision, 'allow');
  await advise('agreed', 'judge-late', 'family-9', 'critical', 0.9, 409);

  // High risk escalates to a human; only an approval made after the advice and bound to the bytes counts.
  await api('approvals', 'operator', { id: 'risky', workflow: 'triage', action: 'reply', reference: 'early',
    actionDigest: digestAction(bytes('risky')) });
  await advise('risky', 'judge-a', 'family-1', 'high');
  await advise('risky', 'judge-c', 'family-2', 'low');
  const early = await api('gates', 'ingest', attempt('risky', { approvalRef: 'early' }));
  assert.equal(early.reason, 'Semantic risk escalation requires a human approval made after the advice');
  const escalation = (await api('gates/risky/explanation', 'operator')).explanation.semantic_review;
  assert.deepEqual(escalation.escalations, ['risk at or above high', 'assessor disagreement']);

  await advise('reviewed', 'judge-a', 'family-1', 'medium', 0.3);
  await advise('reviewed', 'judge-c', 'family-2', 'low');
  await api('approvals', 'operator', { id: 'reviewed', workflow: 'triage', action: 'reply', reference: 'human-ok',
    actionDigest: digestAction(bytes('reviewed')) });
  const reviewed = await api('gates', 'ingest', attempt('reviewed', { approvalRef: 'human-ok' }));
  assert.equal(reviewed.decision, 'allow', reviewed.reason);
  const human = (await api('gates/reviewed/explanation', 'operator')).explanation.semantic_review;
  assert.deepEqual(human.escalations, ['confidence below 0.6']);
  assert.equal(human.human_approval_applied, true);

  // A profile change between gate and claim invalidates the unclaimed gate.
  await api('assurance/profiles', 'operator', { deployment: 'modes', semanticReview: 'required',
    minAssessors: 2, minAssessorFamilies: 2, approvals: 'all' });
  const changed = await api('claims', 'ingest', attempt('reviewed', { approvalRef: 'human-ok' }), 409);
  assert.equal(changed.reason, 'Assurance profile changed since the gate');
  const denials = (await api('gates/reviewed/explanation', 'auditor')).claim_denials;
  assert.deepEqual(denials.map(denial => denial.reason), ['Assurance profile changed since the gate']);
  const all = await api('assurance/coverage?deployment=modes', 'verifier');
  assert.equal(all.boundaries.find(boundary => boundary.control === 'human_approval').state, 'enforced');
  assert.equal(all.history.length, 2);

  // Approval mode "all" requires approval even for controls that do not.
  await advise('needs-approval', 'judge-a', 'family-1', 'low');
  await advise('needs-approval', 'judge-c', 'family-2', 'low');
  assert.equal((await api('gates', 'ingest', attempt('needs-approval'))).reason, 'Missing or invalid prior approval');

  // Simulation reports the same check trace without writing state.
  const simulated = await api('policies/simulate', 'operator', { ...attempt('simulated'), candidate: { paused: true } });
  assert.equal(simulated.live.checks.find(check => check.outcome === 'fail').check, 'prior_approval');
  assert.equal(simulated.candidate.checks.find(check => check.outcome === 'fail').check, 'deployment_pause');

  // Correlated misses: every assessor rated a later failure below high.
  await api('assurance/profiles', 'operator', { deployment: 'modes', semanticReview: 'required',
    minAssessors: 2, minAssessorFamilies: 2, approvals: 'all', runtimeMonitor: 'hold' });
  await api('events', 'ingest', { ...attempt('agreed'), agent: 'agent', outcome: 'failed', occurredAt: new Date().toISOString() }, 201);
  const performance = await api('advisories/performance', 'verifier');
  assert.equal(performance.shared_misses, 1);
  assert.equal(performance.assessors.find(row => row.assessor === 'judge-c').missed_failures, 1);
  // Monitoring raises the miss: each judge that rated it safe, and every judge missing it together.
  const signals = (await api('monitoring', 'operator')).signals.filter(signal => signal.deployment === 'modes');
  assert.ok(signals.some(signal => signal.kind === 'judge_missed_failure' && signal.subject.startsWith('judge-c@')));
  assert.equal(signals.find(signal => signal.kind === 'judge_shared_miss').detail.split(' ')[0], '1');

  // The failed outcome opened an incident; relaxing modes during an incident is refused.
  await api('assurance/profiles', 'operator', { deployment: 'modes', semanticReview: 'advisory' }, 409);
});
