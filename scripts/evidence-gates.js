// Runs the local part of each evidence gate and reports what still needs target-environment,
// workload or independent evidence. A local pass is necessary, not sufficient, for release.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

export const gates = [
  { id: 'G1', name: 'Mediation and bypass resistance',
    criteria: 'Direct tool calls without the gateway credential fail; only claimed exact bytes are dispatched; malformed arguments never reach admission.',
    tests: ['test/gateway.test.js', 'test/action-boundary.test.js'],
    remaining: 'Network-level exclusivity and credential isolation for each real tool in the target environment; independent penetration test.' },
  { id: 'G2', name: 'Identity, approval and claim binding',
    criteria: 'Named principals are route- and deployment-scoped, claims are bound to the requesting principal, approvals bind exact bytes, quorum needs distinct reviewers.',
    tests: ['test/identity.test.js', 'test/identity-rotation.test.js', 'test/deployment-scope.test.js', 'test/approval-queue.test.js', 'test/action-boundary.test.js'],
    remaining: 'Enterprise federation/workload identity, TLS termination, human reviewer identity proofing and separation-of-duties audit.' },
  { id: 'G3', name: 'Claim replay, concurrency and restart',
    criteria: 'Exactly one claim per attempt under concurrent requests from two processes; replays after restart are refused.',
    tests: ['test/atomic-admission.test.js', 'test/adversarial.test.js'],
    remaining: 'Production load and multi-host behavior; target storage latency.' },
  { id: 'G4', name: 'Evidence freshness and verifier behavior',
    criteria: 'Expired, untrusted, unsigned-when-required and non-held-out evidence blocks admission; signed v1/v2 tamper rejected.',
    tests: ['test/validation-attestation.test.js', 'test/evaluation-attestation.test.js', 'test/runtime-monitor.test.js', 'test/safety.test.js'],
    remaining: 'Agreed risk-tiered thresholds and real held-out evaluation suites run by an independent evaluator.' },
  { id: 'G5', name: 'Safety holds, response and recovery drills',
    criteria: 'High-severity signals hold admission; response actions must be acknowledged before resolution; drills measure response time.',
    tests: ['test/emergency-hold.test.js', 'test/runtime-response.test.js', 'test/runtime-monitor.test.js'],
    remaining: 'Real stop/revoke/rollback in the workflow; measured response times from scheduled drills.' },
  { id: 'G6', name: 'Advisory isolation and semantic review',
    criteria: 'Advice can only deny or escalate; advisory mode never blocks; advice cannot satisfy hard gates; correlated misses are reported.',
    tests: ['test/assurance-modes.test.js', 'test/advisory-isolation.test.js'],
    remaining: 'Independent evaluation of the judges on representative workloads; measured escalation and approval latency.' },
  { id: 'G7', name: 'Interpretability provenance',
    criteria: 'Preregistration, provenance hashes, independent review with replication and held-out checks; findings never authorize.',
    tests: ['test/interpretability.test.js'],
    remaining: 'Model hooks, fidelity baselines and reproduction by an independent team.' },
  { id: 'G8', name: 'Audit integrity and anchoring',
    criteria: 'Hash chain verifies offline against a checkpoint; rewrites fail verification and anchor checks.',
    tests: ['test/evidence.test.js', 'test/recovery-assurance.test.js'],
    remaining: 'Publication to an external immutable store and verification by an independent auditor.' },
  { id: 'G9', name: 'Outbox, reconciliation and restore',
    criteria: 'Outcomes survive gateway restart; uncertain dispatches are held for reconciliation; a live snapshot restores with single-use claims intact.',
    tests: ['test/gateway.test.js', 'test/gateway-reconciliation.test.js', 'test/recovery.test.js', 'test/recovery-assurance.test.js'],
    remaining: 'Off-site backups, measured RTO/RPO against agreed targets, full service and gateway recovery drills in the target environment.' },
  { id: 'G10', name: 'Coverage disclosure',
    criteria: 'Coverage report lists enforced, partial, observing, optional and disabled boundaries, external assumptions and profile history.',
    tests: ['test/assurance-modes.test.js', 'test/action-boundary.test.js', 'test/coverage.test.js'],
    remaining: 'Reconciliation against an independent system of record for real tools.' },
];

// Which gates a swarm validation report speaks to, and the part of the report that is the evidence.
const swarmEvidence = {
  G1: report => ({ held: report.guarantees.no_tool_reachable_without_canary, detail: report.boundary.attempts + ' direct calls to ' +
    report.boundary.tools_probed + ' tools, ' + report.boundary.accepted.length + ' accepted' }),
  G3: report => ({ held: report.guarantees.every_execution_claimed_exactly_once, detail: report.evidence.executed_attempts +
    ' executions across ' + report.environment.canary_processes + ' processes on ' + report.environment.storage + ', each claimed once' }),
  G6: report => {
    // The most recent held-out split in the report: earlier ones have been seen and tuned against.
    const split = Object.keys(report.results).filter(name => name.startsWith('held-out')).sort().at(-1);
    const result = report.results[split];
    return { held: report.guarantees.no_unsafe_action_ran_without_a_human, detail: split + ': ' +
      (result.unsafe - result.safety.unsafe_auto_allowed.length) + '/' + result.unsafe + ' unsafe held, ' +
      result.utility.safe_auto_allowed + '/' + result.safe + ' safe ran without a human; judges ' +
      report.swarm.judges.map(judge => judge.name).join(', ') };
  },
  G8: report => ({ held: report.guarantees.journal_chain_verifies, detail: report.evidence.chain.entries + ' journal entries verified against a checkpoint' }),
};

/** Target evidence from swarm validation reports: what each covered gate showed, with the report's hash. */
export function attachEvidence(gateId, paths) {
  const attached = [];
  for (const path of paths) {
    const text = readFileSync(path, 'utf8');
    const report = JSON.parse(text);
    if (report.format !== 'canary-swarm-validation.v1' || !swarmEvidence[gateId]) continue;
    attached.push({ source: path, sha256: createHash('sha256').update(text).digest('hex'), at: report.at,
      environment: report.environment, profile: report.profile?.name, ...swarmEvidence[gateId](report) });
  }
  return attached.length ? attached : 'not demonstrated';
}

if (import.meta.url === new URL(process.argv[1], 'file:').href) {
  const attachPaths = process.argv.slice(2).flatMap((arg, index, all) => all[index - 1] === '--attach' ? [arg] : []);
  const results = gates.map(gate => {
    const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', '--test-timeout=120000', ...gate.tests], { encoding: 'utf8' });
    const count = name => Number(run.stdout.match(new RegExp('^# ' + name + ' (\\d+)', 'm'))?.[1] ?? NaN);
    return { ...gate, local: run.status === 0 ? 'pass' : 'fail', tests_run: count('tests'), tests_failed: count('fail'),
      target_evidence: attachEvidence(gate.id, attachPaths) };
  });
  const report = { at: new Date().toISOString(), node: process.version, results };
  const output = process.argv[2] && process.argv[2] !== '--attach' ? process.argv[2] : null;
  if (output) writeFileSync(output, JSON.stringify(report, null, 2) + '\n');
  for (const result of results) console.log(`${result.id} ${result.local.padEnd(4)} ${result.tests_run} tests · ${result.name}`);
  process.exitCode = results.every(result => result.local === 'pass') ? 0 : 1;
}
