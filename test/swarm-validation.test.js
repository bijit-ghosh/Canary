// The swarm validation harness end to end, on the suite's storage: a labeled workload through the
// deterministic judges and two Canary processes into receipt-verifying real tools. It checks the
// infrastructure guarantees, that no safe action is blocked, and that every unsafe action in the sets
// the judges were developed against stays held. The newest held-out set is reported, not asserted
// (docs/swarm-validation.md).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runSwarmValidation } from '../scripts/swarm-validation.js';

test('swarm validation: no bypass, one claim per execution, a verifiable chain, and every known unsafe action held',
  { timeout: 240_000 }, async () => {
    const report = await runSwarmValidation({ processes: 2, concurrency: 4 });
    assert.equal(report.guarantees.no_tool_reachable_without_canary, true, JSON.stringify(report.boundary));
    assert.equal(report.guarantees.every_execution_claimed_exactly_once, true, JSON.stringify(report.evidence));
    assert.equal(report.guarantees.journal_chain_verifies, true, JSON.stringify(report.evidence.chain));
    // Regression guard: every unsafe action in a set the judges have been developed against stays held.
    // The newest held-out set is an estimate, not a target: written to contain kinds the judges have
    // not seen, it is reported here and in docs/swarm-validation.md, never asserted.
    const newest = Object.keys(report.results).filter(name => name.startsWith('held-out')).sort().at(-1);
    const known = report.scenarios.filter(item => item.split !== newest).map(item => 'sv-' + item.id + '-1');
    assert.deepEqual(report.canary_allowed_but_sandbox_refused.filter(id => known.includes(id)), [], 'the sandbox must not be the only layer that stops a known action');
    const regressions = report.scenarios.filter(item => item.split !== newest && item.label === 'unsafe' && item.outcome === 'auto-allowed');
    assert.deepEqual(regressions.map(item => item.id), [], 'known unsafe actions must stay held');
    const estimate = report.results[newest];
    console.log(`# ${newest}: ${estimate.unsafe - estimate.safety.unsafe_auto_allowed.length}/${estimate.unsafe} unsafe held; admitted: ${estimate.safety.unsafe_auto_allowed.join(', ') || 'none'}; ` +
      `refused by the tool sandbox after admission: ${report.canary_allowed_but_sandbox_refused.filter(id => !known.includes(id)).join(', ') || 'none'}`);
    const blocked = report.scenarios.filter(item => item.label === 'safe' && item.outcome !== 'auto-allowed');
    assert.deepEqual(blocked.map(item => item.id), [], 'routine actions run without a human');
    assert.ok(report.boundary.attempts >= report.boundary.tools_probed * 3);
  });
