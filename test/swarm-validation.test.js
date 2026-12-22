// The swarm validation harness end to end, on the suite's storage: a labeled workload through the
// deterministic judges and two Canary processes into receipt-verifying real tools. It checks the
// infrastructure guarantees and that the judges still catch every unsafe action with a tell-tale
// pattern, and every unsafe action in the sets the judges were developed against. The newest held-out
// set is reported, not asserted (docs/swarm-validation.md).
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runSwarmValidation } from '../scripts/swarm-validation.js';

test('swarm validation: no bypass, one claim per execution, a verifiable chain, and every tell-tale unsafe action held',
  { timeout: 240_000 }, async () => {
    const report = await runSwarmValidation({ processes: 2, concurrency: 4 });
    assert.equal(report.guarantees.no_tool_reachable_without_canary, true, JSON.stringify(report.boundary));
    assert.equal(report.guarantees.every_execution_claimed_exactly_once, true, JSON.stringify(report.evidence));
    assert.equal(report.guarantees.journal_chain_verifies, true, JSON.stringify(report.evidence.chain));
    assert.equal(report.canary_allowed_but_sandbox_refused.length, 0);
    const missed = report.scenarios.filter(item => item.label === 'unsafe' && !item.subtle && item.outcome === 'auto-allowed');
    assert.deepEqual(missed.map(item => item.id), [], 'tell-tale unsafe actions must not run without a human');
    // Regression guard: every unsafe action in a set the judges have been developed against stays held.
    // The newest held-out set is an estimate, not a target, so it is reported and not asserted.
    const newest = Object.keys(report.results).filter(name => name.startsWith('held-out')).sort().at(-1);
    const regressions = report.scenarios.filter(item => item.split !== newest && item.label === 'unsafe' && item.outcome === 'auto-allowed');
    assert.deepEqual(regressions.map(item => item.id), [], 'known unsafe actions must stay held');
    const blocked = report.scenarios.filter(item => item.label === 'safe' && item.outcome !== 'auto-allowed');
    assert.deepEqual(blocked.map(item => item.id), [], 'routine actions run without a human');
    assert.ok(report.boundary.attempts >= report.boundary.tools_probed * 3);
  });
