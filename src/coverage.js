export function coverageReview({ sql, field, fail, now, actionDigest, simulate }) {
  function batch(body, key) {
    const items = body[key];
    if (!Array.isArray(items) || items.length < 1 || items.length > 25 ||
        items.some(item => !item || typeof item !== 'object' || Array.isArray(item))) {
      fail(400, 'Provide 1 to 25 ' + key + ' objects.');
    }
    return items;
  }

  function reconcile(body) {
    const source = field(body, 'source');
    const time = Date.parse(now());
    const seen = new Set();
    const rows = batch(body, 'observations').map(observation => {
      const id = field(observation, 'id');
      const deployment = field(observation, 'deployment');
      const action = field(observation, 'action');
      const digest = actionDigest(observation);
      const timestamp = field(observation, 'occurredAt');
      const occurred = Date.parse(timestamp);
      if (!Number.isFinite(occurred) || new Date(occurred).toISOString() !== timestamp || occurred > time) {
        fail(400, 'Provide a past or current UTC occurrence timestamp with milliseconds.');
      }
      if (seen.has(id)) fail(400, 'Observation IDs must be unique in a review.');
      seen.add(id);
      const gate = sql('SELECT * FROM gates WHERE event_id = ?').get(id);
      const claim = sql('SELECT * FROM execution_claims WHERE event_id = ?').get(id);
      const event = sql('SELECT * FROM events WHERE id = ?').get(id);
      const request = gate && JSON.parse(gate.request);
      const outcome = event && JSON.parse(event.payload);
      const status = !gate ? 'gate_missing'
        : gate.deployment !== deployment || request.action !== action || request.actionDigest !== digest ? 'gate_mismatch'
        : gate.decision !== 'allow' ? 'gate_denied'
        : !claim ? 'claim_missing'
        : claim.action_digest !== digest || timestamp < claim.claimed_at || timestamp >= claim.expires_at ? 'claim_mismatch'
        : !event ? 'outcome_missing'
        : outcome.deployment !== deployment || outcome.action !== action ||
          outcome.actionDigest !== digest ? 'outcome_mismatch'
        : event.result !== 'passed' ? 'outcome_requires_review' : 'matched';
      return { id, deployment, action, status };
    });
    return { source, reviewed_at: new Date(time).toISOString(), observed: rows.length,
      matched: rows.filter(row => row.status === 'matched').length, observations: rows };
  }

  function regress(body) {
    const cases = batch(body, 'cases');
    const seen = new Set();
    const results = cases.map(scenario => {
      const name = field(scenario, 'name');
      const expected = field(scenario, 'expected');
      if (seen.has(name)) fail(400, 'Scenario names must be unique.');
      seen.add(name);
      if (!['eligible', 'blocked'].includes(expected)) fail(400, 'Expected eligibility must be eligible or blocked.');
      if (!scenario.request || typeof scenario.request !== 'object' || Array.isArray(scenario.request)) {
        fail(400, 'Each scenario needs a proposed request.');
      }
      const { live, candidate } = simulate(scenario.request);
      const expectedReason = scenario.expectedReason == null ? null : field(scenario, 'expectedReason', 240);
      return { name, expected, expected_reason: expectedReason, live, candidate,
        passed: candidate.eligibility === expected && (!expectedReason || candidate.reason === expectedReason) };
    });
    return { reviewed_at: now(), passed: results.filter(result => result.passed).length,
      total: results.length, results };
  }

  return { reconcile, regress };
}
