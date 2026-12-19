export const outcomeGraceMinutes = 5;
const priorities = ['critical', 'high', 'medium', 'low'];
const limit = 100;

export function monitoringSnapshot({ sql, policies, incidents, requirements, asOf = new Date().toISOString() }) {
  const cutoff = new Date(Date.parse(asOf) - outcomeGraceMinutes * 60_000).toISOString();
  const signals = [];
  function add(kind, deployment, subject, severity, detail) {
    signals.push({ id: JSON.stringify([kind, deployment, subject]), kind, deployment, subject, severity, detail });
  }

  for (const incident of incidents) {
    if (incident.status !== 'resolved') {
      add('incident_hold', incident.deployment, String(incident.id), incident.severity ?? 'high',
        'Incident requires containment or independent clearance.');
    }
  }
  for (const policy of policies) {
    for (const check of policy.validation_checks) {
      if (check.status !== 'current') {
        add('validation', policy.deployment, check.check, check.status === 'expiring' ? 'medium' : 'high',
          'Required validation is ' + check.status.replaceAll('_', ' ') + '.');
      }
    }
  }
  for (const requirement of requirements) {
    if (requirement.status !== 'pass') {
      add('compliance', requirement.deployment, String(requirement.id), requirement.status === 'fail' ? 'high' : 'medium',
        requirement.reference + ' · assessment is ' + requirement.status + '.');
    }
  }

  // Group overdue claims by deployment and include counts and oldest expiry.
  const overdue = sql(`
    SELECT gates.deployment, COUNT(*) AS count, MIN(execution_claims.expires_at) AS oldest_expiry
    FROM execution_claims JOIN gates USING (event_id)
    LEFT JOIN events ON events.id = execution_claims.event_id
    WHERE events.id IS NULL AND execution_claims.expires_at <= ?
    GROUP BY gates.deployment
  `).all(cutoff);
  for (const item of overdue) {
    add('outcome_overdue', item.deployment, item.deployment, 'high',
      item.count + ' claimed action(s) without a reported outcome. Oldest claim expired ' + item.oldest_expiry + '.');
  }
  const exhausted = sql(`
    SELECT run.deployment, run.id, revision.max_claims
    FROM agent_runs AS run JOIN agent_revisions AS revision
      ON revision.deployment = run.deployment AND revision.agent = run.agent AND revision.version = run.version
    WHERE run.closed_at IS NULL AND revision.max_claims IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM agent_revisions AS newer WHERE newer.deployment = run.deployment
        AND newer.agent = run.agent AND newer.version > run.version)
      AND revision.max_claims <= (
        SELECT COUNT(*) FROM gates JOIN execution_claims USING (event_id)
        WHERE json_extract(gates.request, '$.runId') = run.id AND gates.deployment = run.deployment
      )
  `).all();
  for (const run of exhausted) {
    add('run_budget_exhausted', run.deployment, run.id, 'high',
      'The open run reached its limit of ' + run.max_claims + ' claimed actions.');
  }
  const responses = sql(`
    SELECT runtime_signals.deployment, runtime_signals.id, COUNT(*) AS open
    FROM runtime_responses JOIN runtime_signals ON runtime_signals.id = runtime_responses.signal_id
    WHERE runtime_signals.drill = 0 AND runtime_responses.status IN ('requested', 'failed')
    GROUP BY runtime_signals.id ORDER BY runtime_signals.id
  `).all();
  for (const item of responses) {
    add('response_pending', item.deployment, item.id, 'critical',
      item.open + ' runtime response action(s) are unacknowledged or failed.');
  }
  signals.sort((a, b) => priorities.indexOf(a.severity) - priorities.indexOf(b.severity) || a.id.localeCompare(b.id));
  return { as_of: asOf, outcome_grace_minutes: outcomeGraceMinutes, total: signals.length,
    truncated: signals.length > limit, signals: signals.slice(0, limit) };
}
