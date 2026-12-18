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
  signals.sort((a, b) => priorities.indexOf(a.severity) - priorities.indexOf(b.severity) || a.id.localeCompare(b.id));
  return { as_of: asOf, outcome_grace_minutes: outcomeGraceMinutes, total: signals.length,
    truncated: signals.length > limit, signals: signals.slice(0, limit) };
}
