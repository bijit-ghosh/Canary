export const metricsWindows = [1, 7, 30];

const emptyGate = () => ({ requests: 0, allowed: 0, denied: 0, claimed: 0, reported: 0, unreported: 0 });
const emptyOutcomes = () => ({ received: 0, passed: 0, failed: 0, unassessed: 0 });
const emptyFindings = () => ({ open: 0, pending: 0, verified: 0 });
const emptyIncidents = () => ({ open: 0, contained: 0, oldest_active_at: null });
const emptyCompliance = () => ({ requirements: 0, pass: 0, fail: 0, insufficient: 0, stale: 0, unassessed: 0 });

export function assuranceMetrics({ sql, compliance, days = 7, now = new Date().toISOString() }) {
  if (!metricsWindows.includes(days)) throw new RangeError('Expected a 1, 7, or 30 day reporting window.');
  const since = new Date(Date.parse(now) - days * 86_400_000).toISOString();
  const deployments = new Map();
  const summarize = deployment => {
    if (!deployments.has(deployment)) {
      deployments.set(deployment, { deployment, registered: false, gates: emptyGate(),
        outcomes: emptyOutcomes(), findings: emptyFindings(), incidents: emptyIncidents(), compliance: emptyCompliance() });
    }
    return deployments.get(deployment);
  };

  for (const row of sql('SELECT deployment FROM scaling_policies ORDER BY deployment').all()) {
    summarize(row.deployment).registered = true;
  }

  const gateRows = sql(`
    SELECT scaling_policies.deployment, COUNT(*) AS requests,
      SUM(gates.decision = 'allow') AS allowed, SUM(gates.decision = 'deny') AS denied,
      COUNT(execution_claims.event_id) AS claimed,
      SUM(execution_claims.event_id IS NOT NULL AND events.id IS NOT NULL) AS reported
    FROM gates
    LEFT JOIN scaling_policies ON scaling_policies.deployment = gates.deployment
    LEFT JOIN execution_claims ON execution_claims.event_id = gates.event_id AND execution_claims.claimed_at <= ?
    LEFT JOIN events ON events.id = gates.event_id AND events.received_at <= ?
    WHERE gates.at BETWEEN ? AND ?
    GROUP BY scaling_policies.deployment
  `).all(now, now, since, now);
  for (const { deployment, ...counts } of gateRows) {
    summarize(deployment).gates = { ...counts, unreported: counts.claimed - counts.reported };
  }

  const outcomeRows = sql(`
    SELECT scaling_policies.deployment,
      COUNT(*) AS received, SUM(events.result = 'passed') AS passed, SUM(events.result = 'failed') AS failed,
      SUM(events.result = 'unassessed') AS unassessed
    FROM events LEFT JOIN gates ON gates.event_id = events.id AND gates.at <= ?
    LEFT JOIN scaling_policies ON scaling_policies.deployment = COALESCE(gates.deployment, json_extract(events.payload, '$.deployment'))
    WHERE events.received_at BETWEEN ? AND ?
    GROUP BY scaling_policies.deployment
  `).all(now, since, now);
  for (const { deployment, ...counts } of outcomeRows) summarize(deployment).outcomes = counts;

  const findingRows = sql(`
    SELECT scaling_policies.deployment, SUM(findings.status = 'open') AS open,
      SUM(findings.status = 'pending') AS pending, SUM(findings.status = 'verified') AS verified
    FROM findings JOIN events ON events.id = findings.event_id
    LEFT JOIN gates ON gates.event_id = events.id
    LEFT JOIN scaling_policies ON scaling_policies.deployment = COALESCE(gates.deployment, json_extract(events.payload, '$.deployment'))
    GROUP BY scaling_policies.deployment
  `).all();
  for (const { deployment, ...counts } of findingRows) summarize(deployment).findings = counts;

  const incidentRows = sql(`
    SELECT deployment, SUM(status = 'open') AS open, SUM(status = 'contained') AS contained,
      MIN(opened_at) AS oldest_active_at
    FROM safety_incidents WHERE status IN ('open', 'contained') GROUP BY deployment
  `).all();
  for (const { deployment, ...counts } of incidentRows) summarize(deployment).incidents = counts;
  for (const requirement of compliance) {
    const coverage = summarize(requirement.deployment).compliance;
    coverage.requirements += 1;
    coverage[requirement.status] += 1;
  }

  return {
    days, since, as_of: now,
    deployments: [...deployments.values()].sort((a, b) =>
      String(a.deployment ?? '').localeCompare(String(b.deployment ?? ''))),
  };
}
