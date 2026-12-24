export const metricsWindows = [1, 7, 30];

// Indexes that let the dashboard, metrics and monitoring answer without reading whole gate and
// event rows, which carry the full decision explanation. An existing database builds them once, at its first start.
// SQLite compares a TEXT column with an indexed expression only when the expression is also cast to TEXT.
export const reportingIndexes = `
  CREATE INDEX IF NOT EXISTS gates_reporting ON gates(deployment, decision, at);
  CREATE INDEX IF NOT EXISTS gates_event_reporting ON gates(event_id, deployment, decision, at);
  CREATE INDEX IF NOT EXISTS events_reporting ON events(result, received_at);
  CREATE INDEX IF NOT EXISTS events_deployment_reporting ON events(CAST(json_extract(payload, '$.deployment') AS TEXT), result, received_at);
`;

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

  const registered = new Set(deployments.keys());
  for (const row of sql(`
    SELECT deployment, decision, COUNT(*) AS count FROM gates WHERE at BETWEEN ? AND ? GROUP BY deployment, decision
  `).all(since, now)) {
    const { gates } = summarize(registered.has(row.deployment) ? row.deployment : null);
    gates.requests += row.count;
    gates[row.decision === 'allow' ? 'allowed' : 'denied'] += row.count;
  }
  // Only an allowed gate can be claimed, so count what is missing instead of looking up every record: allowed
  // gates without a claim, then claims without an outcome. EXCEPT merges two indexes in one ordered pass, and
  // the few differences are then looked up. CROSS JOIN keeps SQLite from starting with the large table. Records
  // that arrived after the snapshot count as missing.
  const missing = rows => {
    const counts = new Map();
    for (const { deployment, count } of rows) {
      const key = registered.has(deployment) ? deployment : null;
      counts.set(key, (counts.get(key) ?? 0) + count);
    }
    return counts;
  };
  const unclaimed = missing(sql(`
    SELECT gates.deployment, COUNT(*) AS count FROM (
      SELECT event_id FROM gates WHERE decision = 'allow' EXCEPT SELECT event_id FROM execution_claims
      UNION ALL SELECT event_id FROM execution_claims WHERE claimed_at > ?
    ) AS absent CROSS JOIN gates
    WHERE gates.event_id = absent.event_id AND gates.at BETWEEN ? AND ? GROUP BY gates.deployment
  `).all(now, since, now));
  const unreported = missing(sql(`
    SELECT gates.deployment, COUNT(*) AS count FROM (
      SELECT event_id FROM execution_claims EXCEPT SELECT id FROM events
      UNION ALL SELECT id FROM events WHERE result IN ('passed', 'failed', 'unassessed') AND received_at > ?
    ) AS absent CROSS JOIN execution_claims CROSS JOIN gates
    WHERE execution_claims.event_id = absent.event_id AND execution_claims.claimed_at <= ?
      AND gates.event_id = absent.event_id AND gates.at BETWEEN ? AND ? GROUP BY gates.deployment
  `).all(now, now, since, now));
  for (const { deployment, gates } of deployments.values()) {
    gates.claimed = gates.allowed - (unclaimed.get(deployment) ?? 0);
    gates.unreported = unreported.get(deployment) ?? 0;
    gates.reported = gates.claimed - gates.unreported;
  }

  // A report that disagrees with its gate about the deployment is always recorded as failed. So only failed reports
  // need their gate looked up; the others are counted by the deployment they name, from an index.
  const count = (deployment, result, received) => {
    const { outcomes } = summarize(deployment);
    outcomes.received += received;
    outcomes[result] += received;
  };
  const unscoped = new Map(sql(`
    SELECT result, COUNT(*) AS received FROM events
    WHERE result IN ('passed', 'unassessed') AND received_at BETWEEN ? AND ? GROUP BY result
  `).all(since, now).map(row => [row.result, row.received]));
  for (const row of sql(`
    SELECT scaling_policies.deployment, events.result, COUNT(*) AS received
    FROM scaling_policies CROSS JOIN (SELECT 'passed' AS result UNION ALL SELECT 'unassessed') AS results CROSS JOIN events
    WHERE CAST(json_extract(events.payload, '$.deployment') AS TEXT) = scaling_policies.deployment
      AND events.result = results.result AND events.received_at BETWEEN ? AND ?
    GROUP BY scaling_policies.deployment, events.result
  `).all(since, now)) {
    count(row.deployment, row.result, row.received);
    unscoped.set(row.result, unscoped.get(row.result) - row.received);
  }
  for (const [result, received] of unscoped) if (received) count(null, result, received);
  for (const row of sql(`
    SELECT scaling_policies.deployment, COUNT(*) AS received
    FROM events LEFT JOIN gates ON gates.event_id = events.id AND gates.at <= ?
    LEFT JOIN scaling_policies ON scaling_policies.deployment = COALESCE(gates.deployment, json_extract(events.payload, '$.deployment'))
    WHERE events.result = 'failed' AND events.received_at BETWEEN ? AND ?
    GROUP BY scaling_policies.deployment
  `).all(now, since, now)) count(row.deployment, 'failed', row.received);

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
