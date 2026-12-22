const day = 86_400_000;

export function complianceRegister({ db, sql, field, fail, now, record }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS compliance_requirements (
      id INTEGER PRIMARY KEY, framework TEXT NOT NULL, reference TEXT NOT NULL,
      title TEXT NOT NULL, owner TEXT NOT NULL, deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      action TEXT NOT NULL REFERENCES controls(action), cadence_days INTEGER NOT NULL,
      version INTEGER NOT NULL,
      UNIQUE(framework, reference, deployment, action)
    );
    CREATE TABLE IF NOT EXISTS compliance_assessments (
      id INTEGER PRIMARY KEY, requirement_id INTEGER NOT NULL REFERENCES compliance_requirements(id),
      requirement_version INTEGER NOT NULL, policy_version INTEGER NOT NULL, control_version INTEGER NOT NULL,
      verdict TEXT NOT NULL, evidence_event_id TEXT REFERENCES events(id), note TEXT NOT NULL,
      reviewed_at TEXT NOT NULL, expires_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS compliance_latest_review ON compliance_assessments(requirement_id, id);
  `);

  const lookup = id => sql('SELECT * FROM compliance_requirements WHERE id = ?').get(id);

  function currentVersions(requirement) {
    return {
      policy: sql('SELECT version, paused FROM scaling_policies WHERE deployment = ?').get(requirement.deployment),
      control: sql('SELECT version FROM controls WHERE action = ?').get(requirement.action),
    };
  }

  function requirement(body) {
    const framework = field(body, 'framework');
    const reference = field(body, 'reference');
    const title = field(body, 'title', 240);
    const owner = field(body, 'owner');
    const deployment = field(body, 'deployment');
    const action = field(body, 'action');
    const cadence = body.cadenceDays;
    if (!Number.isInteger(cadence) || cadence < 1 || cadence > 365) {
      fail(400, 'Cadence must be an integer from 1 to 365 days.');
    }
    const { policy, control } = currentVersions({ deployment, action });
    if (!policy || !control) fail(409, 'Register the deployment and action control before mapping the requirement.');
    const previous = sql(`SELECT * FROM compliance_requirements
      WHERE framework = ? AND reference = ? AND deployment = ? AND action = ?`)
      .get(framework, reference, deployment, action);
    if (previous && previous.title === title && previous.owner === owner && previous.cadence_days === cadence) {
      return previous;
    }
    const updated = sql(`
      INSERT INTO compliance_requirements (framework, reference, title, owner, deployment, action, cadence_days, version)
      VALUES (?, ?, ?, ?, ?, ?, ?, 1)
      ON CONFLICT(framework, reference, deployment, action) DO UPDATE SET
        title = excluded.title, owner = excluded.owner, cadence_days = excluded.cadence_days, version = compliance_requirements.version + 1
      RETURNING *
    `).get(framework, reference, title, owner, deployment, action, cadence);
    record('operator', 'compliance.requirement_published', updated);
    return updated;
  }

  function assess(body) {
    if (!Number.isSafeInteger(body.id) || body.id < 1) fail(400, 'Use a positive numeric requirement ID.');
    const requirement = lookup(body.id);
    if (!requirement) fail(404, 'Compliance requirement not found.');
    const { policy, control } = currentVersions(requirement);
    if (body.version !== requirement.version || body.policyVersion !== policy.version ||
        body.controlVersion !== control.version) {
      fail(409, 'Review the current requirement, deployment policy, and control versions.');
    }
    const verdict = field(body, 'verdict');
    if (!['pass', 'fail', 'insufficient'].includes(verdict)) fail(400, 'Use pass, fail, or insufficient.');
    const note = field(body, 'note', 2000);
    const eventId = body.eventId == null ? null : field(body, 'eventId');
    if (verdict === 'pass' && !eventId) fail(400, 'A passing assessment requires an evidence event ID.');
    const evidence = eventId && sql(`
      SELECT events.action, events.result, events.payload, gates.deployment,
        execution_claims.policy_version, execution_claims.control_version, execution_claims.claimed_at
      FROM events LEFT JOIN gates ON events.id = gates.event_id
      LEFT JOIN execution_claims ON events.id = execution_claims.event_id WHERE events.id = ?
    `).get(eventId);
    if (eventId && (!evidence || JSON.parse(evidence.payload).deployment !== requirement.deployment ||
        evidence.action !== requirement.action)) {
      fail(409, 'Evidence must be a reported action for this deployment and control.');
    }
    const reviewedAt = now();
    let expiry = Date.parse(reviewedAt) + requirement.cadence_days * day;
    if (verdict === 'pass') {
      if (evidence.deployment !== requirement.deployment || evidence.result !== 'passed' ||
          evidence.policy_version !== policy.version || evidence.control_version !== control.version) {
        fail(409, 'Passing evidence must be a successful claimed action under the current policy and control.');
      }
      expiry = Math.min(expiry, Date.parse(evidence.claimed_at) + requirement.cadence_days * day);
      if (expiry <= Date.parse(reviewedAt)) fail(409, 'Evidence is too old for this requirement.');
    }
    const result = sql(`INSERT INTO compliance_assessments VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      RETURNING *`).get(requirement.id, requirement.version, policy.version, control.version,
        verdict, eventId, note, reviewedAt, new Date(expiry).toISOString());
    record('verifier', 'compliance.assessed', result);
    return result;
  }

  function dashboard() {
    const time = now();
    return sql('SELECT * FROM compliance_requirements ORDER BY framework, reference, deployment, action').all()
      .map(requirement => {
        const { policy, control } = currentVersions(requirement);
        const latest = sql(`SELECT * FROM compliance_assessments WHERE requirement_id = ?
          ORDER BY id DESC LIMIT 1`).get(requirement.id) ?? null;
        const assessmentCurrent = latest && latest.requirement_version === requirement.version &&
          latest.policy_version === policy.version && latest.control_version === control.version &&
          latest.expires_at > time;
        const incident = sql("SELECT id FROM safety_incidents WHERE deployment = ? AND status != 'resolved'")
          .get(requirement.deployment);
        return { ...requirement, policy_version: policy.version, control_version: control.version,
          latest_assessment: latest,
          status: !latest ? 'unassessed' : !assessmentCurrent ? 'stale' : latest.verdict,
          incident_id: incident?.id ?? null, deployment_paused: Boolean(policy.paused) };
      });
  }

  return { requirement, assess, dashboard };
}
