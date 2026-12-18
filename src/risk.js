const severities = ['critical', 'high', 'medium', 'low'];
const treatments = ['mitigate', 'avoid', 'transfer', 'accept'];

export function riskRegister({ db, sql, field, fail, now, record, compliance }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS risk_register (
      id INTEGER PRIMARY KEY,
      deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      title TEXT NOT NULL, owner TEXT NOT NULL, severity TEXT NOT NULL, description TEXT NOT NULL,
      due_at TEXT NOT NULL, incident_id INTEGER REFERENCES safety_incidents(id),
      requirement_id INTEGER REFERENCES compliance_requirements(id),
      status TEXT NOT NULL, version INTEGER NOT NULL,
      strategy TEXT, treatment_note TEXT, treatment_at TEXT,
      review_note TEXT, reviewed_at TEXT,
      assessment_id INTEGER REFERENCES compliance_assessments(id),
      created_at TEXT NOT NULL, updated_at TEXT NOT NULL
    );
  `);

  function positiveId(value, name) {
    if (!Number.isSafeInteger(value) || value < 1) fail(400, name + ' must be a positive integer.');
    return value;
  }

  function current(body) {
    const id = positiveId(body.id, 'Risk ID');
    const risk = sql('SELECT * FROM risk_register WHERE id = ?').get(id);
    if (!risk) fail(404, 'Risk not found.');
    if (body.version !== risk.version) fail(409, 'Review the current risk version before making changes.');
    return risk;
  }

  function create(body) {
    const deployment = field(body, 'deployment');
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) {
      fail(409, 'Register the deployment before opening a risk.');
    }
    const severity = field(body, 'severity');
    if (!severities.includes(severity)) fail(400, 'Choose critical, high, medium, or low severity.');
    const dueAt = field(body, 'dueAt', 10);
    const date = new Date(dueAt + 'T00:00:00.000Z');
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dueAt) || Number.isNaN(date.getTime()) ||
        date.toISOString().slice(0, 10) !== dueAt) fail(400, 'Use a valid UTC due date (YYYY-MM-DD).');

    const incidentId = body.incidentId == null ? null : positiveId(body.incidentId, 'Incident ID');
    if (incidentId && !sql('SELECT 1 FROM safety_incidents WHERE id = ? AND deployment = ?').get(incidentId, deployment)) {
      fail(409, 'The incident must belong to the risk deployment.');
    }
    const requirementId = body.requirementId == null ? null : positiveId(body.requirementId, 'Requirement ID');
    if (requirementId && !sql('SELECT 1 FROM compliance_requirements WHERE id = ? AND deployment = ?')
      .get(requirementId, deployment)) {
      fail(409, 'The compliance requirement must belong to the risk deployment.');
    }
    const timestamp = now();
    const result = sql(`
      INSERT INTO risk_register (deployment, title, owner, severity, description, due_at, incident_id,
        requirement_id, status, version, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?) RETURNING *
    `).get(deployment, field(body, 'title', 240), field(body, 'owner'), severity,
      field(body, 'description', 2000), dueAt, incidentId, requirementId, timestamp, timestamp);
    record('operator', 'risk.opened', result);
    return result;
  }

  function treat(body) {
    const risk = current(body);
    if (risk.status !== 'open') fail(409, 'Only an open risk can be submitted for review.');
    const strategy = field(body, 'strategy');
    if (!treatments.includes(strategy)) fail(400, 'Choose mitigate, avoid, transfer, or accept.');
    const timestamp = now();
    const result = sql(`
      UPDATE risk_register SET status = 'in_review', version = version + 1, strategy = ?,
        treatment_note = ?, treatment_at = ?, review_note = NULL, reviewed_at = NULL,
        assessment_id = NULL, updated_at = ?
      WHERE id = ? RETURNING *
    `).get(strategy, field(body, 'note', 2000), timestamp, timestamp, risk.id);
    record('operator', 'risk.treatment_submitted', result);
    return result;
  }

  function review(body) {
    const risk = current(body);
    const verdict = field(body, 'verdict');
    if (!['approve', 'reopen'].includes(verdict)) fail(400, 'Choose approve or reopen.');
    if (risk.status !== 'in_review' && (risk.status !== 'resolved' || verdict !== 'reopen')) {
      fail(409, 'Review a submitted treatment or reopen a resolved risk.');
    }

    let assessmentId = null;
    if (verdict === 'approve') {
      if (risk.incident_id && !sql("SELECT 1 FROM safety_incidents WHERE id = ? AND status = 'resolved'")
        .get(risk.incident_id)) {
        fail(409, 'Resolve the linked incident before approving risk treatment.');
      }
      if (risk.requirement_id) {
        const requirement = compliance.dashboard().find(item => item.id === risk.requirement_id);
        if (requirement?.status !== 'pass') fail(409, 'A current passing assessment is required for the linked control.');
        assessmentId = requirement.latest_assessment.id;
      }
    }
    const timestamp = now();
    const status = verdict === 'approve' ? 'resolved' : 'open';
    const result = sql(`
      UPDATE risk_register SET status = ?, version = version + 1, review_note = ?, reviewed_at = ?,
        assessment_id = ?, updated_at = ?
      WHERE id = ? RETURNING *
    `).get(status, field(body, 'note', 2000), timestamp, assessmentId, timestamp, risk.id);
    record('verifier', verdict === 'approve' ? 'risk.treatment_verified' : 'risk.reopened', result);
    return result;
  }

  function dashboard() {
    const today = now().slice(0, 10);
    const risks = sql(`
      SELECT risk_register.*, safety_incidents.status AS incident_status
      FROM risk_register LEFT JOIN safety_incidents ON risk_register.incident_id = safety_incidents.id
      ORDER BY risk_register.status = 'resolved', CASE risk_register.severity
        WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END, due_at, risk_register.id
    `).all();
    const requirements = new Map(risks.some(risk => risk.requirement_id)
      ? compliance.dashboard().map(requirement => [requirement.id, requirement]) : []);
    return risks.map(risk => {
      const requirement = requirements.get(risk.requirement_id);
      return {
        ...risk,
        overdue: risk.status !== 'resolved' && risk.due_at < today,
        requirement_status: requirement?.status ?? null,
        follow_up_required: risk.status === 'resolved' && Boolean(requirement &&
          (requirement.status !== 'pass' || requirement.latest_assessment.id !== risk.assessment_id)),
      };
    });
  }

  return { create, treat, review, dashboard };
}
