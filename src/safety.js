const tiers = ['sandbox', 'limited', 'production'];
const checks = ['capability', 'safety', 'operational'];
const scopes = ['model', 'infrastructure', 'harness', 'workflow'];
const gateWindow = 60_000;

export function safetyEngine({ db, sql, field, fail, now, record }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS scaling_policies (
      deployment TEXT PRIMARY KEY, scope TEXT NOT NULL, version INTEGER NOT NULL,
      tier TEXT NOT NULL, max_age INTEGER NOT NULL, paused INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS validations (
      id INTEGER PRIMARY KEY, deployment TEXT NOT NULL, version INTEGER NOT NULL,
      check_name TEXT NOT NULL, verdict TEXT NOT NULL, evidence TEXT NOT NULL, at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS validations_scope ON validations(deployment, version, check_name, id);
    CREATE TABLE IF NOT EXISTS safety_incidents (
      id INTEGER PRIMARY KEY, deployment TEXT NOT NULL, status TEXT NOT NULL,
      reason TEXT NOT NULL, opened_at TEXT NOT NULL, response TEXT, resolution TEXT
    );
    CREATE UNIQUE INDEX IF NOT EXISTS one_active_incident
      ON safety_incidents(deployment) WHERE status != 'resolved';
    CREATE TABLE IF NOT EXISTS gates (
      event_id TEXT PRIMARY KEY, deployment TEXT NOT NULL, version INTEGER,
      request TEXT NOT NULL, control_version INTEGER, decision TEXT NOT NULL,
      reason TEXT NOT NULL, at TEXT NOT NULL, expires_at TEXT NOT NULL
    );
  `);

  const lookup = deployment => sql('SELECT * FROM scaling_policies WHERE deployment = ?').get(deployment);
  const active = deployment => sql("SELECT * FROM safety_incidents WHERE deployment = ? AND status != 'resolved'").get(deployment);

  function openIncident(deployment, reason, actor) {
    const existing = active(deployment);
    if (existing) {
      record(actor, 'incident.signal', { id: existing.id, deployment, reason });
      return existing;
    }
    const incident = sql("INSERT INTO safety_incidents (deployment, status, reason, opened_at) VALUES (?, 'open', ?, ?) RETURNING *")
      .get(deployment, reason, now());
    record(actor, 'incident.opened', incident);
    return incident;
  }

  function policy(body) {
    const deployment = field(body, 'deployment');
    const tier = field(body, 'tier');
    const scope = JSON.stringify(Object.fromEntries(scopes.map(key => [key, field(body, key)])));
    if (!tiers.includes(tier) || !Number.isInteger(body.maxAgeMinutes) ||
        body.maxAgeMinutes < 1 || body.maxAgeMinutes > 1440 || typeof body.paused !== 'boolean') {
      fail(400, 'Choose a valid tier, a validation lifetime of 1–1440 minutes, and a paused state.');
    }
    const previous = lookup(deployment);
    if (previous && previous.scope !== scope) fail(409, 'Use a new deployment ID when changing the deployment scope.');
    if ((previous && tiers.indexOf(tier) > tiers.indexOf(previous.tier) + 1) ||
        (!previous && tier !== tiers[0])) fail(409, 'Start in sandbox and advance one tier at a time.');
    if (previous && tiers.indexOf(tier) > tiers.indexOf(previous.tier)) {
      if (active(deployment) || previous.paused) fail(409, 'Resolve the incident and resume before scaling.');
      const invalid = readiness(previous).issue;
      if (invalid) fail(409, invalid);
    }
    const updated = sql(`
      INSERT INTO scaling_policies VALUES (?, ?, 1, ?, ?, ?)
      ON CONFLICT(deployment) DO UPDATE SET version = version + 1, tier = excluded.tier,
        max_age = excluded.max_age, paused = excluded.paused RETURNING *
    `).get(deployment, scope, tier, body.maxAgeMinutes, Number(body.paused));
    record('operator', 'scaling.policy', updated);
    return updated;
  }

  function validation(body) {
    const deployment = field(body, 'deployment');
    const current = lookup(deployment);
    if (!current) fail(404, 'Deployment policy not found.');
    if (body.version !== current.version) fail(409, 'Validate the current policy version.');
    const check = field(body, 'check');
    const verdict = field(body, 'verdict');
    if (!checks.includes(check) || !['pass', 'fail'].includes(verdict)) fail(400, 'Unknown safety check or verdict.');
    const result = sql('INSERT INTO validations VALUES (NULL, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(deployment, current.version, check, verdict, field(body, 'evidence', 2000), now());
    record('verifier', 'safety.validation', result);
    if (verdict === 'fail') openIncident(deployment, 'Failed validation: ' + check, 'verifier');
    return result;
  }

  function readiness(current, after = '') {
    const required = checks.slice(0, tiers.indexOf(current.tier) + 1);
    let expires = Date.now() + gateWindow;
    for (const check of required) {
      const latest = sql(`SELECT * FROM validations WHERE deployment = ? AND version = ? AND check_name = ?
        ORDER BY id DESC LIMIT 1`).get(current.deployment, current.version, check);
      const validUntil = latest && Date.parse(latest.at) + current.max_age * 60_000;
      if (!latest || latest.verdict !== 'pass' || latest.at <= after || validUntil <= Date.now()) {
        return { issue: 'Fresh passing validation required: ' + check };
      }
      expires = Math.min(expires, validUntil);
    }
    return { expires };
  }

  function gate(body) {
    const deployment = field(body, 'deployment');
    const eventId = field(body, 'id');
    const action = field(body, 'action');
    const request = JSON.stringify({ action, ...Object.fromEntries(scopes.map(key => [key, field(body, key)])),
      tier: field(body, 'tier'), approvalRef: body.approvalRef == null ? null : field(body, 'approvalRef') });
    const existing = sql('SELECT * FROM gates WHERE event_id = ?').get(eventId);
    if (existing || sql('SELECT 1 FROM events WHERE id = ?').get(eventId)) {
      fail(409, 'Event ID already used. Query gate status to reconcile a delivery timeout.');
    }
    const current = lookup(deployment);
    const control = sql('SELECT * FROM controls WHERE action = ?').get(action);
    const approval = sql('SELECT * FROM approvals WHERE event_id = ?').get(eventId);
    const input = JSON.parse(request);
    const scope = current && JSON.parse(current.scope);
    const validation = current && readiness(current);
    const reason = !current ? 'Missing deployment policy'
      : scopes.some(key => scope[key] !== input[key]) ? 'Deployment scope mismatch'
      : input.tier !== current.tier ? 'Requested tier is outside the active policy'
      : active(deployment) ? 'Active safety incident'
      : current.paused ? 'Deployment paused'
      : validation.issue ?? (!control ? 'Missing action control'
        : control.require_approval && (!approval || approval.reference !== input.approvalRef ||
          approval.workflow !== input.workflow || approval.action !== action) ? 'Missing or invalid prior approval'
        : null);
    const at = now();
    const expiresAt = reason ? at : new Date(validation.expires).toISOString();
    const result = sql('INSERT INTO gates VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(eventId, deployment, current?.version ?? null, request, control?.version ?? null,
        reason ? 'deny' : 'allow', reason ?? 'Policy and controls passed', at, expiresAt);
    record('ingest', 'gate.decision', result);
    return result;
  }

  function gateStatus(id) {
    const gate = sql('SELECT * FROM gates WHERE event_id = ?').get(id);
    if (!gate) fail(404, 'Gate decision not found.');
    return gate;
  }

  function checkExecution(event, control, requireGate) {
    const gate = sql('SELECT * FROM gates WHERE event_id = ?').get(event.id);
    const deployment = event.deployment ?? gate?.deployment;
    if (!deployment) return requireGate ? 'Missing required execution gate' : null;
    const current = lookup(deployment);
    const request = gate && JSON.parse(gate.request);
    const matches = request && ['action', ...scopes, 'approvalRef', 'tier'].every(key => request[key] === event[key]);
    if (!current || !gate || gate.deployment !== deployment || gate.decision !== 'allow' ||
        gate.version !== current.version || gate.control_version !== control?.version || !matches ||
        event.occurredAt < gate.at || event.occurredAt >= gate.expires_at ||
        Date.parse(event.occurredAt) > Date.now() + 5_000 || current.paused || active(deployment) ||
        readiness(current).issue) {
      if (current) openIncident(deployment, 'Execution outside the active gate: ' + event.id, 'ingest');
      return 'Execution outside the active gate';
    }
    if (event.outcome === 'failed') openIncident(deployment, 'Action reported failure: ' + event.id, 'ingest');
    return null;
  }

  function incidentResponse(body, role) {
    if (!Number.isSafeInteger(body.id)) fail(400, 'Use a numeric incident ID.');
    const incident = sql('SELECT * FROM safety_incidents WHERE id = ?').get(body.id);
    if (!incident) fail(404, 'Incident not found.');
    const note = field(body, 'note', 2000);
    let updated;
    if (role === 'operator') {
      if (incident.status !== 'open') fail(409, 'Only open incidents can be contained.');
      updated = sql("UPDATE safety_incidents SET status = 'contained', response = ? WHERE id = ? RETURNING *")
        .get(JSON.stringify({ note, at: now() }), body.id);
    } else {
      if (incident.status !== 'contained') fail(409, 'Contain the incident before verification.');
      const issue = readiness(lookup(incident.deployment), JSON.parse(incident.response).at).issue;
      if (issue) fail(409, issue);
      updated = sql("UPDATE safety_incidents SET status = 'resolved', resolution = ? WHERE id = ? RETURNING *")
        .get(note, body.id);
    }
    record(role, 'incident.' + updated.status, updated);
    return updated;
  }

  function dashboard() {
    return {
      policies: sql('SELECT * FROM scaling_policies ORDER BY deployment').all().map(current => ({
        ...current, readiness: active(current.deployment) ? 'Incident hold'
          : current.paused ? 'Paused' : readiness(current).issue ?? 'Validations current',
        required_checks: checks.slice(0, tiers.indexOf(current.tier) + 1),
      })),
      validations: sql('SELECT * FROM validations ORDER BY id DESC LIMIT 100').all(),
      incidents: sql('SELECT * FROM safety_incidents ORDER BY id DESC').all(),
      gates: sql('SELECT * FROM gates ORDER BY rowid DESC LIMIT 100').all(),
    };
  }

  return { policy, validation, gate, gateStatus, checkExecution, incidentResponse, dashboard };
}
