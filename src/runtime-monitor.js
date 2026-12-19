// Runtime safety signals reported by trusted adapters at the action boundary. In "hold" mode a
// high or critical signal opens (or joins) the deployment incident, which blocks new admissions
// and unclaimed attempts. It cannot stop work that was already dispatched.

const severities = ['low', 'medium', 'high', 'critical'];
const kinds = ['policy_violation', 'anomalous_output', 'resource_abuse', 'tool_error', 'data_exposure', 'other'];

export function runtimeMonitor({ db, sql, field, fail, now, record, openIncident, profileFor }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS runtime_signals (
      id TEXT PRIMARY KEY, deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      event_id TEXT, kind TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT NOT NULL,
      mode TEXT NOT NULL, incident_id INTEGER REFERENCES safety_incidents(id), received_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS runtime_signals_deployment ON runtime_signals(deployment, received_at);
  `);

  function signal(body) {
    const id = field(body, 'id');
    const deployment = field(body, 'deployment');
    const kind = field(body, 'kind');
    const severity = field(body, 'severity');
    const detail = field(body, 'detail', 2000);
    const eventId = body.eventId == null ? null : field(body, 'eventId');
    if (!kinds.includes(kind)) fail(400, 'kind must be one of ' + kinds.join(', ') + '.');
    if (!severities.includes(severity)) fail(400, 'severity must be low, medium, high, or critical.');
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) fail(404, 'Deployment policy not found.');
    if (eventId) {
      const gate = sql('SELECT deployment FROM gates WHERE event_id = ?').get(eventId);
      if (gate && gate.deployment !== deployment) fail(409, 'The signal names an attempt from another deployment.');
    }
    const prior = sql('SELECT * FROM runtime_signals WHERE id = ?').get(id);
    if (prior) {
      if (prior.deployment !== deployment || prior.kind !== kind || prior.severity !== severity ||
          prior.detail !== detail || prior.event_id !== eventId) fail(409, 'This signal ID has different details.');
      return { ...prior, replay: true };
    }
    const mode = profileFor(deployment).runtimeMonitor;
    const holds = mode === 'hold' && severities.indexOf(severity) >= severities.indexOf('high');
    const row = sql('INSERT INTO runtime_signals VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?) RETURNING *')
      .get(id, deployment, eventId, kind, severity, detail, mode, now());
    record('ingest', 'monitor.signal', row);
    if (!holds) return { ...row, replay: false, action: 'recorded' };
    const incident = openIncident(deployment, `Runtime ${severity} ${kind}: ${id}`, 'ingest', 'runtime_signal', id);
    const updated = sql('UPDATE runtime_signals SET incident_id = ? WHERE id = ? RETURNING *').get(incident.id, id);
    return { ...updated, replay: false, action: 'incident_hold' };
  }

  function recent(deployment) {
    return sql('SELECT * FROM runtime_signals WHERE deployment = ? ORDER BY received_at DESC LIMIT 100').all(deployment);
  }

  return { signal, recent };
}
