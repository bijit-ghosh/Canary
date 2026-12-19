// Runtime safety signals reported by trusted adapters at the action boundary. In "hold" mode a
// high or critical signal opens (or joins) the deployment incident, which blocks new admissions
// and unclaimed attempts. Canary then records response requests for the workflow (stop work
// already dispatched, revoke access, roll back) and tracks their acknowledgement. Canary cannot
// perform those actions itself. Drills exercise the same response path without a hold.

const severities = ['low', 'medium', 'high', 'critical'];
const kinds = ['policy_violation', 'anomalous_output', 'resource_abuse', 'tool_error', 'data_exposure', 'other'];
export const responseActions = ['pause_admission', 'stop_dispatched', 'revoke_access', 'rollback'];
const ackStatuses = ['done', 'not_applicable', 'failed'];

export function runtimeMonitor({ db, sql, field, fail, now, record, openIncident, profileFor }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS runtime_signals (
      id TEXT PRIMARY KEY, deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      event_id TEXT, kind TEXT NOT NULL, severity TEXT NOT NULL, detail TEXT NOT NULL,
      mode TEXT NOT NULL, incident_id INTEGER REFERENCES safety_incidents(id), received_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS runtime_signals_deployment ON runtime_signals(deployment, received_at);
    CREATE TABLE IF NOT EXISTS runtime_responses (
      signal_id TEXT NOT NULL REFERENCES runtime_signals(id), action TEXT NOT NULL, status TEXT NOT NULL,
      evidence TEXT, requested_at TEXT NOT NULL, acknowledged_at TEXT, PRIMARY KEY (signal_id, action)
    );
  `);
  if (!sql("PRAGMA table_info('runtime_signals')").all().some(column => column.name === 'drill')) {
    db.exec('ALTER TABLE runtime_signals ADD COLUMN drill INTEGER NOT NULL DEFAULT 0');
  }

  function requestResponses(signalId, time, paused, incidentId) {
    for (const action of responseActions) {
      const automatic = action === 'pause_admission';
      sql('INSERT INTO runtime_responses VALUES (?, ?, ?, ?, ?, ?)').run(signalId, action,
        automatic ? (paused ? 'done' : 'not_applicable') : 'requested',
        automatic ? (paused ? 'Canary holds admission through incident #' + incidentId : 'Drill: admission not paused') : null,
        time, automatic ? time : null);
    }
    record('ingest', 'monitor.response_requested', { signal_id: signalId, actions: responseActions, incident_id: incidentId ?? null });
  }

  function signal(body) {
    const id = field(body, 'id');
    const deployment = field(body, 'deployment');
    const kind = field(body, 'kind');
    const severity = field(body, 'severity');
    const detail = field(body, 'detail', 2000);
    const eventId = body.eventId == null ? null : field(body, 'eventId');
    if (body.drill !== undefined && typeof body.drill !== 'boolean') fail(400, 'drill must be a boolean.');
    const drill = body.drill === true;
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
          prior.detail !== detail || prior.event_id !== eventId || Boolean(prior.drill) !== drill) {
        fail(409, 'This signal ID has different details.');
      }
      return { ...prior, replay: true };
    }
    const mode = profileFor(deployment).runtimeMonitor;
    const serious = severities.indexOf(severity) >= severities.indexOf('high');
    const holds = !drill && mode === 'hold' && serious;
    const received = now();
    const row = sql(`INSERT INTO runtime_signals (id, deployment, event_id, kind, severity, detail, mode, incident_id,
      received_at, drill) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?) RETURNING *`)
      .get(id, deployment, eventId, kind, severity, detail, mode, received, Number(drill));
    record('ingest', 'monitor.signal', row);
    if (drill) {
      if (serious) requestResponses(id, received, false, null);
      return { ...row, replay: false, action: serious ? 'drill_response_requested' : 'recorded' };
    }
    if (!holds) return { ...row, replay: false, action: 'recorded' };
    const incident = openIncident(deployment, `Runtime ${severity} ${kind}: ${id}`, 'ingest', 'runtime_signal', id);
    const updated = sql('UPDATE runtime_signals SET incident_id = ? WHERE id = ? RETURNING *').get(incident.id, id);
    requestResponses(id, received, true, incident.id);
    return { ...updated, replay: false, action: 'incident_hold' };
  }

  // The workflow reports what it did for each requested response action, with evidence.
  function acknowledge(body) {
    const signalId = field(body, 'signalId');
    const action = field(body, 'action');
    const status = field(body, 'status');
    const evidence = field(body, 'evidence', 2000);
    if (!ackStatuses.includes(status)) fail(400, 'status must be done, not_applicable, or failed.');
    const row = sql('SELECT * FROM runtime_responses WHERE signal_id = ? AND action = ?').get(signalId, action);
    if (!row) fail(404, 'Response request not found.');
    if (action === 'pause_admission') fail(409, 'Canary records admission pauses itself.');
    if (row.status === status && row.evidence === evidence) return row;
    if (['done', 'not_applicable'].includes(row.status)) fail(409, 'This response action is already closed.');
    const updated = sql(`UPDATE runtime_responses SET status = ?, evidence = ?, acknowledged_at = ?
      WHERE signal_id = ? AND action = ? RETURNING *`).get(status, evidence, now(), signalId, action);
    record('ingest', 'monitor.response_acknowledged', updated);
    return updated;
  }

  function deploymentOf(signalId) {
    return sql('SELECT deployment FROM runtime_signals WHERE id = ?').get(signalId)?.deployment ?? null;
  }

  // Blocks independent resolution of an incident while response actions remain open or failed.
  function resolutionIssue(incidentId) {
    const open = sql(`SELECT runtime_responses.signal_id, runtime_responses.action FROM runtime_responses
      JOIN runtime_signals ON runtime_signals.id = runtime_responses.signal_id
      WHERE runtime_signals.incident_id = ? AND runtime_responses.status IN ('requested', 'failed')
      ORDER BY runtime_responses.signal_id, runtime_responses.action`).all(incidentId);
    return open.length ? 'Acknowledge runtime response actions before resolution: ' +
      open.map(row => row.signal_id + '/' + row.action).join(', ') : null;
  }

  function responses(deployment) {
    const rows = sql(`SELECT runtime_responses.*, runtime_signals.deployment, runtime_signals.drill,
      runtime_signals.severity, runtime_signals.incident_id FROM runtime_responses
      JOIN runtime_signals ON runtime_signals.id = runtime_responses.signal_id
      WHERE runtime_signals.deployment = ? ORDER BY runtime_responses.requested_at DESC, runtime_responses.action LIMIT 400`)
      .all(deployment).map(row => ({ ...row, drill: Boolean(row.drill),
        response_ms: row.acknowledged_at ? Date.parse(row.acknowledged_at) - Date.parse(row.requested_at) : null }));
    const measured = kind => {
      const times = rows.filter(row => row.drill === kind && row.action !== 'pause_admission' && row.response_ms !== null)
        .map(row => row.response_ms).sort((a, b) => a - b);
      return { acknowledged: times.length, median_ms: times.length ? times[Math.floor((times.length - 1) / 2)] : null,
        max_ms: times.at(-1) ?? null,
        open: rows.filter(row => row.drill === kind && ['requested', 'failed'].includes(row.status)).length };
    };
    return { deployment, live: measured(false), drills: measured(true), responses: rows };
  }

  function recent(deployment) {
    return sql('SELECT * FROM runtime_signals WHERE deployment = ? ORDER BY received_at DESC LIMIT 100').all(deployment);
  }

  return { signal, acknowledge, deploymentOf, resolutionIssue, responses, recent };
}
