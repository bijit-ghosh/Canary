// Cooling-off windows: time for a person to stop an irreversible action after it was admitted.
//
// Approval and the judges decide whether an action may run. Some actions cannot be undone: a payment, a
// deletion, a message to every customer. A control can set `coolingOffMinutes`. Its actions are admitted
// as usual, but cannot be claimed (and so cannot run) until the window has passed since the gate. During
// the window, an operator can veto the action, and a monitoring signal lists what is waiting. A veto is
// final for that attempt.
//
// The window starts at the gate, so an agent that is told to wait claims again later with the same ID and
// bytes. It cannot shorten the wait by retrying.

const maxMinutes = 10_080;

export function coolingOff({ db, sql, field, fail, now, record, caller = () => ({ label: 'operator' }) }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS action_vetoes (
      event_id TEXT PRIMARY KEY, deployment TEXT NOT NULL, note TEXT NOT NULL, vetoed_by TEXT NOT NULL,
      vetoed_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS gates_expires_at ON gates(expires_at);
  `);
  if (!sql("PRAGMA table_info('controls')").all().some(column => column.name === 'cooling_off_minutes')) {
    db.exec('ALTER TABLE controls ADD COLUMN cooling_off_minutes INTEGER');
  }

  // For configure(): the value to store, keeping the current one when the request leaves it out.
  function minutesFor(body, action) {
    if (!Object.hasOwn(body, 'coolingOffMinutes')) {
      return sql('SELECT cooling_off_minutes FROM controls WHERE action = ?').get(action)?.cooling_off_minutes ?? null;
    }
    const value = body.coolingOffMinutes;
    if (value === null || value === 0) return null;
    if (!Number.isSafeInteger(value) || value < 1 || value > maxMinutes) {
      fail(400, 'coolingOffMinutes must be 0 (none) to ' + maxMinutes + '.');
    }
    return value;
  }

  const windowOf = control => Number(control?.cooling_off_minutes ?? 0) * 60_000;
  const vetoFor = id => sql('SELECT * FROM action_vetoes WHERE event_id = ?').get(id);

  // Admission: a window that outlasts validation freshness could never be claimed, so say so at the gate.
  function gateIssue(control, time, freshUntil) {
    const window = windowOf(control);
    if (!window) return null;
    return freshUntil <= time + window
      ? 'The cooling-off window outlasts the gate; extend validation freshness or shorten the window' : null;
  }

  // Claim: vetoed, or still inside the window.
  function claimIssue(gate, control, claimedAt) {
    if (vetoFor(gate.event_id)) return 'Vetoed by a person during the cooling-off window';
    const window = windowOf(control);
    if (!window) return null;
    const release = Date.parse(gate.at) + window;
    return Date.parse(claimedAt) < release
      ? 'Cooling-off window: the action can be claimed from ' + new Date(release).toISOString() : null;
  }

  function pending(deployment = null) {
    const rows = sql(`SELECT gates.event_id, gates.deployment, gates.at, gates.expires_at, gates.request,
        controls.cooling_off_minutes FROM gates
      JOIN controls ON controls.action = json_extract(gates.request, '$.action')
      WHERE gates.decision = 'allow' AND controls.cooling_off_minutes IS NOT NULL
        AND NOT EXISTS (SELECT 1 FROM execution_claims WHERE execution_claims.event_id = gates.event_id)
        AND NOT EXISTS (SELECT 1 FROM action_vetoes WHERE action_vetoes.event_id = gates.event_id)
        AND gates.expires_at > ? ${deployment ? 'AND gates.deployment = ?' : ''}
      ORDER BY gates.at, gates.event_id LIMIT 200`).all(...(deployment ? [now(), deployment] : [now()]));
    return rows.map(row => ({ id: row.event_id, deployment: row.deployment, action: JSON.parse(row.request).action,
      gatedAt: row.at, releaseAt: new Date(Date.parse(row.at) + Number(row.cooling_off_minutes) * 60_000).toISOString(),
      expiresAt: row.expires_at }));
  }

  // Operator: stop an admitted action before it runs.
  function veto(body) {
    const id = field(body, 'id');
    const note = field(body, 'note', 2000);
    const existing = vetoFor(id);
    if (existing) {
      if (existing.note !== note) fail(409, 'This action already has a recorded veto.');
      return existing;
    }
    const gate = sql('SELECT * FROM gates WHERE event_id = ?').get(id);
    if (!gate || gate.decision !== 'allow') fail(404, 'No admitted action has this ID.');
    const action = JSON.parse(gate.request).action;
    if (!sql('SELECT cooling_off_minutes FROM controls WHERE action = ?').get(action)?.cooling_off_minutes) {
      fail(409, 'This action has no cooling-off window; revoke its approval or declare an emergency hold instead.');
    }
    if (sql('SELECT 1 FROM execution_claims WHERE event_id = ?').get(id)) fail(409, 'The action was already claimed and may have run.');
    const row = sql('INSERT INTO action_vetoes VALUES (?, ?, ?, ?, ?) RETURNING *')
      .get(id, gate.deployment, note, caller()?.label ?? 'operator', now());
    record('operator', 'action.vetoed', row);
    return row;
  }

  // Monitoring: per deployment, actions waiting out their window.
  function signals() {
    const by = new Map();
    for (const item of pending()) {
      const entry = by.get(item.deployment) ?? { deployment: item.deployment, count: 0, nextRelease: item.releaseAt };
      entry.count += 1;
      if (item.releaseAt < entry.nextRelease) entry.nextRelease = item.releaseAt;
      by.set(item.deployment, entry);
    }
    return [...by.values()];
  }

  return { minutesFor, windowOf, gateIssue, claimIssue, pending, veto, signals };
}
