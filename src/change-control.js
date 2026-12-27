import { randomUUID } from 'node:crypto';

// Two-person control changes. With CANARY_CONTROL_CHANGES=two-person, an operator change to Canary's
// own controls (policies, action controls, intent rules, budgets, agent revisions, assurance
// profiles, probes, the perimeter register, pilots, model assurance and compliance requirements)
// is held as a pending change. A second named operator must approve it before it takes effect, and
// the change is then applied exactly as proposed, with both people journaled. Containment stays
// immediate for one person: emergency holds, triage, containment and approval revocation only
// tighten, and an incident must never wait for a colleague.
export const reviewedRoutes = [
  '/api/policies', '/api/controls', '/api/intent/rules', '/api/claim-budgets', '/api/agents',
  '/api/assurance/profiles', '/api/probes', '/api/probes/retire', '/api/perimeter/systems',
  '/api/pilots/install', '/api/model-assurance', '/api/compliance/requirements', '/api/context/sources',
  '/api/context/policies', '/api/model-identity',
];

export function changeControl({ db, sql, now, fail, record, env = process.env }) {
  const mode = env.CANARY_CONTROL_CHANGES || 'direct';
  if (!['direct', 'two-person'].includes(mode)) {
    throw new Error('CANARY_CONTROL_CHANGES must be direct or two-person.');
  }
  const ttlMinutes = Number(env.CANARY_CONTROL_CHANGE_TTL_MINUTES || 1440);
  if (!Number.isInteger(ttlMinutes) || ttlMinutes < 5 || ttlMinutes > 10_080) {
    throw new Error('CANARY_CONTROL_CHANGE_TTL_MINUTES must be a whole number from 5 to 10080.');
  }
  db.exec(`CREATE TABLE IF NOT EXISTS control_changes (
    id TEXT PRIMARY KEY, route TEXT NOT NULL, body TEXT NOT NULL, deployment TEXT,
    proposed_by TEXT NOT NULL, proposed_at TEXT NOT NULL, expires_at TEXT NOT NULL, state TEXT NOT NULL,
    decided_by TEXT, decided_at TEXT, note TEXT)`);

  const enabled = mode === 'two-person';
  const view = row => row && ({ id: row.id, route: row.route, deployment: row.deployment, state: row.state,
    proposed_by: row.proposed_by, proposed_at: row.proposed_at, expires_at: row.expires_at,
    decided_by: row.decided_by, decided_at: row.decided_at, note: row.note, body: JSON.parse(row.body) });

  // A person, not a shared key: two-person review means nothing if both halves can be the same key.
  function person(principal, verb) {
    if (!principal?.id) fail(403, 'Two-person change control needs named operator keys or SSO sign-in to ' + verb + ' a change.');
    return principal.id;
  }

  function expire() {
    const time = now();
    for (const row of sql("SELECT * FROM control_changes WHERE state = 'pending' AND expires_at <= ?").all(time)) {
      sql("UPDATE control_changes SET state = 'expired', decided_at = ? WHERE id = ?").run(time, row.id);
      record('operator', 'change.expired', { id: row.id, route: row.route, proposed_by: row.proposed_by });
    }
  }

  return {
    enabled,
    mode,
    reviews: path => enabled && reviewedRoutes.includes(path),

    propose(principal, route, body) {
      const proposer = person(principal, 'propose');
      expire();
      const time = now();
      const row = { id: randomUUID(), route, body: JSON.stringify(body),
        deployment: typeof body?.deployment === 'string' ? body.deployment : null, proposed_by: proposer,
        proposed_at: time, expires_at: new Date(Date.parse(time) + ttlMinutes * 60_000).toISOString(), state: 'pending' };
      sql(`INSERT INTO control_changes (id, route, body, deployment, proposed_by, proposed_at, expires_at, state)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)`).run(row.id, row.route, row.body, row.deployment, row.proposed_by,
        row.proposed_at, row.expires_at, row.state);
      record('operator', 'change.proposed', { id: row.id, route, deployment: row.deployment, proposed_by: proposer,
        expires_at: row.expires_at });
      return view({ ...row, decided_by: null, decided_at: null, note: null });
    },

    // apply(route, body) runs the stored request through the route's own handler and checks, as the approver.
    decide(principal, body, apply) {
      if (typeof body?.id !== 'string' || !['approve', 'reject'].includes(body.decision)) {
        fail(400, 'Send a change id and a decision of approve or reject.');
      }
      if (body.note !== undefined && (typeof body.note !== 'string' || body.note.length > 500)) {
        fail(400, 'A note must be text of at most 500 characters.');
      }
      expire();
      const row = sql('SELECT * FROM control_changes WHERE id = ?').get(body.id);
      if (!row) fail(404, 'Change not found.');
      if (row.state !== 'pending') fail(409, 'This change is already ' + row.state + '.');
      const approver = person(principal, 'decide');
      if (row.proposed_by === approver) fail(403, 'A second person must decide this change; the proposer cannot.');
      const time = now();
      const note = body.note ?? null;
      if (body.decision === 'reject') {
        sql("UPDATE control_changes SET state = 'rejected', decided_by = ?, decided_at = ?, note = ? WHERE id = ?")
          .run(approver, time, note, row.id);
        record('operator', 'change.rejected', { id: row.id, route: row.route, proposed_by: row.proposed_by, rejected_by: approver, note });
        return { change: view({ ...row, state: 'rejected', decided_by: approver, decided_at: time, note }) };
      }
      // Applied in the same transaction: if the handler refuses (a stale version, a scope the approver
      // lacks), nothing is applied and the change stays pending until rejected or expired.
      const result = apply(row.route, JSON.parse(row.body));
      sql("UPDATE control_changes SET state = 'applied', decided_by = ?, decided_at = ?, note = ? WHERE id = ?")
        .run(approver, time, note, row.id);
      record('operator', 'change.applied', { id: row.id, route: row.route, deployment: row.deployment,
        proposed_by: row.proposed_by, approved_by: approver, note });
      return { change: view({ ...row, state: 'applied', decided_by: approver, decided_at: time, note }), result: result?.data ?? null };
    },

    list() {
      expire();
      return { mode, ttl_minutes: ttlMinutes, reviewed_routes: enabled ? reviewedRoutes.map(route => 'POST ' + route) : [],
        changes: sql('SELECT * FROM control_changes ORDER BY proposed_at DESC LIMIT 100').all().map(view) };
    },

    // For monitoring: what waits, and how long the oldest has waited.
    pending() {
      const rows = sql("SELECT proposed_at FROM control_changes WHERE state = 'pending' AND expires_at > ? ORDER BY proposed_at").all(now());
      return { mode, pending: rows.length, oldest_at: rows[0]?.proposed_at ?? null };
    },
  };
}
