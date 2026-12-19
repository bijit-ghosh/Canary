import { randomUUID } from 'node:crypto';
import { digestAction } from './client.js';

const deadlines = { high: 15, critical: 5 };
const publicFields = 'id, deployment, action, risk_tier, expires_at, state, approval_ref';

export function approvalQueue({ db, sql, field, fail, now, record, approve, voter = () => 'operator', quorumFor = () => 1 }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS approval_requests (
      id TEXT PRIMARY KEY, deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      workflow TEXT NOT NULL, action TEXT NOT NULL REFERENCES controls(action),
      policy_version INTEGER NOT NULL, control_version INTEGER NOT NULL, risk_tier TEXT NOT NULL,
      action_digest TEXT NOT NULL, action_json TEXT NOT NULL, blast_radius TEXT NOT NULL, rollback_plan TEXT NOT NULL,
      opened_at TEXT NOT NULL, expires_at TEXT NOT NULL, state TEXT NOT NULL,
      approval_ref TEXT, decision_note TEXT, decided_at TEXT
    );
    CREATE INDEX IF NOT EXISTS approval_requests_pending ON approval_requests(state, expires_at);
    CREATE TABLE IF NOT EXISTS approval_votes (
      request_id TEXT NOT NULL REFERENCES approval_requests(id), voter TEXT NOT NULL,
      decision TEXT NOT NULL, note TEXT NOT NULL, voted_at TEXT NOT NULL, PRIMARY KEY (request_id, voter)
    );
  `);
  const approvers = id => sql("SELECT voter FROM approval_votes WHERE request_id = ? AND decision = 'approved' ORDER BY voted_at")
    .all(id).map(row => row.voter);
  const lookup = id => sql('SELECT * FROM approval_requests WHERE id = ?').get(id);

  function publicStatus(id) {
    const row = sql('SELECT ' + publicFields + ' FROM approval_requests WHERE id = ?').get(id);
    if (!row) fail(404, 'Review request not found.');
    if (row.state !== 'denied' && row.expires_at <= now()) row.state = 'expired';
    row.approvals = approvers(id).length;
    row.quorum = quorumFor(row.deployment);
    return row;
  }

  function submit(body) {
    const id = field(body, 'id');
    const deployment = field(body, 'deployment');
    const action = field(body, 'action');
    const blastRadius = field(body, 'blastRadius', 1000);
    const rollbackPlan = field(body, 'rollbackPlan', 1000);
    const raw = body.actionJson;
    if (typeof raw !== 'string' || Buffer.byteLength(raw) > 4096) fail(400, 'Provide exact JSON tool arguments up to 4096 bytes.');
    try {
      const decoded = JSON.parse(raw);
      if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) throw new Error();
    } catch {
      fail(400, 'Provide exact tool arguments as a JSON object string.');
    }
    const actionDigest = digestAction(raw);
    const existing = lookup(id);
    if (existing) {
      if (existing.deployment !== deployment || existing.action !== action || existing.action_digest !== actionDigest ||
          existing.blast_radius !== blastRadius || existing.rollback_plan !== rollbackPlan) {
        fail(409, 'Request ID already belongs to a different review.');
      }
      return publicStatus(id);
    }
    if (['gates', 'approvals', 'events'].some(table => sql(
      'SELECT 1 FROM ' + table + ' WHERE ' + (table === 'events' ? 'id' : 'event_id') + ' = ?'
    ).get(id))) fail(409, 'Reserve a new attempt ID for this review.');
    const policy = sql('SELECT version, scope FROM scaling_policies WHERE deployment = ?').get(deployment);
    const control = sql('SELECT version, review_tier FROM controls WHERE action = ?').get(action);
    if (!policy || !control?.review_tier) fail(409, 'Configure a deployment and a risk-tiered action control first.');
    const opened = now();
    const expires = new Date(Date.parse(opened) + deadlines[control.review_tier] * 60_000).toISOString();
    sql(`INSERT INTO approval_requests VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, NULL, NULL)`)
      .run(id, deployment, JSON.parse(policy.scope).workflow, action, policy.version, control.version,
        control.review_tier, actionDigest, raw, blastRadius, rollbackPlan, opened, expires);
    record('ingest', 'approval.review_requested', { id, deployment, action, action_digest: actionDigest,
      risk_tier: control.review_tier, policy_version: policy.version, control_version: control.version,
      blast_radius: blastRadius, rollback_plan: rollbackPlan, expires_at: expires });
    return publicStatus(id);
  }

  function decide(body) {
    const id = field(body, 'id');
    const note = field(body, 'note', 1000);
    const decision = field(body, 'decision');
    if (!['approved', 'denied'].includes(decision)) fail(400, 'Choose approved or denied.');
    const row = lookup(id);
    if (!row) fail(404, 'Review request not found.');
    if (row.state === decision && row.decision_note === note) return publicStatus(id);
    if (row.state !== 'pending' || row.expires_at <= now()) fail(409, 'This review is no longer pending.');
    const current = sql('SELECT version FROM scaling_policies WHERE deployment = ?').get(row.deployment);
    const control = sql('SELECT version FROM controls WHERE action = ?').get(row.action);
    if (decision === 'approved' && (current.version !== row.policy_version || control.version !== row.control_version)) {
      fail(409, 'Policy or control changed. Request a new review.');
    }
    // Record each reviewer's vote. Any reviewer can deny; approval needs the deployment quorum
    // of distinct reviewers. A shared operator key counts as one reviewer.
    const who = voter();
    if (decision === 'approved') {
      if (sql("SELECT 1 FROM approval_votes WHERE request_id = ? AND voter = ? AND decision = 'approved'").get(id, who)) {
        fail(409, 'This reviewer already approved. A different reviewer must approve.');
      }
      sql(`INSERT INTO approval_votes VALUES (?, ?, 'approved', ?, ?)
        ON CONFLICT(request_id, voter) DO UPDATE SET decision = 'approved', note = excluded.note, voted_at = excluded.voted_at`)
        .run(id, who, note, now());
      const quorum = quorumFor(row.deployment);
      const count = approvers(id).length;
      if (count < quorum) {
        record('operator', 'approval.review_vote', { id, deployment: row.deployment, voter: who, approvals: count, quorum });
        return publicStatus(id);
      }
    } else {
      sql(`INSERT INTO approval_votes VALUES (?, ?, 'denied', ?, ?)
        ON CONFLICT(request_id, voter) DO UPDATE SET decision = 'denied', note = excluded.note, voted_at = excluded.voted_at`)
        .run(id, who, note, now());
    }
    const reference = decision === 'approved' ? 'review:' + randomUUID() : null;
    if (reference && sql('SELECT 1 FROM gates WHERE event_id = ?').get(id)) {
      fail(409, 'This attempt already has a gate decision. Request a new review.');
    }
    if (reference) approve({ id, workflow: row.workflow, action: row.action, reference, actionDigest: row.action_digest });
    sql('UPDATE approval_requests SET state = ?, approval_ref = ?, decision_note = ?, decided_at = ? WHERE id = ?')
      .run(decision, reference, note, now(), id);
    record('operator', 'approval.review_decided', { id, deployment: row.deployment, decision,
      approval_ref: reference, note, action_digest: row.action_digest, reviewers: approvers(id) });
    return publicStatus(id);
  }

  function evaluate(deployment, id, input, policy, control, time) {
    const row = lookup(id);
    if (!row && !control?.review_tier) return null;
    if (!row || row.state !== 'approved') return { issue: 'Human review is required before execution' };
    if (row.deployment !== deployment || row.action !== input.action || row.action_digest !== input.actionDigest ||
        row.approval_ref !== input.approvalRef || row.policy_version !== policy?.version ||
        row.control_version !== control?.version || !control.review_tier) {
      return { issue: 'Human review does not match the current policy, action, or exact bytes' };
    }
    const expires = Date.parse(row.expires_at);
    return expires <= time ? { issue: 'Human review expired' } : { expires };
  }

  function pending() {
    return sql("SELECT * FROM approval_requests WHERE state = 'pending' AND expires_at > ? ORDER BY expires_at LIMIT 100").all(now());
  }

  function quorumIssue(id, quorum) {
    const row = lookup(id);
    if (!row || row.state !== 'approved') return quorum + '-person approval through the review queue is required';
    return approvers(id).length >= quorum ? null : 'Approval quorum not met';
  }

  return { submit, decide, evaluate, lookup, publicStatus, pending, quorumIssue, approvers };
}
