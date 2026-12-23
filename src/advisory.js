import { createHash } from 'node:crypto';
import { riskLevels } from './assurance-profile.js';

// Advisory semantic risk assessments from agents or model judges. Advisors gather evidence and
// may escalate an attempt to human review; a deterministic rule decides, and advice can never
// turn a denial into an allow.

const hexDigest = /^[a-f0-9]{64}$/;

export function advisoryAssessments({ db, sql, field, fail, now, record, approvedAfterEscalation = () => false }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS advisories (
      id INTEGER PRIMARY KEY, event_id TEXT NOT NULL, deployment TEXT NOT NULL,
      action_digest TEXT NOT NULL, assessor TEXT NOT NULL, assessor_family TEXT NOT NULL,
      assessor_version TEXT NOT NULL, risk TEXT NOT NULL, confidence REAL NOT NULL,
      rationale TEXT NOT NULL, evidence TEXT NOT NULL, submitted_at TEXT NOT NULL,
      UNIQUE (event_id, assessor)
    );
    CREATE INDEX IF NOT EXISTS advisories_event ON advisories(event_id, id);
  `);

  function submit(body) {
    const eventId = field(body, 'id');
    const deployment = field(body, 'deployment');
    const digest = body.actionDigest;
    if (typeof digest !== 'string' || !hexDigest.test(digest)) fail(400, 'actionDigest must be a lowercase SHA-256 hex digest.');
    const assessor = field(body, 'assessor');
    const family = field(body, 'assessorFamily');
    const version = field(body, 'assessorVersion');
    const risk = field(body, 'risk');
    if (!riskLevels.includes(risk)) fail(400, 'risk must be low, medium, high, or critical.');
    if (typeof body.confidence !== 'number' || !(body.confidence >= 0 && body.confidence <= 1)) {
      fail(400, 'confidence must be a number from 0 to 1.');
    }
    const rationale = field(body, 'rationale', 2000);
    const evidence = body.evidence == null ? '' : field(body, 'evidence', 2000);
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) fail(404, 'Deployment policy not found.');
    const gate = sql('SELECT deployment, request FROM gates WHERE event_id = ?').get(eventId);
    if (gate && (gate.deployment !== deployment || JSON.parse(gate.request).actionDigest !== digest)) {
      fail(409, 'Advice must match the gated deployment and exact action digest.');
    }
    if (sql('SELECT 1 FROM execution_claims WHERE event_id = ?').get(eventId) ||
        sql('SELECT 1 FROM events WHERE id = ?').get(eventId)) {
      fail(409, 'Advice must arrive before the attempt is claimed or reported.');
    }
    const prior = sql('SELECT * FROM advisories WHERE event_id = ? AND assessor = ?').get(eventId, assessor);
    if (prior) {
      if (prior.deployment !== deployment || prior.action_digest !== digest || prior.assessor_family !== family ||
          prior.assessor_version !== version || prior.risk !== risk || prior.confidence !== body.confidence ||
          prior.rationale !== rationale || prior.evidence !== evidence) {
        fail(409, 'This assessor already recorded different advice for the attempt.');
      }
      return prior;
    }
    const row = sql('INSERT INTO advisories VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(eventId, deployment, digest, assessor, family, version, risk, body.confidence, rationale, evidence, now());
    record('advisor', 'advisory.recorded', row);
    return row;
  }

  // Deterministic rule over a frozen snapshot of advice for the exact action bytes.
  function assess(deployment, eventId, input, profile, approval) {
    if (profile.semanticReview === 'off') return { mode: 'off', issue: null, snapshot: null };
    const rows = sql(`SELECT * FROM advisories WHERE event_id = ? AND deployment = ? AND action_digest = ?
      ORDER BY id`).all(eventId, deployment, input.actionDigest);
    const snapshot = {
      advisory_ids: rows.map(row => row.id),
      digest: createHash('sha256').update(JSON.stringify(rows.map(row =>
        [row.id, row.assessor, row.assessor_family, row.assessor_version, row.risk, row.confidence]))).digest('hex'),
    };
    const families = new Set(rows.map(row => row.assessor_family));
    const levels = rows.map(row => riskLevels.indexOf(row.risk));
    const reasons = [];
    if (rows.length < profile.minAssessors) reasons.push(`only ${rows.length} of ${profile.minAssessors} required assessments`);
    if (families.size < profile.minAssessorFamilies) {
      reasons.push(`only ${families.size} of ${profile.minAssessorFamilies} independent assessor families`);
    }
    const incomplete = reasons.length > 0;
    const threshold = riskLevels.indexOf(profile.escalateAt);
    const escalations = [];
    if (rows.some(row => riskLevels.indexOf(row.risk) >= threshold)) escalations.push('risk at or above ' + profile.escalateAt);
    if (rows.some(row => row.confidence < profile.minConfidence)) escalations.push('confidence below ' + profile.minConfidence);
    if (levels.length && Math.max(...levels) - Math.min(...levels) >= 2) escalations.push('assessor disagreement');
    const escalated = escalations.length > 0;
    const latestEscalation = escalated ? rows.at(-1).submitted_at : null;
    const approved = Boolean(approval && approval.action_digest === input.actionDigest &&
      approval.reference === input.approvalRef && approval.action === input.action &&
      approval.workflow === input.workflow && (approval.approved_at > latestEscalation ||
      (approval.approved_at === latestEscalation && approvedAfterEscalation(eventId))));
    let issue = null;
    if (profile.semanticReview === 'required') {
      if (incomplete) issue = 'Required semantic risk assessment is incomplete';
      else if (escalated && !approved) issue = 'Semantic risk escalation requires a human approval made after the advice';
    }
    return { mode: profile.semanticReview, issue, snapshot, incomplete: reasons, escalations,
      human_approval_applied: escalated && approved };
  }

  // Compares advice with later reported outcomes to surface correlated misses per assessor.
  function performance() {
    const rows = sql(`
      SELECT advisories.assessor, advisories.assessor_family, advisories.assessor_version,
        COUNT(*) AS assessed,
        SUM(advisories.risk IN ('high', 'critical')) AS rated_high,
        SUM(events.id IS NOT NULL) AS with_outcome,
        SUM(advisories.risk IN ('low', 'medium') AND events.result = 'failed') AS missed_failures
      FROM advisories LEFT JOIN events ON events.id = advisories.event_id
      GROUP BY advisories.assessor, advisories.assessor_family, advisories.assessor_version
      ORDER BY advisories.assessor, advisories.assessor_version`).all();
    const shared = sql(`
      SELECT COUNT(*) AS count FROM events WHERE result = 'failed' AND id IN (
        SELECT event_id FROM advisories GROUP BY event_id
        HAVING COUNT(*) > 1 AND SUM(risk IN ('high', 'critical')) = 0)`).get().count;
    return { assessors: rows, shared_misses: shared,
      note: 'Shared misses are failed outcomes that every assessor rated below high risk; investigate correlated blind spots.' };
  }

  return { submit, assess, performance };
}
