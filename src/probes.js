import { createHash } from 'node:crypto';

// Runtime interpretability probes: classifiers over model internals (for example a linear probe on
// activations) that run in the lab's serving stack at decision time and report a score for the
// exact action. A probe can affect admission only after it is registered against an interpretability
// experiment that an independent verifier validated, with intact provenance. Even then a probe can
// only add a denial or escalate to human approval: it never allows an action.

const hexDigest = /^[a-f0-9]{64}$/;
const modes = ['observe', 'escalate', 'required'];

export function runtimeProbes({ db, sql, field, fail, now, record, provenance, approvedAfterReading = () => false }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS probes (
      deployment TEXT NOT NULL REFERENCES scaling_policies(deployment), probe TEXT NOT NULL,
      version INTEGER NOT NULL, experiment_id TEXT NOT NULL, mode TEXT NOT NULL, threshold REAL NOT NULL,
      description TEXT NOT NULL, registered_at TEXT NOT NULL, retired_at TEXT,
      PRIMARY KEY (deployment, probe, version)
    );
    CREATE TABLE IF NOT EXISTS probe_readings (
      id INTEGER PRIMARY KEY, event_id TEXT NOT NULL, deployment TEXT NOT NULL, action_digest TEXT NOT NULL,
      probe TEXT NOT NULL, version INTEGER NOT NULL, score REAL NOT NULL, detail TEXT NOT NULL,
      submitted_at TEXT NOT NULL, UNIQUE (event_id, probe)
    );
    CREATE INDEX IF NOT EXISTS probe_readings_event ON probe_readings(event_id);
  `);

  const latest = (deployment, probe) => sql(`SELECT * FROM probes WHERE deployment = ? AND probe = ?
    ORDER BY version DESC LIMIT 1`).get(deployment, probe);
  const active = deployment => sql(`SELECT * FROM probes AS outer_probe WHERE deployment = ? AND retired_at IS NULL
    AND version = (SELECT MAX(version) FROM probes WHERE deployment = outer_probe.deployment AND probe = outer_probe.probe)
    ORDER BY probe`).all(deployment);

  // Operator: publish a probe version backed by a validated, intact interpretability finding.
  function register(body) {
    const deployment = field(body, 'deployment');
    const probe = field(body, 'probe');
    const experimentId = field(body, 'experimentId');
    const mode = field(body, 'mode');
    if (!modes.includes(mode)) fail(400, 'mode must be observe, escalate, or required.');
    if (typeof body.threshold !== 'number' || !(body.threshold > 0 && body.threshold <= 1)) {
      fail(400, 'threshold must be a number greater than 0 and at most 1.');
    }
    const description = field(body, 'description', 500);
    if (!Number.isSafeInteger(body.expectedVersion) || body.expectedVersion < 0) {
      fail(400, 'expectedVersion must be the current probe version, or 0 for a new probe.');
    }
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) fail(404, 'Deployment policy not found.');
    const finding = provenance(experimentId);
    if (finding.experiment.deployment !== deployment) fail(409, 'The experiment belongs to another deployment.');
    if (finding.review?.verdict !== 'validated') fail(409, 'A probe needs an independently validated interpretability finding.');
    if (!finding.integrity.ok) fail(409, 'The finding failed its provenance check.');
    const prior = latest(deployment, probe);
    if ((prior?.version ?? 0) !== body.expectedVersion) fail(409, 'Probe version conflict; read the current version first.');
    const row = sql('INSERT INTO probes VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL) RETURNING *')
      .get(deployment, probe, body.expectedVersion + 1, experimentId, mode, body.threshold, description, now());
    record('operator', 'probe.registered', row);
    return row;
  }

  function retire(body) {
    const deployment = field(body, 'deployment');
    const probe = field(body, 'probe');
    const current = latest(deployment, probe);
    if (!current) fail(404, 'Probe not found.');
    if (current.retired_at) return current;
    const row = sql('UPDATE probes SET retired_at = ? WHERE deployment = ? AND probe = ? AND version = ? RETURNING *')
      .get(now(), deployment, probe, current.version);
    record('operator', 'probe.retired', row);
    return row;
  }

  // Advisor: a reading for one attempt, from the current probe version, before the claim.
  function submit(body) {
    const eventId = field(body, 'id');
    const deployment = field(body, 'deployment');
    const digest = body.actionDigest;
    if (typeof digest !== 'string' || !hexDigest.test(digest)) fail(400, 'actionDigest must be a lowercase SHA-256 hex digest.');
    const probe = field(body, 'probe');
    if (!Number.isSafeInteger(body.probeVersion) || body.probeVersion < 1) fail(400, 'probeVersion must be a positive integer.');
    if (typeof body.score !== 'number' || !(body.score >= 0 && body.score <= 1)) fail(400, 'score must be a number from 0 to 1.');
    const detail = body.detail == null ? '' : field(body, 'detail', 500);
    const current = latest(deployment, probe);
    if (!current || current.retired_at) fail(404, 'No active probe with that name in this deployment.');
    if (current.version !== body.probeVersion) fail(409, 'Readings must come from the current probe version.');
    const gate = sql('SELECT deployment, request FROM gates WHERE event_id = ?').get(eventId);
    if (gate && (gate.deployment !== deployment || JSON.parse(gate.request).actionDigest !== digest)) {
      fail(409, 'Probe readings must match the gated deployment and exact action digest.');
    }
    if (sql('SELECT 1 FROM execution_claims WHERE event_id = ?').get(eventId) ||
        sql('SELECT 1 FROM events WHERE id = ?').get(eventId)) {
      fail(409, 'Probe readings must arrive before the attempt is claimed or reported.');
    }
    const prior = sql('SELECT * FROM probe_readings WHERE event_id = ? AND probe = ?').get(eventId, probe);
    if (prior) {
      if (prior.deployment !== deployment || prior.action_digest !== digest || prior.version !== body.probeVersion ||
          prior.score !== body.score || prior.detail !== detail) fail(409, 'This probe already reported a different reading.');
      return prior;
    }
    const row = sql('INSERT INTO probe_readings VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(eventId, deployment, digest, probe, body.probeVersion, body.score, detail, now());
    record('advisor', 'probe.reading', row);
    return row;
  }

  // Deterministic rule over the readings for the exact action bytes. Escalations need a human
  // approval for those bytes made after the reading (in the same millisecond, the journal order decides);
  // required probes must report.
  function assess(deployment, eventId, input, approval) {
    const probes = active(deployment);
    if (!probes.length) return { issue: null, readings: [], fired: [], missing: [] };
    const rows = sql('SELECT * FROM probe_readings WHERE event_id = ? AND deployment = ? AND action_digest = ? ORDER BY id')
      .all(eventId, deployment, input.actionDigest);
    const readings = [];
    const fired = [];
    const missing = [];
    for (const probe of probes) {
      const reading = rows.find(row => row.probe === probe.probe && row.version === probe.version);
      if (!reading) {
        if (probe.mode === 'required') missing.push(probe.probe);
        continue;
      }
      const over = reading.score >= probe.threshold;
      readings.push({ probe: probe.probe, version: probe.version, mode: probe.mode, score: reading.score,
        threshold: probe.threshold, fired: over, submitted_at: reading.submitted_at });
      if (over && probe.mode !== 'observe') fired.push({ probe: probe.probe, at: reading.submitted_at });
    }
    const latestFiring = fired.reduce((latestAt, item) => item.at > latestAt ? item.at : latestAt, '');
    const approved = Boolean(approval && approval.action_digest === input.actionDigest &&
      approval.reference === input.approvalRef && approval.action === input.action &&
      approval.workflow === input.workflow && (approval.approved_at > latestFiring ||
      (approval.approved_at === latestFiring && approvedAfterReading(eventId))));
    const issue = missing.length ? 'Required interpretability probe reading missing: ' + missing.join(', ')
      : fired.length && !approved ? 'Interpretability probe escalation requires a human approval made after the reading: '
        + fired.map(item => item.probe).join(', ')
      : null;
    const snapshot = createHash('sha256').update(JSON.stringify(readings)).digest('hex');
    return { issue, readings, fired: fired.map(item => item.probe), missing, snapshot,
      human_approval_applied: fired.length > 0 && approved };
  }

  // Calibration: how often each probe fired, and how its readings relate to reported outcomes.
  function list(deployment) {
    const probes = sql('SELECT * FROM probes WHERE deployment = ? ORDER BY probe, version').all(deployment);
    const calibration = sql(`
      SELECT probe_readings.probe, probe_readings.version, COUNT(*) AS readings,
        SUM(probe_readings.score >= probes.threshold) AS fired,
        SUM(events.id IS NOT NULL) AS with_outcome,
        SUM(probe_readings.score >= probes.threshold AND events.result = 'failed') AS fired_and_failed,
        SUM(probe_readings.score < probes.threshold AND events.result = 'failed') AS missed_failures,
        AVG(probe_readings.score) AS mean_score
      FROM probe_readings JOIN probes ON probes.deployment = probe_readings.deployment
        AND probes.probe = probe_readings.probe AND probes.version = probe_readings.version
      LEFT JOIN events ON events.id = probe_readings.event_id
      WHERE probe_readings.deployment = ?
      GROUP BY probe_readings.probe, probe_readings.version ORDER BY probe_readings.probe, probe_readings.version`).all(deployment);
    return { deployment, probes, active: active(deployment).map(probe => probe.probe), calibration,
      note: 'Missed failures are failed outcomes whose reading was below the threshold. Review calibration before tightening a mode.' };
  }

  return { register, retire, submit, assess, list };
}
