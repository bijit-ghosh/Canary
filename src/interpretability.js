import { createHash } from 'node:crypto';

// Interpretability research plane. Researchers preregister experiments on model internals,
// report results with provenance, and an independent verifier reviews them. Validated findings
// can be linked as context to validations, human reviews or incidents. Nothing here is read by
// admission: findings inform people and evaluations, never execution authority.

const hexDigest = /^[a-f0-9]{64}$/;
const accessScopes = ['outputs', 'activations', 'weights'];
const classifications = ['synthetic', 'internal', 'restricted'];
const verdicts = ['validated', 'not_reproduced', 'inconclusive'];
const linkKinds = { validation: 'validations', approval_request: 'approval_requests', incident: 'safety_incidents' };

const digestOf = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

export function interpretabilityPlane({ db, sql, field, fail, now, record, principalLabel = () => null }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS interp_experiments (
      id TEXT PRIMARY KEY, deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      model_ref TEXT NOT NULL, method TEXT NOT NULL, method_version TEXT NOT NULL, hypothesis TEXT NOT NULL,
      intervention TEXT NOT NULL, controls TEXT NOT NULL, dataset_digest TEXT NOT NULL, code_digest TEXT NOT NULL,
      access_scope TEXT NOT NULL, data_classification TEXT NOT NULL, registered_by TEXT,
      registered_at TEXT NOT NULL, registration_hash TEXT NOT NULL, state TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS interp_results (
      experiment_id TEXT PRIMARY KEY REFERENCES interp_experiments(id), effect REAL NOT NULL, baseline REAL NOT NULL,
      uncertainty REAL NOT NULL, held_out INTEGER NOT NULL, replications INTEGER NOT NULL,
      fidelity_metric TEXT NOT NULL, fidelity_score REAL NOT NULL, artifact_digest TEXT NOT NULL,
      summary TEXT NOT NULL, reported_by TEXT, reported_at TEXT NOT NULL, provenance_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS interp_reviews (
      experiment_id TEXT PRIMARY KEY REFERENCES interp_experiments(id), verdict TEXT NOT NULL, note TEXT NOT NULL,
      reviewer TEXT, provenance_hash TEXT NOT NULL, reviewed_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS interp_links (
      experiment_id TEXT NOT NULL REFERENCES interp_experiments(id), kind TEXT NOT NULL, target_id TEXT NOT NULL,
      note TEXT NOT NULL, linked_by TEXT, linked_at TEXT NOT NULL, PRIMARY KEY (experiment_id, kind, target_id)
    );
  `);

  const digest = (body, key) => {
    if (typeof body[key] !== 'string' || !hexDigest.test(body[key])) fail(400, key + ' must be a lowercase SHA-256 hex digest.');
    return body[key];
  };
  const number = (body, key, min = -Infinity) => {
    if (typeof body[key] !== 'number' || !Number.isFinite(body[key]) || body[key] < min) fail(400, key + ' must be a finite number.');
    return body[key];
  };
  const registrationFields = row => [row.id, row.deployment, row.model_ref, row.method, row.method_version, row.hypothesis,
    row.intervention, row.controls, row.dataset_digest, row.code_digest, row.access_scope, row.data_classification, row.registered_at];
  const resultFields = row => [row.effect, row.baseline, row.uncertainty, row.held_out, row.replications,
    row.fidelity_metric, row.fidelity_score, row.artifact_digest, row.summary, row.reported_at];
  const experimentById = id => sql('SELECT * FROM interp_experiments WHERE id = ?').get(id);

  // Preregistration: the hypothesis, intervention and controls are fixed before any result.
  function register(body) {
    const id = field(body, 'id');
    const row = {
      id, deployment: field(body, 'deployment'), model_ref: field(body, 'modelRef'), method: field(body, 'method'),
      method_version: field(body, 'methodVersion'), hypothesis: field(body, 'hypothesis', 2000),
      intervention: field(body, 'intervention', 2000), controls: field(body, 'controls', 2000),
      dataset_digest: digest(body, 'datasetDigest'), code_digest: digest(body, 'codeDigest'),
      access_scope: field(body, 'accessScope'), data_classification: field(body, 'dataClassification'),
    };
    if (!accessScopes.includes(row.access_scope)) fail(400, 'accessScope must be outputs, activations, or weights.');
    if (!classifications.includes(row.data_classification)) fail(400, 'dataClassification must be synthetic, internal, or restricted.');
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(row.deployment)) fail(404, 'Deployment policy not found.');
    const prior = experimentById(id);
    if (prior) {
      const same = registrationFields({ ...prior, registered_at: '' }).join('\u0000') === registrationFields({ ...row, registered_at: '' }).join('\u0000');
      if (!same) fail(409, 'This experiment ID is already preregistered with different details.');
      return prior;
    }
    row.registered_at = now();
    const stored = sql(`INSERT INTO interp_experiments VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'registered') RETURNING *`)
      .get(...registrationFields(row).slice(0, 12), principalLabel(), row.registered_at, digestOf(registrationFields(row)));
    record('researcher', 'interpretability.registered', stored);
    return stored;
  }

  function report(body) {
    const experiment = experimentById(field(body, 'experimentId'));
    if (!experiment) fail(404, 'Experiment not found.');
    if (experiment.state !== 'registered') fail(409, 'A result has already been reported for this experiment.');
    if (typeof body.heldOut !== 'boolean') fail(400, 'heldOut must be a boolean.');
    if (!Number.isSafeInteger(body.replications) || body.replications < 1) fail(400, 'replications must be a positive integer.');
    const row = {
      effect: number(body, 'effect'), baseline: number(body, 'baseline'), uncertainty: number(body, 'uncertainty', 0),
      held_out: Number(body.heldOut), replications: body.replications, fidelity_metric: field(body, 'fidelityMetric'),
      fidelity_score: number(body, 'fidelityScore'), artifact_digest: digest(body, 'artifactDigest'),
      summary: field(body, 'summary', 2000), reported_at: now(),
    };
    const provenance = digestOf([experiment.registration_hash, ...resultFields(row)]);
    const stored = sql('INSERT INTO interp_results VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(experiment.id, ...resultFields(row).slice(0, 9), principalLabel(), row.reported_at, provenance);
    sql("UPDATE interp_experiments SET state = 'reported' WHERE id = ?").run(experiment.id);
    record('researcher', 'interpretability.reported', stored);
    return stored;
  }

  // Recomputes the registration and result hashes, so edits to stored rows are detectable.
  function provenance(id) {
    const experiment = experimentById(id);
    if (!experiment) fail(404, 'Experiment not found.');
    const result = sql('SELECT * FROM interp_results WHERE experiment_id = ?').get(id) ?? null;
    const registrationIntact = digestOf(registrationFields(experiment)) === experiment.registration_hash;
    const resultIntact = !result || digestOf([experiment.registration_hash, ...resultFields(result)]) === result.provenance_hash;
    const preregistered = !result || experiment.registered_at <= result.reported_at;
    return { experiment, result, review: sql('SELECT * FROM interp_reviews WHERE experiment_id = ?').get(id) ?? null,
      links: sql('SELECT * FROM interp_links WHERE experiment_id = ? ORDER BY linked_at').all(id),
      integrity: { registration_intact: registrationIntact, result_intact: resultIntact, preregistered,
        ok: registrationIntact && resultIntact && preregistered } };
  }

  function review(body) {
    const id = field(body, 'experimentId');
    const verdict = field(body, 'verdict');
    const note = field(body, 'note', 2000);
    if (!verdicts.includes(verdict)) fail(400, 'verdict must be validated, not_reproduced, or inconclusive.');
    const evidence = provenance(id);
    if (!evidence.result) fail(409, 'Review needs a reported result.');
    if (evidence.review) fail(409, 'This experiment already has an independent review.');
    if (!evidence.integrity.ok) fail(409, 'Provenance check failed; the stored experiment or result changed.');
    const researcher = evidence.result.reported_by?.split(':')[1];
    if (researcher && researcher === principalLabel()?.split(':')[1]) {
      fail(409, 'The reviewer must differ from the researcher.');
    }
    if (verdict === 'validated' && (evidence.result.replications < 2 || !evidence.result.held_out)) {
      fail(409, 'Validation requires at least two replications and a held-out evaluation.');
    }
    const stored = sql('INSERT INTO interp_reviews VALUES (?, ?, ?, ?, ?, ?) RETURNING *')
      .get(id, verdict, note, principalLabel(), evidence.result.provenance_hash, now());
    sql("UPDATE interp_experiments SET state = 'reviewed' WHERE id = ?").run(id);
    record('verifier', 'interpretability.reviewed', stored);
    return stored;
  }

  // Links a validated finding as context. Links never change admission.
  function link(body) {
    const id = field(body, 'experimentId');
    const kind = field(body, 'kind');
    const target = field(body, 'targetId');
    const note = field(body, 'note', 1000);
    if (!Object.hasOwn(linkKinds, kind)) fail(400, 'kind must be validation, approval_request, or incident.');
    const evidence = provenance(id);
    if (evidence.review?.verdict !== 'validated') fail(409, 'Only independently validated findings can be linked.');
    if (!evidence.integrity.ok) fail(409, 'Provenance check failed; the stored experiment or result changed.');
    const targetRow = sql('SELECT deployment FROM ' + linkKinds[kind] + ' WHERE id = ?')
      .get(kind === 'approval_request' ? target : Number(target));
    if (!targetRow) fail(404, 'Link target not found.');
    if (targetRow.deployment !== evidence.experiment.deployment) fail(409, 'Link targets must belong to the experiment deployment.');
    const prior = sql('SELECT * FROM interp_links WHERE experiment_id = ? AND kind = ? AND target_id = ?').get(id, kind, target);
    if (prior) return prior;
    const stored = sql('INSERT INTO interp_links VALUES (?, ?, ?, ?, ?, ?) RETURNING *').get(id, kind, target, note, principalLabel(), now());
    record('verifier', 'interpretability.linked', stored);
    return stored;
  }

  function list(deployment) {
    return sql(`SELECT interp_experiments.id, interp_experiments.deployment, model_ref, method, method_version, state,
      access_scope, data_classification, registered_at, interp_reviews.verdict
      FROM interp_experiments LEFT JOIN interp_reviews ON interp_reviews.experiment_id = interp_experiments.id
      WHERE ? IS NULL OR interp_experiments.deployment = ? ORDER BY registered_at DESC LIMIT 100`).all(deployment, deployment);
  }

  const deploymentOf = id => experimentById(id)?.deployment ?? null;

  return { register, report, review, link, provenance, list, deploymentOf };
}
