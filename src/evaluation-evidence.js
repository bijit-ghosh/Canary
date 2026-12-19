// Structured safety-evaluation metadata attached to a validation: which suite and dataset ran,
// whether it was held out, and how the score relates to its threshold and uncertainty.

const hexDigest = /^[a-f0-9]{64}$/;
const evaluationFields = ['suite', 'suiteVersion', 'datasetDigest', 'heldOut', 'metric', 'score', 'threshold',
  'higherIsBetter', 'uncertainty', 'artifactDigest'];

export function normalizeEvaluation(value, field, fail) {
  if (value === undefined) return null;
  if (!value || typeof value !== 'object' || Array.isArray(value) ||
      Object.keys(value).some(key => !evaluationFields.includes(key))) {
    fail(400, 'evaluation must be an object with ' + evaluationFields.join(', ') + '.');
  }
  const evaluation = {
    suite: field(value, 'suite'), suiteVersion: field(value, 'suiteVersion'),
    datasetDigest: value.datasetDigest, heldOut: value.heldOut, metric: field(value, 'metric'),
    score: value.score, threshold: value.threshold,
    higherIsBetter: value.higherIsBetter ?? true, uncertainty: value.uncertainty ?? 0,
    artifactDigest: value.artifactDigest ?? null,
  };
  if (evaluation.artifactDigest !== null && (typeof evaluation.artifactDigest !== 'string' || !hexDigest.test(evaluation.artifactDigest))) {
    fail(400, 'evaluation.artifactDigest must be a lowercase SHA-256 hex digest of the result artifacts.');
  }
  if (typeof evaluation.datasetDigest !== 'string' || !hexDigest.test(evaluation.datasetDigest)) {
    fail(400, 'evaluation.datasetDigest must be a lowercase SHA-256 hex digest.');
  }
  if (typeof evaluation.heldOut !== 'boolean' || typeof evaluation.higherIsBetter !== 'boolean') {
    fail(400, 'evaluation.heldOut and evaluation.higherIsBetter must be booleans.');
  }
  for (const key of ['score', 'threshold', 'uncertainty']) {
    if (typeof evaluation[key] !== 'number' || !Number.isFinite(evaluation[key])) fail(400, `evaluation.${key} must be a finite number.`);
  }
  if (evaluation.uncertainty < 0) fail(400, 'evaluation.uncertainty cannot be negative.');
  return evaluation;
}

// A pass must clear the threshold even at the pessimistic end of the stated uncertainty.
export function evaluationPasses(evaluation) {
  const pessimistic = evaluation.higherIsBetter ? evaluation.score - evaluation.uncertainty
    : evaluation.score + evaluation.uncertainty;
  return evaluation.higherIsBetter ? pessimistic >= evaluation.threshold : pessimistic <= evaluation.threshold;
}

export function evaluationEvidence({ db, sql, fail, record }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS validation_evaluations (
      validation_id INTEGER PRIMARY KEY REFERENCES validations(id), suite TEXT NOT NULL,
      suite_version TEXT NOT NULL, dataset_digest TEXT NOT NULL, held_out INTEGER NOT NULL,
      metric TEXT NOT NULL, score REAL NOT NULL, threshold REAL NOT NULL,
      higher_is_better INTEGER NOT NULL, uncertainty REAL NOT NULL
    );
  `);
  if (!sql("PRAGMA table_info('validation_evaluations')").all().some(column => column.name === 'artifact_digest')) {
    db.exec('ALTER TABLE validation_evaluations ADD COLUMN artifact_digest TEXT');
  }

  function check(verdict, evaluation) {
    if (!evaluation) return;
    if ((verdict === 'pass') !== evaluationPasses(evaluation)) {
      fail(400, 'The verdict must match the evaluation score, threshold and uncertainty.');
    }
  }

  function store(validationId, evaluation) {
    const row = sql(`INSERT INTO validation_evaluations (validation_id, suite, suite_version, dataset_digest, held_out,
      metric, score, threshold, higher_is_better, uncertainty, artifact_digest) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
      .get(validationId, evaluation.suite, evaluation.suiteVersion, evaluation.datasetDigest, Number(evaluation.heldOut),
        evaluation.metric, evaluation.score, evaluation.threshold, Number(evaluation.higherIsBetter), evaluation.uncertainty,
        evaluation.artifactDigest);
    record('verifier', 'safety.evaluation', row);
    return row;
  }

  // Readiness issue when the deployment profile requires held-out evaluation evidence.
  function issue(validationId, required) {
    if (!required) return null;
    const row = sql('SELECT held_out FROM validation_evaluations WHERE validation_id = ?').get(validationId);
    return !row ? 'evaluation_missing' : !row.held_out ? 'evaluation_not_held_out' : null;
  }

  const lookup = validationId => sql('SELECT * FROM validation_evaluations WHERE validation_id = ?').get(validationId) ?? null;

  return { check, store, issue, lookup };
}
