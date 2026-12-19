const checks = ['training_data', 'client_data', 'behavior', 'interpretability'];
const evidenceStates = ['unknown', 'provider_reported', 'independently_verified'];
const clientUses = ['training', 'fineTuning', 'evaluation', 'retention'];

export function modelAssurance({ db, sql, field, fail, now, record }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS model_assurance_profiles (
      deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      revision INTEGER NOT NULL,
      profile TEXT NOT NULL,
      PRIMARY KEY (deployment, revision)
    );
    CREATE TABLE IF NOT EXISTS model_assurance_reviews (
      deployment TEXT NOT NULL,
      revision INTEGER NOT NULL,
      check_name TEXT NOT NULL,
      review TEXT NOT NULL,
      PRIMARY KEY (deployment, revision, check_name),
      FOREIGN KEY (deployment, revision) REFERENCES model_assurance_profiles(deployment, revision)
    );
  `);

  function latest(deployment) {
    const row = sql('SELECT profile FROM model_assurance_profiles WHERE deployment = ? ORDER BY revision DESC LIMIT 1').get(deployment);
    return row && JSON.parse(row.profile);
  }

  function optional(body, key, max) {
    return body?.[key] == null ? null : field(body, key, max);
  }

  function publish(body) {
    const deployment = field(body, 'deployment');
    const policy = sql("SELECT json_extract(scope, '$.model') AS model FROM scaling_policies WHERE deployment = ?").get(deployment);
    if (!policy) fail(404, 'Deployment not found.');
    const model = field(body, 'model');
    if (policy.model !== model) fail(409, 'The profile must match the deployment model.');
    const current = latest(deployment)?.revision ?? 0;
    if (body.expectedRevision !== current) fail(409, 'Review the current assurance revision.');
    const required = body.requiredChecks;
    if (!Array.isArray(required) || !required.length || required.some(check => !checks.includes(check)) ||
      new Set(required).size !== required.length) fail(400, 'Specify unique required assurance checks.');
    const training = body.trainingData;
    if (!evidenceStates.slice(0, 2).includes(training?.status)) fail(400, 'Set the training disclosure status.');
    const trainingData = {
      status: training.status,
      types: optional(training, 'types', 512),
      sources: optional(training, 'sources', 512),
      approximateVolume: optional(training, 'approximateVolume', 256),
      licensing: optional(training, 'licensing', 512),
      fineTuning: optional(training, 'fineTuning', 512),
      reference: optional(training, 'reference', 256),
    };
    if (training.status === 'provider_reported' && !trainingData.reference) fail(400, 'Provide a disclosure reference.');
    if (clientUses.some(key => !['allowed', 'prohibited', 'unknown'].includes(body.clientData?.[key]))) {
      fail(400, 'Specify client data training, fine-tuning, evaluation, and retention terms.');
    }
    const prohibited = body.prohibitedClientUses;
    if (!Array.isArray(prohibited) || prohibited.some(key => !clientUses.includes(key)) ||
      new Set(prohibited).size !== prohibited.length ||
      (prohibited.length && !required.includes('client_data'))) fail(400, 'Specify valid client data restrictions and require client data review.');
    const profile = {
      deployment, model, revision: current + 1, owner: field(body, 'owner'),
      promptVersion: field(body, 'promptVersion'), approvedUse: field(body, 'approvedUse', 512),
      trainingData, clientData: { ...Object.fromEntries(clientUses.map(key => [key, body.clientData[key]])),
        reference: optional(body.clientData, 'reference', 256) },
      prohibitedClientUses: prohibited, requiredChecks: required, publishedAt: now(),
    };
    sql('INSERT INTO model_assurance_profiles VALUES (?, ?, ?)').run(deployment, profile.revision, JSON.stringify(profile));
    record('operator', 'model_assurance.published', profile);
    return profile;
  }

  function review(body) {
    const deployment = field(body, 'deployment');
    const profile = latest(deployment);
    if (!profile || body.revision !== profile.revision) fail(409, 'Review the current assurance revision.');
    if (!checks.includes(body.check) || !['pass', 'fail'].includes(body.verdict) ||
      !evidenceStates.slice(1).includes(body.source)) fail(400, 'Provide a valid check, verdict, and evidence source.');
    if (!Number.isSafeInteger(body.validHours) || body.validHours < 1 || body.validHours > 720) {
      fail(400, 'Set review validity between 1 and 720 hours.');
    }
    const entry = {
      deployment, revision: profile.revision, check: body.check, verdict: body.verdict,
      source: body.source, reference: field(body, 'reference', 256), method: field(body, 'method', 256),
      limitations: optional(body, 'limitations', 512), reviewedAt: now(),
      expiresAt: new Date(Date.now() + body.validHours * 3_600_000).toISOString(),
    };
    sql(`INSERT INTO model_assurance_reviews VALUES (?, ?, ?, ?)
      ON CONFLICT(deployment, revision, check_name) DO UPDATE SET review = excluded.review`)
      .run(deployment, profile.revision, entry.check, JSON.stringify(entry));
    record('verifier', 'model_assurance.reviewed', entry);
    return entry;
  }

  function reviews(profile) {
    return sql('SELECT review FROM model_assurance_reviews WHERE deployment = ? AND revision = ? ORDER BY check_name')
      .all(profile.deployment, profile.revision).map(row => JSON.parse(row.review));
  }

  function admissionIssue(deployment, input) {
    const profile = latest(deployment);
    if (!profile) return null;
    if (profile.model !== input.model) return 'Model assurance profile does not cover this model version';
    if (profile.prohibitedClientUses.some(use => profile.clientData[use] !== 'prohibited')) {
      return 'Client data terms conflict with deployment restrictions or remain unknown';
    }
    const available = new Map(reviews(profile).map(review => [review.check, review]));
    for (const check of profile.requiredChecks) {
      const review = available.get(check);
      if (review?.verdict !== 'pass' || review.expiresAt <= now() ||
        (['behavior', 'interpretability'].includes(check) && review.source !== 'independently_verified')) {
        return 'Current model assurance evidence is required for ' + check;
      }
    }
    return null;
  }

  function inventory() {
    return sql('SELECT DISTINCT deployment FROM model_assurance_profiles ORDER BY deployment').all()
      .map(({ deployment }) => {
        const profile = latest(deployment);
        return { ...profile, reviews: reviews(profile), issue: admissionIssue(deployment, profile) };
      });
  }

  return { publish, review, admissionIssue, inventory, latest };
}
