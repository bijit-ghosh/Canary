// Model identity: is the deployment still running the model it was approved for?
//
// A deployment is bound to a model by name. That name does not prove what is running:
// - Open weights: the files can be swapped, fine-tuned or tampered with under the same name. The operator
//   registers the digest of the approved weights (one SHA-256 over the sorted per-file digests, which both
//   SDKs compute), and the serving stack attests the digest of the weights it actually loaded.
// - A hosted API: the provider can change what serves a name. The operator registers the exact model ID,
//   and the harness attests the model ID each response reports, plus the provider's build fingerprint
//   where the API returns one.
//
// With mode 'required', admission needs a current, matching attestation. A mismatch denies and raises a
// high monitoring signal; so does a run of missing attestations. With mode 'observe', the result is only
// recorded in each decision's explanation.

const kinds = ['open_weights', 'hosted_api'];
const modes = ['observe', 'required'];
const hexDigest = /^[a-f0-9]{64}$/;
const windowHours = 24;

export function modelIdentity({ db, sql, field, fail, now, record }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS model_identities (
      deployment TEXT PRIMARY KEY, kind TEXT NOT NULL, expected TEXT NOT NULL, file_count INTEGER,
      mode TEXT NOT NULL, max_age_minutes INTEGER NOT NULL, reference TEXT NOT NULL, version INTEGER NOT NULL,
      published_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS model_attestations (
      id TEXT PRIMARY KEY, deployment TEXT NOT NULL, identity_version INTEGER NOT NULL, observed TEXT NOT NULL,
      provider_fingerprint TEXT, matches INTEGER NOT NULL, attested_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS model_attestations_latest ON model_attestations(deployment, attested_at);
  `);

  const identityRow = deployment => sql('SELECT * FROM model_identities WHERE deployment = ?').get(deployment);
  const viewIdentity = row => row && { deployment: row.deployment, kind: row.kind, expected: row.expected,
    fileCount: row.file_count, mode: row.mode, maxAgeMinutes: Number(row.max_age_minutes), reference: row.reference,
    version: Number(row.version), publishedAt: row.published_at };
  const viewAttestation = row => row && { id: row.id, deployment: row.deployment, identityVersion: Number(row.identity_version),
    observed: row.observed, providerFingerprint: row.provider_fingerprint, matches: Boolean(Number(row.matches)),
    attestedAt: row.attested_at };
  const latest = deployment => sql(`SELECT * FROM model_attestations WHERE deployment = ?
    ORDER BY attested_at DESC, id DESC LIMIT 1`).get(deployment);

  function expectedValue(kind, body) {
    if (kind === 'open_weights') {
      if (typeof body.digest !== 'string' || !hexDigest.test(body.digest)) {
        fail(400, 'digest must be the lowercase SHA-256 weights digest the SDK computes.');
      }
      return body.digest;
    }
    return field(body, 'model', 200);
  }

  // Operator: publish the approved identity. Versioned, so a change is deliberate and journaled.
  function publish(body) {
    const deployment = field(body, 'deployment');
    if (!kinds.includes(body.kind)) fail(400, 'kind must be open_weights or hosted_api.');
    if (!modes.includes(body.mode)) fail(400, 'mode must be observe or required.');
    const maxAge = body.maxAgeMinutes ?? 60;
    if (!Number.isSafeInteger(maxAge) || maxAge < 1 || maxAge > 10_080) fail(400, 'maxAgeMinutes must be 1 to 10080.');
    const fileCount = body.fileCount ?? null;
    if (fileCount !== null && (!Number.isSafeInteger(fileCount) || fileCount < 1)) fail(400, 'fileCount must be a positive integer.');
    if (body.kind === 'hosted_api' && fileCount !== null) fail(400, 'fileCount applies only to open_weights.');
    const reference = field(body, 'reference', 500);
    if (!Number.isSafeInteger(body.expectedVersion) || body.expectedVersion < 0) {
      fail(400, 'expectedVersion must be the current identity version, or 0 for a new one.');
    }
    const expected = expectedValue(body.kind, body);
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) fail(404, 'Deployment policy not found.');
    const prior = identityRow(deployment);
    if (Number(prior?.version ?? 0) !== body.expectedVersion) fail(409, 'Model identity version conflict; read the current version first.');
    const row = sql(`INSERT INTO model_identities VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT (deployment) DO UPDATE SET kind = excluded.kind, expected = excluded.expected,
        file_count = excluded.file_count, mode = excluded.mode, max_age_minutes = excluded.max_age_minutes,
        reference = excluded.reference, version = excluded.version, published_at = excluded.published_at RETURNING *`)
      .get(deployment, body.kind, expected, fileCount, body.mode, maxAge, reference, body.expectedVersion + 1, now());
    record('operator', 'model.identity', viewIdentity(row));
    return viewIdentity(row);
  }

  // Ingest: the serving stack or harness reports what is actually running.
  function attest(actor, body) {
    const id = field(body, 'id');
    const deployment = field(body, 'deployment');
    const identity = identityRow(deployment);
    if (!identity) fail(404, 'No model identity is registered for this deployment.');
    const observed = expectedValue(identity.kind, body);
    let fingerprint = null;
    if (body.providerFingerprint != null) {
      if (identity.kind !== 'hosted_api') fail(400, 'providerFingerprint applies only to hosted_api.');
      fingerprint = field(body, 'providerFingerprint', 200);
    }
    const existing = sql('SELECT * FROM model_attestations WHERE id = ?').get(id);
    if (existing) {
      if (existing.deployment !== deployment || existing.observed !== observed || existing.provider_fingerprint !== fingerprint) {
        fail(409, 'A different attestation is already recorded with this ID.');
      }
      return viewAttestation(existing);
    }
    const matches = observed === identity.expected;
    const row = sql('INSERT INTO model_attestations VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(id, deployment, identity.version, observed, fingerprint, matches ? 1 : 0, now());
    record(actor, matches ? 'model.attested' : 'model.mismatch', viewAttestation(row));
    return viewAttestation(row);
  }

  // Admission: the model_identity check. `issue` denies the action.
  function assess(deployment, time = Date.now()) {
    const identity = identityRow(deployment);
    if (!identity) return null;
    const last = latest(deployment);
    const base = { mode: identity.mode, kind: identity.kind, identityVersion: Number(identity.version),
      attestation: last ? { id: last.id, matches: Boolean(Number(last.matches)), attestedAt: last.attested_at } : null, issue: null };
    let issue = null;
    if (!last || Number(last.identity_version) !== Number(identity.version)) {
      issue = 'No model identity attestation for the current identity';
    } else if (!Number(last.matches)) {
      issue = identity.kind === 'open_weights' ? 'Model identity mismatch: the loaded weights differ from the approved weights'
        : 'Model identity mismatch: the provider served a different model than the one approved';
    } else if (time - Date.parse(last.attested_at) > Number(identity.max_age_minutes) * 60_000) {
      issue = 'Model identity attestation is older than ' + identity.max_age_minutes + ' minutes';
    }
    return { ...base, current: !issue, issue: identity.mode === 'required' ? issue : null, finding: issue };
  }

  function view(deployment) {
    return {
      deployment, identity: viewIdentity(identityRow(deployment)) ?? null, status: assess(deployment),
      attestations: sql(`SELECT * FROM model_attestations WHERE deployment = ? ORDER BY attested_at DESC, id DESC LIMIT 200`)
        .all(deployment).map(viewAttestation),
    };
  }

  // Monitoring: per deployment with an identity, whether the latest attestation mismatches, whether a
  // required identity has gone without a current attestation, and whether a hosted model's provider
  // fingerprint changed in the last day.
  function signals(asOf = now()) {
    const since = new Date(Date.parse(asOf) - windowHours * 3_600_000).toISOString();
    const out = [];
    for (const identity of sql('SELECT * FROM model_identities ORDER BY deployment').all()) {
      const status = assess(identity.deployment, Date.parse(asOf));
      if (status.attestation && !status.attestation.matches && Number(identity.version) === status.identityVersion) {
        out.push({ kind: 'model_identity_mismatch', deployment: identity.deployment, severity: 'high' });
      } else if (identity.mode === 'required' && status.finding) {
        out.push({ kind: 'model_identity_stale', deployment: identity.deployment, severity: 'medium' });
      }
      if (identity.kind === 'hosted_api') {
        const prints = sql(`SELECT COUNT(DISTINCT provider_fingerprint) AS count FROM model_attestations
          WHERE deployment = ? AND provider_fingerprint IS NOT NULL AND attested_at >= ?`).get(identity.deployment, since);
        if (Number(prints?.count ?? 0) > 1) out.push({ kind: 'model_fingerprint_changed', deployment: identity.deployment, severity: 'low' });
      }
    }
    return out;
  }

  return { publish, attest, assess, view, signals, windowHours };
}
