import { createHash, createPublicKey, verify as verifySignature } from 'node:crypto';
import { normalizeEvaluation } from './evaluation-evidence.js';

const keyIdPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const noncePattern = /^[A-Za-z0-9_-]{16,128}$/;
const signaturePattern = /^[A-Za-z0-9_-]{86}$/;
const futureSkew = 30_000;

function object(value) {
  return value && typeof value === 'object' && !Array.isArray(value);
}

function loadConfiguration(configuration) {
  const rules = new Map();
  if (configuration === undefined || configuration === '') return rules;
  let parsed;
  try { parsed = JSON.parse(configuration); }
  catch { throw new Error('CANARY_VALIDATION_ATTESTATION must be valid JSON.'); }
  if (!object(parsed)) throw new Error('Configure validation attestation rules by deployment.');

  for (const [deployment, rule] of Object.entries(parsed)) {
    if (!deployment.trim() || deployment.trim() !== deployment || deployment.length > 120 ||
        !object(rule) || !object(rule.keys) || !Object.keys(rule.keys).length ||
        !Object.keys(rule).every(name => ['keys', 'maxAgeSeconds'].includes(name))) {
      throw new Error('Invalid deployment validation attestation rule.');
    }
    const maxAge = rule.maxAgeSeconds === undefined ? 300 : rule.maxAgeSeconds;
    if (!Number.isInteger(maxAge) || maxAge < 1 || maxAge > 3600) {
      throw new Error('Attestation maxAgeSeconds must be an integer from 1 to 3600.');
    }
    const keys = new Map();
    const fingerprints = new Set();
    for (const [id, pem] of Object.entries(rule.keys)) {
      if (!keyIdPattern.test(id) || typeof pem !== 'string' ||
          !/^-----BEGIN PUBLIC KEY-----\r?\n[\s\S]+\r?\n-----END PUBLIC KEY-----$/.test(pem.trim())) {
        throw new Error('Configure attestation keys with a key ID and public PEM.');
      }
      let key;
      try { key = createPublicKey(pem); }
      catch { throw new Error('Invalid attestation public key.'); }
      if (key.asymmetricKeyType !== 'ed25519') throw new Error('Attestation keys must use Ed25519.');
      const fingerprint = createHash('sha256').update(key.export({ format: 'der', type: 'spki' })).digest('hex');
      if (fingerprints.has(fingerprint)) throw new Error('Attestation key fingerprints must be distinct per deployment.');
      keys.set(id, { key, fingerprint });
      fingerprints.add(fingerprint);
    }
    rules.set(deployment, { maxAge, keys });
  }
  return rules;
}

// v1 signs the validation fields. When structured evaluation metadata is present, v2 also
// signs its normalized fields so the threshold, score and dataset cannot be altered in transit.
export function validationSigningBytes(body, { keyId, issuedAt, nonce }) {
  const base = [body.deployment.trim(), body.version, body.check.trim(), body.verdict.trim(), body.evidence.trim()];
  if (body.evaluation == null) {
    return Buffer.from(JSON.stringify(['canary.validation.v1', ...base, keyId, issuedAt, nonce]), 'utf8');
  }
  const failure = message => { throw Object.assign(new Error(message), { status: 400 }); };
  const text = (value, key) => {
    if (typeof value[key] !== 'string' || !value[key].trim() || value[key].length > 120) {
      failure('evaluation.' + key + ' must be a nonempty string.');
    }
    return value[key].trim();
  };
  const evaluation = normalizeEvaluation(body.evaluation, text, failure);
  const signed = ['suite', 'suiteVersion', 'datasetDigest', 'heldOut', 'metric', 'score', 'threshold',
    'higherIsBetter', 'uncertainty', 'artifactDigest'].map(key => evaluation[key]);
  return Buffer.from(JSON.stringify(['canary.validation.v2', ...base, signed, keyId, issuedAt, nonce]), 'utf8');
}

export function validationAttestations({ db, sql, field, fail, now, record: appendJournal, configuration }) {
  const rules = loadConfiguration(configuration);
  db.exec(`
    CREATE TABLE IF NOT EXISTS validation_attestation_required (deployment TEXT PRIMARY KEY);
    CREATE TABLE IF NOT EXISTS validation_attestations (
      validation_id INTEGER PRIMARY KEY REFERENCES validations(id),
      deployment TEXT NOT NULL, key_id TEXT NOT NULL, key_fingerprint TEXT NOT NULL,
      nonce TEXT NOT NULL, issued_at TEXT NOT NULL, signature TEXT NOT NULL, accepted_at TEXT NOT NULL,
      UNIQUE (deployment, key_id, nonce)
    );
  `);

  const enroll = sql('INSERT OR IGNORE INTO validation_attestation_required VALUES (?)');
  for (const deployment of rules.keys()) enroll.run(deployment);
  const requiresAttestation = deployment =>
    Boolean(sql('SELECT 1 FROM validation_attestation_required WHERE deployment = ?').get(deployment));

  function verify(body) {
    const deployment = field(body, 'deployment');
    const rule = rules.get(deployment);
    const envelope = body.attestation;
    if (!rule) {
      if (requiresAttestation(deployment)) fail(403, 'No attestation signing keys are configured for this deployment.');
      if (envelope !== undefined) fail(400, 'Signed validation is unconfigured for this deployment.');
      return null;
    }
    if (envelope === undefined) fail(403, 'This deployment requires a signed validation.');
    if (!object(envelope) || Object.keys(envelope).length !== 4 ||
        typeof envelope.keyId !== 'string' || !keyIdPattern.test(envelope.keyId) ||
        typeof envelope.nonce !== 'string' || !noncePattern.test(envelope.nonce) ||
        typeof envelope.issuedAt !== 'string' || typeof envelope.signature !== 'string' ||
        !signaturePattern.test(envelope.signature)) {
      fail(400, 'Provide keyId, issuedAt, nonce, and an Ed25519 base64url signature.');
    }
    if (!Number.isSafeInteger(body.version) || body.version < 1) {
      fail(400, 'Provide a positive integer policy version.');
    }
    const issued = Date.parse(envelope.issuedAt);
    if (!Number.isFinite(issued) || new Date(issued).toISOString() !== envelope.issuedAt) {
      fail(400, 'Use a canonical UTC ISO timestamp with milliseconds.');
    }
    const acceptedAt = now();
    const time = Date.parse(acceptedAt);
    if (issued < time - rule.maxAge * 1000 || issued > time + futureSkew) {
      fail(403, 'Validation attestation is outside the allowed clock window.');
    }
    const sender = rule.keys.get(envelope.keyId);
    if (!sender) fail(403, 'Validation attestation key is untrusted.');
    const normalized = { deployment, version: body.version,
      check: field(body, 'check'), verdict: field(body, 'verdict'), evidence: field(body, 'evidence', 2000),
      ...(body.evaluation == null ? {} : { evaluation: body.evaluation }) };
    const signature = Buffer.from(envelope.signature, 'base64url');
    if (signature.toString('base64url') !== envelope.signature ||
        !verifySignature(null, validationSigningBytes(normalized, envelope), sender.key, signature)) {
      fail(403, 'Invalid validation attestation signature.');
    }
    if (sql('SELECT 1 FROM validation_attestations WHERE deployment = ? AND key_id = ? AND nonce = ?')
      .get(deployment, envelope.keyId, envelope.nonce)) {
      fail(409, 'Validation attestation nonce was already accepted.');
    }
    return { deployment, keyId: envelope.keyId, fingerprint: sender.fingerprint,
      nonce: envelope.nonce, issuedAt: envelope.issuedAt, signature: envelope.signature, acceptedAt };
  }

  function record(validationId, attestation) {
    const stored = sql('INSERT INTO validation_attestations VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(validationId, attestation.deployment, attestation.keyId, attestation.fingerprint,
        attestation.nonce, attestation.issuedAt, attestation.signature, attestation.acceptedAt);
    appendJournal('verifier', 'safety.validation_attested', stored);
    return stored;
  }

  function trusts(deployment, validationId) {
    const rule = rules.get(deployment);
    if (!rule) return !requiresAttestation(deployment);
    const provenance = sql(`SELECT key_id, key_fingerprint FROM validation_attestations
      WHERE validation_id = ? AND deployment = ?`).get(validationId, deployment);
    return Boolean(provenance && rule.keys.get(provenance.key_id)?.fingerprint === provenance.key_fingerprint);
  }

  const required = deployment => rules.has(deployment) || requiresAttestation(deployment);

  return { verify, record, trusts, required };
}
