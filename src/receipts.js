import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { receiptKeyId, signReceipt } from '../packages/sdk/src/receipts.js';

// Ed25519 signing keys for claim receipts. CANARY_RECEIPT_KEY_FILE names a PKCS #8 PEM private key
// held outside the database; otherwise Canary generates one on first start and keeps it in its
// database. CANARY_RECEIPT_PREVIOUS_KEYS_FILE can publish retired public keys (PEM, concatenated)
// so tools keep verifying receipts issued just before a rotation.
export function claimReceipts({ db, sql, now, env = process.env }) {
  db.exec(`CREATE TABLE IF NOT EXISTS receipt_keys (
    kid TEXT PRIMARY KEY, private_pem TEXT NOT NULL, public_pem TEXT NOT NULL, created_at TEXT NOT NULL)`);

  let privateKey;
  // When the signing key came into use: the stored row, or the key file's last change.
  let keySince;
  if (env.CANARY_RECEIPT_KEY_FILE) {
    privateKey = createPrivateKey(readFileSync(env.CANARY_RECEIPT_KEY_FILE));
    keySince = statSync(env.CANARY_RECEIPT_KEY_FILE).mtime.toISOString();
  } else {
    const stored = sql('SELECT * FROM receipt_keys ORDER BY created_at DESC LIMIT 1').get();
    if (stored) {
      privateKey = createPrivateKey(stored.private_pem);
      keySince = stored.created_at;
    } else {
      privateKey = generateKeyPairSync('ed25519').privateKey;
      const publicPem = createPublicKey(privateKey).export({ type: 'spki', format: 'pem' });
      // Not journaled: the demo seeds itself only into an empty journal, and the key is configuration.
      sql('INSERT INTO receipt_keys VALUES (?, ?, ?, ?)').run(receiptKeyId(createPublicKey(privateKey)),
        privateKey.export({ type: 'pkcs8', format: 'pem' }), publicPem, now());
      keySince = now();
    }
  }
  if (privateKey.asymmetricKeyType !== 'ed25519') throw new Error('CANARY_RECEIPT_KEY_FILE must hold an Ed25519 private key.');
  const publicKey = createPublicKey(privateKey);
  const kid = receiptKeyId(publicKey);

  const previous = env.CANARY_RECEIPT_PREVIOUS_KEYS_FILE
    ? readFileSync(env.CANARY_RECEIPT_PREVIOUS_KEYS_FILE, 'utf8')
      .match(/-----BEGIN PUBLIC KEY-----[\s\S]+?-----END PUBLIC KEY-----/g) ?? []
    : [];
  const stored = sql('SELECT public_pem FROM receipt_keys').all().map(row => createPublicKey(row.public_pem));
  const published = [publicKey, ...previous.map(pem => createPublicKey(pem)), ...stored]
    .map(key => ({ kid: receiptKeyId(key), alg: 'Ed25519', publicKey: key.export({ type: 'spki', format: 'pem' }) }))
    .filter((key, index, all) => all.findIndex(other => other.kid === key.kid) === index);

  return {
    kid,
    signingKey: () => ({ kid, since: keySince, source: env.CANARY_RECEIPT_KEY_FILE ? 'file' : 'database' }),
    keys: () => ({ format: 'canary-receipt.v1', keys: published }),
    // Attach a receipt to a successful claim response from safety.claim or safety.admit.
    attach(result) {
      if (result?.status !== 201 || result.data?.decision !== 'allow') return result;
      const gate = sql('SELECT deployment, request FROM gates WHERE event_id = ?').get(result.data.event_id);
      const receipt = signReceipt({ v: 1, kid, id: result.data.event_id, deployment: gate.deployment,
        action: JSON.parse(gate.request).action, digest: result.data.action_digest,
        iat: result.data.claimed_at, exp: result.data.expires_at }, privateKey);
      return { ...result, data: { ...result.data, receipt } };
    },
  };
}
