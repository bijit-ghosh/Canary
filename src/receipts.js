import { createPrivateKey, createPublicKey, generateKeyPairSync, verify as verifySignature } from 'node:crypto';
import { readFileSync, statSync } from 'node:fs';
import { decodeReceipt, receiptKeyId, signReceipt } from '../packages/sdk/src/receipts.js';

// Ed25519 signing keys for claim receipts. CANARY_RECEIPT_KEY_FILE names a PKCS #8 PEM private key
// held outside the database; otherwise Canary generates one on first start and keeps it in its
// database. CANARY_RECEIPT_PREVIOUS_KEYS_FILE can publish retired public keys (PEM, concatenated)
// so tools keep verifying receipts issued just before a rotation.
export function claimReceipts({ db, sql, now, env = process.env }) {
  db.exec(`CREATE TABLE IF NOT EXISTS receipt_keys (
    kid TEXT PRIMARY KEY, private_pem TEXT NOT NULL, public_pem TEXT NOT NULL, created_at TEXT NOT NULL)`);
  // Central redemption: tools without a shared replay store of their own ask Canary to record each receipt once.
  db.exec(`CREATE TABLE IF NOT EXISTS receipt_redemptions (
    id TEXT PRIMARY KEY, deployment TEXT NOT NULL, action TEXT NOT NULL, redeemed_at TEXT NOT NULL, expires_at TEXT NOT NULL)`);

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
  // Once a key file is configured, a key generated in the database is retired: its private half is in every
  // database backup, so it stays trusted only if the operator lists it as a previous key.
  const stored = env.CANARY_RECEIPT_KEY_FILE ? []
    : sql('SELECT public_pem FROM receipt_keys').all().map(row => createPublicKey(row.public_pem));
  const published = [publicKey, ...previous.map(pem => createPublicKey(pem)), ...stored]
    .map(key => ({ kid: receiptKeyId(key), alg: 'Ed25519', publicKey: key.export({ type: 'spki', format: 'pem' }) }))
    .filter((key, index, all) => all.findIndex(other => other.kid === key.kid) === index);

  const publicByKid = new Map(published.map(key => [key.kid, createPublicKey(key.publicKey)]));
  const refuse = (status, message) => { throw Object.assign(new Error(message), { status }); };

  return {
    kid,
    /**
     * Record one use of a receipt this Canary signed. Returns the payload, or throws 400 for a malformed or
     * forged receipt, 403 for an expired one and 409 for one already redeemed. Call inside a transaction.
     */
    redeem(receipt, { clockSkewMs = 2_000 } = {}) {
      let decoded;
      try { decoded = decodeReceipt(receipt); } catch { refuse(400, 'Missing or malformed Canary receipt.'); }
      const { payload, signed, signature } = decoded;
      const key = publicByKid.get(payload.kid);
      if (!key || !verifySignature(null, Buffer.from(signed), key, signature)) refuse(400, 'Receipt was not signed by this Canary.');
      const current = Date.parse(now());
      if (Date.parse(payload.exp) + clockSkewMs <= current) refuse(403, 'Receipt has expired.');
      // Expired rows can go: an expired receipt is refused above before its ID is looked up.
      sql('DELETE FROM receipt_redemptions WHERE expires_at < ?').run(new Date(current - 60_000).toISOString());
      const row = sql(`INSERT INTO receipt_redemptions VALUES (?, ?, ?, ?, ?) ON CONFLICT (id) DO NOTHING RETURNING id`)
        .get(payload.id, payload.deployment, payload.action, now(), payload.exp);
      if (!row) refuse(409, 'Receipt was already redeemed.');
      return payload;
    },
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
