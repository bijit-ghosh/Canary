// Claim receipts let the tool itself refuse calls that did not come through Canary.
//
// When Canary issues an execution claim it signs a receipt with Ed25519:
//   canary-receipt.v1.<base64url payload JSON>.<base64url signature>
// The signature covers the ASCII bytes "canary-receipt.v1." followed by the payload part. The payload
// names the key (kid), the attempt (id), deployment, action, the SHA-256 digest of the exact action
// bytes (digest), and the claim's issue and expiry times (iat, exp, ISO 8601).
//
// A tool that verifies the receipt, the body digest, the expiry and single use accepts only admitted
// calls, whatever network path a request took. Keep the receipt check at the tool or in a proxy that
// holds the tool's only credential.
import { createHash, createPublicKey, KeyObject, sign as signBytes, verify as verifyBytes } from 'node:crypto';

const prefix = 'canary-receipt.v1.';
const encoder = new TextEncoder();

export class ReceiptError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ReceiptError';
  }
}

/** Key ID: the first 16 hex characters of the SHA-256 of the raw 32-byte Ed25519 public key. */
export function receiptKeyId(publicKey) {
  const key = publicKey instanceof KeyObject && publicKey.type === 'public' ? publicKey : createPublicKey(publicKey);
  const raw = Buffer.from(key.export({ format: 'jwk' }).x, 'base64url');
  return createHash('sha256').update(raw).digest('hex').slice(0, 16);
}

/** Sign a receipt payload. Used by the Canary service; exported for tests and other issuers. */
export function signReceipt(payload, privateKey) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const signature = signBytes(null, encoder.encode(prefix + body), privateKey).toString('base64url');
  return prefix + body + '.' + signature;
}

/** Decode without verifying. Never trust the result without verifyReceipt. */
export function decodeReceipt(receipt) {
  if (typeof receipt !== 'string' || receipt.length > 2048 || !receipt.startsWith(prefix)) {
    throw new ReceiptError('Missing or malformed Canary receipt.');
  }
  const parts = receipt.slice(prefix.length).split('.');
  if (parts.length !== 2 || !parts.every(part => /^[A-Za-z0-9_-]+$/.test(part))) {
    throw new ReceiptError('Missing or malformed Canary receipt.');
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
  } catch {
    throw new ReceiptError('Missing or malformed Canary receipt.');
  }
  const text = key => typeof payload?.[key] === 'string' && payload[key].length > 0 && payload[key].length <= 200;
  if (payload?.v !== 1 || !['kid', 'id', 'deployment', 'action', 'digest', 'iat', 'exp'].every(text) ||
      !/^[a-f0-9]{64}$/.test(payload.digest) || Number.isNaN(Date.parse(payload.iat)) || Number.isNaN(Date.parse(payload.exp))) {
    throw new ReceiptError('Missing or malformed Canary receipt.');
  }
  return { payload, signed: prefix + parts[0], signature: Buffer.from(parts[1], 'base64url') };
}

/** Remembers receipt IDs until they expire, so each receipt is accepted once per verifier. */
export function createMemoryReplayStore({ maxEntries = 100_000 } = {}) {
  const seen = new Map();
  return {
    // Returns false when the ID was already used.
    use(id, expiresAtMs, nowMs) {
      // Entries arrive roughly in expiry order, so drop expired ones from the front.
      for (const [key, expiry] of seen) {
        if (expiry > nowMs) break;
        seen.delete(key);
      }
      if (seen.has(id)) return false;
      // Never forget an unexpired ID to make room: that would let it be replayed.
      if (seen.size >= maxEntries) throw new ReceiptError('Receipt replay store is full; retry shortly.');
      seen.set(id, expiresAtMs);
      return true;
    },
  };
}

/**
 * A replay store shared by every instance of a tool, so a receipt is accepted once across all of them.
 * `setIfAbsent(key, ttlMs)` must atomically store the key with that time to live and resolve to true,
 * or resolve to false if the key already exists. For example, with Redis:
 *   setIfAbsent: async (key, ttlMs) => (await redis.set(key, '1', { NX: true, PX: ttlMs })) === 'OK'
 * A verifier built with this store is async: it returns a promise of the receipt payload.
 */
export function createSharedReplayStore({ setIfAbsent, prefix: keyPrefix = 'canary-receipt:' } = {}) {
  if (typeof setIfAbsent !== 'function') throw new TypeError('setIfAbsent(key, ttlMs) is required.');
  return {
    async: true,
    async use(id, expiresAtMs, nowMs) {
      const stored = await setIfAbsent(keyPrefix + id, Math.max(1, Math.ceil(expiresAtMs - nowMs)));
      if (typeof stored !== 'boolean') throw new TypeError('setIfAbsent must resolve to true or false.');
      return stored;
    },
  };
}

/**
 * A replay store run by Canary itself: each accepted receipt is redeemed at POST /api/receipts/redeem, which
 * records it once across every instance of every tool, and journals the redemption as evidence. Needs no store
 * of your own. A verifier built with it is async. If Canary cannot be reached, the receipt is refused.
 */
export function createCanaryReplayStore({ baseUrl, key, timeoutMs = 3_000, fetchImpl = fetch } = {}) {
  if (typeof baseUrl !== 'string' || !baseUrl) throw new TypeError('baseUrl is required.');
  if (typeof key !== 'string' || !key) throw new TypeError('key is required: an ingest key for the tool.');
  const url = baseUrl.replace(/\/+$/, '') + '/api/receipts/redeem';
  return {
    async: true,
    async use(id, expiresAtMs, nowMs, receipt) {
      let response;
      try {
        response = await fetchImpl(url, { method: 'POST', signal: AbortSignal.timeout(timeoutMs),
          headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify({ receipt }) });
      } catch {
        throw new ReceiptError('Canary could not be reached to redeem the receipt.');
      }
      if (response.status === 200) return true;
      if (response.status === 409) return false;
      throw new ReceiptError('Canary refused to redeem the receipt (' + response.status + ').');
    },
  };
}

/**
 * Build a verifier for one tool. `keys` are the published receipt keys: objects with `kid` and a
 * `publicKey` (PEM, JWK object or KeyObject), as returned by GET /api/receipts/keys.
 *
 * The replay store is per process. Run one verifier per tool instance, or pass a shared store whose
 * `use(id, expiresAtMs, nowMs)` atomically records an ID and returns false if it was already used.
 */
export function createReceiptVerifier({ keys, deployment, actions, replayStore = createMemoryReplayStore(),
  clockSkewMs = 2_000, now = Date.now }) {
  if (!Array.isArray(keys) || !keys.length) throw new TypeError('Provide at least one Canary receipt key.');
  const byId = new Map(keys.map(key => {
    const publicKey = key.publicKey instanceof KeyObject ? key.publicKey
      : createPublicKey(typeof key.publicKey === 'object' ? { key: key.publicKey, format: 'jwk' } : key.publicKey);
    if (publicKey.asymmetricKeyType !== 'ed25519') throw new TypeError('Canary receipt keys are Ed25519.');
    const kid = receiptKeyId(publicKey);
    if (key.kid !== undefined && key.kid !== kid) throw new TypeError('A receipt key ID does not match its public key.');
    return [kid, publicKey];
  }));
  const allowed = actions === undefined ? null : new Set(Array.isArray(actions) ? actions : [actions]);
  if (typeof replayStore?.use !== 'function') throw new TypeError('replayStore needs a use(id, expiresAtMs, nowMs) function.');

  const verifyReceipt = function verifyReceipt(receipt, body) {
    const { payload, signed, signature } = decodeReceipt(receipt);
    const publicKey = byId.get(payload.kid);
    if (!publicKey) throw new ReceiptError('Receipt was signed by an unknown key.');
    if (!verifyBytes(null, encoder.encode(signed), publicKey, signature)) throw new ReceiptError('Receipt signature is invalid.');
    const bytes = typeof body === 'string' ? Buffer.from(body) : body;
    if (!(bytes instanceof Uint8Array)) throw new TypeError('Pass the exact request body bytes.');
    if (createHash('sha256').update(bytes).digest('hex') !== payload.digest) {
      throw new ReceiptError('Request body does not match the admitted action bytes.');
    }
    if (deployment !== undefined && payload.deployment !== deployment) throw new ReceiptError('Receipt is for another deployment.');
    if (allowed && !allowed.has(payload.action)) throw new ReceiptError('Receipt is for another action.');
    const current = now();
    if (Date.parse(payload.iat) > current + clockSkewMs) throw new ReceiptError('Receipt is not valid yet.');
    const expires = Date.parse(payload.exp);
    if (expires + clockSkewMs <= current) throw new ReceiptError('Receipt has expired.');
    const used = replayStore.use(payload.id, expires + clockSkewMs, current, receipt);
    if (typeof used?.then === 'function') {
      return used.then(fresh => {
        if (!fresh) throw new ReceiptError('Receipt was already used.');
        return payload;
      });
    }
    if (!used) throw new ReceiptError('Receipt was already used.');
    return payload;
  };
  if (!replayStore.async) return verifyReceipt;
  // With a shared store every refusal is a rejected promise, so callers handle one shape.
  const asyncVerify = async (receipt, body) => verifyReceipt(receipt, body);
  asyncVerify.async = true;
  return asyncVerify;
}

/** Fetch the published receipt keys from a Canary origin. */
export async function fetchReceiptKeys(baseUrl, { timeoutMs = 5_000 } = {}) {
  const origin = new URL(baseUrl);
  if (!['http:', 'https:'].includes(origin.protocol) || origin.pathname !== '/') {
    throw new TypeError('baseUrl must be an HTTP or HTTPS origin.');
  }
  const response = await fetch(new URL('/api/receipts/keys', origin), { redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
  if (!response.ok) throw new Error('Canary returned HTTP ' + response.status + ' for its receipt keys.');
  const { keys } = await response.json();
  if (!Array.isArray(keys)) throw new Error('Canary returned no receipt keys.');
  return keys;
}

/**
 * Check the Canary-Receipt header of an incoming HTTP request against its exact body bytes.
 * Returns { ok: true, receipt } or { ok: false, status, reason } for a 401 or 403 response.
 */
export function checkRequestReceipt(verify, headers, body) {
  const header = headers?.['canary-receipt'] ?? (typeof headers?.get === 'function' ? headers.get('canary-receipt') : undefined);
  if (!header) {
    const missing = { ok: false, status: 401, reason: 'A Canary receipt is required.' };
    return verify.async ? Promise.resolve(missing) : missing;
  }
  const refused = error => {
    if (error?.name !== 'ReceiptError') throw error;
    return { ok: false, status: 403, reason: error.message };
  };
  let receipt;
  try {
    receipt = verify(String(header), body);
  } catch (error) {
    const result = refused(error);
    // An async verifier reports refusals as rejected promises; keep the same shape here.
    return verify.async ? Promise.resolve(result) : result;
  }
  if (typeof receipt?.then === 'function') return receipt.then(payload => ({ ok: true, receipt: payload }), refused);
  return { ok: true, receipt };
}
