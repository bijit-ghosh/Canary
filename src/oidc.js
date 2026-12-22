import { constants, createPublicKey, verify } from 'node:crypto';

const base64urlPattern = /^[A-Za-z0-9_-]+$/;
const tokenLimit = 8192;
const utf8 = new TextDecoder('utf-8', { fatal: true });

function identifier(value, max = 255) {
  return typeof value === 'string' && value.length > 0 && value.length <= max && value.trim() === value;
}

function issuerUrl(value) {
  if (!identifier(value, 1024)) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && !url.username && !url.password && !url.search && !url.hash;
  } catch {
    return false;
  }
}

function isBase64url(value) {
  return typeof value === 'string' && base64urlPattern.test(value) &&
    Buffer.from(value, 'base64url').toString('base64url') === value;
}

export function pinnedKeys(jwks) {
  if (!Array.isArray(jwks?.keys) || !jwks.keys.length) throw new Error('An issuer needs at least one pinned JWKS key.');
  const keys = new Map();
  for (const jwk of jwks.keys) {
    if (!jwk || !identifier(jwk.kid, 128) || keys.has(jwk.kid) ||
        jwk.kty !== 'RSA' || !isBase64url(jwk.n) || !isBase64url(jwk.e) ||
        (jwk.alg !== undefined && jwk.alg !== 'RS256') ||
        (jwk.use !== undefined && jwk.use !== 'sig') ||
        (jwk.key_ops !== undefined &&
          (!Array.isArray(jwk.key_ops) || jwk.key_ops.length !== 1 || jwk.key_ops[0] !== 'verify')) ||
        ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some(part => Object.hasOwn(jwk, part))) {
      throw new Error('Pinned JWKS keys must be unique RS256 public keys with a key ID.');
    }
    let key;
    try {
      key = createPublicKey({ key: { kty: 'RSA', n: jwk.n, e: jwk.e }, format: 'jwk' });
    } catch {
      throw new Error('A pinned JWKS key could not be loaded.');
    }
    const bits = key.asymmetricKeyDetails?.modulusLength;
    if (key.asymmetricKeyType !== 'rsa' || !bits || bits < 2048 || bits > 8192) {
      throw new Error('Pinned RSA keys must be between 2048 and 8192 bits.');
    }
    keys.set(jwk.kid, key);
  }
  return keys;
}

export function loadOidcIssuers(entries = []) {
  if (!Array.isArray(entries)) throw new Error('OIDC issuers must be an array.');
  const issuers = new Map();
  for (const entry of entries) {
    if (!entry || !issuerUrl(entry.issuer) || issuers.has(entry.issuer) ||
        !identifier(entry.audience, 1024) ||
        (entry.tokenType !== undefined && !['at+jwt', 'JWT'].includes(entry.tokenType))) {
      throw new Error('Configure each OIDC issuer once with an HTTPS URL, an audience, and a supported token type.');
    }
    issuers.set(entry.issuer, {
      audience: entry.audience,
      tokenType: entry.tokenType ?? 'at+jwt',
      keys: pinnedKeys(entry.jwks),
      subjects: new Map(),
    });
  }
  return issuers;
}

export function registerOidcPrincipal(issuers, mapping, principal) {
  const issuer = typeof mapping?.issuer === 'string' ? issuers.get(mapping.issuer) : undefined;
  if (!issuer || !identifier(mapping.subject) || issuer.subjects.has(mapping.subject)) {
    throw new Error('Map each OIDC principal to a configured issuer and a unique subject within that issuer.');
  }
  issuer.subjects.set(mapping.subject, principal);
}

function decodeObject(segment) {
  const value = JSON.parse(utf8.decode(Buffer.from(segment, 'base64url')));
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('Expected a JWT object.');
  return value;
}

function numericDate(value) {
  return Number.isSafeInteger(value) && value >= 0 && Number.isSafeInteger(value * 1000);
}

/**
 * Verify an RS256 JWT against pinned keys. `resolve(claims)` returns the trust settings for the
 * token's issuer ({ keys, audience, types }) or null. Returns the claims, or null when invalid.
 */
export function verifyJwt(token, resolve, now) {
  if (typeof token !== 'string' || token.length > tokenLimit) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || !parts.every(isBase64url)) return null;
  let header, claims;
  try {
    header = decodeObject(parts[0]);
    claims = decodeObject(parts[1]);
  } catch {
    return null;
  }
  if (header.alg !== 'RS256' || !identifier(header.kid, 128) ||
      ['crit', 'b64', 'jwk', 'jku', 'x5u', 'x5c'].some(name => Object.hasOwn(header, name))) return null;
  const trust = resolve(claims);
  if (!trust || !trust.types.includes(header.typ)) return null;
  const audience = Array.isArray(claims.aud) && claims.aud.length === 1 ? claims.aud[0] : claims.aud;
  if (audience !== trust.audience || !numericDate(claims.exp) || claims.exp * 1000 <= now ||
      (claims.nbf !== undefined && (!numericDate(claims.nbf) || claims.nbf * 1000 > now)) ||
      (claims.iat !== undefined && (!numericDate(claims.iat) || claims.iat * 1000 > now))) return null;
  const key = trust.keys.get(header.kid);
  if (!key) return null;
  const signature = Buffer.from(parts[2], 'base64url');
  if (signature.length !== Math.ceil(key.asymmetricKeyDetails.modulusLength / 8)) return null;
  try {
    const valid = verify('RSA-SHA256', Buffer.from(parts[0] + '.' + parts[1], 'ascii'),
      { key, padding: constants.RSA_PKCS1_PADDING }, signature);
    return valid ? claims : null;
  } catch {
    return null;
  }
}

export function authenticateOidc(token, issuers, now) {
  if (!issuers.size) return null;
  const claims = verifyJwt(token, claims => {
    const issuer = issuers.get(claims.iss);
    if (!issuer) return null;
    const types = issuer.tokenType === 'at+jwt' ? ['at+jwt', 'application/at+jwt'] : [issuer.tokenType];
    return { keys: issuer.keys, audience: issuer.audience, types };
  }, now);
  if (!claims) return null;
  const principal = issuers.get(claims.iss).subjects.get(claims.sub);
  if (!principal || principal.expiresAt <= now) return null;
  return { ...principal, expiresAt: Math.min(principal.expiresAt, claims.exp * 1000) };
}
