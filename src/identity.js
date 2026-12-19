import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { authenticateOidc, loadOidcIssuers, registerOidcPrincipal } from './oidc.js';

const requiredRoles = ['ingest', 'operator', 'verifier'];
const validRoles = [...requiredRoles, 'auditor'];
const identityPattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/;
const fingerprintPattern = /^[a-f0-9]{64}$/;
const routePattern = /^(GET|POST) \/api(?:\/(?:[a-z0-9-]+|\*))+$/;
const digest = key => createHash('sha256').update(key).digest();

function readPrincipals(path) {
  let file;
  try {
    file = JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    throw new Error('The Canary credentials file must be readable JSON.');
  }
  if (!file || file.version !== 1 || !Array.isArray(file.principals)) {
    throw new Error('The Canary credentials file must contain version 1 and a principals array.');
  }
  const issuers = loadOidcIssuers(file.oidcIssuers);
  const ids = new Set();
  const principals = file.principals.map((principal, index) => {
    if (!principal || typeof principal.id !== 'string' || !identityPattern.test(principal.id) ||
        ids.has(principal.id) || !validRoles.includes(principal.role) ||
        !Array.isArray(principal.allow) || !principal.allow.length ||
        principal.allow.some(route => typeof route !== 'string' || !routePattern.test(route))) {
      throw new Error('Invalid named principal at index ' + index + '.');
    }
    const staticKey = principal.keySha256 !== undefined;
    const federated = principal.oidc !== undefined;
    if (staticKey === federated ||
        (staticKey && (typeof principal.keySha256 !== 'string' || !fingerprintPattern.test(principal.keySha256)))) {
      throw new Error('Each named principal requires either a key fingerprint or an OIDC subject mapping.');
    }
    let expiresAt = Infinity;
    if (principal.expiresAt !== undefined) {
      expiresAt = typeof principal.expiresAt === 'string' ? Date.parse(principal.expiresAt) : NaN;
      if (!Number.isFinite(expiresAt) || new Date(expiresAt).toISOString() !== principal.expiresAt) {
        throw new Error('Invalid expiration for named principal at index ' + index + '. Use a UTC ISO timestamp.');
      }
    }
    const deployments = principal.deployments;
    if (deployments !== undefined && (principal.role !== 'ingest' || !Array.isArray(deployments) ||
        !deployments.length || deployments.some(deployment => typeof deployment !== 'string' ||
          !deployment || deployment.length > 120 || deployment.trim() !== deployment || deployment === '*') ||
        new Set(deployments).size !== deployments.length)) {
      throw new Error('Invalid deployment scope for named principal at index ' + index + '.');
    }
    ids.add(principal.id);
    const record = {
      id: principal.id, role: principal.role, expiresAt,
      deployments: deployments === undefined ? null : new Set(deployments),
      allow: principal.allow.map(route => route.split(/ |\//)),
    };
    if (staticKey) record.digest = Buffer.from(principal.keySha256, 'hex');
    else registerOidcPrincipal(issuers, principal.oidc, record);
    return record;
  });
  return { issuers, principals };
}

export function createIdentity(env, demo) {
  const legacy = validRoles.flatMap(role => {
    const key = env['CANARY_' + role.toUpperCase() + '_KEY'] ?? (demo && role !== 'auditor' ? 'demo-' + role : '');
    if (!key) return [];
    if (key.length < (demo ? 1 : 24)) {
      throw new Error('Set distinct CANARY role keys, each at least 24 characters.');
    }
    return [{ role, digest: digest(key), expiresAt: Infinity }];
  });
  const named = env.CANARY_CREDENTIALS_FILE ? readPrincipals(env.CANARY_CREDENTIALS_FILE)
    : { issuers: new Map(), principals: [] };
  const principals = [...legacy, ...named.principals];
  const keys = principals.filter(principal => principal.digest);
  if (new Set(keys.map(principal => principal.digest.toString('hex'))).size !== keys.length) {
    throw new Error('Every Canary credential must have a distinct key.');
  }
  const time = Date.now();
  if (requiredRoles.some(role => !principals.some(principal => principal.role === role && principal.expiresAt > time))) {
    throw new Error('Configure an active Canary credential for each of ingest, operator, and verifier.');
  }

  function authenticate(header) {
    const key = header?.match(/^Bearer (.+)$/i)?.[1];
    if (!key) return null;
    const candidate = digest(key);
    const principal = keys.find(entry => timingSafeEqual(candidate, entry.digest));
    const now = Date.now();
    if (!principal) return authenticateOidc(key, named.issuers, now);
    if (principal.expiresAt <= now || principal.id && key.length < 24) return null;
    return principal;
  }

  function permits(principal, method, path) {
    if (!principal.allow) return true;
    const target = [method, ...path.split('/')];
    return principal.allow.some(route => route.length === target.length &&
      route.every((part, index) => part === target[index] || part === '*' && Boolean(target[index])));
  }

  return { authenticate, permits };
}
