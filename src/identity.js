import { createHash, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';

const requiredRoles = ['ingest', 'operator', 'verifier'];
const validRoles = [...requiredRoles, 'auditor', 'advisor', 'researcher'];
const scopedRoles = ['ingest', 'advisor', 'researcher'];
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
  const ids = new Set();
  return file.principals.map((principal, index) => {
    if (!principal || typeof principal.id !== 'string' || !identityPattern.test(principal.id) ||
        ids.has(principal.id) || !validRoles.includes(principal.role) ||
        typeof principal.keySha256 !== 'string' || !fingerprintPattern.test(principal.keySha256) ||
        !Array.isArray(principal.allow) || !principal.allow.length ||
        principal.allow.some(route => typeof route !== 'string' || !routePattern.test(route))) {
      throw new Error('Invalid named principal at index ' + index + '.');
    }
    let expiresAt = Infinity;
    if (principal.expiresAt !== undefined) {
      expiresAt = typeof principal.expiresAt === 'string' ? Date.parse(principal.expiresAt) : NaN;
      if (!Number.isFinite(expiresAt) || new Date(expiresAt).toISOString() !== principal.expiresAt) {
        throw new Error('Invalid expiration for named principal at index ' + index + '. Use a UTC ISO timestamp.');
      }
    }
    const deployments = principal.deployments;
    if (deployments !== undefined && (!scopedRoles.includes(principal.role) || !Array.isArray(deployments) ||
        !deployments.length || deployments.some(deployment => typeof deployment !== 'string' ||
          !deployment || deployment.length > 120 || deployment.trim() !== deployment || deployment === '*') ||
        new Set(deployments).size !== deployments.length)) {
      throw new Error('Invalid deployment scope for named principal at index ' + index + '.');
    }
    if (principal.gateway !== undefined && (principal.gateway !== true || principal.role !== 'ingest')) {
      throw new Error('Only an ingest principal can be marked as a gateway, using gateway: true, at index ' + index + '.');
    }
    ids.add(principal.id);
    return {
      id: principal.id, role: principal.role, digest: Buffer.from(principal.keySha256, 'hex'),
      expiresAt, deployments: deployments === undefined ? null : new Set(deployments), gateway: principal.gateway === true,
      allow: principal.allow.map(route => route.split(/ |\//)),
    };
  });
}

export function createIdentity(env, demo) {
  const requireNamed = !demo && env.CANARY_REQUIRE_NAMED_CREDENTIALS === '1';
  const legacy = validRoles.flatMap(role => {
    const key = env['CANARY_' + role.toUpperCase() + '_KEY'] ?? (demo && role !== 'auditor' ? 'demo-' + role : '');
    if (!key) return [];
    if (requireNamed) throw new Error('Legacy role keys are disabled by CANARY_REQUIRE_NAMED_CREDENTIALS; use named principals.');
    if (key.length < (demo ? 1 : 24)) {
      throw new Error('Set distinct CANARY role keys, each at least 24 characters.');
    }
    return [{ role, digest: digest(key), expiresAt: Infinity }];
  });
  const path = env.CANARY_CREDENTIALS_FILE;
  if (requireNamed && !path) throw new Error('CANARY_REQUIRE_NAMED_CREDENTIALS needs CANARY_CREDENTIALS_FILE.');

  function assemble(named) {
    const all = [...legacy, ...named];
    if (new Set(all.map(principal => principal.digest.toString('hex'))).size !== all.length) {
      throw new Error('Every Canary credential must have a distinct key.');
    }
    const time = Date.now();
    if (requiredRoles.some(role => !all.some(principal => principal.role === role && principal.expiresAt > time))) {
      throw new Error('Configure an active Canary credential for each of ingest, operator, and verifier.');
    }
    return all;
  }
  let principals = assemble(path ? readPrincipals(path) : []);

  // Re-reads the named-principal file so rotation and revocation take effect without a restart.
  // A file that fails validation leaves the previous set active and throws for the caller to log.
  function reload() {
    if (!path) throw new Error('No CANARY_CREDENTIALS_FILE is configured.');
    principals = assemble(readPrincipals(path));
    return { principals: principals.filter(principal => principal.id).length };
  }

  function authenticate(header) {
    const key = header?.match(/^Bearer (.+)$/i)?.[1];
    if (!key) return null;
    const candidate = digest(key);
    const principal = principals.find(entry => timingSafeEqual(candidate, entry.digest));
    if (!principal || principal.expiresAt <= Date.now() || principal.id && key.length < 24) return null;
    return principal;
  }

  function permits(principal, method, path) {
    if (!principal.allow) return true;
    const target = [method, ...path.split('/')];
    return principal.allow.some(route => route.length === target.length &&
      route.every((part, index) => part === target[index] || part === '*' && Boolean(target[index])));
  }

  return { authenticate, permits, reload, credentialsPath: path ?? null };
}
