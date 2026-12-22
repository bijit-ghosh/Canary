import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { pinnedKeys, verifyJwt } from './oidc.js';

// Single sign-on for people, with OpenID Connect authorization code flow and PKCE. Only users
// provisioned through SCIM can sign in, and their Canary role comes from their SCIM group at every
// request, so deprovisioning takes effect at once. A session is a bearer token held in the
// dashboard's memory, never a cookie, so cross-site requests cannot use it. Sessions, pending
// logins and their states live in the database, so any Canary host can finish a login.

const sessionPrefix = 'canary_sso_';
export const bindingCookie = 'canary_sso_login';
const loginLifetimeMs = 10 * 60_000;
const hash = value => createHash('sha256').update(value).digest('hex');
const token = bytes => randomBytes(bytes).toString('base64url');

function endpoint(value, name) {
  let url;
  try { url = new URL(value); } catch { throw new Error('SSO ' + name + ' must be a URL.'); }
  const loopback = ['127.0.0.1', 'localhost', '[::1]'].includes(url.hostname);
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback) || url.username || url.password || url.hash) {
    throw new Error('SSO ' + name + ' must be an https URL (http only on loopback), without credentials or fragment.');
  }
  return url;
}

/** Load CANARY_SSO_CONFIG. Returns null when SSO is not configured. */
export function ssoConfig(env) {
  const path = env.CANARY_SSO_CONFIG;
  if (!path) return null;
  let file;
  try { file = JSON.parse(readFileSync(path, 'utf8')); } catch { throw new Error('CANARY_SSO_CONFIG must be readable JSON.'); }
  if (file?.version !== 1) throw new Error('The SSO configuration needs version 1.');
  for (const name of ['issuer', 'clientId']) {
    if (typeof file[name] !== 'string' || !file[name].trim() || file[name].length > 1024) throw new Error('SSO ' + name + ' is required.');
  }
  const sessionHours = file.sessionHours ?? 8;
  if (!Number.isFinite(sessionHours) || sessionHours <= 0 || sessionHours > 24) throw new Error('SSO sessionHours must be above 0 and at most 24.');
  const usernameClaim = file.usernameClaim ?? 'email';
  if (!['email', 'preferred_username', 'upn', 'sub'].includes(usernameClaim)) {
    throw new Error('SSO usernameClaim must be email, preferred_username, upn or sub.');
  }
  const clientSecret = env.CANARY_SSO_CLIENT_SECRET || null;
  if (clientSecret !== null && clientSecret.length < 16) throw new Error('CANARY_SSO_CLIENT_SECRET looks too short.');
  return {
    issuer: file.issuer,
    clientId: file.clientId,
    clientSecret,
    authorizationEndpoint: endpoint(file.authorizationEndpoint, 'authorizationEndpoint'),
    tokenEndpoint: endpoint(file.tokenEndpoint, 'tokenEndpoint'),
    redirectUri: endpoint(file.redirectUri, 'redirectUri').href,
    scopes: typeof file.scopes === 'string' && /^[\x21-\x7e]+( [\x21-\x7e]+)*$/.test(file.scopes) ? file.scopes : 'openid email profile',
    keys: pinnedKeys(file.jwks),
    usernameClaim,
    sessionMs: Math.round(sessionHours * 3_600_000),
  };
}

export class SsoError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function singleSignOn({ db, sql, record, now, config, directory, fetchImpl = fetch }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS sso_logins (
      state_hash TEXT PRIMARY KEY, nonce TEXT NOT NULL, verifier TEXT NOT NULL, expires_at TEXT NOT NULL,
      binding_hash TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sso_sessions (
      token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, role TEXT NOT NULL, started_at TEXT NOT NULL,
      expires_at TEXT NOT NULL, ended_at TEXT
    );
  `);

  /**
   * Start a login: remember state, nonce and PKCE verifier, and return the IdP redirect with a
   * browser binding. The binding goes in a short-lived cookie, so a callback link made by someone
   * else cannot sign this browser in to their account (login CSRF).
   */
  function begin() {
    const state = token(32);
    const binding = token(32);
    const nonce = token(32);
    const verifier = token(48);
    const at = Date.parse(now());
    sql('DELETE FROM sso_logins WHERE expires_at < ?').run(new Date(at).toISOString());
    sql('INSERT INTO sso_logins VALUES (?, ?, ?, ?, ?)').run(hash(state), nonce, verifier, new Date(at + loginLifetimeMs).toISOString(), hash(binding));
    const url = new URL(config.authorizationEndpoint);
    url.search = new URLSearchParams({ response_type: 'code', client_id: config.clientId, redirect_uri: config.redirectUri,
      scope: config.scopes, state, nonce, code_challenge: createHash('sha256').update(verifier).digest('base64url'),
      code_challenge_method: 'S256' }).toString();
    const secure = config.redirectUri.startsWith('https:') ? '; Secure' : '';
    return { location: url.href, cookie: bindingCookie + '=' + binding + '; Path=/sso/; HttpOnly; SameSite=Lax; Max-Age=600' + secure };
  }

  /** Take the pending login for a returned state. Single use: a replayed state finds nothing. */
  function takeLogin(state, cookieHeader) {
    if (typeof state !== 'string' || state.length > 128) throw new SsoError(400, 'The sign-in response has no valid state.');
    const login = sql('DELETE FROM sso_logins WHERE state_hash = ? RETURNING *').get(hash(state));
    if (!login || Date.parse(login.expires_at) <= Date.parse(now())) throw new SsoError(400, 'This sign-in has expired or was already used. Start again.');
    const binding = cookieHeader?.split(';').map(part => part.trim()).find(part => part.startsWith(bindingCookie + '='))?.slice(bindingCookie.length + 1);
    if (!binding || hash(binding) !== login.binding_hash) {
      throw new SsoError(400, 'This sign-in was started in a different browser. Start again from Canary.');
    }
    return login;
  }

  /** Exchange the authorization code. Runs outside any database transaction. */
  async function exchange(code, login) {
    if (typeof code !== 'string' || !code || code.length > 4096) throw new SsoError(400, 'The sign-in response has no code.');
    const form = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: config.redirectUri,
      client_id: config.clientId, code_verifier: login.verifier, ...(config.clientSecret ? { client_secret: config.clientSecret } : {}) });
    let response;
    try {
      response = await fetchImpl(config.tokenEndpoint, { method: 'POST', body: form, redirect: 'error',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' }, signal: AbortSignal.timeout(10_000) });
    } catch {
      throw new SsoError(502, 'The identity provider could not be reached.');
    }
    const body = await response.json().catch(() => null);
    if (!response.ok || typeof body?.id_token !== 'string') throw new SsoError(502, 'The identity provider did not return an ID token.');
    const claims = verifyJwt(body.id_token, claims => claims.iss === config.issuer
      ? { keys: config.keys, audience: config.clientId, types: ['JWT', undefined] } : null, Date.parse(now()));
    if (!claims || claims.nonce !== login.nonce) throw new SsoError(401, 'The ID token did not verify.');
    // An address the identity provider says it has not verified cannot identify a person.
    if (config.usernameClaim === 'email' && claims.email_verified === false) throw new SsoError(401, 'The identity provider has not verified this email address.');
    return claims;
  }

  /** Finish a verified login: the user must be provisioned, active and hold exactly one role. */
  function start(claims) {
    const userName = claims[config.usernameClaim];
    const user = typeof userName === 'string' && userName.length <= 128
      ? sql('SELECT id FROM scim_users WHERE user_name_key = ?').get(userName.toLowerCase()) : null;
    const { user: account, role, roles } = user ? directory.access(user.id) : { user: null, role: null, roles: [] };
    if (!account || !role) {
      const reason = !account ? 'not_provisioned' : !account.active ? 'deactivated' : roles.length > 1 ? 'conflicting_roles' : 'no_role';
      record('sso', 'sso.login_refused', { userName: account?.user_name ?? null, reason, ...(roles.length > 1 ? { roles } : {}) });
      return { refused: reason };
    }
    const session = sessionPrefix + token(32);
    const started = now();
    const expires = new Date(Date.parse(started) + config.sessionMs).toISOString();
    sql('INSERT INTO sso_sessions VALUES (?, ?, ?, ?, ?, NULL)').run(hash(session), account.id, role, started, expires);
    record('sso', 'sso.session_started', { userName: account.user_name, role, session: hash(session).slice(0, 16), expiresAt: expires });
    return { session };
  }

  /** The principal for a session token, checked against the directory on every request. */
  function authenticate(header) {
    const value = header?.match(/^Bearer (.+)$/i)?.[1];
    if (!value?.startsWith(sessionPrefix) || value.length > 128) return undefined;
    const session = sql('SELECT * FROM sso_sessions WHERE token_hash = ?').get(hash(value));
    if (!session || session.ended_at || Date.parse(session.expires_at) <= Date.now()) return null;
    const { user, role } = directory.access(session.user_id);
    // A role change after sign-in ends the session's access: the user signs in again for the new role.
    if (!user || role !== session.role) return null;
    return { id: user.user_name, role, expiresAt: Date.parse(session.expires_at), sso: hash(value) };
  }

  function end(principal) {
    const ended = sql('UPDATE sso_sessions SET ended_at = ? WHERE token_hash = ? AND ended_at IS NULL RETURNING user_id').get(now(), principal.sso);
    if (ended) record('sso', 'sso.session_ended', { userName: principal.id, session: principal.sso.slice(0, 16) });
  }

  return { begin, takeLogin, exchange, start, authenticate, end };
}

/** People with Canary access, for access reviews: role, conflicts, and active sessions. */
export function accessReview({ sql, directory, now, sessions: withSessions }) {
  const at = now();
  const users = sql('SELECT id, user_name, active, created_at, updated_at FROM scim_users ORDER BY user_name_key').all();
  return { reviewedAt: at, users: users.map(user => {
    const { role, roles } = directory.access(user.id);
    const sessions = withSessions
      ? sql('SELECT COUNT(*) AS count FROM sso_sessions WHERE user_id = ? AND ended_at IS NULL AND expires_at > ?').get(user.id, at).count : 0;
    const last = withSessions ? sql('SELECT MAX(started_at) AS at FROM sso_sessions WHERE user_id = ?').get(user.id).at ?? null : null;
    return { id: user.id, userName: user.user_name, active: Boolean(user.active), role, groupRoles: roles,
      conflict: roles.length > 1, activeSessions: sessions, lastSignIn: last, provisionedAt: user.created_at };
  }) };
}
