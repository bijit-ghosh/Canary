import assert from 'node:assert/strict';
import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { scimConfig } from '../src/scim.js';
import { ssoConfig } from '../src/sso.js';

const scimToken = 'scim-test-token-0123456789abcdefghij';
const issuer = 'https://idp.canary.test';
const clientId = 'canary-dashboard';
const clientSecret = 'client-secret-for-tests-only';

function jwt(privateKey, claims, header = {}) {
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const body = encode({ alg: 'RS256', typ: 'JWT', kid: 'idp-1', ...header }) + '.' + encode(claims);
  return body + '.' + createSign('RSA-SHA256').update(body).sign(privateKey).toString('base64url');
}

test('SCIM provisions people, SSO signs them in with one role, and deprovisioning takes effect at once', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-sso-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'idp-1', alg: 'RS256', use: 'sig' };

  // A fake identity provider token endpoint. Each code maps to the claims the test wants issued.
  const codes = new Map();
  const tokenRequests = [];
  const idp = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const form = new URLSearchParams(Buffer.concat(chunks).toString());
    tokenRequests.push(Object.fromEntries(form));
    const grant = codes.get(form.get('code'));
    const challengeOk = grant && createHash('sha256').update(form.get('code_verifier') ?? '').digest('base64url') === grant.challenge;
    if (!grant || !challengeOk || form.get('client_id') !== clientId || form.get('client_secret') !== clientSecret) {
      response.writeHead(400, { 'Content-Type': 'application/json' });
      return response.end('{"error":"invalid_grant"}');
    }
    codes.delete(form.get('code'));
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ access_token: 'unused', token_type: 'Bearer', id_token: grant.idToken }));
  });
  idp.listen(0, '127.0.0.1');
  await once(idp, 'listening');
  t.after(() => idp.close());
  const idpBase = 'http://127.0.0.1:' + idp.address().port;

  const configPath = join(directory, 'sso.json');
  await writeFile(configPath, JSON.stringify({ version: 1, issuer, clientId,
    authorizationEndpoint: idpBase + '/authorize', tokenEndpoint: idpBase + '/token',
    redirectUri: 'http://127.0.0.1:3000/sso/callback', jwks: { keys: [jwk] }, usernameClaim: 'email', sessionHours: 1 }));
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_SCIM_TOKEN: scimToken, CANARY_SSO_CONFIG: configPath, CANARY_SSO_CLIENT_SECRET: clientSecret,
    CANARY_DORMANT_ACCESS_DAYS: '0.0000001' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;

  async function scim(method, path, body, token = scimToken) {
    const response = await fetch(base + '/scim/v2/' + path, { method, headers: {
      ...(token ? { Authorization: 'Bearer ' + token } : {}), ...(body ? { 'Content-Type': 'application/scim+json' } : {}) },
      ...(body ? { body: JSON.stringify(body) } : {}) });
    const text = await response.text();
    return { status: response.status, type: response.headers.get('content-type'), location: response.headers.get('location'),
      body: text ? JSON.parse(text) : null };
  }
  async function api(path, token, { method = 'GET', body } = {}) {
    const response = await fetch(base + '/api/' + path, { method, headers: { Authorization: 'Bearer ' + token,
      ...(body ? { 'Content-Type': 'application/json' } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, body: await response.json() };
  }
  // Run a sign-in: start at Canary, "authenticate" at the IdP, return to the callback.
  async function signIn(claims, { tamper } = {}) {
    const start = await fetch(base + '/sso/login', { redirect: 'manual' });
    assert.equal(start.status, 302);
    const authorize = new URL(start.headers.get('location'));
    assert.equal(authorize.origin + authorize.pathname, idpBase + '/authorize');
    const params = authorize.searchParams;
    assert.equal(params.get('code_challenge_method'), 'S256');
    assert.equal(params.get('client_id'), clientId);
    const cookie = start.headers.get('set-cookie').split(';')[0];
    assert.match(start.headers.get('set-cookie'), /HttpOnly; SameSite=Lax/);
    const code = 'code-' + Math.random().toString(36).slice(2);
    const now = Math.floor(Date.now() / 1000);
    const idClaims = { iss: issuer, aud: clientId, sub: 'subject-' + claims.email, iat: now, exp: now + 300,
      nonce: params.get('nonce'), ...claims };
    let idToken = jwt(privateKey, idClaims);
    if (tamper === 'nonce') idToken = jwt(privateKey, { ...idClaims, nonce: 'other' });
    if (tamper === 'signature') idToken = idToken.slice(0, -4) + (idToken.endsWith('AAAA') ? 'BBBB' : 'AAAA');
    if (tamper === 'audience') idToken = jwt(privateKey, { ...idClaims, aud: 'someone-else' });
    if (tamper === 'unverified-email') idToken = jwt(privateKey, { ...idClaims, email_verified: false });
    codes.set(code, { challenge: params.get('code_challenge'), idToken });
    const callback = await fetch(base + '/sso/callback?code=' + code + '&state=' + encodeURIComponent(params.get('state')), { redirect: 'manual',
      headers: { Cookie: tamper === 'other-browser' ? 'canary_sso_login=someone-elses-binding' : cookie } });
    const location = callback.headers.get('location');
    return { status: callback.status, text: callback.status === 302 ? '' : await callback.text(), state: params.get('state'), code, cookie,
      session: location?.startsWith('/#sso=') ? location.slice('/#sso='.length) : null };
  }

  // SCIM authentication and discovery.
  assert.equal((await scim('GET', 'Users', null, null)).status, 401);
  const wrongToken = await scim('GET', 'Users', null, 'x'.repeat(40));
  assert.equal(wrongToken.status, 401);
  assert.equal(wrongToken.type, 'application/scim+json');
  assert.deepEqual(wrongToken.body.schemas, ['urn:ietf:params:scim:api:messages:2.0:Error']);
  assert.equal((await scim('GET', 'ServiceProviderConfig')).body.patch.supported, true);

  // Provision Alice (Okta-style create) and an operator group containing her.
  const alice = await scim('POST', 'Users', { schemas: ['urn:ietf:params:scim:schemas:core:2.0:User'], userName: 'alice@example.com',
    name: { givenName: 'Alice', familyName: 'Example' }, emails: [{ value: 'alice@example.com', primary: true, type: 'work' }],
    displayName: 'Alice Example', active: true, externalId: 'okta-123' });
  assert.equal(alice.status, 201);
  assert.match(alice.location, /\/scim\/v2\/Users\//);
  const aliceId = alice.body.id;
  assert.equal((await scim('POST', 'Users', { userName: 'ALICE@example.com' })).body.scimType, 'uniqueness');
  const found = await scim('GET', 'Users?filter=' + encodeURIComponent('userName eq "Alice@Example.com"'));
  assert.equal(found.body.totalResults, 1);
  assert.equal(found.body.Resources[0].id, aliceId);
  assert.equal((await scim('GET', 'Users?filter=' + encodeURIComponent('title co "x"'))).body.scimType, 'invalidFilter');
  const operators = await scim('POST', 'Groups', { displayName: 'canary-operator', members: [{ value: aliceId }] });
  assert.equal(operators.status, 201);
  const verifiers = await scim('POST', 'Groups', { displayName: 'canary-verifier', members: [] });
  assert.deepEqual((await scim('GET', 'Users/' + aliceId)).body.groups.map(group => group.display), ['canary-operator']);

  // Alice signs in and acts as operator; the journal attributes the action to her.
  const first = await signIn({ email: 'alice@example.com' });
  assert.equal(first.status, 302, first.text);
  assert.match(first.session, /^canary_sso_[A-Za-z0-9_-]{43}$/);
  assert.equal(tokenRequests.at(-1).grant_type, 'authorization_code');
  assert.ok(tokenRequests.at(-1).code_verifier.length >= 43);
  const control = await api('controls', first.session, { method: 'POST', body: { action: 'sso_action', requireApproval: true } });
  assert.equal(control.status, 200);
  assert.equal((await api('validations', first.session, { method: 'POST', body: {
    deployment: 'support-demo', version: 1, check: 'capability', verdict: 'pass', evidence: 'e' } })).status, 403);

  // A state works once; tampered ID tokens are refused.
  const replay = await fetch(base + '/sso/callback?code=' + first.code + '&state=' + encodeURIComponent(first.state),
    { redirect: 'manual', headers: { Cookie: first.cookie } });
  assert.equal(replay.status, 400);
  for (const tamper of ['nonce', 'signature', 'audience', 'unverified-email']) {
    const refused = await signIn({ email: 'alice@example.com' }, { tamper });
    assert.equal(refused.status, 401, tamper);
    assert.equal(refused.session, null);
  }
  // A callback link started in another browser (login CSRF) is refused.
  const csrf = await signIn({ email: 'alice@example.com' }, { tamper: 'other-browser' });
  assert.equal(csrf.status, 400);
  assert.match(csrf.text, /different browser/);

  // Separation of duties: in two role groups, Alice loses access and cannot sign in.
  const addVerifier = await scim('PATCH', 'Groups/' + verifiers.body.id, { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'add', path: 'members', value: [{ value: aliceId }] }] });
  assert.equal(addVerifier.status, 200);
  assert.equal((await api('dashboard', first.session)).status, 401);
  const conflicted = await signIn({ email: 'alice@example.com' });
  assert.equal(conflicted.status, 403);
  assert.match(conflicted.text, /more than one Canary role group/);
  const review = await api('access/review', 'demo-verifier');
  assert.deepEqual(review.body.users.map(user => [user.userName, user.role, user.conflict, user.groupRoles]),
    [['alice@example.com', null, true, ['operator', 'verifier']]]);
  assert.equal((await api('access/review', 'demo-ingest')).status, 403);
  // Monitoring raises the conflict, so it is fixed rather than found at the next quarterly review.
  const conflictSignals = (await api('monitoring', 'demo-verifier')).body.signals;
  const conflict = conflictSignals.find(signal => signal.kind === 'access_conflict');
  assert.equal(conflict.subject, 'alice@example.com');
  assert.equal(conflict.severity, 'high');
  assert.match(conflict.detail, /operator and verifier/);
  assert.ok(!conflictSignals.some(signal => signal.kind === 'dormant_access'), 'a person with no role holds no dormant access');
  // Entra-style filtered removal restores a single role.
  assert.equal((await scim('PATCH', 'Groups/' + verifiers.body.id, { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'Remove', path: 'members[value eq "' + aliceId + '"]' }] })).status, 200);
  const second = await signIn({ email: 'alice@example.com' });
  assert.equal(second.status, 302);
  assert.equal((await api('dashboard', second.session)).status, 200);
  // Access unused for longer than CANARY_DORMANT_ACCESS_DAYS (here a fraction of a second) is flagged.
  await new Promise(resolve => setTimeout(resolve, 50));
  const dormant = (await api('monitoring', 'demo-verifier')).body.signals.find(signal => signal.kind === 'dormant_access');
  assert.equal(dormant.subject, 'alice@example.com');
  assert.match(dormant.detail, /^Holds operator access with no sign-in for 0 days/);

  // Entra-style deactivation ends access at the next request and blocks sign-in.
  const deactivate = await scim('PATCH', 'Users/' + aliceId, { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'Replace', path: 'active', value: 'False' }] });
  assert.equal(deactivate.body.active, false);
  assert.equal((await api('dashboard', second.session)).status, 401);
  assert.match((await signIn({ email: 'alice@example.com' })).text, /deactivated/);
  await scim('PATCH', 'Users/' + aliceId, { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'replace', value: { active: true } }] });

  // Unprovisioned people cannot sign in; logout ends a session.
  assert.match((await signIn({ email: 'bob@example.com' })).text, /not been provisioned/);
  const third = await signIn({ email: 'alice@example.com' });
  const logout = await fetch(base + '/sso/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + third.session } });
  assert.equal(logout.status, 200);
  assert.equal((await api('dashboard', third.session)).status, 401);

  // PUT replaces attributes but keeps active; DELETE removes the user and their memberships.
  const replaced = await scim('PUT', 'Users/' + aliceId, { userName: 'alice@example.com', displayName: 'Alice E.' });
  assert.equal(replaced.body.displayName, 'Alice E.');
  assert.equal(replaced.body.name, undefined);
  assert.equal(replaced.body.active, true);
  assert.equal((await scim('DELETE', 'Users/' + aliceId)).status, 204);
  // A retried removal of a deleted member succeeds.
  assert.equal((await scim('PATCH', 'Groups/' + operators.body.id, { schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'],
    Operations: [{ op: 'remove', path: 'members[value eq "' + aliceId + '"]' }] })).status, 200);
  assert.equal((await scim('GET', 'Users/' + aliceId)).status, 404);
  assert.deepEqual((await scim('GET', 'Groups/' + operators.body.id)).body.members, []);

  // The journal records provisioning and sessions, attributed actions, and no names or emails.
  const evidence = (await api('evidence', 'demo-operator')).body;
  const kinds = evidence.entries.map(entry => entry.kind);
  for (const kind of ['scim.user_provisioned', 'scim.group_membership_changed', 'scim.user_deactivated', 'scim.user_deleted',
    'sso.session_started', 'sso.login_refused', 'sso.session_ended']) assert.ok(kinds.includes(kind), kind);
  assert.ok(evidence.entries.some(entry => entry.actor === 'operator:alice@example.com' && entry.kind === 'control.configured'));
  const journalText = JSON.stringify(evidence.entries.filter(entry => entry.kind.startsWith('scim.') || entry.kind.startsWith('sso.')));
  assert.ok(!journalText.includes('Alice Example') && !journalText.includes('okta-123'));
});

test('SCIM and SSO configuration is validated at startup', async t => {
  assert.equal(scimConfig({}), null);
  assert.throws(() => scimConfig({ CANARY_SCIM_TOKEN: 'short' }), /at least 32/);
  assert.throws(() => scimConfig({ CANARY_SCIM_TOKEN: scimToken, CANARY_SCIM_ROLE_GROUPS: '{"admins":"ingest"}' }), /map group display names/);
  assert.equal(scimConfig({ CANARY_SCIM_TOKEN: scimToken, CANARY_SCIM_ROLE_GROUPS: '{"Risk Officers":"verifier"}' }).roleGroups.get('risk officers'), 'verifier');
  const directory = await mkdtemp(join(tmpdir(), 'canary-sso-config-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...publicKey.export({ format: 'jwk' }), kid: 'k' };
  const write = async config => {
    const path = join(directory, Math.random().toString(36).slice(2) + '.json');
    await writeFile(path, JSON.stringify({ version: 1, issuer, clientId, jwks: { keys: [jwk] },
      authorizationEndpoint: 'https://idp.example/authorize', tokenEndpoint: 'https://idp.example/token',
      redirectUri: 'https://canary.example/sso/callback', ...config }));
    return { CANARY_SSO_CONFIG: path };
  };
  assert.equal(ssoConfig(await write({})).sessionMs, 8 * 3_600_000);
  assert.throws(() => ssoConfig(Object.assign({}, { CANARY_SSO_CONFIG: join(directory, 'missing.json') })), /readable JSON/);
  await assert.rejects(async () => ssoConfig(await write({ tokenEndpoint: 'http://idp.example/token' })), /https URL/);
  await assert.rejects(async () => ssoConfig(await write({ sessionHours: 72 })), /sessionHours/);
  await assert.rejects(async () => ssoConfig(await write({ usernameClaim: 'name' })), /usernameClaim/);
  await assert.rejects(async () => ssoConfig({ ...(await write({})), CANARY_SSO_CLIENT_SECRET: 'short' }), /too short/);
});
