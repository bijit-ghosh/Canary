import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { createIdentity } from '../src/identity.js';

const fingerprint = key => createHash('sha256').update(key).digest('hex');
const keys = { operator: 'rotation-operator-key-000000000', ingest: 'rotation-ingest-key-00000000000',
  verifier: 'rotation-verifier-key-000000000', advisor: 'rotation-advisor-key-0000000000',
  rotated: 'rotation-operator-key-111111111' };
const principal = (id, role, key, extra = {}) => ({ id, role, keySha256: fingerprint(key), allow: ['GET /api/dashboard'], ...extra });

test('named-only identities rotate and revoke without a restart; advisors can be deployment-scoped', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-rotation-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = join(directory, 'principals.json');
  const write = principals => writeFile(path, JSON.stringify({ version: 1, principals }));
  const base = [principal('ops', 'operator', keys.operator), principal('flow', 'ingest', keys.ingest),
    principal('qa', 'verifier', keys.verifier),
    principal('judge', 'advisor', keys.advisor, { deployments: ['lab-a'], allow: ['POST /api/advisories'] })];
  await write(base);

  const env = { CANARY_CREDENTIALS_FILE: path, CANARY_REQUIRE_NAMED_CREDENTIALS: '1' };
  assert.throws(() => createIdentity({ ...env, CANARY_OPERATOR_KEY: 'legacy-operator-key-000000000' }, false),
    /Legacy role keys are disabled/);
  assert.throws(() => createIdentity({ CANARY_REQUIRE_NAMED_CREDENTIALS: '1' }, false), /CREDENTIALS_FILE/);
  const identity = createIdentity(env, false);
  const advisor = identity.authenticate('Bearer ' + keys.advisor);
  assert.equal(advisor.role, 'advisor');
  assert.deepEqual([...advisor.deployments], ['lab-a']);
  assert.ok(identity.permits(advisor, 'POST', '/api/advisories'));
  assert.ok(!identity.permits(advisor, 'POST', '/api/gates'));

  await write([principal('auditor', 'verifier', keys.advisor, { deployments: ['lab-a'] })]);
  assert.throws(() => identity.reload(), /Invalid deployment scope/);
  assert.equal(identity.authenticate('Bearer ' + keys.operator).id, 'ops', 'a rejected file keeps the previous set');

  // Rotation: the new operator key works and the old one is revoked on reload.
  await write([principal('ops', 'operator', keys.rotated), ...base.slice(1)]);
  assert.deepEqual(identity.reload(), { principals: 4 });
  assert.equal(identity.authenticate('Bearer ' + keys.operator), null);
  assert.equal(identity.authenticate('Bearer ' + keys.rotated).id, 'ops');

  // Removing a required role is refused rather than leaving the service without an operator.
  await write(base.slice(1));
  assert.throws(() => identity.reload(), /active Canary credential/);
  assert.equal(identity.authenticate('Bearer ' + keys.rotated).id, 'ops');
});
