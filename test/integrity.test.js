import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { appendFileSync, cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { startCanary } from '../packages/sdk/test/canary-server.js';
import { checkInstall, installIntact, runtimeFiles, writeManifest } from '../src/integrity.js';

const repo = fileURLToPath(new URL('..', import.meta.url));

/** A copy of what a release installs, with its manifest. */
function install(t) {
  const root = mkdtempSync(join(tmpdir(), 'canary-install-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const path of ['src', 'public', 'packages/sdk/src', 'packages/sdk/package.json', 'docs/openapi.json', 'package.json', 'scripts']) {
    cpSync(join(repo, path), join(root, path), { recursive: true });
  }
  writeManifest(root, { version: '9.9.9-test', source: 'a'.repeat(40) });
  return root;
}

test('an install matches its manifest until a file is changed, removed or planted', t => {
  assert.equal(checkInstall(repo), null, 'a development checkout has no manifest');
  const root = install(t);
  const clean = checkInstall(root);
  assert.ok(installIntact(clean));
  assert.ok(runtimeFiles(root).includes('src/server.js'));
  assert.ok(runtimeFiles(root).includes('packages/sdk/src/receipts.js'));

  appendFileSync(join(root, 'src/pilot.js'), '\n// changed\n');
  rmSync(join(root, 'public/favicon.svg'));
  writeFileSync(join(root, 'src/helper.js'), 'export {};\n');
  const tampered = checkInstall(root);
  assert.deepEqual([tampered.modified, tampered.missing, tampered.added],
    [['src/pilot.js'], ['public/favicon.svg'], ['src/helper.js']]);
  assert.equal(tampered.version, '9.9.9-test');
  assert.equal(tampered.digest, clean.digest);
  assert.ok(!installIntact(tampered));
  writeFileSync(join(root, 'release-manifest.json'), 'not json');
  assert.deepEqual(checkInstall(root).modified, ['release-manifest.json']);
});

test('a running server journals its install, raises a critical signal when it changes, and can refuse to start', async t => {
  const root = install(t);
  const intact = await startCanary(t, {}, { server: join(root, 'src/server.js') });
  const before = await intact.api('monitoring', 'operator');
  assert.ok(!before.signals.some(signal => signal.kind === 'install_modified'));
  const entry = (await intact.api('evidence', 'operator')).entries.find(item => item.kind === 'service.install');
  assert.deepEqual({ ...JSON.parse(entry.data), digest: undefined },
    { version: '9.9.9-test', source: 'a'.repeat(40), digest: undefined, intact: true });

  writeFileSync(join(root, 'src/helper.js'), 'export {};\n');
  const modified = await startCanary(t, {}, { server: join(root, 'src/server.js') });
  const signal = (await modified.api('monitoring', 'operator')).signals.find(item => item.kind === 'install_modified');
  assert.equal(signal.severity, 'critical');
  assert.match(signal.detail, /release 9\.9\.9-test \(added: src\/helper\.js\)/);

  const refused = spawnSync(process.execPath, ['--input-type=module', '-e', `await import(${JSON.stringify('file://' + join(root, 'src/server.js'))})`],
    { env: { ...process.env, CANARY_DB: ':memory:', CANARY_DEMO: '1', PORT: '0', CANARY_REQUIRE_INTACT_INSTALL: '1' }, encoding: 'utf8', timeout: 30_000 });
  assert.notEqual(refused.status, 0);
  assert.match(refused.stderr, /does not match release-manifest\.json \(src\/helper\.js\)/);
});

test('the post-deploy smoke check passes on an intact release and fails on a changed one', async t => {
  const { execFile } = await import('node:child_process');
  const smoke = (canary, ...args) => new Promise(resolve => execFile(process.execPath, [join(repo, 'scripts/smoke.js'), ...args],
    { env: { ...process.env, CANARY_URL: canary.baseUrl, CANARY_OPERATOR_KEY: 'demo-operator' } },
    (error, stdout) => resolve({ code: error?.code ?? 0, stdout })));
  const root = install(t);
  const release = await startCanary(t, {}, { server: join(root, 'src/server.js') });
  const ok = await smoke(release, '--expect-release');
  assert.equal(ok.code, 0, ok.stdout);
  assert.match(ok.stdout, /ok {3}release install/);
  const checkout = await startCanary(t);
  assert.equal((await smoke(checkout)).code, 0);
  assert.match((await smoke(checkout, '--expect-release')).stdout, /FAIL release install: no release manifest/);
  writeFileSync(join(root, 'src/helper.js'), 'export {};\n');
  const changed = await startCanary(t, {}, { server: join(root, 'src/server.js') });
  const failed = await smoke(changed, '--expect-release');
  assert.equal(failed.code, 1);
  assert.match(failed.stdout, /FAIL no critical platform signal: install_modified/);
});
