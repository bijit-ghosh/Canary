import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { promisify } from 'node:util';

const run = promisify(execFile);

test('the README integration example runs as published against a demo server', async t => {
  const port = String(39000 + Math.floor(Math.random() * 1000));
  const server = spawn(process.execPath, ['src/server.js', '--demo'], {
    env: { ...process.env, CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: port, CANARY_DEMO: '' },
    stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => { if (server.exitCode === null) { server.kill(); return once(server, 'exit'); } });
  const baseUrl = 'http://127.0.0.1:' + port;
  for (let attempt = 0; ; attempt++) {
    try { if ((await fetch(baseUrl + '/healthz')).ok) break; } catch {}
    assert.ok(attempt < 100, 'demo server did not start');
    await new Promise(resolve => setTimeout(resolve, 50));
  }

  const env = { ...process.env, CANARY_URL: baseUrl };
  for (const key of ['CANARY_OPERATOR_KEY', 'CANARY_VERIFIER_KEY', 'CANARY_INGEST_KEY']) delete env[key];
  const first = await run(process.execPath, ['examples/integrate.js'], { env });
  assert.match(first.stdout, /Allowed and recorded · Sample response/);
  const again = await run(process.execPath, ['examples/integrate.js'], { env });
  assert.match(again.stdout, /Allowed and recorded/, 'the example can be rerun against the same service');

  // The README must show the same code as the runnable example, including the setup step.
  const readme = await readFile('README.md', 'utf8');
  for (const line of ["await api('policies', keys.operator", "await api('validations', keys.verifier",
    "allowedActions: ['prepare-note']", 'node examples/integrate.js']) {
    assert.ok(readme.includes(line), 'README is missing: ' + line);
  }
});
