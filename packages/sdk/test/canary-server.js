// Start a demo Canary service from this repository for SDK tests.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

const serverPath = fileURLToPath(new URL('../../../src/server.js', import.meta.url));

export async function startCanary(t, env = {}, { server: entry = serverPath } = {}) {
  // Port 0 and a reported port: random ports could collide between parallel test files.
  const server = spawn(process.execPath, ['--input-type=module', '-e', `
    const { server } = await import(${JSON.stringify(new URL('file://' + entry).href)});
    const { once } = await import('node:events');
    if (!server.listening) await once(server, 'listening');
    process.stdout.write('PORT ' + server.address().port + '\\n');
  `], { env: { ...process.env, CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0', CANARY_DEMO: '1', ...env },
    stdio: ['ignore', 'pipe', 'pipe'] });
  t.after(() => { if (server.exitCode === null) { server.kill(); return once(server, 'exit'); } });
  let errors = '';
  server.stderr.on('data', chunk => { errors += chunk; if (process.env.CANARY_TEST_STDERR === '1') process.stderr.write(chunk); });
  let stdout = '';
  server.stdout.on('data', chunk => { stdout += chunk; });
  const port = await new Promise((resolve, reject) => {
    let output = '';
    const timer = setTimeout(() => reject(new Error('Canary demo server did not start: ' + errors)), 30_000);
    server.stdout.on('data', chunk => {
      output += chunk;
      const found = output.match(/PORT (\d+)/)?.[1];
      if (found) { clearTimeout(timer); resolve(found); }
    });
    server.once('exit', code => { clearTimeout(timer); reject(new Error('Canary demo server did not start (exit ' + code + '): ' + errors)); });
  });
  const baseUrl = 'http://127.0.0.1:' + port;
  async function api(path, role, body) {
    const response = await fetch(baseUrl + '/api/' + path, {
      method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' } });
    const result = await response.json();
    if (!response.ok) throw new Error(path + ' returned ' + response.status + ': ' + JSON.stringify(result));
    return result;
  }
  return { baseUrl, api, ingestKey: env.CANARY_INGEST_KEY ?? 'demo-ingest', output: () => stdout };
}

let deployments = 0;

/** Register a sandbox deployment with a passing capability validation and the given action controls. */
export async function registerDeployment(canary, controls) {
  const scope = { deployment: 'sdk-test-' + (++deployments), model: 'sample-model@1', infrastructure: 'local',
    harness: 'sdk-test', workflow: 'support', tier: 'sandbox' };
  const policy = await canary.api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  for (const [action, requireApproval] of Object.entries(controls)) {
    await canary.api('controls', 'operator', { action, requireApproval });
  }
  await canary.api('validations', 'verifier', { deployment: scope.deployment, version: policy.version,
    check: 'capability', verdict: 'pass', evidence: 'SDK test capability review' });
  return scope;
}

export async function journal(canary) {
  return canary.api('evidence', 'operator');
}
