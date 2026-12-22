// Start a demo Canary service from this repository for SDK tests.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

const serverPath = fileURLToPath(new URL('../../../src/server.js', import.meta.url));

export async function startCanary(t, env = {}) {
  const port = String(40000 + Math.floor(Math.random() * 5000));
  const server = spawn(process.execPath, [serverPath, '--demo'], {
    env: { ...process.env, CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: port, CANARY_DEMO: '', ...env },
    stdio: ['ignore', 'ignore', 'pipe'] });
  t.after(() => { if (server.exitCode === null) { server.kill(); return once(server, 'exit'); } });
  const baseUrl = 'http://127.0.0.1:' + port;
  for (let attempt = 0; ; attempt++) {
    try { if ((await fetch(baseUrl + '/healthz')).ok) break; } catch {}
    if (attempt > 150) throw new Error('Canary demo server did not start');
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  async function api(path, role, body) {
    const response = await fetch(baseUrl + '/api/' + path, {
      method: body ? 'POST' : 'GET', body: body && JSON.stringify(body),
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' } });
    const result = await response.json();
    if (!response.ok) throw new Error(path + ' returned ' + response.status + ': ' + JSON.stringify(result));
    return result;
  }
  return { baseUrl, api, ingestKey: env.CANARY_INGEST_KEY ?? 'demo-ingest' };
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
