// Post-deploy smoke check: is this Canary up, describing its API, and running the release it says it is?
//
//   CANARY_URL=https://canary.example.com CANARY_OPERATOR_KEY=... node scripts/smoke.js [--expect-release]
//
// Checks liveness and readiness, the API description, that monitoring answers, and that no install,
// perimeter or access signal is critical. With --expect-release, also requires a release manifest, and the
// install must match it. Exits 1 and lists every failed check.
const base = (process.env.CANARY_URL ?? 'http://127.0.0.1:3000').replace(/\/+$/, '');
const key = process.env.CANARY_OPERATOR_KEY ?? '';
const expectRelease = process.argv.includes('--expect-release');
const failures = [];
const passed = [];

async function call(path, auth = false) {
  const response = await fetch(base + path, { signal: AbortSignal.timeout(10_000),
    headers: auth ? { Authorization: 'Bearer ' + key } : {} });
  const text = await response.text();
  let body = null;
  try { body = JSON.parse(text); } catch {}
  return { status: response.status, body };
}

async function check(name, run) {
  try {
    const problem = await run();
    if (problem) failures.push(`${name}: ${problem}`); else passed.push(name);
  } catch (error) {
    failures.push(`${name}: ${error.message}`);
  }
}

await check('liveness', async () => (await call('/healthz')).status === 200 ? null : 'GET /healthz did not return 200');
await check('readiness', async () => (await call('/readyz')).status === 200 ? null : 'GET /readyz did not return 200');
await check('API description', async () => {
  const { status, body } = await call('/openapi.json');
  return status === 200 && body?.openapi?.startsWith('3.') ? null : 'GET /openapi.json is missing or invalid';
});
if (!key) {
  failures.push('monitoring: set CANARY_OPERATOR_KEY to check signals and the install');
} else {
  let snapshot = null;
  await check('monitoring', async () => {
    const { status, body } = await call('/api/monitoring', true);
    snapshot = body;
    return status === 200 && Array.isArray(body?.signals) ? null : 'GET /api/monitoring returned ' + status;
  });
  if (snapshot) {
    await check('no critical platform signal', async () => {
      const critical = snapshot.signals.filter(signal => signal.severity === 'critical' && signal.deployment === 'workspace');
      return critical.length ? critical.map(signal => signal.kind + ' (' + signal.detail + ')').join('; ') : null;
    });
  }
  if (expectRelease) {
    await check('release install', async () => {
      const install = snapshot?.install;
      if (!install) return 'no release manifest: this server was not installed from a release package or image';
      return install.intact ? null : `release ${install.version} does not match its manifest`;
    });
  }
}

for (const name of passed) console.log('ok   ' + name);
for (const failure of failures) console.log('FAIL ' + failure);
process.exitCode = failures.length ? 1 : 0;
