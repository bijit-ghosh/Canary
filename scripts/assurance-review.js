import { readFile } from 'node:fs/promises';

const routes = {
  reconcile: ['coverage/reconcile', 'CANARY_VERIFIER_KEY'],
  regressions: ['policies/regressions', 'CANARY_OPERATOR_KEY'],
};

try {
  const [mode, filename, ...rest] = process.argv.slice(2);
  if (mode === '--help') {
    console.log('Usage: npm run assurance:review -- reconcile|regressions INPUT.json');
  } else {
    if (!Object.hasOwn(routes, mode) || !filename || rest.length) {
      throw new Error('Provide a review mode and an input JSON file. Use --help for usage.');
    }
    const origin = new URL(process.env.CANARY_URL);
    if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password ||
        origin.pathname !== '/' || origin.search || origin.hash) throw new Error('CANARY_URL must be an HTTP or HTTPS origin.');
    const [path, variable] = routes[mode];
    const key = process.env[variable];
    if (!key) throw new Error('Set ' + variable + ' for the selected review.');
    const body = await readFile(filename, 'utf8');
    const response = await fetch(new URL('/api/' + path, origin), {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10_000),
      headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body,
    });
    const report = await response.json();
    if (!response.ok) throw new Error(typeof report === 'string' ? report : 'Review request failed.');
    console.log(JSON.stringify(report, null, 2));
    const hasGap = mode === 'reconcile' ? report.matched !== report.observed : report.passed !== report.total;
    if (hasGap) process.exitCode = 2;
  }
} catch (error) {
  console.error('Assurance review failed. ' + error.message);
  process.exitCode = 1;
}
