// Start several Canary server processes that share one SQLite database file on one host.
// Each admission runs in a BEGIN IMMEDIATE transaction, so processes serialize their writes and
// the journal keeps one hash chain. This scales request handling on one host; it is not
// multi-host high availability. Used by the benchmark and the multi-process test.
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const serverPath = fileURLToPath(new URL('../src/server.js', import.meta.url));

function startOne(env) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['-e', `
      const { server } = await import(${JSON.stringify('file://' + serverPath)});
      const { once } = await import('node:events');
      if (!server.listening) await once(server, 'listening');
      process.stdout.write('PORT ' + server.address().port + '\\n');
    `, '--input-type=module'], { env: { ...process.env, ...env, HOST: '127.0.0.1', PORT: '0' },
      stdio: ['ignore', 'pipe', 'pipe'] });
    let output = '';
    let errors = '';
    const timer = setTimeout(() => { child.kill(); reject(new Error('Canary process did not start: ' + errors)); }, 15_000);
    child.stderr.on('data', chunk => { errors += chunk; });
    child.stdout.on('data', chunk => {
      output += chunk;
      const port = output.match(/PORT (\d+)/)?.[1];
      if (port) { clearTimeout(timer); resolve({ child, url: 'http://127.0.0.1:' + port }); }
    });
    child.on('exit', code => { clearTimeout(timer); reject(new Error('Canary process exited with ' + code + ': ' + errors)); });
  });
}

/** Start `processes` servers on `databasePath`. The first starts alone so demo seeding runs once. */
export async function startCluster({ processes, databasePath, env = {} }) {
  const shared = { CANARY_DEMO: '1', CANARY_DB: databasePath, ...env };
  const first = await startOne(shared);
  const rest = await Promise.all(Array.from({ length: processes - 1 }, () => startOne(shared)));
  const members = [first, ...rest];
  return {
    urls: members.map(member => member.url),
    children: members.map(member => member.child),
    async stop() {
      await Promise.all(members.map(({ child }) => new Promise(resolve => {
        if (child.exitCode !== null) return resolve();
        child.removeAllListeners('exit');
        child.once('exit', resolve);
        child.kill();
      })));
    },
  };
}
