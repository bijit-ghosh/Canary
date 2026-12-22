// Start several Canary server processes that share one database: a SQLite file on this host, or,
// when CANARY_DATABASE_URL is set, one PostgreSQL schema, as separate hosts would. Each admission
// runs in a write-serialized transaction, so processes claim each attempt once and the journal
// keeps one hash chain. Used by the benchmark and the multi-process test.
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { connectPostgres, parseConnectionString } from '../src/storage/pg-wire.js';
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
    child.stderr.on('data', chunk => { errors += chunk; if (process.env.CANARY_TEST_STDERR === '1') process.stderr.write(chunk); });
    child.stdout.on('data', chunk => {
      output += chunk;
      const port = output.match(/PORT (\d+)/)?.[1];
      if (port) { clearTimeout(timer); resolve({ child, url: 'http://127.0.0.1:' + port, logs: () => errors }); }
    });
    child.on('exit', code => { clearTimeout(timer); reject(new Error('Canary process exited with ' + code + ': ' + errors)); });
  });
}

/** Start `processes` servers on `databasePath`. The first starts alone so demo seeding runs once. */
export async function startCluster({ processes, databasePath, env = {} }) {
  const url = env.CANARY_DATABASE_URL ?? process.env.CANARY_DATABASE_URL;
  const schema = url ? env.CANARY_DATABASE_SCHEMA ?? 'canary_cluster_' + randomBytes(6).toString('hex') : undefined;
  const shared = { CANARY_DEMO: '1', CANARY_DB: databasePath, ...(url ? { CANARY_DATABASE_URL: url, CANARY_DATABASE_SCHEMA: schema } : {}), ...env };
  const first = await startOne(shared);
  const rest = await Promise.all(Array.from({ length: processes - 1 }, () => startOne(shared)));
  const members = [first, ...rest];
  return {
    storage: url ? 'postgres' : 'sqlite',
    schema,
    urls: members.map(member => member.url),
    /** Each process's standard error so far, for diagnosing a failed run. */
    logs: () => members.map((member, index) => '--- process ' + index + ' ---\n' + member.logs()).join('\n'),
    children: members.map(member => member.child),
    async stop() {
      await Promise.all(members.map(({ child }) => new Promise(resolve => {
        if (child.exitCode !== null) return resolve();
        child.removeAllListeners('exit');
        child.once('exit', resolve);
        child.kill();
      })));
      if (url && !env.CANARY_DATABASE_SCHEMA) {
        const db = await connectPostgres(parseConnectionString(url));
        await db.exec('DROP SCHEMA IF EXISTS "' + schema + '" CASCADE');
        await db.close();
      }
    },
  };
}
