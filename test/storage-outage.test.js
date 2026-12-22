// What Canary does while its PostgreSQL database cannot be reached. A TCP proxy stands between
// Canary and the database so the test can cut the database off and bring it back. While it is
// gone, requests fail closed with 503 and Retry-After, nothing is claimed, and once it is back the
// same Canary process recovers without a restart. The PostgreSQL CI job also restarts the real
// database under load with scripts/outage-drill.js.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { test } from 'node:test';
import { Worker } from 'node:worker_threads';
import { databaseUrl } from './storage.js';

const skip = databaseUrl ? false : 'set CANARY_DATABASE_URL to run PostgreSQL storage tests';

test('a database outage fails closed with 503 and recovers without a restart', { skip, timeout: 60_000 }, async t => {
  // The proxy runs in its own thread: Canary's synchronous storage bridge blocks the main thread
  // while it waits for the database, so a proxy on the main thread could never forward the reply.
  const target = new URL(databaseUrl);
  const proxy = new Worker(`
    const { parentPort, workerData } = require('node:worker_threads');
    const { connect, createServer } = require('node:net');
    const sockets = new Set();
    let refusing = false;
    const server = createServer(client => {
      if (refusing) return client.destroy();
      const upstream = connect(workerData.port, workerData.host);
      for (const socket of [client, upstream]) {
        sockets.add(socket);
        socket.on('close', () => sockets.delete(socket));
        socket.on('error', () => {});
      }
      client.pipe(upstream).pipe(client);
    }).listen(0, '127.0.0.1', () => parentPort.postMessage(server.address().port));
    parentPort.on('message', command => {
      refusing = command === 'refuse';
      if (refusing) for (const socket of sockets) socket.destroy();
      parentPort.postMessage(command);
    });
  `, { eval: true, workerData: { port: Number(target.port || 5432), host: target.hostname === 'localhost' ? '127.0.0.1' : target.hostname } });
  const [proxyPort] = await once(proxy, 'message');
  t.after(() => proxy.terminate());
  const command = async name => { proxy.postMessage(name); await once(proxy, 'message'); };
  const proxied = new URL(databaseUrl);
  proxied.hostname = '127.0.0.1';
  proxied.port = String(proxyPort);

  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0',
    CANARY_DATABASE_URL: proxied.href, CANARY_DATABASE_SCHEMA: 'auto', CANARY_ALLOW_DISPOSABLE_SCHEMA: '1' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;
  const api = async (path, role, body) => {
    const response = await fetch(base + '/api/' + path, { method: body ? 'POST' : 'GET',
      headers: { Authorization: 'Bearer demo-' + role, 'Content-Type': 'application/json' }, ...(body ? { body: JSON.stringify(body) } : {}) });
    return { status: response.status, retryAfter: response.headers.get('retry-after'), body: await response.json() };
  };
  const scope = { deployment: 'outage', model: 'm@1', infrastructure: 'local', harness: 'h', workflow: 'w', tier: 'sandbox' };
  assert.ok((await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false })).status < 300);
  assert.ok((await api('controls', 'operator', { action: 'act', requireApproval: false })).status < 300);
  assert.ok((await api('validations', 'verifier', { deployment: 'outage', version: 1, check: 'capability', verdict: 'pass', evidence: 'test' })).status < 300);
  const admit = id => api('admissions', 'ingest', { ...scope, id, action: 'act', actionDigest: createHash('sha256').update(id).digest('hex') });
  assert.equal((await admit('before')).status, 201);

  // Cut the database off: live connections drop and new ones are refused.
  await command('refuse');
  for (const id of ['during-1', 'during-2']) {
    const refused = await admit(id);
    assert.equal(refused.status, 503, JSON.stringify(refused.body));
    assert.equal(refused.retryAfter, '1');
    assert.match(refused.body, /temporarily unavailable/);
  }
  assert.equal((await api('dashboard', 'operator')).status, 503);
  assert.equal((await fetch(base + '/readyz')).status, 503);

  // Bring it back: the same process recovers, and nothing was claimed while it was gone.
  await command('accept');
  assert.equal((await admit('after')).status, 201);
  assert.equal((await admit('during-1')).status, 201, 'an attempt refused during the outage can be retried');
  assert.equal((await admit('during-1')).status, 409, 'and is then claimed exactly once');
  const evidence = await api('evidence', 'operator');
  const claimed = evidence.body.entries.filter(entry => entry.kind === 'execution.claimed').map(entry => JSON.parse(entry.data).event_id);
  assert.deepEqual(claimed.sort(), ['after', 'before', 'during-1']);
});
