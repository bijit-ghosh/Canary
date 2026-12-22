// Connection failures the PostgreSQL client must report promptly rather than wait on forever.
// These use stand-in TCP servers, so they run without a database.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:net';
import { test } from 'node:test';
import { connectPostgres, parseConnectionString } from '../src/storage/pg-wire.js';

async function listen(t, onConnection) {
  const sockets = new Set();
  const server = createServer(socket => { sockets.add(socket); socket.on('error', () => {}); onConnection(socket); });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { for (const socket of sockets) socket.destroy(); server.close(); });
  return server.address().port;
}
const config = (port, query) => parseConnectionString('postgres://canary:x@127.0.0.1:' + port + '/canary?' + query);

test('connect_timeout is read from the connection string, with a 10 second default', () => {
  assert.equal(parseConnectionString('postgres://u@h/d').connectTimeoutMs, 10_000);
  assert.equal(parseConnectionString('postgres://u@h/d?connect_timeout=3').connectTimeoutMs, 3_000);
  assert.throws(() => parseConnectionString('postgres://u@h/d?connect_timeout=soon'), /positive number/);
});

test('a server that hangs up during TLS negotiation or startup fails the connection', async t => {
  const port = await listen(t, socket => socket.once('data', () => socket.destroy()));
  for (const sslmode of ['require', 'prefer', 'disable']) {
    const started = Date.now();
    await assert.rejects(connectPostgres(config(port, 'sslmode=' + sslmode)), /closed/, sslmode);
    assert.ok(Date.now() - started < 2_000, sslmode);
  }
});

test('a server that never answers fails at the connect timeout', async t => {
  const port = await listen(t, () => {});
  for (const sslmode of ['require', 'disable']) {
    const started = Date.now();
    await assert.rejects(connectPostgres(config(port, 'sslmode=' + sslmode), { connectTimeoutMs: 300 }),
      error => error.code === 'ETIMEDOUT' && /timed out after 300 ms/.test(error.message), sslmode);
    assert.ok(Date.now() - started < 2_000, sslmode);
  }
});

test('a refused connection fails at once', async t => {
  const port = await listen(t, () => {});
  const free = await new Promise(resolve => { const probe = createServer().listen(0, '127.0.0.1', () => { const { port: p } = probe.address(); probe.close(() => resolve(p)); }); });
  assert.notEqual(free, port);
  await assert.rejects(connectPostgres(config(free, 'sslmode=disable')), error => error.code === 'ECONNREFUSED');
});
