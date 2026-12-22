// TLS behaviour of the PostgreSQL client against a minimal fake server, so it runs without a
// database: sslmode=require encrypts without checking, verify-ca checks the chain, verify-full
// also checks the host name, and require refuses a server that does not offer TLS.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { TLSSocket } from 'node:tls';
import { connectPostgres } from '../src/storage/pg-wire.js';

let openssl = true;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); } catch { openssl = false; }

async function fakeServer({ key, cert, offerTls }) {
  const server = createServer(socket => {
    socket.once('data', () => {
      if (!offerTls) { socket.write('N'); socket.once('data', () => socket.destroy()); return; }
      socket.write('S');
      const secure = new TLSSocket(socket, { isServer: true, key, cert });
      secure.on('error', () => {});
      secure.once('data', () => {
        const message = (type, body) => Buffer.concat([Buffer.from(type), Buffer.from([0, 0, 0, body.length + 4]), body]);
        secure.write(Buffer.concat([message('R', Buffer.alloc(4)), message('Z', Buffer.from('I'))]));
      });
    });
    socket.on('error', () => {});
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server;
}

test('TLS modes verify what they promise', { timeout: 20_000, skip: openssl ? false : 'openssl is not installed' }, async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-pg-tls-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1',
    '-subj', '/CN=db.canary.test', '-addext', 'subjectAltName=DNS:db.canary.test,DNS:localhost',
    '-keyout', join(directory, 'key.pem'), '-out', join(directory, 'cert.pem')], { stdio: 'ignore' });
  const [key, cert] = await Promise.all([readFile(join(directory, 'key.pem')), readFile(join(directory, 'cert.pem'))]);
  const tls = await fakeServer({ key, cert, offerTls: true });
  const plain = await fakeServer({ offerTls: false });
  t.after(() => { tls.close(); plain.close(); });
  const config = (server, sslmode, extra = {}) => ({ host: '127.0.0.1', port: server.address().port, user: 'u', password: '',
    database: 'd', sslmode, sslrootcert: null, ...extra });
  const rootcert = join(directory, 'cert.pem');

  const encrypted = await connectPostgres(config(tls, 'require'));
  await encrypted.close();
  await assert.rejects(connectPostgres(config(tls, 'verify-ca')), /self-signed|SELF_SIGNED/i);
  const chain = await connectPostgres(config(tls, 'verify-ca', { sslrootcert: rootcert }));
  await chain.close();
  // The certificate names db.canary.test and localhost, not 127.0.0.1: only the chain check passes.
  // (TLS over an existing socket defaults to checking "localhost", which would wrongly pass.)
  await assert.rejects(connectPostgres(config(tls, 'verify-full', { sslrootcert: rootcert })), error => error.code === 'ERR_TLS_CERT_ALTNAME_INVALID');
  await assert.rejects(connectPostgres(config(plain, 'require')), /does not offer TLS/);
});
