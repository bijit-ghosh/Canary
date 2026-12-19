import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';

test('dashboard serves its logo mark under the same-origin content security policy', async t => {
  Object.assign(process.env, { CANARY_DEMO: '1', CANARY_DB: ':memory:', HOST: '127.0.0.1', PORT: '0' });
  const { server } = await import('../src/server.js');
  if (!server.listening) await once(server, 'listening');
  t.after(() => new Promise(resolve => server.close(resolve)));
  const base = 'http://127.0.0.1:' + server.address().port;

  const icon = await fetch(base + '/favicon.svg');
  assert.equal(icon.status, 200);
  assert.match(icon.headers.get('content-type'), /^image\/svg\+xml/);
  assert.match(icon.headers.get('content-security-policy'), /default-src 'self'/);
  const svg = await icon.text();
  assert.match(svg, /^<svg /);
  assert.doesNotMatch(svg, /<script|href=|xlink:href/i, 'the mark must stay a static, self-contained image');

  const page = await (await fetch(base + '/')).text();
  assert.match(page, /<link rel="icon" href="\/favicon\.svg"/);
  assert.match(page, /<img src="\/favicon\.svg" alt=""/);
});
