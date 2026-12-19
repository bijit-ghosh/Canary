import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { forwardAlerts } from '../src/alert-webhook.js';

test('alert forwarding filters metadata, retries a persisted snapshot, and emits a cleared summary', async t => {
  const folder = await mkdtemp(join(tmpdir(), 'canary-alerts-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const settings = { source: 'http://127.0.0.1:3000', webhook: 'https://example.test/alerts',
    key: 'read-only-monitoring', webhookKey: 'receiver-key', stateFile: join(folder, 'state.json') };
  const notice = { id: 'sensitive-id', subject: 'sensitive-subject', detail: 'sensitive-note',
    kind: 'incident_hold', deployment: 'sensitive-deployment', severity: 'high' };
  let signals = [];
  let receiverStatus = 503;
  const calls = [];
  const fetcher = async (url, init) => {
    calls.push({ url: url.href, init });
    if (url.pathname === '/api/monitoring') return Response.json({ signals, truncated: false });
    return new Response(null, { status: receiverStatus });
  };
  assert.deepEqual(await forwardAlerts(settings, fetcher), { status: 'unchanged', sequence: 0 });
  assert.equal(calls.length, 1);
  signals = [notice, { ...notice, id: 'another' }, { ...notice, severity: 'low' }];
  await assert.rejects(forwardAlerts(settings, fetcher), /pending snapshot/);
  const failed = calls.at(-1).init;
  const report = JSON.parse(failed.body);
  assert.deepEqual(report.alerts, [{ kind: 'incident_hold', severity: 'high', count: 2 }]);
  assert.doesNotMatch(failed.body, /sensitive/);
  assert.equal(failed.headers.Authorization, 'Bearer receiver-key');
  assert.equal(calls.at(-2).init.headers.Authorization, 'Bearer read-only-monitoring');
  assert.equal(failed.redirect, 'error');

  const pending = JSON.parse(await readFile(settings.stateFile, 'utf8'));
  assert.equal(pending.pending.sequence, 1);
  receiverStatus = 202;
  signals = [];
  const callCount = calls.length;
  assert.deepEqual(await forwardAlerts(settings, fetcher), { status: 'forwarded', sequence: 1 });
  assert.equal(calls.length, callCount + 1);
  assert.equal(calls.at(-1).init.body, failed.body);
  assert.equal(calls.at(-1).init.headers['Idempotency-Key'], failed.headers['Idempotency-Key']);

  assert.deepEqual(await forwardAlerts(settings, fetcher), { status: 'forwarded', sequence: 2 });
  assert.deepEqual(JSON.parse(calls.at(-1).init.body).alerts, []);
  assert.deepEqual(await forwardAlerts(settings, fetcher), { status: 'unchanged', sequence: 2 });
  assert.equal(calls.at(-1).url, settings.source + '/api/monitoring');
  await assert.rejects(forwardAlerts({ ...settings, webhook: 'https://different.test/alerts' }, fetcher), /different configuration/);
});

test('connector rejects insecure destinations and simultaneous state access', async t => {
  const folder = await mkdtemp(join(tmpdir(), 'canary-alert-lock-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const settings = { source: 'http://127.0.0.1:3000', webhook: 'https://example.test/alerts',
    key: 'monitoring', stateFile: join(folder, 'state.json') };
  const fetcher = async () => assert.fail('Unexpected HTTP request');
  await assert.rejects(forwardAlerts({ ...settings, webhook: 'http://example.test/alerts' }, fetcher), /HTTPS/);
  await mkdir(settings.stateFile + '.lock');
  await assert.rejects(forwardAlerts(settings, fetcher), /owns the state lock/);
});
