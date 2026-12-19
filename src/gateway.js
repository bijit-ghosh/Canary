import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { createMcpAdapter } from './mcp.js';
import { createCanaryClient } from './client.js';
import { createGovernedRuntime } from './runtime.js';

const digest = value => createHash('sha256').update(value).digest();
const sizeLimit = 65_536;
const validAttemptId = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,119}$/;

class GatewayError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export function createToolGateway({ canaryUrl, canaryKey, callerKey, targetUrl, targetKey,
  scope, agent, action, outboxPath, allowLoopbackHttp = false }) {
  const keys = [callerKey, canaryKey, targetKey];
  if (keys.some(key => typeof key !== 'string' || !/^[!-~]{24,}$/.test(key)) ||
      new Set(keys).size !== keys.length) throw new Error('Use three distinct gateway credentials of at least 24 characters.');
  if (!outboxPath || outboxPath === ':memory:') throw new Error('Configure a durable gateway outbox path.');
  const target = new URL(targetUrl);
  const loopback = allowLoopbackHttp && target.protocol === 'http:' && target.hostname === '127.0.0.1';
  if ((target.protocol !== 'https:' && !loopback) || target.username || target.password || target.hash) {
    throw new Error('The trusted tool URL must use HTTPS.');
  }

  const expectedCaller = digest(callerKey);
  const canary = createCanaryClient({ baseUrl: canaryUrl, key: canaryKey });
  const outbox = new DatabaseSync(outboxPath);
  outbox.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    CREATE TABLE IF NOT EXISTS tool_outbox (id TEXT PRIMARY KEY, payload TEXT NOT NULL, rejected_status INTEGER);
  `);
  const enqueue = outbox.prepare('INSERT INTO tool_outbox (id, payload) VALUES (?, ?)');
  const pending = outbox.prepare('SELECT id, payload FROM tool_outbox WHERE rejected_status IS NULL ORDER BY rowid LIMIT 25');
  const remove = outbox.prepare('DELETE FROM tool_outbox WHERE id = ?');
  const reject = outbox.prepare('UPDATE tool_outbox SET rejected_status = ? WHERE id = ?');
  let flushing;
  let closed = false;
  async function flush() {
    if (closed) return;
    if (flushing) return flushing;
    flushing = (async () => {
      for (const row of pending.all()) {
        try { await canary.report(JSON.parse(row.payload)); }
        catch (error) {
          // Retry ambiguous delivery and transient failures in a later batch.
          if (![400, 409, 413, 415, 422].includes(error.status)) break;
          // Keep rejected rows for operator reconciliation and continue with other outcomes.
          reject.run(error.status, row.id);
          continue;
        }
        remove.run(row.id);
      }
    })();
    try { await flushing; } finally { flushing = undefined; }
  }

  const runtime = createGovernedRuntime({
    client: { admit: canary.admitAtomic }, scope, agent, allowedActions: [action],
    async dispatch({ actionBytes, idempotencyKey }) {
      let upstream;
      try {
        upstream = await fetch(target, {
          method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(10_000),
          headers: { Authorization: 'Bearer ' + targetKey, 'Content-Type': 'application/json',
            'Idempotency-Key': idempotencyKey },
          body: actionBytes,
        });
        if (upstream.body) void upstream.body.cancel().catch(() => {});
      } catch {
        throw new GatewayError(502, 'Tool outcome is uncertain. Reconcile using the original attempt ID.');
      }
      if (!upstream.ok) throw new GatewayError(502, 'The tool returned a failure. Reconcile before any new attempt.');
    },
    deliverOutcome(event) {
      enqueue.run(event.id, JSON.stringify(event));
    },
  });

  const reviewStatus = async id => {
    if (!validAttemptId.test(id)) throw new GatewayError(400, 'Provide a valid attempt ID.');
    const review = await canary.approvalStatus(id);
    if (review.deployment !== scope.deployment || review.action !== action) throw new GatewayError(404, 'Review not found.');
    return review;
  };

  const mcp = createMcpAdapter({
    async execute({ id, actionJson, approvalRef, runId, intent }) {
      if (!validAttemptId.test(id) || Buffer.byteLength(actionJson) > sizeLimit) throw new GatewayError(400, 'Invalid attempt.');
      let payload;
      try { payload = JSON.parse(actionJson); } catch { throw new GatewayError(400, 'Invalid tool JSON.'); }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new GatewayError(400, 'Invalid tool JSON.');
      await runtime.execute({ id, action, actionBytes: actionJson, approvalRef, runId, intent });
      return { id, status: 'forwarded', outcome: 'queued' };
    },
    requestApproval({ id, actionJson, blastRadius, rollbackPlan }) {
      if (!validAttemptId.test(id)) throw new GatewayError(400, 'Invalid attempt.');
      return canary.requestApproval({ id, deployment: scope.deployment, action, actionJson, blastRadius, rollbackPlan });
    },
    approvalStatus: ({ id }) => reviewStatus(id),
  });

  const server = createServer({ requestTimeout: 15_000, headersTimeout: 10_000 }, async (request, response) => {
    const send = (status, data) => {
      response.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
      response.end(data === undefined ? undefined : JSON.stringify(data));
    };
    try {
      const mcpPath = request.url === '/mcp';
      const statusPath = request.method === 'GET' && request.url.startsWith('/approval-requests/');
      const reviewPath = request.method === 'POST' && request.url === '/approval-requests';
      if (!mcpPath && !statusPath && !reviewPath && (request.method !== 'POST' || request.url !== '/execute')) {
        throw new GatewayError(404, 'Route not found.');
      }
      const token = request.headers.authorization?.match(/^Bearer (.+)$/i)?.[1];
      if (!token || !timingSafeEqual(digest(token), expectedCaller)) throw new GatewayError(401, 'Invalid gateway credential.');
      if (mcpPath && request.headers.origin) throw new GatewayError(403, 'Browser origins are not allowed.');
      if (mcpPath && request.method !== 'POST') {
        response.setHeader('Allow', 'POST');
        throw new GatewayError(405, 'Use POST for JSON-RPC.');
      }
      if (statusPath) return send(200, await reviewStatus(request.url.slice('/approval-requests/'.length)));
      const id = request.headers['idempotency-key'];
      const approvalRef = request.headers['canary-approval'];
      const runId = request.headers['canary-run'];
      const intent = request.headers['canary-intent'];
      if (!mcpPath && (typeof id !== 'string' || !validAttemptId.test(id) ||
          [approvalRef, runId, intent].some(value => value !== undefined &&
            (typeof value !== 'string' || !value.trim() || value !== value.trim() || value.length > 120)))) {
        throw new GatewayError(400, 'Provide an attempt ID and valid optional approval and run references.');
      }
      if (request.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/json' ||
          request.headers['content-encoding']) throw new GatewayError(415, 'Send uncompressed JSON.');
      const chunks = [];
      let length = 0;
      for await (const chunk of request.iterator({ destroyOnReturn: false })) {
        length += chunk.length;
        if (length > sizeLimit) {
          response.setHeader('Connection', 'close');
          request.resume();
          throw new GatewayError(413, 'Tool arguments exceed the gateway limit.');
        }
        chunks.push(chunk);
      }
      const actionBytes = Buffer.concat(chunks);
      let payload;
      try {
        payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(actionBytes));
        if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new Error();
      } catch {
        if (mcpPath) return send(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Invalid JSON payload' } });
        throw new GatewayError(400, 'Tool arguments must be a UTF-8 JSON object.');
      }
      if (mcpPath) {
        const result = await mcp(payload);
        return send(result.status, result.body);
      }
      if (reviewPath) {
        const review = await canary.requestApproval({ id, deployment: scope.deployment, action,
          actionJson: payload.actionJson, blastRadius: payload.blastRadius, rollbackPlan: payload.rollbackPlan });
        return send(202, review);
      }
      await runtime.execute({ id, action, actionBytes, approvalRef, runId, intent });
      send(200, { id, status: 'forwarded', outcome: 'queued' });
    } catch (error) {
      if (error instanceof GatewayError) return send(error.status, { error: error.message });
      if (error.status === 404 && request.method === 'GET') return send(404, { error: 'Review not found.' });
      if (error.status === 400 && request.url === '/approval-requests') return send(400, { error: 'Review request is invalid.' });
      if (error.status === 409) return send(409, { error: 'Canary did not authorize a new execution.' });
      send(503, { error: 'Execution could not be confirmed. Reconcile before any new attempt.' });
    } finally {
      void flush().catch(() => {});
    }
  });
  const scheduler = setInterval(() => { void flush().catch(() => {}); }, 1000);
  scheduler.unref();
  server.once('close', () => {
    closed = true;
    clearInterval(scheduler);
    if (flushing) void flushing.finally(() => outbox.close()).catch(() => {});
    else outbox.close();
  });
  return { server, flush };
}
