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

// JSON parsers disagree about a repeated property name: some keep the first value, some the last. The rules
// below and a human reviewer could then judge one value while the tool acts on another, so refuse the text.
// Expects text that JSON.parse has already accepted.
function repeatsPropertyName(text) {
  const open = [];
  let candidate = null;
  for (const [token] of text.matchAll(/"[^"\\]*(?:\\.[^"\\]*)*"|[{}[\]:]/g)) {
    if (token === '{') open.push(new Set());
    else if (token === '[') open.push(null);
    else if (token === '}' || token === ']') open.pop();
    else if (token === ':') {
      // Compare decoded names: "a" and "\u0061" are the same property.
      const name = JSON.parse(candidate);
      if (open.at(-1).has(name)) return true;
      open.at(-1).add(name);
    } else candidate = token;
  }
  return false;
}

function parseArguments(text, message) {
  let payload;
  try { payload = JSON.parse(text); } catch { throw new GatewayError(400, message); }
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) throw new GatewayError(400, message);
  // A lone surrogate has no UTF-8 form, so the dispatched bytes would differ from the checked text.
  if (!text.isWellFormed()) throw new GatewayError(400, message);
  if (repeatsPropertyName(text)) throw new GatewayError(400, 'Tool arguments repeat a property name.');
  return payload;
}

// Target-specific argument rules checked before admission, so a malformed request never
// consumes a claim. Digest equality alone does not prove the arguments make sense for the tool.
function compilePayloadRules(rules) {
  if (rules === undefined) return () => null;
  const list = value => value === undefined || (Array.isArray(value) && value.every(item => typeof item === 'string' && item));
  if (!rules || typeof rules !== 'object' || Array.isArray(rules) ||
      Object.keys(rules).some(key => !['requiredKeys', 'allowedKeys', 'maxStringLength', 'maxDepth'].includes(key)) ||
      !list(rules.requiredKeys) || !list(rules.allowedKeys) ||
      (rules.maxStringLength !== undefined && (!Number.isSafeInteger(rules.maxStringLength) || rules.maxStringLength < 1)) ||
      (rules.maxDepth !== undefined && (!Number.isSafeInteger(rules.maxDepth) || rules.maxDepth < 1))) {
    throw new Error('Configure payloadRules with requiredKeys, allowedKeys, maxStringLength or maxDepth.');
  }
  const allowed = rules.allowedKeys && new Set([...rules.allowedKeys, ...(rules.requiredKeys ?? [])]);
  return payload => {
    const keys = Object.keys(payload);
    if ((rules.requiredKeys ?? []).some(key => !keys.includes(key))) return 'missing required argument';
    if (allowed && keys.some(key => !allowed.has(key))) return 'argument outside the allowlist';
    const walk = (value, depth) => {
      if (depth > (rules.maxDepth ?? 32)) return 'arguments nested too deeply';
      if (typeof value === 'string') return value.length > (rules.maxStringLength ?? Infinity) ? 'argument string too long' : null;
      if (value && typeof value === 'object') {
        for (const [name, item] of Object.entries(value)) {
          if (name.length > (rules.maxStringLength ?? Infinity)) return 'argument name too long';
          const issue = walk(item, depth + 1);
          if (issue) return issue;
        }
      }
      return null;
    };
    return walk(payload, 1);
  };
}

async function readBody(request, response, message) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    if (length > sizeLimit) {
      response.setHeader('Connection', 'close');
      request.resume();
      throw new GatewayError(413, message);
    }
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

export function createToolGateway({ canaryUrl, canaryKey, callerKey, targetUrl, targetKey,
  scope, agent, action, outboxPath, allowLoopbackHttp = false, payloadRules, adminKey }) {
  const checkPayload = compilePayloadRules(payloadRules);
  const keys = [callerKey, canaryKey, targetKey, ...(adminKey === undefined ? [] : [adminKey])];
  if (keys.some(key => typeof key !== 'string' || !/^[!-~]{24,}$/.test(key)) ||
      new Set(keys).size !== keys.length) throw new Error('Use distinct gateway credentials (caller, Canary, tool and optional admin) of at least 24 characters.');
  if (!outboxPath || outboxPath === ':memory:') throw new Error('Configure a durable gateway outbox path.');
  const target = new URL(targetUrl);
  const loopback = allowLoopbackHttp && target.protocol === 'http:' && target.hostname === '127.0.0.1';
  if ((target.protocol !== 'https:' && !loopback) || target.username || target.password || target.hash) {
    throw new Error('The trusted tool URL must use HTTPS.');
  }

  const expectedCaller = digest(callerKey);
  const expectedAdmin = adminKey === undefined ? null : digest(adminKey);
  const canary = createCanaryClient({ baseUrl: canaryUrl, key: canaryKey });
  const outbox = new DatabaseSync(outboxPath);
  outbox.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = FULL;
    CREATE TABLE IF NOT EXISTS tool_outbox (id TEXT PRIMARY KEY, payload TEXT NOT NULL, rejected_status INTEGER);
  `);
  // States: dispatching (intent persisted before the side effect), uncertain (crash or transport
  // failure during dispatch; needs reconciliation with the tool), ready (outcome awaiting delivery).
  const columns = outbox.prepare("PRAGMA table_info('tool_outbox')").all().map(column => column.name);
  if (!columns.includes('state')) outbox.exec("ALTER TABLE tool_outbox ADD COLUMN state TEXT NOT NULL DEFAULT 'ready'");
  if (!columns.includes('resolution')) outbox.exec('ALTER TABLE tool_outbox ADD COLUMN resolution TEXT');
  // Any intent still dispatching belongs to a previous process that stopped mid-dispatch.
  outbox.exec("UPDATE tool_outbox SET state = 'uncertain' WHERE state = 'dispatching'");
  const intend = outbox.prepare("INSERT INTO tool_outbox (id, payload, state) VALUES (?, ?, 'dispatching')");
  const markUncertain = outbox.prepare("UPDATE tool_outbox SET state = 'uncertain' WHERE id = ? AND state = 'dispatching'");
  const enqueue = outbox.prepare(`INSERT INTO tool_outbox (id, payload, state) VALUES (?, ?, 'ready')
    ON CONFLICT(id) DO UPDATE SET payload = excluded.payload, state = 'ready' WHERE tool_outbox.state = 'dispatching'`);
  const pending = outbox.prepare(`SELECT id, payload FROM tool_outbox WHERE rejected_status IS NULL AND state = 'ready'
    ORDER BY rowid LIMIT 25`);
  const uncertainRows = outbox.prepare("SELECT id, payload FROM tool_outbox WHERE state = 'uncertain' ORDER BY rowid");
  const settle = outbox.prepare(`UPDATE tool_outbox SET payload = ?, state = 'ready', resolution = ?
    WHERE id = ? AND state = 'uncertain'`);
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
    async dispatch({ actionBytes, idempotencyKey, receipt }) {
      let upstream;
      try {
        upstream = await fetch(target, {
          method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(10_000),
          headers: { Authorization: 'Bearer ' + targetKey, 'Content-Type': 'application/json',
            'Idempotency-Key': idempotencyKey,
            // The tool can verify this signed claim receipt and refuse calls that bypass Canary.
            ...(receipt ? { 'Canary-Receipt': receipt } : {}) },
          body: actionBytes,
        });
        if (upstream.body) void upstream.body.cancel().catch(() => {});
      } catch {
        markUncertain.run(idempotencyKey);
        throw new GatewayError(502, 'Tool outcome is uncertain. Reconcile using the original attempt ID.');
      }
      if (!upstream.ok) throw new GatewayError(502, 'The tool returned a failure. Reconcile before any new attempt.');
    },
    beforeDispatch(intent) {
      intend.run(intent.id, JSON.stringify(intent));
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
      const payload = parseArguments(actionJson, 'Invalid tool JSON.');
      // The same payload rules apply to MCP tool calls as to /execute, before any admission.
      const violation = checkPayload(payload);
      if (violation) throw new GatewayError(422, 'Tool arguments violate the gateway payload rules: ' + violation + '.');
      await runtime.execute({ id, action, actionBytes: actionJson, approvalRef, runId, intent });
      return { id, status: 'forwarded', outcome: 'queued' };
    },
    requestApproval({ id, actionJson, blastRadius, rollbackPlan }) {
      if (!validAttemptId.test(id)) throw new GatewayError(400, 'Invalid attempt.');
      parseArguments(actionJson, 'Invalid tool JSON.');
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
      if (request.url === '/admin/outbox' || request.url === '/admin/reconcile') {
        const token = request.headers.authorization?.match(/^Bearer (.+)$/i)?.[1];
        if (!expectedAdmin || !token || !timingSafeEqual(digest(token), expectedAdmin)) {
          throw new GatewayError(401, 'Invalid gateway admin credential.');
        }
        if (request.method === 'GET' && request.url === '/admin/outbox') return send(200, status());
        if (request.method !== 'POST' || request.url !== '/admin/reconcile') throw new GatewayError(404, 'Route not found.');
        const bytes = await readBody(request, response, 'The reconciliation exceeds the gateway limit.');
        let body;
        try { body = JSON.parse(bytes.toString()); }
        catch { throw new GatewayError(400, 'Send a JSON body.'); }
        try { return send(200, resolve(body?.id, body?.outcome, body?.note)); }
        catch (error) { throw new GatewayError(error instanceof TypeError ? 400 : 404, error.message); }
      }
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
      const actionBytes = await readBody(request, response, 'Tool arguments exceed the gateway limit.');
      let payload;
      try {
        // Keep a byte-order mark in the text, where JSON.parse refuses it, rather than dropping it unseen.
        let text;
        try { text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(actionBytes); } catch { text = ''; }
        payload = parseArguments(text, 'Tool arguments must be a UTF-8 JSON object.');
      } catch (error) {
        if (mcpPath) return send(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Invalid JSON payload' } });
        throw error;
      }
      if (mcpPath) {
        const result = await mcp(payload);
        return send(result.status, result.body);
      }
      if (reviewPath) {
        parseArguments(typeof payload.actionJson === 'string' ? payload.actionJson : '', 'Review request is invalid.');
        const review = await canary.requestApproval({ id, deployment: scope.deployment, action,
          actionJson: payload.actionJson, blastRadius: payload.blastRadius, rollbackPlan: payload.rollbackPlan });
        return send(202, review);
      }
      const violation = checkPayload(payload);
      if (violation) throw new GatewayError(422, 'Tool arguments violate the gateway payload rules: ' + violation + '.');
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
  function status() {
    const count = sql => outbox.prepare(sql).get().count;
    return {
      pending: count("SELECT COUNT(*) AS count FROM tool_outbox WHERE state = 'ready' AND rejected_status IS NULL"),
      rejected: outbox.prepare('SELECT id, rejected_status FROM tool_outbox WHERE rejected_status IS NOT NULL ORDER BY rowid').all(),
      dispatching: count("SELECT COUNT(*) AS count FROM tool_outbox WHERE state = 'dispatching'"),
      uncertain: uncertain(),
    };
  }

  // Attempts whose downstream effect is unknown. They are never reported automatically.
  function uncertain() {
    return uncertainRows.all().map(row => ({ id: row.id, intent: JSON.parse(row.payload) }));
  }

  // Records an outcome confirmed out of band with the tool (for example, by idempotency key).
  function resolve(id, outcome, note) {
    if (!['succeeded', 'failed'].includes(outcome) || typeof note !== 'string' || !note.trim() || note.length > 2000) {
      throw new TypeError('Resolve with succeeded or failed and a nonempty reconciliation note.');
    }
    const row = uncertainRows.all().find(entry => entry.id === id);
    if (!row) throw new Error('No uncertain attempt has this ID.');
    const intent = JSON.parse(row.payload);
    settle.run(JSON.stringify({ ...intent, outcome }), note.trim(), id);
    void flush().catch(() => {});
    return { id, outcome };
  }

  return { server, flush, uncertain, resolve, status };
}
