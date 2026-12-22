// Worker side of the synchronous PostgreSQL bridge: owns one connection, translates SQLite-dialect
// statements, and answers one request at a time. See postgres.js.
import { workerData } from 'node:worker_threads';
import { connectPostgres, parseConnectionString } from './pg-wire.js';
import { compatibilitySql, splitStatements, startupLockKey, translateStatement } from './dialect.js';

const { url, schema, disposable, port, signal } = workerData;
const ownerLockSpace = 7243;
const quoted = '"' + schema.replaceAll('"', '""') + '"';
let db;
const translations = new Map();
const columns = new Map();
let inTransaction = false;
// After a statement fails inside a transaction, PostgreSQL has aborted it; refuse everything but
// ROLLBACK so later statements cannot run outside the transaction (and its write lock).
let aborted = false;

async function columnsOf(table) {
  if (!columns.has(table)) {
    const rows = await db.query(`SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema()
      AND table_name = $1 AND column_name <> 'rowid' ORDER BY ordinal_position`, [table]);
    if (!rows.length) throw new Error('Table ' + table + ' does not exist.');
    columns.set(table, rows.map(row => row.column_name));
  }
  return columns.get(table);
}

async function translate(statement) {
  if (!translations.has(statement)) translations.set(statement, await translateStatement(statement, columnsOf));
  return translations.get(statement);
}

async function setup(first) {
  db = await connectPostgres(parseConnectionString(url));
  if (!first) {
    // Reconnected after a lost connection: the startup lock was released long ago.
    if (disposable) await db.query('SELECT pg_advisory_lock($1, hashtext($2))', [ownerLockSpace, schema]);
    await db.exec(`SET search_path TO ${quoted}`);
    return;
  }
  // Startup DDL from several processes is serialized by a session lock held until the server
  // finishes its migrations (releaseStartupLock).
  await db.exec(`SELECT pg_advisory_lock(${startupLockKey})`);
  if (disposable) {
    // A disposable demo schema is owned by this session's advisory lock. Schemas whose owning
    // session has ended (a process that exited without closing) are swept here.
    await db.query('SELECT pg_advisory_lock($1, hashtext($2))', [ownerLockSpace, schema]);
    const candidates = await db.query(`SELECT nspname FROM pg_namespace WHERE nspname LIKE 'canary\\_demo\\_%' AND nspname <> $1`, [schema]);
    for (const { nspname } of candidates) {
      // Each drop is its own transaction: one transaction dropping many schemas runs out of locks.
      const [{ free }] = await db.query('SELECT pg_try_advisory_lock($1, hashtext($2)) AS free', [ownerLockSpace, nspname]);
      if (!free) continue;
      await db.exec('DROP SCHEMA IF EXISTS "' + nspname + '" CASCADE').catch(() => {});
      await db.query('SELECT pg_advisory_unlock($1, hashtext($2))', [ownerLockSpace, nspname]);
    }
  }
  await db.exec(`CREATE SCHEMA IF NOT EXISTS ${quoted}; SET search_path TO ${quoted}`);
  await db.exec(compatibilitySql);
}
let ready = setup(true);
let started = false;
ready.then(() => { started = true; }, () => {});

// Wait for the connection. After the first successful start, a failed reconnect (the database was
// still restarting) is retried at the next request rather than failing every request from then on.
async function connected() {
  try {
    await ready;
  } catch (error) {
    if (!started) throw error;
    ready = setup(false);
    await ready;
  }
}

// Errors that mean the database cannot be reached right now, rather than that a statement failed:
// network failures, server shutdown or startup (SQLSTATE 57P01-57P03) and connection exceptions (08).
const networkCodes = new Set(['ECONNREFUSED', 'ECONNRESET', 'EPIPE', 'ETIMEDOUT', 'EHOSTUNREACH', 'ENOTFOUND', 'EAI_AGAIN']);
const unavailable = error => Boolean(db?.broken) || networkCodes.has(error.code) || /^(08|57P0[1-3])/.test(error.code ?? '') ||
  /PostgreSQL connection (closed|was lost)/.test(error.message);

const isRollback = request => request.op === 'exec' && /^\s*ROLLBACK\s*$/i.test(request.sql);

async function handle(request) {
  await connected();
  if (aborted && request.op !== 'close') {
    if (!isRollback(request)) throw new Error('The transaction was aborted by an earlier error; roll it back first.');
    aborted = false;
    return null;
  }
  if (db.broken && request.op !== 'close') {
    // The connection was lost (a PostgreSQL restart or failover). A transaction in progress is
    // gone with it, so fail its remaining statements; reconnect at the next statement outside one.
    if (inTransaction && !isRollback(request)) {
      throw new Error('The PostgreSQL connection was lost during a transaction.');
    }
    inTransaction = false;
    if (isRollback(request)) return null;
    ready = setup(false);
    await connected();
  }
  if (request.op === 'exec') {
    const parts = [];
    for (const statement of splitStatements(request.sql)) {
      const translated = await translate(statement);
      if (!translated) continue;
      if (translated.kind === 'begin') inTransaction = true;
      if (translated.kind === 'end') inTransaction = false;
      if (translated.kind === 'ddl') { columns.clear(); translations.clear(); }
      parts.push(translated.sql);
    }
    if (parts.length) await db.exec(parts.join(';\n'));
    return null;
  }
  if (request.op === 'query') {
    const translated = await translate(request.sql);
    if (!translated) return request.mode === 'all' ? [] : request.mode === 'get' ? undefined : { changes: 0 };
    if (translated.kind === 'ddl') { columns.clear(); translations.clear(); }
    let rows;
    try {
      rows = await db.query(translated.sql, request.params);
    } catch (error) {
      if (!db.broken) throw error;
      if (inTransaction) throw new Error('The PostgreSQL connection was lost during a transaction.');
      // Outside a transaction a read can be repeated on a new connection. A write cannot: whether
      // it committed before the connection dropped is unknown, so the caller sees the error.
      if (translated.kind !== 'read') throw error;
      ready = setup(false);
      await connected();
      rows = await db.query(translated.sql, request.params);
    }
    if (request.mode === 'get') return rows[0];
    if (request.mode === 'all') return Array.from(rows);
    return { changes: rows.changes };
  }
  if (request.op === 'release') {
    await db.exec(`SELECT pg_advisory_unlock(${startupLockKey})`);
    return null;
  }
  if (request.op === 'close') {
    await db.close();
    return null;
  }
  throw new Error('Unknown storage operation.');
}

port.on('message', async request => {
  let reply;
  try {
    reply = { ok: await handle(request) };
  } catch (error) {
    // A failed statement aborts a PostgreSQL transaction; roll back now so the connection's locks
    // are released, and refuse further statements until the caller's ROLLBACK.
    if (inTransaction && request.op !== 'close') {
      inTransaction = false;
      if (!db.broken) await db.exec('ROLLBACK').catch(() => {});
      // A failed BEGIN leaves nothing for the caller to roll back.
      aborted = !isRollback(request) && !(request.op === 'exec' && /^\s*BEGIN\b/i.test(request.sql));
    }
    reply = { error: { message: error.message, code: error.code, unavailable: unavailable(error) } };
  }
  port.postMessage({ ...reply, id: request.id });
  Atomics.add(signal, 0, 1);
  Atomics.notify(signal, 0);
});
