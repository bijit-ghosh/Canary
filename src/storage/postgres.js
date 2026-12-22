import { MessageChannel, receiveMessageOnPort, Worker } from 'node:worker_threads';

// A synchronous PostgreSQL handle with the subset of the node:sqlite DatabaseSync API that Canary
// uses (exec, prepare().get/all/run, close). Canary's modules are synchronous, so the connection
// lives in a worker thread and each call blocks this thread until the worker answers, as a SQLite
// call blocks on disk. Writers serialize on a PostgreSQL advisory lock taken by BEGIN, which keeps
// SQLite's single-writer guarantees (one claim per attempt, one journal chain) across hosts.

export function openPostgres({ url, schema = 'public', disposable = false, timeoutMs = 30_000 }) {
  if (!/^[A-Za-z_][A-Za-z0-9_]{0,62}$/.test(schema)) throw new Error('CANARY_DATABASE_SCHEMA must be a plain identifier.');
  const signal = new Int32Array(new SharedArrayBuffer(4));
  const { port1, port2 } = new MessageChannel();
  const worker = new Worker(new URL('./pg-worker.js', import.meta.url), {
    workerData: { url, schema, disposable, port: port2, signal }, transferList: [port2],
    // The worker needs no Node flags, and several process-level ones (--input-type, --secure-heap
    // and others) are refused in workers, so start it with none.
    execArgv: [] });
  worker.unref();
  port1.unref();
  let closed = false;
  let failure = null;
  worker.once('error', error => { failure = error; });

  // The worker posts each reply, then increments the shared counter and wakes this thread. A wake-up
  // is only a hint: the increment for one reply can land after this thread has already read that
  // reply and sent the next request, so a wake-up never implies a reply. Poll the port, wait on the
  // counter value last seen, and match replies to requests by id.
  let nextId = 0;
  function call(request) {
    if (closed) throw new Error('The database is closed.');
    if (failure) throw failure;
    const id = ++nextId;
    let seen = Atomics.load(signal, 0);
    port1.postMessage({ ...request, id });
    const deadline = performance.now() + timeoutMs;
    let reply;
    for (;;) {
      const received = receiveMessageOnPort(port1);
      if (received) {
        if (received.message.id === id) { reply = received.message; break; }
        continue; // A reply to an earlier request that timed out.
      }
      if (failure) throw failure;
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw Object.assign(new Error('PostgreSQL did not answer within ' + timeoutMs + ' ms.'), { unavailable: true });
      Atomics.wait(signal, 0, seen, remaining);
      seen = Atomics.load(signal, 0);
    }
    if (reply.error) throw Object.assign(new Error(reply.error.message), { code: reply.error.code, unavailable: reply.error.unavailable });
    return reply.ok;
  }

  // Inside a transaction, which holds the global write lock, no other Canary process can write, so
  // an identical SELECT run again returns the same rows unless this transaction has since written
  // to a table it reads. Admission evaluates the same policy rows several times; answering repeats
  // from this cache removes their round trips. A write drops the cached reads that name its table
  // (Canary's schema has no triggers or cascades); any other statement, COMMIT and ROLLBACK clear it.
  let transactionReads = null;
  const cacheable = sql => /^\s*SELECT\b/i.test(sql) && !/\bpg_/i.test(sql);
  const writtenTable = sql => /^\s*(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE|DELETE\s+FROM)\s+([A-Za-z_][A-Za-z0-9_]*)/i.exec(sql)?.[1];
  function query(sql, params, mode) {
    if (!transactionReads || !cacheable(sql)) {
      if (transactionReads) {
        const table = writtenTable(sql);
        if (!table) transactionReads.clear();
        else {
          const mentions = new RegExp('\\b' + table + '\\b', 'i');
          for (const [key, entry] of transactionReads) if (mentions.test(entry.sql)) transactionReads.delete(key);
        }
      }
      return call({ op: 'query', sql, params, mode });
    }
    const key = mode + '\u0000' + sql + '\u0000' + JSON.stringify(params);
    if (!transactionReads.has(key)) transactionReads.set(key, { sql, result: call({ op: 'query', sql, params, mode }) });
    return structuredClone(transactionReads.get(key).result);
  }

  return {
    kind: 'postgres',
    exec: sql => {
      transactionReads = null;
      call({ op: 'exec', sql });
      if (/^\s*BEGIN\b/i.test(sql)) transactionReads = new Map();
    },
    prepare: sql => ({
      get: (...params) => query(sql, params, 'get'),
      all: (...params) => query(sql, params, 'all'),
      run: (...params) => query(sql, params, 'run'),
    }),
    /** Let other starting processes run their migrations. Call once this process has finished its own. */
    releaseStartupLock: () => { call({ op: 'release' }); },
    close() {
      if (closed) return;
      try { call({ op: 'close' }); } finally { closed = true; void worker.terminate(); }
    },
  };
}
