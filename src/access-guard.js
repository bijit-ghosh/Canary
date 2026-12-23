// Access guard: protects Canary's own API from key guessing, floods and probing by a valid credential.
//
// - Failed authentication is counted per source address. A source that reaches the limit inside the window
//   is refused with 429 until its count decays, even if it then presents a valid key.
// - An optional per-credential request rate caps how hard one key can drive the API.
// - Refused requests (403) are counted per credential, so a key that keeps trying routes or deployments it is
//   not scoped for raises a monitoring signal.
//
// Counts are sliding-window estimates over fixed buckets: this bucket's count plus the previous bucket's,
// weighted by how much of it still overlaps the window. With the database store, every Canary process on one
// workspace shares the counters, so limits hold across servers behind a load balancer. Increments are atomic
// upserts. Counters are not journaled: an attacker must not be able to grow the evidence by failing requests,
// and rows older than two windows are pruned.

const KINDS = { auth: 'auth', deny: 'deny', limited: 'limited', rate: 'rate' };

function positive(value, fallback, name) {
  if (value === undefined || value === '') return fallback;
  const number = Number(value);
  if (!Number.isFinite(number) || number < 0) throw new Error(name + ' must be a non-negative number.');
  return number;
}

/** Counters in this process only. */
export function memoryCounterStore({ maxEntries = 50_000 } = {}) {
  const counts = new Map();
  const key = (kind, subject, start) => kind + '\u0000' + subject + '\u0000' + start;
  return {
    shared: false,
    add(kind, subject, start) {
      const id = key(kind, subject, start);
      const count = (counts.get(id) ?? 0) + 1;
      // Bounded: a spray of addresses evicts the oldest entries rather than exhausting memory.
      if (!counts.has(id) && counts.size >= maxEntries) counts.delete(counts.keys().next().value);
      counts.set(id, count);
      return count;
    },
    read(kind, subject, since) {
      const rows = [];
      for (const [id, count] of counts) {
        const [k, s, start] = id.split('\u0000');
        if (k === kind && s === subject && Number(start) >= since) rows.push({ start: Number(start), count });
      }
      return rows;
    },
    recent(kinds, since, limit) {
      const rows = [];
      for (const [id, count] of counts) {
        const [kind, subject, start] = id.split('\u0000');
        if (kinds.includes(kind) && Number(start) >= since) rows.push({ kind, subject, start: Number(start), count });
      }
      return rows.sort((a, b) => b.count - a.count).slice(0, limit);
    },
    prune(before) {
      for (const id of counts.keys()) if (Number(id.split('\u0000')[2]) < before) counts.delete(id);
    },
  };
}

/** Counters in Canary's database, shared by every process on the workspace (SQLite or PostgreSQL). */
export function databaseCounterStore({ db, sql }) {
  db.exec(`CREATE TABLE IF NOT EXISTS access_counters (
    kind TEXT NOT NULL, subject TEXT NOT NULL, start INTEGER NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (kind, subject, start))`);
  db.exec('CREATE INDEX IF NOT EXISTS access_counters_start ON access_counters (start)');
  return {
    shared: true,
    add(kind, subject, start) {
      return Number(sql(`INSERT INTO access_counters (kind, subject, start, count) VALUES (?, ?, ?, 1)
        ON CONFLICT (kind, subject, start) DO UPDATE SET count = access_counters.count + 1 RETURNING count`)
        .get(kind, subject, start).count);
    },
    read(kind, subject, since) {
      return sql('SELECT start, count FROM access_counters WHERE kind = ? AND subject = ? AND start >= ?')
        .all(kind, subject, since).map(row => ({ start: Number(row.start), count: Number(row.count) }));
    },
    recent(kinds, since, limit) {
      return sql(`SELECT kind, subject, start, count FROM access_counters WHERE kind IN (${kinds.map(() => '?').join(', ')})
        AND start >= ? ORDER BY count DESC LIMIT ?`).all(...kinds, since, limit)
        .map(row => ({ kind: row.kind, subject: row.subject, start: Number(row.start), count: Number(row.count) }));
    },
    prune(before) {
      sql('DELETE FROM access_counters WHERE start < ?').run(before);
    },
  };
}

export function accessGuard({ env = process.env, clock = () => Date.now(), store = memoryCounterStore() } = {}) {
  const windowMs = positive(env.CANARY_ACCESS_WINDOW_SECONDS, 600, 'CANARY_ACCESS_WINDOW_SECONDS') * 1000;
  const authFailureLimit = positive(env.CANARY_AUTH_FAILURE_LIMIT, 20, 'CANARY_AUTH_FAILURE_LIMIT');
  const ratePerMinute = positive(env.CANARY_RATE_LIMIT_PER_MINUTE, 0, 'CANARY_RATE_LIMIT_PER_MINUTE');
  const denialThreshold = positive(env.CANARY_DENIAL_ALERT_THRESHOLD, 10, 'CANARY_DENIAL_ALERT_THRESHOLD');
  const trustProxy = env.CANARY_TRUST_PROXY === '1';
  if (windowMs <= 0) throw new Error('CANARY_ACCESS_WINDOW_SECONDS must be positive.');
  const rateMs = 60_000;

  let lastPrune = 0;
  function maybePrune(now) {
    if (now - lastPrune < Math.min(windowMs, rateMs)) return;
    lastPrune = now;
    store.prune(now - 2 * Math.max(windowMs, rateMs));
  }
  const bucket = (now, size) => now - (now % size);
  /** This bucket's count plus the overlapping share of the previous one. */
  function estimate(rows, now, size) {
    const start = bucket(now, size);
    const current = rows.find(row => row.start === start)?.count ?? 0;
    const previous = rows.find(row => row.start === start - size)?.count ?? 0;
    return current + previous * (1 - (now - start) / size);
  }
  const untilRoll = (now, size) => Math.max(1, Math.ceil((bucket(now, size) + size - now) / 1000));
  const span = windowMs >= 60_000 ? Math.round(windowMs / 60_000) + ' minutes' : windowMs / 1000 + ' seconds';

  return {
    shared: store.shared,
    config: () => ({ windowSeconds: windowMs / 1000, authFailureLimit, ratePerMinute, denialThreshold, trustProxy,
      store: store.shared ? 'database' : 'memory' }),

    /** The address a request comes from. With CANARY_TRUST_PROXY=1, the address the one trusted proxy saw. */
    source(request) {
      const forwarded = request.headers['x-forwarded-for'];
      if (trustProxy && typeof forwarded === 'string' && forwarded.trim()) {
        return forwarded.split(',').at(-1).trim().slice(0, 64);
      }
      return request.socket?.remoteAddress ?? 'unknown';
    },

    /** Seconds to wait if this source has failed authentication too often, else 0. */
    throttled(source) {
      if (!authFailureLimit) return 0;
      const now = clock();
      const rows = store.read(KINDS.auth, source, bucket(now, windowMs) - windowMs);
      return estimate(rows, now, windowMs) >= authFailureLimit ? untilRoll(now, windowMs) : 0;
    },
    authFailed(source) {
      if (!authFailureLimit) return;
      const now = clock();
      maybePrune(now);
      store.add(KINDS.auth, source, bucket(now, windowMs));
    },

    /** Count one request against the credential's rate. Returns seconds to wait, or 0 when allowed. */
    take(credential) {
      if (!ratePerMinute) return 0;
      const now = clock();
      maybePrune(now);
      const start = bucket(now, rateMs);
      // The atomic increment comes first, so concurrent processes cannot both slip under the limit.
      const current = store.add(KINDS.rate, credential, start);
      const previous = store.read(KINDS.rate, credential, start - rateMs).find(row => row.start === start - rateMs)?.count ?? 0;
      if (current + previous * (1 - (now - start) / rateMs) <= ratePerMinute) return 0;
      store.add(KINDS.limited, credential, bucket(now, windowMs));
      return untilRoll(now, rateMs);
    },

    denied(credential) {
      const now = clock();
      maybePrune(now);
      store.add(KINDS.deny, credential, bucket(now, windowMs));
    },

    /** Monitoring signals for the workspace, from every process sharing the store. */
    signals() {
      const now = clock();
      const rows = store.recent([KINDS.auth, KINDS.deny, KINDS.limited], bucket(now, windowMs) - windowMs, 500);
      const grouped = new Map();
      for (const row of rows) {
        const id = row.kind + '\u0000' + row.subject;
        if (!grouped.has(id)) grouped.set(id, { kind: row.kind, subject: row.subject, rows: [] });
        grouped.get(id).rows.push(row);
      }
      const out = [];
      for (const { kind, subject, rows: own } of grouped.values()) {
        const count = Math.round(estimate(own, now, windowMs));
        if (kind === KINDS.auth && authFailureLimit && count >= authFailureLimit) {
          out.push({ kind: 'auth_failures', subject, severity: 'high', count,
            detail: `About ${count} failed sign-ins in the last ${span}. Requests from this source are refused until the count decays.` });
        } else if (kind === KINDS.deny && denialThreshold && count >= denialThreshold) {
          out.push({ kind: 'access_denials', subject, severity: 'high', count,
            detail: `About ${count} requests refused for a route or deployment this credential is not scoped for, in the last ${span}.` });
        } else if (kind === KINDS.limited && count >= 1) {
          out.push({ kind: 'rate_limited', subject, severity: 'medium', count,
            detail: `About ${count} requests refused for exceeding ${ratePerMinute} per minute, in the last ${span}.` });
        }
      }
      return out;
    },
  };
}
