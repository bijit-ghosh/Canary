// Access guard: protects Canary's own API from key guessing, floods and probing by a valid credential.
//
// - Failed authentication is counted per source address. A source that reaches the limit inside the window
//   is refused with 429 until its oldest failure ages out, even if it then presents a valid key.
// - An optional per-credential request rate (token bucket) caps how hard one key can drive the API.
// - Refused requests (403) are counted per credential, so a key that keeps trying routes or deployments it is
//   not scoped for raises a monitoring signal.
//
// State is in memory and per process. Behind a load balancer each instance enforces its own limits, so the
// effective limit is the per-instance limit times the instance count. Nothing here is journaled: an attacker
// must not be able to grow the journal by failing requests.

const MAX_TRACKED = 10_000;

function positive(value, fallback, name) {
  if (value === undefined || value === '') return fallback;
  const number = Number(value);
  if (!Number.isFinite(number) || number < 0) throw new Error(name + ' must be a non-negative number.');
  return number;
}

export function accessGuard({ env = process.env, clock = () => Date.now() } = {}) {
  const windowMs = positive(env.CANARY_ACCESS_WINDOW_SECONDS, 600, 'CANARY_ACCESS_WINDOW_SECONDS') * 1000;
  const authFailureLimit = positive(env.CANARY_AUTH_FAILURE_LIMIT, 20, 'CANARY_AUTH_FAILURE_LIMIT');
  const ratePerMinute = positive(env.CANARY_RATE_LIMIT_PER_MINUTE, 0, 'CANARY_RATE_LIMIT_PER_MINUTE');
  const denialThreshold = positive(env.CANARY_DENIAL_ALERT_THRESHOLD, 10, 'CANARY_DENIAL_ALERT_THRESHOLD');
  const trustProxy = env.CANARY_TRUST_PROXY === '1';
  if (windowMs <= 0) throw new Error('CANARY_ACCESS_WINDOW_SECONDS must be positive.');

  const failures = new Map(); // source -> timestamps
  const denials = new Map(); // credential -> timestamps
  const limited = new Map(); // credential -> timestamps
  const buckets = new Map(); // credential -> { tokens, at }

  function prune(map, now) {
    for (const [key, times] of map) {
      while (times.length && times[0] <= now - windowMs) times.shift();
      if (!times.length) map.delete(key);
    }
  }
  function note(map, key, cap) {
    const now = clock();
    let times = map.get(key);
    if (!times) {
      if (map.size >= MAX_TRACKED) prune(map, now);
      // Still full: forget the entry seen least recently, so a spray of addresses cannot exhaust memory.
      if (map.size >= MAX_TRACKED) map.delete(map.keys().next().value);
      times = [];
    } else {
      map.delete(key);
    }
    map.set(key, times);
    times.push(now);
    while (times.length > cap) times.shift();
  }
  function recent(map, key) {
    const now = clock();
    const times = map.get(key) ?? [];
    while (times.length && times[0] <= now - windowMs) times.shift();
    return times;
  }
  const retry = since => Math.max(1, Math.ceil((since + windowMs - clock()) / 1000));

  return {
    config: () => ({ windowSeconds: windowMs / 1000, authFailureLimit, ratePerMinute, denialThreshold, trustProxy }),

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
      const times = recent(failures, source);
      return times.length >= authFailureLimit ? retry(times[times.length - authFailureLimit]) : 0;
    },
    authFailed(source) {
      if (authFailureLimit) note(failures, source, authFailureLimit);
    },

    /** Take one request from the credential's budget. Returns seconds to wait, or 0 when allowed. */
    take(credential) {
      if (!ratePerMinute) return 0;
      const now = clock();
      const bucket = buckets.get(credential) ?? { tokens: ratePerMinute, at: now };
      bucket.tokens = Math.min(ratePerMinute, bucket.tokens + (now - bucket.at) * ratePerMinute / 60_000);
      bucket.at = now;
      if (buckets.size >= MAX_TRACKED && !buckets.has(credential)) buckets.delete(buckets.keys().next().value);
      buckets.set(credential, bucket);
      if (bucket.tokens >= 1) {
        bucket.tokens -= 1;
        return 0;
      }
      note(limited, credential, 10_000);
      return Math.max(1, Math.ceil((1 - bucket.tokens) * 60 / ratePerMinute));
    },

    denied(credential) {
      note(denials, credential, Math.max(denialThreshold, 1) * 10);
    },

    /** Monitoring signals for the workspace, newest window only. */
    signals() {
      const now = clock();
      for (const map of [failures, denials, limited]) prune(map, now);
      const minutes = Math.round(windowMs / 60_000);
      const span = minutes >= 1 ? minutes + ' minutes' : windowMs / 1000 + ' seconds';
      const out = [];
      for (const [source, times] of failures) {
        if (authFailureLimit && times.length >= authFailureLimit) {
          out.push({ kind: 'auth_failures', subject: source, severity: 'high', count: times.length,
            detail: `${times.length} failed sign-ins in the last ${span}. Requests from this source are refused until they age out.` });
        }
      }
      for (const [credential, times] of denials) {
        if (denialThreshold && times.length >= denialThreshold) {
          out.push({ kind: 'access_denials', subject: credential, severity: 'high', count: times.length,
            detail: `${times.length} requests refused for a route or deployment this credential is not scoped for, in the last ${span}.` });
        }
      }
      for (const [credential, times] of limited) {
        out.push({ kind: 'rate_limited', subject: credential, severity: 'medium', count: times.length,
          detail: `${times.length} requests refused for exceeding ${ratePerMinute} per minute, in the last ${span}.` });
      }
      return out;
    },
  };
}
