import { randomBytes, timingSafeEqual, createHash } from 'node:crypto';

// Operational telemetry: Prometheus text metrics and optional OpenTelemetry trace export (OTLP over
// HTTP with JSON encoding), with no dependencies. Telemetry never carries action bytes, approval
// references, credentials or free text supplied by callers; labels and attributes are restricted to
// route names, decisions, deployment names, action names and reason text chosen by Canary.

const buckets = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5];
const traceparentPattern = /^00-([a-f0-9]{32})-([a-f0-9]{16})-([a-f0-9]{2})$/;
const escapeLabel = value => String(value).replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/"/g, '\\"');
const labelText = labels => {
  const entries = Object.entries(labels);
  return entries.length ? '{' + entries.map(([key, value]) => key + '="' + escapeLabel(value) + '"').join(',') + '}' : '';
};

/** Collapse paths with identifiers so metric labels stay bounded. */
export function routeLabel(method, path) {
  const known = path.replace(/^\/api\/(gates|agent-runs|approval-requests|incidents|interpretability\/experiments)\/[^/]+(\/explanation|\/evidence)?$/,
    (match, prefix, suffix) => '/api/' + prefix + '/{id}' + (suffix ?? ''));
  return method + ' ' + (/^\/(api\/[a-z/{}-]*|healthz|metrics)?$/.test(known) && known.length <= 60 ? known : 'other');
}

/**
 * A last check on what leaves Canary in telemetry and logs. Labels and attributes are already restricted to
 * Canary-written values; this catches a mistake in that restriction. A value is withheld when it contains a
 * configured secret, a receipt, a bearer token, a private key, or any token that is a Canary key (checked by
 * digest, so named credentials are caught without Canary knowing them).
 */
export function createLeakGuard({ env = process.env, isKey = () => false } = {}) {
  const secrets = new Set();
  for (const [name, value] of Object.entries(env)) {
    if (/(KEY|TOKEN|SECRET|PASSWORD)$/.test(name) && typeof value === 'string' && value.length >= 12) secrets.add(value);
  }
  for (const name of ['CANARY_DATABASE_URL', 'DATABASE_URL']) {
    try { const password = decodeURIComponent(new URL(env[name]).password); if (password.length >= 8) secrets.add(password); } catch {}
  }
  for (const pair of (env.OTEL_EXPORTER_OTLP_HEADERS ?? '').split(',')) {
    const value = pair.slice(pair.indexOf('=') + 1).trim();
    if (pair.includes('=') && value.length >= 8) secrets.add(value);
  }
  const shapes = /canary-receipt\.v1\.|\bBearer\s+\S|-----BEGIN [A-Z ]*PRIVATE KEY-----/i;
  let withheld = 0;
  function leaks(value) {
    const text = String(value);
    if (shapes.test(text)) return true;
    for (const secret of secrets) if (text.includes(secret)) return true;
    return text.split(/[\s"',;=&?<>()[\]{}]+/).some(token => token.length >= 16 && token.length <= 512 && isKey(token));
  }
  return {
    leaks,
    /** The value, or a placeholder when it would leak a credential. */
    clean(value) {
      if (typeof value !== 'string' || !leaks(value)) return value;
      withheld += 1;
      return '[withheld]';
    },
    withheld: () => withheld,
  };
}

export function createTelemetry({ env = process.env, sql, now = () => Date.now(), fetchImpl = fetch, guard = createLeakGuard({ env }) } = {}) {
  const counters = new Map();
  const histograms = new Map();
  const metricsKey = env.CANARY_METRICS_KEY ? createHash('sha256').update(env.CANARY_METRICS_KEY).digest() : null;
  if (env.CANARY_METRICS_KEY && env.CANARY_METRICS_KEY.length < 24) throw new Error('CANARY_METRICS_KEY must be at least 24 characters.');

  function count(name, labels, value = 1) {
    const key = name + labelText(labels);
    counters.set(key, { name, labels, value: (counters.get(key)?.value ?? 0) + value });
  }

  function observe(name, labels, seconds) {
    const key = name + labelText(labels);
    const histogram = histograms.get(key) ?? { name, labels, counts: buckets.map(() => 0), sum: 0, count: 0 };
    buckets.forEach((bound, index) => { if (seconds <= bound) histogram.counts[index] += 1; });
    histogram.sum += seconds;
    histogram.count += 1;
    histograms.set(key, histogram);
  }

  // --- OpenTelemetry trace export -------------------------------------------------------------
  const endpoint = env.CANARY_OTLP_TRACES_ENDPOINT ?? (env.OTEL_EXPORTER_OTLP_ENDPOINT
    ? env.OTEL_EXPORTER_OTLP_ENDPOINT.replace(/\/$/, '') + '/v1/traces' : null);
  if (endpoint) {
    const target = new URL(endpoint);
    if (!['http:', 'https:'].includes(target.protocol) || target.username || target.password) {
      throw new Error('Set the OTLP traces endpoint to an HTTP or HTTPS URL without credentials.');
    }
  }
  // OTEL_EXPORTER_OTLP_HEADERS: comma-separated key=value pairs, as in the OpenTelemetry specification.
  const exportHeaders = Object.fromEntries((env.OTEL_EXPORTER_OTLP_HEADERS ?? '').split(',').filter(Boolean).map(pair => {
    const index = pair.indexOf('=');
    return [decodeURIComponent(pair.slice(0, index).trim()), decodeURIComponent(pair.slice(index + 1).trim())];
  }));
  const serviceName = env.OTEL_SERVICE_NAME ?? 'canary';
  const pending = [];
  let flushing = null;
  let exportFailures = 0;

  function parseTraceparent(header) {
    const match = typeof header === 'string' ? traceparentPattern.exec(header.trim()) : null;
    if (!match || /^0+$/.test(match[1]) || /^0+$/.test(match[2])) return null;
    return { traceId: match[1], parentSpanId: match[2], flags: match[3] };
  }

  function attribute(key, value) {
    if (value === undefined || value === null) return null;
    return { key, value: typeof value === 'number' ? { intValue: String(value) }
      : typeof value === 'boolean' ? { boolValue: value } : { stringValue: guard.clean(String(value)).slice(0, 200) } };
  }

  /** Start a span for one request. Returns the span context so the response can carry traceparent. */
  function startSpan(name, traceparent) {
    const parent = parseTraceparent(traceparent);
    return { name, traceId: parent?.traceId ?? randomBytes(16).toString('hex'), spanId: randomBytes(8).toString('hex'),
      parentSpanId: parent?.parentSpanId, startNs: BigInt(now()) * 1_000_000n, attributes: [] };
  }

  function endSpan(span, attributes, error) {
    if (!endpoint) return;
    const span_ = {
      traceId: span.traceId, spanId: span.spanId, ...(span.parentSpanId ? { parentSpanId: span.parentSpanId } : {}),
      name: span.name, kind: 2, startTimeUnixNano: span.startNs.toString(), endTimeUnixNano: (BigInt(now()) * 1_000_000n).toString(),
      attributes: Object.entries(attributes).map(([key, value]) => attribute(key, value)).filter(Boolean),
      status: error ? { code: 2, message: guard.clean(String(error)).slice(0, 200) } : { code: 1 },
    };
    pending.push(span_);
    if (pending.length > 2_000) pending.splice(0, pending.length - 2_000);
    if (pending.length >= 100) void flush();
  }

  async function flush() {
    if (!endpoint || !pending.length) return;
    if (flushing) return flushing;
    const spans = pending.splice(0, 500);
    flushing = (async () => {
      try {
        const response = await fetchImpl(endpoint, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5_000),
          headers: { 'Content-Type': 'application/json', ...exportHeaders },
          body: JSON.stringify({ resourceSpans: [{
            resource: { attributes: [attribute('service.name', serviceName)] },
            scopeSpans: [{ scope: { name: 'canary', version: '1' }, spans }] }] }) });
        await response.arrayBuffer().catch(() => {});
        if (!response.ok) throw new Error('HTTP ' + response.status);
      } catch {
        exportFailures += 1;
        count('canary_trace_export_failures_total', {});
      } finally {
        flushing = null;
      }
    })();
    return flushing;
  }
  const timer = endpoint ? setInterval(() => void flush(), 2_000) : null;
  timer?.unref();

  // --- Prometheus exposition ------------------------------------------------------------------
  function authorizedScrape(authorization) {
    if (!metricsKey) return false;
    const token = authorization?.match(/^Bearer (.+)$/i)?.[1];
    return Boolean(token) && timingSafeEqual(createHash('sha256').update(token).digest(), metricsKey);
  }

  function render() {
    if (guard.withheld()) counters.set('canary_telemetry_withheld_total', { name: 'canary_telemetry_withheld_total', labels: {}, value: guard.withheld() });
    const lines = [];
    const help = new Map([
      ['canary_http_requests_total', ['counter', 'HTTP requests by route and status class.']],
      ['canary_telemetry_withheld_total', ['counter', 'Telemetry and log values withheld because they contained a credential or receipt.']],
      ['canary_http_request_duration_seconds', ['histogram', 'HTTP request duration by route.']],
      ['canary_admission_decisions_total', ['counter', 'Gate, claim and admission decisions by route, deployment and decision.']],
      ['canary_outcomes_total', ['counter', 'Reported action outcomes by assessment result.']],
      ['canary_trace_export_failures_total', ['counter', 'Failed OTLP trace export batches.']],
      ['canary_access_refusals_total', ['counter', 'Requests refused by the access guard, by reason.']],
    ]);
    const byName = new Map();
    for (const entry of [...counters.values(), ...histograms.values()]) {
      if (!byName.has(entry.name)) byName.set(entry.name, []);
      byName.get(entry.name).push(entry);
    }
    for (const [name, entries] of [...byName].sort(([a], [b]) => a.localeCompare(b))) {
      const [type, text] = help.get(name) ?? ['counter', name];
      lines.push('# HELP ' + name + ' ' + text, '# TYPE ' + name + ' ' + type);
      for (const entry of entries) {
        if (type !== 'histogram') { lines.push(name + labelText(entry.labels) + ' ' + entry.value); continue; }
        buckets.forEach((bound, index) => lines.push(name + '_bucket' + labelText({ ...entry.labels, le: bound }) + ' ' + entry.counts[index]));
        lines.push(name + '_bucket' + labelText({ ...entry.labels, le: '+Inf' }) + ' ' + entry.count);
        lines.push(name + '_sum' + labelText(entry.labels) + ' ' + Number(entry.sum.toFixed(6)));
        lines.push(name + '_count' + labelText(entry.labels) + ' ' + entry.count);
      }
    }
    const gauge = (name, text, value) => lines.push('# HELP ' + name + ' ' + text, '# TYPE ' + name + ' gauge', name + ' ' + value);
    gauge('canary_journal_entries', 'Entries in the hash-chained journal.', sql('SELECT COUNT(*) AS n FROM journal').get().n);
    gauge('canary_incidents_active', 'Open or contained incidents.',
      sql("SELECT COUNT(*) AS n FROM safety_incidents WHERE status IN ('open', 'contained')").get().n);
    gauge('canary_agent_runs_open', 'Open agent runs, delegated runs included.',
      sql('SELECT COUNT(*) AS n FROM agent_runs WHERE closed_at IS NULL').get().n);
    gauge('canary_trace_export_enabled', 'Whether OTLP trace export is configured.', endpoint ? 1 : 0);
    return lines.join('\n') + '\n';
  }

  return { count, observe, startSpan, endSpan, flush, render, authorizedScrape, parseTraceparent,
    get exportFailures() { return exportFailures; }, tracing: Boolean(endpoint), close: () => clearInterval(timer) };
}
