import { createHash } from 'node:crypto';

// The enterprise perimeter: the systems an agent can act on, and evidence that each one is reachable
// only through Canary. A system is registered by an operator with the actions it serves and how it
// enforces the boundary: it verifies Canary receipts itself, or it sits behind the credential-holding
// gateway. A verifier then submits a boundary-probe report, run from where the agent runs, showing
// that direct calls are refused. Canary reports each system as enforced, unverified, open or outside,
// and lists actions that cross the perimeter for no registered system.
//
// The perimeter is evidence, not authority: it never changes an admission decision. A pass for a system
// that accepts direct calls protects nothing, so an open system is a finding to fix at the tool.

const kinds = ['tool', 'mcp', 'saas', 'database', 'workflow', 'other'];
const enforcements = ['receipt', 'gateway', 'none'];
const hexDigest = /^[a-f0-9]{64}$/;
const isoInstant = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,3})?Z$/;

export function enterprisePerimeter({ db, sql, field, fail, now, record, probeMaxAgeHours = 168, observedDays = 30 }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS perimeter_systems (
      system TEXT NOT NULL, version INTEGER NOT NULL, kind TEXT NOT NULL, owner TEXT NOT NULL,
      enforcement TEXT NOT NULL, endpoint TEXT, actions TEXT NOT NULL, description TEXT NOT NULL,
      registered_at TEXT NOT NULL, PRIMARY KEY (system, version)
    );
    CREATE TABLE IF NOT EXISTS perimeter_probes (
      id INTEGER PRIMARY KEY, system TEXT NOT NULL, system_version INTEGER NOT NULL, target TEXT NOT NULL,
      attempts INTEGER NOT NULL, accepted TEXT NOT NULL, with_tool_credential INTEGER NOT NULL,
      probed_at TEXT NOT NULL, report_sha256 TEXT NOT NULL, submitted_at TEXT NOT NULL,
      UNIQUE (system, report_sha256)
    );
    CREATE INDEX IF NOT EXISTS perimeter_probes_system ON perimeter_probes(system, system_version);
  `);

  // Actions seen since a time. SQLite steps from one distinct action to the next through an index and counts each
  // action's range there, so it never reads the gate rows: there are few actions and many gates. PostgreSQL cannot
  // answer from an index on an expression alone, and one pass over the table is faster there.
  const stepActions = db.kind !== 'postgres';
  if (stepActions) {
    db.exec("CREATE INDEX IF NOT EXISTS gates_action_reporting ON gates(json_extract(request, '$.action'), at)");
  }
  const observedActions = stepActions ? `
    WITH RECURSIVE seen(action) AS (
      SELECT MIN(json_extract(request, '$.action')) FROM gates
      UNION ALL SELECT (SELECT MIN(json_extract(request, '$.action')) FROM gates
        WHERE json_extract(request, '$.action') > seen.action) FROM seen WHERE seen.action IS NOT NULL
    )
    SELECT action,
      (SELECT COUNT(*) FROM gates WHERE json_extract(request, '$.action') = seen.action AND at >= ?) AS gates,
      (SELECT MAX(at) FROM gates WHERE json_extract(request, '$.action') = seen.action AND at >= ?) AS last_at
    FROM seen WHERE action IS NOT NULL` : `
    SELECT json_extract(request, '$.action') AS action, COUNT(*) AS gates, MAX(at) AS last_at
    FROM gates WHERE at >= ? GROUP BY json_extract(request, '$.action') ORDER BY action`;

  const latest = system => sql('SELECT * FROM perimeter_systems WHERE system = ? ORDER BY version DESC LIMIT 1').get(system);
  const current = () => sql(`SELECT * FROM perimeter_systems AS outer_system
    WHERE version = (SELECT MAX(version) FROM perimeter_systems WHERE system = outer_system.system) ORDER BY system`).all();

  // Operator: add a system to the perimeter, or publish a new version of it.
  function register(body) {
    const system = field(body, 'system');
    const kind = field(body, 'kind');
    if (!kinds.includes(kind)) fail(400, 'kind must be one of ' + kinds.join(', ') + '.');
    const owner = field(body, 'owner');
    const enforcement = field(body, 'enforcement');
    if (!enforcements.includes(enforcement)) fail(400, 'enforcement must be receipt, gateway, or none.');
    let endpoint = null;
    if (body.endpoint != null) {
      endpoint = field(body, 'endpoint', 500);
      let parsed;
      try { parsed = new URL(endpoint); } catch { fail(400, 'endpoint must be an absolute URL.'); }
      if (!['http:', 'https:'].includes(parsed.protocol)) fail(400, 'endpoint must be an HTTP or HTTPS URL.');
      if (parsed.username || parsed.password || parsed.search || parsed.hash) {
        fail(400, 'endpoint must not carry credentials, a query, or a fragment.');
      }
      endpoint = parsed.origin + parsed.pathname;
    }
    if (!Array.isArray(body.actions) || !body.actions.length || body.actions.length > 100) {
      fail(400, 'actions must list 1 to 100 actions the system serves.');
    }
    const actions = [...new Set(body.actions.map(action => field({ action }, 'action')))].sort();
    const description = body.description == null ? '' : field(body, 'description', 500);
    if (!Number.isSafeInteger(body.expectedVersion) || body.expectedVersion < 0) {
      fail(400, 'expectedVersion must be the current system version, or 0 for a new system.');
    }
    const prior = latest(system);
    if ((prior?.version ?? 0) !== body.expectedVersion) fail(409, 'System version conflict; read the perimeter first.');
    const row = sql('INSERT INTO perimeter_systems VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(system, body.expectedVersion + 1, kind, owner, enforcement, endpoint, JSON.stringify(actions), description, now());
    record('operator', 'perimeter.system.registered', row);
    return present(row);
  }

  // Verifier: a boundary-probe report (scripts/boundary-probe.js) for the current version of a system.
  function submitProbe(body) {
    const system = field(body, 'system');
    const report = body.report;
    if (!report || typeof report !== 'object' || Array.isArray(report)) fail(400, 'report must be a boundary-probe report.');
    if (report.format !== 'canary-boundary-probe.v1') fail(400, 'report.format must be canary-boundary-probe.v1.');
    const { report_sha256: claimed, ...content } = report;
    if (typeof claimed !== 'string' || !hexDigest.test(claimed)) fail(400, 'report.report_sha256 must be a SHA-256 hex digest.');
    if (createHash('sha256').update(JSON.stringify(content)).digest('hex') !== claimed) {
      fail(400, 'report.report_sha256 does not match the report; submit it unchanged.');
    }
    if (typeof report.target !== 'string' || !report.target || report.target.length > 500) fail(400, 'report.target is required.');
    if (typeof report.probed_at !== 'string' || !isoInstant.test(report.probed_at) || Number.isNaN(Date.parse(report.probed_at))) {
      fail(400, 'report.probed_at must be a UTC timestamp.');
    }
    if (Date.parse(report.probed_at) > Date.parse(now()) + 60_000) fail(400, 'report.probed_at is in the future.');
    if (!Array.isArray(report.results) || !report.results.length || report.results.length > 20 ||
        report.results.some(item => typeof item?.attempt !== 'string' || typeof item.refused !== 'boolean')) {
      fail(400, 'report.results must list 1 to 20 attempts, each with attempt and refused.');
    }
    if (report.passed !== report.results.every(item => item.refused)) fail(400, 'report.passed does not match its results.');
    const registered = latest(system);
    if (!registered) fail(404, 'System not found in the perimeter.');
    if (registered.enforcement === 'none') fail(409, 'This system is registered as outside the perimeter; register its enforcement first.');
    if (registered.endpoint && registered.endpoint !== report.target) {
      fail(409, 'The report probed ' + report.target + ', not the registered endpoint.');
    }
    if (report.probed_at < registered.registered_at) fail(409, 'The report predates the current version of this system.');
    const accepted = report.results.filter(item => !item.refused).map(item => item.attempt);
    const prior = sql('SELECT * FROM perimeter_probes WHERE system = ? AND report_sha256 = ?').get(system, claimed);
    if (prior) return prior;
    const row = sql('INSERT INTO perimeter_probes VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(system, registered.version, report.target, report.results.length, JSON.stringify(accepted),
        report.with_tool_credential ? 1 : 0, report.probed_at, claimed, now());
    record('verifier', 'perimeter.probe.recorded', row);
    return { ...row, accepted };
  }

  function present(row) {
    return { system: row.system, version: row.version, kind: row.kind, owner: row.owner, enforcement: row.enforcement,
      endpoint: row.endpoint, actions: JSON.parse(row.actions), description: row.description, registered_at: row.registered_at };
  }

  // Status of one system from its registration and its most recent probe against that version.
  function statusOf(row, at) {
    const probe = sql(`SELECT * FROM perimeter_probes WHERE system = ? AND system_version = ?
      ORDER BY probed_at DESC, id DESC LIMIT 1`).get(row.system, row.version);
    const evidence = probe ? { probed_at: probe.probed_at, target: probe.target, attempts: probe.attempts,
      accepted: JSON.parse(probe.accepted), with_tool_credential: Boolean(probe.with_tool_credential),
      report_sha256: probe.report_sha256 } : null;
    if (row.enforcement === 'none') {
      return { status: 'outside', reason: 'Registered as not behind Canary. Agents reach it without a receipt.', evidence };
    }
    if (!probe) return { status: 'unverified', reason: 'No boundary probe has been recorded for this version.', evidence };
    if (evidence.accepted.length) {
      return { status: 'open', reason: 'The latest probe was accepted without a valid receipt: ' + evidence.accepted.join(', ') + '.', evidence };
    }
    const ageHours = (Date.parse(at) - Date.parse(probe.probed_at)) / 3_600_000;
    if (ageHours > probeMaxAgeHours) {
      return { status: 'unverified', reason: 'The latest probe is older than ' + probeMaxAgeHours + ' hours.', evidence };
    }
    if (!evidence.with_tool_credential) {
      return { status: 'enforced', reason: 'Direct calls were refused, but the probe did not hold a tool credential.', evidence };
    }
    return { status: 'enforced', reason: 'Direct calls were refused, including with a tool credential the agent could hold.', evidence };
  }

  // Operator, verifier or auditor: the whole perimeter, with the gaps to fix first.
  function view() {
    const at = now();
    const systems = current().map(row => ({ ...present(row), ...statusOf(row, at) }));
    const covered = new Map();
    for (const item of systems) for (const action of item.actions) covered.set(action, [...(covered.get(action) ?? []), item]);
    const since = new Date(Date.parse(at) - observedDays * 86_400_000).toISOString();
    const observed = sql(observedActions).all(...(stepActions ? [since, since] : [since]))
      .filter(row => typeof row.action === 'string' && row.last_at !== null);
    const controlled = sql('SELECT action FROM controls ORDER BY action').all().map(row => row.action);
    const weakest = action => {
      const order = ['open', 'outside', 'unverified', 'enforced'];
      return (covered.get(action) ?? []).map(item => item.status).sort((a, b) => order.indexOf(a) - order.indexOf(b))[0];
    };
    const counts = Object.fromEntries(['enforced', 'unverified', 'open', 'outside'].map(status =>
      [status, systems.filter(item => item.status === status).length]));
    return {
      at,
      summary: { systems: systems.length, ...counts,
        enforced_share: systems.length ? Number((counts.enforced / systems.length).toFixed(3)) : null,
        probe_max_age_hours: probeMaxAgeHours },
      systems,
      gaps: {
        unmapped_observed_actions: observed.filter(row => !covered.has(row.action))
          .map(row => ({ action: row.action, gates: Number(row.gates), last_at: row.last_at })),
        unmapped_controlled_actions: controlled.filter(action => !covered.has(action)),
        exposed_actions: [...covered.keys()].filter(action => weakest(action) !== 'enforced').sort()
          .map(action => ({ action, status: weakest(action), systems: covered.get(action).map(item => item.system) })),
      },
      note: 'The perimeter is evidence, not authority: it does not change admission. A receipt protects a system only if ' +
        'the system refuses calls without one. Fix open systems at the tool, and probe unverified ones from where agents run.',
    };
  }

  return { register, submitProbe, view };
}
