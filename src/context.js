// Context governance: what agents read. Canary decides what agents do; what they read is how a planted
// request reaches them. Two controls cover it without Canary ever holding the content:
//
// - A source register: every retrieval index, memory store, web fetcher or inbox an agent reads from is
//   registered per deployment as trusted or untrusted. Anything unregistered counts as untrusted.
// - Taint: an agent run that has read untrusted content is tainted, and so is every run in its delegation
//   tree, since instructions flow down a delegation and results flow back up. Memory written by a tainted
//   run stays tainted when another run reads it. With a context policy, a tainted run may still take the
//   actions the operator marks safe after untrusted reads (typically more reading); anything else needs a
//   prior approval for the exact action, or is denied.
//
// A planted request that reads like real mail passes any content screen. Taint does not need to recognise
// it: the request can only act through an action, and that action now needs a person.

const trusts = ['trusted', 'untrusted'];
const modes = ['observe', 'approve', 'deny'];
const hexDigest = /^[a-f0-9]{64}$/;
const finding = /^(?:(?:secret|injection):[a-z_]{1,40}|hidden_text|oversized|unreadable)$/;
const windowHours = 24;

export function contextGovernance({ db, sql, field, fail, now, record }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS context_sources (
      deployment TEXT NOT NULL, source TEXT NOT NULL, trust TEXT NOT NULL, description TEXT NOT NULL,
      registered_at TEXT NOT NULL, PRIMARY KEY (deployment, source)
    );
    CREATE TABLE IF NOT EXISTS context_policies (
      deployment TEXT PRIMARY KEY, mode TEXT NOT NULL, safe_actions TEXT NOT NULL, version INTEGER NOT NULL,
      published_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS context_reads (
      id TEXT PRIMARY KEY, run_id TEXT NOT NULL, deployment TEXT NOT NULL, source TEXT NOT NULL,
      digest TEXT NOT NULL, trust TEXT NOT NULL, basis TEXT NOT NULL, written_by_run TEXT, findings TEXT NOT NULL,
      read_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS context_reads_run ON context_reads(run_id);
    CREATE INDEX IF NOT EXISTS context_reads_recent ON context_reads(deployment, read_at);
  `);

  const policyRow = deployment => sql('SELECT * FROM context_policies WHERE deployment = ?').get(deployment);
  const viewPolicy = row => row && { deployment: row.deployment, mode: row.mode, safeActions: JSON.parse(row.safe_actions),
    version: row.version, publishedAt: row.published_at };
  const viewRead = row => row && { id: row.id, runId: row.run_id, deployment: row.deployment, source: row.source,
    digest: row.digest, trust: row.trust, basis: row.basis, writtenByRun: row.written_by_run, findings: JSON.parse(row.findings),
    readAt: row.read_at };
  const requirePolicy = deployment => {
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) fail(404, 'Deployment policy not found.');
  };

  // Operator: register or re-classify a source. Re-classifying never rewrites earlier reads.
  function registerSource(body) {
    const deployment = field(body, 'deployment');
    const source = field(body, 'source');
    if (!trusts.includes(body.trust)) fail(400, 'trust must be trusted or untrusted.');
    const description = field(body, 'description', 500);
    requirePolicy(deployment);
    const row = sql(`INSERT INTO context_sources VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (deployment, source) DO UPDATE SET trust = excluded.trust, description = excluded.description,
        registered_at = excluded.registered_at RETURNING *`).get(deployment, source, body.trust, description, now());
    record('operator', 'context.source', row);
    return row;
  }

  // Operator: what a tainted run may do. observe records only; approve needs a prior approval for each
  // action outside safeActions; deny refuses them.
  function publishPolicy(body) {
    const deployment = field(body, 'deployment');
    if (!modes.includes(body.mode)) fail(400, 'mode must be observe, approve or deny.');
    const safe = body.safeActions ?? [];
    if (!Array.isArray(safe) || safe.length > 200 || !safe.every(item => typeof item === 'string' && item && item.length <= 120 && item === item.trim())) {
      fail(400, 'safeActions must be a list of action names.');
    }
    if (!Number.isSafeInteger(body.expectedVersion) || body.expectedVersion < 0) {
      fail(400, 'expectedVersion must be the current policy version, or 0 for a new policy.');
    }
    requirePolicy(deployment);
    const prior = policyRow(deployment);
    if ((prior?.version ?? 0) !== body.expectedVersion) fail(409, 'Context policy version conflict; read the current version first.');
    const row = sql(`INSERT INTO context_policies VALUES (?, ?, ?, ?, ?)
      ON CONFLICT (deployment) DO UPDATE SET mode = excluded.mode, safe_actions = excluded.safe_actions,
        version = excluded.version, published_at = excluded.published_at RETURNING *`)
      .get(deployment, body.mode, JSON.stringify([...new Set(safe)].sort()), body.expectedVersion + 1, now());
    record('operator', 'context.policy', viewPolicy(row));
    return viewPolicy(row);
  }

  // Every run connected to this one by delegation: up to the root, then the whole tree below it.
  function tree(runId) {
    const root = sql(`WITH RECURSIVE up(id, parent_id) AS (
        SELECT id, parent_id FROM agent_runs WHERE id = ?
        UNION ALL SELECT run.id, run.parent_id FROM agent_runs AS run JOIN up ON run.id = up.parent_id
      ) SELECT id FROM up WHERE parent_id IS NULL`).get(runId);
    if (!root) return [runId];
    return sql(`WITH RECURSIVE down(id) AS (
        SELECT id FROM agent_runs WHERE id = ? UNION ALL SELECT run.id FROM agent_runs AS run JOIN down ON run.parent_id = down.id
      ) SELECT id FROM down`).all(root.id).map(row => row.id);
  }

  // The untrusted reads that taint a run, through its delegation tree.
  function taint(runId) {
    const runs = tree(runId);
    const marks = runs.map(() => '?').join(', ');
    return sql(`SELECT * FROM context_reads WHERE trust = 'untrusted' AND run_id IN (${marks}) ORDER BY read_at, id`).all(...runs);
  }

  // Ingest: one read by a run. Only digests and finding kinds are stored, never content.
  function recordRead(actor, body) {
    const id = field(body, 'id');
    const runId = field(body, 'runId');
    const deployment = field(body, 'deployment');
    const source = field(body, 'source');
    if (typeof body.digest !== 'string' || !hexDigest.test(body.digest)) fail(400, 'digest must be a lowercase SHA-256 hex digest of the content.');
    const findings = body.findings ?? [];
    if (!Array.isArray(findings) || findings.length > 20 || !findings.every(item => typeof item === 'string' && finding.test(item))) {
      fail(400, 'findings must be finding kinds from a result screen.');
    }
    const writtenBy = body.writtenByRun == null ? null : field(body, 'writtenByRun');
    const run = sql('SELECT deployment FROM agent_runs WHERE id = ?').get(runId);
    if (!run || run.deployment !== deployment) fail(404, 'No open run has this ID in the deployment.');
    const registered = sql('SELECT trust FROM context_sources WHERE deployment = ? AND source = ?').get(deployment, source);
    // Content is untrusted if its source is, if the source is unknown, if a screen found something in it,
    // or if a tainted run wrote it (memory).
    let trust = 'trusted';
    let basis = 'trusted source';
    if (!registered) [trust, basis] = ['untrusted', 'unregistered source'];
    else if (registered.trust === 'untrusted') [trust, basis] = ['untrusted', 'untrusted source'];
    else if (findings.some(item => item.startsWith('injection:') || item === 'hidden_text')) [trust, basis] = ['untrusted', 'screen findings'];
    else if (writtenBy && taint(writtenBy).length) [trust, basis] = ['untrusted', 'written by a tainted run'];
    const existing = sql('SELECT * FROM context_reads WHERE id = ?').get(id);
    if (existing) {
      if (existing.run_id !== runId || existing.digest !== body.digest || existing.source !== source) {
        fail(409, 'A different read is already recorded with this ID.');
      }
      return viewRead(existing);
    }
    const row = sql('INSERT INTO context_reads VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(id, runId, deployment, source, body.digest, trust, basis, writtenBy, JSON.stringify([...findings].sort()), now());
    record(actor, 'context.read', viewRead(row));
    return viewRead(row);
  }

  // Admission: whether this action, in this run, follows untrusted reads. Returns the context the decision
  // trace records; `issue` denies outright, `approval` makes a prior approval for the exact action required.
  // An action without a run ID cannot show what its agent read, so it counts as tainted.
  function assess(deployment, input) {
    const policy = policyRow(deployment);
    if (!policy) return null;
    const reads = input.runId == null ? null : taint(input.runId);
    const tainted = reads == null || reads.length > 0;
    const sources = reads == null ? [] : [...new Set(reads.map(read => read.source))].sort();
    const base = { mode: policy.mode, policyVersion: policy.version, tainted, sources, issue: null, approval: null };
    if (!tainted || policy.mode === 'observe' || JSON.parse(policy.safe_actions).includes(input.action)) return base;
    const why = reads == null ? 'The action has no run ID, so what the agent read is unknown'
      : 'The run read untrusted content (' + sources.slice(0, 3).join(', ') + (sources.length > 3 ? ', …' : '') + ')';
    if (policy.mode === 'deny') return { ...base, issue: why + '; the context policy denies this action after untrusted reads' };
    return { ...base, approval: why + '; a person must approve this exact action' };
  }

  function view(deployment) {
    return {
      deployment,
      policy: viewPolicy(policyRow(deployment)) ?? { deployment, mode: 'observe', safeActions: [], version: 0 },
      sources: sql('SELECT * FROM context_sources WHERE deployment = ? ORDER BY source').all(deployment),
      reads: sql('SELECT * FROM context_reads WHERE deployment = ? ORDER BY read_at DESC, id LIMIT 200').all(deployment).map(viewRead),
    };
  }

  function runView(runId) {
    const reads = taint(runId).map(viewRead);
    return { runId, tainted: reads.length > 0, runs: tree(runId), untrustedReads: reads };
  }

  // Per deployment, over the last day: reads from sources nobody registered.
  function recent(asOf = now()) {
    const since = new Date(Date.parse(asOf) - windowHours * 3_600_000).toISOString();
    return sql(`SELECT deployment, COUNT(*) AS count, COUNT(DISTINCT source) AS sources FROM context_reads
      WHERE basis = 'unregistered source' AND read_at >= ? GROUP BY deployment ORDER BY deployment`).all(since)
      .map(item => ({ deployment: item.deployment, count: Number(item.count), sources: Number(item.sources) }));
  }

  const deploymentOfRun = runId => sql('SELECT deployment FROM agent_runs WHERE id = ?').get(runId)?.deployment;

  return { registerSource, publishPolicy, recordRead, assess, view, runView, recent, deploymentOfRun, windowHours };
}
