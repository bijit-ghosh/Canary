export function agentInventory({ db, sql, field, fail, now, record }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS agent_revisions (
      deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      agent TEXT NOT NULL, version INTEGER NOT NULL, owner TEXT NOT NULL,
      release_ref TEXT NOT NULL, allowed_actions TEXT NOT NULL, published_at TEXT NOT NULL,
      PRIMARY KEY (deployment, agent, version)
    );
    CREATE TABLE IF NOT EXISTS agent_runs (
      id TEXT PRIMARY KEY, deployment TEXT NOT NULL, agent TEXT NOT NULL, version INTEGER NOT NULL,
      opened_at TEXT NOT NULL, closed_at TEXT,
      FOREIGN KEY (deployment, agent, version) REFERENCES agent_revisions(deployment, agent, version)
    );
    CREATE INDEX IF NOT EXISTS gates_agent_run ON gates(json_extract(request, '$.runId'));
  `);

  if (!sql("PRAGMA table_info('agent_revisions')").all().some(column => column.name === 'max_claims')) {
    db.exec('ALTER TABLE agent_revisions ADD COLUMN max_claims INTEGER');
  }

  const latest = (deployment, agent) => sql(`SELECT * FROM agent_revisions WHERE deployment = ? AND agent = ?
    ORDER BY version DESC LIMIT 1`).get(deployment, agent);
  const runById = id => sql('SELECT * FROM agent_runs WHERE id = ?').get(id);

  function publish(body) {
    const deployment = field(body, 'deployment');
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) fail(404, 'Deployment not found.');
    const agent = field(body, 'agent');
    const owner = field(body, 'owner');
    const releaseRef = field(body, 'releaseRef');
    if (!Array.isArray(body.allowedActions) || !body.allowedActions.length || body.allowedActions.length > 50) {
      fail(400, 'Provide 1 to 50 allowed action names.');
    }
    const actions = [...new Set(body.allowedActions.map(action => field({ action }, 'action')))].sort();
    if (actions.some(action => !sql('SELECT 1 FROM controls WHERE action = ?').get(action))) {
      fail(409, 'Configure the listed action controls before publishing the agent revision.');
    }
    const maxClaims = body.maxClaims ?? null;
    if (maxClaims !== null && (!Number.isSafeInteger(maxClaims) || maxClaims < 1 || maxClaims > 10_000)) {
      fail(400, 'maxClaims must be an integer from 1 to 10000 or null.');
    }
    const allowed = JSON.stringify(actions);
    const current = latest(deployment, agent);
    if (current && current.owner === owner && current.release_ref === releaseRef &&
        current.allowed_actions === allowed && current.max_claims === maxClaims) {
      return current;
    }
    if (body.expectedVersion !== (current?.version ?? 0)) fail(409, 'Review the current agent version before publishing.');
    const row = sql(`INSERT INTO agent_revisions (deployment, agent, version, owner, release_ref, allowed_actions, published_at, max_claims)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
      .get(deployment, agent, (current?.version ?? 0) + 1, owner, releaseRef, allowed, now(), maxClaims);
    record('operator', 'agent.revision_published', row);
    return row;
  }

  function open(body) {
    const id = field(body, 'id');
    const deployment = field(body, 'deployment');
    const agent = field(body, 'agent');
    if (!Number.isSafeInteger(body.version) || body.version < 1) fail(400, 'Provide a positive agent version.');
    const previous = runById(id);
    if (previous) {
      if (previous.deployment !== deployment || previous.agent !== agent || previous.version !== body.version) {
        fail(409, 'Run ID is already bound to a different agent revision.');
      }
      return previous;
    }
    if (latest(deployment, agent)?.version !== body.version) fail(409, 'Start the run with the current agent revision.');
    const row = sql('INSERT INTO agent_runs VALUES (?, ?, ?, ?, ?, NULL) RETURNING *')
      .get(id, deployment, agent, body.version, now());
    record('ingest', 'agent.run_opened', row);
    return row;
  }

  function close(body) {
    const id = field(body, 'id');
    const run = runById(id);
    if (!run) fail(404, 'Agent run not found.');
    if (run.closed_at) return run;
    const row = sql('UPDATE agent_runs SET closed_at = ? WHERE id = ? RETURNING *').get(now(), id);
    record('ingest', 'agent.run_closed', row);
    return row;
  }

  function claimsUsed(run) {
    return sql(`SELECT COUNT(*) AS count FROM gates JOIN execution_claims USING (event_id)
      WHERE json_extract(gates.request, '$.runId') = ? AND gates.deployment = ?`).get(run.id, run.deployment).count;
  }

  function admissionIssue(deployment, input) {
    if (!input.runId) {
      return sql('SELECT 1 FROM agent_revisions WHERE deployment = ? LIMIT 1').get(deployment)
        ? 'An open agent run is required for this deployment' : null;
    }
    const run = runById(input.runId);
    if (!run || run.deployment !== deployment || run.closed_at) return 'Agent run is closed or outside the deployment';
    const current = latest(deployment, run.agent);
    if (current?.version !== run.version) return 'Agent revision is no longer current';
    if (!JSON.parse(current.allowed_actions).includes(input.action)) return 'Action is outside the agent revision allowlist';
    if (current.max_claims !== null && claimsUsed(run) >= current.max_claims) return 'Agent run claim budget exhausted';
    return null;
  }

  function trace(id, after) {
    const run = runById(id);
    if (!run) fail(404, 'Agent run not found.');
    const revision = sql('SELECT * FROM agent_revisions WHERE deployment = ? AND agent = ? AND version = ?')
      .get(run.deployment, run.agent, run.version);
    const rows = sql(`
      SELECT gates.rowid AS cursor, gates.event_id, json_extract(gates.request, '$.action') AS action,
        gates.decision, gates.reason, gates.at, execution_claims.claimed_at,
        events.result, events.received_at
      FROM gates LEFT JOIN execution_claims USING (event_id) LEFT JOIN events ON events.id = gates.event_id
      WHERE gates.deployment = ? AND json_extract(gates.request, '$.runId') = ? AND gates.rowid > ?
      ORDER BY gates.rowid LIMIT 101
    `).all(run.deployment, id, after);
    const used = claimsUsed(run);
    return { run, revision, budget: { limit: revision.max_claims, used,
      remaining: revision.max_claims === null ? null : Math.max(0, revision.max_claims - used) }, actions: rows.slice(0, 100), next_cursor: rows.length > 100 ? rows[99].cursor : null };
  }

  function dashboard() {
    return {
      revisions: sql(`SELECT * FROM agent_revisions AS revision WHERE version =
        (SELECT MAX(version) FROM agent_revisions WHERE deployment = revision.deployment AND agent = revision.agent)
        ORDER BY deployment, agent`).all(),
      runs: sql('SELECT * FROM agent_runs ORDER BY rowid DESC LIMIT 100').all(),
    };
  }

  return { publish, open, close, admissionIssue, trace, dashboard, runById };
}
