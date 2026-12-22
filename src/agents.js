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

  // Delegation: a run opened with parentRunId acts with authority granted by its parent. The grant can
  // only narrow: actions are a subset of the parent's effective actions, and every claim in a child run
  // also counts against each ancestor's budget, so a chain of handoffs cannot exceed the original limit.
  const runColumns = sql("PRAGMA table_info('agent_runs')").all().map(column => column.name);
  if (!runColumns.includes('parent_id')) {
    db.exec(`ALTER TABLE agent_runs ADD COLUMN parent_id TEXT REFERENCES agent_runs(id);
      ALTER TABLE agent_runs ADD COLUMN delegated_actions TEXT;
      ALTER TABLE agent_runs ADD COLUMN max_claims INTEGER;
      ALTER TABLE agent_runs ADD COLUMN depth INTEGER NOT NULL DEFAULT 0;
      CREATE INDEX IF NOT EXISTS agent_runs_parent ON agent_runs(parent_id);`);
  }
  const maxDepth = 4;

  const latest = (deployment, agent) => sql(`SELECT * FROM agent_revisions WHERE deployment = ? AND agent = ?
    ORDER BY version DESC LIMIT 1`).get(deployment, agent);
  const runById = id => sql('SELECT * FROM agent_runs WHERE id = ?').get(id);
  const revisionOf = run => sql('SELECT * FROM agent_revisions WHERE deployment = ? AND agent = ? AND version = ?')
    .get(run.deployment, run.agent, run.version);

  // The run first, then each delegating run up to the root.
  function chain(run) {
    const runs = [run];
    while (runs.at(-1).parent_id) runs.push(runById(runs.at(-1).parent_id));
    return runs;
  }

  // Actions a run may take: its revision allowlist, narrowed by its grant and by every ancestor.
  function effectiveActions(run) {
    let actions = null;
    for (const node of chain(run)) {
      const own = new Set(JSON.parse(revisionOf(node).allowed_actions));
      if (node.delegated_actions) {
        const granted = new Set(JSON.parse(node.delegated_actions));
        for (const action of own) if (!granted.has(action)) own.delete(action);
      }
      actions = actions ? new Set([...actions].filter(action => own.has(action))) : own;
    }
    return [...actions].sort();
  }

  function runLimit(run) {
    const limits = [revisionOf(run).max_claims, run.max_claims].filter(limit => limit !== null);
    return limits.length ? Math.min(...limits) : null;
  }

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
    const grant = body.parentRunId == null ? null : delegationGrant(body, deployment, agent, id);
    const previous = runById(id);
    if (previous) {
      if (previous.deployment !== deployment || previous.agent !== agent || previous.version !== body.version ||
          (previous.parent_id ?? null) !== (grant?.parent.id ?? null) ||
          (previous.delegated_actions ?? null) !== (grant?.actions ?? null) || previous.max_claims !== (grant?.maxClaims ?? null)) {
        fail(409, 'Run ID is already bound to a different agent revision or delegation.');
      }
      return previous;
    }
    if (latest(deployment, agent)?.version !== body.version) fail(409, 'Start the run with the current agent revision.');
    if (grant) {
      const allowed = JSON.parse(latest(deployment, agent).allowed_actions);
      if (JSON.parse(grant.actions).some(action => !allowed.includes(action))) {
        fail(409, 'Delegated actions must be in the receiving agent revision allowlist.');
      }
    }
    const row = sql(`INSERT INTO agent_runs (id, deployment, agent, version, opened_at, closed_at, parent_id,
        delegated_actions, max_claims, depth) VALUES (?, ?, ?, ?, ?, NULL, ?, ?, ?, ?) RETURNING *`)
      .get(id, deployment, agent, body.version, now(), grant?.parent.id ?? null, grant?.actions ?? null,
        grant?.maxClaims ?? null, grant ? grant.parent.depth + 1 : 0);
    record('ingest', grant ? 'agent.run_delegated' : 'agent.run_opened', row);
    return row;
  }

  // Validate a handoff: the grant must not exceed the parent's current authority or remaining budget.
  function delegationGrant(body, deployment, agent, id) {
    const parentId = field(body, 'parentRunId');
    if (parentId === id) fail(400, 'A run cannot delegate to itself.');
    const parent = runById(parentId);
    if (!parent || parent.deployment !== deployment) fail(404, 'Delegating run not found in this deployment.');
    if (parent.closed_at) fail(409, 'The delegating run is closed.');
    if (latest(parent.deployment, parent.agent)?.version !== parent.version) fail(409, 'The delegating agent revision is no longer current.');
    const inherited = ancestorIssue(parent);
    if (inherited) fail(409, inherited + '.');
    if (parent.depth + 1 > maxDepth) fail(409, 'Delegation is limited to ' + maxDepth + ' levels.');
    if (!Array.isArray(body.delegatedActions) || !body.delegatedActions.length || body.delegatedActions.length > 50) {
      fail(400, 'Provide 1 to 50 delegated action names.');
    }
    const actions = [...new Set(body.delegatedActions.map(action => field({ action }, 'action')))].sort();
    const available = effectiveActions(parent);
    if (actions.some(action => !available.includes(action))) fail(409, 'Delegated actions must be within the delegating run authority.');
    const maxClaims = body.maxClaims ?? null;
    if (maxClaims !== null && (!Number.isSafeInteger(maxClaims) || maxClaims < 1 || maxClaims > 10_000)) {
      fail(400, 'maxClaims must be an integer from 1 to 10000 or null.');
    }
    for (const node of chain(parent)) {
      const limit = runLimit(node);
      if (limit !== null && maxClaims !== null && maxClaims > limit - claimsUsed(node)) {
        fail(409, 'Delegated maxClaims exceeds the remaining budget of the delegating runs.');
      }
    }
    return { parent, actions: JSON.stringify(actions), maxClaims };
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

  // Claims made by a run and every run it delegated to, directly or indirectly.
  function claimsUsed(run) {
    return sql(`WITH RECURSIVE tree(id) AS (
        SELECT id FROM agent_runs WHERE id = ? UNION ALL SELECT agent_runs.id FROM agent_runs JOIN tree ON agent_runs.parent_id = tree.id)
      SELECT COUNT(*) AS count FROM gates JOIN execution_claims USING (event_id)
      WHERE json_extract(gates.request, '$.runId') IN (SELECT id FROM tree) AND gates.deployment = ?`)
      .get(run.id, run.deployment).count;
  }

  // Why a delegating ancestor no longer supports a run, or null.
  function ancestorIssue(run, action) {
    for (const node of chain(run).slice(1)) {
      if (node.closed_at) return 'A delegating agent run is closed';
      if (latest(node.deployment, node.agent)?.version !== node.version) return 'A delegating agent revision is no longer current';
      if (action !== undefined && !effectiveActions(node).includes(action)) return 'Action is outside the delegated authority';
      const limit = runLimit(node);
      if (limit !== null && claimsUsed(node) >= limit) return 'Delegated claim budget exhausted';
    }
    return null;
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
    if (run.parent_id && !effectiveActions(run).includes(input.action)) return 'Action is outside the delegated authority';
    const limit = runLimit(run);
    if (limit !== null && claimsUsed(run) >= limit) return 'Agent run claim budget exhausted';
    return ancestorIssue(run, input.action);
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
    const limit = runLimit(run);
    const delegation = { parent_run_id: run.parent_id ?? null, depth: run.depth ?? 0,
      root_run_id: chain(run).at(-1).id, effective_actions: effectiveActions(run),
      granted_actions: run.delegated_actions ? JSON.parse(run.delegated_actions) : null,
      children: sql('SELECT id, agent, version, opened_at, closed_at FROM agent_runs WHERE parent_id = ? ORDER BY rowid').all(id),
      blocked_by: ancestorIssue(run) };
    return { run, revision, delegation, budget: { limit, used,
      remaining: limit === null ? null : Math.max(0, limit - used) }, actions: rows.slice(0, 100), next_cursor: rows.length > 100 ? rows[99].cursor : null };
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
