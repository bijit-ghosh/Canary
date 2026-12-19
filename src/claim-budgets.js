const maximumWindowSeconds = 604_800;
const maximumClaims = 1_000_000;

export function claimBudgets({ db, sql, field, fail, now, record, agents }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS claim_budgets (
      deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      scope_agent TEXT NOT NULL,
      claim_limit INTEGER,
      window_seconds INTEGER NOT NULL,
      version INTEGER NOT NULL,
      updated_at TEXT NOT NULL,
      PRIMARY KEY (deployment, scope_agent)
    );
    CREATE INDEX IF NOT EXISTS execution_claims_by_time ON execution_claims(claimed_at);
  `);

  const lookup = (deployment, agent = '') =>
    sql('SELECT * FROM claim_budgets WHERE deployment = ? AND scope_agent = ?').get(deployment, agent);

  function publicFields({ scope_agent, ...row }) {
    return { ...row, agent: scope_agent || null };
  }

  function publish(body) {
    const deployment = field(body, 'deployment');
    const agent = body.agent == null ? '' : field(body, 'agent');
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) {
      fail(404, 'Deployment not found.');
    }
    if (agent && !sql('SELECT 1 FROM agent_revisions WHERE deployment = ? AND agent = ? LIMIT 1').get(deployment, agent)) {
      fail(404, 'Registered agent not found in the deployment.');
    }
    const previous = lookup(deployment, agent);
    if (body.expectedVersion !== (previous?.version ?? 0)) fail(409, 'Review the current claim budget version.');
    const limit = body.limit;
    if (limit !== null && (!Number.isSafeInteger(limit) || limit < 1 || limit > maximumClaims)) {
      fail(400, 'Use a claim limit from 1 to 1000000 or null to disable it.');
    }
    if (limit === null && !previous) fail(409, 'Configure a budget before disabling it.');
    const windowSeconds = limit === null ? previous.window_seconds : body.windowSeconds;
    if (!Number.isSafeInteger(windowSeconds) || windowSeconds < 1 || windowSeconds > maximumWindowSeconds) {
      fail(400, 'Use a rolling window from 1 to 604800 seconds.');
    }
    if (previous && previous.claim_limit === limit && previous.window_seconds === windowSeconds) {
      return publicFields(previous);
    }
    const row = sql(`
      INSERT INTO claim_budgets VALUES (?, ?, ?, ?, 1, ?)
      ON CONFLICT(deployment, scope_agent) DO UPDATE SET
        claim_limit = excluded.claim_limit, window_seconds = excluded.window_seconds,
        version = claim_budgets.version + 1, updated_at = excluded.updated_at
      RETURNING *
    `).get(deployment, agent, limit, windowSeconds, now());
    const result = publicFields(row);
    record('operator', 'claim_budget.published', result);
    return result;
  }

  function usage(row, time) {
    const start = new Date(time - row.window_seconds * 1000).toISOString();
    const count = row.scope_agent
      ? sql(`SELECT COUNT(*) AS used FROM execution_claims JOIN gates USING (event_id)
        JOIN agent_runs ON agent_runs.id = json_extract(gates.request, '$.runId')
        WHERE execution_claims.claimed_at > ? AND gates.deployment = ?
          AND agent_runs.deployment = gates.deployment AND agent_runs.agent = ?`)
        .get(start, row.deployment, row.scope_agent).used
      : sql(`SELECT COUNT(*) AS used FROM execution_claims JOIN gates USING (event_id)
        WHERE execution_claims.claimed_at > ? AND gates.deployment = ?`)
        .get(start, row.deployment).used;
    return { used: count, window_start: start };
  }

  function admissionIssue(deployment, input) {
    const time = Date.now();
    const deploymentBudget = lookup(deployment);
    if (deploymentBudget?.claim_limit > 0 && usage(deploymentBudget, time).used >= deploymentBudget.claim_limit) {
      return 'Deployment rolling claim budget exhausted';
    }
    const run = input.runId ? agents.runById(input.runId) : null;
    if (run?.deployment === deployment) {
      const agentBudget = lookup(deployment, run.agent);
      if (agentBudget?.claim_limit > 0 && usage(agentBudget, time).used >= agentBudget.claim_limit) {
        return 'Agent rolling claim budget exhausted';
      }
    }
    return null;
  }

  function dashboard() {
    const time = Date.now();
    return sql('SELECT * FROM claim_budgets ORDER BY deployment, scope_agent').all().map(budget => {
      const stats = usage(budget, time);
      return { ...publicFields(budget), ...stats,
        remaining: budget.claim_limit === null ? null : Math.max(0, budget.claim_limit - stats.used) };
    });
  }

  return { publish, admissionIssue, dashboard };
}
