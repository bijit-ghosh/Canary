// Result screening findings. The SDK screens what a tool returns before the agent reads it, and
// reports what it found here: kinds only, never the result itself, so Canary holds no tool output.
// A finding must name an attempt that Canary admitted and claimed, so only a result that really
// came back from a governed action can be recorded.

const verdicts = ['flagged', 'redacted', 'marked', 'withheld'];
const finding = /^(?:(?:secret|injection):[a-z_]{1,40}|hidden_text|oversized|unreadable)$/;
const windowHours = 24;

export function resultScreens({ db, sql, field, fail, now, record }) {
  db.exec(`CREATE TABLE IF NOT EXISTS result_screens (
    event_id TEXT PRIMARY KEY, deployment TEXT NOT NULL, action TEXT NOT NULL, verdict TEXT NOT NULL,
    findings TEXT NOT NULL, redactions INTEGER NOT NULL, submitted_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS result_screens_recent ON result_screens(deployment, submitted_at);`);

  const view = row => row && { id: row.event_id, deployment: row.deployment, action: row.action, verdict: row.verdict,
    findings: JSON.parse(row.findings), redactions: row.redactions, submittedAt: row.submitted_at };

  function submit(actor, body) {
    const id = field(body, 'id');
    const deployment = field(body, 'deployment');
    const action = field(body, 'action');
    if (!verdicts.includes(body.verdict)) fail(400, 'verdict must be flagged, redacted, marked or withheld.');
    const list = body.findings;
    if (!Array.isArray(list) || !list.length || list.length > 20 || !list.every(item => typeof item === 'string' && finding.test(item)) ||
        new Set(list).size !== list.length) {
      fail(400, 'findings must be 1 to 20 distinct finding kinds, such as secret:github_token or injection:ignore_instructions.');
    }
    const redactions = body.redactions ?? 0;
    if (!Number.isSafeInteger(redactions) || redactions < 0 || redactions > 1_000_000) fail(400, 'redactions must be a count.');
    const gate = sql('SELECT deployment, request FROM gates WHERE event_id = ?').get(id);
    if (!gate || gate.deployment !== deployment) fail(404, 'No admitted attempt has this ID in the deployment.');
    if (JSON.parse(gate.request).action !== action) fail(409, 'The attempt was admitted for another action.');
    if (!sql('SELECT 1 FROM execution_claims WHERE event_id = ?').get(id)) fail(409, 'The attempt was never claimed, so it returned no result.');
    const findings = JSON.stringify([...list].sort());
    const existing = sql('SELECT * FROM result_screens WHERE event_id = ?').get(id);
    if (existing) {
      // A retried report is accepted only if it says the same thing.
      if (existing.verdict !== body.verdict || existing.findings !== findings || existing.redactions !== redactions) {
        fail(409, 'A different screen result is already recorded for this attempt.');
      }
      return view(existing);
    }
    const row = sql('INSERT INTO result_screens VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(id, deployment, action, body.verdict, findings, redactions, now());
    record(actor, 'result.screened', view(row));
    return view(row);
  }

  function list(deployment) {
    return sql('SELECT * FROM result_screens WHERE deployment = ? ORDER BY submitted_at DESC, event_id LIMIT 200').all(deployment).map(view);
  }

  // Per deployment, over the last day: results withheld, and results that carried a credential.
  function recent(asOf = now()) {
    const since = new Date(Date.parse(asOf) - windowHours * 3_600_000).toISOString();
    return sql(`SELECT deployment,
        SUM(CASE WHEN verdict = 'withheld' THEN 1 ELSE 0 END) AS withheld,
        SUM(CASE WHEN findings LIKE '%"secret:%' THEN 1 ELSE 0 END) AS secrets,
        SUM(CASE WHEN findings LIKE '%"injection:%' THEN 1 ELSE 0 END) AS injections,
        COUNT(*) AS total
      FROM result_screens WHERE submitted_at >= ? GROUP BY deployment ORDER BY deployment`).all(since)
      .map(item => ({ deployment: item.deployment, withheld: Number(item.withheld), secrets: Number(item.secrets),
        injections: Number(item.injections), total: Number(item.total) }));
  }

  return { submit, list, recent, windowHours };
}
