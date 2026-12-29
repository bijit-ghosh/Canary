export const outcomeGraceMinutes = 5;
const priorities = ['critical', 'high', 'medium', 'low'];
const limit = 100;

export function monitoringSnapshot({ sql, policies, incidents, requirements, perimeter = null, access = [], withheld = 0, install = null, people = null, signingKey = null, changes = null, results = [], context = [], identity = [], cooling = [], asOf = new Date().toISOString() }) {
  // Tool results screened before an agent read them, over the last day.
  const screened = [];
  for (const item of results) {
    if (item.secrets > 0) screened.push(['tool_result_secret', item.deployment, 'high',
      item.secrets + ' tool result(s) in the last day carried a credential; Canary redacted it before the agent read it. Find out why the tool returns credentials.']);
    if (item.withheld > 0) screened.push(['tool_result_withheld', item.deployment, 'medium',
      item.withheld + ' tool result(s) in the last day were withheld from the agent, most often for text that looked like instructions. Review them.']);
  }
  // Agents reading from sources nobody registered, over the last day.
  for (const item of context) {
    screened.push(['context_unregistered_source', item.deployment, 'medium',
      item.count + ' read(s) in the last day came from ' + item.sources + ' source(s) nobody registered; Canary treated them as untrusted. Register each source as trusted or untrusted.']);
  }
  // Whether each deployment still runs the model it was approved for.
  const identityDetail = {
    model_identity_mismatch: 'The latest model identity attestation does not match the approved model: the weights or the served model changed. Find out what is running before you approve anything else.',
    model_identity_stale: 'The model identity is required, but there is no current matching attestation, so admission is denying actions. Check that the serving stack still attests.',
    model_fingerprint_changed: 'The provider reported more than one build fingerprint for this model in the last day. The model ID is unchanged, so this may be routine; re-run behaviour reviews if it persists.',
  };
  for (const item of cooling) {
    screened.push(['action_cooling_off', item.deployment, 'medium',
      item.count + ' irreversible action(s) are waiting out their cooling-off window; the first can run at ' + item.nextRelease + '. Review them and veto any that should not run.']);
  }
  for (const item of identity) screened.push([item.kind, item.deployment, item.severity, identityDetail[item.kind]]);
  const cutoff = new Date(Date.parse(asOf) - outcomeGraceMinutes * 60_000).toISOString();
  const signals = [];
  function add(kind, deployment, subject, severity, detail) {
    signals.push({ id: JSON.stringify([kind, deployment, subject]), kind, deployment, subject, severity, detail });
  }

  for (const [kind, deployment, severity, detail] of screened) add(kind, deployment, deployment, severity, detail);
  for (const incident of incidents) {
    if (incident.status !== 'resolved') {
      add('incident_hold', incident.deployment, String(incident.id), incident.severity ?? 'high',
        'Incident requires containment or independent clearance.');
    }
  }
  for (const policy of policies) {
    for (const check of policy.validation_checks) {
      if (check.status !== 'current') {
        add('validation', policy.deployment, check.check, check.status === 'expiring' ? 'medium' : 'high',
          'Required validation is ' + check.status.replaceAll('_', ' ') + '.');
      }
    }
  }
  for (const requirement of requirements) {
    if (requirement.status !== 'pass') {
      add('compliance', requirement.deployment, String(requirement.id), requirement.status === 'fail' ? 'high' : 'medium',
        requirement.reference + ' · assessment is ' + requirement.status + '.');
    }
  }

  // Group overdue claims by deployment and include counts and oldest expiry.
  const overdue = sql(`
    SELECT gates.deployment, COUNT(*) AS count, MIN(execution_claims.expires_at) AS oldest_expiry
    FROM execution_claims JOIN gates USING (event_id)
    LEFT JOIN events ON events.id = execution_claims.event_id
    WHERE events.id IS NULL AND execution_claims.expires_at <= ?
    GROUP BY gates.deployment
  `).all(cutoff);
  for (const item of overdue) {
    add('outcome_overdue', item.deployment, item.deployment, 'high',
      item.count + ' claimed action(s) without a reported outcome. Oldest claim expired ' + item.oldest_expiry + '.');
  }
  // A run's budget counts claims by the run and by every run it delegated to.
  const exhausted = sql(`
    WITH RECURSIVE descent(root, id) AS (
      SELECT id, id FROM agent_runs
      UNION ALL SELECT descent.root, child.id FROM agent_runs AS child JOIN descent ON child.parent_id = descent.id
    ),
    limited AS (
      SELECT run.deployment, run.id,
        CASE WHEN revision.max_claims IS NULL THEN run.max_claims WHEN run.max_claims IS NULL THEN revision.max_claims
          ELSE MIN(revision.max_claims, run.max_claims) END AS max_claims
      FROM agent_runs AS run JOIN agent_revisions AS revision
        ON revision.deployment = run.deployment AND revision.agent = run.agent AND revision.version = run.version
      WHERE run.closed_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM agent_revisions AS newer WHERE newer.deployment = run.deployment
          AND newer.agent = run.agent AND newer.version > run.version)
    )
    SELECT limited.* FROM limited
    WHERE limited.max_claims IS NOT NULL AND limited.max_claims <= (
      SELECT COUNT(*) FROM gates JOIN execution_claims USING (event_id)
      WHERE gates.deployment = limited.deployment
        AND json_extract(gates.request, '$.runId') IN (SELECT id FROM descent WHERE root = limited.id)
    )
  `).all();
  for (const run of exhausted) {
    add('run_budget_exhausted', run.deployment, run.id, 'high',
      'The open run reached its limit of ' + run.max_claims + ' claimed actions.');
  }
  const responses = sql(`
    SELECT runtime_signals.deployment, runtime_signals.id, COUNT(*) AS open
    FROM runtime_responses JOIN runtime_signals ON runtime_signals.id = runtime_responses.signal_id
    WHERE runtime_signals.drill = 0 AND runtime_responses.status IN ('requested', 'failed')
    GROUP BY runtime_signals.id ORDER BY runtime_signals.id
  `).all();
  for (const item of responses) {
    add('response_pending', item.deployment, item.id, 'critical',
      item.open + ' runtime response action(s) are unacknowledged or failed.');
  }
  // The enterprise perimeter is workspace-wide, so its signals use the deployment name "workspace".
  if (perimeter) {
    for (const system of perimeter.systems) {
      if (system.status === 'open') add('perimeter_open', 'workspace', system.system, 'critical', system.reason);
      else if (system.status === 'unverified') add('perimeter_unverified', 'workspace', system.system, 'medium', system.reason);
      else if (system.status === 'outside') add('perimeter_outside', 'workspace', system.system, 'medium', system.reason);
    }
    for (const item of perimeter.gaps.unmapped_observed_actions) {
      add('perimeter_unmapped_action', 'workspace', item.action, 'high', item.gates +
        ' admission(s) for an action no registered system serves. Register the system it reaches, or stop the action.');
    }
  }
  // A judge rated an action low or medium risk and it then failed. One judge doing so may be drifting or have been
  // manipulated; every judge on the action doing so suggests content written to mislead them all.
  const judgeWindow = new Date(Date.parse(asOf) - 30 * 86_400_000).toISOString();
  for (const row of sql(`SELECT advisories.deployment, advisories.assessor, advisories.assessor_version AS version,
      COUNT(*) AS count FROM advisories JOIN events ON events.id = advisories.event_id
      WHERE events.result = 'failed' AND events.received_at >= ? AND advisories.risk IN ('low', 'medium')
      GROUP BY advisories.deployment, advisories.assessor, advisories.assessor_version`).all(judgeWindow)) {
    add('judge_missed_failure', row.deployment, row.assessor + '@' + row.version, 'medium', `${row.count} action(s) this ` +
      'judge rated low or medium risk failed in the last 30 days. Review its recent assessments for drift or manipulation.');
  }
  for (const row of sql(`SELECT deployment, COUNT(*) AS count FROM (
      SELECT advisories.deployment FROM advisories JOIN events ON events.id = advisories.event_id
      WHERE events.result = 'failed' AND events.received_at >= ?
      GROUP BY advisories.event_id, advisories.deployment
      HAVING COUNT(*) > 1 AND SUM(CASE WHEN advisories.risk IN ('high', 'critical') THEN 1 ELSE 0 END) = 0) misses
      GROUP BY deployment`).all(judgeWindow)) {
    add('judge_shared_miss', row.deployment, 'judges', 'high', `${row.count} failed action(s) in the last 30 days that ` +
      'every judge rated below high risk. Look for content written to mislead all judges, and add a rule for it.');
  }
  if (install && (install.modified.length || install.missing.length || install.added.length)) {
    const parts = [['changed', install.modified], ['missing', install.missing], ['added', install.added]]
      .filter(([, files]) => files.length).map(([label, files]) => `${label}: ${files.slice(0, 5).join(', ')}` +
        (files.length > 5 ? ` and ${files.length - 5} more` : ''));
    add('install_modified', 'workspace', 'install', 'critical', `Files Canary runs differ from release ` +
      `${install.version ?? 'unknown'} (${parts.join('; ')}). Treat the server as compromised until it is reinstalled from a verified release.`);
  }
  if (changes?.pending > 0) {
    add('control_change_pending', 'workspace', 'change-control', 'low', `${changes.pending} control change(s) wait for a ` +
      `second person; the oldest was proposed at ${changes.oldest_at}. Review them, or reject what is no longer wanted.`);
  }
  if (withheld > 0) {
    add('telemetry_withheld', 'workspace', 'telemetry', 'medium', `Canary withheld ${withheld} telemetry or log value(s) ` +
      'that contained a credential or receipt since it started. Find the client or code path that put it there, and rotate the credential.');
  }
  // Someone tried to act on an approval that was revoked: the gate held, but the attempt itself needs a look.
  const revokedSince = new Date(Date.parse(asOf) - 86_400_000).toISOString();
  for (const row of sql(`SELECT deployment, COUNT(*) AS count, MAX(at) AS latest FROM gates
      WHERE decision = 'deny' AND reason = 'Action approval was revoked' AND at >= ? GROUP BY deployment`).all(revokedSince)) {
    add('revoked_approval_use', row.deployment, 'approval', 'high', `${row.count} attempt(s) in the last 24 hours to act on ` +
      `a revoked approval, the latest at ${row.latest}. Find out who still holds it and why.`);
  }
  // Canary's own API: key guessing, credentials probing beyond their scope, and rate-limited credentials.
  for (const item of access) add(item.kind, 'workspace', item.subject, item.severity, item.detail);
  // People provisioned through SCIM: conflicting role groups, and access nobody has used.
  if (people) {
    for (const person of people.users) {
      if (!person.active) continue;
      if (person.conflict) {
        add('access_conflict', 'workspace', person.userName, 'high', 'In role groups ' + person.groupRoles.join(' and ') +
          '. Canary grants this person no access until one group is removed.');
      }
      const lastUse = person.lastSignIn ?? person.provisionedAt;
      const idleDays = (Date.parse(asOf) - Date.parse(lastUse)) / 86_400_000;
      if (person.role && people.dormantDays > 0 && idleDays >= people.dormantDays) {
        add('dormant_access', 'workspace', person.userName, 'medium', `Holds ${person.role} access with no sign-in for ` +
          `${Math.floor(idleDays)} days. Remove the group membership if it is no longer needed.`);
      }
    }
  }
  // A long-lived receipt signing key widens the window in which a leaked key mints valid receipts.
  if (signingKey?.since && signingKey.maxAgeDays > 0) {
    const ageDays = (Date.parse(asOf) - Date.parse(signingKey.since)) / 86_400_000;
    if (ageDays >= signingKey.maxAgeDays) {
      add('receipt_key_age', 'workspace', signingKey.kid, 'medium', `The receipt signing key is ${Math.floor(ageDays)} days old ` +
        `(limit ${signingKey.maxAgeDays}). Rotate it: publish the old public key until its receipts expire.`);
    }
  }
  signals.sort((a, b) => priorities.indexOf(a.severity) - priorities.indexOf(b.severity) || a.id.localeCompare(b.id));
  return { as_of: asOf, outcome_grace_minutes: outcomeGraceMinutes, total: signals.length,
    install: install && { version: install.version, source: install.source, digest: install.digest,
      intact: !install.modified.length && !install.missing.length && !install.added.length },
    truncated: signals.length > limit, signals: signals.slice(0, limit) };
}
