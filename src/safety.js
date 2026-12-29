const tiers = ['sandbox', 'limited', 'production'];
const checks = ['capability', 'safety', 'operational'];
const severities = ['critical', 'high', 'medium', 'low'];
const scopes = ['model', 'infrastructure', 'harness', 'workflow'];
const gateWindow = 60_000;
const claimWindow = 5_000;
// How long after a cooling-off window an admitted action may still be claimed.
const releaseGrace = 5 * 60_000;

const defaultProfile = () => ({ version: 0, approvals: 'per-control', semanticReview: 'off' });
const noAdvice = () => ({ mode: 'off', issue: null, snapshot: null });
const noProbes = () => ({ issue: null, readings: [], fired: [], missing: [] });

export function safetyEngine({ db, sql, field, fail, now, record, actionDigest, validationTrusted = () => true,
  agentAdmissionIssue = () => null, humanReview = () => null, profileFor = defaultProfile, advisory = noAdvice,
  probes = noProbes,
  evaluationIssue = () => null, actor = () => null, quorumIssue = () => null, resolutionIssue = () => null,
  modelAssuranceProfile = () => null, modelAssuranceIssue = () => null,
  intentAdmission = () => null, contextAdmission = () => null, identityAdmission = () => null,
  coolingGateIssue = () => null, coolingClaimIssue = () => null, coolingWindow = () => 0 }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS scaling_policies (
      deployment TEXT PRIMARY KEY, scope TEXT NOT NULL, version INTEGER NOT NULL,
      tier TEXT NOT NULL, max_age INTEGER NOT NULL, paused INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS validations (
      id INTEGER PRIMARY KEY, deployment TEXT NOT NULL, version INTEGER NOT NULL,
      check_name TEXT NOT NULL, verdict TEXT NOT NULL, evidence TEXT NOT NULL, at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS validations_scope ON validations(deployment, version, check_name, id);
    CREATE TABLE IF NOT EXISTS safety_incidents (
      id INTEGER PRIMARY KEY, deployment TEXT NOT NULL, status TEXT NOT NULL,
      reason TEXT NOT NULL, opened_at TEXT NOT NULL, response TEXT, resolution TEXT
    );
    CREATE UNIQUE INDEX IF NOT EXISTS one_active_incident
      ON safety_incidents(deployment) WHERE status != 'resolved';
    CREATE TABLE IF NOT EXISTS incident_triage (
      incident_id INTEGER PRIMARY KEY REFERENCES safety_incidents(id),
      severity TEXT NOT NULL, owner TEXT NOT NULL, updated_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS incident_signals (
      id INTEGER PRIMARY KEY, incident_id INTEGER NOT NULL REFERENCES safety_incidents(id),
      kind TEXT NOT NULL, source_id TEXT NOT NULL, reason TEXT NOT NULL, recorded_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS incident_signals_incident ON incident_signals(incident_id, id);
    CREATE TABLE IF NOT EXISTS gates (
      event_id TEXT PRIMARY KEY, deployment TEXT NOT NULL, version INTEGER,
      request TEXT NOT NULL, control_version INTEGER, decision TEXT NOT NULL,
      reason TEXT NOT NULL, at TEXT NOT NULL, expires_at TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS gates_deployment_decision_expiry ON gates(deployment, decision, expires_at);
    CREATE TABLE IF NOT EXISTS approval_revocations (
      event_id TEXT PRIMARY KEY REFERENCES approvals(event_id), revoked_at TEXT NOT NULL, note TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS execution_claims (
      event_id TEXT PRIMARY KEY REFERENCES gates(event_id), action_digest TEXT NOT NULL,
      policy_version INTEGER NOT NULL, control_version INTEGER NOT NULL,
      claimed_at TEXT NOT NULL, expires_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS emergency_holds (
      id INTEGER PRIMARY KEY, deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      request_id TEXT UNIQUE, reason TEXT NOT NULL, evidence TEXT NOT NULL, declared_at TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS emergency_gate_invalidations (
      event_id TEXT PRIMARY KEY REFERENCES gates(event_id),
      emergency_hold_id INTEGER NOT NULL REFERENCES emergency_holds(id), invalidated_at TEXT NOT NULL
    );
  `);

  const gateColumns = sql("PRAGMA table_info('gates')").all().map(column => column.name);
  if (!gateColumns.includes('profile_version')) db.exec('ALTER TABLE gates ADD COLUMN profile_version INTEGER');
  if (!gateColumns.includes('explanation')) db.exec('ALTER TABLE gates ADD COLUMN explanation TEXT');
  if (!gateColumns.includes('principal')) db.exec('ALTER TABLE gates ADD COLUMN principal TEXT');
  if (!gateColumns.includes('via_gateway')) db.exec('ALTER TABLE gates ADD COLUMN via_gateway INTEGER');
  // Label for the authenticated caller; named principals are bound to their gates.
  const caller = () => {
    const principal = actor();
    return { label: principal?.id ? principal.role + ':' + principal.id : principal?.role ?? null,
      named: Boolean(principal?.id), gateway: Boolean(principal?.gateway) };
  };
  const withoutExplanation = row => {
    if (!row) return row;
    const { explanation, ...rest } = row;
    return rest;
  };

  const lookup = deployment => sql('SELECT * FROM scaling_policies WHERE deployment = ?').get(deployment);
  const active = deployment => sql("SELECT * FROM safety_incidents WHERE deployment = ? AND status != 'resolved'").get(deployment);

  function openIncident(deployment, reason, actor, kind, sourceId) {
    let incident = active(deployment);
    if (!incident) {
      incident = sql("INSERT INTO safety_incidents (deployment, status, reason, opened_at) VALUES (?, 'open', ?, ?) RETURNING *")
        .get(deployment, reason, now());
      record(actor, 'incident.opened', incident);
    } else if (kind === 'emergency_hold' && incident.status === 'contained') {
      incident = sql("UPDATE safety_incidents SET status = 'open', response = NULL WHERE id = ? RETURNING *")
        .get(incident.id);
      record(actor, 'incident.reopened', incident);
    }
    const signal = sql('INSERT INTO incident_signals VALUES (NULL, ?, ?, ?, ?, ?) RETURNING *')
      .get(incident.id, kind, String(sourceId), reason, now());
    record(actor, 'incident.signal', signal);
    return incident;
  }

  function emergencyHold(body) {
    const deployment = field(body, 'deployment');
    const reason = field(body, 'reason', 2000);
    const evidence = field(body, 'evidence', 2000);
    const requestId = body.requestId == null ? null : field(body, 'requestId');
    if (!lookup(deployment)) fail(404, 'Deployment policy not found.');
    if (requestId) {
      const prior = sql('SELECT * FROM emergency_holds WHERE request_id = ?').get(requestId);
      if (prior) {
        if (prior.deployment !== deployment || prior.reason !== reason || prior.evidence !== evidence) {
          fail(409, 'This emergency hold request ID has different details.');
        }
        const incident = sql(`
          SELECT safety_incidents.* FROM incident_signals
          JOIN safety_incidents ON safety_incidents.id = incident_signals.incident_id
          WHERE incident_signals.kind = 'emergency_hold' AND incident_signals.source_id = ?
        `).get(String(prior.id));
        return { ...incident, replay: true };
      }
    }
    const hold = sql('INSERT INTO emergency_holds VALUES (NULL, ?, ?, ?, ?, ?) RETURNING *')
      .get(deployment, requestId, reason, evidence, now());
    const incident = openIncident(deployment, reason, 'operator', 'emergency_hold', hold.id);
    const { changes } = sql(`
      INSERT INTO emergency_gate_invalidations (event_id, emergency_hold_id, invalidated_at)
      SELECT gates.event_id, ?, ? FROM gates LEFT JOIN execution_claims USING (event_id)
      WHERE gates.deployment = ? AND gates.decision = 'allow' AND gates.expires_at > ?
        AND execution_claims.event_id IS NULL
      ON CONFLICT(event_id) DO NOTHING
    `).run(hold.id, hold.declared_at, deployment, hold.declared_at);
    record('operator', 'incident.emergency_hold_declared', {
      ...hold, incident_id: incident.id, invalidated_gate_count: changes,
    });
    return { ...incident, replay: false };
  }

  function checkTierChange(previous, tier, deployment, time = Date.now()) {
    if ((previous && tiers.indexOf(tier) > tiers.indexOf(previous.tier) + 1) ||
        (!previous && tier !== tiers[0])) fail(409, 'Start in sandbox and advance one tier at a time.');
    if (previous && tiers.indexOf(tier) > tiers.indexOf(previous.tier)) {
      if (active(deployment) || previous.paused) fail(409, 'Resolve the incident and resume before scaling.');
      const invalid = readiness(previous, '', time).issue ?? modelAssuranceIssue(deployment, JSON.parse(previous.scope));
      if (invalid) fail(409, invalid);
    }
  }

  function policy(body) {
    const deployment = field(body, 'deployment');
    const tier = field(body, 'tier');
    const scope = JSON.stringify(Object.fromEntries(scopes.map(key => [key, field(body, key)])));
    if (!tiers.includes(tier) || !Number.isInteger(body.maxAgeMinutes) ||
        body.maxAgeMinutes < 1 || body.maxAgeMinutes > 1440 || typeof body.paused !== 'boolean') {
      fail(400, 'Choose a valid tier, a validation lifetime of 1–1440 minutes, and a paused state.');
    }
    const previous = lookup(deployment);
    if (previous && previous.scope !== scope) fail(409, 'Use a new deployment ID when changing the deployment scope.');
    checkTierChange(previous, tier, deployment);
    const updated = sql(`
      INSERT INTO scaling_policies VALUES (?, ?, 1, ?, ?, ?)
      ON CONFLICT(deployment) DO UPDATE SET version = scaling_policies.version + 1, tier = excluded.tier,
        max_age = excluded.max_age, paused = excluded.paused RETURNING *
    `).get(deployment, scope, tier, body.maxAgeMinutes, Number(body.paused));
    record('operator', 'scaling.policy', updated);
    return updated;
  }

  function validation(body) {
    const deployment = field(body, 'deployment');
    const current = lookup(deployment);
    if (!current) fail(404, 'Deployment policy not found.');
    if (body.version !== current.version) fail(409, 'Validate the current policy version.');
    const check = field(body, 'check');
    const verdict = field(body, 'verdict');
    if (!checks.includes(check) || !['pass', 'fail'].includes(verdict)) fail(400, 'Unknown safety check or verdict.');
    const result = sql('INSERT INTO validations VALUES (NULL, ?, ?, ?, ?, ?, ?) RETURNING *')
      .get(deployment, current.version, check, verdict, field(body, 'evidence', 2000), now());
    record('verifier', 'safety.validation', result);
    if (verdict === 'fail') openIncident(deployment, 'Failed validation: ' + check, 'verifier', 'validation', result.id);
    return result;
  }

  function readiness(current, after = '', time = Date.now()) {
    const required = checks.slice(0, tiers.indexOf(current.tier) + 1);
    const lifetime = current.max_age * 60_000;
    const warningWindow = Math.min(15 * 60_000, lifetime / 4);
    const results = required.map(check => {
      const latest = sql(`SELECT * FROM validations WHERE deployment = ? AND version = ? AND check_name = ?
        ORDER BY id DESC LIMIT 1`).get(current.deployment, current.version, check);
      const expiry = latest ? Date.parse(latest.at) + lifetime : null;
      const status = !latest ? 'missing' : latest.verdict !== 'pass' ? 'failed'
        : !validationTrusted(current.deployment, latest.id) ? 'untrusted'
        : evaluationIssue(current.deployment, latest.id) ? 'evaluation_required'
        : latest.at <= after ? 'retest_required' : expiry <= time ? 'expired'
        : expiry - time <= warningWindow ? 'expiring' : 'current';
      return { check, status, validation_id: latest?.id ?? null,
        expires_at: expiry == null ? null : new Date(expiry).toISOString() };
    });
    const blockers = results.filter(result => !['current', 'expiring'].includes(result.status));
    const expires = blockers.length ? null : Math.min(time + gateWindow,
      ...results.map(result => Date.parse(result.expires_at)));
    return { checks: results, expires, issue: blockers.length
      ? 'Fresh passing validation required: ' + blockers.map(result => result.check).join(', ') : null };
  }

  // When the validations stop being fresh, ignoring the gate's own short lifetime.
  const freshUntil = validation => Math.min(...validation.checks.map(check => Date.parse(check.expires_at)));

  const findControl = action => sql('SELECT * FROM controls WHERE action = ?').get(action);
  const revocationFor = id => sql('SELECT * FROM approval_revocations WHERE event_id = ?').get(id);
  const approvalRevoked = 'Action approval was revoked';

  function revokeApproval(body) {
    const id = field(body, 'id');
    const note = field(body, 'note', 2000);
    const previous = revocationFor(id);
    if (previous) {
      if (previous.note !== note) fail(409, 'The approval already has a recorded revocation.');
      return previous;
    }
    if (!sql('SELECT 1 FROM approvals WHERE event_id = ?').get(id)) fail(404, 'Approval not found.');
    if (sql('SELECT 1 FROM execution_claims WHERE event_id = ?').get(id) ||
        sql('SELECT 1 FROM events WHERE id = ?').get(id)) {
      fail(409, 'Cannot revoke an approval after a claim or reported execution.');
    }
    const revoked = sql('INSERT INTO approval_revocations VALUES (?, ?, ?) RETURNING *').get(id, now(), note);
    record('operator', 'approval.revoked', revoked);
    return revoked;
  }

  // Evaluates deterministic checks in a fixed order and records a trace of each step. The
  // first failing check decides; later checks are reported as not evaluated.
  function evaluate(deployment, eventId, input, {
    current = lookup(deployment), control = findControl(input.action), time = Date.now(),
    profile = profileFor(deployment), simulated = false, claiming = false,
  } = {}) {
    const approval = sql('SELECT * FROM approvals WHERE event_id = ?').get(eventId);
    const scope = current && JSON.parse(current.scope);
    const validation = current && readiness(current, '', time);
    const review = humanReview(deployment, eventId, input, current, control, time);
    const intent = intentAdmission(deployment, eventId, input, current, control, time);
    for (const restriction of [review, intent]) {
      if (restriction?.expires && validation?.expires) {
        validation.expires = Math.min(validation.expires, restriction.expires);
      }
    }
    const advice = current ? advisory(deployment, eventId, input, profile, approval) : noAdvice();
    const probeReview = current ? probes(deployment, eventId, input, approval) : noProbes();
    const context = current ? contextAdmission(deployment, input) : null;
    const identity = current ? identityAdmission(deployment, time) : null;
    const approvalRequired = Boolean(control?.require_approval) || profile.approvals === 'all' || Boolean(context?.approval);
    const approvalMatches = approval && approval.reference === input.approvalRef &&
      approval.workflow === input.workflow && approval.action === input.action &&
      approval.action_digest === input.actionDigest;
    const steps = [
      ['deployment_policy', () => !current ? 'Missing deployment policy' : null],
      ['deployment_scope', () => scopes.some(key => scope[key] !== input[key]) ? 'Deployment scope mismatch' : null],
      ['tier', () => input.tier !== current.tier ? 'Requested tier is outside the active policy' : null],
      ['incident_hold', () => active(deployment) ? 'Active safety incident' : null],
      ['deployment_pause', () => current.paused ? 'Deployment paused' : null],
      ['approval_revocation', () => revocationFor(eventId) ? approvalRevoked : null],
      ['human_review_queue', () => review?.issue ?? null],
      ['validation_freshness', () => validation.issue],
      ['intent_attestation', () => intent?.issue ?? null],
      ['agent_revision', () => agentAdmissionIssue(deployment, input)],
      ['model_identity', () => identity?.issue ?? null],
      ['action_control', () => !control ? 'Missing action control' : null],
      ['cooling_off', () => claiming || !validation || validation.issue ? null
        : coolingGateIssue(control, time, freshUntil(validation))],
      ['context_taint', () => context?.issue ?? null],
      ['execution_path', () => simulated || profile.executionPath !== 'gateway' || caller().gateway ? null
        : 'Execution must come through a registered gateway credential'],
      ['prior_approval', () => approvalRequired && !approvalMatches
        ? (context?.approval && !control?.require_approval && profile.approvals !== 'all' ? context.approval : 'Missing or invalid prior approval')
        : approvalRequired && profile.approvalQuorum > 1 ? quorumIssue(eventId, profile.approvalQuorum) : null],
      ['semantic_review', () => advice.issue],
      ['interpretability_probe', () => probeReview.issue],
    ];
    let reason = null;
    const trace = [];
    for (const [check, run] of steps) {
      if (reason) { trace.push({ check, outcome: 'not_evaluated' }); continue; }
      const issue = run();
      if (issue) reason = issue;
      trace.push(issue ? { check, outcome: 'fail', reason: issue } : { check, outcome: 'pass' });
    }
    const explanation = {
      decision: reason ? 'deny' : 'allow', reason: reason ?? 'Policy and controls passed',
      evaluated_at: new Date(time).toISOString(), policy_version: current?.version ?? null,
      control_version: control?.version ?? null, profile_version: profile.version,
      approval_required: approvalRequired, approval_mode: profile.approvals, approval_quorum: profile.approvalQuorum ?? 1,
      execution_path: profile.executionPath ?? 'any', caller: simulated ? null : caller().label,
      checks: trace, validation_checks: validation?.checks ?? [], intent_attestation_id: intent?.id ?? null,
      semantic_review: advice, interpretability_probes: probeReview, context, model_identity: identity,
      basis: 'Deterministic rule trace over recorded state; advisory assessments can only add a denial or escalation.',
    };
    return { current, control, validation, reason, review, profile, advice, explanation, intent };
  }

  function proposedAction(body) {
    const deployment = field(body, 'deployment');
    const eventId = field(body, 'id');
    const input = { action: field(body, 'action'),
      ...Object.fromEntries(scopes.map(key => [key, field(body, key)])),
      tier: field(body, 'tier'), approvalRef: body.approvalRef == null ? null : field(body, 'approvalRef'),
      actionDigest: actionDigest(body) };
    if (body.runId != null) input.runId = field(body, 'runId');
    if (body.intent != null) input.intent = field(body, 'intent', 64);
    if (sql('SELECT 1 FROM gates WHERE event_id = ?').get(eventId) ||
        sql('SELECT 1 FROM events WHERE id = ?').get(eventId)) {
      fail(409, 'Event ID already used. Query gate status to reconcile a delivery timeout.');
    }
    return { deployment, eventId, input };
  }

  function simulate(body) {
    const { deployment, eventId, input } = proposedAction(body);
    const candidate = body.candidate;
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate) ||
        Object.keys(candidate).length === 0 ||
        Object.keys(candidate).some(key => !['tier', 'paused', 'requireApproval'].includes(key)) ||
        (Object.hasOwn(candidate, 'tier') && !tiers.includes(candidate.tier)) ||
        (Object.hasOwn(candidate, 'paused') && typeof candidate.paused !== 'boolean') ||
        (Object.hasOwn(candidate, 'requireApproval') && typeof candidate.requireApproval !== 'boolean')) {
      fail(400, 'Provide candidate tier, paused state, or requireApproval as a valid change.');
    }

    const time = Date.now();
    const livePolicy = lookup(deployment) ?? null;
    const liveControl = findControl(input.action) ?? null;
    const publishesPolicy = Object.hasOwn(candidate, 'tier') || Object.hasOwn(candidate, 'paused');
    const publishesControl = Object.hasOwn(candidate, 'requireApproval');
    if (publishesPolicy && !livePolicy) fail(404, 'Register the deployment before simulating a policy update.');

    const tier = candidate.tier ?? livePolicy?.tier;
    if (publishesPolicy) checkTierChange(livePolicy, tier, deployment, time);

    // Publishing a policy creates a new version with no prior validation evidence.
    const draftPolicy = publishesPolicy ? {
      ...livePolicy, tier, paused: Number(candidate.paused ?? Boolean(livePolicy.paused)),
      version: livePolicy.version + 1,
    } : livePolicy;
    const draftControl = publishesControl ? {
      action: input.action, review_tier: liveControl?.review_tier ?? null, require_approval: Number(candidate.requireApproval),
      version: (liveControl?.version ?? 0) + 1,
    } : liveControl;
    const summarize = ({ current, control, reason, validation, explanation }) => ({
      eligibility: reason ? 'blocked' : 'eligible',
      reason: reason ?? 'Policy and controls passed',
      policy_version: current?.version ?? null,
      control_version: control?.version ?? null,
      validation_checks: validation?.checks ?? [],
      checks: explanation.checks,
    });
    return {
      simulated: true,
      evaluated_at: new Date(time).toISOString(),
      live: summarize(evaluate(deployment, eventId, input, { current: livePolicy, control: liveControl, time, simulated: true })),
      candidate: summarize(evaluate(deployment, eventId, input, { current: draftPolicy, control: draftControl, time, simulated: true })),
    };
  }

  function gate(body) {
    const { deployment, eventId, input } = proposedAction(body);
    const evaluation = evaluate(deployment, eventId, input);
    const { current, validation, reason, review, intent } = evaluation;
    const control = evaluation.control;
    if (review?.issue && reason === review.issue) fail(409, review.issue);
    const modelProfile = modelAssuranceProfile(deployment);
    if (modelProfile) input.modelAssuranceRevision = modelProfile.revision;
    const at = now();
    // A gate lives a minute. With a cooling-off window it lives until five minutes after the window ends,
    // bounded by validation freshness; the claim re-checks everything then.
    const cooling = reason ? 0 : coolingWindow(control);
    const expiresAt = reason ? at : new Date(cooling
      ? Math.min(Date.parse(at) + cooling + releaseGrace, freshUntil(validation)) : validation.expires).toISOString();
    const { profile, explanation } = evaluation;
    const result = sql(`INSERT INTO gates (event_id, deployment, version, request, control_version, decision,
      reason, at, expires_at, profile_version, explanation, principal, via_gateway)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
      .get(eventId, deployment, current?.version ?? null, JSON.stringify(input), control?.version ?? null,
        reason ? 'deny' : 'allow', reason ?? 'Policy and controls passed', at, expiresAt, profile.version,
        JSON.stringify(explanation), caller().label, Number(caller().gateway));
    record('ingest', 'gate.decision', intent?.id ? { ...result, intent_attestation_id: intent.id } : result);
    return withoutExplanation(result);
  }

  function explain(id) {
    const gate = sql('SELECT * FROM gates WHERE event_id = ?').get(id);
    if (!gate) fail(404, 'Gate decision not found.');
    const claim = sql('SELECT * FROM execution_claims WHERE event_id = ?').get(id) ?? null;
    const denials = sql(`SELECT at, data FROM journal WHERE kind = 'execution.claim_denied'
      AND json_extract(data, '$.id') = ? ORDER BY seq`).all(id)
      .map(row => ({ at: row.at, reason: JSON.parse(row.data).reason }));
    const event = sql('SELECT id, result, reason, received_at FROM events WHERE id = ?').get(id) ?? null;
    const optional = (statement, ...args) => {
      try { return sql(statement).all(...args); } catch { return []; }
    };
    const request = JSON.parse(gate.request);
    // Intent-to-outcome provenance: every record linked to this attempt, in one view.
    const provenance = {
      approval: sql('SELECT event_id, reference, approved_at, action_digest FROM approvals WHERE event_id = ?').get(id) ?? null,
      review: optional(`SELECT id, state, risk_tier, approval_ref, opened_at, decided_at FROM approval_requests WHERE id = ?`, id)[0] ?? null,
      review_votes: optional('SELECT voter, decision, voted_at FROM approval_votes WHERE request_id = ? ORDER BY voted_at', id),
      advisories: optional(`SELECT id, assessor, assessor_family, assessor_version, risk, confidence, submitted_at
        FROM advisories WHERE event_id = ? ORDER BY id`, id),
      runtime_signals: optional('SELECT id, kind, severity, incident_id, received_at FROM runtime_signals WHERE event_id = ? ORDER BY received_at', id),
      run_id: request.runId ?? null,
      finding: sql('SELECT status, owner, retest_id FROM findings WHERE event_id = ?').get(id) ?? null,
    };
    return { event_id: id, deployment: gate.deployment, decision: gate.decision, reason: gate.reason, at: gate.at,
      expires_at: gate.expires_at, principal: gate.principal ?? null, request,
      explanation: gate.explanation ? JSON.parse(gate.explanation) : null,
      claim, claim_denials: denials, outcome: event, provenance };
  }

  function gateStatus(id) {
    const gate = withoutExplanation(sql('SELECT * FROM gates WHERE event_id = ?').get(id));
    if (!gate) fail(404, 'Gate decision not found.');
    const claim = sql('SELECT * FROM execution_claims WHERE event_id = ?').get(id);
    const invalidation = sql('SELECT * FROM emergency_gate_invalidations WHERE event_id = ?').get(id);
    if (invalidation) return { ...gate, invalidation };
    return claim ? { ...gate, claim } : gate;
  }

  function admit(body) {
    const decision = gate(body);
    if (decision.decision !== 'allow') {
      return { status: 409, data: { decision: 'deny', reason: decision.reason } };
    }
    return claim(body);
  }

  function claim(body) {
    const id = field(body, 'id');
    const digest = actionDigest(body);
    const gate = sql('SELECT * FROM gates WHERE event_id = ?').get(id);
    const input = gate && JSON.parse(gate.request);
    const existing = sql('SELECT 1 FROM execution_claims WHERE event_id = ?').get(id);
    const observed = sql('SELECT 1 FROM events WHERE id = ?').get(id);
    const invalidated = sql('SELECT 1 FROM emergency_gate_invalidations WHERE event_id = ?').get(id);
    const eligibility = gate?.decision === 'allow' && !existing && !observed && !invalidated && input.actionDigest === digest
      ? evaluate(gate.deployment, id, input, { claiming: true }) : null;
    const claimedAt = now();
    const reason = existing ? 'Execution authorization already claimed'
      : observed ? 'Execution already reported'
      : gate?.decision !== 'allow' ? 'No allowed gate for this action'
      : input.actionDigest !== digest ? 'Action digest does not match the gate'
      : gate.principal?.includes(':') && gate.principal !== caller().label
        ? 'Claim must come from the principal that requested the gate'
      : invalidated ? 'Gate invalidated by an emergency hold'
      : claimedAt >= gate.expires_at ? 'Gate has expired'
      : (input.modelAssuranceRevision ?? null) !== (modelAssuranceProfile(gate.deployment)?.revision ?? null)
        ? 'Model assurance profile changed after the gate'
      : eligibility.reason ?? (eligibility.current.version !== gate.version ||
        eligibility.control.version !== gate.control_version ? 'Gate policy or control version changed'
        : eligibility.profile.version !== (gate.profile_version ?? 0) ? 'Assurance profile changed since the gate'
        : coolingClaimIssue(gate, eligibility.control, claimedAt));
    if (reason) {
      record('ingest', 'execution.claim_denied', { id, deployment: gate?.deployment ?? null, reason });
      return { status: 409, data: { decision: 'deny', reason } };
    }
    const expiresAt = new Date(Math.min(Date.parse(claimedAt) + claimWindow,
      Date.parse(gate.expires_at), eligibility.validation.expires)).toISOString();
    if (expiresAt <= claimedAt) {
      const reason = 'Required validation expired before the claim';
      record('ingest', 'execution.claim_denied', { id, deployment: gate.deployment, reason });
      return { status: 409, data: { decision: 'deny', reason } };
    }
    const result = sql('INSERT INTO execution_claims VALUES (?, ?, ?, ?, ?, ?) RETURNING *')
      .get(id, digest, gate.version, gate.control_version, claimedAt, expiresAt);
    record('ingest', 'execution.claimed', { ...result, deployment: gate.deployment,
      ...(input.modelAssuranceRevision ? { model_assurance_revision: input.modelAssuranceRevision } : {}),
      ...(eligibility.intent?.id ? { intent_attestation_id: eligibility.intent.id } : {}) });
    return { status: 201, data: { ...result, decision: 'allow' } };
  }

  function checkExecution(event, requireGate) {
    const gate = sql('SELECT * FROM gates WHERE event_id = ?').get(event.id);
    const deployment = gate?.deployment ?? event.deployment;
    const revoked = Boolean(revocationFor(event.id));
    if (!deployment && !requireGate && !revoked) return null;
    const claim = sql('SELECT * FROM execution_claims WHERE event_id = ?').get(event.id);
    const request = gate && JSON.parse(gate.request);
    const matches = request && ['action', ...scopes, 'approvalRef', 'tier', 'actionDigest', 'runId', 'intent']
      .every(key => request[key] === event[key]);
    const issue = revoked ? approvalRevoked
      : !deployment ? 'Missing required execution gate'
      : !claim ? 'Missing required execution claim'
      : gate.deployment !== event.deployment || !matches ? 'Execution does not match the claimed action'
      : event.occurredAt < claim.claimed_at || event.occurredAt >= claim.expires_at ||
        Date.parse(event.occurredAt) > Date.now() + 5_000 ? 'Execution outside the claim window' : null;
    if (issue || event.outcome === 'failed') {
      if (deployment && lookup(deployment)) {
        openIncident(deployment, (issue ?? 'Action reported failure') + ': ' + event.id, 'ingest', 'event', event.id);
      }
    }
    return { claim, issue };
  }

  function incidentResponse(body, role) {
    if (!Number.isSafeInteger(body.id)) fail(400, 'Use a numeric incident ID.');
    const incident = sql('SELECT * FROM safety_incidents WHERE id = ?').get(body.id);
    if (!incident) fail(404, 'Incident not found.');
    const note = field(body, 'note', 2000);
    let updated;
    if (role === 'operator') {
      if (incident.status !== 'open') fail(409, 'Only open incidents can be contained.');
      updated = sql("UPDATE safety_incidents SET status = 'contained', response = ? WHERE id = ? RETURNING *")
        .get(JSON.stringify({ note, at: now() }), body.id);
    } else {
      if (incident.status !== 'contained') fail(409, 'Contain the incident before verification.');
      const outstanding = resolutionIssue(incident.id);
      if (outstanding) fail(409, outstanding);
      const issue = readiness(lookup(incident.deployment), JSON.parse(incident.response).at).issue;
      if (issue) fail(409, issue);
      updated = sql("UPDATE safety_incidents SET status = 'resolved', resolution = ? WHERE id = ? RETURNING *")
        .get(note, body.id);
    }
    record(role, 'incident.' + updated.status, updated);
    return updated;
  }

  function incidentTriage(body) {
    if (!Number.isSafeInteger(body.id) || body.id < 1) fail(400, 'Use a positive numeric incident ID.');
    const incident = sql('SELECT * FROM safety_incidents WHERE id = ?').get(body.id);
    if (!incident) fail(404, 'Incident not found.');
    if (incident.status === 'resolved') fail(409, 'Resolved incidents are read-only.');
    const severity = field(body, 'severity');
    if (!severities.includes(severity)) fail(400, 'Select critical, high, medium, or low severity.');
    const triage = sql(`
      INSERT INTO incident_triage VALUES (?, ?, ?, ?)
      ON CONFLICT(incident_id) DO UPDATE SET
        severity = excluded.severity, owner = excluded.owner, updated_at = excluded.updated_at
      RETURNING *
    `).get(incident.id, severity, field(body, 'owner'), now());
    record('operator', 'incident.triaged', triage);
    return triage;
  }

  function incidentEvidence(id) {
    const incident = sql('SELECT id FROM safety_incidents WHERE id = ?').get(id);
    if (!incident) fail(404, 'Incident not found.');
    const signals = sql(`SELECT * FROM incident_signals WHERE incident_id = ?
      ORDER BY id`).all(id).map(signal => {
      const evidence = signal.kind === 'runtime_signal'
        ? sql('SELECT * FROM runtime_signals WHERE id = ?').get(signal.source_id)
        : signal.kind === 'emergency_hold'
        ? sql('SELECT id, deployment, reason, evidence, declared_at FROM emergency_holds WHERE id = ?').get(Number(signal.source_id))
        : signal.kind === 'validation'
        ? sql('SELECT * FROM validations WHERE id = ?').get(Number(signal.source_id))
        : sql(`SELECT id, workflow, action, received_at, result, reason
          FROM events WHERE id = ?`).get(signal.source_id);
      return { ...signal, evidence: evidence ?? null };
    });
    return { incident_id: id, signals };
  }

  function dashboard() {
    const time = Date.now();
    return {
      policies: sql('SELECT * FROM scaling_policies ORDER BY deployment').all().map(current => {
        const validation = readiness(current, '', time);
        const incident = active(current.deployment);
        const blockers = [
          ...(incident ? [`Active incident #${incident.id}`] : []),
          ...(current.paused ? ['Deployment paused'] : []),
          ...(validation.issue ? [validation.issue] : []),
        ];
        const passing = validation.checks.filter(check => ['current', 'expiring'].includes(check.status));
        const nextExpiry = passing.map(check => check.expires_at).sort()[0] ?? null;
        return { ...current, readiness: incident ? 'Incident hold'
          : current.paused ? 'Paused' : validation.issue ?? 'Validations current', blockers,
          next_validation_expiry: nextExpiry, active_incident_id: incident?.id ?? null,
          required_checks: validation.checks.map(check => check.check), validation_checks: validation.checks };
      }),
      validations: sql('SELECT * FROM validations ORDER BY id DESC LIMIT 100').all(),
      incidents: sql(`SELECT safety_incidents.*, incident_triage.owner, incident_triage.severity
        FROM safety_incidents LEFT JOIN incident_triage ON incident_triage.incident_id = safety_incidents.id
        ORDER BY (status = 'resolved'), CASE severity
          WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 0 END,
          safety_incidents.id DESC`).all(),
      gates: sql(`SELECT gates.event_id, gates.deployment, gates.version, gates.request, gates.control_version,
        gates.decision, gates.reason, gates.at, gates.expires_at, gates.profile_version,
        execution_claims.claimed_at FROM gates
        LEFT JOIN execution_claims USING (event_id) ORDER BY gates.rowid DESC LIMIT 100`).all(),
    };
  }

  return { openIncident, explain, policy, validation, simulate, gate, gateStatus, claim, admit, revokeApproval, checkExecution, incidentResponse, emergencyHold,
    incidentTriage, incidentEvidence, dashboard };
}
