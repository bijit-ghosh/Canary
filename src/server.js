import { createServer } from 'node:http';
import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, randomUUID } from 'node:crypto';
import { readFileSync, watchFile } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { openDatabase } from './storage/index.js';
import { genesisHash, journalHash } from './evidence.js';
import { createIdentity } from './identity.js';
import { monitoringSnapshot } from './monitoring.js';
import { assuranceMetrics, metricsWindows } from './metrics.js';
import { pilotInstaller } from './pilot.js';
import { riskRegister } from './risk.js';
import { complianceRegister } from './compliance.js';
import { validationAttestations } from './validation-attestation.js';
import { coverageReview } from './coverage.js';
import { agentInventory } from './agents.js';
import { approvalQueue } from './approval-queue.js';
import { intentGuardrails } from './intent.js';
import { modelAssurance } from './model-assurance.js';
import { claimBudgets } from './claim-budgets.js';
import { safetyEngine } from './safety.js';
import { assuranceProfiles } from './assurance-profile.js';
import { advisoryAssessments } from './advisory.js';
import { runtimeMonitor } from './runtime-monitor.js';
import { evaluationEvidence, normalizeEvaluation } from './evaluation-evidence.js';
import { interpretabilityPlane } from './interpretability.js';
import { runtimeProbes } from './probes.js';
import { enterprisePerimeter } from './perimeter.js';
import { accessGuard, databaseCounterStore, memoryCounterStore } from './access-guard.js';
import { claimReceipts } from './receipts.js';
import { changeControl } from './change-control.js';
import { resultScreens } from './result-screens.js';
import { contextGovernance } from './context.js';
import { modelIdentity } from './model-identity.js';
import { coolingOff } from './cooling-off.js';
import { createLeakGuard, createTelemetry, routeLabel } from './telemetry.js';
import { checkInstall, installIntact } from './integrity.js';
import { ScimError, scimConfig, scimDirectory, scimErrorBody } from './scim.js';
import { accessReview, bindingCookie, singleSignOn, SsoError, ssoConfig } from './sso.js';

const demo = process.env.CANARY_DEMO === '1' || process.argv.includes('--demo');
const dashboardEnabled = process.env.CANARY_DASHBOARD !== '0';
const identity = createIdentity(process.env, demo);
function reloadCredentials(source) {
  try {
    const { principals } = identity.reload();
    console.log(`Canary reloaded ${principals} named credentials (${source}).`);
  } catch (error) {
    console.error(`Canary kept the previous credentials; reload failed (${source}): ${error.message}`);
  }
}
if (identity.credentialsPath) {
  process.on('SIGHUP', () => reloadCredentials('SIGHUP'));
  const seconds = Number(process.env.CANARY_CREDENTIALS_RELOAD_SECONDS ?? 0);
  if (Number.isInteger(seconds) && seconds > 0) {
    watchFile(identity.credentialsPath, { interval: seconds * 1000 }, (current, previous) => {
      if (current.mtimeMs !== previous.mtimeMs) reloadCredentials('file change');
    }).unref();
  }
}
const requestIdentity = new AsyncLocalStorage();
const hash = value => createHash('sha256').update(value).digest('hex');

const db = openDatabase({ env: process.env, demo, DatabaseSync });
db.exec(`
  PRAGMA foreign_keys = ON;
  PRAGMA journal_mode = WAL;
  PRAGMA busy_timeout = 5000;
  CREATE TABLE IF NOT EXISTS controls (
    action TEXT PRIMARY KEY, version INTEGER NOT NULL, require_approval INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS approvals (
    event_id TEXT PRIMARY KEY, workflow TEXT NOT NULL, action TEXT NOT NULL,
    reference TEXT NOT NULL, approved_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, workflow TEXT NOT NULL, action TEXT NOT NULL, received_at TEXT NOT NULL,
    payload TEXT NOT NULL, control_version INTEGER, result TEXT NOT NULL, reason TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS findings (
    event_id TEXT PRIMARY KEY REFERENCES events(id), status TEXT NOT NULL,
    owner TEXT, remediation TEXT, submitted_at TEXT,
    retest_id TEXT REFERENCES events(id), verification TEXT
  );
  CREATE TABLE IF NOT EXISTS journal (
    seq INTEGER PRIMARY KEY, at TEXT NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL,
    data TEXT NOT NULL, previous_hash TEXT NOT NULL, hash TEXT NOT NULL
  );
`);
// Prepared statements are reused: preparation was the largest single CPU cost per admission. The
// cache is bounded because a few callers build statement text; node:sqlite resets a statement after
// each get, all or run, and nothing in Canary iterates a statement while reusing it.
const statements = new Map();
const sql = statement => {
  let prepared = statements.get(statement);
  if (!prepared) {
    if (statements.size >= 1000) statements.clear();
    prepared = db.prepare(statement);
    statements.set(statement, prepared);
  }
  return prepared;
};
const now = () => new Date().toISOString();
const fail = (status, message) => { throw Object.assign(new Error(message), { status }); };

function record(actor, kind, data) {
  const prior = sql('SELECT seq, hash FROM journal ORDER BY seq DESC LIMIT 1').get();
  const principal = requestIdentity.getStore();
  const attributedActor = principal?.id && principal.role === actor ? actor + ':' + principal.id : actor;
  const entry = {
    seq: (prior?.seq ?? 0) + 1, at: now(), actor: attributedActor, kind,
    data: JSON.stringify(data), previous_hash: prior?.hash ?? genesisHash,
  };
  sql('INSERT INTO journal VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(...Object.values(entry), journalHash(entry));
}

function transaction(operation) {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = operation();
    db.exec('COMMIT');
    return result;
  } catch (error) {
    db.exec('ROLLBACK');
    throw error;
  }
}

function field(body, key, max = 120) {
  const value = body[key];
  if (typeof value !== 'string' || !value.trim() || value.length > max) {
    fail(400, key + ' must be a nonempty string of at most ' + max + ' characters.');
  }
  return value.trim();
}

function requireDeploymentScope(principal, operation, id, requested) {
  if (!principal.deployments) return;
  const forbidden = () => fail(403, 'This credential is not scoped for the action deployment.');
  if (!['gate', 'status', 'claim', 'event'].includes(operation)) forbidden();
  if (requested !== undefined && !principal.deployments.has(requested)) forbidden();

  const gate = sql('SELECT deployment FROM gates WHERE event_id = ?').get(id);
  const event = sql("SELECT json_extract(payload, '$.deployment') AS deployment FROM events WHERE id = ?").get(id);
  const stored = gate?.deployment ?? event?.deployment;
  for (const record of [gate, event]) {
    if (record && (!principal.deployments.has(record.deployment) || record.deployment !== stored)) forbidden();
  }
  if (stored && requested !== undefined && stored !== requested) forbidden();
  if ((operation === 'status' || operation === 'claim') && !gate) forbidden();
  if (operation === 'event' && (!requested || !stored)) forbidden();
  if (operation === 'gate' && (!requested ||
      !sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(requested))) forbidden();
}

function requireWriteDeploymentScope(principal, path, body) {
  if (!principal.deployments) return;
  if (path === '/api/vetoes') {
    const gate = sql('SELECT deployment FROM gates WHERE event_id = ?').get(field(body, 'id'));
    if (gate && !principal.deployments.has(gate.deployment)) fail(403, 'This credential is not scoped for the deployment.');
    return;
  }
  if (path === '/api/interpretability/experiments' || path === '/api/interpretability/results') {
    const deployment = path.endsWith('experiments') ? field(body, 'deployment')
      : interpretability.deploymentOf(field(body, 'experimentId'));
    if (!principal.deployments.has(deployment)) fail(403, 'This credential is not scoped for the deployment.');
    return;
  }
  if (path === '/api/monitor/signals' || path === '/api/advisories' || path === '/api/monitor/responses' ||
      path === '/api/probe-readings' || path === '/api/result-screens' || path === '/api/context/reads' ||
      path === '/api/context/sources' || path === '/api/context/policies' || path === '/api/model-identity' ||
      path === '/api/model-identity/attestations') {
    if (!principal.deployments.has(field(body, 'deployment'))) {
      fail(403, 'This credential is not scoped for the deployment.');
    }
    if (path === '/api/monitor/responses') {
      if (!principal.deployments.has(monitor.deploymentOf(field(body, 'signalId')))) {
        fail(403, 'This credential is not scoped for the deployment.');
      }
      return;
    }
    if (path === '/api/monitor/signals' && body.eventId != null) {
      const gate = sql('SELECT deployment FROM gates WHERE event_id = ?').get(field(body, 'eventId'));
      if (gate && !principal.deployments.has(gate.deployment)) fail(403, 'This credential is not scoped for the deployment.');
    }
    return;
  }
  if (path === '/api/approval-requests') {
    const requested = field(body, 'deployment');
    const existing = reviews.lookup(field(body, 'id'));
    if (!principal.deployments.has(requested) || (existing && existing.deployment !== requested)) {
      fail(403, 'This credential is not scoped for the review deployment.');
    }
    return;
  }
  if (path === '/api/agent-runs' || path === '/api/agent-runs/close') {
    const id = field(body, 'id');
    const existing = agents.runById(id);
    const requested = path === '/api/agent-runs' ? field(body, 'deployment') : existing?.deployment;
    if (!principal.deployments.has(requested) || (existing && existing.deployment !== requested)) {
      fail(403, 'This credential is not scoped for the agent run deployment.');
    }
    return;
  }
  const operation = { '/api/admissions': 'gate', '/api/gates': 'gate', '/api/claims': 'claim', '/api/events': 'event' }[path];
  const id = field(body, 'id');
  const requested = body.deployment == null && operation === 'claim' ? undefined : field(body, 'deployment');
  requireDeploymentScope(principal, operation, id, requested);
}

function actionDigest(body) {
  const value = body.actionDigest;
  if (typeof value !== 'string' || !/^[a-f0-9]{64}$/.test(value)) {
    fail(400, 'actionDigest must be a lowercase SHA-256 hex digest.');
  }
  return value;
}

transaction(() => {
  if (!sql("PRAGMA table_info('controls')").all().some(column => column.name === 'review_tier')) {
    db.exec('ALTER TABLE controls ADD COLUMN review_tier TEXT');
  }
  if (!sql("PRAGMA table_info('approvals')").all().some(column => column.name === 'action_digest')) {
    db.exec('ALTER TABLE approvals ADD COLUMN action_digest TEXT');
  }
});
const safety = safetyEngine({ db, sql, field, fail, now, record, actionDigest,
  humanReview: (...args) => reviews.evaluate(...args),
  profileFor: deployment => profiles.current(deployment),
  advisory: (...args) => advisories.assess(...args),
  probes: (...args) => probes.assess(...args),
  evaluationIssue: (deployment, id) => evaluations.issue(id, profiles.current(deployment).evaluationEvidence === 'required'),
  intentAdmission: (...args) => intent.evaluate(...args),
  contextAdmission: (...args) => context.assess(...args),
  identityAdmission: (...args) => modelIdentities.assess(...args),
  coolingGateIssue: (...args) => cooling.gateIssue(...args),
  coolingClaimIssue: (...args) => cooling.claimIssue(...args),
  coolingWindow: control => cooling.windowOf(control),
  agentAdmissionIssue: (deployment, input) => agents.admissionIssue(deployment, input) ??
    claimBudget.admissionIssue(deployment, input) ?? assurance.admissionIssue(deployment, input),
  modelAssuranceIssue: (deployment, input) => assurance.admissionIssue(deployment, input),
  modelAssuranceProfile: deployment => assurance.latest(deployment),
  actor: () => requestIdentity.getStore() ?? null,
  quorumIssue: (id, quorum) => reviews.quorumIssue(id, quorum),
  resolutionIssue: incidentId => monitor.resolutionIssue(incidentId),
  validationTrusted: (deployment, id) => (profiles.current(deployment).signedValidation !== 'required' ||
    validationAttestation.required(deployment)) && validationAttestation.trusts(deployment, id) });
const validationAttestation = validationAttestations({ db, sql, field, fail, now, record,
  configuration: process.env.CANARY_VALIDATION_ATTESTATION });
const profiles = assuranceProfiles({ db, sql, field, fail, now, record,
  attestationRequired: deployment => validationAttestation.required(deployment) });
// Whether the approval for an attempt was journaled after every entry of a kind for that attempt. Timestamps
// have millisecond resolution; the journal is one total order, so it settles a tie exactly.
function journaledAfter(eventId, kind) {
  const pattern = '%"event_id":' + JSON.stringify(eventId).replace(/[\\%_]/g, character => '\\' + character) + '%';
  const seqOf = journalKind => sql(`SELECT MAX(seq) AS seq FROM journal WHERE kind = ? AND data LIKE ? ESCAPE '\\'`)
    .get(journalKind, pattern).seq;
  const approved = seqOf('approval.recorded');
  const latest = seqOf(kind);
  return approved != null && latest != null && approved > latest;
}
const advisories = advisoryAssessments({ db, sql, field, fail, now, record,
  approvedAfterEscalation: eventId => journaledAfter(eventId, 'advisory.recorded') });
const evaluations = evaluationEvidence({ db, sql, fail, record });
const interpretability = interpretabilityPlane({ db, sql, field, fail, now, record, principalLabel: () => {
  const principal = requestIdentity.getStore();
  return principal ? (principal.id ? principal.role + ':' + principal.id : principal.role) : null;
} });
const probes = runtimeProbes({ db, sql, field, fail, now, record, provenance: id => interpretability.provenance(id),
  approvedAfterReading: eventId => journaledAfter(eventId, 'probe.reading') });
const screens = resultScreens({ db, sql, field, fail, now, record });
const context = contextGovernance({ db, sql, field, fail, now, record });
const modelIdentities = modelIdentity({ db, sql, field, fail, now, record });
const cooling = coolingOff({ db, sql, field, fail, now, record, caller: () => {
  const principal = requestIdentity.getStore();
  return { label: principal?.id ? principal.role + ':' + principal.id : principal?.role ?? 'operator' };
} });
const perimeterAge = Number(process.env.CANARY_PERIMETER_PROBE_MAX_AGE_HOURS ?? 168);
if (!Number.isFinite(perimeterAge) || perimeterAge <= 0) throw new Error('CANARY_PERIMETER_PROBE_MAX_AGE_HOURS must be a positive number.');
const perimeter = enterprisePerimeter({ db, sql, field, fail, now, record, probeMaxAgeHours: perimeterAge });
const monitor = runtimeMonitor({ db, sql, field, fail, now, record, openIncident: safety.openIncident,
  profileFor: deployment => profiles.current(deployment) });

const agents = agentInventory({ db, sql, field, fail, now, record });
const assurance = modelAssurance({ db, sql, field, fail, now, record });
const claimBudget = claimBudgets({ db, sql, field, fail, now, record, agents });
const intent = intentGuardrails({ db, sql, field, fail, now, record, actionDigest });
const receipts = transaction(() => claimReceipts({ db, sql, now }));
const changes = transaction(() => changeControl({ db, sql, now, fail, record }));
// A last check that no credential or receipt leaves in spans, request IDs or the access log.
const leakGuard = createLeakGuard({ env: process.env, isKey: value => identity.isKey(value) });
const telemetry = createTelemetry({ sql, guard: leakGuard });
// Access-guard counters live in the database by default, so every process on the workspace shares one limit.
const guard = accessGuard({ store: process.env.CANARY_ACCESS_STORE === 'memory' ? memoryCounterStore()
  : transaction(() => databaseCounterStore({ db, sql })) });
const receiptKeyMaxAgeDays = Number(process.env.CANARY_RECEIPT_KEY_MAX_AGE_DAYS ?? 90);
const dormantAccessDays = Number(process.env.CANARY_DORMANT_ACCESS_DAYS ?? 90);
// People provisioned through SCIM, for the access signals in monitoring.
const peopleAccess = () => directory ? { ...accessReview({ sql, directory, now, sessions: Boolean(sso) }),
  dormantDays: sso ? dormantAccessDays : 0 } : null;
// People: SCIM provisioning from the identity provider, and single sign-on for provisioned users.
const directory = (settings => settings && scimDirectory({ db, sql, record, now, config: settings }))(scimConfig(process.env));
const sso = (settings => {
  if (!settings) return null;
  if (!directory) throw new Error('Single sign-on needs SCIM provisioning: set CANARY_SCIM_TOKEN.');
  return singleSignOn({ db, sql, record, now, config: settings, directory });
})(ssoConfig(process.env));
const admissionRoutes = { '/api/gates': 'gate', '/api/claims': 'claim', '/api/admissions': 'admission' };
const coverage = coverageReview({ sql, field, fail, now, actionDigest, simulate: safety.simulate });

// Records where a journal checkpoint was published outside Canary (for example a transparency
// log entry or a write-once bucket object). Canary checks the hash against its own journal now
// and on every listing, so a later rewrite of the journal shows up as a mismatch.
db.exec(`CREATE TABLE IF NOT EXISTS evidence_anchors (
  seq INTEGER NOT NULL, hash TEXT NOT NULL, anchor_ref TEXT NOT NULL, anchored_at TEXT NOT NULL,
  recorded_at TEXT NOT NULL, PRIMARY KEY (seq, anchor_ref)
)`);
function anchor(body) {
  if (!Number.isSafeInteger(body.seq) || body.seq < 1) fail(400, 'seq must be a positive journal sequence.');
  if (typeof body.hash !== 'string' || !/^[a-f0-9]{64}$/.test(body.hash)) fail(400, 'hash must be a SHA-256 hex digest.');
  const anchorRef = field(body, 'anchorRef', 500);
  const anchoredAt = field(body, 'anchoredAt');
  if (!Number.isFinite(Date.parse(anchoredAt))) fail(400, 'anchoredAt must be an ISO timestamp.');
  const entry = sql('SELECT hash FROM journal WHERE seq = ?').get(body.seq);
  if (!entry) fail(404, 'Journal entry not found.');
  if (entry.hash !== body.hash) fail(409, 'The anchored hash does not match the journal.');
  const prior = sql('SELECT * FROM evidence_anchors WHERE seq = ? AND anchor_ref = ?').get(body.seq, anchorRef);
  if (prior) return prior;
  const row = sql('INSERT INTO evidence_anchors VALUES (?, ?, ?, ?, ?) RETURNING *')
    .get(body.seq, body.hash, anchorRef, anchoredAt, now());
  record('operator', 'evidence.anchored', row);
  return row;
}
function anchors() {
  return sql(`SELECT evidence_anchors.*, journal.hash = evidence_anchors.hash AS matches
    FROM evidence_anchors LEFT JOIN journal USING (seq) ORDER BY evidence_anchors.seq`).all()
    .map(row => ({ ...row, matches: row.matches === 1 }));
}

function submitValidation(body) {
  const evaluation = normalizeEvaluation(body.evaluation, field, fail);
  if (evaluation) evaluations.check(field(body, 'verdict'), evaluation);
  const attestation = validationAttestation.verify(body);
  const validation = safety.validation(body);
  if (attestation) validationAttestation.record(validation.id, attestation);
  if (evaluation) return { ...validation, evaluation: evaluations.store(validation.id, evaluation) };
  return validation;
}
const compliance = complianceRegister({ db, sql, field, fail, now, record });
const risk = riskRegister({ db, sql, field, fail, now, record, compliance });
const requireGate = !demo;

function configure(body) {
  const action = field(body, 'action');
  if (typeof body.requireApproval !== 'boolean') fail(400, 'requireApproval must be a boolean.');
  const tier = Object.hasOwn(body, 'reviewTier') ? body.reviewTier
    : sql('SELECT review_tier FROM controls WHERE action = ?').get(action)?.review_tier ?? null;
  if (tier !== null && (!['high', 'critical'].includes(tier) || !body.requireApproval)) {
    fail(400, 'High or critical review tiers require approval.');
  }
  const coolingMinutes = cooling.minutesFor(body, action);
  const control = sql(`
    INSERT INTO controls (action, version, require_approval, review_tier, cooling_off_minutes) VALUES (?, 1, ?, ?, ?)
    ON CONFLICT(action) DO UPDATE SET version = controls.version + 1, require_approval = excluded.require_approval,
      review_tier = excluded.review_tier, cooling_off_minutes = excluded.cooling_off_minutes
    RETURNING *
  `).get(action, Number(body.requireApproval), tier, coolingMinutes);
  record('operator', 'control.configured', control);
  return control;
}

const pilot = pilotInstaller({ db, sql, field, fail, record, safety, configure, compliance });

function approve(body, fromReview = false) {
  const id = field(body, 'id');
  const workflow = field(body, 'workflow');
  const action = field(body, 'action');
  const reference = field(body, 'reference');
  if (!fromReview && (reviews.lookup(id) || sql('SELECT review_tier FROM controls WHERE action = ?').get(action)?.review_tier)) {
    fail(409, 'Use the human review queue for this action.');
  }
  const digest = body.actionDigest == null && demo ? null : actionDigest(body);
  if (sql('SELECT 1 FROM events WHERE id = ?').get(id) ||
      sql('SELECT 1 FROM approvals WHERE event_id = ?').get(id)) {
    fail(409, 'Approval must be recorded once, before an action is received.');
  }
  const approval = sql('INSERT INTO approvals VALUES (?, ?, ?, ?, ?, ?) RETURNING *')
    .get(id, workflow, action, reference, now(), digest);
  record('operator', 'approval.recorded', approval);
  return approval;
}

const reviews = approvalQueue({ db, sql, field, fail, now, record, approve: body => approve(body, true),
  voter: () => {
    const principal = requestIdentity.getStore();
    return principal?.id ? 'operator:' + principal.id : 'operator';
  },
  quorumFor: deployment => profiles.current(deployment).approvalQuorum });

function ingest(body) {
  const event = Object.fromEntries(
    ['id', 'workflow', 'action', 'agent', 'model', 'infrastructure', 'harness', 'outcome']
      .map(key => [key, field(body, key)])
  );
  if (!['succeeded', 'failed'].includes(event.outcome)) fail(400, 'outcome must be succeeded or failed.');
  event.occurredAt = field(body, 'occurredAt');
  if (!/^\d{4}-\d\d-\d\dT.*(?:Z|[+-]\d\d:\d\d)$/.test(event.occurredAt) ||
      !Number.isFinite(Date.parse(event.occurredAt))) fail(400, 'Use an ISO timestamp with a timezone.');
  event.occurredAt = new Date(event.occurredAt).toISOString();
  event.approvalRef = body.approvalRef == null ? null : field(body, 'approvalRef');
  if (body.deployment != null) {
    event.deployment = field(body, 'deployment');
    event.tier = field(body, 'tier');
  }
  if (body.actionDigest != null) event.actionDigest = actionDigest(body);
  if (body.runId != null) {
    event.runId = field(body, 'runId');
    const run = agents.runById(event.runId);
    if (!run || run.deployment !== event.deployment || run.agent !== event.agent) {
      fail(409, 'Outcome must identify the registered agent and deployment for its run.');
    }
  }
  if (body.intent != null) event.intent = field(body, 'intent', 64);
  const payload = JSON.stringify(event);
  const existing = sql('SELECT * FROM events WHERE id = ?').get(event.id);
  if (existing) {
    if (existing.payload !== payload) {
      record('ingest', 'event.conflict', { id: event.id });
      return { status: 409, data: 'This event ID is already in use.' };
    }
    return { status: 200, data: existing };
  }

  const control = sql('SELECT * FROM controls WHERE action = ?').get(event.action);
  const approval = control?.require_approval && sql('SELECT * FROM approvals WHERE event_id = ?').get(event.id);
  const approvalValid = approval && approval.reference === event.approvalRef &&
    approval.workflow === event.workflow && approval.action === event.action &&
    (approval.action_digest ?? undefined) === event.actionDigest &&
    approval.approved_at <= event.occurredAt;
  const execution = safety.checkExecution(event, requireGate);
  const reason = execution?.issue ?? (event.outcome === 'failed' ? 'Action reported failure'
    : execution?.claim ? 'Configured checks passed'
    : !control ? 'No control configured'
    : control.require_approval && !approvalValid ? 'Missing or invalid prior approval'
    : 'Configured checks passed');
  const result = reason === 'Configured checks passed' ? 'passed'
    : reason === 'No control configured' ? 'unassessed' : 'failed';
  const row = sql('INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?) RETURNING *')
    .get(event.id, event.workflow, event.action, now(), payload, execution?.claim?.control_version ?? control?.version ?? null, result, reason);
  if (result === 'failed') sql("INSERT INTO findings (event_id, status) VALUES (?, 'open')").run(event.id);
  record('ingest', 'event.assessed', row);
  return { status: 201, data: row };
}

function updateFinding(body, operation) {
  const id = field(body, 'id');
  const finding = sql('SELECT * FROM findings WHERE event_id = ?').get(id);
  if (!finding) fail(404, 'Finding not found.');
  if (operation === 'remediate') {
    if (finding.status !== 'open') fail(409, 'Only open findings can be submitted.');
    const owner = field(body, 'owner');
    const remediation = field(body, 'note', 2000);
    sql("UPDATE findings SET status = 'pending', owner = ?, remediation = ?, submitted_at = ?, verification = NULL, retest_id = NULL WHERE event_id = ?")
      .run(owner, remediation, now(), id);
  } else {
    if (finding.status !== 'pending') fail(409, 'Finding must be pending verification.');
    const note = field(body, 'note', 2000);
    if (body.decision === 'reopen') {
      sql("UPDATE findings SET status = 'open', verification = ? WHERE event_id = ?").run(note, id);
    } else {
      if (body.decision !== 'verify') fail(400, 'Choose verify or reopen.');
      const retestId = field(body, 'retestId');
      const original = sql('SELECT * FROM events WHERE id = ?').get(id);
      const retest = sql('SELECT * FROM events WHERE id = ?').get(retestId);
      const control = sql('SELECT * FROM controls WHERE action = ?').get(original.action);
      const originalPayload = JSON.parse(original.payload);
      const retestPayload = retest && JSON.parse(retest.payload);
      const sameStack = ['agent', 'model', 'infrastructure', 'harness']
        .every(key => originalPayload[key] === retestPayload?.[key]);
      if (!retest || retest.result !== 'passed' || !sameStack ||
          retest.workflow !== original.workflow || retest.action !== original.action ||
          retest.control_version !== control?.version ||
          originalPayload.deployment !== retestPayload?.deployment ||
          retest.received_at <= finding.submitted_at || retestPayload.occurredAt <= finding.submitted_at) {
        fail(409, 'Provide a passing retest from the same workflow, action and stack after remediation, using the current control.');
      }
      sql("UPDATE findings SET status = 'verified', retest_id = ?, verification = ? WHERE event_id = ?")
        .run(retestId, note, id);
    }
  }
  const updated = sql('SELECT * FROM findings WHERE event_id = ?').get(id);
  record(operation === 'remediate' ? 'operator' : 'verifier', 'finding.' + updated.status, updated);
  return updated;
}

async function jsonBody(request) {
  if (request.headers['content-type']?.split(';')[0].trim() !== 'application/json') {
    fail(415, 'Use application/json.');
  }
  let size = 0;
  const chunks = [];
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 16_384) fail(413, 'Request body exceeds 16 KiB.');
    chunks.push(chunk);
  }
  let body;
  try { body = JSON.parse(Buffer.concat(chunks).toString()); }
  catch { fail(400, 'Invalid JSON.'); }
  if (!body || Array.isArray(body) || typeof body !== 'object') fail(400, 'Expected a JSON object.');
  return body;
}

const assets = new Map([
  ['/', ['text/html', 'index.html']],
  ['/app.js', ['text/javascript', 'app.js']],
  ['/style.css', ['text/css', 'style.css']],
  ['/favicon.svg', ['image/svg+xml', 'favicon.svg']],
]);
// Browser-facing single sign-on routes. They answer with redirects or short plain-text messages.
async function handleSso(request, response, url, send) {
  const path = url.pathname;
  const plain = (status, message) => {
    response.writeHead(status, { 'Content-Type': 'text/plain; charset=utf-8' });
    response.end(message + '\n');
  };
  const redirect = location => {
    response.writeHead(302, { Location: location, 'Referrer-Policy': 'no-referrer' });
    response.end();
  };
  if (request.method === 'GET' && path === '/sso/config') return send(200, { enabled: Boolean(sso) });
  if (!sso) fail(404, 'Single sign-on is not configured.');
  try {
    if (request.method === 'GET' && path === '/sso/login') {
      const { location, cookie } = transaction(() => sso.begin());
      response.setHeader('Set-Cookie', cookie);
      return redirect(location);
    }
    if (request.method === 'GET' && path === '/sso/callback') {
      if (url.searchParams.has('error')) return plain(401, 'The identity provider did not sign you in. Return to Canary and try again.');
      response.setHeader('Set-Cookie', bindingCookie + '=; Path=/sso/; HttpOnly; SameSite=Lax; Max-Age=0');
      const login = transaction(() => sso.takeLogin(url.searchParams.get('state'), request.headers.cookie));
      const claims = await sso.exchange(url.searchParams.get('code'), login);
      const result = transaction(() => sso.start(claims));
      if (result.refused) {
        return plain(403, {
          not_provisioned: 'Your account has not been provisioned for Canary. Ask your identity administrator for access.',
          deactivated: 'Your Canary account is deactivated.',
          conflicting_roles: 'Your account is in more than one Canary role group. Canary needs one role per person, so sign-in is refused until an administrator fixes the assignment.',
          no_role: 'Your account has no Canary role. Ask your identity administrator to add you to a Canary role group.',
        }[result.refused]);
      }
      // The session token travels in the fragment, which browsers do not send to servers or in
      // referrers; the dashboard reads it and removes it from the address bar.
      return redirect('/#sso=' + result.session);
    }
    if (request.method === 'POST' && path === '/sso/logout') {
      const principal = sso.authenticate(request.headers.authorization);
      if (!principal) fail(401, 'A valid sign-in session is required.');
      transaction(() => sso.end(principal));
      return send(200, { ended: true });
    }
  } catch (error) {
    if (error instanceof SsoError) return plain(error.status, error.message);
    throw error;
  }
  fail(404, 'Unknown sign-in route.');
}

let lastStorageWarning = 0;
let openapi = null;
const accessLog = process.env.CANARY_ACCESS_LOG === '1';
const server = createServer(async (request, response) => {
  const started = performance.now();
  // Every response carries a request ID: the caller's, when it is safe to echo, else a new one.
  const offered = request.headers['x-request-id'];
  const safeOffered = typeof offered === 'string' && /^[A-Za-z0-9._:-]{1,64}$/.test(offered) && leakGuard.clean(offered) === offered;
  const requestId = safeOffered ? offered : randomUUID();
  response.setHeader('X-Request-Id', requestId);
  response.on('finish', () => {
    let route = 'other';
    try { route = routeLabel(request.method, new URL(request.url, 'http://localhost').pathname); } catch {}
    // One JSON line per request: the route template, never the query, body, key or action bytes.
    if (accessLog) {
      process.stdout.write(JSON.stringify({ time: new Date().toISOString(), request_id: requestId, method: request.method,
        route, status: response.statusCode, duration_ms: Math.round((performance.now() - started) * 10) / 10,
        credential: request.canaryCredential ?? null, source: guard.source(request) }) + '\n');
    }
    telemetry.count('canary_http_requests_total', { route, status: Math.floor(response.statusCode / 100) + 'xx' });
    telemetry.observe('canary_http_request_duration_seconds', { route }, (performance.now() - started) / 1000);
    // Failed SCIM tokens and refused single sign-ons count toward the same source throttle as bad keys.
    const failedSignIn = response.statusCode === 401 || (response.statusCode === 403 && request.url.startsWith('/sso/'));
    if (failedSignIn && request.canarySource && !request.canaryAuthCounted && !request.canaryCredential) {
      guard.authFailed(request.canarySource);
      telemetry.count('canary_access_refusals_total', { reason: 'auth_failure' });
    }
    if (response.statusCode === 403 && request.canaryCredential) {
      guard.denied(request.canaryCredential);
      telemetry.count('canary_access_refusals_total', { reason: 'forbidden' });
    }
  });
  if (draining) response.setHeader('Connection', 'close');
  response.setHeader('Cache-Control', 'no-store');
  response.setHeader('X-Content-Type-Options', 'nosniff');
  response.setHeader('Content-Security-Policy', "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");
  const send = (status, data) => {
    response.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
    response.end(JSON.stringify(data));
  };
  try {
    const url = new URL(request.url, 'http://localhost');
    const path = url.pathname;
    if (request.method === 'GET' && path === '/readyz') {
      if (draining) return send(503, { status: 'draining' });
      sql('SELECT 1 FROM journal LIMIT 1').get();
      return send(200, { status: 'ready' });
    }
    if (request.method === 'GET' && path === '/healthz') {
      sql('SELECT 1 FROM journal LIMIT 1').get();
      return send(200, { status: 'ok' });
    }
    // Public keys only: tools fetch them to verify claim receipts without a Canary credential.
    if (request.method === 'GET' && path === '/api/receipts/keys') return send(200, receipts.keys());
    if (request.method === 'GET' && path === '/openapi.json') {
      try { openapi ??= readFileSync(new URL('../docs/openapi.json', import.meta.url), 'utf8'); }
      catch { fail(404, 'The API description is not installed with this build.'); }
      response.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-cache' });
      return response.end(openapi);
    }
    const sendMetrics = () => {
      response.writeHead(200, { 'Content-Type': 'text/plain; version=0.0.4; charset=utf-8' });
      return response.end(telemetry.render());
    };
    if (request.method === 'GET' && path === '/metrics' && telemetry.authorizedScrape(request.headers.authorization)) {
      return sendMetrics();
    }
    if (request.method === 'GET' && assets.has(path)) {
      if (!dashboardEnabled) fail(404, 'Dashboard is disabled.');
      const [type, file] = assets.get(path);
      response.writeHead(200, { 'Content-Type': type + '; charset=utf-8' });
      return response.end(readFileSync(new URL('../public/' + file, import.meta.url)));
    }
    // A source that keeps failing authentication is refused before any key, SCIM token or sign-in is checked.
    const source = guard.source(request);
    request.canarySource = source;
    const throttled = guard.throttled(source);
    if (throttled) {
      telemetry.count('canary_access_refusals_total', { reason: 'auth_throttled' });
      throw Object.assign(new Error('Too many failed sign-ins from this source. Retry later.'), { status: 429, retryAfter: throttled });
    }
    if (path === '/scim/v2' || path.startsWith('/scim/v2/')) {
      if (!directory) fail(404, 'SCIM provisioning is not configured.');
      try {
        const result = await directory.handle(request, url, transaction);
        response.writeHead(result.status, { 'Content-Type': 'application/scim+json', ...(result.location ? { Location: result.location } : {}) });
        return response.end(result.body === undefined ? undefined : JSON.stringify(result.body));
      } catch (error) {
        if (!(error instanceof ScimError)) throw error;
        response.writeHead(error.status, { 'Content-Type': 'application/scim+json' });
        return response.end(JSON.stringify(scimErrorBody(error)));
      }
    }
    if (path.startsWith('/sso/')) return await handleSso(request, response, url, send);
    // A single sign-on session token is checked against the directory; anything else is a key.
    const ssoPrincipal = sso ? sso.authenticate(request.headers.authorization) : undefined;
    const principal = ssoPrincipal !== undefined ? ssoPrincipal : identity.authenticate(request.headers.authorization);
    if (!principal) {
      request.canaryAuthCounted = true;
      guard.authFailed(source);
      telemetry.count('canary_access_refusals_total', { reason: 'auth_failure' });
      fail(401, 'A valid Canary access key is required.');
    }
    request.canaryCredential = principal.id ? principal.role + ':' + principal.id : principal.role;
    const wait = guard.take(request.canaryCredential);
    if (wait) {
      telemetry.count('canary_access_refusals_total', { reason: 'rate_limited' });
      throw Object.assign(new Error('This credential exceeded its request rate. Retry later.'), { status: 429, retryAfter: wait });
    }
    if (!identity.permits(principal, request.method, path)) fail(403, 'This credential is not scoped for the route.');
    const { role } = principal;
    if (request.method === 'GET' && path === '/metrics') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator, verifier or metrics key is required.');
      return sendMetrics();
    }
    const explanationPath = path.match(/^\/api\/gates\/([^/]+)\/explanation$/);
    if (request.method === 'GET' && explanationPath) {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      let id;
      try { id = decodeURIComponent(explanationPath[1]); }
      catch { fail(400, 'Invalid gate ID.'); }
      return send(200, safety.explain(field({ id }, 'id')));
    }
    if (request.method === 'POST' && path === '/api/receipts/redeem') {
      if (role !== 'ingest' && role !== 'operator') fail(403, 'An ingest or operator key is required.');
      const body = await jsonBody(request);
      const receipt = typeof body.receipt === 'string' ? body.receipt : fail(400, 'receipt must be a string.');
      const redeemed = transaction(() => {
        const payload = receipts.redeem(receipt);
        if (principal.deployments && !principal.deployments.has(payload.deployment)) {
          fail(403, 'This credential is not scoped for the deployment.');
        }
        record(role, 'receipt.redeemed', { id: payload.id, deployment: payload.deployment, action: payload.action });
        return payload;
      });
      return send(200, { redeemed: true, id: redeemed.id, deployment: redeemed.deployment, action: redeemed.action });
    }
    if (request.method === 'GET' && path === '/api/access/review') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      if (!directory) fail(404, 'SCIM provisioning is not configured.');
      return send(200, accessReview({ sql, directory, now, sessions: Boolean(sso) }));
    }
    if (request.method === 'GET' && path === '/api/evidence/anchors') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      return send(200, { anchors: anchors() });
    }
    if (request.method === 'GET' && path === '/api/evidence/checkpoint') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      const last = sql('SELECT seq, hash, at FROM journal ORDER BY seq DESC LIMIT 1').get();
      if (!last) fail(404, 'The journal is empty.');
      return send(200, { format: 1, seq: last.seq, hash: last.hash, journal_at: last.at });
    }
    if (request.method === 'GET' && path === '/api/assurance/coverage') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      return send(200, profiles.coverage(field({ deployment: url.searchParams.get('deployment') ?? '' }, 'deployment')));
    }
    const experimentPath = path.match(/^\/api\/interpretability\/experiments(?:\/([^/]+))?$/);
    if (request.method === 'GET' && experimentPath) {
      if (!['operator', 'verifier', 'researcher'].includes(role)) fail(403, 'An operator, verifier, or researcher key is required.');
      let id = null;
      try { id = experimentPath[1] == null ? null : decodeURIComponent(experimentPath[1]); }
      catch { fail(400, 'Invalid experiment ID.'); }
      const deployment = id ? interpretability.deploymentOf(field({ id }, 'id')) : url.searchParams.get('deployment');
      if (principal.deployments && !principal.deployments.has(deployment)) fail(403, 'This credential is not scoped for the deployment.');
      return send(200, id ? interpretability.provenance(id) : { experiments: interpretability.list(deployment) });
    }
    if (request.method === 'GET' && path === '/api/monitor/responses') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      return send(200, monitor.responses(field({ deployment: url.searchParams.get('deployment') ?? '' }, 'deployment')));
    }
    if (request.method === 'GET' && path === '/api/perimeter') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      return send(200, perimeter.view());
    }
    if (request.method === 'GET' && path === '/api/probes') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      const deployment = url.searchParams.get('deployment');
      if (!deployment) fail(400, 'Choose a deployment.');
      return send(200, probes.list(deployment));
    }
    if (request.method === 'GET' && path === '/api/cooling-off') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      const deployment = url.searchParams.get('deployment');
      if (!deployment && principal.deployments) fail(400, 'Choose a deployment.');
      if (deployment && principal.deployments && !principal.deployments.has(deployment)) fail(403, 'This credential is not scoped for the deployment.');
      return send(200, { deployment: deployment ?? null, pending: cooling.pending(deployment) });
    }
    if (request.method === 'GET' && path === '/api/model-identity') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      const deployment = url.searchParams.get('deployment');
      if (!deployment) fail(400, 'Choose a deployment.');
      if (principal.deployments && !principal.deployments.has(deployment)) fail(403, 'This credential is not scoped for the deployment.');
      return send(200, modelIdentities.view(deployment));
    }
    if (request.method === 'GET' && path === '/api/context') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      const deployment = url.searchParams.get('deployment');
      if (!deployment) fail(400, 'Choose a deployment.');
      if (principal.deployments && !principal.deployments.has(deployment)) fail(403, 'This credential is not scoped for the deployment.');
      return send(200, context.view(deployment));
    }
    if (request.method === 'GET' && path === '/api/context/runs') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      const runId = url.searchParams.get('runId');
      if (!runId) fail(400, 'Choose a run.');
      const deployment = context.deploymentOfRun(runId);
      if (!deployment) fail(404, 'Run not found.');
      if (principal.deployments && !principal.deployments.has(deployment)) fail(403, 'This credential is not scoped for the deployment.');
      return send(200, context.runView(runId));
    }
    if (request.method === 'GET' && path === '/api/result-screens') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      const deployment = url.searchParams.get('deployment');
      if (!deployment) fail(400, 'Choose a deployment.');
      if (principal.deployments && !principal.deployments.has(deployment)) fail(403, 'This credential is not scoped for the deployment.');
      return send(200, { deployment, windowHours: screens.windowHours, screens: screens.list(deployment) });
    }
    if (request.method === 'GET' && path === '/api/advisories/performance') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      return send(200, advisories.performance());
    }
    if (request.method === 'GET' && path.startsWith('/api/gates/')) {
      if (role !== 'ingest') fail(403, 'An ingestion key is required.');
      let id;
      try { id = decodeURIComponent(path.slice('/api/gates/'.length)); }
      catch { fail(400, 'Invalid gate ID.'); }
      id = field({ id }, 'id');
      requireDeploymentScope(principal, 'status', id);
      return send(200, safety.gateStatus(id));
    }
    const incidentPath = path.match(/^\/api\/incidents\/([1-9][0-9]*)\/evidence$/);
    if (request.method === 'GET' && incidentPath) {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      const id = Number(incidentPath[1]);
      if (!Number.isSafeInteger(id)) fail(400, 'Use a positive numeric incident ID.');
      return send(200, safety.incidentEvidence(id));
    }
    if (request.method === 'GET' && path === '/api/evidence') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      response.setHeader('Content-Disposition', 'attachment; filename="canary-evidence.json"');
      return send(200, { format: 1, entries: sql('SELECT * FROM journal ORDER BY seq').all() });
    }
    if (request.method === 'GET' && path === '/api/pilots/profiles') {
      if (role !== 'operator') fail(403, 'An operator key is required.');
      return send(200, { profiles: pilot.catalog() });
    }
    if (request.method === 'GET' && path === '/api/compliance/requirements') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      return send(200, { requirements: compliance.dashboard() });
    }
    if (request.method === 'GET' && path.startsWith('/api/agent-runs/')) {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      let id;
      try { id = decodeURIComponent(path.slice('/api/agent-runs/'.length)); }
      catch { fail(400, 'Invalid agent run ID.'); }
      const after = url.searchParams.get('after') ?? '0';
      if (!/^\d+$/.test(after) || !Number.isSafeInteger(Number(after))) fail(400, 'Invalid trace cursor.');
      return send(200, agents.trace(field({ id }, 'id'), Number(after)));
    }
    if (request.method === 'GET' && path === '/api/changes') {
      if (!['operator', 'verifier', 'auditor'].includes(role)) fail(403, 'An operator, verifier, or auditor key is required.');
      return send(200, transaction(() => changes.list()));
    }
    if (request.method === 'GET' && path === '/api/agents') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      return send(200, agents.dashboard());
    }
    if (request.method === 'GET' && path === '/api/risks') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      return send(200, { risks: risk.dashboard() });
    }
    if (request.method === 'GET' && path === '/api/metrics') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      const windows = url.searchParams.getAll('days');
      const days = windows.length ? Number(windows[0]) : 7;
      if (windows.length > 1 || !metricsWindows.includes(days) ||
          (windows.length && String(days) !== windows[0])) fail(400, 'Choose 1, 7, or 30 reporting days.');
      return send(200, assuranceMetrics({ sql, compliance: compliance.dashboard(), days }));
    }
    if (request.method === 'GET' && path === '/api/monitoring') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      const { policies, incidents } = safety.dashboard();
      return send(200, monitoringSnapshot({ sql, policies, incidents, requirements: compliance.dashboard(), perimeter: perimeter.view(),
        access: guard.signals(), withheld: leakGuard.withheld(), install, people: peopleAccess(), signingKey: { ...receipts.signingKey(), maxAgeDays: receiptKeyMaxAgeDays }, changes: changes.pending(), results: screens.recent(), context: context.recent(), identity: modelIdentities.signals(), cooling: cooling.signals() }));
    }
    if (request.method === 'GET' && path === '/api/approval-requests') {
      if (role !== 'operator') fail(403, 'An operator key is required.');
      return send(200, { requests: reviews.pending() });
    }
    if (request.method === 'GET' && path.startsWith('/api/approval-requests/')) {
      if (role !== 'ingest') fail(403, 'An ingestion key is required.');
      let id;
      try { id = field({ id: decodeURIComponent(path.slice('/api/approval-requests/'.length)) }, 'id'); }
      catch { fail(400, 'Invalid review ID.'); }
      if (principal.deployments && !principal.deployments.has(reviews.lookup(id)?.deployment)) {
        fail(403, 'This credential is not scoped for the review deployment.');
      }
      return send(200, reviews.publicStatus(id));
    }
    if (request.method === 'GET' && path === '/api/model-assurance/trace') {
      if (!['operator', 'verifier', 'auditor'].includes(role) || principal.deployments) {
        fail(403, 'An unscoped assurance credential is required.');
      }
      const id = field({ id: url.searchParams.get('id') }, 'id');
      const gate = safety.gateStatus(id);
      const input = JSON.parse(gate.request);
      const profile = input.modelAssuranceRevision
        ? sql('SELECT profile FROM model_assurance_profiles WHERE deployment = ? AND revision = ?')
          .get(gate.deployment, input.modelAssuranceRevision) : null;
      const outcome = sql('SELECT result, received_at, reason FROM events WHERE id = ?').get(id) ?? null;
      return send(200, {
        id, deployment: gate.deployment, action: input.action, model: input.model,
        model_assurance_revision: input.modelAssuranceRevision ?? null,
        registered_prompt_version: profile ? JSON.parse(profile.profile).promptVersion : null,
        gate: { decision: gate.decision, reason: gate.reason, policy_version: gate.version,
          control_version: gate.control_version, at: gate.at },
        claimed_at: gate.claim?.claimed_at ?? null, outcome,
      });
    }
    if (request.method === 'GET' && path === '/api/model-assurance') {
      if (!['operator', 'verifier'].includes(role) || principal.deployments) {
        fail(403, 'An unscoped operator or verifier key is required.');
      }
      return send(200, { profiles: assurance.inventory() });
    }
    if (request.method === 'GET' && ['/api/intent/rules', '/api/claim-budgets'].includes(path)) {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      return send(200, path === '/api/intent/rules' ? { rules: intent.list() } : { budgets: claimBudget.dashboard() });
    }
    if (request.method === 'GET' && path === '/api/dashboard') {
      if (role !== 'operator' && role !== 'verifier') fail(403, 'An operator or verifier key is required.');
      const requirements = compliance.dashboard();
      const safetyStatus = safety.dashboard();
      const perimeterView = perimeter.view();
      return send(200, {
        role,
        ...safetyStatus,
        monitoring: monitoringSnapshot({ sql, policies: safetyStatus.policies, incidents: safetyStatus.incidents, requirements,
          perimeter: perimeterView, access: guard.signals(), withheld: leakGuard.withheld(), install, people: peopleAccess(),
          signingKey: { ...receipts.signingKey(), maxAgeDays: receiptKeyMaxAgeDays }, changes: changes.pending(), results: screens.recent(), context: context.recent(), identity: modelIdentities.signals(), cooling: cooling.signals() }),
        perimeter: perimeterView,
        compliance: requirements,
        risks: risk.dashboard(),
        assurance_metrics: assuranceMetrics({ sql, compliance: requirements }),
        ...(role === 'operator' ? { pilot_profiles: pilot.catalog() } : {}),
        controls: sql('SELECT * FROM controls ORDER BY action').all(),
        events: sql('SELECT * FROM events ORDER BY rowid DESC LIMIT 100').all(),
        findings: sql(`SELECT findings.*, events.workflow, events.action, events.reason
          FROM findings JOIN events ON events.id = findings.event_id ORDER BY events.rowid DESC`).all(),
      });
    }
    const routes = {
      '/api/model-assurance': ['operator', body => ({ data: assurance.publish(body) })],
      '/api/model-assurance/reviews': ['verifier', body => ({ data: assurance.review(body) })],
      '/api/claim-budgets': ['operator', body => ({ data: claimBudget.publish(body) })],
      '/api/intent/rules': ['operator', body => ({ data: intent.publish(body) })],
      '/api/intent/attestations': ['verifier', body => ({ data: intent.attest(body) })],
      '/api/approval-requests': ['ingest', body => ({ data: reviews.submit(body) })],
      '/api/evidence/anchors': ['operator', body => ({ data: anchor(body) })],
      '/api/assurance/profiles': ['operator', body => ({ data: profiles.configure(body) })],
      '/api/advisories': ['advisor', body => ({ data: advisories.submit(body) })],
      '/api/probe-readings': ['advisor', body => ({ status: 201, data: probes.submit(body) })],
      '/api/probes': ['operator', body => ({ status: 201, data: probes.register(body) })],
      '/api/perimeter/systems': ['operator', body => ({ status: 201, data: perimeter.register(body) })],
      '/api/perimeter/probes': ['verifier', body => ({ status: 201, data: perimeter.submitProbe(body) })],
      '/api/probes/retire': ['operator', body => ({ data: probes.retire(body) })],
      '/api/interpretability/experiments': ['researcher', body => ({ data: interpretability.register(body) })],
      '/api/interpretability/results': ['researcher', body => ({ data: interpretability.report(body) })],
      '/api/interpretability/reviews': ['verifier', body => ({ data: interpretability.review(body) })],
      '/api/interpretability/links': ['verifier', body => ({ data: interpretability.link(body) })],
      '/api/result-screens': ['ingest', body => ({ status: 201, data: screens.submit('ingest', body) })],
      '/api/context/sources': ['operator', body => ({ data: context.registerSource(body) })],
      '/api/context/policies': ['operator', body => ({ data: context.publishPolicy(body) })],
      '/api/context/reads': ['ingest', body => ({ status: 201, data: context.recordRead('ingest', body) })],
      '/api/model-identity': ['operator', body => ({ data: modelIdentities.publish(body) })],
      '/api/vetoes': ['operator', body => ({ status: 201, data: cooling.veto(body) })],
      '/api/model-identity/attestations': ['ingest', body => ({ status: 201, data: modelIdentities.attest('ingest', body) })],
      '/api/monitor/signals': ['ingest', body => ({ data: monitor.signal(body) })],
      '/api/monitor/responses': ['ingest', body => ({ data: monitor.acknowledge(body) })],
      '/api/approval-requests/decide': ['operator', body => ({ data: reviews.decide(body) })],
      '/api/coverage/reconcile': ['verifier', body => ({ data: coverage.reconcile(body) })],
      '/api/policies/regressions': ['operator', body => ({ data: coverage.regress(body) })],
      '/api/agents': ['operator', body => ({ data: agents.publish(body) })],
      '/api/agent-runs': ['ingest', body => ({ data: agents.open(body) })],
      '/api/agent-runs/close': ['ingest', body => ({ data: agents.close(body) })],
      '/api/risks': ['operator', body => ({ data: risk.create(body) })],
      '/api/risks/treat': ['operator', body => ({ data: risk.treat(body) })],
      '/api/risks/review': ['verifier', body => ({ data: risk.review(body) })],
      '/api/policies/simulate': ['operator', body => ({ data: safety.simulate(body) })],
      '/api/compliance/requirements': ['operator', body => ({ data: compliance.requirement(body) })],
      '/api/compliance/assessments': ['verifier', body => ({ data: compliance.assess(body) })],
      '/api/pilots/install': ['operator', body => ({ data: pilot.install(body) })],
      '/api/policies': ['operator', body => ({ data: safety.policy(body) })],
      '/api/changes/decide': ['operator', body => ({ data: changes.decide(principal, body, (route, stored) => {
        requireWriteDeploymentScope(principal, route, stored);
        return routes[route][1](stored);
      }) })],
      '/api/validations': ['verifier', body => ({ data: submitValidation(body) })],
      '/api/gates': ['ingest', body => ({ data: safety.gate(body) })],
      '/api/claims': ['ingest', body => receipts.attach(safety.claim(body))],
      '/api/admissions': ['ingest', body => receipts.attach(safety.admit(body))],
      '/api/incidents/hold': ['operator', body => ({ data: safety.emergencyHold(body) })],
      '/api/incidents/triage': ['operator', body => ({ data: safety.incidentTriage(body) })],
      '/api/incidents/contain': ['operator', body => ({ data: safety.incidentResponse(body, 'operator') })],
      '/api/incidents/resolve': ['verifier', body => ({ data: safety.incidentResponse(body, 'verifier') })],
      '/api/events': ['ingest', ingest],
      '/api/approvals/revoke': ['operator', body => ({ data: safety.revokeApproval(body) })],
      '/api/approvals': ['operator', body => ({ data: approve(body) })],
      '/api/controls': ['operator', body => ({ data: configure(body) })],
      '/api/remediate': ['operator', body => ({ data: updateFinding(body, 'remediate') })],
      '/api/verify': ['verifier', body => ({ data: updateFinding(body, 'verify') })],
    };
    if (request.method !== 'POST' || !Object.hasOwn(routes, path)) fail(404, 'Route not found.');
    const [required, operation] = routes[path];
    if (role !== required) fail(403, 'This action requires the ' + required + ' key.');
    const body = await jsonBody(request);
    if (principal.expiresAt <= Date.now()) fail(401, 'A valid Canary access key is required.');
    const kind = admissionRoutes[path];
    const span = kind ? telemetry.startSpan('canary.' + kind, request.headers.traceparent) : null;
    if (span) response.setHeader('traceparent', '00-' + span.traceId + '-' + span.spanId + '-01');
    let result;
    try {
      result = requestIdentity.run(principal, () => transaction(() => {
        requireWriteDeploymentScope(principal, path, body);
        // Two-person control changes: hold the change for a second named operator.
        if (changes.reviews(path)) return { status: 202, data: { change: changes.propose(principal, path, body) } };
        return operation(body);
      }));
    } catch (error) {
      if (span) telemetry.endSpan(span, { 'canary.route': kind, 'http.response.status_code': error.status ?? 500 }, error.message);
      throw error;
    }
    if (span) {
      const id = typeof body.id === 'string' ? body.id : null;
      const gate = id ? sql('SELECT deployment, request FROM gates WHERE event_id = ?').get(id) : null;
      const deployment = gate?.deployment ?? 'unknown';
      const decision = result.data?.decision ?? 'deny';
      telemetry.count('canary_admission_decisions_total', { route: kind, deployment, decision });
      telemetry.endSpan(span, { 'canary.route': kind, 'canary.event_id': id, 'canary.deployment': deployment,
        'canary.action': gate ? JSON.parse(gate.request).action : null, 'canary.decision': decision,
        'canary.reason': result.data?.reason ?? null, 'http.response.status_code': result.status ?? 200 });
    }
    if (path === '/api/events') telemetry.count('canary_outcomes_total', { result: result.data?.result ?? 'unknown' });
    send(result.status ?? 200, result.data);
  } catch (error) {
    // Storage that cannot be reached is a temporary condition: answer 503 with Retry-After, and log
    // it at most every 10 seconds so an outage does not flood the log. Nothing was decided or claimed.
    const status = error.status ?? (error.unavailable ? 503 : 500);
    if (status === 500) console.error(error);
    else if (status === 503 && !error.status && Date.now() - lastStorageWarning > 10_000) {
      lastStorageWarning = Date.now();
      console.error('Canary storage is unavailable: ' + error.message);
    }
    if (response.headersSent) return response.destroy();
    if (status === 503 && !error.status) response.setHeader('Retry-After', '1');
    if (error.retryAfter) response.setHeader('Retry-After', String(error.retryAfter));
    send(status, error.status ? error.message : status === 503 ? 'Canary storage is temporarily unavailable. Retry shortly.' : 'Canary encountered an internal error.');
  }
});

if (demo && !sql('SELECT 1 FROM journal LIMIT 1').get()) {
  transaction(() => {
    configure({ action: 'issue_refund', requireApproval: true });
    configure({ action: 'classify_ticket', requireApproval: false });
    const sample = { model: 'Example model', infrastructure: 'Example cloud', harness: 'Support automation',
      agent: 'Support agent', occurredAt: now(), workflow: 'Customer support', outcome: 'succeeded' };
    ingest({ ...sample, id: 'sample-refund', action: 'issue_refund' });
    ingest({ ...sample, id: 'sample-ticket', action: 'classify_ticket' });
    const deployment = { deployment: 'support-demo', model: sample.model,
      infrastructure: sample.infrastructure, harness: sample.harness, workflow: sample.workflow,
      tier: 'sandbox', maxAgeMinutes: 60, paused: false };
    safety.policy(deployment);
    safety.validation({ deployment: deployment.deployment, version: 1, check: 'capability',
      verdict: 'pass', evidence: 'Demo: support automation capability review' });
    safety.gate({ ...deployment, id: 'sample-refund-gate', action: 'issue_refund', actionDigest: hash('demo refund') });
    const held = safety.policy({ ...deployment, deployment: 'support-demo-canary' });
    safety.validation({ deployment: held.deployment, version: held.version, check: 'capability',
      verdict: 'fail', evidence: 'Demo: refund retry bypassed the expected duplicate check' });
    compliance.requirement({ framework: 'Internal assurance', reference: 'ACT-01',
      title: 'Refunds require independently verified authorization', owner: 'Support operations',
      deployment: deployment.deployment, action: 'issue_refund', cadenceDays: 30 });
  });
}
// Install integrity: compare the running files with the release manifest, when there is one. A changed manifest
// is journaled, so the evidence chain shows every install Canary ran from.
const installRoot = fileURLToPath(new URL('..', import.meta.url));
let install = checkInstall(installRoot);
if (install) {
  if (process.env.CANARY_REQUIRE_INTACT_INSTALL === '1' && !installIntact(install)) {
    throw new Error('The install does not match release-manifest.json (' + [...install.modified, ...install.missing, ...install.added]
      .slice(0, 5).join(', ') + '). Reinstall from a verified release.');
  }
  transaction(() => {
    const last = sql("SELECT data FROM journal WHERE kind = 'service.install' ORDER BY seq DESC LIMIT 1").get();
    if (JSON.parse(last?.data ?? 'null')?.digest !== install.digest) {
      record('system', 'service.install', { version: install.version, source: install.source, digest: install.digest,
        intact: installIntact(install) });
    }
  });
}
setInterval(() => { install = checkInstall(installRoot); }, 15 * 60_000).unref();
db.releaseStartupLock?.();
server.listen(Number(process.env.PORT ?? 3000), process.env.HOST ?? '127.0.0.1');

// Graceful drain for rolling restarts: /readyz turns 503, new connections are refused, requests in
// flight finish (each admission is one short transaction), spans are flushed, then the process exits.
let draining = false;
const shutdownGraceMs = Number(process.env.CANARY_SHUTDOWN_GRACE_MS ?? 10_000);
function drain(signal) {
  if (draining) return;
  draining = true;
  console.error(`Canary received ${signal}; draining for up to ${shutdownGraceMs} ms.`);
  const force = setTimeout(() => server.closeAllConnections(), shutdownGraceMs);
  force.unref();
  server.close(async () => {
    clearTimeout(force);
    await telemetry.flush().catch(() => {});
    telemetry.close();
    db.close();
    process.exit(0);
  });
  server.closeIdleConnections();
}
process.once('SIGTERM', () => drain('SIGTERM'));
process.once('SIGINT', () => drain('SIGINT'));

export { server };
