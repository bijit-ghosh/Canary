// Versioned, selectable assurance modes per deployment and an honest coverage report.
// Defaults reproduce the behavior that existed before profiles were introduced, so an
// unconfigured deployment keeps its previous admission semantics.

export const riskLevels = ['low', 'medium', 'high', 'critical'];

export const profileDefaults = Object.freeze({
  approvals: 'per-control',
  semanticReview: 'off',
  minAssessors: 1,
  minAssessorFamilies: 1,
  escalateAt: 'high',
  minConfidence: 0.6,
  runtimeMonitor: 'record',
  evaluationEvidence: 'optional',
  approvalQuorum: 1,
  executionPath: 'any',
  signedValidation: 'optional',
});

const choices = {
  approvals: ['per-control', 'all'],
  semanticReview: ['off', 'advisory', 'required'],
  escalateAt: riskLevels,
  runtimeMonitor: ['record', 'hold'],
  evaluationEvidence: ['optional', 'required'],
  executionPath: ['any', 'gateway'],
  signedValidation: ['optional', 'required'],
};

function normalize(body, fail) {
  const unknown = Object.keys(body).filter(key => key !== 'deployment' && !Object.hasOwn(profileDefaults, key));
  if (unknown.length) fail(400, 'Unknown assurance mode: ' + unknown.join(', ') + '.');
  const config = { ...profileDefaults };
  for (const key of Object.keys(profileDefaults)) {
    if (!Object.hasOwn(body, key)) continue;
    const value = body[key];
    if (choices[key] && !choices[key].includes(value)) fail(400, key + ' must be one of ' + choices[key].join(', ') + '.');
    if ((key === 'minAssessors' || key === 'minAssessorFamilies') && (!Number.isInteger(value) || value < 1 || value > 9)) {
      fail(400, key + ' must be an integer from 1 to 9.');
    }
    if (key === 'approvalQuorum' && ![1, 2].includes(value)) fail(400, 'approvalQuorum must be 1 or 2.');
    if (key === 'minConfidence' && (typeof value !== 'number' || !(value >= 0 && value <= 1))) {
      fail(400, 'minConfidence must be a number from 0 to 1.');
    }
    config[key] = value;
  }
  if (config.minAssessorFamilies > config.minAssessors) {
    fail(400, 'minAssessorFamilies cannot exceed minAssessors.');
  }
  return config;
}

export function assuranceProfiles({ db, sql, field, fail, now, record, attestationRequired = () => false }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS assurance_profiles (
      deployment TEXT NOT NULL REFERENCES scaling_policies(deployment), version INTEGER NOT NULL,
      config TEXT NOT NULL, effective_at TEXT NOT NULL, PRIMARY KEY (deployment, version)
    );
  `);

  const latest = deployment => sql(`SELECT * FROM assurance_profiles WHERE deployment = ?
    ORDER BY version DESC LIMIT 1`).get(deployment);

  function current(deployment) {
    const row = latest(deployment);
    return row ? { version: row.version, effective_at: row.effective_at, ...JSON.parse(row.config) }
      : { version: 0, effective_at: null, ...profileDefaults };
  }

  function configure(body) {
    const deployment = field(body, 'deployment');
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) {
      fail(404, 'Register the deployment policy before configuring assurance modes.');
    }
    const config = normalize(body, fail);
    const previous = current(deployment);
    const unchanged = Object.keys(profileDefaults).every(key => previous[key] === config[key]);
    if (unchanged && previous.version > 0) return previous;
    const relaxed = relaxations(previous, config);
    if (relaxed.length && sql("SELECT 1 FROM safety_incidents WHERE deployment = ? AND status != 'resolved'").get(deployment)) {
      fail(409, 'Resolve the active incident before relaxing assurance modes: ' + relaxed.join(', ') + '.');
    }
    const version = previous.version + 1;
    const effectiveAt = now();
    sql('INSERT INTO assurance_profiles VALUES (?, ?, ?, ?)').run(deployment, version, JSON.stringify(config), effectiveAt);
    record('operator', 'assurance.profile', { deployment, version, effective_at: effectiveAt, ...config, relaxed });
    return current(deployment);
  }

  function relaxations(previous, next) {
    const rank = (key, value) => choices[key]?.indexOf(value) ?? value;
    const relaxed = [];
    for (const key of ['approvals', 'semanticReview', 'runtimeMonitor', 'evaluationEvidence', 'minAssessors',
      'minAssessorFamilies', 'approvalQuorum', 'executionPath', 'signedValidation']) {
      if (rank(key, next[key]) < rank(key, previous[key])) relaxed.push(key);
    }
    if (riskLevels.indexOf(next.escalateAt) > riskLevels.indexOf(previous.escalateAt)) relaxed.push('escalateAt');
    if (next.minConfidence < previous.minConfidence) relaxed.push('minConfidence');
    return relaxed;
  }

  function history(deployment) {
    return sql('SELECT version, config, effective_at FROM assurance_profiles WHERE deployment = ? ORDER BY version')
      .all(deployment).map(row => ({ version: row.version, effective_at: row.effective_at, ...JSON.parse(row.config) }));
  }

  // Describes only the boundaries that are actually enabled. Canary cannot observe network
  // exclusivity or downstream credentials, so those are always reported as external assumptions.
  function coverage(deployment) {
    const policy = sql('SELECT * FROM scaling_policies WHERE deployment = ?').get(deployment);
    if (!policy) fail(404, 'Deployment policy not found.');
    const profile = current(deployment);
    const approvalActions = sql('SELECT action FROM controls WHERE require_approval = 1 ORDER BY action').all()
      .map(row => row.action);
    const keys = attestationRequired(deployment);
    const signed = keys || profile.signedValidation === 'required';
    const controls = sql('SELECT action, version, require_approval, review_tier FROM controls ORDER BY action').all();
    const since = new Date(Date.now() - 30 * 86_400_000).toISOString();
    const paths = sql(`SELECT COUNT(*) AS claims, COALESCE(SUM(gates.via_gateway), 0) AS via_gateway,
      COALESCE(SUM(gates.principal LIKE '%:%'), 0) AS named FROM execution_claims JOIN gates USING (event_id)
      WHERE gates.deployment = ? AND execution_claims.claimed_at >= ?`).get(deployment, since);
    const boundaries = [
      { control: 'deterministic_admission', state: 'enforced',
        detail: 'Scope, tier, incident, pause, validation freshness, controls and agent revision are checked at gate and claim.' },
      { control: 'single_use_claim', state: 'enforced',
        detail: 'One claim per attempt bound to the exact action digest; a gate requested by a named principal can be claimed only by that principal.' },
      { control: 'execution_path', state: profile.executionPath === 'gateway' ? 'enforced' : 'disabled',
        detail: (profile.executionPath === 'gateway'
          ? 'Gates and claims must come from an ingest principal registered as a gateway.'
          : 'Any ingest credential can request admission.') +
          ' Every claim carries a signed receipt that a tool can verify to refuse calls that bypass Canary.' },
      { control: 'audit_journal', state: 'enforced',
        detail: 'Hash-chained journal is always on; it cannot be disabled because every other claim depends on it.' },
      { control: 'human_approval', state: profile.approvals === 'all' ? 'enforced' : approvalActions.length ? 'partial' : 'disabled',
        detail: (profile.approvals === 'all' ? 'Every action in this deployment requires a digest-bound approval.'
          : 'Approval required only for controlled actions: ' + (approvalActions.join(', ') || 'none') + '.') +
          (profile.approvalQuorum > 1 ? ' Approvals need two distinct reviewers through the review queue.' : '') },
      { control: 'semantic_review', state: profile.semanticReview === 'required' ? 'enforced'
        : profile.semanticReview === 'advisory' ? 'observing' : 'disabled',
        detail: profile.semanticReview === 'off' ? 'Advisory risk assessments are not consulted.'
          : `At least ${profile.minAssessors} assessor(s) from ${profile.minAssessorFamilies} family(ies); escalate at ${profile.escalateAt} risk, below ${profile.minConfidence} confidence, or on disagreement.` +
            (profile.semanticReview === 'advisory' ? ' Recorded and explained only; never blocks.' : ' Escalations require a later human approval; advisors can never allow an action.') },
      { control: 'runtime_monitor', state: profile.runtimeMonitor === 'hold' ? 'enforced' : 'observing',
        detail: profile.runtimeMonitor === 'hold' ? 'High or critical runtime signals open an incident that blocks new admissions and claims.'
          : 'Runtime signals are journaled but do not hold admission.' },
      { control: 'evaluation_evidence', state: profile.evaluationEvidence === 'required' ? 'enforced' : 'optional',
        detail: profile.evaluationEvidence === 'required' ? 'Passing validations must carry held-out evaluation metadata that meets its threshold.'
          : 'Structured evaluation metadata is accepted but not required.' },
      { control: 'signed_validation', state: signed ? 'enforced' : 'disabled',
        detail: keys ? 'Validations require an Ed25519 attestation from an enrolled key.'
          : signed ? 'Signed validation is required but no keys are configured, so validations are untrusted (fail closed).'
          : 'Unsigned validation is accepted.' },
    ];
    return {
      deployment, policy_version: policy.version, profile,
      boundaries, action_controls: controls,
      claims_last_30_days: { total: paths.claims, via_gateway_principal: paths.via_gateway, named_principal: paths.named },
      gaps: boundaries.filter(boundary => ['disabled', 'optional', 'observing', 'partial'].includes(boundary.state))
        .map(boundary => boundary.control),
      external_assumptions: [
        'The trusted adapter or gateway is the only path to the tool. Canary cannot see network paths; a tool that verifies claim receipts refuses calls without one, and the boundary probe tests that from where the agent runs.',
        'A gateway credential identifies the caller, not the network path; protect it like the tool credential.',
        'Already-dispatched work is stopped by the workflow, not by Canary.',
      ],
      limitations: [
        'Enabling a mode does not retroactively protect or reconstruct earlier actions; see effective_at.',
        'Decision explanations are audit traces of deterministic checks, not mechanistic interpretability.',
      ],
      history: history(deployment),
    };
  }

  return { current, configure, coverage, history };
}
