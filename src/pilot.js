const profiles = {
  banking: {
    name: 'Banking',
    controls: [
      { key: 'release-payment', title: 'Require approval before releasing a payment', cadenceDays: 30 },
      { key: 'change-payment-limit', title: 'Require approval before changing a payment limit', cadenceDays: 30 },
      { key: 'export-customer-data', title: 'Require approval before exporting customer data', cadenceDays: 30 },
    ],
  },
  fintech: {
    name: 'Fintech',
    controls: [
      { key: 'release-payout', title: 'Require approval before releasing a payout', cadenceDays: 30 },
      { key: 'issue-refund', title: 'Require approval before issuing a refund', cadenceDays: 30 },
      { key: 'override-fraud-hold', title: 'Require approval before overriding a fraud hold', cadenceDays: 30 },
    ],
  },
  insurance: {
    name: 'Insurance',
    controls: [
      { key: 'authorize-claim-payment', title: 'Require approval before authorizing a claim payment', cadenceDays: 30 },
      { key: 'send-coverage-decision', title: 'Require approval before sending a coverage decision', cadenceDays: 30 },
      { key: 'export-policyholder-data', title: 'Require approval before exporting policyholder data', cadenceDays: 30 },
    ],
  },
  general: {
    name: 'Cross-sector',
    controls: [
      { key: 'change-critical-record', title: 'Require approval before changing a critical record', cadenceDays: 30 },
      { key: 'send-external-message', title: 'Require approval before sending an external message', cadenceDays: 30 },
      { key: 'export-sensitive-data', title: 'Require approval before exporting sensitive data', cadenceDays: 30 },
    ],
  },
};

export function pilotInstaller({ db, sql, field, fail, record, safety, configure, compliance }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS pilot_installations (
      deployment TEXT PRIMARY KEY REFERENCES scaling_policies(deployment),
      request TEXT NOT NULL, manifest TEXT NOT NULL
    );
  `);

  function catalog() {
    return Object.entries(profiles).map(([id, profile]) => ({ id, ...profile }));
  }

  function install(body) {
    const inputs = Object.fromEntries(['profile', 'deployment', 'model', 'infrastructure', 'harness', 'workflow', 'owner']
      .map(key => [key, field(body, key)]));
    const { profile, deployment, owner } = inputs;
    if (!Object.hasOwn(profiles, profile)) fail(400, 'Choose banking, fintech, insurance, or general.');
    if (!/^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(deployment)) {
      fail(400, 'Pilot deployment IDs must be 1–64 letters, numbers, dashes, or underscores.');
    }
    const request = JSON.stringify(inputs);
    const previous = sql('SELECT * FROM pilot_installations WHERE deployment = ?').get(deployment);
    if (previous) {
      if (previous.request !== request) fail(409, 'This deployment already has a different pilot installation.');
      return { ...JSON.parse(previous.manifest), replay: true };
    }
    if (sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment)) {
      fail(409, 'Use a new deployment ID for the pilot package.');
    }
    const definition = profiles[profile];
    const actions = definition.controls.map(control => ({ ...control, action: deployment + ':' + control.key }));
    if (actions.some(({ action }) => sql('SELECT 1 FROM controls WHERE action = ?').get(action))) {
      fail(409, 'A generated action control already exists. Choose a different deployment ID.');
    }

    const policy = safety.policy({ ...inputs, tier: 'sandbox', maxAgeMinutes: 60, paused: true });
    const requirements = actions.map(control => {
      configure({ action: control.action, requireApproval: true });
      return compliance.requirement({
        ...control, deployment, owner, framework: definition.name + ' pilot baseline', reference: control.key,
      });
    });
    const manifest = { profile, profile_version: 1, deployment, policy_version: policy.version,
      actions: requirements.map(requirement => ({ action: requirement.action, requirement_id: requirement.id })) };
    sql('INSERT INTO pilot_installations VALUES (?, ?, ?)').run(deployment, request, JSON.stringify(manifest));
    record('operator', 'pilot.installed', manifest);
    return { ...manifest, replay: false };
  }

  return { catalog, install };
}
