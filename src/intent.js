const intentPattern = /^[a-z0-9][a-z0-9._-]{0,63}$/;

export function intentGuardrails({ db, sql, field, fail, now, record, actionDigest }) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS intent_rules (
      deployment TEXT NOT NULL REFERENCES scaling_policies(deployment),
      action TEXT NOT NULL REFERENCES controls(action),
      version INTEGER NOT NULL, allowed_intents TEXT NOT NULL, max_age_seconds INTEGER NOT NULL,
      published_at TEXT NOT NULL, PRIMARY KEY (deployment, action, version)
    );
    CREATE TABLE IF NOT EXISTS intent_attestations (
      id INTEGER PRIMARY KEY, event_id TEXT NOT NULL,
      deployment TEXT NOT NULL, action TEXT NOT NULL, rule_version INTEGER NOT NULL,
      policy_version INTEGER NOT NULL, control_version INTEGER NOT NULL,
      intent TEXT NOT NULL, action_digest TEXT NOT NULL, consent TEXT NOT NULL,
      evidence TEXT NOT NULL, attested_at TEXT NOT NULL, expires_at TEXT NOT NULL,
      FOREIGN KEY (deployment, action, rule_version) REFERENCES intent_rules(deployment, action, version)
    );
    CREATE INDEX IF NOT EXISTS intent_attestations_event ON intent_attestations(event_id, id);
  `);

  const latestRule = (deployment, action) => sql(`SELECT * FROM intent_rules
    WHERE deployment = ? AND action = ? ORDER BY version DESC LIMIT 1`).get(deployment, action);
  const latestAttestation = id => sql(`SELECT * FROM intent_attestations
    WHERE event_id = ? ORDER BY id DESC LIMIT 1`).get(id);
  const readRule = row => ({ ...row, allowed_intents: JSON.parse(row.allowed_intents) });

  function publish(body) {
    const deployment = field(body, 'deployment');
    const action = field(body, 'action');
    if (!sql('SELECT 1 FROM scaling_policies WHERE deployment = ?').get(deployment) ||
        !sql('SELECT 1 FROM controls WHERE action = ?').get(action)) {
      fail(404, 'Configure the deployment and action control before publishing an intent rule.');
    }
    if (!Array.isArray(body.allowedIntents) || body.allowedIntents.length < 1 || body.allowedIntents.length > 20 ||
        body.allowedIntents.some(intent => typeof intent !== 'string' || !intentPattern.test(intent)) ||
        new Set(body.allowedIntents).size !== body.allowedIntents.length) {
      fail(400, 'Provide 1 to 20 distinct lowercase intent codes, up to 64 characters each.');
    }
    if (!Number.isSafeInteger(body.maxAgeSeconds) || body.maxAgeSeconds < 1 || body.maxAgeSeconds > 3600) {
      fail(400, 'Provide an intent attestation lifetime from 1 to 3600 seconds.');
    }

    const previous = latestRule(deployment, action);
    const allowed = JSON.stringify([...body.allowedIntents].sort());
    if (previous?.allowed_intents === allowed && previous.max_age_seconds === body.maxAgeSeconds) {
      return readRule(previous);
    }
    const version = previous?.version ?? 0;
    if (body.expectedVersion !== version) fail(409, 'Review the current intent rule before publishing.');
    const stored = sql('INSERT INTO intent_rules VALUES (?, ?, ?, ?, ?, ?) RETURNING *')
      .get(deployment, action, version + 1, allowed, body.maxAgeSeconds, now());
    record('operator', 'intent.rule_published', readRule(stored));
    return readRule(stored);
  }

  function attest(body) {
    const eventId = field(body, 'id');
    const deployment = field(body, 'deployment');
    const action = field(body, 'action');
    const intent = field(body, 'intent', 64);
    const evidence = field(body, 'evidence', 1000);
    const digest = actionDigest(body);
    if (!['granted', 'denied'].includes(body.consent)) fail(400, 'Choose granted or denied consent.');
    const rule = latestRule(deployment, action);
    if (!rule) fail(404, 'No intent rule protects this deployment action.');
    const policy = sql('SELECT version FROM scaling_policies WHERE deployment = ?').get(deployment);
    const control = sql('SELECT version FROM controls WHERE action = ?').get(action);
    if (body.ruleVersion !== rule.version || body.policyVersion !== policy.version || body.controlVersion !== control.version) {
      fail(409, 'Review the current intent rule, deployment policy, and action-control versions.');
    }
    if (!JSON.parse(rule.allowed_intents).includes(intent)) fail(409, 'Declared intent is outside the rule allowlist.');

    const previous = latestAttestation(eventId);
    if (previous && (previous.deployment !== deployment || previous.action !== action ||
        previous.intent !== intent || previous.action_digest !== digest)) {
      fail(409, 'Event ID is already bound to a different intent or action.');
    }
    const gate = sql('SELECT deployment, request, decision FROM gates WHERE event_id = ?').get(eventId);
    if (gate) {
      const input = JSON.parse(gate.request);
      if (gate.decision !== 'allow' || gate.deployment !== deployment || input.action !== action ||
          input.intent !== intent || input.actionDigest !== digest) {
        fail(409, 'The recorded gate does not permit this intent and action binding.');
      }
    }
    if (sql('SELECT 1 FROM execution_claims WHERE event_id = ?').get(eventId) ||
        sql('SELECT 1 FROM events WHERE id = ?').get(eventId)) {
      fail(409, 'The claim or reported outcome has closed the intent attestation window.');
    }

    const timestamp = now();
    const time = Date.parse(timestamp);
    const expiry = typeof body.expiresAt === 'string' ? Date.parse(body.expiresAt) : NaN;
    if (!Number.isFinite(expiry) || new Date(expiry).toISOString() !== body.expiresAt || expiry <= time ||
        expiry > time + rule.max_age_seconds * 1000) {
      fail(400, 'Provide a canonical UTC expiresAt within the intent attestation lifetime.');
    }
    if (previous && previous.rule_version === rule.version && previous.policy_version === policy.version &&
        previous.control_version === control.version && previous.consent === body.consent &&
        previous.evidence === evidence && previous.expires_at === body.expiresAt) {
      return previous;
    }
    const stored = sql(`INSERT INTO intent_attestations
      (event_id, deployment, action, rule_version, policy_version, control_version, intent, action_digest,
       consent, evidence, attested_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING *`)
      .get(eventId, deployment, action, rule.version, policy.version, control.version, intent,
        digest, body.consent, evidence, timestamp, body.expiresAt);
    record('verifier', 'intent.consent_attested', stored);
    return stored;
  }

  function evaluate(deployment, eventId, input, policy, control, time) {
    const rule = latestRule(deployment, input.action);
    const attestation = latestAttestation(eventId);
    if (!rule && !attestation) return null;
    if (!rule || !policy || !control) return { issue: 'Intent provenance is bound to a different action' };
    if (!JSON.parse(rule.allowed_intents).includes(input.intent)) {
      return { issue: 'Declared intent is missing or outside the rule allowlist' };
    }
    if (!attestation || attestation.deployment !== deployment || attestation.action !== input.action ||
        attestation.intent !== input.intent || attestation.action_digest !== input.actionDigest ||
        attestation.rule_version !== rule.version || attestation.policy_version !== policy.version ||
        attestation.control_version !== control.version) {
      return { issue: 'Missing or mismatched current consent attestation' };
    }
    if (attestation.consent !== 'granted') return { issue: 'Consent was denied or withdrawn' };
    const expires = Date.parse(attestation.expires_at);
    if (expires <= time) return { issue: 'Consent attestation expired' };
    return { expires, id: attestation.id };
  }

  function list() {
    return sql(`SELECT * FROM intent_rules AS rule WHERE version = (
      SELECT MAX(version) FROM intent_rules WHERE deployment = rule.deployment AND action = rule.action
    ) ORDER BY deployment, action`).all().map(readRule);
  }

  return { publish, attest, evaluate, list };
}
