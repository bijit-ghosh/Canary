import { createHash } from 'node:crypto';

export function digestAction(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

export function createCanaryClient({ baseUrl, key, timeoutMs = 5000, traceparent }) {
  const origin = new URL(baseUrl);
  if (!['http:', 'https:'].includes(origin.protocol) || origin.username || origin.password ||
      origin.pathname !== '/' || origin.search || origin.hash) {
    throw new TypeError('baseUrl must be an HTTP or HTTPS origin.');
  }
  if (typeof key !== 'string' || !key.trim()) throw new TypeError('A Canary key is required.');
  if (traceparent !== undefined && typeof traceparent !== 'string' && typeof traceparent !== 'function') {
    throw new TypeError('traceparent must be a W3C traceparent string or a function that returns one.');
  }
  // Join Canary's admission spans to the caller's trace (W3C Trace Context).
  const currentTraceparent = () => {
    const value = typeof traceparent === 'function' ? traceparent() : traceparent;
    return typeof value === 'string' && /^00-[a-f0-9]{32}-[a-f0-9]{16}-[a-f0-9]{2}$/.test(value) ? value : undefined;
  };

  async function request(path, body) {
    const response = await fetch(new URL('/api/' + path, origin), {
      method: body === undefined ? 'GET' : 'POST',
      headers: { Authorization: 'Bearer ' + key, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
        ...(currentTraceparent() ? { traceparent: currentTraceparent() } : {}) },
      body: body === undefined ? undefined : JSON.stringify(body),
      redirect: 'error',
      signal: AbortSignal.timeout(timeoutMs),
    });
    const result = await response.json();
    if (!response.ok) {
      throw Object.assign(new Error(result?.reason ?? String(result)), { status: response.status });
    }
    return { status: response.status, result };
  }

  function checkAllow({ result }, expectedId) {
    if (result?.decision !== 'allow' || result.event_id !== expectedId ||
        !(Date.parse(result.expires_at) > Date.now())) {
      throw new Error(result?.decision === 'deny' ? result.reason : 'Canary returned an invalid or expired authorization.');
    }
  }

  function claimResult(claim, expectedId, actionDigest) {
    checkAllow(claim, expectedId);
    if (claim.status !== 201 || claim.result.action_digest !== actionDigest) {
      throw new Error('Canary did not return a new claim for the action bytes.');
    }
    return { actionDigest, expiresAt: claim.result.expires_at,
      ...(typeof claim.result.receipt === 'string' ? { receipt: claim.result.receipt } : {}) };
  }

  return {
    async admit(attempt, actionBytes) {
      const actionDigest = digestAction(actionBytes);
      const gate = await request('gates', { ...attempt, actionDigest });
      checkAllow(gate, attempt.id);
      const claim = await request('claims', { id: attempt.id, actionDigest });
      return claimResult(claim, attempt.id, actionDigest);
    },
    // Claim an action that was already admitted, such as one told to wait out a cooling-off window.
    async claim(id, actionBytes) {
      const actionDigest = digestAction(actionBytes);
      return claimResult(await request('claims', { id, actionDigest }), id, actionDigest);
    },
    async admitAtomic(attempt, actionBytes) {
      const actionDigest = digestAction(actionBytes);
      return claimResult(await request('admissions', { ...attempt, actionDigest }), attempt.id, actionDigest);
    },
    async requestApproval(review) {
      return (await request('approval-requests', review)).result;
    },
    async approvalStatus(id) {
      return (await request('approval-requests/' + encodeURIComponent(id))).result;
    },
    async openRun(run) {
      return (await request('agent-runs', run)).result;
    },
    /** Open a child run with a subset of the parent run's actions and a share of its claim budget. */
    async delegateRun({ id, parentRunId, deployment, agent, version, delegatedActions, maxClaims }) {
      return (await request('agent-runs', { id, parentRunId, deployment, agent, version, delegatedActions,
        ...(maxClaims == null ? {} : { maxClaims }) })).result;
    },
    /** Report a runtime interpretability probe reading for an attempt (advisor credential). */
    async recordProbeReading({ id, deployment, actionDigest, probe, probeVersion, score, detail }) {
      return (await request('probe-readings', { id, deployment, actionDigest, probe, probeVersion, score,
        ...(detail == null ? {} : { detail }) })).result;
    },
    /** Submit one judge's advice for an attempt (advisor credential). */
    async advise({ id, deployment, actionDigest, assessor, assessorFamily, assessorVersion, risk, confidence, rationale, evidence }) {
      return (await request('advisories', { id, deployment, actionDigest, assessor, assessorFamily, assessorVersion, risk,
        confidence, rationale, ...(evidence == null ? {} : { evidence }) })).result;
    },
    /** Report what a result screen found for an attempt: kinds only, never the result (ingest credential). */
    async reportResultScreen({ id, deployment, action, verdict, findings, redactions = 0 }) {
      return (await request('result-screens', { id, deployment, action, verdict, findings, redactions })).result;
    },
    // Record that a run read content. Only the SHA-256 digest leaves this process, never the content.
    async recordContextRead({ id, runId, deployment, source, content, digest, findings = [], writtenByRun }) {
      const body = { id, runId, deployment, source, digest: digest ?? digestAction(content), findings };
      if (writtenByRun != null) body.writtenByRun = writtenByRun;
      return (await request('context/reads', body)).result;
    },
    // Report what is actually running: the weights digest (open weights) or the model ID a hosted API
    // reported in its response, with its build fingerprint where the API returns one.
    async attestModel({ id, deployment, digest, model, providerFingerprint }) {
      const body = { id, deployment };
      if (digest != null) body.digest = digest;
      if (model != null) body.model = model;
      if (providerFingerprint != null) body.providerFingerprint = providerFingerprint;
      return (await request('model-identity/attestations', body)).result;
    },
    async closeRun(id) {
      return (await request('agent-runs/close', { id })).result;
    },
    async report(event) {
      return (await request('events', event)).result;
    },
    async submitValidation(evidence) {
      return (await request('validations', evidence)).result;
    },
    async exportEvidence() {
      return (await request('evidence')).result;
    },
  };
}
