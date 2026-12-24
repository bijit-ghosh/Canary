// A workspace with work at every stage for both roles, built through the same API integrations use.
import { createHash } from 'node:crypto';

const digest = text => createHash('sha256').update(text).digest('hex');
const day = offset => new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);

/** `api(path, role, body)` calls a demo Canary, as packages/sdk/test/canary-server.js provides. */
export async function seedWorkspace(api) {
  const scope = { deployment: 'claims-triage', model: 'claims-model@4', infrastructure: 'private-cloud', harness: 'claims-harness@2',
    workflow: 'claims', tier: 'sandbox' };
  await api('policies', 'operator', { ...scope, maxAgeMinutes: 60, paused: false });
  await api('validations', 'verifier', { deployment: scope.deployment, version: 1, check: 'capability', verdict: 'pass',
    evidence: 'Claims capability review' });
  await api('controls', 'operator', { action: 'pay_claim', requireApproval: true, reviewTier: 'critical' });
  await api('approval-requests', 'ingest', { id: 'claim-7781', deployment: scope.deployment, action: 'pay_claim',
    actionJson: '{"claim":7781,"amount":1200}', blastRadius: 'One customer payment', rollbackPlan: 'Recall the payment the same day' });

  const { incidents } = await api('dashboard', 'operator');
  const contained = await api('incidents/hold', 'operator', { deployment: scope.deployment, reason: 'Duplicate payouts reported',
    evidence: 'CASE-1042', requestId: digest('hold').slice(0, 32) });
  await api('incidents/triage', 'operator', { id: contained.id, owner: 'Claims on-call', severity: 'critical' });
  await api('incidents/contain', 'operator', { id: contained.id, note: 'Payout queue stopped and reconciled' });

  await api('risks', 'operator', { deployment: scope.deployment, title: 'Payout retries lack an idempotency key', owner: 'Payments',
    severity: 'medium', dueAt: day(14), description: 'A retry can pay a claim twice.', incidentId: null, requirementId: null });
  const treated = await api('risks', 'operator', { deployment: scope.deployment, title: 'Reviewer coverage gap at weekends',
    owner: 'Claims operations', severity: 'high', dueAt: day(3), description: 'No reviewer is on call.', incidentId: null, requirementId: null });
  await api('risks/treat', 'operator', { id: treated.id, version: treated.version, strategy: 'mitigate', note: 'Weekend rota published' });

  // More history than one screen should show at once. Unapproved refunds also open findings.
  for (let index = 1; index <= 12; index++) {
    await api('events', 'ingest', { id: 'refund-' + index, action: 'issue_refund', workflow: 'Customer support', model: 'Example model',
      infrastructure: 'Example cloud', harness: 'Support automation', agent: 'Support agent', occurredAt: new Date().toISOString(),
      outcome: 'succeeded' });
  }
  await api('remediate', 'operator', { id: 'refund-1', owner: 'Support operations', note: 'Refund approval enforced in the tool' });
  return { openIncident: incidents[0].id, containedIncident: contained.id };
}
