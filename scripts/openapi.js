// Describe Canary's HTTP API as OpenAPI 3.1, and keep the description aligned with the server.
//
//   node scripts/openapi.js          write docs/openapi.json
//   node scripts/openapi.js --check  exit 1 if a server route is undescribed, a described route does not exist,
//                                    or docs/openapi.json is out of date
//
// Canary serves the same document at GET /openapi.json, so client generators and API gateways can point at a
// running server.
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { reviewedRoutes } from '../src/change-control.js';

const root = fileURLToPath(new URL('..', import.meta.url));
const specPath = join(root, 'docs/openapi.json');
const serverPath = join(root, 'src/server.js');

const R = { op: 'operator', ver: 'verifier', aud: 'auditor', ing: 'ingest', res: 'researcher', adv: 'advisor' };
const read = [R.op, R.ver, R.aud];
const opver = [R.op, R.ver];

// [method, path, roles ('public' for none), tag, summary, request schema name (POST only)]
const operations = [
  ['GET', '/healthz', 'public', 'Platform', 'Liveness: the process is running.'],
  ['GET', '/readyz', 'public', 'Platform', 'Readiness: storage answers and the server is not draining.'],
  ['GET', '/metrics', opver, 'Platform', 'Prometheus metrics. Also open to the scrape key in CANARY_METRICS_KEY.'],
  ['GET', '/openapi.json', 'public', 'Platform', 'This API description.'],
  ['GET', '/api/receipts/keys', 'public', 'Receipts', 'Public keys that verify claim receipts, current and previous.'],
  ['POST', '/api/receipts/redeem', [R.ing, R.op], 'Receipts', 'Record one use of a receipt this Canary signed. 409 when it was already redeemed.', 'RedeemRequest'],

  ['POST', '/api/gates', R.ing, 'Admission', 'Decide whether a proposed action may run. Deny-only judges may deny or escalate.', 'ProposedAction'],
  ['GET', '/api/gates/{id}', R.ing, 'Admission', 'Status of a gate decision, for reconciling a delivery timeout.'],
  ['GET', '/api/gates/{id}/explanation', read, 'Admission', 'Ordered checks and judge advice behind a decision.'],
  ['POST', '/api/claims', R.ing, 'Admission', 'Claim an allowed gate once for the exact action bytes; returns a signed receipt.', 'ClaimRequest'],
  ['POST', '/api/admissions', R.ing, 'Admission', 'Gate and claim in one transaction; returns a signed receipt.', 'ProposedAction'],
  ['POST', '/api/events', R.ing, 'Admission', 'Report the outcome of a claimed action.', 'OutcomeEvent'],
  ['POST', '/api/policies/simulate', R.op, 'Admission', 'Replay a proposed action against a candidate control change.'],

  ['POST', '/api/policies', R.op, 'Policy', 'Publish a deployment policy version.'],
  ['POST', '/api/controls', R.op, 'Policy', 'Pause, change tier or require approval for an action.'],
  ['POST', '/api/claim-budgets', R.op, 'Policy', 'Limit claims per action and window.'],
  ['GET', '/api/claim-budgets', opver, 'Policy', 'Claim budgets and current use.'],
  ['POST', '/api/intent/rules', R.op, 'Policy', 'Publish intent rules.'],
  ['GET', '/api/intent/rules', opver, 'Policy', 'Published intent rules.'],
  ['POST', '/api/intent/attestations', R.ver, 'Policy', 'Attest an intent classification.'],
  ['POST', '/api/policies/regressions', R.op, 'Policy', 'Record a policy regression set.'],
  ['POST', '/api/pilots/install', R.op, 'Policy', 'Install a pilot profile.'],
  ['GET', '/api/pilots/profiles', R.op, 'Policy', 'Available pilot profiles.'],
  ['GET', '/api/changes', read, 'Policy', 'Control changes: mode, routes under review, and the latest 100 with who proposed and decided each.'],
  ['POST', '/api/changes/decide', R.op, 'Policy', 'Approve or reject a pending control change. The approver must be a different named person; approval applies the stored request.'],

  ['POST', '/api/approvals', R.op, 'Approvals', 'Approve a reserved action.'],
  ['POST', '/api/approvals/revoke', R.op, 'Approvals', 'Revoke an approval before it is used.'],
  ['POST', '/api/approval-requests', R.ing, 'Approvals', 'Ask a person to review an action.'],
  ['GET', '/api/approval-requests', R.op, 'Approvals', 'Pending review requests.'],
  ['GET', '/api/approval-requests/{id}', R.ing, 'Approvals', 'State of one review request.'],
  ['POST', '/api/approval-requests/decide', R.op, 'Approvals', 'Approve or reject a review request.'],

  ['POST', '/api/agents', R.op, 'Agents', 'Publish an agent and its allowed actions.'],
  ['GET', '/api/agents', opver, 'Agents', 'Registered agents.'],
  ['POST', '/api/agent-runs', R.ing, 'Agents', 'Open a run, or delegate a subset of a parent run.'],
  ['POST', '/api/agent-runs/close', R.ing, 'Agents', 'Close a run.'],
  ['GET', '/api/agent-runs/{id}', opver, 'Agents', 'Run history and delegation tree.'],

  ['POST', '/api/advisories', R.adv, 'Assurance', 'Submit a judge advisory for an action.'],
  ['GET', '/api/advisories/performance', opver, 'Assurance', 'Judge performance against outcomes.'],
  ['POST', '/api/probes', R.op, 'Assurance', 'Register a runtime probe and threshold.'],
  ['GET', '/api/probes', opver, 'Assurance', 'Registered probes.'],
  ['POST', '/api/probes/retire', R.op, 'Assurance', 'Retire a probe.'],
  ['POST', '/api/probe-readings', R.adv, 'Assurance', 'Submit a probe reading for an action.'],
  ['POST', '/api/result-screens', R.ing, 'Assurance', 'Report what a result screen found in a tool result for a claimed attempt: verdict and finding kinds only, never the result.'],
  ['GET', '/api/result-screens', read, 'Assurance', 'Result screen findings for a deployment (query: deployment), newest first.'],
  ['POST', '/api/context/sources', R.op, 'Assurance', 'Register a context source (retrieval index, memory store, web fetcher, inbox) for a deployment as trusted or untrusted.'],
  ['POST', '/api/context/policies', R.op, 'Assurance', 'Publish what a run may do after reading untrusted content: observe, approve (prior approval for each action outside safeActions) or deny.'],
  ['POST', '/api/context/reads', R.ing, 'Assurance', 'Record that a run read content: source, SHA-256 digest and screen finding kinds, never the content.'],
  ['GET', '/api/context', read, 'Assurance', 'Context sources, policy and recent reads for a deployment (query: deployment).'],
  ['POST', '/api/model-identity', R.op, 'Assurance', 'Register the approved model identity for a deployment: the weights digest (open_weights) or exact model ID (hosted_api), with mode observe or required.'],
  ['POST', '/api/model-identity/attestations', R.ing, 'Assurance', 'Attest what is actually running: the loaded weights digest, or the model ID (and provider fingerprint) a hosted API reported.'],
  ['POST', '/api/vetoes', R.op, 'Safety', 'Veto an admitted action during its cooling-off window, before it is claimed. Final for that attempt.'],
  ['GET', '/api/cooling-off', read, 'Safety', 'Admitted actions still inside their cooling-off window, with when each can run (query: deployment; required for deployment-scoped keys).'],
  ['GET', '/api/model-identity', read, 'Assurance', 'The approved model identity, its current status and recent attestations for a deployment (query: deployment).'],
  ['GET', '/api/context/runs', read, 'Assurance', 'Whether a run is tainted, through its delegation tree, and by which untrusted reads (query: runId).'],
  ['POST', '/api/assurance/profiles', R.op, 'Assurance', 'Configure which judges and probes a deployment requires.'],
  ['GET', '/api/assurance/coverage', read, 'Assurance', 'Coverage of required assurance.'],
  ['POST', '/api/model-assurance', R.op, 'Assurance', 'Publish a model assurance profile.'],
  ['GET', '/api/model-assurance', opver, 'Assurance', 'Model assurance profiles.'],
  ['POST', '/api/model-assurance/reviews', R.ver, 'Assurance', 'Review a model assurance profile.'],
  ['GET', '/api/model-assurance/trace', read, 'Assurance', 'Trace from a model profile to the decisions it affected.'],
  ['POST', '/api/validations', R.ver, 'Assurance', 'Submit a validation for a deployment version.'],
  ['POST', '/api/coverage/reconcile', R.ver, 'Assurance', 'Reconcile a system of record against claims.'],
  ['POST', '/api/interpretability/experiments', R.res, 'Assurance', 'Register an interpretability experiment.'],
  ['GET', '/api/interpretability/experiments', [R.op, R.ver, R.res], 'Assurance', 'Experiments for a deployment.'],
  ['GET', '/api/interpretability/experiments/{id}', [R.op, R.ver, R.res], 'Assurance', 'Provenance of one experiment.'],
  ['POST', '/api/interpretability/results', R.res, 'Assurance', 'Report experiment results.'],
  ['POST', '/api/interpretability/reviews', R.ver, 'Assurance', 'Review experiment results.'],
  ['POST', '/api/interpretability/links', R.ver, 'Assurance', 'Link a reviewed result to a probe.'],

  ['GET', '/api/perimeter', read, 'Perimeter', 'Systems around the enterprise and whether each is closed to direct calls.'],
  ['POST', '/api/perimeter/systems', R.op, 'Perimeter', 'Register a system of record.'],
  ['POST', '/api/perimeter/probes', R.ver, 'Perimeter', 'Submit a bypass probe result.'],

  ['GET', '/api/monitoring', opver, 'Monitoring', 'Current signals across deployments and the platform.'],
  ['POST', '/api/monitor/signals', R.ing, 'Monitoring', 'Submit an external monitoring signal.'],
  ['POST', '/api/monitor/responses', R.ing, 'Monitoring', 'Acknowledge a signal with a response.'],
  ['GET', '/api/monitor/responses', opver, 'Monitoring', 'Responses for a deployment.'],
  ['GET', '/api/metrics', opver, 'Monitoring', 'Assurance metrics over time windows.'],
  ['GET', '/api/dashboard', opver, 'Monitoring', 'Everything the dashboard shows.'],

  ['POST', '/api/incidents/hold', R.op, 'Incidents', 'Emergency hold: invalidate open gates for a deployment.'],
  ['POST', '/api/incidents/triage', R.op, 'Incidents', 'Triage an incident.'],
  ['POST', '/api/incidents/contain', R.op, 'Incidents', 'Record containment.'],
  ['POST', '/api/incidents/resolve', R.ver, 'Incidents', 'Verify and resolve an incident.'],
  ['GET', '/api/incidents/{id}/evidence', opver, 'Incidents', 'Evidence bundle for one incident.'],
  ['POST', '/api/remediate', R.op, 'Incidents', 'Mark a finding remediated.'],
  ['POST', '/api/verify', R.ver, 'Incidents', 'Verify a remediation.'],

  ['POST', '/api/risks', R.op, 'Governance', 'Create a risk.'],
  ['GET', '/api/risks', opver, 'Governance', 'Risk register.'],
  ['POST', '/api/risks/treat', R.op, 'Governance', 'Record a treatment.'],
  ['POST', '/api/risks/review', R.ver, 'Governance', 'Review a treatment.'],
  ['POST', '/api/compliance/requirements', R.op, 'Governance', 'Map a requirement to controls.'],
  ['GET', '/api/compliance/requirements', opver, 'Governance', 'Requirements and their status.'],
  ['POST', '/api/compliance/assessments', R.ver, 'Governance', 'Assess a requirement.'],
  ['GET', '/api/access/review', read, 'Governance', 'Who holds which access, from SCIM groups and sessions.'],

  ['GET', '/api/evidence', read, 'Evidence', 'The hash-chained journal, by page.'],
  ['GET', '/api/evidence/checkpoint', read, 'Evidence', 'Signed checkpoint of the journal head.'],
  ['POST', '/api/evidence/anchors', R.op, 'Evidence', 'Anchor a checkpoint in an external system.'],
  ['GET', '/api/evidence/anchors', read, 'Evidence', 'Recorded anchors.'],

  ['GET', '/sso/config', 'public', 'Sign-in', 'Whether single sign-on is configured.'],
  ['GET', '/sso/login', 'public', 'Sign-in', 'Start OpenID Connect sign-in (redirect).'],
  ['GET', '/sso/callback', 'public', 'Sign-in', 'OpenID Connect callback (redirect).'],
  ['POST', '/sso/logout', 'public', 'Sign-in', 'End the session.'],
];

// SCIM 2.0 (RFC 7644) with the SCIM bearer token. Request and response bodies follow the RFC.
const scim = [
  ['GET', '/scim/v2/ServiceProviderConfig'], ['GET', '/scim/v2/ResourceTypes'], ['GET', '/scim/v2/Schemas'],
  ['GET', '/scim/v2/Users'], ['POST', '/scim/v2/Users'], ['GET', '/scim/v2/Users/{id}'], ['PUT', '/scim/v2/Users/{id}'],
  ['PATCH', '/scim/v2/Users/{id}'], ['DELETE', '/scim/v2/Users/{id}'],
  ['GET', '/scim/v2/Groups'], ['POST', '/scim/v2/Groups'], ['GET', '/scim/v2/Groups/{id}'], ['PUT', '/scim/v2/Groups/{id}'],
  ['PATCH', '/scim/v2/Groups/{id}'], ['DELETE', '/scim/v2/Groups/{id}'],
];

const text = (max = 120) => ({ type: 'string', minLength: 1, maxLength: max });
const scopeFields = { deployment: text(), model: text(), infrastructure: text(), harness: text(), workflow: text(),
  tier: { type: 'string', enum: ['sandbox', 'limited', 'production'] } };
const digest = { type: 'string', pattern: '^[a-f0-9]{64}$', description: 'Lowercase hex SHA-256 of the exact action bytes.' };
const schemas = {
  Error: { type: 'object', required: ['error'], properties: { error: { type: 'string' }, requestId: { type: 'string' } } },
  ProposedAction: {
    type: 'object', required: ['id', 'action', 'actionDigest', ...Object.keys(scopeFields)],
    properties: { id: { ...text(), description: 'Unique attempt ID; a second use is refused.' }, action: text(), actionDigest: digest,
      ...scopeFields, approvalRef: text(), runId: text(), intent: text(64) },
  },
  ClaimRequest: { type: 'object', required: ['id', 'actionDigest'], properties: { id: text(), actionDigest: digest } },
  OutcomeEvent: {
    type: 'object', required: ['id', 'action', 'actionDigest', 'agent', 'occurredAt', 'outcome', ...Object.keys(scopeFields)],
    properties: { id: text(), action: text(), actionDigest: digest, agent: text(), ...scopeFields,
      occurredAt: { type: 'string', format: 'date-time' }, outcome: { type: 'string', enum: ['succeeded', 'failed'] } },
  },
  Claim: { type: 'object', properties: { data: { type: 'object' },
    receipt: { type: 'string', description: 'canary-receipt.v1.<payload>.<signature>, Ed25519.' } } },
  RedeemRequest: { type: 'object', required: ['receipt'], properties: { receipt: { type: 'string', maxLength: 2048 } } },
  Redeemed: { type: 'object', properties: { redeemed: { const: true }, id: { type: 'string' },
    deployment: { type: 'string' }, action: { type: 'string' } } },
};

const errorResponse = description => ({ description, content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } });
const standardErrors = {
  400: errorResponse('Invalid request.'), 401: errorResponse('Missing or invalid credential.'),
  403: errorResponse('The credential lacks the role or deployment scope.'),
  429: { ...errorResponse('Too many failed attempts or requests; see Retry-After.'),
    headers: { 'Retry-After': { schema: { type: 'integer' } } } },
  503: errorResponse('Storage is unavailable; Canary fails closed.'),
};
const okSchema = { '/api/claims': 'Claim', '/api/admissions': 'Claim', '/api/receipts/redeem': 'Redeemed' };

export function buildSpec() {
  const pkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const paths = {};
  const tags = new Set();
  for (const [method, path, roles, tag, summary, body] of operations) {
    tags.add(tag);
    const params = [...path.matchAll(/\{(\w+)\}/g)].map(([, name]) => ({ name, in: 'path', required: true, schema: { type: 'string' } }));
    const success = okSchema[path]
      ? { description: 'OK', content: { 'application/json': { schema: { $ref: '#/components/schemas/' + okSchema[path] } } } }
      : { description: 'OK' };
    const op = {
      operationId: method.toLowerCase() + path.replace(/[{}]/g, '').split(/[/.-]/).filter(Boolean)
        .map(part => part[0].toUpperCase() + part.slice(1)).join(''),
      tags: [tag], summary,
      ...(roles === 'public' ? { security: [] } : { 'x-canary-roles': [roles].flat() }),
      ...(params.length ? { parameters: params } : {}),
      ...(method === 'POST' ? { requestBody: { required: true, content: { 'application/json': {
        schema: body ? { $ref: '#/components/schemas/' + body } : { type: 'object' } } } } } : {}),
      responses: { [path === '/api/admissions' || path === '/api/claims' ? '201' : '200']: success,
        ...(method === 'POST' && reviewedRoutes.includes(path) ? { 202: { description: 'Held for a second person: CANARY_CONTROL_CHANGES is two-person. The body carries the pending change.' } } : {}),
        ...(roles === 'public' ? {} : standardErrors) },
      ...(method === 'POST' && reviewedRoutes.includes(path) ? { 'x-canary-change-control': 'two-person' } : {}),
    };
    (paths[path] ??= {})[method.toLowerCase()] = op;
  }
  tags.add('SCIM');
  for (const [method, path] of scim) {
    const params = path.endsWith('{id}') ? [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }] : [];
    (paths[path] ??= {})[method.toLowerCase()] = {
      operationId: 'scim' + method[0] + method.slice(1).toLowerCase() + path.slice('/scim/v2'.length).replace(/[{}]/g, '').split('/').join(''),
      tags: ['SCIM'], summary: 'SCIM 2.0 (RFC 7644).', security: [{ scimToken: [] }], ...(params.length ? { parameters: params } : {}),
      ...(['POST', 'PUT', 'PATCH'].includes(method) ? { requestBody: { required: true, content: { 'application/scim+json': { schema: { type: 'object' } } } } } : {}),
      responses: { [method === 'POST' ? '201' : method === 'DELETE' ? '204' : '200']: { description: 'OK' } },
    };
  }
  return {
    openapi: '3.1.0',
    info: { title: 'Canary', version: pkg.version, description: 'Independent assurance for autonomous actions. ' +
      'Each operation lists the roles whose keys may call it in x-canary-roles. Every response carries X-Request-Id.' },
    tags: [...tags].map(name => ({ name })),
    security: [{ bearer: [] }],
    components: {
      securitySchemes: {
        bearer: { type: 'http', scheme: 'bearer', description: 'A Canary access key, or an SSO session cookie in the dashboard.' },
        scimToken: { type: 'http', scheme: 'bearer', description: 'The SCIM provisioning token.' },
      },
      schemas,
    },
    paths,
  };
}

/** Routes the server handles, read from its source: literal paths, the POST table, and path patterns. */
export function serverRoutes(source = readFileSync(serverPath, 'utf8')) {
  const routes = new Set();
  for (const [, method, path] of source.matchAll(/request\.method === '([A-Z]+)' && path === '([^']+)'/g)) routes.add(method + ' ' + path);
  for (const [, method, list] of source.matchAll(/request\.method === '([A-Z]+)' && \[([^\]]+)\]\.includes\(path\)/g)) {
    for (const [, path] of list.matchAll(/'([^']+)'/g)) routes.add(method + ' ' + path);
  }
  const table = source.slice(source.indexOf('const routes = {'), source.indexOf('};', source.indexOf('const routes = {')));
  for (const [, path] of table.matchAll(/^\s*'(\/api\/[^']+)':/gm)) routes.add('POST ' + path);
  const prefixes = new Set();
  for (const [, prefix] of source.matchAll(/path\.startsWith\('(\/api\/[^']+)'\)/g)) prefixes.add(prefix);
  for (const [, pattern] of source.matchAll(/path\.match\(\/\^((?:\\\/[a-z-]+)+)/g)) prefixes.add(pattern.replaceAll('\\/', '/') + '/');
  return { routes, prefixes };
}

export function check(spec = buildSpec()) {
  const problems = [];
  const described = new Set(Object.entries(spec.paths).flatMap(([path, ops]) => Object.keys(ops).map(m => m.toUpperCase() + ' ' + path)));
  const { routes, prefixes } = serverRoutes();
  for (const route of routes) if (!described.has(route)) problems.push('Undescribed server route: ' + route);
  for (const prefix of prefixes) {
    if (![...described].some(route => route.split(' ')[1].startsWith(prefix) && route.includes('{'))) {
      problems.push('Undescribed server path pattern: ' + prefix + '...');
    }
  }
  for (const route of described) {
    const path = route.split(' ')[1];
    if (path.startsWith('/scim/v2') || route === 'GET /metrics') continue;
    const patterned = path.includes('{') && [...prefixes].some(prefix => path.startsWith(prefix));
    // A pattern with an optional last segment, such as /api/interpretability/experiments(/id), also handles the bare path.
    if (!routes.has(route) && !patterned && !(route.startsWith('GET ') && prefixes.has(path + '/'))) {
      problems.push('Described route the server does not handle: ' + route);
    }
  }
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const spec = buildSpec();
  const json = JSON.stringify(spec, null, 2) + '\n';
  const problems = check(spec);
  if (process.argv.includes('--check')) {
    let current = '';
    try { current = readFileSync(specPath, 'utf8'); } catch {}
    if (current !== json) problems.push('docs/openapi.json is out of date: run node scripts/openapi.js');
    if (problems.length) { console.error(problems.join('\n')); process.exit(1); }
    console.log(`docs/openapi.json describes all ${Object.values(spec.paths).reduce((n, ops) => n + Object.keys(ops).length, 0)} operations, and is current.`);
  } else {
    if (problems.length) { console.error(problems.join('\n')); process.exit(1); }
    writeFileSync(specPath, json);
    console.log('Wrote docs/openapi.json.');
  }
}
