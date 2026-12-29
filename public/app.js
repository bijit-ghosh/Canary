const byId = id => document.getElementById(id);
let key = '';
let report;

async function api(path, body) {
  const headers = { Authorization: 'Bearer ' + key };
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch('/api/' + path, {
    headers, method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data);
  return data;
}

function element(tag, content, className) {
  const node = document.createElement(tag);
  if (content != null) node.textContent = content;
  if (className) node.className = className;
  return node;
}

function show(message, error = false) {
  byId('message').textContent = message;
  byId('message').classList.toggle('error', error);
}

function action(run) {
  return async event => {
    event.preventDefault();
    const button = event.submitter ?? event.currentTarget;
    button.disabled = true;
    show('');
    try { await run(event); }
    catch (error) { show(error.message, true); }
    finally { button.disabled = false; }
  };
}

function table(target, columns, rows, empty) {
  if (!rows.length) return byId(target).replaceChildren(element('p', empty, 'muted'));
  const container = element('div', null, 'table-wrap');
  const grid = element('table');
  const header = grid.createTHead().insertRow();
  for (const column of columns) {
    const title = element('th', column);
    title.scope = 'col';
    header.append(title);
  }
  const body = grid.createTBody();
  for (const values of rows) {
    const row = body.insertRow();
    for (const value of values) {
      const cell = row.insertCell();
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? '—';
    }
  }
  container.append(grid);
  byId(target).replaceChildren(container);
}

function input(form, name, label, long = false, required = true) {
  const wrapper = element('label', label);
  const field = element(long ? 'textarea' : 'input');
  field.name = name;
  field.maxLength = long ? 2000 : 120;
  field.required = required;
  wrapper.append(field);
  form.append(wrapper);
}

function findingCard(finding) {
  const card = element('article', null, 'finding');
  const heading = element('div', null, 'finding-heading');
  heading.append(element('h3', finding.action), element('span', finding.status, 'badge ' + finding.status));
  card.append(heading, element('p', finding.workflow + ' · ' + finding.event_id, 'muted'),
    element('p', finding.reason));
  if (finding.owner) card.append(element('p', finding.owner + ' · ' + finding.remediation));
  if (finding.verification) card.append(element('p', finding.verification));
  if (finding.retest_id) card.append(element('p', 'Retest ' + finding.retest_id, 'muted'));
  const operator = report.role === 'operator' && finding.status === 'open';
  const verifier = report.role === 'verifier' && finding.status === 'pending';
  if (!operator && !verifier) return card;
  const form = element('form', null, 'finding-form');
  if (operator) input(form, 'owner', 'Remediation owner');
  if (verifier) input(form, 'retestId', 'Passing retest event ID (to verify)', false, false);
  input(form, 'note', operator ? 'Remediation performed' : 'Verification notes', true);
  const submit = element('button', operator ? 'Submit remediation' : 'Verify and close');
  submit.value = 'verify';
  form.append(submit);
  if (verifier) {
    const reopen = element('button', 'Reopen', 'secondary');
    reopen.value = 'reopen';
    form.append(reopen);
  }
  form.addEventListener('submit', action(async event => {
    const fields = Object.fromEntries(new FormData(form));
    await api(operator ? 'remediate' : 'verify', {
      ...fields, id: finding.event_id, decision: event.submitter?.value ?? 'verify',
    });
    await load();
    show('Finding updated.');
  }));
  card.append(form);
  return card;
}

function triageForm(incident) {
  const details = element('details', null, 'incident-tools');
  details.append(element('summary', incident.owner ? 'Edit triage' : 'Assign owner and severity'));
  const form = element('form');
  input(form, 'owner', 'Incident owner');
  form.elements.owner.value = incident.owner ?? '';
  const label = element('label', 'Severity');
  const select = element('select');
  select.name = 'severity';
  select.required = true;
  const placeholder = element('option', 'Select severity');
  placeholder.value = '';
  placeholder.disabled = true;
  select.append(placeholder);
  for (const severity of ['critical', 'high', 'medium', 'low']) {
    const option = element('option', severity[0].toUpperCase() + severity.slice(1));
    option.value = severity;
    select.append(option);
  }
  select.value = incident.severity ?? '';
  label.append(select);
  form.append(label, element('button', 'Save triage'));
  form.addEventListener('submit', action(async () => {
    await api('incidents/triage', { id: incident.id, ...Object.fromEntries(new FormData(form)) });
    await load();
    show('Incident triage saved.');
  }));
  details.append(form);
  return details;
}

function evidenceDetails(incident) {
  const details = element('details', null, 'incident-tools');
  const list = element('div');
  const status = element('p', null, 'muted');
  status.setAttribute('role', 'status');
  details.append(element('summary', 'Triggering evidence'), status, list);
  const signalLabels = { validation: 'Validation #', event: 'Action event ', emergency_hold: 'Emergency hold #' };
  let loading = false;
  details.addEventListener('toggle', async () => {
    if (!details.open || loading) return;
    loading = true;
    status.textContent = 'Loading evidence…';
    try {
      const { signals } = await api('incidents/' + incident.id + '/evidence');
      const entries = element('ul');
      for (const signal of signals) {
        const row = element('li');
        const label = (signalLabels[signal.kind] ?? 'Evidence #') + signal.source_id;
        row.append(element('strong', label), element('p', signal.reason));
        if (signal.kind === 'validation' && signal.evidence) {
          row.append(element('p', 'Policy v' + signal.evidence.version + ' · ' + signal.evidence.evidence, 'muted'));
        }
        if (signal.kind === 'event' && signal.evidence) {
          row.append(element('p', signal.evidence.workflow + ' · ' + signal.evidence.action, 'muted'));
        }
        if (signal.kind === 'emergency_hold' && signal.evidence) {
          row.append(element('p', signal.evidence.evidence, 'muted'));
        }
        row.append(element('p', new Date(signal.recorded_at).toLocaleString(), 'muted'));
        entries.append(row);
      }
      list.replaceChildren(entries);
      status.textContent = signals.length ? '' : 'No structured evidence is linked to this incident.';
    } catch (error) {
      status.textContent = error.message;
    } finally {
      loading = false;
    }
  });
  return details;
}

function incidentCard(incident) {
  const card = element('article', null, 'finding');
  const heading = element('div', null, 'finding-heading');
  card.id = 'incident-' + incident.id;
  heading.append(element('h3', '#' + incident.id + ' · ' + incident.deployment),
    element('span', incident.status, 'badge ' + incident.status),
    element('span', incident.severity ?? 'Untriaged', 'badge ' + (incident.severity ?? '')));
  card.append(heading, element('p', (incident.owner ?? 'Unassigned') + ' · ' +
    new Date(incident.opened_at).toLocaleString(), 'muted'), element('p', incident.reason));
  card.append(evidenceDetails(incident));
  if (report.role === 'operator' && incident.status !== 'resolved') card.append(triageForm(incident));
  if (incident.response) card.append(element('p', JSON.parse(incident.response).note));
  if (incident.resolution) card.append(element('p', incident.resolution));
  const contain = report.role === 'operator' && incident.status === 'open';
  const resolve = report.role === 'verifier' && incident.status === 'contained';
  if (!contain && !resolve) return card;
  const form = element('form');
  input(form, 'note', contain ? 'Containment and remediation performed' : 'Independent resolution notes', true);
  form.append(element('button', contain ? 'Record containment' : 'Verify and resolve'));
  form.addEventListener('submit', action(async () => {
    await api('incidents/' + (contain ? 'contain' : 'resolve'), {
      id: incident.id, note: new FormData(form).get('note'),
    });
    await load();
    show('Incident updated.');
  }));
  card.append(form);
  return card;
}

function renderSafety() {
  table('policies', ['Deployment', 'Model', 'Tier / version', 'Validation checks', 'Next expiry', 'Readiness'],
    report.policies.map(policy => {
      const checks = element('ul', null, 'compact-list');
      for (const check of policy.validation_checks) {
        checks.append(element('li', check.check + ' · ' + check.status.replaceAll('_', ' '), check.status));
      }
      const readiness = element('div');
      if (policy.blockers.length) {
        const blockers = element('ul', null, 'compact-list');
        for (const blocker of policy.blockers) blockers.append(element('li', blocker));
        if (policy.active_incident_id) {
          const link = element('a', 'View incident');
          link.href = '#incident-' + policy.active_incident_id;
          readiness.append(blockers, link);
        } else readiness.append(blockers);
      } else readiness.append(element('span', 'Ready for action checks'));
      return [
        policy.deployment, JSON.parse(policy.scope).model, policy.tier + ' · v' + policy.version,
        checks, policy.next_validation_expiry ? new Date(policy.next_validation_expiry).toLocaleString() : null,
        readiness,
      ];
    }), 'No deployment policies.');
  table('validations', ['Deployment', 'Version', 'Check', 'Result', 'Evidence', 'Recorded'],
    report.validations.map(validation => [
      validation.deployment, validation.version, validation.check_name, validation.verdict,
      validation.evidence, new Date(validation.at).toLocaleString(),
    ]), 'No validations recorded.');
  table('gates', ['Event', 'Deployment', 'Decision', 'Reason', 'Recorded', 'Claimed'], report.gates.map(gate => [
    gate.event_id, gate.deployment, gate.decision, gate.reason, new Date(gate.at).toLocaleString(),
    gate.claimed_at ? new Date(gate.claimed_at).toLocaleString() : null,
  ]), 'No gate decisions.');
  byId('incidents').replaceChildren(...(report.incidents.length
    ? report.incidents.map(incidentCard) : [element('p', 'No safety incidents.', 'muted')]));
  byId('policy').hidden = report.role !== 'operator';
  byId('validation').hidden = report.role !== 'verifier';
}

function complianceCard(requirement) {
  const article = element('article', null, 'finding');
  article.id = 'requirement-' + requirement.id;
  const heading = element('div', null, 'finding-heading');
  const labels = { pass: 'Passing assessment', fail: 'Failed assessment', insufficient: 'Evidence insufficient',
    stale: 'Review required', unassessed: 'Unassessed' };
  heading.append(element('h3', requirement.title),
    element('span', labels[requirement.status], 'badge ' + (requirement.status === 'pass' ? 'verified' : '')));
  article.append(heading, element('p', 'Requirement #' + requirement.id + ' · ' + requirement.framework + ' · ' + requirement.reference + ' · ' +
    requirement.owner, 'muted'));
  article.append(element('p', requirement.deployment + ' · ' + requirement.action +
    ' · Mapping v' + requirement.version + ' · Policy v' + requirement.policy_version +
    ' · Control v' + requirement.control_version));
  if (requirement.deployment_paused) article.append(element('p', 'Deployment paused', 'expired'));
  if (requirement.incident_id) {
    const link = element('a', 'Open incident #' + requirement.incident_id);
    link.href = '#incident-' + requirement.incident_id;
    article.append(link);
  }
  const latest = requirement.latest_assessment;
  if (latest) {
    article.append(element('p', latest.note, 'muted'),
      element('p', (latest.evidence_event_id ? 'Event ' + latest.evidence_event_id + ' · ' : '') +
        'Assessment expires ' + new Date(latest.expires_at).toLocaleString(), 'muted'));
  }
  if (report.role !== 'verifier') return article;
  const details = element('details', null, 'incident-tools');
  details.append(element('summary', 'Record independent assessment'));
  const form = element('form');
  const label = element('label', 'Verdict');
  const select = element('select');
  select.name = 'verdict';
  for (const [value, caption] of [['pass', 'Pass'], ['fail', 'Fail'], ['insufficient', 'Insufficient']]) {
    const option = element('option', caption);
    option.value = value;
    select.append(option);
  }
  label.append(select);
  form.append(label);
  input(form, 'eventId', 'Evidence event ID (required to pass)', false, false);
  input(form, 'note', 'Assessment rationale', true);
  form.elements.eventId.required = true;
  select.addEventListener('change', () => { form.elements.eventId.required = select.value === 'pass'; });
  form.append(element('button', 'Save assessment'));
  form.addEventListener('submit', action(async () => {
    const fields = Object.fromEntries(new FormData(form));
    await api('compliance/assessments', { id: requirement.id, version: requirement.version,
      policyVersion: requirement.policy_version, controlVersion: requirement.control_version,
      verdict: fields.verdict, eventId: fields.eventId.trim() || null, note: fields.note });
    await load();
    show('Independent assessment recorded.');
  }));
  details.append(form);
  article.append(details);
  return article;
}

function riskAction(risk, canTreat) {
  const details = element('details', null, 'incident-tools');
  details.append(element('summary', canTreat ? 'Submit treatment for review' : 'Review treatment'));
  const form = element('form');
  const field = canTreat ? 'strategy' : 'verdict';
  const label = element('label', canTreat ? 'Treatment strategy' : 'Decision');
  const select = element('select');
  select.name = field;
  const choices = canTreat ? [['mitigate', 'Mitigate'], ['avoid', 'Avoid'], ['transfer', 'Transfer'], ['accept', 'Accept']]
    : risk.status === 'resolved' ? [['reopen', 'Reopen']]
    : [['approve', 'Verify and resolve'], ['reopen', 'Return for treatment']];
  for (const [value, text] of choices) {
    const option = element('option', text);
    option.value = value;
    select.append(option);
  }
  label.append(select);
  form.append(label);
  input(form, 'note', canTreat ? 'Treatment evidence or rationale' : 'Independent review rationale', true);
  form.append(element('button', canTreat ? 'Submit treatment' : 'Record review'));
  form.addEventListener('submit', action(async () => {
    const fields = Object.fromEntries(new FormData(form));
    await api(canTreat ? 'risks/treat' : 'risks/review', { ...fields, id: risk.id, version: risk.version });
    await load();
    show(canTreat ? 'Risk treatment submitted.' : 'Risk review recorded.');
  }));
  details.append(form);
  return details;
}

function riskCard(risk) {
  const article = element('article', null, 'finding');
  const heading = element('div', null, 'finding-heading');
  const status = { open: 'Open', in_review: 'In review', resolved: 'Resolved' };
  heading.append(element('h3', risk.title), element('span', status[risk.status], 'badge'),
    element('span', risk.severity, 'badge'));
  article.append(heading,
    element('p', '#' + risk.id + ' · ' + risk.deployment + ' · ' + risk.owner, 'muted'),
    element('p', (risk.overdue ? 'Overdue · ' : 'Due ') + risk.due_at + ' UTC', risk.overdue ? 'error' : 'muted'),
    element('p', risk.description));
  if (risk.follow_up_required) article.append(element('p', 'Linked control evidence changed. Review required.', 'error'));
  if (risk.incident_id) {
    const link = element('a', 'Incident #' + risk.incident_id + ' · ' + risk.incident_status);
    link.href = '#incident-' + risk.incident_id;
    article.append(element('p'));
    article.lastChild.append(link);
  }
  if (risk.requirement_id) {
    const link = element('a', 'Requirement #' + risk.requirement_id + ' · ' + risk.requirement_status);
    link.href = '#requirement-' + risk.requirement_id;
    article.append(element('p'));
    article.lastChild.append(link);
  }
  if (risk.treatment_note) article.append(element('p', 'Treatment (' + risk.strategy + ') · ' + risk.treatment_note));
  if (risk.review_note) article.append(element('p', 'Independent review · ' + risk.review_note));
  const canTreat = report.role === 'operator' && risk.status === 'open';
  const canReview = report.role === 'verifier' && ['in_review', 'resolved'].includes(risk.status);
  if (canTreat || canReview) article.append(riskAction(risk, canTreat));
  return article;
}

function renderRisks(risks) {
  byId('risk-register').hidden = !risks;
  if (!risks) return;
  byId('risk-editor').hidden = report.role !== 'operator';
  byId('risks').replaceChildren(...(risks.length
    ? risks.map(riskCard) : [element('p', 'No risks recorded.', 'muted')]));
}

function renderAssurance(metrics) {
  byId('assurance-overview').hidden = !metrics;
  if (!metrics) return;
  byId('assurance-window').elements.days.value = String(metrics.days);
  byId('assurance-caption').textContent =
    'Gate and outcome activity from ' + new Date(metrics.since).toLocaleString() + ' to ' +
    new Date(metrics.as_of).toLocaleString() + '. Findings, incidents, and compliance show current totals.';
  table('assurance-results',
    ['Deployment', 'Gate decisions', 'Claims with reported outcomes', 'Reported outcomes', 'Findings', 'Active incidents', 'Passing reviews'],
    metrics.deployments.map(entry => [
      entry.deployment ?? 'Unregistered or unscoped',
      entry.gates.requests + ' total · ' + entry.gates.allowed + ' allowed · ' + entry.gates.denied + ' denied',
      entry.gates.claimed ? entry.gates.reported + ' / ' + entry.gates.claimed : '—',
      entry.outcomes.passed + ' passed · ' + entry.outcomes.failed + ' failed · ' + entry.outcomes.unassessed + ' unassessed',
      entry.findings.open + ' open · ' + entry.findings.pending + ' pending · ' + entry.findings.verified + ' verified',
      entry.incidents.open + ' open · ' + entry.incidents.contained + ' contained',
      entry.compliance.requirements ? entry.compliance.pass + ' / ' + entry.compliance.requirements : '—',
    ]), 'No deployment assurance activity yet.');
}

function renderPerimeter(perimeter) {
  byId('perimeter-overview').hidden = !perimeter;
  if (!perimeter) return;
  const summary = perimeter.summary;
  byId('perimeter-caption').textContent = summary.systems
    ? summary.enforced + ' of ' + summary.systems + ' systems proven to refuse calls without a Canary pass · ' +
      summary.open + ' open · ' + summary.unverified + ' unverified · ' + summary.outside + ' outside'
    : 'No systems registered yet. Register each system agents can reach, then record a boundary probe for it.';
  table('perimeter-results', ['System', 'Status', 'Actions', 'Evidence'],
    perimeter.systems.map(system => [system.system + ' (' + system.kind + ', ' + system.enforcement + ', owner ' + system.owner + ')',
      system.status, system.actions.join(', '),
      (system.evidence ? 'Probed ' + new Date(system.evidence.probed_at).toLocaleString() + ' · ' : '') + system.reason]),
    'No systems registered.');
  const unmapped = perimeter.gaps.unmapped_observed_actions;
  byId('perimeter-gaps').replaceChildren(...(unmapped.length
    ? [element('p', 'Actions admitted for no registered system: ' +
        unmapped.map(item => item.action + ' (' + item.gates + ')').join(', '), 'muted')]
    : []));
}

async function load() {
  report = await api('dashboard');
  renderSafety();
  renderAssurance(report.assurance_metrics);
  renderPerimeter(report.perimeter);
  const monitoring = report.monitoring;
  byId('monitoring-overview').hidden = !monitoring;
  if (monitoring) {
    byId('monitoring-caption').textContent = monitoring.signals.length + ' of ' + monitoring.total +
      ' signals as of ' + new Date(monitoring.as_of).toLocaleString();
    table('monitoring-results', ['Priority', 'Deployment', 'Signal', 'Details'],
      monitoring.signals.map(signal => [signal.severity, signal.deployment,
        signal.kind.replaceAll('_', ' ') + ' · ' + signal.subject, signal.detail]),
      'No active signals in this snapshot.');
  }
  renderRisks(report.risks);
  const setup = byId('pilot-setup');
  const profileSelect = byId('pilot-install').elements.profile;
  const selected = profileSelect.value;
  setup.hidden = report.role !== 'operator' || !report.pilot_profiles?.length;
  profileSelect.replaceChildren(...(report.pilot_profiles ?? []).map(profile => {
    const option = element('option', profile.name);
    option.value = profile.id;
    return option;
  }));
  if (report.pilot_profiles?.some(profile => profile.id === selected)) profileSelect.value = selected;
  byId('compliance-editor').hidden = report.role !== 'operator';
  const requirements = report.compliance ?? [];
  byId('compliance').replaceChildren(...(requirements.length
    ? requirements.map(complianceCard) : [element('p', 'No compliance requirements mapped.', 'muted')]));
  byId('role').textContent = report.role === 'verifier' ? 'Independent verifier' : 'Operator';
  byId('metrics').replaceChildren(...['open', 'pending', 'verified'].map((status, index) => {
    const item = element('div', null, 'metric');
    item.append(element('span', ['Open findings', 'Awaiting verification', 'Verified remediations'][index]),
      element('strong', report.findings.filter(finding => finding.status === status).length));
    return item;
  }));
  byId('findings').replaceChildren(...(report.findings.length
    ? report.findings.map(findingCard) : [element('p', 'No findings yet.', 'muted')]));
  table('controls', ['Action', 'Version', 'Verified approval', 'Cooling off'], report.controls.map(control =>
    [control.action, control.version, control.require_approval ? 'Required' : 'Optional',
      control.cooling_off_minutes ? control.cooling_off_minutes + ' min' : 'None']), 'No controls configured.');
  table('events', ['Action / event', 'Workflow / agent', 'Assessment', 'Received'],
    report.events.map(event => {
      const payload = JSON.parse(event.payload);
      return [event.action + ' · ' + event.id, event.workflow + ' · ' + payload.agent,
        event.result + ' · ' + event.reason, new Date(event.received_at).toLocaleString()];
    }), 'No actions received.');
  for (const id of ['human-review', 'cooling-off', 'control', 'approval', 'approval-revocation', 'emergency-hold']) byId(id).hidden = report.role !== 'operator';
}

async function signIn(credential) {
  key = credential;
  try { await load(); }
  catch (error) { key = ''; throw error; }
  byId('dashboard').hidden = byId('logout').hidden = false;
  byId('login').hidden = true;
}
byId('login').addEventListener('submit', action(async event => {
  const credential = new FormData(event.currentTarget).get('key');
  event.currentTarget.reset();
  await signIn(credential);
}));
byId('logout').addEventListener('click', action(async () => {
  // A single sign-on session is ended on the server; an access key simply leaves memory.
  if (key.startsWith('canary_sso_')) await fetch('/sso/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + key } });
  location.reload();
}));
// Single sign-on returns the session in the URL fragment. Keep it in memory only and remove it
// from the address bar and history straight away.
const ssoSession = new URLSearchParams(location.hash.slice(1)).get('sso');
if (ssoSession) {
  history.replaceState(null, '', location.pathname);
  signIn(ssoSession).catch(error => show(error.message, true));
}
fetch('/sso/config').then(response => response.json()).then(config => { byId('sso-login').hidden = !config.enabled; }).catch(() => {});
byId('refresh').addEventListener('click', action(load));
byId('export').addEventListener('click', action(async () => {
  const evidence = await api('evidence');
  const url = URL.createObjectURL(new Blob([JSON.stringify(evidence, null, 2)], { type: 'application/json' }));
  const link = element('a');
  link.href = url;
  link.download = 'canary-evidence.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}));
for (const [formId, route] of [['control', 'controls'], ['approval', 'approvals']]) {
  byId(formId).addEventListener('submit', action(async event => {
    const form = event.currentTarget;
    const fields = new FormData(form);
    const body = formId === 'control'
      ? { action: fields.get('action'), requireApproval: fields.has('approval') }
      : Object.fromEntries(fields);
    if (formId === 'control' && fields.get('coolingOffMinutes') !== '') {
      body.coolingOffMinutes = Number(fields.get('coolingOffMinutes'));
    }
    if (formId === 'control' && fields.get('reviewTier')) {
      body.reviewTier = fields.get('reviewTier') === 'none' ? null : fields.get('reviewTier');
      if (body.reviewTier) body.requireApproval = true;
    }
    await api(route, body);
    form.reset();
    await load();
    show(formId === 'control' ? 'Control saved.' : 'Approval recorded.');
  }));
}

for (const [formId, route, numberField] of [
  ['policy', 'policies', 'maxAgeMinutes'], ['validation', 'validations', 'version'],
]) {
  byId(formId).addEventListener('submit', action(async event => {
    const form = event.currentTarget;
    const fields = Object.fromEntries(new FormData(form));
    fields[numberField] = Number(fields[numberField]);
    if (formId === 'policy') fields.paused = form.elements.paused.checked;
    await api(route, fields);
    await load();
    show(formId === 'policy' ? 'Policy published.' : 'Validation recorded.');
  }));
}

byId('compliance-requirement').addEventListener('submit', action(async event => {
  const form = event.currentTarget;
  const fields = Object.fromEntries(new FormData(form));
  await api('compliance/requirements', { ...fields, cadenceDays: Number(fields.cadenceDays) });
  form.reset();
  await load();
  show('Compliance mapping published.');
}));

byId('pilot-install').addEventListener('submit', action(async event => {
  const form = event.currentTarget;
  const result = await api('pilots/install', Object.fromEntries(new FormData(form)));
  await load();
  const actions = element('ul');
  for (const entry of result.actions) actions.append(element('li', entry.action));
  byId('pilot-result').replaceChildren(
    element('p', result.replay ? 'Existing installation found.' : 'Pilot installed in paused sandbox.'),
    actions,
  );
}));

byId('assurance-window').addEventListener('submit', action(async event => {
  const days = new FormData(event.currentTarget).get('days');
  renderAssurance(await api('metrics?days=' + encodeURIComponent(days)));
}));

byId('risk-create').addEventListener('submit', action(async event => {
  const form = event.currentTarget;
  const fields = Object.fromEntries(new FormData(form));
  await api('risks', { ...fields, incidentId: fields.incidentId ? Number(fields.incidentId) : null,
    requirementId: fields.requirementId ? Number(fields.requirementId) : null });
  form.reset();
  await load();
  show('Risk recorded.');
}));

byId('approval-revoke').addEventListener('submit', action(async event => {
  const form = event.currentTarget;
  const status = byId('approval-revoke-result');
  status.hidden = true;
  try {
    const revoked = await api('approvals/revoke', Object.fromEntries(new FormData(form)));
    form.reset();
    status.textContent = 'Approval revoked for event ' + revoked.event_id + '.';
    status.classList.remove('error');
  } catch (error) {
    status.textContent = error.message;
    status.classList.add('error');
  }
  status.hidden = false;
}));

let holdAttempt;
byId('incident-hold').addEventListener('submit', action(async event => {
  const form = event.currentTarget;
  const status = byId('incident-hold-result');
  const fields = Object.fromEntries(new FormData(form));
  const signature = JSON.stringify(fields);
  if (signature !== holdAttempt?.signature) {
    const requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), byte =>
      byte.toString(16).padStart(2, '0')).join('');
    holdAttempt = { signature, requestId };
  }
  status.hidden = true;
  let incident;
  try {
    incident = await api('incidents/hold', { ...fields, requestId: holdAttempt.requestId });
  } catch (error) {
    status.textContent = error.message;
    status.classList.add('error');
    status.hidden = false;
    return;
  }
  holdAttempt = undefined;
  form.reset();
  const link = element('a', 'View incident #' + incident.id);
  link.href = '#incident-' + incident.id;
  status.replaceChildren(
    element('span', incident.status === 'resolved' ? 'Hold recorded. The incident is resolved. ' : 'Emergency hold recorded. '),
    link,
  );
  status.classList.remove('error');
  status.hidden = false;
  await load();
}));

async function loadReviews() {
  const { requests } = await api('approval-requests');
  const content = requests.map(review => {
    const card = element('article', null, 'finding');
    card.append(element('h4', review.action + ' · ' + review.id),
      element('p', review.deployment + ' · ' + review.risk_tier + ' · expires ' + new Date(review.expires_at).toLocaleString()),
      element('p', 'Blast radius: ' + review.blast_radius), element('p', 'Rollback: ' + review.rollback_plan),
      element('pre', review.action_json, 'review-payload'));
    const form = element('form');
    const note = element('label', 'Decision rationale');
    const box = element('textarea');
    box.name = 'note';
    box.maxLength = 1000;
    box.required = true;
    note.append(box);
    form.append(note);
    for (const [value, label] of [['approved', 'Approve'], ['denied', 'Deny']]) {
      const button = element('button', label);
      button.type = 'submit';
      button.value = value;
      form.append(button);
    }
    form.addEventListener('submit', action(async event => {
      if (!event.submitter) throw new Error('Choose Approve or Deny.');
      await api('approval-requests/decide', { id: review.id, decision: event.submitter.value, note: box.value });
      await loadReviews();
    }));
    card.append(form);
    return card;
  });
  byId('review-requests').replaceChildren(...(content.length ? content : [element('p', 'No pending reviews.')]));
}

byId('review-refresh').addEventListener('click', action(loadReviews));

async function loadCooling() {
  const { pending } = await api('cooling-off');
  const content = pending.map(item => {
    const card = element('article', null, 'finding');
    card.append(element('h4', item.action + ' · ' + item.id),
      element('p', item.deployment + ' · allowed ' + new Date(item.gatedAt).toLocaleString() +
        ' · can run from ' + new Date(item.releaseAt).toLocaleString()));
    const form = element('form');
    const note = element('label', 'Why stop it');
    const box = element('textarea');
    box.name = 'note';
    box.maxLength = 2000;
    box.required = true;
    note.append(box);
    form.append(note, element('button', 'Veto'));
    form.addEventListener('submit', action(async () => {
      await api('vetoes', { id: item.id, note: box.value });
      await loadCooling();
    }));
    card.append(form);
    return card;
  });
  byId('cooling-actions').replaceChildren(...(content.length ? content : [element('p', 'Nothing is waiting.')]));
}

byId('cooling-refresh').addEventListener('click', action(loadCooling));
