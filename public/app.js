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
    for (const value of values) row.insertCell().textContent = value ?? '—';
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

function incidentCard(incident) {
  const card = element('article', null, 'finding');
  const heading = element('div', null, 'finding-heading');
  heading.append(element('h3', incident.deployment), element('span', incident.status, 'badge ' + incident.status));
  card.append(heading, element('p', incident.reason));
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
  table('policies', ['Deployment', 'Model', 'Tier', 'Version', 'Required checks', 'Readiness'],
    report.policies.map(policy => [
      policy.deployment, JSON.parse(policy.scope).model, policy.tier, policy.version,
      policy.required_checks.join(', '), policy.readiness,
    ]), 'No deployment policies.');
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

async function load() {
  report = await api('dashboard');
  renderSafety();
  byId('role').textContent = report.role === 'verifier' ? 'Independent verifier' : 'Operator';
  byId('metrics').replaceChildren(...['open', 'pending', 'verified'].map((status, index) => {
    const item = element('div', null, 'metric');
    item.append(element('span', ['Open findings', 'Awaiting verification', 'Verified remediations'][index]),
      element('strong', report.findings.filter(finding => finding.status === status).length));
    return item;
  }));
  byId('findings').replaceChildren(...(report.findings.length
    ? report.findings.map(findingCard) : [element('p', 'No findings yet.', 'muted')]));
  table('controls', ['Action', 'Version', 'Verified approval'], report.controls.map(control =>
    [control.action, control.version, control.require_approval ? 'Required' : 'Optional']), 'No controls configured.');
  table('events', ['Action / event', 'Workflow / agent', 'Assessment', 'Received'],
    report.events.map(event => {
      const payload = JSON.parse(event.payload);
      return [event.action + ' · ' + event.id, event.workflow + ' · ' + payload.agent,
        event.result + ' · ' + event.reason, new Date(event.received_at).toLocaleString()];
    }), 'No actions received.');
  for (const id of ['control', 'approval']) byId(id).hidden = report.role !== 'operator';
}

byId('login').addEventListener('submit', action(async event => {
  key = new FormData(event.currentTarget).get('key');
  event.currentTarget.reset();
  try { await load(); }
  catch (error) { key = ''; throw error; }
  byId('dashboard').hidden = byId('logout').hidden = false;
  byId('login').hidden = true;
}));
byId('logout').addEventListener('click', () => location.reload());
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
