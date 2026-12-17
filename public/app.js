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

async function load() {
  report = await api('dashboard');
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
