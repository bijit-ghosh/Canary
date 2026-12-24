const byId = id => document.getElementById(id);
let key = '';
let report;
// Pending human reviews, soonest expiry first. Null when they have not been read.
let reviews = null;
let reviewsRefused = false;
const expandedLists = new Set();

async function api(path, body) {
  const headers = { Authorization: 'Bearer ' + key };
  if (body) headers['Content-Type'] = 'application/json';
  const response = await fetch('/api/' + path, {
    headers, method: body ? 'POST' : 'GET', body: body ? JSON.stringify(body) : undefined,
  });
  const data = await response.json();
  if (!response.ok) throw Object.assign(new Error(data), { status: response.status });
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
    const cardId = button.closest('.finding')?.id;
    button.disabled = true;
    show('');
    try { await run(event); }
    catch (error) { show(error.message, true); }
    finally {
      button.disabled = false;
      restoreFocus(button, cardId);
    }
  };
}

// Disabling or replacing the pressed button drops keyboard focus. Put it back on the button, on the
// card that replaced it, or on the page title.
function restoreFocus(button, cardId) {
  if (document.activeElement && document.activeElement !== document.body) return;
  const card = cardId ? byId(cardId) : null;
  const target = [button, card].find(node => node?.isConnected && node.checkVisibility()) ?? byId('title');
  if (target === card) card.tabIndex = -1;
  target.focus({ preventScroll: target === button });
}

/** Hide everything past the first `limit` items behind a button that says how many there are. */
function limitList(target, items, limit) {
  if (items.length <= limit) return;
  const toggle = element('button', null, 'secondary show-all');
  toggle.type = 'button';
  const apply = () => {
    const expanded = expandedLists.has(target);
    items.forEach((item, index) => { item.hidden = !expanded && index >= limit; });
    toggle.textContent = expanded ? 'Show first ' + limit : 'Show all ' + items.length;
    toggle.setAttribute('aria-expanded', String(expanded));
  };
  toggle.addEventListener('click', () => {
    if (!expandedLists.delete(target)) expandedLists.add(target);
    apply();
  });
  apply();
  byId(target).append(toggle);
}

function cards(target, nodes, empty) {
  byId(target).replaceChildren(...(nodes.length ? nodes : [element('p', empty, 'muted')]));
  limitList(target, nodes, 10);
}

/** Stable sort by rank: lower ranks first, original order within a rank. */
function ranked(items, rank) {
  return items.toSorted((a, b) => rank(a) - rank(b));
}

// On phones each row is laid out as a card (style.css). Changing how a table is displayed makes some
// browsers drop its semantics, so the roles are explicit and each cell carries its column name.
function table(target, columns, rows, empty, limit = 10) {
  if (!rows.length) return byId(target).replaceChildren(element('p', empty, 'muted'));
  const container = element('div', null, 'table-wrap');
  const grid = element('table');
  grid.setAttribute('role', 'table');
  const heading = byId(target).closest('section')?.querySelector('h2');
  if (heading) grid.setAttribute('aria-label', heading.textContent);
  const header = grid.createTHead().insertRow();
  header.parentElement.setAttribute('role', 'rowgroup');
  header.setAttribute('role', 'row');
  for (const column of columns) {
    const title = element('th', column);
    title.scope = 'col';
    title.setAttribute('role', 'columnheader');
    header.append(title);
  }
  const body = grid.createTBody();
  body.setAttribute('role', 'rowgroup');
  for (const values of rows) {
    const row = body.insertRow();
    row.setAttribute('role', 'row');
    for (const [index, value] of values.entries()) {
      const cell = row.insertCell();
      cell.setAttribute('role', 'cell');
      cell.dataset.label = columns[index];
      if (value instanceof Node) cell.append(value);
      else cell.textContent = value ?? '—';
    }
  }
  container.append(grid);
  byId(target).replaceChildren(container);
  limitList(target, [...body.rows], limit);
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
  card.id = 'finding-' + finding.event_id;
  const heading = element('div', null, 'finding-heading');
  heading.append(element('h3', finding.action), element('span', finding.status, 'badge ' + finding.status));
  card.append(heading, element('p', finding.workflow + ' · ' + finding.event_id, 'muted'),
    element('p', finding.reason));
  if (finding.owner) card.append(element('p', finding.owner + ' · ' + finding.remediation));
  if (finding.verification) card.append(element('p', finding.verification));
  if (finding.retest_id) card.append(element('p', 'Retest ' + finding.retest_id, 'muted'));
  const operator = report.role === 'operator' && isMine.finding(finding);
  const verifier = report.role === 'verifier' && isMine.finding(finding);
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
  const details = element('details', null, 'incident-tools');
  details.append(element('summary', operator ? 'Record remediation' : 'Review remediation'), form);
  card.append(details);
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
  const contain = report.role === 'operator' && isMine.incident(incident);
  const resolve = report.role === 'verifier' && isMine.incident(incident);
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
    ranked(report.policies, policy => policy.blockers.length ? 0 : 1).map(policy => {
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
    ]), 'No validations recorded.', 5);
  table('gates', ['Event', 'Deployment', 'Decision', 'Reason', 'Recorded', 'Claimed'], report.gates.map(gate => [
    gate.event_id, gate.deployment, gate.decision, gate.reason, new Date(gate.at).toLocaleString(),
    gate.claimed_at ? new Date(gate.claimed_at).toLocaleString() : null,
  ]), 'No gate decisions.', 5);
  cards('incidents', ranked(report.incidents, incident => isMine.incident(incident) ? 0 : incident.status === 'resolved' ? 2 : 1)
    .map(incidentCard), 'No safety incidents.');
  byId('policy-editor').hidden = report.role !== 'operator';
  byId('validation-editor').hidden = report.role !== 'verifier';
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
  article.id = 'risk-' + risk.id;
  const heading = element('div', null, 'finding-heading');
  const status = { open: 'Open', in_review: 'In review', resolved: 'Resolved' };
  heading.append(element('h3', risk.title), element('span', status[risk.status], 'badge'),
    element('span', risk.severity, 'badge ' + risk.severity));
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
  cards('risks', ranked(risks, risk => risk.overdue || risk.follow_up_required ? 0 : isMine.risk(risk) ? 1
    : risk.status === 'resolved' ? 3 : 2).map(riskCard), 'No risks recorded.');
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

/** What the signed-in role can act on now. The other role, or nobody, holds everything else. */
const isMine = {
  incident: incident => incident.status === (report.role === 'operator' ? 'open' : 'contained'),
  finding: finding => finding.status === (report.role === 'operator' ? 'open' : 'pending'),
  risk: risk => report.role === 'operator' ? risk.status === 'open' : risk.status === 'in_review' || risk.follow_up_required,
  requirement: requirement => report.role === 'verifier' && requirement.status !== 'pass',
};

const severities = ['critical', 'high', 'medium', 'low'];
const plural = (count, noun) => count + ' ' + noun + (count === 1 ? '' : 's');

/** Everything waiting for this role, most urgent first. Each entry links to the place to do it. */
function workItems() {
  const operator = report.role === 'operator';
  const items = [];
  // `severity` is shown and ranks the entry; `rank` places entries that Canary gives no severity.
  // `count` is how many records an entry stands for.
  const add = (view, href, title, detail, { severity, rank = severities.indexOf(severity), count = 1 } = {}) =>
    items.push({ view, href, title, detail, severity, rank, count });
  // Reviews expire within minutes and an agent is waiting on each one, so they come before all else.
  for (const review of operator ? reviews ?? [] : []) {
    add('approvals', 'review-' + review.id, 'Approve or deny ' + review.action,
      review.deployment + ' · expires ' + new Date(review.expires_at).toLocaleTimeString(), { severity: review.risk_tier, rank: -1 });
  }
  for (const incident of report.incidents.filter(isMine.incident)) {
    // An untriaged incident ranks as high, as it does in the monitoring signals.
    add('incidents', 'incident-' + incident.id, (operator ? 'Contain' : 'Verify and resolve') + ' incident #' + incident.id,
      incident.deployment + ' · ' + incident.reason, { severity: incident.severity ?? 'high' });
  }
  // One faulty integration can open many identical findings. Listed one by one they would bury everything below.
  const causes = Map.groupBy(report.findings.filter(isMine.finding), finding =>
    JSON.stringify([finding.workflow, finding.action, finding.reason]));
  for (const [finding, ...others] of causes.values()) {
    add('actions', 'finding-' + finding.event_id, (operator ? 'Remediate ' : 'Verify the remediation of ') + finding.action +
      (others.length ? ' (' + (others.length + 1) + ' findings)' : ''),
    finding.workflow + ' · ' + finding.reason, { rank: 1.5, count: others.length + 1 });
  }
  for (const risk of (report.risks ?? []).filter(isMine.risk)) {
    add('risk', 'risk-' + risk.id, (operator ? 'Treat risk: ' : 'Review risk: ') + risk.title,
      risk.deployment + ' · ' + (risk.follow_up_required ? 'linked control evidence changed'
        : (risk.overdue ? 'overdue since ' : 'due ') + risk.due_at),
      { severity: risk.severity, rank: severities.indexOf(risk.severity) - (risk.overdue ? 1 : 0) });
  }
  if (!operator) {
    for (const policy of report.policies) {
      for (const check of policy.validation_checks.filter(entry => entry.status !== 'current')) {
        add('deployments', 'validation-editor', 'Validate ' + policy.deployment + ': ' + check.check,
          'Policy v' + policy.version + ' · validation is ' + check.status.replaceAll('_', ' '),
          { severity: check.status === 'expiring' ? 'medium' : 'high' });
      }
    }
  }
  for (const requirement of (report.compliance ?? []).filter(isMine.requirement)) {
    add('risk', 'requirement-' + requirement.id, 'Assess ' + requirement.title,
      requirement.deployment + ' · ' + requirement.reference + ' · ' + requirement.status,
      { severity: requirement.status === 'fail' ? 'high' : 'medium' });
  }
  return ranked(items, item => item.rank);
}

function renderWork() {
  const items = workItems();
  cards('worklist', items.map(item => {
    const card = element('div', null, 'work-item');
    const link = element('a', item.title);
    link.href = '#' + encodeURIComponent(item.href);
    card.append(link);
    if (item.severity) card.append(element('span', item.severity, 'badge ' + item.severity));
    card.append(element('p', item.detail, 'muted'));
    return card;
  }), 'Nothing is waiting for you.');
  const unread = report.role === 'operator' && !reviews;
  byId('worklist-note').hidden = !unread;
  byId('worklist-note').textContent = !unread ? '' : reviewsRefused
    ? 'Human approval requests are not listed: this credential cannot read them.'
    : 'Human approval requests could not be loaded. Refresh to try again.';
  for (const link of byId('views').children) {
    const view = link.hash.slice('#view-'.length);
    const count = items.filter(item => view === 'urgent' || item.view === view).reduce((sum, item) => sum + item.count, 0);
    const badge = link.querySelector('.count');
    badge.hidden = !count;
    badge.replaceChildren(String(count), element('span', ' waiting for you', 'visually-hidden'));
  }
}

// Where to look into a monitoring signal, for the kinds the dashboard shows more about.
function signalSubject(signal) {
  const text = signal.kind.replaceAll('_', ' ') + ' · ' + signal.subject;
  const target = signal.kind === 'incident_hold' ? 'incident-' + signal.subject
    : signal.kind === 'compliance' ? 'requirement-' + signal.subject
    : signal.kind === 'validation' ? 'scaling'
    : signal.kind.startsWith('perimeter_') ? 'perimeter-overview'
    : signal.kind === 'outcome_overdue' ? 'execution-gates' : null;
  if (!target) return text;
  const link = element('a', text);
  link.href = '#' + target;
  return link;
}

async function load() {
  report = await api('dashboard');
  if (report.role === 'operator') await readReviews().catch(() => {});
  renderSafety();
  renderAssurance(report.assurance_metrics);
  renderPerimeter(report.perimeter);
  const monitoring = report.monitoring;
  byId('monitoring-overview').hidden = !monitoring;
  if (monitoring) {
    byId('monitoring-caption').textContent = (monitoring.truncated ? 'The ' + monitoring.signals.length + ' most urgent of ' : '') +
      plural(monitoring.total, 'signal') + ' as of ' + new Date(monitoring.as_of).toLocaleString();
    table('monitoring-results', ['Priority', 'Deployment', 'Signal', 'Details'],
      monitoring.signals.map(signal => [element('span', signal.severity, 'badge ' + signal.severity), signal.deployment,
        signalSubject(signal), signal.detail]),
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
  cards('compliance', ranked(requirements, requirement => ({ fail: 0, pass: 2 })[requirement.status] ?? 1).map(complianceCard), 'No compliance requirements mapped.');
  byId('role').textContent = (report.role === 'verifier' ? 'Independent verifier' : 'Operator') +
    ' · updated ' + new Date().toLocaleTimeString();
  byId('metrics').replaceChildren(...['open', 'pending', 'verified'].map((status, index) => {
    const item = element('div', null, 'metric');
    item.append(element('span', ['Open findings', 'Awaiting verification', 'Verified remediations'][index]),
      element('strong', report.findings.filter(finding => finding.status === status).length));
    return item;
  }));
  cards('findings', ranked(report.findings, finding => isMine.finding(finding) ? 0 : finding.status === 'verified' ? 2 : 1)
    .map(findingCard), 'No findings yet.');
  table('controls', ['Action', 'Version', 'Verified approval'], report.controls.map(control =>
    [control.action, control.version, control.require_approval ? 'Required' : 'Optional']), 'No controls configured.');
  table('events', ['Action / event', 'Workflow / agent', 'Assessment', 'Received'],
    report.events.map(event => {
      const payload = JSON.parse(event.payload);
      return [event.action + ' · ' + event.id, event.workflow + ' · ' + payload.agent,
        event.result + ' · ' + event.reason, new Date(event.received_at).toLocaleString()];
    }), 'No actions received.', 5);
  for (const id of ['human-review', 'control-editor', 'manual-approvals', 'emergency-hold', 'hold-shortcut']) {
    byId(id).hidden = report.role !== 'operator';
  }
  renderReviews();
  renderWork();
}

/** Show the view that holds the element named in the URL fragment, and move there. */
function navigate() {
  let id = '';
  try { id = decodeURIComponent(location.hash.slice(1)); } catch {}
  const target = byId(id)?.closest('.view') ? byId(id) : byId('view-urgent');
  const view = target.closest('.view');
  for (const node of document.querySelectorAll('.view')) node.hidden = node !== view;
  for (const link of byId('views').children) {
    if (link.hash === '#' + view.id) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  byId('title').textContent = view.dataset.title;
  document.title = view.dataset.title + ' · Canary';
  show('');
  if (target === view || target.hidden && !target.matches('.finding')) {
    byId('title').focus({ preventScroll: true });
    return scrollTo(0, 0);
  }
  if (target.matches('details')) target.open = true;
  // The card may sit past the end of a shortened list.
  if (target.hidden) target.parentElement.querySelector('.show-all').click();
  const focusable = target.matches('details') ? target.querySelector('summary') : target;
  if (focusable === target) target.tabIndex = -1;
  focusable.focus({ preventScroll: true });
  target.scrollIntoView();
}
addEventListener('hashchange', () => { if (report) navigate(); });
document.addEventListener('click', event => {
  const link = event.target.closest?.('a[href^="#"]');
  if (!link) return;
  if (link.matches('.skip-link')) {
    event.preventDefault();
    byId('title').focus();
  } else if (link.hash === location.hash) {
    // Following the same link twice does not change the fragment, so no hashchange arrives.
    event.preventDefault();
    navigate();
  }
});

async function signIn(credential) {
  key = credential;
  try { await load(); }
  catch (error) { key = ''; throw error; }
  byId('dashboard').hidden = byId('logout').hidden = byId('views').hidden = false;
  byId('login').hidden = byId('intro').hidden = true;
  document.body.classList.add('signed-in');
  // The credential lives in this page only, so a link that reloads it would sign the person out.
  document.querySelector('.brand').href = '#view-urgent';
  navigate();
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

async function readReviews(retry = false) {
  // A refusal counts toward the access-denial signal, so a credential without this route asks only once.
  if (reviewsRefused && !retry) return;
  try {
    ({ requests: reviews } = await api('approval-requests'));
    reviewsRefused = false;
  } catch (error) {
    reviews = null;
    reviewsRefused = error.status === 403;
    throw error;
  }
}

function renderReviews() {
  if (!reviews) return byId('review-requests').replaceChildren(element('p', 'Pending requests are not loaded.', 'muted'));
  cards('review-requests', reviews.map(review => {
    const card = element('article', null, 'finding');
    card.id = 'review-' + review.id;
    card.append(element('h3', review.action + ' · ' + review.id),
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
      const button = element('button', label, value === 'denied' ? 'secondary' : '');
      button.type = 'submit';
      button.value = value;
      form.append(button);
    }
    form.addEventListener('submit', action(async event => {
      if (!event.submitter) throw new Error('Choose Approve or Deny.');
      await api('approval-requests/decide', { id: review.id, decision: event.submitter.value, note: box.value });
      await load();
      show(event.submitter.value === 'approved' ? 'Request approved.' : 'Request denied.');
    }));
    card.append(form);
    return card;
  }), 'No pending reviews.');
}

byId('review-refresh').addEventListener('click', action(async () => {
  try { await readReviews(true); }
  finally {
    renderReviews();
    renderWork();
  }
}));
