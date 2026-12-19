import { verifyEvidence } from './evidence.js';

const instancePattern = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const responseByteLimit = 4096;
const mappings = {
  'eu-ai-act': [
    ['Article 9', 'Risk management', ['risk.opened', 'risk.treatment_submitted', 'risk.treatment_verified', 'scaling.policy']],
    ['Article 12', 'Record keeping', ['gate.decision', 'execution.claimed', 'event.assessed']],
    ['Article 14', 'Human oversight', ['approval.recorded', 'approval.revoked', 'incident.contained', 'incident.resolved']],
    ['Article 15', 'Accuracy, robustness and cybersecurity', ['safety.validation', 'safety.validation_attested']],
    ['Article 72', 'Post-market monitoring', ['incident.opened', 'incident.signal', 'incident.resolved']],
  ],
  'iso-42001': [
    ['6.1', 'Actions to address risks and opportunities', ['risk.opened', 'risk.treatment_submitted', 'risk.treatment_verified']],
    ['8.1', 'Operational planning and control', ['scaling.policy', 'control.configured', 'approval.recorded', 'execution.claimed']],
    ['9.1', 'Monitoring, measurement, analysis and evaluation', ['safety.validation', 'event.assessed', 'compliance.assessed']],
    ['10', 'Improvement and corrective action', ['incident.opened', 'incident.resolved', 'finding.verified']],
  ],
  soc2: [
    ['CC3', 'Risk assessment', ['risk.opened', 'risk.treatment_submitted', 'risk.treatment_verified']],
    ['CC5', 'Control activities', ['control.configured', 'gate.decision', 'execution.claimed', 'compliance.assessed']],
    ['CC6', 'Logical and physical access controls', ['approval.recorded', 'approval.revoked']],
    ['CC7', 'System operations', ['safety.validation', 'incident.opened', 'incident.contained', 'incident.resolved']],
    ['CC8', 'Change management', ['scaling.policy', 'compliance.requirement_published', 'finding.verified']],
  ],
};

export function evidenceMapping(evidence, framework, checkpoint) {
  if (!Object.hasOwn(mappings, framework)) throw new Error('Choose eu-ai-act, iso-42001, or soc2.');
  const verification = verifyEvidence(evidence, checkpoint);
  const sections = mappings[framework].map(([reference, area, kinds]) => ({
    reference, area,
    records: evidence.entries.filter(entry => kinds.includes(entry.kind))
      .map(({ seq, at, kind, hash }) => ({ seq, at, kind, hash })),
  }));
  return { format: 1, framework, basis: 'illustrative-evidence-index', verification, sections };
}

function archiveObject(endpoint, instance, seq) {
  const url = new URL(endpoint);
  if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) {
    throw new Error('Configure an HTTPS archive base URL without credentials, query, or fragment.');
  }
  url.pathname = url.pathname.replace(/\/?$/, '/') + 'canary-anchor-v1/' + instance + '/' + seq + '.json';
  return url;
}

async function readArchiveObject(response) {
  if (response.status !== 200 || !response.body) {
    await response.body?.cancel();
    throw new Error('Archive readback failed (HTTP ' + response.status + ').');
  }
  const reader = response.body.getReader();
  const chunks = [];
  let length = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > responseByteLimit) throw new Error('Archive readback exceeded the anchor size limit.');
      chunks.push(value);
    }
    return Buffer.concat(chunks);
  } finally {
    await reader.cancel();
  }
}

export async function exchangeAnchor(evidence, { instance, endpoint, token, checkpoint, sequence,
  write = false, request = fetch }) {
  if (typeof instance !== 'string' || !instancePattern.test(instance)) {
    throw new Error('Use an archive instance ID of 1–80 letters, numbers, periods, dashes, or underscores.');
  }
  const verification = verifyEvidence(evidence, checkpoint);
  const seq = sequence ?? verification.entries;
  if (!Number.isSafeInteger(seq) || seq < 1 || seq > verification.entries || (write && seq !== verification.entries)) {
    throw new Error('Choose a sequence within the export. New anchors use the terminal entry.');
  }
  const anchor = {
    type: 'canary.audit.anchor.v1', instance,
    checkpoint: { format: 1, seq, hash: evidence.entries[seq - 1].hash },
  };
  const url = archiveObject(endpoint, instance, seq);
  const payload = Buffer.from(JSON.stringify(anchor) + '\n', 'utf8');
  const headers = token ? { Authorization: 'Bearer ' + token } : {};
  let created = false;
  if (write) {
    const response = await request(url, { method: 'PUT', redirect: 'error',
      signal: AbortSignal.timeout(10_000),
      headers: { ...headers, 'Content-Type': 'application/json', 'If-None-Match': '*' }, body: payload });
    await response.body?.cancel();
    if (![200, 201, 204, 412].includes(response.status)) {
      throw new Error('Archive conditional create failed (HTTP ' + response.status + ').');
    }
    created = response.status !== 412;
  }
  const response = await request(url, { method: 'GET', redirect: 'error', cache: 'no-store',
    signal: AbortSignal.timeout(10_000), headers });
  const stored = await readArchiveObject(response);
  if (!stored.equals(payload)) throw new Error('Archive anchor does not match the verified journal.');
  return { anchor, verified_through: seq, created };
}
