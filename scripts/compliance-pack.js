// Load a compliance framework pack into the Canary compliance register, or print its evidence map.
//
//   node scripts/compliance-pack.js show compliance/packs/eu-ai-act.json
//   CANARY_URL=https://canary.internal CANARY_OPERATOR_KEY=... \
//     node scripts/compliance-pack.js apply compliance/packs/eu-ai-act.json \
//       --deployment support-assistant --actions issue_refund,send_email --owner "AI governance" [--dry-run]
//
// Each requirement is published once per action (the register maps one action on one deployment).
// Publishing is idempotent: an unchanged mapping keeps its version. A pack is an indicative mapping,
// not a compliance determination; read its disclaimer.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const referencePattern = /^[A-Za-z0-9 .()\-]{1,60}$/;

export function loadPack(path) {
  const pack = JSON.parse(readFileSync(path, 'utf8'));
  const problems = [];
  if (pack.format !== 'canary-compliance-pack.v1') problems.push('format must be canary-compliance-pack.v1');
  for (const key of ['framework', 'edition', 'source', 'disclaimer']) {
    if (typeof pack[key] !== 'string' || !pack[key].trim()) problems.push(key + ' is required');
  }
  if (!Array.isArray(pack.requirements) || !pack.requirements.length) problems.push('requirements must be a nonempty list');
  const seen = new Set();
  for (const [index, requirement] of (pack.requirements ?? []).entries()) {
    const at = 'requirements[' + index + ']';
    if (!referencePattern.test(requirement.reference ?? '')) problems.push(at + '.reference is invalid');
    if (seen.has(requirement.reference)) problems.push(at + '.reference is duplicated');
    seen.add(requirement.reference);
    if (typeof requirement.title !== 'string' || !requirement.title || requirement.title.length > 240) {
      problems.push(at + '.title must be 1-240 characters');
    }
    if (!Number.isInteger(requirement.cadenceDays) || requirement.cadenceDays < 1 || requirement.cadenceDays > 365) {
      problems.push(at + '.cadenceDays must be 1-365');
    }
    for (const list of ['canary', 'docs', 'outsideCanary']) {
      if (!Array.isArray(requirement[list]) || !requirement[list].length ||
          !requirement[list].every(item => typeof item === 'string' && item.trim())) {
        problems.push(at + '.' + list + ' must be a nonempty list of strings');
      }
    }
  }
  if (problems.length) throw new Error('Invalid compliance pack ' + path + ': ' + problems.join('; '));
  return pack;
}

export function planRequirements(pack, { deployment, actions, owner }) {
  if (!deployment || !owner || !Array.isArray(actions) || !actions.length) {
    throw new Error('Give a deployment, at least one action and an owner.');
  }
  return actions.flatMap(action => pack.requirements.map(requirement => ({
    framework: pack.framework, reference: requirement.reference, title: requirement.title, owner,
    deployment, action, cadenceDays: requirement.cadenceDays })));
}

export async function applyPack(pack, { baseUrl, key, deployment, actions, owner, fetchImpl = fetch }) {
  const results = [];
  for (const body of planRequirements(pack, { deployment, actions, owner })) {
    const response = await fetchImpl(new URL('/api/compliance/requirements', baseUrl), { method: 'POST', redirect: 'error',
      headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const data = await response.json().catch(() => null);
    if (!response.ok) {
      throw new Error(`${body.reference} for ${body.action} was refused with ${response.status}: ${JSON.stringify(data)}`);
    }
    results.push({ reference: body.reference, action: body.action, id: data.id, version: data.version });
  }
  return results;
}

export function evidenceMap(pack) {
  const lines = ['# ' + pack.framework + ' (' + pack.edition + ')', '', '> ' + pack.disclaimer, '', 'Source: ' + pack.source, ''];
  for (const requirement of pack.requirements) {
    lines.push('## ' + requirement.reference + ': ' + requirement.title, '',
      'Review every ' + requirement.cadenceDays + ' days.', '', 'Canary evidence:', '',
      ...requirement.canary.map(item => '- ' + item), '', 'Outside Canary:', '',
      ...requirement.outsideCanary.map(item => '- ' + item), '',
      'Read: ' + requirement.docs.join(', '), '');
  }
  return lines.join('\n');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [command, path, ...rest] = process.argv.slice(2);
  const option = name => { const index = rest.indexOf('--' + name); return index === -1 ? undefined : rest[index + 1]; };
  try {
    if (!['show', 'apply'].includes(command) || !path) throw new Error('Usage: compliance-pack.js show|apply PACK [options]');
    const pack = loadPack(path);
    if (command === 'show') {
      console.log(evidenceMap(pack));
    } else {
      const target = { deployment: option('deployment'), owner: option('owner'),
        actions: (option('actions') ?? '').split(',').map(item => item.trim()).filter(Boolean) };
      if (rest.includes('--dry-run')) {
        console.log(JSON.stringify(planRequirements(pack, target), null, 2));
      } else {
        const baseUrl = process.env.CANARY_URL;
        const key = process.env.CANARY_OPERATOR_KEY;
        if (!baseUrl || !key) throw new Error('Set CANARY_URL and CANARY_OPERATOR_KEY.');
        const results = await applyPack(pack, { baseUrl, key, ...target });
        console.log(JSON.stringify({ framework: pack.framework, published: results }, null, 2));
      }
    }
  } catch (error) {
    console.error(error.message);
    process.exit(2);
  }
}
