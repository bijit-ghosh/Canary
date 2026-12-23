import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { buildSbom } from '../scripts/sbom.js';

test('SBOMs are deterministic CycloneDX documents bound to the artifact hash', async t => {
  const directory = await mkdtemp(join(tmpdir(), 'canary-sbom-'));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const artifact = join(directory, 'artifact.tgz');
  await writeFile(artifact, 'artifact bytes');
  const sha256 = createHash('sha256').update('artifact bytes').digest('hex');

  const service = buildSbom('service', artifact, { source: 'a'.repeat(40) });
  assert.deepEqual(buildSbom('service', artifact, { source: 'a'.repeat(40) }), service);
  assert.equal(service.bomFormat, 'CycloneDX');
  assert.equal(service.specVersion, '1.5');
  assert.match(service.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-8[0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(service.metadata.component.name, 'canary-assurance');
  assert.deepEqual(service.metadata.component.hashes, [{ alg: 'SHA-256', content: sha256 }]);
  assert.ok(service.metadata.component.properties.some(property => property.name === 'canary:source-commit'));
  assert.deepEqual(service.components.map(component => [component.name, component.scope]), [['node', 'required']]);

  const js = buildSbom('sdk-js', artifact);
  assert.equal(js.metadata.component.purl.startsWith('pkg:npm/canary-assurance-sdk@'), true);
  assert.ok(js.components.filter(component => component.scope === 'optional').length >= 3);

  const python = buildSbom('sdk-python', artifact);
  assert.equal(python.metadata.component.purl.startsWith('pkg:pypi/canary-assurance@'), true);
  assert.deepEqual(python.components.filter(component => component.scope === 'optional').map(component => component.name).sort(),
    ['crewai', 'cryptography', 'langchain-core', 'openai-agents']);
  // Changing the artifact changes the serial number and hash.
  await writeFile(artifact, 'other bytes');
  assert.notEqual(buildSbom('service', artifact, { source: 'a'.repeat(40) }).serialNumber, service.serialNumber);
  assert.throws(() => buildSbom('other', artifact), /Kind must be/);
});
