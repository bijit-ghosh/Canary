// Write a CycloneDX 1.5 SBOM for a built Canary artifact: the service tarball or container
// context, the JavaScript SDK tarball, or a Python SDK wheel or sdist. Canary and its SDKs have
// no runtime package dependencies, so the SBOM records the artifact's SHA-256, its runtime
// requirement and the optional framework integrations a user may install beside it. Output is
// deterministic for the same inputs, so two builds of one commit produce identical SBOMs.
//
//   node scripts/sbom.js service|sdk-js|sdk-python ARTIFACT [--source COMMIT] [--out FILE]
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { basename } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = new URL('../', import.meta.url);
const repository = 'https://github.com/bijit-ghosh/Canary';
const json = path => {
  const manifest = JSON.parse(readFileSync(new URL(path, root), 'utf8'));
  // The SBOM states zero runtime dependencies; refuse to write it if that stops being true.
  if (Object.keys(manifest.dependencies ?? {}).length) throw new Error(path + ' now has runtime dependencies; extend the SBOM generator.');
  return manifest;
};

function pythonProject() {
  const text = readFileSync(new URL('python/pyproject.toml', root), 'utf8');
  if (!/^dependencies = \[\]$/m.test(text)) throw new Error('pyproject.toml now has runtime dependencies; extend the SBOM generator.');
  const value = key => text.match(new RegExp('^' + key + ' = "([^"]+)"', 'm'))?.[1];
  const section = text.split(/^\[project\.optional-dependencies\]$/m)[1]?.split(/^\[/m)[0] ?? '';
  const extras = [...section.matchAll(/^([a-z-]+) = \["([^"]+)"\]$/gm)].map(([, extra, requirement]) => ({ extra, requirement }));
  return { name: value('name'), version: value('version'), requiresPython: value('requires-python'), extras };
}

const optional = (name, versionRange, purlType, note) => ({
  type: 'library', name, scope: 'optional', 'bom-ref': purlType + ':' + name,
  purl: 'pkg:' + purlType + '/' + name.replace(/^@/, '%40'), properties: [
    { name: 'canary:version-range', value: versionRange }, { name: 'canary:integration', value: note }] });

export function buildSbom(kind, artifactPath, { source } = {}) {
  const bytes = readFileSync(artifactPath);
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  let component;
  let platform;
  let components = [];
  if (kind === 'service') {
    const manifest = json('package.json');
    component = { type: 'application', name: manifest.name, version: manifest.version, purl: 'pkg:npm/' + manifest.name + '@' + manifest.version };
    platform = { type: 'platform', name: 'node', scope: 'required', 'bom-ref': 'platform:node',
      properties: [{ name: 'canary:version-range', value: manifest.engines.node }, { name: 'canary:uses', value: 'node:sqlite, node:crypto, node:http' }] };
  } else if (kind === 'sdk-js') {
    const manifest = json('packages/sdk/package.json');
    component = { type: 'library', name: manifest.name, version: manifest.version, purl: 'pkg:npm/' + manifest.name + '@' + manifest.version };
    platform = { type: 'platform', name: 'node', scope: 'required', 'bom-ref': 'platform:node',
      properties: [{ name: 'canary:version-range', value: manifest.engines.node }] };
    components = [
      optional('@openai/agents', '*', 'npm', 'openaiAgentsTools adapter; bring your own'),
      optional('@anthropic-ai/claude-agent-sdk', '*', 'npm', 'claudeAgentTools and claudeAgentHooks adapters; bring your own'),
      optional('@langchain/core', '*', 'npm', 'langchainTools adapter; bring your own'),
    ];
  } else if (kind === 'sdk-python') {
    const project = pythonProject();
    component = { type: 'library', name: project.name, version: project.version, purl: 'pkg:pypi/' + project.name + '@' + project.version };
    platform = { type: 'platform', name: 'python', scope: 'required', 'bom-ref': 'platform:python',
      properties: [{ name: 'canary:version-range', value: project.requiresPython }] };
    components = project.extras.map(({ extra, requirement }) => {
      const [, name, range] = requirement.match(/^([A-Za-z0-9_.-]+)(.*)$/);
      return optional(name, range || '*', 'pypi', 'installed with the [' + extra + '] extra');
    });
  } else {
    throw new Error('Kind must be service, sdk-js or sdk-python.');
  }
  const ref = component.name + '@' + component.version;
  const serial = createHash('sha256').update(kind + ref + sha256 + (source ?? '')).digest('hex');
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.5.schema.json', bomFormat: 'CycloneDX', specVersion: '1.5',
    serialNumber: 'urn:uuid:' + [serial.slice(0, 8), serial.slice(8, 12), '5' + serial.slice(13, 16),
      '8' + serial.slice(17, 20), serial.slice(20, 32)].join('-'),
    version: 1,
    metadata: {
      lifecycles: [{ phase: 'build' }],
      tools: { components: [{ type: 'application', name: 'canary-sbom', version: '1' }] },
      component: { ...component, 'bom-ref': ref, licenses: [{ license: { id: 'MIT' } }],
        hashes: [{ alg: 'SHA-256', content: sha256 }],
        externalReferences: [{ type: 'vcs', url: repository }],
        properties: [{ name: 'canary:artifact', value: basename(artifactPath) },
          ...(source ? [{ name: 'canary:source-commit', value: source }] : []),
          { name: 'canary:runtime-dependencies', value: '0' }] },
    },
    components: [platform, ...components],
    dependencies: [{ ref, dependsOn: [platform['bom-ref']] }],
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [kind, artifact, ...rest] = process.argv.slice(2);
  const option = name => { const index = rest.indexOf('--' + name); return index === -1 ? undefined : rest[index + 1]; };
  if (!kind || !artifact) {
    console.error('Usage: node scripts/sbom.js service|sdk-js|sdk-python ARTIFACT [--source COMMIT] [--out FILE]');
    process.exit(2);
  }
  const text = JSON.stringify(buildSbom(kind, artifact, { source: option('source') }), null, 2) + '\n';
  const out = option('out');
  if (out) writeFileSync(out, text); else process.stdout.write(text);
}
