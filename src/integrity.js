// Install integrity: does the code Canary is running still match the release it came from?
//
// A release build writes release-manifest.json with the SHA-256 of every file the service runs. The manifest
// ships inside the signed, attested package and image. At startup, and every 15 minutes, Canary hashes its
// files again and reports any that were changed, removed, or added beside them. A development checkout has no
// manifest, and nothing is reported.
//
// This catches a modified or planted file after a verified install. It cannot catch an attacker who rewrites
// the manifest as well; for that, compare the manifest digest Canary journals at startup with the attested
// release, or verify the image digest.
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, relative } from 'node:path';

export const manifestName = 'release-manifest.json';
const roots = ['src', 'public', 'packages/sdk/src'];
const singles = ['package.json', 'docs/openapi.json'];

const sha256 = data => createHash('sha256').update(data).digest('hex');

/** Every file the service runs, relative to the install root, sorted. */
export function runtimeFiles(root) {
  const found = singles.filter(file => existsSync(join(root, file)));
  for (const directory of roots) {
    const full = join(root, directory);
    if (!existsSync(full)) continue;
    for (const entry of readdirSync(full, { withFileTypes: true, recursive: true })) {
      if (!entry.isFile()) continue;
      found.push(relative(root, join(entry.parentPath, entry.name)).split('\\').join('/'));
    }
  }
  return found.sort();
}

export function buildManifest(root, { version, source = null } = {}) {
  return { version, source, files: Object.fromEntries(runtimeFiles(root).map(file => [file, sha256(readFileSync(join(root, file)))])) };
}

export function writeManifest(root, options) {
  const manifest = buildManifest(root, options);
  writeFileSync(join(root, manifestName), JSON.stringify(manifest, null, 2) + '\n');
  return manifest;
}

/** Compare the install with its manifest. Returns null when there is no manifest. */
export function checkInstall(root) {
  const path = join(root, manifestName);
  if (!existsSync(path)) return null;
  const text = readFileSync(path);
  let manifest;
  try { manifest = JSON.parse(text); } catch { manifest = null; }
  if (!manifest || typeof manifest.files !== 'object') {
    return { version: null, source: null, digest: sha256(text), modified: [manifestName], missing: [], added: [] };
  }
  const modified = [];
  const missing = [];
  for (const [file, expected] of Object.entries(manifest.files)) {
    const full = join(root, file);
    if (!existsSync(full)) missing.push(file);
    else if (sha256(readFileSync(full)) !== expected) modified.push(file);
  }
  const added = runtimeFiles(root).filter(file => !Object.hasOwn(manifest.files, file));
  return { version: manifest.version ?? null, source: manifest.source ?? null, digest: sha256(text), modified, missing, added };
}

export function installIntact(result) {
  return !result || (result.modified.length === 0 && result.missing.length === 0 && result.added.length === 0);
}
