// Write release-manifest.json: the SHA-256 of every file the service runs, checked by Canary at startup.
//   node scripts/release-manifest.js [ROOT] [--source COMMIT]
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { writeManifest } from '../src/integrity.js';

const args = process.argv.slice(2);
const sourceIndex = args.indexOf('--source');
const source = sourceIndex === -1 ? null : args.splice(sourceIndex, 2)[1];
const root = resolve(args[0] ?? '.');
const { version } = JSON.parse(readFileSync(resolve(root, 'package.json'), 'utf8'));
const manifest = writeManifest(root, { version, source });
console.log(`Wrote release-manifest.json for ${Object.keys(manifest.files).length} files.`);
