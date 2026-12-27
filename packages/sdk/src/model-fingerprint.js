// Fingerprint a directory of open model weights: one SHA-256 over the sorted per-file digests, in the
// format `sha256sum` prints ("<sha256>  <path>\n", paths relative, with forward slashes, sorted by their
// UTF-8 bytes). The Python SDK computes the same digest, so an operator can register it from either.
import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { readdir, stat } from 'node:fs/promises';
import { join, relative, sep } from 'node:path';

async function fileDigest(path) {
  const hash = createHash('sha256');
  for await (const chunk of createReadStream(path)) hash.update(chunk);
  return hash.digest('hex');
}

/**
 * Fingerprint every regular file under `directory`. Symbolic links to files are followed (model caches
 * store weights that way); links to directories are not. Pass `include` to keep only some files, for
 * example `path => !path.endsWith('.md')`.
 */
export async function fingerprintWeights(directory, { include = () => true } = {}) {
  if (typeof directory !== 'string' || !directory) throw new TypeError('directory must be a path.');
  if (!(await stat(directory)).isDirectory()) throw new TypeError('directory must be a directory.');
  const paths = [];
  async function walk(current) {
    for (const entry of await readdir(current, { withFileTypes: true })) {
      const full = join(current, entry.name);
      const link = entry.isSymbolicLink() ? await stat(full).catch(() => null) : null;
      if (entry.isDirectory()) await walk(full);
      else if (entry.isFile() || link?.isFile()) {
        const path = relative(directory, full).split(sep).join('/');
        if (include(path)) paths.push([path, full]);
      }
    }
  }
  await walk(directory);
  if (!paths.length) throw new Error('No weight files found under ' + directory + '.');
  paths.sort(([a], [b]) => Buffer.compare(Buffer.from(a), Buffer.from(b)));
  const files = [];
  for (const [path, full] of paths) {
    files.push({ path, sha256: await fileDigest(full), size: (await stat(full)).size });
  }
  const manifest = files.map(file => file.sha256 + '  ' + file.path + '\n').join('');
  return { digest: createHash('sha256').update(manifest).digest('hex'), fileCount: files.length, files, manifest };
}

