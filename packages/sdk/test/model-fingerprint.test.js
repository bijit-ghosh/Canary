import assert from 'node:assert/strict';
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { test } from 'node:test';
import { fingerprintWeights } from '../src/index.js';

const vector = JSON.parse(await readFile(new URL('./fingerprint-vectors.json', import.meta.url), 'utf8'));

async function materialize(t, files) {
  const root = await mkdtemp(join(tmpdir(), 'canary-weights-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  for (const [path, content] of Object.entries(files)) {
    await mkdir(dirname(join(root, path)), { recursive: true });
    await writeFile(join(root, path), content);
  }
  return root;
}

test('weights fingerprints match the shared vector computed with sha256sum', async t => {
  const root = await materialize(t, vector.files);
  const result = await fingerprintWeights(root);
  assert.equal(result.digest, vector.digest);
  assert.equal(result.fileCount, vector.fileCount);
  assert.deepEqual(result.files.map(file => file.path), ['Z.txt', 'config.json', 'model.safetensors', 'sub/b.bin', 'sub/deeper/empty', 'Ünï/ü.txt']);
});

test('a changed, added or removed file changes the digest, and file links are followed', async t => {
  const root = await materialize(t, vector.files);
  await writeFile(join(root, 'model.safetensors'), 'weights-b');
  assert.notEqual((await fingerprintWeights(root)).digest, vector.digest);

  const linked = await materialize(t, { 'blobs/abc': 'weights-a', ...Object.fromEntries(Object.entries(vector.files).filter(([path]) => path !== 'model.safetensors')) });
  await symlink(join(linked, 'blobs/abc'), join(linked, 'model.safetensors'));
  const viaLink = await fingerprintWeights(linked, { include: path => !path.startsWith('blobs/') });
  assert.equal(viaLink.digest, vector.digest);

  // A directory link is not followed, so a loop cannot hang the walk.
  await symlink(linked, join(linked, 'loop'));
  assert.equal((await fingerprintWeights(linked, { include: path => !path.startsWith('blobs/') })).digest, vector.digest);

  const empty = await materialize(t, {});
  await assert.rejects(fingerprintWeights(empty), /No weight files/);
  await assert.rejects(fingerprintWeights(join(root, 'model.safetensors')), /must be a directory/);
  await assert.rejects(fingerprintWeights(''), TypeError);
});
