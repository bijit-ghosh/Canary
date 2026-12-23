import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { checkMap, productModules } from '../scripts/architecture.js';

test('the architecture map places every product module, and its diagram and table are current', () => {
  assert.deepEqual(checkMap(), []);
  assert.ok(productModules().length > 50);
  execFileSync(process.execPath, ['scripts/architecture.js', '--check'], { stdio: 'pipe' });
});

test('the map catches a module that is not placed', () => {
  const map = JSON.parse(readFileSync(new URL('../docs/architecture-map.json', import.meta.url), 'utf8'));
  map.layers[1].capabilities = map.layers[1].capabilities.filter(item => item.name !== 'Intent and consent');
  assert.ok(checkMap(map).some(problem => problem.startsWith('src/intent.js is not placed')));
  map.layers[0].capabilities[0].modules.push('src/does-not-exist.js');
  assert.ok(checkMap(map).some(problem => problem.includes('does-not-exist.js does not exist')));
});
