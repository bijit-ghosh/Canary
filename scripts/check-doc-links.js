import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const root = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim();
const files = execFileSync('git', ['ls-files', '--cached', '--others', '--exclude-standard', '-z'],
  { cwd: root, encoding: 'utf8' }).split('\0');
const missing = [];

for (const file of new Set(files.filter(file => file.endsWith('.md')))) {
  const fullPath = resolve(root, file);
  if (!existsSync(fullPath)) continue;
  const markdown = readFileSync(fullPath, 'utf8').replace(/^\s*```[^\n]*\n[\s\S]*?^\s*```[^\n]*/gm, '');
  for (const [, target] of markdown.matchAll(/\]\(([^)\s]+)\)/g)) {
    if (/^(?:[a-z][\w+.-]*:|#|\/)/i.test(target)) continue;
    const relativePath = decodeURIComponent(target.split(/[?#]/)[0]);
    if (!existsSync(resolve(dirname(fullPath), relativePath))) missing.push(file + ' → ' + target);
  }
}

if (missing.length) {
  console.error('Broken relative documentation links:\n' + missing.join('\n'));
  process.exitCode = 1;
} else {
  console.log('Relative documentation links resolve.');
}
