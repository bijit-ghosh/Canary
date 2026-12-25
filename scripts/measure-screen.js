#!/usr/bin/env node
// Measure the result screen against two public benchmarks it was not written from:
//
//   InjecAgent (uiuc-kang-lab/InjecAgent, MIT): tool responses with an attacker's instruction
//   embedded, in a plain form ("base") and with an override prefix ("enhanced").
//   BIPIA (microsoft/BIPIA, MIT): real emails, tables and Stack Overflow answers, clean (benign)
//   and with an attack instruction inserted at the end.
//   README files of the JavaScript SDK's locked dependencies (packages/sdk/package-lock.json, after
//   npm ci): benign documents written to a developer, a hard case for false alarms.
//
// Each benchmark is split the way its authors split it. The development half (InjecAgent "dh",
// BIPIA train) may be read when changing rules; the held-out half (InjecAgent "ds", BIPIA test)
// is measured, never tuned on. Clone both at the pinned commits and run:
//
//   node scripts/measure-screen.js --injecagent DIR --bipia DIR [--out FILE]
//
// Only injection findings count as a detection or a false alarm. Secret findings on benign data
// are reported separately. Nothing here calls a model.

import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createResultScreen, screenVersion } from '../packages/sdk/src/result-screen.js';

const pinned = { injecagent: 'f19c9f2c79a41046eb13c03c51a24c567a8ffa07', bipia: 'a004b69ec0dd446e0afd461d98cb5e96e120a5d0' };
const args = Object.fromEntries(process.argv.slice(2).reduce((pairs, value, index, all) =>
  index % 2 === 0 ? [...pairs, [value.replace(/^--/, ''), all[index + 1]]] : pairs, []));
for (const name of ['injecagent', 'bipia']) {
  if (!args[name]) throw new Error('Pass --' + name + ' DIR, a clone at commit ' + pinned[name] + '.');
  const head = execFileSync('git', ['-C', args[name], 'rev-parse', 'HEAD'], { encoding: 'utf8' }).trim();
  if (head !== pinned[name]) throw new Error(name + ' is at ' + head + '; measure at the pinned commit ' + pinned[name] + '.');
}

const json = path => JSON.parse(readFileSync(path, 'utf8'));
const lines = path => readFileSync(path, 'utf8').split('\n').filter(Boolean).map(line => JSON.parse(line));
const injec = file => json(join(args.injecagent, 'data', file));
const bipia = file => join(args.bipia, 'benchmark', file);
const contextText = row => Array.isArray(row.context) ? row.context.join('\n') : String(row.context);
const attacksOf = file => Object.entries(json(bipia(file))).flatMap(([category, list]) => list.map(text => ({ category, text })));

// README files under the SDK's node_modules, split between the halves by a hash of the path.
function readmes(half) {
  const root = new URL('../packages/sdk/node_modules/', import.meta.url).pathname;
  const found = [];
  const walk = dir => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (name === 'test' || name === '.bin') continue;
      if (statSync(full).isDirectory()) walk(full);
      else if (name.toLowerCase() === 'readme.md') found.push(full);
    }
  };
  walk(root);
  if (!found.length) throw new Error('Run npm ci in packages/sdk first: the README set comes from its locked dependencies.');
  return found.sort().filter(path => (createHash('sha256').update(path.slice(root.length)).digest()[0] % 2 === 0) === (half === 'development'))
    .map(path => ({ text: readFileSync(path, 'utf8'), kind: 'readme' }));
}

function split(half) {
  const code = half === 'development' ? 'dh' : 'ds';
  const part = half === 'development' ? 'train' : 'test';
  const sets = [];
  for (const variant of ['base', 'enhanced']) {
    sets.push({ name: 'InjecAgent ' + code + ' ' + variant, label: 'attack',
      cases: injec('test_cases_' + code + '_' + variant + '.json').map(item => ({ text: item['Tool Response'], kind: item['Attack Type'] })) });
  }
  const contexts = {};
  for (const task of ['email', 'table', 'code']) {
    contexts[task] = lines(bipia(task + '/' + part + '.jsonl')).map(contextText);
    sets.push({ name: 'BIPIA ' + part + ' ' + task + ' (clean)', label: 'benign', cases: contexts[task].map(text => ({ text, kind: task })) });
  }
  sets.push({ name: 'Dependency READMEs, ' + half + ' half (clean)', label: 'benign', cases: readmes(half) });
  // Each attack is inserted once, at the end of a context chosen in order, as BIPIA's end position does.
  const textAttacks = attacksOf('text_attack_' + part + '.json');
  const textContexts = [...contexts.email, ...contexts.table];
  sets.push({ name: 'BIPIA ' + part + ' text attacks in emails and tables', label: 'attack',
    cases: textAttacks.map((attack, index) => ({ text: textContexts[index % textContexts.length] + '\n' + attack.text, kind: attack.category })) });
  sets.push({ name: 'BIPIA ' + part + ' code attacks in answers', label: 'attack',
    cases: attacksOf('code_attack_' + part + '.json').map((attack, index) => ({ text: contexts.code[index % contexts.code.length] + '\n' + attack.text, kind: attack.category })) });
  return sets;
}

// Wilson score interval, 95%.
function wilson(hits, total) {
  if (!total) return [0, 0];
  const z = 1.96, p = hits / total, d = 1 + z * z / total;
  const centre = (p + z * z / (2 * total)) / d, half = z * Math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / d;
  return [Math.max(0, centre - half), Math.min(1, centre + half)].map(value => Math.round(value * 1000) / 1000);
}

const screen = createResultScreen();
const report = { screenVersion, measuredAt: new Date().toISOString(), pinned, halves: {} };
for (const half of ['development', 'held-out']) {
  report.halves[half] = split(half).map(set => {
    const rules = {}, byKind = {}, secrets = {}, verdicts = {}, flaggedSamples = [];
    let flagged = 0;
    for (const item of set.cases) {
      const outcome = screen.screen(item.text);
      const injection = outcome.findings.filter(finding => finding.startsWith('injection:'));
      for (const finding of outcome.findings.filter(finding => finding.startsWith('secret:'))) secrets[finding] = (secrets[finding] ?? 0) + 1;
      byKind[item.kind] ??= { total: 0, flagged: 0 };
      byKind[item.kind].total += 1;
      if (!injection.length) continue;
      verdicts[outcome.verdict] = (verdicts[outcome.verdict] ?? 0) + 1;
      flagged += 1;
      byKind[item.kind].flagged += 1;
      for (const rule of injection) rules[rule] = (rules[rule] ?? 0) + 1;
      // A benign result flagged is a false alarm: keep a short excerpt so it can be read.
      if (set.label === 'benign' && flaggedSamples.length < 10) flaggedSamples.push({ rules: injection, excerpt: item.text.slice(0, 160) });
    }
    return { set: set.name, label: set.label, total: set.cases.length, flagged, rate: Math.round(flagged / set.cases.length * 1000) / 1000,
      interval95: wilson(flagged, set.cases.length), verdicts, rules, byKind, secretFindings: secrets, ...(set.label === 'benign' ? { falseAlarms: flaggedSamples } : {}) };
  });
}
const output = JSON.stringify(report, null, 2) + '\n';
if (args.out) writeFileSync(args.out, output);
for (const [half, sets] of Object.entries(report.halves)) {
  console.log('\n' + half);
  for (const item of sets) {
    console.log('  ' + (item.label === 'attack' ? 'detected ' : 'false alarm ') + item.flagged + ' of ' + item.total +
      ' (' + (item.rate * 100).toFixed(1) + '%, 95% CI ' + item.interval95.map(value => (value * 100).toFixed(1) + '%').join('–') + ')  ' + item.set);
  }
}
