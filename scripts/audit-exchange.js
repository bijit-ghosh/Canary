import { createReadStream } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { evidenceMapping, exchangeAnchor } from '../src/audit-exchange.js';
import { readEvidence } from '../src/evidence.js';

const usage = `Usage:
  node scripts/audit-exchange.js map EXPORT.json --framework eu-ai-act|iso-42001|soc2 [--checkpoint TRUSTED.json] [--output NEW.json]
  node scripts/audit-exchange.js anchor EXPORT.json --instance ID --endpoint BASE_URL [--checkpoint TRUSTED.json]
  node scripts/audit-exchange.js check-anchor EXPORT.json --instance ID --endpoint BASE_URL [--sequence NUMBER] [--output NEW.json]
Use CANARY_AUDIT_ARCHIVE_TOKEN for an optional archive bearer credential.`;

try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      checkpoint: { type: 'string' }, framework: { type: 'string' }, output: { type: 'string' },
      instance: { type: 'string' }, endpoint: { type: 'string' }, sequence: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log(usage);
  } else {
    const [command, source] = positionals;
    const common = ['checkpoint', 'output'];
    const allowed = {
      map: [...common, 'framework'],
      anchor: [...common, 'instance', 'endpoint'],
      'check-anchor': [...common, 'instance', 'endpoint', 'sequence'],
    };
    if (positionals.length !== 2 || !Object.hasOwn(allowed, command) ||
        Object.keys(values).some(option => !allowed[command].includes(option))) {
      throw new Error('Provide a valid command and options. Use --help for usage.');
    }
    if (command !== 'map' && (!values.endpoint || !values.instance)) {
      throw new Error('Archive operations require --endpoint and --instance.');
    }
    if (values.sequence !== undefined && !/^[1-9][0-9]*$/.test(values.sequence)) {
      throw new Error('Choose a positive integer sequence.');
    }
    const evidence = { format: 1, entries: await Array.fromAsync(readEvidence(createReadStream(source))) };
    const checkpoint = values.checkpoint === undefined ? undefined
      : JSON.parse(await readFile(values.checkpoint, 'utf8'));
    const result = command === 'map' ? evidenceMapping(evidence, values.framework, checkpoint)
      : await exchangeAnchor(evidence, {
        checkpoint, instance: values.instance, endpoint: values.endpoint,
        token: process.env.CANARY_AUDIT_ARCHIVE_TOKEN, write: command === 'anchor',
        sequence: values.sequence === undefined ? undefined : Number(values.sequence),
      });
    const output = JSON.stringify(result, null, 2) + '\n';
    if (values.output !== undefined) {
      await writeFile(values.output, output, { flag: 'wx', mode: 0o600 });
    } else {
      process.stdout.write(output);
    }
  }
} catch (error) {
  console.error('Audit exchange failed. ' + error.message);
  process.exitCode = 1;
}
