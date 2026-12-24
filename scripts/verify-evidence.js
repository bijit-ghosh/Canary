import { createReadStream } from 'node:fs';
import { readFile, writeFile } from 'node:fs/promises';
import { parseArgs } from 'node:util';
import { verifyEvidenceStream } from '../src/evidence.js';

try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      checkpoint: { type: 'string' },
      'write-checkpoint': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log('Usage: node scripts/verify-evidence.js EXPORT.json [--checkpoint TRUSTED.json] [--write-checkpoint NEW.json]');
  } else {
    if (positionals.length !== 1) throw new Error('Provide one export file. Use --help for usage.');
    const trusted = values.checkpoint === undefined ? undefined
      : JSON.parse(await readFile(values.checkpoint, 'utf8'));
    const result = await verifyEvidenceStream(createReadStream(positionals[0]), trusted);
    if (values['write-checkpoint'] !== undefined) {
      if (!result.checkpoint) throw new Error('An empty export cannot produce a checkpoint.');
      await writeFile(values['write-checkpoint'], JSON.stringify(result.checkpoint, null, 2) + '\n',
        { flag: 'wx', mode: 0o600 });
    }
    console.log(JSON.stringify(result, null, 2));
  }
} catch (error) {
  console.error('Evidence verification failed. ' + error.message);
  process.exitCode = 1;
}
