import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { parseArgs } from 'node:util';
import { snapshotDatabase, verifyDatabase } from '../src/recovery.js';

const usage = `Usage:
  node scripts/database-recovery.js backup SOURCE DESTINATION [--checkpoint TRUSTED.json]
  node scripts/database-recovery.js verify SNAPSHOT [--checkpoint TRUSTED.json]
  node scripts/database-recovery.js restore SNAPSHOT DESTINATION --checkpoint TRUSTED.json`;

try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      checkpoint: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  if (values.help) {
    console.log(usage);
  } else {
    const [command, source, destination] = positionals;
    if (!['backup', 'verify', 'restore'].includes(command) ||
        positionals.length !== (command === 'verify' ? 2 : 3)) {
      throw new Error('Provide a valid command and its paths. Use --help for usage.');
    }
    if (command === 'restore' && values.checkpoint === undefined) {
      throw new Error('Restore requires an independently trusted --checkpoint.');
    }
    const checkpoint = values.checkpoint === undefined ? undefined
      : JSON.parse(await readFile(values.checkpoint, 'utf8'));
    const result = command === 'verify' ? await verifyDatabase(source, checkpoint)
      : await snapshotDatabase(source, destination, checkpoint);
    console.log(JSON.stringify({ operation: command, path: resolve(destination ?? source), ...result }, null, 2));
  }
} catch (error) {
  console.error('Database recovery check failed. ' + error.message);
  process.exitCode = 1;
}
