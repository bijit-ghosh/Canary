import { chmod, link, lstat, mkdtemp, open, rm, stat } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { backup, DatabaseSync } from 'node:sqlite';
import { verifyEvidence } from './evidence.js';

const baselineTables = ['approvals', 'controls', 'events', 'findings', 'journal'];

async function openReadOnly(path) {
  const file = await stat(path);
  if (!file.isFile()) throw new Error('The source must be an existing SQLite file.');
  return new DatabaseSync(path, { readOnly: true, timeout: 5000 });
}

export async function verifyDatabase(source, checkpoint) {
  const database = await openReadOnly(source);
  try {
    database.exec('PRAGMA trusted_schema = OFF; PRAGMA query_only = ON; BEGIN');
    const schema = new Set(database.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'")
      .all().map(table => table.name));
    if (baselineTables.some(table => !schema.has(table))) {
      throw new Error('The SQLite file does not contain the Canary schema.');
    }
    const integrity = database.prepare('PRAGMA integrity_check').all();
    if (integrity.length !== 1 || integrity[0].integrity_check !== 'ok') {
      throw new Error('SQLite integrity check failed.');
    }
    if (database.prepare('PRAGMA foreign_key_check').get()) {
      throw new Error('SQLite foreign key check failed.');
    }
    const entries = database.prepare(`
      SELECT seq, at, actor, kind, data, previous_hash, hash
        FROM journal ORDER BY seq
    `).all();
    return verifyEvidence({ format: 1, entries }, checkpoint);
  } finally {
    database.close();
  }
}

async function assertVacant(destination) {
  for (const suffix of ['', '-wal', '-shm', '-journal']) {
    try {
      await lstat(destination + suffix);
    } catch (error) {
      if (error.code === 'ENOENT') continue;
      throw error;
    }
    throw new Error('The destination or a SQLite sidecar already exists.');
  }
}

async function syncPath(path) {
  const file = await open(path, 'r');
  try {
    await file.sync();
  } finally {
    await file.close();
  }
}

export async function snapshotDatabase(source, output, checkpoint) {
  const destination = resolve(output);
  await assertVacant(destination);
  const folder = await mkdtemp(join(dirname(destination), '.canary-recovery-'));
  try {
    const snapshot = join(folder, 'snapshot.sqlite');
    const database = await openReadOnly(source);
    try {
      // The SQLite backup API includes committed changes in the source's WAL.
      await backup(database, snapshot);
    } finally {
      database.close();
    }
    const candidate = new DatabaseSync(snapshot);
    try {
      const { journal_mode: mode } = candidate.prepare('PRAGMA journal_mode = DELETE').get();
      if (mode !== 'delete') throw new Error('Could not make a standalone SQLite snapshot.');
    } finally {
      candidate.close();
    }
    const result = await verifyDatabase(snapshot, checkpoint);
    await chmod(snapshot, 0o600);
    await syncPath(snapshot);
    await assertVacant(destination);
    // Linking a complete snapshot publishes atomically and fails if the target appeared concurrently.
    await link(snapshot, destination);
    await syncPath(dirname(destination));
    return result;
  } finally {
    await rm(folder, { recursive: true, force: true });
  }
}
