// Test helpers for running the suite on either storage engine. With CANARY_DATABASE_URL set, the
// whole suite runs against PostgreSQL: in-memory demo databases become disposable schemas, and
// tests that share or reopen a database file share one named schema instead.
import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { connectPostgres, parseConnectionString } from '../src/storage/pg-wire.js';
import { openPostgres } from '../src/storage/postgres.js';

export const databaseUrl = process.env.CANARY_DATABASE_URL;
export const onPostgres = Boolean(databaseUrl);
/** Skip reason for tests of SQLite file mechanics (WAL snapshots, file recovery). */
export const sqliteFileOnly = onPostgres ? 'exercises SQLite file recovery; PostgreSQL uses its own backup tooling' : false;

const schemas = new Map();

/** Environment for servers that share the database at `path` (and survive restarts against it). */
export function storageEnv(t, path) {
  if (!onPostgres) return { CANARY_DB: path };
  if (!schemas.has(path)) {
    const schema = 'canary_test_' + randomBytes(6).toString('hex');
    schemas.set(path, schema);
    t.after(async () => {
      const db = await connectPostgres(parseConnectionString(databaseUrl));
      await db.exec('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE');
      await db.close();
    });
  }
  return { CANARY_DB: path, CANARY_DATABASE_SCHEMA: schemas.get(path) };
}

/** Open the database at `path` directly, as an attacker with storage access would. */
export function openRaw(path) {
  if (!onPostgres) return new DatabaseSync(path);
  const db = openPostgres({ url: databaseUrl, schema: schemas.get(path) });
  db.releaseStartupLock();
  return db;
}
