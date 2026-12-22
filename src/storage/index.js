import { randomBytes } from 'node:crypto';
import { openPostgres } from './postgres.js';

/**
 * Open Canary's database. With CANARY_DATABASE_URL set, use PostgreSQL (schema from
 * CANARY_DATABASE_SCHEMA, default public); otherwise SQLite at CANARY_DB. In demo mode,
 * CANARY_DATABASE_SCHEMA=auto gives each process a fresh schema that is dropped on close, the
 * PostgreSQL counterpart of an in-memory SQLite demo.
 */
export function openDatabase({ env, demo, DatabaseSync }) {
  const url = env.CANARY_DATABASE_URL;
  if (!url) return new DatabaseSync(env.CANARY_DB ?? (demo ? ':memory:' : 'canary.sqlite'));
  let schema = env.CANARY_DATABASE_SCHEMA ?? 'public';
  const disposable = schema === 'auto';
  if (disposable) {
    if (!demo && env.CANARY_ALLOW_DISPOSABLE_SCHEMA !== '1') throw new Error('CANARY_DATABASE_SCHEMA=auto is only for demos and tests.');
    schema = 'canary_demo_' + randomBytes(6).toString('hex');
  }
  const db = openPostgres({ url, schema, disposable });
  if (!disposable) return db;
  const close = db.close;
  return { ...db, close() {
    try { db.exec('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); } catch {}
    close();
  } };
}
