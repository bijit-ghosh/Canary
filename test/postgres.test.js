// PostgreSQL storage behaviour that the rest of the suite cannot show. Runs when
// CANARY_DATABASE_URL is set; the rest of the suite then also runs against PostgreSQL.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { connectPostgres, parseConnectionString } from '../src/storage/pg-wire.js';
import { openPostgres } from '../src/storage/postgres.js';
import { writeLockSpace } from '../src/storage/dialect.js';
import { databaseUrl } from './storage.js';

const skip = databaseUrl ? false : 'set CANARY_DATABASE_URL to run PostgreSQL storage tests';

async function admin(statement) {
  const db = await connectPostgres(parseConnectionString(databaseUrl));
  try { return await db.query(statement); } finally { await db.close(); }
}

function open(t) {
  const schema = 'canary_pgtest_' + randomBytes(6).toString('hex');
  const db = openPostgres({ url: databaseUrl, schema });
  t.after(async () => { db.close(); await admin('DROP SCHEMA IF EXISTS ' + schema + ' CASCADE'); });
  db.exec('CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, name TEXT NOT NULL, score REAL)');
  db.releaseStartupLock();
  return { db, schema };
}

test('values come back as node:sqlite returns them', { skip }, t => {
  const { db } = open(t);
  const row = db.prepare('INSERT INTO items VALUES (NULL, ?, ?) RETURNING *').get('a', 0.5);
  assert.deepEqual(row, { id: 1, name: 'a', score: 0.5 });
  db.prepare('INSERT INTO items VALUES (NULL, ?, ?)').run('B', null);
  assert.deepEqual(db.prepare('SELECT COUNT(*) AS n, SUM(score IS NULL) AS missing, 1 = 1 AS yes FROM items').get(), { n: 2, missing: 1, yes: 1 });
  // Binary collation, as in SQLite: uppercase sorts before lowercase.
  assert.deepEqual(db.prepare('SELECT name FROM items ORDER BY name').all().map(item => item.name), ['B', 'a']);
  assert.equal(db.prepare('DELETE FROM items WHERE score IS NULL').run().changes, 1);
  assert.equal(db.prepare('SELECT * FROM items WHERE id = ?').get(99), undefined);
});

test('a lost connection is replaced between transactions and never mid-transaction', { skip }, async t => {
  const { db } = open(t);
  const kill = async () => admin('SELECT pg_terminate_backend(' + db.prepare('SELECT pg_backend_pid() AS pid').get().pid + ')');
  db.prepare('INSERT INTO items VALUES (NULL, ?, NULL)').run('before');
  await kill();
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM items').get().n, 1);

  db.exec('BEGIN IMMEDIATE');
  db.prepare('INSERT INTO items VALUES (NULL, ?, NULL)').run('lost');
  await kill();
  assert.throws(() => db.prepare('INSERT INTO items VALUES (NULL, ?, NULL)').run('after'), /lost during a transaction/);
  db.exec('ROLLBACK');
  assert.deepEqual(db.prepare('SELECT name FROM items ORDER BY id').all(), [{ name: 'before' }]);
});

test('writers on separate connections serialize on their workspace write lock, and workspaces do not contend', { skip }, async t => {
  const { db, schema } = open(t);
  const other = openPostgres({ url: databaseUrl, schema });
  other.releaseStartupLock();
  t.after(() => other.close());
  db.exec('BEGIN IMMEDIATE');
  const waiting = await connectPostgres(parseConnectionString(databaseUrl));
  t.after(() => waiting.close());
  const attempt = schemaName => waiting.query('SELECT pg_try_advisory_xact_lock($1, hashtext($2)) AS acquired', [writeLockSpace, schemaName]);
  assert.equal((await attempt(schema))[0].acquired, 0, 'a second writer cannot take the lock while a transaction holds it');
  assert.equal((await attempt(schema + '_other'))[0].acquired, 1, 'another workspace schema has its own lock');
  db.exec('COMMIT');
  other.exec('BEGIN IMMEDIATE');
  other.exec('COMMIT');
});

test('PostgreSQL errors keep their SQLSTATE and leave the connection usable', { skip }, t => {
  const { db } = open(t);
  assert.throws(() => db.prepare('SELECT * FROM missing_table').all(), error => error.code === '42P01');
  db.exec('CREATE UNIQUE INDEX IF NOT EXISTS items_name ON items(name)');
  db.prepare('INSERT INTO items VALUES (NULL, ?, NULL)').run('x');
  db.exec('BEGIN IMMEDIATE');
  db.prepare('INSERT INTO items VALUES (NULL, ?, NULL)').run('y');
  assert.throws(() => db.prepare('INSERT INTO items VALUES (NULL, ?, NULL)').run('x'), error => error.code === '23505');
  // Unlike SQLite, the failure aborted the whole transaction: later statements are refused rather
  // than run outside it, until the caller rolls back.
  assert.throws(() => db.prepare('INSERT INTO items VALUES (NULL, ?, NULL)').run('z'), /aborted by an earlier error/);
  db.exec('ROLLBACK');
  assert.equal(db.prepare('SELECT COUNT(*) AS n FROM items').get().n, 1);
});
