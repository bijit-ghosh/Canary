# PostgreSQL storage

By default Canary stores state and its evidence journal in SQLite. Set `CANARY_DATABASE_URL` to store them in PostgreSQL instead. Several Canary processes on separate hosts can then serve one workspace. Each attempt is still claimed once, and the journal keeps one hash chain.

```bash
CANARY_DATABASE_URL='postgres://canary@db.internal:5432/canary?sslmode=verify-full&sslrootcert=/etc/canary/db-ca.pem' \
CANARY_DATABASE_SCHEMA=canary_payments \
PGPASSWORD="$(read-from-secret-manager)" npm start
```

Canary still has no runtime dependencies. It speaks the PostgreSQL wire protocol itself ([`src/storage/pg-wire.js`](../src/storage/pg-wire.js)).

## Configuration

| Variable | Purpose |
| --- | --- |
| `CANARY_DATABASE_URL` | `postgres://user[:password]@host[:port]/database[?options]`. Options: `sslmode`, `sslrootcert`, `connect_timeout` (seconds, default 10), and `host` for a Unix socket directory, e.g. `postgres://canary@/canary?host=/var/run/postgresql`. With this set, `CANARY_DB` is ignored. |
| `PGPASSWORD`, `PGUSER` | Used when the URL omits the password or user. Prefer these to a password in the URL, which can appear in process listings. |
| `CANARY_DATABASE_SCHEMA` | Schema for this workspace, default `public`. Give each workspace its own schema, or its own database. |

TLS modes behave as in libpq:

| `sslmode` | Behaviour |
| --- | --- |
| `disable` | No TLS. Only for a Unix socket or a loopback or private link you control. |
| `prefer` (default) | Use TLS if the server offers it, without verifying the certificate. |
| `require` | Encrypt, without verifying the certificate. |
| `verify-ca` | Encrypt, and verify the certificate chain against `sslrootcert` or the system trust store. |
| `verify-full` | As `verify-ca`, and the certificate must name the host. **Use this in production.** |

Authentication supports SCRAM-SHA-256 (the PostgreSQL default), MD5 and cleartext password. Grant the Canary role only `CREATE` and `USAGE` on its schema and ownership of its tables, which it creates at startup. It needs no superuser rights.

## How it works

- **Same code, same guarantees.** Canary's modules are synchronous and written in SQLite's SQL dialect. The PostgreSQL connection runs in a worker thread, and each call blocks until the worker answers, as a SQLite call blocks on disk ([`src/storage/postgres.js`](../src/storage/postgres.js)). Each reply carries its request's id, and the calling thread polls for it rather than trusting a wake-up, so a late signal from one call can never make a later call fail or receive the wrong rows. A small translator handles Canary's dialect differences: placeholders, column types, positional inserts, `json_extract` and two-argument `MIN`/`MAX` ([`src/storage/dialect.js`](../src/storage/dialect.js)). Text columns use the `C` collation, so ordering matches SQLite. Numbers and booleans come back as SQLite returns them.
- **One writer at a time, across hosts.** Every write transaction starts by taking a PostgreSQL transaction-level advisory lock keyed by the workspace schema. That serializes the workspace's writers on every host, as SQLite's single writer does on one host. This is what keeps one claim per attempt and one unbroken journal chain. The lock is released at commit or rollback, including when a process dies.
- **Safe startup.** Processes starting together take a session advisory lock while they create or migrate tables, so migrations do not race.
- **Failures.** PostgreSQL aborts a transaction when any statement in it fails. Canary rolls it back and refuses further statements on that connection until the caller's own rollback. They can never run outside the transaction and its lock. A lost connection, such as a server restart or failover, is replaced at the next statement outside a transaction. A read is retried once on the new connection. A write is not retried, because whether it committed is unknown, and a transaction cut off mid-way is reported as failed. While the database is unreachable, requests fail closed with `503` and `Retry-After: 1`, nothing is admitted or claimed, `GET /readyz` fails, and the log notes the outage at most every 10 seconds. Each later request tries to reconnect, so the process recovers by itself when the database returns. See [outages and failover](#outages-and-failover).
- **Fewer round trips.** Within a transaction, which holds the write lock, an identical read repeated before this transaction writes to that table returns the same rows. Canary answers such repeats from memory. Admission evaluates its policy twice, at gate and at claim, and this cut its database round trips from 52 to 30.

## Tests and evidence

- `CANARY_DATABASE_URL=... CANARY_DATABASE_SCHEMA=auto CANARY_ALLOW_DISPOSABLE_SCHEMA=1 npm test` runs the **whole suite** against PostgreSQL. In-memory test databases become disposable schemas. The CI `postgres` job does this on PostgreSQL 16, including the JavaScript and Python SDK suites and the quickstart.
  - [`test/multi-process.test.js`](../test/multi-process.test.js) then runs three Canary processes on one schema, as separate hosts would. They race on the same attempts, each attempt is claimed exactly once, and the exported chain verifies.
  - [`test/postgres.test.js`](../test/postgres.test.js) covers value decoding, reconnection, and transaction abort semantics. It also shows that the write lock excludes a second writer.
  - [`test/pg-tls.test.js`](../test/pg-tls.test.js) checks each TLS mode against a test server.
- Two tests exercise SQLite file recovery, and they are skipped on PostgreSQL.
- `CANARY_DATABASE_SCHEMA=auto` is for demos and tests only. Each process gets a fresh schema, dropped on close. A schema whose process exited without closing is removed by the next process that starts, once PostgreSQL has released the dead session's lock.

## Outages and failover

`npm run drill -- --disrupt "<command>"` rehearses a database outage. For example, the command can be `pg_ctlcluster 16 main restart -m fast`, `docker restart <container>`, or your managed service's failover command. The drill does the following:
1. It runs admissions from several Canary processes for a set time, sending each attempt to two processes at once.
2. It runs the disruptive command part-way through.
3. It reports in JSON and exits non-zero if any guarantee broke:
   - no attempt was claimed twice;
   - every success the client saw is in the journal;
   - every other answer was `409` or a fail-closed `5xx`;
   - the journal chain still verifies.

The report also gives the failure window in milliseconds and the slowest admission.

The CI `postgres` job restarts its PostgreSQL container under load with this drill on every change and keeps the report as a build artifact. [`test/storage-outage.test.js`](../test/storage-outage.test.js) cuts a Canary process off from the database through a proxy. It checks for `503` with `Retry-After`, no claims during the cut, and recovery in the same process. It also checks that a refused attempt can then be retried and is claimed exactly once. [`test/pg-wire.test.js`](../test/pg-wire.test.js) shows that a server that hangs up or never answers fails the connection promptly.

These local runs lasted 20 seconds each. They used 2 processes and 8 concurrent clients on PostgreSQL 16, with each attempt sent twice. The reports are in [`docs/benchmarks`](benchmarks/2026-12-22-outage-drill-restart.json):

| Disruption | Attempts | Admitted | Refused during outage | Failure window | Guarantees |
| --- | --- | --- | --- | --- | --- |
| Fast restart (`pg_ctlcluster … restart -m fast`) | 3,190 | 3,128 | 129 answers `503` | 0.16 s | all held |
| Stop, 3 s down, start | 5,469 | 2,504 | 5,934 answers `503` | 3.2 s | all held |

SDK clients see a `503` as an error with `status` 503. Retrying the same attempt is safe: it is claimed at most once. A managed failover's window depends on your provider. Run the drill against a staging copy of your deployment before relying on it.

## Performance

[Reference run](benchmarks/2026-12-22-container-4vcpu-postgres.json): 4 vCPU container, Node.js 22, PostgreSQL 16 on the same host over loopback, `synchronous_commit` on. All 2,000 concurrent admissions succeeded in every run.

| Processes | Sequential admission p50 / p95 / p99 | Gate then claim p50 / p99 | Concurrent p50 / p99 | Admissions per second |
| --- | --- | --- | --- | --- |
| 1 | 5.9 / 8.8 / 10.6 ms | 9.8 / 15.8 ms | 159 / 448 ms | 182 |
| 2 | 6.8 / 11.5 / 13.9 ms | 10.8 / 19.1 ms | 155 / 344 ms | 192 |
| 4 | 8.0 / 12.8 / 14.7 ms | 11.3 / 20.5 ms | 149 / 362 ms | 186 |

This is about one fifth of SQLite's throughput on the same machine (931 per second). Admission holds the global write lock for about 30 sequential statements, so throughput is bounded by statement round-trip time. Adding processes does not raise it. A database on another host adds its network round trip to every statement, so measure in your own topology. PostgreSQL buys availability and multi-host operation, not throughput.

## Backup and recovery

Use PostgreSQL's own tooling: continuous archiving with point-in-time recovery, or `pg_dump` of the workspace schema. The [SQLite recovery CLI](recovery.md) does not apply. After a restore, export evidence (`GET /api/evidence`) and verify it against a journal checkpoint held outside the database. See [evidence verification](evidence-verification.md). A restore loses claims made after the recovery point, so reconcile them with the tools' own records. Anyone who can write to the schema can alter state. The journal's hash chain and external checkpoints detect changes to recorded history; they do not prevent them.

## Limits

- **Throughput.** As above, about 190 admissions per second per workspace on the reference machine, whatever the process count. To scale out, give each workspace its own schema: each has its own write lock and chain.
- **High availability is PostgreSQL's.** Canary processes are stateless apart from the database and fail over freely. The database's availability comes from your PostgreSQL deployment, for example a managed service or a streaming replica with failover. Canary reconnects after a failover. A transaction in flight at that moment fails and is not retried.
- **Dialect coverage.** The translator covers the SQL Canary uses, not SQLite in general. A new query using an untranslated construct fails in the PostgreSQL CI job.
