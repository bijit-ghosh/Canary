# Performance and scaling

`npm run bench` measures admission latency and throughput against a file-backed SQLite database in WAL mode or, with `CANARY_DATABASE_URL` set, against [PostgreSQL](postgres.md#performance). It starts one or more Canary processes and prints a JSON report (`canary-benchmark.v1`):

```bash
npm run bench -- --processes 1,4 --requests 2000 --concurrency 32 --report bench.json
```

The numbers describe the machine that ran the benchmark. Rerun it on your target hardware, with your network and proxy in the path, before you set latency objectives.

## Reference run

The [report](benchmarks/2026-12-22-container-4vcpu.json) was recorded on 2026-12-22 on a 4 vCPU cloud container with Node.js 22. It uses loopback HTTP and demo credentials. "Sequential" sends one request at a time, so latency excludes queueing. "Concurrent" uses 32 clients spread over the processes.

| Processes | Sequential admission p50 / p95 / p99 | Gate then claim p50 / p99 | Concurrent p50 / p99 | Admissions per second |
| --- | --- | --- | --- | --- |
| 1 | 1.31 / 1.81 / 2.45 ms | 2.07 / 4.00 ms | 32.2 / 70.4 ms | 931 |
| 2 | 1.50 / 1.84 / 3.20 ms | 2.03 / 4.75 ms | 16.2 / 643.8 ms | 892 |
| 4 | 1.52 / 1.96 / 2.75 ms | 1.99 / 3.86 ms | 10.6 / 649.1 ms | 812 |

All 2,000 concurrent admissions succeeded in every run. Each admission is one serialized transaction that checks policy, validation freshness, controls, the agent run and approvals, then writes the gate, the claim, a receipt and hash-chained journal entries.

The reference run includes a bounded cache of prepared statements. Before it, the same container measured 583 admissions per second and a 1.85 ms sequential p50 on one process.

## Large databases

Measured on 2026-12-24 with 100,000 synthetic actions (279,000 journal entries, a 1 GB SQLite file) on a 4 vCPU container with Node.js 22, one process, and one client that sends admission requests back to back during the export:

| Measure | Before | After |
| --- | --- | --- |
| Slowest admission request during an evidence export (about 500 MB) | 5,962 ms | 11 to 97 ms over six runs |
| Peak server memory, with the export and dashboard | 1,740 MB | 134 to 152 MB |
| `GET /api/dashboard`, median | 1,741 ms | 114 ms |
| `GET /api/monitoring`, median | 851 ms | 32 ms |
| `GET /api/metrics?days=30`, median | 949 ms | 82 ms |

The admission requests in this run named an unregistered deployment, so each was a recorded denial. The [export](evidence-verification.md#large-journals) is read in pages, with other requests answered in between. The dashboard is still one uninterrupted read that grows with the number of recorded actions. It uses reporting indexes that an existing database builds once, at its first start on a new version; building them for this database took about a second. They add writes to each admission. In three alternating `npm run bench` runs, sequential p50 went from 2.26–2.37 ms to 2.32–2.41 ms, and concurrent throughput averaged 6% lower, within the spread between runs.

On PostgreSQL 16 with a similar 100,000 actions, the dashboard median went from 1,673 ms to 693 ms.

## Several processes

Several processes can share one database file on one host. Writes serialize through SQLite's single writer, each admission runs in a `BEGIN IMMEDIATE` transaction, and the journal keeps one hash chain. [`test/multi-process.test.js`](../test/multi-process.test.js) races three processes on the same attempts. It checks that each attempt is claimed exactly once and that the exported chain verifies.

More processes do **not** raise throughput, because SQLite allows one writer. Lock waits make the tail much worse: p99 rose from 70 ms to about 650 ms under concurrency. Use several processes to survive a process crash or restart, not to scale. One process behind a supervisor is the recommended default.

## Rolling restarts

`GET /readyz` returns 200 while the process accepts work and 503 once it starts draining. On SIGTERM or SIGINT, Canary:

1. stops accepting connections;
2. lets requests in flight finish, for up to `CANARY_SHUTDOWN_GRACE_MS` (default 10,000);
3. flushes trace spans;
4. closes the database and exits with status 0.

With two processes behind a load balancer that checks `/readyz`, restart them one at a time. `GET /healthz` remains a liveness check.

## Limits and next steps

- **One host with SQLite.** SQLite in WAL mode needs a local disk and cannot be shared across hosts. Network file systems are not supported. For processes on several hosts, use [PostgreSQL storage](postgres.md).
- **Write ceiling.** Throughput is bounded by one writer per workspace. With SQLite on this container that is about 900 admissions per second. With PostgreSQL on the same machine it is about 190, because every statement is a network round trip while the write lock is held. PostgreSQL buys multi-host availability, not throughput.
- **Scale by workspace.** Separate [workspaces](workspace-isolation.md) have separate databases or schemas, and so separate write locks and journal chains.
