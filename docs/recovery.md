# SQLite backup and recovery rehearsal

Canary's recovery command creates a consistent, standalone SQLite snapshot with the SQLite backup API. It includes committed data still in the source write-ahead log. It checks SQLite integrity, foreign keys, and the Canary journal hash chain. An independently trusted checkpoint confirms the journal prefix through the checkpoint sequence.

Run the command with Node.js 24 or later and filesystem access to the database. For Compose, run the script inside a container that mounts the database and an approved backup destination. Use a destination filesystem that supports hard links and file and directory synchronization. The command publishes a checked snapshot atomically to a new path with owner-only file permissions. Use a private directory and preserve those permissions when transferring the backup.

## Back up and verify

```sh
npm run recovery -- backup /data/canary.sqlite /backup/canary-001.sqlite --checkpoint /trusted/checkpoint.json
npm run recovery -- verify /backup/canary-001.sqlite --checkpoint /trusted/checkpoint.json
```

Verification reports the record count, the sequence covered by the supplied checkpoint, and the snapshot's terminal checkpoint. Backup and verify can run without a checkpoint for a consistency check. Save trusted checkpoints independently from the database and its backups. [Evidence checkpoint format](evidence-verification.md)

## Restore to a new path

1. Pause the affected workflows upstream and preserve the current database and logs. Capture any gate decisions, execution claims, and outcomes issued after the backup.
2. Restore into a dedicated directory and compare against an independently trusted checkpoint for the same Canary instance.

   ```sh
   npm run recovery -- restore /backup/canary-001.sqlite /rehearsal/canary.sqlite --checkpoint /trusted/checkpoint.json
   ```

3. Start the intended Canary release against the new path in isolation. Check readiness, confirm the expected policies and incidents, and export the journal for a second check.
4. Reconcile admissions and reported outcomes from after the snapshot before deciding whether execution can resume. The application uses the restored copy after the operator explicitly updates its database path.

A restore requires a trusted checkpoint. Backup and restore reject an existing destination or its SQLite sidecars. SQLite checks assess database structure and relations, and journal verification assesses the recorded evidence chain. Protect the backup bytes separately with authenticated storage and an independently recorded artifact digest. Keep production traffic paused until the recovered state is reviewed.
