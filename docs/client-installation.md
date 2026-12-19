# Client installation and acceptance

The sandbox acceptance check exercises a synthetic action and writes test records. Run it in a new sandbox. Use a private host with Docker Engine and Compose v2 for the container path, or Node.js 24 or newer for native installation and the client check.

## Download and verify

Download all four files from the [RC 2 release](https://github.com/bijit-ghosh/Canary/releases/tag/v1.3.0-rc.2) into the same directory.

```sh
sha256sum -c SHA256SUMS
tar -xzf canary-deploy-1.3.0-rc.2.tar.gz
tar -xzf canary-assurance-1.3.0-rc.2.tgz
```

Keep the Node `package/` and Compose source directories as siblings. Keep the release manifest with the packages.

## Start one installation

**Docker Compose.** In the extracted `canary-deploy-1.3.0-rc.2/` directory, copy `.env.example` to `.env`. Supply distinct operator, verifier, ingest, and auditor credentials from your secret manager. The auditor credential is required for acceptance. Keep this file private.

```sh
docker compose config --quiet
docker compose up --build --wait
docker compose ps
curl -fsS http://127.0.0.1:3000/healthz
```

Set `CANARY_PUBLISH_PORT` in `.env` if port 3000 is occupied and use the same published port in the health URL. Compose binds the dashboard to host loopback. Open the local URL on that host and sign in with the operator credential.

**Native Node.** In the extracted `package/` directory, export the same four role keys from your secret manager. Configure a writable SQLite path and run:

```sh
CANARY_DEMO=0 HOST=127.0.0.1 PORT=3000 CANARY_DB="$PWD/canary.sqlite" npm start
```

The package has no dependencies to install. Use a separate adapter project for the SDK with `npm install /path/to/canary-assurance-1.3.0-rc.2.tgz`.

## Accept the installation

From the extracted `package/` directory, export the four role keys and set `CANARY_URL` to the listening service URL. Use a new private evidence directory for each run.

```sh
mkdir -m 700 acceptance-evidence
node examples/client-install-check.js acceptance-evidence
node scripts/verify-evidence.js acceptance-evidence/journal.json \
  --checkpoint acceptance-evidence/checkpoint.json
```

Expect four PASS lines and a verified journal checkpoint. The check covers health, dashboard HTML, role separation, a denied action with missing review evidence, an allowed action after independent review, a refused second claim, a linked decision trace, and evidence export.

For Compose, run `docker compose restart canary` and wait for `docker compose ps` to show healthy again. Verify that the dashboard and journal still contain the acceptance records. The database resides in the Compose named volume.

## Rehearse recovery

From the Compose source directory, keep a trusted checkpoint available independently of the database. To exercise the local procedure, copy the acceptance checkpoint into the sandbox container for the backup check, create a consistent SQLite snapshot, and take the snapshot out of the container.

```sh
docker compose cp ../package/acceptance-evidence/checkpoint.json canary:/data/acceptance-checkpoint.json
docker compose exec -T canary node scripts/database-recovery.js backup \
  /data/canary.sqlite /data/acceptance-backup.sqlite --checkpoint /data/acceptance-checkpoint.json
docker compose cp canary:/data/acceptance-backup.sqlite ../package/acceptance-evidence/backup.sqlite
```

From `package/`, restore to a new file and verify it.

```sh
node scripts/database-recovery.js restore acceptance-evidence/backup.sqlite \
  acceptance-evidence/restored.sqlite --checkpoint acceptance-evidence/checkpoint.json
node scripts/database-recovery.js verify acceptance-evidence/restored.sqlite \
  --checkpoint acceptance-evidence/checkpoint.json
```

For native recovery, use the same backup command directly against the configured SQLite path. Use a separate process and port when starting a restored copy. For an enterprise rollout, qualify ingress, credential lifecycle, vendor connectivity, retention, recovery times, and workload capacity in the target environment.
