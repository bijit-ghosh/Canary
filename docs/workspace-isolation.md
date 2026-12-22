# Isolated enterprise workspaces

Canary can run separate workspace instances on one controlled host, with a distinct SQLite volume, Compose network, loopback listener, and credential configuration for each workspace. This gives enterprise teams a deployment-level isolation pattern and a way to separate pilots or environments.

Create one permissions-restricted environment file per workspace with unique operator, verifier, and ingestion keys. Build the generated manifest from the repository root so each service can use the checked-in Dockerfile and its relative paths.

```json
[
  {"name": "sandbox-a", "port": 4110, "envFile": "./sandbox-a.env"},
  {"name": "sandbox-b", "port": 4111, "envFile": "./sandbox-b.env"}
]
```

```sh
node scripts/workspace-compose.js workspaces.json > compose.workspaces.json
docker compose -f compose.workspaces.json config --quiet
docker compose -f compose.workspaces.json up --build -d
```

Publish each application through the appropriate private ingress. Keep environment files and generated manifests containing internal paths out of the repository. Make and verify backups and checkpoints separately per workspace with the [recovery tooling](recovery.md). Exercise workload separation, failover, and recovery against your enterprise’s infrastructure.

With SQLite, each service is a single-host deployment. Networks and volumes provide separate service boundaries on one host. With [PostgreSQL storage](postgres.md), give each workspace its own schema or database: each then has its own write lock and journal chain, and its processes can run on several hosts. Multi-region deployment and failover of the database itself remain your PostgreSQL deployment's responsibility and need independent validation.
