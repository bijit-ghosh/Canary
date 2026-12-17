# Canary 0.2.0 · Regulated-sector pilot

Canary 0.2.0 adds starter controls and compliance mappings for banking, fintech, insurance, and cross-sector pilots. Operators can install one from the dashboard or API. Each installation starts paused in sandbox and requires independent validation, exact-action approval, and a single-use execution claim before the adapter dispatches.

This release also includes the compliance evidence register, the offline evidence verifier, the Node integration client, and the animated architecture.

## Download and verify

- [Node package](assets/canary-assurance-0.2.0.tgz) is the internal Node package. Requires Node.js 24 or later.
- [Docker Compose bundle](assets/canary-deploy-0.2.0.tar.gz) is the source deployment bundle with Dockerfile, Compose, environment template, and guides.
- [SHA256SUMS](assets/SHA256SUMS) verifies the bytes of both assets. Obtain the checksums from the [GitHub release](https://github.com/bijit-ghosh/Canary/releases/tag/v0.2.0) and run `sha256sum -c SHA256SUMS` with the downloaded files in the same directory.

For Docker Compose, extract the deployment bundle, enter its directory, copy `.env.example` to `.env`, and supply unique strong values for the operator, verifier, and ingestion keys. Then run `docker compose up --build -d`. See [deployment options](../../docs/packaging.md) and the [regulated-pilot guide](../../docs/regulated-pilot.md).

## Adoption scope

The release is designated for controlled pilots on a single instance and workspace. Live adoption for regulated use requires the institution’s independent review and evidence against its deployment controls. The sector baselines map example approval requirements to action controls and avoid jurisdiction-specific applicability claims.

[Architecture](../../docs/architecture.md) · [Integration API](../../docs/integration.md) · [Roadmap](../../ROADMAP.md)
