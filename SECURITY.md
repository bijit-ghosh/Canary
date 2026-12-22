# Security

## Access and evidence

Canary is a single-workspace service. Operator, verifier, and ingestion keys are separate bearer credentials with route-level permissions. Deployments can assign [named route-scoped credentials](docs/identity.md) with expiry and journal attribution. Deployments can set a separate auditor key for journal export only. Protect it as access to the full audit journal. Journal entries identify roles. Keep the verifier credential with independent reviewers and evaluation jobs, and keep the ingestion credential in trusted integration code.

Use HTTPS for live access, a private network or trusted ingress, and a durable restricted database volume. Keep secrets, prompt contents, and personal data out of event fields and evidence notes where possible. Link sensitive evaluation materials from an access-controlled evidence store. Restrict and protect journal exports and backups.

The workflow is responsible for enforcing a fresh single-use claim against the exact action bytes at the side-effect boundary. Canary assesses supplied runtime metadata, validation verdicts, and reported outcomes. Hold upstream execution when Canary is unavailable or a decision is uncertain.

## Threat model and releases

The [threat model](docs/threat-model.md) lists the assets, trust boundaries, defences, the tests that exercise them, and the residual risks. Tagged releases carry checksums, CycloneDX SBOMs, and Sigstore-signed build provenance and SBOM attestations. See [release verification](docs/release-verification.md).

## Supported versions

Security fixes are made on the latest release line. Upgrade to the newest release before reporting an issue, if you can.

## Report a vulnerability

Report security issues privately to the repository maintainers. If private vulnerability reporting is enabled, use [GitHub’s vulnerability reporting form](https://github.com/bijit-ghosh/Canary/security/advisories/new). Include the affected commit, the impact, and enough detail to reproduce the issue in a local test installation. Remove credentials and sensitive evidence before sending.
