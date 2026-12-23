# Verify a release

Every tagged release is built by [`.github/workflows/release.yml`](../.github/workflows/release.yml) from one commit. It publishes these files to the GitHub release:

| File | What it is |
| --- | --- |
| `canary-assurance-VERSION.tgz` | Service package (Node.js) |
| `canary-deploy-VERSION.tar.gz` | Source bundle for container and native deployment |
| `canary-assurance-sdk-VERSION.tgz` | JavaScript SDK package |
| `canary_assurance-VERSION-py3-none-any.whl`, `canary_assurance-VERSION.tar.gz` | Python SDK |
| `*.cdx.json` | CycloneDX 1.5 SBOM for each artifact, with its SHA-256 and source commit |
| `RELEASE`, `SHA256SUMS` | Version, source commit, and checksums of every file |

The container image is published to `ghcr.io/bijit-ghosh/canary:VERSION` with build provenance.

## 1. Check the checksums

```bash
sha256sum -c SHA256SUMS
```

## 2. Verify the signed build provenance

Each file in `SHA256SUMS` has a Sigstore-signed SLSA provenance attestation. It records the repository, workflow, commit and runner that built it. Verify it with the GitHub CLI:

```bash
gh attestation verify canary-assurance-sdk-VERSION.tgz --repo bijit-ghosh/Canary
```

```bash
gh attestation verify oci://ghcr.io/bijit-ghosh/canary:VERSION --repo bijit-ghosh/Canary
```

To require that the file came from the release workflow on a tag, add `--signer-workflow bijit-ghosh/Canary/.github/workflows/release.yml` and `--source-ref refs/tags/vVERSION`.

## 3. Verify the SBOM attestation

```bash
gh attestation verify canary-assurance-VERSION.tgz --repo bijit-ghosh/Canary --predicate-type https://cyclonedx.org/bom
```

The SBOM lists the runtime the artifact needs and the optional framework integrations you may install beside it. Canary and its SDKs have no runtime package dependencies. `scripts/sbom.js` refuses to write an SBOM if that changes, so the claim cannot silently become false.

## 4. Keep checking after install

The service package and container image include `release-manifest.json`: the SHA-256 of every file the service runs. Canary hashes its files at startup and every 15 minutes. Any file changed, missing or added raises a critical `install_modified` signal. Set `CANARY_REQUIRE_INTACT_INSTALL=1` to refuse to start instead.

Each time Canary starts from a different manifest, it journals `service.install` with the version, source commit and manifest digest. The evidence chain therefore lists every install Canary ran from. The check cannot catch an attacker who rewrites the manifest as well. For that, compare the journaled digest with the manifest in the attested package, or verify the image digest.

## Registry packages

- **npm.** `canary-assurance-sdk` is published with npm provenance through trusted publishing. Check it with `npm audit signatures` in a project that installs it.
- **PyPI.** `canary-assurance` is published through trusted publishing, which attaches PyPI attestations to each file.

Neither registry uses a long-lived token. The maintainers must register the trusted publishers and create the protected `release` environment before the first publish.

## Reproduce an SBOM

The SBOM is deterministic. For a downloaded artifact and its source commit, this produces the same file:

```bash
node scripts/sbom.js sdk-js canary-assurance-sdk-VERSION.tgz --source COMMIT
```
