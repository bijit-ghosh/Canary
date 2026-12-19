# Signed validation evidence

Require Ed25519 signatures on validation submissions from evaluator jobs. Configure `CANARY_VALIDATION_ATTESTATION` as a JSON object keyed by deployment. Each deployment contains a `keys` object mapping key IDs to Ed25519 public PEM values, plus an optional `maxAgeSeconds` (1–3600, default 300). Keep signing keys in evaluator-controlled secret storage. The verifier API credential and the signing key can be held and rotated separately.

```json
{
  "payments-pilot": {
    "maxAgeSeconds": 300,
    "keys": { "evaluator-1": "<Ed25519 SPKI public key PEM>" }
  }
}
```

Keep PEM newlines JSON-escaped when passing the configuration as an environment variable.

Submit the existing validation fields and an `attestation` object with `keyId`, canonical UTC `issuedAt` including milliseconds, a unique base64url-compatible `nonce` of 16–128 characters, and a base64url Ed25519 `signature`. Canary allows up to 30 seconds of forward clock skew. The signature covers the deployment, policy version, check, verdict, evidence reference, key ID, issuance time, and nonce. The pinned key fingerprint and signature are recorded in the journal. When the body includes structured `evaluation` metadata ([assurance modes](assurance-modes.md#evaluation-evidence)), `validationSigningBytes` produces `canary.validation.v2` bytes that also cover the normalized suite, dataset digest, held-out flag, metric, score, threshold, direction and uncertainty. Without `evaluation`, the v1 bytes are unchanged.

```js
import { randomUUID, sign } from 'node:crypto';
import { validationSigningBytes } from 'canary-assurance/validation-attestation';

const validation = {
  deployment: 'payments-pilot', version: 1,
  check: 'capability', verdict: 'pass', evidence: 'eval-run-42',
};
const envelope = { keyId: 'evaluator-1', issuedAt: new Date().toISOString(), nonce: randomUUID() };
const signature = sign(null, validationSigningBytes(validation, envelope), evaluatorPrivateKey).toString('base64url');
await verifierClient.submitValidation({ ...validation, attestation: { ...envelope, signature } });
```

On startup, Canary persists enrollment for each configured deployment. Existing unsigned validations become untrusted there. Removing a deployment’s key configuration leaves its admission blocked until valid pinned keys and trusted evidence are available. Replacing or removing a pin invalidates evidence tied to that pin. Other deployments continue to use the existing verifier-key submission path. Submit newly signed evidence after rotating keys. The deployment policy still determines how long an accepted validation supports admission.

[Identity and route scopes](identity.md) · [Architecture](architecture.md)
