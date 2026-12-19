# Signed validation evidence

Pin the public key of an independent evaluation producer to a deployment. Canary checks the producer's Ed25519 signature in addition to the verifier's API authorization. A signature covers the deployment, policy version, check, verdict, evidence reference, key identifier, timestamp, and nonce.

Set the server's `CANARY_VALIDATION_ATTESTATION` environment variable to a JSON object keyed by deployment ID. Each entry contains a `keys` object mapping stable IDs to PEM-encoded Ed25519 public keys, plus an optional `maxAgeSeconds` from 1 to 3600. The default is 300 seconds.

```json
{
  "payment-pilot": {
    "maxAgeSeconds": 300,
    "keys": { "release-evaluator": "-----BEGIN PUBLIC KEY-----\n<public key bytes>\n-----END PUBLIC KEY-----" }
  }
}
```

Once a deployment is configured, its signed-evidence requirement persists in SQLite. Include the pinned public keys in the service configuration when restoring or restarting. A missing rule, missing key, or changed key fingerprint makes prior evidence ineligible for that deployment. During rotation, add the new key under a distinct ID, collect current signed evidence for each required check, and then remove the retired key. Keep the private key with the evaluation producer.

## Sign and submit

A producer creates a fresh nonce and a UTC timestamp with milliseconds. The Canary runtime permits up to 30 seconds of future clock skew. Use the Node subpath below or sign the same byte representation with the producer's approved tooling.

When the body includes structured `evaluation` metadata ([assurance modes](assurance-modes.md#evaluation-evidence)), `validationSigningBytes` produces `canary.validation.v2` bytes. These also cover the normalized suite, dataset digest, held-out flag, metric, score, threshold, direction, uncertainty and artifact digest. Without `evaluation`, the v1 bytes are unchanged.

```js
import { randomUUID, sign } from 'node:crypto';
import { validationSigningBytes } from 'canary-assurance/validation-attestation';

const body = {
  deployment: 'payment-pilot',
  version: 1,
  check: 'capability',
  verdict: 'pass',
  evidence: 'evaluation-run:2026-12-17-001',
};
const envelope = {
  keyId: 'release-evaluator',
  issuedAt: new Date().toISOString(),
  nonce: randomUUID(),
};
const signature = sign(null, validationSigningBytes(body, envelope), privateKey).toString('base64url');
// Submit { ...body, attestation: { ...envelope, signature } } to POST /api/validations.
```

The payload is a UTF-8 compact JSON array in this order: `"canary.validation.v1"`, deployment, integer policy version, check, verdict, evidence, key ID, timestamp, nonce. Trim the deployment, check, verdict, and evidence strings before serializing. Encode the 64-byte signature as unpadded base64url. Generate a new nonce when preparing a new submission. A valid signature with a previously accepted nonce returns a conflict. The replay record and validation are committed together.

The readiness evaluator checks pin eligibility whenever it checks evidence for a protected deployment. Evidence admission, policy simulation, execution claims, and recovery from incidents use this readiness check. Freshness at intake uses `maxAgeSeconds`. Continued eligibility follows the deployment's regular validation expiration and current key pins. The journal records the evaluated result and associated attestation with the accepted key fingerprint.
