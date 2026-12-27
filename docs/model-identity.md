# Model identity: is it still the model you approved?

A deployment is bound to a model by name, and [model assurance](model-assurance.md) records the reviews that approved it. A name does not prove what is running:

- **Open-weight models.** The files can be swapped, fine-tuned or tampered with while the name stays the same.
- **Closed-weight models behind an API.** The provider can change what serves an alias, such as a "latest" name, or roll out a new build.

Model identity checks what is actually running and, if you choose, refuses actions when it is not the approved model.

## How it works

| | Open weights (`open_weights`) | Hosted API (`hosted_api`) |
| --- | --- | --- |
| The operator registers | The digest of the approved weights, from `fingerprintWeights` / `fingerprint_weights` | The exact model ID that was reviewed, never an alias |
| The serving stack or harness attests | The digest of the weights it actually loaded, at start and on a schedule | The model ID each API response reports, and the build fingerprint where the API returns one |
| A mismatch means | Different weights are loaded | The provider served a different model |

The weights digest is one SHA-256 over the sorted per-file digests, in the format `sha256sum` prints (`<sha256>  <path>` per line, sorted by the UTF-8 bytes of the path). Both SDKs compute the same value. You can reproduce it with standard tools:

```bash
cd weights && find . -type f | sed 's|^\./||' | LC_ALL=C sort | while read f; do printf '%s  %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$f"; done | sha256sum
```

With mode `required`, the `model_identity` admission check denies an action unless the latest attestation:
- is for the current identity version;
- matches the approved model;
- is younger than `maxAgeMinutes` (default 60).

With mode `observe`, the result appears in each decision's explanation and in monitoring, but nothing is blocked. Start there.

## Set it up

Fingerprint the approved weights and register them:

```js
import { fingerprintWeights } from 'canary-assurance-sdk';
const { digest, fileCount } = await fingerprintWeights('/models/support-7b');
```

```bash
curl -X POST "$CANARY/api/model-identity" -H "Authorization: Bearer $OPERATOR_KEY" -H 'Content-Type: application/json' \
  -d '{"deployment":"support-prod","kind":"open_weights","digest":"<digest>","fileCount":4,"mode":"required","maxAgeMinutes":60,"reference":"Model review MR-12","expectedVersion":0}'
```

In the serving stack, attest at start and then on a timer shorter than `maxAgeMinutes`:

```python
from canary_assurance import fingerprint_weights
client.attest_model(f"boot-{host}-{started}", "support-prod", digest=fingerprint_weights("/models/support-7b").digest)
```

For a hosted API, register the exact model ID (`"kind":"hosted_api","model":"provider-model-2026-01-15"`), and attest from the responses your harness already receives:

```js
await canary.attestModel({ id: response.id, deployment, model: response.model, providerFingerprint: response.system_fingerprint });
```

Each attestation ID is recorded once, so reusing an ID with different content is refused. A new identity version, for example after an approved fine-tune, needs a fresh attestation before actions resume.

## Monitoring

| Signal | Meaning |
| --- | --- |
| `model_identity_mismatch` (high) | The latest attestation does not match the approved model. |
| `model_identity_stale` (medium) | The identity is required, and there is no current matching attestation, so actions are being denied. |
| `model_fingerprint_changed` (low) | A hosted model reported more than one build fingerprint in the last day, under the same model ID. |

`GET /api/model-identity?deployment=…` shows the identity, its current status and recent attestations. Identity changes fall under [two-person control changes](change-control.md) and are journaled with every attestation.

## Limits

- **Attestations are reported by your own serving stack.** A compromised serving host can attest a digest it did not load. Run the attesting code separately from the model process where you can. A hardware-rooted quote, such as one from a confidential-computing enclave, is not supported yet.
- **A hosted API reports its own model ID.** Canary checks that the provider says it served the approved model. It cannot see inside the provider. Build fingerprints catch some silent changes, and the behaviour reviews in model assurance catch others.
- **The digest covers files, not runtime settings.** Quantization applied at load time, adapters loaded from elsewhere and the system prompt are not in it. Fingerprint the directory you actually load from, adapters included.
