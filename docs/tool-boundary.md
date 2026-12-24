# Exclusive tool boundary

Canary admits actions, but it cannot see network paths. If an agent can reach a tool directly with a working credential, it can skip Canary. Two mechanisms close and test that gap: signed claim receipts that the tool verifies, and a boundary probe run from where the agent runs.

## Claim receipts

Every execution claim from `POST /api/claims` or `POST /api/admissions` carries a `receipt`. It is an Ed25519 signature over the attempt ID, deployment, action, the SHA-256 of the exact action bytes, and the claim's issue and expiry times:

```text
canary-receipt.v1.<base64url payload JSON>.<base64url signature>
```

The signature covers `canary-receipt.v1.` followed by the payload part. `GET /api/receipts/keys` publishes the public keys with their key IDs and needs no credential.

The governed runtime passes the receipt to `dispatch`. Governed tools receive it as `context.receipt` in JavaScript, or as a `receipt=` keyword in Python when the tool function declares one. The [tool gateway](tool-gateway.md) forwards it as the `Canary-Receipt` header.

### Verify at the tool

```js
import { checkRequestReceipt, createReceiptVerifier, fetchReceiptKeys } from 'canary-assurance-sdk/receipts';

const verify = createReceiptVerifier({ keys: await fetchReceiptKeys(CANARY_URL), deployment: 'support-assistant',
  actions: ['create-draft'] });

// For each request: the exact body bytes and headers.
const check = checkRequestReceipt(verify, request.headers, body);
if (!check.ok) return reply(check.status, { error: check.reason });
```

Python tools use the same checks, with the `receipts` extra (`pip install "canary-assurance[receipts]"`):

```python
from canary_assurance.receipts import check_request_receipt, create_receipt_verifier, fetch_receipt_keys

verify = create_receipt_verifier(fetch_receipt_keys(CANARY_URL), deployment="support-assistant", actions=["create-draft"])
check = check_request_receipt(verify, request.headers, body)
if not check["ok"]:
    return reply(check["status"], {"error": check["reason"]})
```

The verifier refuses a receipt when any of these hold:

- the signature is from an unpublished key, or is invalid;
- the body differs by one byte;
- the deployment or action is outside the configured list;
- it has expired, allowing two seconds of clock skew by default;
- it was already used.

The default replay store is in memory and per process. When several instances serve one tool, share the store, or a receipt used on one instance could be accepted again on another. `createSharedReplayStore` wraps any atomic "set if absent, with expiry" operation, and the verifier it builds is async:

```js
import { createSharedReplayStore } from 'canary-assurance-sdk/receipts';

const replayStore = createSharedReplayStore({
  setIfAbsent: async (key, ttlMs) => (await redis.set(key, '1', { NX: true, PX: ttlMs })) === 'OK',
});
const verify = createReceiptVerifier({ keys, deployment: 'support-assistant', replayStore });
const check = await checkRequestReceipt(verify, request.headers, body);
```

A PostgreSQL `INSERT ... ON CONFLICT DO NOTHING` or a DynamoDB conditional put works the same way. In Python, pass `SharedReplayStore(set_if_absent)` as `replay_store`; it stays synchronous.

No shared store of your own? Let Canary redeem each receipt. `createCanaryReplayStore` posts every accepted receipt to `POST /api/receipts/redeem` with an ingest key. Canary checks that it signed the receipt and that the receipt has not expired, then records its ID once for every instance of every tool. A second redemption gets `409`, and the verifier refuses the call. Each redemption is journaled as `receipt.redeemed`, so evidence shows which receipt was used, for which deployment and action. If Canary cannot be reached, the receipt is refused, not accepted unrecorded.

```js
import { createCanaryReplayStore } from 'canary-assurance-sdk/receipts';

const verify = createReceiptVerifier({ keys, deployment: 'support-assistant',
  replayStore: createCanaryReplayStore({ baseUrl: CANARY_URL, key: process.env.CANARY_TOOL_KEY }) });
```

In Python, pass `replay_store=CanaryReplayStore(CANARY_URL, key)`. A deployment-scoped ingest key can redeem only receipts for its deployments. Redemption adds one round trip to Canary per tool call. On one machine with file-backed SQLite, over 1,000 calls, verification with redemption took 1.95 ms at the median and 3.0 ms at the 95th percentile, against 0.22 ms for local verification. A network hop between the tool and Canary adds its own latency. [`examples/receipt-verified-tool.js`](../examples/receipt-verified-tool.js) is a complete reference endpoint.

Receipts expire with the claim, within five seconds, so verify on arrival and do not queue receipts for later.

### Keys

Set `CANARY_RECEIPT_KEY_FILE` to a PKCS #8 PEM Ed25519 private key held outside the database. Without it, Canary generates a key on first start and stores it in its database, so database backups contain it. To rotate, publish the retired public key through `CANARY_RECEIPT_PREVIOUS_KEYS_FILE` (concatenated SPKI PEM) until its last receipts have expired. The same applies when you move from the generated key to a key file: Canary stops publishing the generated key at once, because database backups hold its private half. To keep verifying the last receipts it signed, save its public key from `GET /api/receipts/keys` first and list it as a previous key. Canary raises a `receipt_key_age` signal when the signing key is older than `CANARY_RECEIPT_KEY_MAX_AGE_DAYS`, 90 by default. With a key file, its age is the file's last modification time.

## Boundary probe

Run the probe from the agent's own environment, with the network access and credentials the agent actually has:

```bash
CANARY_PROBE_TOOL_URL=https://tools.internal.example/drafts CANARY_PROBE_TOOL_KEY=... npm run boundary:probe
```

It sends direct calls with no receipt, a malformed receipt, and a receipt signed by an unpublished key. If you pass a receipt that was already used through the gateway (`CANARY_PROBE_RECEIPT`, with its exact body in `CANARY_PROBE_RECEIPT_BODY`), it also sends a straight replay and a replay with changed bytes. Every attempt must be refused: a non-2xx response, or no route to the tool at all.

The script prints a JSON report with its SHA-256 and exits:

- `0` when every attempt was refused;
- `1` when a bypass was accepted;
- `2` when the configuration is incomplete.

Attach the report hash to an operational validation as evidence. Rerun the probe after network, credential or tool changes.

## What this does not prove

A passing probe shows the tested paths were refused at the time of the test. It does not enumerate every network path, and it does not cover tools that do not verify receipts. A tool that verifies receipts refuses unadmitted calls whatever the path. A tool that only checks a credential depends on keeping that credential away from the agent. The [coverage report](assurance-modes.md) lists the external assumptions that remain.
