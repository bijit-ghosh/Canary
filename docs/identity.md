# Named service credentials

Canary can assign separate credentials to workflow adapters, operators, independent verifiers, and auditors. Each named credential has one role and an explicit HTTP route allowlist. Both the allowlist and the service's role checks must authorize the request.

For issuer-signed workload tokens, see [OIDC workload federation](oidc.md). For people, see [SCIM provisioning and single sign-on](sso.md).

## Provision

1. Generate a distinct random bearer token for each principal. Use at least 24 characters and generate it with a cryptographic random generator.
2. Store the token in the caller's secret manager. Compute the lowercase hexadecimal SHA-256 fingerprint of its exact bytes and store that fingerprint in the server's credentials file.
3. Set `CANARY_CREDENTIALS_FILE` to a readable version 1 JSON file. For containers, mount the file read-only and set the variable to its path inside the container. The Canary runtime user must be able to read it. Restart Canary to load changes.

The following is a shape example. Supply your generated fingerprint for each principal and include an active credential for each of `ingest`, `operator`, and `verifier` through named entries, existing role keys, or both.

```json
{
  "version": 1,
  "principals": [
    {
      "id": "payments-adapter",
      "role": "ingest",
      "keySha256": "<64 lowercase hexadecimal characters>",
      "deployments": ["payments-sandbox"],
      "allow": [
        "POST /api/gates",
        "POST /api/claims",
        "POST /api/events",
        "GET /api/gates/*"
      ],
      "expiresAt": "2027-12-31T23:59:59.000Z"
    }
  ]
}
```

| Field | Contract |
| --- | --- |
| `id` | Unique stable identifier with up to 64 ASCII letters, numbers, periods, dashes, or underscores. Start with a letter or number. |
| `role` | `operator`, `verifier`, `ingest`, or `auditor` |
| `keySha256` | SHA-256 fingerprint of the bearer token. Each token must be unique across both credential types. |
| `allow` | Required nonempty list of `GET /api/…` or `POST /api/…` routes. A whole-segment `*` matches one nonempty URL path segment. |
| `deployments` | Optional nonempty list of exact permitted deployment IDs for an ingestion principal. |
| `expiresAt` | Optional canonical UTC ISO timestamp with millisecond precision. Expired credentials are rejected. |

The route allowlist scopes API operations. Give dashboard users `GET /api/dashboard` plus the exact routes their job requires. For example, an auditor can be limited to `GET /api/evidence` and an evaluation job to `POST /api/validations`.

## Scope an ingestion adapter to deployments

Set `deployments` for a named `ingest` principal that should act on a fixed set of deployments. Gate creation requires an authorized registered deployment. Gate status and claims are checked against the deployment bound to the stored gate. An outcome report must identify its deployment and reconcile with a stored gate or existing event. If both records exist, they must agree. An ingestion credential scoped this way receives the same rejection for an unbound action ID as for an action outside its scope.

A named ingestion principal without `deployments`, or an existing shared ingestion key, retains workspace-wide ingestion access. Operator, verifier, and auditor keys use role and route permissions. Provision separate instances for full data isolation between workspaces.

## Advisor and researcher credentials

The optional `advisor` role (`CANARY_ADVISOR_KEY` or a named principal) can submit [advisory risk assessments](assurance-modes.md) and nothing else that changes admission. The optional `researcher` role (`CANARY_RESEARCHER_KEY` or a named principal) can register and report [interpretability experiments](interpretability.md), and nothing else. Named `advisor` and `researcher` principals, like `ingest` principals, can carry `deployments`. Neither role can export evidence or read the dashboard.

## Gateway principals and claim binding

Mark a named ingest principal with `"gateway": true` when only a credential-holding gateway uses it. A deployment whose assurance profile sets `executionPath: gateway` accepts gates and claims only from such principals. Each gate records its caller. A gate requested by a named principal can be claimed only by the same principal.

## Protect Canary's own API

Canary guards its own API against key guessing, floods and a valid key being explored.

- **Failed sign-ins.** After `CANARY_AUTH_FAILURE_LIMIT` failed authentications (20 by default) from one source address within `CANARY_ACCESS_WINDOW_SECONDS` (600), every request from that source gets `429` with `Retry-After`, even one with a valid key, until the failures age out. Other sources are unaffected. An `auth_failures` signal names the source.
- **Request rate.** Set `CANARY_RATE_LIMIT_PER_MINUTE` to cap each credential. Over the cap, requests get `429` with `Retry-After`, and a `rate_limited` signal names the credential. Each credential has its own budget, so a noisy integration does not starve operators.
- **Scope probing.** A credential refused `CANARY_DENIAL_ALERT_THRESHOLD` times (10) within the window for routes or deployments outside its scope raises a high-priority `access_denials` signal. Treat it as a misconfigured integration or a stolen key until shown otherwise, and rotate the key if in doubt.
- **Behind a proxy.** Set `CANARY_TRUST_PROXY=1` only when exactly one trusted reverse proxy sets `X-Forwarded-For`. Canary then uses the last address in that header, the one the proxy saw. Without it, the header is ignored, so clients cannot pick their own source address.

Every refusal is counted in `canary_access_refusals_total` by reason: `auth_failure`, `auth_throttled`, `rate_limited` or `forbidden`.

**Across servers.** The counters live in Canary's database, so every process on a workspace shares them: failed sign-ins spread over several servers behind a load balancer add up to one limit, and one credential's rate is shared. Increments are atomic, so concurrent servers cannot both slip under a limit. Counts are sliding-window estimates: this window's count plus the share of the previous one that still overlaps. Counter rows are pruned after two windows and never journaled, so failed requests cannot grow the evidence. Set `CANARY_ACCESS_STORE=memory` to keep counters in each process instead. On SQLite the counters cost one indexed read per request, which made no measurable difference to admission latency or throughput in local benchmarks.

## Rotate or revoke

Named credentials and existing `CANARY_*_KEY` settings can coexist during rollout. Set `CANARY_REQUIRE_NAMED_CREDENTIALS=1` to refuse shared role keys outside demo mode once every caller has a named principal.

Canary re-reads `CANARY_CREDENTIALS_FILE` on `SIGHUP`, and also every `CANARY_CREDENTIALS_RELOAD_SECONDS` when that variable is set and the file's modification time has changed. A reload takes effect only if the whole file validates and still provides an active ingest, operator and verifier credential. Otherwise Canary logs the error and keeps the previous set, so confirm each rotation or revocation in the log. Without a reload, restart Canary to apply changes. After rotation, verify that the old key is rejected and the replacement works. Remove a named credential and reload to revoke it ahead of its expiry. Reusing the same principal ID for a legitimate key rotation preserves audit attribution.

New journal entries generated by a named credential use `role:id` in the existing `actor` field. Entries attributed to existing shared keys retain the role alone. The journal and evidence verifier keep the same format. Track the mapping between each named credential and its owner in your access-management process.
