# Federate Canary workload identities

Workload JWTs issued by your identity provider can authenticate as named Canary principals. Canary validates tokens locally against a pinned public JWKS. The mapped principal’s role, HTTP route allowlist, and optional ingestion deployment scope govern access. Journal entries retain the existing `role:id` attribution.

## Configure the trust relationship

1. Configure a distinct audience for Canary in your issuer and grant it only to approved workloads. Record the exact issuer URL and issuer-assigned subject for each workload.
2. Obtain the public JWKS from the issuer through your trusted change-management process. Mount it with the Canary credentials configuration and protect the configuration’s integrity.
3. Set `CANARY_CREDENTIALS_FILE` to the configuration inside the application environment. For Docker Compose, mount the file read-only and ensure the service user can read it.
4. Supply an active ingest, operator, and verifier principal at startup. Federated principals, named token fingerprints, and legacy role keys can coexist. See [named credentials](identity.md).

```json
{
  "version": 1,
  "oidcIssuers": [
    {
      "issuer": "https://identity.example.com/tenant",
      "audience": "https://canary.example.com",
      "tokenType": "at+jwt",
      "jwks": {
        "keys": [
          {
            "kid": "workloads-2027-01",
            "kty": "RSA",
            "alg": "RS256",
            "use": "sig",
            "n": "<public RSA modulus from your issuer>",
            "e": "AQAB"
          }
        ]
      }
    }
  ],
  "principals": [
    {
      "id": "payments-adapter",
      "role": "ingest",
      "oidc": {
        "issuer": "https://identity.example.com/tenant",
        "subject": "service-account:payments:workflow"
      },
      "deployments": ["payments-sandbox"],
      "allow": [
        "POST /api/gates",
        "POST /api/claims",
        "POST /api/events",
        "GET /api/gates/*"
      ]
    }
  ]
}
```

For a federated principal, the issuer-and-subject mapping replaces the static `keySha256`. A configured issuer and subject identify exactly one Canary principal. Workloads obtain their JWT from the issuer and send it in the existing `Authorization: Bearer …` header. Use an HTTPS ingress and retain tokens only as long as the workload needs them.

## Token rules and rotation

| Area | Requirement |
| --- | --- |
| Signature | Compact, signed RS256 JWT using a pinned RSA public key between 2048 and 8192 bits with matching `kid`. Canary performs no outbound discovery or key retrieval. |
| Type | `at+jwt` is the default, accepting both `at+jwt` and `application/at+jwt`. An issuer explicitly configured with `JWT` uses that header type. Give that profile a dedicated audience for its workload tokens. |
| Issuer and subject | Exact configured strings. Assign roles and scopes in Canary’s configuration. |
| Audience | One exact Canary audience, as a string or a one-element array. |
| Time | An unexpired numeric `exp` claim is required. When present, numeric `nbf` and `iat` may not be in the future. Keep the issuer and Canary clocks synchronized. |
| Rotation | Update the trusted pinned key set and restart Canary. During planned rotation you can pin both public keys with distinct IDs, then remove the retiring key after its tokens expire. |

Use short token lifetimes. To revoke a subject ahead of expiry, remove its principal mapping and restart Canary. For a compromised issuer key, remove it from the pinned key set and restart. Verify access with a newly issued token and confirm that the previous credential is rejected. This interface authenticates bearer tokens for the API. Interactive browser login and token acquisition belong to your identity infrastructure.
