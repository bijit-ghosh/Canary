# People: SCIM provisioning and single sign-on

Machines authenticate to Canary with [named credentials](identity.md) or [OIDC workload tokens](oidc.md). People can instead be provisioned from your identity provider with SCIM 2.0 and sign in to the dashboard with OpenID Connect single sign-on.

- **SCIM provisioning.** Your identity provider (for example Okta or Microsoft Entra ID) creates, updates and deactivates Canary users. It also pushes groups whose members get a Canary role.
- **Single sign-on.** A provisioned user signs in through the identity provider with the authorization code flow and PKCE. Canary checks the ID token against pinned keys, then starts a session.
- **One role per person.** Membership of one role group gives one role: `operator`, `verifier`, `auditor` or `researcher`. Someone in two role groups gets **no access** until an administrator fixes the assignment. Canary refuses rather than guesses, because operator and verifier must be different people.
- **Deprovisioning is immediate.** Each request is checked against the directory. Deactivating or deleting a user, or changing their role group, ends their access at their next request.

## Configure SCIM

| Variable | Purpose |
| --- | --- |
| `CANARY_SCIM_TOKEN` | Bearer token the identity provider uses for SCIM, at least 32 random characters. Store it in your secret manager. |
| `CANARY_SCIM_ROLE_GROUPS` | Optional JSON map from group display name to role. Default: `{"canary-operator":"operator","canary-verifier":"verifier","canary-auditor":"auditor","canary-researcher":"researcher"}`. Matching ignores case. |
| `CANARY_PUBLIC_URL` | Optional external base URL, used in SCIM `location` values, e.g. `https://canary.example.com`. |

In your identity provider, set the SCIM base URL to `https://<canary>/scim/v2` and the authentication to a bearer token. Enable create, update and deactivate for users, and push the role groups.

Supported endpoints:
- `Users` and `Groups`: `GET` (with `filter=userName eq "…"`, `externalId eq`, `displayName eq`, `startIndex` and `count`), `POST`, `PUT`, `PATCH` and `DELETE`.
- `ServiceProviderConfig`, `ResourceTypes` and `Schemas`.

PATCH requests can use either Okta-style or Entra-style operations, including string booleans (`"False"`), capitalized operations (`"Replace"`) and filtered member removal (`members[value eq "…"]`). Canary ignores attributes it does not use, such as enterprise extension fields. It does not support bulk requests, sorting or ETags.

## Configure single sign-on

Register Canary in your identity provider as a web application:
- **Redirect URI:** `https://<canary>/sso/callback`.
- **Grant:** authorization code. Canary always sends a PKCE challenge.
- **Scopes:** `openid email profile`.

Then set `CANARY_SSO_CONFIG` to a JSON file:

```json
{
  "version": 1,
  "issuer": "https://login.example.com/tenant",
  "clientId": "canary-dashboard",
  "authorizationEndpoint": "https://login.example.com/tenant/oauth2/v1/authorize",
  "tokenEndpoint": "https://login.example.com/tenant/oauth2/v1/token",
  "redirectUri": "https://canary.example.com/sso/callback",
  "usernameClaim": "email",
  "sessionHours": 8,
  "jwks": { "keys": [ { "kid": "…", "kty": "RSA", "alg": "RS256", "n": "…", "e": "AQAB" } ] }
}
```

- Set `CANARY_SSO_CLIENT_SECRET` if the identity provider gives Canary a client secret.
- `usernameClaim` is the ID-token claim that must equal the SCIM `userName`: `email`, `preferred_username`, `upn` or `sub`.
  - With `email`, a token marked `email_verified: false` is refused.
  - Prefer a claim your identity provider does not let users change.
- `sessionHours` is at most 24.
- The signing keys are pinned, as for [workload federation](oidc.md), so rotate them through change management.
- Single sign-on needs SCIM: only provisioned users can sign in.

## How a sign-in works

1. The dashboard shows **Sign in with single sign-on** when it is configured. `/sso/login` stores a random `state`, a `nonce`, and a PKCE verifier, all single use and valid for 10 minutes. It then redirects to the identity provider.
   - It also sets a short-lived `HttpOnly`, `SameSite=Lax` cookie scoped to `/sso/`. The cookie binds the login to this browser, so a callback link from someone else cannot sign you in to their account (login CSRF).
2. `/sso/callback` takes the pending login, so a replayed callback fails. It exchanges the code with the PKCE verifier and verifies the ID token: signature, issuer, audience, expiry and nonce. It then looks up the user and their role.
3. The session token goes back in the URL fragment (`/#sso=…`). Browsers never send a fragment to servers or include it in referrers. The dashboard keeps the token in memory only and removes it from the address bar and history.
4. API calls send the session as a bearer token, like an access key. Sessions are never cookies, so cross-site requests cannot use them.
5. **Sign out** ends the session on the server.

Sessions and pending logins are stored in the database, so with [PostgreSQL storage](postgres.md) any Canary host can complete a sign-in or serve a session.

## Access reviews and evidence

`GET /api/access/review` (operator, verifier or auditor) lists every provisioned person with:
- their role and the roles their groups imply;
- any conflict;
- active sessions and last sign-in.

Use it for periodic access reviews.

The journal records these events: `scim.user_provisioned`, `scim.user_updated`, `scim.user_deactivated`, `scim.user_deleted`, `scim.group_created`, `scim.group_renamed`, `scim.group_deleted`, `scim.group_membership_changed`, `sso.session_started`, `sso.session_ended` and `sso.login_refused`, with the reason. The journal cannot be edited, so entries carry user names and IDs but no display names, given names or email addresses beyond the user name itself. Actions taken in a session are attributed as `role:userName`, for example `operator:alice@example.com`.

## Limits

- One identity provider per Canary workspace, with pinned signing keys. Canary does not fetch discovery documents or keys at runtime.
- No just-in-time provisioning: an authenticated person without a SCIM account is refused.
- A role change ends the person's current session. They sign in again to use the new role.
- Machine roles (`ingest`, `advisor`) cannot be granted through SCIM groups. Use [named credentials](identity.md) or [workload tokens](oidc.md) for machines.
- Tested against a test identity provider in the automated suite and in a real browser. Not yet exercised against a live Okta or Entra ID tenant.

## Access signals

Monitoring watches provisioned people as well as keys:

- **Access conflict (high):** a person in more than one Canary role group. Canary already refuses them; the signal makes sure someone fixes the groups.
- **Dormant access (medium):** a person who holds a role but has not signed in for `CANARY_DORMANT_ACCESS_DAYS` (90 by default), or has never signed in since being provisioned. Unused access is often a leaver the directory missed.

Refused sign-ins and wrong SCIM tokens count toward the same per-source throttle as wrong API keys; see [protecting Canary's API](identity.md#protect-canarys-own-api).

