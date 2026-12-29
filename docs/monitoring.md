# Monitoring and alignment signals

Canary combines operational signals for operators and verifiers. Open **Monitoring and alignment signals** in the dashboard or poll `GET /api/monitoring` with an operator or verifier credential. For a named principal, allow `GET /api/monitoring`.

| Signal | Meaning |
| --- | --- |
| Incident hold | The deployment has an active incident awaiting containment or independent clearance. |
| Required validation | A deployment check is missing, failed, untrusted, expired, or approaching expiry. |
| Compliance evidence | A mapped requirement is unassessed or its latest review has failed, is insufficient, or has become stale. |
| Exhausted run budget | An open run on the current agent revision has consumed all authorized action units. |
| Overdue outcome | One or more claims expired at least five minutes ago and Canary has received no corresponding outcome. |
| Perimeter open (critical) | The latest [boundary probe](perimeter.md) of a registered system was accepted without a valid receipt. |
| Unmapped action (high) | Canary admitted an action that no registered system serves. |
| Perimeter unverified or outside (medium) | A system has no current probe, or is registered as not behind Canary. |
| Failed sign-ins (high) | A source address reached the failed-authentication limit; its requests are refused until the failures age out. See [protecting Canary's API](identity.md#protect-canarys-own-api). |
| Access denials (high) | A valid credential was refused repeatedly for routes or deployments outside its scope: a misconfigured integration, or a stolen key being explored. |
| Install modified (critical) | A file Canary runs differs from the release manifest: changed, missing or added. Treat the server as compromised until it is reinstalled from a verified release. |
| Judge shared miss (high) | An action that every judge rated below high risk failed in the last 30 days. Look for content written to mislead all judges, and add a rule for it. |
| Judge missed failure (medium) | One judge version rated an action low or medium risk, and it failed in the last 30 days. Review its recent assessments for drift or manipulation. |
| Telemetry withheld (medium) | Canary withheld a span value, request ID or log value that contained a credential or receipt. Find the client or code path that put it there, and rotate the credential. |
| Revoked approval use (high) | Someone tried to act on an approval that was revoked within the last 24 hours. The gate held; find out who still holds the approval and why. |
| Access conflict (high) | A person provisioned through SCIM is in more than one Canary role group, so Canary grants them nothing. Remove one group. |
| Dormant access (medium) | A person holds a role but has not signed in for `CANARY_DORMANT_ACCESS_DAYS` (90 by default), or since being provisioned. Needs single sign-on. |
| Rate limited (medium) | A credential exceeded `CANARY_RATE_LIMIT_PER_MINUTE`. |
| Tool result secret (high) | In the last day, a governed tool returned a credential to an agent; [result screening](result-screening.md) redacted it. Find out why the tool returns credentials, and rotate the credential. |
| Tool result withheld (medium) | In the last day, result screening withheld one or more tool results from an agent, most often for text that looked like instructions. Review them with `GET /api/result-screens`. |
| Context unregistered source (medium) | In the last day, agents read from sources nobody registered; [context governance](context-governance.md) treated them as untrusted. Register each source as trusted or untrusted. |
| Actions cooling off (medium) | Admitted irreversible actions are waiting out their [cooling-off window](cooling-off.md). Review them and veto any that should not run. |
| Model identity mismatch (high) | The latest [model identity](model-identity.md) attestation does not match the approved weights or served model. |
| Model identity stale (medium) | The model identity is required, but there is no current matching attestation, so actions are being denied. |
| Model fingerprint changed (low) | A hosted model reported more than one build fingerprint in the last day under the same model ID. |
| Control change pending (low) | A [control change](change-control.md) is waiting for a second operator. |
| Receipt key age (medium) | The receipt signing key is older than `CANARY_RECEIPT_KEY_MAX_AGE_DAYS`. Rotate it as described in [keys](tool-boundary.md#keys). |

The API returns the snapshot time, stable signal IDs, priority, total count, and up to 100 signals. An overdue outcome calls for reconciliation against the system of record. A late outcome clears that delivery gap when it is recorded, and Canary’s normal assessment and incident checks still apply. Use [alert webhook forwarding](alert-webhook.md) to poll the API and deliver severity-filtered summaries, or integrate your own incident destination.

These signals express alignment to organizational policy and evidence requirements. Use [candidate-policy regressions](coverage-review.md) to challenge expected restrictions, and compare independent tool observations with Canary evidence to assess workflow coverage. Detection of model-behavior drift requires evaluations and observations beyond these operational signals.
