# Forward monitoring alerts by webhook

Canary can deliver changes in [monitoring signals](monitoring.md) to an enterprise incident gateway. Run the packaged command from a trusted scheduler. Configure the receiver and credentials in the deployment environment or secret manager.

| Variable | Value |
| --- | --- |
| `CANARY_URL` | HTTPS Canary origin or HTTP loopback origin |
| `CANARY_MONITORING_KEY` | Operator or verifier credential. A named credential needs only `GET /api/monitoring`. |
| `CANARY_ALERT_WEBHOOK_URL` | HTTPS receiver URL configured by the deployment owner |
| `CANARY_ALERT_WEBHOOK_KEY` | Optional bearer credential scoped to the receiver |
| `CANARY_ALERT_MIN_SEVERITY` | `critical`, `high`, `medium`, or `low`. Default `high`. |
| `CANARY_ALERT_INCLUDE_DEPLOYMENT` | Set to `1` to include deployment IDs in the destination payload. Default off. |

```sh
npm run alerts:forward -- /srv/canary/alerts/state.json
```

Provision a restricted, durable directory for the state file and run one scheduler instance per destination and state path. The command reads one source snapshot, groups alerts by kind and severity, and posts a changed summary. Default payloads omit raw signal IDs, evidence notes, action arguments, and deployment IDs. An empty `alerts` array following a reported alert state clears the previously reported groups. `truncated: true` means the source snapshot reached its signal cap.

Each webhook contains a schema version, a type, ascending sequence, minimum severity, truncation marker, and grouped alerts. Process it as a replacement snapshot for the configured source. Deduplicate by the `Idempotency-Key` header. A failed request remains pending on disk and the next scheduled command retries the exact body and key before polling again. A receiver must support idempotency to avoid duplicate work if it accepted a request before the connection failed.

A lock prevents overlapping deliveries. After a forced termination, confirm the old worker has exited before removing the `.lock` directory. Keep the state path isolated from other applications and use a new file when changing the source, receiver, severity threshold, or deployment-label setting. Treat nonzero exits as scheduler errors and retain monitoring access for triage.
