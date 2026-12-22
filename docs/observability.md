# Observability: metrics and traces

Canary exposes Prometheus metrics and can export OpenTelemetry traces for gates, claims and atomic admissions. Both are off the decision path: a failed export never changes an admission.

Telemetry never includes action bytes, approval references, credentials or caller-supplied free text. Metric labels and span attributes are limited to:

- route templates;
- status classes;
- deployment and action names;
- attempt IDs (span attributes only);
- decisions;
- reason text written by Canary.

## Prometheus metrics

`GET /metrics` returns the Prometheus text format. Scrape it with an operator or verifier key, or with a dedicated `CANARY_METRICS_KEY` of at least 24 characters that can read nothing else.

| Metric | Type | Labels |
| --- | --- | --- |
| `canary_http_requests_total` | Counter | `route`, `status` (`2xx`, `4xx`, …) |
| `canary_http_request_duration_seconds` | Histogram | `route` |
| `canary_admission_decisions_total` | Counter | `route` (`gate`, `claim`, `admission`), `deployment`, `decision` |
| `canary_outcomes_total` | Counter | `result` |
| `canary_trace_export_failures_total` | Counter | None |
| `canary_journal_entries` | Gauge | None |
| `canary_incidents_active` | Gauge | None |
| `canary_agent_runs_open` | Gauge | None |
| `canary_trace_export_enabled` | Gauge | None |

Routes with identifiers are collapsed to templates such as `GET /api/agent-runs/{id}`, so label counts stay bounded. Counters and histograms are per process and reset on restart. In a [multi-process deployment](performance.md#several-processes), scrape each process. Gauges read the shared database.

Starter alerts:

- denial rate per deployment (`decision="deny"` over all decisions);
- p99 of `canary_http_request_duration_seconds` for `POST /api/admissions`;
- `canary_incidents_active > 0`;
- any increase in `canary_trace_export_failures_total`.

## OpenTelemetry traces

Set `OTEL_EXPORTER_OTLP_ENDPOINT` (Canary appends `/v1/traces`) or `CANARY_OTLP_TRACES_ENDPOINT` (used as is). Canary sends OTLP over HTTP with JSON encoding. `OTEL_EXPORTER_OTLP_HEADERS` (comma-separated `key=value`) adds collector headers, and `OTEL_SERVICE_NAME` sets `service.name`, default `canary`.

Each gate, claim and admission produces one server span named `canary.gate`, `canary.claim` or `canary.admission`, with these attributes:

- `canary.event_id`;
- `canary.deployment`;
- `canary.action`;
- `canary.decision`;
- `canary.reason`;
- `http.response.status_code`.

Spans are batched and sent every two seconds, or once 100 are waiting. At most 2,000 spans wait in memory; beyond that the oldest are dropped. On SIGTERM, Canary flushes waiting spans before it exits.

### Join the caller's trace

Canary reads a W3C `traceparent` header and continues that trace. It returns the server span's `traceparent`, so a caller can link the admission. The SDKs send one when you configure it:

```js
import { trace, context, propagation } from '@opentelemetry/api';

const client = createCanaryClient({ baseUrl, key, traceparent: () => {
  const carrier = {};
  propagation.inject(context.active(), carrier);
  return carrier.traceparent;
} });
```

```python
from opentelemetry import propagate

def current_traceparent():
    carrier = {}
    propagate.inject(carrier)
    return carrier.get("traceparent")

client = CanaryClient(base_url, key, traceparent=current_traceparent)
```

A value that is not a valid `traceparent` is not sent.
