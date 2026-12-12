# Automatic product telemetry

Cerbere includes built-in product telemetry. It starts with the collector,
sends a snapshot at startup, then refreshes it every 24 hours. It is part of
the free Community service and has no opt-in or opt-out environment setting.

## Data collected

**Installation and deployment**
- Random persistent installation UUID
- Cerbere version, deployment type (Docker/direct), operating-system family
- Country code inferred from the hosting edge request header, when available
- First/last seen timestamps

**Professional account and organization**
- One active administrator contact: display name and email address
- Organization and workspace names
- Aggregate active user, organization and agent counts

**Product adoption and performance**
- Total spans and distinct traces processed
- Allowed and blocked operation counts
- Aggregate input/output/total token counts and average processing latency
- Estimated aggregate model cost (USD, represented in integer micro-units)
- Number of distinct models used (model names and prompts are not sent)
- Approval request count
- ML and LLM-judge invocation counts
- Active API key count

The snapshot is cumulative for the local installation and is refreshed daily.
These measurements help us understand adoption, product usage, reliability,
security outcomes, and which capabilities deserve engineering investment.
They also support product planning, customer discovery, business metrics and
fundraising materials. Installation counts are not equivalent to unique people
or paying customers.

## Data not collected by this telemetry

The telemetry reporter does not read or transmit prompts, model inputs or
outputs, source code, tool arguments, MCP payloads, secrets, environment
variable values, filenames, raw agent identifiers, API key values, passwords,
database contents, or customer span content. It does not include a raw IP
address in its payload. Hosting infrastructure may independently process
connection metadata as part of normal network operations.

## Operation

Telemetry is best-effort. A network or database error does not prevent Cerbere
from starting and never changes security enforcement. The collector uses the
project's public Supabase anon key; the service-role key remains server-side.
Telemetry is sent to the Cerbere-operated Supabase project.

For details about purposes, providers, retention and rights, see
[the Privacy Policy](/privacy) and [Terms of Service](/terms).


## OpenTelemetry trace export (opt-in)

The collector can export HTTP request spans through OTLP/HTTP. This is separate
from the product-usage heartbeat described above and is **disabled by default**.

Set these environment variables on the collector:

```bash
AGENTGUARD_OTEL_ENABLED=true
OTEL_EXPORTER_OTLP_ENDPOINT=https://otel.example.com
OTEL_SERVICE_NAME=cerbere-collector
OTEL_EXPORTER_OTLP_TIMEOUT=10
```

You can instead set `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` for a trace-specific
endpoint. Standard OpenTelemetry exporter environment variables for headers
and TLS certificates are supported. Use an OTLP/HTTP endpoint, not gRPC.

The Flask instrumentation excludes `/health`, `/healthz` and `/ready` by
default; override this with `AGENTGUARD_OTEL_EXCLUDED_URLS` (comma-separated
regular expressions). The service name defaults to `cerbere-collector`.

This integration does not add request bodies, prompts, tool arguments,
response payloads, credentials or secrets as span attributes. Query-string values are redacted by the request hook. Your reverse
proxy and observability vendor may apply their own capture rules; disable body
capture there too. Export failures must not change authorization or stop the
collector from starting.
