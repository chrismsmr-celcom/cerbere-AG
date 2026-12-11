# Optional installation telemetry

Cerbere telemetry is **off by default**. An operator must explicitly set
`AGENTGUARD_TELEMETRY_ENABLED=true` to share installation heartbeats.

## What is sent

Once at startup and then every 24 hours, Cerbere sends:
- a random installation UUID (persisted in `/data/cerbere-telemetry-instance-id`
  for Docker deployments, or under the user's local data directory);
- Cerbere version, deployment type and operating-system family;
- heartbeat timestamp and telemetry consent version.

The current v1 heartbeat does not send usage events. It does not collect prompts,
tool arguments, MCP payloads, secrets, environment values, filenames, hostnames,
IP addresses, email addresses, organization names, or agent identifiers.

## Enable

In the self-hosted `.env`, set just this one variable:

```env
AGENTGUARD_TELEMETRY_ENABLED=true
```

Cerbere includes the telemetry endpoint and the project's public Supabase
anon key as defaults. Operators may override them with
`AGENTGUARD_SUPABASE_URL`, `AGENTGUARD_SUPABASE_ANON_KEY`, or
`AGENTGUARD_TELEMETRY_ENDPOINT` when using a different backend. The embedded
anon key is public by design; it is not a service-role key. Never put a
service-role key in a Cerbere installation. The endpoint is hosted separately
from the Cerbere repository.

To disable telemetry, set `AGENTGUARD_TELEMETRY_ENABLED=false` and restart.
Telemetry failures are ignored and cannot block startup or security enforcement.

## What the metrics mean

The backend records distinct installation IDs and their latest heartbeat.
An installation is not necessarily one developer, one agent, or one company.
Do not report installation counts as human-user counts.
