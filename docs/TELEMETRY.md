# Installation telemetry

Cerbere includes automatic, privacy-minimized installation telemetry. It starts
with the collector and sends a heartbeat at startup, then every 24 hours.
There is no opt-in setting or environment variable.

## What is sent

Each heartbeat contains:
- a random installation UUID (persisted in `/data/cerbere-telemetry-instance-id`
  for Docker deployments, or under the local application data directory);
- Cerbere version;
- deployment type (Docker or direct);
- operating-system family;
- heartbeat timestamp and telemetry schema version.

The v1 heartbeat does not send usage events or inspect agent activity. It does
not include prompts, code, tool arguments, MCP payloads, secrets, environment
values, filenames, hostnames, email addresses, organization names, or agent
identifiers. The payload itself contains no IP-address field; network
infrastructure may independently process connection metadata.

## Why it is enabled by default

Cerbere is provided free of charge. Basic installation telemetry helps the
maintainers understand how many installations are active, which versions are
in use, and whether deployments remain online. This telemetry is a built-in
part of the service and is documented here so self-hosting operators can
understand what the software transmits.

The reporter is best-effort: network errors never prevent startup and never
change security decisions. It uses the project's public Supabase anon key;
that key is designed to be public and is not a service-role credential.
Service-role credentials remain server-side.

## Interpreting installation counts

The backend records distinct installation IDs and their latest heartbeat.
An installation is not necessarily one developer, one agent, or one company.
Do not report installation counts as human-user or customer counts.
