# 🐕‍🦺 CerbereAG MCP Server & Gateway

The MCP Registry metadata for this package is maintained in [`server.json`](server.json). It describes the **advisory stdio server** published as `cerbere-ag-mcp`; the gateway is a separate command and requires an explicit upstream configuration file.

**Runtime security for AI agents — as an MCP server, and as a universal gateway.**

Two components ship in this package:

1. **`cerbere-ag-mcp`** — an advisory security MCP server: any MCP-compatible
   agent (Claude, Cursor, Cline, custom agents on the Anthropic API) can call
   `check_prompt_security` or `authorize_tool_call` like any other tool.
2. **`cerbere-ag-gateway`** — a universal **MCP gateway**: one guarded door
   between your agent and any number of upstream MCP servers, with tool
   allowlists, per-identity budgets, per-server budgets, PII/secret redaction
   and taint-based exfiltration blocking. No agent code changes required.

## 🚀 Quick start — advisory server (30 seconds)

### 1. Install

```bash
pip install cerbere-ag-mcp
```

### 2. Configure your MCP client

**Claude Desktop** — add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "cerbereag": {
      "command": "cerbere-ag-mcp",
      "env": {
        "AGENTGUARD_MCP_COLLECTOR_URL": "https://YOUR_AGENTGUARD_HOST",
        "AGENTGUARD_API_KEY": "ag-your-key",
        "AGENTGUARD_AGENT_ID": "my-agent"
      }
    }
  }
}
```

**Cursor** — add to `.cursor/mcp.json` in your project:

```json
{
  "mcpServers": {
    "cerbereag": {
      "command": "cerbere-ag-mcp",
      "env": {
        "AGENTGUARD_MCP_COLLECTOR_URL": "https://YOUR_AGENTGUARD_HOST",
        "AGENTGUARD_API_KEY": "ag-your-key",
        "AGENTGUARD_AGENT_ID": "my-agent"
      }
    }
  }
}
```

## 🛠️ Advisory tools

| Tool | Purpose |
|---|---|
| `check_prompt_security(text)` | Checks a text for prompt injection patterns or PII leakage before it's sent onward. |
| `authorize_tool_call(tool_name, params_json, agent_id?)` | Checks whether a planned tool call is allowed under the active policy and remaining budget. |
| `redact_pii(text)` | Replaces detected PII (emails, phone numbers, card numbers, SSNs, API keys) with `[REDACTED_TYPE]` placeholders. |
| `get_audit_trail(limit?)` | Fetches the most recent entries from the security audit log on the Collector. |
| `calculate_token_cost(model, text)` | Estimates token count and USD cost for a piece of text against a given model's pricing. |

## 📚 Advisory resource

| Resource | Purpose |
|---|---|
| `cerbereag://policies/summary` | Returns a summary of the currently active tool allowlist and detection settings. |

## ⚙️ Advisory configuration

| Environment variable | Required | Default | Description |
|---|---|---|---|
| `AGENTGUARD_MCP_COLLECTOR_URL` | No | `http://localhost:8080` | URL of your CerbereAG Collector instance. |
| `AGENTGUARD_API_KEY` | Recommended | — | API key used to authenticate against the Collector. |
| `AGENTGUARD_AGENT_ID` | No | `cerbereag_mcp_client` | Identifier used to scope policy and budget checks. |
| `AGENTGUARD_MAX_BUDGET` | No | `10.0` | Max USD spend before `authorize_tool_call` starts blocking on budget. |

---

# 🚪 The universal MCP gateway

## Topologie

```
Agent (local)   --stdio-->  \
                              \
Agent (remote)  --HTTP---->  Cerbere MCP Gateway  ---> Collector (audit)
                              /        | enforcement (AgentGuard)
                              |        v
   (aucun code à changer)     /     Upstream 1 (fs)
                              \\    Upstream N (github, db, web...)
```

- Outils exposés : `<label>__<tool>` (ex. `fs__read_file`) — pas de collision
  entre serveurs, traçabilité lisible dans les spans (`mcp:<label>:<tool>`).
- **Fail-closed** partout : config invalide, amont injoignable, authorization
  indisponible ou budget épuisé ⇒ l'appel est bloqué, jamais forwardé.

## Install

```bash
pip install "cerbere-ag-mcp[gateway-http,gateway-redis,secret-cloaking]"   # HTTP + Redis taints + Secret Cloaking
```

## Configuration (`gateway.json`)

```json
{
  "agent_id": "cerbere_gateway",
  "collector_url": "http://localhost:8080",
  "budget": 5.0,
  "transport": "http",
  "http": {
    "host": "127.0.0.1",
    "port": 8081,
    "path": "/mcp",
    "api_keys": {
      "ag-alice-key": { "agent_id": "alice-agent", "budget": 3.0 },
      "ag-bob-key": { "agent_id": "bob-agent", "budget": 1.0, "allowed_servers": ["web"] }
    }
  },
  "response_inspection": { "redact_pii": true, "redact_secrets": true, "opaque_content_action": "block" },
  "servers": [
    {
      "label": "fs",
      "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
      "allowed_tools": ["read_file", "list_directory", "write_file"],
      "budget": 2.0,
      "external": false
    },
    {
      "label": "web",
      "command": ["npx", "-y", "@modelcontextprotocol/server-fetch"],
      "allowed_tools": ["*"],
      "external": true
    }
  ]
}
```

### OCI Linux Sandbox (per upstream)

A server entry may opt into an OCI sandbox. This launches the MCP upstream inside
Docker or Podman and keeps the gateway process outside that container. The sandbox
is intentionally opt-in for backwards compatibility; an upstream without a
`sandbox` object still launches as a normal local subprocess.

```json
{
  "label": "filesystem",
  "command": ["node", "/opt/mcp/server.js", "/workspace"],
  "allowed_tools": ["read_file", "list_directory"],
  "sandbox": {
    "runtime": "docker",
    "image": "registry.example/mcp-filesystem@sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "workspace": "/srv/agent-workspace",
    "mount_path": "/workspace",
    "workspace_read_only": true,
    "network": "none",
    "memory": "512m",
    "cpus": 1,
    "pids_limit": 128,
    "user": "10001:10001",
    "env_allowlist": []
  }
}
```

Replace the example image digest with the real digest of an image you have
already pulled. The gateway uses `--pull=never`; it will not fetch mutable tags
or silently update the image. The command and its arguments run inside that
image. The workspace is the only host path mounted, read-only by default. Set
`workspace_read_only: false` only when the upstream must write to that directory.
No host home directory, Docker socket, or other host paths are mounted.

The default profile applies a read-only root filesystem, non-root UID/GID,
dropped Linux capabilities, `no-new-privileges`, the runtime's default seccomp
profile, a private PID namespace with a PID limit, CPU and memory limits, and a
no-network namespace. `/tmp` is a bounded tmpfs mounted with `noexec`,
`nosuid` and `nodev`. Only names in `env_allowlist` are passed into the
container. The OCI CLI itself receives only the small host-side environment
needed to locate a rootless runtime or daemon; that environment is not copied
into the container.

`network: "bridge"` explicitly enables the runtime's default bridged network
and should be used only when the upstream requires outbound access. `host`,
`none` alternatives, arbitrary runtime flags and root users are rejected.
The image must be pinned by a SHA-256 digest; missing runtime, invalid config,
missing allowlisted variables or missing workspace paths stop gateway startup.

**Host boundary:** use rootless Docker or rootless Podman where possible. A
rootful Docker daemon remains a privileged host trust boundary; the container
profile does not protect against a compromised daemon or kernel. Never mount
`/var/run/docker.sock` into an upstream container. This MVP has not yet been
validated by a dedicated container-escape test suite; treat it as defense in
depth, not as a substitute for host isolation or mandatory access controls.

Règles de validation (fail-closed au démarrage) :

- chaque serveur doit avoir un `label` unique, une `command` non vide et une
  `allowed_tools` explicite (`["*"]` seul autorise tout) ;
- `transport: "http"` exige `http.api_keys` (chaque clé = une identité) ;
- aucun serveur défini ⇒ la gateway refuse de démarrer.


### MCP response inspection and opaque content

The gateway inspects text blocks and text-bearing embedded resources. Base64
resource blobs are decoded and inspected only when their MIME type is textual
(`text/*`, JSON/XML/YAML/JavaScript/CSV and `+json`/`+xml` media types), then
re-encoded after redaction. Images, audio, resource links, binary blobs, malformed
text blobs and unknown MCP content types are opaque: the default policy blocks
the entire tool result before it reaches the agent. No partial response is returned.

An operator may explicitly choose `warn` when compatibility is more important
than complete inspection:

```json
"response_inspection": {
  "redact_pii": true,
  "redact_secrets": true,
  "opaque_content_action": "warn"
}
```

`warn` preserves opaque items but emits a finding with the content category and
MIME type (not payload bytes). This is an explicit reduction in protection:
Cerbere cannot inspect image/audio semantics or arbitrary binary data. The
default is `block`; invalid values reject gateway configuration at startup.


### Atomic and persistent per-server budgets

Per-server budgets are reserved before an upstream call. The reservation is scoped by
tenant, organization, agent identity and upstream label, so concurrent requests and
separate gateway instances cannot all pass against the same remaining amount.

For shared state across workers or restarts, install the Redis extra and configure a
dedicated Redis database on a persistent, non-evicting security-state Redis instance:

```bash
pip install "cerbere-ag-mcp[gateway-redis]"
AGENTGUARD_BUDGET_REDIS_URL=redis://:PASSWORD@redis-host:6379/6
```

Use AOF persistence and `maxmemory-policy noeviction`. Do not point budget state at a
cache configured for LRU/LFU eviction. The Redis URL is optional for local single-process
development; without it, reservations are thread-safe but in-memory and are lost on
restart. When the URL is configured, connection or command failures block budgeted
calls; the gateway never silently falls back to memory. The budget Redis URL is
removed from every upstream subprocess environment.

The gateway reserves the estimated input cost before authorization and forwarding.
After the upstream returns, it settles the reservation using the estimated input plus
text response size. Authorization or secret-resolution denials release the reservation.
An upstream timeout is charged at least the request estimate because the upstream may
have completed a side effect before the connection failed. If the settled estimate
exceeds the configured budget, the response is withheld.

This is a conservative character-based USD estimate, not provider billing or an exact
cost guarantee. It does not undo an upstream side effect that has already happened.
Outstanding reservations expire after 24 hours; this intentionally favors temporary
fail-closed denial over silently freeing a possibly active request.

### Distributed and persistent taint registry (optional)

By default, taints and fragment history live in the gateway process. For an HTTP
gateway with multiple workers or replicas, enable the encrypted Redis backend so
all workers share the same tenant/org registry and bounded egress-fragment history.

Install the optional dependencies:

```bash
pip install "cerbere-ag-mcp[gateway-http,gateway-redis]"
```

Configure the gateway process:

```bash
# Use a dedicated Redis instance. rediss:// is recommended across hosts.
AGENTGUARD_TAINT_REDIS_URL=redis://redis:6379/5
# Generate once and keep outside Redis: python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
AGENTGUARD_TAINT_ENCRYPTION_KEY=YOUR_FERNET_KEY
AGENTGUARD_TAINT_MAX_ENTRIES=4096
AGENTGUARD_TAINT_MAX_OBSERVATIONS=64
AGENTGUARD_TAINT_OBSERVATION_TTL=600
AGENTGUARD_TAINT_REDIS_PREFIX=cerbere:taint:v1
```

For the repository's self-hosted Docker Compose deployment, start the dedicated
security-state Redis service explicitly:

```bash
docker compose --profile taint-store up -d redis-taint
```

The service uses its own persistent volume, password, AOF persistence and
`maxmemory-policy noeviction`. Its host port is bound to loopback only
(`127.0.0.1:6380`); the existing collector rate-limiter Redis remains separate
and keeps its cache eviction policy.

When the gateway runs directly on the Docker host, load the generated
password from `.env` and point it at the dedicated service:

```bash
set -a
. ./.env
set +a
export AGENTGUARD_TAINT_REDIS_URL="redis://:${AGENTGUARD_TAINT_REDIS_PASSWORD}@127.0.0.1:6380/5"
```

When the gateway runs as a container attached to `agentguard_network`, use
`redis://:${AGENTGUARD_TAINT_REDIS_PASSWORD}@redis-taint:6379/5` instead.
Set `AGENTGUARD_TAINT_ENCRYPTION_KEY` independently; do not reuse the Redis
password as the Fernet key. For a gateway on another host, use a dedicated
managed Redis endpoint with TLS and network restrictions rather than publishing
this local Compose service.

Security and operational requirements:

- Redis stores Fernet-encrypted taint values and encrypted outbound observation
  history. The encryption key remains in the gateway environment, never in Redis.
- Tenant/org scope identifiers are HMAC-SHA256 pseudonymized before becoming Redis keys;
  exact-value indexes use a keyed HMAC digest.
- Registration and capacity checks are atomic. Capacity is enforced per
  tenant/org scope; no taint is silently evicted. Saturation blocks inspection.
- Fragment observations are shared across workers, encrypted, capped at 64
  events per scope by default, and expire after 10 minutes by default. Individual
  serialized outbound payloads above 64 KiB are blocked in this mode.
- Use a **dedicated Redis instance** configured with AOF persistence and
  `maxmemory-policy noeviction`. Do not point this security store at a cache
  configured with LRU/LFU eviction: Redis eviction would erase security state.
  Redis Cluster is not supported by this backend yet. Back up Redis data and
  the encryption key separately.
- Gateway Redis credentials and taint encryption keys are stripped from every upstream subprocess environment, even when Secret Cloaking is disabled.
- If either setting is missing, startup fails. If Redis is unavailable or an
  operation fails, the gateway blocks rather than falling back to local memory.
- The default in-memory mode remains available when neither Redis setting is
  configured. It is intended for single-process use.

### Tool Contracts (opt-in, enforced before forwarding)

Add `tool_contracts` to `gateway.json` to constrain the data classes accepted by a tool and the upstream destinations it may reach. Contracts are matched against the exposed name (`<label>__<tool>`, glob patterns supported). Unmatched tools retain the existing gateway policy; matched tools are checked before AgentGuard authorization and before any upstream call.

```json
"tool_contracts": [
  {
    "tool_pattern": "web__*",
    "accepts": ["PUBLIC", "INTERNAL"],
    "allowed_destinations": ["web"],
    "requires_provenance": false,
    "description": "Only public/internal data may leave through the web upstream"
  }
]
```

- `accepts`: `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`, `UNTRUSTED`, `MALICIOUS`.
- `allowed_destinations`: upstream labels allowed for the matched tool; an empty list denies any destination.
- `requires_provenance`: when true, the gateway denies calls with no observed provenance records.
- Secret values detected in previous MCP results are tracked and treated as `SECRET` when found again in tool arguments. Cross-tenant/org provenance is denied.
- This is an opt-in contract enforcement layer, not complete information-flow tracking: ordinary unlabelled values are not automatically classified as confidential.

### Secret Cloaking for multi-upstream bindings

Secret Cloaking can be enabled per upstream. The gateway process reads the configured
environment value, stores it encrypted, and exposes only an opaque reference when that
value appears in an upstream text response. The agent can pass that reference only to
the configured tool and exact argument path.

Add `secret_bindings` to the relevant server entry:

```json
{
  "label": "db",
  "command": ["python", "db_mcp_server.py"],
  "allowed_tools": ["query"],
  "secret_bindings": [
    {
      "env": "DATABASE_PASSWORD",
      "tool": "query",
      "argument_path": "credentials.password",
      "ttl_seconds": 300,
      "max_uses": 1
    }
  ]
}
```

Install the optional signing dependency with `pip install "cerbere-ag-mcp[secret-cloaking]"`.

Set these variables in the gateway process environment:

- `AGENTGUARD_ENFORCEMENT_MODE=enforce`
- `AGENTGUARD_TENANT_ID` and `AGENTGUARD_ORG_ID`: trusted scope for the stdio default identity (HTTP identities may set these in each `http.api_keys` entry)
- `AGENTGUARD_SECRET_STORE_PATH=/var/lib/cerbere/secrets.sqlite3`
- `AGENTGUARD_SECRET_STORE_KEY_B64`: base64-encoded 32-byte AES-256 key
- `AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64`: base64-encoded 32-byte Ed25519 private key
- `DATABASE_PASSWORD`: the source value named by the binding's `env` field

The database stores encrypted values; keys remain outside SQLite. The gateway removes
bound source variables, binding configuration, signing/encryption material, gateway
API keys/tokens/passwords and its config locator from the environment passed to every
upstream process. Other provider credentials are left untouched unless explicitly bound.

Bindings are scoped to tenant, organization, agent identity, upstream, tool and exact
argument path. HTTP identities are derived from their API keys; stdio uses the configured
default gateway identity. Raw registered values are rejected before policy authorization.
A reference is resolved only after AgentGuard allows the call, using a signed, one-use
grant bound to the exact operation. This is an explicit, narrow exception that delivers
the bound value to the configured upstream tool; only bind secrets to destinations you
trust. Responses and upstream error text are cloaked before they are returned to the agent.

Current limits: one secret reference per tool call; only registered environment values
are bound; response cloaking covers MCP text blocks and error strings, not images or
arbitrary binary/structured payloads. This does not sandbox an upstream process or
protect traffic that bypasses this gateway. Keep the gateway's environment and key
material under operator control.

## Lancer la gateway

```bash
# stdio (agent local)
cerbere-ag-gateway --config gateway.json

# HTTP (agents distants, auth par clé API)
cerbere-ag-gateway --config gateway.json   # transport lu dans la config

# Config inline (CI, tests)
CERBERE_GATEWAY_CONFIG_JSON='{"transport":"stdio", ...}' cerbere-ag-gateway
```

## Sécurité appliquée automatiquement

| Mécanisme | Effet |
|---|---|
| **Allowlist par serveur** | Un outil absent de `allowed_tools` est refusé avant tout forward. |
| **Enforcement AgentGuard** | Chaque appel est évalué (injection, policy, budget identité) avant exécution ; indisponible ⇒ DENY. |
| **Budget par serveur** | `budget` facultatif par serveur : plafond USD heuristique (arguments + réponse, ≈ 4 chars/token) par identité. |
| **Redaction réponse** | PII et secrets dans les résultats amonts sont remplacés par `[REDACTED_TYPE]` avant retour à l'agent. |
| **Taint tracking** | Toute valeur sensible vue en interne (API key, carte, SSN) est mémorisée ; si elle réapparaît — même en base64, hex ou URL-encodé — dans un appel vers un serveur `external: true`, l'appel est bloqué. |
| **Auth HTTP** | Clé API via `x-api-key` ou `Authorization: Bearer` → identité, budget et `allowed_servers` dédiés. |

## 🔗 Related

* Core SDK (decorator-based integration for Python agents): [`cerbere-ag`](https://pypi.org/project/cerbere-ag/)
* Dashboard, policy docs, other framework integrations (LangGraph, CrewAI, Composio, HTTP gateway): [app.cerbereag.site](https://app.cerbereag.site)
* Source: [github.com/chrismsmr-celcom/agentguard](https://github.com/chrismsmr-celcom/agentguard)
