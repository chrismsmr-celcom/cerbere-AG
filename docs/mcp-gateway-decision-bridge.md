# MCP Gateway Decision Bridge

The stdio MCP gateway authorizes every `tools/call` through
`agentguard.integrations.decision_bridge.authorize_native_event`, the same
decision path used by the Claude Code, Cursor, and Codex native adapters.

## Enforcement behavior

- `AGENTGUARD_ENFORCEMENT_MODE=enforce` is the default. A denied decision,
  approval requirement, missing credential, collector failure, or invalid
  configuration prevents forwarding to the upstream MCP server.
- `AGENTGUARD_ENFORCEMENT_MODE=observe` evaluates the call but never blocks
  upstream execution. Policy failures and collector failures are logged by the
  shared bridge. This mode is for rollout and measurement, not protection.
- Invalid enforcement modes fail closed.
- The gateway forwards `tools/list` unchanged. Only `tools/call` is an
  authorization point.
- Upstream execution happens only after the bridge returns successfully.
  Upstream tool errors are returned as tool errors; they are not policy denials.

The gateway keeps its MCP-specific tool allowlist, budget, and high-risk
blocking settings as options passed into the shared bridge's AgentGuard
factory. The shared bridge remains responsible for identity, integration
metadata, approval waiting, and enforce/observe semantics.

## Configuration

Required:

- `AGENTGUARD_API_KEY`
- `AGENTGUARD_COLLECTOR_URL`
- `AGENTGUARD_MCP_ALLOWED_TOOLS`

Example:

```bash
export AGENTGUARD_API_KEY="ag_..."
export AGENTGUARD_COLLECTOR_URL="https://collector.example"
export AGENTGUARD_MCP_ALLOWED_TOOLS="read_file,write_file,list_directory"
export AGENTGUARD_ENFORCEMENT_MODE="enforce"
python collector/mcp_gateway.py -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

The gateway exits before opening the upstream process when the allowlist is missing, empty, malformed, or the budget is invalid.\n\nSet `AGENTGUARD_MCP_ALLOWED_TOOLS=*` only when intentionally allowing every
upstream tool. The wildcard cannot be combined with individual tool names.

Optional:

- `AGENTGUARD_MCP_SERVER_LABEL` (default: `upstream`)
- `AGENTGUARD_MCP_WORKERS` (default: `4`)
- `AGENTGUARD_MAX_BUDGET` (default: `5.0`)

## Correlation and identity

The gateway reports integration ID `mcp-gateway`, default agent ID
`mcp-client`, and a namespaced tool name:
`mcp:<server-label>:<tool-name>`. The current stdio gateway does not yet
receive a stable MCP session identifier in its authorization callback, so
`session_id` is currently unset. Do not treat separate gateway processes as
one correlated session.

## Security boundary

The gateway controls whether a tool call is forwarded. It does not sandbox
the upstream MCP server, validate the server's implementation, or prevent
side effects initiated outside this gateway. Keep the upstream process and
its filesystem/network permissions constrained independently.

## Tests

`tests/test_mcp_decision_bridge.py` covers allowlist parsing, normalized
event construction, adapter policy forwarding, and denial propagation.


## Experimental Secret Cloaking boundary

The stdio gateway has an opt-in, process-local Secret Cloaking prototype for
explicit environment-variable bindings. It is disabled unless
`AGENTGUARD_MCP_SECRET_BINDINGS` is set, and it requires
`AGENTGUARD_ENFORCEMENT_MODE=enforce`. Observe mode is rejected because it
cannot provide an authorization guarantee for secret resolution.

Example (JSON value shown as a shell-quoted string):

```bash
export AGENTGUARD_TENANT_ID="tenant-a"
export AGENTGUARD_ORG_ID="org-a"
export AGENTGUARD_AGENT_ID="database-agent"
export AGENTGUARD_ENFORCEMENT_MODE="enforce"
export DATABASE_PASSWORD="replace-me"
export AGENTGUARD_MCP_SECRET_BINDINGS='[{"env":"DATABASE_PASSWORD","tool":"query","argument_path":"credentials.password","ttl_seconds":300,"max_uses":1}]'
```

In this example, `tool` is the upstream tool name without the gateway's
`mcp:<server-label>:` prefix. The gateway registers the source value, removes
the configured source variable from the upstream subprocess environment,
replaces matching plaintext in MCP text results with an opaque reference,
and resolves that reference only when it occupies the exact configured
argument path. The gateway authorizes the placeholder-bearing call once. The successful call
returns a local authorization-attempt ID; resolution is bound to that exact ID
and does not create a second approval flow. Registered plaintext supplied
directly in arguments is rejected before policy evaluation or telemetry. A
failed resolution prevents upstream execution. The adapter currently permits
one reference per tool call to avoid partial multi-reference consumption. Upstream error text and text content
blocks are also checked against registered values before returning to the
agent.

The tenant and organization scope values in this example are
operator-supplied local configuration. They are not independently authenticated
by the MCP gateway as a replacement for the collector API key or server-side
identity checks; deploy them only in a trusted gateway configuration.

This is a narrow prototype, not a production secret broker:

- One explicit environment variable maps to one upstream tool and one exact
  argument path per gateway process.
- Values and reference mappings remain in process memory; there is no
  encryption at rest, persistence, rotation service or cross-worker sharing.
- The authorization-attempt ID is local correlation, not a signed or
  persisted policy decision grant. It does not replace a durable signed grant.
- Only MCP text content is cloaked. Images, binary resources, direct
  filesystem/shell/provider access, and traffic bypassing this gateway are
  outside this adapter's coverage.
- The upstream server receives the secret only in the resolved tool argument;
  configured source environment variables are removed from its inherited
  environment. The gateway host process remains trusted and can access them.
- A tool that stores or exfiltrates a secret after receiving it remains a
  downstream risk.

Do not enable this for production credentials or describe it as universal
Secret Cloaking. Keep the upstream server trusted and least-privileged, and
use synthetic credentials for testing.
