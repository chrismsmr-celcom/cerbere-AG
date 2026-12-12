# Coding-agent integrations

Cerbere can be called from native coding-agent hooks. The hook adapter does not
contain its own detection or policy engine: it normalizes the host event and
asks the existing AgentGuard SDK to authorize the action before the host runs it.

## Integration registry

The supported surfaces and event coverage are queryable from the SDK:

~~~python
from agentguard.integrations import list_integrations

for item in list_integrations(kind="coding_agent"):
    print(item["id"], item["status"], item["events"])
~~~

Claude Code, Cursor and Codex native adapters are experimental. They share
the same decision bridge; MCP gateway coverage is separate because it only
sees traffic routed through that gateway.

## Current first-pass support

| Host | Native events handled | Enforced before execution | Telemetry only |
|---|---|---|---|
| Claude Code | PreToolUse, PostToolUse, PostToolUseFailure, SessionStart, SessionEnd, SubagentStart, SubagentStop | PreToolUse | PostToolUse output can be rewritten before it reaches the model; lifecycle telemetry |
| Cursor | preToolUse, beforeShellExecution, beforeMCPExecution | All three pre-execution hooks | No result or lifecycle hooks in this adapter |
| Codex | PreToolUse, PermissionRequest, PostToolUse, SessionStart, SessionEnd, SubagentStart, SubagentStop | PreToolUse, PermissionRequest | PostToolUse can withhold a secret-bearing result; lifecycle telemetry |

The lifecycle hooks report bounded metadata; they do not grant, revoke or
propagate subagent permissions. Cross-agent authority inheritance and complete
delegation lineage remain separate work. A host event not emitted or not
matched by its hook configuration is outside Cerbere's coverage.

## Requirements

- Install the published SDK in the same Python environment used by the hook: `pip install cerbere-ag`. From a source checkout, use `pip install -e .`.
- Set AGENTGUARD_COLLECTOR_URL.
- Set AGENTGUARD_API_KEY to an agent-scoped key.
- Set AGENTGUARD_AGENT_ID to the registered agent identity.
- If signed server decisions are enabled, configure `AGENTGUARD_PUBLIC_KEY` and install the `signing` extra.
- Configure the hook with a blocking timeout appropriate for your collector
  and approval workflow.

In `enforce` mode, missing credentials, malformed input, authorization
errors and collector failures deny pre-execution events. In `observe` mode,
the adapter records would-deny outcomes but allows the host action; if the
collector is unavailable, the action was not evaluated. Result and lifecycle
events are telemetry only and cannot retroactively deny a completed action.
Human approval continues through Cerbere's existing approval workflow; the
host hook may remain blocked while approval is pending. Configure its timeout
accordingly. See [the shared decision bridge guide](native-decision-bridge.md).

## Claude Code

Add this to the project's .claude/settings.json, merging it with existing
settings rather than replacing the file:

~~~json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "cerbere-agent-hook --agent claude-code",
            "timeout": 310
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          {
            "type": "command",
            "command": "cerbere-agent-hook --agent claude-code",
            "timeout": 30
          }
        ]
      }
    ]
  }
}
~~~

The hook receives the native event on stdin. Cerbere emits a structured
PreToolUse deny response when an action is rejected and emits no decision
when it is allowed, leaving Claude Code's normal permission flow intact.

## Cursor

Add the following entries to .cursor/hooks.json, merging with existing hooks:

~~~json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      {
        "command": "cerbere-agent-hook --agent cursor",
        "failClosed": true
      }
    ],
    "beforeShellExecution": [
      {
        "command": "cerbere-agent-hook --agent cursor",
        "failClosed": true
      }
    ],
    "beforeMCPExecution": [
      {
        "command": "cerbere-agent-hook --agent cursor",
        "failClosed": true
      }
    ]
  }
}
~~~

Cursor's failClosed setting is important: a crashed hook must not silently
allow a protected operation. The hook returns the host's permission response.

## Codex

Install the same SDK and configure the native command hook using the supplied
[Codex hooks example](https://github.com/christopherdikesa/cerbere-AG/blob/main/examples/codex/hooks.json). Merge its `hooks` object
into `~/.codex/hooks.json`; do not overwrite existing user configuration.
Restart Codex, run `/hooks`, and trust the Cerbere hook definitions. The
adapter command is `cerbere-codex-hook`.

Codex enforces `PreToolUse` and `PermissionRequest`. `PostToolUse`,
session and subagent lifecycle events are telemetry only. See the
[detailed Codex hook guide](codex-native-hooks.md) for event coverage,
response semantics and limitations.

## Tool naming

Native tools retain their host tool names (for example, Bash, Write, or Shell).
MCP tools are namespaced as mcp:<server>:<tool> so two MCP servers with the same
tool name cannot accidentally share a policy entry.

Register these exact names in the agent's Cerbere tool policy. Do not rely on
a display label or a user-supplied agent name as an authorization identity;
the agent-scoped API key remains the credential.

## Native Secret Cloaking (environment sources)

The native adapters can inspect explicitly selected environment-variable values
before tool arguments are authorized and before supported tool results are
returned to the model. Configure the variable **names**, never their values:

~~~bash
export AGENTGUARD_SECRET_ENV_VARS="DATABASE_URL,STRIPE_SECRET_KEY,INTERNAL_API_TOKEN"
~~~

PowerShell:

~~~powershell
$env:AGENTGUARD_SECRET_ENV_VARS = "DATABASE_URL,STRIPE_SECRET_KEY,INTERNAL_API_TOKEN"
~~~

The hook process must inherit the selected variables. Each configured variable
must exist and contain at least four characters; otherwise the hook fails
closed. Duplicate names and malformed names are rejected. Values shorter than
four characters are intentionally unsupported; use a dedicated credential
provider or another protected execution boundary for short PINs or codes.
Secret values are held only in hook-process memory and are never copied into
hook output or telemetry by this feature.

- **PreToolUse:** if a tool argument contains a configured raw secret, Cerbere
  denies the call before it reaches the host tool. Use environment expansion
  inside the tool command (for example, `curl -H "Authorization: Bearer $INTERNAL_API_TOKEN"`)
  rather than pasting the value into the prompt or command arguments.
- **Claude Code PostToolUse:** matching strings in the JSON tool result are
  replaced with `[[CERBERE_SECRET_REDACTED]]` through the host's
  `updatedToolOutput` response, before the result is sent to the model. The
  output structure is preserved. If the cloaker cannot load its configured
  sources, string content is withheld rather than passed through.
- **Codex PostToolUse:** the current command-hook protocol does not expose a
  supported arbitrary tool-output replacement field. If a configured secret
  is found (or configured sources cannot be loaded), Cerbere returns a
  blocking PostToolUse feedback response so the original result is withheld
  from the model. The tool has already executed; this does not undo side effects.
- **Cursor:** this adapter currently enforces pre-execution input checks only;
  it does not rewrite tool results.

### Claude Code just-in-time secret references (experimental)

Claude Code `PreToolUse` can replace a complete argument value containing an
opaque Cerbere reference with its plaintext value immediately before the host
executes the tool. The model and policy decision receive the opaque reference;
the tool receives the resolved value. This first native implementation is
Claude Code-only. Cursor has no corresponding input-rewrite path in this
adapter, and Codex support is not claimed here.

Configure the encrypted store and signing keys in the hook process. Generate
32-byte AES and Ed25519 private keys outside the repository; store them in a
secret manager or protected runtime environment, not in project files:

~~~bash
export AGENTGUARD_SECRET_STORE_PATH="/var/lib/cerbere/secrets.db"
export AGENTGUARD_SECRET_STORE_KEY_B64="<base64-encoded-32-byte-AES-key>"
export AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64="<base64-encoded-32-byte-Ed25519-private-key>"
export AGENTGUARD_SECRET_GRANT_AUDIENCE="native-hooks"
export AGENTGUARD_TENANT_ID="your-tenant"
export AGENTGUARD_ORG_ID="your-org"
export AGENTGUARD_AGENT_ID="coding-agent"
export AGENTGUARD_ENFORCEMENT_MODE="enforce"
export AGENTGUARD_NATIVE_SECRET_BINDINGS='[
  {
    "env": "PAYMENT_API_TOKEN",
    "tool": "mcp:payments:charge",
    "argument_path": "auth.token",
    "ttl_seconds": 300,
    "max_uses": 1
  }
]'
~~~

The binding's `tool` must match Cerbere's canonical tool name, and
`argument_path` must identify the exact JSON leaf. JIT resolution is denied
unless `AGENTGUARD_ENFORCEMENT_MODE=enforce`; observe mode cannot release a
secret. Supply the reference as
the entire value of that leaf:

~~~json
{
  "auth": {
    "token": "[[CERBERE_SECRET:<reference-id>]]"
  },
  "amount": 20
}
~~~

After configuring the hook environment, install the SDK with its signing
extra and run `cerbere-native-secret-ref` in the same protected environment.
It prints only opaque references and their allowed tool/path scopes, never
secret values. Give the relevant reference to the agent as the complete value
of the configured argument leaf. The command also initializes or reuses the
durable binding in the encrypted store.

Use a real reference issued by the configured secret-binding workflow; the
placeholder above is illustrative. The reference is scoped to tenant, org,
agent, tool and argument path. Resolution requires a successful Cerbere
PreToolUse decision and consumes a short-lived Ed25519 grant bound to the
operation digest, audience, version and one-time nonce. The default binding
quota is one use; configure `max_uses` explicitly when a workflow needs more.
Only one reference per tool call is currently supported.

The native hook process briefly handles plaintext and returns it to the host
in `updatedInput`; the model-visible input remains opaque. Environment values
listed in native bindings are also included in supported Claude Code/Codex
PostToolUse result cloaking. This is not an OS
sandbox: the target tool and host process necessarily receive the value.
Claude Code transcript/debug retention of rewritten inputs has not been
independently audited. Because the configured source environment is inherited
from the host, other child processes may inherit those variables too; literal
secret-value checks do not prevent shell expansion or arbitrary exfiltration.
Do not use this experimental native path as the sole protection for production
credentials. For stronger isolation, use the MCP gateway with its configured
OCI sandbox. Keep tool permissions narrow, protect the hook process and its
environment, and do not enable shell tracing or plaintext argument logging.
The encrypted store requires the `signing` extra and operator-managed
AES/Ed25519 keys.

This is an explicit-value filter, not secret discovery. It does not scan
encoded, compressed, encrypted, binary, image or audio payloads; it does not
intercept arbitrary OS reads or network traffic; and it does not scrub host
logs or third-party telemetry captured before the hook. Tool output has already
been produced when PostToolUse runs. Keep least-privilege permissions and host
sandboxing enabled. See the host protocol references:
[Claude Code hooks](https://code.claude.com/docs/en/hooks) and
[Codex hooks](https://developers.openai.com/codex/hooks).

## Security limitations

- A hook is an enforcement point only for events the host actually emits.
- A user or agent able to edit the hook configuration can remove the control.
  Use managed configuration or OS-level controls for stronger guarantees.
- A host may apply its own timeout. A timeout that terminates the hook before
  a decision is returned must be configured to fail closed.
- The adapter authorizes the action but does not execute it. The coding agent
  remains responsible for the actual tool call.
- This adapter does not yet inspect post-tool output. MCP gateway result
  scanning and result-side taint handling remain separate controls.
