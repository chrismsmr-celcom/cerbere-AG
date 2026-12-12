# Codex native hooks

Cerbere integrates with the documented Codex command-hook protocol. The adapter delegates authorization to the existing AgentGuard SDK and policy engine; it does not create a separate policy engine.

## Coverage

| Codex event | Cerbere behavior | Enforcement |
|---|---|---|
| `PreToolUse` | Evaluate tool arguments before the host executes the tool | Yes: allow or deny |
| `PermissionRequest` | Evaluate the pending permission request | Yes: allow or deny the request |
| `PostToolUse` | Record a bounded result event; withhold results containing configured raw secrets | No: the action has already run |
| `SessionStart`, `SessionEnd` | Record session lifecycle | No |
| `SubagentStart`, `SubagentStop` | Record subagent lifecycle | No |

Codex documents tool-hook coverage for Bash, `apply_patch`, MCP tools and most local function tools. Hosted tools such as web search are not covered by this hook path. Some specialized tool paths can opt out. Hooks are therefore a runtime guardrail, not a complete OS-level enforcement boundary.

## Install

Install Cerbere AG in the same environment where Codex runs:

```bash
pip install cerbere-ag
```

Set the collector credentials:

```bash
export AGENTGUARD_COLLECTOR_URL="http://localhost:8080"
export AGENTGUARD_API_KEY="ag-your-key"
export AGENTGUARD_AGENT_ID="codex"
```

On Windows PowerShell:

```powershell
$env:AGENTGUARD_COLLECTOR_URL = "http://localhost:8080"
$env:AGENTGUARD_API_KEY = "ag-your-key"
$env:AGENTGUARD_AGENT_ID = "codex"
```

Copy [codex-hooks.json](https://github.com/christopherdikesa/cerbere-AG/blob/main/examples/codex/hooks.json) to `~/.codex/hooks.json` (or merge its `hooks` object into your existing file). Do not overwrite existing Codex hooks or config.

Restart Codex, run `/hooks`, and review/trust the Cerbere hook definitions. Codex requires non-managed hooks to be trusted before execution. Keep the hook command synchronous: asynchronous hooks cannot enforce a decision.

## Decision semantics

Codex, Claude Code and Cursor share the same native authorization bridge. Its
mode is controlled by `AGENTGUARD_ENFORCEMENT_MODE` (`enforce` by default):

- `enforce`: pre-tool decisions are applied and uncertainty fails closed.
- `observe`: pre-tool decisions are evaluated and logged, but never prevent the
  host action. Missing credentials or an unavailable collector means the
  action was not evaluated; Cerbere warns and allows it.
- Any other value is a configuration error and fails closed.

See [the shared native decision bridge guide](native-decision-bridge.md) for
approval and telemetry failure semantics.

- A Cerbere denial during `PreToolUse` is returned using Codex's `permissionDecision: "deny"` response.
- A Cerbere denial during `PermissionRequest` is returned using `decision.behavior: "deny"`.
- If Cerbere cannot reach its collector or credentials are missing, enforcement events fail closed.
- `PostToolUse` cannot reverse an already executed action. It only records telemetry; a post-hook block changes feedback to the model, not the completed side effect.
- Codex hooks run alongside other matching hooks. A separate hook may still run even when Cerbere denies.
- Do not treat hooks as a replacement for Codex sandboxing, least-privilege OS permissions, or network controls.

The adapter does not send raw tool responses to the collector. It records bounded metadata and the host session ID for event correlation.

## Native Secret Cloaking

Configure environment-variable **names** whose values must never appear in the
model-visible tool input or result:

```bash
export AGENTGUARD_SECRET_ENV_VARS="DATABASE_URL,INTERNAL_API_TOKEN"
```

PowerShell:

```powershell
$env:AGENTGUARD_SECRET_ENV_VARS = "DATABASE_URL,INTERNAL_API_TOKEN"
```

The selected variables must be inherited by the Codex hook process, must exist,
and must contain at least four characters. If a configured source is missing
or invalid, pre-tool calls are denied and PostToolUse results are blocked.

- `PreToolUse` and `PermissionRequest`: raw configured secret material in
  tool arguments is denied before execution.
- `PostToolUse`: if the result contains a configured secret, Cerbere returns
  Codex's supported blocking feedback response. This replaces the raw result
  presented to the model; it does not undo the completed tool action.
- Codex's current command-hook protocol does not support arbitrary
  `updatedMCPToolOutput` replacement. Cerbere therefore withholds the entire
  result rather than returning a partially rewritten result.

This filter handles explicitly configured UTF-8 environment values in
JSON-compatible text. It does not discover unknown secrets or scan binary,
encoded, compressed, image or audio data. It does not scrub host logs or
third-party telemetry that captured the original tool result before the hook.
Use environment expansion in commands rather than pasting secret values into
prompts or tool arguments.

## Verify

```bash
cerbere-codex-hook --help
pytest tests/test_codex_hooks.py
```

Codex's hook wire format and coverage can change. Re-check the official [Codex hooks documentation](https://developers.openai.com/codex/hooks) when upgrading Codex.
