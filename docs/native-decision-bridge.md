# Shared native decision bridge

Claude Code, Cursor and Codex native hooks delegate to one authorization bridge:
`agentguard.integrations.decision_bridge.authorize_native_event`.

The bridge is an adapter boundary, not a second policy engine. It constructs the
existing `AgentGuard` SDK with consistent identity, integration, session
correlation, approval and failure settings. The SDK remains the authority for
policy evaluation and signed server decisions.

## Modes

Set `AGENTGUARD_ENFORCEMENT_MODE` in the process environment:

| Mode | Pre-tool action | Missing credentials / collector | Approval |
|---|---|---|---|
| `enforce` (default) | Apply the SDK decision; deny on uncertainty | Fail closed | Wait for approval using the SDK timeout |
| `observe` | Evaluate and record what enforcement would do, but allow the host action | Warn and allow; the action was not evaluated | Never wait for approval |

Any other value is a configuration error and fails closed.

Example:

```bash
export AGENTGUARD_ENFORCEMENT_MODE=enforce
export AGENTGUARD_COLLECTOR_URL="http://localhost:8080"
export AGENTGUARD_API_KEY="ag-your-key"
```

PowerShell:

```powershell
$env:AGENTGUARD_ENFORCEMENT_MODE = "observe"
$env:AGENTGUARD_COLLECTOR_URL = "http://localhost:8080"
$env:AGENTGUARD_API_KEY = "ag-your-key"
```

## Event semantics

- `tool.pre` is the only event class that can authorize or deny an imminent
  host action.
- In `enforce`, SDK policy denials, approval timeouts, invalid decisions and
  unavailable enforcement dependencies propagate to the adapter and become a
  host denial.
- In `observe`, the same SDK outcomes are logged as would-deny observations;
  they do not block the host. If credentials or the collector are unavailable,
  Cerbere cannot evaluate the action and emits a warning instead.
- `tool.result` and lifecycle events are telemetry only. Delivery or SDK
  initialization failures never become retroactive denials because the host
  action has already happened or is not an action authorization point.

## Security boundaries

The bridge does not turn native hooks into an OS sandbox. Coverage still depends
on each host's hook implementation and configuration. Keep host sandboxing,
least-privilege permissions and network controls enabled. In observe mode,
actions are deliberately not prevented; do not use it where blocking is
required.

## Tests

```bash
pytest tests/test_decision_bridge.py tests/test_codex_hooks.py
pytest tests/test_coding_agent_hooks.py
```
