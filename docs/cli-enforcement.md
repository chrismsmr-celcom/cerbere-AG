# Cerbere CLI enforcement

Cerbere CLI reuses the shared `DecisionEngine`, `HostSecurityPolicy`, and egress destination validator. It does not maintain a second independent policy engine.

## Commands

```bash
cerbere-cli policy
cerbere-cli scan --cwd . -- git status --short
cerbere-cli run --cwd . --isolation required --timeout 120 -- git status --short
cerbere-cli audit --limit 50
```

## Enforcement contract

- The shared decision engine evaluates each CLI action after the host command parser.
- The host parser rejects unsupported shell syntax and selected destructive/exfiltration patterns before execution. Inline shell evaluation (`bash -c`, PowerShell `-Command`/encoded commands, `cmd /c`) is denied; script files inside the workspace can run under the OS sandbox.
- Explicit file path arguments are checked against the selected workspace. This is a preflight guard, not a complete filesystem boundary by itself.
- Network-capable commands require an explicit destination allowlist in `AGENTGUARD_CLI_EGRESS_ALLOWLIST` (comma-separated host patterns). Private, loopback, link-local and internal destinations are rejected by the shared egress validator.
- Child processes are started in a dedicated process group. On timeout, Cerbere terminates the process group (POSIX) or process tree (Windows).
- The child environment is reduced to a small OS/runtime allowlist to avoid inheriting arbitrary credentials.
- `--isolation required` uses bubblewrap on Linux (private mount and network namespaces), macOS sandbox-exec (workspace-scoped writes and network denied), or Docker Desktop on Windows (Linux container with read-only root filesystem, writable workspace bind mount, no network, dropped capabilities, no-new-privileges, PID/memory/CPU limits). Missing backends fail closed.
- Windows uses a Linux container, not a native Windows AppContainer. The requested executable must exist inside the selected image. Set `AGENTGUARD_CLI_SANDBOX_IMAGE` to a trusted image containing the required tools; the default is `alpine:3.20`. This backend requires Docker Desktop configured for Linux containers and a running daemon.

## Network guarantees

The destination allowlist is a preflight policy, not a socket-level firewall. In required Linux/macOS/Windows isolation, outbound networking is disabled entirely. Destination-aware network access is not yet available; the allowlist currently acts only as a preflight rejection check and does not selectively enable network access inside the sandbox. With `--isolation off`, the allowlist check cannot prevent a process from opening a raw socket or using an alternate network client; do not treat it as network containment.

## Native agent integrations

Claude Code and Codex have native hook adapters that use the shared decision bridge. Gemini CLI support is provided by `cerbere-gemini-hook`, which implements the documented `BeforeTool` stdin/stdout JSON protocol.

Example Gemini `settings.json` fragment:

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": ".*",
        "hooks": [
          {
            "name": "cerbere-security",
            "type": "command",
            "command": "cerbere-gemini-hook",
            "timeout": 10000
          }
        ]
      }
    ]
  }
}
```

Set `AGENTGUARD_API_KEY`, `AGENTGUARD_COLLECTOR_URL`, and `AGENTGUARD_ENFORCEMENT_MODE=enforce` in the environment used by the agent. The shared decision bridge fails closed for pre-tool events if it cannot verify the action.

Native hooks govern tool calls that the host routes through those hooks. They do not intercept arbitrary child processes or replace OS-level isolation.

## Windows setup

Install Docker Desktop, switch to the Linux container engine, start the daemon, and verify `docker info` succeeds. Then run:

```powershell
$env:AGENTGUARD_CLI_SANDBOX_IMAGE = "alpine:3.20"
cerbere-cli run --cwd . --isolation required -- python --version
```

The image must contain the command being executed. For Windows-native executables, use `--isolation off` only when you deliberately accept the absence of OS sandbox containment; do not mistake that mode for a sandbox.
