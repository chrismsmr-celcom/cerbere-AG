# Cerbere CLI enforcement

Cerbere CLI now has an enforcement layer that reuses `DecisionEngine`, `HostSecurityPolicy`, and the shared egress destination validator.

## Enforcement contract

- The shared decision engine is authoritative for the runtime risk decision.
- The host command parser rejects unsupported shell syntax and selected destructive/exfiltration patterns before execution.
- Explicit file paths are checked against the selected workspace. This is an argument-level guard, not a complete filesystem boundary.
- Network tools are denied unless they include an explicit destination matching `AGENTGUARD_CLI_EGRESS_ALLOWLIST` (comma-separated host patterns). Private, loopback, link-local and internal destinations remain denied by the shared egress validator.
- Child processes are started in a process group and terminated as a group on timeout.
- The child environment is reduced to a small OS/runtime allowlist to avoid inheriting arbitrary credentials.
- `--isolation required` uses bubblewrap on Linux (network namespace disabled) or macOS sandbox-exec (network denied). Missing backends fail closed.
- Windows process-tree timeout termination is supported with taskkill, but filesystem/network sandboxing is not yet implemented; required isolation therefore fails closed on Windows.

## Important limits

The Linux/macOS sandboxes provide filesystem write confinement and deny network access. They do not implement destination-aware network egress: networking is disabled in the sandbox. Destination allowlist checks are a preflight policy and do not replace a firewall. Do not use `--isolation off` for untrusted agent workloads.

## Agent hooks

Claude Code and Codex hook adapters already use the shared native decision bridge. This release adds Gemini CLI `BeforeTool` support. Hooks guard agent tool calls; they are not a substitute for OS-level containment of arbitrary child processes.
