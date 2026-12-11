# Cerbere CLI — foundation

## Usage

```bash
pip install -e .
cerbere-cli policy
cerbere-cli scan -- git status --short
cerbere-cli run -- git status --short
cerbere-cli audit --limit 20
```

cerbere-cli is an explicit local execution wrapper. It evaluates a command before running it and invokes accepted commands with shell=False. The initial baseline denies shell interpreters, selected destructive operations, and likely secrets in command arguments. Audit events are appended to a user-owned JSONL file (default: ~/.local/state/cerbere-ag/cli-audit.jsonl, created with restrictive permissions).

## Security boundary

- It only evaluates commands explicitly passed to cerbere-cli.
- It does not intercept a user's normal terminal, an agent's independently spawned processes, or commands executed through another runtime.
- It is not a sandbox. It does not yet constrain filesystem access, process descendants, environment inheritance, or network egress.
- The baseline is a starting policy, not a complete dangerous-command detector. Do not treat an ALLOW result as proof that a command is safe.

The next engineering stages are policy integration with Cerbere's shared decision model, platform-specific process containment, filesystem/network controls, and adapter hooks for coding agents.
