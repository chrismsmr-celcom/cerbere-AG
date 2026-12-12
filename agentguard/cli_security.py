"""Cerbere CLI entry point.

Commands are explicit argv vectors, never shell strings. Runtime enforcement
uses native OS sandbox backends when required isolation is available.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import sys
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path

_SECRET_PATTERNS = (
    re.compile(
        r"(?i)(?:api[_-]?key|access[_-]?token|secret|password)\s*[=:]\s*([^\s]+)"
    ),
    re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"
    ),
)
_DANGEROUS = (
    (
        re.compile(r"(?i)(^|[\s/])rm\s+-(?:[^\s]*r[^\s]*f|[^\s]*f[^\s]*r)(?:\s|$)"),
        "recursive forced deletion",
    ),
    (re.compile(r"(?i)(^|[\s/])mkfs(?:\.\w+)?(\s|$)"), "filesystem formatting"),
    (re.compile(r"(?i)(^|[\s/])dd\s+.*\bof=/dev/"), "raw device write"),
    (
        re.compile(r"(?i)(^|[\s/])shutdown(\s|$)|(^|[\s/])reboot(\s|$)"),
        "system shutdown",
    ),
)
_SHELLS = {"sh", "bash", "zsh", "fish", "cmd", "cmd.exe", "powershell", "pwsh"}


def _redact(value: str) -> str:
    for pattern in _SECRET_PATTERNS:
        value = pattern.sub("[REDACTED]", value)
    return value


def inspect_command(argv: Sequence[str]) -> dict:
    """Inspect argv without executing it; return a stable, JSON-safe decision."""
    if not argv:
        return {"decision": "DENY", "reasons": ["empty command"], "command": []}
    executable = Path(argv[0]).name.lower()
    rendered = shlex.join(list(argv))
    reasons: list[str] = []
    if executable in _SHELLS:
        inline_flags = {
            "-c",
            "-lc",
            "-ec",
            "-command",
            "-command:",
            "-e",
            "-enc",
            "-encodedcommand",
            "/c",
            "/k",
        }
        if len(argv) == 1 or any(
            str(part).lower() in inline_flags
            or str(part).lower().startswith(("-encodedcommand:", "-command="))
            for part in argv[1:]
        ):
            reasons.append(
                "interactive or inline shell evaluation is not allowed; pass a script file instead"
            )
    for pattern, reason in _DANGEROUS:
        if pattern.search(rendered):
            reasons.append(reason)
    if any(pattern.search(rendered) for pattern in _SECRET_PATTERNS):
        reasons.append("possible secret in command arguments")
    return {
        "decision": "DENY" if reasons else "ALLOW",
        "reasons": reasons,
        "command": [_redact(str(part)) for part in argv],
    }


def _audit_path() -> Path:
    override = os.environ.get("CERBERE_CLI_AUDIT_PATH")
    if override:
        return Path(override).expanduser()
    return Path.home() / ".local" / "state" / "cerbere-ag" / "cli-audit.jsonl"


def write_audit(event: dict) -> None:
    path = _audit_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "component": "cerbere-cli",
        **event,
    }
    fd = os.open(path, os.O_APPEND | os.O_CREAT | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as stream:
        stream.write(json.dumps(payload, sort_keys=True) + "\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cerbere-cli", description="Local command guard for Cerbere AG"
    )
    sub = parser.add_subparsers(dest="action", required=True)
    for name, help_text in (
        ("scan", "inspect a command without executing it"),
        ("run", "inspect and then execute a command without a shell"),
    ):
        child = sub.add_parser(name, help=help_text)
        child.add_argument("--cwd", default=os.getcwd(), help="workspace root")
        if name == "run":
            child.add_argument("--timeout", type=float, default=300.0)
            child.add_argument(
                "--isolation", choices=("required", "off"), default="required"
            )
        child.add_argument("command", nargs=argparse.REMAINDER)
    sub.add_parser("policy", help="show the built-in baseline policy")
    audit = sub.add_parser("audit", help="show the local audit log")
    audit.add_argument("--limit", type=int, default=20)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.action == "policy":
        print(
            json.dumps(
                {
                    "mode": "enforce",
                    "default": "shared DecisionEngine + HostSecurityPolicy",
                    "deny": [
                        "shell interpreters",
                        "recursive forced deletion",
                        "filesystem formatting",
                        "raw device writes",
                        "shutdown/reboot",
                        "possible secrets in argv",
                    ],
                    "execution": "supervised process group; required OS sandbox by default",
                    "limitations": [
                        "does not intercept commands launched outside cerbere-cli",
                        "Linux requires bubblewrap; macOS requires sandbox-exec",
                        "Windows isolation requires Docker Desktop Linux containers and a trusted sandbox image",
                        "network is disabled inside supported required sandboxes",
                    ],
                },
                indent=2,
            )
        )
        return 0
    if args.action == "audit":
        path = _audit_path()
        if not path.exists():
            print("No audit events yet.")
            return 0
        lines = path.read_text(encoding="utf-8").splitlines()[
            -max(1, min(args.limit, 1000)) :
        ]
        for line in lines:
            print(line)
        return 0
    command = list(args.command)
    if command and command[0] == "--":
        command.pop(0)
    decision = inspect_command(command)
    if decision["decision"] == "DENY":
        write_audit({"action": args.action, **decision})
        print(json.dumps(decision, indent=2))
        return 126
    if args.action == "scan":
        from agentguard.cli_runtime import evaluate_runtime

        runtime = evaluate_runtime(command, workspace=args.cwd)
        payload = {
            **decision,
            "runtime_allowed": runtime.allowed,
            "runtime_reasons": list(runtime.reasons),
            "shared_policy": runtime.policy_result,
        }
        write_audit({"action": "scan", **payload})
        print(json.dumps(payload, indent=2))
        return 0 if runtime.allowed else 126
    try:
        from agentguard.cli_runtime import execute

        allowlist = tuple(
            x.strip()
            for x in os.getenv("AGENTGUARD_CLI_EGRESS_ALLOWLIST", "").split(",")
            if x.strip()
        )
        denylist = tuple(
            x.strip()
            for x in os.getenv("AGENTGUARD_CLI_EGRESS_DENYLIST", "").split(",")
            if x.strip()
        )
        write_audit({"action": "run_requested", **decision})
        code = execute(
            command,
            workspace=args.cwd,
            timeout=args.timeout,
            isolation=args.isolation,
            allowed_egress=allowlist,
            denied_egress=denylist,
        )
        write_audit(
            {
                "action": "execution_result",
                "returncode": code,
                "command": decision["command"],
                "isolation": args.isolation,
            }
        )
        return code
    except FileNotFoundError:
        print(f"Executable not found: {command[0]}", file=sys.stderr)
        return 127
    except (PermissionError, RuntimeError, TimeoutError, ValueError) as exc:
        reason = _redact(str(exc))
        write_audit(
            {
                "action": "execution_denied",
                "reason": reason,
                "command": decision["command"],
            }
        )
        print(f"Cerbere blocked execution: {reason}", file=sys.stderr)
        return 126


if __name__ == "__main__":
    raise SystemExit(main())
