"""Cross-platform execution controls for Cerbere CLI.

Policy evaluation is shared with DecisionEngine and HostSecurityPolicy.
OS containment is only claimed when a native backend is active. Required
isolation fails closed when the platform cannot provide the requested control.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from agentguard.decision_engine import DecisionEngine, DecisionRequest
from agentguard.egress import evaluate_egress
from agentguard.host_security import HostSecurityPolicy


@dataclass(frozen=True)
class RuntimeDecision:
    allowed: bool
    reasons: tuple[str, ...]
    policy_result: dict
    isolation_backend: str


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.resolve(strict=False).relative_to(root.resolve(strict=True))
        return True
    except (OSError, ValueError):
        return False


def _path_arguments(argv: Sequence[str]) -> list[str]:
    paths: list[str] = []
    for value in argv[1:]:
        if value.startswith(("http://", "https://")):
            continue
        candidate = value.split("=", 1)[1] if "=" in value else value
        candidate = candidate.removeprefix("@")
        if candidate.startswith("-") or not candidate:
            continue
        if "/" in candidate or "\\" in candidate or candidate in {".", ".."}:
            paths.append(candidate)
    return paths


def evaluate_runtime(
    argv: Sequence[str],
    *,
    workspace: str | Path,
    agent_id: str = "local-cli",
    allowed_egress: tuple[str, ...] = (),
    denied_egress: tuple[str, ...] = (),
) -> RuntimeDecision:
    workspace_path = Path(workspace).expanduser().resolve(strict=True)
    host = HostSecurityPolicy().evaluate_command(__import__("shlex").join(argv))
    if not host.allowed:
        return RuntimeDecision(False, (host.reason,), {"decision": "block"}, "none")

    for value in _path_arguments(argv):
        path = Path(value).expanduser()
        if path.is_absolute() and not _is_within(path, workspace_path):
            return RuntimeDecision(
                False,
                (f"Filesystem path escapes workspace: {value}",),
                {"decision": "block"},
                "none",
            )
        if not path.is_absolute() and not _is_within(
            workspace_path / path, workspace_path
        ):
            return RuntimeDecision(
                False,
                (f"Filesystem path escapes workspace: {value}",),
                {"decision": "block"},
                "none",
            )

    executable = Path(argv[0]).name.lower()
    network_tools = {
        "curl",
        "wget",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "ftp",
    }
    network_intent = executable in network_tools or any(
        token.startswith(("http://", "https://")) for token in argv
    )
    destinations = [
        token for token in argv if token.startswith(("http://", "https://"))
    ]
    for destination in destinations:
        egress = evaluate_egress(
            destination, allowed_egress, denied_egress, default_allow=False
        )
        if not egress.allowed:
            return RuntimeDecision(
                False,
                (f"Network egress denied: {egress.reason}",),
                {"decision": "block"},
                "none",
            )
    if network_intent and not destinations:
        return RuntimeDecision(
            False,
            ("Network command has no explicit allowlisted destination",),
            {"decision": "block"},
            "none",
        )
    engine = DecisionEngine()
    result = engine.evaluate(
        DecisionRequest(
            agent_id=agent_id,
            tool_name="cli.execute",
            tool_category="network" if network_intent else "read",
            identity_trusted=True,
            tool_registered=True,
            external_side_effect=network_intent,
            irreversible=False,
            taint_level="PUBLIC",
            metadata={"surface": "cli", "executable": executable},
        )
    )
    if result.decision.value != "allow":
        return RuntimeDecision(False, tuple(result.reasons), result.to_dict(), "none")
    return RuntimeDecision(
        True, tuple(host.reason for _ in [0]), result.to_dict(), "pending"
    )


def _linux_command(argv: Sequence[str], workspace: Path) -> tuple[list[str], str]:
    bwrap = shutil.which("bwrap")
    if not bwrap:
        raise RuntimeError(
            "Linux isolation requires bubblewrap (bwrap); install it or use --isolation off explicitly"
        )
    args = [
        bwrap,
        "--die-with-parent",
        "--new-session",
        "--unshare-all",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/",
        "/",
        "--bind",
        str(workspace),
        str(workspace),
        "--tmpfs",
        "/tmp",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--chdir",
        str(workspace),
        "--",
    ]
    args.extend(argv)
    return args, "linux-bubblewrap-no-network"


def _macos_command(argv: Sequence[str], workspace: Path) -> tuple[list[str], str]:
    sandbox = shutil.which("sandbox-exec")
    if not sandbox:
        raise RuntimeError(
            "macOS isolation requires sandbox-exec; refusing to claim filesystem/network isolation"
        )
    workspace_value = str(workspace)
    if any(char in workspace_value for char in ('"', "\\", "\n", "\r")):
        raise RuntimeError(
            "Workspace path contains characters unsupported by the macOS sandbox profile"
        )
    profile = (
        "(version 1)\n(deny default)\n(allow process*)\n"
        '(allow file-read* (subpath "/System") (subpath "/usr") '
        '(subpath "/bin") (subpath "/Library") (subpath "/private/var/db") '
        f'(subpath "{workspace_value}"))\n'
        f'(allow file-write* (subpath "{workspace_value}") (subpath "/private/tmp"))\n'
        "(deny network*)\n"
    )
    with tempfile.NamedTemporaryFile(
        "w", suffix=".sb", delete=False, encoding="utf-8"
    ) as handle:
        handle.write(profile)
        profile_path = handle.name
    return [sandbox, "-f", profile_path, *argv], f"macos-sandbox-exec:{profile_path}"


def _windows_command(argv: Sequence[str], workspace: Path) -> tuple[list[str], str]:
    """Run Windows-hosted CLI commands in a disposable Linux container.

    Docker Desktop's Linux VM supplies the isolation boundary. The container
    has no network, a read-only root filesystem, and only the workspace bind
    mounted writable. The selected image must contain the requested executable.
    """
    docker = shutil.which("docker")
    if not docker:
        raise RuntimeError(
            "Windows required isolation needs Docker Desktop with the Linux container engine and docker on PATH"
        )
    image = os.getenv("AGENTGUARD_CLI_SANDBOX_IMAGE", "alpine:3.20").strip()
    if not image or image.startswith("-"):
        raise RuntimeError(
            "AGENTGUARD_CLI_SANDBOX_IMAGE must be a valid image reference"
        )
    return (
        [
            docker,
            "run",
            "--rm",
            "--pull=missing",
            "--network",
            "none",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
            "--mount",
            f"type=bind,source={workspace},target=/workspace",
            "--workdir",
            "/workspace",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "128",
            "--memory",
            "1g",
            "--cpus",
            "2",
            "--user",
            "0:0",
            image,
            *argv,
        ],
        "windows-docker-linux-container",
    )


def isolated_command(
    argv: Sequence[str], workspace: Path, mode: str
) -> tuple[list[str], str]:
    if mode == "off":
        return list(argv), "disabled-by-user"
    if sys.platform.startswith("linux"):
        return _linux_command(argv, workspace)
    if sys.platform == "darwin":
        return _macos_command(argv, workspace)
    if os.name == "nt":
        return _windows_command(argv, workspace)
    raise RuntimeError(f"No isolation backend for platform: {sys.platform}")


def execute(
    argv: Sequence[str],
    *,
    workspace: str | Path,
    timeout: float = 300.0,
    isolation: str = "required",
    allowed_egress: tuple[str, ...] = (),
    denied_egress: tuple[str, ...] = (),
) -> int:
    if not argv:
        raise ValueError("empty command")
    root = Path(workspace).expanduser().resolve(strict=True)
    decision = evaluate_runtime(
        argv, workspace=root, allowed_egress=allowed_egress, denied_egress=denied_egress
    )
    if not decision.allowed:
        raise PermissionError("; ".join(decision.reasons))
    network_tools = {
        "curl",
        "wget",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "ftp",
    }
    network_intent = Path(argv[0]).name.lower() in network_tools or any(
        token.startswith(("http://", "https://")) for token in argv
    )
    if isolation == "required" and network_intent:
        raise PermissionError(
            "Outbound networking is disabled in required isolation; destination-aware egress proxy is not implemented"
        )
    command, backend = isolated_command(argv, root, isolation)
    cidfile: str | None = None
    if backend == "windows-docker-linux-container":
        with tempfile.NamedTemporaryFile(
            "w", suffix=".cid", delete=False, encoding="utf-8"
        ) as handle:
            cidfile = handle.name
        Path(cidfile).unlink(missing_ok=True)
        command[2:2] = ["--cidfile", cidfile]
    env = {
        key: value
        for key, value in os.environ.items()
        if key
        in {
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "SYSTEMROOT",
            "WINDIR",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "PATHEXT",
            "COMSPEC",
        }
        or key.startswith("LC_")
    }
    kwargs = {"cwd": str(root), "env": env, "shell": False}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    process = subprocess.Popen(command, **kwargs)
    try:
        return process.wait(timeout=max(1.0, min(float(timeout), 3600.0)))
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            if cidfile:
                try:
                    container_id = Path(cidfile).read_text(encoding="utf-8").strip()
                    if container_id:
                        subprocess.run(
                            ["docker", "kill", container_id],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL,
                            check=False,
                            timeout=10,
                        )
                except (OSError, subprocess.SubprocessError):
                    pass
            subprocess.run(
                ["taskkill", "/PID", str(process.pid), "/T", "/F"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        else:
            try:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=3)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        raise TimeoutError(
            f"Command exceeded {timeout} seconds; process group terminated"
        )
    finally:
        if backend.startswith("macos-sandbox-exec:"):
            Path(backend.split(":", 1)[1]).unlink(missing_ok=True)
        if cidfile:
            Path(cidfile).unlink(missing_ok=True)
