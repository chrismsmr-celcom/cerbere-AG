"""Hardened OCI launcher for MCP stdio upstreams.

The OCI runtime is the isolation boundary. This module deliberately accepts a
small configuration surface and never forwards the gateway's full environment.
"""

from __future__ import annotations

import math
import re
import shutil
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class SandboxError(ValueError):
    """Sandbox configuration or runtime could not be safely applied."""


@dataclass(frozen=True)
class SandboxConfig:
    runtime: str
    image: str
    workspace: str | None = None
    mount_path: str = "/workspace"
    workspace_read_only: bool = True
    network: str = "none"
    memory: str = "512m"
    cpus: float = 1.0
    pids_limit: int = 128
    user: str = "10001:10001"
    env_allowlist: tuple[str, ...] = ()


_IMAGE_DIGEST = re.compile(r"^[A-Za-z0-9._/:+-]+@sha256:[0-9a-f]{64}$")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MEMORY = re.compile(r"^[1-9][0-9]*(?:k|m|g)$", re.IGNORECASE)
_MOUNT_PATH = re.compile(r"^/[A-Za-z0-9_./-]+$")


def parse_sandbox_config(raw: Any, *, label: str) -> SandboxConfig | None:
    if raw is None or raw is False:
        return None
    if not isinstance(raw, dict):
        raise SandboxError(f"Server '{label}': sandbox must be an object")
    runtime = raw.get("runtime", "docker")
    if not isinstance(runtime, str) or runtime not in {"docker", "podman"}:
        raise SandboxError(
            f"Server '{label}': sandbox runtime must be docker or podman"
        )
    image = raw.get("image")
    if not isinstance(image, str) or not _IMAGE_DIGEST.fullmatch(image):
        raise SandboxError(
            f"Server '{label}': sandbox image must be pinned by sha256 digest"
        )
    network = raw.get("network", "none")
    if not isinstance(network, str) or network not in {"none", "bridge"}:
        raise SandboxError(f"Server '{label}': sandbox network must be none or bridge")
    memory = raw.get("memory", "512m")
    if not isinstance(memory, str) or not _MEMORY.fullmatch(memory):
        raise SandboxError(f"Server '{label}': sandbox memory must be e.g. 512m or 2g")
    memory_match = re.fullmatch(r"([1-9][0-9]*)([kmg])", memory.lower())
    memory_value = (
        int(memory_match.group(1))
        * {"k": 1024, "m": 1024**2, "g": 1024**3}[memory_match.group(2)]
    )
    if not 64 * 1024**2 <= memory_value <= 16 * 1024**3:
        raise SandboxError(
            f"Server '{label}': sandbox memory must be between 64m and 16g"
        )
    cpus = raw.get("cpus", 1.0)
    if isinstance(cpus, bool) or not isinstance(cpus, (int, float)):
        raise SandboxError(f"Server '{label}': sandbox cpus must be a number")
    if not math.isfinite(float(cpus)) or not 0.1 <= float(cpus) <= 8:
        raise SandboxError(f"Server '{label}': sandbox cpus must be between 0.1 and 8")
    pids_limit = raw.get("pids_limit", 128)
    if isinstance(pids_limit, bool) or not isinstance(pids_limit, int):
        raise SandboxError(f"Server '{label}': sandbox pids_limit must be an integer")
    if not 16 <= pids_limit <= 4096:
        raise SandboxError(f"Server '{label}': sandbox pids_limit must be 16..4096")
    user = raw.get("user", "10001:10001")
    if not isinstance(user, str) or not re.fullmatch(r"[1-9][0-9]*:[1-9][0-9]*", user):
        raise SandboxError(f"Server '{label}': sandbox user must be a non-root UID:GID")
    mount_path = raw.get("mount_path", "/workspace")
    if not isinstance(mount_path, str) or not _MOUNT_PATH.fullmatch(mount_path):
        raise SandboxError(
            f"Server '{label}': sandbox mount_path must be an absolute safe path"
        )
    if ".." in Path(mount_path).parts:
        raise SandboxError(f"Server '{label}': sandbox mount_path cannot contain '..'")
    workspace = raw.get("workspace")
    if workspace is not None:
        if not isinstance(workspace, str) or not workspace.strip():
            raise SandboxError(f"Server '{label}': sandbox workspace must be a path")
        try:
            host_path = Path(workspace).expanduser().resolve(strict=True)
        except OSError as exc:
            raise SandboxError(
                f"Server '{label}': sandbox workspace does not exist"
            ) from exc
        if not host_path.is_dir():
            raise SandboxError(
                f"Server '{label}': sandbox workspace must be a directory"
            )
        if any(char in str(host_path) for char in (":", ",")):
            raise SandboxError(
                f"Server '{label}': sandbox workspace path contains unsafe characters"
            )
        workspace = str(host_path)
    workspace_read_only = raw.get("workspace_read_only", True)
    if not isinstance(workspace_read_only, bool):
        raise SandboxError(f"Server '{label}': workspace_read_only must be a boolean")
    env_allowlist = raw.get("env_allowlist", [])
    if not isinstance(env_allowlist, list) or any(
        not isinstance(name, str) or not _ENV_NAME.fullmatch(name)
        for name in env_allowlist
    ):
        raise SandboxError(
            f"Server '{label}': sandbox env_allowlist must contain environment names"
        )
    if len(set(env_allowlist)) != len(env_allowlist):
        raise SandboxError(
            f"Server '{label}': sandbox env_allowlist contains duplicates"
        )
    return SandboxConfig(
        runtime=runtime,
        image=image,
        workspace=workspace,
        mount_path=mount_path,
        workspace_read_only=workspace_read_only,
        network=network,
        memory=memory,
        cpus=float(cpus),
        pids_limit=pids_limit,
        user=user,
        env_allowlist=tuple(env_allowlist),
    )


def build_sandbox_command(
    config: SandboxConfig,
    command: Sequence[str],
    host_env: Mapping[str, str] | None,
    *,
    runtime_binary: str | None = None,
) -> tuple[str, list[str], dict[str, str]]:
    """Return runtime executable, argv and stdio env for an isolated MCP process."""
    if not command or any(not isinstance(part, str) or not part for part in command):
        raise SandboxError("Sandbox upstream command must be a non-empty string list")
    executable = runtime_binary or shutil.which(config.runtime)
    if not executable:
        raise SandboxError(
            f"Sandbox runtime '{config.runtime}' is not installed or not on PATH"
        )
    source_env = host_env or {}
    forwarded: dict[str, str] = {}
    for name in config.env_allowlist:
        if name not in source_env:
            raise SandboxError(
                f"Sandbox allowlisted environment variable is missing: {name}"
            )
        forwarded[name] = str(source_env[name])

    args = [
        "run",
        "--rm",
        "-i",
        "--pull=never",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        f"--pids-limit={config.pids_limit}",
        f"--memory={config.memory}",
        f"--cpus={config.cpus:g}",
        f"--user={config.user}",
        f"--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,uid={config.user.split(':', 1)[0]},gid={config.user.split(':', 1)[1]}",
        f"--network={config.network}",
    ]
    if config.workspace:
        mode = "ro" if config.workspace_read_only else "rw"
        args.extend(["--volume", f"{config.workspace}:{config.mount_path}:{mode}"])
    for name, value in forwarded.items():
        args.extend(["--env", f"{name}={value}"])
    args.extend([config.image, "--", *command])
    # These variables configure the host-side OCI CLI only; they are never
    # passed into the container unless separately named in env_allowlist.
    runtime_env = {
        name: str(source_env[name])
        for name in (
            "HOME",
            "PATH",
            "DOCKER_HOST",
            "DOCKER_CONTEXT",
            "DOCKER_CONFIG",
            "DOCKER_TLS_VERIFY",
            "DOCKER_CERT_PATH",
            "CONTAINER_HOST",
            "CONTAINERS_CONF",
            "REGISTRY_AUTH_FILE",
            "XDG_RUNTIME_DIR",
            "TMPDIR",
        )
        if name in source_env
    }
    return executable, args, runtime_env
