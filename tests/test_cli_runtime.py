import pytest

from agentguard.cli_runtime import evaluate_runtime, isolated_command


def test_runtime_uses_shared_decision_engine_for_safe_command(tmp_path):
    result = evaluate_runtime(["git", "status"], workspace=tmp_path)
    assert result.allowed is True
    assert result.policy_result["decision"] == "allow"


def test_runtime_blocks_shell_injection_syntax(tmp_path):
    result = evaluate_runtime(["bash", "-c", "echo hi"], workspace=tmp_path)
    assert result.allowed is False


def test_runtime_blocks_paths_outside_workspace(tmp_path):
    result = evaluate_runtime(["cat", "/etc/passwd"], workspace=tmp_path)
    assert result.allowed is False
    assert "escapes workspace" in result.reasons[0]


def test_network_requires_explicit_public_destination_allowlist(tmp_path):
    result = evaluate_runtime(["curl", "https://example.com"], workspace=tmp_path)
    assert result.allowed is False


def test_windows_isolation_uses_docker_backend(tmp_path, monkeypatch):
    monkeypatch.setattr("agentguard.cli_runtime.sys.platform", "win32")
    monkeypatch.setattr("agentguard.cli_runtime.os.name", "nt")
    monkeypatch.setattr("agentguard.cli_runtime.shutil.which", lambda _: "docker")
    command, backend = isolated_command(["python", "--version"], tmp_path, "required")
    assert backend == "windows-docker-linux-container"
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command


def test_runtime_blocks_absolute_path_embedded_in_option(tmp_path):
    result = evaluate_runtime(
        ["tool", "--output=/etc/ssh/sshd_config"],
        workspace=tmp_path,
    )
    assert result.allowed is False


def test_windows_isolation_uses_networkless_docker_container(
    tmp_path, monkeypatch
):
    monkeypatch.setattr("agentguard.cli_runtime.os.name", "nt")
    monkeypatch.setattr("agentguard.cli_runtime.sys.platform", "win32")
    monkeypatch.setattr("agentguard.cli_runtime.shutil.which", lambda _: "docker")
    command, backend = isolated_command(["python", "--version"], tmp_path, "required")
    assert backend == "windows-docker-linux-container"
    assert "--network" in command
    assert command[command.index("--network") + 1] == "none"
    assert "--read-only" in command
    assert "--cap-drop" in command
    assert command[-3:] == ["alpine:3.20", "python", "--version"]


def test_windows_isolation_fails_closed_without_docker(tmp_path, monkeypatch):
    monkeypatch.setattr("agentguard.cli_runtime.os.name", "nt")
    monkeypatch.setattr("agentguard.cli_runtime.sys.platform", "win32")
    monkeypatch.setattr("agentguard.cli_runtime.shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="Docker Desktop"):
        isolated_command(["whoami"], tmp_path, "required")
