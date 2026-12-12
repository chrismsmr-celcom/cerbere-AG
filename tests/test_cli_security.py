from agentguard.cli_security import inspect_command


def test_allows_benign_command():
    assert inspect_command(["git", "status", "--short"])["decision"] == "ALLOW"


def test_denies_recursive_forced_delete():
    result = inspect_command(["rm", "-rf", "/tmp/demo"])
    assert result["decision"] == "DENY"
    assert "recursive forced deletion" in result["reasons"]


def test_denies_shell_interpreter():
    assert inspect_command(["bash", "-c", "echo hello"])["decision"] == "DENY"


def test_redacts_secret_from_report():
    result = inspect_command(["tool", "--api-key=supersecretvalue"])
    assert result["decision"] == "DENY"
    assert "supersecretvalue" not in str(result)


def test_empty_command_is_denied():
    assert inspect_command([])["decision"] == "DENY"


def test_allows_shell_script_file_for_os_sandboxing():
    assert inspect_command(["bash", "scripts/check.sh"])["decision"] == "ALLOW"


def test_denies_powershell_encoded_command():
    assert inspect_command(["pwsh", "-EncodedCommand", "YQ=="])["decision"] == "DENY"
