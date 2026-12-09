import os

import pytest
from cryptography.fernet import Fernet

from collector.api.llm_judge import _cipher


def test_cipher_generates_and_persists_key_without_customer_configuration(
    tmp_path, monkeypatch
):
    key_file = tmp_path / "secrets" / "byok.key"
    monkeypatch.delenv("AGENTGUARD_SECRETS_ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("AGENTGUARD_SECRETS_KEY_FILE", str(key_file))

    first_cipher = _cipher()
    encrypted = first_cipher.encrypt(b"customer-provider-key")

    assert key_file.exists()
    assert first_cipher.decrypt(encrypted) == b"customer-provider-key"

    # A fresh worker/process resolves the same persisted key after restart.
    second_cipher = _cipher()
    assert second_cipher.decrypt(encrypted) == b"customer-provider-key"


def test_explicit_environment_key_takes_precedence(tmp_path, monkeypatch):
    explicit_key = Fernet.generate_key().decode()
    key_file = tmp_path / "must-not-be-created.key"
    monkeypatch.setenv("AGENTGUARD_SECRETS_ENCRYPTION_KEY", explicit_key)
    monkeypatch.setenv("AGENTGUARD_SECRETS_KEY_FILE", str(key_file))

    cipher = _cipher()

    assert cipher.decrypt(cipher.encrypt(b"provider-key")) == b"provider-key"
    assert not key_file.exists()


def test_invalid_explicit_encryption_key_fails_closed(monkeypatch):
    monkeypatch.setenv("AGENTGUARD_SECRETS_ENCRYPTION_KEY", "not-a-fernet-key")

    with pytest.raises(RuntimeError, match="BYOK encryption key is invalid"):
        _cipher()


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission check")
def test_generated_key_file_is_private(tmp_path, monkeypatch):
    key_file = tmp_path / "byok.key"
    monkeypatch.delenv("AGENTGUARD_SECRETS_ENCRYPTION_KEY", raising=False)
    monkeypatch.setenv("AGENTGUARD_SECRETS_KEY_FILE", str(key_file))

    _cipher()

    assert key_file.stat().st_mode & 0o777 == 0o600
