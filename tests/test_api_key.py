import json

from pathlib import Path

import pytest
from _pytest.monkeypatch import MonkeyPatch

from mcp_auth.api_key import ApiKeyConfigurationError, ApiKeyValidator


def test_valid_key_is_accepted() -> None:
    assert ApiKeyValidator({"alpha-secret"}).validate("alpha-secret")


def test_invalid_key_is_rejected() -> None:
    assert not ApiKeyValidator({"alpha-secret"}).validate("wrong-secret")


def test_unknown_key_is_rejected() -> None:
    assert not ApiKeyValidator({"known"}).validate("unknown")


def test_empty_key_set_fails_closed() -> None:
    assert not ApiKeyValidator().validate("anything")


def test_keys_load_from_environment_and_json_file(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    key_file = tmp_path / "keys.json"
    key_file.write_text(json.dumps({"keys": ["from-file"]}), encoding="utf-8")
    monkeypatch.setenv("MCP_AUTH_KEYS", "from-env, another")
    monkeypatch.setenv("MCP_AUTH_KEYS_FILE", str(key_file))
    validator = ApiKeyValidator.from_env()
    assert validator.validate("from-env")
    assert validator.validate("another")
    assert validator.validate("from-file")


def test_invalid_json_shape_is_rejected(tmp_path: Path, monkeypatch: MonkeyPatch) -> None:
    key_file = tmp_path / "keys.json"
    key_file.write_text('{"unexpected": []}', encoding="utf-8")
    monkeypatch.setenv("MCP_AUTH_KEYS_FILE", str(key_file))
    with pytest.raises(ApiKeyConfigurationError):
        ApiKeyValidator.from_env()
