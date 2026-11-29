import hashlib
import json
from pathlib import Path

from mcp_auth.audit import AuditLogger, hash_client_key


def test_audit_log_format_and_redaction(tmp_path: Path) -> None:
    secret = "top-secret-api-key"
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(path)
    record = logger.log(
        client_key=secret,
        tool_name="search_docs",
        ip="192.0.2.10",
        success=False,
        error="unauthorized",
    )
    stored = json.loads(path.read_text(encoding="utf-8").splitlines()[0])
    assert set(stored) == {"client_key", "tool_name", "timestamp", "ip", "success", "error"}
    assert stored["client_key"] == hashlib.sha256(secret.encode()).hexdigest()[:8]
    assert stored["tool_name"] == "search_docs"
    assert stored["success"] is False
    assert stored["error"] == "unauthorized"
    assert secret not in path.read_text(encoding="utf-8")
    assert record == stored


def test_hash_is_eight_hex_characters() -> None:
    assert len(hash_client_key("key")) == 8
    assert hash_client_key(None) == "anonymous"
