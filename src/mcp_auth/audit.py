"""Structured JSON-lines audit logging."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def hash_client_key(key: str | None) -> str:
    """Return the first eight hexadecimal characters of a SHA-256 digest."""
    if not key:
        return "anonymous"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]


class AuditLogger:
    """Write one JSON object per event; raw credentials are never written."""

    def __init__(self, path: str | Path | None = None, logger: logging.Logger | None = None) -> None:
        self.path = Path(path) if path is not None else None
        self.logger = logger or logging.getLogger("mcp_auth.audit")
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        *,
        client_key: str | None,
        tool_name: str,
        ip: str | None,
        success: bool,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Emit an audit record and return the sanitized record."""
        record: dict[str, Any] = {
            "client_key": hash_client_key(client_key),
            "tool_name": tool_name,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "ip": ip,
            "success": success,
            "error": error,
        }
        serialized = json.dumps(record, separators=(",", ":"), ensure_ascii=False)
        if self.path is not None:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(serialized + "\n")
        self.logger.info("%s", serialized)
        return record
