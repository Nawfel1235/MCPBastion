"""API-key validation and per-key sliding-window rate limiting."""

from __future__ import annotations

import asyncio
import hmac
import json
import os
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Deque


class ApiKeyConfigurationError(ValueError):
    """Raised when an API-key configuration file is invalid."""


class ApiKeyValidator:
    """Validate bearer API keys without exposing secrets in comparisons."""

    def __init__(self, keys: set[str] | None = None) -> None:
        self._keys = frozenset(key.strip() for key in (keys or set()) if key.strip())

    @classmethod
    def from_env(cls) -> "ApiKeyValidator":
        """Load keys from MCP_AUTH_KEYS and/or MCP_AUTH_KEYS_FILE."""
        keys = {item.strip() for item in os.getenv("MCP_AUTH_KEYS", "").split(",") if item.strip()}
        file_name = os.getenv("MCP_AUTH_KEYS_FILE")
        if file_name:
            path = Path(file_name).expanduser()
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise ApiKeyConfigurationError(f"Unable to read API key file: {path}") from exc
            if isinstance(payload, list):
                file_keys = payload
            elif isinstance(payload, dict):
                file_keys = payload.get("keys")
            else:
                file_keys = None
            if not isinstance(file_keys, list) or not all(isinstance(value, str) for value in file_keys):
                raise ApiKeyConfigurationError("API key JSON must be a list or contain a 'keys' list.")
            keys.update(value.strip() for value in file_keys if value.strip())
        return cls(keys)

    def validate(self, candidate: str) -> bool:
        """Return True only when candidate matches one configured key."""
        if not candidate or not self._keys:
            return False
        return any(hmac.compare_digest(candidate, key) for key in self._keys)

    @property
    def configured(self) -> bool:
        return bool(self._keys)


class SlidingWindowRateLimiter:
    """Async per-identity sliding-window limiter.

    The limiter is process-local. Use a shared backend such as Redis when
    running multiple worker processes or replicas.
    """

    def __init__(self, limit: int = 60, window_seconds: float = 60.0) -> None:
        if limit < 1:
            raise ValueError("limit must be at least 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.limit = limit
        self.window_seconds = window_seconds
        self._events: dict[str, Deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def consume(self, identity: str) -> tuple[bool, float]:
        """Consume one request; return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        async with self._lock:
            events = self._events[identity]
            cutoff = now - self.window_seconds
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= self.limit:
                return False, max(0.0, self.window_seconds - (now - events[0]))
            events.append(now)
            return True, 0.0

    async def reset(self, identity: str | None = None) -> None:
        """Clear one identity or all identities; useful for administration/tests."""
        async with self._lock:
            if identity is None:
                self._events.clear()
            else:
                self._events.pop(identity, None)
