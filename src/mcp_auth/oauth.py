"""OAuth 2.1 bearer-token validation using an RFC 7662 introspection endpoint."""

from __future__ import annotations

import time
from typing import Any

import httpx


class OAuthValidationError(Exception):
    """Raised when an OAuth token cannot be validated."""


class OAuthTokenValidator:
    """Validate opaque access tokens through an OAuth introspection endpoint.

    The endpoint must return an active boolean. If it returns an exp claim,
    the claim is checked locally as an additional expiry safeguard.
    """

    def __init__(
        self,
        token_url: str,
        *,
        client_id: str | None = None,
        client_secret: str | None = None,
        timeout: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not token_url.startswith("https://") and not token_url.startswith("http://localhost"):
            raise ValueError("OAuth token_url must use HTTPS (HTTP is allowed only on localhost).")
        self.token_url = token_url
        self.client_id = client_id
        self.client_secret = client_secret
        self.timeout = timeout
        self._client = client

    async def validate(self, token: str) -> bool:
        """Return True when the introspection endpoint confirms an active token."""
        if not token:
            return False
        auth = (self.client_id, self.client_secret or "") if self.client_id is not None else None
        try:
            if self._client is not None:
                response = await self._client.post(
                    self.token_url, data={"token": token}, auth=auth, timeout=self.timeout
                )
            else:
                async with httpx.AsyncClient(timeout=self.timeout) as client:
                    response = await client.post(self.token_url, data={"token": token}, auth=auth)
            response.raise_for_status()
            payload: dict[str, Any] = response.json()
        except (httpx.HTTPError, ValueError) as exc:
            raise OAuthValidationError("OAuth token validation request failed.") from exc
        if payload.get("active") is not True:
            return False
        expires_at = payload.get("exp")
        if expires_at is not None:
            try:
                if float(expires_at) <= time.time():
                    return False
            except (TypeError, ValueError):
                return False
        return True
