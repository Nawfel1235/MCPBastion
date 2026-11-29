import time

import httpx
import pytest

from mcp_auth.oauth import OAuthTokenValidator


@pytest.mark.asyncio
async def test_oauth_token_is_validated() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        assert request.content.decode() == "token=valid-token"
        return httpx.Response(200, json={"active": True, "scope": "tools"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        validator = OAuthTokenValidator("https://idp.example.com/introspect", client=client)
        assert await validator.validate("valid-token")


@pytest.mark.asyncio
async def test_expired_oauth_token_is_rejected() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"active": True, "exp": time.time() - 10})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        validator = OAuthTokenValidator("https://idp.example.com/introspect", client=client)
        assert not await validator.validate("expired-token")


@pytest.mark.asyncio
async def test_inactive_oauth_token_is_rejected() -> None:
    async def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"active": False})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        validator = OAuthTokenValidator("https://idp.example.com/introspect", client=client)
        assert not await validator.validate("revoked-token")


def test_oauth_requires_secure_endpoint() -> None:
    with pytest.raises(ValueError):
        OAuthTokenValidator("http://idp.example.com/introspect")
