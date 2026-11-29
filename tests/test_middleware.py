from pathlib import Path
from types import SimpleNamespace
from typing import Any

from _pytest.monkeypatch import MonkeyPatch
from starlette.types import Message, Receive, Scope, Send

import pytest
from fastmcp.exceptions import ToolError

import mcp_auth.middleware as middleware_module
from mcp_auth.api_key import ApiKeyValidator, SlidingWindowRateLimiter
from mcp_auth.audit import AuditLogger
from mcp_auth.middleware import MCPAuthMiddleware, RetryAfterASGIMiddleware


@pytest.fixture
def request_context(monkeypatch: MonkeyPatch) -> Any:
    monkeypatch.setattr(middleware_module, "get_http_headers", lambda: {"authorization": "Bearer valid"})
    monkeypatch.setattr(middleware_module, "get_http_request", lambda: None)
    return SimpleNamespace(message=SimpleNamespace(name="sample_tool"))


@pytest.mark.asyncio
async def test_middleware_accepts_valid_key(request_context: Any, tmp_path: Path) -> None:
    audit = AuditLogger(tmp_path / "audit.jsonl")
    middleware = MCPAuthMiddleware(api_keys=ApiKeyValidator({"valid"}), audit=audit)
    result = await middleware.on_call_tool(request_context, lambda _ctx: _return("ok"))
    assert result == "ok"


@pytest.mark.asyncio
async def test_middleware_rejects_invalid_key(request_context: Any, monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr(middleware_module, "get_http_headers", lambda: {"authorization": "Bearer invalid"})
    middleware = MCPAuthMiddleware(api_keys=ApiKeyValidator({"valid"}))
    with pytest.raises(ToolError, match="invalid or unknown"):
        await middleware.on_call_tool(request_context, lambda _ctx: _return("should not run"))


@pytest.mark.asyncio
async def test_middleware_rejects_unknown_key(request_context: Any, monkeypatch: MonkeyPatch) -> None:
    monkeypatch.setattr(middleware_module, "get_http_headers", lambda: {"authorization": "Bearer unknown"})
    middleware = MCPAuthMiddleware(api_keys=ApiKeyValidator({"valid"}))
    with pytest.raises(ToolError):
        await middleware.on_call_tool(request_context, lambda _ctx: _return("should not run"))


@pytest.mark.asyncio
async def test_middleware_enforces_limit(request_context: Any) -> None:
    middleware = MCPAuthMiddleware(
        api_keys=ApiKeyValidator({"valid"}),
        rate_limiter=SlidingWindowRateLimiter(limit=1, window_seconds=60),
    )
    await middleware.on_call_tool(request_context, lambda _ctx: _return("first"))
    with pytest.raises(ToolError, match="Retry-After"):
        await middleware.on_call_tool(request_context, lambda _ctx: _return("second"))


@pytest.mark.asyncio
async def test_asgi_adapter_returns_http_429_and_retry_after() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json; charset=utf-8")]})
        await send({
            "type": "http.response.body",
            "body": b'{"error":"Rate limit exceeded (429). Retry-After: 7 seconds."}',
            "more_body": False,
        })

    output: list[Message] = []
    async def receive() -> Message:
        return {"type": "http.request", "body": b"", "more_body": False}
    async def send(message: Message) -> None:
        output.append(message)

    wrapped = RetryAfterASGIMiddleware(app)
    await wrapped({"type": "http", "method": "POST"}, receive, send)
    start = next(item for item in output if item["type"] == "http.response.start")
    assert start["status"] == 429
    assert (b"retry-after", b"7") in start["headers"]


async def _return(value: str) -> str:
    return value
