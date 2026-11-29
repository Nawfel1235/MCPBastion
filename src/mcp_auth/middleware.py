"""FastMCP middleware combining API-key/OAuth authentication, limits and audit."""

from __future__ import annotations

import hashlib
import os
import re
from typing import Any, Awaitable, Callable

from fastmcp.exceptions import ToolError
from fastmcp.server.dependencies import get_http_headers, get_http_request
from fastmcp.server.middleware import Middleware, MiddlewareContext
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from mcp_auth.api_key import ApiKeyValidator, SlidingWindowRateLimiter
from mcp_auth.audit import AuditLogger
from mcp_auth.oauth import OAuthTokenValidator


class MCPAuthMiddleware(Middleware):
    """Protect FastMCP tool calls with bearer authentication and rate limits."""

    def __init__(
        self,
        *,
        api_keys: ApiKeyValidator | None = None,
        oauth: OAuthTokenValidator | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
        audit: AuditLogger | None = None,
    ) -> None:
        self.api_keys = api_keys or ApiKeyValidator.from_env()
        self.oauth = oauth
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter(
            limit=int(os.getenv("MCP_AUTH_RATE_LIMIT", "60")),
            window_seconds=float(os.getenv("MCP_AUTH_RATE_WINDOW", "60")),
        )
        self.audit = audit or AuditLogger(os.getenv("MCP_AUTH_AUDIT_FILE"))

    @classmethod
    def from_env(cls) -> "MCPAuthMiddleware":
        """Build middleware from environment variables."""
        oauth_url = os.getenv("MCP_AUTH_OAUTH_TOKEN_URL")
        oauth = (
            OAuthTokenValidator(
                oauth_url,
                client_id=os.getenv("MCP_AUTH_OAUTH_CLIENT_ID"),
                client_secret=os.getenv("MCP_AUTH_OAUTH_CLIENT_SECRET"),
            )
            if oauth_url else None
        )
        return cls(api_keys=ApiKeyValidator.from_env(), oauth=oauth)

    @staticmethod
    def _request_details() -> tuple[dict[str, str], str | None]:
        try:
            headers = dict(get_http_headers() or {})
        except (RuntimeError, LookupError):
            headers = {}
        ip: str | None = None
        try:
            request = get_http_request()
            if request is not None:
                forwarded = request.headers.get("x-forwarded-for")
                ip = forwarded.split(",", 1)[0].strip() if forwarded else (
                    request.client.host if request.client else None
                )
        except (RuntimeError, LookupError):
            pass
        return {key.lower(): value for key, value in headers.items()}, ip

    async def _authenticate(self, token: str) -> bool:
        if self.api_keys.validate(token):
            return True
        return await self.oauth.validate(token) if self.oauth is not None else False

    async def on_call_tool(
        self,
        context: MiddlewareContext,
        call_next: Callable[[MiddlewareContext], Awaitable[Any]],
    ) -> Any:
        tool_name = str(getattr(context.message, "name", "unknown"))
        headers, ip = self._request_details()
        authorization = headers.get("authorization", "")
        scheme, separator, token = authorization.partition(" ")
        if not separator or scheme.lower() != "bearer" or not token.strip():
            self.audit.log(
                client_key=None, tool_name=tool_name, ip=ip,
                success=False, error="missing_or_malformed_bearer_token",
            )
            raise ToolError("Unauthorized: provide Authorization: Bearer <key>.")

        token = token.strip()
        try:
            authenticated = await self._authenticate(token)
        except Exception as exc:
            self.audit.log(
                client_key=token, tool_name=tool_name, ip=ip,
                success=False, error="oauth_validation_error",
            )
            raise ToolError("Unauthorized: token validation failed.") from exc
        if not authenticated:
            self.audit.log(
                client_key=token, tool_name=tool_name, ip=ip,
                success=False, error="invalid_or_unknown_key",
            )
            raise ToolError("Unauthorized: invalid or unknown bearer token.")

        identity = hashlib.sha256(token.encode("utf-8")).hexdigest()
        allowed, retry_after = await self.rate_limiter.consume(identity)
        if not allowed:
            retry_seconds = max(1, int(retry_after + 0.999))
            self.audit.log(
                client_key=token, tool_name=tool_name, ip=ip,
                success=False, error="rate_limit_exceeded",
            )
            raise ToolError(
                f"Rate limit exceeded (429). Retry-After: {retry_seconds} seconds."
            )

        try:
            result = await call_next(context)
        except Exception as exc:
            self.audit.log(
                client_key=token, tool_name=tool_name, ip=ip,
                success=False, error=type(exc).__name__,
            )
            raise
        self.audit.log(
            client_key=token, tool_name=tool_name, ip=ip, success=True,
        )
        return result


class RetryAfterASGIMiddleware:
    """Expose rate-limit tool errors as HTTP 429 responses for JSON POST requests.

    FastMCP tool errors are normally returned inside an HTTP 200 JSON-RPC
    response. This adapter rewrites only finite JSON POST responses containing
    this package's rate-limit error. Streaming/SSE responses pass through.
    """

    _RATE_LIMIT_PATTERN = re.compile(
        r"Rate limit exceeded \(429\)\. Retry-After: (\d+) seconds\."
    )

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http" or scope.get("method") != "POST":
            await self.app(scope, receive, send)
            return

        messages: list[Message] = []
        buffering = False
        passthrough = False

        async def capture(message: Message) -> None:
            nonlocal buffering, passthrough
            if passthrough:
                await send(message)
                return
            if message["type"] == "http.response.start":
                content_type = next(
                    (
                        value.decode("latin-1").lower()
                        for name, value in message.get("headers", [])
                        if name.lower() == b"content-type"
                    ),
                    "",
                )
                buffering = "application/json" in content_type
                if buffering:
                    messages.append(message)
                else:
                    passthrough = True
                    await send(message)
                return
            if buffering:
                messages.append(message)
            else:
                await send(message)

        await self.app(scope, receive, capture)
        if not buffering:
            return

        body = b"".join(
            message.get("body", b"")
            for message in messages
            if message["type"] == "http.response.body"
        )
        match = self._RATE_LIMIT_PATTERN.search(body.decode("utf-8", errors="ignore"))
        if match is None:
            for message in messages:
                await send(message)
            return

        start_message = dict(next(
            message for message in messages if message["type"] == "http.response.start"
        ))
        headers = [
            (name, value)
            for name, value in start_message.get("headers", [])
            if name.lower() != b"retry-after"
        ]
        headers.append((b"retry-after", match.group(1).encode("ascii")))
        start_message["status"] = 429
        start_message["headers"] = headers
        await send(start_message)
        await send({"type": "http.response.body", "body": body, "more_body": False})
