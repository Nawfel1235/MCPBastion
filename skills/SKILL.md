# MCP Bastion — FastMCP authentication skill

## Purpose

Use this package to add authentication and request safeguards to a FastMCP server.

## Integration

1. Make the MCP Bastion source checkout available in the project; it is not published on PyPI yet.
2. Configure `MCP_AUTH_KEYS` or `MCP_AUTH_KEYS_FILE`.
3. Register `MCPAuthMiddleware.from_env()` with `mcp.add_middleware(...)`.
4. For HTTP deployments, wrap `mcp.http_app()` with `RetryAfterASGIMiddleware` to expose HTTP 429 and `Retry-After`.
5. Configure an OAuth introspection endpoint only when the deployment uses an identity provider.
6. Set `MCP_AUTH_AUDIT_FILE` when persistent JSONL audit records are required.

## Security constraints

- Never place real API keys in source code, examples, logs, or commits.
- Do not disable authentication to make a test pass.
- Use HTTPS for remote identity-provider endpoints.
- The built-in rate limiter is process-local; use a shared store for multiple workers.
- FastMCP stdio transport does not carry HTTP Authorization headers.
- Do not describe the ASGI 429 adapter as a replacement for upstream authentication or a WAF.

## Verification

Run the pytest suite before publishing. Check that the audit file contains only eight-character SHA-256 prefixes and never raw bearer tokens.
