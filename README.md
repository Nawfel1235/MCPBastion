# MCP Bastion

[![Tests](https://github.com/Nawfel1235/MCPBastion/actions/workflows/tests.yml/badge.svg)](https://github.com/Nawfel1235/MCPBastion/actions/workflows/tests.yml) [![PyPI version](https://img.shields.io/pypi/v/mcp-bastion-auth)](https://pypi.org/project/mcp-bastion-auth/) [![Python versions](https://img.shields.io/pypi/pyversions/mcp-bastion-auth)](https://pypi.org/project/mcp-bastion-auth/) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Authentication and request controls for FastMCP.**

MCP Bastion adds bearer API-key authentication, optional OAuth 2.1 access-token introspection, per-client rate limiting, and structured audit events to FastMCP servers.

- Python 3.10+
- FastMCP middleware API
- SHA-256 credential fingerprints in audit records
- Sliding-window rate limiting (60 requests per minute by default)
- JSON Lines audit output

## Installation

```bash
python -m pip install mcp-bastion-auth
```

For development:

```bash
git clone https://github.com/Nawfel1235/MCPBastion.git
cd MCPBastion
python -m pip install -e ".[dev]"
pytest
```

## Basic usage

MCP Bastion protects tool calls over an HTTP transport. Configure the environment variables below, then register the middleware with FastMCP.

```python
from fastmcp import FastMCP
from mcp_auth import MCPAuthMiddleware, RetryAfterASGIMiddleware

mcp = FastMCP("protected-server")
mcp.add_middleware(MCPAuthMiddleware.from_env())

@mcp.tool
def private_lookup(query: str) -> str:
    return f"Looking up: {query}"

# Run this ASGI app with Uvicorn or another ASGI server.
# The adapter turns rate-limit tool errors into HTTP 429 responses.
app = RetryAfterASGIMiddleware(mcp.http_app())
```

Clients must send:

```http
Authorization: Bearer your-api-key
```

For stdio deployments, HTTP headers are not available. Put authentication at the process boundary or use an HTTP transport.

## Configuration

| Environment variable | Default | Description |
| --- | --- | --- |
| `MCP_AUTH_KEYS` | unset | Comma-separated accepted API keys |
| `MCP_AUTH_KEYS_FILE` | unset | JSON file containing accepted keys |
| `MCP_AUTH_RATE_LIMIT` | `60` | Maximum requests per client per window |
| `MCP_AUTH_RATE_WINDOW` | `60` | Sliding-window duration in seconds |
| `MCP_AUTH_AUDIT_FILE` | unset | Optional JSONL audit file path |
| `MCP_AUTH_OAUTH_TOKEN_URL` | unset | OAuth token introspection endpoint |
| `MCP_AUTH_OAUTH_CLIENT_ID` | unset | Optional introspection client ID |
| `MCP_AUTH_OAUTH_CLIENT_SECRET` | unset | Optional introspection client secret |

Example:

```bash
# Linux/macOS
export MCP_AUTH_KEYS="key-one,key-two"
export MCP_AUTH_RATE_LIMIT="60"
export MCP_AUTH_RATE_WINDOW="60"
export MCP_AUTH_AUDIT_FILE="./logs/mcp-audit.jsonl"
```

PowerShell:

```powershell
$env:MCP_AUTH_KEYS = "key-one,key-two"
$env:MCP_AUTH_RATE_LIMIT = "60"
$env:MCP_AUTH_AUDIT_FILE = ".\logs\mcp-audit.jsonl"
```

Alternatively, provide a JSON file:

```json
{
  "keys": [
    "replace-with-a-long-random-secret",
    "replace-with-another-long-random-secret"
  ]
}
```

Set `MCP_AUTH_KEYS_FILE` to the file path. Environment keys and file keys are combined. The middleware fails closed when no valid API key or OAuth validator is configured.

## OAuth 2.1 / enterprise identity providers

For enterprise deployments, configure an OAuth 2.1 access-token introspection endpoint (RFC 7662). The endpoint must accept a POST request with a `token` form field and return JSON containing `active: true` for a valid token. An optional `exp` timestamp is checked locally as well.

```bash
export MCP_AUTH_OAUTH_TOKEN_URL="https://identity.example.com/oauth2/introspect"
export MCP_AUTH_OAUTH_CLIENT_ID="mcp-resource-server"
export MCP_AUTH_OAUTH_CLIENT_SECRET="load-this-from-a-secret-manager"
```

The same bearer header is used:

```http
Authorization: Bearer eyJhbGciOi...
```

API keys and OAuth tokens can be enabled together. A token is accepted if it matches a configured API key or the introspection endpoint confirms it is active. The configured URL is an introspection endpoint, not the authorization endpoint or the endpoint used by a client to obtain a token.

## Rate limiting and HTTP 429

The default is 60 accepted tool calls per client in a rolling 60-second window. A blocked call raises a FastMCP tool error containing the retry delay.

FastMCP middleware errors are normally represented inside the MCP JSON-RPC response. To expose an actual HTTP 429 status and the `Retry-After` response header to HTTP clients, wrap the HTTP ASGI app:

```python
from mcp_auth import RetryAfterASGIMiddleware

app = RetryAfterASGIMiddleware(mcp.http_app())
```

The included limiter is process-local. Use a shared limiter backend (for example Redis) when running multiple worker processes or replicas. The default limiter does not coordinate counts between machines.

## Audit events

Each tool call produces a JSON Lines record with exactly these fields:

```json
{
  "client_key": "8-character SHA-256 prefix",
  "tool_name": "private_lookup",
  "timestamp": "2026-01-01T12:00:00+00:00",
  "ip": "192.0.2.10",
  "success": true,
  "error": null
}
```

Only the first eight hexadecimal characters of the SHA-256 digest are stored. Raw API keys and OAuth tokens are never written to audit records. Failed authentication, rate-limit rejections, and tool exceptions are also recorded. Configure `MCP_AUTH_AUDIT_FILE` to persist JSONL records; otherwise they are sent to the `mcp_auth.audit` Python logger.

## Security recommendations

- Generate high-entropy secrets (at least 32 random bytes) and rotate them regularly.
- Never commit keys, client secrets, or production JSON key files to source control.
- Prefer a secret manager or protected environment injection over plaintext configuration files.
- Use HTTPS for all non-localhost OAuth introspection and remote MCP traffic.
- Restrict access to audit files and define a retention policy; IP addresses may be personal data.
- Put the service behind a trusted reverse proxy and configure forwarded headers only when the proxy strips untrusted client-supplied values.
- Use Redis or another shared atomic store for rate limits in multi-worker deployments.
- Apply network-level controls and authorization scopes in addition to authentication.
- Do not use stdio transport as if it provided HTTP bearer headers.
- Keep FastMCP and HTTPX updated and monitor authentication failures.

## Development

```bash
python -m pip install -e ".[dev]"
pytest
python -m build
python -m twine check dist/*
```

## License

MIT. See [LICENSE](LICENSE).
