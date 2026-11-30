# MCP Bastion

Node.js/TypeScript authentication and request-control utilities for MCP tool handlers. Supports bearer API keys, optional OAuth 2.1 / RFC 7662 token introspection, per-client sliding-window rate limiting, and sanitized JSONL audit events.

## Install

```bash
npm install mcp-bastion-auth
```

## Quick start

```ts
import { createMCPBastion } from "mcp-bastion-auth";

const bastion = createMCPBastion({
  apiKeys: [process.env.MCP_API_KEY!],
  rateLimit: 60,
  rateWindowMs: 60_000,
});

type RequestContext = { headers: Headers; ip?: string };
const protectedLookup = bastion.wrapToolHandler(
  async (args: { query: string }, context?: RequestContext) => search(args.query),
  "private_lookup",
);

// Register protectedLookup as the MCP tool handler. Populate RequestContext
// from the authenticated HTTP request in your transport/framework adapter.
```

The wrapper expects the request context to include a `headers` object (a standard `Headers` instance or a string record). If your MCP transport does not expose HTTP headers to tool handlers, authenticate at the HTTP/transport boundary and pass a trusted context to the wrapper. Stdio has no HTTP Authorization header.

## Configuration

| Option | Default | Description |
| --- | ---: | --- |
| `apiKeys` | `[]` | Accepted bearer keys. |
| `rateLimit` | `60` | Accepted calls per client in the rolling window. |
| `rateWindowMs` | `60000` | Sliding-window duration in milliseconds. |
| `auditFile` | unset | Optional JSON Lines audit destination. |
| `auditLogger` | console | Audit event callback. |
| `oauth.tokenUrl` | unset | HTTPS RFC 7662 introspection endpoint. HTTP is allowed only on localhost. |
| `oauth.clientId` / `clientSecret` | unset | Optional HTTP Basic credentials for introspection. |
| `oauth.timeoutMs` | `5000` | Introspection request timeout. |

Environment setup is also available through `MCPBastion.fromEnv()`:

- `MCP_AUTH_KEYS` (comma-separated)
- `MCP_AUTH_RATE_LIMIT`
- `MCP_AUTH_RATE_WINDOW` (seconds)
- `MCP_AUTH_AUDIT_FILE`
- `MCP_AUTH_OAUTH_TOKEN_URL`
- `MCP_AUTH_OAUTH_CLIENT_ID`
- `MCP_AUTH_OAUTH_CLIENT_SECRET`

Raw credentials are never written to audit events; only an eight-character SHA-256 fingerprint is recorded. Rate limiting is in-memory and process-local. Use a shared atomic store when running multiple replicas. Trust forwarded client IP headers only when a trusted proxy sanitizes them.

## API

- `createMCPBastion(options)` / `new MCPBastion(options)`
- `bastion.authenticate(headers)`
- `bastion.authorize(headers, toolName, ip)`
- `bastion.wrapToolHandler(handler, toolName)`
- `SlidingWindowRateLimiter`, `AuditLogger`, `MCPAuthError`

## Development

```bash
npm install
npm test
npm pack --dry-run
```

Node.js 20+ · TypeScript · MIT
