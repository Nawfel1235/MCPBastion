# MCP Bastion — Node.js MCP authentication

## Purpose

Add bearer authentication, optional OAuth token introspection, per-client rate limiting, and sanitized audit events to Node.js MCP tool handlers.

## Integration

1. Install with `npm install mcp-bastion-auth`.
2. Configure API keys through `apiKeys` or `MCP_AUTH_KEYS`.
3. Wrap protected handlers with `bastion.wrapToolHandler(handler, toolName)`.
4. Populate the handler context with trusted request headers and client IP from the HTTP transport/framework adapter.
5. Configure OAuth introspection only when the deployment uses an identity provider.
6. Set `auditFile` or `MCP_AUTH_AUDIT_FILE` for persistent JSONL audit records.

## Security constraints

- Never place real API keys in source code, examples, logs, or commits.
- Use HTTPS for remote identity-provider endpoints.
- The built-in rate limiter is process-local; use a shared atomic store for multiple replicas.
- Stdio transport has no HTTP Authorization header; authenticate at the process boundary.
- Trust forwarded IP headers only when a trusted proxy sanitizes them.
- Audit events contain only an eight-character SHA-256 fingerprint, never raw bearer tokens.

## Verification

Run `npm test`. Check missing/invalid tokens, valid bearer tokens, rate-limit behavior, OAuth failures, and audit redaction.
