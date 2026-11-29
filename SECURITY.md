# Security Policy

## Reporting a vulnerability

Do not report security vulnerabilities in public issues.

Until a private security contact is configured for this repository, use GitHub's private vulnerability reporting feature if it is enabled. Include the affected version, reproduction steps, impact, and any relevant logs with credentials removed.

## Supported versions

Security fixes target the latest published release.

## Deployment guidance

- Never commit API keys, OAuth client secrets, or production audit files.
- Use HTTPS for remote MCP and identity-provider traffic.
- Store secrets in a managed secret store or protected deployment environment.
- Restrict audit-log access and retention.
- Use a shared rate-limit backend when deploying multiple workers or replicas.
