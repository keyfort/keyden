# Security Policy

Keyden handles credentials. Treat every bug as potentially critical.

## Reporting a vulnerability

Email the maintainers privately. Do not open a public issue or discuss the
vulnerability publicly until it is fixed.

## Scope

- Secret leakage through logs, errors, memory, or responses
- Policy engine bypass (access granted that should be denied)
- Authentication bypass on any endpoint
- Audit log tampering or chain verification bypass

## Supported versions

Pre-alpha: only `main` is supported.
