# Security Policy

Keyden handles credentials. Treat every bug as potentially critical.

## Reporting a vulnerability

Use GitHub's **private vulnerability reporting**: repo → Security tab →
"Report a vulnerability". Do not open a public issue or discuss the
vulnerability publicly until it is fixed. Expect an acknowledgment within
72 hours.

## Scope

- Secret leakage through logs, errors, memory, or responses
- Policy engine bypass (access granted that should be denied)
- Authentication bypass on any endpoint
- Audit log tampering or chain verification bypass
- An agent session acting outside its services, or approving its own request

`keyden run` hides `~/.keyden` from the agent where the system supports it. It
is a guard rail, not a sandbox: a process started any other way as your user can
read that folder. The limits are in [the threat model](docs/THREAT-MODEL.md).

## Supported versions

Pre-alpha: only `main` is supported.
