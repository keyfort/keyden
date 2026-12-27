# Guide for coding agents

Keyden is a security product. Treat a change to authentication, policy,
approvals, secrets, or the audit log as a security change.

Read [CONTRIBUTING.md](CONTRIBUTING.md) for the layout and the commands.

## Rules that are never relaxed

- Fail closed. A missing credential, an unreadable policy, or an error during a
  check denies the call.
- Secrets are `SecretValue`. They never become a `String` that outlives one
  call, and never reach a log, an error, `Debug`, an API response, or a command
  argument.
- An agent can never approve its own request or act as the operator.
- Text from an agent or an upstream is untrusted. Pass it through
  `output::clean` before printing it in a terminal.
- Validate a whole change before writing any of it, and write files with
  `home::write_private_atomic`.

## Before you finish

- `make ci` passes. If you changed `web/`, run `make web` and commit
  `web/dist`.
- Behaviour that users see is in `README.md`, `API.md` or `POLICY.md`, and
  `CHANGELOG.md`.
- Never use a real key, and use a temporary `KEYDEN_HOME` when you run the
  broker.
- Report vulnerabilities as [SECURITY.md](SECURITY.md) says, not in public
  issues or pull requests.
