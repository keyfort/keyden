# Changelog

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Before 1.0, a minor version can contain breaking changes.

## [Unreleased]

## [0.2.0] - 2026-12-28

`gh` and `git` work unmodified, approvals say in plain words what a request
does, and several gaps found while testing 0.1.0 are closed. Everyone on 0.1.0
should upgrade.

### Upgrading from 0.1.0
- After you install it, run `keyden stop` and then `keyden start`. Until then
  the broker from 0.1.0 keeps running, without these fixes
- Your services, keys, policies, waiting approvals, and audit log carry over
- Then run `keyden doctor`. If you added GitHub or Slack, it says how to
  replace the starter policy that 0.1.0 wrote
- A request that was approved but had not run needs a new approval, because each
  agent now has a name of its own
- On Linux, install bubblewrap first. `keyden run` needs it, or
  `--no-isolation`
- MCP tools are pinned by default. After a server changes a tool, accept it with
  `keyden service reload`
- Scripts that run `keyden approve --yes` must pass the request's id

### Security
- On Linux without bubblewrap, `keyden run` stops instead of starting a command
  that can read `~/.keyden`. Install bubblewrap, or pass `--no-isolation`
- An MCP tool whose definition changes is hidden, cannot be called, and is
  reported, unless the service sets `mcp.pin_schemas: off`. This was off by
  default. `keyden service reload` accepts the new definition
- A list from an MCP server that Keyden cannot read is withheld. It was passed
  to the agent without checks
- A client that opens a TLS connection and stays silent no longer keeps others
  out. Handshakes run beside each other and have 10 seconds
- `keyden run` hides `SSH_AUTH_SOCK`, which lets a command sign in with your SSH
  keys. Pass `--keep-env SSH_AUTH_SOCK` for an agent that pushes over SSH
- The starter policy for Slack lists the methods that read. A method that writes
  waits for approval whatever the HTTP method, and everything else is refused
- The keychain no longer goes through `zbus` (RUSTSEC-2026-0724). Stored keys
  stay where they are
- Quotas, the daily limit on approval requests, and accepted MCP tools survive a
  restart. Adding a service no longer accepts changed tools of the others
- The Helm chart sets a seccomp profile, mounts no Kubernetes token, and can
  create a NetworkPolicy
- `keyden approve --yes` needs the id of the request, so it cannot approve one
  that arrived after you looked

### Added
- `gh` and `git` work unmodified in `keyden run`, without a certificate to
  install. `keyden service add github-git` uses the login of `github`. Rules can
  name what git does, such as `GIT github.com/push/acme/app/heads/agent/*`
- Approvals say what a request does, such as `Charge 42.00 USD`, for common
  Stripe, GitHub, and Slack calls. The words name every field they leave out,
  and the request itself is always shown too
- An agent that lost its connection sends the same request again to use an
  approval given since. It no longer needs the approval's id
- Each agent has an identity of its own, such as `agent:local#claude`, from the
  command's name or `keyden run --agent NAME`. Rules can match it with the
  attribute `agent`, and `keyden principal disable` can stop one agent.
  Disabling `agent:local` still stops all of them, and a search for it finds
  all of them
- `keyden service reload` loads changes made to `services.yaml`
- An approved call's response names the approval in `X-Keyden-Approval-Id`, as
  the API documentation says
- `keyden run` names the credentials it hid from the command

### Changed
- The starter policy for GitHub lets agents read through GraphQL, as `gh` does.
  `keyden doctor` says when a service still has a policy from 0.1.0 that has been
  corrected since, and how to replace it. This matters for GitHub and Slack
- Starter policies give an approved request 15 minutes to run, up from 5
- `keyden audit query` prints a table that says what was called and why it was
  refused. Plain HTTP requests, and the entry written before each call, need
  `--all`. This applies to `--json` too
- `keyden audit query --decision` refuses a value that does not exist
- `approve`, `deny`, `revoke`, and `principal` say what they acted on
- `keyden doctor` advises on API keys only, not on every credential in the shell
- The console's list of approvals shows the start of each request's body
- Audit entries for refused and held calls name the call, and keep `decision`,
  `secret_ref`, `matched_rule`, and `policy_file` in the same fields as other
  calls, not in `extra`. Update an audit export that reads them from there

### Fixed
- `keyden audit query` finds refused and held calls with `--decision deny`,
  `--decision require_approval`, and `--secret`. It reported no matches before.
  Entries written by 0.1.0 are found too
- An audit search fails when the log cannot be read, and says when it skipped
  damaged entries. It reported no matches before
- `keyden check` gives the answer that the call would get. It did not look at
  allowed hosts, quotas, or the kill switch
- Metrics and the console count a call to a host that is not allowed as denied,
  not as allowed
- The guide for agents says which SDKs find Keyden by themselves. Stripe's do
  not, and it said that they did
- The README no longer offers a Homebrew tap that does not exist yet

### Known limits
- `keyden run` is a guard rail, not a sandbox
- Tools with a fixed address, other than `gh` and `git`, do not go through
  Keyden yet
- The Mac binaries are not notarized by Apple. macOS can refuse one that was
  downloaded with a browser. `install.sh` is not affected
- Emergency access does not work with the starter policies
- The SDKs are not on npm or crates.io yet

## [0.1.0] - 2026-12-27

The first release. Keyden lets an AI agent use an API without holding its key.
It checks each call against your rules, waits for your approval when a rule asks
for it, adds the key, and signs a receipt.

### Run an agent
- `keyden start` sets up a broker on this machine, and `keyden run -- claude`
  starts any command with a local address and placeholder keys
- The command cannot read Keyden's own files, and credentials are removed from
  its environment
- `keyden service add` for Stripe, OpenAI, and Anthropic with a key, for GitHub,
  Google, Slack, Notion, and Linear with OAuth, and for any other HTTPS API
- Keys stay in the macOS or Linux keychain, AWS Secrets Manager, or HashiCorp
  Vault

### Decide what it may do
- Rules for the method, path, body, caller, address, and time, with limits per
  action. Anything that no rule allows is refused
- A starter policy for each service: reads are allowed, each write waits for
  you, and deletes are refused
- An approval covers one exact request, once. Decide in the terminal
  (`keyden watch`), the console (`keyden ui`), or Slack
- MCP servers, with rules per tool and argument, and pinned tool definitions
- A policy, services, or role file with a mistake is refused, not ignored

### See and prove what happened
- A hash-chained audit log that names each call before it is sent, and says how
  it ended
- A signed receipt for each call. RFC-0006 defines the format, with test vectors
- Audit export and signed webhooks

### Run it for a team
- TLS and client certificates, OIDC for people, GitHub Actions, and Kubernetes
- Operators with roles, a kill switch, and emergency access that needs two people
- A Dockerfile and a Helm chart to build and deploy it yourself

### Install
- Downloads for Macs with Apple silicon, and for Linux on x86-64 and ARM, with
  checksums and signed build provenance
- A Homebrew formula and an install script

### Known limits
- Tools with a fixed address, such as `gh`, do not go through Keyden yet
- `keyden run` is a guard rail, not a sandbox
- Limits per action are counted in memory, and a restart resets them
- Emergency access does not work with the starter policies
- The SDKs are not on npm or crates.io yet

[Unreleased]: https://github.com/keyfort/keyden/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/keyfort/keyden/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/keyfort/keyden/releases/tag/v0.1.0
