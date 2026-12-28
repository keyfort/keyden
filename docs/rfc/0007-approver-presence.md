# RFC-0007: Prove that a person approves

- **Status**: Proposed
- **Date**: 2026-12-27

## Summary

An approver confirms with a passkey, and the broker checks the signature. The
signature covers the exact request. A stolen operator credential is then not
enough to approve anything.

## Motivation

On a local install, whoever can read `~/.keyden/credentials.json` can approve.
`keyden run` hides that file from the agent. It does not hide it from a program
that the agent leaves behind, or from anything else that runs as the same user.
Approval is what Keyden is for, so it should not rest on a file.

## Proposal

- `keyden approver add` opens the console, which registers a passkey with
  WebAuthn. The broker keeps the public key in `~/.keyden/approvers.json`.
- Once a passkey exists, an approval needs an assertion with user verification.
  The challenge is
  `SHA-256("keyden-approval-v1" || approval id || request hash || decision || nonce)`.
  The nonce comes from the broker, works once, and lasts two minutes.
- `keyden approve ID` shows the request and opens the console at that request,
  because a terminal cannot ask for a passkey. `keyden watch` does the same.
- The assertion goes into the receipt, so a third party can check that this
  person approved this request.
- Denying never needs a passkey. Stopping something must stay easy.
- Rules can ask for it with `approver_presence: required`. A team can then
  require it for payments and not for comments.

### Origin

WebAuthn ties a passkey to a host name and does not accept an IP address. The
console moves from `http://127.0.0.1:8400` to `http://localhost:8400`, which
browsers treat as a secure origin. The `Host` check already allows it.

### Losing the passkey

Registering a second one needs the first. Without any, `keyden approver reset`
removes them all, writes `approver.reset` to the audit log, and denies whatever
is waiting. An attacker with the operator credential could do this too, so it
is loud: the console and `keyden status` show it until someone dismisses it.

## Alternatives considered

- **Touch ID in the CLI.** The check would run in the program that the attacker
  replaces. Whoever holds the credential can call the API without it.
- **The operator credential in the keychain, behind Touch ID.** This needs a
  signed program with an entitlement, and does not work on Linux.
- **A one-time code.** It proves presence, but not what was approved.

## Compatibility / migration

Additive. Without a passkey nothing changes. `keyden approve --yes` stops
working once one is registered, which scripts notice.

Slack buttons cannot carry an assertion. For rules that require presence, the
button becomes a link to the console.

## Security implications

- New state: public keys only.
- The console becomes the only place to approve, so its content security policy
  and sign-in matter more.
- The reset path is the weakest link, as described above.

## Test plan

- Test vectors for the challenge.
- An assertion for another request, another decision, a used nonce, or an
  unknown key is refused.
- The browser flow with a virtual authenticator.
