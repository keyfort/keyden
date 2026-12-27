# keyden TypeScript SDK

Typed client for the [keyden](https://github.com/keyfort/keyden) credential
broker data plane. Zero runtime dependencies — uses global `fetch`
(Node ≥ 18, modern browsers, edge runtimes).

## Install

```bash
npm install keyden   # once published; until then: npm install ./sdks/typescript
```

## Usage

```ts
import { KeydenClient } from "keyden";

const keyden = new KeydenClient(
  "https://keyden.internal:8400",
  process.env.KEYDEN_TOKEN!, // bearer JWT or use mTLS at the transport layer
);

// Fetch a secret (audited; value stays in your process)
const res = await keyden.inject("aws-sm/prod/api/key");

// List secrets under a prefix, following cursors
for await (const meta of keyden.listAll("aws-sm/prod/")) {
  console.log(meta.name);
}

// Call a registered service. The broker attaches the key, so you never see it
const out = await keyden.call("stripe", "/v1/customers");

// Who am I?
const { principal } = await keyden.whoami();
```

## OIDC bootstrap (CI / Kubernetes)

```ts
import { exchangeGithubOidc, exchangeOidcToken } from "keyden";

// GitHub Actions
const { access_token } = await exchangeGithubOidc(
  process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN!,
  "https://keyden.internal:8400",
);

// Kubernetes projected ServiceAccount token
const { access_token } = await exchangeOidcToken(saToken, baseUrl);
```

## Errors

Non-2xx responses throw `KeydenError` with `status`, `code`
(`PERMISSION_DENIED`, `APPROVAL_REQUIRED`, `TOKEN_EXPIRED`, …),
`requestId`, and `details` — matching the broker's error envelope.

Every POST automatically carries an `Idempotency-Key` (API.md §1).
