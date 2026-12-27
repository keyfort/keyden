/** Error envelope returned by the broker (API.md §1). */
export interface KeydenErrorBody {
  error: {
    code: string;
    message: string;
    request_id?: string;
    details?: Record<string, unknown>;
  };
}

/** Thrown for any non-2xx broker response. */
export class KeydenError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;
  readonly details?: Record<string, unknown>;

  constructor(status: number, body: KeydenErrorBody | undefined, raw: string) {
    const err = body?.error;
    super(err?.message ?? `keyden request failed (${status}): ${raw.slice(0, 200)}`);
    this.name = "KeydenError";
    this.status = status;
    this.code = err?.code ?? "UNKNOWN";
    this.requestId = err?.request_id;
    this.details = err?.details;
  }
}

export interface Principal {
  id: string;
  type: string;
  attributes: Record<string, string>;
}

export interface TokenResponse {
  object: "token";
  access_token: string;
  token_type: "Bearer";
  expires_in: number;
  principal: Principal;
}

export interface SecretMeta {
  name: string;
  backend: string;
  path: string;
  version?: string | null;
  last_rotated_at?: string | null;
  [key: string]: unknown;
}

export interface ListPage {
  object: string;
  data: SecretMeta[];
  has_more: boolean;
  next_cursor?: string | null;
}

export interface CallOptions {
  /** Default: GET. */
  method?: string;
  headers?: Record<string, string>;
  /** Sent as JSON unless it is already a string. */
  body?: unknown;
  /** Default: 150 seconds, so a person has time to approve the call. */
  timeoutMs?: number;
}

export interface ClientOptions {
  /** Request timeout in ms (default 30000). */
  timeoutMs?: number;
  /** Optional fetch implementation (defaults to global fetch). */
  fetch?: typeof fetch;
}

const DEFAULT_TIMEOUT_MS = 30_000;

function newIdempotencyKey(): string {
  return crypto.randomUUID();
}

/**
 * Typed client for the keyden broker data plane.
 *
 * ```ts
 * import { KeydenClient } from "keyden";
 *
 * const keyden = new KeydenClient("https://keyden.internal:8400", process.env.KEYDEN_TOKEN!);
 * const { value } = await keyden.inject("aws-sm/prod/api/key");
 * ```
 *
 * Every POST carries an `Idempotency-Key` per API.md §1; secret-bearing
 * responses are never replayed broker-side.
 */
export class KeydenClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: typeof fetch;

  constructor(baseUrl: string, token: string, opts: ClientOptions = {}) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.token = token;
    this.timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = opts.fetch ?? fetch;
    if (!this.fetchImpl) {
      throw new Error("no fetch implementation available (Node >= 18 required)");
    }
  }

  /** POST /v1/inject — fetch a secret. Returns the response envelope. */
  async inject(secretRef: string): Promise<Record<string, unknown>> {
    return this.post("/v1/inject", { secret_ref: secretRef });
  }

  /** POST /v1/list — one page of secret metadata under `prefix`. */
  async list(
    prefix: string,
    opts: { limit?: number; startingAfter?: string } = {},
  ): Promise<ListPage> {
    const body: Record<string, unknown> = { prefix };
    if (opts.limit !== undefined) body.limit = opts.limit;
    if (opts.startingAfter !== undefined) body.starting_after = opts.startingAfter;
    return this.post("/v1/list", body) as Promise<ListPage>;
  }

  /** Iterate every page under `prefix` (follows `next_cursor`). */
  async *listAll(prefix: string, pageSize = 100): AsyncGenerator<SecretMeta> {
    let cursor: string | undefined;
    do {
      const page = await this.list(prefix, { limit: pageSize, startingAfter: cursor });
      for (const item of page.data) yield item;
      cursor = page.has_more ? (page.next_cursor ?? undefined) : undefined;
    } while (cursor);
  }

  /** GET /v1/whoami — the principal this token resolves to. */
  async whoami(): Promise<{ object: string; principal: Principal }> {
    return this.get("/v1/whoami");
  }

  /**
   * Call an API through the broker, which attaches the credential.
   * Resolves to the API's own response, whatever its status.
   */
  async call(service: string, path: string, opts: CallOptions = {}): Promise<Response> {
    const headers: Record<string, string> = {
      ...opts.headers,
      authorization: `Bearer ${this.token}`,
    };
    let body: string | undefined;
    if (typeof opts.body === "string") {
      body = opts.body;
    } else if (opts.body !== undefined) {
      body = JSON.stringify(opts.body);
      headers["content-type"] ??= "application/json";
    }
    const url = `${this.baseUrl}/p/${encodeURIComponent(service)}/${path.replace(/^\/+/, "")}`;
    return this.fetchImpl(url, {
      method: opts.method ?? "GET",
      headers,
      body,
      signal: AbortSignal.timeout(opts.timeoutMs ?? 150_000),
    });
  }

  /** POST /v1/approvals — request approval-gated access. */
  async requestApproval(body: Record<string, unknown>): Promise<Record<string, unknown>> {
    return this.post("/v1/approvals", body);
  }

  /** GET /v1/approvals — this principal's approval requests. */
  async approvals(): Promise<Record<string, unknown>> {
    return this.get("/v1/approvals");
  }

  private async get(path: string): Promise<any> {
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: "GET",
      headers: { authorization: `Bearer ${this.token}` },
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return this.unwrap(res);
  }

  private async post(path: string, body: unknown): Promise<any> {
    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: {
        authorization: `Bearer ${this.token}`,
        "content-type": "application/json",
        "idempotency-key": newIdempotencyKey(),
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(this.timeoutMs),
    });
    return this.unwrap(res);
  }

  private async unwrap(res: Response): Promise<any> {
    const text = await res.text();
    let parsed: unknown;
    try {
      parsed = text ? JSON.parse(text) : undefined;
    } catch {
      parsed = undefined;
    }
    if (!res.ok) {
      throw new KeydenError(res.status, parsed as KeydenErrorBody | undefined, text);
    }
    return parsed;
  }
}

/**
 * Exchange a GitHub Actions OIDC token for a keyden token
 * (API.md §2.1a). In a workflow:
 *
 * ```ts
 * const token = await exchangeGithubOidc(process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN!, "keyden");
 * ```
 */
export async function exchangeGithubOidc(
  githubToken: string,
  baseUrl: string,
  opts: ClientOptions = {},
): Promise<TokenResponse> {
  const f = opts.fetch ?? fetch;
  const res = await f(`${baseUrl.replace(/\/+$/, "")}/v1/token/github`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ github_token: githubToken }),
    signal: AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS),
  });
  const text = await res.text();
  let parsed: unknown;
  try { parsed = text ? JSON.parse(text) : undefined; } catch { parsed = undefined; }
  if (!res.ok) throw new KeydenError(res.status, parsed as KeydenErrorBody | undefined, text);
  return parsed as TokenResponse;
}

/** Exchange a generic OIDC JWT (e.g. a K8s projected SA token) for a
 *  keyden token (API.md §2.1b). */
export async function exchangeOidcToken(
  oidcToken: string,
  baseUrl: string,
  opts: ClientOptions = {},
): Promise<TokenResponse> {
  const f = opts.fetch ?? fetch;
  const res = await f(`${baseUrl.replace(/\/+$/, "")}/v1/token/oidc`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ token: oidcToken }),
    signal: AbortSignal.timeout(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS),
  });
  const text = await res.text();
  let parsed: unknown;
  try { parsed = text ? JSON.parse(text) : undefined; } catch { parsed = undefined; }
  if (!res.ok) throw new KeydenError(res.status, parsed as KeydenErrorBody | undefined, text);
  return parsed as TokenResponse;
}
