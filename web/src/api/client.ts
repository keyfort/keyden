// Typed client for Keyden's `/admin/v1/*` and `/.well-known/jwks.json` APIs.
// Credentials stay in sessionStorage (cleared when the browser tab closes)
// and are never logged or embedded in URLs.

export type AuthMode = "admin_token" | "bearer_jwt";

export interface AdminSession {
  mode: AuthMode;
  secret: string;
}

const SESSION_KEY = "keyden_console_session";

export function loadSession(): AdminSession | null {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as AdminSession;
    if (!parsed.secret || (parsed.mode !== "admin_token" && parsed.mode !== "bearer_jwt")) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

export function saveSession(session: AdminSession): void {
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(session));
}

/** Fired when the broker no longer accepts the saved credential. */
export const SIGNED_OUT_EVENT = "keyden-signed-out";

/** Local and broker tokens are bearer credentials. Anything else is the admin token. */
export function sessionFor(secret: string): AdminSession {
  const bearer = secret.startsWith("kd_") || /^ey[\w-]+\.[\w-]+\.[\w-]+$/.test(secret);
  return { mode: bearer ? "bearer_jwt" : "admin_token", secret };
}

/** Trade the single-use code from `keyden ui` for a console session. */
export async function redeemCode(code: string): Promise<AdminSession> {
  const res = await fetch("/v1/console/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code }),
  });
  const body = (await res.json().catch(() => null)) as {
    token?: string;
    error?: { code?: string; message?: string };
  } | null;
  if (!res.ok || !body?.token) {
    throw new ApiError(
      res.status,
      body?.error?.code ?? "LOGIN_FAILED",
      body?.error?.message ?? "This sign-in link did not work. Run `keyden ui` again.",
    );
  }
  return { mode: "bearer_jwt", secret: body.token };
}

export function clearSession(): void {
  sessionStorage.removeItem(SESSION_KEY);
}

export class ApiError extends Error {
  status: number;
  code: string;
  requestId?: string;

  constructor(status: number, code: string, message: string, requestId?: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.requestId = requestId;
  }
}

// ---------- Response Schemas (1:1 with Rust server JSON) ----------

export interface StatsResponse {
  object: "stats";
  approvals: {
    pending: number;
    approved: number;
    denied: number;
    expired: number;
    requested_total: number;
    decided_approved_total: number;
    decided_denied_total: number;
    expired_total: number;
    mean_latency_secs: number | null;
  };
  requests: {
    allow_total: number;
    deny_total: number;
    require_approval_total: number;
    proxy_count: number;
    mean_proxy_latency_ms: number | null;
  };
  mcp: {
    services: number;
    requests_total: number;
    tools_filtered_total: number;
    schema_drift_total: number;
    active_sessions: number;
    tofu_pinned_tools: number;
  };
  inventory: {
    services: number;
    policy_files: number;
    connectors: string[];
    disabled_principals: number;
    live_sessions?: number;
  };
}

export interface AgentSessionItem {
  object: "session";
  id: string;
  principal: string;
  principal_type?: string;
  services: string[];
  label: string | null;
  created_at: number;
  expires_at: number;
  ended_at: number | null;
  last_used_at: number | null;
  paused_at: number | null;
  request_count: number;
  status: "active" | "paused" | "ended" | "expired";
}

export interface ServiceItem {
  object: "service";
  name: string;
  protocol: "http" | "mcp" | "git";
  mount: string;
  upstream: string;
  secret_ref: string;
  credential_type: string;
  oauth_provider?: string | null;
  extra_headers?: string[];
  approval_wait_secs: number;
  /** Environment variables `keyden run` points at this service. */
  base_url_env?: string[];
  /** Present when the list was asked to verify keys. */
  secret?: "found" | "missing" | "connect" | "unverified";
  allow_private_ip: boolean;
  mtls_upstream: boolean;
  mcp_pin_schemas: "off" | "tofu" | "strict" | null;
}

export interface CreateServiceInput {
  catalog_id?: string;
  name?: string;
  secret_ref?: string;
  /** Write-only. The broker stores it and never returns it. */
  secret_value?: string;
  upstream?: string;
  header_name?: string;
  allow_private_ip?: boolean;
  use_key?: boolean;
  starter_policy?: boolean;
}

export interface CreateServiceResult {
  service: ServiceItem | null;
  secret: "stored" | "found" | "missing" | "connect" | "unverified";
  policy: { file: string; content: string; status: "created" | "kept" } | null;
}

export interface OAuthConnectionItem {
  object: "oauth_connection";
  service: string;
  provider: string;
  status: "connected" | "needs_reconnect" | "needs_setup" | "not_connected" | "error" | string;
  expires_at?: number | null;
  scope?: string | null;
  account?: string | null;
  redirect_uri?: string | null;
  client_configured?: boolean;
  last_error?: string | null;
}

export interface OAuthProviderItem {
  object: "oauth_provider";
  name: string;
  scopes: string[];
  pkce: boolean;
  redirect_uri?: string | null;
  client_configured: boolean;
}

export interface OAuthAuthorizeResponse {
  object: "oauth_authorize";
  service: string;
  provider: string;
  authorize_url: string;
  start_url?: string;
  expires_in_secs: number;
}

export interface ApprovalDecision {
  approver_id: string;
  decision: string;
  note?: string | null;
  break_glass: boolean;
  at: string;
}

export interface BoundRequest {
  method: string;
  host: string;
  path: string;
  body_sha256: string;
  /** Headers the approval covers. Only while it is pending. */
  headers?: Record<string, string>;
  /** What the request does, in words. Only while it is pending. */
  summary?: string;
  /** Only while the approval is pending. */
  body?: {
    content_type: string | null;
    size: number;
    text: string | null;
    truncated: boolean;
  };
}

export interface ApprovalItem {
  object: "approval";
  id: string;
  secret_ref: string;
  status: "pending" | "approved" | "denied" | "expired";
  approval_binding: "exact_request" | "secret";
  justification: string;
  delivery_modes: string[];
  grant_ttl_secs: number;
  created_at: string;
  expires_at: string;
  decided_at?: string;
  request_hash?: string;
  bound_request?: BoundRequest;
  max_uses?: number;
  uses?: number;
  decisions: ApprovalDecision[];
  requester: {
    id: string;
    type: string;
  };
}

export interface AuditEvent {
  object?: "audit_event";
  ts: string;
  event: string;
  principal_id?: string | null;
  principal_type?: string | null;
  secret_ref?: string | null;
  decision?: string | null;
  matched_rule?: string | null;
  policy_file?: string | null;
  delivery_mode?: string | null;
  upstream?: string | null;
  approval_id?: string | null;
  request_id?: string | null;
  extra?: Record<string, string>;
  prev_hash?: string | null;
  hash?: string | null;
}

export interface AuditListResponse {
  object: "list";
  data: AuditEvent[];
  has_more: boolean;
  next_cursor?: string | null;
}

export interface AuditVerifyResponse {
  object: "audit_verification";
  valid: boolean;
  events?: number;
  error?: string;
}

export interface PolicyFile {
  object: "policy_file";
  file: string;
  name: string;
  rules: number;
  content: string;
  editable: boolean;
}

export interface PolicyFilesResponse {
  object: "list";
  policy_dir: string;
  data: PolicyFile[];
}

export interface RuleTrace {
  policy_file: string;
  rule: string;
  effect: "allow" | "deny" | "require_approval";
  matched: boolean;
  reason: string;
}

export interface ExplainRequest {
  principal_id: string;
  principal_type: "agent" | "workload" | "human";
  attributes?: Record<string, string>;
  secret_ref: string;
  operation: string;
  delivery_mode?: string;
  action?: string;
  body?: unknown;
}

export interface ExplainResponse {
  object: "policy_explain";
  decision: {
    kind: "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
    reason: string;
    matched_rule?: string | null;
    policy_file?: string | null;
  };
  rules: RuleTrace[];
}

export interface AgentItem {
  object: "agent";
  id: string;
  type: string | null;
  first_seen: string | null;
  last_seen: string | null;
  requests: number;
  disabled: boolean;
}

export interface RbacBindingSummary {
  name: string;
  effect: string;
  roles: string[];
  auth_methods: string[];
  require_mfa: boolean;
}

export interface RbacResponse {
  object: "admin_rbac";
  rbac_file: string | null;
  static_token_enabled: boolean;
  bindings_count: number;
  bindings: RbacBindingSummary[];
  caller: {
    principal_id: string;
    auth_method: string;
    admin_auth: string;
    matching_bindings: string[];
    effective_permissions: string[];
  };
}

export interface JwkKey {
  kty: string;
  crv: string;
  x: string;
  kid?: string;
  use?: string;
  alg?: string;
}

export interface JwksResponse {
  keys: JwkKey[];
}

export interface ReadyzResponse {
  status: string;
  policies: number;
  services: number;
  mtls: boolean;
  /** Set up by `keyden init`, so `keyden ui` can sign in. */
  local: boolean;
  version: string;
}

export interface ConnectorItem {
  object: "connector";
  backend: string;
  status: "ok" | "error";
  detail: string;
}

export interface RevocationsResponse {
  object: "revocations";
  secrets: string[];
  grant_jtis: string[];
}

export interface RevokeRequest {
  target: {
    type: "principal" | "approval" | "secret_ref";
    value: string;
  };
  reason?: string;
}

export interface RevokeResponse {
  object: "revocation";
  target: {
    type: string;
    value: string;
  };
  revoked: boolean;
}

export interface BreakglassRequest {
  principal_id: string;
  principal_type: "agent" | "workload" | "human";
  secret_ref: string;
  delivery_mode?: "inject" | "proxy";
  ttl_secs?: number;
  justification: string;
}

/** Waiting for a second operator. */
export interface PendingBreakglass {
  id: string;
  requested_by: string;
  principal_id: string;
  secret_ref: string;
  ttl_secs: number;
  justification: string;
  expires_at: number;
}

export interface BreakglassResponse {
  object: "breakglass_grant";
  grant_token: string;
  principal_id: string;
  secret_ref: string;
  delivery_modes: string[];
  ttl_secs: number;
  expires_at: number;
}

export interface WebhookEndpoint {
  object: "webhook_endpoint";
  id: string;
  url: string;
  events: string[];
  enabled: boolean;
  created_at: string;
  secret?: string;
}

export const WEBHOOK_EVENTS = [
  { id: "approval.requested", description: "New M-of-N approval awaiting operator review" },
  { id: "approval.decided", description: "Approval voted approved or denied" },
  { id: "access.denied", description: "Policy deny, kill-switch, or revocation enforced" },
  { id: "access.breakglass", description: "Emergency access granted by two operators" },
  { id: "breakglass.requested", description: "Emergency access requested, waiting for a second operator" },
  { id: "mcp.schema_drift", description: "An MCP tool changed its definition" },
  { id: "webhook.test", description: "Manual or registration verification challenge" },
] as const;

export function hasPermission(rbac: RbacResponse | null, perm: string): boolean {
  if (!rbac) return true;
  const perms = rbac.caller.effective_permissions;
  return perms.includes("*") || perms.includes(perm);
}

// ---------- Client ----------

export class KeydenClient {
  private session: AdminSession;

  constructor(session: AdminSession) {
    this.session = session;
  }

  private async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers);
    if (this.session.mode === "admin_token") {
      headers.set("X-Admin-Token", this.session.secret);
    } else {
      headers.set("Authorization", `Bearer ${this.session.secret}`);
    }
    if (init.body && !headers.has("Content-Type")) {
      headers.set("Content-Type", "application/json");
    }

    const res = await fetch(path, { ...init, headers });
    const text = await res.text();
    let parsed: unknown = null;
    try {
      parsed = text ? JSON.parse(text) : null;
    } catch {
      parsed = null;
    }

    if (res.status === 401) window.dispatchEvent(new Event(SIGNED_OUT_EVENT));
    if (!res.ok) {
      const errObj = (parsed as { error?: { code?: string; message?: string; request_id?: string } } | null)?.error;
      throw new ApiError(
        res.status,
        errObj?.code ?? `HTTP_${res.status}`,
        errObj?.message ?? (text || res.statusText),
        errObj?.request_id,
      );
    }
    return parsed as T;
  }

  getStats(): Promise<StatsResponse> {
    return this.request<StatsResponse>("/admin/v1/stats");
  }

  /** End a console session. Other credentials are simply forgotten. */
  async signOut(): Promise<void> {
    if (this.session.secret.startsWith("kd_con_")) {
      await this.request("/v1/console/session", { method: "DELETE" }).catch(() => undefined);
    }
  }

  listServices(verify = false): Promise<{ data: ServiceItem[] }> {
    return this.request(`/admin/v1/services${verify ? "?verify=true" : ""}`);
  }

  listSessions(params: {
    status?: string;
    q?: string;
    limit?: number;
    starting_after?: string;
  } = {}): Promise<{ data: AgentSessionItem[]; has_more: boolean; next_cursor?: string | null }> {
    const sp = new URLSearchParams();
    if (params.status) sp.set("status", params.status);
    if (params.q) sp.set("q", params.q);
    if (params.limit) sp.set("limit", String(params.limit));
    if (params.starting_after) sp.set("starting_after", params.starting_after);
    const qs = sp.toString();
    return this.request(`/admin/v1/sessions${qs ? `?${qs}` : ""}`);
  }

  getSession(id: string): Promise<AgentSessionItem> {
    return this.request(`/admin/v1/sessions/${encodeURIComponent(id)}`);
  }

  patchSession(id: string, body: { label?: string; ttl?: string }): Promise<AgentSessionItem> {
    return this.request(`/admin/v1/sessions/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
  }

  pauseSession(id: string): Promise<AgentSessionItem> {
    return this.request(`/admin/v1/sessions/${encodeURIComponent(id)}/pause`, {
      method: "POST",
    });
  }

  resumeSession(id: string): Promise<AgentSessionItem> {
    return this.request(`/admin/v1/sessions/${encodeURIComponent(id)}/resume`, {
      method: "POST",
    });
  }

  removeSessionService(id: string, service: string): Promise<AgentSessionItem> {
    return this.request(
      `/admin/v1/sessions/${encodeURIComponent(id)}/services/${encodeURIComponent(service)}`,
      { method: "DELETE" },
    );
  }

  endSession(id: string): Promise<AgentSessionItem> {
    return this.request(`/admin/v1/sessions/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  reloadServices(): Promise<{ services: string[] }> {
    return this.request("/admin/v1/services/reload", { method: "POST" });
  }

  createService(body: CreateServiceInput): Promise<CreateServiceResult> {
    return this.request("/admin/v1/services", {
      method: "POST",
      body: JSON.stringify(body),
    });
  }

  removeService(
    name: string,
    deleteSecret: boolean,
  ): Promise<{ secret_deleted: boolean; policy: "removed" | "kept" | "none"; policy_file: string }> {
    return this.request(
      `/admin/v1/services/${encodeURIComponent(name)}?delete_secret=${deleteSecret}`,
      { method: "DELETE" },
    );
  }

  setServiceSecret(name: string, value: string): Promise<{ secret_ref: string }> {
    return this.request(`/admin/v1/services/${encodeURIComponent(name)}/secret`, {
      method: "PUT",
      body: JSON.stringify({ value }),
    });
  }

  listOAuthConnections(): Promise<{ data: OAuthConnectionItem[] }> {
    return this.request("/admin/v1/oauth");
  }

  listOAuthProviders(): Promise<{ data: OAuthProviderItem[] }> {
    return this.request("/admin/v1/oauth/providers");
  }

  oauthAuthorize(service: string): Promise<OAuthAuthorizeResponse> {
    return this.request(
      `/admin/v1/oauth/${encodeURIComponent(service)}/authorize`,
    );
  }

  oauthDisconnect(service: string): Promise<{ disconnected: boolean }> {
    return this.request(`/admin/v1/oauth/${encodeURIComponent(service)}`, {
      method: "DELETE",
    });
  }

  oauthRefresh(service: string): Promise<{ refreshed: boolean; expires_at?: number | null }> {
    return this.request(`/admin/v1/oauth/${encodeURIComponent(service)}/refresh`, {
      method: "POST",
      body: JSON.stringify({}),
    });
  }


  listApprovals(status?: string): Promise<{ data: ApprovalItem[] }> {
    const q = status && status !== "all" ? `?status=${encodeURIComponent(status)}` : "";
    return this.request(`/admin/v1/approvals${q}`);
  }

  decideApproval(id: string, decision: "approved" | "denied", note?: string): Promise<ApprovalItem> {
    return this.request(`/admin/v1/approvals/${encodeURIComponent(id)}/decision`, {
      method: "POST",
      body: JSON.stringify({ decision, note: note?.trim() || undefined }),
    });
  }

  listAudit(params: {
    event?: string;
    principal_id?: string;
    session_id?: string;
    decision?: string;
    outcome?: string;
    since?: string;
    limit?: number;
    starting_after?: string;
  }): Promise<AuditListResponse> {
    const sp = new URLSearchParams();
    if (params.event) sp.set("event", params.event);
    if (params.principal_id) sp.set("principal_id", params.principal_id);
    if (params.session_id) sp.set("session_id", params.session_id);
    if (params.decision) sp.set("decision", params.decision);
    if (params.outcome) sp.set("outcome", params.outcome);
    if (params.since) sp.set("since", params.since);
    if (params.limit) sp.set("limit", String(params.limit));
    if (params.starting_after) sp.set("starting_after", params.starting_after);
    const qs = sp.toString();
    return this.request(`/admin/v1/audit${qs ? `?${qs}` : ""}`);
  }

  verifyAudit(): Promise<AuditVerifyResponse> {
    return this.request("/admin/v1/audit/verify");
  }

  listPolicyFiles(): Promise<PolicyFilesResponse> {
    return this.request("/admin/v1/policies/files");
  }

  savePolicyFile(file: string, content: string): Promise<unknown> {
    return this.request(`/admin/v1/policies/files/${encodeURIComponent(file)}`, {
      method: "PUT",
      body: JSON.stringify({ content }),
    });
  }

  deletePolicyFile(file: string): Promise<unknown> {
    return this.request(`/admin/v1/policies/files/${encodeURIComponent(file)}`, {
      method: "DELETE",
    });
  }

  explain(req: ExplainRequest): Promise<ExplainResponse> {
    return this.request("/admin/v1/explain", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  listAgents(): Promise<{ data: AgentItem[] }> {
    return this.request("/admin/v1/agents?limit=200");
  }

  listDisabledPrincipals(): Promise<{ data: string[] }> {
    return this.request("/admin/v1/principals/disabled");
  }

  disablePrincipal(id: string): Promise<{ principal_id: string; disabled: boolean }> {
    return this.request(`/admin/v1/principals/${encodeURIComponent(id)}/disable`, {
      method: "POST",
    });
  }

  enablePrincipal(id: string): Promise<{ principal_id: string; disabled: boolean }> {
    return this.request(`/admin/v1/principals/${encodeURIComponent(id)}/enable`, {
      method: "POST",
    });
  }

  getRbac(): Promise<RbacResponse> {
    return this.request("/admin/v1/rbac");
  }

  reloadRbac(): Promise<{ bindings: number }> {
    return this.request("/admin/v1/rbac/reload", { method: "POST" });
  }

  listConnectors(): Promise<{ data: ConnectorItem[] }> {
    return this.request("/admin/v1/connectors");
  }

  listRevocations(): Promise<RevocationsResponse> {
    return this.request("/admin/v1/revocations");
  }

  revoke(req: RevokeRequest): Promise<RevokeResponse> {
    return this.request("/admin/v1/revoke", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  requestBreakglass(req: BreakglassRequest): Promise<PendingBreakglass> {
    return this.request("/admin/v1/breakglass", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  listBreakglass(): Promise<{ data: PendingBreakglass[] }> {
    return this.request("/admin/v1/breakglass");
  }

  confirmBreakglass(id: string): Promise<BreakglassResponse> {
    return this.request(`/admin/v1/breakglass/${encodeURIComponent(id)}/confirm`, { method: "POST" });
  }

  listWebhooks(): Promise<{ data: WebhookEndpoint[] }> {
    return this.request("/admin/v1/webhooks");
  }

  createWebhook(req: { url: string; events: string[]; enabled?: boolean }): Promise<WebhookEndpoint> {
    return this.request("/admin/v1/webhooks", {
      method: "POST",
      body: JSON.stringify(req),
    });
  }

  deleteWebhook(id: string): Promise<{ id: string; deleted: boolean }> {
    return this.request(`/admin/v1/webhooks/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  }

  testWebhook(id: string): Promise<{ webhook_id: string; queued: boolean }> {
    return this.request(`/admin/v1/webhooks/${encodeURIComponent(id)}/test`, {
      method: "POST",
    });
  }

  async getJwks(): Promise<JwksResponse> {
    const res = await fetch("/.well-known/jwks.json");
    if (!res.ok) throw new ApiError(res.status, "JWKS_ERROR", "Failed to load /.well-known/jwks.json");
    return (await res.json()) as JwksResponse;
  }

  async getReadyz(): Promise<ReadyzResponse> {
    const res = await fetch("/readyz");
    if (!res.ok) throw new ApiError(res.status, "READYZ_ERROR", "Failed to load /readyz");
    return (await res.json()) as ReadyzResponse;
  }
}
