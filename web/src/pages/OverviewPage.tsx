import { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  ChevronRight,
  Clock,
  ShieldOff,
  Terminal,
} from "lucide-react";
import {
  type AuditEvent,
  type ConnectorItem,
  type KeydenClient,
  type OAuthConnectionItem,
  type ReadyzResponse,
  type ServiceItem,
  type StatsResponse,
} from "../api/client";
import { AuditEventSheet } from "../components/AuditEventSheet";
import { Badge, decisionTone, formatShortTime } from "../components/Badge";
import { formatUnix } from "../lib/time";
import { CopyButton } from "../components/CopyButton";
import { EmptyState } from "../components/ui/empty-state";
import { Sheet } from "../components/ui/sheet";
import { Tabs, TabsList, TabsTrigger } from "../components/ui/tabs";
import { oauthStatusLabel, oauthStatusTone } from "../lib/oauthConnect";

interface OverviewPageProps {
  client: KeydenClient;
  stats: StatsResponse | null;
  readyz: ReadyzResponse | null;
  services: ServiceItem[];
  connectors: ConnectorItem[];
  recentEvents: AuditEvent[];
  onNavigateApprovals: () => void;
  onNavigateSessions: () => void;
  onNavigateAudit: (initialDsl?: string) => void;
  onNavigatePolicies: () => void;
  onNavigateAgents: () => void;
  onNavigateIntegrations: (tab?: "apps" | "webhooks" | "connectors", add?: boolean) => void;
}

type ProtocolFilter = "all" | "http" | "mcp" | "git";

function formatPct(part: number, total: number): string {
  if (total <= 0) return "0%";
  const pct = (part / total) * 100;
  return pct >= 10 || pct === 0 ? `${pct.toFixed(0)}%` : `${pct.toFixed(1)}%`;
}

export function OverviewPage({
  client,
  stats,
  readyz,
  services,
  connectors,
  recentEvents,
  onNavigateApprovals,
  onNavigateSessions,
  onNavigateAudit,
  onNavigatePolicies,
  onNavigateAgents,
  onNavigateIntegrations,
}: OverviewPageProps) {
  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>("all");
  const [selectedService, setSelectedService] = useState<ServiceItem | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);
  const [oauthConn, setOauthConn] = useState<OAuthConnectionItem | null>(null);

  function oauthSelectedKey(svc: ServiceItem | null): string | null {
    return svc?.credential_type === "oauth" ? `${svc.name}:${svc.oauth_provider ?? ""}` : null;
  }

  useEffect(() => {
    const key = oauthSelectedKey(selectedService);
    if (!key || !client) {
      setOauthConn(null);
      return;
    }
    let cancelled = false;
    void client
      .listOAuthConnections()
      .then((res) => {
        if (cancelled) return;
        const found = res.data.find((c) => `${c.service}:${c.provider}` === key);
        setOauthConn(found ?? null);
      })
      .catch(() => {
        if (!cancelled) setOauthConn(null);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [oauthSelectedKey(selectedService)]);

  const allowTotal = stats?.requests.allow_total ?? 0;
  const approvalTotal = stats?.requests.require_approval_total ?? 0;
  const denyTotal = stats?.requests.deny_total ?? 0;
  const totalDecisions = allowTotal + approvalTotal + denyTotal;

  const pendingApprovals = stats?.approvals.pending ?? 0;
  const schemaDrift = stats?.mcp.schema_drift_total ?? 0;
  const disabledPrincipals = stats?.inventory.disabled_principals ?? 0;
  const unhealthyConnectors = connectors.filter((c) => c.status !== "ok").length;
  const hasAttention =
    pendingApprovals > 0 || schemaDrift > 0 || disabledPrincipals > 0 || unhealthyConnectors > 0;
  const hasSevereAlert = schemaDrift > 0 || disabledPrincipals > 0 || unhealthyConnectors > 0;
  const mcpServiceCount = services.filter((s) => s.protocol === "mcp").length;
  const httpServiceCount = services.filter((s) => s.protocol === "http").length;
  const gitServiceCount = services.filter((s) => s.protocol === "git").length;
  const pinnedMcpCount = services.filter(
    (s) => s.protocol === "mcp" && (s.mcp_pin_schemas === "strict" || s.mcp_pin_schemas === "tofu"),
  ).length;

  const visibleServices = useMemo(() => {
    if (protocolFilter === "all") return services;
    return services.filter((s) => s.protocol === protocolFilter);
  }, [protocolFilter, services]);

  function buildSnippet(svc: ServiceItem): string {
    return `keyden run --service ${svc.name} -- claude`;
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Overview</h1>
          <p className="page-subtitle">
            What the broker is enforcing, and what needs a person right now.
          </p>
        </div>
      </div>

      {stats && services.length === 0 && (
        <section className="card" aria-labelledby="first-steps">
          <div className="card-header">
            <div>
              <h2 className="card-title" id="first-steps">
                Let an agent use its first API
              </h2>
              <p className="card-desc">Three steps. The agent never sees the key.</p>
            </div>
          </div>
          <ol className="first-steps">
            <li>
              <div>
                <strong>Add a service</strong>
                <p className="card-desc">Pick an API and paste its key.</p>
              </div>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => onNavigateIntegrations("apps", true)}>
                Add service
              </button>
            </li>
            <li>
              <div>
                <strong>Start your agent through Keyden</strong>
                <p className="card-desc">Run this in a terminal. Any command works in place of claude.</p>
              </div>
              <span className="mono-pill row-gap">
                keyden run -- claude
                <CopyButton value="keyden run -- claude" label="Copy command" />
              </span>
            </li>
            <li>
              <div>
                <strong>Approve what it wants to change</strong>
                <p className="card-desc">Reads go through. Writes wait for you in Approvals.</p>
              </div>
            </li>
          </ol>
        </section>
      )}

      {hasAttention && (
        <div
          className={`alert-bar ${hasSevereAlert ? "alert-bar-deny" : "alert-bar-warn"}`}
          role="region"
          aria-label="Items requiring attention"
        >
          <div className="alert-bar-items">
            {pendingApprovals > 0 && (
              <button type="button" className="alert-link" onClick={onNavigateApprovals}>
                <Clock size={14} color="var(--warn-fg)" />
                <span>
                  {pendingApprovals} approval{pendingApprovals === 1 ? "" : "s"} awaiting review
                </span>
                <ArrowRight size={13} color="var(--ink-muted)" />
              </button>
            )}
            {schemaDrift > 0 && (
              <button
                type="button"
                className="alert-link"
                onClick={() => onNavigateAudit("event:mcp.schema_drift")}
              >
                <AlertTriangle size={14} color="var(--deny-fg)" />
                <span>
                  {schemaDrift} MCP schema drift alert{schemaDrift === 1 ? "" : "s"}
                </span>
                <ArrowRight size={13} color="var(--ink-muted)" />
              </button>
            )}
            {disabledPrincipals > 0 && (
              <button type="button" className="alert-link" onClick={onNavigateAgents}>
                <ShieldOff size={14} color="var(--deny-fg)" />
                <span>
                  {disabledPrincipals} kill-switched principal{disabledPrincipals === 1 ? "" : "s"}
                </span>
                <ArrowRight size={13} color="var(--ink-muted)" />
              </button>
            )}
            {unhealthyConnectors > 0 && (
              <button
                type="button"
                className="alert-link"
                onClick={() => onNavigateIntegrations("connectors")}
              >
                <AlertTriangle size={14} color="var(--deny-fg)" />
                <span>
                  {unhealthyConnectors} secret connector{unhealthyConnectors === 1 ? "" : "s"} failing health probe
                </span>
                <ArrowRight size={13} color="var(--ink-muted)" />
              </button>
            )}
          </div>
        </div>
      )}

      <section className="stat-strip" aria-label="Operational metrics">
        <button type="button" className="stat-cell" onClick={() => onNavigateAudit()}>
          <span className="stat-label">Evaluated requests</span>
          <span className="stat-value">{stats ? totalDecisions.toLocaleString() : "—"}</span>
          <span className="stat-sub mono">
            {stats?.requests.proxy_count ?? 0} proxied
            {stats?.requests.mean_proxy_latency_ms != null
              ? ` · ${stats.requests.mean_proxy_latency_ms.toFixed(1)} ms avg`
              : ""}
          </span>
        </button>

        <button type="button" className="stat-cell" onClick={onNavigateApprovals}>
          <span className="stat-label">Pending approvals</span>
          <span className={`stat-value ${pendingApprovals > 0 ? "stat-value-warn" : ""}`}>
            {stats ? pendingApprovals : "—"}
          </span>
          <span className="stat-sub">
            {stats?.approvals.mean_latency_secs != null
              ? `${stats.approvals.mean_latency_secs.toFixed(1)}s mean resolution`
              : `${stats?.approvals.approved ?? 0} approved · ${stats?.approvals.denied ?? 0} denied`}
          </span>
        </button>

        <button
          type="button"
          className="stat-cell"
          onClick={() => onNavigateAudit(schemaDrift > 0 ? "event:mcp.schema_drift" : undefined)}
        >
          <span className="stat-label">MCP firewall calls</span>
          <span className="stat-value">{stats ? stats.mcp.requests_total.toLocaleString() : "—"}</span>
          <span className="stat-sub">
            {stats?.mcp.tools_filtered_total ?? 0} tools hidden · {stats?.mcp.tofu_pinned_tools ?? 0} TOFU pins
          </span>
        </button>

        <button type="button" className="stat-cell" onClick={onNavigateSessions}>
          <span className="stat-label">Live sessions</span>
          <span className="stat-value">{stats?.inventory.live_sessions ?? "—"}</span>
          <span className="stat-sub">Agents running now</span>
        </button>

        <button type="button" className="stat-cell" onClick={onNavigatePolicies}>
          <span className="stat-label">Services</span>
          <span className="stat-value">{stats?.inventory.services ?? services.length}</span>
          <span className="stat-sub">
            {stats?.inventory.policy_files ?? 0} policy file{(stats?.inventory.policy_files ?? 0) === 1 ? "" : "s"}
            {" · "}
            {stats?.inventory.connectors.length ?? 0} connector{(stats?.inventory.connectors.length ?? 0) === 1 ? "" : "s"}
          </span>
        </button>
      </section>

      <div className="summary-grid">
        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Policy decisions</h2>
            <span className="mono text-muted">
              {totalDecisions > 0 ? `${formatPct(allowTotal, totalDecisions)} allowed` : "No traffic yet"}
            </span>
          </div>

          <div className="mix-section">
            <div
              className="mix-bar"
              role="img"
              aria-label={`Policy decisions: ${allowTotal} allowed, ${approvalTotal} approval required, ${denyTotal} denied`}
            >
              {totalDecisions > 0 && (
                <>
                  {allowTotal > 0 && (
                    <div
                      className="mix-seg mix-seg-allow"
                      style={{ width: `${(allowTotal / totalDecisions) * 100}%` }}
                    />
                  )}
                  {approvalTotal > 0 && (
                    <div
                      className="mix-seg mix-seg-warn"
                      style={{ width: `${(approvalTotal / totalDecisions) * 100}%` }}
                    />
                  )}
                  {denyTotal > 0 && (
                    <div
                      className="mix-seg mix-seg-deny"
                      style={{ width: `${(denyTotal / totalDecisions) * 100}%` }}
                    />
                  )}
                </>
              )}
            </div>
          </div>

          <div className="flat-list">
            <button
              type="button"
              className="flat-row"
              onClick={() => onNavigateAudit("decision:allow")}
            >
              <span className="row-gap">
                <span className="mix-dot mix-dot-allow" />
                <span className="flat-row-label">Allowed</span>
              </span>
              <span className="flat-row-right">
                <span className="mono text-primary">{allowTotal.toLocaleString()}</span>
                <span className="mono text-muted" style={{ minWidth: 38, textAlign: "right" }}>
                  {formatPct(allowTotal, totalDecisions)}
                </span>
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>

            <button
              type="button"
              className="flat-row"
              onClick={() => onNavigateAudit("decision:approval")}
            >
              <span className="row-gap">
                <span className="mix-dot mix-dot-warn" />
                <span className="flat-row-label">Approval required</span>
              </span>
              <span className="flat-row-right">
                <span className="mono text-primary">{approvalTotal.toLocaleString()}</span>
                <span className="mono text-muted" style={{ minWidth: 38, textAlign: "right" }}>
                  {formatPct(approvalTotal, totalDecisions)}
                </span>
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>

            <button
              type="button"
              className="flat-row"
              onClick={() => onNavigateAudit("decision:deny")}
            >
              <span className="row-gap">
                <span className="mix-dot mix-dot-deny" />
                <span className="flat-row-label">Denied</span>
              </span>
              <span className="flat-row-right">
                <span className="mono text-primary">{denyTotal.toLocaleString()}</span>
                <span className="mono text-muted" style={{ minWidth: 38, textAlign: "right" }}>
                  {formatPct(denyTotal, totalDecisions)}
                </span>
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>
          </div>
        </section>

        <section className="card">
          <div className="card-header">
            <h2 className="card-title">Broker posture</h2>
            <Badge tone={hasAttention ? "warn" : "allow"}>
              {hasAttention ? "Attention" : "Nominal"}
            </Badge>
          </div>

          <div className="flat-list">
            <button type="button" className="flat-row" onClick={onNavigatePolicies}>
              <div>
                <div className="flat-row-label">Policy engine</div>
                <div className="flat-row-sub">Fail-closed default-deny active</div>
              </div>
              <span className="flat-row-right">
                <Badge tone="neutral">{stats?.inventory.policy_files ?? 0} files</Badge>
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>

            <button
              type="button"
              className="flat-row"
              onClick={() => onNavigateAudit(schemaDrift > 0 ? "event:mcp.schema_drift" : undefined)}
            >
              <div>
                <div className="flat-row-label">MCP schema pinning</div>
                <div className="flat-row-sub">
                  {pinnedMcpCount}/{mcpServiceCount} MCP services pinned · {stats?.mcp.active_sessions ?? 0} sessions
                </div>
              </div>
              <span className="flat-row-right">
                <Badge tone={schemaDrift > 0 ? "deny" : "allow"}>
                  {schemaDrift > 0 ? `${schemaDrift} drift` : `${stats?.mcp.tofu_pinned_tools ?? 0} pins`}
                </Badge>
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>

            <button type="button" className="flat-row" onClick={onNavigateAgents}>
              <div>
                <div className="flat-row-label">Principal kill-switch</div>
                <div className="flat-row-sub">
                  {disabledPrincipals > 0
                    ? "Blocked principals denied immediately on the wire"
                    : "All workloads governed by active policies"}
                </div>
              </div>
              <span className="flat-row-right">
                <Badge tone={disabledPrincipals > 0 ? "deny" : "neutral"}>
                  {disabledPrincipals} disabled
                </Badge>
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>

            <button
              type="button"
              className="flat-row"
              onClick={() => onNavigateIntegrations("connectors")}
            >
              <div>
                <div className="flat-row-label">Secret connectors</div>
                <div className="flat-row-sub mono">
                  {(connectors.length > 0
                    ? connectors.map((c) => c.backend)
                    : stats?.inventory.connectors ?? []
                  ).join(", ") || "none configured"}
                </div>
              </div>
              <span className="flat-row-right">
                {connectors.length > 0 ? (
                  <Badge tone={unhealthyConnectors > 0 ? "deny" : "allow"}>
                    {unhealthyConnectors > 0
                      ? `${unhealthyConnectors} error`
                      : `${connectors.length} healthy`}
                  </Badge>
                ) : (
                  <Badge tone="neutral">{stats?.inventory.connectors.length ?? 0}</Badge>
                )}
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>

            {readyz && (
              <button
                type="button"
                className="flat-row"
                onClick={() => onNavigateAudit()}
              >
                <div>
                  <div className="flat-row-label">Broker {readyz.version}</div>
                  <div className="flat-row-sub">
                    {readyz.local ? "Runs on this computer" : "Every request is in the audit log"}
                  </div>
                </div>
                <span className="flat-row-right">
                  <Badge tone={readyz.mtls || readyz.local ? "allow" : "warn"}>
                    {readyz.mtls ? "mTLS" : readyz.local ? "Local" : "No TLS"}
                  </Badge>
                  <ChevronRight size={14} color="var(--ink-muted)" />
                </span>
              </button>
            )}
          </div>
        </section>
      </div>

      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Services</h2>
            <p className="card-desc">Open one to see how agents reach it.</p>
          </div>
          {services.length > 0 && (
            <Tabs value={protocolFilter} onValueChange={(v) => setProtocolFilter(v as ProtocolFilter)}>
              <TabsList variant="segmented" aria-label="Filter services by protocol">
                <TabsTrigger variant="segmented" value="all">
                  All ({services.length})
                </TabsTrigger>
                <TabsTrigger variant="segmented" value="http">
                  HTTP ({httpServiceCount})
                </TabsTrigger>
                <TabsTrigger variant="segmented" value="mcp">
                  MCP ({mcpServiceCount})
                </TabsTrigger>
                {gitServiceCount > 0 && (
                  <TabsTrigger variant="segmented" value="git">
                    Git ({gitServiceCount})
                  </TabsTrigger>
                )}
              </TabsList>
            </Tabs>
          )}
        </div>

        {services.length === 0 ? (
          <EmptyState
            title="No services yet."
            description="Agents have nothing to call until you add one."
          />
        ) : visibleServices.length === 0 ? (
          <EmptyState
            title={`No ${protocolFilter.toUpperCase()} services.`}
            description="Switch the protocol filter to see the others."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Protocol</th>
                  <th>Upstream</th>
                  <th>Secret ref</th>
                  <th>Guardrails</th>
                  <th className="text-right">Wait</th>
                </tr>
              </thead>
              <tbody>
                {visibleServices.map((svc) => (
                  <tr
                    key={svc.name}
                    className="clickable"
                    tabIndex={0}
                    role="button"
                    aria-label={`Open service ${svc.name}`}
                    onClick={() => setSelectedService(svc)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelectedService(svc);
                      }
                    }}
                  >
                    <td>
                      <div className="cell-primary">{svc.name}</div>
                      <div className="cell-secondary mono">{svc.mount}</div>
                    </td>
                    <td>
                      <Badge tone={svc.protocol === "mcp" ? "mcp" : "neutral"}>
                        {svc.protocol.toUpperCase()}
                      </Badge>
                    </td>
                    <td className="mono">{svc.upstream}</td>
                    <td className="mono">{svc.secret_ref}</td>
                    <td>
                      <div className="row-gap" style={{ flexWrap: "wrap" }}>
                        {svc.protocol === "mcp" && (
                          <Badge tone={svc.mcp_pin_schemas === "strict" ? "allow" : "info"}>
                            pin:{svc.mcp_pin_schemas ?? "off"}
                          </Badge>
                        )}
                        {svc.mtls_upstream && <Badge tone="allow">mTLS</Badge>}
                        {svc.allow_private_ip && <Badge tone="warn">private-ip</Badge>}
                        {svc.protocol !== "mcp" && !svc.mtls_upstream && !svc.allow_private_ip && (
                          <span className="text-muted">DNS-pinned TLS</span>
                        )}
                      </div>
                    </td>
                    <td className="mono tabular text-right">{svc.approval_wait_secs}s</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Recent activity</h2>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigateAudit()}>
            View all <ArrowRight size={13} />
          </button>
        </div>

        {recentEvents.length === 0 ? (
          <EmptyState
            title="No activity yet."
            description="Decisions appear here after the first proxied request."
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Event</th>
                  <th>Decision</th>
                  <th>Principal</th>
                  <th>Target</th>
                </tr>
              </thead>
              <tbody>
                {recentEvents.map((ev, i) => {
                  const dec = ev.decision ?? ev.extra?.decision ?? null;
                  const target = ev.extra?.mcp_target
                    ? `${ev.extra.mcp_method ?? "MCP"} ${ev.extra.mcp_target}`
                    : ev.secret_ref ??
                      ev.extra?.secret_ref ??
                      (ev.extra?.method && ev.extra?.path
                        ? `${ev.extra.method} ${ev.extra.path}`
                        : "—");
                  return (
                    <tr
                      key={ev.hash ?? `${ev.ts}-${i}`}
                      className="clickable"
                      tabIndex={0}
                      role="button"
                      aria-label={`Open event ${ev.event}`}
                      onClick={() => setSelectedEvent(ev)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelectedEvent(ev);
                        }
                      }}
                    >
                      <td className="mono tabular" style={{ whiteSpace: "nowrap" }}>
                        {formatShortTime(ev.ts)}
                      </td>
                      <td className="mono text-primary">{ev.event}</td>
                      <td>{dec ? <Badge tone={decisionTone(dec)}>{dec}</Badge> : "—"}</td>
                      <td className="mono truncate" style={{ maxWidth: 220 }}>
                        {ev.principal_id ?? "—"}
                      </td>
                      <td className="mono truncate" style={{ maxWidth: 280 }}>
                        {target}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Sheet
        open={selectedService !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedService(null);
        }}
        title={selectedService ? selectedService.name : ""}
        description={
          selectedService ? `${selectedService.protocol.toUpperCase()} · ${selectedService.mount}` : undefined
        }
      >
        {selectedService && (
          <>
            <div className="kv-list">
              <div className="kv-key">Path on Keyden</div>
              <div className="kv-val mono row-gap">
                <span>{selectedService.mount}</span>
                <CopyButton value={`${window.location.origin}${selectedService.mount}`} label="Copy address" />
              </div>
              <div className="kv-key">Protocol</div>
              <div className="kv-val">
                <Badge tone={selectedService.protocol === "mcp" ? "mcp" : "neutral"}>
                  {selectedService.protocol.toUpperCase()}
                </Badge>
              </div>
              <div className="kv-key">Upstream</div>
              <div className="kv-val mono">{selectedService.upstream}</div>
              <div className="kv-key">Secret ref</div>
              <div className="kv-val mono row-gap">
                <span>{selectedService.secret_ref}</span>
                <CopyButton value={selectedService.secret_ref} label="Copy secret_ref" />
              </div>
              <div className="kv-key">Injection</div>
              <div className="kv-val mono">{selectedService.credential_type}</div>
              {selectedService.credential_type === "oauth" && selectedService.oauth_provider && (
                <>
                  <div className="kv-key">OAuth provider</div>
                  <div className="kv-val mono">{selectedService.oauth_provider}</div>
                </>
              )}
              {selectedService.extra_headers && selectedService.extra_headers.length > 0 && (
                <>
                  <div className="kv-key">Extra headers</div>
                  <div className="kv-val mono">
                    {selectedService.extra_headers.join(", ")}
                  </div>
                </>
              )}
              {selectedService.credential_type === "oauth" && (
                <>
                  <div className="kv-key">OAuth status</div>
                  <div className="kv-val">
                    {oauthConn ? (
                      <span className="row-gap">
                        <Badge tone={oauthStatusTone(oauthConn.status)}>
                          {oauthStatusLabel(oauthConn.status)}
                        </Badge>
                        {oauthConn.scope ? (
                          <span className="mono">{oauthConn.scope}</span>
                        ) : null}
                        {oauthConn.expires_at ? (
                          <span className="mono">{formatUnix(oauthConn.expires_at)}</span>
                        ) : null}
                      </span>
                    ) : (
                      <span className="mono">not connected</span>
                    )}
                  </div>
                </>
              )}
              <div className="kv-key">Upstream mTLS</div>
              <div className="kv-val">{selectedService.mtls_upstream ? "Enabled" : "Standard TLS"}</div>
              <div className="kv-key">Private IP egress</div>
              <div className="kv-val">
                {selectedService.allow_private_ip ? (
                  <Badge tone="warn">Allowed (opt-in)</Badge>
                ) : (
                  <Badge tone="allow">Public DNS-pinned only</Badge>
                )}
              </div>
              <div className="kv-key">Approval wait</div>
              <div className="kv-val mono">{selectedService.approval_wait_secs}s max pause</div>
              {selectedService.protocol === "mcp" && (
                <>
                  <div className="kv-key">Schema pinning</div>
                  <div className="kv-val">
                    <Badge tone={selectedService.mcp_pin_schemas === "strict" ? "allow" : "info"}>
                      {selectedService.mcp_pin_schemas ?? "off"}
                    </Badge>
                  </div>
                </>
              )}
            </div>

            {selectedService.credential_type === "oauth" && (
              <div className="row-gap">
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => onNavigateIntegrations("apps")}
                >
                  Manage in Integrations
                </button>
              </div>
            )}

            <div>
              <div className="row-between" style={{ marginBottom: 8 }}>
                <span className="card-title row-gap">
                  <Terminal size={14} /> Quick test snippet
                </span>
                <CopyButton value={buildSnippet(selectedService)} label="Copy curl snippet" />
              </div>
              <pre className="code-block">{buildSnippet(selectedService)}</pre>
            </div>
          </>
        )}
      </Sheet>

      <AuditEventSheet
        event={selectedEvent}
        onClose={() => setSelectedEvent(null)}
        onFilterSimilar={(name) => onNavigateAudit(`event:${name}`)}
      />
    </>
  );
}
