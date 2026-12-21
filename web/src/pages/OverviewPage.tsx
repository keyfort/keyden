import { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronRight,
  Clock,
  RefreshCw,
  ShieldAlert,
  ShieldOff,
  Terminal,
} from "lucide-react";
import type { AuditEvent, KeydenClient, ServiceItem, StatsResponse } from "../api/client";
import { Badge, decisionTone, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { Drawer } from "../components/Drawer";

interface OverviewPageProps {
  client: KeydenClient;
  stats: StatsResponse | null;
  services: ServiceItem[];
  recentEvents: AuditEvent[];
  onRefresh: () => Promise<void>;
  onNavigateApprovals: () => void;
  onNavigateAudit: (initialDsl?: string) => void;
  onNavigatePolicies: () => void;
  onNavigateAgents: () => void;
}

type ProtocolFilter = "all" | "http" | "mcp";

function formatPct(part: number, total: number): string {
  if (total <= 0) return "0%";
  const pct = (part / total) * 100;
  return pct >= 10 || pct === 0 ? `${pct.toFixed(0)}%` : `${pct.toFixed(1)}%`;
}

export function OverviewPage({
  client,
  stats,
  services,
  recentEvents,
  onRefresh,
  onNavigateApprovals,
  onNavigateAudit,
  onNavigatePolicies,
  onNavigateAgents,
}: OverviewPageProps) {
  const [reloading, setReloading] = useState(false);
  const [protocolFilter, setProtocolFilter] = useState<ProtocolFilter>("all");
  const [selectedService, setSelectedService] = useState<ServiceItem | null>(null);
  const [selectedEvent, setSelectedEvent] = useState<AuditEvent | null>(null);
  const [notice, setNotice] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

  async function handleReloadServices() {
    setReloading(true);
    setNotice(null);
    try {
      const res = await client.reloadServices();
      setNotice({
        tone: "allow",
        text: `Reloaded ${res.services.length} service mount${res.services.length === 1 ? "" : "s"} with zero downtime.`,
      });
      await onRefresh();
    } catch (err) {
      setNotice({
        tone: "deny",
        text: err instanceof Error ? err.message : "Service reload failed",
      });
    } finally {
      setReloading(false);
    }
  }

  const allowTotal = stats?.requests.allow_total ?? 0;
  const approvalTotal = stats?.requests.require_approval_total ?? 0;
  const denyTotal = stats?.requests.deny_total ?? 0;
  const totalDecisions = allowTotal + approvalTotal + denyTotal;

  const pendingApprovals = stats?.approvals.pending ?? 0;
  const schemaDrift = stats?.mcp.schema_drift_total ?? 0;
  const disabledPrincipals = stats?.inventory.disabled_principals ?? 0;
  const hasAttention = pendingApprovals > 0 || schemaDrift > 0 || disabledPrincipals > 0;
  const hasSevereAlert = schemaDrift > 0 || disabledPrincipals > 0;

  const mcpServiceCount = services.filter((s) => s.protocol === "mcp").length;
  const httpServiceCount = services.length - mcpServiceCount;
  const pinnedMcpCount = services.filter(
    (s) => s.protocol === "mcp" && (s.mcp_pin_schemas === "strict" || s.mcp_pin_schemas === "tofu"),
  ).length;

  const visibleServices = useMemo(() => {
    if (protocolFilter === "all") return services;
    return services.filter((s) => s.protocol === protocolFilter);
  }, [protocolFilter, services]);

  const origin = typeof window !== "undefined" ? window.location.origin : "http://127.0.0.1:8400";

  function buildSnippet(svc: ServiceItem): string {
    if (svc.protocol === "mcp") {
      return `curl -X POST ${origin}${svc.mount} \\
  -H "Authorization: Bearer $KEYDEN_TOKEN" \\
  -H "Content-Type: application/json" \\
  -H "Accept: application/json, text/event-stream" \\
  -H "MCP-Protocol-Version: 2025-11-25" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`;
    }
    return `curl ${origin}${svc.mount}/ \\
  -H "Authorization: Bearer $KEYDEN_TOKEN"`;
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Overview</h1>
          <p className="page-subtitle">
            Policy enforcement, gateway mounts, and recent broker activity.
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn"
            onClick={() => void handleReloadServices()}
            disabled={reloading}
          >
            <RefreshCw size={13} className={reloading ? "spin" : undefined} />
            {reloading ? "Reloading…" : "Hot-Reload Services"}
          </button>
        </div>
      </div>

      {notice && (
        <div className={`banner banner-${notice.tone}`}>
          {notice.tone === "allow" ? <CheckCircle2 size={15} /> : <ShieldAlert size={15} />}
          <span>{notice.text}</span>
        </div>
      )}

      {/* Left-accented alert bar — quiet when nominal */}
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
          </div>
        </div>
      )}

      {/* 4-Column Flat Summary Strip */}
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

        <button type="button" className="stat-cell" onClick={onNavigatePolicies}>
          <span className="stat-label">Gateway mounts</span>
          <span className="stat-value">{stats?.inventory.services ?? services.length}</span>
          <span className="stat-sub">
            {stats?.inventory.policy_files ?? 0} policy file{(stats?.inventory.policy_files ?? 0) === 1 ? "" : "s"}
            {" · "}
            {stats?.inventory.connectors.length ?? 0} connector{(stats?.inventory.connectors.length ?? 0) === 1 ? "" : "s"}
          </span>
        </button>
      </section>

      {/* 2-Column Flat Operational Summary (Zero Nested Cards) */}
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
                  {pinnedMcpCount}/{mcpServiceCount} MCP mounts pinned · {stats?.mcp.active_sessions ?? 0} sessions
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

            <button type="button" className="flat-row" onClick={onNavigatePolicies}>
              <div>
                <div className="flat-row-label">Secret connectors</div>
                <div className="flat-row-sub mono">
                  {(stats?.inventory.connectors ?? []).join(", ") || "none configured"}
                </div>
              </div>
              <span className="flat-row-right">
                <Badge tone="neutral">{stats?.inventory.connectors.length ?? 0}</Badge>
                <ChevronRight size={14} color="var(--ink-muted)" />
              </span>
            </button>
          </div>
        </section>
      </div>

      {/* Gateway Mounts Table */}
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Gateway mounts</h2>
            <p className="card-desc">
              Click any service to inspect credential injection and copy a client snippet.
            </p>
          </div>
          {services.length > 0 && (
            <div className="segmented" role="tablist" aria-label="Filter services by protocol">
              {(
                [
                  { id: "all", label: `All (${services.length})` },
                  { id: "http", label: `HTTP (${httpServiceCount})` },
                  { id: "mcp", label: `MCP (${mcpServiceCount})` },
                ] as { id: ProtocolFilter; label: string }[]
              ).map((t) => (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={protocolFilter === t.id}
                  className={`segmented-btn ${protocolFilter === t.id ? "active" : ""}`}
                  onClick={() => setProtocolFilter(t.id)}
                >
                  {t.label}
                </button>
              ))}
            </div>
          )}
        </div>

        {services.length === 0 ? (
          <div className="empty-state">
            No services configured. Set <span className="mono-pill">KEYDEN_SERVICES_FILE</span> to mount HTTP or MCP services under{" "}
            <span className="mono-pill">/p/{"{service}"}</span>.
          </div>
        ) : visibleServices.length === 0 ? (
          <div className="empty-state">No {protocolFilter.toUpperCase()} services mounted.</div>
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
                    onClick={() => setSelectedService(svc)}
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

      {/* Recent Audit Activity */}
      <section className="card">
        <div className="card-header">
          <h2 className="card-title">Recent activity</h2>
          <button type="button" className="btn btn-ghost btn-sm" onClick={() => onNavigateAudit()}>
            View all <ArrowRight size={13} />
          </button>
        </div>

        {recentEvents.length === 0 ? (
          <div className="empty-state">No operational events recorded yet.</div>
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
                      onClick={() => setSelectedEvent(ev)}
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

      {/* Service Inspector Drawer */}
      <Drawer
        open={selectedService !== null}
        title={selectedService ? selectedService.name : ""}
        subtitle={
          selectedService
            ? `${selectedService.protocol.toUpperCase()} · ${selectedService.mount}`
            : undefined
        }
        onClose={() => setSelectedService(null)}
      >
        {selectedService && (
          <>
            <div className="kv-list">
              <div className="kv-key">Mount path</div>
              <div className="kv-val mono row-gap">
                <span>{selectedService.mount}</span>
                <CopyButton value={`${origin}${selectedService.mount}`} label="Copy full mount URL" />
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
      </Drawer>

      {/* Inline Recent Audit Event Drawer */}
      <Drawer
        open={selectedEvent !== null}
        title="Audit event"
        subtitle={selectedEvent?.event}
        onClose={() => setSelectedEvent(null)}
        footer={
          selectedEvent ? (
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                const ev = selectedEvent;
                setSelectedEvent(null);
                onNavigateAudit(`event:${ev.event}`);
              }}
            >
              Filter similar in Audit Log <ArrowRight size={13} />
            </button>
          ) : undefined
        }
      >
        {selectedEvent && (
          <>
            <div className="kv-list">
              <div className="kv-key">Timestamp</div>
              <div className="kv-val mono">{selectedEvent.ts}</div>
              <div className="kv-key">Principal</div>
              <div className="kv-val mono row-gap">
                <span>{selectedEvent.principal_id ?? "—"}</span>
                {selectedEvent.principal_id && (
                  <CopyButton value={selectedEvent.principal_id} label="Copy principal ID" />
                )}
              </div>
              <div className="kv-key">Decision</div>
              <div className="kv-val">
                {selectedEvent.decision ?? selectedEvent.extra?.decision ? (
                  <Badge tone={decisionTone(selectedEvent.decision ?? selectedEvent.extra?.decision)}>
                    {selectedEvent.decision ?? selectedEvent.extra?.decision}
                  </Badge>
                ) : (
                  "—"
                )}
              </div>
              <div className="kv-key">Secret ref</div>
              <div className="kv-val mono">
                {selectedEvent.secret_ref ?? selectedEvent.extra?.secret_ref ?? "—"}
              </div>
              <div className="kv-key">Matched rule</div>
              <div className="kv-val mono">{selectedEvent.matched_rule ?? "—"}</div>
              <div className="kv-key">Chain hash</div>
              <div className="kv-val mono row-gap">
                <span>{selectedEvent.hash ?? "—"}</span>
                {selectedEvent.hash && <CopyButton value={selectedEvent.hash} label="Copy chain hash" />}
              </div>
            </div>

            <div>
              <div className="row-between" style={{ marginBottom: 8 }}>
                <h4 className="card-title">Raw event JSON</h4>
                <CopyButton value={JSON.stringify(selectedEvent, null, 2)} label="Copy JSON" />
              </div>
              <pre className="code-block">{JSON.stringify(selectedEvent, null, 2)}</pre>
            </div>
          </>
        )}
      </Drawer>
    </>
  );
}
