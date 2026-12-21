import { useEffect, useState } from "react";
import { ShieldOff, ShieldCheck, RefreshCw, AlertTriangle, CheckCircle2, AlertCircle } from "lucide-react";
import type { AgentItem, KeydenClient, RbacResponse } from "../api/client";
import { Badge, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";

interface AgentsRbacPageProps {
  client: KeydenClient;
  onStatsChanged: () => Promise<void>;
}

type AccessTab = "agents" | "rbac";

export function AgentsRbacPage({ client, onStatsChanged }: AgentsRbacPageProps) {
  const [tab, setTab] = useState<AccessTab>("agents");
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [rbac, setRbac] = useState<RbacResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [stateFilter, setStateFilter] = useState<"all" | "active" | "disabled">("all");
  const [manualOpen, setManualOpen] = useState(false);
  const [manualId, setManualId] = useState("");
  const [confirmTarget, setConfirmTarget] = useState<{ id: string; disable: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

  async function load() {
    setLoading(true);
    try {
      const [agentsRes, rbacRes] = await Promise.all([
        client.listAgents(),
        client.getRbac().catch(() => null),
      ]);
      setAgents(agentsRes.data);
      setRbac(rbacRes);
    } catch (err) {
      setBanner({ tone: "deny", text: err instanceof Error ? err.message : "Failed to load agents" });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function executeKillSwitch() {
    if (!confirmTarget) return;
    setBusy(true);
    setBanner(null);
    try {
      if (confirmTarget.disable) {
        await client.disablePrincipal(confirmTarget.id);
        setBanner({
          tone: "deny",
          text: `Kill-switch engaged for '${confirmTarget.id}' — all new requests & active live waits aborted.`,
        });
      } else {
        await client.enablePrincipal(confirmTarget.id);
        setBanner({
          tone: "allow",
          text: `Re-enabled principal '${confirmTarget.id}'.`,
        });
      }
      setConfirmTarget(null);
      setManualId("");
      setManualOpen(false);
      await Promise.all([load(), onStatsChanged()]);
    } catch (err) {
      setBanner({ tone: "deny", text: err instanceof Error ? err.message : "Action failed" });
    } finally {
      setBusy(false);
    }
  }

  async function handleReloadRbac() {
    setBusy(true);
    setBanner(null);
    try {
      const res = await client.reloadRbac();
      setBanner({ tone: "allow", text: `Reloaded Admin RBAC (${res.bindings} bindings).` });
      await load();
    } catch (err) {
      setBanner({ tone: "deny", text: err instanceof Error ? err.message : "RBAC reload failed" });
    } finally {
      setBusy(false);
    }
  }

  const visibleAgents = agents.filter((a) => {
    if (stateFilter === "active") return !a.disabled;
    if (stateFilter === "disabled") return a.disabled;
    return true;
  });

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Agents &amp; RBAC</h1>
          <p className="page-subtitle">
            Enforce emergency workload kill-switches and inspect control-plane operator authorization.
          </p>
        </div>
        <div className="page-actions">
          {tab === "agents" ? (
            <button type="button" className="btn btn-danger" onClick={() => setManualOpen(true)}>
              <ShieldOff size={13} /> Disable Principal
            </button>
          ) : (
            rbac?.rbac_file && (
              <button type="button" className="btn" onClick={() => void handleReloadRbac()} disabled={busy}>
                <RefreshCw size={13} className={busy ? "spin" : undefined} /> Reload RBAC
              </button>
            )
          )}
        </div>
      </div>

      <div className="page-tabs" role="tablist" aria-label="Access sections">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "agents"}
          className={`page-tab ${tab === "agents" ? "active" : ""}`}
          onClick={() => setTab("agents")}
        >
          Observed agents
          <span className="page-tab-count">{agents.length}</span>
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "rbac"}
          className={`page-tab ${tab === "rbac" ? "active" : ""}`}
          onClick={() => setTab("rbac")}
        >
          Admin RBAC
          {rbac && <span className="page-tab-count">{rbac.bindings.length}</span>}
        </button>
      </div>

      {banner && (
        <div className={`banner banner-${banner.tone}`}>
          {banner.tone === "allow" ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
          <span>{banner.text}</span>
        </div>
      )}

      {tab === "agents" && (
        <section className="card">
          <div className="table-toolbar">
            <span className="text-muted" style={{ fontSize: 12.5 }}>
              Disabling a principal denies every data-plane request immediately and aborts paused approval waits.
            </span>
            <div className="segmented">
              {(["all", "active", "disabled"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  className={`segmented-btn ${stateFilter === f ? "active" : ""}`}
                  onClick={() => setStateFilter(f)}
                >
                  {f[0].toUpperCase() + f.slice(1)}
                </button>
              ))}
            </div>
          </div>

          {loading ? (
            <div className="empty-state">Loading principals…</div>
          ) : visibleAgents.length === 0 ? (
            <div className="empty-state">No matching principals found.</div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Status</th>
                    <th>Principal ID</th>
                    <th>Type</th>
                    <th>Requests</th>
                    <th>Last seen</th>
                    <th className="text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {visibleAgents.map((a) => (
                    <tr key={a.id}>
                      <td>
                        {a.disabled ? (
                          <Badge tone="deny">Disabled</Badge>
                        ) : (
                          <Badge tone="allow">Active</Badge>
                        )}
                      </td>
                      <td className="mono text-primary">
                        <span className="row-gap">
                          {a.id}
                          <CopyButton value={a.id} label="Copy principal ID" />
                        </span>
                      </td>
                      <td>{a.type ?? "—"}</td>
                      <td className="mono tabular">{a.requests}</td>
                      <td className="mono tabular">{formatShortTime(a.last_seen)}</td>
                      <td className="text-right">
                        {a.disabled ? (
                          <button
                            type="button"
                            className="btn btn-sm"
                            onClick={() => setConfirmTarget({ id: a.id, disable: false })}
                          >
                            <ShieldCheck size={13} /> Re-enable
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="btn btn-danger btn-sm"
                            onClick={() => setConfirmTarget({ id: a.id, disable: true })}
                          >
                            <ShieldOff size={13} /> Kill Switch
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      {tab === "rbac" && (
        <section className="card">
          <div className="card-header">
            <div>
              <h2 className="card-title">Control-plane authorization</h2>
              <p className="card-desc mono">{rbac?.rbac_file ?? "KEYDEN_ADMIN_RBAC_FILE not set"}</p>
            </div>
          </div>

          {!rbac ? (
            <div className="empty-state">
              Your current session lacks <span className="mono-pill">rbac:read</span> permission.
            </div>
          ) : (
            <>
              <div className="card-body" style={{ borderBottom: "1px solid var(--border-hairline)" }}>
                <div className="kv-list">
                  <div className="kv-key">Active caller</div>
                  <div className="kv-val mono">{rbac.caller.principal_id}</div>
                  <div className="kv-key">Auth mode</div>
                  <div className="kv-val">
                    <Badge tone={rbac.caller.admin_auth === "rbac" ? "allow" : "warn"}>
                      {rbac.caller.admin_auth} ({rbac.caller.auth_method})
                    </Badge>
                  </div>
                  <div className="kv-key">Permissions</div>
                  <div className="kv-val row-gap" style={{ flexWrap: "wrap" }}>
                    {rbac.caller.effective_permissions.map((perm) => (
                      <span key={perm} className="mono-pill">
                        {perm}
                      </span>
                    ))}
                  </div>
                </div>
              </div>

              {rbac.bindings.length === 0 ? (
                <div className="empty-state">
                  No RBAC bindings configured — using static <span className="mono-pill">X-Admin-Token</span>.
                </div>
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Binding</th>
                        <th>Effect</th>
                        <th>Roles</th>
                        <th>Auth methods</th>
                        <th>MFA</th>
                      </tr>
                    </thead>
                    <tbody>
                      {rbac.bindings.map((b) => (
                        <tr key={b.name}>
                          <td className="cell-primary">{b.name}</td>
                          <td>
                            <Badge tone={b.effect === "deny" ? "deny" : "allow"}>{b.effect}</Badge>
                          </td>
                          <td className="mono">{b.roles.join(", ") || "—"}</td>
                          <td className="mono">{b.auth_methods.join(", ") || "any"}</td>
                          <td>{b.require_mfa ? <Badge tone="info">Required</Badge> : "Optional"}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </>
          )}
        </section>
      )}

      {/* Manual Principal Kill-Switch Modal */}
      {manualOpen && (
        <div className="modal-backdrop" onClick={() => setManualOpen(false)} role="dialog" aria-modal="true">
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="row-gap" style={{ gap: 10 }}>
              <ShieldOff size={18} color="var(--deny-fg)" />
              <h3 className="card-title">Disable principal by ID</h3>
            </div>
            <p className="card-desc" style={{ margin: 0 }}>
              Enter any SPIFFE ID, workload, or agent identifier to block immediately on the wire.
            </p>
            <div className="field">
              <label htmlFor="manual-principal-id">Principal ID</label>
              <input
                id="manual-principal-id"
                className="input mono"
                autoFocus
                placeholder="spiffe://acme/agent/billing-bot"
                value={manualId}
                onChange={(e) => setManualId(e.target.value)}
              />
            </div>
            <div className="row-gap" style={{ justifyContent: "flex-end", marginTop: 4 }}>
              <button type="button" className="btn btn-sm" onClick={() => setManualOpen(false)}>
                Cancel
              </button>
              <button
                type="button"
                className="btn btn-danger btn-sm"
                disabled={!manualId.trim()}
                onClick={() => {
                  setConfirmTarget({ id: manualId.trim(), disable: true });
                  setManualOpen(false);
                }}
              >
                Continue
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Kill-Switch Confirmation Modal */}
      {confirmTarget && (
        <div className="modal-backdrop" onClick={() => setConfirmTarget(null)} role="dialog" aria-modal="true">
          <div className="modal-card" onClick={(e) => e.stopPropagation()}>
            <div className="row-gap" style={{ gap: 10 }}>
              <AlertTriangle size={18} color={confirmTarget.disable ? "var(--deny-fg)" : "var(--allow-fg)"} />
              <h3 className="card-title">
                {confirmTarget.disable ? "Engage emergency kill-switch?" : "Re-enable principal?"}
              </h3>
            </div>
            <p className="text-secondary" style={{ margin: 0, fontSize: 13 }}>
              {confirmTarget.disable
                ? "This immediately blocks every /v1/* and /p/* request for this principal and aborts any paused live-approval waits:"
                : "This restores policy-governed access for:"}
            </p>
            <div className="mono-pill" style={{ padding: "8px 10px" }}>
              {confirmTarget.id}
            </div>
            <div className="row-gap" style={{ justifyContent: "flex-end", marginTop: 4 }}>
              <button type="button" className="btn btn-sm" onClick={() => setConfirmTarget(null)} disabled={busy}>
                Cancel
              </button>
              <button
                type="button"
                className={`btn btn-sm ${confirmTarget.disable ? "btn-danger" : "btn-primary"}`}
                onClick={() => void executeKillSwitch()}
                disabled={busy}
              >
                {busy
                  ? "Applying…"
                  : confirmTarget.disable
                    ? "Disable Immediately"
                    : "Re-enable Principal"}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
