import { useEffect, useState, type FormEvent } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Flame,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  ShieldOff,
  X,
} from "lucide-react";
import {
  hasPermission,
  type AgentItem,
  type BreakglassResponse,
  type KeydenClient,
  type RbacResponse,
  type RevocationsResponse,
} from "../api/client";
import { Badge, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { ConfirmDialog } from "../components/ui/alert-dialog";
import { EmptyState } from "../components/ui/empty-state";
import { TableSkeleton } from "../components/ui/list-state";
import { ModalDialog } from "../components/ui/dialog";
import { SelectField } from "../components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Tooltip } from "../components/ui/tooltip";

export type AccessTab = "agents" | "response" | "rbac";

interface AgentsRbacPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  initialTab?: AccessTab;
  onStatsChanged: () => Promise<void>;
}

type StateFilter = "all" | "active" | "disabled";

const REVOKE_TYPE_OPTIONS = [
  { value: "secret_ref", label: "secret_ref (quarantine secret)" },
  { value: "approval", label: "approval (deny or revoke grant JTI)" },
  { value: "principal", label: "principal (kill-switch identity)" },
];

const PRINCIPAL_TYPE_OPTIONS = [
  { value: "agent", label: "agent" },
  { value: "workload", label: "workload" },
  { value: "human", label: "human" },
];

const BREAKGLASS_DELIVERY_OPTIONS = [
  { value: "both", label: "inject + proxy (both)" },
  { value: "proxy", label: "proxy only" },
  { value: "inject", label: "inject only" },
];

const BREAKGLASS_TTL_OPTIONS = [
  { value: "900", label: "15 minutes" },
  { value: "1800", label: "30 minutes" },
  { value: "3600", label: "1 hour (default)" },
  { value: "7200", label: "2 hours" },
  { value: "14400", label: "4 hours (max)" },
];

export function AgentsRbacPage({
  client,
  rbac: parentRbac,
  initialTab = "agents",
  onStatsChanged,
}: AgentsRbacPageProps) {
  const [tab, setTab] = useState<AccessTab>(initialTab);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [disabledOnlyMode, setDisabledOnlyMode] = useState(false);
  const [localRbac, setLocalRbac] = useState<RbacResponse | null>(parentRbac);
  const [revocations, setRevocations] = useState<RevocationsResponse | null>(null);
  const [revocationsErr, setRevocationsErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [manualOpen, setManualOpen] = useState(false);
  const [manualId, setManualId] = useState("");
  const [confirmTarget, setConfirmTarget] = useState<{ id: string; disable: boolean } | null>(null);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

  // Revoke modal state
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeType, setRevokeType] = useState<"secret_ref" | "approval" | "principal">("secret_ref");
  const [revokeValue, setRevokeValue] = useState("");
  const [revokeReason, setRevokeReason] = useState("");

  // Break-glass modal state
  const [bgOpen, setBgOpen] = useState(false);
  const [bgPrincipalId, setBgPrincipalId] = useState("");
  const [bgPrincipalType, setBgPrincipalType] = useState<"agent" | "workload" | "human">("agent");
  const [bgSecretRef, setBgSecretRef] = useState("");
  const [bgDelivery, setBgDelivery] = useState<"both" | "proxy" | "inject">("proxy");
  const [bgTtl, setBgTtl] = useState("3600");
  const [bgSecondApprover, setBgSecondApprover] = useState("");
  const [bgJustification, setBgJustification] = useState("");
  const [bgIssued, setBgIssued] = useState<BreakglassResponse | null>(null);

  const rbac = localRbac ?? parentRbac;
  const canWritePrincipals = hasPermission(rbac, "principals:write");
  const canWriteRevocations = hasPermission(rbac, "revocations:write");
  const canIssueBreakglass = hasPermission(rbac, "breakglass:issue");
  const canWriteRbac = hasPermission(rbac, "rbac:write");

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  async function load() {
    setLoading(true);
    setRevocationsErr(null);
    try {
      const [agentsResult, rbacRes, revRes] = await Promise.all([
        client
          .listAgents()
          .then((res) => ({ items: res.data, disabledOnly: false }))
          .catch(async () => {
            const disabled = await client.listDisabledPrincipals().catch(() => ({ data: [] }));
            return {
              items: disabled.data.map<AgentItem>((id) => ({
                object: "agent",
                id,
                type: null,
                first_seen: null,
                last_seen: null,
                requests: 0,
                disabled: true,
              })),
              disabledOnly: true,
            };
          }),
        client.getRbac().catch(() => null),
        client.listRevocations().catch((err) => {
          setRevocationsErr(err instanceof Error ? err.message : "Unable to load revocations");
          return null;
        }),
      ]);
      setAgents(agentsResult.items);
      setDisabledOnlyMode(agentsResult.disabledOnly);
      if (rbacRes) setLocalRbac(rbacRes);
      setRevocations(revRes);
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

  async function handleRevokeSubmit(e: FormEvent) {
    e.preventDefault();
    if (!revokeValue.trim()) return;
    setBusy(true);
    setBanner(null);
    try {
      await client.revoke({
        target: { type: revokeType, value: revokeValue.trim() },
        reason: revokeReason.trim() || undefined,
      });
      setBanner({
        tone: "deny",
        text: `Revoked ${revokeType} '${revokeValue.trim()}' — enforced immediately on the data plane.`,
      });
      setRevokeOpen(false);
      setRevokeValue("");
      setRevokeReason("");
      await Promise.all([load(), onStatsChanged()]);
    } catch (err) {
      setBanner({ tone: "deny", text: err instanceof Error ? err.message : "Revocation failed" });
    } finally {
      setBusy(false);
    }
  }

  async function handleBreakglassSubmit(e: FormEvent) {
    e.preventDefault();
    if (!bgPrincipalId.trim() || !bgSecretRef.trim() || !bgSecondApprover.trim() || !bgJustification.trim()) {
      return;
    }
    setBusy(true);
    setBanner(null);
    try {
      const res = await client.issueBreakglass({
        principal_id: bgPrincipalId.trim(),
        principal_type: bgPrincipalType,
        secret_ref: bgSecretRef.trim(),
        delivery_mode: bgDelivery === "both" ? undefined : bgDelivery,
        ttl_secs: Number(bgTtl),
        second_approver: bgSecondApprover.trim(),
        justification: bgJustification.trim(),
      });
      setBgIssued(res);
      setBgOpen(false);
      setBgJustification("");
      setBanner({
        tone: "allow",
        text: `Issued break-glass grant for '${res.principal_id}' on '${res.secret_ref}' (TTL ${res.ttl_secs}s). Recorded in SHA-256 audit chain.`,
      });
      await onStatsChanged();
    } catch (err) {
      setBanner({ tone: "deny", text: err instanceof Error ? err.message : "Break-glass issuance failed" });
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

  const revocationCount =
    (revocations?.secrets.length ?? 0) + (revocations?.grant_jtis.length ?? 0);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Agents &amp; RBAC</h1>
          <p className="page-subtitle">
            Disable a principal, quarantine a secret, or inspect operator access.
          </p>
        </div>
        <div className="page-actions">
          {tab === "agents" && (
            <Tooltip
              label={
                canWritePrincipals
                  ? "Block any SPIFFE or workload ID immediately"
                  : "Requires principals:write permission"
              }
            >
              <span>
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={!canWritePrincipals}
                  onClick={() => setManualOpen(true)}
                >
                  <ShieldOff size={13} /> Disable Principal
                </button>
              </span>
            </Tooltip>
          )}
          {tab === "response" && (
            <>
              <Tooltip
                label={
                  canWriteRevocations
                    ? "Quarantine a secret_ref, revoke an approval grant, or disable a principal"
                    : "Requires revocations:write permission"
                }
              >
                <span>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={!canWriteRevocations}
                    onClick={() => setRevokeOpen(true)}
                  >
                    <Ban size={13} /> Revoke / Quarantine
                  </button>
                </span>
              </Tooltip>
              <Tooltip
                label={
                  canIssueBreakglass
                    ? "Issue a dual-approved, time-boxed emergency grant"
                    : "Requires breakglass:issue permission"
                }
              >
                <span>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={!canIssueBreakglass}
                    onClick={() => setBgOpen(true)}
                  >
                    <Flame size={13} /> Issue Break-Glass
                  </button>
                </span>
              </Tooltip>
            </>
          )}
          {tab === "rbac" && rbac?.rbac_file && (
            <Tooltip
              label={
                canWriteRbac
                  ? "Atomically reload KEYDEN_ADMIN_RBAC_FILE"
                  : "Requires rbac:write permission"
              }
            >
              <span>
                <button
                  type="button"
                  className="btn"
                  onClick={() => void handleReloadRbac()}
                  disabled={busy || !canWriteRbac}
                >
                  <RefreshCw size={13} className={busy ? "spin" : undefined} /> Reload RBAC
                </button>
              </span>
            </Tooltip>
          )}
        </div>
      </div>

      {banner && (
        <div className={`banner banner-${banner.tone}`}>
          {banner.tone === "allow" ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
          <span>{banner.text}</span>
        </div>
      )}

      {bgIssued && (
        <div className="secret-reveal" role="status">
          <div className="secret-reveal-header">
            <span className="row-gap">
              <KeyRound size={15} />
              <span>Copy break-glass grant token now — non-renewable &amp; shown once</span>
            </span>
            <button
              type="button"
              className="btn-icon"
              aria-label="Dismiss break-glass token"
              onClick={() => setBgIssued(null)}
            >
              <X size={14} />
            </button>
          </div>
          <div style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>
            Scoped to <span className="mono-pill">{bgIssued.principal_id}</span> →{" "}
            <span className="mono-pill">{bgIssued.secret_ref}</span> ({bgIssued.delivery_modes.join(", ")}) ·
            expires {formatShortTime(new Date(bgIssued.expires_at * 1000).toISOString())}
          </div>
          <div className="secret-reveal-code">
            <span>{bgIssued.grant_token}</span>
            <CopyButton value={bgIssued.grant_token} label="Copy break-glass grant token" />
          </div>
        </div>
      )}

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as AccessTab)}
        className="stack-md"
        style={{ gap: 20 }}
      >
        <TabsList aria-label="Access sections">
          <TabsTrigger value="agents">
            Observed agents
            <span className="page-tab-count">{agents.length}</span>
          </TabsTrigger>
          <TabsTrigger value="response">
            Revocations &amp; Break-Glass
            {revocations && <span className="page-tab-count">{revocationCount}</span>}
          </TabsTrigger>
          <TabsTrigger value="rbac">
            Admin RBAC
            {rbac && <span className="page-tab-count">{rbac.bindings.length}</span>}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="agents">
          <section className="card">
            <div className="table-toolbar">
              <span className="text-muted" style={{ fontSize: 12.5 }}>
                {disabledOnlyMode
                  ? "Showing kill-switched principals via /admin/v1/principals/disabled (session lacks audit:read)."
                  : "Disabling a principal denies every data-plane request immediately and aborts paused approval waits."}
              </span>
              <Tabs value={stateFilter} onValueChange={(v) => setStateFilter(v as StateFilter)}>
                <TabsList variant="segmented" aria-label="Filter principals by status">
                  {(["all", "active", "disabled"] as const).map((f) => (
                    <TabsTrigger key={f} variant="segmented" value={f}>
                      {f[0].toUpperCase() + f.slice(1)}
                    </TabsTrigger>
                  ))}
                </TabsList>
              </Tabs>
            </div>

            {loading ? (
              <TableSkeleton columns={6} label="Loading principals" />
            ) : visibleAgents.length === 0 ? (
              <EmptyState
                title={stateFilter === "all" ? "No principals observed yet." : `No ${stateFilter} principals.`}
                description={
                  stateFilter === "all"
                    ? "A principal appears here after it sends its first request."
                    : "Switch the filter to see the other principals."
                }
              />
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
                          <Tooltip
                            label={
                              canWritePrincipals
                                ? a.disabled
                                  ? "Restore policy-governed access"
                                  : "Immediately block all requests"
                                : "Requires principals:write permission"
                            }
                          >
                            <span>
                              {a.disabled ? (
                                <button
                                  type="button"
                                  className="btn btn-sm"
                                  disabled={!canWritePrincipals}
                                  onClick={() => setConfirmTarget({ id: a.id, disable: false })}
                                >
                                  <ShieldCheck size={13} /> Re-enable
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="btn btn-danger btn-sm"
                                  disabled={!canWritePrincipals}
                                  onClick={() => setConfirmTarget({ id: a.id, disable: true })}
                                >
                                  <ShieldOff size={13} /> Kill Switch
                                </button>
                              )}
                            </span>
                          </Tooltip>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </TabsContent>

        <TabsContent value="response">
          <div className="stack-md" style={{ gap: 20 }}>
            <section className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Active revocations &amp; secret quarantine</h2>
                  <p className="card-desc">
                    Quarantined <span className="mono">secret_ref</span>s and denylisted grant JTIs are rejected pre-policy for every caller, including active grant holders.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={loading}
                  onClick={() => void load()}
                >
                  <RefreshCw size={12} className={loading ? "spin" : undefined} /> Refresh
                </button>
              </div>

              {revocationsErr ? (
                <div className="card-body">
                  <div className="banner banner-deny">
                    <AlertCircle size={15} />
                    <span>{revocationsErr}</span>
                  </div>
                </div>
              ) : !revocations ? (
                <TableSkeleton columns={3} rows={3} label="Loading active revocations" />
              ) : revocationCount === 0 ? (
                <EmptyState
                  title="No active revocations."
                  description="Quarantine a secret or denylist a grant when you need to stop use immediately."
                />
              ) : (
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Kind</th>
                        <th>Target</th>
                        <th>Enforcement</th>
                      </tr>
                    </thead>
                    <tbody>
                      {revocations.secrets.map((sec) => (
                        <tr key={`sec-${sec}`}>
                          <td>
                            <Badge tone="deny">secret_ref</Badge>
                          </td>
                          <td className="mono text-primary">
                            <span className="row-gap">
                              {sec}
                              <CopyButton value={sec} label="Copy secret_ref" />
                            </span>
                          </td>
                          <td className="text-muted">Quarantined across all principals &amp; grants</td>
                        </tr>
                      ))}
                      {revocations.grant_jtis.map((jti) => (
                        <tr key={`jti-${jti}`}>
                          <td>
                            <Badge tone="warn">grant_jti</Badge>
                          </td>
                          <td className="mono text-primary">
                            <span className="row-gap">
                              {jti}
                              <CopyButton value={jti} label="Copy grant JTI" />
                            </span>
                          </td>
                          <td className="text-muted">Bearer grant token denylisted</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Break-glass emergency access</h2>
                  <p className="card-desc">
                    Mint a dual-approved, time-boxed (max 4h), non-renewable emergency grant for a single <span className="mono">secret_ref</span>. Explicit <span className="mono">deny</span> policies remain absolute and can never be bypassed.
                  </p>
                </div>
              </div>
              <div className="card-body">
                <div className="kv-list">
                  <div className="kv-key">Dual approval</div>
                  <div className="kv-val">
                    Requires a distinct <span className="mono-pill">second_approver</span> identity alongside the active operator (<span className="mono">{rbac?.caller.principal_id ?? "current session"}</span>).
                  </div>
                  <div className="kv-key">Audit &amp; alerting</div>
                  <div className="kv-val">
                    Seals an <span className="mono-pill">access.breakglass</span> event into the SHA-256 hash chain and emits a signed webhook immediately.
                  </div>
                  <div className="kv-key">Fail-closed bound</div>
                  <div className="kv-val">
                    Upgrades <span className="mono-pill">require_approval</span> only — rejected with <span className="mono-pill">403 PERMISSION_DENIED</span> if policy denies the principal outright.
                  </div>
                </div>
              </div>
            </section>
          </div>
        </TabsContent>

        <TabsContent value="rbac">
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Control-plane authorization</h2>
                <p className="card-desc mono">{rbac?.rbac_file ?? "KEYDEN_ADMIN_RBAC_FILE not set"}</p>
              </div>
            </div>

            {!rbac ? (
              <EmptyState
                title="RBAC is hidden."
                description="This session does not have permission to read operator roles."
              />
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
                <EmptyState
                  title="No RBAC bindings."
                  description="This broker is using the static admin token."
                />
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
        </TabsContent>
      </Tabs>

      <ModalDialog
        open={manualOpen}
        onOpenChange={setManualOpen}
        title="Disable principal by ID"
        description="Enter any SPIFFE ID, workload, or agent identifier to block immediately on the wire."
        icon={<ShieldOff size={18} color="var(--deny-fg)" />}
        footer={
          <>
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
          </>
        }
      >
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
      </ModalDialog>

      <ModalDialog
        open={revokeOpen}
        onOpenChange={setRevokeOpen}
        title="Revoke or quarantine target"
        description="Immediately quarantine a secret_ref across all workloads, revoke an approval grant JTI, or disable a principal."
        icon={<Ban size={18} color="var(--deny-fg)" />}
        footer={
          <>
            <button type="button" className="btn btn-sm" onClick={() => setRevokeOpen(false)}>
              Cancel
            </button>
            <button
              type="submit"
              form="revoke-target-form"
              className="btn btn-danger btn-sm"
              disabled={busy || !revokeValue.trim()}
            >
              {busy ? "Revoking…" : "Enforce Revocation"}
            </button>
          </>
        }
      >
        <form id="revoke-target-form" className="stack-md" onSubmit={handleRevokeSubmit}>
          <div className="field">
            <label htmlFor="revoke-type">Target type</label>
            <SelectField
              id="revoke-type"
              ariaLabel="Revocation target type"
              value={revokeType}
              options={REVOKE_TYPE_OPTIONS}
              onValueChange={(v) => setRevokeType(v as "secret_ref" | "approval" | "principal")}
            />
          </div>
          <div className="field">
            <label htmlFor="revoke-value">
              {revokeType === "secret_ref"
                ? "Secret reference (backend/path)"
                : revokeType === "approval"
                  ? "Approval ID"
                  : "Principal ID"}
            </label>
            <input
              id="revoke-value"
              className="input mono"
              autoFocus
              required
              placeholder={
                revokeType === "secret_ref"
                  ? "vault/prod/stripe-api-key"
                  : revokeType === "approval"
                    ? "apr_0194..."
                    : "spiffe://acme/agent/billing-bot"
              }
              value={revokeValue}
              onChange={(e) => setRevokeValue(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="revoke-reason">Incident reason (audited)</label>
            <input
              id="revoke-reason"
              className="input"
              placeholder="e.g. INC-482 suspected credential exposure"
              value={revokeReason}
              onChange={(e) => setRevokeReason(e.target.value)}
            />
          </div>
        </form>
      </ModalDialog>

      <ModalDialog
        open={bgOpen}
        onOpenChange={setBgOpen}
        title="Issue break-glass emergency grant"
        description="Mint a dual-approved, time-boxed grant for a single secret_ref. Recorded in the SHA-256 audit chain and dispatched to webhooks."
        icon={<Flame size={18} color="var(--warn-fg)" />}
        footer={
          <>
            <button type="button" className="btn btn-sm" onClick={() => setBgOpen(false)}>
              Cancel
            </button>
            <button
              type="submit"
              form="breakglass-form"
              className="btn btn-primary btn-sm"
              disabled={
                busy ||
                !bgPrincipalId.trim() ||
                !bgSecretRef.trim() ||
                !bgSecondApprover.trim() ||
                !bgJustification.trim()
              }
            >
              {busy ? "Issuing…" : "Mint Break-Glass Grant"}
            </button>
          </>
        }
      >
        <form id="breakglass-form" className="stack-md" onSubmit={handleBreakglassSubmit}>
          <div className="grid-2">
            <div className="field">
              <label htmlFor="bg-principal-id">Target principal ID</label>
              <input
                id="bg-principal-id"
                className="input mono"
                autoFocus
                required
                placeholder="spiffe://acme/agent/oncall-bot"
                value={bgPrincipalId}
                onChange={(e) => setBgPrincipalId(e.target.value)}
              />
            </div>
            <div className="field">
              <label htmlFor="bg-principal-type">Principal type</label>
              <SelectField
                id="bg-principal-type"
                ariaLabel="Break-glass principal type"
                value={bgPrincipalType}
                options={PRINCIPAL_TYPE_OPTIONS}
                onValueChange={(v) => setBgPrincipalType(v as "agent" | "workload" | "human")}
              />
            </div>
          </div>

          <div className="field">
            <label htmlFor="bg-secret-ref">Secret reference (backend/path)</label>
            <input
              id="bg-secret-ref"
              className="input mono"
              required
              placeholder="vault/prod/stripe-api-key"
              value={bgSecretRef}
              onChange={(e) => setBgSecretRef(e.target.value)}
            />
          </div>

          <div className="grid-2">
            <div className="field">
              <label htmlFor="bg-delivery">Delivery mode</label>
              <SelectField
                id="bg-delivery"
                ariaLabel="Break-glass delivery mode"
                value={bgDelivery}
                options={BREAKGLASS_DELIVERY_OPTIONS}
                onValueChange={(v) => setBgDelivery(v as "both" | "proxy" | "inject")}
              />
            </div>
            <div className="field">
              <label htmlFor="bg-ttl">Time-to-live (hard cap 4h)</label>
              <SelectField
                id="bg-ttl"
                ariaLabel="Break-glass TTL"
                value={bgTtl}
                options={BREAKGLASS_TTL_OPTIONS}
                onValueChange={setBgTtl}
              />
            </div>
          </div>

          <div className="field">
            <label htmlFor="bg-second-approver">Second approver (distinct admin identity)</label>
            <input
              id="bg-second-approver"
              className="input mono"
              required
              placeholder="secops-lead@acme.com"
              value={bgSecondApprover}
              onChange={(e) => setBgSecondApprover(e.target.value)}
            />
          </div>

          <div className="field">
            <label htmlFor="bg-justification">Written justification (required for audit log)</label>
            <input
              id="bg-justification"
              className="input"
              required
              placeholder="INC-901 Sev-1 payment recovery window"
              value={bgJustification}
              onChange={(e) => setBgJustification(e.target.value)}
            />
          </div>
        </form>
      </ModalDialog>

      <ConfirmDialog
        open={confirmTarget !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmTarget(null);
        }}
        title={confirmTarget?.disable ? "Engage emergency kill-switch?" : "Re-enable principal?"}
        description={
          confirmTarget?.disable
            ? "This immediately blocks every /v1/* and /p/* request for this principal and aborts any paused live-approval waits:"
            : "This restores policy-governed access for:"
        }
        icon={
          <AlertTriangle
            size={18}
            color={confirmTarget?.disable ? "var(--deny-fg)" : "var(--allow-fg)"}
          />
        }
        confirmLabel={
          busy
            ? "Applying…"
            : confirmTarget?.disable
              ? "Disable Immediately"
              : "Re-enable Principal"
        }
        confirmTone={confirmTarget?.disable ? "danger" : "primary"}
        busy={busy}
        onConfirm={() => void executeKillSwitch()}
      >
        {confirmTarget && (
          <div className="mono-pill" style={{ padding: "8px 10px" }}>
            {confirmTarget.id}
          </div>
        )}
      </ConfirmDialog>
    </>
  );
}
