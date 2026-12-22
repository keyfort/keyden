import { useEffect, useState } from "react";
import { Check, X, ShieldCheck, Lock, Ban } from "lucide-react";
import { hasPermission, type ApprovalItem, type KeydenClient, type RbacResponse } from "../api/client";
import { Badge, decisionTone, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { ConfirmDialog } from "../components/ui/alert-dialog";
import { EmptyState } from "../components/ui/empty-state";
import { ErrorState, TableSkeleton } from "../components/ui/list-state";
import { Sheet } from "../components/ui/sheet";
import { Tabs, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Tooltip } from "../components/ui/tooltip";

interface ApprovalsPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  onStatsChanged: () => Promise<void>;
}

type StatusFilter = "pending" | "approved" | "denied" | "expired" | "all";

export function ApprovalsPage({ client, rbac, onStatsChanged }: ApprovalsPageProps) {
  const [filter, setFilter] = useState<StatusFilter>("pending");
  const [items, setItems] = useState<ApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<ApprovalItem | null>(null);
  const [note, setNote] = useState("");
  const [deciding, setDeciding] = useState(false);
  const [revokeConfirm, setRevokeConfirm] = useState<ApprovalItem | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [actionBanner, setActionBanner] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

  const canDecide = hasPermission(rbac, "approvals:decide");
  const canRevoke = hasPermission(rbac, "revocations:write");

  async function load(status: StatusFilter) {
    setLoading(true);
    setError(null);
    try {
      const res = await client.listApprovals(status === "all" ? undefined : status);
      setItems(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load approvals");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load(filter);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter]);

  async function submitDecision(decision: "approved" | "denied") {
    if (!selected) return;
    setDeciding(true);
    setActionBanner(null);
    try {
      const updated = await client.decideApproval(selected.id, decision, note.trim() || undefined);
      setSelected(updated);
      setNote("");
      setActionBanner({
        tone: decision === "approved" ? "allow" : "deny",
        text:
          decision === "approved"
            ? `Recorded approval for ${updated.id} (status: ${updated.status}).`
            : `Denied ${updated.id} — paused live wait aborted immediately.`,
      });
      await Promise.all([load(filter), onStatsChanged()]);
    } catch (err) {
      setActionBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Decision failed",
      });
    } finally {
      setDeciding(false);
    }
  }

  async function executeRevokeGrant() {
    if (!revokeConfirm) return;
    setRevoking(true);
    setActionBanner(null);
    try {
      await client.revoke({
        target: { type: "approval", value: revokeConfirm.id },
        reason: note.trim() || "Revoked from Approvals console",
      });
      setActionBanner({
        tone: "deny",
        text: `Revoked grant for ${revokeConfirm.id} — bearer JTI denylisted / exact-request uses burned immediately.`,
      });
      setRevokeConfirm(null);
      setSelected(null);
      setNote("");
      await Promise.all([load(filter), onStatsChanged()]);
    } catch (err) {
      setActionBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to revoke grant",
      });
    } finally {
      setRevoking(false);
    }
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Approvals</h1>
          <p className="page-subtitle">
            Review requests that policy paused. Each grant is bound to one exact call.
          </p>
        </div>
      </div>

      <Tabs value={filter} onValueChange={(v) => setFilter(v as StatusFilter)}>
        <TabsList aria-label="Approval status filter">
          {(["pending", "approved", "denied", "expired", "all"] as StatusFilter[]).map((s) => (
            <TabsTrigger key={s} value={s}>
              {s[0].toUpperCase() + s.slice(1)}
            </TabsTrigger>
          ))}
        </TabsList>
      </Tabs>

      {actionBanner && (
        <div className={`banner banner-${actionBanner.tone}`}>
          <ShieldCheck size={15} />
          <span>{actionBanner.text}</span>
        </div>
      )}

      <section className="card">
        {error ? (
          <ErrorState
            title="Could not load approvals"
            message={error}
            onRetry={() => void load(filter)}
            retrying={loading}
          />
        ) : loading ? (
          <TableSkeleton columns={6} label="Loading approval queue" />
        ) : items.length === 0 ? (
          <EmptyState
            title={filter === "pending" ? "No approvals waiting." : `No ${filter === "all" ? "" : `${filter} `}approvals.`}
            description={
              filter === "pending"
                ? "Paused requests appear here until someone approves or denies them."
                : "Try another status tab to see the rest of the queue."
            }
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Requester</th>
                  <th>Target</th>
                  <th>Binding</th>
                  <th>Votes</th>
                  <th className="text-right">Expires</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => {
                  const target = item.bound_request
                    ? `${item.bound_request.method} ${item.bound_request.host}${item.bound_request.path}`
                    : item.secret_ref;
                  return (
                    <tr
                      key={item.id}
                      className="clickable"
                      tabIndex={0}
                      role="button"
                      aria-label={`Open approval ${item.id}`}
                      onClick={() => {
                        setSelected(item);
                        setNote("");
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelected(item);
                          setNote("");
                        }
                      }}
                    >
                      <td>
                        <Badge tone={decisionTone(item.status)}>{item.status}</Badge>
                      </td>
                      <td className="mono text-primary">{item.requester.id}</td>
                      <td>
                        <div className="cell-primary">{target}</div>
                        <div className="cell-secondary mono">{item.secret_ref}</div>
                      </td>
                      <td>
                        {item.approval_binding === "exact_request" ? (
                          <Badge tone="mcp">
                            <Lock size={10} /> exact_request
                          </Badge>
                        ) : (
                          <Badge tone="neutral">secret</Badge>
                        )}
                      </td>
                      <td className="mono tabular">{item.decisions.length}</td>
                      <td className="mono tabular text-right">{formatShortTime(item.expires_at)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <Sheet
        open={selected !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        title={selected ? `Approval · ${selected.id}` : ""}
        description={selected ? `${selected.approval_binding} · TTL ${selected.grant_ttl_secs}s` : undefined}
        footer={
          selected?.status === "pending" ? (
            <>
              <Tooltip
                label={canDecide ? "Deny this request and abort live wait" : "Requires approvals:decide permission"}
              >
                <span>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={deciding || !canDecide}
                    onClick={() => void submitDecision("denied")}
                  >
                    <X size={14} /> Deny Request
                  </button>
                </span>
              </Tooltip>
              <Tooltip
                label={canDecide ? "Cast approval vote toward quorum" : "Requires approvals:decide permission"}
              >
                <span>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={deciding || !canDecide}
                    onClick={() => void submitDecision("approved")}
                  >
                    <Check size={14} /> Approve Request
                  </button>
                </span>
              </Tooltip>
            </>
          ) : selected?.status === "approved" ? (
            <Tooltip
              label={
                canRevoke
                  ? "Denylist this grant's JTI or burn remaining exact-request uses"
                  : "Requires revocations:write permission"
              }
            >
              <span>
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={revoking || !canRevoke}
                  onClick={() => setRevokeConfirm(selected)}
                >
                  <Ban size={14} /> Revoke Grant
                </button>
              </span>
            </Tooltip>
          ) : undefined
        }
      >
        {selected && (
          <>
            <div className="row-gap" style={{ gap: 8, flexWrap: "wrap" }}>
              <Badge tone={decisionTone(selected.status)}>{selected.status}</Badge>
              {selected.approval_binding === "exact_request" && (
                <Badge tone="mcp">
                  <Lock size={10} /> exact_request bound
                </Badge>
              )}
              {selected.max_uses != null && (
                <Badge tone="neutral">
                  Uses: {selected.uses ?? 0}/{selected.max_uses}
                </Badge>
              )}
            </div>

            <div className="kv-list">
              <div className="kv-key">Approval ID</div>
              <div className="kv-val mono row-gap">
                <span>{selected.id}</span>
                <CopyButton value={selected.id} label="Copy approval ID" />
              </div>
              <div className="kv-key">Requester</div>
              <div className="kv-val mono row-gap">
                <span>
                  {selected.requester.id} ({selected.requester.type})
                </span>
                <CopyButton value={selected.requester.id} label="Copy requester ID" />
              </div>
              <div className="kv-key">Secret ref</div>
              <div className="kv-val mono">{selected.secret_ref}</div>
              <div className="kv-key">Delivery modes</div>
              <div className="kv-val mono">{selected.delivery_modes.join(", ") || "—"}</div>
              {selected.request_hash && (
                <>
                  <div className="kv-key">Request hash</div>
                  <div className="kv-val mono row-gap">
                    <span>{selected.request_hash}</span>
                    <CopyButton value={selected.request_hash} label="Copy request_hash" />
                  </div>
                </>
              )}
              <div className="kv-key">Created</div>
              <div className="kv-val mono">{formatShortTime(selected.created_at)}</div>
              <div className="kv-key">Expires</div>
              <div className="kv-val mono">{formatShortTime(selected.expires_at)}</div>
              {selected.justification && (
                <>
                  <div className="kv-key">Justification</div>
                  <div className="kv-val">{selected.justification}</div>
                </>
              )}
            </div>

            {selected.bound_request && (
              <div>
                <h4 className="card-title" style={{ marginBottom: 8 }}>
                  Bound request
                </h4>
                <pre className="code-block">{JSON.stringify(selected.bound_request, null, 2)}</pre>
              </div>
            )}

            <div>
              <h4 className="card-title" style={{ marginBottom: 8 }}>
                Approver votes ({selected.decisions.length})
              </h4>
              {selected.decisions.length === 0 ? (
                <p className="card-desc">No votes recorded yet.</p>
              ) : (
                <div className="activity-list">
                  {selected.decisions.map((vote, i) => (
                    <div key={`${vote.approver_id}-${i}`} className="activity-row" style={{ cursor: "default" }}>
                      <Badge tone={decisionTone(vote.decision)}>{vote.decision}</Badge>
                      <span className="mono truncate" title={vote.approver_id}>
                        {vote.approver_id}
                      </span>
                      <span className="text-muted truncate">{vote.note || "—"}</span>
                    </div>
                  ))}
                </div>
              )}
            </div>

            {selected.status === "pending" && (
              <div className="field">
                <label htmlFor="approval-decision-note">Decision note (audited)</label>
                <input
                  id="approval-decision-note"
                  className="input"
                  placeholder="Optional ticket ID or audit note…"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              </div>
            )}
          </>
        )}
      </Sheet>

      <ConfirmDialog
        open={revokeConfirm !== null}
        onOpenChange={(open) => {
          if (!open) setRevokeConfirm(null);
        }}
        title="Revoke approved grant?"
        description="This immediately denylists the issued grant JWT (or burns remaining exact-request uses) so it can no longer be used on the wire:"
        icon={<Ban size={18} color="var(--deny-fg)" />}
        confirmLabel={revoking ? "Revoking…" : "Revoke Immediately"}
        confirmTone="danger"
        busy={revoking}
        onConfirm={() => void executeRevokeGrant()}
      >
        {revokeConfirm && (
          <div className="mono-pill" style={{ padding: "8px 10px" }}>
            {revokeConfirm.id} · {revokeConfirm.secret_ref}
          </div>
        )}
      </ConfirmDialog>
    </>
  );
}
