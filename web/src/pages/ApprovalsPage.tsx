import { useEffect, useState } from "react";
import { Check, X, ShieldCheck, AlertCircle, Lock } from "lucide-react";
import type { ApprovalItem, KeydenClient } from "../api/client";
import { Badge, decisionTone, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { Drawer } from "../components/Drawer";

interface ApprovalsPageProps {
  client: KeydenClient;
  onStatsChanged: () => Promise<void>;
}

type StatusFilter = "pending" | "approved" | "denied" | "expired" | "all";

export function ApprovalsPage({ client, onStatsChanged }: ApprovalsPageProps) {
  const [filter, setFilter] = useState<StatusFilter>("pending");
  const [items, setItems] = useState<ApprovalItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<ApprovalItem | null>(null);
  const [note, setNote] = useState("");
  const [deciding, setDeciding] = useState(false);
  const [actionBanner, setActionBanner] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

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

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Approvals</h1>
          <p className="page-subtitle">
            Exact-request M-of-N quorum approvals bound to canonical HTTP and MCP request hashes.
          </p>
        </div>
      </div>

      <div className="page-tabs" role="tablist" aria-label="Approval status filter">
        {(["pending", "approved", "denied", "expired", "all"] as StatusFilter[]).map((s) => (
          <button
            key={s}
            type="button"
            role="tab"
            aria-selected={filter === s}
            className={`page-tab ${filter === s ? "active" : ""}`}
            onClick={() => setFilter(s)}
          >
            {s[0].toUpperCase() + s.slice(1)}
          </button>
        ))}
      </div>

      {actionBanner && (
        <div className={`banner banner-${actionBanner.tone}`}>
          <ShieldCheck size={15} />
          <span>{actionBanner.text}</span>
        </div>
      )}

      <section className="card">
        {error && (
          <div className="card-body">
            <div className="banner banner-deny">
              <AlertCircle size={15} />
              <span>{error}</span>
            </div>
          </div>
        )}

        {loading ? (
          <div className="empty-state">Loading approval queue…</div>
        ) : items.length === 0 ? (
          <div className="empty-state">No {filter === "all" ? "" : filter} approval requests.</div>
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
                      onClick={() => {
                        setSelected(item);
                        setNote("");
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

      <Drawer
        open={selected !== null}
        title={selected ? `Approval · ${selected.id}` : ""}
        subtitle={selected ? `${selected.approval_binding} · TTL ${selected.grant_ttl_secs}s` : undefined}
        onClose={() => setSelected(null)}
        footer={
          selected?.status === "pending" ? (
            <>
              <button
                type="button"
                className="btn btn-danger"
                disabled={deciding}
                onClick={() => void submitDecision("denied")}
              >
                <X size={14} /> Deny Request
              </button>
              <button
                type="button"
                className="btn btn-primary"
                disabled={deciding}
                onClick={() => void submitDecision("approved")}
              >
                <Check size={14} /> Approve Request
              </button>
            </>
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
                <pre className="code-block">{JSON.stringify(selected.decisions, null, 2)}</pre>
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
      </Drawer>
    </>
  );
}
