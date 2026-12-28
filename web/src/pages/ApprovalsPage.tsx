import { useEffect, useState } from "react";
import { Check, X, ShieldCheck, Ban } from "lucide-react";
import { hasPermission, type ApprovalItem, type BoundRequest, type KeydenClient, type RbacResponse } from "../api/client";
import { Badge, decisionTone, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { ConfirmDialog } from "../components/ui/alert-dialog";
import { EmptyState } from "../components/ui/empty-state";
import { ErrorState, TableSkeleton } from "../components/ui/list-state";
import { Sheet } from "../components/ui/sheet";
import { Tabs, TabsList, TabsTrigger } from "../components/ui/tabs";
import { prettyBody, revealHidden } from "../lib/display";
import { Tooltip } from "../components/ui/tooltip";

interface ApprovalsPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  onStatsChanged: () => Promise<void>;
}

type StatusFilter = "pending" | "approved" | "denied" | "expired" | "all";

/** What the agent wants to send, in full, before anyone approves it. */
function RequestPreview({ request }: { request: BoundRequest }) {
  const body = request.body;
  const headers = Object.entries(request.headers ?? {});
  return (
    <section aria-label="Request to approve" className="stack-sm">
      {request.summary && <strong>{revealHidden(request.summary)}</strong>}
      <pre className="code-block code-block-wrap">
        {revealHidden(`${request.method} ${request.host}${request.path}`)}
        {headers.map(([name, value]) => `\n${revealHidden(`${name}: ${value}`)}`)}
        {body?.text != null ? `\n\n${prettyBody(body.text)}` : ""}
      </pre>
      {body && body.text === null && (
        <div className="banner banner-warn">
          The body is {body.size.toLocaleString()} bytes that are not text, so it cannot be shown.
        </div>
      )}
      {body?.truncated && (
        <div className="banner banner-warn">
          Only the first part of {body.size.toLocaleString()} bytes is shown. Approving covers all of it.
        </div>
      )}
    </section>
  );
}

const PREVIEW_CHARS = 120;

/** The start of the body on one line, so that two requests to the same path can be told apart. */
function bodyPreview(request?: BoundRequest): string | null {
  const body = request?.body;
  if (!body || body.size === 0) return null;
  if (body.text === null) return `${body.size} bytes that are not text`;
  const line = revealHidden(body.text.replace(/\s+/g, " ").trim());
  if (line.length <= PREVIEW_CHARS && !body.truncated) return line;
  return `${line.slice(0, PREVIEW_CHARS)}…`;
}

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

  async function load(status: StatusFilter, quiet = false) {
    if (!quiet) setLoading(true);
    setError(null);
    try {
      const res = await client.listApprovals(status === "all" ? undefined : status);
      setItems(res.data);
    } catch (err) {
      if (!quiet) setError(err instanceof Error ? err.message : "Failed to load approvals");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void load(filter);
    if (filter !== "pending") return;
    // The agent is holding its request open, so new ones must show up on their own.
    const timer = window.setInterval(() => void load(filter, true), 3_000);
    return () => window.clearInterval(timer);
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
            ? updated.status === "approved"
              ? "Approved. This exact request runs once."
              : "Your approval is recorded. It still needs another approver."
            : "Denied. The agent gets an error for this call.",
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
        text: "Revoked. The grant can no longer be used.",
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
            Requests that policy holds for a person. Approving one lets that exact request run once.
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
          <TableSkeleton columns={4} label="Loading approval queue" />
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
                  <th>Request</th>
                  <th className="text-right">Asked</th>
                </tr>
              </thead>
              <tbody>
                {items.map((item) => {
                  const target = item.bound_request
                    ? revealHidden(`${item.bound_request.method} ${item.bound_request.host}${item.bound_request.path}`)
                    : item.secret_ref;
                  const summary = item.bound_request?.summary;
                  const detail = summary ? target : (bodyPreview(item.bound_request) ?? item.secret_ref);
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
                        <div className="cell-primary">{summary ? revealHidden(summary) : target}</div>
                        <div className="cell-secondary mono">{detail}</div>
                      </td>
                      <td className="mono tabular text-right">{formatShortTime(item.created_at)}</td>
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
        title={
          selected?.bound_request
            ? revealHidden(`${selected.bound_request.method} ${selected.bound_request.path}`)
            : "Approval"
        }
        description={selected ? `Asked for by ${selected.requester.id}` : undefined}
        footer={
          selected?.status === "pending" ? (
            <>
              <Tooltip
                label={canDecide ? "The agent gets an error for this call" : "Requires approvals:decide permission"}
              >
                <span>
                  <button
                    type="button"
                    className="btn btn-danger"
                    disabled={deciding || !canDecide}
                    onClick={() => void submitDecision("denied")}
                  >
                    <X size={14} /> Deny
                  </button>
                </span>
              </Tooltip>
              <Tooltip
                label={canDecide ? "Allow this exact request to run once" : "Requires approvals:decide permission"}
              >
                <span>
                  <button
                    type="button"
                    className="btn btn-primary"
                    disabled={deciding || !canDecide}
                    onClick={() => void submitDecision("approved")}
                  >
                    <Check size={14} /> Approve once
                  </button>
                </span>
              </Tooltip>
            </>
          ) : selected?.status === "approved" ? (
            <Tooltip
              label={
                canRevoke
                  ? "Stop this grant from being used"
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
                  <Ban size={14} /> Revoke
                </button>
              </span>
            </Tooltip>
          ) : undefined
        }
      >
        {selected && (
          <>
            {selected.bound_request && <RequestPreview request={selected.bound_request} />}

            <div className="kv-list">
              <div className="kv-key">Status</div>
              <div className="kv-val">
                <Badge tone={decisionTone(selected.status)}>{selected.status}</Badge>
              </div>
              <div className="kv-key">Asked</div>
              <div className="kv-val">{formatShortTime(selected.created_at)}</div>
              {!selected.bound_request && (
                <>
                  <div className="kv-key">Reason</div>
                  <div className="kv-val">{selected.justification}</div>
                  <div className="kv-key">Secret</div>
                  <div className="kv-val mono">{selected.secret_ref}</div>
                  <div className="kv-key">Lasts</div>
                  <div className="kv-val">{Math.round(selected.grant_ttl_secs / 60)} minutes</div>
                </>
              )}
            </div>

            <details className="more">
              <summary>Technical details</summary>
              <div className="kv-list">
                <div className="kv-key">Approval ID</div>
                <div className="kv-val mono row-gap">
                  <span>{selected.id}</span>
                  <CopyButton value={selected.id} label="Copy approval ID" />
                </div>
                <div className="kv-key">Requester</div>
                <div className="kv-val mono">
                  {selected.requester.id} ({selected.requester.type})
                </div>
                <div className="kv-key">Secret ref</div>
                <div className="kv-val mono">{selected.secret_ref}</div>
                {selected.request_hash && (
                  <>
                    <div className="kv-key">Request hash</div>
                    <div className="kv-val mono row-gap">
                      <span>{selected.request_hash}</span>
                      <CopyButton value={selected.request_hash} label="Copy request hash" />
                    </div>
                  </>
                )}
                <div className="kv-key">Expires</div>
                <div className="kv-val mono">{formatShortTime(selected.expires_at)}</div>
                {selected.max_uses != null && (
                  <>
                    <div className="kv-key">Uses</div>
                    <div className="kv-val mono">
                      {selected.uses ?? 0} of {selected.max_uses}
                    </div>
                  </>
                )}
              </div>
            </details>

            <div>
              <h4 className="card-title" style={{ marginBottom: 8 }}>
                Decisions
              </h4>
              {selected.decisions.length === 0 ? (
                <p className="card-desc">None yet.</p>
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
                <label htmlFor="approval-decision-note">Note for the audit log</label>
                <input
                  id="approval-decision-note"
                  className="input"
                  placeholder="Optional, such as a ticket number"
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
        title="Revoke this approval?"
        description="It stops working right away. The requester has to ask again."
        icon={<Ban size={18} color="var(--deny-fg)" />}
        confirmLabel={revoking ? "Revoking…" : "Revoke"}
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
