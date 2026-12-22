import { useCallback, useEffect, useRef, useState } from "react";
import { CircleStop, Pause, Play, Radio } from "lucide-react";
import {
  hasPermission,
  type AgentSessionItem,
  type AuditEvent,
  type KeydenClient,
  type RbacResponse,
} from "../api/client";
import { Badge, decisionTone, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { ConfirmDialog } from "../components/ui/alert-dialog";
import { ModalDialog } from "../components/ui/dialog";
import { EmptyState } from "../components/ui/empty-state";
import { ErrorState, TableSkeleton } from "../components/ui/list-state";
import { SearchField } from "../components/ui/search-field";
import { SelectField } from "../components/ui/select";
import { Sheet } from "../components/ui/sheet";
import { Tabs, TabsList, TabsTrigger } from "../components/ui/tabs";
import { formatUnix, lastUsedLabel, relativeFromNow, shortId } from "../lib/time";

interface SessionsPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  onStatsChanged: () => Promise<void>;
}

type StatusFilter = "live" | "paused" | "ended" | "expired" | "all";
type PanelTab = "activity" | "services";

const MAX_TTL_SECS = 8 * 60 * 60;
const TTL_OPTIONS = [
  { value: "15m", label: "15 minutes", secs: 15 * 60 },
  { value: "30m", label: "30 minutes", secs: 30 * 60 },
  { value: "1h", label: "1 hour", secs: 60 * 60 },
  { value: "2h", label: "2 hours", secs: 2 * 60 * 60 },
  { value: "4h", label: "4 hours", secs: 4 * 60 * 60 },
  { value: "8h", label: "8 hours", secs: 8 * 60 * 60 },
];

function sessionTone(status: AgentSessionItem["status"]): "allow" | "warn" | "deny" | "neutral" {
  if (status === "active") return "allow";
  if (status === "paused" || status === "expired") return "warn";
  return "neutral";
}

function sessionStatusWord(status: AgentSessionItem["status"]): string {
  if (status === "active") return "Active";
  if (status === "paused") return "Paused";
  if (status === "expired") return "Expired";
  return "Ended";
}

function sessionLabel(item: AgentSessionItem): string {
  return item.label?.trim() || shortId(item.id, 14);
}

function isOpen(item: AgentSessionItem): boolean {
  return item.status === "active" || item.status === "paused";
}

function endsLabel(item: AgentSessionItem): string {
  if (isOpen(item)) return relativeFromNow(item.expires_at);
  return relativeFromNow(item.ended_at ?? item.expires_at);
}

function remainingCapSecs(item: AgentSessionItem): number {
  return Math.max(0, item.created_at + MAX_TTL_SECS - Math.floor(Date.now() / 1000));
}

export function SessionsPage({ client, rbac, onStatsChanged }: SessionsPageProps) {
  const [filter, setFilter] = useState<StatusFilter>("live");
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<AgentSessionItem[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<AgentSessionItem | null>(null);
  const [panelTab, setPanelTab] = useState<PanelTab>("activity");
  const [activity, setActivity] = useState<AuditEvent[]>([]);
  const [activityLoading, setActivityLoading] = useState(false);
  const [endConfirm, setEndConfirm] = useState<AgentSessionItem | null>(null);
  const [removeService, setRemoveService] = useState<string | null>(null);
  const [renameOpen, setRenameOpen] = useState(false);
  const [renameValue, setRenameValue] = useState("");
  const [ttlOpen, setTtlOpen] = useState(false);
  const [ttlValue, setTtlValue] = useState("1h");
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

  const canWrite = hasPermission(rbac, "sessions:write");
  const loadGen = useRef(0);

  const load = useCallback(
    async (status: StatusFilter, q: string, silent = false, cursor?: string) => {
      const gen = ++loadGen.current;
      if (!silent && !cursor) setLoading(true);
      if (cursor) setLoadingMore(true);
      setError(null);
      try {
        const res = await client.listSessions({
          status: status === "all" ? undefined : status,
          q: q.trim() || undefined,
          limit: 50,
          starting_after: cursor,
        });
        if (gen !== loadGen.current) return;
        setItems((current) => (cursor ? [...current, ...res.data] : res.data));
        setHasMore(res.has_more);
        setNextCursor(res.next_cursor ?? null);
        setSelected((current) => {
          if (!current) return current;
          return res.data.find((item) => item.id === current.id) ?? current;
        });
      } catch (err) {
        if (gen !== loadGen.current) return;
        setError(err instanceof Error ? err.message : "Failed to load sessions");
      } finally {
        if (gen === loadGen.current) {
          if (!silent && !cursor) setLoading(false);
          setLoadingMore(false);
        }
      }
    },
    [client],
  );

  useEffect(() => {
    const handle = window.setTimeout(() => {
      void load(filter, query);
    }, query ? 200 : 0);
    return () => window.clearTimeout(handle);
  }, [filter, query, load]);

  useEffect(() => {
    const timer = window.setInterval(() => {
      if (items.length > 50) return;
      void load(filter, query, true);
    }, 10_000);
    return () => window.clearInterval(timer);
  }, [filter, query, load, items.length]);

  useEffect(() => {
    if (!selected) {
      setActivity([]);
      return;
    }
    let cancelled = false;
    setActivityLoading(true);
    void client
      .listAudit({ session_id: selected.id, limit: 50 })
      .then((res) => {
        if (cancelled) return;
        setActivity([...res.data].reverse());
      })
      .catch(() => {
        if (!cancelled) setActivity([]);
      })
      .finally(() => {
        if (!cancelled) setActivityLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [client, selected]);

  async function refreshAfter(updated: AgentSessionItem, text: string, tone: "allow" | "deny") {
    setBanner({ tone, text });
    setSelected(updated);
    await Promise.all([load(filter, query), onStatsChanged()]);
  }

  async function executeEnd() {
    if (!endConfirm) return;
    setBusy(true);
    setBanner(null);
    try {
      const ended = await client.endSession(endConfirm.id);
      setEndConfirm(null);
      await refreshAfter(
        ended,
        `Ended ${sessionLabel(ended)}. The next request from this session is refused.`,
        "deny",
      );
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to end session",
      });
    } finally {
      setBusy(false);
    }
  }

  async function executePauseToggle() {
    if (!selected || !isOpen(selected)) return;
    setBusy(true);
    setBanner(null);
    try {
      const updated =
        selected.status === "paused"
          ? await client.resumeSession(selected.id)
          : await client.pauseSession(selected.id);
      await refreshAfter(
        updated,
        updated.status === "paused"
          ? `Paused ${sessionLabel(updated)}. The token is refused until resume.`
          : `Resumed ${sessionLabel(updated)}.`,
        updated.status === "paused" ? "deny" : "allow",
      );
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to update session",
      });
    } finally {
      setBusy(false);
    }
  }

  async function executeRename() {
    if (!selected) return;
    setBusy(true);
    setBanner(null);
    try {
      const updated = await client.patchSession(selected.id, { label: renameValue });
      setRenameOpen(false);
      await refreshAfter(updated, `Renamed session to ${sessionLabel(updated)}.`, "allow");
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to rename session",
      });
    } finally {
      setBusy(false);
    }
  }

  async function executeTtl() {
    if (!selected) return;
    setBusy(true);
    setBanner(null);
    try {
      const updated = await client.patchSession(selected.id, { ttl: ttlValue });
      setTtlOpen(false);
      await refreshAfter(
        updated,
        `${sessionLabel(updated)} now ends ${relativeFromNow(updated.expires_at)}.`,
        "allow",
      );
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to change session end",
      });
    } finally {
      setBusy(false);
    }
  }

  async function executeRemoveService() {
    if (!selected || !removeService) return;
    setBusy(true);
    setBanner(null);
    try {
      const updated = await client.removeSessionService(selected.id, removeService);
      setRemoveService(null);
      await refreshAfter(
        updated,
        `Removed ${removeService} from ${sessionLabel(updated)}. The session cannot regain it.`,
        "deny",
      );
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to remove service",
      });
    } finally {
      setBusy(false);
    }
  }

  const searching = query.trim().length > 0;
  const emptyTitle = searching
    ? "No session matches."
    : filter === "live"
      ? "No active sessions."
      : filter === "paused"
        ? "No paused sessions."
        : filter === "ended"
          ? "No ended sessions."
          : filter === "expired"
            ? "No expired sessions."
            : "No agent sessions yet.";
  const emptyDescription = searching
    ? `Nothing on this tab matches “${query.trim()}”.`
    : filter === "live"
      ? "A session appears here while an agent is running."
      : "Finished sessions stay listed for review.";

  const ttlChoices = selected
    ? TTL_OPTIONS.filter((opt) => opt.secs <= remainingCapSecs(selected)).map((opt) => ({
        value: opt.value,
        label: opt.label,
      }))
    : [];

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Sessions</h1>
          <p className="page-subtitle">
            Short-lived grants for secretless agent runs. Pause, narrow, or end a session without
            handing the agent a key.
          </p>
        </div>
      </div>

      <div className="list-toolbar">
        <Tabs
          value={filter}
          onValueChange={(v) => {
            if (v === "live" || v === "paused" || v === "ended" || v === "expired" || v === "all") {
              setFilter(v);
            }
          }}
        >
          <TabsList aria-label="Session status filter">
            <TabsTrigger value="live">Active</TabsTrigger>
            <TabsTrigger value="paused">Paused</TabsTrigger>
            <TabsTrigger value="ended">Ended</TabsTrigger>
            <TabsTrigger value="expired">Expired</TabsTrigger>
            <TabsTrigger value="all">All</TabsTrigger>
          </TabsList>
        </Tabs>
        <SearchField
          value={query}
          onChange={setQuery}
          label="Search sessions"
          placeholder="Search name, principal, or service"
          maxLength={80}
        />
      </div>

      {banner && (
        <div className={`banner banner-${banner.tone}`}>
          <CircleStop size={15} />
          <span>{banner.text}</span>
        </div>
      )}

      <section className="card">
        {error ? (
          <ErrorState
            title="Could not load sessions"
            message={error}
            onRetry={() => void load(filter, query)}
            retrying={loading}
          />
        ) : loading ? (
          <TableSkeleton columns={7} label="Loading agent sessions" />
        ) : items.length === 0 ? (
          <EmptyState
            icon={<Radio size={16} />}
            title={emptyTitle}
            description={emptyDescription}
            action={
              searching ? (
                <button type="button" className="btn btn-sm" onClick={() => setQuery("")}>
                  Show all sessions
                </button>
              ) : undefined
            }
          />
        ) : (
          <>
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Session</th>
                    <th>Status</th>
                    <th>Started by</th>
                    <th>Services</th>
                    <th>Requests</th>
                    <th>Last used</th>
                    <th className="text-right">Ends</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => (
                    <tr
                      key={item.id}
                      className="clickable"
                      tabIndex={0}
                      role="button"
                      aria-label={`Open session ${sessionLabel(item)}`}
                      onClick={() => {
                        setSelected(item);
                        setPanelTab("activity");
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelected(item);
                          setPanelTab("activity");
                        }
                      }}
                    >
                      <td>
                        <div className="cell-primary">{sessionLabel(item)}</div>
                        <div className="cell-secondary mono truncate session-id" title={item.id}>
                          {item.id}
                        </div>
                      </td>
                      <td>
                        <Badge tone={sessionTone(item.status)}>{sessionStatusWord(item.status)}</Badge>
                      </td>
                      <td className="mono text-primary truncate" style={{ maxWidth: 220 }} title={item.principal}>
                        {item.principal}
                      </td>
                      <td>
                        <div className="service-chips">
                          {item.services.map((svc) => (
                            <Badge key={svc} tone="neutral">
                              {svc}
                            </Badge>
                          ))}
                        </div>
                      </td>
                      <td className="mono tabular">{item.request_count ?? 0}</td>
                      <td className="mono tabular" title={formatUnix(item.last_used_at)}>
                        {lastUsedLabel(item.last_used_at)}
                      </td>
                      <td
                        className="mono tabular text-right"
                        title={
                          isOpen(item)
                            ? formatUnix(item.expires_at)
                            : formatUnix(item.ended_at ?? item.expires_at)
                        }
                      >
                        {endsLabel(item)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {hasMore && nextCursor ? (
              <div className="row-gap" style={{ padding: "12px 16px" }}>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={loadingMore}
                  onClick={() => void load(filter, query, true, nextCursor)}
                >
                  {loadingMore ? "Loading…" : "Load more"}
                </button>
              </div>
            ) : null}
          </>
        )}
      </section>

      <Sheet
        open={selected !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        title={selected ? sessionLabel(selected) : ""}
        description={
          selected
            ? `${sessionStatusWord(selected.status)} · ${selected.principal}`
            : undefined
        }
        actions={
          selected && isOpen(selected) ? (
            <>
              <Badge tone={sessionTone(selected.status)}>{sessionStatusWord(selected.status)}</Badge>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy || !canWrite}
                title={canWrite ? undefined : "Requires sessions:write permission"}
                onClick={() => {
                  setRenameValue(selected.label ?? "");
                  setRenameOpen(true);
                }}
              >
                Rename
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy || !canWrite || ttlChoices.length === 0}
                title={canWrite ? undefined : "Requires sessions:write permission"}
                onClick={() => {
                  setTtlValue(ttlChoices[0]?.value ?? "15m");
                  setTtlOpen(true);
                }}
              >
                Change end
              </button>
              <button
                type="button"
                className="btn btn-sm"
                disabled={busy || !canWrite}
                title={canWrite ? undefined : "Requires sessions:write permission"}
                onClick={() => void executePauseToggle()}
              >
                {selected.status === "paused" ? <Play size={14} /> : <Pause size={14} />}
                {selected.status === "paused" ? "Resume" : "Pause"}
              </button>
              <button
                type="button"
                className="btn btn-danger btn-sm"
                disabled={busy || !canWrite}
                title={canWrite ? undefined : "Requires sessions:write permission"}
                onClick={() => setEndConfirm(selected)}
              >
                <CircleStop size={14} /> End session
              </button>
            </>
          ) : selected ? (
            <Badge tone={sessionTone(selected.status)}>{sessionStatusWord(selected.status)}</Badge>
          ) : undefined
        }
      >
        {selected && (
          <>
            <div className="fact-strip">
              <div className="fact-cell">
                <div className="fact-label">Started by</div>
                <div className="fact-value mono" title={selected.principal}>
                  {selected.principal}
                </div>
              </div>
              <div className="fact-cell">
                <div className="fact-label">Created</div>
                <div className="fact-value" title={formatUnix(selected.created_at)}>
                  {relativeFromNow(selected.created_at)}
                </div>
              </div>
              <div className="fact-cell">
                <div className="fact-label">{isOpen(selected) ? "Ends" : "Stopped"}</div>
                <div
                  className="fact-value"
                  title={formatUnix(selected.ended_at ?? selected.expires_at)}
                >
                  {isOpen(selected)
                    ? relativeFromNow(selected.expires_at)
                    : relativeFromNow(selected.ended_at ?? selected.expires_at)}
                </div>
              </div>
              <div className="fact-cell">
                <div className="fact-label">Last used</div>
                <div className="fact-value" title={formatUnix(selected.last_used_at)}>
                  {lastUsedLabel(selected.last_used_at)}
                </div>
              </div>
              <div className="fact-cell">
                <div className="fact-label">Requests</div>
                <div className="fact-value mono tabular">{selected.request_count ?? 0}</div>
              </div>
            </div>

            <div className="kv-list">
              <div className="kv-key">Session ID</div>
              <div className="kv-val mono row-gap">
                <span>{selected.id}</span>
                <CopyButton value={selected.id} label="Copy session ID" />
              </div>
            </div>

            <Tabs value={panelTab} onValueChange={(v) => setPanelTab(v as PanelTab)}>
              <TabsList aria-label="Session details">
                <TabsTrigger value="activity">Activity</TabsTrigger>
                <TabsTrigger value="services">Services</TabsTrigger>
              </TabsList>
            </Tabs>

            {panelTab === "activity" ? (
              activityLoading ? (
                <TableSkeleton columns={3} rows={3} label="Loading session activity" />
              ) : activity.length === 0 ? (
                <EmptyState
                  title="No activity yet."
                  description="Calls from this session appear here after the first request."
                />
              ) : (
                <div className="activity-list">
                  {activity.map((ev, i) => {
                    const dec = ev.decision ?? ev.extra?.decision ?? null;
                    const target =
                      ev.extra?.method && ev.extra?.path
                        ? `${ev.extra.method} ${ev.extra.path}`
                        : ev.extra?.service ?? ev.event;
                    return (
                      <div key={ev.hash ?? `${ev.ts}-${i}`} className="activity-row" style={{ cursor: "default" }}>
                        <span className="mono tabular text-muted">{formatShortTime(ev.ts)}</span>
                        <span className="mono truncate" title={target}>
                          {target}
                        </span>
                        {dec ? <Badge tone={decisionTone(dec)}>{dec}</Badge> : <span className="text-muted">—</span>}
                      </div>
                    );
                  })}
                </div>
              )
            ) : (
              <div className="stack-sm">
                {selected.services.map((svc) => (
                  <div key={svc} className="row-between" style={{ padding: "8px 0" }}>
                    <span className="cell-primary">{svc}</span>
                    <div className="row-gap">
                      <span className="mono text-muted">/p/{svc}</span>
                      {isOpen(selected) && selected.services.length > 1 ? (
                        <button
                          type="button"
                          className="btn btn-sm"
                          disabled={busy || !canWrite}
                          title={canWrite ? undefined : "Requires sessions:write permission"}
                          onClick={() => setRemoveService(svc)}
                        >
                          Remove
                        </button>
                      ) : null}
                    </div>
                  </div>
                ))}
                <p className="text-secondary" style={{ fontSize: 13, margin: 0 }}>
                  A session can lose a service. It cannot gain one after create.
                </p>
              </div>
            )}

            <p className="text-secondary" style={{ fontSize: 13, margin: 0 }}>
              The session token is shown once at create and is never stored. This panel cannot recover it.
            </p>
          </>
        )}
      </Sheet>

      <ConfirmDialog
        open={endConfirm !== null}
        onOpenChange={(open) => {
          if (!open) setEndConfirm(null);
        }}
        title="End this agent session?"
        description="The session token stops working immediately. The agent must start a new session to call a service again."
        confirmLabel="End session"
        confirmTone="danger"
        busy={busy}
        onConfirm={() => void executeEnd()}
      />

      <ConfirmDialog
        open={removeService !== null}
        onOpenChange={(open) => {
          if (!open) setRemoveService(null);
        }}
        title={removeService ? `Remove ${removeService} from this session?` : "Remove service?"}
        description="The next call to this service is refused. The session cannot add it back."
        confirmLabel="Remove service"
        confirmTone="danger"
        busy={busy}
        onConfirm={() => void executeRemoveService()}
      />

      <ModalDialog
        open={renameOpen}
        onOpenChange={setRenameOpen}
        title="Rename session"
        description="The label is for operators. It is not a credential."
        footer={
          <>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setRenameOpen(false)}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy || renameValue.trim().length === 0}
              onClick={() => void executeRename()}
            >
              Save name
            </button>
          </>
        }
      >
        <div className="field">
          <label htmlFor="session-rename">Name</label>
          <input
            id="session-rename"
            className="input"
            value={renameValue}
            maxLength={64}
            onChange={(e) => setRenameValue(e.target.value)}
          />
        </div>
      </ModalDialog>

      <ModalDialog
        open={ttlOpen}
        onOpenChange={setTtlOpen}
        title="Change session end"
        description="Remaining lifetime starts now and cannot pass 8 hours from create."
        footer={
          <>
            <button type="button" className="btn btn-sm" disabled={busy} onClick={() => setTtlOpen(false)}>
              Cancel
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={busy || ttlChoices.length === 0}
              onClick={() => void executeTtl()}
            >
              Save end
            </button>
          </>
        }
      >
        <div className="field">
          <label htmlFor="session-ttl">Ends in</label>
          <SelectField
            id="session-ttl"
            value={ttlValue}
            onValueChange={setTtlValue}
            options={ttlChoices}
            ariaLabel="Remaining session lifetime"
          />
        </div>
      </ModalDialog>
    </>
  );
}
