import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertCircle, KeyRound, Send, Trash2, Webhook, X } from "lucide-react";
import {
  hasPermission,
  WEBHOOK_EVENTS,
  type KeydenClient,
  type RbacResponse,
  type WebhookEndpoint,
} from "../../api/client";
import { Badge, formatShortTime } from "../../components/Badge";
import { CopyButton } from "../../components/CopyButton";
import { ConfirmDialog } from "../../components/ui/alert-dialog";
import { CheckboxField } from "../../components/ui/checkbox";
import { ModalDialog } from "../../components/ui/dialog";
import { EmptyState } from "../../components/ui/empty-state";
import { TableSkeleton } from "../../components/ui/list-state";
import { Tooltip } from "../../components/ui/tooltip";

interface WebhooksPanelProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  createOpen: boolean;
  onCreateOpenChange: (open: boolean) => void;
  onBanner: (banner: { tone: "allow" | "deny"; text: string } | null) => void;
  onCount: (count: number) => void;
  onStatsChanged: () => Promise<void>;
}

export function WebhooksPanel({
  client,
  rbac,
  createOpen,
  onCreateOpenChange,
  onBanner,
  onCount,
  onStatsChanged,
}: WebhooksPanelProps) {
  const [webhooks, setWebhooks] = useState<WebhookEndpoint[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [urlInput, setUrlInput] = useState("");
  const [subscribeAll, setSubscribeAll] = useState(true);
  const [selectedEvents, setSelectedEvents] = useState<string[]>(
    WEBHOOK_EVENTS.map((e) => e.id),
  );
  const [creating, setCreating] = useState(false);
  const [createdSecret, setCreatedSecret] = useState<{
    id: string;
    url: string;
    secret: string;
  } | null>(null);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<WebhookEndpoint | null>(null);
  const [deleting, setDeleting] = useState(false);

  const canWriteWebhooks = hasPermission(rbac, "webhooks:write");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await client.listWebhooks();
      setWebhooks(res.data);
      onCount(res.data.length);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load webhooks");
    } finally {
      setLoading(false);
    }
  }, [client, onCount]);

  useEffect(() => {
    void load();
  }, [load]);

  function toggleEvent(eventId: string, checked: boolean) {
    setSelectedEvents((prev) =>
      checked ? Array.from(new Set([...prev, eventId])) : prev.filter((id) => id !== eventId),
    );
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setCreating(true);
    onBanner(null);
    try {
      const events = subscribeAll ? ["*"] : selectedEvents;
      const created = await client.createWebhook({
        url: urlInput.trim(),
        events,
        enabled: true,
      });
      if (created.secret) {
        setCreatedSecret({ id: created.id, url: created.url, secret: created.secret });
      }
      onCreateOpenChange(false);
      setUrlInput("");
      setSubscribeAll(true);
      setSelectedEvents(WEBHOOK_EVENTS.map((ev) => ev.id));
      onBanner({
        tone: "allow",
        text: `Registered webhook ${created.id} and dispatched a signed verification challenge.`,
      });
      await Promise.all([load(), onStatsChanged()]);
    } catch (err) {
      onBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to register webhook",
      });
    } finally {
      setCreating(false);
    }
  }

  async function handleTest(id: string) {
    setTestingId(id);
    onBanner(null);
    try {
      await client.testWebhook(id);
      onBanner({
        tone: "allow",
        text: `Queued signed webhook.test delivery for ${id}.`,
      });
    } catch (err) {
      onBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Test delivery failed",
      });
    } finally {
      setTestingId(null);
    }
  }

  async function handleDelete() {
    if (!deleteTarget) return;
    setDeleting(true);
    onBanner(null);
    try {
      await client.deleteWebhook(deleteTarget.id);
      onBanner({
        tone: "allow",
        text: `Deleted webhook endpoint ${deleteTarget.id}.`,
      });
      setDeleteTarget(null);
      await load();
    } catch (err) {
      onBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to delete webhook",
      });
    } finally {
      setDeleting(false);
    }
  }

  return (
    <>
      {createdSecret && (
        <div className="secret-reveal" role="status">
          <div className="secret-reveal-header">
            <span className="row-gap">
              <KeyRound size={15} />
              <span>Copy webhook signing secret now — it will not be shown again</span>
            </span>
            <button
              type="button"
              className="btn-icon"
              aria-label="Dismiss signing secret"
              onClick={() => setCreatedSecret(null)}
            >
              <X size={14} />
            </button>
          </div>
          <div style={{ fontSize: 12.5, color: "var(--ink-secondary)" }}>
            Verify <span className="mono-pill">X-Broker-Signature</span> (HMAC-SHA256) on{" "}
            <span className="mono">{createdSecret.url}</span> using this secret:
          </div>
          <div className="secret-reveal-code">
            <span>{createdSecret.secret}</span>
            <CopyButton value={createdSecret.secret} label="Copy signing secret" />
          </div>
        </div>
      )}

      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Signed webhook endpoints</h2>
            <p className="card-desc">
              Each endpoint receives HMAC-SHA256 signed payloads validated against Keyden&apos;s
              egress policy.
            </p>
          </div>
        </div>

        {error && (
          <div className="card-body">
            <div className="banner banner-deny">
              <AlertCircle size={15} />
              <span>{error}</span>
            </div>
          </div>
        )}

        {loading ? (
          <TableSkeleton columns={5} label="Loading webhook endpoints" />
        ) : webhooks.length === 0 ? (
          <EmptyState
            title="No webhook endpoints."
            description="Register an HTTPS receiver to get approval, deny, and break-glass alerts."
            action={
              canWriteWebhooks ? (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => onCreateOpenChange(true)}
                >
                  Register webhook
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Status</th>
                  <th>Endpoint</th>
                  <th>Subscribed events</th>
                  <th>Created</th>
                  <th className="text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {webhooks.map((wh) => (
                  <tr key={wh.id}>
                    <td>
                      <Badge tone={wh.enabled ? "allow" : "neutral"}>
                        {wh.enabled ? "Enabled" : "Disabled"}
                      </Badge>
                    </td>
                    <td>
                      <div className="cell-primary mono">{wh.url}</div>
                      <div className="cell-secondary mono row-gap">
                        <span>{wh.id}</span>
                        <CopyButton value={wh.id} label="Copy webhook ID" />
                      </div>
                    </td>
                    <td>
                      <div className="row-gap" style={{ flexWrap: "wrap" }}>
                        {wh.events.map((ev) => (
                          <span key={ev} className="mono-pill">
                            {ev === "*" ? "all (*)" : ev}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="mono tabular">{formatShortTime(wh.created_at)}</td>
                    <td className="text-right">
                      <div className="row-gap" style={{ justifyContent: "flex-end" }}>
                        <Tooltip
                          label={
                            canWriteWebhooks
                              ? "Send signed webhook.test event"
                              : "Requires webhooks:write permission"
                          }
                        >
                          <span>
                            <button
                              type="button"
                              className="btn btn-sm"
                              disabled={!canWriteWebhooks || testingId === wh.id}
                              onClick={() => void handleTest(wh.id)}
                            >
                              <Send size={12} />
                              {testingId === wh.id ? "Sending…" : "Test"}
                            </button>
                          </span>
                        </Tooltip>
                        <Tooltip
                          label={
                            canWriteWebhooks
                              ? "Delete webhook endpoint"
                              : "Requires webhooks:write permission"
                          }
                        >
                          <span>
                            <button
                              type="button"
                              className="btn btn-danger btn-sm"
                              disabled={!canWriteWebhooks}
                              onClick={() => setDeleteTarget(wh)}
                            >
                              <Trash2 size={12} /> Delete
                            </button>
                          </span>
                        </Tooltip>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <ModalDialog
        open={createOpen}
        onOpenChange={onCreateOpenChange}
        title="Register webhook endpoint"
        description="HTTPS is required in production (loopback allowed for local development). The HMAC signing secret is shown once upon creation."
        icon={<Webhook size={18} color="var(--accent-text)" />}
        footer={
          <>
            <button type="button" className="btn btn-sm" onClick={() => onCreateOpenChange(false)}>
              Cancel
            </button>
            <button
              type="submit"
              form="register-webhook-form"
              className="btn btn-primary btn-sm"
              disabled={creating || !urlInput.trim() || (!subscribeAll && selectedEvents.length === 0)}
            >
              {creating ? "Registering…" : "Register Endpoint"}
            </button>
          </>
        }
      >
        <form id="register-webhook-form" className="stack-md" onSubmit={handleCreate}>
          <div className="field">
            <label htmlFor="webhook-url">Destination URL</label>
            <input
              id="webhook-url"
              className="input mono"
              autoFocus
              type="url"
              required
              placeholder="https://hooks.secops.internal/keyden"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
            />
          </div>

          <div className="field">
            <label>Event subscriptions</label>
            <div className="stack-sm">
              <CheckboxField
                id="wh-ev-all"
                checked={subscribeAll}
                onCheckedChange={setSubscribeAll}
                label="* (all broker events)"
                description="Receive every approval, deny, break-glass, and verification event"
              />
              {!subscribeAll &&
                WEBHOOK_EVENTS.map((ev) => (
                  <CheckboxField
                    key={ev.id}
                    id={`wh-ev-${ev.id}`}
                    checked={selectedEvents.includes(ev.id)}
                    onCheckedChange={(checked) => toggleEvent(ev.id, checked)}
                    label={ev.id}
                    description={ev.description}
                  />
                ))}
            </div>
          </div>
        </form>
      </ModalDialog>

      <ConfirmDialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDeleteTarget(null);
        }}
        title="Delete webhook endpoint?"
        description="Keyden will immediately stop delivering signed events to this endpoint and discard its signing secret:"
        icon={<Trash2 size={18} color="var(--deny-fg)" />}
        confirmLabel={deleting ? "Deleting…" : "Delete Endpoint"}
        confirmTone="danger"
        busy={deleting}
        onConfirm={() => void handleDelete()}
      >
        {deleteTarget && (
          <div className="mono-pill" style={{ padding: "8px 10px" }}>
            {deleteTarget.url} ({deleteTarget.id})
          </div>
        )}
      </ConfirmDialog>
    </>
  );
}
