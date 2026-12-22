import { useEffect, useState, type FormEvent } from "react";
import {
  AlertCircle,
  CheckCircle2,
  KeyRound,
  Plus,
  RefreshCw,
  Send,
  Trash2,
  Webhook,
  X,
} from "lucide-react";
import {
  hasPermission,
  WEBHOOK_EVENTS,
  type ConnectorItem,
  type KeydenClient,
  type RbacResponse,
  type WebhookEndpoint,
} from "../api/client";
import { Badge, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { ConfirmDialog } from "../components/ui/alert-dialog";
import { EmptyState } from "../components/ui/empty-state";
import { TableSkeleton } from "../components/ui/list-state";
import { CheckboxField } from "../components/ui/checkbox";
import { ModalDialog } from "../components/ui/dialog";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Tooltip } from "../components/ui/tooltip";

export type IntegrationsTab = "webhooks" | "connectors";

interface IntegrationsPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  initialTab?: IntegrationsTab;
  onStatsChanged: () => Promise<void>;
}

export function IntegrationsPage({
  client,
  rbac,
  initialTab = "webhooks",
  onStatsChanged,
}: IntegrationsPageProps) {
  const [tab, setTab] = useState<IntegrationsTab>(initialTab);
  const [webhooks, setWebhooks] = useState<WebhookEndpoint[]>([]);
  const [connectors, setConnectors] = useState<ConnectorItem[]>([]);
  const [loadingWebhooks, setLoadingWebhooks] = useState(true);
  const [loadingConnectors, setLoadingConnectors] = useState(true);
  const [webhooksErr, setWebhooksErr] = useState<string | null>(null);
  const [connectorsErr, setConnectorsErr] = useState<string | null>(null);
  const [banner, setBanner] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

  const [createOpen, setCreateOpen] = useState(false);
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

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  async function loadWebhooks() {
    setLoadingWebhooks(true);
    setWebhooksErr(null);
    try {
      const res = await client.listWebhooks();
      setWebhooks(res.data);
    } catch (err) {
      setWebhooksErr(err instanceof Error ? err.message : "Failed to load webhooks");
    } finally {
      setLoadingWebhooks(false);
    }
  }

  async function loadConnectors() {
    setLoadingConnectors(true);
    setConnectorsErr(null);
    try {
      const res = await client.listConnectors();
      setConnectors(res.data);
    } catch (err) {
      setConnectorsErr(err instanceof Error ? err.message : "Failed to probe connectors");
    } finally {
      setLoadingConnectors(false);
    }
  }

  useEffect(() => {
    void Promise.all([loadWebhooks(), loadConnectors()]);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function toggleEvent(eventId: string, checked: boolean) {
    setSelectedEvents((prev) =>
      checked ? Array.from(new Set([...prev, eventId])) : prev.filter((id) => id !== eventId),
    );
  }

  async function handleCreateWebhook(e: FormEvent) {
    e.preventDefault();
    if (!urlInput.trim()) return;
    setCreating(true);
    setBanner(null);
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
      setCreateOpen(false);
      setUrlInput("");
      setSubscribeAll(true);
      setSelectedEvents(WEBHOOK_EVENTS.map((ev) => ev.id));
      setBanner({
        tone: "allow",
        text: `Registered webhook ${created.id} and dispatched a signed verification challenge.`,
      });
      await Promise.all([loadWebhooks(), onStatsChanged()]);
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to register webhook",
      });
    } finally {
      setCreating(false);
    }
  }

  async function handleTestWebhook(id: string) {
    setTestingId(id);
    setBanner(null);
    try {
      await client.testWebhook(id);
      setBanner({
        tone: "allow",
        text: `Queued signed webhook.test delivery for ${id}.`,
      });
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Test delivery failed",
      });
    } finally {
      setTestingId(null);
    }
  }

  async function handleDeleteWebhook() {
    if (!deleteTarget) return;
    setDeleting(true);
    setBanner(null);
    try {
      await client.deleteWebhook(deleteTarget.id);
      setBanner({
        tone: "allow",
        text: `Deleted webhook endpoint ${deleteTarget.id}.`,
      });
      setDeleteTarget(null);
      await loadWebhooks();
    } catch (err) {
      setBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Failed to delete webhook",
      });
    } finally {
      setDeleting(false);
    }
  }

  const unhealthyConnectors = connectors.filter((c) => c.status !== "ok").length;

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Integrations</h1>
          <p className="page-subtitle">
            Send signed alerts to your receivers, and check that secret backends are reachable.
          </p>
        </div>
        <div className="page-actions">
          {tab === "webhooks" ? (
            <Tooltip
              label={
                canWriteWebhooks
                  ? "Register a signed HTTPS webhook receiver"
                  : "Requires webhooks:write permission"
              }
            >
              <span>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!canWriteWebhooks}
                  onClick={() => setCreateOpen(true)}
                >
                  <Plus size={14} /> Register Webhook
                </button>
              </span>
            </Tooltip>
          ) : (
            <button
              type="button"
              className="btn"
              disabled={loadingConnectors}
              onClick={() => void loadConnectors()}
            >
              <RefreshCw size={13} className={loadingConnectors ? "spin" : undefined} />
              {loadingConnectors ? "Probing…" : "Re-probe Connectors"}
            </button>
          )}
        </div>
      </div>

      {banner && (
        <div className={`banner banner-${banner.tone}`}>
          {banner.tone === "allow" ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
          <span>{banner.text}</span>
        </div>
      )}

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

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as IntegrationsTab)}
        className="stack-md"
        style={{ gap: 20 }}
      >
        <TabsList aria-label="Integration sections">
          <TabsTrigger value="webhooks">
            Webhooks
            <span className="page-tab-count">{webhooks.length}</span>
          </TabsTrigger>
          <TabsTrigger value="connectors">
            Secret connectors
            <span className="page-tab-count">{connectors.length}</span>
          </TabsTrigger>
        </TabsList>

        <TabsContent value="webhooks">
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Signed webhook endpoints</h2>
                <p className="card-desc">
                  Each endpoint receives HMAC-SHA256 signed payloads validated against Keyden&apos;s egress policy.
                </p>
              </div>
            </div>

            {webhooksErr && (
              <div className="card-body">
                <div className="banner banner-deny">
                  <AlertCircle size={15} />
                  <span>{webhooksErr}</span>
                </div>
              </div>
            )}

            {loadingWebhooks ? (
              <TableSkeleton columns={5} label="Loading webhook endpoints" />
            ) : webhooks.length === 0 ? (
              <EmptyState
                title="No webhook endpoints."
                description="Register an HTTPS receiver to get approval, deny, and break-glass alerts."
                action={
                  canWriteWebhooks ? (
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => setCreateOpen(true)}>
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
                                  onClick={() => void handleTestWebhook(wh.id)}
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
        </TabsContent>

        <TabsContent value="connectors">
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Live secret connector health</h2>
                <p className="card-desc">
                  Executes a metadata-only <span className="mono">list(&quot;&quot;)</span> probe per configured backend — secret values are never read or returned.
                </p>
              </div>
              {connectors.length > 0 && (
                <Badge tone={unhealthyConnectors > 0 ? "deny" : "allow"}>
                  {unhealthyConnectors > 0
                    ? `${unhealthyConnectors} unhealthy`
                    : `${connectors.length}/${connectors.length} healthy`}
                </Badge>
              )}
            </div>

            {connectorsErr && (
              <div className="card-body">
                <div className="banner banner-deny">
                  <AlertCircle size={15} />
                  <span>{connectorsErr}</span>
                </div>
              </div>
            )}

            {loadingConnectors ? (
              <TableSkeleton columns={3} rows={3} label="Probing secret backends" />
            ) : connectors.length === 0 ? (
              <EmptyState
                title="No secret connectors."
                description="Configure Vault, AWS, or a static backend so the broker can fetch credentials."
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Backend</th>
                      <th>Health</th>
                      <th>Probe detail</th>
                    </tr>
                  </thead>
                  <tbody>
                    {connectors.map((c) => (
                      <tr key={c.backend}>
                        <td className="cell-primary mono">{c.backend}</td>
                        <td>
                          <Badge tone={c.status === "ok" ? "allow" : "deny"}>
                            {c.status === "ok" ? "Healthy" : "Error"}
                          </Badge>
                        </td>
                        <td className="mono">{c.detail}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </TabsContent>
      </Tabs>

      <ModalDialog
        open={createOpen}
        onOpenChange={setCreateOpen}
        title="Register webhook endpoint"
        description="HTTPS is required in production (loopback allowed for local development). The HMAC signing secret is shown once upon creation."
        icon={<Webhook size={18} color="var(--accent-text)" />}
        footer={
          <>
            <button type="button" className="btn btn-sm" onClick={() => setCreateOpen(false)}>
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
        <form id="register-webhook-form" className="stack-md" onSubmit={handleCreateWebhook}>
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
        onConfirm={() => void handleDeleteWebhook()}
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
