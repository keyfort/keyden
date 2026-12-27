import { useCallback, useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Plus } from "lucide-react";
import { hasPermission, type KeydenClient, type RbacResponse } from "../api/client";
import { Tooltip } from "../components/ui/tooltip";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { AppsPanel } from "./integrations/AppsPanel";
import { ConnectorsPanel } from "./integrations/ConnectorsPanel";
import { WebhooksPanel } from "./integrations/WebhooksPanel";

export type IntegrationsTab = "apps" | "webhooks" | "connectors";

interface IntegrationsPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  initialTab?: IntegrationsTab;
  /** Open the add dialog on arrival. */
  initialAdd?: boolean;
  onStatsChanged: () => Promise<void>;
}

export function IntegrationsPage({
  client,
  rbac,
  initialTab = "apps",
  initialAdd = false,
  onStatsChanged,
}: IntegrationsPageProps) {
  const [tab, setTab] = useState<IntegrationsTab>(initialTab);
  const [appCount, setAppCount] = useState<number | null>(null);
  const [webhookCount, setWebhookCount] = useState<number | null>(null);
  const [connectorCount, setConnectorCount] = useState<number | null>(null);
  const [createOpen, setCreateOpen] = useState(false);
  const [addServiceOpen, setAddServiceOpen] = useState(initialAdd);
  const [banner, setBanner] = useState<{ tone: "allow" | "deny"; text: string } | null>(null);

  const canWriteWebhooks = hasPermission(rbac, "webhooks:write");
  const canWriteServices = hasPermission(rbac, "services:write");

  useEffect(() => {
    setTab(initialTab);
  }, [initialTab]);

  useEffect(() => {
    void Promise.all([
      client.listServices().then((res) => setAppCount(res.data.length)).catch(() => undefined),
      client.listWebhooks().then((res) => setWebhookCount(res.data.length)).catch(() => undefined),
      client.listConnectors().then((res) => setConnectorCount(res.data.length)).catch(() => undefined),
    ]);
  }, [client]);

  const handleAppCount = useCallback((count: number) => setAppCount(count), []);
  const handleWebhookCount = useCallback((count: number) => setWebhookCount(count), []);
  const handleConnectorCount = useCallback((count: number) => setConnectorCount(count), []);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Services</h1>
          <p className="page-subtitle">
            The APIs agents may use, and where Keyden keeps their keys.
          </p>
        </div>
        <div className="page-actions">
          {tab === "apps" ? (
            <Tooltip
              label={
                canWriteServices
                  ? "Add a connected app or API key"
                  : "Requires services:write permission"
              }
            >
              <span>
                <button
                  type="button"
                  className="btn btn-primary"
                  disabled={!canWriteServices}
                  onClick={() => setAddServiceOpen(true)}
                >
                  <Plus size={14} /> Add service
                </button>
              </span>
            </Tooltip>
          ) : tab === "webhooks" ? (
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
                  <Plus size={14} /> Add webhook
                </button>
              </span>
            </Tooltip>
          ) : null}
        </div>
      </div>

      {banner && (
        <div className={`banner banner-${banner.tone}`}>
          {banner.tone === "allow" ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
          <span>{banner.text}</span>
        </div>
      )}

      <Tabs
        value={tab}
        onValueChange={(v) => setTab(v as IntegrationsTab)}
        className="stack-md"
        style={{ gap: 20 }}
      >
        <TabsList aria-label="Integration sections">
          <TabsTrigger value="apps">
            Services
            {appCount !== null ? <span className="page-tab-count">{appCount}</span> : null}
          </TabsTrigger>
          <TabsTrigger value="webhooks">
            Webhooks
            {webhookCount !== null ? <span className="page-tab-count">{webhookCount}</span> : null}
          </TabsTrigger>
          <TabsTrigger value="connectors">
            Secret stores
            {connectorCount !== null ? (
              <span className="page-tab-count">{connectorCount}</span>
            ) : null}
          </TabsTrigger>
        </TabsList>

        <TabsContent value="apps">
          <AppsPanel
            client={client}
            rbac={rbac}
            addOpen={addServiceOpen}
            onAddOpenChange={setAddServiceOpen}
            onBanner={setBanner}
            onCount={handleAppCount}
            onStatsChanged={onStatsChanged}
          />
        </TabsContent>

        <TabsContent value="webhooks">
          <WebhooksPanel
            client={client}
            rbac={rbac}
            createOpen={createOpen}
            onCreateOpenChange={setCreateOpen}
            onBanner={setBanner}
            onCount={handleWebhookCount}
            onStatsChanged={onStatsChanged}
          />
        </TabsContent>

        <TabsContent value="connectors">
          <ConnectorsPanel
            client={client}
            onCount={handleConnectorCount}
          />
        </TabsContent>
      </Tabs>
    </>
  );
}
