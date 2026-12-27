import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertCircle, ChevronRight, Link2, Plus } from "lucide-react";
import {
  hasPermission,
  type CreateServiceResult,
  type KeydenClient,
  type OAuthConnectionItem,
  type OAuthProviderItem,
  type RbacResponse,
  type ServiceItem,
} from "../../api/client";
import { Badge } from "../../components/Badge";
import { ProviderIcon } from "../../components/ProviderIcon";
import { ConfirmDialog } from "../../components/ui/alert-dialog";
import { EmptyState } from "../../components/ui/empty-state";
import { SearchField } from "../../components/ui/search-field";
import { TableSkeleton } from "../../components/ui/list-state";
import {
  catalogEntryFor,
  fallbackCatalogEntry,
  type IntegrationCatalogEntry,
} from "../../lib/integrationCatalog";
import {
  connectOAuthService,
  oauthStatusLabel,
  oauthStatusTone,
} from "../../lib/oauthConnect";
import { AddServiceDialog } from "./AddServiceDialog";
import { IntegrationSheet, KeyBadge } from "./IntegrationSheet";

interface AppsPanelProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  addOpen: boolean;
  onAddOpenChange: (open: boolean) => void;
  onBanner: (banner: { tone: "allow" | "deny"; text: string } | null) => void;
  onCount: (count: number) => void;
  onStatsChanged: () => Promise<void>;
}

interface AppCardModel {
  key: string;
  catalog: IntegrationCatalogEntry;
  service: ServiceItem;
  oauth: OAuthConnectionItem | null;
}

function matchesQuery(card: AppCardModel, query: string): boolean {
  if (!query) return true;
  const hay = [
    card.catalog.name,
    card.catalog.id,
    card.catalog.summary,
    card.service.name,
    card.service.oauth_provider ?? "",
    card.oauth?.account ?? "",
  ]
    .join(" ")
    .toLowerCase();
  return hay.includes(query);
}

export function AppsPanel({
  client,
  rbac,
  addOpen,
  onAddOpenChange,
  onBanner,
  onCount,
  onStatsChanged,
}: AppsPanelProps) {
  const [services, setServices] = useState<ServiceItem[]>([]);
  const [oauthRows, setOauthRows] = useState<OAuthConnectionItem[]>([]);
  const [providers, setProviders] = useState<OAuthProviderItem[]>([]);
  const [backends, setBackends] = useState<string[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [query, setQuery] = useState("");
  const [busy, setBusy] = useState<string | null>(null);
  const [removeTarget, setRemoveTarget] = useState<ServiceItem | null>(null);
  const [deleteKey, setDeleteKey] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [disconnectTarget, setDisconnectTarget] = useState<OAuthConnectionItem | null>(null);

  const canWriteServices = hasPermission(rbac, "services:write");

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [svc, connections, providerList, connectors] = await Promise.all([
        client.listServices(true),
        client.listOAuthConnections(),
        client.listOAuthProviders(),
        client.listConnectors(),
      ]);
      setServices(svc.data);
      setOauthRows(connections.data);
      setProviders(providerList.data);
      setBackends(connectors.data.map((item) => item.backend));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load integrations");
    } finally {
      setLoading(false);
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    function onMessage(ev: MessageEvent) {
      if (ev.origin !== window.location.origin) return;
      if (ev.data && typeof ev.data === "object" && ev.data.type === "keyden-oauth") {
        void load();
      }
    }
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [load]);

  const cards = useMemo<AppCardModel[]>(() => {
    const oauthByService = new Map(oauthRows.map((row) => [row.service, row]));
    return services.map((service) => ({
      key: service.name,
      catalog:
        catalogEntryFor(service.name, service.oauth_provider) ??
        fallbackCatalogEntry(
          service.name,
          service.credential_type === "oauth" ? "oauth" : "api_key",
        ),
      service,
      oauth: oauthByService.get(service.name) ?? null,
    }));
  }, [oauthRows, services]);

  useEffect(() => {
    onCount(cards.length);
  }, [cards.length, onCount]);

  const visible = cards.filter((card) => matchesQuery(card, query.trim().toLowerCase()));
  const selectedCard = cards.find((card) => card.service.name === selected) ?? null;
  const selectedProvider =
    providers.find((provider) => provider.name === selectedCard?.service.oauth_provider) ?? null;

  async function handleConnect(service: string) {
    setBusy(service);
    onBanner(null);
    try {
      const row = await connectOAuthService(client, service, (next) => {
        if (!next) return;
        setOauthRows((prev) => prev.map((r) => (r.service === next.service ? next : r)));
      });
      await load();
      if (row?.status === "connected") {
        onBanner({ tone: "allow", text: `${service} is connected.` });
      } else {
        onBanner({
          tone: "deny",
          text: `${service} is not connected yet. Finish sign-in in the provider window.`,
        });
      }
    } catch (err) {
      onBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "OAuth connect failed",
      });
    } finally {
      setBusy(null);
    }
  }

  async function handleRefresh(service: string) {
    setBusy(service);
    onBanner(null);
    try {
      await client.oauthRefresh(service);
      await load();
      onBanner({ tone: "allow", text: `${service} token refreshed.` });
    } catch (err) {
      onBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "OAuth refresh failed",
      });
    } finally {
      setBusy(null);
    }
  }

  async function handleDisconnect() {
    if (!disconnectTarget) return;
    const service = disconnectTarget.service;
    setBusy(service);
    onBanner(null);
    try {
      await client.oauthDisconnect(service);
      setDisconnectTarget(null);
      await load();
      onBanner({ tone: "allow", text: `${service} disconnected.` });
    } catch (err) {
      onBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "OAuth disconnect failed",
      });
    } finally {
      setBusy(null);
    }
  }

  async function handleAdded(result: CreateServiceResult, oauth: boolean) {
    const name = result.service?.name;
    onAddOpenChange(false);
    await Promise.all([load(), onStatsChanged()]);
    if (!name) return;
    if (oauth) {
      setSelected(name);
      const providerList = await client.listOAuthProviders();
      const provider = providerList.data.find((p) => p.name === result.service?.oauth_provider);
      if (provider?.client_configured) await handleConnect(name);
      return;
    }
    onBanner(
      result.secret === "missing"
        ? { tone: "deny", text: `${name} was added, but nothing is stored at ${result.service?.secret_ref}.` }
        : { tone: "allow", text: `${name} is ready. Start an agent with: keyden run -- claude` },
    );
  }

  async function handleSetKey(value: string): Promise<boolean> {
    if (!selected) return false;
    setBusy(selected);
    try {
      await client.setServiceSecret(selected, value);
      await load();
      onBanner({ tone: "allow", text: `Replaced the ${selected} key.` });
      return true;
    } catch (err) {
      onBanner({ tone: "deny", text: err instanceof Error ? err.message : "Could not store the key" });
      return false;
    } finally {
      setBusy(null);
    }
  }

  async function handleRemove() {
    if (!removeTarget) return;
    const name = removeTarget.name;
    setBusy(name);
    try {
      const res = await client.removeService(name, deleteKey);
      setRemoveTarget(null);
      setSelected(null);
      await Promise.all([load(), onStatsChanged()]);
      onBanner({
        tone: "allow",
        text:
          res.policy === "kept"
            ? `Removed ${name}. Kept ${res.policy_file} because it was edited.`
            : `Removed ${name}.`,
      });
    } catch (err) {
      onBanner({ tone: "deny", text: err instanceof Error ? err.message : "Could not remove the service" });
      setRemoveTarget(null);
    } finally {
      setBusy(null);
    }
  }

  return (
    <>
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="card-title">Services</h2>
            <p className="card-desc">
              APIs your agents can call. Open one to change its key or remove it.
            </p>
          </div>
        </div>
        <div className="card-body list-toolbar">
          <SearchField
            value={query}
            onChange={setQuery}
            label="Search services"
            placeholder="Search services"
          />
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
          <TableSkeleton columns={4} label="Loading services" />
        ) : visible.length === 0 ? (
          <EmptyState
            icon={<Link2 size={18} />}
            title={query ? "No matching services." : "No services yet."}
            description={
              query
                ? "Try a different search."
                : "Add an API and paste its key. Agents can then use it without seeing the key."
            }
            action={
              !query && canWriteServices ? (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => onAddOpenChange(true)}
                >
                  <Plus size={13} /> Add service
                </button>
              ) : undefined
            }
          />
        ) : (
          <div className="table-wrap">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Service</th>
                  <th>Calls</th>
                  <th>Key</th>
                  <th className="text-right">
                    <span className="sr-only">Open</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {visible.map((card) => {
                  const isOauth = card.service.credential_type === "oauth";
                  const status = card.oauth?.status ?? (isOauth ? "not_connected" : "configured");
                  return (
                    <tr
                      key={card.key}
                      className="clickable"
                      tabIndex={0}
                      role="button"
                      aria-label={`Open ${card.catalog.name}`}
                      onClick={() => setSelected(card.service.name)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          setSelected(card.service.name);
                        }
                      }}
                    >
                      <td className="cell-primary">
                        <div className="row-gap">
                          <span className="app-icon app-icon-sm" aria-hidden="true">
                            <ProviderIcon id={card.catalog.id} name={card.catalog.name} size={16} />
                          </span>
                          <span>
                            <span style={{ display: "block" }}>{card.catalog.name}</span>
                            <span className="cell-secondary mono">
                              {card.service.name} ·{" "}
                              {isOauth ? "OAuth" : card.service.credential_type}
                            </span>
                          </span>
                        </div>
                      </td>
                      <td className="mono">{card.service.upstream}</td>
                      <td>
                        {isOauth ? (
                          <Badge tone={oauthStatusTone(status)}>
                            {oauthStatusLabel(status)}
                          </Badge>
                        ) : (
                          <KeyBadge service={card.service} />
                        )}
                      </td>
                      <td className="text-right">
                        <ChevronRight size={14} className="cell-secondary" aria-hidden="true" />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <AddServiceDialog
        open={addOpen}
        onOpenChange={onAddOpenChange}
        services={services}
        providers={providers}
        backends={backends}
        client={client}
        onAdded={(result, oauth) => void handleAdded(result, oauth)}
      />

      <IntegrationSheet
        open={selectedCard !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null);
        }}
        catalog={selectedCard?.catalog ?? null}
        service={selectedCard?.service ?? null}
        oauth={selectedCard?.oauth ?? null}
        provider={selectedProvider}
        canWrite={canWriteServices}
        busy={busy !== null}
        onConnect={() => selectedCard && void handleConnect(selectedCard.service.name)}
        onRefresh={() => selectedCard && void handleRefresh(selectedCard.service.name)}
        onDisconnect={() => selectedCard?.oauth && setDisconnectTarget(selectedCard.oauth)}
        onSetKey={handleSetKey}
        onRemove={() => {
          setDeleteKey(false);
          setRemoveTarget(selectedCard?.service ?? null);
        }}
      />

      <ConfirmDialog
        open={removeTarget !== null}
        onOpenChange={(open) => {
          if (!open) setRemoveTarget(null);
        }}
        title={removeTarget ? `Remove ${removeTarget.name}?` : ""}
        description="Agents can no longer call it. Its starter policy is removed too, unless you edited it."
        confirmLabel="Remove"
        confirmTone="danger"
        busy={busy !== null}
        onConfirm={() => void handleRemove()}
      >
        <label className="check-row">
          <input type="checkbox" checked={deleteKey} onChange={(e) => setDeleteKey(e.target.checked)} />
          <span>
            Also permanently delete the key at <span className="mono">{removeTarget?.secret_ref}</span>
          </span>
        </label>
      </ConfirmDialog>

      <ConfirmDialog
        open={disconnectTarget !== null}
        onOpenChange={(open) => {
          if (!open) setDisconnectTarget(null);
        }}
        title="Disconnect app"
        description={
          disconnectTarget
            ? `Remove the stored token set for ${disconnectTarget.service}. Agents lose access until you connect again.`
            : ""
        }
        confirmLabel="Disconnect"
        confirmTone="danger"
        busy={busy !== null}
        onConfirm={() => void handleDisconnect()}
      />
    </>
  );
}
