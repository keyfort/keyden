import { useEffect, useMemo, useState } from "react";
import { Link2 } from "lucide-react";
import type { OAuthProviderItem, ServiceItem } from "../../api/client";
import { ProviderIcon } from "../../components/ProviderIcon";
import { ModalDialog } from "../../components/ui/dialog";
import { SearchField } from "../../components/ui/search-field";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../../components/ui/tabs";
import {
  INTEGRATION_CATALOG,
  catalogMatchesService,
  defaultSecretRefFor,
  type IntegrationCatalogEntry,
} from "../../lib/integrationCatalog";

interface AddServiceDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  services: ServiceItem[];
  providers: OAuthProviderItem[];
  backends: string[];
  busy: boolean;
  onAdd: (input: {
    catalog?: IntegrationCatalogEntry;
    name: string;
    secretRef: string;
    upstream?: string;
    headerName?: string;
  }) => Promise<void>;
}

function serviceForCatalog(entry: IntegrationCatalogEntry, services: ServiceItem[]): ServiceItem | undefined {
  return services.find((service) => {
    if (entry.auth === "oauth") {
      return (
        service.credential_type === "oauth" &&
        catalogMatchesService(entry, service.name, service.oauth_provider)
      );
    }
    return (
      service.credential_type !== "oauth" &&
      catalogMatchesService(entry, service.name, service.oauth_provider)
    );
  });
}

export function AddServiceDialog({
  open,
  onOpenChange,
  services,
  providers,
  backends,
  busy,
  onAdd,
}: AddServiceDialogProps) {
  const [tab, setTab] = useState<"app" | "api_key">("app");
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<IntegrationCatalogEntry | null>(null);
  const [secretRef, setSecretRef] = useState("");
  const [customName, setCustomName] = useState("");
  const [customUpstream, setCustomUpstream] = useState("");
  const [customHeader, setCustomHeader] = useState("Authorization");
  const [customSecret, setCustomSecret] = useState("");

  const visible = useMemo(() => {
    const q = query.trim().toLowerCase();
    return INTEGRATION_CATALOG.filter((entry) => {
      if (tab === "app" && entry.auth !== "oauth") return false;
      if (tab === "api_key" && entry.auth !== "api_key") return false;
      if (!q) return true;
      return `${entry.name} ${entry.id} ${entry.summary}`.toLowerCase().includes(q);
    });
  }, [query, tab]);

  function reset() {
    setTab("app");
    setQuery("");
    setPicked(null);
    setSecretRef("");
    setCustomName("");
    setCustomUpstream("");
    setCustomHeader("Authorization");
    setCustomSecret("");
  }

  useEffect(() => {
    if (!open) reset();
  }, [open]);

  function pick(entry: IntegrationCatalogEntry) {
    setPicked(entry);
    setSecretRef(defaultSecretRefFor(entry, backends));
  }

  const provider = picked
    ? providers.find((item) => item.name === picked.id)
    : undefined;
  const needsSetup = picked?.auth === "oauth" && provider ? !provider.client_configured : picked?.auth === "oauth";

  return (
    <ModalDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) reset();
        onOpenChange(next);
      }}
      title="Add service"
      description="Pick a connected app or add an API key. Keyden stores the credential in your secret backend."
      wide
      footer={
        picked || tab === "api_key" ? (
          <>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => {
                if (picked) {
                  setPicked(null);
                  return;
                }
                onOpenChange(false);
              }}
            >
              {picked ? "Back" : "Cancel"}
            </button>
            <button
              type="button"
              className="btn btn-primary btn-sm"
              disabled={
                busy ||
                (picked
                  ? !secretRef.trim()
                  : !customName.trim() || !customUpstream.trim() || !customSecret.trim())
              }
              onClick={() => {
                if (picked) {
                  void onAdd({
                    catalog: picked,
                    name: picked.id,
                    secretRef: secretRef.trim(),
                  });
                  return;
                }
                void onAdd({
                  name: customName.trim(),
                  secretRef: customSecret.trim(),
                  upstream: customUpstream.trim(),
                  headerName: customHeader.trim() || "Authorization",
                });
              }}
            >
              <Link2 size={13} />
              {busy ? "Adding…" : picked?.auth === "oauth" ? "Add and connect" : "Add service"}
            </button>
          </>
        ) : (
          <button type="button" className="btn btn-sm" onClick={() => onOpenChange(false)}>
            Cancel
          </button>
        )
      }
    >
      {!picked ? (
        <Tabs value={tab} onValueChange={(value) => setTab(value as "app" | "api_key")}>
          <TabsList variant="segmented" aria-label="Service type">
            <TabsTrigger variant="segmented" value="app">
              Connected app
            </TabsTrigger>
            <TabsTrigger variant="segmented" value="api_key">
              API key
            </TabsTrigger>
          </TabsList>
          <TabsContent value="app">
            <div className="stack-md" style={{ marginTop: 14 }}>
              <SearchField
                value={query}
                onChange={setQuery}
                label="Search apps"
                placeholder="Search apps"
              />
              <div className="app-picker-grid">
                {visible.map((entry) => {
                  const added = Boolean(serviceForCatalog(entry, services));
                  const configured = providers.find((item) => item.name === entry.id);
                  return (
                    <button
                      key={entry.id}
                      type="button"
                      className="app-picker-card"
                      disabled={added}
                      onClick={() => pick(entry)}
                    >
                      <span className="app-icon">
                        <ProviderIcon id={entry.id} name={entry.name} />
                      </span>
                      <span className="app-card-title">{entry.name}</span>
                      <span className="app-card-meta">
                        {added
                          ? "Added"
                          : configured && !configured.client_configured
                            ? "Needs setup"
                            : entry.summary}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </TabsContent>
          <TabsContent value="api_key">
            <div className="stack-md" style={{ marginTop: 14 }}>
              <SearchField
                value={query}
                onChange={setQuery}
                label="Search apps"
                placeholder="Search apps"
              />
              <div className="app-picker-grid">
                {visible.map((entry) => {
                  const added = Boolean(serviceForCatalog(entry, services));
                  return (
                    <button
                      key={entry.id}
                      type="button"
                      className="app-picker-card"
                      disabled={added}
                      onClick={() => pick(entry)}
                    >
                      <span className="app-icon">
                        <ProviderIcon id={entry.id} name={entry.name} />
                      </span>
                      <span className="app-card-title">{entry.name}</span>
                      <span className="app-card-meta">{added ? "Added" : entry.summary}</span>
                    </button>
                  );
                })}
              </div>
              <div className="stack-md">
                <div className="field">
                  <label htmlFor="custom-service-name">Custom service name</label>
                  <input
                    id="custom-service-name"
                    className="input mono"
                    value={customName}
                    onChange={(e) => setCustomName(e.target.value)}
                    placeholder="internal-api"
                  />
                </div>
                <div className="field">
                  <label htmlFor="custom-service-upstream">Upstream URL</label>
                  <input
                    id="custom-service-upstream"
                    className="input mono"
                    value={customUpstream}
                    onChange={(e) => setCustomUpstream(e.target.value)}
                    placeholder="https://api.example.com"
                  />
                </div>
                <div className="field">
                  <label htmlFor="custom-service-header">Header name</label>
                  <input
                    id="custom-service-header"
                    className="input mono"
                    value={customHeader}
                    onChange={(e) => setCustomHeader(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="custom-service-secret">Secret ref</label>
                  <input
                    id="custom-service-secret"
                    className="input mono"
                    value={customSecret}
                    onChange={(e) => setCustomSecret(e.target.value)}
                    placeholder="vault/secret/data/internal-api"
                  />
                </div>
              </div>
            </div>
          </TabsContent>
        </Tabs>
      ) : (
        <div className="stack-md">
          <div className="app-card-head">
            <span className="app-icon">
              <ProviderIcon id={picked.id} name={picked.name} />
            </span>
            <div>
              <h3 className="app-card-title">{picked.name}</h3>
              <p className="app-card-meta">{picked.summary}</p>
            </div>
          </div>
          {needsSetup ? (
            <p className="app-card-summary">
              This OAuth app needs setup. Register the callback URL with the provider, set{" "}
              <span className="mono">{picked.clientIdEnv}</span> and{" "}
              <span className="mono">{picked.clientSecretEnv}</span>, then connect.
            </p>
          ) : null}
          <div className="field">
            <label htmlFor="add-service-secret">Secret ref</label>
            <input
              id="add-service-secret"
              className="input mono"
              value={secretRef}
              onChange={(e) => setSecretRef(e.target.value)}
            />
            <p className="card-desc">
              The key or OAuth token set stays in this backend path. Agents never receive it.
            </p>
          </div>
        </div>
      )}
    </ModalDialog>
  );
}
