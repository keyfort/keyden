import { useEffect, useState, type FormEvent } from "react";
import { Link2, RefreshCw, Trash2, Unplug } from "lucide-react";
import type { OAuthConnectionItem, OAuthProviderItem, ServiceItem } from "../../api/client";
import { Badge } from "../../components/Badge";
import { CopyButton } from "../../components/CopyButton";
import { ProviderIcon } from "../../components/ProviderIcon";
import { Sheet } from "../../components/ui/sheet";
import { Tooltip } from "../../components/ui/tooltip";
import type { IntegrationCatalogEntry } from "../../lib/integrationCatalog";
import { oauthStatusLabel, oauthStatusTone } from "../../lib/oauthConnect";
import { formatUnix } from "../../lib/time";

interface IntegrationSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  catalog: IntegrationCatalogEntry | null;
  service: ServiceItem | null;
  oauth: OAuthConnectionItem | null;
  provider: OAuthProviderItem | null;
  canWrite: boolean;
  busy: boolean;
  onConnect: () => void;
  onRefresh: () => void;
  onDisconnect: () => void;
  /** Resolves true once the new key is stored. */
  onSetKey: (value: string) => Promise<boolean>;
  onRemove: () => void;
}

/** Whether the broker can read this service's key. */
export function KeyBadge({ service }: { service: ServiceItem | null }) {
  switch (service?.secret) {
    case "missing":
      return <Badge tone="deny">No key stored</Badge>;
    case "unverified":
      return <Badge tone="warn">Key could not be read</Badge>;
    default:
      return <Badge tone="allow">Ready</Badge>;
  }
}

export function IntegrationSheet({
  open,
  onOpenChange,
  catalog,
  service,
  oauth,
  provider,
  canWrite,
  busy,
  onConnect,
  onRefresh,
  onDisconnect,
  onSetKey,
  onRemove,
}: IntegrationSheetProps) {
  const isOauth = service?.credential_type === "oauth";
  const status = oauth?.status ?? (isOauth ? "not_connected" : "configured");
  const connected = status === "connected";
  const [newKey, setNewKey] = useState("");
  // Never carry a typed key over to another service.
  useEffect(() => setNewKey(""), [service?.name, open]);

  async function submitKey(e: FormEvent) {
    e.preventDefault();
    if (await onSetKey(newKey.trim())) setNewKey("");
  }

  const title = catalog?.name ?? service?.name ?? "Integration";

  return (
    <Sheet
      open={open}
      onOpenChange={onOpenChange}
      title={title}
      description={service ? `${service.protocol.toUpperCase()} · ${service.mount}` : catalog?.summary}
      actions={
        isOauth ? (
          <>
            <Tooltip
              label={
                canWrite
                  ? connected
                    ? "Sign in again"
                    : "Open the provider consent window"
                  : "Requires services:write permission"
              }
            >
              <span>
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  disabled={!canWrite || busy || status === "needs_setup"}
                  onClick={onConnect}
                >
                  <Link2 size={13} />
                  {connected || status === "needs_reconnect" ? "Reconnect" : "Connect"}
                </button>
              </span>
            </Tooltip>
            <Tooltip
              label={
                canWrite
                  ? "Refresh the stored access token"
                  : "Requires services:write permission"
              }
            >
              <span>
                <button
                  type="button"
                  className="btn btn-sm"
                  disabled={!canWrite || busy || !connected}
                  onClick={onRefresh}
                >
                  <RefreshCw size={13} />
                  Refresh
                </button>
              </span>
            </Tooltip>
            <button
              type="button"
              className="btn btn-danger btn-sm"
              disabled={
                !canWrite || busy || status === "not_connected" || status === "needs_setup"
              }
              onClick={onDisconnect}
            >
              <Unplug size={13} />
              Disconnect
            </button>
          </>
        ) : null
      }
      footer={
        service ? (
          <button
            type="button"
            className="btn btn-danger btn-sm"
            disabled={!canWrite || busy}
            onClick={onRemove}
          >
            <Trash2 size={13} /> Remove service
          </button>
        ) : undefined
      }
    >
      {catalog ? (
        <div className="app-card-head">
          <span className="app-icon">
            <ProviderIcon id={catalog.id} name={catalog.name} />
          </span>
          <div>
            <div className="app-card-title">{catalog.name}</div>
            <p className="app-card-summary">{catalog.summary}</p>
          </div>
        </div>
      ) : null}

      <div className="kv-list">
        <div className="kv-key">Status</div>
        <div className="kv-val">
          {isOauth ? (
            <Badge tone={oauthStatusTone(status)}>{oauthStatusLabel(status)}</Badge>
          ) : (
            <KeyBadge service={service} />
          )}
        </div>
        {oauth?.account ? (
          <>
            <div className="kv-key">Account</div>
            <div className="kv-val mono">{oauth.account}</div>
          </>
        ) : null}
        {oauth?.scope ? (
          <>
            <div className="kv-key">Scopes</div>
            <div className="kv-val mono">{oauth.scope}</div>
          </>
        ) : null}
        {oauth?.expires_at ? (
          <>
            <div className="kv-key">Expires</div>
            <div className="kv-val mono">{formatUnix(oauth.expires_at)}</div>
          </>
        ) : null}
        {service ? (
          <>
            <div className="kv-key">Path on Keyden</div>
            <div className="kv-val mono row-gap">
              <span>{service.mount}</span>
              <CopyButton value={service.mount} label="Copy path" />
            </div>
            <div className="kv-key">Calls</div>
            <div className="kv-val mono">{service.upstream}</div>
            <div className="kv-key">Key stored at</div>
            <div className="kv-val mono row-gap">
              <span>{service.secret_ref}</span>
              <CopyButton value={service.secret_ref} label="Copy location" />
            </div>
            <div className="kv-key">Key type</div>
            <div className="kv-val mono">{service.credential_type}</div>
          </>
        ) : null}
        {provider ? (
          <>
            <div className="kv-key">OAuth app</div>
            <div className="kv-val">
              <Badge tone={provider.client_configured ? "allow" : "warn"}>
                {provider.client_configured ? "Ready" : "Needs setup"}
              </Badge>
            </div>
            {provider.redirect_uri ? (
              <>
                <div className="kv-key">Callback URL</div>
                <div className="kv-val mono row-gap">
                  <span>{provider.redirect_uri}</span>
                  <CopyButton value={provider.redirect_uri} label="Copy callback URL" />
                </div>
              </>
            ) : null}
            {provider.scopes.length > 0 ? (
              <>
                <div className="kv-key">Requested scopes</div>
                <div className="kv-val mono">{provider.scopes.join(" ")}</div>
              </>
            ) : null}
          </>
        ) : null}
        {service?.base_url_env?.[0] ? (
          <>
            <div className="kv-key">Agent variable</div>
            <div className="kv-val mono">${service.base_url_env[0]}</div>
          </>
        ) : null}
      </div>
      {service && !isOauth && canWrite ? (
        <form className="field" onSubmit={(e) => void submitKey(e)}>
          <label htmlFor="replace-key">
            {service.secret === "missing" ? "Add the key" : "Replace the key"}
          </label>
          <div className="row-gap">
            <input
              id="replace-key"
              type="password"
              className="input mono"
              autoComplete="off"
              value={newKey}
              onChange={(e) => setNewKey(e.target.value)}
            />
            <button type="submit" className="btn btn-sm" disabled={busy || !newKey.trim()}>
              Save
            </button>
          </div>
          <p className="card-desc">Running agents use it from their next call.</p>
        </form>
      ) : null}
      {oauth?.last_error ? <p className="app-card-error">{oauth.last_error}</p> : null}
      {status === "needs_setup" && catalog?.clientIdEnv ? (
        <p className="app-card-summary">
          Set <span className="mono">{catalog.clientIdEnv}</span> and{" "}
          <span className="mono">{catalog.clientSecretEnv}</span>, register the callback URL, then
          connect.
        </p>
      ) : null}
    </Sheet>
  );
}
