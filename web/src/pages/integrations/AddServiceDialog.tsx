import { useEffect, useMemo, useState, type FormEvent } from "react";
import { AlertCircle, Globe } from "lucide-react";
import type {
  CreateServiceResult,
  KeydenClient,
  OAuthProviderItem,
  ServiceItem,
} from "../../api/client";
import { ProviderIcon } from "../../components/ProviderIcon";
import { ModalDialog } from "../../components/ui/dialog";
import { SearchField } from "../../components/ui/search-field";
import { Tabs, TabsList, TabsTrigger } from "../../components/ui/tabs";
import {
  INTEGRATION_CATALOG,
  defaultSecretRefFor,
  type IntegrationCatalogEntry,
} from "../../lib/integrationCatalog";

interface AddServiceDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  client: KeydenClient;
  services: ServiceItem[];
  providers: OAuthProviderItem[];
  backends: string[];
  onAdded: (result: CreateServiceResult, oauth: boolean) => void;
}

type Choice = IntegrationCatalogEntry | "custom";

const FORM_ID = "add-service-form";

/** Model APIs send every call as a POST, so their starter policy allows it. */
const MODEL_APPS = ["openai", "anthropic"];

export function AddServiceDialog({
  open,
  onOpenChange,
  client,
  services,
  providers,
  backends,
  onAdded,
}: AddServiceDialogProps) {
  const [choice, setChoice] = useState<Choice | null>(null);
  const [query, setQuery] = useState("");
  const [method, setMethod] = useState<"key" | "oauth">("key");
  const [name, setName] = useState("");
  const [upstream, setUpstream] = useState("");
  const [header, setHeader] = useState("Authorization");
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [key, setKey] = useState("");
  const [secretRef, setSecretRef] = useState("");
  const [starterPolicy, setStarterPolicy] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Clear everything on close, above all the key.
  useEffect(() => {
    if (open) return;
    setChoice(null);
    setQuery("");
    setMethod("key");
    setName("");
    setUpstream("");
    setHeader("Authorization");
    setAllowPrivate(false);
    setKey("");
    setSecretRef("");
    setStarterPolicy(true);
    setError(null);
  }, [open]);

  const apps = useMemo(() => {
    const q = query.trim().toLowerCase();
    return INTEGRATION_CATALOG.filter((app) =>
      `${app.name} ${app.id} ${app.summary}`.toLowerCase().includes(q),
    );
  }, [query]);

  const app = choice === "custom" ? null : choice;
  const oauth = method === "oauth" && app?.auth === "oauth";
  const provider = providers.find((p) => p.name === app?.id);
  const hasKeychain = backends.includes("keychain");
  const serviceName = app?.id ?? name.trim();
  const defaultRef = defaultSecretRefFor(
    { id: serviceName || "name", auth: oauth ? "oauth" : "api_key" },
    backends,
  );
  const storedElsewhere = secretRef.trim() !== "";

  function pick(next: Choice) {
    setChoice(next);
    setError(null);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await client.createService({
        ...(app
          ? { catalog_id: app.id, use_key: !oauth }
          : {
              name: name.trim(),
              upstream: upstream.trim(),
              header_name: header.trim() || undefined,
              allow_private_ip: allowPrivate,
            }),
        secret_ref: secretRef.trim() || defaultRef,
        secret_value: oauth ? undefined : key.trim() || undefined,
        starter_policy: starterPolicy,
      });
      onAdded(result, oauth);
    } catch (err) {
      const text = err instanceof Error ? err.message : "Could not add the service";
      setError(
        text.includes("blocked by egress policy")
          ? "That address is on a private network or this computer. If that is what you want, allow it under More options."
          : text,
      );
    } finally {
      setBusy(false);
    }
  }

  // The key may already be in the backend, but only if the person says where.
  const ready =
    (app !== null || (name.trim() !== "" && upstream.trim() !== "")) &&
    (oauth || key.trim() !== "" || storedElsewhere);

  return (
    <ModalDialog
      open={open}
      onOpenChange={onOpenChange}
      title={choice ? (app ? `Add ${app.name}` : "Add another API") : "Add a service"}
      description={choice ? undefined : "Choose the API your agents need."}
      wide
      footer={
        choice ? (
          <>
            <button type="button" className="btn btn-sm" onClick={() => setChoice(null)}>
              Back
            </button>
            <button
              type="submit"
              form={FORM_ID}
              className="btn btn-primary btn-sm"
              disabled={busy || !ready}
            >
              {busy ? "Adding…" : oauth ? "Add and connect" : "Add service"}
            </button>
          </>
        ) : undefined
      }
    >
      {!choice ? (
        <div className="stack-md">
          <SearchField value={query} onChange={setQuery} label="Search APIs" placeholder="Search" />
          <div className="app-picker-grid">
            {apps.map((entry) => {
              const added = services.some((s) => s.name === entry.id);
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
                  <span className="app-card-meta">{added ? "Already added" : entry.summary}</span>
                </button>
              );
            })}
            <button type="button" className="app-picker-card" onClick={() => pick("custom")}>
              <span className="app-icon">
                <Globe size={20} aria-hidden="true" />
              </span>
              <span className="app-card-title">Another API</span>
              <span className="app-card-meta">Any HTTP API that takes a key</span>
            </button>
          </div>
        </div>
      ) : (
        <form id={FORM_ID} className="stack-md" onSubmit={(e) => void submit(e)}>
          {error && (
            <div className="banner banner-deny" role="alert">
              <AlertCircle size={15} />
              <span>{error}</span>
            </div>
          )}

          {app?.auth === "oauth" && (
            <Tabs value={method} onValueChange={(v) => setMethod(v as "key" | "oauth")}>
              <TabsList variant="segmented" aria-label="How to connect">
                <TabsTrigger variant="segmented" value="key">
                  Paste a token
                </TabsTrigger>
                <TabsTrigger variant="segmented" value="oauth">
                  Sign in with OAuth
                </TabsTrigger>
              </TabsList>
            </Tabs>
          )}

          {!app && (
            <>
              <div className="form-grid-2">
                <div className="field">
                  <label htmlFor="service-name">Name</label>
                  <input
                    id="service-name"
                    className="input mono"
                    autoFocus
                    placeholder="billing"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="service-header">Header that carries the key</label>
                  <input
                    id="service-header"
                    className="input mono"
                    value={header}
                    onChange={(e) => setHeader(e.target.value)}
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="service-upstream">Address</label>
                <input
                  id="service-upstream"
                  className="input mono"
                  type="url"
                  placeholder="https://billing.example.com"
                  value={upstream}
                  onChange={(e) => setUpstream(e.target.value)}
                />
              </div>
            </>
          )}

          {oauth ? (
            <p className="card-desc">
              {provider?.client_configured
                ? "The provider's sign-in opens after you add it."
                : "Register an OAuth app with the provider first. Then set "}
              {!provider?.client_configured && (
                <>
                  <span className="mono">{app?.clientIdEnv}</span> and{" "}
                  <span className="mono">{app?.clientSecretEnv}</span> where the broker runs, and
                  restart it.
                </>
              )}
            </p>
          ) : (
            <div className="field">
              <label htmlFor="service-key">Key</label>
              <input
                id="service-key"
                type="password"
                className="input mono"
                autoComplete="off"
                autoFocus={app !== null}
                value={key}
                onChange={(e) => setKey(e.target.value)}
              />
              <p className="card-desc">
                {storedElsewhere
                  ? `Leave empty if it is already stored at ${secretRef.trim()}.`
                  : hasKeychain
                    ? "Stored in this computer's keychain. Agents never see it, and it is not shown again."
                    : `Stored at ${defaultRef}. Agents never see it, and it is not shown again.`}
              </p>
            </div>
          )}

          <label className="check-row">
            <input
              type="checkbox"
              checked={starterPolicy}
              onChange={(e) => setStarterPolicy(e.target.checked)}
            />
            <span>
              <strong>Use the starter policy.</strong>{" "}
              {app && MODEL_APPS.includes(app.id)
                ? "Agents may call the model. Deletes are refused."
                : "Agents may read. Each write waits for your approval. Deletes are refused."}{" "}
              Without a policy, agents stay blocked.
            </span>
          </label>

          <details className="more">
            <summary>More options</summary>
            <div className="stack-md">
              <div className="field">
                <label htmlFor="service-ref">Where the key is stored</label>
                <input
                  id="service-ref"
                  className="input mono"
                  placeholder={defaultRef}
                  value={secretRef}
                  onChange={(e) => setSecretRef(e.target.value)}
                />
                <p className="card-desc">
                  Available here: <span className="mono">{backends.join(", ")}</span>
                </p>
              </div>
              {!app && (
                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={allowPrivate}
                    onChange={(e) => setAllowPrivate(e.target.checked)}
                  />
                  <span>This API is on a private network or this computer</span>
                </label>
              )}
            </div>
          </details>
        </form>
      )}
    </ModalDialog>
  );
}
