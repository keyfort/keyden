import { useCallback, useEffect, useState, type FormEvent } from "react";
import { AlertCircle, CheckCircle2, ChevronRight, Plus, Trash2, XCircle } from "lucide-react";
import {
  hasPermission,
  type ExplainResponse,
  type KeydenClient,
  type PolicyFile,
  type PolicyFilesResponse,
  type RbacResponse,
  type ServiceItem,
} from "../api/client";
import { Badge, decisionTone } from "../components/Badge";
import { ConfirmDialog } from "../components/ui/alert-dialog";
import { EmptyState } from "../components/ui/empty-state";
import { ErrorState, TableSkeleton } from "../components/ui/list-state";
import { SelectField } from "../components/ui/select";
import { Sheet } from "../components/ui/sheet";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";

interface PoliciesPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  services: ServiceItem[];
}

const NEW_POLICY = `policyVersion: 1
name: my-policy
rules: []
`;

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => ({ value: m, label: m }));

const CALLERS = [
  { value: "agent", label: "agent" },
  { value: "workload", label: "workload" },
  { value: "human", label: "human" },
];

export function PoliciesPage({ client, rbac, services }: PoliciesPageProps) {
  const [files, setFiles] = useState<PolicyFilesResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [editing, setEditing] = useState<{ file: PolicyFile | null } | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const canWrite = hasPermission(rbac, "policies:write");

  const load = useCallback(async () => {
    setError(null);
    try {
      setFiles(await client.listPolicyFiles());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not load policies");
    }
  }, [client]);

  useEffect(() => {
    void load();
  }, [load]);

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Policies</h1>
          <p className="page-subtitle">
            What each caller may do. Anything no rule allows is denied.
          </p>
        </div>
        <div className="page-actions">
          <button
            type="button"
            className="btn btn-primary"
            disabled={!canWrite}
            onClick={() => setEditing({ file: null })}
          >
            <Plus size={14} /> New policy
          </button>
        </div>
      </div>

      {saved && (
        <div className="banner banner-allow" role="status">
          <CheckCircle2 size={15} />
          <span>{saved}</span>
        </div>
      )}

      <Tabs defaultValue="files" className="stack-md" style={{ gap: 20 }}>
        <TabsList aria-label="Policy views">
          <TabsTrigger value="files">
            Policy files
            {files && <span className="page-tab-count">{files.data.length}</span>}
          </TabsTrigger>
          <TabsTrigger value="try">Try a request</TabsTrigger>
        </TabsList>

        <TabsContent value="files">
          <section className="card">
            {error ? (
              <ErrorState
                title="Could not load policies"
                message={error}
                onRetry={() => void load()}
                retrying={false}
              />
            ) : !files ? (
              <TableSkeleton columns={3} label="Loading policies" />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>File</th>
                      <th>Name</th>
                      <th className="text-right">Rules</th>
                      <th className="text-right">
                        <span className="sr-only">Open</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {files.data.map((f) => (
                      <tr
                        key={f.file}
                        className="clickable"
                        tabIndex={0}
                        role="button"
                        aria-label={`Open ${f.file}`}
                        onClick={() => setEditing({ file: f })}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            setEditing({ file: f });
                          }
                        }}
                      >
                        <td className="cell-primary mono">{f.file}</td>
                        <td>{f.name}</td>
                        <td className="mono tabular text-right">{f.rules}</td>
                        <td className="text-right">
                          <ChevronRight size={14} aria-hidden="true" />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </TabsContent>

        <TabsContent value="try">
          <TryRequest client={client} services={services} />
        </TabsContent>
      </Tabs>

      <PolicyEditor
        client={client}
        target={editing}
        canWrite={canWrite}
        onClose={() => setEditing(null)}
        onChanged={(message) => {
          setEditing(null);
          setSaved(message);
          void load();
        }}
      />
    </>
  );
}

function PolicyEditor({
  client,
  target,
  canWrite,
  onClose,
  onChanged,
}: {
  client: KeydenClient;
  target: { file: PolicyFile | null } | null;
  canWrite: boolean;
  onClose: () => void;
  onChanged: (message: string) => void;
}) {
  const existing = target?.file ?? null;
  const original = existing?.content ?? NEW_POLICY;
  const [name, setName] = useState("");
  const [text, setText] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState<"delete" | "discard" | null>(null);

  useEffect(() => {
    if (!target) return;
    setName("");
    setText(target.file?.content ?? NEW_POLICY);
    setError(null);
  }, [target]);

  const editable = canWrite && (existing?.editable ?? true);
  const dirty = text !== original;
  const typed = name.trim();
  const file = existing?.file ?? (/\.ya?ml$/.test(typed) ? typed : `${typed}.yaml`);

  async function run(action: () => Promise<unknown>, message: string) {
    setBusy(true);
    setError(null);
    try {
      await action();
      onChanged(message);
    } catch (err) {
      setError(err instanceof Error ? err.message : "The change was rejected");
    } finally {
      setBusy(false);
      setConfirm(null);
    }
  }

  return (
    <>
      <Sheet
        open={target !== null}
        onOpenChange={(open) => {
          if (open) return;
          if (dirty) setConfirm("discard");
          else onClose();
        }}
        title={existing?.file ?? "New policy"}
        description={
          editable
            ? "Checked with your other policies when you save, and active right away."
            : "You can read this policy but not change it here."
        }
        footer={
          editable ? (
            <>
              {existing && (
                <button
                  type="button"
                  className="btn btn-danger"
                  disabled={busy}
                  onClick={() => setConfirm("delete")}
                >
                  <Trash2 size={14} /> Delete
                </button>
              )}
              <button
                type="button"
                className="btn btn-primary"
                disabled={busy || (existing ? !dirty : !typed)}
                onClick={() =>
                  void run(() => client.savePolicyFile(file, text), `Saved ${file}. It is active now.`)
                }
              >
                {busy ? "Saving…" : "Save"}
              </button>
            </>
          ) : undefined
        }
      >
        {error && (
          <div className="banner banner-deny" role="alert">
            <AlertCircle size={15} />
            <span>Not saved. {error}</span>
          </div>
        )}
        {!existing && (
          <div className="field">
            <label htmlFor="policy-file">File name</label>
            <input
              id="policy-file"
              className="input mono"
              placeholder="team.yaml"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
        )}
        <div className="field">
          <label htmlFor="policy-text">Rules (YAML)</label>
          <textarea
            id="policy-text"
            className="textarea policy-editor"
            spellCheck={false}
            readOnly={!editable}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        </div>
      </Sheet>
      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(open) => {
          if (!open) setConfirm(null);
        }}
        title={confirm === "delete" ? `Delete ${existing?.file}?` : "Discard your changes?"}
        description={
          confirm === "delete"
            ? "Its rules stop applying right away. Callers that relied on them are denied."
            : "What you typed is not saved."
        }
        confirmLabel={confirm === "delete" ? "Delete" : "Discard"}
        confirmTone="danger"
        busy={busy}
        onConfirm={() => {
          if (confirm === "delete" && existing) {
            void run(() => client.deletePolicyFile(existing.file), `Deleted ${existing.file}.`);
          } else {
            setConfirm(null);
            onClose();
          }
        }}
      />
    </>
  );
}

function TryRequest({ client, services }: { client: KeydenClient; services: ServiceItem[] }) {
  const [service, setService] = useState("");
  const [method, setMethod] = useState("GET");
  const [path, setPath] = useState("/");
  const [body, setBody] = useState("");
  const [callerType, setCallerType] = useState("agent");
  const [callerId, setCallerId] = useState("agent:local");
  const [attributes, setAttributes] = useState("");
  const [result, setResult] = useState<ExplainResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const target = services.find((s) => s.name === service) ?? services[0];

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!target) return;
    setError(null);
    let parsed: unknown;
    if (body.trim()) {
      try {
        parsed = JSON.parse(body);
      } catch {
        setResult(null);
        setError("The body is not valid JSON.");
        return;
      }
    }
    const url = new URL(target.upstream);
    const prefix = url.pathname.replace(/\/$/, "");
    const suffix = path.startsWith("/") ? path : `/${path}`;
    setBusy(true);
    try {
      setResult(
        await client.explain({
          principal_id: callerId.trim(),
          principal_type: callerType as "agent" | "workload" | "human",
          attributes: Object.fromEntries(
            attributes
              .split("\n")
              .map((line) => line.trim().split(/=(.*)/s))
              .filter(([k, v]) => k && v !== undefined)
              .map(([k, v]) => [k.trim(), v.trim()]),
          ),
          secret_ref: target.secret_ref,
          operation: "read",
          delivery_mode: "proxy",
          action:
            target.protocol !== "http"
              ? `${target.protocol.toUpperCase()} ${url.hostname}${suffix}`
              : `${method} ${url.hostname}${prefix}${suffix.split("?")[0]}`,
          body: parsed,
        }),
      );
    } catch (err) {
      setResult(null);
      setError(err instanceof Error ? err.message : "Could not evaluate the request");
    } finally {
      setBusy(false);
    }
  }

  if (!target) {
    return (
      <section className="card">
        <EmptyState
          title="No services to try yet."
          description="Add a service, then see what policy says about calls to it."
        />
      </section>
    );
  }

  const matched = result?.rules.filter((r) => r.matched) ?? [];
  return (
    <div className="split-2">
      <form className="card" onSubmit={(e) => void submit(e)}>
        <div className="card-header">
          <div>
            <h2 className="card-title">Request</h2>
            <p className="card-desc">Nothing is sent to the API.</p>
          </div>
          <button type="submit" className="btn btn-primary btn-sm" disabled={busy}>
            {busy ? "Checking…" : "Check"}
          </button>
        </div>
        <div className="card-body stack-md">
          <div className="form-grid-2">
            <div className="field">
              <label>Service</label>
              <SelectField
                value={target.name}
                onValueChange={setService}
                options={services.map((s) => ({ value: s.name, label: s.name }))}
                ariaLabel="Service"
              />
            </div>
            {target.protocol === "http" && (
              <div className="field">
                <label>Method</label>
                <SelectField
                  value={method}
                  onValueChange={setMethod}
                  options={METHODS}
                  ariaLabel="Method"
                />
              </div>
            )}
          </div>
          <div className="field">
            <label htmlFor="try-path">{target.protocol === "mcp" ? "Tool" : target.protocol === "git" ? "What git does, such as push/OWNER/REPO/heads/main" : "Path"}</label>
            <input
              id="try-path"
              className="input mono"
              value={path}
              onChange={(e) => setPath(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="try-body">Body (JSON, optional)</label>
            <textarea
              id="try-body"
              className="textarea"
              style={{ minHeight: 90 }}
              value={body}
              onChange={(e) => setBody(e.target.value)}
            />
          </div>
          <details className="more">
            <summary>Caller: {callerId || "none"}</summary>
            <div className="stack-md">
              <div className="form-grid-2">
                <div className="field">
                  <label htmlFor="try-caller">Caller id</label>
                  <input
                    id="try-caller"
                    className="input mono"
                    value={callerId}
                    onChange={(e) => setCallerId(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label>Type</label>
                  <SelectField
                    value={callerType}
                    onValueChange={setCallerType}
                    options={CALLERS}
                    ariaLabel="Caller type"
                  />
                </div>
              </div>
              <div className="field">
                <label htmlFor="try-attrs">Attributes, one key=value per line</label>
                <textarea
                  id="try-attrs"
                  className="textarea"
                  style={{ minHeight: 54 }}
                  value={attributes}
                  onChange={(e) => setAttributes(e.target.value)}
                />
              </div>
            </div>
          </details>
        </div>
      </form>

      <section className="card" aria-live="polite">
        <div className="card-header">
          <h2 className="card-title">Result</h2>
        </div>
        <div className="card-body stack-md">
          {error && (
            <div className="banner banner-deny" role="alert">
              <AlertCircle size={15} />
              <span>{error}</span>
            </div>
          )}
          {!result && !error && (
            <EmptyState title="No result yet." description="Check a request to see which rule decides it." />
          )}
          {result && (
            <>
              <div className={`banner banner-${decisionTone(result.decision.kind)}`}>
                <span>
                  <strong>{VERDICT[result.decision.kind]}</strong> {result.decision.reason}
                </span>
              </div>
              <div className="stack-sm">
                {(matched.length > 0 ? matched : result.rules).map((r, i) => (
                  <div
                    key={`${r.policy_file}-${r.rule}-${i}`}
                    className={`trace-item ${r.matched ? "trace-item-matched" : ""}`}
                  >
                    <div className="row-between">
                      <span className="row-gap">
                        {r.matched ? <CheckCircle2 size={14} /> : <XCircle size={14} />}
                        <span>{r.rule}</span>
                        <span className="mono text-muted">{r.policy_file}</span>
                      </span>
                      <Badge tone={decisionTone(r.effect)}>{r.effect}</Badge>
                    </div>
                    <div className="trace-reason">{r.reason}</div>
                  </div>
                ))}
              </div>
            </>
          )}
        </div>
      </section>
    </div>
  );
}

const VERDICT: Record<ExplainResponse["decision"]["kind"], string> = {
  ALLOW: "Allowed.",
  DENY: "Denied.",
  REQUIRE_APPROVAL: "Waits for approval.",
};
