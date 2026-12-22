import { useEffect, useState, type FormEvent } from "react";
import { RefreshCw, Play, CheckCircle2, XCircle, AlertCircle, FileCode2 } from "lucide-react";
import { hasPermission, type ExplainResponse, type KeydenClient, type PolicyListResponse, type RbacResponse } from "../api/client";
import { Badge, decisionTone } from "../components/Badge";
import { EmptyState } from "../components/ui/empty-state";
import { SelectField } from "../components/ui/select";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Tooltip } from "../components/ui/tooltip";

interface PoliciesPageProps {
  client: KeydenClient;
  rbac: RbacResponse | null;
  onStatsChanged: () => Promise<void>;
}

type PolicyTab = "files" | "explain" | "lint";

interface ExplainPreset {
  label: string;
  principalId: string;
  principalType: "agent" | "workload" | "human";
  secretRef: string;
  action: string;
  body: string;
}

const PRESETS: ExplainPreset[] = [
  {
    label: "MCP Refund $50 (Allow)",
    principalId: "spiffe://acme/agent/billing-bot",
    principalType: "agent",
    secretRef: "static/prod/stripe-mcp",
    action: "MCP mcp.stripe.internal/refund_charge",
    body: '{\n  "args": {\n    "amount": 5000,\n    "currency": "usd"\n  }\n}',
  },
  {
    label: "MCP Refund $250 (Quorum)",
    principalId: "spiffe://acme/agent/billing-bot",
    principalType: "agent",
    secretRef: "static/prod/stripe-mcp",
    action: "MCP mcp.stripe.internal/refund_charge",
    body: '{\n  "args": {\n    "amount": 25000,\n    "currency": "usd"\n  }\n}',
  },
  {
    label: "MCP Delete Tool (Deny)",
    principalId: "spiffe://acme/agent/billing-bot",
    principalType: "agent",
    secretRef: "static/prod/stripe-mcp",
    action: "MCP mcp.stripe.internal/delete_customer",
    body: '{\n  "args": {\n    "customer_id": "cus_9912"\n  }\n}',
  },
];

const PRINCIPAL_TYPE_OPTIONS = [
  { value: "agent", label: "agent" },
  { value: "workload", label: "workload" },
  { value: "human", label: "human" },
];

const DELIVERY_MODE_OPTIONS = [
  { value: "proxy", label: "proxy" },
  { value: "inject", label: "inject" },
  { value: "none", label: "none (list)" },
];

const OPERATION_OPTIONS = [
  { value: "read", label: "read" },
  { value: "list", label: "list" },
];

export function PoliciesPage({ client, rbac, onStatsChanged }: PoliciesPageProps) {
  const canWritePolicies = hasPermission(rbac, "policies:write");
  const [tab, setTab] = useState<PolicyTab>("files");
  const [policies, setPolicies] = useState<PolicyListResponse | null>(null);
  const [reloading, setReloading] = useState(false);
  const [reloadBanner, setReloadBanner] = useState<{ tone: "allow" | "warn" | "deny"; text: string } | null>(null);

  const [principalId, setPrincipalId] = useState(PRESETS[1].principalId);
  const [principalType, setPrincipalType] = useState<"agent" | "workload" | "human">(PRESETS[1].principalType);
  const [attrsRaw, setAttrsRaw] = useState("env=prod");
  const [secretRef, setSecretRef] = useState(PRESETS[1].secretRef);
  const [operation, setOperation] = useState("read");
  const [deliveryMode, setDeliveryMode] = useState("proxy");
  const [action, setAction] = useState(PRESETS[1].action);
  const [bodyJson, setBodyJson] = useState(PRESETS[1].body);
  const [explainRes, setExplainRes] = useState<ExplainResponse | null>(null);
  const [explainErr, setExplainErr] = useState<string | null>(null);
  const [explaining, setExplaining] = useState(false);

  const [lintYaml, setLintYaml] = useState("");
  const [lintRes, setLintRes] = useState<{ valid: boolean; errors: string[] } | null>(null);
  const [linting, setLinting] = useState(false);

  async function loadPolicies() {
    try {
      setPolicies(await client.listPolicies());
    } catch {
      // RBAC caller may only have explain permissions
    }
  }

  useEffect(() => {
    void loadPolicies();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function handleReload() {
    setReloading(true);
    setReloadBanner(null);
    try {
      const res = await client.reloadPolicies();
      setReloadBanner({
        tone: res.warnings.length > 0 ? "warn" : "allow",
        text: `Loaded ${res.files_loaded} policy file${res.files_loaded === 1 ? "" : "s"}${
          res.warnings.length > 0 ? ` (${res.warnings.length} lint warning(s))` : " — zero lint issues"
        }.`,
      });
      await Promise.all([loadPolicies(), onStatsChanged()]);
    } catch (err) {
      setReloadBanner({
        tone: "deny",
        text: err instanceof Error ? err.message : "Policy reload failed",
      });
    } finally {
      setReloading(false);
    }
  }

  async function runExplain(overrides?: Partial<ExplainPreset>) {
    setExplaining(true);
    setExplainErr(null);

    const pid = (overrides?.principalId ?? principalId).trim();
    const ptype = overrides?.principalType ?? principalType;
    const sref = (overrides?.secretRef ?? secretRef).trim();
    const act = (overrides?.action ?? action).trim();
    const bstr = overrides?.body ?? bodyJson;

    const attributes: Record<string, string> = {};
    for (const line of attrsRaw.split("\n")) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const idx = trimmed.indexOf("=");
      if (idx > 0) {
        attributes[trimmed.slice(0, idx).trim()] = trimmed.slice(idx + 1).trim();
      }
    }

    let parsedBody: unknown = undefined;
    if (bstr.trim()) {
      try {
        parsedBody = JSON.parse(bstr);
      } catch (err) {
        setExplainErr(`Invalid JSON body: ${err instanceof Error ? err.message : String(err)}`);
        setExplaining(false);
        return;
      }
    }

    try {
      const res = await client.explain({
        principal_id: pid,
        principal_type: ptype,
        attributes,
        secret_ref: sref,
        operation,
        delivery_mode: deliveryMode === "none" ? undefined : deliveryMode,
        action: act || undefined,
        body: parsedBody,
      });
      setExplainRes(res);
    } catch (err) {
      setExplainErr(err instanceof Error ? err.message : "Explain failed");
      setExplainRes(null);
    } finally {
      setExplaining(false);
    }
  }

  function handleExplainSubmit(e: FormEvent) {
    e.preventDefault();
    void runExplain();
  }

  function applyPreset(preset: ExplainPreset) {
    setPrincipalId(preset.principalId);
    setPrincipalType(preset.principalType);
    setSecretRef(preset.secretRef);
    setAction(preset.action);
    setBodyJson(preset.body);
    void runExplain(preset);
  }

  async function handleLint() {
    if (!lintYaml.trim()) return;
    setLinting(true);
    try {
      setLintRes(await client.lintPolicy(lintYaml));
    } catch (err) {
      setLintRes({ valid: false, errors: [err instanceof Error ? err.message : "Lint failed"] });
    } finally {
      setLinting(false);
    }
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Policies</h1>
          <p className="page-subtitle">
            See which YAML rules are loaded, dry-run a request, or lint a draft.
          </p>
        </div>
        <div className="page-actions">
          <Tooltip
            label={
              canWritePolicies
                ? "Atomically reload YAML policies from KEYDEN_POLICY_DIR"
                : "Requires policies:write permission"
            }
          >
            <span>
              <button
                type="button"
                className="btn"
                onClick={() => void handleReload()}
                disabled={reloading || !canWritePolicies}
              >
                <RefreshCw size={13} className={reloading ? "spin" : undefined} />
                {reloading ? "Reloading…" : "Hot-Reload Policies"}
              </button>
            </span>
          </Tooltip>
        </div>
      </div>

      {reloadBanner && (
        <div className={`banner banner-${reloadBanner.tone}`}>
          <CheckCircle2 size={15} />
          <span>{reloadBanner.text}</span>
        </div>
      )}

      <Tabs value={tab} onValueChange={(v) => setTab(v as PolicyTab)} className="stack-md" style={{ gap: 20 }}>
        <TabsList aria-label="Policy views">
          <TabsTrigger value="files">
            Loaded policies
            {policies && <span className="page-tab-count">{policies.data.length}</span>}
          </TabsTrigger>
          <TabsTrigger value="explain">Explain simulator</TabsTrigger>
          <TabsTrigger value="lint">YAML linter</TabsTrigger>
        </TabsList>

        <TabsContent value="files">
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Policy directory</h2>
                <p className="card-desc mono">{policies?.policy_dir ?? "KEYDEN_POLICY_DIR"}</p>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => setTab("explain")}>
                <Play size={12} /> Open Simulator
              </button>
            </div>

            {!policies || policies.data.length === 0 ? (
              <EmptyState
                title="No policy files loaded."
                description="Default deny stays on until a YAML policy is loaded."
              />
            ) : (
              <div className="table-wrap">
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Policy file</th>
                      <th>Version</th>
                      <th className="text-right">Rules</th>
                    </tr>
                  </thead>
                  <tbody>
                    {policies.data.map((p) => (
                      <tr key={p.name}>
                        <td className="cell-primary">{p.name}</td>
                        <td className="mono tabular">v{p.policy_version}</td>
                        <td className="mono tabular text-right">{p.rules}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </TabsContent>

        <TabsContent value="explain">
          <div className="split-2">
            <form className="card" onSubmit={handleExplainSubmit}>
              <div className="card-header">
                <div>
                  <h2 className="card-title">Request parameters</h2>
                  <p className="card-desc">Evaluate any HTTP or MCP action against live policies.</p>
                </div>
                <button type="submit" className="btn btn-primary btn-sm" disabled={explaining}>
                  <Play size={12} /> {explaining ? "Running…" : "Explain"}
                </button>
              </div>

              <div className="card-body stack-md">
                <div className="chip-row">
                  {PRESETS.map((p) => (
                    <button
                      key={p.label}
                      type="button"
                      className="chip"
                      onClick={() => applyPreset(p)}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label>Principal ID</label>
                    <input className="input mono" value={principalId} onChange={(e) => setPrincipalId(e.target.value)} />
                  </div>
                  <div className="field">
                    <label>Principal type</label>
                    <SelectField
                      value={principalType}
                      onValueChange={(v) => setPrincipalType(v as "agent" | "workload" | "human")}
                      options={PRINCIPAL_TYPE_OPTIONS}
                      ariaLabel="Principal type"
                    />
                  </div>
                </div>

                <div className="form-grid-2">
                  <div className="field">
                    <label>Secret ref</label>
                    <input className="input mono" value={secretRef} onChange={(e) => setSecretRef(e.target.value)} />
                  </div>
                  <div className="field">
                    <label>Delivery / Operation</label>
                    <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8 }}>
                      <SelectField
                        value={deliveryMode}
                        onValueChange={setDeliveryMode}
                        options={DELIVERY_MODE_OPTIONS}
                        ariaLabel="Delivery mode"
                      />
                      <SelectField
                        value={operation}
                        onValueChange={setOperation}
                        options={OPERATION_OPTIONS}
                        ariaLabel="Operation"
                      />
                    </div>
                  </div>
                </div>

                <div className="field">
                  <label>
                    Action (<span className="mono">METHOD host/path</span> or <span className="mono">MCP host/tool</span>)
                  </label>
                  <input
                    className="input mono"
                    placeholder="MCP mcp.stripe.internal/refund_charge"
                    value={action}
                    onChange={(e) => setAction(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label>
                    Principal attributes (one <span className="mono">key=value</span> per line)
                  </label>
                  <textarea
                    className="textarea"
                    style={{ minHeight: 54 }}
                    value={attrsRaw}
                    onChange={(e) => setAttrsRaw(e.target.value)}
                  />
                </div>

                <div className="field">
                  <label>
                    JSON body / MCP arguments (<span className="mono">when.body</span>)
                  </label>
                  <textarea
                    className="textarea"
                    style={{ minHeight: 112 }}
                    value={bodyJson}
                    onChange={(e) => setBodyJson(e.target.value)}
                  />
                </div>
              </div>
            </form>

            <section className="card">
              <div className="card-header">
                <div>
                  <h2 className="card-title">Rule trace</h2>
                  <p className="card-desc">Precedence: deny &gt; require_approval &gt; allow &gt; default-deny.</p>
                </div>
              </div>
              <div className="card-body stack-md">
                {explainErr && (
                  <div className="banner banner-deny">
                    <AlertCircle size={15} />
                    <span>{explainErr}</span>
                  </div>
                )}

                {!explainRes ? (
                  <EmptyState
                    title="No decision yet."
                    description="Pick a preset or run Explain to see which rule matched."
                  />
                ) : (
                  <>
                    <div
                      className={`banner banner-${decisionTone(explainRes.decision.kind)}`}
                      style={{ justifyContent: "space-between", flexWrap: "wrap" }}
                    >
                      <div>
                        <strong className="mono" style={{ marginRight: 8 }}>
                          {explainRes.decision.kind}
                        </strong>
                        <span>{explainRes.decision.reason}</span>
                      </div>
                      {explainRes.decision.matched_rule && (
                        <span className="mono-pill">{explainRes.decision.matched_rule}</span>
                      )}
                    </div>

                    <div className="stack-sm">
                      {(explainRes.rules ?? []).map((t, i) => (
                        <div
                          key={`${t.policy_file}-${t.rule}-${i}`}
                          className={`trace-item ${t.matched ? "trace-item-matched" : ""}`}
                        >
                          <div className="row-between">
                            <div className="row-gap">
                              {t.matched ? (
                                <CheckCircle2 size={14} color="var(--allow-fg)" />
                              ) : (
                                <XCircle size={14} color="var(--ink-muted)" />
                              )}
                              <span style={{ fontWeight: 600, fontSize: 13 }}>{t.rule}</span>
                              <span className="mono text-muted" style={{ fontSize: 11 }}>
                                ({t.policy_file})
                              </span>
                            </div>
                            <Badge tone={decisionTone(t.effect)}>{t.effect}</Badge>
                          </div>
                          <div className="trace-reason">{t.reason}</div>
                        </div>
                      ))}
                    </div>
                  </>
                )}
              </div>
            </section>
          </div>
        </TabsContent>

        <TabsContent value="lint">
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Policy YAML linter</h2>
                <p className="card-desc">
                  Validate draft policies (including <span className="mono">when.body</span> and{" "}
                  <span className="mono">MCP</span> actions) before committing.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={linting || !lintYaml.trim()}
                onClick={() => void handleLint()}
              >
                <FileCode2 size={13} /> {linting ? "Linting…" : "Lint YAML"}
              </button>
            </div>
            <div className="card-body stack-md">
              <textarea
                className="textarea"
                style={{ minHeight: 220 }}
                placeholder="Paste a policyVersion: 1 YAML document to validate…"
                value={lintYaml}
                onChange={(e) => setLintYaml(e.target.value)}
              />
              {lintRes && (
                <div className={`banner banner-${lintRes.valid ? "allow" : "deny"}`}>
                  {lintRes.valid ? <CheckCircle2 size={15} /> : <AlertCircle size={15} />}
                  <span>
                    {lintRes.valid ? "Valid policy — zero lint errors." : lintRes.errors.join(" · ")}
                  </span>
                </div>
              )}
            </div>
          </section>
        </TabsContent>
      </Tabs>
    </>
  );
}
