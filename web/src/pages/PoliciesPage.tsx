import { useEffect, useState, type FormEvent } from "react";
import { RefreshCw, Play, CheckCircle2, XCircle, AlertCircle, FileCode2 } from "lucide-react";
import type { ExplainResponse, KeydenClient, PolicyListResponse } from "../api/client";
import { Badge, decisionTone } from "../components/Badge";

interface PoliciesPageProps {
  client: KeydenClient;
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

export function PoliciesPage({ client, onStatsChanged }: PoliciesPageProps) {
  const [tab, setTab] = useState<PolicyTab>("files");
  const [policies, setPolicies] = useState<PolicyListResponse | null>(null);
  const [reloading, setReloading] = useState(false);
  const [reloadBanner, setReloadBanner] = useState<{ tone: "allow" | "warn" | "deny"; text: string } | null>(null);

  // Explain simulator state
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

  // Inline YAML linter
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
        delivery_mode: deliveryMode || undefined,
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
            Manage declarative YAML rules, dry-run actions with payload predicates, and lint drafts.
          </p>
        </div>
        <div className="page-actions">
          <button type="button" className="btn" onClick={() => void handleReload()} disabled={reloading}>
            <RefreshCw size={13} className={reloading ? "spin" : undefined} />
            {reloading ? "Reloading…" : "Hot-Reload Policies"}
          </button>
        </div>
      </div>

      <div className="page-tabs" role="tablist" aria-label="Policy views">
        <button
          type="button"
          role="tab"
          aria-selected={tab === "files"}
          className={`page-tab ${tab === "files" ? "active" : ""}`}
          onClick={() => setTab("files")}
        >
          Loaded policies
          {policies && <span className="page-tab-count">{policies.data.length}</span>}
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "explain"}
          className={`page-tab ${tab === "explain" ? "active" : ""}`}
          onClick={() => setTab("explain")}
        >
          Explain simulator
        </button>
        <button
          type="button"
          role="tab"
          aria-selected={tab === "lint"}
          className={`page-tab ${tab === "lint" ? "active" : ""}`}
          onClick={() => setTab("lint")}
        >
          YAML linter
        </button>
      </div>

      {reloadBanner && (
        <div className={`banner banner-${reloadBanner.tone}`}>
          <CheckCircle2 size={15} />
          <span>{reloadBanner.text}</span>
        </div>
      )}

      {tab === "files" && (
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
            <div className="empty-state">No YAML policy files loaded (fail-closed default-deny active).</div>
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
      )}

      {tab === "explain" && (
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
                  <select
                    className="select"
                    value={principalType}
                    onChange={(e) => setPrincipalType(e.target.value as "agent" | "workload" | "human")}
                  >
                    <option value="agent">agent</option>
                    <option value="workload">workload</option>
                    <option value="human">human</option>
                  </select>
                </div>
              </div>

              <div className="form-grid-2">
                <div className="field">
                  <label>Secret ref</label>
                  <input className="input mono" value={secretRef} onChange={(e) => setSecretRef(e.target.value)} />
                </div>
                <div className="field">
                  <label>Delivery / Operation</label>
                  <div style={{ display: "flex", gap: 8 }}>
                    <select className="select" value={deliveryMode} onChange={(e) => setDeliveryMode(e.target.value)}>
                      <option value="proxy">proxy</option>
                      <option value="inject">inject</option>
                      <option value="">none (list)</option>
                    </select>
                    <select className="select" value={operation} onChange={(e) => setOperation(e.target.value)}>
                      <option value="read">read</option>
                      <option value="list">list</option>
                    </select>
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
                <div className="empty-state">
                  Select a preset or run <strong>Explain</strong> to trace each rule and{" "}
                  <span className="mono">when.body</span> predicate.
                </div>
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
      )}

      {tab === "lint" && (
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
      )}
    </>
  );
}
