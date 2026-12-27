import { useEffect, useState, type FormEvent } from "react";
import { ShieldCheck, ShieldAlert, Search, FileCheck2, X, Download } from "lucide-react";
import type { AuditEvent, AuditVerifyResponse, KeydenClient } from "../api/client";
import { verifyKeydenReceipt, type ReceiptVerifyResult } from "../lib/receipt";
import { AuditEventSheet } from "../components/AuditEventSheet";
import { Badge, decisionTone, formatShortTime } from "../components/Badge";
import { CopyButton } from "../components/CopyButton";
import { EmptyState } from "../components/ui/empty-state";
import { ErrorState, TableSkeleton } from "../components/ui/list-state";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "../components/ui/tabs";
import { Tooltip } from "../components/ui/tooltip";

interface AuditPageProps {
  client: KeydenClient;
  initialDsl?: string;
}

interface ParsedDsl {
  event?: string;
  principal_id?: string;
  session_id?: string;
  decision?: string;
  outcome?: string;
  since?: string;
}

function parseSearchDsl(raw: string): ParsedDsl {
  const out: ParsedDsl = {};
  for (const token of raw.trim().split(/\s+/).filter(Boolean)) {
    const idx = token.indexOf(":");
    if (idx <= 0) {
      if (!out.event) out.event = token;
      continue;
    }
    const key = token.slice(0, idx).toLowerCase();
    const val = token.slice(idx + 1);
    if (!val) continue;
    if (key === "event" || key === "e") out.event = val;
    else if (key === "principal" || key === "principal_id" || key === "p") out.principal_id = val;
    else if (key === "session" || key === "session_id") out.session_id = val;
    else if (key === "decision" || key === "d") out.decision = val;
    else if (key === "outcome" || key === "o") out.outcome = val;
    else if (key === "since" || key === "s") out.since = val;
  }
  return out;
}

const DSL_PRESETS: { label: string; query: string }[] = [
  { label: "All", query: "" },
  { label: "decision:allow", query: "decision:allow" },
  { label: "decision:deny", query: "decision:deny" },
  { label: "decision:approval", query: "decision:approval" },
  { label: "Unknown outcome", query: "outcome:unknown" },
  { label: "event:secret.proxy", query: "event:secret.proxy" },
  { label: "event:mcp.schema_drift", query: "event:mcp.schema_drift" },
  { label: "since:1h", query: "since:1h" },
];

export function AuditPage({ client, initialDsl = "" }: AuditPageProps) {
  const [activeTab, setActiveTab] = useState<"log" | "receipt">("log");
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [hasMore, setHasMore] = useState(false);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<AuditEvent | null>(null);

  const [dsl, setDsl] = useState(initialDsl);

  const [chainResult, setChainResult] = useState<AuditVerifyResponse | null>(null);
  const [verifyingChain, setVerifyingChain] = useState(false);

  const [receiptInput, setReceiptInput] = useState("");
  const [receiptResult, setReceiptResult] = useState<ReceiptVerifyResult | null>(null);
  const [verifyingReceipt, setVerifyingReceipt] = useState(false);

  async function load(append = false, overrideDsl?: string) {
    setLoading(true);
    setError(null);
    const parsed = parseSearchDsl(overrideDsl ?? dsl);
    try {
      const res = await client.listAudit({
        ...parsed,
        limit: 50,
        starting_after: append ? nextCursor ?? undefined : undefined,
      });
      setEvents((prev) => (append ? [...prev, ...res.data] : res.data));
      setHasMore(res.has_more);
      setNextCursor(res.next_cursor ?? null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load audit log");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    setDsl(initialDsl);
    void load(false, initialDsl);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initialDsl]);

  function applyPreset(query: string) {
    setDsl(query);
    void load(false, query);
  }

  function handleDslSubmit(e: FormEvent) {
    e.preventDefault();
    void load(false, dsl);
  }

  async function handleVerifyChain() {
    setVerifyingChain(true);
    try {
      setChainResult(await client.verifyAudit());
    } catch (err) {
      setChainResult({
        object: "audit_verification",
        valid: false,
        error: err instanceof Error ? err.message : "Verification failed",
      });
    } finally {
      setVerifyingChain(false);
    }
  }

  async function handleVerifyReceipt() {
    if (!receiptInput.trim()) return;
    setVerifyingReceipt(true);
    try {
      const jwks = await client.getJwks();
      setReceiptResult(await verifyKeydenReceipt(receiptInput, jwks));
    } catch (err) {
      setReceiptResult({
        valid: false,
        reason: err instanceof Error ? err.message : "Failed to verify receipt",
      });
    } finally {
      setVerifyingReceipt(false);
    }
  }

  function exportAudit(format: "ndjson" | "csv") {
    if (events.length === 0) return;
    let content = "";
    let mime = "application/x-ndjson";
    if (format === "ndjson") {
      content = events.map((ev) => JSON.stringify(ev)).join("\n") + "\n";
    } else {
      mime = "text/csv;charset=utf-8";
      const header = ["ts", "event", "decision", "outcome", "principal_id", "secret_ref", "matched_rule", "request_id", "prev_hash", "hash"];
      const esc = (v: unknown) => {
        const s = v == null ? "" : String(v);
        return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
      };
      const rows = events.map((ev) =>
        [
          ev.ts,
          ev.event,
          ev.decision ?? ev.extra?.decision ?? "",
          ev.extra?.outcome ?? "",
          ev.principal_id ?? "",
          ev.secret_ref ?? ev.extra?.secret_ref ?? "",
          ev.matched_rule ?? "",
          ev.request_id ?? "",
          ev.prev_hash ?? "",
          ev.hash ?? "",
        ]
          .map(esc)
          .join(","),
      );
      content = [header.join(","), ...rows].join("\n") + "\n";
    }
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `keyden-audit-${new Date().toISOString().slice(0, 19).replace(/:/g, "-")}.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <>
      <div className="page-header">
        <div>
          <h1 className="page-title">Audit &amp; Receipts</h1>
          <p className="page-subtitle">
            Search the hash-chained event log, or verify a receipt offline.
          </p>
        </div>
        {activeTab === "log" && (
          <div className="page-actions">
            {chainResult && (
              <Badge tone={chainResult.valid ? "allow" : "deny"}>
                {chainResult.valid
                  ? `Chain intact (${chainResult.events ?? 0})`
                  : "Chain integrity failed"}
              </Badge>
            )}
            <Tooltip label="Export loaded events as hash-chained NDJSON">
              <span>
                <button
                  type="button"
                  className="btn"
                  disabled={events.length === 0}
                  onClick={() => exportAudit("ndjson")}
                >
                  <Download size={13} /> NDJSON
                </button>
              </span>
            </Tooltip>
            <Tooltip label="Export loaded events as CSV for compliance evidence">
              <span>
                <button
                  type="button"
                  className="btn"
                  disabled={events.length === 0}
                  onClick={() => exportAudit("csv")}
                >
                  <Download size={13} /> CSV
                </button>
              </span>
            </Tooltip>
            <button
              type="button"
              className="btn"
              onClick={() => void handleVerifyChain()}
              disabled={verifyingChain}
            >
              <ShieldCheck size={14} />
              {verifyingChain ? "Checking…" : "Verify Hash Chain"}
            </button>
          </div>
        )}
      </div>

      <Tabs
        value={activeTab}
        onValueChange={(v) => setActiveTab(v as "log" | "receipt")}
        className="stack-md"
        style={{ gap: 20 }}
      >
        <TabsList aria-label="Audit views">
          <TabsTrigger value="log">Audit log</TabsTrigger>
          <TabsTrigger value="receipt">Verify receipt</TabsTrigger>
        </TabsList>

        <TabsContent value="log">
          <section className="card">
            <div className="card-body stack-sm" style={{ borderBottom: "1px solid var(--border-hairline)", gap: 10 }}>
              {chainResult && (
                <div className={`banner banner-${chainResult.valid ? "allow" : "deny"}`}>
                  {chainResult.valid ? <ShieldCheck size={15} /> : <ShieldAlert size={15} />}
                  <span>
                    {chainResult.valid
                      ? `Hash chain intact — verified ${chainResult.events ?? 0} linked events.`
                      : `Hash chain verification FAILED: ${chainResult.error ?? "tamper detected"}`}
                  </span>
                </div>
              )}

              <form className="dsl-bar" onSubmit={handleDslSubmit}>
                <Search size={14} color="var(--ink-muted)" />
                <input
                  className="dsl-input"
                  placeholder="Filter with event: principal: decision: outcome: since: (e.g. decision:deny since:1h)"
                  value={dsl}
                  onChange={(e) => setDsl(e.target.value)}
                />
                {dsl && (
                  <button
                    type="button"
                    className="btn-icon"
                    aria-label="Clear query"
                    onClick={() => applyPreset("")}
                  >
                    <X size={13} />
                  </button>
                )}
                <button type="submit" className="btn btn-primary btn-sm" disabled={loading}>
                  Query
                </button>
              </form>

              <div className="chip-row">
                {DSL_PRESETS.map((p) => (
                  <button
                    key={p.label}
                    type="button"
                    className={`chip ${dsl.trim() === p.query ? "active" : ""}`}
                    onClick={() => applyPreset(p.query)}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </div>

            {error ? (
              <ErrorState
                title="Could not load the audit log"
                message={error}
                onRetry={() => void load(false)}
                retrying={loading}
              />
            ) : loading && events.length === 0 ? (
              <TableSkeleton columns={6} label="Loading audit events" />
            ) : events.length === 0 ? (
              <EmptyState
                title={dsl.trim() ? "No events match." : "No audit events yet."}
                description={
                  dsl.trim()
                    ? "Clear the query or try a broader filter."
                    : "Events appear here after the broker evaluates a request."
                }
                action={
                  dsl.trim() ? (
                    <button type="button" className="btn btn-sm" onClick={() => applyPreset("")}>
                      Clear query
                    </button>
                  ) : undefined
                }
              />
            ) : (
              <>
                <div className="table-wrap">
                  <table className="data-table">
                    <thead>
                      <tr>
                        <th>Timestamp</th>
                        <th>Event</th>
                        <th>Decision</th>
                        <th>Principal</th>
                        <th>Target</th>
                        <th>Rule</th>
                      </tr>
                    </thead>
                    <tbody>
                      {events.map((ev, idx) => {
                        const effectiveDecision = ev.decision ?? ev.extra?.decision ?? null;
                        const effectiveTarget = ev.extra?.mcp_target
                          ? `${ev.extra.mcp_method ?? "MCP"} ${ev.extra.mcp_target}`
                          : ev.extra?.method && ev.extra?.path
                            ? `${ev.extra.method} ${ev.extra.service ?? ""}${ev.extra.path}`
                            : ev.secret_ref ?? ev.extra?.secret_ref ?? ev.extra?.service ?? "—";
                        return (
                            <tr
                            key={ev.hash ?? `${ev.ts}-${idx}`}
                            className="clickable"
                            tabIndex={0}
                            role="button"
                            aria-label={`Open audit event ${ev.event}`}
                            onClick={() => setSelected(ev)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                setSelected(ev);
                              }
                            }}
                          >
                            <td className="mono tabular" style={{ whiteSpace: "nowrap" }}>
                              {formatShortTime(ev.ts)}
                            </td>
                            <td className="mono text-primary">{ev.event}</td>
                            <td>
                              <span className="row-gap">
                                {effectiveDecision ? (
                                  <Badge tone={decisionTone(effectiveDecision)}>{effectiveDecision}</Badge>
                                ) : (
                                  "—"
                                )}
                                {ev.extra?.outcome === "unknown" && (
                                  <Badge tone="warn">outcome unknown</Badge>
                                )}
                              </span>
                            </td>
                            <td className="mono truncate" style={{ maxWidth: 220 }}>
                              {ev.principal_id ?? "—"}
                            </td>
                            <td className="mono truncate" style={{ maxWidth: 260 }}>
                              {effectiveTarget}
                            </td>
                            <td className="mono">{ev.matched_rule ?? "—"}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
                {hasMore && (
                  <div style={{ padding: 14, textAlign: "center", borderTop: "1px solid var(--border-hairline)" }}>
                    <button type="button" className="btn btn-sm" onClick={() => void load(true)} disabled={loading}>
                      {loading ? "Loading…" : "Load older events"}
                    </button>
                  </div>
                )}
              </>
            )}
          </section>
        </TabsContent>

        <TabsContent value="receipt">
          <section className="card">
            <div className="card-header">
              <div>
                <h2 className="card-title">Offline Ed25519 receipt verifier</h2>
                <p className="card-desc">
                  Verify any <span className="mono">X-Keyden-Receipt</span> compact JWS locally via Web Crypto against{" "}
                  <span className="mono">/.well-known/jwks.json</span>.
                </p>
              </div>
              <button
                type="button"
                className="btn btn-primary btn-sm"
                disabled={verifyingReceipt || !receiptInput.trim()}
                onClick={() => void handleVerifyReceipt()}
              >
                <FileCheck2 size={13} />
                {verifyingReceipt ? "Verifying…" : "Verify Signature"}
              </button>
            </div>

            <div className="card-body stack-md">
              <textarea
                className="textarea"
                style={{ minHeight: 120 }}
                placeholder="Paste any X-Keyden-Receipt compact JWS (eyJhbGciOiJFZERTQS…)…"
                value={receiptInput}
                onChange={(e) => setReceiptInput(e.target.value)}
              />
              {receiptResult && (
                <>
                  <div className={`banner banner-${receiptResult.valid ? "allow" : "deny"} mono`}>
                    {receiptResult.valid ? <ShieldCheck size={16} /> : <ShieldAlert size={16} />}
                    <span>{receiptResult.reason}</span>
                  </div>
                  {receiptResult.payload && (
                    <div>
                      <div className="row-between" style={{ marginBottom: 8 }}>
                        <h3 className="card-title">Verified receipt claims</h3>
                        <CopyButton
                          value={JSON.stringify(receiptResult.payload, null, 2)}
                          label="Copy verified payload"
                        />
                      </div>
                      <pre className="code-block">{JSON.stringify(receiptResult.payload, null, 2)}</pre>
                    </div>
                  )}
                </>
              )}
            </div>
          </section>
        </TabsContent>
      </Tabs>

      <AuditEventSheet event={selected} onClose={() => setSelected(null)} />
    </>
  );
}
