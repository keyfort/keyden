import { useState, type FormEvent } from "react";
import { ShieldCheck, KeyRound, AlertCircle, Lock, FileCheck2, Cpu } from "lucide-react";
import { KeydenClient, type AdminSession } from "../api/client";
import { BrandLockup } from "./BrandLockup";
import { KeydenMark } from "./KeydenMark";
import { Tabs, TabsList, TabsTrigger } from "./ui/tabs";

interface SignInScreenProps {
  onAuthenticated: (session: AdminSession) => void;
}

export function SignInScreen({ onAuthenticated }: SignInScreenProps) {
  const [mode, setMode] = useState<"admin_token" | "bearer_jwt">("admin_token");
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError("Enter a token to continue.");
      return;
    }
    setBusy(true);
    setError(null);
    const session: AdminSession = { mode, secret: trimmed };
    try {
      const client = new KeydenClient(session);
      await client.getStats();
      onAuthenticated(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="signin-split">
      <div className="signin-brand-pane">
        <BrandLockup size="lg" subtitle="Credential Firewall" inverted />

        <div className="signin-brand-copy">
          <span className="signin-eyebrow">Zero-Trust Credential Boundary</span>
          <h2 className="signin-heading">Agents execute actions. They never hold raw secrets.</h2>
          <p className="signin-lead">
            Review traffic, resolve approvals, and verify receipts from one console.
          </p>

          <div className="signin-points">
            <div className="signin-point">
              <Lock size={15} color="#D8ED92" style={{ marginTop: 2, flexShrink: 0 }} />
              <div>
                <strong>Credentials stay on the broker.</strong> They attach at egress and are stripped from responses.
              </div>
            </div>
            <div className="signin-point">
              <Cpu size={15} color="#D8ED92" style={{ marginTop: 2, flexShrink: 0 }} />
              <div>
                <strong>MCP calls are firewalled.</strong> Tools, arguments, and schemas are checked before they leave.
              </div>
            </div>
            <div className="signin-point">
              <FileCheck2 size={15} color="#D8ED92" style={{ marginTop: 2, flexShrink: 0 }} />
              <div>
                <strong>Every decision is provable.</strong> Audit events are hash-chained, and receipts verify offline.
              </div>
            </div>
          </div>
        </div>

        <div className="signin-foot-meta">
          <span>FAIL-CLOSED DEFAULT-DENY</span>
          <span>·</span>
          <span>ZERO-SECRET STORAGE</span>
        </div>
      </div>

      <div className="signin-form-pane">
        <form className="signin-card" onSubmit={handleSubmit}>
          <div className="signin-card-brand">
            <span className="brand-mark" aria-hidden="true">
              <KeydenMark />
            </span>
            <div>
              <h1 className="signin-card-title">Sign in to Keyden</h1>
              <p className="card-desc">Authenticate with an operator JWT or admin token.</p>
            </div>
          </div>

          <Tabs
            value={mode}
            onValueChange={(v) => {
              setMode(v as "admin_token" | "bearer_jwt");
              setError(null);
            }}
          >
            <TabsList variant="segmented" style={{ width: "100%" }}>
              <TabsTrigger variant="segmented" value="admin_token" style={{ flex: 1 }}>
                X-Admin-Token
              </TabsTrigger>
              <TabsTrigger variant="segmented" value="bearer_jwt" style={{ flex: 1 }}>
                OIDC / RBAC JWT
              </TabsTrigger>
            </TabsList>
          </Tabs>

          <div className="field">
            <label htmlFor="keyden-token-input">
              {mode === "admin_token" ? "Admin Token (KEYDEN_ADMIN_TOKEN)" : "Operator Bearer JWT"}
            </label>
            <input
              id="keyden-token-input"
              type="password"
              className="input mono"
              autoFocus
              autoComplete="off"
              placeholder={mode === "admin_token" ? "Paste X-Admin-Token…" : "eyJhbGciOiJFZERTQS…"}
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>

          {error && (
            <div className="banner banner-deny">
              <AlertCircle size={15} />
              <span>{error}</span>
            </div>
          )}

          <button type="submit" className="btn btn-primary" disabled={busy} style={{ height: 36 }}>
            <KeyRound size={14} />
            {busy ? "Verifying credentials…" : "Sign in"}
          </button>

          <div className="row-gap text-muted" style={{ fontSize: 11.5 }}>
            <ShieldCheck size={14} style={{ flexShrink: 0 }} />
            <span>Stored in sessionStorage only — cleared when this tab closes.</span>
          </div>
        </form>
      </div>
    </div>
  );
}
