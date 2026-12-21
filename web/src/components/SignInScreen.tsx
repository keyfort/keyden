import { useState, type FormEvent } from "react";
import { ShieldCheck, KeyRound, AlertCircle, Lock, FileCheck2, Cpu } from "lucide-react";
import { KeydenClient, type AdminSession } from "../api/client";
import { KeydenMark } from "./KeydenMark";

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
        <div className="row-gap" style={{ gap: 10 }}>
          <span className="brand-mark" style={{ width: 28, height: 28 }}>
            <KeydenMark width={16} height={16} />
          </span>
          <div>
            <span style={{ fontWeight: 600, fontSize: 15, letterSpacing: "-0.02em", display: "block" }}>
              Keyden
            </span>
            <span className="mono" style={{ fontSize: 10, letterSpacing: "0.08em", color: "#8FA196", textTransform: "uppercase" }}>
              Credential Firewall
            </span>
          </div>
        </div>

        <div className="signin-brand-copy">
          <span className="signin-eyebrow">Zero-Trust Credential Boundary</span>
          <h2 className="signin-heading">Agents execute actions. They never hold raw secrets.</h2>
          <p className="signin-lead">
            Inspect HTTP and MCP gateway traffic, resolve exact-request M-of-N approvals,
            simulate policy predicates, and verify Ed25519 receipts from a single binary.
          </p>

          <div className="signin-points">
            <div className="signin-point">
              <Lock size={15} color="#D8ED92" style={{ marginTop: 2, flexShrink: 0 }} />
              <div>
                <strong>Broker-side injection &amp; echo scrubbing</strong> — credentials attach at TLS egress and are stripped from responses.
              </div>
            </div>
            <div className="signin-point">
              <Cpu size={15} color="#D8ED92" style={{ marginTop: 2, flexShrink: 0 }} />
              <div>
                <strong>MCP Streamable HTTP firewall</strong> — typed JSON predicates, anti-smuggling checks, and TOFU schema pinning.
              </div>
            </div>
            <div className="signin-point">
              <FileCheck2 size={15} color="#D8ED92" style={{ marginTop: 2, flexShrink: 0 }} />
              <div>
                <strong>Cryptographic proof</strong> — SHA-256 hash-chained audit logs and offline Ed25519 action receipts.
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
          <div className="row-gap" style={{ gap: 10 }}>
            <span className="brand-mark">
              <KeydenMark width={14} height={14} />
            </span>
            <div>
              <h1 style={{ margin: 0, fontSize: 16.5, fontWeight: 600, letterSpacing: "-0.02em" }}>
                Sign in to Keyden
              </h1>
              <p className="card-desc">Authenticate with an operator JWT or admin token.</p>
            </div>
          </div>

          <div className="segmented" style={{ width: "100%" }}>
            <button
              type="button"
              className={`segmented-btn ${mode === "admin_token" ? "active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => {
                setMode("admin_token");
                setError(null);
              }}
            >
              X-Admin-Token
            </button>
            <button
              type="button"
              className={`segmented-btn ${mode === "bearer_jwt" ? "active" : ""}`}
              style={{ flex: 1 }}
              onClick={() => {
                setMode("bearer_jwt");
                setError(null);
              }}
            >
              OIDC / RBAC JWT
            </button>
          </div>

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
