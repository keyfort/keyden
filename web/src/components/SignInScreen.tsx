import { useEffect, useState, type FormEvent } from "react";
import { AlertCircle, Cpu, FileCheck2, Lock } from "lucide-react";
import { KeydenClient, sessionFor, type AdminSession } from "../api/client";
import { BrandLockup } from "./BrandLockup";
import { CopyButton } from "./CopyButton";
import { KeydenMark } from "./KeydenMark";

interface SignInScreenProps {
  /** A `keyden ui` link is being redeemed. */
  busy: boolean;
  /** Why the person is seeing this screen, when it is not their first visit. */
  notice: string | null;
  onAuthenticated: (session: AdminSession) => void;
}

export function SignInScreen({ busy: redeeming, notice, onAuthenticated }: SignInScreenProps) {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [local, setLocal] = useState<boolean | null>(null);
  const [useToken, setUseToken] = useState(false);

  useEffect(() => {
    fetch("/readyz")
      .then((res) => res.json())
      .then((ready: { local?: boolean }) => setLocal(Boolean(ready.local)))
      .catch(() => setLocal(false));
  }, []);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    const trimmed = token.trim();
    if (!trimmed) {
      setError("Enter a token to continue.");
      return;
    }
    setBusy(true);
    setError(null);
    const session = sessionFor(trimmed);
    try {
      await new KeydenClient(session).getStats();
      onAuthenticated(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Sign-in failed");
    } finally {
      setBusy(false);
    }
  }

  const showToken = local === false || useToken;
  const message = error ?? notice;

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
              <p className="card-desc">
                {redeeming
                  ? "Signing you in…"
                  : showToken
                    ? "Use an operator token or your admin token."
                    : "Run this in a terminal on this computer. It opens the console signed in."}
              </p>
            </div>
          </div>

          {message && !redeeming && (
            <div className="banner banner-deny" role="alert">
              <AlertCircle size={15} />
              <span>{message}</span>
            </div>
          )}

          {!redeeming && local && !useToken && (
            <>
              <div className="signin-command mono">
                <span>keyden ui</span>
                <CopyButton value="keyden ui" label="Copy command" />
              </div>
              <button type="button" className="btn btn-ghost btn-sm" onClick={() => setUseToken(true)}>
                Use a token instead
              </button>
            </>
          )}

          {!redeeming && showToken && (
            <>
              <div className="field">
                <label htmlFor="keyden-token-input">Token</label>
                <input
                  id="keyden-token-input"
                  type="password"
                  className="input mono"
                  autoFocus
                  autoComplete="off"
                  value={token}
                  onChange={(e) => setToken(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={busy} style={{ height: 36 }}>
                {busy ? "Signing in…" : "Sign in"}
              </button>
              <p className="card-desc" style={{ margin: 0 }}>
                Kept in this tab only and cleared when you close it.
              </p>
            </>
          )}
        </form>
      </div>
    </div>
  );
}
