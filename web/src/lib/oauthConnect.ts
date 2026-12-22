import type { KeydenClient, OAuthConnectionItem } from "../api/client";

const POPUP_FEATURES = "popup=yes,width=560,height=740";
const POLL_MS = 800;

export function oauthStatusTone(
  status: string,
): "allow" | "warn" | "deny" | "info" | "neutral" {
  if (status === "connected") return "allow";
  if (status === "needs_reconnect" || status === "needs_setup") return "warn";
  if (status === "error") return "deny";
  return "neutral";
}

export function oauthStatusLabel(status: string): string {
  switch (status) {
    case "connected":
      return "Connected";
    case "needs_reconnect":
      return "Sign in again";
    case "needs_setup":
      return "Needs setup";
    case "not_connected":
      return "Not connected";
    case "error":
      return "Error";
    default:
      return status;
  }
}

async function readConnection(
  client: KeydenClient,
  service: string,
): Promise<OAuthConnectionItem | null> {
  const listed = await client.listOAuthConnections();
  return listed.data.find((c) => c.service === service) ?? null;
}

function isOauthMessage(data: unknown, service: string): boolean {
  if (!data || typeof data !== "object") return false;
  const msg = data as { type?: unknown; service?: unknown };
  return msg.type === "keyden-oauth" && (msg.service === service || msg.service === undefined);
}

/** Open the provider consent window and wait until the service connects. */
export async function connectOAuthService(
  client: KeydenClient,
  service: string,
  onTick?: (row: OAuthConnectionItem | null) => void,
): Promise<OAuthConnectionItem | null> {
  const res = await client.oauthAuthorize(service);
  const popup = window.open(res.start_url || res.authorize_url, "keyden-oauth", POPUP_FEATURES);
  if (!popup) {
    throw new Error("Allow pop-ups for the console, then click Connect again.");
  }

  const deadline = Date.now() + Math.max(res.expires_in_secs, 60) * 1000;

  return await new Promise((resolve, reject) => {
    let settled = false;

    const finish = (row: OAuthConnectionItem | null) => {
      if (settled) return;
      settled = true;
      window.removeEventListener("message", onMessage);
      window.clearInterval(timer);
      try {
        if (!popup.closed) popup.close();
      } catch {
        /* popup may already be closed */
      }
      resolve(row);
    };

    const fail = (err: unknown) => {
      if (settled) return;
      settled = true;
      window.removeEventListener("message", onMessage);
      window.clearInterval(timer);
      reject(err instanceof Error ? err : new Error("OAuth connect failed"));
    };

    const tick = async () => {
      try {
        const row = await readConnection(client, service);
        onTick?.(row);
        if (row?.status === "connected") {
          finish(row);
          return;
        }
        if (popup.closed || Date.now() >= deadline) {
          finish(row);
        }
      } catch (err) {
        fail(err);
      }
    };

    const onMessage = (ev: MessageEvent) => {
      if (ev.origin !== window.location.origin) return;
      if (!isOauthMessage(ev.data, service)) return;
      void tick();
    };

    window.addEventListener("message", onMessage);
    const timer = window.setInterval(() => {
      void tick();
    }, POLL_MS);
    void tick();
  });
}
