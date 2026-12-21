// Offline Ed25519 X-Keyden-Receipt JWS verifier using browser Web Crypto API.
// Enforces the same anti-confusion invariants as `keyden receipt verify`:
//   - typ === "keyden-receipt"
//   - aud === "keyden-receipt"
//   - alg === "EdDSA"
//   - Ed25519 signature verified against matching kid in /.well-known/jwks.json

import type { JwksResponse } from "../api/client";

export interface ReceiptVerifyResult {
  valid: boolean;
  reason: string;
  header?: Record<string, unknown>;
  payload?: Record<string, unknown>;
  kid?: string;
}

function base64UrlToBytes(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((input.length + 3) % 4);
  const bin = atob(padded);
  const buf = new ArrayBuffer(bin.length);
  const bytes = new Uint8Array(buf);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function decodeJsonPart(part: string): Record<string, unknown> {
  const text = new TextDecoder().decode(base64UrlToBytes(part));
  return JSON.parse(text) as Record<string, unknown>;
}

export async function verifyKeydenReceipt(
  rawJws: string,
  jwks: JwksResponse,
): Promise<ReceiptVerifyResult> {
  const trimmed = rawJws.trim();
  const parts = trimmed.split(".");
  if (parts.length !== 3) {
    return { valid: false, reason: "Invalid compact JWS format (expected 3 dot-separated segments)." };
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = decodeJsonPart(parts[0]);
    payload = decodeJsonPart(parts[1]);
  } catch {
    return { valid: false, reason: "Failed to base64url/JSON decode JWS header or payload." };
  }

  if (header.alg !== "EdDSA") {
    return { valid: false, reason: `Unsupported JWS alg '${String(header.alg)}' (expected EdDSA).`, header, payload };
  }
  if (header.typ !== "keyden-receipt") {
    return {
      valid: false,
      reason: `Wrong JWS typ '${String(header.typ)}' — expected 'keyden-receipt' (bearer tokens are rejected).`,
      header,
      payload,
    };
  }
  if (payload.aud !== "keyden-receipt") {
    return {
      valid: false,
      reason: `Wrong audience '${String(payload.aud)}' — expected 'keyden-receipt'.`,
      header,
      payload,
    };
  }

  const kid = typeof header.kid === "string" ? header.kid : undefined;
  const candidate = jwks.keys.find(
    (k) => k.kty === "OKP" && k.crv === "Ed25519" && (!kid || k.kid === kid),
  );
  if (!candidate) {
    return {
      valid: false,
      reason: `No matching Ed25519 key found in JWKS${kid ? ` for kid '${kid}'` : ""}.`,
      header,
      payload,
      kid,
    };
  }

  try {
    const key = await crypto.subtle.importKey(
      "jwk",
      { kty: "OKP", crv: "Ed25519", x: candidate.x, key_ops: ["verify"], ext: true },
      { name: "Ed25519" },
      false,
      ["verify"],
    );
    const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const signature = base64UrlToBytes(parts[2]);
    const ok = await crypto.subtle.verify("Ed25519", key, signature, signingInput);
    if (!ok) {
      return { valid: false, reason: "Ed25519 cryptographic signature verification FAILED.", header, payload, kid };
    }
    return {
      valid: true,
      reason: `Ed25519 signature verified against JWKS${kid ? ` (kid: ${kid})` : ""}.`,
      header,
      payload,
      kid,
    };
  } catch (err) {
    return {
      valid: false,
      reason: `Web Crypto Ed25519 verification error: ${err instanceof Error ? err.message : String(err)}`,
      header,
      payload,
      kid,
    };
  }
}
