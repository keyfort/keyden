import type { ReactNode } from "react";

export type BadgeTone = "allow" | "warn" | "deny" | "info" | "neutral" | "mcp";

export function Badge({ tone, children }: { tone: BadgeTone; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export function decisionTone(value?: string | null): BadgeTone {
  const v = (value ?? "").toLowerCase();
  if (v === "allow" || v === "approved" || v === "grant") return "allow";
  if (v === "pending" || v === "require_approval" || v === "approval" || v === "requireapproval") return "warn";
  if (v === "deny" || v === "denied" || v === "expired" || v === "disabled") return "deny";
  if (v === "mcp") return "mcp";
  return "neutral";
}

export function formatShortTime(iso?: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}
