const RELATIVE = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" });

const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const DAY = 24 * HOUR;

export function formatUnix(secs?: number | null): string {
  if (secs == null) return "—";
  return new Date(secs * 1000).toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function relativeFromNow(secs: number, now = Date.now()): string {
  const deltaMs = secs * 1000 - now;
  const abs = Math.abs(deltaMs);
  if (abs < MINUTE) return deltaMs >= 0 ? "any moment" : "just now";
  if (abs < HOUR) return RELATIVE.format(Math.round(deltaMs / MINUTE), "minute");
  if (abs < DAY) return RELATIVE.format(Math.round(deltaMs / HOUR), "hour");
  return RELATIVE.format(Math.round(deltaMs / DAY), "day");
}

export function lastUsedLabel(secs?: number | null): string {
  if (secs == null) return "Never used";
  return relativeFromNow(secs);
}

export function shortId(id: string, keep = 10): string {
  if (id.length <= keep + 4) return id;
  return `${id.slice(0, keep)}…`;
}
