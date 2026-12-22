export type IntegrationAuth = "oauth" | "api_key";

export interface IntegrationCatalogEntry {
  id: string;
  name: string;
  aliases: string[];
  auth: IntegrationAuth;
  summary: string;
  defaultSecretRef: string;
  clientIdEnv?: string;
  clientSecretEnv?: string;
}

/** Known apps. Adding a provider later is one catalog row plus an icon. */
export const INTEGRATION_CATALOG: IntegrationCatalogEntry[] = [
  {
    id: "github",
    name: "GitHub",
    aliases: ["github", "github-oauth", "gh"],
    auth: "oauth",
    summary: "Repositories, issues, and pull requests",
    defaultSecretRef: "static/oauth/github",
    clientIdEnv: "GITHUB_OAUTH_CLIENT_ID",
    clientSecretEnv: "GITHUB_OAUTH_CLIENT_SECRET",
  },
  {
    id: "google",
    name: "Google",
    aliases: ["google", "gmail", "drive"],
    auth: "oauth",
    summary: "Google APIs with offline refresh",
    defaultSecretRef: "static/oauth/google",
    clientIdEnv: "GOOGLE_OAUTH_CLIENT_ID",
    clientSecretEnv: "GOOGLE_OAUTH_CLIENT_SECRET",
  },
  {
    id: "slack",
    name: "Slack",
    aliases: ["slack"],
    auth: "oauth",
    summary: "Channels and workspace messages",
    defaultSecretRef: "static/oauth/slack",
    clientIdEnv: "SLACK_OAUTH_CLIENT_ID",
    clientSecretEnv: "SLACK_OAUTH_CLIENT_SECRET",
  },
  {
    id: "notion",
    name: "Notion",
    aliases: ["notion"],
    auth: "oauth",
    summary: "Pages and databases",
    defaultSecretRef: "static/oauth/notion",
    clientIdEnv: "NOTION_OAUTH_CLIENT_ID",
    clientSecretEnv: "NOTION_OAUTH_CLIENT_SECRET",
  },
  {
    id: "linear",
    name: "Linear",
    aliases: ["linear"],
    auth: "oauth",
    summary: "Issues and project workflows",
    defaultSecretRef: "static/oauth/linear",
    clientIdEnv: "LINEAR_OAUTH_CLIENT_ID",
    clientSecretEnv: "LINEAR_OAUTH_CLIENT_SECRET",
  },
  {
    id: "stripe",
    name: "Stripe",
    aliases: ["stripe"],
    auth: "api_key",
    summary: "Payments API with action policy",
    defaultSecretRef: "static/prod/stripe",
  },
  {
    id: "openai",
    name: "OpenAI",
    aliases: ["openai"],
    auth: "api_key",
    summary: "Model APIs with a managed key",
    defaultSecretRef: "static/prod/openai",
  },
];

function normalize(value: string): string {
  return value.trim().toLowerCase();
}

export function catalogEntryFor(
  serviceName: string,
  provider?: string | null,
): IntegrationCatalogEntry | null {
  const keys = [provider, serviceName]
    .filter((v): v is string => Boolean(v))
    .map(normalize);
  return (
    INTEGRATION_CATALOG.find((entry) =>
      keys.some((key) => entry.id === key || entry.aliases.includes(key)),
    ) ?? null
  );
}

export function catalogMatchesService(
  entry: IntegrationCatalogEntry,
  serviceName: string,
  provider?: string | null,
): boolean {
  const keys = [provider, serviceName]
    .filter((v): v is string => Boolean(v))
    .map(normalize);
  return keys.some((key) => entry.id === key || entry.aliases.includes(key));
}

export function defaultSecretRefFor(
  entry: Pick<IntegrationCatalogEntry, "id" | "auth" | "defaultSecretRef">,
  backends: string[],
): string {
  const leaf = entry.auth === "oauth" ? `oauth/${entry.id}` : `prod/${entry.id}`;
  if (backends.includes("vault")) return `vault/secret/data/${leaf}`;
  if (backends.includes("aws-sm")) return `aws-sm/${leaf}`;
  return entry.defaultSecretRef.startsWith("static/")
    ? entry.defaultSecretRef
    : `static/${leaf}`;
}

export function fallbackCatalogEntry(serviceName: string, auth: IntegrationAuth): IntegrationCatalogEntry {
  const name = serviceName
    .split(/[-_]/)
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
  return {
    id: normalize(serviceName),
    name: name || serviceName,
    aliases: [normalize(serviceName)],
    auth,
    summary: "Gateway service",
    defaultSecretRef: `static/prod/${normalize(serviceName)}`,
  };
}
