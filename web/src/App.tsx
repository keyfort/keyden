import { useCallback, useEffect, useMemo, useState } from "react";
import {
  LayoutDashboard,
  Inbox,
  ScrollText,
  FileCode2,
  ShieldAlert,
  Radio,
  Webhook,
  Sun,
  Moon,
  LogOut,
  RefreshCw,
  Search,
} from "lucide-react";
import {
  clearSession,
  hasPermission,
  KeydenClient,
  loadSession,
  saveSession,
  type AdminSession,
  type AuditEvent,
  type ConnectorItem,
  type RbacResponse,
  type ReadyzResponse,
  type ServiceItem,
  type StatsResponse,
} from "./api/client";
import { BrandLockup } from "./components/BrandLockup";
import { CommandPalette, type CommandItem } from "./components/ui/command-palette";
import { Tooltip, TooltipProvider } from "./components/ui/tooltip";
import { SignInScreen } from "./components/SignInScreen";
import { OverviewPage } from "./pages/OverviewPage";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { SessionsPage } from "./pages/SessionsPage";
import { AuditPage } from "./pages/AuditPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { AgentsRbacPage, type AccessTab } from "./pages/AgentsRbacPage";
import { IntegrationsPage, type IntegrationsTab } from "./pages/IntegrationsPage";

type RouteId = "overview" | "approvals" | "sessions" | "audit" | "policies" | "agents" | "integrations";

const THEME_KEY = "keyden-theme";

function loadInitialTheme(): "light" | "dark" {
  try {
    return localStorage.getItem(THEME_KEY) === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

interface NavGroup {
  label: string;
  items: { id: RouteId; label: string; icon: typeof LayoutDashboard }[];
}

const NAV_GROUPS: NavGroup[] = [
  {
    label: "Monitor",
    items: [
      { id: "overview", label: "Overview", icon: LayoutDashboard },
      { id: "approvals", label: "Approvals", icon: Inbox },
      { id: "sessions", label: "Sessions", icon: Radio },
    ],
  },
  {
    label: "Governance",
    items: [
      { id: "policies", label: "Policies", icon: FileCode2 },
      { id: "audit", label: "Audit & Receipts", icon: ScrollText },
    ],
  },
  {
    label: "Access",
    items: [
      { id: "agents", label: "Agents & RBAC", icon: ShieldAlert },
      { id: "integrations", label: "Integrations", icon: Webhook },
    ],
  },
];

export function App() {
  const [theme, setTheme] = useState<"light" | "dark">(loadInitialTheme);
  const [session, setSession] = useState<AdminSession | null>(loadSession);
  const [route, setRoute] = useState<RouteId>("overview");
  const [auditDsl, setAuditDsl] = useState("");
  const [accessTab, setAccessTab] = useState<AccessTab>("agents");
  const [integrationsTab, setIntegrationsTab] = useState<IntegrationsTab>("webhooks");
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [readyz, setReadyz] = useState<ReadyzResponse | null>(null);
  const [services, setServices] = useState<ServiceItem[]>([]);
  const [connectors, setConnectors] = useState<ConnectorItem[]>([]);
  const [recentEvents, setRecentEvents] = useState<AuditEvent[]>([]);
  const [rbac, setRbac] = useState<RbacResponse | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [lastSynced, setLastSynced] = useState<string | null>(null);
  const [cmdOpen, setCmdOpen] = useState(false);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try {
      localStorage.setItem(THEME_KEY, theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  useEffect(() => {
    window.scrollTo({ top: 0, behavior: "instant" });
  }, [route]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setCmdOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const client = useMemo(() => (session ? new KeydenClient(session) : null), [session]);

  const navigateAudit = useCallback((initialDsl = "") => {
    setAuditDsl(initialDsl);
    setRoute("audit");
  }, []);

  const navigateAgents = useCallback((tab: AccessTab = "agents") => {
    setAccessTab(tab);
    setRoute("agents");
  }, []);

  const navigateIntegrations = useCallback((tab: IntegrationsTab = "webhooks") => {
    setIntegrationsTab(tab);
    setRoute("integrations");
  }, []);

  const refreshGlobal = useCallback(async () => {
    if (!client) return;
    setRefreshing(true);
    try {
      const [s, rz, svc, conn, rb, aud] = await Promise.all([
        client.getStats(),
        client.getReadyz().catch(() => null),
        client.listServices().catch(() => ({ data: [] })),
        client.listConnectors().catch(() => ({ data: [] })),
        client.getRbac().catch(() => null),
        client.listAudit({ limit: 6 }).catch(() => ({ data: [] })),
      ]);
      setStats(s);
      setReadyz(rz);
      setServices(svc.data);
      setConnectors(conn.data);
      setRbac(rb);
      setRecentEvents([...aud.data].reverse().slice(0, 6));
      setLastSynced(
        new Date().toLocaleTimeString(undefined, {
          hour: "2-digit",
          minute: "2-digit",
          second: "2-digit",
        }),
      );
    } finally {
      setRefreshing(false);
    }
  }, [client]);

  useEffect(() => {
    void refreshGlobal();
    if (!client) return;
    const timer = window.setInterval(() => {
      void Promise.all([
        client.getStats().then(setStats),
        client
          .listAudit({ limit: 6 })
          .then((aud) => setRecentEvents([...aud.data].reverse().slice(0, 6))),
      ])
        .then(() => {
          setLastSynced(
            new Date().toLocaleTimeString(undefined, {
              hour: "2-digit",
              minute: "2-digit",
              second: "2-digit",
            }),
          );
        })
        .catch(() => {});
    }, 15_000);
    return () => window.clearInterval(timer);
  }, [client, refreshGlobal]);

  const handleSignOut = useCallback(() => {
    clearSession();
    setSession(null);
    setStats(null);
  }, []);

  const commandItems = useMemo<CommandItem[]>(() => {
    const items: CommandItem[] = [
      { id: "go-overview", group: "View", label: "Overview", shortcut: "1", run: () => setRoute("overview") },
      { id: "go-approvals", group: "View", label: "Approvals", shortcut: "2", run: () => setRoute("approvals") },
      { id: "go-sessions", group: "View", label: "Agent sessions", run: () => setRoute("sessions") },
      { id: "go-policies", group: "View", label: "Policies & Explain Simulator", shortcut: "3", run: () => setRoute("policies") },
      { id: "go-audit", group: "View", label: "Audit Log & Receipt Verifier", shortcut: "4", run: () => navigateAudit("") },
      { id: "go-agents", group: "View", label: "Agents & Admin RBAC", shortcut: "5", run: () => navigateAgents("agents") },
      { id: "go-response", group: "View", label: "Revocations & Break-Glass", run: () => navigateAgents("response") },
      { id: "go-webhooks", group: "View", label: "Integrations: Signed Webhooks", shortcut: "6", run: () => navigateIntegrations("webhooks") },
      { id: "go-connectors", group: "View", label: "Integrations: Secret Connector Health", run: () => navigateIntegrations("connectors") },
      {
        id: "act-refresh",
        group: "Action",
        label: "Refresh Broker Telemetry",
        run: () => void refreshGlobal(),
      },
    ];
    if (hasPermission(rbac, "policies:write")) {
      items.push({
        id: "act-reload-policies",
        group: "Action",
        label: "Hot-Reload Policies",
        run: () => {
          if (client) void client.reloadPolicies().then(() => refreshGlobal());
        },
      });
    }
    if (hasPermission(rbac, "services:write")) {
      items.push({
        id: "act-reload-services",
        group: "Action",
        label: "Hot-Reload Services",
        run: () => {
          if (client) void client.reloadServices().then(() => refreshGlobal());
        },
      });
    }
    items.push(
      {
        id: "act-theme",
        group: "Theme",
        label: theme === "light" ? "Switch to Dark Mode" : "Switch to Light Mode",
        run: () => setTheme((t) => (t === "light" ? "dark" : "light")),
      },
      {
        id: "act-signout",
        group: "Session",
        label: "Sign out",
        run: handleSignOut,
      },
    );
    return items;
  }, [client, handleSignOut, navigateAgents, navigateAudit, navigateIntegrations, rbac, refreshGlobal, theme]);

  if (!session || !client) {
    return (
      <TooltipProvider>
        <SignInScreen
          onAuthenticated={(s) => {
            saveSession(s);
            setSession(s);
          }}
        />
      </TooltipProvider>
    );
  }

  const activeGroup = NAV_GROUPS.find((g) => g.items.some((i) => i.id === route));
  const activeItem = activeGroup?.items.find((i) => i.id === route);
  const operatorId = rbac?.caller.principal_id ?? (session.mode === "admin_token" ? "static-admin" : "operator");

  return (
    <TooltipProvider>
      <div className="shell">
        <aside className="sidebar">
          <button
            type="button"
            className="sidebar-brand"
            onClick={() => setRoute("overview")}
            aria-label="Keyden overview"
          >
            <BrandLockup subtitle="Console" />
          </button>

          <nav className="sidebar-nav" aria-label="Primary navigation">
            {NAV_GROUPS.map((group) => (
              <div key={group.label} className="nav-group">
                <div className="nav-group-label">{group.label}</div>
                {group.items.map(({ id, label, icon: Icon }) => (
                  <button
                    key={id}
                    type="button"
                    className={`nav-item ${route === id ? "active" : ""}`}
                    onClick={() => {
                      if (id === "audit") {
                        navigateAudit("");
                      } else if (id === "agents") {
                        navigateAgents("agents");
                      } else if (id === "integrations") {
                        navigateIntegrations("webhooks");
                      } else {
                        setRoute(id);
                      }
                    }}
                  >
                    <Icon size={15} />
                    <span>{label}</span>
                    {id === "approvals" && (stats?.approvals.pending ?? 0) > 0 && (
                      <span className="nav-badge">{stats?.approvals.pending}</span>
                    )}
                    {id === "sessions" && (stats?.inventory.live_sessions ?? 0) > 0 && (
                      <span className="nav-badge">{stats?.inventory.live_sessions}</span>
                    )}
                    {id === "agents" && (stats?.inventory.disabled_principals ?? 0) > 0 && (
                      <span className="nav-badge nav-badge-alert">{stats?.inventory.disabled_principals}</span>
                    )}
                    {id === "integrations" && connectors.some((c) => c.status !== "ok") && (
                      <span className="nav-badge nav-badge-alert">
                        {connectors.filter((c) => c.status !== "ok").length}
                      </span>
                    )}
                  </button>
                ))}
              </div>
            ))}
          </nav>

          <div className="sidebar-footer">
            <div className="status-row">
              <span className="row-gap">
                <span
                  className={`status-dot ${
                    readyz?.status === "ready" || readyz?.status === "ok"
                      ? ""
                      : readyz
                        ? "status-dot-deny"
                        : "status-dot-warn"
                  }`}
                />
                <span>
                  {readyz?.status === "ready" || readyz?.status === "ok"
                    ? "Broker ready"
                    : readyz
                      ? "Broker not ready"
                      : "Checking broker"}
                </span>
              </span>
              <span className="mono text-muted" style={{ fontSize: 11 }}>
                {stats?.inventory.services ?? services.length} mounts
              </span>
            </div>
            <div className="operator-line" title={operatorId}>
              {operatorId}
            </div>
          </div>
        </aside>

        <div className="main-area">
          <header className="topbar">
            <div className="topbar-left">
              <span>{activeGroup?.label ?? "Console"}</span>
              <span className="topbar-sep">/</span>
              <span className="topbar-crumb-current">{activeItem?.label ?? "Overview"}</span>
            </div>
            <div className="topbar-right">
              {lastSynced && <span className="topbar-synced">Synced {lastSynced}</span>}
              <button
                type="button"
                className="cmd-trigger"
                onClick={() => setCmdOpen(true)}
                aria-label="Open Command Palette"
              >
                <Search size={13} />
                <span>Jump to…</span>
                <span className="kbd">⌘K</span>
              </button>
              <Tooltip label="Refresh telemetry">
                <button
                  type="button"
                  className="btn-icon"
                  onClick={() => void refreshGlobal()}
                  disabled={refreshing}
                  aria-label="Refresh telemetry"
                >
                  <RefreshCw size={14} className={refreshing ? "spin" : undefined} />
                </button>
              </Tooltip>
              <Tooltip label={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}>
                <button
                  type="button"
                  className="btn-icon"
                  onClick={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
                  aria-label={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
                >
                  {theme === "light" ? <Moon size={14} /> : <Sun size={14} />}
                </button>
              </Tooltip>
              <Tooltip label="Sign out">
                <button
                  type="button"
                  className="btn-icon"
                  onClick={handleSignOut}
                  aria-label="Sign out"
                >
                  <LogOut size={14} />
                </button>
              </Tooltip>
            </div>
          </header>

          <main className="content">
            {route === "overview" && (
              <OverviewPage
                client={client}
                rbac={rbac}
                stats={stats}
                readyz={readyz}
                services={services}
                connectors={connectors}
                recentEvents={recentEvents}
                onRefresh={refreshGlobal}
                onNavigateApprovals={() => setRoute("approvals")}
                onNavigateSessions={() => setRoute("sessions")}
                onNavigateAudit={navigateAudit}
                onNavigatePolicies={() => setRoute("policies")}
                onNavigateAgents={() => navigateAgents("agents")}
                onNavigateIntegrations={navigateIntegrations}
              />
            )}
            {route === "approvals" && (
              <ApprovalsPage client={client} rbac={rbac} onStatsChanged={refreshGlobal} />
            )}
            {route === "sessions" && (
              <SessionsPage client={client} rbac={rbac} onStatsChanged={refreshGlobal} />
            )}
            {route === "audit" && <AuditPage client={client} initialDsl={auditDsl} />}
            {route === "policies" && (
              <PoliciesPage client={client} rbac={rbac} onStatsChanged={refreshGlobal} />
            )}
            {route === "agents" && (
              <AgentsRbacPage
                client={client}
                rbac={rbac}
                initialTab={accessTab}
                onStatsChanged={refreshGlobal}
              />
            )}
            {route === "integrations" && (
              <IntegrationsPage
                client={client}
                rbac={rbac}
                initialTab={integrationsTab}
                onStatsChanged={refreshGlobal}
              />
            )}
          </main>
        </div>

        <CommandPalette open={cmdOpen} items={commandItems} onOpenChange={setCmdOpen} />
      </div>
    </TooltipProvider>
  );
}
