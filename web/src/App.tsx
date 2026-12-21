import { useCallback, useEffect, useMemo, useState } from "react";
import {
  LayoutDashboard,
  Inbox,
  ScrollText,
  FileCode2,
  ShieldAlert,
  Sun,
  Moon,
  LogOut,
  RefreshCw,
  Search,
} from "lucide-react";
import {
  clearSession,
  KeydenClient,
  loadSession,
  saveSession,
  type AdminSession,
  type AuditEvent,
  type RbacResponse,
  type ServiceItem,
  type StatsResponse,
} from "./api/client";
import { KeydenMark } from "./components/KeydenMark";
import { CommandPalette, type CommandItem } from "./components/CommandPalette";
import { SignInScreen } from "./components/SignInScreen";
import { OverviewPage } from "./pages/OverviewPage";
import { ApprovalsPage } from "./pages/ApprovalsPage";
import { AuditPage } from "./pages/AuditPage";
import { PoliciesPage } from "./pages/PoliciesPage";
import { AgentsRbacPage } from "./pages/AgentsRbacPage";

type RouteId = "overview" | "approvals" | "audit" | "policies" | "agents";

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
    items: [{ id: "agents", label: "Agents & RBAC", icon: ShieldAlert }],
  },
];

export function App() {
  const [theme, setTheme] = useState<"light" | "dark">(loadInitialTheme);
  const [session, setSession] = useState<AdminSession | null>(loadSession);
  const [route, setRoute] = useState<RouteId>("overview");
  const [auditDsl, setAuditDsl] = useState("");
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [services, setServices] = useState<ServiceItem[]>([]);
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

  const refreshGlobal = useCallback(async () => {
    if (!client) return;
    setRefreshing(true);
    try {
      const [s, svc, rb, aud] = await Promise.all([
        client.getStats(),
        client.listServices().catch(() => ({ data: [] })),
        client.getRbac().catch(() => null),
        client.listAudit({ limit: 6 }).catch(() => ({ data: [] })),
      ]);
      setStats(s);
      setServices(svc.data);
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
    return [
      { id: "go-overview", group: "View", label: "Overview", shortcut: "1", run: () => setRoute("overview") },
      { id: "go-approvals", group: "View", label: "Approvals", shortcut: "2", run: () => setRoute("approvals") },
      { id: "go-policies", group: "View", label: "Policies & Explain Simulator", shortcut: "3", run: () => setRoute("policies") },
      { id: "go-audit", group: "View", label: "Audit Log & Receipt Verifier", shortcut: "4", run: () => navigateAudit("") },
      { id: "go-agents", group: "View", label: "Agents & Admin RBAC", shortcut: "5", run: () => setRoute("agents") },
      {
        id: "act-refresh",
        group: "Action",
        label: "Refresh Broker Telemetry",
        run: () => void refreshGlobal(),
      },
      {
        id: "act-reload-policies",
        group: "Action",
        label: "Hot-Reload Policies",
        run: () => {
          if (client) void client.reloadPolicies().then(() => refreshGlobal());
        },
      },
      {
        id: "act-reload-services",
        group: "Action",
        label: "Hot-Reload Services",
        run: () => {
          if (client) void client.reloadServices().then(() => refreshGlobal());
        },
      },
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
    ];
  }, [client, handleSignOut, navigateAudit, refreshGlobal, theme]);

  if (!session || !client) {
    return (
      <SignInScreen
        onAuthenticated={(s) => {
          saveSession(s);
          setSession(s);
        }}
      />
    );
  }

  const activeGroup = NAV_GROUPS.find((g) => g.items.some((i) => i.id === route));
  const activeItem = activeGroup?.items.find((i) => i.id === route);
  const operatorId = rbac?.caller.principal_id ?? (session.mode === "admin_token" ? "static-admin" : "operator");

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="sidebar-brand">
          <span className="brand-mark">
            <KeydenMark width={14} height={14} />
          </span>
          <span className="brand-title">Keyden</span>
          <span className="brand-env">Broker</span>
        </div>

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
                  {id === "agents" && (stats?.inventory.disabled_principals ?? 0) > 0 && (
                    <span className="nav-badge nav-badge-alert">{stats?.inventory.disabled_principals}</span>
                  )}
                </button>
              ))}
            </div>
          ))}
        </nav>

        <div className="sidebar-footer">
          <div className="status-row">
            <span className="row-gap">
              <span className="status-dot" />
              <span>Broker healthy</span>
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
              title="Open Command Palette"
            >
              <Search size={13} />
              <span>Jump to…</span>
              <span className="kbd">⌘K</span>
            </button>
            <button
              type="button"
              className="btn-icon"
              onClick={() => void refreshGlobal()}
              disabled={refreshing}
              title="Refresh telemetry"
              aria-label="Refresh telemetry"
            >
              <RefreshCw size={14} className={refreshing ? "spin" : undefined} />
            </button>
            <button
              type="button"
              className="btn-icon"
              onClick={() => setTheme((t) => (t === "light" ? "dark" : "light"))}
              title={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
              aria-label={theme === "light" ? "Switch to dark theme" : "Switch to light theme"}
            >
              {theme === "light" ? <Moon size={14} /> : <Sun size={14} />}
            </button>
            <button
              type="button"
              className="btn-icon"
              onClick={handleSignOut}
              title="Sign out"
              aria-label="Sign out"
            >
              <LogOut size={14} />
            </button>
          </div>
        </header>

        <main className="content">
          {route === "overview" && (
            <OverviewPage
              client={client}
              stats={stats}
              services={services}
              recentEvents={recentEvents}
              onRefresh={refreshGlobal}
              onNavigateApprovals={() => setRoute("approvals")}
              onNavigateAudit={navigateAudit}
              onNavigatePolicies={() => setRoute("policies")}
              onNavigateAgents={() => setRoute("agents")}
            />
          )}
          {route === "approvals" && (
            <ApprovalsPage client={client} onStatsChanged={refreshGlobal} />
          )}
          {route === "audit" && <AuditPage client={client} initialDsl={auditDsl} />}
          {route === "policies" && (
            <PoliciesPage client={client} onStatsChanged={refreshGlobal} />
          )}
          {route === "agents" && (
            <AgentsRbacPage client={client} onStatsChanged={refreshGlobal} />
          )}
        </main>
      </div>

      <CommandPalette open={cmdOpen} items={commandItems} onClose={() => setCmdOpen(false)} />
    </div>
  );
}
