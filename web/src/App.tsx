import { useCallback, useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, ENV_BADGE, setCsrf, setUnauthorizedHandler, type Connection, type Dashboard, type Me } from "./lib/api";
import { canWriteTo } from "./lib/writable";
import { Login } from "./pages/Login";
import { DashboardPage } from "./pages/Dashboard";
import { ConnectionsPage } from "./pages/Connections";
import { EntitiesPage } from "./pages/Entities";
import { ServicesPage } from "./pages/Services";
import { PluginsPage } from "./pages/Plugins";
import { ConsumersPage } from "./pages/Consumers";
import { UpstreamsPage } from "./pages/Upstreams";
import { CertificatesPage } from "./pages/Certificates";
import { AuditPage } from "./pages/Audit";
import { UsersPage } from "./pages/Users";
import { MyAccount } from "./pages/MyAccount";
import { useTheme } from "./lib/theme";

type Page = "dashboard" | "services" | "routes" | "consumers" | "plugins" | "upstreams" | "certificates" | "connections" | "audit" | "users" | "account";
const NAV: Array<{ page: Page; label: string; adminOnly?: boolean }> = [
  { page: "dashboard", label: "Dashboard" },
  { page: "services", label: "Services" },
  { page: "routes", label: "Routes" },
  { page: "consumers", label: "Consumers" },
  { page: "plugins", label: "Plugins" },
  { page: "upstreams", label: "Upstreams" },
  { page: "certificates", label: "Certificates" },
  { page: "connections", label: "Connections" },
  { page: "audit", label: "Audit log", adminOnly: true },
  { page: "users", label: "Users", adminOnly: true },
  { page: "account", label: "My account" },
];
const STORED = "kyui.connection";

function readStored(): string | null {
  try { return localStorage.getItem(STORED); } catch { return null; }
}
function writeStored(id: string) {
  try { localStorage.setItem(STORED, id); } catch { /* private mode: not remembered */ }
}

export function App() {
  const qc = useQueryClient();
  const theme = useTheme();
  const me = useQuery({
    queryKey: ["me"],
    refetchOnWindowFocus: (query) => Boolean(query.state.data),
    queryFn: async () => {
      try {
        const m = await api<Me>("/api/me");
        setCsrf(m.csrfToken);
        return m;
      } catch (e) {
        if (e instanceof ApiError && e.status === 401) { setCsrf(null); return null; }
        throw e;
      }
    },
  });

  const [page, setPage] = useState<Page>("dashboard");
  const [selected, setSelected] = useState<string | null>(readStored);
  const conns = useQuery({
    queryKey: ["connections"],
    queryFn: () => api<{ data: Connection[] }>("/api/connections"),
    enabled: Boolean(me.data),
  });
  const list = conns.data?.data ?? [];
  const current = list.find((c) => c.id === selected) ?? list[0] ?? null;
  // Shares the dashboard's query (and cache) to know whether the gateway accepts writes.
  const gatewayState = useQuery({
    queryKey: ["dashboard", current?.id],
    queryFn: () => api<Dashboard>(`/api/connections/${current!.id}/dashboard`),
    enabled: Boolean(me.data && current),
  });
  useEffect(() => { if (current && current.id !== selected) setSelected(current.id); }, [current, selected]);

  const endSession = useCallback(() => {
    setCsrf(null);
    qc.setQueryData(["me"], null);
    qc.removeQueries({ predicate: (query) => query.queryKey[0] !== "me" });
    setPage("dashboard");
  }, [qc]);
  useEffect(() => {
    setUnauthorizedHandler(endSession);
    return () => setUnauthorizedHandler(null);
  }, [endSession]);
  useEffect(() => {
    if (me.data === null) endSession();
  }, [me.data, endSession]);

  if (me.isPending) return <div className="center muted">Loading…</div>;
  if (!me.data) return <Login onLoggedIn={(m) => { setCsrf(m.csrfToken); qc.setQueryData(["me"], m); }} theme={theme} />;

  const user = me.data.user;
  const scoped = me.data.canAdminister !== undefined;
  const canAdminister = me.data.canAdminister ?? (user.role === "admin");
  const gatewayRole = scoped ? current?.effectiveRole : user.role;
  // Same criterion as the dashboard: the gateway's mode and KyUI's token role count too.
  const canWrite = canWriteTo(gatewayRole, current?.readOnly, gatewayState.data);
  const logout = async () => {
    try {
      await api("/api/auth/logout", { method: "POST" });
      endSession();
    } catch (err) {
      if (!(err instanceof ApiError && err.status === 401)) throw err;
    }
  };

  return (
    <div className="shell">
      <aside className="sidebar">
        <img className="logo" src={theme.dark ? "/kyorux-horizontal-dark.svg" : "/kyorux-horizontal-light.svg"} alt="Kyorux API Gateway" />
        <nav>
          {NAV.filter((n) => !n.adminOnly || canAdminister).map(({ page: p, label }) => (
            <a key={p} href="#" className={page === p ? "active" : undefined} aria-current={page === p ? "page" : undefined}
              onClick={(e) => { e.preventDefault(); setPage(p); }}>{label}</a>
          ))}
        </nav>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="row">
            <span className="product">KyUI</span>
            {list.length > 0 && current && (
              <>
                <label className="sr-only" htmlFor="conn">Connection</label>
                <select id="conn" value={current.id} onChange={(e) => { setSelected(e.target.value); writeStored(e.target.value); }}>
                  {list.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                </select>
                <span className={`badge ${ENV_BADGE[current.env] ?? "badge-info"}`} title="Environment">{current.env}</span>
              </>
            )}
          </div>
          <div className="row">
            <button className="btn-ghost" onClick={theme.toggle}>{theme.dark ? "Light" : "Dark"} theme</button>
            <button className="btn-ghost" onClick={() => setPage("account")}>{user.email}</button>
            {gatewayRole && <span className="muted small">{gatewayRole}</span>}
            <button className="btn-secondary" onClick={() => void logout()}>Log out</button>
          </div>
        </header>
        <main className="content">
          {page === "connections" && <ConnectionsPage isAdmin={canAdminister} />}
          {page === "audit" && canAdminister && <AuditPage />}
          {page === "users" && canAdminister && <UsersPage self={user} mfaRequirePassword={me.data.mfaRequirePassword} canRevokeSessions={me.data.canRevokeSessions === true} />}
          {page === "account" && <MyAccount email={user.email} mfaRequirePassword={me.data.mfaRequirePassword} mfaEnabled={me.data.mfaEnabled} canChangePassword={me.data.canChangePassword}
            onMfaChange={(mfaEnabled) => qc.setQueryData<Me>(["me"], (current) => current && { ...current, mfaEnabled })} />}
          {page === "services" && (current
            ? <ServicesPage key={current.id} conn={current} canWrite={canWrite} />
            : <p className="muted">Add a connection first.</p>)}
          {page === "routes" && (current
            ? <EntitiesPage key={current.id} conn={current} kind="routes" canWrite={canWrite} />
            : <p className="muted">Add a connection first.</p>)}
          {page === "consumers" && (current
            ? <ConsumersPage key={current.id} conn={current} canWrite={canWrite}
                canReveal={gatewayRole === "admin"} />
            : <p className="muted">Add a connection first.</p>)}
          {page === "upstreams" && (current
            ? <UpstreamsPage key={current.id} conn={current} canWrite={canWrite} />
            : <p className="muted">Add a connection first.</p>)}
          {page === "certificates" && (current
            ? <CertificatesPage key={current.id} conn={current} canWrite={canWrite} />
            : <p className="muted">Add a connection first.</p>)}
          {page === "plugins" && (current
            ? <PluginsPage key={current.id} conn={current} canWrite={canWrite} isAdmin={canAdminister} />
            : <p className="muted">Add a connection first.</p>)}
          {page === "dashboard" && (current
            ? <DashboardPage key={current.id} conn={current} canWrite={canWrite} isAdmin={canAdminister} />
            : conns.isPending
              ? <p className="muted">Loading…</p>
              : <div className="alert alert-info" role="status"><strong>No connections yet</strong>
                  {canAdminister ? "Manage connections in Connections." : "Ask an admin for access to a Kyorux connection."}</div>)}
        </main>
      </div>
    </div>
  );
}
