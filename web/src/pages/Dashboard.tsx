import { useQuery } from "@tanstack/react-query";
import { api, ENV_BADGE, MODE_LABEL, type Connection, type Dashboard } from "../lib/api";
import { readOnlyReason } from "../lib/writable";
import { TrafficPanel } from "./Traffic";

function OnOff({ value, on = "On", off = "Off" }: { value: boolean | null; on?: string; off?: string }) {
  if (value === null) return <span className="muted">Unknown</span>;
  return <span className={value ? "badge badge-success" : "badge badge-warning"}>{value ? on : off}</span>;
}


export function DashboardPage({ conn, canWrite, isAdmin }: { conn: Connection; canWrite: boolean; isAdmin: boolean }) {
  const connectionId = conn.id;
  const q = useQuery({
    queryKey: ["dashboard", connectionId],
    queryFn: () => api<Dashboard>(`/api/connections/${connectionId}/dashboard`),
  });

  if (q.isPending) return <p className="muted">Loading dashboard…</p>;
  if (q.isError) return <div className="alert alert-danger" role="alert"><strong>Cannot load the dashboard</strong>{q.error.message}</div>;
  const d = q.data;

  return (
    <>
      <div className="page-head">
        <h1>Dashboard</h1>
        <span className={`badge ${ENV_BADGE[d.connection.env] ?? "badge-info"}`}>{d.connection.env}</span>
        <span className="muted">{d.connection.name}</span>
      </div>

      {readOnlyReason(d) && (
        <div className="alert alert-info" role="status">
          <strong>Read-only</strong>
          {readOnlyReason(d)}
        </div>
      )}

      {d.kyorux.adminAuth === false && (
        <div className="alert alert-warning" role="status">
          <strong>Admin API authentication is off</strong>
          Anyone who can reach this gateway's Admin API controls it. Enable <code>kyorux_admin_auth</code>.
        </div>
      )}

      <section className="grid">
        <div className="card stat"><span className="muted small">Gateway version</span><span className="stat-value mono">{d.node.version}</span></div>
        <div className="card stat"><span className="muted small">Mode</span><span className="stat-value">{MODE_LABEL[d.mode]}</span></div>
        <div className="card stat"><span className="muted small">Database</span><span className="stat-value"><OnOff value={d.database.reachable} on="Reachable" off="Unreachable" /></span></div>
        <div className="card stat"><span className="muted small">Plugins available</span><span className="stat-value">{d.plugins}</span></div>
      </section>

      <TrafficPanel conn={conn} canWrite={canWrite && d.writable} isAdmin={isAdmin} />

      <h2>Entities</h2>
      <section className="grid">
        {Object.entries(d.counts).map(([k, v]) => (
          <div className="card stat" key={k}><span className="muted small">{k}</span><span className="stat-value">{v}</span></div>
        ))}
      </section>

      <h2>Kyorux security</h2>
      <div className="card">
        <table>
          <tbody>
            <tr><th scope="row">Admin API authentication</th><td><OnOff value={d.kyorux.adminAuth} /></td></tr>
            <tr><th scope="row">Exposure without authentication</th><td className="mono">{d.kyorux.adminExposure ?? "n/a"}</td></tr>
            <tr><th scope="row">Credential encryption</th><td><OnOff value={d.kyorux.credentialEncryption} />{d.kyorux.credentialEncryptionMode && <span className="muted mono"> {d.kyorux.credentialEncryptionMode}</span>}</td></tr>
            <tr><th scope="row">Node</th><td className="mono">{d.node.hostname}</td></tr>
          </tbody>
        </table>
      </div>
    </>
  );
}
