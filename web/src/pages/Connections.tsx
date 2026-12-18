import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ENV_BADGE, MODE_LABEL, type Connection, type ConnectionBody, type ConnectionTest } from "../lib/api";

type Draft = ConnectionBody & { id?: string };

const EMPTY: Draft = { name: "", url: "https://", env: "play", tlsInsecure: false, readOnly: false, token: "" };

function ConnectionForm({ initial, onDone }: { initial: Draft; onDone: () => void }) {
  const qc = useQueryClient();
  const [d, setD] = useState<Draft>(initial);
  const [test, setTest] = useState<ConnectionTest | null>(null);
  const [error, setError] = useState<string | null>(null);
  const editing = Boolean(initial.id);
  // The stored token never follows a new URL (the server enforces it too).
  const urlChanged = editing && d.url.replace(/\/+$/, "") !== initial.url.replace(/\/+$/, "");

  // On edit an empty token field means "keep the stored one".
  const body = (): ConnectionBody => {
    const out: ConnectionBody = { name: d.name, url: d.url, env: d.env, tlsInsecure: d.tlsInsecure, readOnly: d.readOnly };
    if (d.token) out.token = d.token;
    else if (!editing) out.token = null;
    if (d.caPem) out.caPem = d.caPem;
    return out;
  };
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => { setD({ ...d, [k]: v }); setTest(null); };

  const tryIt = useMutation({
    mutationFn: () => api<ConnectionTest>(editing ? `/api/connections/${initial.id}/test` : "/api/connections/test", { method: "POST", body: body() }),
    onSuccess: (r) => { setTest(r); setError(null); },
    onError: (e) => { setTest(null); setError(e.message); },
  });
  const save = useMutation({
    mutationFn: () => editing
      ? api<Connection>(`/api/connections/${initial.id}`, { method: "PATCH", body: body() })
      : api<Connection>("/api/connections", { method: "POST", body: body() }),
    onSuccess: async () => { await qc.invalidateQueries({ queryKey: ["connections"] }); await qc.invalidateQueries({ queryKey: ["connection-settings"] }); await qc.invalidateQueries({ queryKey: ["dashboard"] }); onDone(); },
    onError: (e) => setError(e.message),
  });
  const submit = (e: FormEvent) => { e.preventDefault(); save.mutate(); };

  return (
    <form className="card form" onSubmit={submit}>
      <h2>{editing ? `Edit ${initial.name}` : "Add a connection"}</h2>
      <label htmlFor="c-name">Name</label>
      <input id="c-name" required maxLength={64} value={d.name} onChange={(e) => set("name", e.target.value)} />
      <label htmlFor="c-url">Admin API URL</label>
      <input id="c-url" required type="url" value={d.url} onChange={(e) => set("url", e.target.value)} />
      <label htmlFor="c-env">Environment label</label>
      <input id="c-env" required pattern="[a-z0-9\-]{1,16}" value={d.env} onChange={(e) => set("env", e.target.value)} aria-describedby="c-env-help" />
      <span id="c-env-help" className="muted small">play, work, live or your own (lowercase). Writes on live ask for confirmation.</span>
      <label htmlFor="c-token">Admin API token {editing && !urlChanged && "(leave empty to keep the current one)"}{urlChanged && "(required: the URL changed)"}</label>
      <input id="c-token" type="password" autoComplete="off" required={urlChanged} value={d.token ?? ""} onChange={(e) => set("token", e.target.value)}
        aria-describedby="c-token-help" />
      <span id="c-token-help" className="muted small">Use a dedicated console token (rw or ro), never the emergency env token. It is stored encrypted and never shown again.</span>
      <label htmlFor="c-ca">CA bundle (PEM, optional)</label>
      <textarea id="c-ca" rows={3} value={d.caPem ?? ""} onChange={(e) => set("caPem", e.target.value)} />
      <label className="check"><input type="checkbox" checked={d.readOnly} onChange={(e) => set("readOnly", e.target.checked)} /> Read-only in KyUI</label>
      <label className="check"><input type="checkbox" checked={d.tlsInsecure} onChange={(e) => set("tlsInsecure", e.target.checked)} /> Skip TLS verification (insecure)</label>
      {d.tlsInsecure && <p className="error">Anyone on the network path can read the Admin API token. Use a CA bundle instead.</p>}

      {test && (
        <div className="alert alert-info" role="status">
          <strong>Connected: Kyorux {test.version} on {test.hostname}</strong>
          {MODE_LABEL[test.mode]} · token {test.tokenRole === "none" ? "not needed (Admin API authentication is off)" : test.tokenRole}
        </div>
      )}
      {error && <p className="error" role="alert">{error}</p>}
      <div className="row form-actions">
        <button type="button" className="btn-secondary" disabled={tryIt.isPending} onClick={() => tryIt.mutate()}>Test</button>
        <button type="submit" className="btn-primary" disabled={save.isPending}>{editing ? "Save" : "Add"}</button>
        <button type="button" className="btn-ghost" onClick={onDone}>Cancel</button>
      </div>
    </form>
  );
}

export function ConnectionsPage({ isAdmin }: { isAdmin: boolean }) {
  const qc = useQueryClient();
  const resource = isAdmin ? "connection-settings" : "connections";
  const q = useQuery({ queryKey: [resource], queryFn: () => api<{ data: Connection[] }>(`/api/${resource}`) });
  const [draft, setDraft] = useState<Draft | null>(null);
  const del = useMutation({
    mutationFn: (id: string) => api(`/api/connections/${id}`, { method: "DELETE" }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: ["connections"] });
      await qc.invalidateQueries({ queryKey: ["connection-settings"] });
    },
  });

  const remove = (c: Connection) => {
    const ok = c.env === "live"
      ? window.prompt(`Type the connection name (${c.name}) to delete it`) === c.name
      : window.confirm(`Delete the connection ${c.name}? The gateway is not touched.`);
    if (ok) del.mutate(c.id);
  };

  if (q.isPending) return <p className="muted">Loading connections…</p>;
  if (q.isError) return <div className="alert alert-danger" role="alert"><strong>Cannot load connections</strong>{q.error.message}</div>;

  return (
    <>
      <div className="page-head">
        <h1>Connections</h1>
        {isAdmin && !draft && <button className="btn-primary" onClick={() => setDraft(EMPTY)}>Add connection</button>}
      </div>
      {draft && <ConnectionForm key={draft.id ?? "new"} initial={draft} onDone={() => setDraft(null)} />}
      {del.isError && <p className="error" role="alert">{del.error.message}</p>}
      <div className="card">
        <table>
          <thead><tr><th>Name</th><th>Environment</th><th>Admin API</th><th>Token</th><th>Access</th>{isAdmin && <th><span className="sr-only">Actions</span></th>}</tr></thead>
          <tbody>
            {q.data.data.map((c) => (
              <tr key={c.id}>
                <td>{c.name}</td>
                <td><span className={`badge ${ENV_BADGE[c.env] ?? "badge-info"}`}>{c.env}</span></td>
                <td className="mono">{c.url}{c.tlsInsecure && <span className="badge badge-warning"> TLS not verified</span>}</td>
                <td>{c.hasToken ? "Stored" : <span className="muted">None</span>}</td>
                <td>{c.readOnly ? "Read-only" : "Read-write"}</td>
                {isAdmin && (
                  <td className="row">
                    <button className="btn-ghost" onClick={() => setDraft({ id: c.id, name: c.name, url: c.url, env: c.env, tlsInsecure: c.tlsInsecure, readOnly: c.readOnly, token: "" })}>Edit</button>
                    <button className="btn-ghost danger" onClick={() => remove(c)}>Delete</button>
                  </td>
                )}
              </tr>
            ))}
            {q.data.data.length === 0 && <tr><td colSpan={6} className="muted">No connections yet.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}
