import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../lib/api";
import { changes, outcome, show, summary, type AuditRow, type Facets } from "../lib/audit";

type Filters = { user: string; action: string; connection: string; from: string; to: string };
const EMPTY: Filters = { user: "", action: "", connection: "", from: "", to: "" };

/** Action groups first ("entity" = created, updated or deleted), then each action. */
const actionOptions = (actions: string[]) => {
  const groups = [...new Set(actions.filter((a) => a.includes(".")).map((a) => a.split(".")[0]!))];
  return [...groups.map((g) => ({ value: g, label: `${g} (all)` })), ...actions.map((a) => ({ value: a, label: a }))];
};

/** A date input (local day) as an ISO instant: "from" is the start of the day, "to" the start of the next. */
const dayStart = (d: string, plusDays = 0) => {
  const t = new Date(`${d}T00:00:00`);
  t.setDate(t.getDate() + plusDays);
  return t.toISOString();
};

/** Console audit log (spec section 7): who did what, where, and what changed. Admins only. */
export function AuditPage() {
  const [form, setForm] = useState<Filters>(EMPTY);
  const [applied, setApplied] = useState<Filters>(EMPTY);
  const [pages, setPages] = useState<string[]>([]);
  const facets = useQuery({ queryKey: ["audit-facets"], queryFn: () => api<Facets>("/api/audit/facets") });

  const before = pages[pages.length - 1];
  const qs = new URLSearchParams({ size: "50" });
  if (applied.user) qs.set("user", applied.user);
  if (applied.action) qs.set("action", applied.action);
  if (applied.connection) qs.set("connection", applied.connection);
  if (applied.from) qs.set("from", dayStart(applied.from));
  if (applied.to) qs.set("to", dayStart(applied.to, 1));
  if (before) qs.set("before", before);
  const rows = useQuery({
    queryKey: ["audit", qs.toString()],
    queryFn: () => api<{ data: AuditRow[]; next: string | null }>(`/api/audit?${qs.toString()}`),
  });

  const submit = (e: FormEvent) => { e.preventDefault(); setPages([]); setApplied(form); };
  const set = (k: keyof Filters) => (e: { target: { value: string } }) => setForm((f) => ({ ...f, [k]: e.target.value }));
  const names = new Map((facets.data?.connections ?? []).map((c) => [c.id, c.name]));

  return (
    <>
      <div className="page-head"><h1>Audit log</h1></div>
      <p className="muted small">Every sign-in and every change made through the console, with what changed. Secrets were masked when recorded.</p>
      <form className="row card" onSubmit={submit} aria-label="Audit filters">
        <label htmlFor="a-user">User</label>
        <select id="a-user" value={form.user} onChange={set("user")}>
          <option value="">Anyone</option>
          {facets.data?.users.map((u) => <option key={u} value={u}>{u}</option>)}
        </select>
        <label htmlFor="a-action">Action</label>
        <select id="a-action" value={form.action} onChange={set("action")}>
          <option value="">Any</option>
          {actionOptions(facets.data?.actions ?? []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <label htmlFor="a-conn">Connection</label>
        <select id="a-conn" value={form.connection} onChange={set("connection")}>
          <option value="">Any</option>
          {facets.data?.connections.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
        </select>
        <label htmlFor="a-from">From</label>
        <input id="a-from" type="date" value={form.from} onChange={set("from")} />
        <label htmlFor="a-to">To</label>
        <input id="a-to" type="date" value={form.to} onChange={set("to")} />
        <button type="submit" className="btn-secondary">Filter</button>
        {JSON.stringify(applied) !== JSON.stringify(EMPTY) && (
          <button type="button" className="btn-ghost" onClick={() => { setForm(EMPTY); setApplied(EMPTY); setPages([]); }}>Clear</button>
        )}
      </form>
      {rows.isError && <div className="alert alert-danger" role="alert"><strong>Cannot load the audit log</strong>{rows.error.message}</div>}
      <div className="card">
        <table>
          <thead><tr><th>When</th><th>Who</th><th>What</th><th>Connection</th><th>Result</th><th>From</th></tr></thead>
          <tbody>
            {rows.isPending && <tr><td colSpan={6} className="muted">Loading…</td></tr>}
            {rows.data?.data.map((r) => <Entry key={r.id} row={r} connName={names} />)}
            {rows.data?.data.length === 0 && <tr><td colSpan={6} className="muted">Nothing recorded{JSON.stringify(applied) !== JSON.stringify(EMPTY) ? " with these filters" : ""}.</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="row">
        {pages.length > 0 && <button className="btn-secondary" onClick={() => setPages(pages.slice(0, -1))}>Newer</button>}
        {rows.data?.next && <button className="btn-secondary" onClick={() => setPages([...pages, rows.data!.next!])}>Older</button>}
      </div>
    </>
  );
}

function Entry({ row, connName }: { row: AuditRow; connName: Map<string, string> }) {
  const [open, setOpen] = useState(false);
  const d = row.detail;
  const conn = d.connection as { id?: string; name?: string; env?: string } | undefined;
  const result = outcome(row);
  const diff = d.before !== undefined || d.after !== undefined ? changes(d.before ?? null, d.after ?? null) : [];
  const created = row.action === "entity.created";
  const deleted = row.action === "entity.deleted";
  return (
    <>
      <tr>
        <td className="small mono" title={row.ts}>{new Date(row.ts).toLocaleString()}</td>
        <td>{row.user ?? <span className="muted">unknown</span>}</td>
        <td>
          <button className="btn-ghost" aria-expanded={open} onClick={() => setOpen(!open)}>{summary(row)}</button>
        </td>
        <td>{conn?.id ? <>{connName.get(conn.id) ?? conn.name}{conn.env ? <span className="muted small"> {conn.env}</span> : null}</> : ""}</td>
        <td>{result === "ok" ? <span className="badge badge-success">ok</span>
          : result === "failed" ? <span className="badge badge-danger">{typeof d.status === "number" && d.status > 0 ? `failed (${d.status})` : "failed"}</span>
          : ""}</td>
        <td className="small mono">{row.ip ?? ""}</td>
      </tr>
      {open && (
        <tr>
          <td colSpan={6}>
            {(created || deleted) && (d.after || d.before) ? (
              <table aria-label="Fields">
                <thead><tr><th>Field</th><th>{created ? "Value" : "Value before deleting"}</th></tr></thead>
                <tbody>{Object.entries((created ? d.after : d.before) as Record<string, unknown>).map(([k, v]) => (
                  <tr key={k}><td className="mono">{k}</td><td className="mono small">{show(v)}</td></tr>
                ))}</tbody>
              </table>
            ) : diff.length > 0 ? (
              <table aria-label="Changes">
                <thead><tr><th>Field</th><th>Before</th><th>After</th></tr></thead>
                <tbody>{diff.map((c) => (
                  <tr key={c.path}><td className="mono">{c.path}</td><td className="mono small">{show(c.before)}</td><td className="mono small">{show(c.after)}</td></tr>
                ))}</tbody>
              </table>
            ) : null}
            <details>
              <summary>Full record</summary>
              <pre className="mono small">{JSON.stringify(row.detail, null, 2)}</pre>
            </details>
          </td>
        </tr>
      )}
    </>
  );
}
