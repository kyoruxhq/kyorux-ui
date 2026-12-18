import { useMemo, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Connection } from "../lib/api";
import { parseSchema, type Entity, type Field } from "../lib/schema";
import { commonName, expiry, LEVEL, soonest, warnings, WARN_DAYS, type CertRow, type Overview } from "../lib/certs";
import { confirmLive, EntityForm, text } from "./Entities";

type Kind = "certificates" | "ca_certificates";
const PEM_FIELDS = new Set(["cert", "key", "cert_alt", "key_alt"]);
const TITLE: Record<Kind, string> = { certificates: "Certificates", ca_certificates: "CA certificates" };

/** Certificates (with SNIs) and CA certificates, with expiry warnings at 30/15/7 days. */
export function CertificatesPage({ conn, canWrite }: { conn: Connection; canWrite: boolean }) {
  const [kind, setKind] = useState<Kind>("certificates");
  const [open, setOpen] = useState<Entity | "new" | null>(null);
  const overview = useQuery({
    queryKey: ["entities", conn.id, "certificates-overview"],
    queryFn: () => api<Overview>(`/api/connections/${conn.id}/certificates/overview`),
  });
  const rows = (kind === "certificates" ? overview.data?.certificates : overview.data?.caCertificates) ?? [];
  const warn = warnings([...(overview.data?.certificates ?? []), ...(overview.data?.caCertificates ?? [])]);

  return (
    <>
      <div className="page-head">
        <h1>Certificates</h1>
        {canWrite && !open && <button className="btn-primary" onClick={() => setOpen("new")}>New {kind === "certificates" ? "certificate" : "CA certificate"}</button>}
      </div>
      {!canWrite && <p className="muted small">Read-only: your role, this connection or the gateway (DB-less, ingress controller or a read-only token) does not allow changes. The dashboard shows why.</p>}
      {(warn.expired > 0 || warn.soon > 0) && (
        <div className={`alert ${warn.expired ? "alert-danger" : "alert-warning"}`} role="status" aria-label="Expiry warnings">
          <strong>{[warn.expired && `${warn.expired} expired`, warn.soon && `${warn.soon} expiring within ${WARN_DAYS[0]} days`].filter(Boolean).join(", ")}</strong>
          Renew them before clients start failing the TLS handshake.
        </div>
      )}
      <div className="row tabs" role="tablist" aria-label="Certificate types">
        {(Object.keys(TITLE) as Kind[]).map((k) => (
          <button key={k} role="tab" aria-selected={kind === k} className={kind === k ? "btn-secondary" : "btn-ghost"}
            onClick={() => { setKind(k); setOpen(null); }}>{TITLE[k]}</button>
        ))}
      </div>
      {open && <CertForm key={open === "new" ? `new-${kind}` : text(open.id)} conn={conn} kind={kind}
        {...(open === "new" ? {} : { current: open })} canWrite={canWrite} onDone={() => setOpen(null)} />}
      {overview.isError && <div className="alert alert-danger" role="alert"><strong>Cannot load certificates</strong>{overview.error.message}</div>}
      {overview.data?.truncated && <div className="alert alert-warning" role="status">More than 1000: only the first 1000 are shown.</div>}
      <CertTable conn={conn} kind={kind} rows={rows} loading={overview.isPending} canWrite={canWrite} onOpen={setOpen} />
    </>
  );
}

function CertTable({ conn, kind, rows, loading, canWrite, onOpen }: {
  conn: Connection; kind: Kind; rows: CertRow[]; loading: boolean; canWrite: boolean; onOpen: (e: Entity) => void;
}) {
  const qc = useQueryClient();
  const base = `/api/connections/${conn.id}/entities/${kind}`;
  const edit = useMutation({
    mutationFn: (id: string) => api<Entity>(`${base}/${id}`),
    onSuccess: onOpen,
  });
  const del = useMutation({
    mutationFn: async (r: CertRow) => {
      const name = commonName(r.cert?.subject) || r.id;
      if (conn.env !== "live" && !window.confirm(`Delete the ${kind === "certificates" ? "certificate" : "CA certificate"} ${name} in ${conn.name}?`)) return;
      const headers = confirmLive(conn, `delete ${name}`);
      if (!headers) throw new Error("Not deleted: the connection name did not match.");
      await api(`${base}/${r.id}`, { method: "DELETE", headers });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["entities", conn.id] }),
  });
  const sorted = [...rows].sort((a, b) => Date.parse(soonest(a)?.notAfter ?? "") - Date.parse(soonest(b)?.notAfter ?? ""));
  const cols = kind === "certificates" ? 6 : 5;
  return (
    <>
      {(edit.isError || del.isError) && <p className="error" role="alert">{(edit.error ?? del.error)?.message}</p>}
      <div className="card">
        <table>
          <thead><tr>
            <th>Subject</th>{kind === "certificates" && <th>SNIs</th>}<th>Names</th><th>Expires</th><th>Issuer</th>
            <th><span className="sr-only">Actions</span></th>
          </tr></thead>
          <tbody>
            {loading && <tr><td colSpan={cols} className="muted">Loading…</td></tr>}
            {sorted.map((r) => {
              const c = soonest(r);
              const e = expiry(c?.notAfter);
              return (
                <tr key={r.id}>
                  <td>{c ? commonName(r.cert?.subject) : <span className="muted mono">{r.id}</span>}</td>
                  {kind === "certificates" && <td className="mono small">{(r.snis ?? []).join(", ")}</td>}
                  <td className="mono small">{(r.cert?.sans ?? []).map((s) => s.replace(/^DNS:/, "")).join(", ")}</td>
                  <td>
                    <span className={`badge ${LEVEL[e.level].badge}`}>{LEVEL[e.level].label(e.days)}</span>
                    {c && <span className="muted small"> {c.notAfter.slice(0, 10)}</span>}
                  </td>
                  <td className="small">{c ? (c.selfSigned ? "Self-signed" : commonName(c.issuer)) : ""}</td>
                  <td className="row">
                    <button className="btn-ghost" onClick={() => edit.mutate(r.id)}>{canWrite ? "Edit" : "View"}</button>
                    {canWrite && <button className="btn-ghost danger" onClick={() => del.mutate(r)}>Delete</button>}
                  </td>
                </tr>
              );
            })}
            {!loading && rows.length === 0 && <tr><td colSpan={cols} className="muted">No {TITLE[kind].toLowerCase()}.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}

/** The generic schema form, with the PEM fields as text areas. */
function CertForm({ conn, kind, current, canWrite, onDone }: { conn: Connection; kind: Kind; current?: Entity; canWrite: boolean; onDone: () => void }) {
  const schema = useQuery({
    queryKey: ["schema", conn.id, kind],
    queryFn: () => api<{ fields?: Array<Record<string, never>> }>(`/api/connections/${conn.id}/schemas/entities/${kind}`),
  });
  const fields = useMemo<Field[]>(() => (schema.data ? parseSchema(schema.data) : [])
    .filter((f) => f.name !== "cert_digest")
    .map((f) => (PEM_FIELDS.has(f.name) ? { ...f, multiline: true } : f)), [schema.data]);
  if (schema.isError) return <p className="error" role="alert">{schema.error.message}</p>;
  if (fields.length === 0) return <p className="muted">Loading…</p>;
  return <EntityForm conn={conn} kind={kind} fields={fields} {...(current ? { current } : {})} canWrite={canWrite} onDone={onDone} />;
}
