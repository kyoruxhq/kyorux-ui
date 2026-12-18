import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, CONFIRM_HEADER, type Connection, type Page } from "../lib/api";
import { buildBody, initialValues, parseSchema, validate, type Entity, type Field, type FormValues } from "../lib/schema";
import { SchemaForm } from "../components/SchemaForm";

export type EntityKind = "services" | "routes" | "consumers" | "upstreams" | "certificates" | "ca_certificates";

type Column = { title: string; value: (e: Entity, names: Map<string, string>) => string };

const list = (v: unknown) => (Array.isArray(v) ? v.join(", ") : "");
export const text = (v: unknown) => (v === null || v === undefined ? "" : String(v));

const COLUMNS: Record<EntityKind, Column[]> = {
  services: [
    { title: "Name", value: (e) => text(e.name) },
    { title: "Protocol", value: (e) => text(e.protocol) },
    { title: "Host", value: (e) => text(e.host) },
    { title: "Port", value: (e) => text(e.port) },
    { title: "Path", value: (e) => text(e.path) },
    { title: "Tags", value: (e) => list(e.tags) },
  ],
  routes: [
    { title: "Name", value: (e) => text(e.name) },
    { title: "Service", value: (e, names) => {
      const id = (e.service as { id?: string } | null)?.id;
      return id ? names.get(id) ?? id : "";
    } },
    { title: "Protocols", value: (e) => list(e.protocols) },
    { title: "Hosts", value: (e) => list(e.hosts) },
    { title: "Paths", value: (e) => list(e.paths) },
    { title: "Methods", value: (e) => list(e.methods) },
    { title: "Tags", value: (e) => list(e.tags) },
  ],
  consumers: [
    { title: "Name", value: (e) => text(e.username) },
    { title: "Custom ID", value: (e) => text(e.custom_id) },
    { title: "Tags", value: (e) => list(e.tags) },
  ],
  // certificates: listed by the Certificates page from the overview endpoint
  certificates: [{ title: "Name", value: (e) => text(e.id) }],
  ca_certificates: [{ title: "Name", value: (e) => text(e.id) }],
  upstreams: [
    { title: "Name", value: (e) => text(e.name) },
    { title: "Algorithm", value: (e) => text(e.algorithm) },
    { title: "Health checks", value: (e) => healthChecks(e) },
    { title: "Tags", value: (e) => list(e.tags) },
  ],
};

/** Which health checks an upstream runs (active probes, passive from real traffic). */
function healthChecks(e: Entity): string {
  const hc = e.healthchecks as { active?: { healthy?: { interval?: number }; unhealthy?: { interval?: number } }; passive?: { unhealthy?: Record<string, number> } } | null;
  const active = Boolean(hc?.active?.healthy?.interval || hc?.active?.unhealthy?.interval);
  const passive = Object.entries(hc?.passive?.unhealthy ?? {}).some(([k, v]) => k !== "http_statuses" && typeof v === "number" && v > 0);
  return [active && "active", passive && "passive"].filter(Boolean).join(" + ") || "off";
}

const TITLE: Record<EntityKind, { plural: string; singular: string }> = {
  services: { plural: "Services", singular: "service" },
  routes: { plural: "Routes", singular: "route" },
  consumers: { plural: "Consumers", singular: "consumer" },
  upstreams: { plural: "Upstreams", singular: "upstream" },
  certificates: { plural: "Certificates", singular: "certificate" },
  ca_certificates: { plural: "CA certificates", singular: "CA certificate" },
};

/** What a row is called in titles and confirmations. */
const label = (e: Entity) => text(e.name) || text(e.username) || text(e.custom_id) || text(e.id);

/** Writes to a live connection need its name typed (the server checks the header too). */
export function confirmLive(conn: Connection, action: string): Record<string, string> | null {
  if (conn.env !== "live") return {};
  const typed = window.prompt(`${conn.name} is a live connection. Type its name to ${action}.`);
  return typed === conn.name ? { [CONFIRM_HEADER]: conn.name } : null;
}

/** Kong's field errors (400 schema violation) by top-level field. */
export function fieldErrors(err: unknown): Record<string, string> {
  if (!(err instanceof ApiError) || err.status !== 400) return {};
  const fields = (err.body as { fields?: Record<string, unknown> } | undefined)?.fields;
  if (!fields || typeof fields !== "object") return {};
  return Object.fromEntries(Object.entries(fields).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]));
}

export function EntityForm({ conn, kind, fields, current, canWrite, onDone }: {
  conn: Connection; kind: EntityKind; fields: Field[]; current?: Entity; canWrite: boolean; onDone: () => void;
}) {
  const qc = useQueryClient();
  const [values, setValues] = useState<FormValues>(() => initialValues(fields, current));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const editing = Boolean(current?.id);
  const base = `/api/connections/${conn.id}/entities/${kind}`;

  const save = useMutation({
    mutationFn: async () => {
      const local = validate(fields, values);
      setErrors(local);
      if (Object.keys(local).length > 0) throw new Error("Check the highlighted fields.");
      const body = buildBody(fields, values, current);
      if (editing && Object.keys(body).length === 0) return null;
      const headers = confirmLive(conn, editing ? "save the change" : "create it");
      if (!headers) throw new Error("Not saved: the connection name did not match.");
      return editing
        ? api<Entity>(`${base}/${String(current!.id)}`, { method: "PATCH", body, headers })
        : api<Entity>(base, { method: "POST", body, headers });
    },
    onSuccess: async () => { await qc.invalidateQueries({ queryKey: ["entities", conn.id] }); onDone(); },
    onError: (e) => { setErrors((prev) => ({ ...prev, ...fieldErrors(e) })); setMessage(e.message); },
  });

  const submit = (e: FormEvent) => { e.preventDefault(); setMessage(null); save.mutate(); };
  const name = current ? label(current) : "";

  return (
    <form className="card form" onSubmit={submit} aria-label={editing ? `Edit ${TITLE[kind].singular}` : `New ${TITLE[kind].singular}`}>
      <h2>{editing ? `${canWrite ? "Edit" : "View"} ${TITLE[kind].singular} ${name}` : `New ${TITLE[kind].singular}`}</h2>
      {editing && <p className="muted small mono">id {text(current!.id)}</p>}
      <SchemaForm connectionId={conn.id} fields={fields} values={values} errors={errors} disabled={!canWrite}
        onChange={(n, v) => setValues((prev) => ({ ...prev, [n]: v }))} />
      {message && <p className="error" role="alert">{message}</p>}
      <div className="row form-actions">
        {canWrite && <button type="submit" className="btn-primary" disabled={save.isPending}>{editing ? "Save" : "Create"}</button>}
        <button type="button" className="btn-ghost" onClick={onDone}>{canWrite ? "Cancel" : "Close"}</button>
      </div>
    </form>
  );
}

/** List, create, edit and delete one entity type of a connection (spec section 4). */
export function EntitiesPage({ conn, kind, canWrite, rowAction, above, actions }: {
  conn: Connection; kind: EntityKind; canWrite: boolean;
  /** Extra button per row (e.g. open a consumer). */
  rowAction?: (e: Entity) => ReactNode;
  /** Shown under the page title (e.g. extra filters). */
  above?: ReactNode;
  actions?: ReactNode;
}) {
  const qc = useQueryClient();
  const [offset, setOffset] = useState<string[]>([]);
  const [tags, setTags] = useState("");
  const [applied, setApplied] = useState("");
  const [open, setOpen] = useState<Entity | "new" | null>(null);
  const base = `/api/connections/${conn.id}/entities/${kind}`;
  const page = offset[offset.length - 1];

  const schema = useQuery({
    queryKey: ["editable-schema", conn.id, kind],
    queryFn: async () => {
      const schema = await api<Parameters<typeof parseSchema>[0]>(`/api/connections/${conn.id}/schemas/entities/${kind}`);
      const fields = Array.isArray(schema?.fields) ? parseSchema(schema) : [];
      if (fields.length === 0) throw new Error("The gateway response contains no editable fields.");
      return fields;
    },
  });
  const fields = schema.isSuccess ? schema.data : undefined;

  const params = new URLSearchParams({ size: "50" });
  if (page) params.set("offset", page);
  if (applied) params.set("tags", applied);
  const rows = useQuery({
    queryKey: ["entities", conn.id, kind, page ?? "", applied],
    queryFn: () => api<Page<Entity>>(`${base}?${params.toString()}`),
  });
  const services = useQuery({
    queryKey: ["entities", conn.id, "services", "options"],
    queryFn: () => api<Page<{ id: string; name?: string | null }>>(`/api/connections/${conn.id}/entities/services?size=1000`),
    enabled: kind === "routes",
  });
  const names = useMemo(() => new Map((services.data?.data ?? []).map((s) => [s.id, s.name ?? s.id])), [services.data]);

  const del = useMutation({
    mutationFn: async (e: Entity) => {
      const name = label(e);
      if (conn.env !== "live" && !window.confirm(`Delete the ${TITLE[kind].singular} ${name} in ${conn.name}?`)) return;
      const headers = confirmLive(conn, `delete ${name}`);
      if (!headers) throw new Error("Not deleted: the connection name did not match.");
      await api(`${base}/${text(e.id)}`, { method: "DELETE", headers });
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["entities", conn.id] }),
  });

  const columns = COLUMNS[kind];
  const t = TITLE[kind];

  return (
    <>
      <div className="page-head">
        <h1>{t.plural}</h1>
        {canWrite && !open && fields && <button className="btn-primary" onClick={() => setOpen("new")}>New {t.singular}</button>}
        {actions}
      </div>
      {!canWrite && <p className="muted small">Read-only: your role, this connection or the gateway (DB-less, ingress controller or a read-only token) does not allow changes. The dashboard shows why.</p>}
      {above}
      {schema.isError && (
        <div className="alert alert-danger" role="alert">
          <strong>Cannot load the {t.singular} schema</strong>
          <p>{schema.error.message}</p>
          <button type="button" className="btn-secondary" disabled={schema.isFetching}
            onClick={() => void schema.refetch()}>Retry</button>
        </div>
      )}
      {open && fields && (
        <EntityForm key={open === "new" ? "new" : text(open.id)} conn={conn} kind={kind} fields={fields}
          {...(open === "new" ? {} : { current: open })} canWrite={canWrite} onDone={() => setOpen(null)} />
      )}
      <form className="row" onSubmit={(e) => { e.preventDefault(); setOffset([]); setApplied(tags.trim()); }}>
        <label htmlFor="tag-filter">Tags</label>
        <input id="tag-filter" value={tags} placeholder="tag1,tag2" onChange={(e) => setTags(e.target.value)} />
        <button type="submit" className="btn-secondary">Filter</button>
      </form>
      {del.isError && <p className="error" role="alert">{del.error.message}</p>}
      {rows.isError && <div className="alert alert-danger" role="alert"><strong>Cannot load {t.plural.toLowerCase()}</strong>{rows.error.message}</div>}
      <div className="card">
        <table>
          <thead><tr>{columns.map((c) => <th key={c.title}>{c.title}</th>)}<th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {rows.isPending && <tr><td colSpan={columns.length + 1} className="muted">Loading…</td></tr>}
            {rows.data?.data.map((e) => (
              <tr key={text(e.id)}>
                {columns.map((c) => <td key={c.title} className={c.title === "Name" ? undefined : "mono"}>{c.value(e, names)}</td>)}
                <td className="row">
                  {rowAction?.(e)}
                  <button className="btn-ghost" disabled={!fields} onClick={() => setOpen(e)}>{canWrite ? "Edit" : "View"}</button>
                  {canWrite && <button className="btn-ghost danger" onClick={() => del.mutate(e)}>Delete</button>}
                </td>
              </tr>
            ))}
            {rows.data?.data.length === 0 && <tr><td colSpan={columns.length + 1} className="muted">No {t.plural.toLowerCase()}{applied ? " with these tags" : ""}.</td></tr>}
          </tbody>
        </table>
      </div>
      <div className="row">
        {offset.length > 0 && <button className="btn-secondary" onClick={() => setOffset(offset.slice(0, -1))}>Previous</button>}
        {rows.data?.next && <button className="btn-secondary" onClick={() => setOffset([...offset, rows.data!.next!])}>Next</button>}
      </div>
    </>
  );
}
