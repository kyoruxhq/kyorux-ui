import { useMemo, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Connection, type Page } from "../lib/api";
import { buildBody, initialValues, parseSchema, REDACTED, validate, type Entity, type Field, type FormValues } from "../lib/schema";
import { consumerAccess, expiresIn, expiringSoon, SOON_DAYS, TTL_UNITS, ttlSeconds, type Access, type Plugin, type Route, type TtlUnit } from "../lib/access";
import { SchemaForm } from "../components/SchemaForm";
import { confirmLive, EntitiesPage, fieldErrors, text } from "./Entities";

/** Consumer credentials (spec admin-console.md section 4): one section per type. */
const CREDENTIALS: Array<{ entity: string; title: string; secrets: string[]; revealable: boolean }> = [
  { entity: "key-auths", title: "Key auth (API keys)", secrets: ["key"], revealable: true },
  { entity: "basic-auths", title: "Basic auth", secrets: ["password"], revealable: false },
  { entity: "jwts", title: "JWT", secrets: ["secret"], revealable: true },
  { entity: "hmac-auths", title: "HMAC auth", secrets: ["secret"], revealable: true },
  { entity: "oauth2", title: "OAuth 2.0 applications", secrets: ["client_secret"], revealable: true },
];
type Cred = (typeof CREDENTIALS)[number];

const TABS = ["Credentials", "Groups", "Plugins", "Access"] as const;
type Tab = (typeof TABS)[number];

const consumerName = (c: Entity) => text(c.username) || text(c.custom_id) || text(c.id);
const all = <T,>(connId: string, path: string) => ({
  queryKey: ["entities", connId, ...path.split("/"), "all"],
  queryFn: () => api<Page<T>>(`/api/connections/${connId}/entities/${path}?size=1000`),
});

/** Consumers list, with keys about to expire, and a consumer's own page. */
export function ConsumersPage({ conn, canWrite, canReveal }: { conn: Connection; canWrite: boolean; canReveal: boolean }) {
  const [open, setOpen] = useState<Entity | null>(null);
  if (open) return <ConsumerDetail conn={conn} consumer={open} canWrite={canWrite} canReveal={canReveal} onBack={() => setOpen(null)} />;
  return (
    <EntitiesPage conn={conn} kind="consumers" canWrite={canWrite}
      above={<ExpiringKeys conn={conn} onOpen={setOpen} />}
      rowAction={(e) => <button className="btn-secondary" onClick={() => setOpen(e)}>Open</button>} />
  );
}

/** "Expiring soon" filter: API keys whose TTL ends within SOON_DAYS days. */
function ExpiringKeys({ conn, onOpen }: { conn: Connection; onOpen: (c: Entity) => void }) {
  const keys = useQuery(all<Entity>(conn.id, "key-auths"));
  const consumers = useQuery(all<Entity>(conn.id, "consumers"));
  const soon = (keys.data?.data ?? []).filter((k) => expiringSoon(k.ttl));
  if (soon.length === 0) return null;
  const byId = new Map((consumers.data?.data ?? []).map((c) => [text(c.id), c]));
  soon.sort((a, b) => Number(a.ttl) - Number(b.ttl));
  return (
    <details className="card">
      <summary><span className="badge badge-warning">{soon.length}</span> API keys expire within {SOON_DAYS} days</summary>
      <table>
        <thead><tr><th>Consumer</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
        <tbody>
          {soon.map((k) => {
            const c = byId.get(text((k.consumer as { id?: string } | null)?.id));
            return (
              <tr key={text(k.id)}>
                <td>{c ? consumerName(c) : text((k.consumer as { id?: string } | null)?.id)}</td>
                <td>{expiresIn(k.ttl)}</td>
                <td>{c && <button className="btn-ghost" onClick={() => onOpen(c)}>Open</button>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </details>
  );
}

function ConsumerDetail({ conn, consumer, canWrite, canReveal, onBack }: {
  conn: Connection; consumer: Entity; canWrite: boolean; canReveal: boolean; onBack: () => void;
}) {
  const [tab, setTab] = useState<Tab>("Credentials");
  const id = text(consumer.id);
  return (
    <>
      <div className="page-head">
        <h1>Consumer {consumerName(consumer)}</h1>
        <button className="btn-ghost" onClick={onBack}>Back to consumers</button>
      </div>
      <p className="muted small mono">id {id}{consumer.custom_id ? ` · custom id ${text(consumer.custom_id)}` : ""}</p>
      <div className="row tabs" role="tablist" aria-label="Consumer sections">
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? "btn-secondary" : "btn-ghost"} onClick={() => setTab(t)}>{t}</button>
        ))}
      </div>
      <div role="tabpanel" aria-label={tab}>
        {tab === "Credentials" && CREDENTIALS.map((c) => <Credentials key={c.entity} conn={conn} consumerId={id} cred={c} canWrite={canWrite} canReveal={canReveal} />)}
        {tab === "Groups" && <Groups conn={conn} consumerId={id} canWrite={canWrite} />}
        {tab === "Plugins" && <ConsumerPlugins conn={conn} consumerId={id} />}
        {tab === "Access" && <AccessView conn={conn} consumerId={id} />}
      </div>
    </>
  );
}

/** Columns from the credential schema: simple fields only, the consumer link left out. */
const credentialColumns = (fields: Field[]) => fields.filter((f) => f.name !== "consumer" && f.name !== "tags" && f.kind !== "json");
const show = (v: unknown) => (Array.isArray(v) ? v.join(", ") : text(v));

function Credentials({ conn, consumerId, cred, canWrite, canReveal }: {
  conn: Connection; consumerId: string; cred: Cred; canWrite: boolean;
  /** Admins only (spec section 7); the server checks it too. */
  canReveal: boolean;
}) {
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [created, setCreated] = useState<Record<string, string> | null>(null);
  const [revealed, setRevealed] = useState<Record<string, Record<string, string>>>({});
  const base = `/api/connections/${conn.id}/entities/consumers/${consumerId}/${cred.entity}`;
  const schema = useQuery({
    queryKey: ["schema", conn.id, cred.entity],
    queryFn: () => api<{ fields?: never[] }>(`/api/connections/${conn.id}/schemas/entities/${cred.entity}`),
  });
  const fields = useMemo(() => (schema.data ? parseSchema(schema.data).filter((f) => f.name !== "consumer") : []), [schema.data]);
  const rows = useQuery({ queryKey: ["entities", conn.id, "consumers", consumerId, cred.entity], queryFn: () => api<Page<Entity>>(`${base}?size=1000`) });
  const refresh = () => qc.invalidateQueries({ queryKey: ["entities", conn.id] });

  const reveal = useMutation({
    mutationFn: (credId: string) => api<Record<string, string>>(`${base}/${credId}/reveal`, { method: "POST" }),
    onSuccess: (data, credId) => setRevealed((r) => ({ ...r, [credId]: data })),
  });
  const del = useMutation({
    mutationFn: async (e: Entity) => {
      if (conn.env !== "live" && !window.confirm(`Delete this ${cred.title} credential in ${conn.name}?`)) return;
      const headers = confirmLive(conn, "delete the credential");
      if (!headers) throw new Error("Not deleted: the connection name did not match.");
      await api(`${base}/${text(e.id)}`, { method: "DELETE", headers });
    },
    onSuccess: refresh,
  });

  const columns = credentialColumns(fields);
  const isKey = cred.entity === "key-auths";
  return (
    <section className="card" aria-label={cred.title}>
      <div className="page-head">
        <h2>{cred.title}</h2>
        {canWrite && !adding && fields.length > 0 && <button className="btn-secondary" onClick={() => { setCreated(null); setAdding(true); }}>Add</button>}
      </div>
      {created && (
        <div className="alert alert-warning" role="status">
          <strong>Copy it now: it is shown only once</strong>
          {Object.entries(created).map(([k, v]) => <div key={k}><span className="muted">{k}</span> <code className="mono">{v}</code></div>)}
          <button className="btn-ghost" onClick={() => setCreated(null)}>Done</button>
        </div>
      )}
      {adding && (
        <CredentialForm conn={conn} base={base} cred={cred} fields={fields}
          onCreated={(e) => {
            setAdding(false);
            const secrets = Object.fromEntries(cred.secrets.filter((s) => typeof e[s] === "string" && e[s] !== REDACTED).map((s) => [s, String(e[s])]));
            if (Object.keys(secrets).length) setCreated(secrets);
            void refresh();
          }}
          onCancel={() => setAdding(false)} />
      )}
      {(rows.isError || schema.isError) && <p className="error" role="alert">{(rows.error ?? schema.error)?.message}</p>}
      {del.isError && <p className="error" role="alert">{del.error.message}</p>}
      {reveal.isError && <p className="error" role="alert">{reveal.error.message}</p>}
      {rows.data && rows.data.data.length === 0 && <p className="muted">None.</p>}
      {rows.data && rows.data.data.length > 0 && (
        <table>
          <thead><tr>{columns.map((c) => <th key={c.name}>{c.name}</th>)}{isKey && <th>Expires</th>}<th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {rows.data.data.map((e) => {
              const eid = text(e.id);
              const hidden = cred.secrets.some((s) => e[s] === REDACTED) && !revealed[eid];
              return (
                <tr key={eid}>
                  {columns.map((c) => {
                    const v = revealed[eid]?.[c.name] ?? e[c.name];
                    return <td key={c.name} className="mono">{v === REDACTED ? <span className="muted">hidden</span> : show(v)}</td>;
                  })}
                  {isKey && <td>{expiringSoon(e.ttl) ? <span className="badge badge-warning">{expiresIn(e.ttl)}</span> : expiresIn(e.ttl)}</td>}
                  <td className="row">
                    {canReveal && cred.revealable && hidden && (
                      <button className="btn-ghost" title="Shows the secret; the reveal is recorded in the audit log" onClick={() => reveal.mutate(eid)}>Reveal</button>
                    )}
                    {canWrite && <button className="btn-ghost danger" onClick={() => del.mutate(e)}>Delete</button>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
      {cred.entity === "basic-auths" && <p className="muted small">The gateway stores a hash of each password: it cannot be shown again.</p>}
    </section>
  );
}

function CredentialForm({ conn, base, cred, fields, onCreated, onCancel }: {
  conn: Connection; base: string; cred: Cred; fields: Field[]; onCreated: (e: Entity) => void; onCancel: () => void;
}) {
  const [values, setValues] = useState<FormValues>(() => initialValues(fields));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const [ttl, setTtl] = useState("");
  const [unit, setUnit] = useState<TtlUnit>("days");
  const isKey = cred.entity === "key-auths";

  const save = useMutation({
    mutationFn: async () => {
      const local = validate(fields, values);
      const seconds = isKey ? ttlSeconds(ttl, unit) : null;
      if (Number.isNaN(seconds)) local.ttl = "A whole number greater than 0";
      setErrors(local);
      if (Object.keys(local).length > 0) throw new Error("Check the highlighted fields.");
      const body = { ...buildBody(fields, values), ...(seconds ? { ttl: seconds } : {}) };
      const headers = confirmLive(conn, "create the credential");
      if (!headers) throw new Error("Not saved: the connection name did not match.");
      return api<Entity>(base, { method: "POST", body, headers });
    },
    onSuccess: onCreated,
    onError: (e) => { setErrors((prev) => ({ ...prev, ...fieldErrors(e) })); setMessage(e.message); },
  });
  const submit = (e: FormEvent) => { e.preventDefault(); setMessage(null); save.mutate(); };

  return (
    <form className="form" onSubmit={submit} aria-label={`New ${cred.title} credential`}>
      {isKey && <p className="muted small">Leave the key empty to let the gateway generate one.</p>}
      <SchemaForm connectionId={conn.id} fields={fields} values={values} errors={errors} disabled={false}
        onChange={(n, v) => setValues((prev) => ({ ...prev, [n]: v }))} />
      {isKey && (
        <div className="field">
          <label htmlFor="key-ttl">Expires after (empty: never)</label>
          <div className="row">
            <input id="key-ttl" inputMode="numeric" value={ttl} onChange={(e) => setTtl(e.target.value)} aria-invalid={Boolean(errors.ttl)} />
            <label htmlFor="key-ttl-unit" className="sr-only">Unit</label>
            <select id="key-ttl-unit" value={unit} onChange={(e) => setUnit(e.target.value as TtlUnit)}>
              {Object.keys(TTL_UNITS).map((u) => <option key={u} value={u}>{u}</option>)}
            </select>
          </div>
          {errors.ttl && <p className="error" role="alert">{errors.ttl}</p>}
        </div>
      )}
      {message && <p className="error" role="alert">{message}</p>}
      <div className="row form-actions">
        <button type="submit" className="btn-primary" disabled={save.isPending}>Create</button>
        <button type="button" className="btn-ghost" onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

/** ACL groups of the consumer (Konga's groups screen). */
function Groups({ conn, consumerId, canWrite }: { conn: Connection; consumerId: string; canWrite: boolean }) {
  const qc = useQueryClient();
  const [group, setGroup] = useState("");
  const base = `/api/connections/${conn.id}/entities/consumers/${consumerId}/acls`;
  const mine = useQuery({ queryKey: ["entities", conn.id, "consumers", consumerId, "acls"], queryFn: () => api<Page<Entity>>(`${base}?size=1000`) });
  const known = useQuery(all<Entity>(conn.id, "acls"));
  const groups = (mine.data?.data ?? []).map((a) => text(a.group));
  const suggestions = [...new Set((known.data?.data ?? []).map((a) => text(a.group)))].filter((g) => !groups.includes(g)).sort();
  const refresh = () => qc.invalidateQueries({ queryKey: ["entities", conn.id] });

  const add = useMutation({
    mutationFn: async () => {
      const g = group.trim();
      if (!g) throw new Error("Type a group name.");
      if (groups.includes(g)) throw new Error(`Already in ${g}.`);
      const headers = confirmLive(conn, `add the group ${g}`);
      if (!headers) throw new Error("Not saved: the connection name did not match.");
      await api(base, { method: "POST", body: { group: g }, headers });
    },
    onSuccess: () => { setGroup(""); void refresh(); },
  });
  const remove = useMutation({
    mutationFn: async (a: Entity) => {
      const headers = confirmLive(conn, `remove the group ${text(a.group)}`);
      if (!headers) throw new Error("Not removed: the connection name did not match.");
      await api(`${base}/${text(a.id)}`, { method: "DELETE", headers });
    },
    onSuccess: refresh,
  });

  return (
    <section className="card" aria-label="Groups">
      <h2>Groups (ACL)</h2>
      <p className="muted small">The acl plugin allows or denies routes by these groups.</p>
      {mine.isError && <p className="error" role="alert">{mine.error.message}</p>}
      <ul className="chips" aria-label="Groups of this consumer">
        {(mine.data?.data ?? []).map((a) => (
          <li key={text(a.id)} className="chip">
            <span className="mono">{text(a.group)}</span>
            {canWrite && <button className="btn-ghost danger" aria-label={`Remove group ${text(a.group)}`} onClick={() => remove.mutate(a)}>×</button>}
          </li>
        ))}
        {mine.data?.data.length === 0 && <li className="muted">In no group.</li>}
      </ul>
      {canWrite && (
        <form className="row" onSubmit={(e) => { e.preventDefault(); add.mutate(); }}>
          <label htmlFor="new-group" className="sr-only">Group</label>
          <input id="new-group" list="known-groups" placeholder="Group name" value={group} onChange={(e) => setGroup(e.target.value)} />
          <datalist id="known-groups">{suggestions.map((g) => <option key={g} value={g} />)}</datalist>
          <button type="submit" className="btn-secondary" disabled={add.isPending}>Add to group</button>
        </form>
      )}
      {(add.isError || remove.isError) && <p className="error" role="alert">{(add.error ?? remove.error)?.message}</p>}
    </section>
  );
}

/** Plugins scoped to this consumer (managed on the Plugins page). */
function ConsumerPlugins({ conn, consumerId }: { conn: Connection; consumerId: string }) {
  const rows = useQuery({
    queryKey: ["entities", conn.id, "consumers", consumerId, "plugins"],
    queryFn: () => api<Page<Entity>>(`/api/connections/${conn.id}/entities/consumers/${consumerId}/plugins?size=1000`),
  });
  return (
    <section className="card" aria-label="Consumer plugins">
      <h2>Plugins for this consumer</h2>
      <p className="muted small">Add or change them on the Plugins page, with "Applies to: Consumer".</p>
      {rows.isError && <p className="error" role="alert">{rows.error.message}</p>}
      {rows.data?.data.length === 0 && <p className="muted">None.</p>}
      {rows.data && rows.data.data.length > 0 && (
        <table>
          <thead><tr><th>Plugin</th><th>Enabled</th></tr></thead>
          <tbody>{rows.data.data.map((p) => <tr key={text(p.id)}><td className="mono">{text(p.name)}</td><td>{p.enabled === false ? "off" : "on"}</td></tr>)}</tbody>
        </table>
      )}
    </section>
  );
}

const STATUS: Record<Access["status"], { label: string; badge: string }> = {
  allowed: { label: "Allowed", badge: "badge-success" },
  open: { label: "Open to anyone", badge: "badge-info" },
  anonymous: { label: "As anonymous", badge: "badge-warning" },
  denied: { label: "Denied", badge: "badge-danger" },
  unknown: { label: "Depends", badge: "badge-warning" },
};

/** Services and routes the consumer can reach, from the auth and ACL plugins (Konga's access view). */
function AccessView({ conn, consumerId }: { conn: Connection; consumerId: string }) {
  const routes = useQuery(all<Route>(conn.id, "routes"));
  const plugins = useQuery(all<Plugin>(conn.id, "plugins"));
  const services = useQuery(all<{ id: string; name?: string | null }>(conn.id, "services"));
  const acls = useQuery({
    queryKey: ["entities", conn.id, "consumers", consumerId, "acls"],
    queryFn: () => api<Page<Entity>>(`/api/connections/${conn.id}/entities/consumers/${consumerId}/acls?size=1000`),
  });
  const creds = useQuery({
    queryKey: ["entities", conn.id, "consumers", consumerId, "credential-types"],
    queryFn: async () => {
      const has = await Promise.all(CREDENTIALS.map(async (c) => {
        const p = await api<Page<Entity>>(`/api/connections/${conn.id}/entities/consumers/${consumerId}/${c.entity}?size=1`);
        return p.data.length > 0 ? c.entity : null;
      }));
      return new Set(has.filter((x): x is string => x !== null));
    },
  });
  const queries = [routes, plugins, services, acls, creds];
  const failed = queries.find((q) => q.isError);
  if (failed) return <p className="error" role="alert">{failed.error!.message}</p>;
  if (queries.some((q) => q.isPending)) return <p className="muted">Loading…</p>;

  const names = new Map((services.data!.data).map((s) => [s.id, s.name ?? s.id]));
  const groups = acls.data!.data.map((a) => text(a.group));
  const rows = consumerAccess(routes.data!.data, plugins.data!.data, creds.data!, groups);
  const truncated = Boolean(routes.data!.next || plugins.data!.next);
  return (
    <section className="card" aria-label="Access">
      <h2>What this consumer can reach</h2>
      <p className="muted small">Worked out from the authentication and ACL plugins; no traffic is sent. Other plugins (IP restriction, rate limits) can still block a request.</p>
      {truncated && <div className="alert alert-warning" role="status">More than 1000 routes or plugins: only the first 1000 are shown.</div>}
      <table>
        <thead><tr><th>Route</th><th>Service</th><th>Access</th><th>Why</th></tr></thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.route.id}>
              <td>{text(r.route.name) || <span className="mono">{r.route.id}</span>}</td>
              <td>{r.route.service?.id ? names.get(r.route.service.id) ?? r.route.service.id : ""}</td>
              <td><span className={`badge ${STATUS[r.status].badge}`}>{STATUS[r.status].label}</span></td>
              <td className="small">{r.reasons.join("; ")}</td>
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan={4} className="muted">No routes.</td></tr>}
        </tbody>
      </table>
    </section>
  );
}
