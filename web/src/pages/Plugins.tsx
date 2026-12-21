import { useMemo, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Connection, type Page } from "../lib/api";
import { buildBody, initialValues, parsePluginSchema, validate, type Entity, type Field, type FormValues } from "../lib/schema";
import { catalog, CATEGORIES, scopeBody, scopeOf, SCOPES, type Scope } from "../lib/plugins";
import { OidcFields } from "../components/OidcFields";
import { PrometheusOptions } from "../components/PrometheusOptions";
import { SchemaForm } from "../components/SchemaForm";
import { confirmLive, fieldErrors, text } from "./Entities";

type Named = { id: string; name?: string | null; username?: string | null };
type Names = Record<Exclude<Scope, "global">, Map<string, string>>;
type View = { kind: "list" } | { kind: "catalog" } | { kind: "form"; name: string; current?: Entity };

const SCOPE_LABEL: Record<Scope, string> = { global: "Global", services: "Service", routes: "Route", consumers: "Consumer" };
const RawSchemaKey = (conn: string, name: string) => ["schema", conn, "plugin", name];

/** Required fields without a default first (principle 4: common fields first). */
const requiredFirst = (fields: Field[]) =>
  [...fields].sort((a, b) => Number(b.required && b.default === undefined) - Number(a.required && a.default === undefined));

/** Kong's errors for the config record arrive nested under `config`. */
function configErrors(err: unknown): Record<string, string> {
  if (!(err instanceof ApiError) || err.status !== 400) return {};
  const config = (err.body as { fields?: { config?: Record<string, unknown> } } | undefined)?.fields?.config;
  if (!config || typeof config !== "object") return {};
  return Object.fromEntries(Object.entries(config).map(([k, v]) => [k, typeof v === "string" ? v : JSON.stringify(v)]));
}

function useNames(connId: string): Names {
  const fetchAll = (entity: string) => ({
    queryKey: ["entities", connId, entity, "options"],
    queryFn: () => api<Page<Named>>(`/api/connections/${connId}/entities/${entity}?size=1000`),
  });
  const services = useQuery(fetchAll("services"));
  const routes = useQuery(fetchAll("routes"));
  const consumers = useQuery(fetchAll("consumers"));
  return useMemo(() => {
    const map = (rows?: Named[]) => new Map((rows ?? []).map((r) => [r.id, r.name ?? r.username ?? r.id]));
    return { services: map(services.data?.data), routes: map(routes.data?.data), consumers: map(consumers.data?.data) };
  }, [services.data, routes.data, consumers.data]);
}

function appliesTo(plugin: Entity, names: Names): string {
  const scopes = scopeOf(plugin);
  if (scopes.length === 0) return "Global";
  return scopes.map((s) => `${SCOPE_LABEL[s.scope]} ${names[s.scope].get(s.id) ?? s.id}`).join(" + ");
}

/** Plugin catalog by category (spec parity 2.1): the node's plugins, or all bundled ones. */
function Catalog({ conn, onPick, onCancel }: { conn: Connection; onPick: (name: string) => void; onCancel: () => void }) {
  const [search, setSearch] = useState("");
  const [showAll, setShowAll] = useState(false);
  const available = useQuery({
    queryKey: ["plugins-available", conn.id],
    queryFn: () => api<{ enabled: string[] }>(`/api/connections/${conn.id}/plugins/available`),
  });
  const entries = catalog(available.data?.enabled ?? [], showAll, search);
  return (
    <section className="card form-wide" aria-label="Plugin catalog">
      <div className="page-head">
        <h2>Add a plugin</h2>
        <button className="btn-ghost" onClick={onCancel}>Cancel</button>
      </div>
      <div className="row">
        <label htmlFor="plugin-search" className="sr-only">Search plugins</label>
        <input id="plugin-search" placeholder="Search plugins" value={search} autoFocus onChange={(e) => setSearch(e.target.value)} />
        <label className="check"><input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} /> Show all bundled plugins</label>
      </div>
      {available.isError && <p className="error" role="alert">{available.error.message}</p>}
      {available.isPending && <p className="muted">Loading…</p>}
      {CATEGORIES.map((cat) => {
        const items = entries.filter((e) => e.category === cat);
        if (items.length === 0) return null;
        return (
          <div key={cat}>
            <h3 className="catalog-title">{cat}</h3>
            <div className="grid">
              {items.map((p) => (
                <button key={p.name} className="plugin-card" disabled={!p.enabled} onClick={() => onPick(p.name)}
                  title={p.enabled ? undefined : "Not enabled on this node: add it to the plugins setting of the gateway"}>
                  <span className="plugin-name mono">{p.name}</span>
                  <span className="muted small">{p.summary}</span>
                  {!p.enabled && <span className="badge badge-warning">Not enabled on this node</span>}
                </button>
              ))}
            </div>
          </div>
        );
      })}
      {available.isSuccess && entries.length === 0 && <p className="muted">No plugins match.</p>}
    </section>
  );
}

/** Create or edit one plugin: scope, the plugin's own fields and its config, all from the schemas. */
type PluginFormProps = {
  conn: Connection; name: string; current?: Entity; canWrite: boolean; isAdmin: boolean; names: Names;
  onDone: () => void; onEditGlobalPrometheus: (() => void) | undefined;
};

function PluginForm({ conn, name, current, canWrite, isAdmin, names, onDone, onEditGlobalPrometheus }: PluginFormProps) {
  const qc = useQueryClient();
  const pluginSchema = useQuery({
    queryKey: RawSchemaKey(conn.id, name),
    queryFn: () => api<{ fields?: never[] }>(`/api/connections/${conn.id}/schemas/plugins/${encodeURIComponent(name)}`),
  });
  const entitySchema = useQuery({
    queryKey: ["schema", conn.id, "plugins"],
    queryFn: () => api<{ fields?: never[] }>(`/api/connections/${conn.id}/schemas/entities/plugins`),
  });
  const fields = useMemo(() => {
    if (!pluginSchema.data || !entitySchema.data) return null;
    const f = parsePluginSchema(pluginSchema.data, entitySchema.data);
    const config = f.config.map((field): Field =>
      name === "kyorux-oidc" && field.name === "logout_id_token_hint" && field.kind === "boolean"
        && field.default === undefined && !field.required
        ? { ...field, kind: "optional-boolean" }
        : field);
    return { root: f.root, config: requiredFirst(config) };
  }, [pluginSchema.data, entitySchema.data, name]);

  if (pluginSchema.isError || entitySchema.isError) {
    return <div className="alert alert-danger" role="alert"><strong>Cannot load the schema of {name}</strong>
      {(pluginSchema.error ?? entitySchema.error)?.message}</div>;
  }
  if (!fields) return <p className="muted">Loading…</p>;
  return <PluginFormBody conn={conn} name={name} {...(current ? { current } : {})} canWrite={canWrite} isAdmin={isAdmin} names={names}
    fields={fields} onDone={onDone} onEditGlobalPrometheus={onEditGlobalPrometheus}
    // close only once the list is fresh, or reopening shows the old values
    onSaved={async () => { await qc.invalidateQueries({ queryKey: ["entities", conn.id] }); onDone(); }} />;
}

function PluginFormBody({ conn, name, current, canWrite, isAdmin, names, fields, onDone, onSaved, onEditGlobalPrometheus }: PluginFormProps & {
  fields: { root: Field[]; config: Field[] }; onSaved: () => Promise<void>;
}) {
  const editing = Boolean(current?.id);
  const currentConfig = (current?.config ?? undefined) as Entity | undefined;
  const [scope, setScope] = useState<Scope>("global");
  const [scopeId, setScopeId] = useState("");
  const [root, setRoot] = useState<FormValues>(() => initialValues(fields.root, current));
  const [config, setConfig] = useState<FormValues>(() => initialValues(fields.config, currentConfig));
  const [methodsEdited, setMethodsEdited] = useState(false);
  const [rootErrors, setRootErrors] = useState<Record<string, string>>({});
  const [cfgErrors, setCfgErrors] = useState<Record<string, string>>({});
  const [message, setMessage] = useState<string | null>(null);
  const base = `/api/connections/${conn.id}/entities/plugins`;
  const globalPrometheus = name === "prometheus" && (current ? scopeOf(current).length === 0 : scope === "global");
  const duplicateGlobal = globalPrometheus && !editing && Boolean(onEditGlobalPrometheus);

  const save = useMutation({
    mutationFn: async () => {
      const r = validate(fields.root, root);
      const c = validate(fields.config, config, currentConfig);
      setRootErrors(r); setCfgErrors(c);
      if (Object.keys(r).length + Object.keys(c).length > 0) throw new Error("Check the highlighted fields.");
      if (!editing && scope !== "global" && !scopeId) throw new Error(`Choose the ${SCOPE_LABEL[scope].toLowerCase()} the plugin applies to.`);
      const body: Entity = buildBody(fields.root, root, current);
      const cfg = buildBody(fields.config, config, currentConfig);
      if (Object.keys(cfg).length > 0) body.config = cfg;
      if (!editing) Object.assign(body, { name }, scopeBody(scope, scopeId));
      if (editing && Object.keys(body).length === 0) return null;
      const headers = confirmLive(conn, editing ? "save the change" : "add the plugin");
      if (!headers) throw new Error("Not saved: the connection name did not match.");
      return editing
        ? api<Entity>(`${base}/${text(current!.id)}`, { method: "PATCH", body, headers })
        : api<Entity>(base, { method: "POST", body, headers });
    },
    onSuccess: onSaved,
    onError: (e) => {
      setRootErrors((prev) => ({ ...prev, ...fieldErrors(e) }));
      setCfgErrors((prev) => ({ ...prev, ...configErrors(e) }));
      setMessage(e.message);
    },
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!canWrite || duplicateGlobal || save.isPending) return;
    setMessage(null);
    save.mutate();
  };
  const scopeOptions = scope === "global" ? [] : [...names[scope].entries()].sort((a, b) => a[1].localeCompare(b[1]));

  return (
    <form className="card form" onSubmit={submit} aria-label={editing ? `Edit plugin ${name}` : `New plugin ${name}`}>
      <h2 className="mono">{name}</h2>
      {editing
        ? <p className="muted small">Applies to: {appliesTo(current!, names)} · <span className="mono">id {text(current!.id)}</span></p>
        : (
          <div className="field">
            <label htmlFor="scope">Applies to</label>
            <div className="row">
              <select id="scope" value={scope} disabled={!canWrite} onChange={(e) => { setScope(e.target.value as Scope); setScopeId(""); }}>
                {SCOPES.map((s) => <option key={s} value={s}>{s === "global" ? "All traffic (global)" : `One ${SCOPE_LABEL[s].toLowerCase()}`}</option>)}
              </select>
              {scope !== "global" && (
                <select aria-label={SCOPE_LABEL[scope]} value={scopeId} disabled={!canWrite} onChange={(e) => setScopeId(e.target.value)}>
                  <option value="">Choose…</option>
                  {scopeOptions.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
                </select>
              )}
            </div>
          </div>
        )}
      {duplicateGlobal && (
        <p className="muted small">This connection already has a global Prometheus plugin.{" "}
          <button type="button" className="btn-ghost" onClick={onEditGlobalPrometheus}>Edit global plugin</button>
        </p>
      )}
      {globalPrometheus && !duplicateGlobal && <PrometheusOptions connectionId={conn.id} isAdmin={isAdmin} />}
      <h3>Configuration</h3>
      {name === "kyorux-oidc"
        ? <OidcFields connectionId={conn.id} fields={fields.config} values={config} errors={cfgErrors}
          disabled={!canWrite} editing={editing} methodsEdited={methodsEdited} onChange={(n, v) => {
            if (n === "auth_methods") setMethodsEdited(true);
            setConfig((prev) => ({ ...prev, [n]: v }));
          }} />
        : <SchemaForm connectionId={conn.id} fields={fields.config} values={config} errors={cfgErrors} disabled={!canWrite}
          onChange={(n, v) => setConfig((prev) => ({ ...prev, [n]: v }))} />}
      <details className="advanced">
        <summary>Plugin settings (protocols, enabled, tags)</summary>
        <SchemaForm connectionId={conn.id} fields={fields.root} values={root} errors={rootErrors} disabled={!canWrite}
          onChange={(n, v) => setRoot((prev) => ({ ...prev, [n]: v }))} />
      </details>
      {message && <p className="error" role="alert">{message}</p>}
      <div className="row form-actions">
        {canWrite && <button type="submit" className="btn-primary" disabled={duplicateGlobal || save.isPending}>{editing ? "Save" : "Add plugin"}</button>}
        <button type="button" className="btn-ghost" onClick={onDone}>{canWrite ? "Cancel" : "Close"}</button>
      </div>
    </form>
  );
}

/** Plugins of a connection (spec parity 2.1): list with scope and enable toggle, catalog, forms. */
export function PluginsPage({ conn, canWrite, isAdmin }: { conn: Connection; canWrite: boolean; isAdmin: boolean }) {
  const qc = useQueryClient();
  const [view, setView] = useState<View>({ kind: "list" });
  const [search, setSearch] = useState("");
  const [scopeFilter, setScopeFilter] = useState<Scope | "">("");
  const names = useNames(conn.id);
  const base = `/api/connections/${conn.id}/entities/plugins`;
  const rows = useQuery({
    queryKey: ["entities", conn.id, "plugins", "all"],
    queryFn: () => api<Page<Entity>>(`${base}?size=1000`),
  });
  const globalPrometheus = rows.data?.data.find((p) => p.name === "prometheus" && scopeOf(p).length === 0);

  const write = useMutation({
    mutationFn: async ({ plugin, enabled }: { plugin: Entity; enabled?: boolean }) => {
      const label = `${text(plugin.name)} (${appliesTo(plugin, names)})`;
      if (enabled === undefined && conn.env !== "live" && !window.confirm(`Delete the plugin ${label} in ${conn.name}?`)) return;
      const headers = confirmLive(conn, enabled === undefined ? `delete ${label}` : `${enabled ? "enable" : "disable"} ${label}`);
      if (!headers) throw new Error("Not changed: the connection name did not match.");
      await (enabled === undefined
        ? api(`${base}/${text(plugin.id)}`, { method: "DELETE", headers })
        : api(`${base}/${text(plugin.id)}`, { method: "PATCH", body: { enabled }, headers }));
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["entities", conn.id] }),
  });

  const filtered = (rows.data?.data ?? [])
    .filter((p) => !search.trim() || text(p.name).includes(search.trim().toLowerCase()) || text(p.instance_name).includes(search.trim()))
    .filter((p) => {
      if (!scopeFilter) return true;
      const s = scopeOf(p);
      return scopeFilter === "global" ? s.length === 0 : s.some((x) => x.scope === scopeFilter);
    })
    .sort((a, b) => text(a.name).localeCompare(text(b.name)));

  return (
    <>
      <div className="page-head">
        <h1>Plugins</h1>
        {canWrite && view.kind === "list" && <button className="btn-primary" onClick={() => setView({ kind: "catalog" })}>Add plugin</button>}
      </div>
      {!canWrite && <p className="muted small">Read-only: your role, this connection or the gateway (DB-less, ingress controller or a read-only token) does not allow changes. The dashboard shows why.</p>}
      {view.kind === "catalog" && <Catalog conn={conn} onPick={(name) => setView({ kind: "form", name })} onCancel={() => setView({ kind: "list" })} />}
      {view.kind === "form" && (
        <PluginForm key={text(view.current?.id) || view.name} conn={conn} name={view.name}
          {...(view.current ? { current: view.current } : {})} canWrite={canWrite} isAdmin={isAdmin} names={names} onDone={() => setView({ kind: "list" })}
          onEditGlobalPrometheus={globalPrometheus ? () => setView({ kind: "form", name: "prometheus", current: globalPrometheus }) : undefined} />
      )}
      <div className="row">
        <label htmlFor="plugin-filter" className="sr-only">Filter by name</label>
        <input id="plugin-filter" placeholder="Filter by name" value={search} onChange={(e) => setSearch(e.target.value)} />
        <label htmlFor="scope-filter" className="sr-only">Applies to</label>
        <select id="scope-filter" value={scopeFilter} onChange={(e) => setScopeFilter(e.target.value as Scope | "")}>
          <option value="">Any scope</option>
          {SCOPES.map((s) => <option key={s} value={s}>{SCOPE_LABEL[s]}</option>)}
        </select>
      </div>
      {write.isError && <p className="error" role="alert">{write.error.message}</p>}
      {rows.isError && <div className="alert alert-danger" role="alert"><strong>Cannot load plugins</strong>{rows.error.message}</div>}
      <div className="card">
        <table>
          <thead><tr><th>Name</th><th>Applies to</th><th>Protocols</th><th>Enabled</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {rows.isPending && <tr><td colSpan={5} className="muted">Loading…</td></tr>}
            {filtered.map((p) => (
              <tr key={text(p.id)}>
                <td className="mono">{text(p.name)}{p.instance_name ? <span className="muted small"> {text(p.instance_name)}</span> : null}</td>
                <td>{appliesTo(p, names)}</td>
                <td className="mono">{Array.isArray(p.protocols) ? p.protocols.join(", ") : ""}</td>
                <td>
                  <label className="check">
                    <input type="checkbox" checked={p.enabled === true} disabled={!canWrite || write.isPending}
                      aria-label={`${p.enabled ? "Disable" : "Enable"} ${text(p.name)}`}
                      onChange={(e) => write.mutate({ plugin: p, enabled: e.target.checked })} />
                    <span className={`badge ${p.enabled ? "badge-success" : "badge-warning"}`}>{p.enabled ? "on" : "off"}</span>
                  </label>
                </td>
                <td className="row">
                  <button className="btn-ghost" onClick={() => setView({ kind: "form", name: text(p.name), current: p })}>{canWrite ? "Edit" : "View"}</button>
                  {canWrite && <button className="btn-ghost danger" onClick={() => write.mutate({ plugin: p })}>Delete</button>}
                </td>
              </tr>
            ))}
            {rows.isSuccess && filtered.length === 0 && <tr><td colSpan={5} className="muted">No plugins{search || scopeFilter ? " match the filter" : ""}.</td></tr>}
          </tbody>
        </table>
      </div>
    </>
  );
}
