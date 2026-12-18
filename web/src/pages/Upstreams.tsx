import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, type Connection, type Page } from "../lib/api";
import type { Entity } from "../lib/schema";
import { checkTarget, healthOf, summary, type UpstreamHealth } from "../lib/upstreams";
import { confirmLive, EntitiesPage, fieldErrors, text } from "./Entities";

/** How often the live health is refreshed while an upstream is open. */
const HEALTH_REFRESH_MS = 5000;

/** Upstreams list (generic entity page) and an upstream's targets with live health. */
export function UpstreamsPage({ conn, canWrite }: { conn: Connection; canWrite: boolean }) {
  const [open, setOpen] = useState<Entity | null>(null);
  if (open) return <UpstreamDetail conn={conn} upstream={open} canWrite={canWrite} onBack={() => setOpen(null)} />;
  return (
    <EntitiesPage conn={conn} kind="upstreams" canWrite={canWrite}
      rowAction={(e) => <button className="btn-secondary" onClick={() => setOpen(e)}>Targets</button>} />
  );
}

function UpstreamDetail({ conn, upstream, canWrite, onBack }: { conn: Connection; upstream: Entity; canWrite: boolean; onBack: () => void }) {
  const qc = useQueryClient();
  const uid = text(upstream.id);
  const base = `/api/connections/${conn.id}/entities/upstreams/${uid}/targets`;
  const targets = useQuery({ queryKey: ["entities", conn.id, "upstreams", uid, "targets"], queryFn: () => api<Page<Entity>>(`${base}?size=1000`) });
  const health = useQuery({
    queryKey: ["health", conn.id, uid],
    queryFn: () => api<UpstreamHealth>(`/api/connections/${conn.id}/upstreams/${uid}/health`),
    refetchInterval: HEALTH_REFRESH_MS,
  });
  const refresh = () => Promise.all([
    qc.invalidateQueries({ queryKey: ["entities", conn.id] }),
    qc.invalidateQueries({ queryKey: ["health", conn.id, uid] }),
  ]);
  const byId = new Map((health.data?.targets ?? []).map((t) => [t.id, t]));
  const sum = summary(health.data);

  const mark = useMutation({
    mutationFn: async ({ t, state }: { t: Entity; state: "healthy" | "unhealthy" }) => {
      const headers = confirmLive(conn, `mark ${text(t.target)} ${state}`);
      if (!headers) throw new Error("Not changed: the connection name did not match.");
      await api(`/api/connections/${conn.id}/upstreams/${uid}/targets/${text(t.id)}/${state}`, { method: "PUT", headers });
    },
    onSuccess: refresh,
  });
  const del = useMutation({
    mutationFn: async (t: Entity) => {
      if (conn.env !== "live" && !window.confirm(`Remove the target ${text(t.target)} from ${text(upstream.name)} in ${conn.name}?`)) return;
      const headers = confirmLive(conn, `remove ${text(t.target)}`);
      if (!headers) throw new Error("Not removed: the connection name did not match.");
      await api(`${base}/${text(t.id)}`, { method: "DELETE", headers });
    },
    onSuccess: refresh,
  });

  const error = targets.error ?? mark.error ?? del.error;
  return (
    <>
      <div className="page-head">
        <h1>Upstream {text(upstream.name)}</h1>
        <button className="btn-ghost" onClick={onBack}>Back to upstreams</button>
      </div>
      <p className="muted small mono">id {uid} · {text(upstream.algorithm)}</p>
      <div className="card" aria-label="Health summary" role="status">
        {health.isError && <span className="error">Cannot read the health: {health.error.message}</span>}
        {health.data && (sum.total === 0 ? <span className="muted">No targets yet.</span> : (
          <>
            <span className={`badge ${healthOf(health.data.health).badge}`}>{healthOf(health.data.health).label}</span>{" "}
            {sum.off
              ? "Health checks are off for this upstream: targets are not probed and are always used."
              : `${sum.healthy} of ${sum.total} targets healthy.`}
            <span className="muted small"> As seen by this node, refreshed every {HEALTH_REFRESH_MS / 1000} s.</span>
          </>
        ))}
      </div>
      {canWrite && <AddTarget conn={conn} base={base} onAdded={refresh} />}
      {error && <p className="error" role="alert">{error.message}</p>}
      <div className="card">
        <table>
          <thead><tr><th>Target</th><th>Weight</th><th>Health</th><th>Addresses</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {targets.isPending && <tr><td colSpan={5} className="muted">Loading…</td></tr>}
            {targets.data?.data.map((t) => {
              const h = byId.get(text(t.id));
              // weight 0: the balancer leaves the target out, so it is never checked
              const out = Number(t.weight) === 0;
              const state = out ? { label: "Not in rotation (weight 0)", badge: "badge-info" } : healthOf(h?.health);
              return (
                <tr key={text(t.id)}>
                  <td className="mono">{text(t.target)}</td>
                  <td>{canWrite ? <Weight conn={conn} base={base} target={t} onSaved={refresh} /> : text(t.weight)}</td>
                  <td><span className={`badge ${state.badge}`}>{state.label}</span></td>
                  <td className="mono small">{(h?.addresses ?? []).map((a) => `${a.ip ?? ""}:${a.port ?? ""}${a.health && a.health !== h?.health ? ` (${healthOf(a.health).label})` : ""}`).join(", ")}</td>
                  <td className="row">
                    {canWrite && !out && h?.health !== "HEALTHCHECKS_OFF" && (h?.health === "UNHEALTHY"
                      ? <button className="btn-ghost" onClick={() => mark.mutate({ t, state: "healthy" })}>Mark healthy</button>
                      : <button className="btn-ghost" onClick={() => mark.mutate({ t, state: "unhealthy" })}>Mark unhealthy</button>)}
                    {canWrite && <button className="btn-ghost danger" onClick={() => del.mutate(t)}>Remove</button>}
                  </td>
                </tr>
              );
            })}
            {targets.data?.data.length === 0 && <tr><td colSpan={5} className="muted">No targets: requests to this upstream fail until one is added.</td></tr>}
          </tbody>
        </table>
      </div>
      {canWrite && <p className="muted small">Marking a target changes it on this node only, until the health checker decides otherwise.</p>}
    </>
  );
}

function AddTarget({ conn, base, onAdded }: { conn: Connection; base: string; onAdded: () => Promise<unknown> }) {
  const [target, setTarget] = useState("");
  const [weight, setWeight] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});
  const add = useMutation({
    mutationFn: async () => {
      const local = checkTarget(target, weight);
      setErrors(local);
      if (Object.keys(local).length) throw new Error("Check the highlighted fields.");
      const headers = confirmLive(conn, `add ${target.trim()}`);
      if (!headers) throw new Error("Not added: the connection name did not match.");
      await api(base, { method: "POST", headers, body: { target: target.trim(), ...(weight.trim() ? { weight: Number(weight) } : {}) } });
    },
    onSuccess: async () => { setTarget(""); setWeight(""); await onAdded(); },
    onError: (e) => setErrors((prev) => ({ ...prev, ...fieldErrors(e) })),
  });
  const submit = (e: FormEvent) => { e.preventDefault(); add.mutate(); };
  return (
    <form className="row card" onSubmit={submit} aria-label="Add target">
      <label htmlFor="new-target">Target</label>
      <input id="new-target" className="mono" placeholder="10.0.0.5:8080" value={target} aria-invalid={Boolean(errors.target)} onChange={(e) => setTarget(e.target.value)} />
      <label htmlFor="new-weight">Weight</label>
      <input id="new-weight" inputMode="numeric" placeholder="100" size={6} value={weight} aria-invalid={Boolean(errors.weight)} onChange={(e) => setWeight(e.target.value)} />
      <button type="submit" className="btn-primary" disabled={add.isPending}>Add target</button>
      {Object.entries(errors).map(([k, v]) => <span key={k} className="error" role="alert">{k}: {v}</span>)}
      {add.isError && Object.keys(errors).length === 0 && <span className="error" role="alert">{add.error.message}</span>}
    </form>
  );
}

/** Weight edited in place (0 takes the target out of rotation without removing it). */
function Weight({ conn, base, target, onSaved }: { conn: Connection; base: string; target: Entity; onSaved: () => Promise<unknown> }) {
  const [value, setValue] = useState(text(target.weight));
  const save = useMutation({
    mutationFn: async () => {
      if (checkTarget("x", value).weight || !value.trim()) throw new Error("0 to 65535");
      const headers = confirmLive(conn, `change the weight of ${text(target.target)}`);
      if (!headers) throw new Error("Not changed");
      await api(`${base}/${text(target.id)}`, { method: "PATCH", headers, body: { weight: Number(value) } });
    },
    onSuccess: onSaved,
  });
  const changed = value !== text(target.weight);
  return (
    <form className="row" onSubmit={(e) => { e.preventDefault(); save.mutate(); }}>
      <label htmlFor={`w-${text(target.id)}`} className="sr-only">Weight of {text(target.target)}</label>
      <input id={`w-${text(target.id)}`} inputMode="numeric" size={6} value={value} onChange={(e) => setValue(e.target.value)} />
      {changed && <button type="submit" className="btn-ghost" disabled={save.isPending}>Save</button>}
      {save.isError && <span className="error" role="alert">{save.error.message}</span>}
    </form>
  );
}
