import { useId, useRef, useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, type Connection, type Mode, type Page } from "../lib/api";
import { confirmLive, EntitiesPage } from "./Entities";

type Props = { conn: Connection; canWrite: boolean };
type Target = { kind: "existing"; id: string } | { kind: "new"; name: string; url: string };
type Operation = {
  key: string; method: string; path: string; backendPath: string | null;
  status: "create" | "skip" | "conflict" | "unsupported" | "needs-target"; message?: string;
};
type Preview = {
  suggestedName: string; suggestedUrl: string | null; warnings: string[];
  service: { name: string | null; upstreamUrl: string; status: "create" | "skip" | "conflict"; message?: string } | null;
  operations: Operation[]; mode: Mode; canApply: boolean; canExport: boolean;
};
type Result = {
  entity: "services" | "routes"; key: string; name: string;
  status: "created" | "skipped" | "failed" | "pending"; message?: string;
};
type ServiceOption = { id: string; name?: string | null };

const MAX_FILE_BYTES = 8 * 1024 * 1024;
const MAX_SELECTED = 256;
const selectable = (operation: Operation) => operation.status === "create" || operation.status === "skip";
const statusLabel: Record<Operation["status"], string> = {
  create: "Will create", skip: "Already exists", conflict: "Conflict",
  unsupported: "Unsupported", "needs-target": "Choose a service",
};

export function ServicesPage({ conn, canWrite }: Props) {
  const [open, setOpen] = useState(false);
  const panel = useId();
  const launch = useRef<HTMLButtonElement>(null);
  return <EntitiesPage conn={conn} kind="services" canWrite={canWrite}
    actions={<button ref={launch} type="button" className="btn-secondary" aria-expanded={open}
      aria-controls={open ? panel : undefined} disabled={open} onClick={() => setOpen(true)}>Import OpenAPI</button>}
    above={open && <OpenApiImport id={panel} conn={conn} canWrite={canWrite} onClose={() => {
      setOpen(false);
      requestAnimationFrame(() => launch.current?.focus());
    }} />} />;
}

function OpenApiImport({ id, conn, canWrite, onClose }: Props & { id: string; onClose: () => void }) {
  const qc = useQueryClient();
  const fileInput = useRef<HTMLInputElement>(null);
  const [upload, setUpload] = useState<{ document: unknown; preview: Preview } | null>(null);
  const [kind, setKind] = useState<Target["kind"]>("new");
  const [serviceId, setServiceId] = useState("");
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [plan, setPlan] = useState<{ target: Target; preview: Preview } | null>(null);
  const [selected, setSelected] = useState<string[]>([]);
  const [results, setResults] = useState<Result[]>([]);
  const [message, setMessage] = useState("");
  const base = `/api/connections/${conn.id}/openapi-import`;

  const services = useQuery({
    queryKey: ["entities", conn.id, "services", "openapi-options"],
    enabled: Boolean(upload) && kind === "existing",
    queryFn: async () => {
      const options: ServiceOption[] = [];
      let next: string | null = null;
      do {
        const query = new URLSearchParams({ size: "1000" });
        if (next) query.set("offset", next);
        const page: Page<ServiceOption> = await api(`/api/connections/${conn.id}/entities/services?${query}`);
        options.push(...page.data);
        next = page.next;
      } while (next);
      return options;
    },
  });

  const readFile = useMutation({
    mutationFn: async (file: File) => {
      if (file.size > MAX_FILE_BYTES) throw new Error("OpenAPI JSON files must be 8 MiB or smaller.");
      const content = await file.text();
      let document: unknown;
      try { document = JSON.parse(content); }
      catch { throw new Error("The file contains invalid JSON."); }
      const preview = await api<Preview>(`${base}/preview`, { method: "POST", body: { document } });
      return { document, preview };
    },
    onSuccess: (value) => {
      setUpload(value);
      setName(value.preview.suggestedName);
      setUrl(value.preview.suggestedUrl ?? "");
    },
    onError: (error) => {
      if (fileInput.current) fileInput.current.value = "";
      setMessage(error.message);
    },
  });

  const previewTarget = useMutation({
    mutationFn: (body: { document: unknown; target: Target }) => api<Preview>(`${base}/preview`, { method: "POST", body }),
    onSuccess: (preview, { target }) => {
      setPlan({ target, preview });
      setSelected(preview.operations.filter(selectable).slice(0, MAX_SELECTED).map((operation) => operation.key));
    },
    onError: (error) => setMessage(error.message),
  });

  const finish = useMutation({
    mutationFn: async ({ action, body, headers }: {
      action: "apply" | "export";
      body: { document: unknown; target: Target; selected: string[] };
      headers: Record<string, string>;
    }) => {
      if (action === "apply") return api<{ results: Result[] }>(`${base}/apply`, { method: "POST", headers, body });
      const config = await api<unknown>(`${base}/export`, { method: "POST", body });
      const file = new Blob([JSON.stringify(config, null, 2) + "\n"], { type: "application/json" });
      const download = window.URL.createObjectURL(file);
      const link = window.document.createElement("a");
      link.href = download;
      link.download = "kyorux-openapi-import.json";
      link.click();
      window.setTimeout(() => window.URL.revokeObjectURL(download), 0);
      return null;
    },
    onSuccess: async (response) => {
      if (!response) return;
      setResults(response.results);
      await qc.invalidateQueries({ queryKey: ["entities", conn.id] });
    },
    onError: (error, { body }) => {
      setMessage(error.message);
      if (!(error instanceof ApiError) || error.status !== 409) return;
      const preview = (error.body as { preview?: Preview } | null)?.preview;
      if (!preview) return;
      setPlan({ target: body.target, preview });
      setSelected(body.selected.filter((key) => preview.operations.some((operation) => operation.key === key && selectable(operation))));
    },
  });

  const busy = readFile.isPending || previewTarget.isPending || finish.isPending;
  const currentPreview = plan?.preview ?? upload?.preview;
  const canApply = canWrite && plan?.preview.canApply === true;
  const canExport = plan?.preview.canExport === true;
  const available = plan?.preview.operations.filter(selectable) ?? [];
  const anySelected = selected.length > 0 && Boolean(plan?.preview.service && plan.preview.service.status !== "conflict");
  const partial = results.some((result) => result.status === "failed" || result.status === "pending");

  function clearPreview() {
    setPlan(null);
    setSelected([]);
    setResults([]);
    setMessage("");
  }

  function preview(e: FormEvent) {
    e.preventDefault();
    if (!upload || busy) return;
    clearPreview();
    const target: Target = kind === "new" ? { kind, name: name.trim(), url: url.trim() } : { kind, id: serviceId };
    previewTarget.mutate({ document: upload.document, target });
  }

  function run(action: "apply" | "export") {
    if (!upload || !plan || busy || !anySelected) return;
    const headers = action === "apply" ? confirmLive(conn, "apply the OpenAPI import") : {};
    if (!headers) {
      setMessage("The connection name did not match.");
      return;
    }
    setMessage("");
    setResults([]);
    finish.mutate({ action, headers, body: { document: upload.document, target: plan.target, selected } });
  }

  return (
    <section id={id} className="card form-wide" aria-labelledby={`${id}-title`}>
      <div className="row">
        <h2 id={`${id}-title`}>Import OpenAPI</h2>
        <button type="button" className="btn-ghost" onClick={onClose} disabled={busy}>Close import</button>
      </div>
      <form className="form" onSubmit={preview} aria-label="OpenAPI import">
        <fieldset disabled={busy}>
          <label className="field">OpenAPI 3 JSON
            <input ref={fileInput} autoFocus type="file" accept=".json,application/json" onChange={(e) => {
              const file = e.target.files?.[0];
              if (!file) return;
              clearPreview();
              setUpload(null);
              setKind("new");
              setServiceId("");
              readFile.mutate(file);
            }} />
          </label>
          {upload && <>
            <label className="field">Target service
              <select value={kind} onChange={(e) => { setKind(e.target.value as Target["kind"]); clearPreview(); }}>
                <option value="new">New service</option>
                <option value="existing">Existing service</option>
              </select>
            </label>
            {kind === "new" ? <>
              <label className="field">Service name
                <input required value={name} onChange={(e) => { setName(e.target.value); clearPreview(); }} />
              </label>
              <label className="field">Upstream URL
                <input required type="url" value={url} onChange={(e) => { setUrl(e.target.value); clearPreview(); }} />
              </label>
            </> : <>
              <label className="field">Existing service
                <select required value={serviceId} onChange={(e) => { setServiceId(e.target.value); clearPreview(); }}>
                  <option value="">{services.isPending ? "Loading services…" : "Select a service"}</option>
                  {services.data?.map((service) => <option key={service.id} value={service.id}>{service.name || service.id}</option>)}
                </select>
              </label>
              {services.isError && <p className="error" role="alert">{services.error.message}</p>}
            </>}
            <button type="submit" className="btn-secondary form-actions">Preview import</button>
          </>}
        </fieldset>
      </form>
      {busy && <p className="muted small" role="status">{readFile.isPending ? "Reading OpenAPI document…" : previewTarget.isPending ? "Preparing preview…" : "Processing selected routes…"}</p>}
      {message && <p className="error" role="alert">{message}</p>}
      {currentPreview?.warnings.length ? <ul className="alert alert-warning">
        {currentPreview.warnings.map((warning, index) => <li key={index}>{warning}</li>)}
      </ul> : null}
      {plan && <>
        <h3>Import preview</h3>
        {plan.preview.service && <p>
          Service <strong>{plan.preview.service.name || "unnamed"}</strong> · {statusLabel[plan.preview.service.status]}
          <br />Upstream <code>{plan.preview.service.upstreamUrl}</code>
          {plan.preview.service.message && <><br />{plan.preview.service.message}</>}
        </p>}
        <div className="row">
          <span className="muted small">{selected.length} selected{available.length > MAX_SELECTED && ` · ${MAX_SELECTED} maximum`}</span>
          <button type="button" className="btn-ghost" disabled={busy || available.length === 0} onClick={() => {
            setResults([]);
            setSelected(selected.length ? [] : available.slice(0, MAX_SELECTED).map((operation) => operation.key));
          }}>{selected.length ? "Clear selection" : available.length > MAX_SELECTED ? `Select first ${MAX_SELECTED}` : "Select all"}</button>
        </div>
        <div className="openapi-results openapi-operations">
          <table aria-label="OpenAPI operations">
            <thead><tr><th>Include</th><th>Method</th><th>Public path</th><th>Backend path</th><th>Status</th></tr></thead>
            <tbody>
              {plan.preview.operations.map((operation) => <tr key={operation.key}>
                <td>{selectable(operation) && <input type="checkbox" aria-label={`${operation.method} ${operation.path}`}
                  checked={selected.includes(operation.key)}
                  disabled={busy || selected.length >= MAX_SELECTED && !selected.includes(operation.key)} onChange={(e) => {
                    setResults([]);
                    const checked = e.target.checked;
                    setSelected((previous) => checked ? [...previous, operation.key] : previous.filter((key) => key !== operation.key));
                  }} />}</td>
                <td>{operation.method}</td><td className="mono">{operation.path}</td>
                <td className="mono">{operation.backendPath ?? "-"}</td>
                <td>{statusLabel[operation.status]}{operation.message && <><br />{operation.message}</>}</td>
              </tr>)}
              {plan.preview.operations.length === 0 && <tr><td colSpan={5}>No HTTP operations found.</td></tr>}
            </tbody>
          </table>
        </div>
        {!canApply && <p className="muted small">
          {canExport ? "Deploy the downloaded configuration through your existing workflow." : "This connection or your role does not allow applying the import."}
        </p>}
        <div className="row form-actions">
          {canApply && <button type="button" className="btn-primary" disabled={busy || !anySelected}
            onClick={() => run("apply")}>{partial ? "Retry import" : "Apply import"}</button>}
          {canExport && <button type="button" className="btn-secondary" disabled={busy || !anySelected}
            onClick={() => run("export")}>Download declarative config</button>}
        </div>
      </>}
      {results.length > 0 && <>
        <h3>Import result</h3>
        <p role="status">{partial ? "Some entities could not be created. Retry to finish importing the selection." : "Import complete."}</p>
        <div className="openapi-results">
          <table aria-label="Import result">
            <thead><tr><th>Entity</th><th>Name</th><th>Result</th></tr></thead>
            <tbody>{results.map((result) => <tr key={`${result.entity}:${result.key}`}>
              <td>{result.entity === "services" ? "Service" : "Route"}</td><td>{result.name}</td>
              <td>{result.status}{result.message && <><br />{result.message}</>}</td>
            </tr>)}</tbody>
          </table>
        </div>
      </>}
    </section>
  );
}
