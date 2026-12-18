import { useQuery } from "@tanstack/react-query";
import { api, type Page } from "../lib/api";
import type { Field, FormValue, FormValues } from "../lib/schema";

type Props = {
  connectionId: string;
  fields: Field[];
  values: FormValues;
  errors: Record<string, string>;
  disabled: boolean;
  onChange: (name: string, value: FormValue) => void;
};

const label = (name: string) => name.replace(/_/g, " ");

/** Options for a foreign key: the referenced entities of the same connection, by name. */
function ForeignSelect({ connectionId, field, value, disabled, onChange, describedBy }: {
  connectionId: string; field: Field; value: string; disabled: boolean; onChange: (v: string) => void; describedBy?: string | undefined;
}) {
  const q = useQuery({
    queryKey: ["entities", connectionId, field.reference, "options"],
    queryFn: () => api<Page<{ id: string; name?: string | null }>>(`/api/connections/${connectionId}/entities/${field.reference}?size=1000`),
  });
  const options = q.data?.data ?? [];
  return (
    <select id={`f-${field.name}`} value={value} disabled={disabled} aria-describedby={describedBy} onChange={(e) => onChange(e.target.value)}>
      <option value="">{q.isPending ? "Loading…" : "(none)"}</option>
      {options.map((o) => <option key={o.id} value={o.id}>{o.name ?? o.id}</option>)}
      {value && !options.some((o) => o.id === value) && <option value={value}>{value}</option>}
    </select>
  );
}

/** One input per schema field (spec section 8); unknown types get a JSON editor. */
export function SchemaForm({ connectionId, fields, values, errors, disabled, onChange }: Props) {
  return (
    <>
      {fields.map((f) => {
        const id = `f-${f.name}`;
        const v = values[f.name];
        const err = errors[f.name];
        const help = [f.description ? `${id}-help` : "", err ? `${id}-err` : ""].filter(Boolean).join(" ") || undefined;
        const title = <>{label(f.name)}{f.required && f.default === undefined && f.kind !== "boolean" ? " *" : ""}</>;
        let input;
        switch (f.kind) {
          case "boolean":
            return (
              <div key={f.name}>
                <label className="check"><input id={id} type="checkbox" checked={v === true} disabled={disabled}
                  onChange={(e) => onChange(f.name, e.target.checked)} /> {label(f.name)}</label>
                {f.description && <span id={`${id}-help`} className="muted small">{f.description}</span>}
              </div>
            );
          case "optional-boolean":
            input = (
              <select id={id} value={String(v ?? "")} disabled={disabled} aria-describedby={help} onChange={(e) => onChange(f.name, e.target.value)}>
                <option value="">Use provider default</option>
                <option value="true">Yes</option>
                <option value="false">No</option>
              </select>
            );
            break;
          case "enum":
            input = (
              <select id={id} value={String(v ?? "")} disabled={disabled} aria-describedby={help} onChange={(e) => onChange(f.name, e.target.value)}>
                {!f.required && <option value="">(none)</option>}
                {f.options?.map((o) => <option key={String(o)} value={String(o)}>{String(o)}</option>)}
              </select>
            );
            break;
          case "multi": {
            const selected = Array.isArray(v) ? v : [];
            input = (
              <fieldset id={id} className="row" aria-describedby={help} disabled={disabled}>
                <legend className="sr-only">{label(f.name)}</legend>
                {f.options?.map((o) => (
                  <label key={String(o)} className="check">
                    <input type="checkbox" checked={selected.includes(o)}
                      onChange={(e) => onChange(f.name, e.target.checked ? [...selected, o] : selected.filter((x) => x !== o))} /> {String(o)}
                  </label>
                ))}
              </fieldset>
            );
            break;
          }
          case "foreign":
            input = <ForeignSelect connectionId={connectionId} field={f} value={String(v ?? "")} disabled={disabled} describedBy={help}
              onChange={(x) => onChange(f.name, x)} />;
            break;
          case "list":
            input = <textarea id={id} rows={3} value={String(v ?? "")} disabled={disabled} aria-describedby={help}
              placeholder="One per line" onChange={(e) => onChange(f.name, e.target.value)} />;
            break;
          case "json":
            input = <textarea id={id} className="mono" rows={5} value={String(v ?? "")} disabled={disabled} aria-describedby={help}
              placeholder="JSON" onChange={(e) => onChange(f.name, e.target.value)} />;
            break;
          default:
            if (f.multiline) {
              input = <textarea id={id} className="mono" rows={6} value={String(v ?? "")} disabled={disabled} aria-describedby={help}
                spellCheck={false} onChange={(e) => onChange(f.name, e.target.value)} />;
              break;
            }
            input = <input id={id} type={f.secret ? "password" : "text"} value={String(v ?? "")} disabled={disabled} aria-describedby={help}
              inputMode={f.kind === "integer" || f.kind === "number" ? "numeric" : undefined}
              onChange={(e) => onChange(f.name, e.target.value)} />;
        }
        return (
          <div key={f.name} className="field">
            <label htmlFor={id}>{title}</label>
            {input}
            {f.description && <span id={`${id}-help`} className="muted small">{f.description}</span>}
            {err && <span id={`${id}-err`} className="error" role="alert">{err}</span>}
          </div>
        );
      })}
    </>
  );
}
