/**
 * Schema-driven forms (spec section 8): turns a Kong schema
 * (`GET /schemas/{entity}`) into form fields, form values and request bodies.
 * Field types without a dedicated widget fall back to a JSON editor, so new
 * or custom schemas render without console changes.
 */

/** Value the server puts in place of secrets; sent back untouched it means "keep". */
export const REDACTED = "[redacted by KyUI]";

type Scalar = string | number;

export type Field = {
  name: string;
  kind: "string" | "integer" | "number" | "boolean" | "optional-boolean" | "enum" | "list" | "multi" | "foreign" | "json";
  required: boolean;
  default?: unknown;
  description?: string;
  /** enum and multi: allowed values (numbers stay numbers). */
  options?: Scalar[];
  /** list: type of each element. */
  element?: "string" | "integer" | "number";
  /** foreign: referenced entity. */
  reference?: string;
  /** string: edited in a text area (PEM certificates and keys). */
  multiline?: boolean;
  secret?: boolean;
};

/** What a form keeps per field: text for inputs, booleans for checkboxes, arrays for multi-selects. */
export type FormValue = string | boolean | Scalar[];
export type FormValues = Record<string, FormValue>;
export type Entity = Record<string, unknown>;

type RawField = {
  type?: string;
  required?: boolean;
  default?: unknown;
  auto?: boolean;
  encrypted?: boolean;
  description?: string;
  one_of?: Scalar[];
  reference?: string;
  elements?: RawField;
};

/** Fields Kong fills itself; never edited in a form. */
const AUTO = new Set(["id", "created_at", "updated_at"]);

export function parseSchema(schema: { fields?: Array<Record<string, RawField>> }): Field[] {
  const out: Field[] = [];
  for (const entry of schema.fields ?? []) {
    const [name, raw] = Object.entries(entry)[0] ?? [];
    if (!name || !raw || AUTO.has(name)) continue;
    out.push(toField(name, raw));
  }
  return out;
}

function toField(name: string, raw: RawField): Field {
  const base = {
    name,
    // Kong builds a required record from its fields' defaults (e.g. a plugin's
    // `config.redis`), so a record is never something the user must fill in.
    required: raw.required === true && raw.type !== "record",
    ...(raw.default === undefined ? {} : { default: raw.default }),
    ...(raw.description ? { description: raw.description } : {}),
    ...(raw.type === "string" && raw.encrypted ? { secret: true } : {}),
  };
  const t = raw.type;
  if (raw.one_of && (t === "string" || t === "integer" || t === "number")) return { ...base, kind: "enum", options: raw.one_of };
  if (t === "string" || t === "integer" || t === "number" || t === "boolean") return { ...base, kind: t };
  if (t === "foreign" && raw.reference) return { ...base, kind: "foreign", reference: raw.reference };
  if ((t === "set" || t === "array") && raw.elements) {
    const el = raw.elements;
    if (el.one_of && (el.type === "string" || el.type === "integer")) return { ...base, kind: "multi", options: el.one_of };
    if (el.type === "string" || el.type === "integer" || el.type === "number") return { ...base, kind: "list", element: el.type };
  }
  return { ...base, kind: "json" };
}

/** Form values for a new entity (schema defaults) or an existing one. */
export function initialValues(fields: Field[], entity?: Entity): FormValues {
  const out: FormValues = {};
  for (const f of fields) {
    out[f.name] = toForm(f, entity ? valueOf(f, entity) : f.default);
  }
  return out;
}

function toForm(f: Field, v: unknown): FormValue {
  switch (f.kind) {
    case "boolean": return v === true;
    case "optional-boolean": return typeof v === "boolean" ? String(v) : "";
    case "multi": return Array.isArray(v) ? (v as Scalar[]) : [];
    case "list": return Array.isArray(v) ? v.map(String).join("\n") : "";
    case "foreign": return v && typeof v === "object" && "id" in v ? String((v as { id: unknown }).id) : "";
    case "json": return v === undefined || v === null ? "" : JSON.stringify(v, null, 2);
    default: return v === undefined || v === null ? "" : String(v);
  }
}

/** An entity's value, or the schema default when the field is missing (what Kong applies). */
const valueOf = (f: Field, entity: Entity) => (entity[f.name] === undefined ? f.default : entity[f.name]);

const INTEGER = /^-?\d+$/;
const NUMBER = /^-?\d+(\.\d+)?$/;

/** Client-side checks; Kong validates again and its field errors are shown too. */
export function validate(fields: Field[], values: FormValues, current?: Entity): Record<string, string> {
  const errors: Record<string, string> = {};
  for (const f of fields) {
    const v = values[f.name];
    if (unchangedMask(f, v, current)) continue;
    const empty = v === undefined || v === "" || (Array.isArray(v) && v.length === 0);
    if (empty) {
      if (f.required && f.default === undefined && f.kind !== "boolean") errors[f.name] = "Required";
      continue;
    }
    if (typeof v !== "string") continue;
    if (f.kind === "integer" && !INTEGER.test(v.trim())) errors[f.name] = "Must be a whole number";
    if (f.kind === "number" && !NUMBER.test(v.trim())) errors[f.name] = "Must be a number";
    if (f.kind === "list" && f.element !== "string" && lines(v).some((x) => !NUMBER.test(x))) errors[f.name] = "One number per line";
    if (f.kind === "json") {
      try { JSON.parse(v); } catch { errors[f.name] = "Invalid JSON"; }
    }
  }
  return errors;
}

const lines = (v: string) => v.split("\n").map((x) => x.trim()).filter(Boolean);

/** API value of a form value, or undefined when empty. */
function fromForm(f: Field, v: FormValue | undefined): unknown {
  if (v === undefined) return undefined;
  switch (f.kind) {
    case "boolean": return v === true;
    case "optional-boolean": return v === "" ? undefined : v === "true";
    case "multi": return Array.isArray(v) && v.length > 0 ? v : undefined;
    case "list": {
      const items = lines(String(v));
      if (items.length === 0) return undefined;
      return f.element === "string" ? items : items.map(Number);
    }
    case "foreign": return v === "" ? undefined : { id: String(v) };
    case "json": return v === "" ? undefined : JSON.parse(String(v));
    case "integer": case "number": return v === "" ? undefined : Number(v);
    case "enum": {
      if (v === "") return undefined;
      const match = f.options?.find((o) => String(o) === String(v));
      return match ?? v;
    }
    default: return v === "" ? undefined : v;
  }
}

const same = (a: unknown, b: unknown) => JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
const unchangedMask = (f: Field, value: FormValue | undefined, current?: Entity) =>
  current?.[f.name] === REDACTED && same(value, toForm(f, REDACTED));

/**
 * Request body. On create: every non-empty field that differs from the
 * schema default (unchecked booleans without a default are left out). On edit (`current` given):
 * only changed fields, `null` for a field that was set and is now empty, and
 * never a field the server masked (its stored secret is kept).
 */
export function buildBody(fields: Field[], values: FormValues, current?: Entity): Entity {
  const body: Entity = {};
  for (const f of fields) {
    if (unchangedMask(f, values[f.name], current)) continue;
    const next = fromForm(f, values[f.name]);
    if (!current) {
      // Kong applies defaults itself, and some fields must stay unset unless
      // used (e.g. tls_verify is only valid for https services).
      const kongDefault = f.default !== undefined && same(next, f.default);
      const uncheckedWithoutDefault = f.kind === "boolean" && f.default === undefined && next === false;
      if (next !== undefined && !kongDefault && !uncheckedWithoutDefault) body[f.name] = next;
      continue;
    }
    const before = valueOf(f, current);
    const beforeEmpty = before === undefined || before === null || (Array.isArray(before) && before.length === 0);
    if (next === undefined) {
      if (!beforeEmpty && f.kind !== "boolean") body[f.name] = null;
      continue;
    }
    // an unchecked box for a boolean that is unset and has no default means "still unset"
    // (sending false can be invalid, e.g. tls_verify on an http service)
    if (f.kind === "boolean" && f.default === undefined && beforeEmpty && next === false) continue;
    if (!same(next, before)) body[f.name] = next;
  }
  return body;
}

type RawSchema = { fields?: Array<Record<string, RawField & { fields?: Array<Record<string, RawField>> }>> };

/** Plugin fields handled outside the generic form: identity, scope and the config record. */
const PLUGIN_SPECIAL = new Set(["name", "config", "service", "route", "consumer"]);

/**
 * Fields of the plugin form: the plugin entity's own fields from
 * `GET /schemas/plugins` (enabled, instance_name, tags, ...) with `protocols`
 * taken from the plugin's schema (it restricts the allowed values), and the
 * fields of the plugin's `config` record (`GET /schemas/plugins/{name}`),
 * each with its own widget. Scope (service, route, consumer) is chosen
 * separately. Nested records inside config fall back to the JSON editor.
 */
export function parsePluginSchema(plugin: RawSchema, entity?: RawSchema): { root: Field[]; config: Field[] } {
  const own = parseSchema(plugin).filter((f) => !PLUGIN_SPECIAL.has(f.name));
  const common = entity ? parseSchema(entity).filter((f) => !PLUGIN_SPECIAL.has(f.name)) : [];
  const ownNames = new Set(own.map((f) => f.name));
  const root = [...common.filter((f) => !ownNames.has(f.name)), ...own];
  const config = (plugin.fields ?? []).map((e) => e.config).find((c) => c?.type === "record");
  return { root, config: config ? parseSchema({ fields: config.fields ?? [] }) : [] };
}
