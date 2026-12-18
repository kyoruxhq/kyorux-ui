import type { ComponentProps } from "react";
import { SchemaForm } from "./SchemaForm";

const providerLabels: Record<string, string> = {
  generic: "Generic (OIDC)",
  keycloak: "Keycloak",
  okta: "Okta",
  auth0: "Auth0",
  cognito: "AWS Cognito",
  entra: "Microsoft Entra ID",
  google: "Google",
};

const uses = [
  { id: "api", label: "Protect an API (JWT)", methods: ["bearer"] },
  { id: "browser", label: "Browser sign-in", methods: ["session", "authorization_code"] },
  { id: "both", label: "API and browser sign-in", methods: ["bearer", "session", "authorization_code"] },
];

type Props = ComponentProps<typeof SchemaForm> & { editing: boolean; methodsEdited: boolean };

export function OidcFields({ fields, values, onChange, errors, disabled, connectionId, editing, methodsEdited }: Props) {
  const provider = fields.find((field) => field.name === "provider" && field.kind === "enum");
  if (!provider?.options?.length) {
    return <SchemaForm connectionId={connectionId} {...{ fields, values, onChange, errors, disabled }} />;
  }

  const selectedProvider = String(values.provider ?? "");
  const methodsField = fields.find((field) => field.name === "auth_methods" && field.kind === "multi");
  const methods = Array.isArray(values.auth_methods) ? values.auth_methods : [];
  const selectedUse = uses.find((use) =>
    methods.length === use.methods.length && use.methods.every((method) => methods.includes(method)));
  const availableUses = uses.filter((use) =>
    (selectedProvider !== "google" || use.id === "browser" || use === selectedUse)
    && use.methods.every((method) => methodsField?.options?.includes(method)));

  const configFields = fields.filter((field) => field !== provider);
  const generic = !selectedProvider || selectedProvider === "generic";
  const basicNames = new Set(["issuer"]);
  if (methods.includes("bearer") || methods.includes("introspection")) {
    basicNames.add("audiences");
    basicNames.add("required_scopes");
  }
  if (methods.includes("authorization_code") || methods.includes("introspection")) {
    basicNames.add("client_id");
    basicNames.add("client_auth_method");
    if (values.client_auth_method !== "none" || errors.client_secret) basicNames.add("client_secret");
  }
  if (methods.includes("authorization_code") || methods.includes("session")) {
    for (const field of ["redirect_uri", "scopes", "session_secret"]) basicNames.add(field);
  }
  const basic = generic ? configFields : configFields.filter((field) => basicNames.has(field.name)).map((field) =>
    selectedProvider === "entra" && field.name === "issuer"
      ? { ...field, description: "Use https://login.microsoftonline.com/<Directory (tenant) ID>/v2.0." }
      : field);
  const advanced = generic ? [] : configFields.filter((field) => !basicNames.has(field.name));

  return (
    <>
      <div className="field">
        <label htmlFor="oidc-provider">Identity provider</label>
        <select id="oidc-provider" value={selectedProvider} disabled={disabled}
          aria-describedby={errors.provider ? "oidc-provider-error" : undefined}
          onChange={(e) => {
            const next = e.target.value;
            onChange("provider", next);
            // On a fresh configuration, choose Google's supported flow only
            // when the form's default bearer method is still inherited.
            if (next === "google" && !editing && selectedUse?.id === "api"
                && !methodsEdited && availableUses.some((use) => use.id === "browser")) {
              onChange("auth_methods", ["session", "authorization_code"]);
            }
          }}>
          {selectedProvider && !provider.options.includes(selectedProvider)
            && <option value={selectedProvider}>{selectedProvider}</option>}
          {provider.options.map((option) => (
            <option key={option} value={option}>{providerLabels[String(option)] ?? option}</option>
          ))}
        </select>
        {errors.provider && <span id="oidc-provider-error" className="error" role="alert">{errors.provider}</span>}
      </div>
      {!generic && availableUses.length > 0 && (
        <div className="field">
          <label htmlFor="oidc-use">Use</label>
          <select id="oidc-use" value={selectedUse?.id ?? ""} disabled={disabled} onChange={(e) => {
            const use = availableUses.find((option) => option.id === e.target.value);
            if (use) onChange("auth_methods", use.methods);
          }}>
            {!selectedUse && <option value="" disabled>Custom methods (see Advanced configuration)</option>}
            {availableUses.map((use) => (
              <option key={use.id} value={use.id} disabled={selectedProvider === "google" && use.id !== "browser"}>
                {use.label}
              </option>
            ))}
          </select>
          {selectedProvider === "google" && <span className="muted small">Google's access tokens are opaque. Use browser sign-in.</span>}
        </div>
      )}
      <SchemaForm connectionId={connectionId} fields={basic} {...{ values, errors, disabled, onChange }} />
      {advanced.length > 0 && (
        <details className="advanced" open={advanced.some((field) => Boolean(errors[field.name])) || undefined}>
          <summary>Advanced configuration</summary>
          <SchemaForm connectionId={connectionId} fields={advanced} {...{ values, errors, disabled, onChange }} />
        </details>
      )}
    </>
  );
}
