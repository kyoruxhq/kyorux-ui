import { MODE_LABEL, type Dashboard } from "./api";

type Gateway = Pick<Dashboard, "writable" | "connection" | "tokenRole" | "mode">;

/** Why changes are not possible on this connection, or null when they are. */
export function readOnlyReason(d: Gateway): string | null {
  if (d.writable) return null;
  if (d.connection.readOnly) return "This connection is marked read-only in KyUI.";
  if (d.tokenRole === "ro") return "KyUI's Admin API token for this connection is read-only (role ro).";
  return `The gateway runs in ${MODE_LABEL[d.mode]} mode: changes go through ${d.mode === "kic" ? "Kubernetes resources" : "a full declarative configuration"}.`;
}

/**
 * Whether the console offers New, Edit and Delete for a connection: an editor or
 * admin role, a connection not marked read-only, and a gateway that accepts Admin
 * API writes (database or hybrid control plane mode, token role rw), as the
 * dashboard reports. Unknown gateway state (still loading or unreachable) counts
 * as not writable; the server still rejects writes the gateway refuses.
 */
export function canWriteTo(role: string | null | undefined, readOnly: boolean | undefined, gateway: Pick<Dashboard, "writable"> | undefined): boolean {
  return (role === "admin" || role === "editor") && !readOnly && gateway?.writable === true;
}
