/**
 * Upstreams and targets (spec admin-console-parity.md, section 2.1): targets
 * with the live health this node's balancer reports
 * (`/upstreams/{u}/health`).
 */

export type Health = "HEALTHY" | "UNHEALTHY" | "DNS_ERROR" | "HEALTHCHECKS_OFF" | string;
export type Address = { ip?: string; port?: number; health?: Health; weight?: number };
export type TargetHealth = { id: string; target: string; health: Health | null; addresses: Address[] };
export type UpstreamHealth = { health: Health | null; targets: TargetHealth[] };

export const HEALTH: Record<string, { label: string; badge: string }> = {
  HEALTHY: { label: "Healthy", badge: "badge-success" },
  UNHEALTHY: { label: "Unhealthy", badge: "badge-danger" },
  DNS_ERROR: { label: "DNS error", badge: "badge-danger" },
  HEALTHCHECKS_OFF: { label: "Checks off", badge: "badge-info" },
};
export function healthOf(h: Health | null | undefined): { label: string; badge: string } {
  if (h && HEALTH[h]) return HEALTH[h];
  // no health yet: the balancer picks a new target up a few seconds after it is added
  return h ? { label: h.toLowerCase().replace(/_/g, " "), badge: "badge-warning" } : { label: "Checking…", badge: "badge-info" };
}

/** Counts for the summary line ("2 of 3 targets healthy"). */
export function summary(h: UpstreamHealth | undefined): { healthy: number; total: number; off: boolean } {
  const targets = h?.targets ?? [];
  return {
    healthy: targets.filter((t) => t.health === "HEALTHY").length,
    total: targets.length,
    off: targets.length > 0 && targets.every((t) => t.health === "HEALTHCHECKS_OFF"),
  };
}

/** A target as typed: host or IP, optional port, weight 0-65535. */
export function checkTarget(target: string, weight: string): Record<string, string> {
  const errors: Record<string, string> = {};
  const t = target.trim();
  if (!t) errors.target = "Required";
  else if (/\s|\//.test(t)) errors.target = "host:port, without scheme or path";
  const w = weight.trim();
  if (w && (!/^\d+$/.test(w) || Number(w) > 65535)) errors.weight = "A whole number from 0 to 65535";
  return errors;
}
