/**
 * Certificate expiry (spec admin-console.md section 4: warnings at 30, 15 and
 * 7 days). Dates come from the server, which reads them from the PEM.
 */

export type CertInfo = {
  subject: string; issuer: string; notBefore: string; notAfter: string;
  sans: string[]; fingerprint256: string; selfSigned: boolean; ca: boolean;
};
export type CertRow = { id: string; snis?: string[]; tags: string[] | null; cert: CertInfo | null; certAlt?: CertInfo | null };
export type Overview = { certificates: CertRow[]; caCertificates: CertRow[]; truncated: boolean };

export type Level = "expired" | "7" | "15" | "30" | "ok" | "unknown";
export const WARN_DAYS = [30, 15, 7] as const;
const DAY = 86_400_000;

/** Whole days left (negative once expired) and the warning band. */
export function expiry(notAfter: string | undefined, now = Date.now()): { days: number | null; level: Level } {
  const t = notAfter ? Date.parse(notAfter) : NaN;
  if (Number.isNaN(t)) return { days: null, level: "unknown" };
  const days = Math.floor((t - now) / DAY);
  if (t <= now) return { days, level: "expired" };
  return { days, level: days < 7 ? "7" : days < 15 ? "15" : days < 30 ? "30" : "ok" };
}

export const LEVEL: Record<Level, { badge: string; label: (days: number | null) => string }> = {
  expired: { badge: "badge-danger", label: (d) => `Expired ${d === null ? "" : `${-d} days ago`}`.trim() },
  "7": { badge: "badge-danger", label: (d) => `${d} days left` },
  "15": { badge: "badge-warning", label: (d) => `${d} days left` },
  "30": { badge: "badge-warning", label: (d) => `${d} days left` },
  ok: { badge: "badge-success", label: (d) => `${d} days left` },
  unknown: { badge: "badge-info", label: () => "Unreadable" },
};

/** The soonest expiry of a certificate and its alternate (ECDSA + RSA pair). */
export function soonest(row: CertRow): CertInfo | null {
  const all = [row.cert, row.certAlt].filter((c): c is CertInfo => Boolean(c));
  return all.sort((a, b) => Date.parse(a.notAfter) - Date.parse(b.notAfter))[0] ?? null;
}

/** Counts for the banner: expired, and expiring within 30 days. */
export function warnings(rows: CertRow[], now = Date.now()): { expired: number; soon: number } {
  let expired = 0, soon = 0;
  for (const r of rows) {
    const l = expiry(soonest(r)?.notAfter, now).level;
    if (l === "expired") expired++;
    else if (l === "7" || l === "15" || l === "30") soon++;
  }
  return { expired, soon };
}

/** "CN=api.example.test, O=Acme" -> "api.example.test". */
export const commonName = (subject: string | undefined) =>
  /(?:^|, )CN=([^,]+)/.exec(subject ?? "")?.[1] ?? subject ?? "";
