import { X509Certificate } from "node:crypto";

/**
 * What the console shows about a certificate (spec admin-console-parity.md,
 * section 2.1: expiry and warnings). Only public data from the certificate;
 * private keys are never parsed.
 */
export type CertInfo = {
  subject: string;
  issuer: string;
  /** ISO 8601. */
  notBefore: string;
  notAfter: string;
  sans: string[];
  fingerprint256: string;
  selfSigned: boolean;
  ca: boolean;
};

/** Certificates larger than this are not parsed (a PEM chain is a few KB). */
const MAX_PEM = 64 * 1024;

/** The first certificate of a PEM (the leaf of a chain), or null when it cannot be read. */
export function describeCert(pem: unknown): CertInfo | null {
  if (typeof pem !== "string" || pem.length === 0 || pem.length > MAX_PEM) return null;
  try {
    const c = new X509Certificate(pem);
    return {
      subject: c.subject.replace(/\n/g, ", "),
      issuer: c.issuer.replace(/\n/g, ", "),
      notBefore: new Date(c.validFrom).toISOString(),
      notAfter: new Date(c.validTo).toISOString(),
      sans: (c.subjectAltName ?? "").split(", ").filter(Boolean),
      fingerprint256: c.fingerprint256,
      selfSigned: c.checkIssued(c),
      ca: c.ca,
    };
  } catch {
    return null;
  }
}
