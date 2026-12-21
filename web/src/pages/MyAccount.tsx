import { useState, type FormEvent } from "react";
import { QRCodeSVG } from "qrcode.react";
import { OneTimeSecrets } from "../components/OneTimeSecrets";
import { api } from "../lib/api";
import { totpUri } from "../lib/mfa";

export function MyAccount({ email, mfaRequirePassword, mfaEnabled, canChangePassword, onMfaChange }: {
  email: string; mfaRequirePassword: boolean; mfaEnabled: boolean; canChangePassword: boolean; onMfaChange: (enabled: boolean) => void;
}) {
  const [secret, setSecret] = useState<string | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const setupUri = secret ? totpUri(email, secret) : "";

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await action();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function changePassword(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    void run(async () => {
      await api("/api/me/password", {
        method: "POST", body: { currentPassword: data.get("current"), newPassword: data.get("next") },
      });
      form.reset();
      setNotice("Password changed. Other sessions were signed out.");
    });
  }

  function setupMfa(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    void run(async () => {
      const setup = await api<{ secret: string }>("/api/me/mfa/setup", { method: "POST", body: Object.fromEntries(data) });
      setSecret(setup.secret);
    });
  }

  function confirmMfa(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    void run(async () => {
      const result = await api<{ recoveryCodes: string[] }>("/api/me/mfa/confirm", {
        method: "POST", body: Object.fromEntries(data),
      });
      setSecret(null);
      setCodes(result.recoveryCodes);
      onMfaChange(true);
    });
  }

  function disableMfa(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    void run(async () => {
      await api("/api/me/mfa/disable", {
        method: "POST", body: { currentPassword: data.get("current"), code: data.get("code") },
      });
      setCodes(null);
      onMfaChange(false);
      setNotice("Multi-factor authentication disabled.");
    });
  }

  const mfaPassword = mfaRequirePassword &&
    <label>Current KyUI password<input name="currentPassword" type="password" autoComplete="current-password" required maxLength={1024} /></label>;

  return (
    <>
      <div className="page-head"><h1>My account</h1><span className="muted">{email}</span></div>
      {error && <p className="alert alert-danger" role="alert">{error}</p>}
      {notice && <p className="alert alert-info" role="status">{notice}</p>}
      {canChangePassword ? <form className="card form" aria-label="Change password" onSubmit={changePassword}>
        <h2>Change password</h2>
        <label>Current password<input name="current" type="password" autoComplete="current-password" required maxLength={1024} /></label>
        <label>New password<input name="next" type="password" autoComplete="new-password" required minLength={12} maxLength={1024} /></label>
        <div className="form-actions">
          <button className="btn-primary" disabled={busy}>Change password</button>
        </div>
      </form> : <p className="card muted">Your identity provider manages your SSO password.</p>}
      <section className="card form" aria-labelledby="mfa-heading">
        <h2 id="mfa-heading">Multi-factor authentication</h2>
        <p><span className={`badge ${mfaEnabled ? "badge-success" : "badge-info"}`}>{mfaEnabled ? "Enabled" : "Disabled"}</span></p>
        {codes && <OneTimeSecrets onDone={() => setCodes(null)}>
          <ul aria-label="Recovery codes">{codes.map((code) => <li key={code}><code>{code}</code></li>)}</ul>
        </OneTimeSecrets>}
        {mfaEnabled ? (
          <form aria-label="Disable MFA" onSubmit={disableMfa}>
            <label>Current password<input name="current" type="password" autoComplete="current-password" required maxLength={1024} /></label>
            <label>Authentication or recovery code<input name="code" autoComplete="one-time-code" required maxLength={64} /></label>
            <div className="form-actions"><button className="btn-secondary" disabled={busy}>Disable MFA</button></div>
          </form>
        ) : secret ? (
          <form key="confirm" aria-label="Confirm MFA setup" onSubmit={confirmMfa}>
            <p>Scan the QR code in your authenticator app, then enter the six-digit code it shows.</p>
            <QRCodeSVG className="mfa-qr" title="Authenticator setup QR code" value={setupUri} size={224} level="M" marginSize={4} />
            <details className="advanced">
              <summary>Enter setup details manually</summary>
              <label>Setup secret<input className="mono" value={secret} readOnly /></label>
              <label>Setup URI<input className="mono" value={setupUri} readOnly /></label>
            </details>
            {mfaPassword}
            <label>Authentication code<input name="code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" required /></label>
            <div className="form-actions row">
              <button className="btn-primary" disabled={busy}>Confirm setup</button>
              <button className="btn-secondary" type="button" disabled={busy} onClick={() => { setSecret(null); setError(""); }}>Cancel</button>
            </div>
          </form>
        ) : (
          <form key="setup" aria-label="Set up MFA" onSubmit={setupMfa}>
            {mfaPassword}
            <div className="form-actions"><button className="btn-primary" disabled={busy}>Set up MFA</button></div>
          </form>
        )}
      </section>
    </>
  );
}
