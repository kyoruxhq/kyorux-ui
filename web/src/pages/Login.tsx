import { useEffect, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError, type Me } from "../lib/api";
import type { Theme } from "../lib/theme";

type MfaChallenge = { mfaRequired: true; challengeToken: string };

export function Login({ onLoggedIn, theme }: { onLoggedIn: (m: Me) => void; theme: Theme }) {
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [challenge, setChallenge] = useState<string | null>(null);
  const [oidcMfa, setOidcMfa] = useState(() => new URLSearchParams(window.location.search).get("sso") === "mfa");
  const needsMfa = Boolean(challenge) || oidcMfa;
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState(false);
  const [error, setError] = useState<string | null>(() => new URLSearchParams(window.location.search).get("sso") === "failed"
    ? "Single sign-on failed. Try again or sign in with your KyUI password." : null);
  const [busy, setBusy] = useState(false);
  const options = useQuery({ queryKey: ["auth-options"], queryFn: () => api<{ oidcEnabled: boolean }>("/api/auth/options"), retry: false });

  useEffect(() => {
    const url = new URL(window.location.href);
    if (url.searchParams.get("sso") === "failed") {
      url.searchParams.delete("sso");
      window.history.replaceState(null, "", url);
    }
  }, []);

  function restart() {
    if (oidcMfa) {
      const url = new URL(window.location.href);
      url.searchParams.delete("sso");
      window.history.replaceState(null, "", url);
    }
    setOidcMfa(false);
    setChallenge(null);
    setCode("");
    setRecovery(false);
    setError(null);
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (needsMfa) {
        const result = await api<Me>("/api/auth/mfa", { method: "POST", body: challenge ? { challengeToken: challenge, code } : { code } });
        if (oidcMfa) restart();
        onLoggedIn(result);
      } else {
        const result = await api<Me | MfaChallenge>("/api/auth/login", { method: "POST", body: { email, password } });
        setPassword("");
        if ("mfaRequired" in result) setChallenge(result.challengeToken);
        else onLoggedIn(result);
      }
    } catch (err) {
      setCode("");
      if (needsMfa) {
        if (err instanceof ApiError && err.status === 429 && err.message === "Too many attempts. Sign in again.") restart();
        setError(err instanceof ApiError ? err.message : "Authentication failed. Try again.");
      } else {
        setError(err instanceof ApiError && err.status === 429 ? "Too many attempts, wait a minute." : "Invalid email or password.");
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login">
      <form className="card login-card" onSubmit={(e) => void submit(e)}>
        <img className="login-logo" src={theme.dark ? "/kyorux-horizontal-dark.svg" : "/kyorux-horizontal-light.svg"} alt="Kyorux API Gateway" />
        <h1>Sign in to KyUI</h1>
        {needsMfa ? <>
          <label htmlFor="login-code">{recovery ? "Recovery code" : "Authentication code"}</label>
          <input key={String(recovery)} id="login-code" inputMode={recovery ? "text" : "numeric"} autoComplete="one-time-code"
            required maxLength={64} value={code} onChange={(e) => setCode(e.target.value)} autoFocus />
          <p><a href="#code" onClick={(e) => {
            e.preventDefault();
            if (!busy) { setRecovery(!recovery); setCode(""); setError(null); }
          }}>{recovery ? "Use an authentication code" : "Use a recovery code"}</a></p>
        </> : <>
          <label htmlFor="email">Email</label>
          <input id="email" type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} />
          <label htmlFor="password">Password</label>
          <input id="password" type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />
        </>}
        {error && <p className="error" role="alert">{error}</p>}
        <button className="btn-primary" type="submit" disabled={busy}>
          {needsMfa ? "Verify code" : busy ? "Signing in…" : "Sign in"}
        </button>
        {needsMfa && <button className="btn-ghost" type="button" disabled={busy} onClick={restart}>Back to sign in</button>}
        {!needsMfa && options.data?.oidcEnabled && <a className="btn-ghost" href="/api/auth/oidc/start">Sign in with SSO</a>}
      </form>
    </div>
  );
}
