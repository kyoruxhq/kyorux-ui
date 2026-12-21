import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { OneTimeSecrets } from "../components/OneTimeSecrets";
import { api, type Me, type Role } from "../lib/api";

type ConsoleUser = Me["user"] & { mfaEnabled: boolean; createdAt: string; lastLoginAt: string | null };
type Edit = { action: "role" | "password" | "mfa/reset"; user: ConsoleUser };
const TITLES = { role: "Change role", password: "Reset password", "mfa/reset": "Disable MFA" };
const ROLES: Role[] = ["viewer", "editor", "admin"];

function RoleField({ initial }: { initial: Role }) {
  return <label>Role<select name="role" defaultValue={initial}>{ROLES.map((role) => <option key={role}>{role}</option>)}</select></label>;
}

function DateCell({ value }: { value: string | null }) {
  return value ? <time dateTime={value}>{new Date(value).toLocaleString()}</time> : "Never";
}

export function UsersPage({ self, canRevokeSessions, mfaRequirePassword }: { mfaRequirePassword: boolean; self: Me["user"]; canRevokeSessions: boolean }) {
  const qc = useQueryClient();
  const users = useQuery({ queryKey: ["users"], queryFn: () => api<{ data: ConsoleUser[] }>("/api/users") });
  const [adding, setAdding] = useState(false);
  const [generate, setGenerate] = useState(false);
  const [edit, setEdit] = useState<Edit | null>(null);
  const [generated, setGenerated] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  async function run(action: () => Promise<void>) {
    setBusy(true);
    setError("");
    setNotice("");
    try {
      await action();
      await qc.invalidateQueries({ queryKey: ["users"] });
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function create(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    void run(async () => {
      const result = await api<{ generatedPassword?: string }>("/api/users", {
        method: "POST", body: {
          email: data.get("email"), role: data.get("role"),
          ...(generate ? { generatePassword: true } : { password: data.get("password") }),
        },
      });
      setGenerated(result.generatedPassword ?? null);
      setAdding(false);
    });
  }

  function saveEdit(e: FormEvent<HTMLFormElement>, item: Edit) {
    e.preventDefault();
    const data = new FormData(e.currentTarget);
    void run(async () => {
      await api(`/api/users/${item.user.id}/${item.action}`, item.action === "role"
        ? { method: "PATCH", body: { role: data.get("role") } }
        : { method: "POST", body: Object.fromEntries(data) });
      setEdit(null);
    });
  }

  function deleteUser(user: ConsoleUser) {
    if (!window.confirm(`Delete ${user.email}?`)) return;
    void run(async () => {
      await api(`/api/users/${user.id}`, { method: "DELETE" });
    });
  }

  function revokeSessions(user: ConsoleUser) {
    if (!window.confirm(`Sign out all KyUI sessions for ${user.email}?`)) return;
    void run(async () => {
      const { revoked } = await api<{ revoked: number }>(`/api/users/${user.id}/sessions/revoke`, { method: "POST" });
      setNotice(revoked === 1 ? "Signed out 1 session." : `Signed out ${revoked} sessions.`);
    });
  }

  return (
    <>
      <div className="page-head">
        <h1>Users</h1>
        <button className="btn-secondary" disabled={busy || adding} onClick={() => {
          setGenerated(null); setEdit(null); setError(""); setGenerate(false); setAdding(true);
        }}>New user</button>
      </div>
      {(error || users.isError) && <p className="alert alert-danger" role="alert">{error || users.error?.message}</p>}
      {notice && <p className="alert alert-info" role="status">{notice}</p>}
      {generated && <OneTimeSecrets onDone={() => setGenerated(null)}>
        <label>Generated password<input className="mono" value={generated} readOnly /></label>
      </OneTimeSecrets>}
      {adding && (
        <form className="card form" aria-label="New user" onSubmit={create}>
          <h2>New user</h2>
          <label>Email<input name="email" type="email" required /></label>
          <RoleField initial="viewer" />
          <label className="check"><input type="checkbox" checked={generate} onChange={(e) => setGenerate(e.target.checked)} />Generate password</label>
          {!generate && <label>Initial password<input name="password" type="password" autoComplete="new-password" required minLength={12} maxLength={1024} /></label>}
          <div className="form-actions row">
            <button className="btn-primary" disabled={busy}>Create user</button>
            <button className="btn-secondary" type="button" disabled={busy} onClick={() => { setAdding(false); setError(""); }}>Cancel</button>
          </div>
        </form>
      )}
      {edit && (
        <form className="card form" key={`${edit.user.id}:${edit.action}`} aria-label={TITLES[edit.action]}
          onSubmit={(e) => saveEdit(e, edit)}>
          <h2>{TITLES[edit.action]}</h2>
          <p>{edit.user.email}</p>
          {edit.action === "role" ? <RoleField initial={edit.user.role} />
            : edit.action === "mfa/reset" ? <>
              <p>This will sign out all sessions for this user.</p>
              {mfaRequirePassword && <label>Your current KyUI password<input name="currentPassword" type="password" autoComplete="current-password" required maxLength={1024} /></label>}
            </> : <label>New password<input name="password" type="password" autoComplete="new-password" required minLength={12} maxLength={1024} /></label>}
          <div className="form-actions row">
            <button className="btn-primary" disabled={busy}>Save</button>
            <button className="btn-secondary" type="button" disabled={busy} onClick={() => { setEdit(null); setError(""); }}>Cancel</button>
          </div>
        </form>
      )}
      {users.isPending && <p className="muted">Loading…</p>}
      {users.data && <div className="card users-table">
        <table>
          <thead><tr><th>Email</th><th>Role</th><th>MFA</th><th>Created</th><th>Last sign-in</th><th>Actions</th></tr></thead>
          <tbody>{users.data.data.map((user) => (
            <tr key={user.id}>
              <th scope="row">{user.email}</th><td>{user.role}</td>
              <td>{user.mfaEnabled ? "Enabled" : "Disabled"}</td>
              <td><DateCell value={user.createdAt} /></td><td><DateCell value={user.lastLoginAt} /></td>
              <td>
                <div className="row user-actions">
                  <button className="btn-ghost" disabled={busy} onClick={() => { setAdding(false); setGenerated(null); setError(""); setEdit({ user, action: "role" }); }}>Change role</button>
                  {user.id !== self.id && <>
                    <button className="btn-ghost" disabled={busy} onClick={() => { setAdding(false); setGenerated(null); setError(""); setEdit({ user, action: "password" }); }}>Reset password</button>
                    {canRevokeSessions && <button className="btn-ghost" disabled={busy} onClick={() => revokeSessions(user)}>Revoke sessions</button>}
                    {user.mfaEnabled && <button className="btn-ghost danger" disabled={busy} onClick={() => { setAdding(false); setGenerated(null); setError(""); setEdit({ user, action: "mfa/reset" }); }}>Disable MFA</button>}
                    <button className="btn-ghost danger" disabled={busy} onClick={() => deleteUser(user)}>Delete</button>
                  </>}
                </div>
              </td>
            </tr>
          ))}</tbody>
        </table>
      </div>}
    </>
  );
}
