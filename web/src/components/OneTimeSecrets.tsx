import type { ReactNode } from "react";

export function OneTimeSecrets({ children, onDone }: { children: ReactNode; onDone: () => void }) {
  return (
    <div className="alert alert-warning" role="status">
      <strong>Copy it now: it is shown only once</strong>
      {children}
      <button className="btn-ghost" onClick={onDone}>Done</button>
    </div>
  );
}
