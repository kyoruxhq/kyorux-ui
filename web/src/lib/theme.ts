import { useEffect, useState } from "react";

const KEY = "kyui-theme";

function stored(): "light" | "dark" | null {
  try { const v = localStorage.getItem(KEY); return v === "light" || v === "dark" ? v : null; } catch { return null; }
}

export function useTheme() {
  const [mode, setMode] = useState<"light" | "dark">(() => stored() ?? (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
  useEffect(() => {
    document.documentElement.dataset.theme = mode;
    try { localStorage.setItem(KEY, mode); } catch { /* storage unavailable: keep in memory */ }
  }, [mode]);
  return { dark: mode === "dark", toggle: () => setMode((m) => (m === "dark" ? "light" : "dark")) };
}
export type Theme = ReturnType<typeof useTheme>;
