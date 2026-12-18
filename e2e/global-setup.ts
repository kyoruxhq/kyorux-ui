import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request, type FullConfig } from "@playwright/test";

export default async function setup(config: FullConfig) {
  const api = await request.newContext({ baseURL: config.projects[0]!.use.baseURL });
  const directory = mkdtempSync(join(tmpdir(), "kyui-e2e-"));
  const file = join(directory, "admin.json");
  const cleanup = () => rmSync(directory, { recursive: true, force: true });

  try {
    const response = await api.post("/api/auth/login", { data: {
      email: process.env.KYUI_E2E_EMAIL ?? "admin@example.com",
      password: process.env.KYUI_E2E_PASSWORD ?? "local-admin-password",
    } });
    const { csrfToken } = response.ok() ? await response.json() as { csrfToken?: string } : {};
    if (response.status() !== 200 || !csrfToken) {
      throw new Error(`Could not establish the e2e admin session (HTTP ${response.status()})`);
    }
    if (process.env.KYUI_UI_MATRIX === "1") {
      const connections = await api.get("/api/connections");
      if (!connections.ok()) throw new Error(`Could not list test connections (HTTP ${connections.status()})`);
      const { data } = await connections.json() as { data: { name: string }[] };
      for (const [name, url, token] of [
        ["test-db-less", "http://kyorux-dbless:8001", process.env.KYUI_E2E_RW_TOKEN],
        ["test-token-ro", "http://kyorux:8001", process.env.KYUI_E2E_RO_TOKEN],
      ]) {
        if (!token) throw new Error(`Missing gateway fixture token for ${name}`);
        if (data.some((connection) => connection.name === name)) continue;
        const created = await api.post("/api/connections", {
          data: { name, url, token, env: "play", readOnly: false, tlsInsecure: false },
          headers: { "x-csrf-token": csrfToken },
        });
        if (created.status() !== 201) throw new Error(`Could not seed ${name} (HTTP ${created.status()})`);
      }
    }
    writeFileSync(file, JSON.stringify(await api.storageState()), { mode: 0o600 });
    process.env.KYUI_E2E_AUTH_STATE = file;
    return cleanup;
  } catch (err) {
    cleanup();
    throw err;
  } finally {
    await api.dispose();
  }
}
