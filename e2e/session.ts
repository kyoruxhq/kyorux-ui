import { expect, type Page } from "@playwright/test";
import { test as base } from "./health.js";

// Management specs reuse one sign-in so the auth tests can use the real login limits.
export const test = base.extend({
  storageState: async ({}, use) => {
    const path = process.env.KYUI_E2E_AUTH_STATE;
    if (!path) throw new Error("The e2e admin session is missing");
    await use(path);
  },
});

export async function openDashboard(page: Page) {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
}

export async function consoleSession(page: Page, name = "local") {
  const me = await page.request.get("/api/me");
  expect(me.status()).toBe(200);
  const { csrfToken } = await me.json() as { csrfToken: string };
  const connections = await page.request.get("/api/connections");
  expect(connections.status()).toBe(200);
  const { data } = await connections.json() as { data: { id: string; name: string }[] };
  const connection = data.find((item) => item.name === name);
  if (!connection) throw new Error(`Missing test connection: ${name}`);
  return {
    path: `/api/connections/${connection.id}/entities`,
    headers: { "x-csrf-token": csrfToken },
  };
}
