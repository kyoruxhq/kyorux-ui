import { expect, type Page } from "@playwright/test";
import { openDashboard, test } from "./session.js";

test.use({ screenshot: "off", trace: "off", video: "off" });

/** Console API with the browser session (setup and cleanup only; the test drives the UI). */
async function consoleApi(page: Page) {
  const me = await (await page.request.get("/api/me")).json() as { csrfToken: string };
  const conn = (await (await page.request.get("/api/connections")).json() as { data: { id: string }[] }).data[0]!.id;
  const base = `/api/connections/${conn}/entities`;
  const headers = { "x-csrf-token": me.csrfToken };
  return {
    post: async (path: string, data: unknown) => {
      const res = await page.request.post(`${base}/${path}`, { data, headers });
      expect(res.status(), await res.text()).toBe(201);
      return (await res.json()) as { id: string };
    },
    del: (path: string) => page.request.delete(`${base}/${path}`, { headers }),
  };
}

test("consumer: API key with TTL shown once and revealed later, groups and access view", { tag: "@sensitive" }, async ({ page }) => {
  const suffix = Date.now().toString(36);
  const username = `e2e-cons-${suffix}`;
  const group = `gold-${suffix}`;
  page.on("dialog", (d) => void d.accept());
  await openDashboard(page);

  // a service protected by key-auth, with a route that only `group` may call
  const kong = await consoleApi(page);
  const service = await kong.post("services", { name: `e2e-cons-svc-${suffix}`, host: "example.com" });
  const route = await kong.post(`services/${service.id}/routes`, { name: `e2e-cons-route-${suffix}`, paths: [`/e2e-${suffix}`] });
  await kong.post(`services/${service.id}/plugins`, { name: "key-auth" });
  await kong.post(`routes/${route.id}/plugins`, { name: "acl", config: { allow: [group] } });

  try {
    await page.getByRole("link", { name: "Consumers" }).click();
    await page.getByRole("button", { name: "New consumer" }).click();
    const form = page.getByRole("form", { name: "New consumer" });
    await form.getByLabel("username", { exact: true }).fill(username);
    await form.getByRole("button", { name: "Create" }).click();
    const row = page.getByRole("row", { name: new RegExp(username) });
    await row.getByRole("button", { name: "Open" }).click();
    await expect(page.getByRole("heading", { name: `Consumer ${username}` })).toBeVisible();

    // API key expiring in 2 days: shown once, then hidden, then revealed (audited)
    const keys = page.getByRole("region", { name: "Key auth (API keys)" });
    await keys.getByRole("button", { name: "Add" }).click();
    const keyForm = keys.getByRole("form", { name: /New Key auth/ });
    await keyForm.getByLabel("Expires after (empty: never)").fill("2");
    await keyForm.getByLabel("Unit").selectOption("days");
    await keyForm.getByRole("button", { name: "Create" }).click();
    const once = keys.getByRole("status");
    await expect(once).toContainText("shown only once");
    const key = (await once.locator("code").textContent())!.trim();
    expect(key.length).toBeGreaterThan(10);
    await once.getByRole("button", { name: "Done" }).click();
    const keyRow = keys.getByRole("row").nth(1);
    await expect(keyRow).toContainText("hidden");
    await expect(keyRow).toContainText("in 47 hours");
    await keyRow.getByRole("button", { name: "Reveal" }).click();
    await expect.poll(async () => (await keyRow.textContent())?.includes(key)).toBe(true);

    // access: the key gets through key-auth, but the ACL needs the group
    const tabs = page.getByRole("tablist", { name: "Consumer sections" });
    const routeRow = () => page.getByRole("row", { name: new RegExp(`e2e-cons-route-${suffix}`) });
    await tabs.getByRole("tab", { name: "Access" }).click();
    expect((await page.content()).includes(key)).toBe(false);
    await expect(routeRow()).toContainText("Denied");
    await expect(routeRow()).toContainText(`Not in an allowed group (${group})`);

    await tabs.getByRole("tab", { name: "Groups" }).click();
    await page.getByLabel("Group", { exact: true }).fill(group);
    await page.getByRole("button", { name: "Add to group" }).click();
    await expect(page.getByRole("list", { name: "Groups of this consumer" })).toContainText(group);

    await tabs.getByRole("tab", { name: "Access" }).click();
    await expect(routeRow()).toContainText("Allowed");

    // the list flags keys that expire within 7 days
    await page.getByRole("button", { name: "Back to consumers" }).click();
    await page.getByText(/API keys expire within 7 days/).click();
    await expect(page.getByRole("row", { name: new RegExp(`${username}.*in 47 hours`) })).toBeVisible();

    await page.getByRole("row", { name: new RegExp(`^${username}`) }).getByRole("button", { name: "Delete" }).click();
    await expect(page.getByRole("row", { name: new RegExp(`^${username}`) })).toHaveCount(0);
  } finally {
    await kong.del(`routes/${route.id}`);
    await kong.del(`services/${service.id}`);
  }
});
