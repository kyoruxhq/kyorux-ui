import { expect, type Page } from "@playwright/test";
import { openDashboard, test } from "./session.js";

/** Console API with the browser session (setup and cleanup only; the test drives the UI). */
async function consoleApi(page: Page) {
  const me = await (await page.request.get("/api/me")).json() as { csrfToken: string };
  const conn = (await (await page.request.get("/api/connections")).json() as { data: { id: string }[] }).data[0]!.id;
  const base = `/api/connections/${conn}/entities`;
  const headers = { "x-csrf-token": me.csrfToken };
  return {
    get: async (path: string) => (await (await page.request.get(`${base}/${path}`)).json()) as { id: string },
    patch: async (path: string, data: unknown) => {
      const res = await page.request.patch(`${base}/${path}`, { data, headers });
      expect(res.status(), await res.text()).toBe(200);
    },
    del: (path: string) => page.request.delete(`${base}/${path}`, { headers }),
  };
}

test("upstream: create, add targets with weights, live health, mark unhealthy and back", async ({ page }) => {
  const name = `e2e-up-${Date.now().toString(36)}`;
  page.on("dialog", (d) => void d.accept());
  await openDashboard(page);

  await page.getByRole("link", { name: "Upstreams" }).click();
  await page.getByRole("button", { name: "New upstream" }).click();
  const form = page.getByRole("form", { name: "New upstream" });
  await form.getByLabel("name *", { exact: true }).fill(name);
  await form.getByRole("button", { name: "Create" }).click();
  await expect(form).toHaveCount(0);
  const row = page.getByRole("row", { name: new RegExp(name) });
  await expect(row).toContainText("off");

  // passive health checks (set through the API) so the targets report their health
  const kong = await consoleApi(page);
  const up = await kong.get(`upstreams/${name}`);
  await kong.patch(`upstreams/${up.id}`, { healthchecks: { passive: { unhealthy: { tcp_failures: 3 } } } });

  try {
    await page.getByRole("link", { name: "Services" }).click();
    await page.getByRole("link", { name: "Upstreams" }).click();
    await expect(row).toContainText("passive");
    await row.getByRole("button", { name: "Targets" }).click();
    await expect(page.getByRole("heading", { name: `Upstream ${name}` })).toBeVisible();
    const summary = page.getByRole("status", { name: "Health summary" });
    await expect(summary).toContainText("No targets yet");

    const add = page.getByRole("form", { name: "Add target" });
    await add.getByLabel("Target").fill("http://bad");
    await add.getByRole("button", { name: "Add target" }).click();
    await expect(add.getByRole("alert")).toContainText("without scheme");
    await add.getByLabel("Target").fill("127.0.0.1:8001");
    await add.getByLabel("Weight").fill("40");
    await add.getByRole("button", { name: "Add target" }).click();
    await expect(add.getByLabel("Target")).toHaveValue("");
    await add.getByLabel("Target").fill("127.0.0.2:8001");
    await add.getByRole("button", { name: "Add target" }).click();

    const t1 = page.getByRole("row", { name: /127\.0\.0\.1:8001/ });
    await expect(t1.getByLabel("Weight of 127.0.0.1:8001")).toHaveValue("40");
    // the balancer picks new targets up a few seconds later; the page refreshes every 5 s
    await expect(t1.getByText("Healthy", { exact: true })).toBeVisible({ timeout: 15_000 });
    await expect(summary).toContainText("2 of 2 targets healthy", { timeout: 15_000 });

    await t1.getByRole("button", { name: "Mark unhealthy" }).click();
    await expect(t1.getByText("Unhealthy", { exact: true })).toBeVisible();
    await expect(summary).toContainText("1 of 2 targets healthy");
    await t1.getByRole("button", { name: "Mark healthy" }).click();
    await expect(t1.getByText("Healthy", { exact: true })).toBeVisible();

    await t1.getByLabel("Weight of 127.0.0.1:8001").fill("0");
    await t1.getByRole("button", { name: "Save" }).click();
    await expect(t1.getByRole("button", { name: "Save" })).toHaveCount(0);
    await expect(t1).toContainText("Not in rotation (weight 0)");

    await t1.getByRole("button", { name: "Remove" }).click();
    await expect(t1).toHaveCount(0);
    await page.getByRole("button", { name: "Back to upstreams" }).click();
    await row.getByRole("button", { name: "Delete" }).click();
    await expect(row).toHaveCount(0);
  } finally {
    await kong.del(`upstreams/${up.id}`);
  }
});
