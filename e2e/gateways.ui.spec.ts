import { randomUUID } from "node:crypto";
import { expect } from "@playwright/test";
import { consoleSession, openDashboard, test } from "./session.js";

const readOnlyConnections = [
  { name: "test-db-less", reason: "DB-less", service: "declarative-example", route: "declarative-route", status: 409, message: "does not accept changes" },
  { name: "test-token-ro", reason: "role ro", service: "database-example", route: "database-route", status: 403, message: "Admin API token is read-only" },
];

for (const fixture of readOnlyConnections) {
  test(`${fixture.name} offers View and rejects writes`, async ({ page }) => {
    await openDashboard(page);
    const local = await consoleSession(page);
    let createdService: string | undefined;
    let createdRoute: string | undefined;
    try {
      if (fixture.name === "test-token-ro") {
        const response = await page.request.post(`${local.path}/services`, { headers: local.headers, data: {
          name: fixture.service, host: "example.com",
        } });
        expect(response.status()).toBe(201);
        createdService = (await response.json() as { id: string }).id;
        const route = await page.request.post(`${local.path}/services/${createdService}/routes`, {
          headers: local.headers, data: { name: fixture.route, paths: ["/database-example"] },
        });
        expect(route.status()).toBe(201);
        createdRoute = (await route.json() as { id: string }).id;
      }

      await page.getByRole("combobox", { name: "Connection" }).selectOption({ label: fixture.name });
      await expect(page.getByRole("status").filter({ hasText: fixture.reason })).toBeVisible();
      for (const [singular, list, name, field] of [
        ["service", "Services", fixture.service, "host *"],
        ["route", "Routes", fixture.route, "name"],
      ]) {
        await page.getByRole("link", { name: list, exact: true }).click();
        const row = page.getByRole("row").filter({ has: page.getByRole("cell", { name, exact: true }) });
        await row.getByRole("button", { name: "View", exact: true }).click();
        const view = page.getByRole("form", { name: `Edit ${singular}` });
        await expect(view.getByRole("heading", { name: `View ${singular} ${name}` })).toBeVisible();
        await expect(view.getByLabel(field, { exact: true })).toBeDisabled();
        await expect(view.getByRole("button", { name: "Save" })).toHaveCount(0);
        await view.getByRole("button", { name: "Close" }).click();
        await expect(view).toHaveCount(0);
        await expect(page.getByRole("button", { name: new RegExp(`^(New ${singular}|Edit|Delete)$`) })).toHaveCount(0);
      }

      const restricted = await consoleSession(page, fixture.name);
      const rejected = await page.request.post(`${restricted.path}/services`, {
        headers: restricted.headers, data: { name: "blocked-example", host: "example.com" },
      });
      expect(rejected.status()).toBe(fixture.status);
      expect((await rejected.json() as { message: string }).message).toContain(fixture.message);
      await page.reload();
      await page.getByRole("link", { name: "Services", exact: true }).click();
      await expect(page.getByRole("cell", { name: fixture.service, exact: true })).toBeVisible();
      await expect(page.getByRole("cell", { name: "blocked-example", exact: true })).toHaveCount(0);
    } finally {
      if (createdRoute) expect((await page.request.delete(`${local.path}/routes/${createdRoute}`, { headers: local.headers })).status()).toBe(204);
      if (createdService) expect((await page.request.delete(`${local.path}/services/${createdService}`, { headers: local.headers })).status()).toBe(204);
    }
  });
}

test("switches between three stored connections and remembers the selection", async ({ page }) => {
  await openDashboard(page);
  const connection = page.getByRole("combobox", { name: "Connection" });
  await expect(connection.getByRole("option")).toHaveCount(3);
  await page.getByRole("link", { name: "Services", exact: true }).click();
  const marker = page.getByRole("cell", { name: "declarative-example", exact: true });
  const create = page.getByRole("button", { name: "New service" });
  await expect(create).toBeVisible();
  await connection.selectOption({ label: "test-db-less" });
  await expect(marker).toBeVisible();
  await expect(create).toHaveCount(0);
  await page.getByRole("link", { name: "Consumers", exact: true }).click();
  await expect(page.getByText("No consumers.", { exact: true })).toBeVisible();
  await page.getByRole("link", { name: "Services", exact: true }).click();
  await expect(marker).toBeVisible();
  await connection.selectOption({ label: "test-token-ro" });
  await expect(page.getByRole("heading", { name: "Services", exact: true })).toBeVisible();
  await expect(page.getByText("Loading…", { exact: true })).toHaveCount(0);
  await expect(marker).toHaveCount(0);
  await expect(create).toHaveCount(0);
  await page.reload();
  await expect(connection.getByRole("option", { selected: true })).toHaveText("test-token-ro");
  await connection.selectOption({ label: "local" });
  await page.getByRole("link", { name: "Services", exact: true }).click();
  await expect(create).toBeVisible();
});

test("paginates a large service list, filters it by tag and shows an empty search", async ({ page }) => {
  const session = await consoleSession(page);
  const prefix = `list-${randomUUID().slice(0, 8)}`;
  const created: string[] = [];
  try {
    for (let index = 0; index < 53; index++) {
      const response = await page.request.post(`${session.path}/services`, { headers: session.headers, data: {
        name: `${prefix}-${index}`, host: "example.com", tags: [prefix, index === 52 ? `${prefix}-selected` : "demo"],
      } });
      expect(response.status()).toBe(201);
      created.push((await response.json() as { id: string }).id);
    }

    await openDashboard(page);
    await page.getByRole("link", { name: "Services", exact: true }).click();
    const filter = page.getByRole("textbox", { name: "Tags" });
    const apply = page.getByRole("button", { name: "Filter", exact: true });
    const next = page.getByRole("button", { name: "Next", exact: true });
    await filter.fill(prefix);
    await apply.click();
    const rows = page.getByRole("row").filter({ hasText: prefix });
    await expect(rows).toHaveCount(50);
    const first = await rows.allTextContents();
    await next.click();
    await expect(rows).toHaveCount(3);
    expect((await rows.allTextContents()).some((row) => first.includes(row))).toBe(false);
    await page.getByRole("button", { name: "Previous" }).click();
    await expect(rows).toHaveCount(50);

    await next.click();
    await expect(rows).toHaveCount(3);
    await filter.fill(`${prefix}-selected`);
    await apply.click();
    await expect(rows).toHaveCount(1);
    await expect(rows).toContainText(`${prefix}-52`);
    await expect(next).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Previous", exact: true })).toHaveCount(0);
    await filter.fill(`${prefix}-missing`);
    await apply.click();
    await expect(page.getByText("No services with these tags.", { exact: true })).toBeVisible();
    await expect(rows).toHaveCount(0);
  } finally {
    for (const id of created) {
      expect((await page.request.delete(`${session.path}/services/${id}`, { headers: session.headers })).status()).toBe(204);
    }
  }
});
