import { randomUUID } from "node:crypto";
import { expect } from "@playwright/test";
import { consoleSession, openDashboard, test } from "./session.js";

for (const name of ["Sign in", "Dashboard", "Services", "Routes", "Connections", "My account"]) {
  test(`${name} fits the viewport`, { tag: "@responsive" }, async ({ page, health }) => {
    if (name === "Sign in") {
      await page.context().clearCookies();
      health.allow("GET", /^\/api\/me$/, 401);
      await page.goto("/");
      await expect(page.getByRole("heading", { name: "Sign in to KyUI" })).toBeVisible();
    } else {
      await openDashboard(page);
      await page.getByRole("link", { name, exact: true }).click();
      await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
      await expect(page.getByText("Loading…", { exact: true })).toHaveCount(0);
    }
    await expect.poll(() => page.locator("html").evaluate((root) => root.scrollWidth - root.clientWidth), {
      message: `${name} should fit without horizontal page scrolling`,
    }).toBeLessThanOrEqual(1);
  });
}

test("navigates and returns focus to the OpenAPI launcher by keyboard", { tag: "@responsive" }, async ({ page }) => {
  await openDashboard(page);
  const services = page.getByRole("link", { name: "Services", exact: true });
  await services.focus();
  await page.keyboard.press("Enter");
  await expect(services).toHaveAttribute("aria-current", "page");
  const launch = page.getByRole("button", { name: "Import OpenAPI", exact: true });
  await launch.focus();
  await page.keyboard.press("Enter");
  const importer = page.getByRole("region", { name: "Import OpenAPI" });
  await expect(importer.getByLabel("OpenAPI 3 JSON")).toBeFocused();
  await page.keyboard.press("Shift+Tab");
  await expect(importer.getByRole("button", { name: "Close import" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(importer).toHaveCount(0);
  await expect(launch).toBeFocused();
});

test("validates a service form and cancels the delete dialog", { tag: "@responsive" }, async ({ page }) => {
  const name = `responsive-${randomUUID().slice(0, 8)}`;
  const session = await consoleSession(page);
  await openDashboard(page);
  await page.getByRole("link", { name: "Services", exact: true }).click();
  await page.getByRole("button", { name: "New service" }).click();
  const form = page.getByRole("form", { name: "New service" });
  await form.getByRole("textbox", { name: "name", exact: true }).fill(name);
  await form.getByRole("textbox", { name: "host *", exact: true }).fill("example.com");
  const port = form.getByRole("textbox", { name: "port", exact: true });
  await port.fill("invalid");
  const create = form.getByRole("button", { name: "Create" });
  await create.click();
  await expect(port).toHaveAccessibleDescription(/Must be a whole number/);
  await port.fill("80");
  const [response] = await Promise.all([
    page.waitForResponse((response) => response.request().method() === "POST" && response.url().endsWith("/entities/services")),
    create.click(),
  ]);
  expect(response.status()).toBe(201);
  const { id } = await response.json() as { id: string };
  try {
    const row = page.getByRole("row").filter({ has: page.getByRole("cell", { name, exact: true }) });
    await expect(row).toBeVisible();
    const remove = row.getByRole("button", { name: "Delete", exact: true });
    await remove.focus();
    const handled = page.waitForEvent("dialog").then(async (dialog) => {
      const type = dialog.type();
      await dialog.dismiss();
      return type;
    });
    const [type] = await Promise.all([handled, page.keyboard.press("Enter")]);
    expect(type).toBe("confirm");
    await expect(row).toBeVisible();
    await expect(remove).toBeFocused();
  } finally {
    expect((await page.request.delete(`${session.path}/services/${id}`, { headers: session.headers })).status()).toBe(204);
  }
});
