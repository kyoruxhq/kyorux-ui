import { expect } from "@playwright/test";
import { openDashboard, test } from "./session.js";

const EMAIL = process.env.KYUI_E2E_EMAIL ?? "admin@example.com";

test("audit log: a change made in the console shows who, what and the changed fields", async ({ page }) => {
  const name = `e2e-aud-${Date.now().toString(36)}`;
  page.on("dialog", (d) => void d.accept());
  await openDashboard(page);

  // a service created and edited through the UI
  await page.getByRole("link", { name: "Services" }).click();
  await page.getByRole("button", { name: "New service" }).click();
  const form = page.getByRole("form", { name: "New service" });
  await form.getByLabel("name", { exact: true }).fill(name);
  await form.getByLabel("host *", { exact: true }).fill("first.example.com");
  await form.getByRole("button", { name: "Create" }).click();
  await expect(form).toHaveCount(0);
  const svc = page.getByRole("row", { name: new RegExp(name) });
  await svc.getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("form", { name: "Edit service" });
  await edit.getByLabel("host *", { exact: true }).fill("second.example.com");
  await edit.getByRole("button", { name: "Save" }).click();
  await expect(edit).toHaveCount(0);

  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("heading", { name: "Audit log" })).toBeVisible();
  const filters = page.getByRole("form", { name: "Audit filters" });
  await filters.getByLabel("Action").selectOption("entity");
  await filters.getByLabel("User").selectOption(EMAIL);
  await filters.getByRole("button", { name: "Filter" }).click();

  // newest first: the edit, with only the host changed
  const updated = page.getByRole("button", { name: `Updated service ${name}` });
  await expect(updated).toBeVisible();
  await expect(page.getByRole("row", { name: new RegExp(`Updated service ${name}`) })).toContainText("ok");
  await updated.click();
  const diff = page.getByRole("table", { name: "Changes" });
  await expect(diff.getByRole("row", { name: /host first\.example\.com second\.example\.com/ })).toBeVisible();
  await expect(diff.getByRole("row")).toHaveCount(2); // header + host

  const created = page.getByRole("button", { name: `Created service ${name}` });
  await created.click();
  await expect(page.getByRole("table", { name: "Fields" }).getByRole("row", { name: /^host first\.example\.com$/ })).toBeVisible();

  // clean up, and the deletion is recorded too
  await page.getByRole("link", { name: "Services" }).click();
  await page.getByRole("row", { name: new RegExp(name) }).getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("row", { name: new RegExp(name) })).toHaveCount(0);
  await page.getByRole("link", { name: "Audit log" }).click();
  await expect(page.getByRole("button", { name: `Deleted service ${name}` })).toBeVisible();
});
