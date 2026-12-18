import { expect } from "@playwright/test";
import { test } from "./session.js";

test("lists the connections and tests one against the real Kyorux", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await page.getByRole("link", { name: "Connections" }).click();
  const row = page.getByRole("row", { name: /local/ });
  await expect(row).toContainText("Stored");
  await row.getByRole("button", { name: "Edit" }).click();
  // an empty token field keeps the stored token
  await page.getByRole("button", { name: "Test" }).click();
  await expect(page.getByRole("status")).toContainText("Connected: Kyorux 3.9.4");
  await expect(page.getByRole("status")).toContainText("token rw");
  expect(await page.content()).not.toContain(process.env.KYUI_E2E_TOKEN ?? "never-a-token");
});
