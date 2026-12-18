import { expect } from "@playwright/test";
import { test } from "./health.js";

test.use({ screenshot: "off", trace: "off", video: "off" });

const EMAIL = process.env.KYUI_E2E_EMAIL ?? "admin@example.com";
const PASSWORD = process.env.KYUI_E2E_PASSWORD ?? "local-admin-password";
const SHOTS = process.env.KYUI_E2E_SCREENSHOTS;

test("rejects a wrong password", { tag: "@sensitive" }, async ({ page, health }) => {
  health.allow("GET", /^\/api\/me$/, 401);
  await page.goto("/");
  await page.getByLabel("Email").fill(EMAIL);
  await page.getByLabel("Password").fill("wrong-password");
  health.allow("POST", /^\/api\/auth\/login$/, 401);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page.getByRole("alert")).toHaveText("Invalid email or password.");
});

test("logs in and shows the Kyorux dashboard, in both themes", { tag: ["@sensitive", "@responsive"] }, async ({ page, health }) => {
  health.allow("GET", /^\/api\/me$/, 401);
  await page.goto("/");
  if (SHOTS) await page.screenshot({ path: `${SHOTS}/login.png` });
  const email = page.getByRole("textbox", { name: "Email" });
  await expect(email).toBeVisible();
  await page.keyboard.press("Tab");
  await expect(email).toBeFocused();
  await email.fill(EMAIL);
  await page.keyboard.press("Tab");
  const password = page.getByLabel("Password");
  await expect(password).toBeFocused();
  await password.fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Dashboard" })).toBeVisible();
  await expect(page.getByText("3.9.4")).toBeVisible();
  // the Admin API token never reaches the browser
  expect(await page.content()).not.toContain("kong-admin-token");
  if (SHOTS) {
    const dark = await page.evaluate(() => document.documentElement.dataset.theme === "dark");
    await page.screenshot({ path: `${SHOTS}/dashboard-${dark ? "dark" : "light"}.png`, fullPage: true });
    await page.getByRole("button", { name: / theme$/ }).click();
    await page.screenshot({ path: `${SHOTS}/dashboard-${dark ? "light" : "dark"}.png`, fullPage: true });
  }
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
  expect((await page.request.get("/api/me")).status()).toBe(401);
  await page.reload();
  await expect(page.getByRole("heading", { name: "Sign in to KyUI" })).toBeVisible();
});
