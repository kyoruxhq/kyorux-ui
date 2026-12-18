import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect } from "@playwright/test";
import { openDashboard, test } from "./session.js";

test.use({ screenshot: "off", trace: "off", video: "off" });

const fixture = (f: string) => readFileSync(new URL(`./fixtures/${f}`, import.meta.url), "utf8");

test("certificate: upload with SNI, expiry shown, key never shown back, edit and delete", { tag: "@sensitive" }, async ({ page }) => {
  const sni = `e2e-${Date.now().toString(36)}.example.test`;
  page.on("dialog", (d) => void d.accept());
  await openDashboard(page);
  await page.getByRole("link", { name: "Certificates" }).click();

  await page.getByRole("button", { name: "New certificate" }).click();
  const form = page.getByRole("form", { name: "New certificate" });
  await form.getByLabel("cert *", { exact: true }).fill(fixture("test-api.crt"));
  await form.getByLabel("key *", { exact: true }).fill(fixture("test-api.key"));
  await form.getByLabel("snis", { exact: true }).fill(sni);
  await form.getByRole("button", { name: "Create" }).click();
  await expect(form).toHaveCount(0);

  const row = page.getByRole("row", { name: new RegExp(sni.replace(/\./g, "\\.")) });
  await expect(row).toContainText("api.example.test");
  await expect(row).toContainText("*.example.test");
  await expect(row).toContainText("2036-12-31");
  await expect(row).toContainText("days left");
  await expect(row).toContainText("Self-signed");

  // the private key comes back masked; saving another change keeps it
  await row.getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("form", { name: "Edit certificate" });
  await expect(edit.getByLabel("key *", { exact: true })).toHaveValue("[redacted by KyUI]");
  await edit.getByLabel("tags", { exact: true }).fill("e2e");
  await edit.getByRole("button", { name: "Save" }).click();
  await expect(edit).toHaveCount(0);
  await expect(row).toContainText("api.example.test");

  await row.getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
});

/** A throwaway CA that expires in `days` days (openssl from the Playwright image). */
function caExpiringIn(days: number, cn: string): string {
  const dir = mkdtempSync(join(tmpdir(), "kyui-ca-"));
  try {
    execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
      "-keyout", join(dir, "ca.key"), "-out", join(dir, "ca.crt"), "-subj", `/CN=${cn}`, "-days", String(days),
      "-addext", "basicConstraints=critical,CA:TRUE"], { stdio: "ignore" });
    return readFileSync(join(dir, "ca.crt"), "utf8");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("CA certificate: the gateway refuses an expired one; one close to expiry is flagged", { tag: "@sensitive" }, async ({ page, health }) => {
  page.on("dialog", (d) => void d.accept());
  await openDashboard(page);
  await page.getByRole("link", { name: "Certificates" }).click();
  await page.getByRole("tab", { name: "CA certificates" }).click();
  await page.getByRole("button", { name: "New CA certificate" }).click();
  const form = page.getByRole("form", { name: "New CA certificate" });
  await form.getByLabel("cert *", { exact: true }).fill(fixture("test-ca.crt"));
  health.allow("POST", /^\/api\/connections\/[^/]+\/entities\/ca_certificates$/, 400);
  await form.getByRole("button", { name: "Create" }).click();
  await expect(form.getByRole("alert").first()).toContainText("expired");

  const cn = `KyUI e2e CA ${Date.now().toString(36)}`;
  await form.getByLabel("cert *", { exact: true }).fill(caExpiringIn(10, cn));
  await form.getByRole("button", { name: "Create" }).click();
  await expect(form).toHaveCount(0);
  const row = page.getByRole("row", { name: new RegExp(cn) });
  await expect(row.getByText(/^(9|10) days left$/)).toBeVisible();
  await expect(page.getByRole("status", { name: "Expiry warnings" })).toContainText("expiring within 30 days");
  await row.getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
});
