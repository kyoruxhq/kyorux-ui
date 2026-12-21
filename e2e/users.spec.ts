import { createHash, createHmac, randomBytes } from "node:crypto";
import { expect, type Page } from "@playwright/test";
import { consoleSession, openDashboard, test } from "./session.js";

// This spec handles credentials and recovery codes in the browser.
test.use({ screenshot: "off", trace: "off", video: "off" });

const ADMIN_EMAIL = process.env.KYUI_E2E_EMAIL ?? "admin@example.com";

function totp(secret: string, step: number) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  const key = Buffer.alloc(Math.floor(secret.length * 5 / 8));
  let buffer = 0;
  let bits = 0;
  let index = 0;
  for (const char of secret) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      key[index++] = buffer >> bits;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac("sha1", key).update(counter).digest();
  const truncated = digest.readUInt32BE(digest[19]! & 15) & 0x7fffffff;
  return String(truncated % 1_000_000).padStart(6, "0");
}

async function enterPassword(page: Page, email: string, password: string) {
  await page.getByLabel("Email", { exact: true }).fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in" }).click();
}

async function logout(page: Page) {
  await page.getByRole("button", { name: "Log out" }).click();
  await expect(page.getByRole("button", { name: "Sign in" })).toBeVisible();
}

async function createUser(page: Page, email: string, role: "editor" | "viewer", password?: string) {
  await page.getByRole("button", { name: "New user" }).click();
  const form = page.getByRole("form", { name: "New user" });
  await form.getByLabel("Email").fill(email);
  await form.getByLabel("Role").selectOption(role);
  if (password) await form.getByLabel("Initial password").fill(password);
  else await form.getByLabel("Generate password").check();
  await form.getByRole("button", { name: "Create user" }).click();
  await expect(page.getByRole("row", { name: new RegExp(email) })).toContainText(role);
}

test("admin manages users and editor signs in with TOTP and one-time recovery", { tag: "@sensitive" }, async ({ page: admin, browser, baseURL, health }) => {
  test.setTimeout(90_000);
  const suffix = randomBytes(5).toString("hex");
  const editorEmail = `editor-${suffix}@example.test`;
  const viewerEmail = `viewer-${suffix}@example.test`;
  const viewerPassword = randomBytes(18).toString("base64url");
  const anonymous = { baseURL, storageState: { cookies: [], origins: [] } };
  const editorContext = await browser.newContext(anonymous);
  const viewerContext = await browser.newContext(anonymous);
  health.allow("GET", /^\/api\/me$/, 401);
  health.allow("POST", /^\/api\/auth\/mfa$/, 401);
  health.allow("PATCH", /^\/api\/users\/[^/]+\/role$/, 409);
  await health.watch(editorContext);
  await health.watch(viewerContext);
  const editor = await editorContext.newPage();
  const viewer = await viewerContext.newPage();

  async function cleanup() {
    const response = await admin.request.get("/api/users");
    expect(response.status()).toBe(200);
    const { data } = await response.json() as { data: { id: string; email: string }[] };
    const { csrfToken } = await (await admin.request.get("/api/me")).json() as { csrfToken: string };
    for (const user of data.filter(({ email }) => [editorEmail, viewerEmail].includes(email))) {
      const deleted = await admin.request.delete(`/api/users/${user.id}`, { headers: { "x-csrf-token": csrfToken } });
      expect(deleted.status()).toBe(204);
    }
  }

  try {
    await openDashboard(admin);
    await admin.getByRole("link", { name: "Users", exact: true }).click();
    await createUser(admin, editorEmail, "editor");
    const password = await admin.getByLabel("Generated password").inputValue();
    expect(password.length).toBeGreaterThanOrEqual(12);
    await expect(admin.getByText("Copy it now: it is shown only once")).toBeVisible();
    await admin.getByRole("button", { name: "Done" }).click();
    await expect(admin.getByLabel("Generated password")).toHaveCount(0);
    await admin.getByRole("link", { name: "Dashboard" }).click();
    expect((await admin.content()).includes(password)).toBe(false);
    await admin.getByRole("link", { name: "Users", exact: true }).click();
    await createUser(admin, viewerEmail, "viewer", viewerPassword);

    await viewer.goto("/");
    await enterPassword(viewer, viewerEmail, viewerPassword);
    await expect(viewer.getByRole("link", { name: "My account" })).toBeVisible();
    await expect(viewer.getByRole("link", { name: "Users", exact: true })).toHaveCount(0);
    expect((await viewer.request.get("/api/users")).status()).toBe(403);
    await viewer.getByRole("link", { name: "Services", exact: true }).click();
    await expect(viewer.getByRole("columnheader", { name: "Name", exact: true })).toBeVisible();
    await expect(viewer.getByText("Loading…", { exact: true })).toHaveCount(0);
    await expect(viewer.getByRole("button", { name: "New service" })).toHaveCount(0);
    const viewerSession = await consoleSession(viewer);
    expect((await viewer.request.post(`${viewerSession.path}/services`, { headers: viewerSession.headers, data: {
      name: `viewer-${suffix}`, host: "example.com",
    } })).status()).toBe(403);
    await viewer.getByRole("link", { name: "My account" }).click();
    const change = viewer.getByRole("form", { name: "Change password" });
    await change.getByLabel("Current password").fill(viewerPassword);
    await change.getByLabel("New password").fill(randomBytes(18).toString("base64url"));
    await change.getByRole("button", { name: "Change password" }).click();
    await expect(viewer.getByRole("status")).toContainText("Password changed");

    if (process.env.KYUI_UI_MATRIX === "1") {
      const connectionString = process.env.KYUI_E2E_DATABASE_URL;
      if (!connectionString) throw new Error("Missing ephemeral UI test database");
      const cookie = (await viewerContext.cookies()).find(({ name }) => name === "kyui_session");
      if (!cookie) throw new Error("The viewer has no session to expire");
      const { Client } = await import("pg");
      const db = new Client({ connectionString });
      await db.connect();
      try {
        const hash = createHash("sha256").update(cookie.value).digest("hex");
        expect((await db.query("UPDATE sessions SET expires_at = now() WHERE id_hash = $1", [hash])).rowCount).toBe(1);
      } finally {
        await db.end();
      }
      await viewer.reload();
      await expect(viewer.getByRole("heading", { name: "Sign in to KyUI" })).toBeVisible();
      await expect(viewer.getByRole("navigation")).toHaveCount(0);
    }

    await editor.goto("/");
    await enterPassword(editor, editorEmail, password);
    await editor.getByRole("link", { name: "Services", exact: true }).click();
    await expect(editor.getByRole("button", { name: "New service" })).toBeVisible();
    await expect(editor.getByRole("link", { name: "Users", exact: true })).toHaveCount(0);
    await editor.getByRole("button", { name: editorEmail, exact: true }).click();
    await editor.getByRole("form", { name: "Set up MFA" }).getByLabel("Current KyUI password").fill(password);
    await editor.getByRole("button", { name: "Set up MFA" }).click();
    const qrCode = editor.getByRole("img", { name: "Authenticator setup QR code" });
    await expect(qrCode).toBeVisible();
    await editor.getByText("Enter setup details manually", { exact: true }).click();
    const secret = await editor.getByLabel("Setup secret").inputValue();
    const uri = await editor.getByLabel("Setup URI").inputValue();
    expect(uri.startsWith("otpauth://totp/") && new URL(uri).searchParams.get("secret") === secret).toBe(true);

    // Use the previous allowed step to enroll, leaving a fresh code for login.
    // Avoid starting the form submit on a step boundary.
    await expect.poll(() => Date.now() % 30_000 < 25_000, { timeout: 8000 }).toBe(true);
    await editor.getByRole("form", { name: "Confirm MFA setup" }).getByLabel("Current KyUI password").fill(password);
    await editor.getByLabel("Authentication code").fill(totp(secret, Math.floor(Date.now() / 30_000) - 1));
    await editor.getByRole("button", { name: "Confirm setup" }).click();
    const codes = editor.getByRole("list", { name: "Recovery codes" }).getByRole("listitem");
    await expect(codes).toHaveCount(10);
    await expect(qrCode).toHaveCount(0);
    const recovery = await codes.allTextContents();
    await editor.getByRole("button", { name: "Done" }).click();
    await expect(editor.getByRole("list", { name: "Recovery codes" })).toHaveCount(0);
    await editor.getByRole("link", { name: "Dashboard" }).click();
    const accountClosed = await editor.content();
    expect([secret, uri, ...recovery].some((value) => accountClosed.includes(value))).toBe(false);

    await logout(editor);
    await enterPassword(editor, editorEmail, password);
    const code = editor.getByLabel("Authentication code");
    await expect(code).toBeFocused();
    await code.fill(totp(secret, Math.floor(Date.now() / 30_000)));
    await editor.getByRole("button", { name: "Verify code" }).click();
    await expect(editor.getByRole("heading", { name: "Dashboard" })).toBeVisible();

    await logout(editor);
    await enterPassword(editor, editorEmail, password);
    await editor.getByRole("link", { name: "Use a recovery code" }).click();
    await editor.getByLabel("Recovery code", { exact: true }).fill(recovery[0]!);
    await editor.getByRole("button", { name: "Verify code" }).click();
    await expect(editor.getByRole("heading", { name: "Dashboard" })).toBeVisible();

    await logout(editor);
    await enterPassword(editor, editorEmail, password);
    await editor.getByRole("link", { name: "Use a recovery code" }).click();
    await editor.getByLabel("Recovery code", { exact: true }).fill(recovery[0]!);
    await editor.getByRole("button", { name: "Verify code" }).click();
    await expect(editor.getByRole("alert")).toHaveText("Invalid or expired authentication code");
    await editor.getByLabel("Recovery code", { exact: true }).fill(recovery[1]!);
    await editor.getByRole("button", { name: "Verify code" }).click();
    await expect(editor.getByRole("heading", { name: "Dashboard" })).toBeVisible();

    await admin.reload();
    await admin.getByRole("link", { name: "Users", exact: true }).click();
    const editorRow = admin.getByRole("row", { name: new RegExp(editorEmail) });
    admin.on("dialog", (dialog) => void dialog.accept());
    await editorRow.getByRole("button", { name: "Disable MFA" }).click();
    const reset = admin.getByRole("form", { name: "Disable MFA" });
    await reset.getByLabel("Your current KyUI password").fill(process.env.KYUI_E2E_PASSWORD ?? "local-admin-password");
    await reset.getByRole("button", { name: "Save" }).click();
    await expect(editorRow.getByText("Disabled", { exact: true })).toBeVisible();
    expect((await editor.request.get("/api/me")).status()).toBe(401);
    await editor.reload();
    await expect(editor.getByRole("button", { name: "Sign in" })).toBeVisible();

    const adminRow = admin.getByRole("row").filter({ has: admin.getByRole("rowheader", { name: ADMIN_EMAIL, exact: true }) });
    await adminRow.getByRole("button", { name: "Change role" }).click();
    const roleForm = admin.getByRole("form", { name: "Change role" });
    await roleForm.getByLabel("Role").selectOption("viewer");
    await roleForm.getByRole("button", { name: "Save" }).click();
    await expect(admin.getByRole("alert")).toContainText("The last administrator cannot be demoted");

    for (const email of [editorEmail, viewerEmail]) {
      const row = admin.getByRole("row").filter({ has: admin.getByRole("rowheader", { name: email, exact: true }) });
      await row.getByRole("button", { name: "Delete", exact: true }).click();
      await expect(row).toHaveCount(0);
    }
  } finally {
    try {
      await cleanup();
    } finally {
      await Promise.all([editorContext.close(), viewerContext.close()]);
    }
  }
});
