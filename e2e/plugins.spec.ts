import { expect } from "@playwright/test";
import { openDashboard, test } from "./session.js";

test("adds a plugin to a service from the catalog, edits its config, disables and deletes it", async ({ page, health }) => {
  const suffix = Date.now().toString(36);
  const service = `e2e-plg-${suffix}`;
  page.on("dialog", (d) => void d.accept());
  await openDashboard(page);

  // a service to scope the plugin to
  await page.getByRole("link", { name: "Services" }).click();
  await page.getByRole("button", { name: "New service" }).click();
  const svcForm = page.getByRole("form", { name: "New service" });
  await svcForm.getByLabel("name", { exact: true }).fill(service);
  await svcForm.getByLabel("host *", { exact: true }).fill("example.com");
  await svcForm.getByRole("button", { name: "Create" }).click();
  await expect(page.getByRole("row", { name: new RegExp(service) })).toBeVisible();

  // catalog: categories, search, then the form generated from the plugin schema
  await page.getByRole("link", { name: "Plugins" }).click();
  await page.getByRole("button", { name: "Add plugin" }).click();
  const catalog = page.getByRole("region", { name: "Plugin catalog" });
  await expect(catalog.getByRole("heading", { name: "Traffic control" })).toBeVisible();
  await catalog.getByLabel("Search plugins").fill("rate");
  await catalog.getByRole("button", { name: /^rate-limiting/ }).click();

  const form = page.getByRole("form", { name: "New plugin rate-limiting" });
  await form.getByLabel("Applies to").selectOption("services");
  await form.getByLabel("Service").selectOption({ label: service });
  // Kong's own validation: rate-limiting needs at least one limit
  health.allow("POST", /^\/api\/connections\/[^/]+\/entities\/plugins$/, 400);
  await form.getByRole("button", { name: "Add plugin" }).click();
  await expect(form.getByRole("alert").first()).toBeVisible();
  await form.getByLabel("minute", { exact: true }).fill("30");
  await form.getByRole("button", { name: "Add plugin" }).click();
  await expect(form).toHaveCount(0);

  const row = page.getByRole("row", { name: new RegExp(`rate-limiting.*${service}`) });
  await expect(row).toContainText(`Service ${service}`);
  await expect(row.getByText("on", { exact: true })).toBeVisible();

  // edit one config field: only that field is sent
  await row.getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("form", { name: "Edit plugin rate-limiting" });
  await expect(edit.getByLabel("minute", { exact: true })).toHaveValue("30");
  await edit.getByLabel("minute", { exact: true }).fill("45");
  await edit.getByRole("button", { name: "Save" }).click();
  await expect(edit).toHaveCount(0); // saved and closed: the list is fresh
  await row.getByRole("button", { name: "Edit" }).click();
  await expect(page.getByRole("form", { name: "Edit plugin rate-limiting" }).getByLabel("minute", { exact: true })).toHaveValue("45");
  await page.getByRole("form", { name: "Edit plugin rate-limiting" }).getByRole("button", { name: "Cancel" }).click();

  // disable from the list, then delete; then the service
  await row.getByRole("checkbox", { name: /Disable rate-limiting/ }).click();
  await expect(row.getByText("off", { exact: true })).toBeVisible();
  await row.getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
  await page.getByRole("link", { name: "Services" }).click();
  await page.getByRole("row", { name: new RegExp(service) }).getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("row", { name: new RegExp(service) })).toHaveCount(0);
});

test("uses OIDC provider defaults while keeping explicit settings editable", async ({ page }) => {
  const service = `e2e-oidc-${Date.now().toString(36)}`;
  page.on("dialog", (dialog) => void dialog.accept());
  await openDashboard(page);

  await page.getByRole("link", { name: "Services" }).click();
  await page.getByRole("button", { name: "New service" }).click();
  const serviceForm = page.getByRole("form", { name: "New service" });
  await serviceForm.getByLabel("name", { exact: true }).fill(service);
  await serviceForm.getByLabel("host *", { exact: true }).fill("example.com");
  await serviceForm.getByRole("button", { name: "Create" }).click();
  await expect(page.getByRole("row", { name: new RegExp(service) })).toBeVisible();

  await page.getByRole("link", { name: "Plugins" }).click();
  await page.getByRole("button", { name: "Add plugin" }).click();
  await page.getByLabel("Search plugins").fill("kyorux-oidc");
  await page.getByRole("button", { name: /^kyorux-oidc/ }).click();
  const form = page.getByRole("form", { name: "New plugin kyorux-oidc" });
  await form.getByLabel("Applies to").selectOption("services");
  await form.getByLabel("Service").selectOption({ label: service });
  await form.getByLabel("Identity provider").selectOption("entra");
  await form.getByLabel("Use", { exact: true }).selectOption("browser");
  await expect(form.getByLabel("redirect uri", { exact: true })).toBeVisible();
  await expect(form.getByLabel("audiences", { exact: true })).toBeHidden();
  await form.getByLabel("Use", { exact: true }).selectOption("api");
  await form.getByLabel("issuer *", { exact: true }).fill("https://issuer.example.test");
  await form.getByLabel("audiences", { exact: true }).fill("qa-api");
  await form.getByText("Advanced configuration", { exact: true }).click();
  await form.getByLabel("groups claim", { exact: true }).fill("roles");
  await form.getByRole("button", { name: "Add plugin" }).click();
  await expect(form).toHaveCount(0);

  const row = page.getByRole("row", { name: new RegExp(`kyorux-oidc.*${service}`) });
  await row.getByRole("button", { name: "Edit" }).click();
  const edit = page.getByRole("form", { name: "Edit plugin kyorux-oidc" });
  await expect(edit.getByLabel("Identity provider")).toHaveValue("entra");
  await edit.getByLabel("Identity provider").selectOption("generic");
  await expect(edit.getByLabel("groups claim", { exact: true })).toHaveValue("roles");
  await edit.getByLabel("logout id token hint", { exact: true }).selectOption("false");
  await edit.getByRole("button", { name: "Save" }).click();
  await expect(edit).toHaveCount(0);

  await row.getByRole("button", { name: "Edit" }).click();
  await expect(edit.getByLabel("Identity provider")).toHaveValue("generic");
  await expect(edit.getByLabel("logout id token hint", { exact: true })).toHaveValue("false");
  await edit.getByLabel("Identity provider").selectOption("okta");
  await edit.getByRole("button", { name: "Save" }).click();
  await expect(edit).toHaveCount(0);

  await row.getByRole("button", { name: "Edit" }).click();
  await expect(edit.getByLabel("Identity provider")).toHaveValue("okta");
  await expect(edit.getByLabel("audiences", { exact: true })).toHaveValue("qa-api");
  await edit.getByText("Advanced configuration", { exact: true }).click();
  await expect(edit.getByLabel("groups claim", { exact: true })).toHaveValue("roles");
  await expect(edit.getByLabel("logout id token hint", { exact: true })).toHaveValue("false");
  await edit.getByRole("button", { name: "Cancel" }).click();

  await row.getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
  await page.getByRole("link", { name: "Services" }).click();
  await page.getByRole("row", { name: new RegExp(service) }).getByRole("button", { name: "Delete" }).click();
});

test("uses the schema form when the gateway has no OIDC provider field", async ({ page }) => {
  await page.route("**/api/connections/*/schemas/plugins/kyorux-oidc", async (route) => {
    const response = await route.fetch();
    const schema = await response.json() as { fields: Array<{ config?: { fields: Array<Record<string, unknown>> } }> };
    const config = schema.fields.find((field) => field.config)?.config;
    if (!config) throw new Error("Missing OIDC config schema");
    config.fields = config.fields.filter((field) => !("provider" in field));
    await route.fulfill({ response, json: schema });
  });
  await openDashboard(page);
  await page.getByRole("link", { name: "Plugins" }).click();
  await page.getByRole("button", { name: "Add plugin" }).click();
  await page.getByLabel("Search plugins").fill("kyorux-oidc");
  await page.getByRole("button", { name: /^kyorux-oidc/ }).click();

  const form = page.getByRole("form", { name: "New plugin kyorux-oidc" });
  await expect(form.getByLabel("issuer *", { exact: true })).toBeVisible();
  await expect(form.getByLabel("groups claim", { exact: true })).toBeVisible();
  await expect(form.getByLabel("Identity provider")).toHaveCount(0);
});
