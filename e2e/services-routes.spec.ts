import { expect } from "@playwright/test";
import { openDashboard, test } from "./session.js";

test("reports unusable and unavailable entity schemas and retries", async ({ page, health }) => {
  const schemaUrl = "**/api/connections/*/schemas/entities/services";
  await page.route(schemaUrl, (route) => route.fulfill({
    json: { fields: [{ id: { type: "string" } }] },
  }), { times: 1 });
  await openDashboard(page);
  await page.getByRole("link", { name: "Services" }).click();

  const alert = page.getByRole("alert").filter({ hasText: "Cannot load the service schema" });
  const newService = page.getByRole("button", { name: "New service" });
  await expect(alert).toContainText("The gateway response contains no editable fields.");
  await expect(newService).toHaveCount(0);

  health.allow("GET", /^\/api\/connections\/[^/]+\/schemas\/entities\/services$/, 503);
  await page.route(schemaUrl, (route) => route.fulfill({
    status: 503,
    json: { message: "Gateway temporarily unavailable" },
  }), { times: 1 });
  await alert.getByRole("button", { name: "Retry" }).click();
  await expect(alert).toContainText("Gateway temporarily unavailable");
  await expect(newService).toHaveCount(0);

  await alert.getByRole("button", { name: "Retry" }).click();
  await expect(alert).toHaveCount(0);
  await newService.click();
  await expect(page.getByRole("form", { name: "New service" }).getByLabel("host *", { exact: true })).toBeVisible();
});

test("creates, edits and deletes a service and its route on the real Kyorux", async ({ page, health }) => {
  const suffix = Date.now().toString(36);
  const service = `e2e-svc-${suffix}`;
  const route = `e2e-route-${suffix}`;
  page.on("dialog", (d) => void d.accept());
  await openDashboard(page);

  // service, from the schema-driven form
  await page.getByRole("link", { name: "Services" }).click();
  await expect(page.getByRole("heading", { name: "Services" })).toBeVisible();
  await page.getByRole("button", { name: "New service" }).click();
  const svcForm = page.getByRole("form", { name: "New service" });
  await svcForm.getByLabel("name", { exact: true }).fill(service);
  await svcForm.getByLabel("host *", { exact: true }).fill("example.com");
  await svcForm.getByLabel("port", { exact: true }).fill("not-a-port");
  await svcForm.getByRole("button", { name: "Create" }).click();
  await expect(svcForm.getByText("Must be a whole number")).toBeVisible();
  await svcForm.getByLabel("port", { exact: true }).fill("443");
  await svcForm.getByRole("button", { name: "Create" }).click();
  const svcRow = page.getByRole("row", { name: new RegExp(service) });
  await expect(svcRow).toContainText("example.com");

  // edit an http service: the unchecked tls_verify box must not be sent
  await svcRow.getByRole("button", { name: "Edit" }).click();
  const svcEdit = page.getByRole("form", { name: "Edit service" });
  await svcEdit.getByLabel("host *", { exact: true }).fill("example.org");
  await svcEdit.getByRole("button", { name: "Save" }).click();
  await expect(svcEdit).toHaveCount(0);
  await expect(svcRow).toContainText("example.org");

  // route under that service; Kong's own validation error is shown first
  await page.getByRole("link", { name: "Routes" }).click();
  await page.getByRole("button", { name: "New route" }).click();
  const routeForm = page.getByRole("form", { name: "New route" });
  await routeForm.getByLabel("name", { exact: true }).fill(route);
  await routeForm.getByLabel("service", { exact: true }).selectOption({ label: service });
  health.allow("POST", /^\/api\/connections\/[^/]+\/entities\/routes$/, 400);
  await routeForm.getByRole("button", { name: "Create" }).click();
  await expect(routeForm.getByRole("alert").first()).toBeVisible();
  await routeForm.getByLabel("paths", { exact: true }).fill(`/e2e-${suffix}`);
  await routeForm.getByRole("button", { name: "Create" }).click();
  const routeRow = page.getByRole("row", { name: new RegExp(route) });
  await expect(routeRow).toContainText(service);
  await expect(routeRow).toContainText(`/e2e-${suffix}`);

  // edit: only the changed field is sent
  await routeRow.getByRole("button", { name: "Edit" }).click();
  const editForm = page.getByRole("form", { name: "Edit route" });
  await editForm.getByLabel("paths", { exact: true }).fill(`/e2e-${suffix}\n/e2e-${suffix}-b`);
  await editForm.getByRole("button", { name: "Save" }).click();
  await expect(routeRow).toContainText(`/e2e-${suffix}-b`);

  // clean up: route first, then the service (Kong refuses to delete a service with routes)
  await routeRow.getByRole("button", { name: "Delete" }).click();
  await expect(routeRow).toHaveCount(0);
  await page.getByRole("link", { name: "Services" }).click();
  await page.getByRole("row", { name: new RegExp(service) }).getByRole("button", { name: "Delete" }).click();
  await expect(page.getByRole("row", { name: new RegExp(service) })).toHaveCount(0);
});
