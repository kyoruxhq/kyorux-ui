import { randomUUID } from "node:crypto";
import { createServer } from "node:http";
import { expect } from "@playwright/test";
import { openDashboard, test } from "./session.js";

const echoHost = process.env.KYUI_E2E_ECHO_HOST;
const proxyUrl = process.env.KYUI_E2E_PROXY_URL ?? "http://localhost:8000";

test("imports a selected OpenAPI subset and forwards the expected paths to the real backend", async ({ page }) => {
  test.skip(!echoHost, "Kyorux needs a network address for the test echo backend.");
  const serviceName = `e2e-openapi-${randomUUID().slice(0, 8)}`;
  const prefix = `/${serviceName}`;
  const literalPath = `${prefix}/current.json`;
  const echo = createServer((req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify({ method: req.method, path: req.url }));
  });
  await new Promise<void>((resolve, reject) => {
    echo.once("error", reject);
    echo.listen(0, "0.0.0.0", resolve);
  });
  const address = echo.address();
  if (!address || typeof address === "string") throw new Error("The echo server has no TCP address.");
  const upstream = `http://${echoHost}:${address.port}/backend/v1/`;
  const operation = { responses: { "200": { description: "OK" } } };
  const document = {
    openapi: "3.0.3",
    info: { title: serviceName, version: "1.0.0" },
    servers: [{ url: upstream }],
    paths: {
      [literalPath]: { get: operation, post: operation, delete: operation },
      [`${prefix}/{id}`]: {
        parameters: [{ name: "id", in: "path", required: true, schema: { type: "string" } }],
        get: operation,
      },
    },
  };
  let entities: string | undefined;
  try {
    await openDashboard(page);
    const connection = await page.getByLabel("Connection", { exact: true }).inputValue();
    entities = `/api/connections/${connection}/entities`;
    await page.getByRole("link", { name: "Services" }).click();
    await page.getByRole("button", { name: "Import OpenAPI", exact: true }).click();
    const importer = page.getByRole("region", { name: "Import OpenAPI" });
    await importer.getByLabel("OpenAPI 3 JSON").setInputFiles({
      name: "openapi.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(document)),
    });
    await expect(importer.getByLabel("Upstream URL")).toHaveValue(upstream);
    await importer.getByLabel("Service name").fill(serviceName);
    await importer.getByRole("button", { name: "Preview import" }).click();
    await expect(importer.getByText(upstream, { exact: true })).toBeVisible();
    const preview = importer.getByRole("table", { name: "OpenAPI operations" });
    await expect(preview.getByRole("row").filter({ hasText: "POST" })).toContainText(`/backend/v1${literalPath}`);
    const apply = importer.getByRole("button", { name: "Apply import" });
    await importer.getByRole("button", { name: "Clear selection" }).click();
    await expect(apply).toBeDisabled();
    await importer.getByRole("checkbox", { name: `GET ${literalPath}` }).check();
    await importer.getByRole("checkbox", { name: `POST ${literalPath}` }).check();
    await importer.getByRole("checkbox", { name: `GET ${prefix}/{id}` }).check();
    await apply.click();
    await expect(importer.getByText("Import complete.", { exact: true })).toBeVisible();
    const results = importer.getByRole("table", { name: "Import result" });
    await expect(results.getByRole("row").filter({ hasText: "created" })).toHaveCount(4);

    for (const [method, path] of [["GET", literalPath], ["POST", literalPath], ["GET", `${prefix}/42?sort=1`]] as const) {
      // The gateway can pick up each imported route at a different time.
      await expect(async () => {
        const response = await page.request.fetch(`${proxyUrl}${path}`, { method });
        expect(response.status(), `${method} ${path}`).toBe(200);
        expect(await response.json()).toEqual({ method, path: `/backend/v1${path}` });
      }).toPass({ timeout: 15_000 });
    }
    expect((await page.request.delete(`${proxyUrl}${literalPath}`)).status()).toBe(404);
    expect((await page.request.get(`${proxyUrl}${prefix}/42/extra`)).status()).toBe(404);

    await apply.click();
    await expect(results.getByRole("row").filter({ hasText: "skipped" })).toHaveCount(4);
  } finally {
    try {
      if (entities) {
        const service = await page.request.get(`${entities}/services/${serviceName}`);
        if (service.ok()) {
          const { csrfToken } = await (await page.request.get("/api/me")).json();
          const headers = { "x-csrf-token": csrfToken };
          const { data: routes } = await (await page.request.get(`${entities}/services/${serviceName}/routes`)).json();
          for (const route of routes) await page.request.delete(`${entities}/routes/${route.id}`, { headers });
          await page.request.delete(`${entities}/services/${serviceName}`, { headers });
        }
      }
    } finally {
      await new Promise<void>((resolve, reject) => echo.close((error) => error ? reject(error) : resolve()));
    }
  }
});
