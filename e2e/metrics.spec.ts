import { expect } from "@playwright/test";
import { openDashboard, test } from "./session.js";

test("traffic metrics: enabled from the dashboard, then the charts and collection state show", async ({ page }) => {
  page.on("dialog", (d) => void d.accept());
  await page.setViewportSize({ width: 390, height: 844 });
  await openDashboard(page);
  const traffic = page.getByRole("region", { name: "Traffic" });
  await expect(traffic.getByRole("heading", { name: "Traffic" })).toBeVisible();

  // a clean gateway has no global prometheus plugin: the console offers to create it
  const setup = traffic.getByRole("status", { name: "Metrics setup" });
  let created: string | null = null;
  if (await setup.isVisible()) {
    await expect(setup).toContainText(/Traffic metrics are (off|incomplete)/);
    await setup.getByRole("button", { name: "Enable traffic metrics" }).click();
    await expect(setup).toHaveCount(0);
    created = "prometheus";
  }

  await expect(traffic.getByText(/Collected by KyUI every 30 s/)).toBeVisible();
  await expect(traffic.getByRole("figure", { name: "Requests per second" })).toBeVisible({ timeout: 15_000 });
  await expect(traffic.getByRole("figure", { name: "5xx errors (% of requests)" })).toBeVisible();
  await traffic.getByRole("group", { name: "Time range" }).getByRole("button", { name: "24h" }).click();
  await expect(traffic.getByRole("group", { name: "Time range" }).getByRole("button", { name: "24h" })).toHaveAttribute("aria-pressed", "true");
  await traffic.getByRole("group", { name: "Latency part" }).getByRole("button", { name: "Upstream" }).click();
  await expect(traffic.getByRole("figure", { name: "Latency: upstream time" })).toBeVisible();

  // the plugin write is a normal, audited plugin change: it is listed on the Plugins page
  await page.getByRole("link", { name: "Plugins" }).click();
  const row = page.getByRole("row", { name: /prometheus.*Global/ });
  await expect(row).toBeVisible();
  if (created) {
    await row.getByRole("button", { name: "Delete" }).click();
    await expect(row).toHaveCount(0);
  }
});

test("one global Prometheus plugin serves KyUI and external scraping independently", async ({ page }) => {
  await page.addInitScript(() => {
    Object.defineProperty(navigator, "clipboard", { value: {
      writeText: async (example: string) => { document.body.dataset.copiedExample = example; },
    } });
  });
  page.on("dialog", (dialog) => void dialog.accept());
  await openDashboard(page);
  const plugins = page.getByRole("link", { name: "Plugins" });
  const dashboard = page.getByRole("link", { name: "Dashboard" });
  const traffic = page.getByRole("region", { name: "Traffic" });
  const row = page.getByRole("row", { name: /prometheus.*Global/ });
  const create = page.getByRole("form", { name: "New plugin prometheus" });
  const edit = page.getByRole("form", { name: "Edit plugin prometheus" });

  const addPrometheus = async () => {
    await page.getByRole("button", { name: "Add plugin" }).click();
    await page.getByLabel("Search plugins").fill("prometheus");
    await page.getByRole("button", { name: /^prometheus/ }).click();
  };

  await plugins.click();
  await addPrometheus();
  await expect(create.getByRole("checkbox", { name: "Show metrics in KyUI" })).toBeChecked();
  for (const option of ["status code metrics", "latency metrics", "bandwidth metrics", "upstream health metrics", "per consumer"]) {
    await create.getByRole("checkbox", { name: option, exact: true }).check();
  }
  await create.getByRole("button", { name: "Add plugin" }).click();
  await expect(create).toHaveCount(0);
  await expect(row).toHaveCount(1);
  await dashboard.click();
  await expect(traffic.getByText(/Collected by KyUI every 30 s/)).toBeVisible();
  await expect(traffic.getByRole("figure", { name: "Requests per second" })).toBeVisible();

  await plugins.click();
  await addPrometheus();
  await expect(create.getByRole("button", { name: "Add plugin" })).toBeDisabled();
  for (const scope of ["services", "routes"]) {
    await create.getByLabel("Applies to").selectOption(scope);
    await expect(create.getByRole("checkbox", { name: "Show metrics in KyUI" })).toHaveCount(0);
    await expect(create.getByText("External Prometheus", { exact: true })).toHaveCount(0);
    await expect(create.getByRole("checkbox", { name: "latency metrics", exact: true })).toBeVisible();
    await expect(create.getByRole("button", { name: "Add plugin" })).toBeEnabled();
  }
  await create.getByLabel("Applies to").selectOption("global");
  await create.getByRole("button", { name: "Edit global plugin" }).click();
  const pluginId = edit.getByText(/^id /);
  const originalId = await pluginId.textContent();
  const collect = edit.getByRole("checkbox", { name: "Show metrics in KyUI" });
  await expect(collect).toBeChecked();
  await edit.getByText("External Prometheus", { exact: true }).click();
  const target = edit.getByLabel("Status API /metrics URL", { exact: true });
  const example = edit.getByLabel("prometheus.yml example", { exact: true });
  for (const url of ["https://gateway.internal:8443/metrics?token=example", "https://user:example@gateway.internal:8443/metrics"]) {
    await target.fill(url);
    await expect(target).toHaveAttribute("aria-invalid", "true");
    await expect(example).toHaveCount(0);
  }
  await target.fill("https://[fd00::10]:8443/metrics");
  const yaml = ["scrape_configs:", "  - job_name: gateway", "    scheme: https", "    metrics_path: /metrics",
    "    static_configs:", '      - targets: ["[fd00::10]:8443"]', ""].join("\n");
  await expect(example).toHaveValue(yaml);
  await edit.getByRole("button", { name: "Copy example" }).click();
  await expect(edit.getByRole("status")).toHaveText("Copied.");
  await expect(page.locator("body")).toHaveAttribute("data-copied-example", yaml);
  await expect(collect).toBeChecked();

  await collect.click();
  await expect(collect).not.toBeChecked();
  await expect(example).toHaveValue(yaml);
  await edit.getByRole("button", { name: "Cancel" }).click();
  await dashboard.click();
  await expect(traffic.getByText("Collection is off for this connection.")).toBeVisible();

  await page.reload();
  await plugins.click();
  await expect(row).toHaveCount(1);
  await row.getByRole("button", { name: "Edit" }).click();
  await expect(collect).toBeEnabled();
  await expect(collect).not.toBeChecked();
  await expect(pluginId).toHaveText(originalId ?? "");
  await expect(edit.getByRole("checkbox", { name: "per consumer", exact: true })).toBeChecked();
  await edit.getByText("External Prometheus", { exact: true }).click();
  await expect(target).toHaveValue("");

  await dashboard.click();
  await traffic.getByRole("button", { name: "Start collecting" }).click();
  await expect(traffic.getByText(/Collected by KyUI every 30 s/)).toBeVisible();
  await plugins.click();
  await row.getByRole("button", { name: "Edit" }).click();
  await expect(collect).toBeChecked();
  await edit.getByRole("button", { name: "Cancel" }).click();
  await row.getByRole("button", { name: "Delete" }).click();
  await expect(row).toHaveCount(0);
});
