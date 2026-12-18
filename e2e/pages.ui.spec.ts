import { expect, type Page, type TestInfo } from "@playwright/test";
import { openDashboard, test } from "./session.js";

const mainPages = [
  "Sign in", "Dashboard", "Services", "Routes", "Consumers", "Plugins", "Upstreams",
  "Certificates", "Connections", "Audit log", "Users", "My account",
];

async function visit(page: Page, name: string) {
  if (name === "Sign in") {
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Sign in to KyUI" })).toBeVisible();
  } else {
    await openDashboard(page);
    if (name === "Dashboard") {
      await expect(page.getByLabel("Collection", { exact: true })).toBeVisible();
    } else {
      await page.getByRole("link", { name, exact: true }).click();
      await expect(page.getByRole("heading", { name, exact: true })).toBeVisible();
    }
  }
  await expect(page.getByText("Loading…", { exact: true })).toHaveCount(0);
  await expect(page.getByRole("alert")).toHaveCount(0);
}

async function capture(page: Page, theme: "light" | "dark", info: TestInfo) {
  await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
  const screenshot = info.outputPath("page.png");
  await page.screenshot({ path: screenshot, fullPage: true, animations: "disabled" });
  await info.attach("page", { path: screenshot, contentType: "image/png" });
}

async function checkAccessibility(page: Page, ...selectors: string[]) {
  const { default: AxeBuilder } = await import("@axe-core/playwright");
  const axe = new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]);
  for (const selector of selectors) axe.include(selector);
  const { violations } = await axe.analyze();
  expect(violations.map(({ id, nodes }) => ({
    rule: id, elements: nodes.map(({ target, failureSummary }) => ({ target, failureSummary })),
  }))).toEqual([]);
}

for (const theme of ["light", "dark"] as const) {
  test.describe(theme, () => {
    test.use({ colorScheme: theme });

    for (const name of mainPages) {
      test(name, async ({ page, browser, baseURL, health }, info) => {
        if (name === "Sign in") {
          await page.context().clearCookies();
          health.allow("GET", /^\/api\/me$/, 401);
        }
        await visit(page, name);

        // Axe and WebKit screenshots inject styles. Check app CSP on the page above.
        const scan = await browser.newContext({
          baseURL, colorScheme: theme, viewport: page.viewportSize(),
          storageState: await page.context().storageState(),
          bypassCSP: true,
        });
        try {
          const axePage = await scan.newPage();
          await visit(axePage, name);
          await capture(axePage, theme, info);
          await checkAccessibility(axePage, name === "Sign in" ? "body" : "main");
        } finally {
          await scan.close();
        }
      });
    }

    test.describe("Shared navigation and header", () => {
      test.use({ bypassCSP: true });
      test("matches visible and accessible names", async ({ page }) => {
        await openDashboard(page);
        await checkAccessibility(page, "aside", "header");
      });
    });
  });
}
