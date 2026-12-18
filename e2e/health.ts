import { expect, test as base, type BrowserContext } from "@playwright/test";

type Allow = (method: string, pathname: RegExp, status: number) => void;

export const test = base.extend<{
  health: { allow: Allow; watch: (context: BrowserContext) => Promise<void> };
}>({
  health: [async ({ context }, use, testInfo) => {
    const allowed: { method: string; pathname: RegExp; status: number }[] = [];
    const failures: string[] = [];
    const expectedUrls = new Set<string>();
    const consoleErrors: { url: string; text: string }[] = [];
    const sensitive = testInfo.tags.includes("@sensitive");

    async function watch(target: BrowserContext) {
      if (process.env.KYUI_UI_MATRIX !== "1") return;
      target.on("response", (response) => {
        const path = new URL(response.url()).pathname;
        if (path === "/" && response.ok() && response.request().resourceType() === "document"
            && !response.headers()["content-security-policy"]?.includes("default-src 'self'")) {
          failures.push("Missing enforced Content Security Policy on the app document");
        }
        if (response.status() < 400) return;
        const method = response.request().method();
        if (allowed.some((rule) => rule.method === method && rule.pathname.test(path) && rule.status === response.status())) {
          expectedUrls.add(response.url());
        } else {
          failures.push(`HTTP ${response.status()} ${method} ${path}`);
        }
      });
      target.on("requestfailed", (request) => {
        const error = request.failure()?.errorText ?? "unknown";
        if (!/ERR_ABORTED|NS_BINDING_ABORTED|cancelled/i.test(error)) {
          failures.push(`Request failed: ${request.method()} ${new URL(request.url()).pathname} (${error})`);
        }
      });
      target.on("weberror", (error) => failures.push(sensitive ? "Uncaught browser exception" : error.error().message));
      target.on("console", (message) => {
        if (message.type() === "error") consoleErrors.push({ url: message.location().url, text: message.text() });
      });
      await target.addInitScript(() => {
        document.addEventListener("securitypolicyviolation", (event) => {
          console.error(`CSP violation: ${event.effectiveDirective}`);
        });
      });
    }

    await watch(context);
    await use({ allow: (method, pathname, status) => allowed.push({ method, pathname, status }), watch });

    for (const { url, text } of consoleErrors) {
      if (expectedUrls.has(url) && /Failed to load resource.*status of \d{3}/i.test(text)) continue;
      failures.push(sensitive && !text.startsWith("CSP violation:") ? "Browser console error" : text);
    }
    expect(failures, "Unexpected browser errors, HTTP failures or CSP violations").toEqual([]);
  }, { auto: true }],
});
