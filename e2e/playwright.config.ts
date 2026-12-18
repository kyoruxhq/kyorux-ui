import { defineConfig, type PlaywrightTestProject } from "@playwright/test";

const extended = process.env.KYUI_UI_MATRIX === "1";
const browser = process.env.KYUI_UI_BROWSER;
const responsive = /(?:responsive\.ui|login)\.spec\.ts$/;
const projects: PlaywrightTestProject[] = [
  { name: "chromium", testIgnore: /responsive\.ui\.spec\.ts$/, use: { browserName: "chromium" } },
  { name: "firefox", testIgnore: /responsive\.ui\.spec\.ts$/, use: { browserName: "firefox" } },
  { name: "webkit", testIgnore: /responsive\.ui\.spec\.ts$/, use: { browserName: "webkit" } },
  { name: "mobile", testMatch: responsive, grep: /@responsive/, use: { browserName: "chromium", viewport: { width: 390, height: 844 }, hasTouch: true } },
  { name: "tablet", testMatch: responsive, grep: /@responsive/, use: { browserName: "chromium", viewport: { width: 768, height: 1024 }, hasTouch: true } },
];

export default defineConfig({
  testDir: ".",
  workers: 1,
  forbidOnly: Boolean(process.env.CI),
  globalSetup: "./global-setup.ts",
  testIgnore: extended ? [] : /\.ui\.spec\.ts$/,
  projects: extended
    ? projects.filter((project) => !browser || project.name === browser || (browser === "chromium" && project.use?.browserName === browser))
    : undefined,
  use: {
    baseURL: process.env.KYUI_URL ?? "http://localhost:8080",
    viewport: { width: 1280, height: 900 },
    screenshot: "only-on-failure",
    trace: extended ? "retain-on-failure" : "off",
  },
  outputDir: extended ? "/artifacts/test-results" : "test-results",
  reporter: extended
    ? [["list"], ["html", { outputFolder: "/artifacts/report", open: "never" }]]
    : [["list"]],
});
