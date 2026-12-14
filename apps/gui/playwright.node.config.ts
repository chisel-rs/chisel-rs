import { defineConfig, devices } from "@playwright/test";

// The node UI end to end (crs-jnep.5): the node build, served by the real chisel-ui, the binary
// `chisel ui` runs. The global setup starts the chisel-uis the suite drives and stops exactly
// those: CHISEL_UI_BIN names one built already (with CHISEL_UI_DIST), else cargo builds it.
export default defineConfig({
  testDir: "tests/e2e-node",
  outputDir: "test-results-node",
  globalSetup: "./tests/e2e-node/global-setup.ts",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? "github" : "list",
  use: { trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
});
