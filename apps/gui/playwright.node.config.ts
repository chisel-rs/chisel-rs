import { resolve } from "node:path";
import { defineConfig, devices } from "@playwright/test";
import { HARNESSES, origin } from "./tests/e2e-node/harness.ts";

// The node UI end to end (crs-jnep.5): the node build, served by real listeners. Each harness is
// `cargo run --example ui-harness` with the node build embedded (CHISEL_UI_DIST), unless
// CHISEL_UI_HARNESS names a harness binary built already.
const dist = resolve(import.meta.dirname, "dist-node");
const harness = process.env.CHISEL_UI_HARNESS ?? "cargo run --locked -q -p chisel-rs-app --features ui --example ui-harness --";

export default defineConfig({
  testDir: "tests/e2e-node",
  outputDir: "test-results-node",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? "github" : "list",
  use: { trace: "retain-on-failure" },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: HARNESSES.map((h) => ({
    command: `${harness} --port ${h.port} --launch-file ${JSON.stringify(h.launchFile)}${h.readOnly ? " --read-only" : ""}`,
    url: `${origin(h)}/`,
    env: { CHISEL_UI_DIST: dist },
    timeout: 600_000,
    reuseExistingServer: !process.env.CI,
  })),
});
