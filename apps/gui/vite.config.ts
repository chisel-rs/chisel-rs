import { resolve } from "node:path";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { defineConfig } from "vitest/config";
import { nodeCsp } from "./src/app/csp.ts";

// Static pages, no server-side rendering (decision 0010 section 3): the shell and the living
// component catalogue. The control plane and, later, the desktop shell serve the built files. A
// node's own UI (`--mode node`, B-559) builds the shell alone: the catalogue never takes the
// launch credential, so a launch URL pointed at it would leave the token in the address bar. Its
// page states the node UI's own strict policy first (src/app/csp.ts).
export default defineConfig(({ mode }) => ({
  plugins: [svelte(), ...(mode === "node" ? [nodeCsp()] : [])],
  base: "./",
  build: {
    target: "es2022",
    rollupOptions: {
      input: {
        index: resolve(import.meta.dirname, "index.html"),
        ...(mode === "node" ? {} : { catalogue: resolve(import.meta.dirname, "catalogue.html") }),
      },
    },
  },
  resolve: process.env.VITEST ? { conditions: ["browser"] } : undefined,
  test: {
    environment: "jsdom",
    globals: true,
    include: ["tests/unit/**/*.test.ts"],
    setupFiles: ["tests/unit/setup.ts"],
  },
}));
