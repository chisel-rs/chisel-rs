// @vitest-environment node
// The builds (crs-wcf8, B-559): the control plane's builds the shell and the living catalogue;
// a node's (`--mode node`) builds the shell alone. The catalogue never takes the launch
// credential and keeps its fragment, so a node must not serve it: a launch URL pointed at it
// would leave the token in the address bar.
import type { ConfigEnv, UserConfig } from "vite";
import { describe, expect, it } from "vitest";
import config from "../../vite.config.ts";

function pages(mode: string): string[] {
  const env: ConfigEnv = { mode, command: "build", isSsrBuild: false, isPreview: false };
  const resolved = (typeof config === "function" ? config(env) : config) as UserConfig;
  const input = resolved.build?.rollupOptions?.input;
  return input && typeof input === "object" && !Array.isArray(input) ? Object.keys(input).sort() : [];
}

describe("the pages a build holds", () => {
  it("are the shell and the catalogue for the control plane", () => {
    for (const mode of ["production", "development"]) {
      expect(pages(mode)).toEqual(["catalogue", "index"]);
    }
  });

  it("are the shell alone for a node", () => {
    expect(pages("node")).toEqual(["index"]);
  });
});
