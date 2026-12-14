// @vitest-environment node
// The node UI's own Content Security Policy (crs-jnep.5, decision 0010 section 5): a node's
// build (`--mode node`) states, first thing in its page, a policy narrower than the listener's
// default. Nothing but its own files: no inline script or style, no remote origin, no eval, no
// data or blob URL, no form posting anywhere, no plugin, no base rewrite. The control plane's
// build carries none: its service sends its own.
import type { ConfigEnv, HtmlTagDescriptor, IndexHtmlTransformContext, Plugin, PluginOption, UserConfig } from "vite";
import { describe, expect, it } from "vitest";
import { NODE_CSP } from "../../src/app/csp.ts";
import config from "../../vite.config.ts";

function plugins(mode: string): Plugin[] {
  const env: ConfigEnv = { mode, command: "build", isSsrBuild: false, isPreview: false };
  const resolved = (typeof config === "function" ? config(env) : config) as UserConfig;
  const flat = (options: PluginOption[] | undefined): Plugin[] =>
    (options ?? []).flatMap((p) => (Array.isArray(p) ? flat(p) : p && typeof p === "object" && "name" in p ? [p as Plugin] : []));
  return flat(resolved.plugins);
}

function headTags(mode: string): HtmlTagDescriptor[] {
  const tags: HtmlTagDescriptor[] = [];
  for (const plugin of plugins(mode)) {
    const hook = plugin.transformIndexHtml;
    if (!hook) continue;
    const handler = typeof hook === "function" ? hook : hook.handler;
    const ctx = { path: "/index.html", filename: "index.html" } as IndexHtmlTransformContext;
    const out = (handler as (html: string, ctx: IndexHtmlTransformContext) => unknown).call({}, "<html><head></head></html>", ctx);
    if (Array.isArray(out)) tags.push(...(out as HtmlTagDescriptor[]));
    else if (out && typeof out === "object" && "tags" in out) tags.push(...((out as { tags: HtmlTagDescriptor[] }).tags ?? []));
  }
  return tags;
}

function directives(policy: string): Map<string, string[]> {
  return new Map(
    policy
      .split(";")
      .map((d) => d.trim().split(/\s+/))
      .flatMap(([name, ...sources]): [string, string[]][] => (name ? [[name, sources]] : [])),
  );
}

describe("the node UI's own policy", () => {
  const policy = directives(NODE_CSP);

  it("allows nothing by default, and only this origin's own scripts, styles and connections", () => {
    expect(policy.get("default-src")).toEqual(["'none'"]);
    for (const name of ["script-src", "style-src", "connect-src"]) {
      expect(policy.get(name), name).toEqual(["'self'"]);
    }
  });

  it("allows no image or font while the build ships none", () => {
    // Loosen these to 'self' in the change that first ships an image or a font.
    for (const name of ["img-src", "font-src"]) {
      expect(policy.get(name), name).toEqual(["'none'"]);
    }
  });

  it("forbids a base rewrite, a form post, a plugin and a frame", () => {
    for (const name of ["base-uri", "form-action", "object-src", "frame-src", "worker-src"]) {
      expect(policy.get(name), name).toEqual(["'none'"]);
    }
  });

  it("names no remote origin, no scheme and no unsafe keyword", () => {
    const sources = [...policy.values()].flat();
    for (const source of sources) {
      expect(["'self'", "'none'"], source).toContain(source);
    }
    expect(NODE_CSP).not.toMatch(/unsafe|https?:|wss?:|data:|blob:|\*/);
  });
});

describe("the page a build writes", () => {
  it("states the node UI's policy first in a node's page", () => {
    const tags = headTags("node").filter((t) => t.tag === "meta" && t.attrs?.["http-equiv"] === "Content-Security-Policy");
    expect(tags).toHaveLength(1);
    expect(tags[0]?.attrs?.content).toBe(NODE_CSP);
    expect(tags[0]?.injectTo).toBe("head-prepend");
  });

  it("states none in the control plane's page", () => {
    for (const mode of ["production", "development"]) {
      expect(headTags(mode).filter((t) => t.attrs?.["http-equiv"] === "Content-Security-Policy")).toEqual([]);
    }
  });
});
