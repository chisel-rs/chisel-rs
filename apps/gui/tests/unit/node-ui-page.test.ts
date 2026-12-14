// The node-served UI's page (crs-wcf8, B-559): built for a node, `main` takes the launch
// credential out of the URL before the page mounts, and without one the page says how to get
// one and calls nothing. Built for the control plane, it boots as before.
//
// No assertion here prints the credential when it fails: each reports a boolean.
import { render, screen } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "../../src/app/App.svelte";
import type { Booted } from "../../src/app/boot.ts";

// A well-formed credential (64 lowercase hex digits), built at test time rather than written
// as a key-shaped literal.
const TOKEN = Array.from({ length: 64 }, (_, i) => ((i * 7) % 16).toString(16)).join("");

/** Whether `text` holds the credential: a boolean, so a failure never prints it. */
function holdsToken(text: unknown): boolean {
  return JSON.stringify(text ?? "").includes(TOKEN);
}

afterEach(() => {
  sessionStorage.clear();
  history.replaceState(null, "", "/");
  document.body.innerHTML = "";
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("the page", () => {
  it("without a credential says to open the launch URL again, and fetches nothing", () => {
    const fetch = vi.fn();
    const socket = vi.fn();
    vi.stubGlobal("fetch", fetch);
    vi.stubGlobal("WebSocket", socket);
    const booted: Booted = { shell: "node", api: null };
    render(App, { booted });
    expect(screen.getByRole("heading", { name: "Open the launch URL again" })).toBeInTheDocument();
    expect(screen.queryByRole("navigation")).toBeNull();
    expect(fetch).not.toHaveBeenCalled();
    expect(socket).not.toHaveBeenCalled();
  });

  it("on the control plane is the shell, as before, with or without being told", () => {
    for (const props of [{}, { booted: { shell: "control-plane" } as Booted }]) {
      const { unmount } = render(App, props);
      expect(screen.getAllByRole("navigation").length).toBeGreaterThan(0);
      expect(screen.queryByRole("heading", { name: "Open the launch URL again" })).toBeNull();
      unmount();
    }
  });
});

describe("main", () => {
  function page() {
    document.body.innerHTML = '<div id="app"></div>';
  }

  it("built for a node, clears the token before the page mounts and shows the shell", async () => {
    page();
    vi.stubEnv("MODE", "node");
    history.replaceState(null, "", `/#token=${TOKEN}`);
    await import("../../src/app/main.ts");
    expect(holdsToken(location.href), "the URL still holds the token").toBe(false);
    expect(screen.getAllByRole("navigation").length).toBeGreaterThan(0);
  });

  it("built for a node and opened without a credential, shows the way back", async () => {
    page();
    vi.stubEnv("MODE", "node");
    await import("../../src/app/main.ts");
    expect(screen.getByRole("heading", { name: "Open the launch URL again" })).toBeInTheDocument();
  });

  it("built for the control plane, leaves the fragment alone", async () => {
    page();
    vi.stubEnv("MODE", "production");
    history.replaceState(null, "", `/#token=${TOKEN}`);
    await import("../../src/app/main.ts");
    expect(holdsToken(location.hash), "the control plane's page dropped the fragment").toBe(true);
    expect(sessionStorage.length).toBe(0);
    expect(screen.getAllByRole("navigation").length).toBeGreaterThan(0);
  });
});
