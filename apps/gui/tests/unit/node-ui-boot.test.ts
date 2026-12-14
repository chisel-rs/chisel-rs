// The node-served UI's boot (crs-wcf8, B-559): a page built for a node (`vite build --mode node`)
// takes the launch credential out of the URL's fragment before anything else reads the URL,
// and speaks the node UI's endpoints with it; without one it shows how to get one and calls
// nothing. The control plane's build boots as before and never looks for a credential.
//
// No assertion here prints the credential when it fails: each compares it and reports a
// boolean, so a failing run's output carries no token.
import { afterEach, describe, expect, it, vi } from "vitest";
import { boot, shellOf } from "../../src/app/boot.ts";

// A well-formed credential (64 lowercase hex digits), built at test time rather than written
// as a key-shaped literal.
const TOKEN = Array.from({ length: 64 }, (_, i) => ((i * 7) % 16).toString(16)).join("");

const HELLO = { v: 1, id: 1, ok: { cmd: "hello", versions: [1], commands: ["hello"] } };

function endpoint() {
  const fetch = vi.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => new Response(JSON.stringify(HELLO)));
  const sockets: { url: string; protocols?: string | string[] }[] = [];
  const makeSocket = vi.fn((url: string, protocols?: string | string[]) => {
    sockets.push({ url, protocols });
    return { send: vi.fn(), close: vi.fn() } as Partial<WebSocket> as WebSocket;
  });
  return { fetch, makeSocket, sockets };
}

/** Whether `text` holds the credential: a boolean, so a failure never prints it. */
function holdsToken(text: unknown): boolean {
  return JSON.stringify(text ?? "").includes(TOKEN);
}

afterEach(() => {
  sessionStorage.clear();
  history.replaceState(null, "", "/");
});

describe("the shell a build boots", () => {
  it("is the node's only for a build in node mode; anything else is the control plane's", () => {
    expect(shellOf("node")).toBe("node");
    for (const mode of ["production", "development", "test", "Node", "", undefined]) {
      expect(shellOf(mode)).toBe("control-plane");
    }
  });
});

describe("the node UI's boot", () => {
  it("takes the token out of the fragment and keeps the rest of the URL", () => {
    history.replaceState(null, "", `/?theme=dark#token=${TOKEN}`);
    const { fetch, makeSocket } = endpoint();
    const booted = boot("node", window, { fetch, makeSocket });
    expect(booted.shell).toBe("node");
    expect(booted.shell === "node" && booted.api !== null, "a launched page has an API").toBe(true);
    expect(holdsToken(location.href), "the URL still holds the token").toBe(false);
    expect(location.hash).toBe("");
    expect(location.pathname + location.search).toBe("/?theme=dark");
    expect(sessionStorage.getItem("chisel-ui-credential") === TOKEN, "sessionStorage keeps the token").toBe(true);
    expect(fetch).not.toHaveBeenCalled();
  });

  it("sends the credential on every request to /api and on the socket at /api/ws", async () => {
    history.replaceState(null, "", `/#token=${TOKEN}`);
    const { fetch, makeSocket, sockets } = endpoint();
    const booted = boot("node", window, { fetch, makeSocket });
    if (booted.shell !== "node" || booted.api === null) throw new Error("no API for a launched page");
    const { api } = booted;

    await api.hello();
    await api.invoke({ cmd: "hello" }).catch(() => {});
    expect(fetch).toHaveBeenCalledTimes(2);
    for (const [url, init] of fetch.mock.calls) {
      expect(url).toBe("/api");
      expect(holdsToken(url), "the request's URL holds the token").toBe(false);
      const headers = init.headers as Record<string, string>;
      expect(headers.authorization === `Bearer ${TOKEN}`, "the request carries the bearer credential").toBe(true);
      expect(holdsToken(init.body), "the request's body holds the token").toBe(false);
    }

    api.invoke({ cmd: "watch", fleets: [] }).catch(() => {});
    expect(sockets).toHaveLength(1);
    const socket = sockets[0]!;
    expect(socket.url).toBe(`ws://${location.host}/api/ws`);
    expect(Array.isArray(socket.protocols) && socket.protocols[0] === "chisel-ui").toBe(true);
    expect(
      Array.isArray(socket.protocols) && socket.protocols[1] === `chisel-ui-token.${TOKEN}`,
      "the socket offers the credential subprotocol",
    ).toBe(true);
    api.close();
  });

  it("finds the credential again on a reload, with the fragment gone", () => {
    history.replaceState(null, "", `/#token=${TOKEN}`);
    boot("node", window, endpoint());
    const again = boot("node", window, endpoint());
    expect(again.shell === "node" && again.api !== null, "a reloaded page has an API").toBe(true);
  });

  it("without a credential has no API and calls nothing, a malformed token included", () => {
    for (const url of ["/", "/#/links", `/#token=${TOKEN.toUpperCase()}`, "/#token="]) {
      history.replaceState(null, "", url);
      const { fetch, makeSocket } = endpoint();
      const booted = boot("node", window, { fetch, makeSocket });
      expect(booted).toEqual({ shell: "node", api: null });
      expect(fetch).not.toHaveBeenCalled();
      expect(makeSocket).not.toHaveBeenCalled();
    }
    expect(sessionStorage.length).toBe(0);
  });
});

describe("the control plane's boot", () => {
  it("never looks for a credential: the URL and sessionStorage are left alone", () => {
    history.replaceState(null, "", `/?theme=dark#token=${TOKEN}`);
    const before = location.href;
    const { fetch, makeSocket } = endpoint();
    expect(boot("control-plane", window, { fetch, makeSocket })).toEqual({ shell: "control-plane" });
    expect(location.href === before, "the control plane's boot changed the URL").toBe(true);
    expect(sessionStorage.length).toBe(0);
    expect(fetch).not.toHaveBeenCalled();
    expect(makeSocket).not.toHaveBeenCalled();
  });
});
