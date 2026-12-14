// The node-served UI's port-scoped credential (crs-gfbg, B-557): the launch URL's fragment holds
// the token, the page keeps it in its own origin's sessionStorage and clears the fragment, and
// the transport sends it on every request as a bearer header and on the event socket as a
// `Sec-WebSocket-Protocol` value. Browsers send cookies to every port of a host; none of this
// leaves the page's origin.
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  NODE_API_PATH,
  NODE_EVENTS_PATH,
  UI_CREDENTIAL_PROTOCOL,
  UI_PROTOCOL,
  httpCommands,
  launchCredential,
  webSocketEvents,
} from "../../src/lib/api/transport.ts";

// A well-formed credential (64 lowercase hex digits), built at test time rather than written
// as a key-shaped literal.
const TOKEN = Array.from({ length: 64 }, (_, i) => (i % 16).toString(16)).join("");

afterEach(() => {
  sessionStorage.clear();
  history.replaceState(null, "", "/");
});

describe("the launch credential", () => {
  it("is read from the fragment, kept in sessionStorage, and the fragment is cleared", () => {
    history.replaceState(null, "", `/?view=links#token=${TOKEN}`);
    expect(launchCredential()).toBe(TOKEN);
    expect(location.hash).toBe("");
    expect(location.pathname + location.search).toBe("/?view=links");
    expect(location.href).not.toContain(TOKEN);
    // A reload of the page, with the fragment gone, finds it again; nothing is in a cookie.
    expect(launchCredential()).toBe(TOKEN);
    expect(document.cookie).toBe("");
    expect(localStorage.length).toBe(0);
  });

  it("leaves a fragment that carries no token alone, and keeps the rest of one that does", () => {
    sessionStorage.setItem("chisel-ui-credential", TOKEN);
    history.replaceState(null, "", "/#/links/office");
    expect(launchCredential()).toBe(TOKEN);
    expect(location.hash).toBe("#/links/office");
    history.replaceState(null, "", `/#view=links&token=${TOKEN}`);
    expect(launchCredential()).toBe(TOKEN);
    expect(location.hash).toBe("#view=links");
    expect(location.href).not.toContain(TOKEN);
  });

  it("is none without a launch, and a malformed one is cleared and never kept", () => {
    expect(launchCredential()).toBeNull();
    for (const bad of ["abc", TOKEN.toUpperCase(), `${TOKEN}0`, `${TOKEN}, evil`]) {
      history.replaceState(null, "", `/#token=${encodeURIComponent(bad)}`);
      expect(launchCredential()).toBeNull();
      expect(location.hash).toBe("");
    }
    expect(sessionStorage.length).toBe(0);
  });
});

describe("the node UI's transport", () => {
  it("sends the credential as a bearer header on every request", async () => {
    const fetch = vi.fn(async () => new Response("{}", { status: 200 }));
    const commands = httpCommands(NODE_API_PATH, fetch, TOKEN);
    await commands.request('{"v":1,"id":1,"cmd":"status.get"}');
    await commands.request('{"v":1,"id":2,"cmd":"profiles.list"}');
    expect(fetch).toHaveBeenCalledTimes(2);
    for (const [url, init] of fetch.mock.calls as unknown as [string, RequestInit][]) {
      expect(url).toBe("/api");
      expect(init.headers).toEqual({ "content-type": "application/json", authorization: `Bearer ${TOKEN}` });
    }
  });

  it("offers the fixed protocol and the credential on the event socket", () => {
    const made: { url: string; protocols?: string | string[] }[] = [];
    const make = (url: string, protocols?: string | string[]) => {
      made.push({ url, protocols });
      return { send: vi.fn(), close: vi.fn() } as Partial<WebSocket> as WebSocket;
    };
    const open = webSocketEvents(new URL("http://127.0.0.1:7000/"), make, NODE_EVENTS_PATH, TOKEN);
    open({ open() {}, message() {}, close() {} });
    expect(made).toEqual([
      { url: "ws://127.0.0.1:7000/api/ws", protocols: [UI_PROTOCOL, `${UI_CREDENTIAL_PROTOCOL}${TOKEN}`] },
    ]);
    expect(UI_PROTOCOL).toBe("chisel-ui");
    expect(UI_CREDENTIAL_PROTOCOL).toBe("chisel-ui-token.");
  });

  it("sends nothing of the kind without a credential, as the control plane's transport", async () => {
    const fetch = vi.fn(async () => new Response("{}", { status: 200 }));
    await httpCommands("/api/v1/control", fetch).request("{}");
    const init = (fetch.mock.calls[0] as unknown as [string, RequestInit])[1];
    expect(init.headers).toEqual({ "content-type": "application/json" });
    const made: (string | string[] | undefined)[] = [];
    const open = webSocketEvents(new URL("https://cp.example/"), (_url, protocols) => {
      made.push(protocols);
      return { send: vi.fn(), close: vi.fn() } as Partial<WebSocket> as WebSocket;
    });
    open({ open() {}, message() {}, close() {} });
    expect(made).toEqual([undefined]);
  });
});
