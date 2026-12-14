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

import { TOKEN, holdsToken, isToken } from "./credential.ts";

afterEach(() => {
  sessionStorage.clear();
  history.replaceState(null, "", "/");
});

describe("the launch credential", () => {
  it("is read from the fragment, kept in sessionStorage, and the fragment is cleared", () => {
    history.replaceState(null, "", `/?view=links#token=${TOKEN}`);
    expect(isToken(launchCredential()), "the credential is the launch token").toBe(true);
    expect(location.hash === "", "the fragment was not cleared").toBe(true);
    expect(location.pathname + location.search).toBe("/?view=links");
    expect(holdsToken(location.href), "the URL still holds the token").toBe(false);
    // A reload of the page, with the fragment gone, finds it again; nothing is in a cookie.
    expect(isToken(launchCredential()), "the credential is the launch token").toBe(true);
    expect(document.cookie).toBe("");
    expect(localStorage.length).toBe(0);
  });

  it("leaves a fragment that carries no token alone, and keeps the rest of one that does", () => {
    sessionStorage.setItem("chisel-ui-credential", TOKEN);
    history.replaceState(null, "", "/#/links/office");
    expect(isToken(launchCredential()), "the credential is the launch token").toBe(true);
    expect(location.hash).toBe("#/links/office");
    history.replaceState(null, "", `/#view=links&token=${TOKEN}`);
    expect(isToken(launchCredential()), "the credential is the launch token").toBe(true);
    expect(location.hash === "#view=links", "the fragment lost more than its token").toBe(true);
    expect(holdsToken(location.href), "the URL still holds the token").toBe(false);
  });

  it("is none without a launch, and a malformed one is cleared and never kept", () => {
    expect(launchCredential()).toBeNull();
    for (const bad of ["abc", TOKEN.toUpperCase(), `${TOKEN}0`, `${TOKEN}, evil`]) {
      history.replaceState(null, "", `/#token=${encodeURIComponent(bad)}`);
      expect(launchCredential() === null, "a malformed token was taken").toBe(true);
      expect(location.hash === "", "a malformed token stayed in the fragment").toBe(true);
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
      const { authorization, ...rest } = init.headers as Record<string, string>;
      expect(rest).toEqual({ "content-type": "application/json" });
      expect(authorization === `Bearer ${TOKEN}`, "the request carries the bearer credential").toBe(true);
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
    expect(made.map((m) => m.url)).toEqual(["ws://127.0.0.1:7000/api/ws"]);
    const protocols = made[0]?.protocols;
    expect(Array.isArray(protocols) && protocols.length === 2 && protocols[0] === UI_PROTOCOL).toBe(true);
    expect(
      Array.isArray(protocols) && protocols[1] === `${UI_CREDENTIAL_PROTOCOL}${TOKEN}`,
      "the socket offers the credential subprotocol",
    ).toBe(true);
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
