// The web transports of the control API (decision 0010 §4, §5). Commands go as one POST each and
// `watch` and its events over a WebSocket, to one of two endpoints:
//
// - the control plane (B-519): `/api/v1/control` and `/api/v1/control/events`, riding the
//   browser's HttpOnly session cookie, which no script can read;
// - a node's own UI (`chisel ui`, B-553, B-557): `/api` and `/api/ws`, with the per-launch
//   credential. Browsers send a cookie to every port of a host, so a node's UI takes none: the
//   launch URL's fragment holds the credential, the page keeps it in its origin's
//   sessionStorage (per port), and sends it as a bearer header on every request and as a
//   `Sec-WebSocket-Protocol` value on the socket, where a page cannot set a header.
import { TransportError, type CommandTransport, type OpenSocket } from "./client.ts";

export const CONTROL_PATH = "/api/v1/control";
export const EVENTS_PATH = "/api/v1/control/events";

/** A node UI's command endpoint and event socket. */
export const NODE_API_PATH = "/api";
export const NODE_EVENTS_PATH = "/api/ws";
/** The subprotocol a node UI chooses: a fixed name, never the credential. */
export const UI_PROTOCOL = "chisel-ui";
/** The prefix of the subprotocol that carries the credential. */
export const UI_CREDENTIAL_PROTOCOL = "chisel-ui-token.";

/** Where the page keeps the credential: its own origin's session storage. */
const CREDENTIAL_KEY = "chisel-ui-credential";
/** A credential as a node UI issues it: 256 bits in lowercase hex. */
const CREDENTIAL = /^[0-9a-f]{64}$/;

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;
export type MakeSocket = (url: string, protocols?: string | string[]) => WebSocket;

/** The page's surroundings the launch credential needs. */
export interface LaunchPage {
  location: Pick<Location, "hash" | "pathname" | "search">;
  history: Pick<History, "replaceState" | "state">;
  sessionStorage: Pick<Storage, "getItem" | "setItem">;
}

/**
 * A node UI's credential: the launch URL's `#token=`, taken once into this origin's
 * sessionStorage, with the token taken out of the fragment (the rest stays); after that,
 * what sessionStorage holds. None for a page that was not launched, or a malformed token.
 */
export function launchCredential(page: LaunchPage = window): string | null {
  const { location, history, sessionStorage } = page;
  const fragment = new URLSearchParams(location.hash.slice(1));
  const token = fragment.get("token");
  if (token !== null) {
    // Only the token leaves the fragment: a hash route, or anything else in it, stays.
    fragment.delete("token");
    const rest = fragment.toString();
    history.replaceState(history.state, "", location.pathname + location.search + (rest ? `#${rest}` : ""));
    if (CREDENTIAL.test(token)) {
      sessionStorage.setItem(CREDENTIAL_KEY, token);
      return token;
    }
  }
  const kept = sessionStorage.getItem(CREDENTIAL_KEY);
  return kept !== null && CREDENTIAL.test(kept) ? kept : null;
}

/**
 * Commands as POSTs, with a node UI's `credential` as a bearer header when given. Every answer's
 * body is read, whatever its status: a refusal is a response too.
 */
export function httpCommands(
  url: string = CONTROL_PATH,
  fetchFn: Fetch = (u, init) => fetch(u, init),
  credential?: string,
): CommandTransport {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (credential !== undefined) headers.authorization = `Bearer ${credential}`;
  return {
    async request(text) {
      let response: Response;
      try {
        response = await fetchFn(url, {
          method: "POST",
          headers,
          body: text,
          credentials: "same-origin",
        });
      } catch (e) {
        throw new TransportError("unreachable", String(e));
      }
      return response.text();
    },
  };
}

/**
 * The events socket, on the page's own origin (the endpoint checks `Origin`), offering a node
 * UI's `credential` as a subprotocol beside the fixed one when given.
 */
export function webSocketEvents(
  page: URL = new URL(location.href),
  make: MakeSocket = (url, protocols) => new WebSocket(url, protocols),
  path: string = EVENTS_PATH,
  credential?: string,
): OpenSocket {
  const url = new URL(path, page);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  const protocols = credential === undefined ? undefined : [UI_PROTOCOL, `${UI_CREDENTIAL_PROTOCOL}${credential}`];
  return (handlers) => {
    const ws = make(url.href, protocols);
    ws.onopen = () => handlers.open();
    ws.onmessage = (e: MessageEvent) => {
      if (typeof e.data === "string") handlers.message(e.data);
    };
    ws.onclose = (e: CloseEvent) => handlers.close(e.code, e.reason);
    return { send: (text) => ws.send(text), close: () => ws.close() };
  };
}
