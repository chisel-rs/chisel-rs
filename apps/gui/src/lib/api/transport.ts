// The web transport of the control API (decision 0010 §4, B-519): commands go as one POST each
// to the control plane's `/api/v1/control`, and `watch` and its events over the WebSocket at
// `/api/v1/control/events`. Both ride the browser's HttpOnly session cookie, which no script
// can read, so nothing here holds a token.
import { TransportError, type CommandTransport, type OpenSocket } from "./client.ts";

export const CONTROL_PATH = "/api/v1/control";
export const EVENTS_PATH = "/api/v1/control/events";

export type Fetch = (url: string, init: RequestInit) => Promise<Response>;

/** Commands as POSTs. Every answer's body is read, whatever its status: a refusal is a response too. */
export function httpCommands(url: string = CONTROL_PATH, fetchFn: Fetch = (u, init) => fetch(u, init)): CommandTransport {
  return {
    async request(text) {
      let response: Response;
      try {
        response = await fetchFn(url, {
          method: "POST",
          headers: { "content-type": "application/json" },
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

/** The events socket, on the page's own origin (the control plane checks `Origin`). */
export function webSocketEvents(
  page: URL = new URL(location.href),
  make: (url: string) => WebSocket = (url) => new WebSocket(url),
): OpenSocket {
  const url = new URL(EVENTS_PATH, page);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  return (handlers) => {
    const ws = make(url.href);
    ws.onopen = () => handlers.open();
    ws.onmessage = (e: MessageEvent) => {
      if (typeof e.data === "string") handlers.message(e.data);
    };
    ws.onclose = (e: CloseEvent) => handlers.close(e.code, e.reason);
    return { send: (text) => ws.send(text), close: () => ws.close() };
  };
}
