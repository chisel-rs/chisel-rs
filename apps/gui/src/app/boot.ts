// What the shell page boots into (crs-wcf8, B-559). One frontend, two builds:
//
// - the control plane's (the default build): the browser's HttpOnly session cookie is the
//   credential, so the page looks for none and leaves the URL alone;
// - a node's own UI (`chisel ui`, `vite build --mode node`): the launch URL's fragment holds the
//   per-launch credential, which `launchCredential` takes into this origin's sessionStorage,
//   clearing it from the URL, and the control API speaks the node UI's endpoints with it.
//
// The build decides, not the page: nothing a URL or a server says can make a control-plane
// build look for a token, and any mode but `node` is the control plane's.
import { ControlApi } from "../lib/api/client.ts";
import {
  NODE_API_PATH,
  NODE_EVENTS_PATH,
  httpCommands,
  launchCredential,
  webSocketEvents,
  type Fetch,
  type LaunchPage,
  type MakeSocket,
} from "../lib/api/transport.ts";

export type ShellKind = "control-plane" | "node";

/** The shell a build boots: a node's only for a build in `node` mode. */
export function shellOf(mode: string | undefined): ShellKind {
  return mode === "node" ? "node" : "control-plane";
}

/**
 * What the page booted into. A node's page with no credential (never launched, or a
 * malformed token) has no API: it shows how to get one and calls nothing.
 */
export type Booted = { shell: "control-plane" } | { shell: "node"; api: ControlApi | null };

/** The page's surroundings: the launch credential's, and its own address for the socket. */
export interface BootPage extends LaunchPage {
  location: LaunchPage["location"] & Pick<Location, "href">;
}

/** The network, for a test to stand in for. */
export interface BootNetwork {
  fetch?: Fetch;
  makeSocket?: MakeSocket;
}

/**
 * Boots `shell`. Called first, before anything else reads the URL: for a node it takes the
 * credential out of the fragment, and builds the API on `/api` and `/api/ws` with it.
 */
export function boot(shell: ShellKind, page: BootPage = window, network: BootNetwork = {}): Booted {
  if (shell === "control-plane") return { shell };
  const credential = launchCredential(page);
  if (credential === null) return { shell, api: null };
  return {
    shell,
    api: new ControlApi({
      commands: httpCommands(NODE_API_PATH, network.fetch, credential),
      events: webSocketEvents(new URL(page.location.href), network.makeSocket, NODE_EVENTS_PATH, credential),
    }),
  };
}
