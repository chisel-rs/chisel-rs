// The node UIs the end-to-end suite drives (crs-jnep.5): two real `chisel-ui`s, the binary
// `chisel ui` runs, with the node build (`npm run build:node`) embedded, one with full access and
// one read-only. The suite owns them: `global-setup.ts` starts each on a free loopback port with a
// fresh directory of its own, reads the launch URL it prints, as a user copies it from the
// terminal, and stops exactly those processes when the suite ends. The URLs reach the tests in
// their environment, and nowhere on disk.

export interface Harness {
  name: string;
  readOnly: boolean;
  /** The environment variable its launch URL reaches the tests in. */
  env: string;
  /** The profile file it starts with; none when absent. */
  profiles?: object;
}

/** A saved link to a server nothing answers on, extended, with its VPN off. */
export const SEEDED_PROFILE = {
  id: "office",
  name: "Office",
  server: "http://127.0.0.1:9",
  fingerprint: "",
  user: null,
  proxy: "",
  proxy_user: null,
  headers: [],
  tls: { skip_verify: false, ca: "", cert: "", key: "", server_name: "" },
  remotes: [],
  keepalive: null,
  extended: true,
  require_pq: false,
  identity: false,
  auto_connect: false,
  engine_host: "in-process",
  vpn: { on: false, mode: "streams", include: [], exclude: [], offers: [], socks: null },
};

export const FULL: Harness = { name: "full", readOnly: false, env: "CHISEL_UI_E2E_FULL" };
export const READ_ONLY: Harness = {
  name: "read-only",
  readOnly: true,
  env: "CHISEL_UI_E2E_READ_ONLY",
  profiles: { schema: 3, profiles: [SEEDED_PROFILE] },
};

/**
 * The real chisel server with VPN mode the suite starts beside the chisel-uis (crs-jnep.7): an
 * extended server that knows the suite's key, grants it 10.0.0.0/8 and lets it offer
 * 10.201.1.0/24. Its address, fingerprint and the key reach the tests in this variable.
 */
export const VPN_SERVER_ENV = "CHISEL_UI_E2E_VPN_SERVER";

export interface VpnServer {
  url: string;
  fingerprint: string;
  /** The suite's identity key, in OpenSSH form. */
  key: string;
}

export function vpnServer(): VpnServer {
  const text = process.env[VPN_SERVER_ENV];
  if (!text) throw new Error("no VPN server: run the suite with its global setup");
  return JSON.parse(text) as VpnServer;
}

export const HARNESSES = [FULL, READ_ONLY];

/** A harness's launch URL, `http://127.0.0.1:<port>/#token=…`. */
export function launchUrl(harness: Harness): string {
  const url = process.env[harness.env];
  if (!url) throw new Error(`no launch URL for ${harness.name}: run the suite with its global setup`);
  return url;
}

/** The origin a harness serves. */
export function origin(harness: Harness): string {
  return new URL(launchUrl(harness)).origin;
}

/** The token in a launch URL. */
export function tokenOf(url: string): string {
  return new URL(url).hash.replace(/^#token=/, "");
}
