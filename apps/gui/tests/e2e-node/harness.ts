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
}

export const FULL: Harness = { name: "full", readOnly: false, env: "CHISEL_UI_E2E_FULL" };
export const READ_ONLY: Harness = { name: "read-only", readOnly: true, env: "CHISEL_UI_E2E_READ_ONLY" };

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
