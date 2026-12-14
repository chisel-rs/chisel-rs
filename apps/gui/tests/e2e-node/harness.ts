// The listeners the node UI's end-to-end suite drives (crs-jnep.5): two real
// `chisel_app::ui::Listener`s, started by the `ui-harness` example of chisel-rs-app with the node
// build (`npm run build:node`) embedded, one with full access and one read-only. Each writes its
// launch URL, which holds its token, to a file only this user can read; the suite reads it there,
// as a user would copy it from the terminal.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export interface Harness {
  name: string;
  port: number;
  readOnly: boolean;
  /** Where the harness writes its launch URL. */
  launchFile: string;
}

const DIR = resolve(import.meta.dirname, "../../.node-ui");

export const FULL: Harness = { name: "full", port: 4174, readOnly: false, launchFile: resolve(DIR, "full.url") };
export const READ_ONLY: Harness = { name: "read-only", port: 4175, readOnly: true, launchFile: resolve(DIR, "read-only.url") };

export const HARNESSES = [FULL, READ_ONLY];

/** The origin a harness serves. */
export function origin(harness: Harness): string {
  return `http://127.0.0.1:${harness.port}`;
}

/** A harness's launch URL, `http://127.0.0.1:<port>/#token=…`. */
export function launchUrl(harness: Harness): string {
  return readFileSync(harness.launchFile, "utf8").trim();
}

/** The token in a launch URL. */
export function tokenOf(url: string): string {
  return new URL(url).hash.replace(/^#token=/, "");
}
