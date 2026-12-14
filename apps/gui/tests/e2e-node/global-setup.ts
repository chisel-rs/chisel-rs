// Starts the node UI suite's chisel-uis (crs-jnep.5) and returns what stops them. The suite owns
// these processes and nothing else: each runs in a fresh temporary directory of its own, on a
// free loopback port, and the teardown stops exactly the children it started, by their handles,
// waiting a bounded time for each.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { HARNESSES, type Harness } from "./harness.ts";

const GUI = resolve(import.meta.dirname, "../..");
const START = 60_000;
const STOP = 10_000;

/** The chisel-ui to run: CHISEL_UI_BIN, else one cargo builds with the node build embedded. */
function program(): string {
  if (process.env.CHISEL_UI_BIN) return process.env.CHISEL_UI_BIN;
  const build = spawnSync(
    "cargo",
    ["build", "--locked", "-q", "-p", "chisel-rs-app", "--features", "ui", "--bin", "chisel-ui", "--message-format=json"],
    { cwd: GUI, env: { ...process.env, CHISEL_UI_DIST: join(GUI, "dist-node") }, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 28 },
  );
  if (build.status !== 0) throw new Error(`cargo build of chisel-ui failed (${build.status})`);
  for (const line of build.stdout.split("\n").reverse()) {
    if (!line.startsWith("{")) continue;
    const message = JSON.parse(line) as { reason?: string; target?: { name?: string }; executable?: string | null };
    if (message.reason === "compiler-artifact" && message.target?.name === "chisel-ui" && message.executable) return message.executable;
  }
  throw new Error("cargo built no chisel-ui");
}

interface Started {
  child: ChildProcess;
  dir: string;
}

/** Starts `harness`, and resolves to it once it has printed its launch URL. */
function start(bin: string, harness: Harness): Promise<Started> {
  const dir = mkdtempSync(join(tmpdir(), `chisel-ui-e2e-${harness.name}-`));
  const args = ["--port", "0", "--profiles", join(dir, "profiles.json"), ...(harness.readOnly ? ["--read-only"] : [])];
  const child = spawn(bin, args, { cwd: dir, stdio: ["ignore", "pipe", "inherit"] });
  return new Promise((done, fail) => {
    const timer = setTimeout(() => fail(new Error(`${harness.name}: no launch URL in ${START} ms`)), START);
    child.once("error", fail);
    child.once("exit", (code) => fail(new Error(`${harness.name}: chisel-ui exited (${code}) before it was ready`)));
    createInterface({ input: child.stdout! }).on("line", (line) => {
      if (!line.startsWith("http://")) return;
      clearTimeout(timer);
      process.env[harness.env] = line;
      done({ child, dir });
    });
  });
}

/** Stops `started`'s child, waiting at most `STOP` ms before killing it outright. */
async function stop({ child, dir }: Started): Promise<void> {
  if (child.exitCode === null && child.signalCode === null) {
    const exited = new Promise<void>((done) => child.once("exit", () => done()));
    child.kill("SIGTERM");
    const timer = setTimeout(() => child.kill("SIGKILL"), STOP);
    await exited;
    clearTimeout(timer);
  }
  rmSync(dir, { recursive: true, force: true });
}

export default async function globalSetup(): Promise<() => Promise<void>> {
  const bin = program();
  const started: Started[] = [];
  try {
    for (const harness of HARNESSES) started.push(await start(bin, harness));
  } catch (error) {
    await Promise.all(started.map(stop));
    throw error;
  }
  return async () => {
    await Promise.all(started.map(stop));
  };
}
