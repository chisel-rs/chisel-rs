// Starts the node UI suite's chisel-uis (crs-jnep.5) and returns what stops them. The suite owns
// these processes and nothing else: each runs in a fresh temporary directory of its own, on a
// free loopback port, and the teardown stops exactly the children it started, by their handles,
// waiting a bounded time for each.
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { HARNESSES, VPN_SERVER_ENV, type Harness, type VpnServer } from "./harness.ts";
import { ed25519 } from "./keys.ts";

const GUI = resolve(import.meta.dirname, "../..");
const START = 60_000;
const STOP = 10_000;

/** The binary `bin` of `pkg`: `$env`, else one cargo builds (with `env` added to its own). */
function built(variable: string, pkg: string, bin: string, features: string[], env: Record<string, string>): string {
  if (process.env[variable]) return process.env[variable]!;
  const build = spawnSync(
    "cargo",
    ["build", "--locked", "-q", "-p", pkg, ...features, "--bin", bin, "--message-format=json"],
    { cwd: GUI, env: { ...process.env, ...env }, encoding: "utf8", stdio: ["ignore", "pipe", "inherit"], maxBuffer: 1 << 28 },
  );
  if (build.status !== 0) throw new Error(`cargo build of ${bin} failed (${build.status})`);
  for (const line of build.stdout.split("\n").reverse()) {
    if (!line.startsWith("{")) continue;
    const message = JSON.parse(line) as { reason?: string; target?: { name?: string }; executable?: string | null };
    if (message.reason === "compiler-artifact" && message.target?.name === bin && message.executable) return message.executable;
  }
  throw new Error(`cargo built no ${bin}`);
}

/** The chisel-ui to run: CHISEL_UI_BIN, else one cargo builds with the node build embedded. */
function program(): string {
  return built("CHISEL_UI_BIN", "chisel-rs-app", "chisel-ui", ["--features", "ui"], { CHISEL_UI_DIST: join(GUI, "dist-node") });
}

/** The chisel to run the VPN server with: CHISEL_BIN, else one cargo builds. */
function chisel(): string {
  return built("CHISEL_BIN", "chisel-rs", "chisel", [], {});
}

interface Started {
  child: ChildProcess;
  dir: string;
}

/** Starts `harness`, and resolves to it once it has printed its launch URL. */
function start(bin: string, harness: Harness): Promise<Started> {
  const dir = mkdtempSync(join(tmpdir(), `chisel-ui-e2e-${harness.name}-`));
  if (harness.profiles) writeFileSync(join(dir, "profiles.json"), JSON.stringify(harness.profiles), { mode: 0o600 });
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

/** A loopback port nothing listens on just now. */
function freePort(): Promise<number> {
  return new Promise((done, fail) => {
    const probe = createServer();
    probe.once("error", fail);
    probe.listen(0, "127.0.0.1", () => {
      const address = probe.address();
      probe.close(() => (typeof address === "object" && address ? done(address.port) : fail(new Error("no port"))));
    });
  });
}

/**
 * Starts the VPN server: an extended chisel server with VPN mode and offers, in a fresh
 * directory, whose identities file knows a key made now. Resolves once it listens, with its
 * address, fingerprint and that key in the tests' environment.
 */
async function startVpnServer(bin: string): Promise<Started> {
  const dir = mkdtempSync(join(tmpdir(), "chisel-ui-e2e-vpn-server-"));
  const key = ed25519();
  const identities = join(dir, "identities.json");
  const vpn = { allow: ["10.0.0.0/8"], offer: [{ to: "10.201.1.0/24" }] };
  writeFileSync(identities, JSON.stringify({ alice: { keys: [key.publicLine], remotes: ["*"], vpn } }), { mode: 0o600 });
  const port = await freePort();
  const args = ["server", "--host", "127.0.0.1", "--port", String(port), "--extended", "--extension-domain", "vpn.example.test"];
  args.push("--vpn", "--vpn-offer", "--identities", identities);
  const child = spawn(bin, args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] });
  return new Promise((done, fail) => {
    const timer = setTimeout(() => fail(new Error(`the VPN server did not listen in ${START} ms`)), START);
    child.once("error", fail);
    child.once("exit", (code) => fail(new Error(`the VPN server exited (${code}) before it was ready`)));
    let fingerprint = "";
    const read = (line: string) => {
      fingerprint = /Fingerprint (\S+)/.exec(line)?.[1] ?? fingerprint;
      if (!line.includes("Listening on") || !fingerprint) return;
      clearTimeout(timer);
      const server: VpnServer = { url: `http://127.0.0.1:${port}`, fingerprint, key: key.openssh };
      process.env[VPN_SERVER_ENV] = JSON.stringify(server);
      done({ child, dir });
    };
    createInterface({ input: child.stdout! }).on("line", read);
    createInterface({ input: child.stderr! }).on("line", read);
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
  const server = chisel();
  const started: Started[] = [];
  try {
    for (const harness of HARNESSES) started.push(await start(bin, harness));
    started.push(await startVpnServer(server));
  } catch (error) {
    await Promise.all(started.map(stop));
    throw error;
  }
  return async () => {
    await Promise.all(started.map(stop));
  };
}
