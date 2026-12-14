// The frontend's control API client (decision 0010 §4, crs-jnep.32): `api.invoke(cmd)` and
// `api.on(event)` over the web transport, run against the golden fixtures
// (fixtures/control_api.json) through a fake endpoint and a fake socket.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  API_VERSION,
  ControlApi,
  MAX_MESSAGE,
  Refusal,
  type Command,
  type CommandTransport,
  type OpenSocket,
  type Socket,
  type SocketHandlers,
  type SocketState,
} from "../../src/lib/api/client.ts";
import { httpCommands, webSocketEvents } from "../../src/lib/api/transport.ts";
import type { Event, Request, Response } from "../../src/lib/api/control.generated.ts";
import { events, requests, responses } from "../../src/lib/api/fixtures.generated.ts";

type Json = Record<string, unknown>;

const golden = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../../../fixtures/control_api.json"), "utf8"));
const decoding: { name: string; input: string; request?: Json; error?: { id: number; code: string } }[] =
  golden.decoding;

/** A request's command, as a caller gives it: no `v`, no `id`. */
function commandOf(request: Request): Command {
  const command: Json = { ...request };
  delete command.v;
  delete command.id;
  return command as Command;
}

/** An endpoint that answers each request with `answer`, given the request as sent. */
class FakeEndpoint implements CommandTransport {
  sent: Json[] = [];
  constructor(private answer: (request: Json) => unknown) {}
  async request(text: string): Promise<string> {
    const request = JSON.parse(text) as Json;
    this.sent.push(request);
    const answer = this.answer(request);
    return typeof answer === "string" ? answer : JSON.stringify(answer);
  }
}

/** A response fixture, answering the request with this id. */
function answering(response: Response, id: unknown): Json {
  return { ...response, id };
}

/** A socket the test drives: it opens, delivers and drops when told to. */
class FakeSocket implements Socket {
  sent: Json[] = [];
  closed = false;
  constructor(readonly handlers: SocketHandlers) {}
  send(text: string) {
    this.sent.push(JSON.parse(text) as Json);
  }
  close() {
    this.closed = true;
  }
  open() {
    this.handlers.open();
  }
  receive(message: unknown) {
    this.handlers.message(typeof message === "string" ? message : JSON.stringify(message));
  }
  drop(code = 1006, reason = "") {
    this.handlers.close(code, reason);
  }
  /** Answers the last request sent with `ok` (or the reply given). */
  answerLast(ok: Json = {}) {
    const request = this.sent.at(-1)!;
    this.receive({ v: 1, id: request.id, ok: { cmd: request.cmd, ...ok } });
  }
}

function harness(answer: (request: Json) => unknown = () => ({})) {
  const endpoint = new FakeEndpoint(answer);
  const sockets: FakeSocket[] = [];
  const openSocket: OpenSocket = (handlers) => {
    const socket = new FakeSocket(handlers);
    sockets.push(socket);
    return socket;
  };
  const api = new ControlApi({ commands: endpoint, events: openSocket, random: () => 1 });
  const states: SocketState[] = [];
  api.onState((s) => states.push(s));
  return { api, endpoint, sockets, states, last: () => sockets.at(-1)! };
}

/** Asks to watch, for a test that does not wait on the answer. */
function watch(api: ControlApi, fleets: string[]) {
  api.invoke({ cmd: "watch", fleets }).catch(() => {});
}

/** Lets pending promise callbacks run. */
const settle = () => vi.advanceTimersByTimeAsync(0);

beforeEach(() => vi.useFakeTimers());
afterEach(() => vi.useRealTimers());

describe("invoke", () => {
  it("speaks every golden request and reads every golden reply", async () => {
    for (const { json: response } of responses) {
      if (!("ok" in response) || response.ok.cmd === "watch") continue;
      const fixture = requests.find((r) => r.json.cmd === response.ok.cmd)!;
      const { api, endpoint } = harness((request) => answering(response, request.id));
      const reply = await api.invoke(commandOf(fixture.json));
      expect(endpoint.sent).toEqual([{ ...fixture.json, id: endpoint.sent[0]!.id }]);
      expect(reply).toEqual(response.ok);
    }
  });

  it("numbers requests from a counter", async () => {
    const { api, endpoint } = harness((request) => ({ v: 1, id: request.id, ok: { cmd: "fleets.list", fleets: [] } }));
    await api.invoke({ cmd: "fleets.list" });
    await api.invoke({ cmd: "fleets.list" });
    await api.invoke({ cmd: "fleets.list" });
    const ids = endpoint.sent.map((r) => r.id);
    expect(ids).toEqual([ids[0], (ids[0] as number) + 1, (ids[0] as number) + 2]);
    expect(endpoint.sent.every((r) => r.v === API_VERSION)).toBe(true);
  });

  it("surfaces each golden refusal with its code and text", async () => {
    for (const { json: response } of responses) {
      if (!("error" in response)) continue;
      const { api } = harness((request) => answering(response, request.id));
      const refused = await api.invoke({ cmd: "fleets.list" }).catch((e: unknown) => e);
      expect(refused).toBeInstanceOf(Refusal);
      expect(refused).toMatchObject({ code: response.error.code, text: response.error.text, known: true });
    }
  });

  it("surfaces every refusal the decoding table names, including one with no readable id", async () => {
    for (const { name, input, error } of decoding) {
      if (!error) continue;
      const { api } = harness((request) => ({
        v: 1,
        id: error.id === 0 ? 0 : request.id,
        error: { code: error.code, text: name },
      }));
      const command = JSON.parse(input.startsWith("{") ? input : '{"cmd":"hello"}') as Json;
      const refused = await api.invoke(commandOf({ cmd: "hello", ...command } as Request)).catch((e: unknown) => e);
      expect(refused, name).toBeInstanceOf(Refusal);
      expect(refused, name).toMatchObject({ code: error.code, text: name });
    }
  });

  it("passes on arguments a newer endpoint reads, as the decoding table's ignored field", async () => {
    const accepted = decoding.find((d) => d.request)!;
    const { api, endpoint } = harness((request) => ({ v: 1, id: request.id, ok: { cmd: "nodes.list", nodes: [] } }));
    await api.invoke(commandOf(JSON.parse(accepted.input) as Request));
    expect(endpoint.sent[0]).toMatchObject({ ...accepted.request, page: 2, id: endpoint.sent[0]!.id });
  });

  it("refuses a version the endpoint does not speak", async () => {
    const { api } = harness((request) => ({
      v: 1,
      id: request.id,
      error: { code: "unsupported-version", text: "this endpoint speaks v1" },
    }));
    await expect(api.invoke({ cmd: "hello" })).rejects.toMatchObject({
      code: "unsupported-version",
      text: "this endpoint speaks v1",
    });
  });

  it("refuses an endpoint whose hello lacks this version", async () => {
    const { api } = harness((request) => ({
      v: 1,
      id: request.id,
      ok: { cmd: "hello", versions: [2, 3], build: "9.0.0", commands: ["hello"] },
    }));
    await expect(api.hello()).rejects.toMatchObject({ code: "unsupported-version" });
  });

  it("refuses a command the endpoint does not know", async () => {
    const { api } = harness((request) => ({
      v: 1,
      id: request.id,
      error: { code: "unknown-command", text: "unknown command: fleet.delete" },
    }));
    const refused = await api.invoke({ cmd: "fleet.delete" } as unknown as Command).catch((e: unknown) => e);
    expect(refused).toBeInstanceOf(Refusal);
    expect(refused).toMatchObject({ code: "unknown-command", text: "unknown command: fleet.delete", known: true });
  });

  it("treats an error code it does not know as a plain failure with its text", async () => {
    const { api } = harness((request) => ({ v: 1, id: request.id, error: { code: "quota-spent", text: "slow down" } }));
    await expect(api.invoke({ cmd: "fleets.list" })).rejects.toMatchObject({
      code: "quota-spent",
      text: "slow down",
      known: false,
    });
  });

  it("maps rate-limited to a known refusal that says when to retry", async () => {
    const { api } = harness((request) => ({
      v: 1,
      id: request.id,
      error: { code: "rate-limited", text: "too many requests: try again in 4 s", retry_after: 4 },
    }));
    await expect(api.invoke({ cmd: "fleets.list" })).rejects.toMatchObject({
      code: "rate-limited",
      known: true,
      retry_in_ms: 4000,
    });
  });

  it("reads the retry time of the service's 429, which carries no id", async () => {
    const { api } = harness(() => ({
      error: { code: "rate-limited", text: "too many requests: try again in 10 s", retry_after: 10 },
    }));
    await expect(api.invoke({ cmd: "fleets.list" })).rejects.toMatchObject({
      code: "rate-limited",
      known: true,
      retry_in_ms: 10_000,
    });
  });

  it("gives a refusal with no readable retry time none", async () => {
    for (const retry_after of [undefined, -1, "4", 1.5]) {
      const { api } = harness((request) => ({
        v: 1,
        id: request.id,
        error: { code: "rate-limited", text: "slow down", retry_after },
      }));
      await expect(api.invoke({ cmd: "fleets.list" }), String(retry_after)).rejects.toMatchObject({ retry_in_ms: null });
    }
  });

  it("surfaces a guard's refusal, which carries no id", async () => {
    const { api } = harness(() => ({ error: { code: "bad-origin", text: "the request is not from the service's origin" } }));
    await expect(api.invoke({ cmd: "fleets.list" })).rejects.toMatchObject({ code: "bad-origin", known: false });
  });

  it("tolerates enum values and fields it does not know", async () => {
    const { api } = harness((request) => ({
      v: 1,
      id: request.id,
      ok: { cmd: "status.get", client: { state: "paused", until: 9 }, server: null, vpn: { up: true } },
    }));
    const reply = await api.invoke({ cmd: "status.get" });
    expect(reply.client).toEqual({ state: "paused", until: 9 });
  });

  it("rejects an answer to another request or command as malformed", async () => {
    for (const answer of [
      (r: Json) => ({ v: 1, id: (r.id as number) + 1, ok: { cmd: "fleets.list", fleets: [] } }),
      (r: Json) => ({ v: 1, id: r.id, ok: { cmd: "hello", versions: [1], build: "x", commands: [] } }),
      () => "not json",
      () => ({ v: 1, id: 1 }),
    ]) {
      const { api } = harness(answer);
      await expect(api.invoke({ cmd: "fleets.list" })).rejects.toMatchObject({ kind: "malformed" });
    }
  });

  it("refuses to send a message over the control plane's bound", async () => {
    const { api, endpoint } = harness();
    const fleet = "x".repeat(MAX_MESSAGE);
    await expect(api.invoke({ cmd: "nodes.list", fleet })).rejects.toMatchObject({ kind: "message-too-big" });
    expect(endpoint.sent).toEqual([]);
  });
});

describe("hello", () => {
  it("drives what a screen offers", async () => {
    const hello = responses.find((r) => r.name === "hello")!.json;
    const { api } = harness((request) => answering(hello, request.id));
    expect(api.offers("fleets.list")).toBe(false);
    const reply = await api.hello();
    expect(reply).toEqual("ok" in hello ? hello.ok : null);
    expect(api.offers("fleets.list")).toBe(true);
    expect(api.offers("nodes.list")).toBe(true);
    expect(api.offers("rollout.pause")).toBe(false);
  });
});

describe("events", () => {
  it("delivers every golden event to its handlers, after watch", async () => {
    const { api, last } = harness();
    const seen: Event[] = [];
    const kinds = [...new Set(events.map((e) => e.json.event))];
    for (const kind of kinds) api.on(kind, (e) => seen.push(e));
    const watched = api.invoke({ cmd: "watch", fleets: ["fl_7a3e"] });
    last().open();
    expect(last().sent).toEqual([{ v: 1, id: last().sent[0]!.id, cmd: "watch", fleets: ["fl_7a3e"] }]);
    last().answerLast();
    await expect(watched).resolves.toEqual({ cmd: "watch" });
    for (const { json } of events) last().receive(json);
    expect(seen).toEqual(events.map((e) => e.json));
  });

  it("ignores an event kind it does not know, and an event in another version", async () => {
    const { api, last } = harness();
    const seen: unknown[] = [];
    api.on("release", (e) => seen.push(e));
    watch(api, ["fl_7a3e"]);
    last().open();
    last().answerLast();
    const release = events.find((e) => e.json.event === "release")!.json;
    last().receive({ v: 1, event: "vpn.peer", peer: "p1" });
    last().receive({ ...release, v: 2 });
    last().receive({ ...release, extra: "a newer field" });
    expect(seen).toEqual([{ ...release, extra: "a newer field" }]);
  });

  it("stops delivering to a handler once it unsubscribes", async () => {
    const { api, last } = harness();
    const seen: unknown[] = [];
    const off = api.on("status", (e) => seen.push(e));
    watch(api, []);
    last().open();
    const status = events.find((e) => e.json.event === "status")!.json;
    last().receive(status);
    off();
    last().receive(status);
    expect(seen).toHaveLength(1);
  });
});

describe("the event socket", () => {
  it("reconnects with back-off and re-issues watch", async () => {
    const { api, sockets, states, last } = harness();
    const seen: unknown[] = [];
    api.on("rollout", (e) => seen.push(e));
    watch(api, ["fl_7a3e"]);
    last().open();
    last().answerLast();
    expect(api.state).toEqual({ state: "open" });

    last().drop(1006);
    expect(api.state).toEqual({ state: "retrying", attempt: 1, in_ms: 500, why: "lost" });
    await vi.advanceTimersByTimeAsync(499);
    expect(sockets).toHaveLength(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(sockets).toHaveLength(2);
    expect(api.state).toEqual({ state: "connecting", attempt: 2 });
    last().drop(1006);
    await settle();
    expect(api.state).toEqual({ state: "retrying", attempt: 2, in_ms: 1000, why: "lost" });
    await vi.advanceTimersByTimeAsync(1000);
    expect(sockets).toHaveLength(3);

    last().open();
    expect(last().sent).toEqual([{ v: 1, id: last().sent[0]!.id, cmd: "watch", fleets: ["fl_7a3e"] }]);
    expect(last().sent[0]!.id).not.toBe(sockets[0]!.sent[0]!.id);
    last().answerLast();
    const rollout = events.find((e) => e.json.event === "rollout")!.json;
    last().receive(rollout);
    expect(seen).toEqual([rollout]);
    expect(states.map((s) => s.state)).toEqual([
      "idle",
      "connecting",
      "open",
      "retrying",
      "connecting",
      "retrying",
      "connecting",
      "open",
    ]);
  });

  it("caps the back-off and resets it once a socket's watch is answered", async () => {
    const { api, last } = harness();
    watch(api, []);
    for (let i = 0; i < 10; i++) {
      last().drop(1006);
      await vi.advanceTimersByTimeAsync(60_000);
    }
    last().drop(1006);
    await settle();
    expect(api.state).toMatchObject({ state: "retrying", in_ms: 30_000 });
    await vi.advanceTimersByTimeAsync(30_000);
    last().open();
    last().answerLast();
    last().drop(1006);
    expect(api.state).toMatchObject({ state: "retrying", attempt: 1, in_ms: 500 });
  });

  it("opens again at once when it fell behind", async () => {
    const { api, last } = harness();
    watch(api, []);
    last().open();
    last().drop(1013, "the socket fell behind; open it again");
    expect(api.state).toEqual({ state: "retrying", attempt: 1, in_ms: 0, why: "fell-behind" });
  });

  it("stops when the session ends, and says so", async () => {
    const { api, sockets, last } = harness();
    const watched = api.invoke({ cmd: "watch", fleets: [] });
    last().open();
    last().drop(1008, "the session ended");
    expect(api.state).toEqual({ state: "session-ended" });
    await expect(watched).rejects.toMatchObject({ kind: "session-ended" });
    await vi.advanceTimersByTimeAsync(120_000);
    expect(sockets).toHaveLength(1);
  });

  it("maps each close code the control plane sends, with no probe", async () => {
    // The control plane accepts an upgrade it then refuses and closes it with a code (B-519):
    // 1008 for a session that is not live, 4029 for a session over its socket limit.
    const signedOut = harness();
    watch(signedOut.api, []);
    signedOut.last().open();
    signedOut.last().drop(1008, "sign in first");
    await settle();
    expect(signedOut.api.state).toEqual({ state: "session-ended" });
    expect(signedOut.endpoint.sent).toEqual([]);

    const full = harness();
    watch(full.api, []);
    full.last().open();
    full.last().drop(4029, "this session holds 4 sockets");
    await settle();
    expect(full.api.state).toEqual({ state: "retrying", attempt: 1, in_ms: 500, why: "too-many-sockets" });
    expect(full.endpoint.sent).toEqual([]);

    // A socket that never opened is a lost connection: the endpoint was not reached.
    const down = harness();
    watch(down.api, []);
    down.last().drop(1006);
    await settle();
    expect(down.api.state).toEqual({ state: "retrying", attempt: 1, in_ms: 500, why: "lost" });
    expect(down.endpoint.sent).toEqual([]);
  });

  it("backs off over a socket that opens only to be refused", async () => {
    const { api, last } = harness();
    watch(api, []);
    last().open();
    last().drop(4029);
    expect(api.state).toMatchObject({ state: "retrying", attempt: 1, in_ms: 500 });
    await vi.advanceTimersByTimeAsync(500);
    last().open();
    last().drop(4029);
    expect(api.state).toMatchObject({ state: "retrying", attempt: 2, in_ms: 1000, why: "too-many-sockets" });
  });

  it("shows a message over the bound as its own state", async () => {
    const { api, last } = harness();
    watch(api, []);
    last().open();
    last().drop(1009);
    expect(api.state).toEqual({ state: "retrying", attempt: 1, in_ms: 500, why: "message-too-big" });
  });

  it("ends the session when a command is refused for sign-in", async () => {
    const { api, last } = harness((request) => ({ v: 1, id: request.id, error: { code: "sign-in-required", text: "sign in first" } }));
    watch(api, []);
    last().open();
    await expect(api.invoke({ cmd: "fleets.list" })).rejects.toBeInstanceOf(Refusal);
    expect(api.state).toEqual({ state: "session-ended" });
    expect(last().closed).toBe(true);
  });

  it("watches other fleets on a new socket, since a socket takes one watch", async () => {
    const { api, sockets, last } = harness();
    watch(api, ["a"]);
    last().open();
    last().answerLast();
    const again = api.invoke({ cmd: "watch", fleets: ["a"] });
    await expect(again).resolves.toEqual({ cmd: "watch" });
    expect(sockets).toHaveLength(1);
    watch(api, ["a", "b"]);
    expect(sockets[0]!.closed).toBe(true);
    expect(sockets).toHaveLength(2);
    last().open();
    expect(last().sent[0]).toMatchObject({ cmd: "watch", fleets: ["a", "b"] });
  });

  it("ignores a socket it has replaced", async () => {
    const { api, sockets, last } = harness();
    const seen: unknown[] = [];
    api.on("status", (e) => seen.push(e));
    watch(api, ["a"]);
    last().open();
    watch(api, ["b"]);
    sockets[0]!.receive(events.find((e) => e.json.event === "status")!.json);
    sockets[0]!.drop(1000);
    expect(seen).toEqual([]);
    expect(api.state).toEqual({ state: "connecting", attempt: 1 });
  });

  it("surfaces a refused re-watch as a problem", async () => {
    const { api, last } = harness();
    const problems: unknown[] = [];
    api.onProblem((p) => problems.push(p));
    watch(api, ["gone"]);
    last().open();
    last().answerLast();
    last().drop(1006);
    await vi.advanceTimersByTimeAsync(500);
    last().open();
    last().receive({ v: 1, id: last().sent[0]!.id, error: { code: "not-found", text: "not found" } });
    expect(problems).toHaveLength(1);
    expect(problems[0]).toMatchObject({ code: "not-found" });
  });

  it("closes for good when asked", async () => {
    const { api, sockets, last } = harness();
    const watched = api.invoke({ cmd: "watch", fleets: [] });
    api.close();
    expect(last().closed).toBe(true);
    expect(api.state).toEqual({ state: "closed" });
    await expect(watched).rejects.toMatchObject({ kind: "closed" });
    last().drop(1000);
    await vi.advanceTimersByTimeAsync(60_000);
    expect(sockets).toHaveLength(1);
  });
});

describe("the web transport", () => {
  it("posts one JSON request with the session cookie, and reads the answer whatever its status", async () => {
    const fetch = vi.fn(async () => new globalThis.Response('{"v":1,"id":7,"error":{"code":"not-found","text":"not found"}}', { status: 404 }));
    const commands = httpCommands("/api/v1/control", fetch);
    const body = '{"v":1,"id":7,"cmd":"fleets.list"}';
    await expect(commands.request(body)).resolves.toBe('{"v":1,"id":7,"error":{"code":"not-found","text":"not found"}}');
    expect(fetch).toHaveBeenCalledWith("/api/v1/control", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body,
      credentials: "same-origin",
    });
  });

  it("names an endpoint it cannot reach", async () => {
    const commands = httpCommands("/api/v1/control", async () => {
      throw new TypeError("failed to fetch");
    });
    await expect(commands.request("{}")).rejects.toMatchObject({ kind: "unreachable" });
  });

  it("opens the events socket on the page's own origin and reports its close code", () => {
    const made: { url: string; ws: Partial<WebSocket> }[] = [];
    const make = (url: string) => {
      const ws: Partial<WebSocket> = { send: vi.fn(), close: vi.fn() };
      made.push({ url, ws });
      return ws as WebSocket;
    };
    const open = webSocketEvents(new URL("https://cp.example:8443/app/"), make);
    const seen: unknown[] = [];
    const socket = open({
      open: () => seen.push("open"),
      message: (text) => seen.push(text),
      close: (code, reason) => seen.push([code, reason]),
    });
    expect(made[0]!.url).toBe("wss://cp.example:8443/api/v1/control/events");
    const ws = made[0]!.ws as WebSocket;
    ws.onopen!(new globalThis.Event("open"));
    ws.onmessage!(new MessageEvent("message", { data: '{"v":1}' }));
    ws.onclose!(new CloseEvent("close", { code: 1008, reason: "the session ended" }));
    socket.send("x");
    expect(ws.send).toHaveBeenCalledWith("x");
    expect(seen).toEqual(["open", '{"v":1}', [1008, "the session ended"]]);
  });

  it("keeps no session token where a script can read it", async () => {
    const { api, last } = harness((request) => ({ v: 1, id: request.id, ok: { cmd: "fleets.list", fleets: [] } }));
    await api.invoke({ cmd: "fleets.list" });
    watch(api, []);
    last().open();
    expect(localStorage.length).toBe(0);
    expect(sessionStorage.length).toBe(0);
    expect(document.cookie).toBe("");
  });
});
