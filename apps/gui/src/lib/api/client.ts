// The frontend's control API client (decision 0010 §4, crs-jnep.32): `api.invoke(cmd)` and
// `api.on(event)`, the one typed API every screen speaks, over a transport: one request, one
// response for commands, and a socket for `watch` and its events.
//
// The versioning rules (0010 §4): every message carries `v`; within a version changes are
// additive only, and a reader ignores what it does not know. So an event kind no handler asked
// for is dropped, an enum value or a field the types do not name passes through, and an error
// code this client does not know is a plain failure with its text (`Refusal.known` is false).
//
// The client keeps no credential; its transport does (transport.ts): on the control plane the
// browser's HttpOnly session cookie, which no script can read, and on a node's own UI the
// per-launch credential the page holds in its origin's sessionStorage.
import type { ErrorCode, Event, HelloReply, Reply, Request } from "./control.generated.ts";

/** The control API version this client writes and reads. */
export const API_VERSION = 1;
/** The control plane's largest message, over POST or on the socket (B-519). */
export const MAX_MESSAGE = 64 * 1024;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;

/** A command, as a caller gives it: the client adds `v` and `id`. */
export type Command = DistributiveOmit<Request, "v" | "id">;
export type CommandName = Command["cmd"];
/** The reply to a command, typed by the command. */
export type ReplyTo<C extends CommandName> = Extract<Reply, { cmd: C }>;
export type EventKind = Event["event"];
export type EventOf<K extends EventKind> = Extract<Event, { event: K }>;

/** Carries one request's text and answers its response's text. */
export interface CommandTransport {
  request(text: string): Promise<string>;
}

/** An open socket: it sends text, and closes when told. */
export interface Socket {
  send(text: string): void;
  close(): void;
}

/** What a socket tells its owner. `close` comes once, whether or not it opened. */
export interface SocketHandlers {
  open(): void;
  message(text: string): void;
  close(code: number, reason: string): void;
}

/** Opens a socket to the events endpoint. */
export type OpenSocket = (handlers: SocketHandlers) => Socket;

/** Why the socket is waiting to open again. */
export type RetryReason = "lost" | "fell-behind" | "too-many-sockets" | "message-too-big";

/** Where the event socket is: a state a screen can show. */
export type SocketState =
  | { state: "idle" }
  | { state: "connecting"; attempt: number }
  | { state: "open" }
  | { state: "retrying"; attempt: number; in_ms: number; why: RetryReason }
  | { state: "session-ended" }
  | { state: "closed" };

const ERROR_CODES: Record<ErrorCode, true> = {
  "bad-request": true,
  "unsupported-version": true,
  "unknown-command": true,
  "not-found": true,
  "not-available": true,
  forbidden: true,
  "sign-in-required": true,
  conflict: true,
  internal: true,
  "rate-limited": true,
  "secret-required": true,
};

/** An endpoint's refusal: a code to act on and a text to show. */
export class Refusal extends Error {
  /** The code is one this client knows; otherwise treat it as a plain failure. */
  readonly known: boolean;
  /**
   * For `rate-limited`: wait this long before sending the request again (nothing was done, so
   * it is safe to resend). `null` when the endpoint said no time.
   */
  readonly retry_in_ms: number | null;
  constructor(
    readonly code: ErrorCode | (string & {}),
    readonly text: string,
    retry_after?: unknown,
  ) {
    super(`${code}: ${text}`);
    this.name = "Refusal";
    this.known = Object.hasOwn(ERROR_CODES, code);
    const seconds = Number.isSafeInteger(retry_after) && (retry_after as number) >= 0 ? (retry_after as number) : null;
    this.retry_in_ms = seconds === null ? null : seconds * 1000;
  }
}

/** Why a message never got an endpoint's answer. */
export type TransportErrorKind = "unreachable" | "malformed" | "message-too-big" | "session-ended" | "closed";

export class TransportError extends Error {
  constructor(
    readonly kind: TransportErrorKind,
    message: string,
  ) {
    super(message);
    this.name = "TransportError";
  }
}

export interface ControlApiOptions {
  commands: CommandTransport;
  events: OpenSocket;
  /** The first retry's delay and the longest, in ms. */
  backoff?: { base_ms: number; max_ms: number };
  /** For the retries' jitter: each delay is between half and all of its step. */
  random?: () => number;
}

/**
 * Close codes the control plane sends (B-519). A refused upgrade is an accepted socket closed at
 * once, since a browser sees no HTTP status: policy for a session that is not live, 4029 for one
 * over its socket limit. A message over the bound closes with 1009.
 */
const CLOSE_POLICY = 1008;
const CLOSE_TOO_BIG = 1009;
const CLOSE_AGAIN = 1013;
const CLOSE_TOO_MANY_SOCKETS = 4029;

type Decoded = { id: number; ok: Record<string, unknown> & { cmd: string } } | { id: number; error: Refusal };

type Waiter = { resolve: (reply: ReplyTo<"watch">) => void; reject: (error: Error) => void };

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parse(text: string): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    throw new TransportError("malformed", "the answer is not JSON");
  }
  if (!isObject(value)) throw new TransportError("malformed", "the answer is not an object");
  return value;
}

/** A response, or a refusal with no readable id (id 0), as the service's guards and its 429 send. */
function decodeResponse(message: Record<string, unknown>): Decoded {
  const { id, ok, error } = message;
  if (isObject(error) && typeof error.code === "string" && typeof error.text === "string") {
    return { id: typeof id === "number" ? id : 0, error: new Refusal(error.code, error.text, error.retry_after) };
  }
  if (typeof id === "number" && isObject(ok) && typeof ok.cmd === "string") {
    return { id, ok: ok as Record<string, unknown> & { cmd: string } };
  }
  throw new TransportError("malformed", "the answer is neither a reply nor a refusal");
}

/** Handlers of one kind of news: each added one is called until it is removed. */
class Listeners<T> {
  #handlers = new Set<(value: T) => void>();
  add(handler: (value: T) => void): () => void {
    this.#handlers.add(handler);
    return () => this.#handlers.delete(handler);
  }
  emit(value: T) {
    for (const handler of this.#handlers) handler(value);
  }
}

/** The watch callers waiting on the socket's answer. */
class Waiters {
  #waiting: Waiter[] = [];
  wait(): Promise<ReplyTo<"watch">> {
    return new Promise((resolve, reject) => this.#waiting.push({ resolve, reject }));
  }
  /** Settles everyone waiting, with the reply or the error; answers how many there were. */
  settle(outcome: Error | null): number {
    const waiting = this.#waiting;
    this.#waiting = [];
    for (const w of waiting) {
      if (outcome === null) w.resolve({ cmd: "watch" });
      else w.reject(outcome);
    }
    return waiting.length;
  }
}

function sameFleets(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((fleet, i) => fleet === b[i]);
}

export class ControlApi {
  #commands: CommandTransport;
  #openSocket: OpenSocket;
  #backoff: { base_ms: number; max_ms: number };
  #random: () => number;

  #nextId = 1;
  #offered = new Set<string>();
  #events = new Map<string, Listeners<Event>>();
  #states = new Listeners<SocketState>();
  #problems = new Listeners<Error>();
  #state: SocketState = { state: "idle" };

  // The event socket.
  #socket: Socket | null = null;
  /** Bumped whenever the socket is replaced or given up, so late callbacks are ignored. */
  #generation = 0;
  #failures = 0;
  #timer: ReturnType<typeof setTimeout> | null = null;
  #watched: string[] | null = null;
  #watchId = 0;
  #watchAnswered = false;
  #waiters = new Waiters();

  constructor(options: ControlApiOptions) {
    this.#commands = options.commands;
    this.#openSocket = options.events;
    this.#backoff = options.backoff ?? { base_ms: 500, max_ms: 30_000 };
    this.#random = options.random ?? Math.random;
  }

  /** Sends a command and answers its reply; a refusal rejects with a `Refusal`. */
  invoke<C extends Command>(command: C): Promise<ReplyTo<C["cmd"]>> {
    if (command.cmd === "watch") return this.#watch(command.fleets) as Promise<ReplyTo<C["cmd"]>>;
    return this.#post(command) as Promise<ReplyTo<C["cmd"]>>;
  }

  /** Calls `handler` with each event of `kind`; answers the function that stops it. */
  on<K extends EventKind>(kind: K, handler: (event: EventOf<K>) => void): () => void {
    let listeners = this.#events.get(kind);
    if (!listeners) this.#events.set(kind, (listeners = new Listeners()));
    return listeners.add(handler as (event: Event) => void);
  }

  /** Calls `handler` with the socket's state now and at every change. */
  onState(handler: (state: SocketState) => void): () => void {
    handler(this.#state);
    return this.#states.add(handler);
  }

  /** Calls `handler` with what went wrong that no caller waits on (a refused re-watch). */
  onProblem(handler: (problem: Error) => void): () => void {
    return this.#problems.add(handler);
  }

  get state(): SocketState {
    return this.#state;
  }

  /** Asks what the endpoint speaks, and remembers the commands it serves. */
  async hello(): Promise<HelloReply> {
    const reply = await this.invoke({ cmd: "hello" });
    if (!reply.versions.includes(API_VERSION)) {
      throw new Refusal(
        "unsupported-version",
        `the endpoint speaks version ${reply.versions.join(", ")}; this client speaks ${API_VERSION}`,
      );
    }
    this.#offered = new Set(reply.commands);
    return reply;
  }

  /** Whether the endpoint serves `cmd`, as its last `hello` said: a screen offers only these. */
  offers(cmd: string): boolean {
    return this.#offered.has(cmd);
  }

  /** Closes the socket for good. */
  close(): void {
    this.#giveUp({ state: "closed" }, new TransportError("closed", "the client was closed"));
  }

  #encode(command: Command): { id: number; text: string } {
    const id = this.#nextId++;
    const text = JSON.stringify({ v: API_VERSION, id, ...command });
    if (new TextEncoder().encode(text).byteLength > MAX_MESSAGE) {
      throw new TransportError("message-too-big", `a message is at most ${MAX_MESSAGE} bytes`);
    }
    return { id, text };
  }

  async #post(command: Command): Promise<Reply> {
    const { id, text } = this.#encode(command);
    let answer: string;
    try {
      answer = await this.#commands.request(text);
    } catch (e) {
      throw e instanceof TransportError || e instanceof Refusal ? e : new TransportError("unreachable", String(e));
    }
    const decoded = decodeResponse(parse(answer));
    if ("error" in decoded) {
      if (decoded.id !== id && decoded.id !== 0) throw new TransportError("malformed", "a refusal of another request");
      if (decoded.error.code === "sign-in-required") this.#endSession();
      throw decoded.error;
    }
    if (decoded.id !== id || decoded.ok.cmd !== command.cmd) {
      throw new TransportError("malformed", "an answer to another request");
    }
    return decoded.ok as Reply;
  }

  #watch(fleets: string[]): Promise<ReplyTo<"watch">> {
    if (this.#state.state === "session-ended") {
      return Promise.reject(new TransportError("session-ended", "the session ended"));
    }
    if (this.#state.state === "closed") return Promise.reject(new TransportError("closed", "the client was closed"));
    const same = this.#watched !== null && sameFleets(this.#watched, fleets);
    if (same && this.#watchAnswered) return Promise.resolve({ cmd: "watch" });
    if (!same) {
      // A socket takes one watch (B-519), so other fleets need a socket of their own.
      this.#waiters.settle(new TransportError("closed", "another watch replaced this one"));
      this.#watched = [...fleets];
      this.#dropSocket();
      this.#failures = 0;
      this.#connect();
    }
    return this.#waiters.wait();
  }

  #setState(state: SocketState) {
    this.#state = state;
    this.#states.emit(state);
  }

  #dropSocket() {
    this.#generation++;
    if (this.#timer !== null) clearTimeout(this.#timer);
    this.#timer = null;
    this.#socket?.close();
    this.#socket = null;
    this.#watchAnswered = false;
  }

  #giveUp(state: SocketState, why: TransportError) {
    this.#dropSocket();
    this.#setState(state);
    this.#waiters.settle(why);
  }

  #endSession() {
    this.#giveUp({ state: "session-ended" }, new TransportError("session-ended", "the session ended"));
  }

  #connect() {
    const generation = ++this.#generation;
    this.#timer = null;
    this.#setState({ state: "connecting", attempt: this.#failures + 1 });
    const current = () => generation === this.#generation;
    this.#socket = this.#openSocket({
      open: () => current() && this.#onOpen(),
      message: (text) => current() && this.#onMessage(text),
      close: (code) => current() && this.#onClose(code),
    });
  }

  #onOpen() {
    this.#setState({ state: "open" });
    if (this.#watched === null) return;
    try {
      const { id, text } = this.#encode({ cmd: "watch", fleets: this.#watched });
      this.#watchId = id;
      this.#socket?.send(text);
    } catch (e) {
      this.#answerWatch(e as Error);
    }
  }

  #answerWatch(outcome: Error | null) {
    // A socket the control plane refuses opens too, then closes: only an answered watch shows
    // it was accepted, so only that resets the back-off.
    if (outcome === null) {
      this.#watchAnswered = true;
      this.#failures = 0;
    }
    if (this.#waiters.settle(outcome) === 0 && outcome !== null) this.#problems.emit(outcome);
  }

  #onMessage(text: string) {
    let message: Record<string, unknown>;
    let decoded: Decoded;
    try {
      message = parse(text);
      if (typeof message.event === "string") return this.#deliver(message);
      decoded = decodeResponse(message);
    } catch (e) {
      return this.#problems.emit(e as Error);
    }
    if ("error" in decoded) {
      // A refusal with no readable id can only be of what this socket sent: its watch.
      if (decoded.id === this.#watchId || decoded.id === 0) this.#answerWatch(decoded.error);
    } else if (decoded.id === this.#watchId && decoded.ok.cmd === "watch") {
      this.#answerWatch(null);
    }
  }

  #deliver(message: Record<string, unknown>) {
    if (message.v !== API_VERSION) return;
    this.#events.get(message.event as string)?.emit(message as Event);
  }

  #onClose(code: number) {
    this.#socket = null;
    this.#watchAnswered = false;
    if (code === CLOSE_POLICY) return this.#endSession();
    if (code === CLOSE_AGAIN) return this.#retry("fell-behind", 0);
    if (code === CLOSE_TOO_BIG) return this.#retry("message-too-big");
    if (code === CLOSE_TOO_MANY_SOCKETS) return this.#retry("too-many-sockets");
    this.#retry("lost");
  }

  #retry(why: RetryReason, delay?: number) {
    this.#failures++;
    const step = Math.min(this.#backoff.max_ms, this.#backoff.base_ms * 2 ** (this.#failures - 1));
    const in_ms = delay ?? Math.round(step * (0.5 + 0.5 * this.#random()));
    this.#setState({ state: "retrying", attempt: this.#failures, in_ms, why });
    this.#timer = setTimeout(() => this.#connect(), in_ms);
  }
}
