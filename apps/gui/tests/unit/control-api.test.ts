// The control API's golden fixtures (decision 0010 §14, crs-jnep.4), on the frontend's side. The
// types and the typed fixtures are generated from the Rust crate (crates/app), so `npm run check`
// fails if a fixture does not fit the types; this test ties them to fixtures/control_api.json and
// keeps the lists of commands and events complete.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import type { Event, Request } from "../../src/lib/api/control.generated.ts";
import { events, requests, responses } from "../../src/lib/api/fixtures.generated.ts";

const golden = JSON.parse(readFileSync(resolve(import.meta.dirname, "../../../../fixtures/control_api.json"), "utf8"));

// Every command and every event by name: a new one in the Rust types fails the type check here
// until it is listed, and the tests below until it has a fixture.
const COMMANDS: Record<Request["cmd"], true> = {
  hello: true,
  "status.get": true,
  "mappings.list": true,
  "sessions.list": true,
  watch: true,
  "fleets.list": true,
  "nodes.list": true,
  "node.get": true,
  "releases.list": true,
  "release.get": true,
  "rollout.get": true,
  "rollout.pause": true,
  "rollout.resume": true,
  "halt.request": true,
  "profiles.list": true,
  "profile.save": true,
  "profile.delete": true,
  "profile.import": true,
  "profile.export": true,
  "profile.pin": true,
  "secret.set": true,
  "secret.forget": true,
  "link.connect": true,
  "link.disconnect": true,
  "vpn.get": true,
  "vpn.set": true,
};
const EVENTS: Record<Event["event"], true> = {
  status: true,
  mappings: true,
  sessions: true,
  traffic: true,
  "fingerprint.mismatch": true,
  "fingerprint.unpinned": true,
  "node.report": true,
  rollout: true,
  release: true,
  vpn: true,
};

const sorted = (names: Iterable<string>) => [...new Set(names)].sort();

describe("the control API fixtures", () => {
  it("are the golden JSON", () => {
    expect({ requests, responses, events }).toEqual({
      requests: golden.requests,
      responses: golden.responses,
      events: golden.events,
    });
  });

  it("speak the golden version", () => {
    for (const { json } of [...requests, ...responses, ...events]) expect(json.v).toBe(golden.version);
  });

  it("ask every command", () => {
    expect(sorted(requests.map((r) => r.json.cmd))).toEqual(sorted(Object.keys(COMMANDS)));
  });

  it("answer every command", () => {
    const answered = responses.flatMap((r) => ("ok" in r.json ? [r.json.ok.cmd] : []));
    expect(sorted(answered)).toEqual(sorted(Object.keys(COMMANDS)));
  });

  it("send every event", () => {
    expect(sorted(events.map((e) => e.json.event))).toEqual(sorted(Object.keys(EVENTS)));
  });
});
