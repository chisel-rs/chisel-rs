// The VPN and Networks screens (decision 0010 sections 6.3 and 7, crs-jnep.7): the VPN off
// until the user turns it on, its mode chosen, a fallback from packets to streams stated, the
// networks left out named with the reason, a translated offer with both of its ranges, a
// read-only page that changes nothing, and the server's text shown as text, never as markup.
import { fireEvent, render, screen, within } from "@testing-library/svelte";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ControlApi, type SocketHandlers } from "../../src/lib/api/client.ts";
import type { ProfileEntry, ProfileVpn, VpnReply } from "../../src/lib/api/control.generated.ts";
import { events, responses } from "../../src/lib/api/fixtures.generated.ts";
import NetworksScreen from "../../src/lib/screens/NetworksScreen.svelte";
import VpnScreen from "../../src/lib/screens/VpnScreen.svelte";
import { vpnStatus } from "../../src/lib/screens/vpn.ts";
import VpnPage from "../../src/app/VpnPage.svelte";

afterEach(() => {
  document.body.innerHTML = "";
});

/** `message` without the keys that are not the VPN's own. */
function without(message: object, keys: string[]): VpnReply {
  const rest: Record<string, unknown> = { ...message };
  for (const key of keys) delete rest[key];
  return rest as VpnReply;
}

/** A golden response's reply, without its `cmd`. */
function golden(name: string): VpnReply {
  const response = responses.find((r) => r.name === name)!.json as unknown as { ok: object };
  return without(response.ok, ["cmd"]);
}

/** The golden `vpn` event's reply. */
function goldenEvent(): VpnReply {
  return without(events.find((e) => e.name === "the VPN changed")!.json, ["v", "event"]);
}

const OFF: VpnReply = {
  profile: "office",
  state: "off",
  reason: null,
  asked: "streams",
  mode: null,
  fallback: null,
  address4: null,
  address6: null,
  mtu: null,
  routes: [],
  skipped: [],
  dns: [],
  split: [],
  socks: null,
  offers: [],
};

const OFFICE = { id: "office", name: "Office", vpn: null as ProfileVpn | null };

describe("the VPN screen", () => {
  it("is off until the user turns it on, and says so", () => {
    render(VpnScreen, { vpn: OFF, profile: OFFICE });
    expect(screen.getByRole("heading", { level: 1, name: "VPN" })).toBeInTheDocument();
    expect(screen.getByRole("switch", { name: /VPN/ })).toHaveAttribute("aria-checked", "false");
    expect(screen.getAllByText("Off").length).toBeGreaterThan(0);
  });

  it("turning it on sends the profile's settings, on, and nothing else changed", async () => {
    const onset = vi.fn();
    render(VpnScreen, { vpn: OFF, profile: OFFICE, onset });
    await fireEvent.click(screen.getByRole("switch", { name: /VPN/ }));
    expect(onset).toHaveBeenCalledWith({
      on: true,
      mode: "streams",
      include: [],
      exclude: [],
      offers: [],
      socks: null,
    });
  });

  it("choosing packets sends the mode", async () => {
    const onset = vi.fn();
    const vpn: ProfileVpn = { on: true, mode: "streams", include: ["10.0.0.0/8"], exclude: [], offers: [], socks: null };
    render(VpnScreen, { vpn: OFF, profile: { ...OFFICE, vpn }, onset });
    await fireEvent.click(screen.getByRole("radio", { name: /Packets/ }));
    expect(onset).toHaveBeenCalledWith({ ...vpn, mode: "packets" });
  });

  it("states a fallback from packets to streams, never silently", () => {
    const vpn = golden("the VPN");
    render(VpnScreen, { vpn, profile: OFFICE });
    const notice = screen.getByRole("status", { name: /streams/i });
    expect(notice).toHaveTextContent(vpn.fallback!);
    expect(screen.getByText(/Carrying: Streams/)).toBeInTheDocument();
  });

  it("names every network it left out, and why", () => {
    render(VpnScreen, { vpn: golden("the VPN"), profile: OFFICE });
    const routed = screen.getByRole("region", { name: "What goes through the VPN" });
    expect(within(routed).getByText(/10\.20\.9\.0\/24 is excluded and is not routed/)).toBeInTheDocument();
    expect(
      within(routed).getByText(/192\.168\.1\.0\/24 is your own network \(offered as 192\.168\.1\.0\/24=10\.201\.1\.0\/24\) and is not routed/),
    ).toBeInTheDocument();
    for (const route of ["10.0.0.0/9", "10.128.0.0/10"]) expect(within(routed).getByText(route)).toBeInTheDocument();
  });

  it("shows the address, the MTU, DNS and the proxy it was given", () => {
    render(VpnScreen, { vpn: golden("the VPN"), profile: OFFICE });
    for (const text of ["100.64.0.7", "1400", "10.20.0.53", "office.example", "127.0.0.1:1080"]) {
      expect(screen.getAllByText(new RegExp(text.replaceAll(".", "\\."))).length).toBeGreaterThan(0);
    }
  });

  it("saves the include and exclude lists", async () => {
    const onset = vi.fn();
    render(VpnScreen, { vpn: OFF, profile: OFFICE, onset });
    await fireEvent.input(screen.getByLabelText("Route only these networks"), {
      target: { value: "10.20.0.0/16, 172.31.0.0/16" },
    });
    await fireEvent.input(screen.getByLabelText("Never route these networks"), { target: { value: " 10.20.9.0/24 " } });
    await fireEvent.click(screen.getByRole("button", { name: "Save routes" }));
    expect(onset).toHaveBeenCalledWith({
      on: false,
      mode: "streams",
      include: ["10.20.0.0/16", "172.31.0.0/16"],
      exclude: ["10.20.9.0/24"],
      offers: [],
      socks: null,
    });
  });

  it("read-only, shows everything and offers no change", () => {
    render(VpnScreen, { vpn: golden("the VPN"), profile: OFFICE, readOnly: true });
    expect(screen.getByRole("switch", { name: /VPN/ })).toBeDisabled();
    for (const radio of screen.getAllByRole("radio")) expect(radio).toBeDisabled();
    expect(screen.getByRole("button", { name: "Save routes" })).toBeDisabled();
    expect(screen.getByText(/read-only/i)).toBeInTheDocument();
  });

  it("shows the server's reason as text, never as markup", () => {
    const reason = '<img src=x onerror="alert(1)">refused';
    render(VpnScreen, { vpn: { ...OFF, state: "refused", reason }, profile: OFFICE });
    expect(document.querySelector("img")).toBeNull();
    expect(screen.getByText(reason, { exact: false })).toBeInTheDocument();
  });

  it("with no profile, says what the screen is for", () => {
    render(VpnScreen, { vpn: { ...OFF, profile: null }, profile: null });
    expect(screen.getByRole("heading", { name: "No link to route through" })).toBeInTheDocument();
    expect(screen.queryByRole("switch")).toBeNull();
  });
});

describe("the VPN's status", () => {
  it("has a status word and shape for every state", () => {
    expect(vpnStatus({ ...OFF, state: "on" })).toBe("up");
    expect(vpnStatus({ ...OFF, state: "on", fallback: "why" })).toBe("degraded");
    expect(vpnStatus(OFF)).toBe("off");
    expect(vpnStatus({ ...OFF, state: "connecting" })).toBe("pending");
    expect(vpnStatus({ ...OFF, state: "nothing-to-route" })).toBe("degraded");
    for (const state of ["unavailable", "refused", "failed"] as const) {
      expect(vpnStatus({ ...OFF, state })).toBe("down");
    }
  });
});

describe("the Networks screen", () => {
  it("lists the networks this node can reach, and through which link", () => {
    render(NetworksScreen, { vpn: golden("the VPN"), profileName: "Office" });
    const reachable = screen.getByRole("table", { name: /reach/i });
    expect(within(reachable).getByText("10.0.0.0/9")).toBeInTheDocument();
    expect(within(reachable).getAllByText("Office").length).toBe(2);
  });

  it("shows a translated offer with both of its ranges", () => {
    render(NetworksScreen, { vpn: golden("the VPN"), profileName: "Office" });
    const offered = screen.getByRole("table", { name: /offers/i });
    const row = within(offered).getByText("10.201.1.0/24").closest("tr")!;
    expect(within(row).getByText("192.168.1.0/24")).toBeInTheDocument();
    expect(within(row).getByText("Accepted")).toBeInTheDocument();
  });

  it("shows a refused offer with the server's code and reason", () => {
    render(NetworksScreen, { vpn: goldenEvent(), profileName: "Office" });
    const offered = screen.getByRole("table", { name: /offers/i });
    expect(within(offered).getByText("Refused")).toBeInTheDocument();
    expect(within(offered).getByText(/overlap: the range is offered by another client/)).toBeInTheDocument();
  });

  it("with no VPN, says what the screen is for", () => {
    render(NetworksScreen, { vpn: OFF, profileName: "Office" });
    expect(screen.getByRole("heading", { name: "No networks yet" })).toBeInTheDocument();
  });
});

/** A control API over an endpoint that answers from `answers`, by command, and records each. */
function fakeApi(answers: Record<string, (request: Record<string, unknown>) => unknown>) {
  const sent: Record<string, unknown>[] = [];
  const api = new ControlApi({
    commands: {
      async request(text: string) {
        const request = JSON.parse(text) as Record<string, unknown>;
        sent.push(request);
        const answer = answers[request.cmd as string]!(request);
        return JSON.stringify({ v: 1, id: request.id, ...(answer as object) });
      },
    },
    events: (handlers: SocketHandlers) => ({ send() {}, close() {}, handlers }),
  });
  return { api, sent };
}

const ENTRY: ProfileEntry = {
  profile: {
    id: "office",
    name: "Office",
    server: "https://chisel.example.com",
    fingerprint: "6Cs6lU7uGNeSAnIcBMsVJrL5IkoL3FzE5fWFUSqT6vE=",
    user: null,
    proxy: "",
    proxy_user: null,
    headers: [],
    tls: { skip_verify: false, ca: "", cert: "", key: "", server_name: "" },
    remotes: [],
    keepalive: null,
    extended: true,
    require_pq: false,
    identity: true,
    auto_connect: false,
    engine_host: "in-process",
  },
  secrets: [],
};

describe("the VPN page", () => {
  it("shows the link's VPN and turns it on through the API", async () => {
    const { api, sent } = fakeApi({
      "profiles.list": () => ({ ok: { cmd: "profiles.list", profiles: [ENTRY] } }),
      "vpn.get": () => ({ ok: { cmd: "vpn.get", ...OFF } }),
      "vpn.set": () => ({ ok: { cmd: "vpn.set", ...OFF, state: "connecting" } }),
      watch: () => ({ ok: { cmd: "watch" } }),
    });
    render(VpnPage, { api, view: "vpn" });
    const toggle = await screen.findByRole("switch", { name: /VPN/ });
    await fireEvent.click(toggle);
    await vi.waitFor(() => expect(sent.some((r) => r.cmd === "vpn.set")).toBe(true));
    const set = sent.find((r) => r.cmd === "vpn.set")!;
    expect(set).toMatchObject({ profile: "office", vpn: { on: true } });
    expect(await screen.findByText("Connecting")).toBeInTheDocument();
  });

  it("shows a refusal's text, and changes nothing", async () => {
    const text = "this session is read-only: it shows everything and changes nothing";
    const { api } = fakeApi({
      "profiles.list": () => ({ ok: { cmd: "profiles.list", profiles: [ENTRY] } }),
      "vpn.get": () => ({ ok: { cmd: "vpn.get", ...OFF } }),
      "vpn.set": () => ({ error: { code: "forbidden", text } }),
      watch: () => ({ ok: { cmd: "watch" } }),
    });
    render(VpnPage, { api, view: "vpn" });
    await fireEvent.click(await screen.findByRole("switch", { name: /VPN/ }));
    expect(await screen.findByRole("alert")).toHaveTextContent(text);
    expect(screen.getByRole("switch", { name: /VPN/ })).toHaveAttribute("aria-checked", "false");
  });

  it("shows the Networks view of the same VPN", async () => {
    const { api } = fakeApi({
      "profiles.list": () => ({ ok: { cmd: "profiles.list", profiles: [ENTRY] } }),
      "vpn.get": () => ({ ok: { cmd: "vpn.get", ...golden("the VPN") } }),
      watch: () => ({ ok: { cmd: "watch" } }),
    });
    render(VpnPage, { api, view: "networks" });
    expect(await screen.findByRole("heading", { level: 1, name: "Networks" })).toBeInTheDocument();
    expect(await screen.findByText("10.201.1.0/24")).toBeInTheDocument();
  });
});
