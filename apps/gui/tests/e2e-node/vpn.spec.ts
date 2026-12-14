// The VPN and Networks screens on a real node UI (crs-jnep.7): reached by keyboard and clean
// under axe in both themes; read-only refuses turning the VPN on and says so; and with full
// access, turning it on against a real chisel server with VPN mode saves the setting in the
// profile, says the userspace engine carries streams, and lists the granted routes and the
// translated offer with both its ranges.
import { expect, test, type Page } from "@playwright/test";
import { axe } from "../axe.ts";
import { FULL, READ_ONLY, SEEDED_PROFILE, vpnServer } from "./harness.ts";
import { call, launched } from "./page.ts";

// The tests on the full harness share its one link.
test.describe.configure({ mode: "serial" });

/** Tabs, never clicking, to the section named `name`, and opens it with Enter. */
async function tabTo(page: Page, name: string): Promise<void> {
  let reached = false;
  for (let i = 0; i < 40 && !reached; i++) {
    await page.keyboard.press("Tab");
    reached = await page.evaluate((want) => document.activeElement?.textContent?.trim() === want, name);
  }
  expect(reached, `Tab never reached ${name}`).toBe(true);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name })).toHaveAttribute("aria-current", "page");
}

for (const theme of ["light", "dark"]) {
  test(`the VPN and Networks screens are reached by keyboard and pass axe in ${theme}`, async ({ browser }) => {
    const { page, watched } = await launched(browser, READ_ONLY, `?theme=${theme}`);
    await tabTo(page, "VPN");
    await expect(page.getByRole("heading", { level: 1, name: "VPN" })).toBeVisible();
    await expect(page.getByRole("switch", { name: /VPN/ })).toHaveAttribute("aria-checked", "false");
    expect(await axe(page)).toEqual([]);
    await tabTo(page, "Networks");
    await expect(page.getByRole("heading", { level: 1, name: "Networks" })).toBeVisible();
    expect(await axe(page)).toEqual([]);
    expect(watched.problems).toEqual([]);
  });
}

test("read-only refuses turning the VPN on, says so, and keeps it off", async ({ browser }) => {
  const { page } = await launched(browser, READ_ONLY);
  await page.getByRole("link", { name: "VPN" }).click();
  const vpnSwitch = page.getByRole("switch", { name: /VPN/ });
  await vpnSwitch.click();
  await expect(page.getByRole("alert")).toContainText(/read-only|forbidden|refuse/i);
  await expect(vpnSwitch).toHaveAttribute("aria-checked", "false");
  const list = (await call(page, { cmd: "profiles.list" })) as { body: { ok: { profiles: { profile: { id: string; vpn?: { on: boolean } } }[] } } };
  const office = list.body.ok.profiles.find((e) => e.profile.id === SEEDED_PROFILE.id)!;
  expect(office.profile.vpn?.on).toBe(false);
});

test("turning the VPN on through a real server saves it, states the fallback and shows both ranges", async ({ browser }) => {
  const server = vpnServer();
  const { page, watched } = await launched(browser, FULL);
  const profile = {
    ...SEEDED_PROFILE,
    id: "lab",
    name: "Lab",
    server: server.url,
    fingerprint: server.fingerprint,
    identity: true,
    vpn: { on: false, mode: "packets", include: [], exclude: [], offers: ["192.168.77.0/24=10.201.1.0/24"], socks: null },
  };
  for (const request of [
    { cmd: "profile.save", profile },
    { cmd: "secret.set", profile: "lab", secret: { kind: "identity" }, value: server.key, keep: "session" },
    { cmd: "link.connect", profile: "lab" },
  ]) {
    expect(await call(page, request)).toMatchObject({ status: 200, body: { ok: {} } });
  }

  await page.getByRole("link", { name: "VPN" }).click();
  const vpnSwitch = page.getByRole("switch", { name: /VPN/ });
  await expect(vpnSwitch).toHaveAttribute("aria-checked", "false");
  await vpnSwitch.click();
  await expect(vpnSwitch).toHaveAttribute("aria-checked", "true");
  // Packets were asked; the userspace engine carries streams, and says so.
  await expect(page.getByRole("status", { name: /streams/i })).toBeVisible({ timeout: 20_000 });
  await expect(page.getByText("Carrying: Streams")).toBeVisible();
  const routed = page.getByRole("region", { name: "What goes through the VPN" });
  await expect(routed).toContainText("192.168.77.0/24 is your own network (offered as 10.201.1.0/24) and is not routed");

  const list = (await call(page, { cmd: "profiles.list" })) as { body: { ok: { profiles: { profile: { id: string; vpn?: { on: boolean } } }[] } } };
  expect(list.body.ok.profiles.find((e) => e.profile.id === "lab")!.profile.vpn?.on).toBe(true);

  await page.getByRole("link", { name: "Networks" }).click();
  const offers = page.getByRole("table", { name: /offers/i });
  await expect(offers).toContainText("10.201.1.0/24");
  await expect(offers).toContainText("192.168.77.0/24");
  await expect(page.getByRole("table", { name: /reach/i })).toContainText(/10\.\d+\.\d+\.\d+\/\d+/);
  expect(await axe(page)).toEqual([]);
  expect(watched.problems).toEqual([]);

  expect(await call(page, { cmd: "link.disconnect" })).toMatchObject({ status: 200 });
});
