// What the node UI specs share: a page opened at a harness's launch URL, watched for policy
// violations and errors, and the API called from the page's own origin.
import { expect, type Browser, type Page } from "@playwright/test";
import { launchUrl, type Harness } from "./harness.ts";

/** What a page did: every request it made, and every policy violation or error it met. */
export interface Watched {
  requests: { url: string; headers: Record<string, string> }[];
  problems: string[];
}

export function watch(page: Page): Watched {
  const watched: Watched = { requests: [], problems: [] };
  page.on("request", (request) => watched.requests.push({ url: request.url(), headers: request.headers() }));
  page.on("console", (message) => {
    if (message.type() === "error" || /Content Security Policy/i.test(message.text())) watched.problems.push(message.text());
  });
  page.on("pageerror", (error) => watched.problems.push(error.message));
  return watched;
}

/** A fresh tab opened at `harness`'s launch URL, its shell up. */
export async function launched(browser: Browser, harness: Harness, search = ""): Promise<{ page: Page; watched: Watched }> {
  const page = await (await browser.newContext()).newPage();
  const watched = watch(page);
  const url = new URL(launchUrl(harness));
  url.search = search;
  await page.goto(url.href);
  await expect(page.getByRole("navigation", { name: "Sections" })).toBeVisible();
  return { page, watched };
}

/** Sends `request` to the API from the page's own origin, with its stored credential or none. */
export async function call(page: Page, request: object, credential = true): Promise<{ status: number; body: unknown }> {
  return page.evaluate(
    async ({ request, credential }) => {
      const token = sessionStorage.getItem("chisel-ui-credential");
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      if (credential && token) headers.Authorization = `Bearer ${token}`;
      const answer = await fetch("/api", { method: "POST", headers, body: JSON.stringify({ v: 1, id: 1, ...request }) });
      const text = await answer.text();
      return { status: answer.status, body: text ? JSON.parse(text) : null };
    },
    { request, credential },
  );
}

/** Tabs, never clicking, to the section named `name`, and opens it with Enter. */
export async function tabTo(page: Page, name: string): Promise<void> {
  let reached = false;
  for (let i = 0; i < 40 && !reached; i++) {
    await page.keyboard.press("Tab");
    reached = await page.evaluate((want) => document.activeElement?.textContent?.trim() === want, name);
  }
  expect(reached, `Tab never reached ${name}`).toBe(true);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name })).toHaveAttribute("aria-current", "page");
}

/** The VPN settings saved in profile `id`, as `profiles.list` answers them. */
export async function savedVpn(page: Page, id: string): Promise<{ on: boolean } | undefined> {
  type List = { body: { ok: { profiles: { profile: { id: string; vpn?: { on: boolean } } }[] } } };
  const list = (await call(page, { cmd: "profiles.list" })) as List;
  return list.body.ok.profiles.find((entry) => entry.profile.id === id)?.profile.vpn;
}
