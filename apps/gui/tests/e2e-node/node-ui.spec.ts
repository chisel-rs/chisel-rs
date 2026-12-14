// The node UI end to end (crs-jnep.5, crs-jge6; decision 0010 sections 5 and 11): the node build
// served by a real chisel_app::ui::Listener, opened from its launch URL in a browser. The token
// leaves the address bar and never travels in a URL or a Referer; the page's own strict policy
// holds with nothing blocked; the page's origin reaches the API with its credential and nothing
// else does; a reload keeps working; a page that was not launched calls nothing; read-only
// refuses every change; and the shell's tasks work by pointer and by keyboard alone, axe-clean.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Browser, type Page } from "@playwright/test";
import { NODE_CSP } from "../../src/app/csp.ts";
import { FULL, READ_ONLY, launchUrl, origin, tokenOf, type Harness } from "./harness.ts";

/** What a page did: every request it made, and every policy violation or error it met. */
interface Watched {
  requests: { url: string; headers: Record<string, string> }[];
  problems: string[];
}

function watch(page: Page): Watched {
  const watched: Watched = { requests: [], problems: [] };
  page.on("request", (request) => watched.requests.push({ url: request.url(), headers: request.headers() }));
  page.on("console", (message) => {
    if (message.type() === "error" || /Content Security Policy/i.test(message.text())) watched.problems.push(message.text());
  });
  page.on("pageerror", (error) => watched.problems.push(error.message));
  return watched;
}

/** A fresh tab opened at `harness`'s launch URL, its shell up. */
async function launched(browser: Browser, harness: Harness, search = ""): Promise<{ page: Page; watched: Watched }> {
  const page = await (await browser.newContext()).newPage();
  const watched = watch(page);
  const url = new URL(launchUrl(harness));
  url.search = search;
  await page.goto(url.href);
  await expect(page.getByRole("navigation", { name: "Sections" })).toBeVisible();
  return { page, watched };
}

/** Sends `request` to the API from the page's own origin, with its stored credential or none. */
async function call(page: Page, request: object, credential = true): Promise<{ status: number; body: unknown }> {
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

async function axe(page: Page) {
  const results = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  return results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`);
}

test("the launch URL opens the shell and leaves the token in no address, request or Referer", async ({ browser }) => {
  const token = tokenOf(launchUrl(FULL));
  expect(token).toMatch(/^[0-9a-f]{64}$/);
  const { page, watched } = await launched(browser, FULL);
  expect(page.url()).toBe(`${origin(FULL)}/`);
  expect(await page.evaluate(() => sessionStorage.getItem("chisel-ui-credential"))).toBe(token);
  expect(await call(page, { cmd: "hello" })).toMatchObject({ status: 200, body: { ok: {} } });
  expect(watched.requests.length).toBeGreaterThan(1);
  for (const request of watched.requests) {
    expect(request.url).not.toContain(token);
    for (const [name, value] of Object.entries(request.headers)) {
      if (name !== "authorization") expect(value, name).not.toContain(token);
    }
  }
  expect(watched.problems).toEqual([]);
});

test("the page states its own strict policy, under the listener's default", async ({ browser }) => {
  const page = await (await browser.newContext()).newPage();
  const answer = await page.goto(launchUrl(FULL));
  const header = answer?.headers()["content-security-policy"] ?? "";
  expect(header).toContain("default-src 'self'");
  expect(header).toContain("frame-ancestors 'none'");
  await expect(page.locator('meta[http-equiv="Content-Security-Policy"]')).toHaveAttribute("content", NODE_CSP);
  // The policy is enforced: an inline script the page did not ship never runs.
  const ran = await page.evaluate(() => {
    const script = document.createElement("script");
    script.textContent = "window.__inline = true";
    document.head.append(script);
    return (window as unknown as { __inline?: boolean }).__inline === true;
  });
  expect(ran).toBe(false);
});

test("the API answers the page's origin with its credential, and nothing without it", async ({ browser }) => {
  const { page, watched } = await launched(browser, FULL);
  expect(await call(page, { cmd: "hello" })).toMatchObject({ status: 200, body: { ok: {} } });
  expect(await call(page, { cmd: "hello" }, false)).toEqual({ status: 403, body: null });
  const events = await page.evaluate(
    () =>
      new Promise<unknown>((done, fail) => {
        const token = sessionStorage.getItem("chisel-ui-credential") ?? "";
        const socket = new WebSocket(`ws://${location.host}/api/ws`, ["chisel-ui", `chisel-ui-token.${token}`]);
        const timer = setTimeout(() => fail(new Error("no answer")), 10_000);
        socket.onopen = () => socket.send(JSON.stringify({ v: 1, id: 2, cmd: "watch", fleets: [] }));
        socket.onmessage = (message) => {
          clearTimeout(timer);
          socket.close();
          done({ protocol: socket.protocol, answer: JSON.parse(message.data as string) });
        };
        socket.onerror = () => fail(new Error("socket refused"));
      }),
  );
  expect(events).toMatchObject({ protocol: "chisel-ui", answer: { id: 2, ok: {} } });
  // The browser logs the refusal this test asked for, and nothing else.
  expect(watched.problems).toEqual(["Failed to load resource: the server responded with a status of 403 (Forbidden)"]);
});

test("a reload keeps the credential and keeps working", async ({ browser }) => {
  const { page, watched } = await launched(browser, FULL);
  await page.reload();
  await expect(page.getByRole("navigation", { name: "Sections" })).toBeVisible();
  expect(await call(page, { cmd: "hello" })).toMatchObject({ status: 200 });
  expect(watched.problems).toEqual([]);
});

test("a page opened without the launch URL says how to get in and calls nothing", async ({ browser }) => {
  const page = await (await browser.newContext()).newPage();
  const watched = watch(page);
  await page.goto(`${origin(FULL)}/`);
  await expect(page.getByRole("heading", { name: "Open the launch URL again" })).toBeVisible();
  expect(watched.requests.filter((r) => new URL(r.url).pathname.startsWith("/api"))).toEqual([]);
  expect(await axe(page)).toEqual([]);
  expect(watched.problems).toEqual([]);
});

test("the node never serves the living catalogue", async ({ request }) => {
  const answer = await request.get(`${origin(FULL)}/catalogue.html`);
  expect(answer.status()).toBe(404);
});

test("read-only serves every view and refuses every change", async ({ browser }) => {
  const { page } = await launched(browser, READ_ONLY);
  expect(await call(page, { cmd: "profiles.list" })).toMatchObject({ status: 200, body: { ok: {} } });
  const change = await call(page, { cmd: "link.disconnect" });
  expect(change).toMatchObject({ status: 200, body: { error: { code: "forbidden" } } });
});

for (const theme of ["light", "dark"]) {
  test(`the node's shell passes axe in ${theme}`, async ({ browser }) => {
    const { page, watched } = await launched(browser, FULL, `?theme=${theme}`);
    await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
    expect(await axe(page)).toEqual([]);
    expect(watched.problems).toEqual([]);
  });
}

test("the shell's tasks work by pointer", async ({ browser }) => {
  const { page, watched } = await launched(browser, FULL);
  await page.getByRole("link", { name: "Links" }).click();
  await expect(page.getByRole("link", { name: "Links" })).toHaveAttribute("aria-current", "page");
  await page.getByRole("link", { name: "Home" }).click();
  await page.getByRole("button", { name: "Open gw-b" }).click();
  await expect(page.getByRole("complementary", { name: "gw-b" })).toBeVisible();
  await page.getByRole("button", { name: "Close the inspector" }).click();
  await expect(page.getByRole("complementary", { name: "gw-b" })).toHaveCount(0);
  await page.getByRole("button", { name: "Search or run a command" }).click();
  await expect(page.getByRole("dialog", { name: "Search or run a command" })).toBeVisible();
  expect(await axe(page)).toEqual([]);
  expect(watched.problems).toEqual([]);
});

test("the shell's tasks work by keyboard alone", async ({ browser }) => {
  const { page, watched } = await launched(browser, FULL);
  // Tab, never a click, to the Links section, and Enter on it.
  let reached = false;
  for (let i = 0; i < 30 && !reached; i++) {
    await page.keyboard.press("Tab");
    reached = await page.evaluate(() => document.activeElement?.textContent?.trim() === "Links");
  }
  expect(reached).toBe(true);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("link", { name: "Links" })).toHaveAttribute("aria-current", "page");
  // The command palette: open, find, run, and the theme changes.
  const before = await page.locator("html").getAttribute("data-theme");
  await page.keyboard.press("Control+k");
  await expect(page.getByRole("combobox", { name: "Search or run a command" })).toBeFocused();
  await page.keyboard.type("theme");
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).not.toHaveAttribute("data-theme", before ?? "");
  await expect(page.getByRole("dialog", { name: "Search or run a command" })).toHaveCount(0);
  expect(await axe(page)).toEqual([]);
  expect(watched.problems).toEqual([]);
});
