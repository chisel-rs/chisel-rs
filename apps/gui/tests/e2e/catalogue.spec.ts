// The living catalogue in a real browser (decision 0010 sections 10, 11 and 14): axe-core in
// every theme and both densities, every component reachable by keyboard with a visible focus
// ring, reduced motion and the OS text size honoured, and the shell reflowing at 320 pixels.
import { expect, test } from "@playwright/test";
import { axe } from "../axe.ts";

const THEMES = ["light", "dark", "light-hc", "dark-hc"] as const;
const DENSITIES = ["comfortable", "compact"] as const;

for (const theme of THEMES) {
  for (const density of DENSITIES) {
    test(`the catalogue passes axe in ${theme}, ${density}`, async ({ page }) => {
      await page.goto(`/catalogue.html?theme=${theme}&density=${density}`);
      await expect(page.locator("html")).toHaveAttribute("data-theme", theme);
      await expect(page.locator("html")).toHaveAttribute("data-density", density);
      expect(await axe(page)).toEqual([]);
    });
  }
}

test("the catalogue shows every component", async ({ page }) => {
  await page.goto("/catalogue.html");
  const names = await page.locator("[data-catalogue-entry]").evaluateAll((els) =>
    els.map((el) => el.getAttribute("data-catalogue-entry")),
  );
  expect(names).toEqual([
    "tokens",
    "button",
    "switch",
    "field",
    "select",
    "chip",
    "status-mark",
    "status-ring",
    "diff-line",
    "toast",
    "skeleton",
    "empty-state",
    "card",
    "table",
    "sentence-editor",
    "map",
    "inspector",
    "dialog",
    "sheet",
    "step-form",
    "shell",
  ]);
});

test("the shell page passes axe in both themes", async ({ page }) => {
  for (const theme of ["light", "dark"]) {
    await page.goto(`/index.html?theme=${theme}`);
    expect(await axe(page)).toEqual([]);
  }
});

test("Tab reaches every control in the catalogue, each with a visible 2-pixel focus ring", async ({ page }) => {
  await page.goto("/catalogue.html");
  const focusable = await page
    .locator("main button:not([disabled]), main input:not([disabled]), main select:not([disabled]), main a[href], main [tabindex='0']")
    .evaluateAll((els) => els.filter((el) => (el as HTMLElement).offsetParent !== null).length);
  expect(focusable).toBeGreaterThan(20);

  const reached = new Set<string>();
  const problems: string[] = [];
  for (let i = 0; i < focusable + 20; i++) {
    await page.keyboard.press("Tab");
    const info = await page.evaluate(() => {
      const el = document.activeElement as HTMLElement | null;
      if (!el || el === document.body || !el.closest("main")) return null;
      if (!el.dataset.focusId) el.dataset.focusId = String(Math.random());
      const style = getComputedStyle(el);
      return {
        id: el.dataset.focusId,
        what: `${el.tagName.toLowerCase()} ${el.getAttribute("aria-label") ?? el.textContent?.trim().slice(0, 30)}`,
        width: Number.parseFloat(style.outlineWidth),
        style: style.outlineStyle,
      };
    });
    if (!info) continue;
    reached.add(info.id);
    if (info.style === "none" || info.width < 2) problems.push(`${info.what}: ${info.style} ${info.width}px`);
  }
  expect(problems).toEqual([]);
  expect(reached.size).toBeGreaterThanOrEqual(focusable);
});

test("reduced motion drops every duration to zero", async ({ page }) => {
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.goto("/catalogue.html");
  // The minified build may write zero as 0s or 0ms: compare the length, not the spelling.
  const durations = await page.evaluate(() => {
    const style = getComputedStyle(document.documentElement);
    return ["feedback", "state", "view"].map((k) => style.getPropertyValue(`--duration-${k}`).trim());
  });
  for (const value of durations) expect(value).toMatch(/^0(\.0+)?m?s$/);
  expect(durations).toHaveLength(3);
});

test("text follows the OS text size", async ({ page }) => {
  await page.goto("/catalogue.html");
  const size = () => page.evaluate(() => Number.parseFloat(getComputedStyle(document.body).fontSize));
  expect(await size()).toBe(14);
  await page.evaluate(() => (document.documentElement.style.fontSize = "200%"));
  expect(await size()).toBe(28);
});

test("the shell reflows at 320 pixels wide without sideways scrolling", async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 640 });
  await page.goto("/index.html");
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow).toBeLessThanOrEqual(0);
  await expect(page.getByRole("navigation", { name: "Sections" })).toBeVisible();
});
