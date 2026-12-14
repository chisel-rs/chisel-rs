# chisel-rs GUI frontend

The frontend of the chisel-rs GUI: the design system (tokens, light and dark themes with
high-contrast variants, the components), the shell, and a living catalogue of all of it.
It is slice G1 of [decision 0010](../../docs/decisions/0010-gui.md). The web control plane
([decision 0023](../../docs/decisions/0023-control-plane.md)) serves it first. The node-served
UI, the desktop app and the phone app use the same package later.

TypeScript, Vite and Svelte 5, built to static files with no server-side rendering. The
toolchain is self-contained here, with its own lock file. Nothing in the Rust workspace
depends on it, and CI runs it only when `apps/gui` or `crates/app` (whose listener the node UI
suite drives) changes (the "GUI gate" in `.github/workflows/checks.yml`).

## Commands

Node 22 or newer.

```bash
npm ci
npm run dev          # the shell at /, the catalogue at /catalogue.html
npm run lint         # ESLint, then the design lint
npm run check        # svelte-check, warnings fail
npm test             # unit tests: tokens, contrast, lint, strings, components, shell
npm run build        # static files in dist/: the control plane's page
npm run build:node   # the shell alone in dist-node/, for a node's own UI (chisel ui)
npm run test:e2e     # Playwright on the build: axe-core, keyboard, motion, text size, reflow
npm run test:e2e:node # the node build in the real chisel-ui, on loopback (needs cargo)
npm run tokens       # rewrite src/lib/styles/tokens.css after changing src/lib/tokens
```

`test:e2e` needs Chromium (`npx playwright install chromium`) and a build first.

`test:e2e:node` needs `build:node` first, and a Rust toolchain: its global setup builds `chisel-ui`, the binary
`chisel ui` runs, with `cargo build --bin chisel-ui` and the node build embedded through `CHISEL_UI_DIST`, starts two
(full and read-only) on free loopback ports, each in a fresh temporary directory, reads the launch URL each prints, and
stops exactly those two when the suite ends. Set `CHISEL_UI_BIN` to a `chisel-ui` built already (with `CHISEL_UI_DIST`)
to skip cargo. The node page's own Content Security Policy is `src/app/csp.ts`.

## Layout

| Path | What |
|---|---|
| `src/lib/tokens/` | The source of truth: colour roles and the four themes (`themes.ts`); type, space, density, targets, radius, lines, layers, breakpoints, motion and the map's categorical colours (`scale.ts`); the contrast maths and the pairs it guards (`contrast.ts`); the CSS renderer (`css.ts`). |
| `src/lib/styles/` | `tokens.css`, generated from the tokens and checked byte for byte by a test, and `base.css`, the page defaults. |
| `src/lib/components/` | The components, each with all its states. |
| `src/lib/shell/` | The shell of 0010 §6.1: top bar, scope switcher, command palette, sections, status bar, and the phone's structured-form inspector. |
| `src/lib/api/` | The control API of 0010 §4: its types and fixtures, generated from `crates/app` (do not edit), and the client every screen speaks, `ControlApi` (`invoke`, `on`, `hello` and `offers`, the event socket's states) over the web transport (`httpCommands`, `webSocketEvents`): on the control plane it holds no token, as the HttpOnly session cookie goes with every request; on a node's own UI it sends the per-launch credential `launchCredential` takes from the launch URL's fragment into `sessionStorage`, as a bearer header and an event-socket subprotocol (B-557). |
| `src/lib/i18n/` | Every user-visible string, and `t()`. |
| `src/lib/lint/` | The design lint. |
| `src/catalogue/` | The living catalogue (`catalogue.html`). |
| `src/app/` | The shell page (`index.html`), with sample content until the control plane's views (slice C4) replace it, and its boot (`boot.ts`, B-559): the build decides which. The default build is the control plane's, which looks for no credential. `build:node` (`--mode node`) is a node's: it takes the launch credential out of the URL first, speaks `/api` and `/api/ws` with it, and without one says to open the launch URL again and calls nothing. |

## The rules the build enforces

- **Tokens only.** No component or stylesheet uses a raw colour, size or duration, and a media
  query may only use a breakpoint token's width. The design lint fails the build otherwise.
  Raw values live in `src/lib/tokens` and nowhere else.
- **Roles, not hues.** A component names a role (`--color-danger`). A theme gives the role a
  value. There is one accent, status colours appear only on status, and most of every screen
  is surface and text.
- **Contrast is computed.** Text is at least 4.5:1 on whatever it sits on. Control outlines,
  status marks, the focus ring and the map's categorical colours are at least 3:1.
  High-contrast body text is at least 7:1. The contrast test checks every pair in every theme.
  `PAIRS` in `contrast.ts` lists them: a component that puts a role on another adds its pair
  there.
- **Never colour alone.** Every status has a shape and a word: `●` up, `◐` degraded, `○` down
  or off, `◔` pending, `◌` unknown. Diffs carry `+`, `~` and `−`. Map edges add a dash pattern.
- **The OS decides first.** Theme, contrast and reduced motion follow the OS unless the user
  picks otherwise (`data-theme`, `data-density`, `data-motion` on `<html>`). Every size is in
  `rem` and the root size is never set, so the OS text size reaches everything. Reduced motion
  sets every duration to zero and keeps the change of state.
- **Keyboard first.** Every control is reachable by Tab, with a 2-pixel accent focus ring that
  is never removed. Modals take focus, keep it while open, close on Escape and give it back.
- **Strings are externalised.** Markup carries no literal text and no literal accessible name.
  Everything comes from `src/lib/i18n`, and layouts use logical properties so right-to-left
  works.
- **Two densities.** Comfortable is the default. Compact (32-pixel rows) changes spacing
  tokens only. Touch is always comfortable, with 44-pixel targets.

## The catalogue

`catalogue.html` shows every token and component in every state. Its toolbar (or the URL:
`?theme=dark-hc&density=compact&motion=reduce`) switches theme, density and motion. The
end-to-end suite runs axe-core against it in all four themes and both densities, and tabs
through every control checking the focus ring. A new component lands with its entry here.
