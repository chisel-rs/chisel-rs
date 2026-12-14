// The node UI's own Content Security Policy (crs-jnep.5, decision 0010 section 5). The listener
// sends a default on every answer (`default-src 'self'`, no inline script, no framing); a node's
// page narrows it to what the build needs: its own scripts and styles, and its own origin's API
// and socket. No inline code, no eval, no remote origin, no data or blob URL, no form
// post, no plugin, frame or worker, no base rewrite. A browser enforces both policies at once.
//
// It goes in the page itself, first in <head>, so it holds whoever serves the files. The control
// plane's build carries none: its service sends its own.
import type { Plugin } from "vite";

export const NODE_CSP = [
  "default-src 'none'",
  "script-src 'self'",
  "style-src 'self'",
  // No image or font yet: 'self' when the build first ships one (node-csp.test.ts).
  "img-src 'none'",
  "font-src 'none'",
  "connect-src 'self'",
  "base-uri 'none'",
  "form-action 'none'",
  "object-src 'none'",
  "frame-src 'none'",
  "worker-src 'none'",
].join("; ");

/** Writes the node UI's policy first into the page's <head>. */
export function nodeCsp(): Plugin {
  return {
    name: "chisel-node-csp",
    transformIndexHtml: () => [
      { tag: "meta", attrs: { "http-equiv": "Content-Security-Policy", content: NODE_CSP }, injectTo: "head-prepend" },
    ],
  };
}
