// The node UI's test credential, shared by its tests (crs-gfbg, crs-wcf8). It is built at test
// time, never written as a key-shaped literal (CI's gitleaks scans every commit), and no
// assertion prints it: each compares it here and reports a boolean, so a failing run's output
// carries no token.

/** A well-formed credential: 64 lowercase hex digits. */
export const TOKEN = Array.from({ length: 64 }, (_, i) => (i % 16).toString(16)).join("");

/** Whether `value` is the credential itself. */
export function isToken(value: unknown): boolean {
  return value === TOKEN;
}

/** Whether `value`, or anything in it, holds the credential. */
export function holdsToken(value: unknown): boolean {
  return JSON.stringify(value ?? "").includes(TOKEN);
}
