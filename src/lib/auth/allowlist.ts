/**
 * Who may sign in. ZITADEL proves who someone is; this list decides whether they belong here.
 * An empty or missing list lets nobody in, so a forgotten setting can't open the server.
 */
export function isAllowedEmail(email: unknown): boolean {
  if (typeof email !== "string" || !email) return false;
  const allowed = (process.env.ALLOWED_EMAILS ?? "")
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
  return allowed.includes(email.trim().toLowerCase());
}
