import { and, eq, isNull } from "drizzle-orm";
import { decrypt, encrypt } from "@/lib/crypto";
import { db } from "@/lib/db";
import { oauthConnections, users } from "@/lib/db/schema";
import { refreshProfile, type ZitadelProfile } from "./zitadel";

/**
 * Who may use this server. ZITADEL proves who someone is; these settings decide whether they belong here:
 * - REQUIRED_ROLE: a role in the ZITADEL project. Checked at sign-in and again every few minutes.
 * - ALLOWED_EMAILS: a list of emails, separated by commas.
 * With both set, both must match. With neither, nobody gets in, so a forgotten setting can't open the server.
 */

/** How long a role check counts before ZITADEL is asked again. */
const RECHECK_MS = 10 * 60 * 1000;
/** How long people keep working on their last good check while ZITADEL can't be reached. */
const OUTAGE_GRACE_MS = 60 * 60 * 1000;

/** After a failed check, how long to leave ZITADEL alone, so an outage doesn't slow down every request. */
const RETRY_MS = 15 * 1000;
let retryAt = 0;

const ROLES_CLAIM = "urn:zitadel:iam:org:project:roles";

export const requiredRole = () => process.env.REQUIRED_ROLE?.trim() || null;

function allowedEmails(): string[] {
  return (process.env.ALLOWED_EMAILS ?? "")
    .split(",")
    .map((entry) => entry.trim().toLowerCase())
    .filter(Boolean);
}

export function isAllowedEmail(email: unknown): boolean {
  const list = allowedEmails();
  if (!list.length) return requiredRole() !== null;
  return typeof email === "string" && list.includes(email.trim().toLowerCase());
}

/** The claim is an object keyed by role, or a list of such objects. */
export function hasRole(profile: ZitadelProfile, role: string): boolean {
  const claim = profile[ROLES_CLAIM];
  return (Array.isArray(claim) ? claim : [claim]).some(
    (entry) => typeof entry === "object" && entry !== null && Object.hasOwn(entry, role),
  );
}

export type Refusal = "EmailUnverified" | "EmailNotAllowed" | "RoleMissing";

/** Why this person may not come in, or null when they may. */
export function refusal(profile: ZitadelProfile): Refusal | null {
  if (typeof profile.email !== "string" || profile.email_verified !== true) return "EmailUnverified";
  if (!isAllowedEmail(profile.email)) return "EmailNotAllowed";
  const role = requiredRole();
  return role && !hasRole(profile, role) ? "RoleMissing" : null;
}

/** Saves a permitted sign-in, with what is needed to ask ZITADEL again later. */
export async function recordSignIn(authIdentity: string, email: string, refreshToken: string | undefined) {
  const role = requiredRole();
  const values = {
    email,
    verifiedRole: role,
    verifiedAt: new Date(),
    refreshTokenEnc: role && refreshToken ? encrypt(refreshToken) : null,
  };
  await db
    .insert(users)
    .values({ authIdentity, ...values })
    .onConflictDoUpdate({ target: users.authIdentity, set: values });
}

type UserRow = typeof users.$inferSelect;

/** What the saved row alone says: allowed, refused, or time to ask ZITADEL. */
function fromRow(user: UserRow): boolean | "ask" {
  if (!isAllowedEmail(user.email)) return false;
  const role = requiredRole();
  if (!role) return true;
  if (!user.verifiedAt || !user.refreshTokenEnc) return false;
  if (user.verifiedRole !== role) return "ask";
  return Date.now() - user.verifiedAt.getTime() < RECHECK_MS || "ask";
}

/**
 * Whether this person may still use the server. Called on every page and every app request.
 * Returns their row ID, or null.
 */
export async function permittedUser(by: { id: string } | { authIdentity: string }): Promise<string | null> {
  const match = "id" in by ? eq(users.id, by.id) : eq(users.authIdentity, by.authIdentity);
  const [saved] = await db.select().from(users).where(match).limit(1);
  if (!saved) return null;
  const answer = fromRow(saved);
  if (answer !== "ask") return answer ? saved.id : null;

  return db.transaction(async (tx) => {
    // One check at a time per person: ZITADEL replaces the refresh token each time it is used.
    const [user] = await tx.select().from(users).where(eq(users.id, saved.id)).for("update");
    if (!user) return null;
    const again = fromRow(user);
    if (again !== "ask") return again ? user.id : null;
    const role = requiredRole();
    if (!role || !user.refreshTokenEnc) return null;

    const recent = user.verifiedAt !== null && Date.now() - user.verifiedAt.getTime() < OUTAGE_GRACE_MS;
    const duringOutage = recent && user.verifiedRole === role ? user.id : null;
    if (Date.now() < retryAt) return duringOutage;

    const result = await refreshProfile(decrypt(user.refreshTokenEnc));
    const refreshTokenEnc = result.refreshToken ? encrypt(result.refreshToken) : user.refreshTokenEnc;

    if (result.status === "unavailable") {
      retryAt = Date.now() + RETRY_MS;
      if (result.refreshToken) await tx.update(users).set({ refreshTokenEnc }).where(eq(users.id, user.id));
      return duringOutage;
    }
    if (result.status === "ended") {
      // ZITADEL no longer accepts the sign-in: expired, or the account is gone. A new sign-in fixes the first.
      await tx.update(users).set({ refreshTokenEnc: null }).where(eq(users.id, user.id));
      return null;
    }

    const { profile } = result;
    if (!isSamePerson(user.authIdentity, profile.sub) || refusal(profile)) {
      // Their permission was taken away. Disconnect their apps too, so getting it back is a fresh start.
      await tx.update(users).set({ refreshTokenEnc: null }).where(eq(users.id, user.id));
      await tx
        .update(oauthConnections)
        .set({ revokedAt: new Date() })
        .where(and(eq(oauthConnections.userId, user.id), isNull(oauthConnections.revokedAt)));
      return null;
    }
    await tx
      .update(users)
      .set({ email: String(profile.email), verifiedRole: role, verifiedAt: new Date(), refreshTokenEnc })
      .where(eq(users.id, user.id));
    return user.id;
  });
}

export function identityOf(sub: string): string {
  return `zitadel:${JSON.stringify([process.env.AUTH_ZITADEL_ISSUER, sub])}`;
}

const isSamePerson = (authIdentity: string, sub: unknown) =>
  typeof sub === "string" && identityOf(sub) === authIdentity;
