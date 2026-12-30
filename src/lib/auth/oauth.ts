import { createHash, randomBytes } from "node:crypto";
import { and, desc, eq, gt, isNotNull, isNull, lt } from "drizzle-orm";
import { db } from "@/lib/db";
import { oauthAuthCodes, oauthConnections, oauthTokens, users } from "@/lib/db/schema";
import { toAccessLevel, type AccessLevel } from "./access";
import { isAllowedEmail } from "./allowlist";

const AUTH_CODE_TTL_SECONDS = 5 * 60;
/** A just-replaced refresh token still works this long, in case the reply carrying the new one was lost. */
const REFRESH_GRACE_SECONDS = 60;

function accessTokenTtl(): number {
  return Number(process.env.OAUTH_ACCESS_TOKEN_TTL ?? 3600);
}
function refreshTokenTtl(): number {
  return Number(process.env.OAUTH_REFRESH_TOKEN_TTL ?? 60 * 60 * 24 * 30);
}

export function appBaseUrl(): string {
  const v = process.env.NEXT_PUBLIC_APP_URL;
  if (!v) throw new Error("NEXT_PUBLIC_APP_URL is required");
  return v.replace(/\/$/, "");
}

export function sha256(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/** Saves the person's "Allow" and returns the one-time code the app swaps for tokens. */
export async function createConnection(input: {
  userId: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  codeChallenge: string;
  access: AccessLevel;
}): Promise<string> {
  const code = randomToken(32);
  await db.transaction(async (tx) => {
    const [connection] = await tx
      .insert(oauthConnections)
      .values({
        userId: input.userId,
        clientId: input.clientId,
        clientName: input.clientName,
        redirectHost: new URL(input.redirectUri).host,
        access: input.access,
      })
      .returning({ id: oauthConnections.id });
    await tx.insert(oauthAuthCodes).values({
      codeHash: sha256(code),
      connectionId: connection.id,
      redirectUri: input.redirectUri,
      codeChallenge: input.codeChallenge,
      expiresAt: new Date(Date.now() + AUTH_CODE_TTL_SECONDS * 1000),
    });
  });
  return code;
}

export interface TokenReply {
  access_token: string;
  refresh_token: string;
  expires_in: number;
  token_type: "Bearer";
  scope: "mcp";
}

type Tx = Parameters<Parameters<typeof db.transaction>[0]>[0];

async function issueTokens(tx: Tx, connectionId: string): Promise<TokenReply> {
  const access = randomToken(32);
  const refresh = randomToken(32);
  const accessTtl = accessTokenTtl();
  await tx.insert(oauthTokens).values({
    accessTokenHash: sha256(access),
    refreshTokenHash: sha256(refresh),
    connectionId,
    accessExpiresAt: new Date(Date.now() + accessTtl * 1000),
    refreshExpiresAt: new Date(Date.now() + refreshTokenTtl() * 1000),
  });
  await tx
    .delete(oauthTokens)
    .where(and(eq(oauthTokens.connectionId, connectionId), lt(oauthTokens.refreshExpiresAt, new Date())));
  return {
    access_token: access,
    refresh_token: refresh,
    expires_in: accessTtl,
    token_type: "Bearer",
    scope: "mcp",
  };
}

/** Locks the connection, so two requests for it can't both succeed. Null when it is gone or disconnected. */
async function lockConnection(tx: Tx, id: string, clientId: string): Promise<boolean> {
  const [row] = await tx
    .select({ id: oauthConnections.id })
    .from(oauthConnections)
    .where(
      and(eq(oauthConnections.id, id), eq(oauthConnections.clientId, clientId), isNull(oauthConnections.revokedAt)),
    )
    .for("update");
  return !!row;
}

const disconnect = (tx: Tx, id: string) =>
  tx
    .update(oauthConnections)
    .set({ revokedAt: new Date() })
    .where(and(eq(oauthConnections.id, id), isNull(oauthConnections.revokedAt)));

/** Swaps a code for tokens. It works once, only for the app it was issued to. Null means refused. */
export async function exchangeCode(input: {
  code: string;
  verifier: string;
  clientId: string;
  redirectUri: string;
}): Promise<TokenReply | null> {
  const challenge = createHash("sha256").update(input.verifier).digest("base64url");
  return db.transaction(async (tx) => {
    const byCode = eq(oauthAuthCodes.codeHash, sha256(input.code));
    const [found] = await tx.select().from(oauthAuthCodes).where(byCode).limit(1);
    if (!found || found.redirectUri !== input.redirectUri || found.codeChallenge !== challenge) return null;
    if (!(await lockConnection(tx, found.connectionId, input.clientId))) return null;
    const [used] = await tx
      .update(oauthAuthCodes)
      .set({ consumedAt: new Date() })
      .where(and(byCode, isNull(oauthAuthCodes.consumedAt), gt(oauthAuthCodes.expiresAt, new Date())))
      .returning({ connectionId: oauthAuthCodes.connectionId });
    if (!used) {
      // A code used twice may have leaked, so cut the whole connection.
      if (found.consumedAt) await disconnect(tx, found.connectionId);
      return null;
    }
    return issueTokens(tx, used.connectionId);
  });
}

/** Swaps a refresh token for new tokens. An old one turning up later means it leaked: disconnect. */
export async function refreshTokens(refresh: string, clientId: string): Promise<TokenReply | null> {
  return db.transaction(async (tx) => {
    const byToken = eq(oauthTokens.refreshTokenHash, sha256(refresh));
    const [found] = await tx
      .select({ connectionId: oauthTokens.connectionId })
      .from(oauthTokens)
      .where(byToken)
      .limit(1);
    if (!found || !(await lockConnection(tx, found.connectionId, clientId))) return null;
    // Read again now that no other request can change it.
    const [token] = await tx.select().from(oauthTokens).where(byToken).limit(1);
    if (!token || token.refreshExpiresAt < new Date()) return null;
    if (token.replacedAt) {
      if (Date.now() - token.replacedAt.getTime() > REFRESH_GRACE_SECONDS * 1000) {
        await disconnect(tx, token.connectionId);
        return null;
      }
    } else {
      await tx.update(oauthTokens).set({ replacedAt: new Date() }).where(eq(oauthTokens.id, token.id));
    }
    return issueTokens(tx, token.connectionId);
  });
}

export interface AppIdentity {
  connectionId: string;
  userId: string;
  access: AccessLevel;
}

/** Whose request this is and what the app may do, or null. */
export async function resolveAccessToken(token: string): Promise<AppIdentity | null> {
  const [row] = await db
    .select({
      connectionId: oauthConnections.id,
      userId: oauthConnections.userId,
      access: oauthConnections.access,
      lastUsedAt: oauthConnections.lastUsedAt,
      email: users.email,
    })
    .from(oauthTokens)
    .innerJoin(oauthConnections, eq(oauthTokens.connectionId, oauthConnections.id))
    .innerJoin(users, eq(oauthConnections.userId, users.id))
    .where(
      and(
        eq(oauthTokens.accessTokenHash, sha256(token)),
        gt(oauthTokens.accessExpiresAt, new Date()),
        isNull(oauthTokens.replacedAt),
        isNull(oauthConnections.revokedAt),
      ),
    )
    .limit(1);
  const access = toAccessLevel(row?.access);
  if (!row || !access || !isAllowedEmail(row.email)) return null;
  if (!row.lastUsedAt || Date.now() - row.lastUsedAt.getTime() > 60_000) {
    await db.update(oauthConnections).set({ lastUsedAt: new Date() }).where(eq(oauthConnections.id, row.connectionId));
  }
  return { connectionId: row.connectionId, userId: row.userId, access };
}

/** The app says it is done (RFC 7009): disconnect it, whichever of its tokens it sends. */
export async function revokeByToken(token: string): Promise<void> {
  const hash = sha256(token);
  await db.transaction(async (tx) => {
    for (const column of [oauthTokens.accessTokenHash, oauthTokens.refreshTokenHash]) {
      const [row] = await tx
        .select({ connectionId: oauthTokens.connectionId })
        .from(oauthTokens)
        .where(eq(column, hash))
        .limit(1);
      if (row) await disconnect(tx, row.connectionId);
    }
  });
}

/** Apps this person has connected. Ones that never finished connecting are left out. */
export async function listConnections(userId: string) {
  return db
    .selectDistinct({
      id: oauthConnections.id,
      clientName: oauthConnections.clientName,
      redirectHost: oauthConnections.redirectHost,
      access: oauthConnections.access,
      createdAt: oauthConnections.createdAt,
      lastUsedAt: oauthConnections.lastUsedAt,
    })
    .from(oauthConnections)
    .innerJoin(oauthAuthCodes, eq(oauthAuthCodes.connectionId, oauthConnections.id))
    .where(
      and(
        eq(oauthConnections.userId, userId),
        isNull(oauthConnections.revokedAt),
        isNotNull(oauthAuthCodes.consumedAt),
      ),
    )
    .orderBy(desc(oauthConnections.createdAt));
}

export async function revokeConnection(userId: string, id: string): Promise<void> {
  await db
    .update(oauthConnections)
    .set({ revokedAt: new Date() })
    .where(
      and(eq(oauthConnections.id, id), eq(oauthConnections.userId, userId), isNull(oauthConnections.revokedAt)),
    );
}
