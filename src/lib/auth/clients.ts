import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * Apps register themselves before asking to connect (RFC 7591), and anyone can call that endpoint.
 * So nothing is stored: the client ID itself carries the app's name and return addresses, signed by us.
 * Being registered grants nothing. A signed-in person still has to allow the app.
 */

const CLAUDE_CALLBACKS = new Set([
  "https://claude.ai/api/mcp/auth_callback",
  "https://claude.com/api/mcp/auth_callback",
]);
const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);
const MAX_REDIRECTS = 5;

export interface AppClient {
  name: string;
  redirectUris: string[];
}

function parseUrl(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

export function isLoopback(uri: string): boolean {
  const url = parseUrl(uri);
  return url?.protocol === "http:" && LOOPBACK.has(url.hostname);
}

/** Claude's own callbacks, or an app on the person's own computer (Claude Code, mcp-remote). */
function isAllowedRedirect(uri: string): boolean {
  if (uri.length > 500) return false;
  if (CLAUDE_CALLBACKS.has(uri)) return true;
  const url = parseUrl(uri);
  return !!url && isLoopback(uri) && !url.hash && !url.username && !url.password;
}

function sign(payload: string): Buffer {
  const raw = process.env.MCP_MASTER_KEY;
  if (!raw) throw new Error("MCP_MASTER_KEY is not set");
  // A key of its own, derived from the master key, as for attachment links.
  const key = createHmac("sha256", Buffer.from(raw, "base64")).update("oauth-client-v1").digest();
  return createHmac("sha256", key).update(payload).digest();
}

export function registerClient(input: {
  name?: string;
  redirectUris: string[];
}): { id: string; client: AppClient } | { error: string } {
  const { redirectUris } = input;
  if (!redirectUris.length || redirectUris.length > MAX_REDIRECTS || !redirectUris.every(isAllowedRedirect)) {
    return { error: "redirect_uris may only hold Claude's callback URLs or http addresses on localhost" };
  }
  const name = (input.name ?? "").replace(/[^\p{L}\p{N} ._()'-]/gu, "").trim().slice(0, 60) || "Unnamed app";
  const payload = Buffer.from(JSON.stringify([name, redirectUris])).toString("base64url");
  return { id: `${payload}.${sign(payload).toString("base64url")}`, client: { name, redirectUris } };
}

export function readClient(id: string): AppClient | null {
  if (id.length > 6000) return null;
  const [payload, signature, ...rest] = id.split(".");
  if (!payload || !signature || rest.length) return null;
  const given = Buffer.from(signature, "base64url");
  const expected = sign(payload);
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  const [name, redirectUris] = JSON.parse(Buffer.from(payload, "base64url").toString()) as [string, string[]];
  return { name, redirectUris };
}

/** Exact match, except that a local app may use another port each time (RFC 8252, section 7.3). */
export function redirectMatches(client: AppClient, uri: string): boolean {
  if (!isAllowedRedirect(uri)) return false;
  if (client.redirectUris.includes(uri)) return true;
  if (!isLoopback(uri)) return false;
  const withoutPort = (value: string) => {
    const url = new URL(value);
    url.port = "";
    return url.href;
  };
  return client.redirectUris.some((u) => isLoopback(u) && withoutPort(u) === withoutPort(uri));
}
