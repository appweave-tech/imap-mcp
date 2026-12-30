import { NextResponse } from "next/server";
import { readClient } from "@/lib/auth/clients";
import { readForm } from "@/lib/auth/form";
import { exchangeCode, refreshTokens } from "@/lib/auth/oauth";

export const dynamic = "force-dynamic";

const reply = (body: unknown, status = 200) =>
  NextResponse.json(body, { status, headers: { "Cache-Control": "no-store" } });

export async function POST(req: Request) {
  const body = await readForm(req);
  const clientId = body.client_id ?? "";
  if (!readClient(clientId)) return reply({ error: "invalid_client" }, 401);

  if (body.grant_type === "authorization_code") {
    const { code, code_verifier: verifier, redirect_uri: redirectUri } = body;
    if (!code || !verifier || !redirectUri) return reply({ error: "invalid_request" }, 400);
    const tokens = await exchangeCode({ code, verifier, redirectUri, clientId });
    return tokens ? reply(tokens) : reply({ error: "invalid_grant" }, 400);
  }

  if (body.grant_type === "refresh_token") {
    if (!body.refresh_token) return reply({ error: "invalid_request" }, 400);
    const tokens = await refreshTokens(body.refresh_token, clientId);
    return tokens ? reply(tokens) : reply({ error: "invalid_grant" }, 400);
  }

  return reply({ error: "unsupported_grant_type" }, 400);
}
