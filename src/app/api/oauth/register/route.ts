import { NextResponse } from "next/server";
import { z } from "zod";
import { registerClient } from "@/lib/auth/clients";

export const dynamic = "force-dynamic";

const schema = z.object({
  redirect_uris: z.array(z.string()).min(1),
  client_name: z.string().optional(),
});

/** An app introduces itself (RFC 7591). Public by design; see src/lib/auth/clients.ts. */
export async function POST(req: Request) {
  const text = await req.text();
  let body: unknown = null;
  try {
    if (text.length < 20_000) body = JSON.parse(text);
  } catch {
    // Refused below, as an empty body.
  }
  const parsed = schema.safeParse(body);
  const result = parsed.success
    ? registerClient({ name: parsed.data.client_name, redirectUris: parsed.data.redirect_uris })
    : { error: "redirect_uris is required" };
  if ("error" in result) {
    return NextResponse.json(
      { error: "invalid_client_metadata", error_description: result.error },
      { status: 400 },
    );
  }
  return NextResponse.json(
    {
      client_id: result.id,
      client_name: result.client.name,
      redirect_uris: result.client.redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
    },
    { status: 201, headers: { "Cache-Control": "no-store" } },
  );
}
