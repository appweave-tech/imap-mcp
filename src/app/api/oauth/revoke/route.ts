import { NextResponse } from "next/server";
import { readForm } from "@/lib/auth/form";
import { revokeByToken } from "@/lib/auth/oauth";

export const dynamic = "force-dynamic";

export async function POST(req: Request) {
  const { token } = await readForm(req);
  if (token) await revokeByToken(token);
  return NextResponse.json({});
}
