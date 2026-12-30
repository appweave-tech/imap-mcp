"use server";

import { redirect } from "next/navigation";
import { toAccessLevel } from "@/lib/auth/access";
import { readConnectRequest } from "@/lib/auth/connect-request";
import { appBaseUrl, createConnection } from "@/lib/auth/oauth";
import { getCurrentUserRowId } from "@/lib/auth/user";

/** The person's answer to "Let this app use your email?". Everything in the form is checked again. */
export async function answerConnectRequest(form: FormData) {
  const userId = await getCurrentUserRowId();
  if (!userId) throw new Error("Sign in again to connect this app.");
  const params = Object.fromEntries([...form].filter((e): e is [string, string] => typeof e[1] === "string"));
  const request = readConnectRequest(params);
  if ("error" in request) throw new Error(request.error);

  const back = new URL(request.redirectUri);
  if (request.state) back.searchParams.set("state", request.state);
  back.searchParams.set("iss", appBaseUrl());

  const access = toAccessLevel(params.access);
  if (params.answer === "allow" && access) {
    const code = await createConnection({
      userId,
      clientId: request.clientId,
      clientName: request.client.name,
      redirectUri: request.redirectUri,
      codeChallenge: request.codeChallenge,
      access,
    });
    back.searchParams.set("code", code);
  } else {
    back.searchParams.set("error", "access_denied");
  }
  redirect(back.href);
}
