import { redirect } from "next/navigation";
import { auth } from "@/auth";
import { signInPath } from "./browser";

export async function requireBrowserSession(returnTo: string): Promise<void> {
  if (!(await auth())?.authIdentity) redirect(signInPath(returnTo));
}

export async function getCurrentUserRowId(): Promise<string | null> {
  return (await auth())?.userId ?? null;
}

export async function requireCurrentUserRowId(): Promise<string> {
  const userId = await getCurrentUserRowId();
  if (!userId) redirect(signInPath("/accounts"));
  return userId;
}
