import { redirect } from "next/navigation";
import { auth, signIn } from "@/auth";
import { localReturnPath } from "@/lib/auth/browser";

const REASONS: Record<string, string> = {
  EmailUnverified: "The email on this account isn’t verified in ZITADEL.",
  EmailNotAllowed: "This email isn’t on the allowed list.",
  RoleMissing: "This account doesn’t have the role this server needs. Ask your administrator for it in ZITADEL.",
  RefreshTokenMissing: "ZITADEL sent no refresh token. Turn on the Refresh Token grant type for this application.",
};

export default async function SignInPage({
  searchParams,
}: {
  searchParams: Promise<{ callbackUrl?: string | string[]; error?: string }>;
}) {
  const { callbackUrl, error } = await searchParams;
  const returnTo = localReturnPath(typeof callbackUrl === "string" ? callbackUrl : undefined);
  if ((await auth())?.authIdentity) redirect(returnTo);

  return (
    <main className="container">
      <section className="hero">
        <h1>Sign in to IMAP MCP</h1>
        {error && (
          <p role="alert">
            Sign-in failed. {REASONS[error] ?? "Try again or contact your administrator."}
          </p>
        )}
        <form action={async () => {
          "use server";
          await signIn("zitadel", { redirectTo: returnTo });
        }}>
          <button type="submit" className="btn btn-primary">Continue with ZITADEL</button>
        </form>
      </section>
    </main>
  );
}
