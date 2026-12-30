import NextAuth from "next-auth";
import Zitadel from "next-auth/providers/zitadel";
import { isAllowedEmail } from "@/lib/auth/allowlist";

declare module "next-auth" {
  interface Session {
    authIdentity?: string;
  }
}

export const { auth, handlers, signIn, signOut } = NextAuth({
  providers: [
    {
      ...Zitadel({
        checks: ["pkce", "state", "nonce"],
        client: { token_endpoint_auth_method: "client_secret_basic" },
      }),
      // Read the profile from the userinfo endpoint: ZITADEL leaves the email out of ID tokens by default.
      idToken: false,
    },
  ],
  pages: { signIn: "/sign-in", error: "/sign-in" },
  session: { strategy: "jwt", maxAge: 7 * 24 * 60 * 60 },
  callbacks: {
    signIn({ profile }) {
      return profile?.email_verified === true && isAllowedEmail(profile.email);
    },
    jwt({ token, account, profile }) {
      // Checked on every request, so removing someone from the list ends their session too.
      if (!account) return isAllowedEmail(token.email) ? token : null;

      const issuer = process.env.AUTH_ZITADEL_ISSUER;
      if (!issuer || !profile?.sub) return null;

      token.email = profile.email;
      token.sub = `zitadel:${JSON.stringify([issuer, profile.sub])}`;
      return token;
    },
    session({ session, token }) {
      session.authIdentity = token.sub;
      return session;
    },
  },
});
