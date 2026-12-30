import NextAuth from "next-auth";
import Zitadel from "next-auth/providers/zitadel";
import { identityOf, permittedUser, recordSignIn, refusal, requiredRole } from "@/lib/auth/permission";

declare module "next-auth" {
  interface Session {
    authIdentity?: string;
    userId?: string;
  }
}

declare module "@auth/core/jwt" {
  interface JWT {
    userId?: string;
  }
}

function scopes(): string {
  const role = requiredRole();
  // The role scope returns that role if the person has it. offline_access lets us ask again later.
  return `openid profile email${role ? ` offline_access urn:zitadel:iam:org:project:role:${role}` : ""}`;
}

export const { auth, handlers, signIn, signOut } = NextAuth({
  providers: [
    {
      ...Zitadel({
        checks: ["pkce", "state", "nonce"],
        client: { token_endpoint_auth_method: "client_secret_basic" },
        authorization: { params: { scope: scopes() } },
      }),
      // Read the profile from the userinfo endpoint: ZITADEL leaves the email out of ID tokens by default.
      idToken: false,
    },
  ],
  pages: { signIn: "/sign-in", error: "/sign-in" },
  session: { strategy: "jwt", maxAge: 7 * 24 * 60 * 60 },
  callbacks: {
    signIn({ profile, account }) {
      const reason = profile ? refusal(profile) : "EmailUnverified";
      if (reason) return `/sign-in?error=${reason}`;
      if (requiredRole() && !account?.refresh_token) return "/sign-in?error=RefreshTokenMissing";
      return true;
    },
    async jwt({ token, account, profile }) {
      if (account) {
        if (!process.env.AUTH_ZITADEL_ISSUER || !profile?.sub || !profile.email) return null;
        token.sub = identityOf(profile.sub);
        token.email = profile.email;
        await recordSignIn(token.sub, profile.email, account.refresh_token);
      }
      // Checked on every request, so taking someone's permission away ends their session too.
      const userId = token.sub ? await permittedUser({ authIdentity: token.sub }) : null;
      if (!userId) return null;
      token.userId = userId;
      return token;
    },
    session({ session, token }) {
      if (token.sub) session.authIdentity = token.sub;
      if (token.userId) session.userId = token.userId;
      return session;
    },
  },
});
