/** Asks ZITADEL for someone's current profile and roles, using the refresh token from their sign-in. */

export type ZitadelProfile = Record<string, unknown>;

export type RefreshResult =
  | { status: "ok"; profile: ZitadelProfile; refreshToken?: string }
  /** ZITADEL refused the sign-in for good. */
  | { status: "ended"; refreshToken?: undefined }
  /** No clear answer: a network problem, an error at ZITADEL, or wrong client settings here. */
  | { status: "unavailable"; refreshToken?: string };

const TIMEOUT_MS = 5_000;

let endpoints: { token: string; userinfo: string } | null = null;

async function discover() {
  if (endpoints) return endpoints;
  const issuer = process.env.AUTH_ZITADEL_ISSUER;
  if (!issuer) throw new Error("AUTH_ZITADEL_ISSUER is not set");
  const res = await fetch(`${issuer.replace(/\/$/, "")}/.well-known/openid-configuration`, {
    signal: AbortSignal.timeout(TIMEOUT_MS),
    cache: "no-store",
  });
  if (!res.ok) throw new Error(`discovery answered ${res.status}`);
  const config = (await res.json()) as Record<string, unknown>;
  if (config.issuer !== issuer) throw new Error("discovery names another issuer");
  endpoints = { token: String(config.token_endpoint), userinfo: String(config.userinfo_endpoint) };
  return endpoints;
}

export async function refreshProfile(refreshToken: string): Promise<RefreshResult> {
  let renewed: string | undefined;
  try {
    const { token, userinfo } = await discover();
    const id = encodeURIComponent(process.env.AUTH_ZITADEL_ID ?? "");
    const secret = encodeURIComponent(process.env.AUTH_ZITADEL_SECRET ?? "");
    const res = await fetch(token, {
      method: "POST",
      headers: { authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString("base64")}` },
      body: new URLSearchParams({ grant_type: "refresh_token", refresh_token: refreshToken }),
      signal: AbortSignal.timeout(TIMEOUT_MS),
      redirect: "error",
      cache: "no-store",
    });
    const reply = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (res.status === 400 && reply.error === "invalid_grant") return { status: "ended" };
    if (!res.ok || typeof reply.access_token !== "string") throw new Error(`token endpoint answered ${res.status}`);
    if (typeof reply.refresh_token === "string") renewed = reply.refresh_token;

    const info = await fetch(userinfo, {
      headers: { authorization: `Bearer ${reply.access_token}` },
      signal: AbortSignal.timeout(TIMEOUT_MS),
      redirect: "error",
      cache: "no-store",
    });
    if (!info.ok) throw new Error(`userinfo answered ${info.status}`);
    return { status: "ok", profile: (await info.json()) as ZitadelProfile, refreshToken: renewed };
  } catch (e) {
    console.error("Role check with ZITADEL failed:", e instanceof Error ? e.message : "unknown error");
    return { status: "unavailable", refreshToken: renewed };
  }
}
