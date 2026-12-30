import { readClient, redirectMatches, type AppClient } from "./clients";
import { appBaseUrl } from "./oauth";

export interface ConnectRequest {
  client: AppClient;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  state: string | null;
}

export const CONNECT_PARAMS = [
  "client_id",
  "redirect_uri",
  "response_type",
  "code_challenge",
  "code_challenge_method",
  "state",
  "resource",
] as const;

/**
 * Checks an app's request to connect (OAuth 2.1, PKCE required). Problems are shown to the person and
 * never sent to the return address, which may be the part that is wrong.
 */
export function readConnectRequest(
  params: Record<string, string | string[] | undefined>,
): ConnectRequest | { error: string } {
  const one = (name: string) => {
    const value = params[name];
    return typeof value === "string" ? value : "";
  };
  const client = readClient(one("client_id"));
  if (!client) return { error: "This app isn't registered here. Remove the connector in the app and add it again." };
  const redirectUri = one("redirect_uri");
  if (!redirectMatches(client, redirectUri)) {
    return { error: "The app asked to be sent to an address it didn't register." };
  }
  if (
    one("response_type") !== "code" ||
    one("code_challenge_method") !== "S256" ||
    !/^[\w-]{43}$/.test(one("code_challenge"))
  ) {
    return { error: "The app's request is missing its security check (PKCE)." };
  }
  const resource = one("resource").replace(/\/$/, "");
  if (resource && resource !== `${appBaseUrl()}/api/mcp` && resource !== appBaseUrl()) {
    return { error: "The app asked for access to a different server." };
  }
  return {
    client,
    clientId: one("client_id"),
    redirectUri,
    codeChallenge: one("code_challenge"),
    state: one("state") || null,
  };
}
