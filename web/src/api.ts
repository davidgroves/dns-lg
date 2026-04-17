import { InteractionRequiredAuthError } from "@azure/msal-browser";
import type { IPublicClientApplication } from "@azure/msal-browser";
import { apiRequest } from "./authConfig";

const base = (import.meta.env.VITE_API_BASE_URL ?? "").replace(/\/$/, "");

export async function apiFetch(
  path: string,
  opts: RequestInit,
  msal?: IPublicClientApplication | null,
): Promise<Response> {
  const headers = new Headers(opts.headers);
  if (!headers.has("Content-Type") && opts.body) {
    headers.set("Content-Type", "application/json");
  }
  if (msal && apiRequest.scopes.length > 0) {
    const acct = msal.getActiveAccount() ?? msal.getAllAccounts()[0];
    if (acct) {
      try {
        const tok = await msal.acquireTokenSilent({ ...apiRequest, account: acct });
        headers.set("Authorization", `Bearer ${tok.accessToken}`);
      } catch (e) {
        if (e instanceof InteractionRequiredAuthError) {
          await msal.acquireTokenRedirect({ ...apiRequest, account: acct });
          return new Response(null, { status: 401 });
        }
        throw e;
      }
    }
  }
  const url = `${base}${path}`;
  return fetch(url, { ...opts, headers });
}
