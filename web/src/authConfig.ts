import type { Configuration } from "@azure/msal-browser";

const tenant = import.meta.env.VITE_ENTRA_TENANT_ID ?? "";
const clientId = import.meta.env.VITE_ENTRA_CLIENT_ID ?? "";
const apiScope = import.meta.env.VITE_ENTRA_API_SCOPE ?? "";

export const requireAuth =
  String(import.meta.env.VITE_REQUIRE_AUTH ?? "false").toLowerCase() === "true";

export const msalConfig: Configuration = {
  auth: {
    clientId: clientId || "00000000-0000-0000-0000-000000000000",
    authority: tenant
      ? `https://login.microsoftonline.com/${tenant}`
      : "https://login.microsoftonline.com/common",
    redirectUri: typeof window !== "undefined" ? window.location.origin : "/",
  },
  cache: { cacheLocation: "sessionStorage", storeAuthStateInCookie: false },
};

export const apiRequest = {
  scopes: apiScope ? [apiScope] : [],
};
