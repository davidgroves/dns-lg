import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { MsalProvider } from "@azure/msal-react";
import {
  PublicClientApplication,
  EventType,
  type AuthenticationResult,
} from "@azure/msal-browser";
import App from "./App";
import "./styles.css";
import { msalConfig, requireAuth } from "./authConfig";

async function main() {
  const el = document.getElementById("root")!;
  if (!requireAuth) {
    createRoot(el).render(
      <StrictMode>
        <App />
      </StrictMode>,
    );
    return;
  }
  const pca = new PublicClientApplication(msalConfig);
  await pca.initialize();
  const accounts = pca.getAllAccounts();
  if (accounts.length > 0) {
    pca.setActiveAccount(accounts[0]);
  }
  pca.addEventCallback((ev) => {
    if (ev.eventType === EventType.LOGIN_SUCCESS && ev.payload) {
      const p = ev.payload as AuthenticationResult;
      pca.setActiveAccount(p.account);
    }
  });
  createRoot(el).render(
    <StrictMode>
      <MsalProvider instance={pca}>
        <App />
      </MsalProvider>
    </StrictMode>,
  );
}

void main();
