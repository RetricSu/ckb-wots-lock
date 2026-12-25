import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { MobileGuardApp } from "./components/MobileGuardApp";
import { ErrorBoundary } from "./components/ErrorBoundary";
import "./styles.css";

function isMobileGuardMode(): boolean {
  if (typeof window === "undefined") return false;
  const params = new URLSearchParams(window.location.search);
  return (
    params.get("mode") === "guard" ||
    window.location.hash.toLowerCase().startsWith("#guard")
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary title="WOOV UI recovered from an unexpected error">
      {isMobileGuardMode() ? <MobileGuardApp /> : <App />}
    </ErrorBoundary>
  </StrictMode>,
);
