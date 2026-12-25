import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { MobileGuardApp } from "./components/MobileGuardApp";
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
    {isMobileGuardMode() ? <MobileGuardApp /> : <App />}
  </StrictMode>,
);
