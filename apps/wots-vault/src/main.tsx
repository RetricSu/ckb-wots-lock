import { lazy, StrictMode, Suspense, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { invoke } from "@tauri-apps/api/core";
import { MobileGuardApp } from "./components/MobileGuardApp";
import { ErrorBoundary } from "./components/ErrorBoundary";
import "./styles.css";

// Keep the desktop wallet and chain client out of the phone's initial download.
const DesktopApp = lazy(() => import("./App").then(({ App }) => ({ default: App })));

function isMobileGuardQueryMode(): boolean {
  if (typeof window === "undefined") return false;
  const params = new URLSearchParams(window.location.search);
  return (
    params.get("mode") === "guard" ||
    window.location.hash.toLowerCase().startsWith("#guard")
  );
}

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function RootRouter() {
  const [mode, setMode] = useState<"loading" | "mobile" | "desktop">(() => {
    if (isMobileGuardQueryMode()) return "mobile";
    if (isTauriRuntime()) return "loading";
    // Only the development server has a browser preview of the desktop wallet.
    // Opening a production LAN bookmark without its query must still work.
    return import.meta.env.DEV ? "desktop" : "mobile";
  });

  useEffect(() => {
    if (mode !== "loading") return;
    let cancelled = false;
    invoke<{ isNativeMobile?: boolean }>("mobile_guard_runtime_info")
      .then((info) => {
        if (cancelled) return;
        setMode(info?.isNativeMobile ? "mobile" : "desktop");
      })
      .catch(() => {
        if (cancelled) return;
        setMode("desktop");
      });
    return () => {
      cancelled = true;
    };
  }, [mode]);

  if (mode === "mobile") return <MobileGuardApp />;

  const loading = (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "#0d1117",
        color: "#9ca3af",
        fontFamily: "system-ui, -apple-system, sans-serif",
        fontSize: 13,
      }}
    >
      Loading WOOV…
    </div>
  );
  return mode === "loading" ? loading : (
    <Suspense fallback={loading}>
      <DesktopApp />
    </Suspense>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <ErrorBoundary title="WOOV UI recovered from an unexpected error">
      <RootRouter />
    </ErrorBoundary>
  </StrictMode>,
);
