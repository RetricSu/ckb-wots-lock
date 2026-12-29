import { useCallback, useEffect, useMemo, useRef, useState, type ChangeEvent, type ReactNode } from "react";
import { invoke } from "@tauri-apps/api/core";
import { GuardScanner, type InputMode } from "./GuardScanner";
import {
  AlertTriangle,
  ArrowLeft,
  ChevronDown,
  CircleHelp,
  CheckCircle2,
  Download,
  FileUp,
  FolderLock,
  Moon,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  ScanLine,
  Sun,
  Upload,
  X,
} from "lucide-react";
import { CopyButton } from "./CopyButton";
import { ErrorBoundary } from "./ErrorBoundary";
import { LOCALE_STORAGE_KEY, TRANSLATIONS, loadInitialLocale, type Locale, type Translations } from "../i18n";
import {
  GUARD_PROTOCOL_VERSION,
  MOBILE_GUARD_STORAGE_QUOTA_BYTES,
  MOBILE_GUARD_STORAGE_WARN_BYTES,
  assemblePhoneShadowBackupEnvelope,
  backupSaltMatches,
  buildApproveQrAuthMessage,
  buildBackupQrAuthMessage,
  buildBurnQrAuthMessage,
  computeGuardCode6,
  computeKeystoreDigestHex,
  computePatchContentHashHex,
  createEmptyMobileGuardState,
  estimateMobileGuardStateBytes,
  formatGuardCode6,
  isBurnReceiptConfirmedOnChain,
  loadMobileGuardState,
  MOBILE_GUARD_STORAGE_KEY,
  parseGuardUri,
  tryCommitMobileGuardState,
  tryPersistMobileGuardState,
  validateImportedMobileGuardState,
  withMobileGuardStateLock,
  verifyQrAuthTagHex,
  type EncryptedEnvelope,
  type MobileGuardState,
  type ParsedGuardUri,
} from "../mobileGuardProtocol";

type ThemeMode = "dark" | "light";

interface IssuedCodeState {
  domain: string;
  code6: string;
  subtitle: string;
  note?: "pairIdempotentNote" | "handoverIdempotentNote";
}

interface NativeSandboxRuntimeInfo {
  isNativeMobile: boolean;
  sandboxBackend: string;
  sandboxDir: string;
  stateFileExists: boolean;
  stateBytes: number;
}

const isTauriSandbox =
  typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

// In-process async mutex for Tauri native sandbox calls (complements Rust Mutex + flock).
let nativeSandboxQueue: Promise<unknown> = Promise.resolve();
function withNativeSandboxLock<T>(fn: () => Promise<T> | T): Promise<T> {
  const run = nativeSandboxQueue.then(() => fn());
  nativeSandboxQueue = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

function normalize0xLower(raw: string): string {
  const t = raw.trim().toLowerCase();
  return t.startsWith("0x") ? t : `0x${t}`;
}

async function computeLanPairBaseTokenHex(
  secretHex: string,
  digestHex: string,
): Promise<string> {
  const msg = `woov-lan-pair-base-v1|${normalize0xLower(secretHex)}|${normalize0xLower(digestHex)}`;
  const digest = await globalThis.crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(msg),
  );
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function isPrivateOrLoopbackHostname(hostname: string): boolean {
  const h = hostname.trim().toLowerCase();
  if (h === "localhost" || h === "127.0.0.1" || h === "::1" || h === "[::1]") {
    return true;
  }
  const parts = h.split(".");
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => Number.parseInt(p, 10));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  if (nums[0] === 10) return true;
  if (nums[0] === 192 && nums[1] === 168) return true;
  if (nums[0] === 172 && nums[1] >= 16 && nums[1] <= 31) return true;
  return false;
}

function isValidHex64(value: string | null | undefined): string | null {
  if (!value) return null;
  const clean = value.trim().toLowerCase();
  return /^[0-9a-f]{64}$/.test(clean) ? clean : null;
}

function parseLanEntryUrl(raw: string): { origin: string; fp: string | null } | null {
  const trimmed = raw.trim();
  if (!/^https:\/\//i.test(trimmed)) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" || !parsed.hostname) return null;
    const fp = isValidHex64(parsed.searchParams.get("fp"));
    return { origin: parsed.origin, fp };
  } catch {
    return null;
  }
}

function isNonEmptyGuardState(s: MobileGuardState): boolean {
  return (
    s.paired ||
    Boolean(s.baseEnvelope) ||
    Object.keys(s.incrementalPatches).length > 0 ||
    Object.keys(s.approvedVaults).length > 0 ||
    Object.keys(s.publicBurnReceipts).length > 0
  );
}

function truncateMiddle(value: string, head = 10, tail = 8): string {
  if (value.length <= head + tail + 3) return value;
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

function formatShannonsAsCkb(shannonsStr: string): string {
  try {
    const val = BigInt(shannonsStr);
    const whole = val / 100_000_000n;
    const frac = (val % 100_000_000n).toString().padStart(8, "0").replace(/0+$/, "");
    return frac ? `${whole.toString()}.${frac} CKB` : `${whole.toString()} CKB`;
  } catch {
    return `${shannonsStr} shannons`;
  }
}

export function MobileGuardApp() {
  const [locale, setLocale] = useState<Locale>(loadInitialLocale);
  const t = TRANSLATIONS[locale];

  const [theme, setTheme] = useState<ThemeMode>(() => {
    try {
      return localStorage.getItem("wots-vault-theme") === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });

  const [guardState, setGuardState] = useState<MobileGuardState>(() =>
    isTauriSandbox ? createEmptyMobileGuardState() : loadMobileGuardState(),
  );
  const [sandboxReady, setSandboxReady] = useState<boolean>(() => !isTauriSandbox);
  const [runtimeInfo, setRuntimeInfo] = useState<NativeSandboxRuntimeInfo | null>(null);
  const [lanEntryUrl, setLanEntryUrl] = useState<string>("");
  const [lanCertFp, setLanCertFp] = useState<string | null>(() => {
    if (typeof window === "undefined") return null;
    return isValidHex64(new URLSearchParams(window.location.search).get("fp"));
  });
  const [inputMode, setInputMode] = useState<InputMode>("home");
  const [pendingScan, setPendingScan] = useState<ParsedGuardUri | null>(null);
  const [scanAuthFailed, setScanAuthFailed] = useState<boolean>(false);
  const [pairAttachedEnv, setPairAttachedEnv] = useState<EncryptedEnvelope | null>(null);
  const [pairVerifiedDigest, setPairVerifiedDigest] = useState<string | null>(null);
  const [pairBaseFetching, setPairBaseFetching] = useState<boolean>(false);
  const [scanSeq, setScanSeq] = useState<number>(0);
  const [issuedCode, setIssuedCode] = useState<IssuedCodeState | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);
  const [storageError, setStorageError] = useState<string | null>(null);
  const [confirmResetOpen, setConfirmResetOpen] = useState<boolean>(false);
  const [pendingImport, setPendingImport] = useState<MobileGuardState | null>(null);
  const mainRef = useRef<HTMLElement>(null);
  const alertRef = useRef<HTMLDivElement>(null);
  const confirmationRef = useRef<HTMLDivElement>(null);
  const screen = issuedCode ? "code" : pendingScan ? "review" : inputMode;

  useEffect(() => {
    // Keep the new step in view even when the previous one ended below the fold.
    window.scrollTo(0, 0);
    if (screen !== "paste") mainRef.current?.focus({ preventScroll: true });
  }, [screen]);

  useEffect(() => {
    if (notice || storageError) alertRef.current?.scrollIntoView({ block: "nearest" });
  }, [notice, storageError]);

  useEffect(() => {
    if (confirmResetOpen || pendingImport) {
      confirmationRef.current?.focus({ preventScroll: true });
      confirmationRef.current?.scrollIntoView({ block: "nearest" });
    }
  }, [confirmResetOpen, pendingImport]);

  const storageUsedBytes = useMemo(() => {
    try {
      return estimateMobileGuardStateBytes(guardState);
    } catch {
      return 0;
    }
  }, [guardState]);
  const isSecureCtx =
    typeof window === "undefined" ||
    (window.isSecureContext && Boolean(globalThis.crypto?.subtle));

  const scanIdRef = useRef<number>(0);
  const guardStateRef = useRef<MobileGuardState>(guardState);
  guardStateRef.current = guardState;
  const pendingScanRef = useRef<ParsedGuardUri | null>(pendingScan);
  pendingScanRef.current = pendingScan;

  const pairDigestOk = Boolean(
    pendingScan?.action === "pair" &&
      pairAttachedEnv &&
      pairVerifiedDigest === pendingScan.payload.keystoreDigestHex.toLowerCase() &&
      pairAttachedEnv.kdf.saltB64 === pendingScan.payload.kdfSaltB64,
  );

  const changeInput = useCallback((mode: InputMode) => {
    scanIdRef.current += 1;
    setPendingScan(null);
    setIssuedCode(null);
    setPairAttachedEnv(null);
    setPairVerifiedDigest(null);
    setNotice(null);
    setConfirmResetOpen(false);
    setPendingImport(null);
    setInputMode(mode);
  }, []);

  const dismissScan = useCallback(() => changeInput("home"), [changeInput]);

  const scannerError = useCallback((text: string) => {
    setInputMode("home");
    setNotice({ kind: "err", text });
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    document.querySelector('meta[name="theme-color"]')?.setAttribute(
      "content", getComputedStyle(document.documentElement).getPropertyValue("--bg").trim(),
    );
    try {
      localStorage.setItem("wots-vault-theme", theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    document.title = t.mobile.title;
    document.documentElement.lang = locale === "zh" ? "zh-CN" : "en";
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      // ignore
    }
  }, [locale]);

  // Native Tauri sandbox boot loader (fail-closed if unreadable/corrupt; auto-migrates legacy localStorage once).
  useEffect(() => {
    if (!isTauriSandbox) return;
    let cancelled = false;
    void (async () => {
      try {
        const info = await invoke<NativeSandboxRuntimeInfo>("mobile_guard_runtime_info");
        if (cancelled) return;
        setRuntimeInfo(info);

        const raw = await invoke<string | null>("mobile_guard_load_state");
        if (cancelled) return;

        if (raw !== null) {
          const parsed: unknown = JSON.parse(raw);
          const validated = validateImportedMobileGuardState(parsed);
          if (!validated.ok) {
            setStorageError(
              locale === "zh"
                ? `原生沙盒状态校验失败（已阻止覆盖）：${validated.error}`
                : `Native sandbox state validation failed (refusing to overwrite): ${validated.error}`,
            );
            setSandboxReady(false);
            return;
          }
          setGuardState(validated.state);
          guardStateRef.current = validated.state;
          setStorageError(null);
          setSandboxReady(true);
          return;
        }

        // Native file does not exist yet: check for legacy localStorage state to auto-migrate.
        let legacyRaw: string | null = null;
        try {
          legacyRaw = localStorage.getItem(MOBILE_GUARD_STORAGE_KEY);
        } catch {
          legacyRaw = null;
        }
        if (legacyRaw) {
          try {
            const legacyParsed: unknown = JSON.parse(legacyRaw);
            const legacyCheck = validateImportedMobileGuardState(legacyParsed);
            if (legacyCheck.ok && isNonEmptyGuardState(legacyCheck.state)) {
              await invoke("mobile_guard_save_state", {
                stateJson: JSON.stringify(legacyCheck.state),
                allowDestructiveReplace: false,
              });
              if (cancelled) return;
              setGuardState(legacyCheck.state);
              guardStateRef.current = legacyCheck.state;
              setNotice({
                kind: "ok",
                text:
                  locale === "zh"
                    ? "已将浏览器 localStorage 中的 Guard 状态自动迁移至原生文件沙盒。"
                    : "Migrated existing browser localStorage Guard state into the native file sandbox.",
              });
              setStorageError(null);
              setSandboxReady(true);
              return;
            }
          } catch (migErr) {
            if (cancelled) return;
            setStorageError(
              locale === "zh"
                ? `迁移旧 localStorage 状态失败：${String(migErr)}`
                : `Failed migrating legacy localStorage state: ${String(migErr)}`,
            );
            setSandboxReady(false);
            return;
          }
        }

        const empty = createEmptyMobileGuardState();
        setGuardState(empty);
        guardStateRef.current = empty;
        setStorageError(null);
        setSandboxReady(true);
      } catch (err) {
        if (cancelled) return;
        setStorageError(
          locale === "zh"
            ? `无法读取原生文件沙盒（已锁定写入以防双签）：${String(err)}`
            : `Failed loading native file sandbox (writes locked to prevent double-signing): ${String(err)}`,
        );
        setSandboxReady(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const readLatestGuardState = useCallback(async (): Promise<MobileGuardState> => {
    if (!isTauriSandbox) {
      return loadMobileGuardState();
    }
    const raw = await invoke<string | null>("mobile_guard_load_state");
    if (raw === null) {
      return createEmptyMobileGuardState();
    }
    const validated = validateImportedMobileGuardState(JSON.parse(raw));
    if (!validated.ok) {
      throw new Error(`Corrupt native guard state: ${validated.error}`);
    }
    return validated.state;
  }, []);

  const acquireGuardLock = useCallback(
    async <T,>(fn: () => Promise<T> | T): Promise<T> => {
      if (isTauriSandbox) {
        return withNativeSandboxLock(fn);
      }
      return withMobileGuardStateLock(fn);
    },
    [],
  );

  // Single writer path for ALL guard-state mutations.
  // In Web mode uses `navigator.locks` + localStorage; in Tauri mode uses native OS file sandbox + flock.
  const commitAtomic = useCallback(
    async (
      mutate: (current: MobileGuardState) =>
        | { next: MobileGuardState }
        | { abortReason: string },
      afterCommit?: (committed: MobileGuardState) => Promise<void> | void,
      options?: { allowDestructiveReplace?: boolean },
    ): Promise<boolean> => {
      if (isTauriSandbox && !sandboxReady) {
        setStorageError(
          locale === "zh"
            ? "原生文件沙盒尚未就绪或加载失败，已拒绝写入。"
            : "Native file sandbox is not ready or failed to load; refusing to write.",
        );
        return false;
      }
      try {
        return await acquireGuardLock(async () => {
          let committed: MobileGuardState;
          if (isTauriSandbox) {
            const current = await readLatestGuardState();
            const decision = mutate(current);
            if ("abortReason" in decision) {
              setGuardState(current);
              const msg = decision.abortReason.startsWith("ABORT:")
                ? decision.abortReason.slice("ABORT:".length)
                : decision.abortReason;
              if (msg) setNotice({ kind: "err", text: msg });
              return false;
            }
            const nextJson = JSON.stringify(decision.next);
            const saveRes = await invoke<{ savedBytes: number }>("mobile_guard_save_state", {
              stateJson: nextJson,
              allowDestructiveReplace: Boolean(options?.allowDestructiveReplace),
            });
            setRuntimeInfo((prev) =>
              prev
                ? { ...prev, stateFileExists: true, stateBytes: saveRes.savedBytes }
                : prev,
            );
            committed = decision.next;
          } else {
            const res = tryCommitMobileGuardState(mutate);
            if (!res.ok) {
              if (res.reason.startsWith("ABORT:")) {
                if (res.current) setGuardState(res.current);
                const msg = res.reason.slice("ABORT:".length);
                if (msg) setNotice({ kind: "err", text: msg });
              } else {
                setStorageError(
                  res.isQuotaExceeded
                    ? t.mobile.storageQuotaFullErr
                    : t.mobile.storageSaveErr(res.reason),
                );
              }
              return false;
            }
            committed = res.state;
            void navigator.storage?.persist?.().catch(() => {});
          }
          setStorageError(null);
          setGuardState(committed);
          guardStateRef.current = committed;
          if (afterCommit) {
            try {
              await afterCommit(committed);
            } catch (err) {
              setNotice({ kind: "err", text: String(err) });
              return false;
            }
          }
          return true;
        });
      } catch (err) {
        setStorageError(t.mobile.storageSaveErr(String(err instanceof Error ? err.message : err)));
        return false;
      }
    },
    [
      acquireGuardLock,
      locale,
      readLatestGuardState,
      sandboxReady,
      t.mobile.storageQuotaFullErr,
      t.mobile.storageSaveErr,
    ],
  );

  // Runs an async critical section inside the exclusive lock (Web Locks in browser, async queue in Tauri).
  const runLocked = useCallback(
    async (task: () => Promise<void> | void): Promise<boolean> => {
      if (isTauriSandbox && !sandboxReady) {
        setStorageError(
          locale === "zh"
            ? "原生文件沙盒尚未就绪或加载失败，已拒绝操作。"
            : "Native file sandbox is not ready or failed to load; refusing operation.",
        );
        return false;
      }
      try {
        return await acquireGuardLock(async () => {
          try {
            await task();
            return true;
          } catch (err) {
            setNotice({ kind: "err", text: String(err) });
            return false;
          }
        });
      } catch (err) {
        setStorageError(
          t.mobile.storageSaveErr(String(err instanceof Error ? err.message : err)),
        );
        return false;
      }
    },
    [acquireGuardLock, locale, sandboxReady, t.mobile.storageSaveErr],
  );

  // Persist helper for use ONLY INSIDE an already-held lock (never nests locks).
  const persistInsideLock = useCallback(
    async (
      next: MobileGuardState,
      allowDestructiveReplace = false,
    ): Promise<boolean> => {
      if (isTauriSandbox) {
        if (!sandboxReady) {
          setStorageError(
            locale === "zh"
              ? "原生文件沙盒尚未就绪，已拒绝写入。"
              : "Native file sandbox is not ready; refusing to write.",
          );
          return false;
        }
        try {
          const saveRes = await invoke<{ savedBytes: number }>("mobile_guard_save_state", {
            stateJson: JSON.stringify(next),
            allowDestructiveReplace,
          });
          setRuntimeInfo((prev) =>
            prev
              ? { ...prev, stateFileExists: true, stateBytes: saveRes.savedBytes }
              : prev,
          );
          setStorageError(null);
          setGuardState(next);
          guardStateRef.current = next;
          return true;
        } catch (err) {
          setStorageError(
            t.mobile.storageSaveErr(String(err instanceof Error ? err.message : err)),
          );
          return false;
        }
      }
      const res = tryPersistMobileGuardState(next);
      if (!res.ok) {
        setStorageError(
          res.isQuotaExceeded
            ? t.mobile.storageQuotaFullErr
            : t.mobile.storageSaveErr(res.error),
        );
        return false;
      }
      setStorageError(null);
      setGuardState(next);
      guardStateRef.current = next;
      void navigator.storage?.persist?.().catch(() => {});
      return true;
    },
    [locale, sandboxReady, t.mobile.storageQuotaFullErr, t.mobile.storageSaveErr],
  );

  // Real-time sync when another browser tab writes guard state on the same origin (Web mode only).
  useEffect(() => {
    if (isTauriSandbox) return;
    const onStorage = (e: StorageEvent) => {
      if (e.key === MOBILE_GUARD_STORAGE_KEY || e.key === null) {
        const next = loadMobileGuardState();
        setGuardState(next);
        guardStateRef.current = next;
      }
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const handleDecodedUri = useCallback(
    async (rawUri: string) => {
      setNotice(null);
      const trimmedRaw = rawUri.trim();
      const parsedLan = parseLanEntryUrl(trimmedRaw);
      if (parsedLan) {
        const url = new URL(trimmedRaw);
        // A generic website QR isn't the desktop's Guard entry code.
        if (
          inputMode !== "paste" &&
          !isPrivateOrLoopbackHostname(url.hostname) &&
          url.searchParams.get("mode") !== "guard" &&
          !url.hash.toLowerCase().startsWith("#guard")
        ) {
          scannerError(t.mobile.invalidLink);
          return;
        }
        setInputMode("home");
        setLanEntryUrl(trimmedRaw);
        if (parsedLan.fp) setLanCertFp(parsedLan.fp);
        setNotice({
          kind: "ok",
          text: t.mobile.lanSaved(parsedLan.origin, Boolean(parsedLan.fp)),
        });
        return;
      }
      if (isTauriSandbox && !sandboxReady) {
        setInputMode("home");
        setNotice({
          kind: "err",
          text:
            locale === "zh"
              ? "原生文件沙盒尚未就绪或读取失败，暂时无法处理二维码。"
              : "Native file sandbox is not ready or failed to load; cannot process QR yet.",
        });
        return;
      }
      scanIdRef.current += 1;
      const myScanId = scanIdRef.current;
      setScanSeq(myScanId);
      try {
        const parsed = await parseGuardUri(trimmedRaw).catch(() => null);
        if (scanIdRef.current !== myScanId) return;
        if (!parsed) {
          setNotice({ kind: "err", text: t.mobile.invalidLink });
          return;
        }
        setIssuedCode(null);
        setScanAuthFailed(false);
        setPairAttachedEnv(null);
        setPairVerifiedDigest(null);
        setPairBaseFetching(false);

        if (parsed.action === "pair" && parsed.payload.inlineEnvelope) {
          const calc = await computeKeystoreDigestHex(parsed.payload.inlineEnvelope);
          if (scanIdRef.current !== myScanId) return;
          if (
            calc.toLowerCase() === parsed.payload.keystoreDigestHex.toLowerCase() &&
            parsed.payload.inlineEnvelope.kdf.saltB64 === parsed.payload.kdfSaltB64
          ) {
            setPairAttachedEnv(parsed.payload.inlineEnvelope);
            setPairVerifiedDigest(parsed.payload.keystoreDigestHex.toLowerCase());
          } else {
            setNotice({ kind: "err", text: t.mobile.pairBaseMismatch });
            return;
          }
        }

        if (parsed.action === "backup") {
          const calcHash = await computePatchContentHashHex(
            parsed.payload.variant,
            parsed.payload.index,
            parsed.payload.lockArgsHex,
            parsed.payload.nonceB64,
            parsed.payload.patchCipherB64,
          );
          if (scanIdRef.current !== myScanId) return;
          if (calcHash.toLowerCase() !== parsed.payload.contentHashHex.toLowerCase()) {
            setNotice({ kind: "err", text: "Corrupted BACKUP QR: patch content hash mismatch" });
            return;
          }
        }

        // Verify full 256-bit HMAC origin tag on active-PC BACKUP / APPROVE / BURN QRs
        // BEFORE auto-displaying any idempotent code or enabling confirmation!
        const latestGuard = await readLatestGuardState();
        if (scanIdRef.current !== myScanId) return;
        if (
          (parsed.action === "backup" ||
            parsed.action === "approve" ||
            parsed.action === "burn") &&
          latestGuard.paired &&
          latestGuard.pairingSecretHex &&
          parsed.payload.deviceId === latestGuard.activeDeviceId
        ) {
          const canonicalMsg =
            parsed.action === "backup"
              ? buildBackupQrAuthMessage(parsed.payload)
              : parsed.action === "approve"
                ? buildApproveQrAuthMessage(parsed.payload)
                : buildBurnQrAuthMessage(parsed.payload);
          const authOk = await verifyQrAuthTagHex(
            latestGuard.pairingSecretHex!,
            canonicalMsg,
            parsed.payload.authTagHex,
          );
          if (scanIdRef.current !== myScanId) return;
          if (!authOk) {
            setScanAuthFailed(true);
            setPendingScan(parsed);
            return;
          }
        }

        setPendingScan(parsed);
        pendingScanRef.current = parsed;

        // Idempotent auto-display of already-persisted codes ALSO runs inside the cross-tab
        // exclusive Web Lock and re-reads localStorage inside the lock. Without Web Locks this
        // fails closed: no code is displayed and a clear storage error is shown instead.
        await runLocked(async () => {
            if (scanIdRef.current !== myScanId) return;
            if (
              parsed.action !== "pair" &&
              parsed.action !== "handover" &&
              parsed.action !== "approve" &&
              parsed.action !== "backup"
            ) {
              return;
            }
            const fresh = await readLatestGuardState();
            if (!fresh.paired || !fresh.pairingSecretHex) {
              return;
            }

            // PAIR page-refresh / modal-close recovery: if this phone already completed THIS
            // exact PAIR session (same active deviceId AND same pairing secret), re-show the
            // same 6-digit PAIR code immediately inside the Web Lock without forcing the user
            // to fetch/attach the base .woov again.
            if (parsed.action === "pair") {
              const p = parsed.payload;
              if (
                fresh.activeDeviceId === p.deviceId &&
                fresh.pairingSecretHex.toLowerCase() === p.pairingSecretHex.toLowerCase()
              ) {
                const code6 = await computeGuardCode6(
                  fresh.pairingSecretHex,
                  "PAIR",
                  p.deviceId,
                  "pair",
                  p.keystoreDigestHex.toLowerCase(),
                );
                if (scanIdRef.current !== myScanId) return;
                setIssuedCode({
                  domain: "PAIR",
                  code6,
                  subtitle: `${p.deviceName} · v${fresh.revision}`,
                  note: "pairIdempotentNote",
                });
              }
              return;
            }

            // HANDOVER two-phase recovery: phone commits new active binding BEFORE user types
            // the 6-digit code on new PC. If phone tab reloads or user re-scans the same HANDOVER
            // QR before entering it on PC, do NOT block with `samePcBlock` / `staleBlock` —
            // re-show the exact same HANDOVER code from the already-persisted secret.
            if (parsed.action === "handover") {
              const p = parsed.payload;
              if (
                fresh.activeDeviceId === p.newDeviceId &&
                fresh.pairingSecretHex.toLowerCase() === p.newPairingSecretHex.toLowerCase()
              ) {
                const code6 = await computeGuardCode6(
                  p.newPairingSecretHex,
                  "HANDOVER",
                  p.newDeviceId,
                  "handover",
                  p.keystoreDigestHex.toLowerCase(),
                );
                if (scanIdRef.current !== myScanId) return;
                setIssuedCode({
                  domain: "HANDOVER",
                  code6,
                  subtitle: `${p.newDeviceName} · v${fresh.revision}`,
                  note: "handoverIdempotentNote",
                });
              }
              return;
            }

            if (fresh.activeDeviceId !== parsed.payload.deviceId) {
              return;
            }
            // Verify HMAC INSIDE the lock with the same `fresh.pairingSecretHex` used for code6.
            const canonicalMsg =
              parsed.action === "approve"
                ? buildApproveQrAuthMessage(parsed.payload)
                : buildBackupQrAuthMessage(parsed.payload);
            const authOk = await verifyQrAuthTagHex(
              fresh.pairingSecretHex,
              canonicalMsg,
              parsed.payload.authTagHex,
            );
            if (scanIdRef.current !== myScanId || !authOk) return;

            if (parsed.action === "approve") {
              const key = parsed.payload.lockArgsHex.toLowerCase();
              const prev = fresh.approvedVaults[key];
              if (
                prev &&
                prev.sighashDigestHex.toLowerCase() === parsed.payload.sighashDigestHex.toLowerCase()
              ) {
                const code6 = await computeGuardCode6(
                  fresh.pairingSecretHex,
                  "APPROVE",
                  parsed.payload.deviceId,
                  key,
                  parsed.payload.sighashDigestHex.toLowerCase(),
                );
                if (scanIdRef.current !== myScanId) return;
                setIssuedCode({
                  domain: "APPROVE",
                  code6,
                  subtitle: `#${parsed.payload.index}`,
                });
              }
              return;
            }

            if (
              parsed.action === "backup" &&
              backupSaltMatches(fresh.kdfSaltB64, parsed.payload)
            ) {
              const key = parsed.payload.lockArgsHex.toLowerCase();
              const prevPatch = fresh.incrementalPatches[key];
              const otherSlotConflict = Object.values(fresh.incrementalPatches).some(
                (other) =>
                  other.variant === parsed.payload.variant &&
                  other.index === parsed.payload.index &&
                  other.lockArgsHex.toLowerCase() !== key,
              );
              if (
                !otherSlotConflict &&
                prevPatch &&
                prevPatch.variant === parsed.payload.variant &&
                prevPatch.index === parsed.payload.index &&
                prevPatch.contentHashHex.toLowerCase() === parsed.payload.contentHashHex.toLowerCase()
              ) {
                const code6 = await computeGuardCode6(
                  fresh.pairingSecretHex,
                  "BACKUP",
                  parsed.payload.deviceId,
                  key,
                  parsed.payload.contentHashHex.toLowerCase(),
                );
                if (scanIdRef.current !== myScanId) return;
                setIssuedCode({
                  domain: "BACKUP",
                  code6,
                  subtitle: `#${parsed.payload.index}`,
                });
              }
            }
        });

      } catch (err) {
        if (scanIdRef.current === myScanId) {
          setNotice({ kind: "err", text: String(err) });
        }
      } finally {
        if (scanIdRef.current === myScanId) {
          setInputMode(current => current === "camera" ? "home" : current);
        }
      }
    },
    [
      inputMode,
      scannerError,
      t.mobile.invalidLink,
      t.mobile.lanSaved,
      locale,
      readLatestGuardState,
      runLocked,
      sandboxReady,
      t.mobile.pairBaseMismatch,
    ],
  );

  const applyVerifiedPairBase = async (
    parsed: EncryptedEnvelope,
    curScan: ParsedGuardUri,
    myScanId: number,
  ) => {
    if (curScan.action !== "pair") return;
    if (
      !parsed ||
      typeof parsed !== "object" ||
      !parsed.kdf?.saltB64 ||
      typeof parsed.nonceB64 !== "string" ||
      typeof parsed.ciphertextB64 !== "string"
    ) {
      throw new Error("Invalid .woov base envelope shape");
    }
    const expectedDigest = curScan.payload.keystoreDigestHex.toLowerCase();
    const expectedSalt = curScan.payload.kdfSaltB64;
    const calc = await computeKeystoreDigestHex(parsed);
    // Ignore stale result if user rescanned another QR meanwhile.
    if (scanIdRef.current !== myScanId || pendingScanRef.current !== curScan) return;
    const saltOk = !expectedSalt || parsed.kdf.saltB64 === expectedSalt;
    const matched = saltOk && calc.toLowerCase() === expectedDigest;
    setPairAttachedEnv(matched ? parsed : null);
    setPairVerifiedDigest(matched ? expectedDigest : null);
    if (!matched) {
      setNotice({ kind: "err", text: t.mobile.pairBaseMismatch });
    } else {
      setNotice(null);
    }
  };

  const handleAttachBaseEnvelopeForPair = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    const curScan = pendingScanRef.current;
    if (!file || curScan?.action !== "pair") return;
    const myScanId = scanIdRef.current;
    try {
      const parsed = JSON.parse(await file.text()) as EncryptedEnvelope;
      await applyVerifiedPairBase(parsed, curScan, myScanId);
    } catch (err) {
      if (scanIdRef.current !== myScanId) return;
      setNotice({ kind: "err", text: String(err) });
    }
  };

  const handleFetchPairBaseFromLan = async () => {
    const curScan = pendingScanRef.current;
    if (!curScan || curScan.action !== "pair") return;
    const myScanId = scanIdRef.current;
    setPairBaseFetching(true);
    setNotice(null);
    const controller = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, 12_000);
    try {
      const tokenHex = await computeLanPairBaseTokenHex(
        curScan.payload.pairingSecretHex,
        curScan.payload.keystoreDigestHex,
      );
      const parsedEntry = lanEntryUrl.trim() ? parseLanEntryUrl(lanEntryUrl) : null;

      if (isTauriSandbox) {
        if (!parsedEntry) {
          setNotice({
            kind: "err",
            text:
              locale === "zh"
                ? "请先扫描或粘贴电脑端的 LAN 入口 URL（https://<LAN_IP>:<端口>/?mode=guard&fp=...），或手动选择 .woov 文件。"
                : "Please scan or paste your PC's LAN Entry URL (https://<LAN_IP>:<port>/?mode=guard&fp=...) first, or attach the .woov file manually.",
          });
          return;
        }
        const expectedFp = parsedEntry.fp ?? lanCertFp ?? null;
        const jsonStr = await invoke<string>("mobile_guard_fetch_lan_pair_base", {
          url: parsedEntry.origin,
          tokenHex,
          expectedCertSha256: expectedFp,
          expectedKdfSaltB64: curScan.payload.kdfSaltB64,
          expectedKeystoreDigestHex: curScan.payload.keystoreDigestHex,
        });
        if (scanIdRef.current !== myScanId) return;
        const parsed = JSON.parse(jsonStr) as EncryptedEnvelope;
        await applyVerifiedPairBase(parsed, curScan, myScanId);
        return;
      }

      let fetchUrl: string;
      if (parsedEntry) {
        fetchUrl = `${parsedEntry.origin}/guard-pair-base.json?token=${tokenHex}`;
      } else if (
        typeof window !== "undefined" &&
        !isPrivateOrLoopbackHostname(window.location.hostname)
      ) {
        setNotice({
          kind: "err",
          text:
            locale === "zh"
              ? "当前为公网托管页面，无法直接访问局域网电脑。请填写电脑的 https://<LAN_IP>:<端口> 地址，或手动上传 .woov 文件。"
              : "This page is hosted on an external origin and cannot fetch from your PC directly. Enter your PC's https://<LAN_IP>:<port> URL or attach the .woov file manually.",
        });
        return;
      } else {
        fetchUrl = `/guard-pair-base.json?token=${tokenHex}`;
      }

      const res = await fetch(fetchUrl, {
        cache: "no-store",
        signal: controller.signal,
      });
      if (res.status === 403) {
        throw new Error("INVALID_PAIR_TOKEN");
      }
      if (res.status === 404) {
        throw new Error("NO_ACTIVE_PAIR_SESSION");
      }
      const contentType = res.headers.get("content-type") ?? "";
      if (!res.ok || !contentType.includes("application/json")) {
        throw new Error(`fetch failed: ${res.status}`);
      }
      const parsed = (await res.json()) as EncryptedEnvelope;
      await applyVerifiedPairBase(parsed, curScan, myScanId);
    } catch (err) {
      if (scanIdRef.current !== myScanId) return;
      const msg = String(err instanceof Error ? err.message : err);
      if (timedOut || (err instanceof Error && err.name === "AbortError")) {
        setNotice({ kind: "err", text: t.mobile.fetchBaseTimeoutErr });
      } else if (msg.includes("INVALID_PAIR_TOKEN")) {
        setNotice({
          kind: "err",
          text:
            locale === "zh"
              ? "配对令牌无效或已过期 (403)。请重新扫描电脑上最新的 PAIR 二维码。"
              : "Pairing token rejected by PC (403 Forbidden). Re-scan the latest PAIR QR from your PC.",
        });
      } else if (msg.includes("NO_ACTIVE_PAIR_SESSION")) {
        setNotice({ kind: "err", text: t.mobile.fetchBaseNoSessionErr });
      } else if (isTauriSandbox) {
        setNotice({ kind: "err", text: msg });
      } else if (!msg.includes("Invalid .woov")) {
        setNotice({ kind: "err", text: t.mobile.fetchBaseFromPcFailed });
      } else {
        setNotice({ kind: "err", text: msg });
      }
    } finally {
      clearTimeout(timer);
      if (scanIdRef.current === myScanId) setPairBaseFetching(false);
    }
  };

  const handleAttachBaseEnvelopeStandalone = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text()) as EncryptedEnvelope;
      if (parsed.format !== "woov-keystore" || !parsed.kdf?.saltB64) {
        throw new Error("Invalid .woov file format");
      }
      const ok = await commitAtomic((cur) => {
        // Never mix a different-salt base envelope with existing patches/receipts: all patch
        // and tombstone AEAD keys derive from keystore KDF salt, so mixing salts makes the
        // entire exported shadow .woov unrecoverable on PC.
        if (cur.kdfSaltB64 !== null && parsed.kdf.saltB64 !== cur.kdfSaltB64) {
          return { abortReason: "ABORT:" + t.mobile.blockSaltMismatchDesc };
        }
        return {
          next: {
            ...cur,
            baseEnvelope: parsed,
            kdfSaltB64: cur.kdfSaltB64 ?? parsed.kdf.saltB64,
            updatedAtUnix: Math.floor(Date.now() / 1000),
          },
        };
      });
      if (!ok) return;
      setNotice({ kind: "ok", text: t.mobile.baseAttachedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    }
  };

  const handleReissuePairCode = async () => {
    if (pendingScan?.action !== "pair") return;
    const p = pendingScan.payload;
    const myScanId = scanIdRef.current;
    await runLocked(async () => {
      if (scanIdRef.current !== myScanId) return;
      const cur = await readLatestGuardState();
      if (
        !cur.paired ||
        cur.activeDeviceId !== p.deviceId ||
        cur.pairingSecretHex?.toLowerCase() !== p.pairingSecretHex.toLowerCase()
      ) {
        setGuardState(cur);
        setNotice({ kind: "err", text: t.mobile.pairStateChangedRetryErr });
        return;
      }
      const code6 = await computeGuardCode6(
        p.pairingSecretHex,
        "PAIR",
        p.deviceId,
        "pair",
        p.keystoreDigestHex.toLowerCase(),
      );
      if (scanIdRef.current !== myScanId) return;
      setIssuedCode({
        domain: "PAIR",
        code6,
        subtitle: `${p.deviceName} · v${cur.revision}`,
        note: "pairIdempotentNote",
      });
    });
  };

  const handleConfirmPair = async () => {
    if (pendingScan?.action !== "pair") return;
    const p = pendingScan.payload;
    const attachedEnv = pairAttachedEnv;
    if (!attachedEnv || !pairDigestOk) {
      setNotice({ kind: "err", text: t.mobile.pairNeedBase });
      return;
    }
    const myScanId = scanIdRef.current;
    await runLocked(async () => {
      if (scanIdRef.current !== myScanId) return;
      const cur = await readLatestGuardState();
      const calcDigest = await computeKeystoreDigestHex(attachedEnv);
      if (scanIdRef.current !== myScanId) return;
      if (
        calcDigest.toLowerCase() !== p.keystoreDigestHex.toLowerCase() ||
        attachedEnv.kdf.saltB64 !== p.kdfSaltB64
      ) {
        setNotice({ kind: "err", text: t.mobile.pairBaseMismatch });
        return;
      }
      if (
        cur.paired &&
        cur.activeDeviceId === p.deviceId &&
        cur.pairingSecretHex?.toLowerCase() === p.pairingSecretHex.toLowerCase()
      ) {
        // Exact-same PAIR session already persisted: idempotently re-show its code.
        const code6 = await computeGuardCode6(
          p.pairingSecretHex,
          "PAIR",
          p.deviceId,
          "pair",
          p.keystoreDigestHex.toLowerCase(),
        );
        if (scanIdRef.current !== myScanId) return;
        setIssuedCode({
          domain: "PAIR",
          code6,
          subtitle: `${p.deviceName} · v${cur.revision}`,
          note: "pairIdempotentNote",
        });
        return;
      }
      if (cur.paired && cur.activeDeviceId && p.deviceId !== cur.activeDeviceId) {
        setGuardState(cur);
        const boundLabel = cur.activeDeviceName || truncateMiddle(cur.activeDeviceId, 10, 6);
        setNotice({
          kind: "err",
          text:
            locale === "zh"
              ? `此 Guard 已绑定至另一台电脑（${boundLabel}）。为防止丢失防双签历史（approvedVaults），请使用 HANDOVER（设备交接）或先执行“重置 Guard”。`
              : `This Guard is already paired to another PC (${boundLabel}). To avoid orphaning anti-double-sign history (approvedVaults), use HANDOVER or Reset Guard first.`,
        });
        return;
      }
      if (cur.paired && p.rev < cur.revision) {
        setGuardState(cur);
        setNotice({ kind: "err", text: t.mobile.pairStateChangedRetryErr });
        return;
      }
      const sameSalt = cur.kdfSaltB64 === p.kdfSaltB64;
      const next: MobileGuardState = {
        ...cur,
        version: 1,
        paired: true,
        activeDeviceId: p.deviceId,
        activeDeviceName: p.deviceName,
        pairingSecretHex: p.pairingSecretHex,
        revision: Math.max(cur.revision, p.rev),
        kdfSaltB64: p.kdfSaltB64,
        baseEnvelope: attachedEnv,
        incrementalPatches: sameSalt ? cur.incrementalPatches : {},
        everPatchedLockArgs: sameSalt ? (cur.everPatchedLockArgs ?? {}) : {},
        approvedVaults: cur.approvedVaults,
        publicBurnReceipts: sameSalt ? cur.publicBurnReceipts : {},
        unsavedChanges: cur.unsavedChanges + 1,
        lastSavedAtUnix: cur.lastSavedAtUnix,
        updatedAtUnix: Math.floor(Date.now() / 1000),
      };
      if (!(await persistInsideLock(next))) return;
      const code6 = await computeGuardCode6(
        p.pairingSecretHex,
        "PAIR",
        p.deviceId,
        "pair",
        p.keystoreDigestHex,
      );
      if (scanIdRef.current !== myScanId) return;
      setIssuedCode({
        domain: "PAIR",
        code6,
        subtitle: `${p.deviceName} · v${next.revision}`,
      });
    });
  };

  const handleConfirmBackup = async () => {
    if (pendingScan?.action !== "backup") return;
    const p = pendingScan.payload;
    if (scanAuthFailed) return;
    const myScanId = scanIdRef.current;
    const key = p.lockArgsHex.toLowerCase();

    // HMAC verification, binding checks, persistence and code6 computation ALL happen inside
    // ONE exclusive Web Lock using the SAME `cur.pairingSecretHex` — a concurrent re-pair from
    // another tab (same deviceId but rotated secret & salt) can never slip in between.
    await runLocked(async () => {
      if (scanIdRef.current !== myScanId) return;
      const cur = await readLatestGuardState();
      if (!cur.paired || !cur.pairingSecretHex || cur.activeDeviceId !== p.deviceId) {
        setGuardState(cur);
        return;
      }
      const authOk = await verifyQrAuthTagHex(
        cur.pairingSecretHex,
        buildBackupQrAuthMessage(p),
        p.authTagHex,
      );
      if (scanIdRef.current !== myScanId) return;
      if (!authOk) {
        setScanAuthFailed(true);
        return;
      }
      if (cur.kdfSaltB64 !== null && !backupSaltMatches(cur.kdfSaltB64, p)) {
        setGuardState(cur);
        return;
      }

      const existing = cur.incrementalPatches[key];
      const sameKeyConflict = Boolean(
        existing &&
          (existing.contentHashHex.toLowerCase() !== p.contentHashHex.toLowerCase() ||
            existing.variant !== p.variant ||
            existing.index !== p.index),
      );
      const otherSlotConflict = Object.values(cur.incrementalPatches).some(
        (other) =>
          other.variant === p.variant &&
          other.index === p.index &&
          other.lockArgsHex.toLowerCase() !== key,
      );
      if (sameKeyConflict || otherSlotConflict) {
        setGuardState(cur);
        return;
      }

      const patchEntry = {
        variant: p.variant,
        index: p.index,
        lockArgsHex: key,
        createdAtUnix: p.createdAtUnix,
        nonceB64: p.nonceB64,
        patchCipherB64: p.patchCipherB64,
        contentHashHex: p.contentHashHex.toLowerCase(),
      };
      const next: MobileGuardState = {
        ...cur,
        revision: Math.max(cur.revision, p.rev),
        incrementalPatches: {
          ...cur.incrementalPatches,
          [key]: patchEntry,
        },
        everPatchedLockArgs: {
          ...(cur.everPatchedLockArgs ?? {}),
          [key]: true,
        },
        unsavedChanges: existing ? cur.unsavedChanges : cur.unsavedChanges + 1,
        updatedAtUnix: Math.floor(Date.now() / 1000),
      };
      if (!(await persistInsideLock(next))) return;
      const code6 = await computeGuardCode6(
        cur.pairingSecretHex!,
        "BACKUP",
        p.deviceId,
        key,
        p.contentHashHex.toLowerCase(),
      );
      if (scanIdRef.current !== myScanId) return;
      setIssuedCode({
        domain: "BACKUP",
        code6,
        subtitle: `#${p.index} (${p.variant})`,
      });
    });
  };

  const handleConfirmApprove = async () => {
    if (pendingScan?.action !== "approve" || scanAuthFailed) return;
    const p = pendingScan.payload;
    const key = p.lockArgsHex.toLowerCase();
    const digestLower = p.sighashDigestHex.toLowerCase();
    const myScanId = scanIdRef.current;

    await runLocked(async () => {
      if (scanIdRef.current !== myScanId) return;
      const cur = await readLatestGuardState();
      if (!cur.paired || !cur.pairingSecretHex || cur.activeDeviceId !== p.deviceId) {
        setGuardState(cur);
        return;
      }
      const authOk = await verifyQrAuthTagHex(
        cur.pairingSecretHex,
        buildApproveQrAuthMessage(p),
        p.authTagHex,
      );
      if (scanIdRef.current !== myScanId) return;
      if (!authOk) {
        setScanAuthFailed(true);
        return;
      }
      const existing = cur.approvedVaults[key];
      if (existing && existing.sighashDigestHex.toLowerCase() !== digestLower) {
        setGuardState(cur); // red double-sign card renders from current persisted approvals
        return;
      }

      const next: MobileGuardState = {
        ...cur,
        revision: Math.max(cur.revision, p.rev),
        approvedVaults: {
          ...cur.approvedVaults,
          [key]: existing ?? {
            sighashDigestHex: digestLower,
            approvedAtUnix: Math.floor(Date.now() / 1000),
            destination: p.destination,
            amountShannons: p.amountShannons,
            feeShannons: p.feeShannons,
            variant: p.variant,
            index: p.index,
            sighashMode: p.sighashMode,
          },
        },
        updatedAtUnix: Math.floor(Date.now() / 1000),
      };
      // Persist approvedVaults BEFORE computing/showing code6 — all inside one lock & binding.
      if (!(await persistInsideLock(next))) return;
      const code6 = await computeGuardCode6(
        cur.pairingSecretHex!,
        "APPROVE",
        p.deviceId,
        key,
        digestLower,
      );
      if (scanIdRef.current !== myScanId) return;
      setIssuedCode({
        domain: "APPROVE",
        code6,
        subtitle: `#${p.index} · ${formatShannonsAsCkb(p.amountShannons)}`,
      });
    });
  };

  const handleConfirmBurn = async () => {
    if (pendingScan?.action !== "burn" || scanAuthFailed) return;
    const p = pendingScan.payload;
    if (!isBurnReceiptConfirmedOnChain(p)) return;
    const myScanId = scanIdRef.current;
    const key = p.lockArgsHex.toLowerCase();

    await runLocked(async () => {
      if (scanIdRef.current !== myScanId) return;
      const cur = await readLatestGuardState();
      if (!cur.paired || !cur.pairingSecretHex || cur.activeDeviceId !== p.deviceId) {
        setGuardState(cur);
        return;
      }
      const authOk = await verifyQrAuthTagHex(
        cur.pairingSecretHex,
        buildBurnQrAuthMessage(p),
        p.authTagHex,
      );
      if (scanIdRef.current !== myScanId) return;
      if (!authOk) {
        setScanAuthFailed(true);
        return;
      }

      const now = Math.floor(Date.now() / 1000);
      const receiptEntry =
        p.v === GUARD_PROTOCOL_VERSION
          ? {
              variant: p.variant,
              index: p.index,
              lockArgsHex: key,
              createdAtUnix: p.createdAtUnix ?? now,
              ...(p.tombstoneNonceB64 ? { tombstoneNonceB64: p.tombstoneNonceB64 } : {}),
              ...(p.tombstoneCipherB64 ? { tombstoneCipherB64: p.tombstoneCipherB64 } : {}),
              burnRecord: {
                index: p.index,
                messageDigestHex: p.burnRecord.txHash.toLowerCase(),
                txHash: p.burnRecord.txHash.toLowerCase(),
                destination: p.burnRecord.destination || "",
                cycles: null,
                witnessBytes: p.burnRecord.witnessBytes,
                signedAtUnix: p.burnRecord.signedAtUnix || now,
                variant: p.variant,
                sighashMode: p.burnRecord.sighashMode,
                witnessLockHex: null,
                ctr: null,
                bumpCount: 0,
                lastFeeShannons: null,
                partialInputs: [],
                partialOutputShannons: null,
                burnSyncedToGuard: true,
                lifecycle: "guard_burn_archived" as const,
                broadcastCompleted: true,
              },
            }
          : {
              variant: p.variant,
              index: p.index,
              lockArgsHex: key,
              ...(p.pkRootHex ? { pkRootHex: p.pkRootHex } : {}),
              ...(p.pubSeedHex ? { pubSeedHex: p.pubSeedHex } : {}),
              ...(p.randomizerHex ? { randomizerHex: p.randomizerHex } : {}),
              ...(p.createdAtUnix != null ? { createdAtUnix: p.createdAtUnix } : {}),
              ...(p.tombstoneNonceB64 ? { tombstoneNonceB64: p.tombstoneNonceB64 } : {}),
              ...(p.tombstoneCipherB64 ? { tombstoneCipherB64: p.tombstoneCipherB64 } : {}),
              burnRecord: {
                ...p.burnRecord,
                burnSyncedToGuard: true,
                lifecycle: "guard_burn_archived" as const,
                broadcastCompleted: true,
              },
            };

      const nextPatches = { ...cur.incrementalPatches };
      delete nextPatches[key];
      const next: MobileGuardState = {
        ...cur,
        revision: Math.max(cur.revision, p.rev),
        incrementalPatches: nextPatches,
        publicBurnReceipts: {
          ...cur.publicBurnReceipts,
          [key]: receiptEntry,
        },
        unsavedChanges: cur.unsavedChanges + 1,
        updatedAtUnix: now,
      };
      if (!(await persistInsideLock(next))) return;
      const code6 = await computeGuardCode6(
        cur.pairingSecretHex!,
        "BURN",
        p.deviceId,
        key,
        p.burnRecord.txHash.toLowerCase(),
      );
      if (scanIdRef.current !== myScanId) return;
      setIssuedCode({
        domain: "BURN",
        code6,
        subtitle: `#${p.index}`,
      });
    });
  };

  const MAX_HANDOVER_REV_JUMP = 10_000;

  const handleReissueHandoverCode = async () => {
    if (pendingScan?.action !== "handover") return;
    const p = pendingScan.payload;
    const myScanId = scanIdRef.current;
    await runLocked(async () => {
      if (scanIdRef.current !== myScanId) return;
      const cur = await readLatestGuardState();
      if (
        !cur.paired ||
        cur.activeDeviceId !== p.newDeviceId ||
        cur.pairingSecretHex?.toLowerCase() !== p.newPairingSecretHex.toLowerCase()
      ) {
        setGuardState(cur);
        setNotice({ kind: "err", text: t.mobile.handoverStateChangedRetryErr });
        return;
      }
      const code6 = await computeGuardCode6(
        p.newPairingSecretHex,
        "HANDOVER",
        p.newDeviceId,
        "handover",
        p.keystoreDigestHex.toLowerCase(),
      );
      if (scanIdRef.current !== myScanId) return;
      setIssuedCode({
        domain: "HANDOVER",
        code6,
        subtitle: `${p.newDeviceName} · v${cur.revision}`,
        note: "handoverIdempotentNote",
      });
    });
  };

  const handleConfirmHandover = async () => {
    if (pendingScan?.action !== "handover") return;
    const p = pendingScan.payload;
    const myScanId = scanIdRef.current;
    await commitAtomic(
      (cur) => {
        if (
          !cur.paired ||
          !cur.activeDeviceId ||
          !cur.pairingSecretHex ||
          !cur.kdfSaltB64 ||
          p.newDeviceId === cur.activeDeviceId ||
          p.kdfSaltB64 !== cur.kdfSaltB64 ||
          !Number.isSafeInteger(p.rev) ||
          p.rev < cur.revision ||
          p.rev - cur.revision > MAX_HANDOVER_REV_JUMP ||
          p.rev + 1 >= Number.MAX_SAFE_INTEGER
        ) {
          return { abortReason: "ABORT:" + t.mobile.handoverStateChangedRetryErr };
        }
        return {
          next: {
            ...cur,
            paired: true,
            activeDeviceId: p.newDeviceId,
            activeDeviceName: p.newDeviceName,
            pairingSecretHex: p.newPairingSecretHex,
            revision: Math.max(cur.revision, p.rev) + 1,
            kdfSaltB64: cur.kdfSaltB64,
            previousBinding: {
              activeDeviceId: cur.activeDeviceId,
              activeDeviceName: cur.activeDeviceName,
              pairingSecretHex: cur.pairingSecretHex,
              revision: cur.revision,
              kdfSaltB64: cur.kdfSaltB64,
            },
            updatedAtUnix: Math.floor(Date.now() / 1000),
          },
        };
      },
      async (committed) => {
        const code6 = await computeGuardCode6(
          p.newPairingSecretHex,
          "HANDOVER",
          p.newDeviceId,
          "handover",
          p.keystoreDigestHex.toLowerCase(),
        );
        if (scanIdRef.current !== myScanId) return;
        setIssuedCode({
          domain: "HANDOVER",
          code6,
          subtitle: `${p.newDeviceName} · v${committed.revision}`,
        });
      },
    );
  };

  const handleUndoHandover = async () => {
    await commitAtomic(
      (cur) => {
        const prev = cur.previousBinding;
        if (!prev) return { abortReason: "ABORT:" };
        return {
          next: {
            ...cur,
            paired: true,
            activeDeviceId: prev.activeDeviceId,
            activeDeviceName: prev.activeDeviceName,
            pairingSecretHex: prev.pairingSecretHex,
            kdfSaltB64: prev.kdfSaltB64,
            // Restore the exact revision belonging to the saved previous binding tuple so the
            // original PC's PAIR / HANDOVER (same revision) passes the stale check.
            revision: prev.revision,
            previousBinding: null,
            updatedAtUnix: Math.floor(Date.now() / 1000),
          },
        };
      },
      async () => {
        dismissScan();
      },
      { allowDestructiveReplace: true },
    );
  };

  const handleSaveShadowBackup = async () => {
    const now = Math.floor(Date.now() / 1000);
    await commitAtomic(
      // Only update save markers on fresh persisted state — never overwrite concurrent
      // approvedVaults, patches or receipts from another tab with a stale snapshot!
      (cur) => ({
        next: {
          ...cur,
          unsavedChanges: 0,
          lastSavedAtUnix: now,
          updatedAtUnix: now,
        },
      }),
      async (committed) => {
        const assembled = assemblePhoneShadowBackupEnvelope(committed);
        const filename = `woov-shadow-rev${committed.revision}-${new Date().toISOString().slice(0, 10)}.woov`;
        const content = JSON.stringify(assembled, null, 2);
        let nativeSavedPath: string | null = null;
        if (isTauriSandbox) {
          nativeSavedPath = await invoke<string>("mobile_guard_export_snapshot", {
            fileName: filename,
            content,
          });
        }
        const blob = new Blob([content], {
          type: "application/json",
        });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        setNotice({
          kind: "ok",
          text: nativeSavedPath
            ? `${t.mobile.savedShadowOk(filename)} (${nativeSavedPath})`
            : t.mobile.savedShadowOk(filename),
        });
      },
    );
  };

  const handleExportGuardState = () => {
    const filename = `woov-guard-state-rev${guardState.revision}.json`;
    const content = JSON.stringify(guardState, null, 2);
    const blob = new Blob([content], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    if (isTauriSandbox) {
      void invoke<string>("mobile_guard_export_snapshot", {
        fileName: filename,
        content,
      })
        .then((nativePath) => {
          setNotice({ kind: "ok", text: `${t.mobile.stateExportedOk} (${nativePath})` });
        })
        .catch((err) => {
          setNotice({ kind: "err", text: String(err) });
        });
      return;
    }
    setNotice({ kind: "ok", text: t.mobile.stateExportedOk });
  };

  const applyImportedState = async (state: MobileGuardState) => {
    const ok = await commitAtomic(() => ({ next: state }), undefined, {
      allowDestructiveReplace: true,
    });
    if (!ok) return;
    setPendingImport(null);
    dismissScan();
    setNotice({ kind: "ok", text: t.mobile.stateImportedOk });
  };

  const handleImportGuardState = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const rawJson: unknown = JSON.parse(await file.text());
      const v = validateImportedMobileGuardState(rawJson);
      if (!v.ok) {
        setNotice({ kind: "err", text: t.mobile.importGuardInvalidErr(v.error) });
        return;
      }
      if (isNonEmptyGuardState(guardState)) {
        setConfirmResetOpen(false);
        setPendingImport(v.state);
        return;
      }
      await applyImportedState(v.state);
    } catch (err) {
      setNotice({
        kind: "err",
        text: t.mobile.importGuardInvalidErr(String(err instanceof Error ? err.message : err)),
      });
    }
  };

  const handleResetGuard = async () => {
    const ok = await commitAtomic(
      () => ({
        next: createEmptyMobileGuardState(),
      }),
      undefined,
      { allowDestructiveReplace: true },
    );
    if (!ok) return;
    setConfirmResetOpen(false);
    setPendingImport(null);
    dismissScan();
    setNotice({ kind: "ok", text: t.mobile.guardResetOk });
  };

  const pairSource = pendingScan?.action === "pair" && !pairDigestOk && (
    <div className="mg-base-needed-box">
      <span>{t.mobile.pairNeedBase}</span>
      {(isTauriSandbox ||
        (typeof window !== "undefined" &&
          !isPrivateOrLoopbackHostname(window.location.hostname))) && (
        <div className="mg-lan-url">
          <label htmlFor="mg-lan-url">{t.mobile.lanUrlLabel}</label>
          <input
            id="mg-lan-url"
            type="url"
            autoCapitalize="none"
            spellCheck={false}
            className="ok-input"
            placeholder="https://<LAN_IP>:17820/?mode=guard&fp=..."
            value={lanEntryUrl}
            onChange={(e) => {
              const v = e.target.value;
              setLanEntryUrl(v);
              const parsedLan = parseLanEntryUrl(v);
              if (parsedLan?.fp) setLanCertFp(parsedLan.fp);
            }}
            data-testid="pair-lan-entry-url-input"
          />
          {lanCertFp && (
            <span className="ok-row-sub mono">
              TLS pin: {lanCertFp.slice(0, 12)}…{lanCertFp.slice(-8)}
            </span>
          )}
        </div>
      )}
      <div className="mg-inline-actions">
        <button
          type="button"
          className="ok-btn ok-btn-primary"
          aria-busy={pairBaseFetching}
          disabled={pairBaseFetching}
          onClick={() => void handleFetchPairBaseFromLan()}
          data-testid="pair-fetch-base-lan-btn"
        >
          <Download size={13} />
          <span>{pairBaseFetching ? t.mobile.fetchingBase : t.mobile.fetchBaseFromPcBtn}</span>
        </button>
        <label className="mg-link mg-file">
          <Upload size={13} />
          <span>{t.mobile.attachBaseBtn}</span>
          <input
            type="file"
            accept=".woov,.json,application/json"
            disabled={pairBaseFetching}
            onChange={(e) => void handleAttachBaseEnvelopeForPair(e)}
          />
        </label>
      </div>
    </div>
  );

  const confirmRequest = {
    pair: handleConfirmPair,
    backup: handleConfirmBackup,
    approve: handleConfirmApprove,
    burn: handleConfirmBurn,
    handover: handleConfirmHandover,
  };

  const patchCount = Object.keys(guardState.incrementalPatches).length;
  const approvedCount = Object.keys(guardState.approvedVaults).length;
  const burnedCount = Object.keys(guardState.publicBurnReceipts).length;

  return (
    <div className="mg-shell">
      <div className="mg-container">
        <header className="mg-header">
          <div className="mg-brand">
            <ShieldCheck size={25} aria-hidden="true" />
            <span><strong>WOOV</strong> Mobile Guard</span>
          </div>
          <div className="mg-header-actions">
            <button
              type="button"
              className="mg-icon"
              onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
              aria-label={theme === "dark" ? t.nav.switchToLight : t.nav.switchToDark}
            >
              {theme === "dark" ? <Sun size={19} /> : <Moon size={19} />}
            </button>
            <button
              type="button"
              className="mg-icon mg-language"
              lang={locale === "en" ? "zh" : "en"}
              aria-label={locale === "en" ? "切换到中文" : "Switch to English"}
              onClick={() => setLocale((l) => (l === "en" ? "zh" : "en"))}
            >
              {locale === "en" ? "中文" : "EN"}
            </button>
          </div>
        </header>

        <div ref={alertRef} className="mg-notices">
          {notice && (
            <div className="mg-toast" role={notice.kind === "err" ? "alert" : "status"}>
              <span>{notice.text}</span>
              <button
                type="button"
                className="mg-icon"
                onClick={() => setNotice(null)}
                aria-label={t.common.close}
              >
                <X size={14} />
              </button>
            </div>
          )}

          {/* Persistent storage failure alert — never silently lose arbiter/backup state */}
          {storageError && (
            <section className="mg-block-card" role="alert" data-testid="mobile-storage-error">
              <div className="mg-block-head">
                <ShieldAlert size={20} />
                <strong>{t.mobile.storageErrorTitle}</strong>
              </div>
              <p>{storageError}</p>
              <p className="ok-row-sub">{t.mobile.storageSelfRescueHint}</p>
              <div className="mg-inline-actions">
                <button type="button" className="ok-btn ok-btn-sm ok-btn-amber" onClick={handleExportGuardState}>
                  <Download size={12} />
                  <span>{t.mobile.exportStateBtn}</span>
                </button>
                {guardState.baseEnvelope && (
                  <button type="button" className="ok-btn ok-btn-sm ok-btn-secondary" onClick={() => void handleSaveShadowBackup()}>
                    <Download size={12} />
                    <span>{t.mobile.saveShadowBtn}</span>
                  </button>
                )}
              </div>
            </section>
          )}

          {!isSecureCtx && !isTauriSandbox && (
            <div className="ok-warn-strip" role="alert" data-testid="mobile-insecure-context">
              {t.mobile.insecureContextWarn}
            </div>
          )}

          {!isTauriSandbox && storageUsedBytes >= MOBILE_GUARD_STORAGE_WARN_BYTES && !storageError && (
            <div className="ok-inline-info" role="status">
              <span>
                {t.mobile.storageQuotaWarn(
                  (storageUsedBytes / 1048576).toFixed(2),
                  (MOBILE_GUARD_STORAGE_QUOTA_BYTES / 1048576).toFixed(2),
                )}
              </span>
            </div>
          )}
        </div>

        <main className={`mg-main mg-main-${screen}`} ref={mainRef} tabIndex={-1}>
          {issuedCode ? (
            <section className="mg-code" aria-live="polite">
              <CheckCircle2 className="mg-success" size={54} strokeWidth={1.6} />
              <h1>{t.mobile.codeCardTitle(issuedCode.domain)}</h1>
              <p className="mg-subtitle">
                {["APPROVE", "BACKUP", "BURN"].includes(issuedCode.domain) && `${t.mobile.vaultLabel} `}
                {issuedCode.subtitle}
              </p>
              <div className="mg-code-digits num-tabular" data-testid="guard-code6-display">
                {formatGuardCode6(issuedCode.code6)}
              </div>
              <p>{t.mobile.codeCardHint}</p>
              {issuedCode.note && <p className="mg-subtitle">{t.mobile[issuedCode.note]}</p>}
              <CopyButton
                value={issuedCode.code6}
                label={t.common.copy}
                copiedLabel={t.common.copied}
                failedLabel={t.mobile.copyFailed}
              />
              <button type="button" className="ok-btn ok-btn-primary" data-testid="guard-done" onClick={dismissScan}>
                {t.mobile.dismissBtn}
              </button>
              <button type="button" className="mg-link" onClick={() => changeInput("camera")}>
                <ScanLine size={18} />{t.mobile.scanNextBtn}
              </button>
            </section>
          ) : pendingScan ? (
            <section className="mg-review">
              <button type="button" className="mg-link mg-back" data-testid="guard-back" onClick={dismissScan}>
                <ArrowLeft size={19} />{t.mobile.backBtn}
              </button>
              <ErrorBoundary
                resetKey={scanSeq}
                title={t.guard.qrPanelErrorTitle}
                dismissLabel={t.common.close}
                onDismiss={dismissScan}
              >
                <GuardReview
                  request={pendingScan}
                  guardState={guardState}
                  scanAuthFailed={scanAuthFailed}
                  t={t}
                  pairSource={pairSource}
                  pairDigestOk={pairDigestOk}
                  onReissuePair={handleReissuePairCode}
                  onReissueHandover={handleReissueHandoverCode}
                  onConfirm={confirmRequest[pendingScan.action]}
                />
              </ErrorBoundary>
            </section>
          ) : (
            <GuardScanner
              mode={inputMode}
              paired={guardState.paired}
              deviceName={guardState.activeDeviceName || (guardState.activeDeviceId && truncateMiddle(guardState.activeDeviceId))}
              labels={t.mobile}
              onRead={handleDecodedUri}
              onMode={changeInput}
              onError={scannerError}
            />
          )}
        </main>

        {screen === "home" && (
          <div className="mg-tools">
            {guardState.baseEnvelope && guardState.unsavedChanges > 0 && (
              <button type="button" className="mg-row mg-save" data-testid="guard-save-backup" onClick={() => void handleSaveShadowBackup()}>
                <Download size={19} />
                <span>{t.mobile.saveShadowBtn}</span>
                <small>{t.mobile.saveShadowUnsaved(guardState.unsavedChanges)}</small>
              </button>
            )}
            <details name="guard-tools" className="mg-manage-card" onToggle={event => {
              if (event.currentTarget.open) {
                event.currentTarget.scrollIntoView({ block: "nearest" });
              } else {
                setConfirmResetOpen(false);
                setPendingImport(null);
              }
            }}>
              <summary className="mg-row">
                <FolderLock size={19} />
                <span>{t.mobile.manageToolsTitle}</span>
                <ChevronDown size={18} />
              </summary>
              <div className="mg-manage-body">
                {guardState.paired && (
                  <dl className="mg-stats num-tabular">
                    <div><dt>{t.guard.revisionLabel}</dt><dd>v{guardState.revision}</dd></div>
                    <div><dt>{t.mobile.statPatches}</dt><dd>{patchCount}</dd></div>
                    <div><dt>{t.mobile.statApproved}</dt><dd>{approvedCount}</dd></div>
                    <div><dt>{t.mobile.statBurned}</dt><dd>{burnedCount}</dd></div>
                  </dl>
                )}
                {isTauriSandbox ? (
                  <p className="mg-subtitle" data-testid="mobile-native-sandbox-badge">
                    {t.mobile.sandboxLabel} · {((runtimeInfo?.stateBytes ?? storageUsedBytes) / 1024).toFixed(1)} KiB
                  </p>
                ) : (
                  <p className="mg-subtitle">
                    {t.mobile.itpWarning} {t.mobile.storageUsageLabel((storageUsedBytes / 1048576).toFixed(2))}
                  </p>
                )}
                {guardState.baseEnvelope && guardState.unsavedChanges === 0 && (
                  <button type="button" className="ok-btn ok-btn-secondary" data-testid="guard-save-backup" onClick={() => void handleSaveShadowBackup()}>
                    <Download size={17} />{t.mobile.saveShadowBtn}
                  </button>
                )}
                <div className="mg-util-row">
                  <label className="mg-row mg-file">
                    <FileUp size={17} />
                    {t.mobile.attachBaseBtn}
                    <input type="file" accept=".woov,.json,application/json"
                      onChange={(e) => void handleAttachBaseEnvelopeStandalone(e)} />
                  </label>
                  <button type="button" className="mg-row" onClick={handleExportGuardState}>
                    <Download size={17} />{t.mobile.exportStateBtn}
                  </button>
                  <label className="mg-row mg-file">
                    <Upload size={17} />
                    {t.mobile.importStateBtn}
                    <input type="file" accept=".json,application/json"
                      onChange={(e) => void handleImportGuardState(e)} />
                  </label>
                  {guardState.previousBinding && (
                    <button type="button" className="mg-row" onClick={() => void handleUndoHandover()}>
                      <RotateCcw size={17} />{t.mobile.undoHandoverBtn}
                    </button>
                  )}
                  <button type="button" className="mg-row mg-reset"
                    onClick={() => { setPendingImport(null); setConfirmResetOpen(true); }}
                    data-testid="mobile-reset-guard-open-btn">
                    <RotateCcw size={17} />{t.mobile.resetGuardBtn}
                  </button>
                </div>

                {confirmResetOpen && (
                  <div ref={confirmationRef} tabIndex={-1} className="mg-block-card" role="alert" data-testid="mobile-reset-guard-confirm-box">
                    <div className="mg-block-head">
                      <ShieldAlert size={18} />
                      <strong>{t.mobile.resetGuardConfirmTitle}</strong>
                    </div>
                    <p>{t.mobile.resetGuardConfirmDesc}</p>
                    <div className="mg-inline-actions">
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-danger"
                        onClick={() => void handleResetGuard()}
                        data-testid="mobile-reset-guard-confirm-btn"
                      >
                        {t.mobile.resetGuardConfirmBtn}
                      </button>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-secondary"
                        onClick={() => setConfirmResetOpen(false)}
                      >
                        {t.mobile.cancelBtn}
                      </button>
                    </div>
                  </div>
                )}

                {pendingImport && (
                  <div ref={confirmationRef} tabIndex={-1} className="mg-block-card" role="alert" data-testid="mobile-import-guard-confirm-box">
                    <div className="mg-block-head">
                      <AlertTriangle size={18} />
                      <strong>{t.mobile.importGuardConfirmTitle}</strong>
                    </div>
                    <p>{t.mobile.importGuardConfirmDesc}</p>
                    <div className="mg-inline-actions">
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-amber"
                        onClick={() => void applyImportedState(pendingImport)}
                        data-testid="mobile-import-guard-confirm-btn"
                      >
                        {t.mobile.importGuardConfirmBtn}
                      </button>
                      <button
                        type="button"
                        className="ok-btn ok-btn-sm ok-btn-secondary"
                        onClick={() => setPendingImport(null)}
                      >
                        {t.mobile.cancelBtn}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </details>
            <details name="guard-tools" onToggle={event => {
              if (event.currentTarget.open) event.currentTarget.scrollIntoView({ block: "nearest" });
            }}>
              <summary className="mg-row">
                <CircleHelp size={19} />
                <span>{t.mobile.howToUseTitle}</span>
                <ChevronDown size={18} />
              </summary>
              <ol className="mg-howto">
                <li>{t.mobile.howToUseStep1}</li>
                <li>{t.mobile.howToUseStep2}</li>
                <li>{t.mobile.howToUseStep3}</li>
                <li>{t.mobile.howToUseStep4}</li>
              </ol>
            </details>
          </div>
        )}
      </div>
    </div>
  );
}

interface GuardReviewProps {
  request: ParsedGuardUri;
  guardState: MobileGuardState;
  scanAuthFailed: boolean;
  t: Translations;
  pairSource: ReactNode;
  pairDigestOk: boolean;
  onReissuePair: () => Promise<void>;
  onReissueHandover: () => Promise<void>;
  onConfirm: () => Promise<void>;
}

// Keep rendering inside the local error boundary. Confirmation handlers always
// recheck the request against fresh guard state before writing or issuing a code.
function GuardReview({
  request, guardState, scanAuthFailed, t, pairSource, pairDigestOk,
  onReissuePair, onReissueHandover, onConfirm,
}: GuardReviewProps) {
  // BACKUP, APPROVE and BURN share the same device and origin checks.
  if (request.action === "backup" || request.action === "approve" || request.action === "burn") {
    const { deviceId } = request.payload;
    const active = guardState.paired && guardState.activeDeviceId;
    if (!active || deviceId !== active) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-inactive-device">
          <div className="mg-block-head">
            <ShieldAlert size={22} />
            <strong>{active ? t.mobile.blockInactiveTitle : t.mobile.pairFirst}</strong>
          </div>
          <p>
            {active
              ? t.mobile.blockInactiveDesc(truncateMiddle(deviceId, 10, 6), truncateMiddle(active, 10, 6))
              : t.mobile.blockInactiveUnpairedHint}
          </p>
        </div>
      );
    }
    if (scanAuthFailed) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-unauthenticated-qr">
          <div className="mg-block-head">
            <ShieldAlert size={22} />
            <strong>{t.mobile.blockUnauthenticatedQrTitle}</strong>
          </div>
          <p>{t.mobile.blockUnauthenticatedQrDesc}</p>
        </div>
      );
    }
  }

  if (request.action === "pair") {
    const p = request.payload;
    const otherPcBlock =
      guardState.paired &&
      guardState.activeDeviceId !== null &&
      p.deviceId !== guardState.activeDeviceId;
    const stalePairBlock = !otherPcBlock && guardState.paired && p.rev < guardState.revision;
    const samePcRepair = !otherPcBlock && guardState.paired && guardState.activeDeviceId === p.deviceId;
    const sameSecretAlreadyBound = Boolean(
      samePcRepair &&
        guardState.baseEnvelope &&
        guardState.pairingSecretHex &&
        guardState.pairingSecretHex.toLowerCase() === p.pairingSecretHex.toLowerCase(),
    );

    if (otherPcBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-pair-other-pc">
          <div className="mg-block-head">
            <ShieldAlert size={22} />
            <strong>{t.mobile.blockPairOtherPcTitle}</strong>
          </div>
          <p>
            {t.mobile.blockPairOtherPcDesc(
              truncateMiddle(p.deviceId, 10, 6),
              truncateMiddle(guardState.activeDeviceId ?? "", 10, 6),
            )}
          </p>
        </div>
      );
    }
    if (stalePairBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-stale-pair">
          <div className="mg-block-head">
            <AlertTriangle size={22} />
            <strong>{t.mobile.blockStalePairTitle}</strong>
          </div>
          <p>{t.mobile.blockStalePairDesc(p.rev, guardState.revision)}</p>
        </div>
      );
    }

    return (
      <>
        <h1>{samePcRepair ? t.mobile.pairRepairTitle : t.mobile.pairTitle}</h1>

        <div className="ok-receipt">
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.mobile.activePc}</span>
            <span className="ok-receipt-v">
              <strong>{p.deviceName}</strong>
            </span>
          </div>
        </div>

        {p.inlineEnvelope || pairDigestOk ? (
          <div className="mg-ok-strip">
            <CheckCircle2 size={16} />
            <span>{p.inlineEnvelope ? t.mobile.pairInlineOk : t.mobile.pairBaseMatched}</span>
          </div>
        ) : sameSecretAlreadyBound ? (
          <div className="mg-ok-strip">
            <CheckCircle2 size={16} />
            <span>{t.mobile.pairIdempotentNote}</span>
          </div>
        ) : (
          pairSource
        )}

        {samePcRepair && !sameSecretAlreadyBound && (
          <div className="ok-inline-info">
            <span>{t.mobile.pairRebindNote}</span>
          </div>
        )}

        <details className="mg-tech-details">
          <summary>{t.mobile.showTechDetails}</summary>
          <div className="ok-receipt" style={{ marginTop: 6 }}>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">{t.guard.revisionLabel}</span>
              <span className="ok-receipt-v num-tabular">v{p.rev}</span>
            </div>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">{t.guard.deviceIdLabel}</span>
              <span className="ok-receipt-v mono">{truncateMiddle(p.deviceId, 12, 8)}</span>
            </div>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">Keystore Digest</span>
              <span className="ok-receipt-v mono">
                {truncateMiddle(p.keystoreDigestHex, 12, 8)}
              </span>
            </div>
          </div>
        </details>

        {sameSecretAlreadyBound ? (
          <button
            type="button"
            className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
            onClick={() => void onReissuePair()}
          >
            <ShieldCheck size={15} />
            <span>{t.mobile.pairConfirmBtn}</span>
          </button>
        ) : (
          <button
            type="button"
            className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
            disabled={!pairDigestOk}
            data-testid="guard-confirm-pair"
            onClick={() => void onConfirm()}
          >
            <ShieldCheck size={15} />
            <span>{t.mobile.pairConfirmBtn}</span>
          </button>
        )}
      </>
    );
  }

  if (request.action === "backup") {
    const p = request.payload;
    const saltBlock = !backupSaltMatches(guardState.kdfSaltB64, p);
    const key = p.lockArgsHex.toLowerCase();
    const existing = guardState.incrementalPatches[key];
    const sameKeyConflict = Boolean(
      existing &&
        (existing.contentHashHex.toLowerCase() !== p.contentHashHex.toLowerCase() ||
          existing.variant !== p.variant ||
          existing.index !== p.index),
    );
    const otherSlotConflict = Object.values(guardState.incrementalPatches).some(
      (other) =>
        other.variant === p.variant &&
        other.index === p.index &&
        other.lockArgsHex.toLowerCase() !== key,
    );
    const conflictBlock = sameKeyConflict || otherSlotConflict;
    const isIdempotent = Boolean(existing);

    if (saltBlock) {
      return (
        <div className="mg-block-card" role="alert">
          <div className="mg-block-head">
            <ShieldAlert size={20} />
            <strong>{t.mobile.blockSaltMismatchTitle}</strong>
          </div>
          <p>{t.mobile.blockSaltMismatchDesc}</p>
        </div>
      );
    }
    if (conflictBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-conflicting-backup">
          <div className="mg-block-head">
            <AlertTriangle size={22} />
            <strong>{t.mobile.blockConflictingBackupTitle}</strong>
          </div>
          <p>{t.mobile.blockConflictingBackupDesc}</p>
        </div>
      );
    }

    return (
      <>
        <h1>{t.mobile.backupTitle(p.index)}</h1>

        <div className="mg-ok-strip">
          <CheckCircle2 size={16} />
          <span>{t.mobile.backupAuthOk}</span>
        </div>

        <div className="ok-receipt">
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.mobile.vaultLabel}</span>
            <span className="ok-receipt-v">
              <strong>#{p.index}</strong> · {p.variant === "wots-c" ? "WOTS+C" : "WOTS+"}
            </span>
          </div>
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.mobile.activePc}</span>
            <span className="ok-receipt-v">
              {guardState.activeDeviceName || t.mobile.statusPaired}
            </span>
          </div>
        </div>

        {isIdempotent && <p className="ok-row-sub" style={{ margin: 0 }}>{t.mobile.backupIdempotentNote}</p>}

        <details className="mg-tech-details">
          <summary>{t.mobile.showTechDetails}</summary>
          <div className="ok-receipt" style={{ marginTop: 6 }}>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">lock_args</span>
              <span className="ok-receipt-v mono">{truncateMiddle(p.lockArgsHex, 12, 8)}</span>
            </div>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">Content Hash</span>
              <span className="ok-receipt-v mono">
                {truncateMiddle(p.contentHashHex, 12, 8)}
              </span>
            </div>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">{t.guard.revisionLabel}</span>
              <span className="ok-receipt-v num-tabular">v{p.rev}</span>
            </div>
          </div>
        </details>

        <button
          type="button"
          className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
          data-testid="guard-confirm-backup"
          onClick={() => void onConfirm()}
        >
          <ShieldCheck size={15} />
          <span>{t.mobile.backupConfirmBtn}</span>
        </button>
      </>
    );
  }

  if (request.action === "approve") {
    const p = request.payload;
    const key = p.lockArgsHex.toLowerCase();
    const prev = guardState.approvedVaults[key];
    const isIdempotent = prev?.sighashDigestHex.toLowerCase() === p.sighashDigestHex.toLowerCase();

    if (prev && !isIdempotent) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-double-sign">
          <div className="mg-block-head">
            <AlertTriangle size={22} />
            <strong>{t.mobile.blockDoubleSignTitle}</strong>
          </div>
          <p>
            {t.mobile.blockDoubleSignDesc(
              truncateMiddle(prev.sighashDigestHex, 12, 8),
              truncateMiddle(p.sighashDigestHex, 12, 8),
            )}
          </p>
        </div>
      );
    }

    return (
      <>
        <h1>{t.mobile.approveTitle(p.index)}</h1>

        {isIdempotent && (
          <div className="ok-inline-info">
            <span>{t.mobile.approveIdempotentNote}</span>
          </div>
        )}

        <div className="ok-receipt">
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.send.receiptAmount}</span>
            <span className="ok-receipt-v num-tabular">
              <strong>{formatShannonsAsCkb(p.amountShannons)}</strong>
            </span>
          </div>
          <div className="ok-receipt-row mg-address">
            <span className="ok-receipt-k">{t.send.receiptRecipient}</span>
            <bdi className="ok-receipt-v mono">{p.destination}</bdi>
          </div>
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.send.receiptFee}</span>
            <span className="ok-receipt-v num-tabular">
              {formatShannonsAsCkb(p.feeShannons)}
            </span>
          </div>
        </div>

        <details className="mg-tech-details">
          <summary>{t.mobile.showTechDetails}</summary>
          <div className="ok-receipt" style={{ marginTop: 6 }}>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">{t.send.receiptScheme}</span>
              <span className="ok-receipt-v">
                {p.variant} · {p.sighashMode === "partial" ? "Partial 0x01" : "All 0x00"}
              </span>
            </div>
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">{t.send.receiptDigest}</span>
              <span className="ok-receipt-v mono">
                {truncateMiddle(p.sighashDigestHex, 12, 10)}
              </span>
            </div>
          </div>
        </details>

        {!isIdempotent && (
          <>
            <div className="ok-warn-strip">{t.mobile.approveWarn}</div>
            <button
              type="button"
              className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
              data-testid="guard-confirm-approval"
              onClick={() => void onConfirm()}
            >
              <ShieldCheck size={15} />
              <span>{t.mobile.approveConfirmBtn}</span>
            </button>
          </>
        )}
      </>
    );
  }

  if (request.action === "burn") {
    const p = request.payload;
    const unbroadcastBlock = !isBurnReceiptConfirmedOnChain(p);
    const isIdempotentBurn = Boolean(
      guardState.publicBurnReceipts[p.lockArgsHex.toLowerCase()]?.burnRecord?.txHash
        ?.toLowerCase() === p.burnRecord.txHash.toLowerCase(),
    );

    if (unbroadcastBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-unbroadcast-burn">
          <div className="mg-block-head">
            <AlertTriangle size={22} />
            <strong>{t.mobile.blockUnbroadcastBurnTitle}</strong>
          </div>
          <p>{t.mobile.blockUnbroadcastBurnDesc}</p>
        </div>
      );
    }
    return (
      <>
        <h1>{t.mobile.burnTitle(p.index)}</h1>

        <div className="ok-receipt">
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.mobile.vaultLabel}</span>
            <span className="ok-receipt-v">
              #{p.index} ({p.variant})
            </span>
          </div>
          {isIdempotentBurn && (
            <p className="ok-row-sub" style={{ margin: 0 }}>{t.mobile.burnIdempotentNote}</p>
          )}
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">Tx Hash</span>
            <span className="ok-receipt-v mono">
              {truncateMiddle(p.burnRecord.txHash, 12, 10)}
            </span>
          </div>
          {p.burnRecord.destination && (
            <div className="ok-receipt-row">
              <span className="ok-receipt-k">{t.send.receiptRecipient}</span>
              <span className="ok-receipt-v mono">
                {truncateMiddle(p.burnRecord.destination, 12, 8)}
              </span>
            </div>
          )}
        </div>

        <button
          type="button"
          className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
          onClick={() => void onConfirm()}
        >
          <ShieldCheck size={15} />
          <span>{t.mobile.burnConfirmBtn}</span>
        </button>
      </>
    );
  }

  if (request.action === "handover") {
    const p = request.payload;
    const unpairedBlock = !guardState.paired || !guardState.activeDeviceId || !guardState.kdfSaltB64;
    const samePcIdempotent = Boolean(
      !unpairedBlock &&
        p.newDeviceId === guardState.activeDeviceId &&
        guardState.pairingSecretHex &&
        guardState.pairingSecretHex.toLowerCase() === p.newPairingSecretHex.toLowerCase(),
    );
    const samePcBlock = !unpairedBlock && p.newDeviceId === guardState.activeDeviceId && !samePcIdempotent;
    const saltBlock = !unpairedBlock && !samePcBlock && p.kdfSaltB64 !== guardState.kdfSaltB64;
    const staleBlock = !unpairedBlock && !samePcBlock && !saltBlock && p.rev < guardState.revision;
    const revWindowBlock =
      !unpairedBlock &&
      !samePcBlock &&
      !saltBlock &&
      !staleBlock &&
      (p.rev - guardState.revision > 10_000 || p.rev + 1 >= Number.MAX_SAFE_INTEGER);

    if (revWindowBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-handover-rev-window">
          <div className="mg-block-head">
            <AlertTriangle size={22} />
            <strong>{t.mobile.blockHandoverRevWindowTitle}</strong>
          </div>
          <p>{t.mobile.blockHandoverRevWindowDesc(p.rev, guardState.revision)}</p>
        </div>
      );
    }

    if (unpairedBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-handover-unpaired">
          <div className="mg-block-head">
            <ShieldAlert size={22} />
            <strong>{t.mobile.blockHandoverUnpairedTitle}</strong>
          </div>
          <p>{t.mobile.blockHandoverUnpairedDesc}</p>
        </div>
      );
    }
    if (samePcBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-handover-same-pc">
          <div className="mg-block-head">
            <ShieldAlert size={22} />
            <strong>{t.mobile.blockHandoverSamePcTitle}</strong>
          </div>
          <p>{t.mobile.blockHandoverSamePcDesc}</p>
        </div>
      );
    }
    if (saltBlock) {
      return (
        <div className="mg-block-card" role="alert">
          <div className="mg-block-head">
            <ShieldAlert size={22} />
            <strong>{t.mobile.blockSaltMismatchTitle}</strong>
          </div>
          <p>{t.mobile.blockSaltMismatchDesc}</p>
        </div>
      );
    }
    if (staleBlock) {
      return (
        <div className="mg-block-card" role="alert" data-testid="block-stale-handover">
          <div className="mg-block-head">
            <AlertTriangle size={22} />
            <strong>{t.mobile.blockStaleHandoverTitle}</strong>
          </div>
          <p>{t.mobile.blockStaleHandoverDesc(p.rev, guardState.revision)}</p>
        </div>
      );
    }
    if (samePcIdempotent) {
      return (
        <>
          <h1>{t.mobile.handoverTitle}</h1>
          <div className="mg-ok-strip">
            <CheckCircle2 size={16} />
            <span>{t.mobile.handoverIdempotentNote}</span>
          </div>
          <button
            type="button"
            className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
            onClick={() => void onReissueHandover()}
          >
            <ShieldCheck size={15} />
            <span>{t.mobile.handoverConfirmBtn}</span>
          </button>
        </>
      );
    }
    return (
      <>
        <h1>{t.mobile.handoverTitle}</h1>

        <div className="ok-warn-strip">
          {t.mobile.handoverWarn(
            guardState.activeDeviceName ?? "Previous PC",
            p.newDeviceName,
          )}
        </div>

        <div className="ok-receipt">
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.mobile.newComputer}</span>
            <span className="ok-receipt-v">
              <strong>{p.newDeviceName}</strong>
            </span>
          </div>
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.guard.deviceIdLabel}</span>
            <span className="ok-receipt-v mono">
              {truncateMiddle(p.newDeviceId, 12, 8)}
            </span>
          </div>
          <div className="ok-receipt-row">
            <span className="ok-receipt-k">{t.guard.revisionLabel}</span>
            <span className="ok-receipt-v num-tabular">
              v{p.rev} ({t.mobile.phoneRevision} v{guardState.revision})
            </span>
          </div>
        </div>

        {p.rev > guardState.revision && (
          <div className="ok-inline-info">
            <span>{t.mobile.handoverRevAlignNote(p.rev, p.rev + 1)}</span>
          </div>
        )}

        <button
          type="button"
          className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
          onClick={() => void onConfirm()}
        >
          <ShieldCheck size={15} />
          <span>{t.mobile.handoverConfirmBtn}</span>
        </button>
      </>
    );
  }
}
