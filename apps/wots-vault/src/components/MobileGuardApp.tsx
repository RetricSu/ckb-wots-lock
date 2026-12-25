import { useCallback, useEffect, useRef, useState, type ChangeEvent } from "react";
import jsQR from "jsqr";
import {
  AlertTriangle,
  Camera,
  CameraOff,
  CheckCircle2,
  Download,
  FileUp,
  Image as ImageIcon,
  Moon,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  Sun,
  Upload,
  X,
} from "lucide-react";
import { CopyButton } from "./CopyButton";
import { LOCALE_STORAGE_KEY, TRANSLATIONS, loadInitialLocale, type Locale } from "../i18n";
import {
  assemblePhoneShadowBackupEnvelope,
  buildApproveQrAuthMessage,
  buildBackupQrAuthMessage,
  buildBurnQrAuthMessage,
  computeGuardCode6,
  computeKeystoreDigestHex,
  computePatchContentHashHex,
  createEmptyMobileGuardState,
  formatGuardCode6,
  loadMobileGuardState,
  parseGuardUri,
  saveMobileGuardState,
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

  const [guardState, setGuardState] = useState<MobileGuardState>(loadMobileGuardState);
  const [uriInput, setUriInput] = useState<string>("");
  const [pendingScan, setPendingScan] = useState<ParsedGuardUri | null>(null);
  const [scanAuthFailed, setScanAuthFailed] = useState<boolean>(false);
  const [pairAttachedEnv, setPairAttachedEnv] = useState<EncryptedEnvelope | null>(null);
  const [pairDigestOk, setPairDigestOk] = useState<boolean>(false);
  const [issuedCode, setIssuedCode] = useState<IssuedCodeState | null>(null);
  const [notice, setNotice] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  // Camera scanner refs & state
  const [cameraActive, setCameraActive] = useState<boolean>(false);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("wots-vault-theme", theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    document.documentElement.lang = locale === "zh" ? "zh-CN" : "en";
    try {
      localStorage.setItem(LOCALE_STORAGE_KEY, locale);
    } catch {
      // ignore
    }
  }, [locale]);

  const stopCamera = useCallback(() => {
    if (rafRef.current !== null) {
      cancelAnimationFrame(rafRef.current);
      rafRef.current = null;
    }
    if (streamRef.current) {
      for (const track of streamRef.current.getTracks()) {
        track.stop();
      }
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }, []);

  useEffect(() => stopCamera, [stopCamera]);

  const persistState = useCallback((next: MobileGuardState) => {
    saveMobileGuardState(next);
    setGuardState(next);
    void navigator.storage?.persist?.().catch(() => {});
  }, []);

  const handleDecodedUri = useCallback(
    async (rawUri: string) => {
      try {
        const parsed = parseGuardUri(rawUri);
        stopCamera();
        setNotice(null);
        setIssuedCode(null);
        setScanAuthFailed(false);
        setPairAttachedEnv(null);
        setPairDigestOk(false);

        if (parsed.action === "pair" && parsed.payload.inlineEnvelope) {
          const calc = await computeKeystoreDigestHex(parsed.payload.inlineEnvelope);
          if (calc.toLowerCase() === parsed.payload.keystoreDigestHex.toLowerCase()) {
            setPairAttachedEnv(parsed.payload.inlineEnvelope);
            setPairDigestOk(true);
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
          if (calcHash.toLowerCase() !== parsed.payload.contentHashHex.toLowerCase()) {
            setNotice({ kind: "err", text: "Corrupted BACKUP QR: patch content hash mismatch" });
            return;
          }
        }

        // Verify full 256-bit HMAC origin tag on active-PC BACKUP / APPROVE / BURN QRs
        // BEFORE auto-displaying any idempotent code or enabling confirmation!
        if (
          (parsed.action === "backup" ||
            parsed.action === "approve" ||
            parsed.action === "burn") &&
          guardState.paired &&
          guardState.pairingSecretHex &&
          parsed.payload.deviceId === guardState.activeDeviceId
        ) {
          const canonicalMsg =
            parsed.action === "backup"
              ? buildBackupQrAuthMessage(parsed.payload)
              : parsed.action === "approve"
                ? buildApproveQrAuthMessage(parsed.payload)
                : buildBurnQrAuthMessage(parsed.payload);
          const authOk = await verifyQrAuthTagHex(
            guardState.pairingSecretHex,
            canonicalMsg,
            parsed.payload.authTagHex,
          );
          if (!authOk) {
            setScanAuthFailed(true);
            setPendingScan(parsed);
            return;
          }
        }

        setPendingScan(parsed);

        // Auto-display matching code for idempotent APPROVE retry (identical digest)
        if (
          parsed.action === "approve" &&
          guardState.paired &&
          guardState.pairingSecretHex &&
          guardState.activeDeviceId === parsed.payload.deviceId
        ) {
          const key = parsed.payload.lockArgsHex.toLowerCase();
          const prev = guardState.approvedVaults[key];
          if (
            prev &&
            prev.sighashDigestHex.toLowerCase() ===
              parsed.payload.sighashDigestHex.toLowerCase()
          ) {
            const code6 = await computeGuardCode6(
              guardState.pairingSecretHex,
              "APPROVE",
              parsed.payload.deviceId,
              key,
              parsed.payload.sighashDigestHex.toLowerCase(),
            );
            setIssuedCode({
              domain: "APPROVE",
              code6,
              subtitle: `Vault #${parsed.payload.index}`,
            });
          }
        }

        // Auto-display matching code for exact idempotent BACKUP retry (no slot conflicts)
        if (
          parsed.action === "backup" &&
          guardState.paired &&
          guardState.pairingSecretHex &&
          guardState.activeDeviceId === parsed.payload.deviceId &&
          guardState.kdfSaltB64 === parsed.payload.kdfSaltB64
        ) {
          const key = parsed.payload.lockArgsHex.toLowerCase();
          const prevPatch = guardState.incrementalPatches[key];
          const otherSlotConflict = Object.values(guardState.incrementalPatches).some(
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
            prevPatch.contentHashHex.toLowerCase() ===
              parsed.payload.contentHashHex.toLowerCase()
          ) {
            const code6 = await computeGuardCode6(
              guardState.pairingSecretHex,
              "BACKUP",
              parsed.payload.deviceId,
              key,
              parsed.payload.contentHashHex.toLowerCase(),
            );
            setIssuedCode({
              domain: "BACKUP",
              code6,
              subtitle: `Vault #${parsed.payload.index}`,
            });
          }
        }
      } catch (err) {
        setNotice({ kind: "err", text: String(err) });
      }
    },
    [guardState, stopCamera, t.mobile.pairBaseMismatch],
  );

  const startCamera = async () => {
    setNotice(null);
    if (!navigator.mediaDevices?.getUserMedia) {
      setNotice({ kind: "err", text: t.mobile.cameraError("mediaDevices unavailable") });
      return;
    }
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false,
      });
      streamRef.current = stream;
      setCameraActive(true);
      requestAnimationFrame(() => {
        const video = videoRef.current;
        if (!video) return;
        video.srcObject = stream;
        void video.play();

        const scanFrame = () => {
          const v = videoRef.current;
          const canvas = canvasRef.current;
          if (!v || !canvas || !streamRef.current) return;
          if (v.readyState === v.HAVE_ENOUGH_DATA && v.videoWidth > 0 && v.videoHeight > 0) {
            canvas.width = v.videoWidth;
            canvas.height = v.videoHeight;
            const ctx = canvas.getContext("2d", { willReadFrequently: true });
            if (ctx) {
              ctx.drawImage(v, 0, 0, canvas.width, canvas.height);
              const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
              const decoded = jsQR(imgData.data, imgData.width, imgData.height);
              if (decoded?.data) {
                setUriInput(decoded.data);
                void handleDecodedUri(decoded.data);
                return;
              }
            }
          }
          rafRef.current = requestAnimationFrame(scanFrame);
        };
        rafRef.current = requestAnimationFrame(scanFrame);
      });
    } catch (err) {
      stopCamera();
      setNotice({ kind: "err", text: t.mobile.cameraError(String(err)) });
    }
  };

  const handlePhotoSelected = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    const url = URL.createObjectURL(file);
    const img = new Image();
    img.onload = () => {
      try {
        const canvas = document.createElement("canvas");
        canvas.width = img.naturalWidth;
        canvas.height = img.naturalHeight;
        const ctx = canvas.getContext("2d");
        if (!ctx) throw new Error("Canvas unavailable");
        ctx.drawImage(img, 0, 0);
        const data = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(data.data, data.width, data.height);
        if (!decoded?.data) {
          setNotice({ kind: "err", text: t.mobile.noQrInPhoto });
        } else {
          setUriInput(decoded.data);
          void handleDecodedUri(decoded.data);
        }
      } catch (err) {
        setNotice({ kind: "err", text: String(err) });
      } finally {
        URL.revokeObjectURL(url);
      }
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      setNotice({ kind: "err", text: t.mobile.noQrInPhoto });
    };
    img.src = url;
  };

  const handleAttachBaseEnvelopeForPair = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file || pendingScan?.action !== "pair") return;
    try {
      const parsed = JSON.parse(await file.text()) as EncryptedEnvelope;
      const calc = await computeKeystoreDigestHex(parsed);
      const matched = calc.toLowerCase() === pendingScan.payload.keystoreDigestHex.toLowerCase();
      setPairAttachedEnv(matched ? parsed : null);
      setPairDigestOk(matched);
      if (!matched) {
        setNotice({ kind: "err", text: t.mobile.pairBaseMismatch });
      } else {
        setNotice(null);
      }
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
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
      const next: MobileGuardState = {
        ...guardState,
        baseEnvelope: parsed,
        kdfSaltB64: guardState.kdfSaltB64 ?? parsed.kdf.saltB64,
        updatedAtUnix: Math.floor(Date.now() / 1000),
      };
      persistState(next);
      setNotice({ kind: "ok", text: t.mobile.baseAttachedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    }
  };

  const handleConfirmPair = async () => {
    if (pendingScan?.action !== "pair") return;
    const p = pendingScan.payload;
    // Block switching to a different PC via ordinary PAIR on an already-paired phone!
    if (guardState.paired && guardState.activeDeviceId && p.deviceId !== guardState.activeDeviceId) {
      return;
    }
    if (guardState.paired && p.rev < guardState.revision) {
      return;
    }
    if (!pairAttachedEnv || !pairDigestOk) {
      setNotice({ kind: "err", text: t.mobile.pairNeedBase });
      return;
    }
    const now = Math.floor(Date.now() / 1000);
    const sameSalt = guardState.kdfSaltB64 === p.kdfSaltB64;
    const next: MobileGuardState = {
      version: 1,
      paired: true,
      activeDeviceId: p.deviceId,
      activeDeviceName: p.deviceName,
      pairingSecretHex: p.pairingSecretHex,
      revision: Math.max(guardState.revision, p.rev),
      kdfSaltB64: p.kdfSaltB64,
      baseEnvelope: pairAttachedEnv,
      incrementalPatches: sameSalt ? guardState.incrementalPatches : {},
      everPatchedLockArgs: sameSalt ? (guardState.everPatchedLockArgs ?? {}) : {},
      approvedVaults: guardState.approvedVaults,
      publicBurnReceipts: sameSalt ? guardState.publicBurnReceipts : {},
      unsavedChanges: guardState.unsavedChanges + 1,
      lastSavedAtUnix: guardState.lastSavedAtUnix,
      updatedAtUnix: now,
    };
    persistState(next);
    const code6 = await computeGuardCode6(
      p.pairingSecretHex,
      "PAIR",
      p.deviceId,
      "pair",
      p.keystoreDigestHex,
    );
    setIssuedCode({
      domain: "PAIR",
      code6,
      subtitle: `${p.deviceName} · Rev v${next.revision}`,
    });
  };

  const handleConfirmBackup = async () => {
    if (pendingScan?.action !== "backup" || !guardState.pairingSecretHex || scanAuthFailed) return;
    const p = pendingScan.payload;
    if (!guardState.paired || p.deviceId !== guardState.activeDeviceId) return;
    if (guardState.kdfSaltB64 !== null && p.kdfSaltB64 !== guardState.kdfSaltB64) return;
    const authOk = await verifyQrAuthTagHex(
      guardState.pairingSecretHex,
      buildBackupQrAuthMessage(p),
      p.authTagHex,
    );
    if (!authOk) {
      setScanAuthFailed(true);
      return;
    }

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
    if (sameKeyConflict || otherSlotConflict) return;

    const now = Math.floor(Date.now() / 1000);
    const alreadySame = Boolean(existing);

    const next: MobileGuardState = {
      ...guardState,
      revision: Math.max(guardState.revision, p.rev),
      incrementalPatches: {
        ...guardState.incrementalPatches,
        [key]: {
          variant: p.variant,
          index: p.index,
          lockArgsHex: key,
          createdAtUnix: p.createdAtUnix,
          nonceB64: p.nonceB64,
          patchCipherB64: p.patchCipherB64,
          contentHashHex: p.contentHashHex.toLowerCase(),
        },
      },
      everPatchedLockArgs: {
        ...(guardState.everPatchedLockArgs ?? {}),
        [key]: true,
      },
      unsavedChanges: alreadySame ? guardState.unsavedChanges : guardState.unsavedChanges + 1,
      updatedAtUnix: now,
    };
    persistState(next);
    const code6 = await computeGuardCode6(
      guardState.pairingSecretHex,
      "BACKUP",
      p.deviceId,
      key,
      p.contentHashHex.toLowerCase(),
    );
    setIssuedCode({
      domain: "BACKUP",
      code6,
      subtitle: `Vault #${p.index} (${p.variant})`,
    });
  };

  const handleConfirmApprove = async () => {
    if (pendingScan?.action !== "approve" || !guardState.pairingSecretHex || scanAuthFailed) return;
    const p = pendingScan.payload;
    const key = p.lockArgsHex.toLowerCase();
    const digestLower = p.sighashDigestHex.toLowerCase();
    const now = Math.floor(Date.now() / 1000);

    // Double-check invariants & origin HMAC immediately before persisting
    if (!guardState.paired || p.deviceId !== guardState.activeDeviceId) return;
    const authOk = await verifyQrAuthTagHex(
      guardState.pairingSecretHex,
      buildApproveQrAuthMessage(p),
      p.authTagHex,
    );
    if (!authOk) {
      setScanAuthFailed(true);
      return;
    }
    const existing = guardState.approvedVaults[key];
    if (existing && existing.sighashDigestHex.toLowerCase() !== digestLower) return;

    // Persist approval lock BEFORE computing/revealing the 6-digit APPROVE code!
    const next: MobileGuardState = {
      ...guardState,
      revision: Math.max(guardState.revision, p.rev),
      approvedVaults: {
        ...guardState.approvedVaults,
        [key]: existing ?? {
          sighashDigestHex: digestLower,
          approvedAtUnix: now,
          destination: p.destination,
          amountShannons: p.amountShannons,
          feeShannons: p.feeShannons,
          variant: p.variant,
          index: p.index,
          sighashMode: p.sighashMode,
        },
      },
      updatedAtUnix: now,
    };
    persistState(next);

    const code6 = await computeGuardCode6(
      guardState.pairingSecretHex,
      "APPROVE",
      p.deviceId,
      key,
      digestLower,
    );
    setIssuedCode({
      domain: "APPROVE",
      code6,
      subtitle: `Vault #${p.index} · ${formatShannonsAsCkb(p.amountShannons)}`,
    });
  };

  const handleConfirmBurn = async () => {
    if (pendingScan?.action !== "burn" || !guardState.pairingSecretHex || scanAuthFailed) return;
    const p = pendingScan.payload;
    if (!guardState.paired || p.deviceId !== guardState.activeDeviceId) return;
    if (p.burnRecord.broadcastCompleted === false) return;
    const authOk = await verifyQrAuthTagHex(
      guardState.pairingSecretHex,
      buildBurnQrAuthMessage(p),
      p.authTagHex,
    );
    if (!authOk) {
      setScanAuthFailed(true);
      return;
    }
    const key = p.lockArgsHex.toLowerCase();
    const now = Math.floor(Date.now() / 1000);

    // Drop any incremental secret ciphertext for this burned vault!
    const nextPatches = { ...guardState.incrementalPatches };
    delete nextPatches[key];

    const next: MobileGuardState = {
      ...guardState,
      revision: Math.max(guardState.revision, p.rev),
      incrementalPatches: nextPatches,
      publicBurnReceipts: {
        ...guardState.publicBurnReceipts,
        [key]: {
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
            broadcastCompleted: true,
          },
        },
      },
      unsavedChanges: guardState.unsavedChanges + 1,
      updatedAtUnix: now,
    };
    persistState(next);

    const code6 = await computeGuardCode6(
      guardState.pairingSecretHex,
      "BURN",
      p.deviceId,
      key,
      p.burnRecord.txHash.toLowerCase(),
    );
    setIssuedCode({
      domain: "BURN",
      code6,
      subtitle: `Vault #${p.index} · Burned & Wiped`,
    });
  };

  const handleConfirmHandover = async () => {
    if (pendingScan?.action !== "handover") return;
    const p = pendingScan.payload;
    if (!guardState.paired || !guardState.activeDeviceId || !guardState.kdfSaltB64) return;
    if (p.newDeviceId === guardState.activeDeviceId) return;
    if (p.kdfSaltB64 !== guardState.kdfSaltB64) return;
    if (p.rev < guardState.revision || p.rev > guardState.revision + 2) return;

    const now = Math.floor(Date.now() / 1000);
    const next: MobileGuardState = {
      ...guardState,
      paired: true,
      activeDeviceId: p.newDeviceId,
      activeDeviceName: p.newDeviceName,
      pairingSecretHex: p.newPairingSecretHex,
      revision: Math.max(guardState.revision, p.rev) + 1,
      kdfSaltB64: guardState.kdfSaltB64,
      updatedAtUnix: now,
    };
    persistState(next);

    const code6 = await computeGuardCode6(
      p.newPairingSecretHex,
      "HANDOVER",
      p.newDeviceId,
      "handover",
      p.keystoreDigestHex.toLowerCase(),
    );
    setIssuedCode({
      domain: "HANDOVER",
      code6,
      subtitle: `${p.newDeviceName} · Rev v${next.revision}`,
    });
  };

  const handleSaveShadowBackup = () => {
    try {
      const assembled = assemblePhoneShadowBackupEnvelope(guardState);
      const filename = `woov-shadow-rev${guardState.revision}-${new Date().toISOString().slice(0, 10)}.woov`;
      const blob = new Blob([JSON.stringify(assembled, null, 2)], {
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

      const now = Math.floor(Date.now() / 1000);
      persistState({
        ...guardState,
        unsavedChanges: 0,
        lastSavedAtUnix: now,
        updatedAtUnix: now,
      });
      setNotice({ kind: "ok", text: t.mobile.savedShadowOk(filename) });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    }
  };

  const handleExportGuardState = () => {
    const filename = `woov-guard-state-rev${guardState.revision}.json`;
    const blob = new Blob([JSON.stringify(guardState, null, 2)], {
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
    setNotice({ kind: "ok", text: t.mobile.stateExportedOk });
  };

  const handleImportGuardState = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    try {
      const parsed = JSON.parse(await file.text()) as MobileGuardState;
      if (parsed.version !== 1) throw new Error("Invalid guard state file");
      persistState({
        ...createEmptyMobileGuardState(),
        ...parsed,
      });
      setPendingScan(null);
      setIssuedCode(null);
      setNotice({ kind: "ok", text: t.mobile.stateImportedOk });
    } catch (err) {
      setNotice({ kind: "err", text: String(err) });
    }
  };

  const handleResetGuard = () => {
    const empty = createEmptyMobileGuardState();
    persistState(empty);
    setPendingScan(null);
    setIssuedCode(null);
    setUriInput("");
    setNotice({ kind: "ok", text: t.mobile.guardResetOk });
  };

  const patchCount = Object.keys(guardState.incrementalPatches).length;
  const approvedCount = Object.keys(guardState.approvedVaults).length;
  const burnedCount = Object.keys(guardState.publicBurnReceipts).length;

  return (
    <div className="mg-shell">
      <div className="mg-container">
        {/* Top Bar */}
        <header className="mg-header">
          <div className="ok-brand-left">
            <div className="ok-logo" aria-hidden="true">
              <Smartphone size={15} />
            </div>
            <div>
              <div className="ok-brand-name">{t.mobile.title}</div>
              <div className="ok-row-sub">{t.mobile.subtitle}</div>
            </div>
          </div>

          <div className="mg-header-actions">
            <button
              type="button"
              className="ok-icon-btn"
              onClick={() => setTheme((prev) => (prev === "dark" ? "light" : "dark"))}
              aria-label={theme === "dark" ? t.nav.switchToLight : t.nav.switchToDark}
            >
              {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
            </button>
            <button
              type="button"
              className="ok-lang-pill"
              onClick={() => setLocale((l) => (l === "en" ? "zh" : "en"))}
            >
              {locale === "en" ? "中文" : "EN"}
            </button>
          </div>
        </header>

        {notice && (
          <div className={`ok-toast mg-toast ${notice.kind === "err" ? "ok-toast-err" : "ok-toast-ok"}`}>
            <span>{notice.text}</span>
            <button
              type="button"
              className="ok-icon-btn"
              onClick={() => setNotice(null)}
              aria-label={t.common.close}
            >
              <X size={14} />
            </button>
          </div>
        )}

        {/* Persistent Status & Shadow Backup Card */}
        <section className="mg-card">
          <div className="mg-status-top">
            <div className="ok-account-line">
              <span className={`ok-badge ${guardState.paired ? "ok-badge-funded" : "ok-badge-unused"}`}>
                <ShieldCheck size={12} />
                {guardState.paired ? t.mobile.statusPaired : t.mobile.statusUnpaired}
              </span>
              <span className="ok-badge ok-badge-muted num-tabular">
                Rev v{guardState.revision}
              </span>
            </div>
            <div className="ok-row-sub mono">
              {guardState.paired && guardState.activeDeviceId
                ? `${guardState.activeDeviceName} (${truncateMiddle(guardState.activeDeviceId, 8, 6)})`
                : t.mobile.noActivePc}
            </div>
          </div>

          <div className="mg-stats-grid num-tabular">
            <div className="mg-stat-box">
              <span className="metric-label">{t.mobile.statPatches}</span>
              <strong className="metric-value">{patchCount}</strong>
            </div>
            <div className="mg-stat-box">
              <span className="metric-label">{t.mobile.statApproved}</span>
              <strong className="metric-value">{approvedCount}</strong>
            </div>
            <div className="mg-stat-box">
              <span className="metric-label">{t.mobile.statBurned}</span>
              <strong className="metric-value">{burnedCount}</strong>
            </div>
          </div>

          <button
            type="button"
            className={`ok-btn ok-btn-rect ok-btn-full ${
              guardState.unsavedChanges > 0 ? "ok-btn-amber" : "ok-btn-secondary"
            }`}
            disabled={!guardState.baseEnvelope}
            onClick={handleSaveShadowBackup}
          >
            <Download size={15} />
            <span>{t.mobile.saveShadowBtn}</span>
            {guardState.unsavedChanges > 0 && (
              <span className="ok-badge ok-badge-pending num-tabular">
                {t.mobile.saveShadowUnsaved(guardState.unsavedChanges)}
              </span>
            )}
          </button>

          <div className="ok-inline-info">
            <span>{t.mobile.itpWarning}</span>
          </div>

          <div className="mg-util-row">
            <label className="ok-chip" style={{ cursor: "pointer" }}>
              <FileUp size={11} style={{ marginRight: 4 }} />
              {t.mobile.attachBaseBtn}
              <input
                type="file"
                accept=".woov,.json,application/json"
                style={{ display: "none" }}
                onChange={(e) => void handleAttachBaseEnvelopeStandalone(e)}
              />
            </label>
            <button type="button" className="ok-chip" onClick={handleExportGuardState}>
              <Download size={11} style={{ marginRight: 4 }} />
              {t.mobile.exportStateBtn}
            </button>
            <label className="ok-chip" style={{ cursor: "pointer" }}>
              <Upload size={11} style={{ marginRight: 4 }} />
              {t.mobile.importStateBtn}
              <input
                type="file"
                accept=".json,application/json"
                style={{ display: "none" }}
                onChange={(e) => void handleImportGuardState(e)}
              />
            </label>
            <button type="button" className="ok-chip" onClick={handleResetGuard}>
              <RotateCcw size={11} style={{ marginRight: 4 }} />
              {t.mobile.resetGuardBtn}
            </button>
          </div>
        </section>

        {/* Issued 6-Digit Code Card */}
        {issuedCode && (
          <section className="mg-card mg-code-card" aria-live="polite">
            <div className="mg-code-head">
              <span className="ok-badge ok-badge-funded">{t.mobile.codeCardTitle(issuedCode.domain)}</span>
              <span className="ok-row-sub">{issuedCode.subtitle}</span>
            </div>
            <div className="mg-code-digits num-tabular mono" data-testid="guard-code6-display">
              {formatGuardCode6(issuedCode.code6)}
            </div>
            <p className="muted" style={{ margin: 0, textAlign: "center" }}>
              {t.mobile.codeCardHint}
            </p>
            <div className="mg-code-actions">
              <CopyButton
                value={issuedCode.code6}
                label={t.common.copy}
                copiedLabel={t.common.copied}
              />
              <button
                type="button"
                className="ok-btn ok-btn-sm ok-btn-ghost"
                onClick={() => {
                  setIssuedCode(null);
                  setPendingScan(null);
                }}
              >
                {t.mobile.dismissBtn}
              </button>
            </div>
          </section>
        )}

        {/* Active Scan Handler Card */}
        {pendingScan && (
          <section className="mg-card">
            {/* 1. PAIR */}
            {pendingScan.action === "pair" && (() => {
              const p = pendingScan.payload;
              const otherPcBlock =
                guardState.paired &&
                guardState.activeDeviceId !== null &&
                p.deviceId !== guardState.activeDeviceId;
              const stalePairBlock = !otherPcBlock && guardState.paired && p.rev < guardState.revision;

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
                  <div className="ok-sheet-head">
                    <h2 className="ok-sheet-title">{t.mobile.pairTitle}</h2>
                    <button
                      type="button"
                      className="ok-icon-btn"
                      onClick={() => setPendingScan(null)}
                      aria-label={t.common.close}
                    >
                      <X size={16} />
                    </button>
                  </div>

                  <div className="ok-receipt">
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.mobile.activePc}</span>
                      <span className="ok-receipt-v">
                        <strong>{p.deviceName}</strong>
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.guard.deviceIdLabel}</span>
                      <span className="ok-receipt-v mono">
                        {truncateMiddle(p.deviceId, 12, 8)}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.guard.revisionLabel}</span>
                      <span className="ok-receipt-v num-tabular">v{p.rev}</span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">Keystore Digest</span>
                      <span className="ok-receipt-v mono">
                        {truncateMiddle(p.keystoreDigestHex, 12, 8)}
                      </span>
                    </div>
                  </div>

                  {p.inlineEnvelope ? (
                    <div className="woov-sec-pill">
                      <CheckCircle2 size={14} />
                      <span>{t.mobile.pairInlineOk}</span>
                    </div>
                  ) : (
                    <div className="ok-inline-info">
                      <span>
                        {pairDigestOk ? t.mobile.pairBaseMatched : t.mobile.pairNeedBase}
                      </span>
                      <label className="ok-btn ok-btn-sm ok-btn-secondary" style={{ cursor: "pointer" }}>
                        <Upload size={13} />
                        <span>{t.mobile.attachBaseBtn}</span>
                        <input
                          type="file"
                          accept=".woov,.json,application/json"
                          style={{ display: "none" }}
                          onChange={(e) => void handleAttachBaseEnvelopeForPair(e)}
                        />
                      </label>
                    </div>
                  )}

                  <button
                    type="button"
                    className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                    disabled={!pairDigestOk || !pairAttachedEnv}
                    onClick={() => void handleConfirmPair()}
                  >
                    <ShieldCheck size={15} />
                    <span>{t.mobile.pairConfirmBtn}</span>
                  </button>
                </>
              );
            })()}

            {/* 2. BACKUP */}
            {pendingScan.action === "backup" && (() => {
              const p = pendingScan.payload;
              const inactiveBlock = !guardState.paired || p.deviceId !== guardState.activeDeviceId;
              const saltBlock =
                !inactiveBlock &&
                !scanAuthFailed &&
                guardState.kdfSaltB64 !== null &&
                p.kdfSaltB64 !== guardState.kdfSaltB64;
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
              const conflictBlock = !inactiveBlock && !scanAuthFailed && !saltBlock && (sameKeyConflict || otherSlotConflict);
              const isIdempotent = !conflictBlock && Boolean(existing);

              if (inactiveBlock) {
                return (
                  <div className="mg-block-card" role="alert">
                    <div className="mg-block-head">
                      <ShieldAlert size={20} />
                      <strong>{t.mobile.blockInactiveTitle}</strong>
                    </div>
                    <p>
                      {t.mobile.blockInactiveDesc(
                        truncateMiddle(p.deviceId, 10, 6),
                        guardState.activeDeviceId
                          ? truncateMiddle(guardState.activeDeviceId, 10, 6)
                          : "none",
                      )}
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
                  <div className="ok-sheet-head">
                    <h2 className="ok-sheet-title">{t.mobile.backupTitle(p.index)}</h2>
                    <button
                      type="button"
                      className="ok-icon-btn"
                      onClick={() => setPendingScan(null)}
                      aria-label={t.common.close}
                    >
                      <X size={16} />
                    </button>
                  </div>

                  {isIdempotent && (
                    <div className="ok-inline-info">
                      <span>{t.mobile.backupIdempotentNote}</span>
                    </div>
                  )}

                  <div className="ok-receipt">
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">Vault</span>
                      <span className="ok-receipt-v">
                        #{p.index} ({p.variant})
                      </span>
                    </div>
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
                      <span className="ok-receipt-k">Revision</span>
                      <span className="ok-receipt-v num-tabular">v{p.rev}</span>
                    </div>
                  </div>

                  <button
                    type="button"
                    className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                    onClick={() => void handleConfirmBackup()}
                  >
                    <ShieldCheck size={15} />
                    <span>{t.mobile.backupConfirmBtn}</span>
                  </button>
                </>
              );
            })()}

            {/* 3. APPROVE */}
            {pendingScan.action === "approve" && (() => {
              const p = pendingScan.payload;
              const inactiveBlock = !guardState.paired || p.deviceId !== guardState.activeDeviceId;
              const key = p.lockArgsHex.toLowerCase();
              const prev = guardState.approvedVaults[key];
              const doubleSignBlock =
                !inactiveBlock &&
                !scanAuthFailed &&
                Boolean(
                  prev &&
                    prev.sighashDigestHex.toLowerCase() !== p.sighashDigestHex.toLowerCase(),
                );
              const isIdempotent =
                !inactiveBlock &&
                !scanAuthFailed &&
                Boolean(
                  prev &&
                    prev.sighashDigestHex.toLowerCase() === p.sighashDigestHex.toLowerCase(),
                );

              if (inactiveBlock) {
                return (
                  <div className="mg-block-card" role="alert" data-testid="block-inactive-device">
                    <div className="mg-block-head">
                      <ShieldAlert size={22} />
                      <strong>{t.mobile.blockInactiveTitle}</strong>
                    </div>
                    <p>
                      {t.mobile.blockInactiveDesc(
                        truncateMiddle(p.deviceId, 10, 6),
                        guardState.activeDeviceId
                          ? truncateMiddle(guardState.activeDeviceId, 10, 6)
                          : "none",
                      )}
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

              if (doubleSignBlock && prev) {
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
                  <div className="ok-sheet-head">
                    <h2 className="ok-sheet-title">{t.mobile.approveTitle(p.index)}</h2>
                    <button
                      type="button"
                      className="ok-icon-btn"
                      onClick={() => setPendingScan(null)}
                      aria-label={t.common.close}
                    >
                      <X size={16} />
                    </button>
                  </div>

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
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptRecipient}</span>
                      <span className="ok-receipt-v mono">{truncateMiddle(p.destination, 14, 10)}</span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptFee}</span>
                      <span className="ok-receipt-v num-tabular">
                        {Number(p.feeShannons).toLocaleString()} shannons
                      </span>
                    </div>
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

                  {!isIdempotent && (
                    <>
                      <div className="ok-warn-strip">{t.mobile.approveWarn}</div>
                      <button
                        type="button"
                        className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                        onClick={() => void handleConfirmApprove()}
                      >
                        <ShieldCheck size={15} />
                        <span>{t.mobile.approveConfirmBtn}</span>
                      </button>
                    </>
                  )}
                </>
              );
            })()}

            {/* 4. BURN */}
            {pendingScan.action === "burn" && (() => {
              const p = pendingScan.payload;
              const inactiveBlock = !guardState.paired || p.deviceId !== guardState.activeDeviceId;
              const unbroadcastBlock = !inactiveBlock && !scanAuthFailed && p.burnRecord.broadcastCompleted === false;

              if (inactiveBlock) {
                return (
                  <div className="mg-block-card" role="alert">
                    <div className="mg-block-head">
                      <ShieldAlert size={20} />
                      <strong>{t.mobile.blockInactiveTitle}</strong>
                    </div>
                    <p>
                      {t.mobile.blockInactiveDesc(
                        truncateMiddle(p.deviceId, 10, 6),
                        guardState.activeDeviceId
                          ? truncateMiddle(guardState.activeDeviceId, 10, 6)
                          : "none",
                      )}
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
                  <div className="ok-sheet-head">
                    <h2 className="ok-sheet-title">{t.mobile.burnTitle(p.index)}</h2>
                    <button
                      type="button"
                      className="ok-icon-btn"
                      onClick={() => setPendingScan(null)}
                      aria-label={t.common.close}
                    >
                      <X size={16} />
                    </button>
                  </div>

                  <div className="ok-receipt">
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">Vault</span>
                      <span className="ok-receipt-v">
                        #{p.index} ({p.variant})
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">Tx Hash</span>
                      <span className="ok-receipt-v mono">
                        {truncateMiddle(p.burnRecord.txHash, 12, 10)}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">{t.send.receiptRecipient}</span>
                      <span className="ok-receipt-v mono">
                        {truncateMiddle(p.burnRecord.destination, 12, 8)}
                      </span>
                    </div>
                  </div>

                  <button
                    type="button"
                    className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                    onClick={() => void handleConfirmBurn()}
                  >
                    <ShieldCheck size={15} />
                    <span>{t.mobile.burnConfirmBtn}</span>
                  </button>
                </>
              );
            })()}

            {/* 5. HANDOVER */}
            {pendingScan.action === "handover" && (() => {
              const p = pendingScan.payload;
              const unpairedBlock = !guardState.paired || !guardState.activeDeviceId || !guardState.kdfSaltB64;
              const samePcBlock = !unpairedBlock && p.newDeviceId === guardState.activeDeviceId;
              const saltBlock = !unpairedBlock && !samePcBlock && p.kdfSaltB64 !== guardState.kdfSaltB64;
              const staleBlock = !unpairedBlock && !samePcBlock && !saltBlock && p.rev < guardState.revision;
              const revWindowBlock =
                !unpairedBlock && !samePcBlock && !saltBlock && !staleBlock && p.rev > guardState.revision + 2;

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

              return (
                <>
                  <div className="ok-sheet-head">
                    <h2 className="ok-sheet-title">{t.mobile.handoverTitle}</h2>
                    <button
                      type="button"
                      className="ok-icon-btn"
                      onClick={() => setPendingScan(null)}
                      aria-label={t.common.close}
                    >
                      <X size={16} />
                    </button>
                  </div>

                  <div className="ok-warn-strip">
                    {t.mobile.handoverWarn(
                      guardState.activeDeviceName ?? "Previous PC",
                      p.newDeviceName,
                    )}
                  </div>

                  <div className="ok-receipt">
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">New PC</span>
                      <span className="ok-receipt-v">
                        <strong>{p.newDeviceName}</strong>
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">New Machine ID</span>
                      <span className="ok-receipt-v mono">
                        {truncateMiddle(p.newDeviceId, 12, 8)}
                      </span>
                    </div>
                    <div className="ok-receipt-row">
                      <span className="ok-receipt-k">Revision</span>
                      <span className="ok-receipt-v num-tabular">
                        v{p.rev} (Phone v{guardState.revision})
                      </span>
                    </div>
                  </div>

                  <button
                    type="button"
                    className="ok-btn ok-btn-rect ok-btn-primary ok-btn-full"
                    onClick={() => void handleConfirmHandover()}
                  >
                    <ShieldCheck size={15} />
                    <span>{t.mobile.handoverConfirmBtn}</span>
                  </button>
                </>
              );
            })()}
          </section>
        )}

        {/* Scanner Card */}
        <section className="mg-card">
          <div className="ok-sheet-head">
            <h2 className="ok-sheet-title">{t.mobile.scannerTitle}</h2>
          </div>

          <div className="mg-scan-btns">
            {!cameraActive ? (
              <button
                type="button"
                className="ok-btn ok-btn-rect ok-btn-primary"
                onClick={() => void startCamera()}
              >
                <Camera size={15} />
                <span>{t.mobile.startCameraBtn}</span>
              </button>
            ) : (
              <button
                type="button"
                className="ok-btn ok-btn-rect ok-btn-danger"
                onClick={stopCamera}
              >
                <CameraOff size={15} />
                <span>{t.mobile.stopCameraBtn}</span>
              </button>
            )}

            <label className="ok-btn ok-btn-rect ok-btn-secondary" style={{ cursor: "pointer" }}>
              <ImageIcon size={15} />
              <span>{t.mobile.scanPhotoBtn}</span>
              <input
                type="file"
                accept="image/*"
                capture="environment"
                style={{ display: "none" }}
                onChange={handlePhotoSelected}
              />
            </label>
          </div>

          {cameraActive && (
            <div className="mg-camera-box">
              <video ref={videoRef} playsInline muted className="mg-video" />
              <canvas ref={canvasRef} style={{ display: "none" }} />
            </div>
          )}

          <div className="ok-field">
            <textarea
              className="ok-textarea"
              style={{ minHeight: 74 }}
              placeholder={t.mobile.pastePlaceholder}
              value={uriInput}
              onChange={(e) => setUriInput(e.target.value)}
            />
            <button
              type="button"
              className="ok-btn ok-btn-rect ok-btn-secondary ok-btn-full"
              disabled={!uriInput.trim()}
              onClick={() => void handleDecodedUri(uriInput)}
            >
              {t.mobile.processUriBtn}
            </button>
          </div>
        </section>
      </div>
    </div>
  );
}
